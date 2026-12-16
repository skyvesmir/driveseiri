#!/usr/bin/env python3
"""C2/C3/D2-compliant atomic page commit, cursor-chain & hash verification, crash recovery, and masked trace."""
import hashlib
import json
import os
import re
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

_SCRIPT_DIR = str(Path(__file__).resolve().parent)
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)

from inventory_common import normalize

SECRET_RE = re.compile(r'(?i)(bearer\s+[a-z0-9\-._~+/]+=*|ya29\.[a-z0-9\-_]+|AIza[0-9A-Za-z\-_]{20,})')


def _utc_now():
    return datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


def canonical_json(obj):
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(',', ':'), allow_nan=False)


def sha256_text(text):
    return hashlib.sha256(text.encode('utf-8')).hexdigest()


def mask_token(token):
    if not token:
        return None
    if len(token) <= 8:
        return '***'
    return f'{token[:4]}...{token[-4:]}'


def token_digest(token):
    if not token:
        return None
    return f'tok_sha256:{hashlib.sha256(str(token).encode("utf-8")).hexdigest()[:12]}'


def redact_secrets(obj):
    if isinstance(obj, str):
        return SECRET_RE.sub('[REDACTED]', obj)
    if isinstance(obj, list):
        return [redact_secrets(x) for x in obj]
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            if k in ('page_token', 'next_page_token', 'in_cursor', 'out_cursor', 'access_token', 'authorization'):
                out[k] = mask_token(v) if isinstance(v, str) else '[REDACTED]'
            else:
                out[k] = redact_secrets(v)
        return out
    return obj


def compute_commit_id(*, scan_id, shard_id, account, connector, query, page_size, generation, in_cursor):
    payload = {
        'scan_id': scan_id,
        'shard_id': shard_id,
        'account': account,
        'connector': connector,
        'query': query,
        'page_size': page_size,
        'generation': generation,
        'in_cursor': in_cursor,
    }
    return sha256_text(canonical_json(payload))


def _atomic_write_json(path, obj):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=path.name + '.', dir=str(path.parent))
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            f.write(json.dumps(obj, ensure_ascii=False, indent=2) + '\n')
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_name, path)
    except Exception:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
        raise


def _load_valid_commits(commits_path):
    commits = []
    corrupt_tail = False
    if not commits_path.exists():
        return commits, corrupt_tail
    with open(commits_path, 'r', encoding='utf-8') as f:
        for line in f:
            s = line.strip()
            if not s:
                continue
            try:
                c = json.loads(s)
                if not isinstance(c, dict) or not all(k in c for k in ('commit_id', 'scan_id', 'shard_id', 'generation', 'start_offset', 'end_offset', 'data_hash', 'count')):
                    corrupt_tail = True
                    break
                commits.append(c)
            except ValueError:
                corrupt_tail = True
                break
    return commits, corrupt_tail


def _safe_load_json(path):
    if not path.exists():
        return {}, False
    try:
        data = json.loads(path.read_text(encoding='utf-8'))
        return (data if isinstance(data, dict) else {}), not isinstance(data, dict)
    except (ValueError, OSError):
        return {}, True


def recover_shard(state_dir, shard_id):
    """E2/E3: Verify journal provenance, chain, offsets, and data_hash; truncate uncommitted tail including 0-commit orphans."""
    state_dir = Path(state_dir)
    part_path = state_dir / f'part_{shard_id}.jsonl'
    commits_path = state_dir / f'page_commits_{shard_id}.jsonl'
    ckpt_path = state_dir / f'checkpoint_{shard_id}.json'

    commits, corrupt_tail = _load_valid_commits(commits_path)
    ckpt, ckpt_corrupt = _safe_load_json(ckpt_path)
    last_end = commits[-1]['end_offset'] if commits else 0

    if corrupt_tail and commits_path.exists():
        fd, tmp_name = tempfile.mkstemp(prefix=commits_path.name + '.', dir=str(state_dir))
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            for c in commits:
                f.write(canonical_json(c) + '\n')
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_name, commits_path)

    integrity_error = None
    rolled_back_bytes = 0
    stale_checkpoint = False

    if not commits:
        # E2/E3: Distinguish lost journal (checkpoint claims prior commits) vs uncommitted first page
        if ckpt.get('last_commit_id') or (ckpt.get('valid_commits') or 0) > 0:
            integrity_error = 'missing_journal'
        elif part_path.exists():
            actual_size = part_path.stat().st_size
            if actual_size > 0:
                rolled_back_bytes = actual_size
                with open(part_path, 'r+b') as f:
                    f.truncate(0)
                    f.flush()
                    os.fsync(f.fileno())
    else:
        if not part_path.exists():
            integrity_error = 'missing_part_file'
        else:
            actual_size = part_path.stat().st_size
            if actual_size > last_end:
                rolled_back_bytes = actual_size - last_end
                with open(part_path, 'r+b') as f:
                    f.truncate(last_end)
                    f.flush()
                    os.fsync(f.fileno())
            elif actual_size < last_end:
                integrity_error = f'part_file_truncated_below_commit ({actual_size} < {last_end})'

            if integrity_error is None:
                raw_bytes = part_path.read_bytes()
                prev_end = 0
                first_c = commits[0]
                gen_cursor = {}
                for c in commits:
                    if c.get('shard_id') != shard_id or any(c.get(k) != first_c.get(k) for k in ('scan_id', 'account', 'connector', 'query', 'page_size')):
                        integrity_error = 'journal_provenance_mismatch'
                        break
                    gen = c.get('generation', 1)
                    expected_in = gen_cursor.get(gen, None)
                    if c.get('in_cursor') != expected_in:
                        integrity_error = 'cursor_chain_mismatch'
                        break
                    gen_cursor[gen] = c.get('out_cursor')
                    if c['start_offset'] != prev_end or c['end_offset'] < c['start_offset']:
                        integrity_error = 'offset_discontinuity'
                        break
                    slice_bytes = raw_bytes[c['start_offset']:c['end_offset']]
                    try:
                        slice_text = slice_bytes.decode('utf-8')
                    except UnicodeDecodeError:
                        integrity_error = 'invalid_utf8_in_committed_slice'
                        break
                    if sha256_text(slice_text) != c['data_hash']:
                        integrity_error = 'data_hash_mismatch'
                        break
                    line_count = sum(1 for ln in slice_text.splitlines() if ln.strip())
                    if line_count != c['count']:
                        integrity_error = 'record_count_mismatch'
                        break
                    prev_end = c['end_offset']

        stale_checkpoint = False
        if integrity_error is None and ckpt:
            ckpt_acct = ckpt.get('account')
            ckpt_gen = ckpt.get('generation')
            if (
                ckpt.get('shard_id') != shard_id
                or ckpt.get('scan_id') != commits[-1].get('scan_id')
                or (ckpt_acct is not None and ckpt_acct != commits[-1].get('account'))
                or (ckpt_gen is not None and ckpt_gen > commits[-1].get('generation', 1))
            ):
                integrity_error = 'checkpoint_journal_mismatch'
            else:
                ckpt_cid = ckpt.get('last_commit_id')
                if ckpt_cid:
                    match_idx = next((i for i, c in enumerate(commits) if c.get('commit_id') == ckpt_cid), None)
                    if match_idx is None:
                        integrity_error = 'checkpoint_journal_mismatch'
                    elif ckpt.get('valid_commits') is not None and ckpt.get('valid_commits') != match_idx + 1:
                        integrity_error = 'checkpoint_journal_mismatch'
                    elif ckpt.get('end_offset') is not None and ckpt.get('end_offset') != commits[match_idx]['end_offset']:
                        integrity_error = 'checkpoint_journal_mismatch'
                    elif match_idx < len(commits) - 1:
                        stale_checkpoint = True
                else:
                    if (ckpt.get('valid_commits') or 0) > len(commits) or (ckpt.get('end_offset') or 0) > last_end:
                        integrity_error = 'checkpoint_journal_mismatch'
                    else:
                        stale_checkpoint = True

    last_commit = commits[-1] if commits else None
    terminal = (
        integrity_error is None
        and last_commit is not None
        and last_commit.get('out_cursor') is None
        and not last_commit.get('loop_detected')
        and not last_commit.get('search_cap_hit')
    )
    completeness = 'complete' if terminal else ('partial' if (commits or integrity_error) else 'unknown')

    # Reconstruct checkpoint from verified journal if missing, corrupt, or valid strict-prefix stale
    if integrity_error is None and last_commit is not None and (not ckpt_path.exists() or ckpt_corrupt or stale_checkpoint):
        rebuilt = {
            'scan_id': last_commit['scan_id'],
            'shard_id': shard_id,
            'account': last_commit['account'],
            'connector': last_commit['connector'],
            'query': last_commit['query'],
            'page_size': last_commit['page_size'],
            'generation': last_commit.get('generation', 1),
            'next_cursor': None if terminal else last_commit.get('out_cursor'),
            'terminal': terminal,
            'completeness': completeness,
            'last_commit_id': last_commit['commit_id'],
            'valid_commits': len(commits),
            'end_offset': last_end,
            'reconstructed_from_journal': True,
        }
        fd, tmp_name = tempfile.mkstemp(prefix=ckpt_path.name + '.', dir=str(state_dir))
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            f.write(canonical_json(rebuilt) + '\n')
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_name, ckpt_path)
        ckpt = rebuilt

    return {
        'shard_id': shard_id,
        'valid_commits': len(commits),
        'corrupt_commit_tail_repaired': corrupt_tail,
        'rolled_back_uncommitted_bytes': rolled_back_bytes,
        'integrity_error': integrity_error,
        'last_commit_id': last_commit['commit_id'] if last_commit else None,
        'generation': last_commit['generation'] if last_commit else ckpt.get('generation', 1),
        'next_cursor': None if (terminal or integrity_error) else (last_commit['out_cursor'] if last_commit else None),
        'terminal': terminal,
        'completeness': completeness,
    }


def commit_page(
    state_dir,
    *,
    scan_id,
    shard_id,
    account,
    connector,
    query,
    page_size,
    generation,
    in_cursor,
    out_cursor,
    records,
    me=None,
    search_cap_hit=False,
):
    state_dir = Path(state_dir)
    state_dir.mkdir(parents=True, exist_ok=True)
    part_path = state_dir / f'part_{shard_id}.jsonl'
    commits_path = state_dir / f'page_commits_{shard_id}.jsonl'
    ckpt_path = state_dir / f'checkpoint_{shard_id}.json'

    # D2: Always recover/truncate any uncommitted tail before committing next page
    if commits_path.exists() or part_path.exists() or ckpt_path.exists():
        rec_state = recover_shard(state_dir, shard_id)
        if rec_state.get('integrity_error'):
            return {'status': 'integrity_error', 'error': rec_state['integrity_error'], 'terminal': False, 'completeness': 'partial'}

    commits, _ = _load_valid_commits(commits_path)
    ckpt, _ = _safe_load_json(ckpt_path)
    if not ckpt and commits:
        ckpt = commits[-1]
    if ckpt:
        for field, val in (('scan_id', scan_id), ('shard_id', shard_id), ('account', account), ('connector', connector), ('query', query), ('page_size', page_size)):
            if ckpt.get(field) is not None and ckpt.get(field) != val:
                raise ValueError(f'checkpoint mismatch on {field}: expected {ckpt.get(field)!r}, got {val!r}')

    commit_id = compute_commit_id(
        scan_id=scan_id, shard_id=shard_id, account=account,
        connector=connector, query=query, page_size=page_size,
        generation=generation, in_cursor=in_cursor,
    )

    norm_lines = []
    page_ids = []
    for raw in records:
        nr = normalize(raw, me=me or account)
        norm_lines.append(canonical_json(nr) + '\n')
        page_ids.append(nr['file_id'])
    data_blob = ''.join(norm_lines)
    data_hash = sha256_text(data_blob)
    page_ids_hash = sha256_text(','.join(sorted(set(page_ids))))

    # Check idempotency / same-generation conflict
    for existing in commits:
        if existing['commit_id'] == commit_id:
            if existing['data_hash'] == data_hash and existing['out_cursor'] == out_cursor:
                return {'status': 'idempotent_skip', 'commit_id': commit_id, 'count': existing['count']}
            return {'status': 'conflict_on_recommit', 'commit_id': commit_id, 'error': 'same generation and cursor returned different data'}

    # D2: Verify cursor chain continuity within generation
    gen_commits = [c for c in commits if c['generation'] == generation]
    expected_in_cursor = gen_commits[-1]['out_cursor'] if gen_commits else None
    if in_cursor != expected_in_cursor:
        return {
            'status': 'cursor_chain_mismatch',
            'error': f'expected in_cursor={mask_token(expected_in_cursor)!r}, got {mask_token(in_cursor)!r}',
            'terminal': False,
            'completeness': 'partial',
        }

    seen_tokens = set()
    for c in gen_commits:
        if c.get('in_cursor'):
            seen_tokens.add(c['in_cursor'])
        if c.get('out_cursor'):
            seen_tokens.add(c['out_cursor'])
    prev_page_ids_hash = gen_commits[-1].get('page_ids_hash') if gen_commits else None

    loop_detected = False
    if out_cursor is not None:
        if out_cursor in seen_tokens or (in_cursor is not None and out_cursor == in_cursor):
            loop_detected = True
        elif page_ids and prev_page_ids_hash == page_ids_hash:
            loop_detected = True

    start_offset = part_path.stat().st_size if part_path.exists() else 0
    with open(part_path, 'a', encoding='utf-8') as f:
        f.write(data_blob)
        f.flush()
        os.fsync(f.fileno())
    end_offset = part_path.stat().st_size

    commit_rec = {
        'commit_id': commit_id,
        'scan_id': scan_id,
        'shard_id': shard_id,
        'account': account,
        'connector': connector,
        'query': query,
        'page_size': page_size,
        'generation': generation,
        'in_cursor': in_cursor,
        'out_cursor': out_cursor,
        'start_offset': start_offset,
        'end_offset': end_offset,
        'count': len(norm_lines),
        'data_hash': data_hash,
        'page_ids_hash': page_ids_hash,
        'loop_detected': loop_detected,
        'search_cap_hit': search_cap_hit,
        'committed_at': _utc_now(),
    }
    with open(commits_path, 'a', encoding='utf-8') as f:
        f.write(canonical_json(commit_rec) + '\n')
        f.flush()
        os.fsync(f.fileno())

    terminal = (out_cursor is None) and (not loop_detected) and (not search_cap_hit)
    completeness = 'complete' if terminal else 'partial'
    all_seen_tokens = sorted(seen_tokens | ({in_cursor} if in_cursor else set()) | ({out_cursor} if out_cursor else set()))
    new_ckpt = {
        'scan_id': scan_id,
        'shard_id': shard_id,
        'account': account,
        'connector': connector,
        'query': query,
        'page_size': page_size,
        'generation': generation,
        'last_commit_id': commit_id,
        'next_cursor': None if loop_detected else out_cursor,
        'seen_page_tokens': all_seen_tokens,
        'pages_committed': len(gen_commits) + 1,
        'total_records_committed': sum(c['count'] for c in gen_commits) + len(norm_lines),
        'loop_detected': loop_detected,
        'search_cap_hit': search_cap_hit,
        'terminal': terminal,
        'completeness': completeness,
        'updated_at': _utc_now(),
    }
    _atomic_write_json(ckpt_path, new_ckpt)

    return {
        'status': 'loop_detected' if loop_detected else ('search_cap_hit' if search_cap_hit else 'committed'),
        'commit_id': commit_id,
        'count': len(norm_lines),
        'terminal': terminal,
        'completeness': completeness,
        'next_cursor_masked': mask_token(out_cursor),
    }


def record_trace(
    state_dir,
    worker_id,
    *,
    tool,
    phase,
    args=None,
    count=None,
    next_cursor=None,
    error=None,
    duration_ms=None,
    call_id=None,
    status=None,
    http_status=None,
    execution_mode=None,
    start_utc=None,
    end_utc=None,
    monotonic_ms=None,
):
    state_dir = Path(state_dir)
    state_dir.mkdir(parents=True, exist_ok=True)
    trace_path = state_dir / f'trace_{worker_id}.jsonl'
    entry = {
        'timestamp': _utc_now(),
        'start_utc': start_utc,
        'end_utc': end_utc,
        'monotonic_ms': monotonic_ms if monotonic_ms is not None else duration_ms,
        'call_id': call_id,
        'worker_id': worker_id,
        'tool': tool,
        'phase': phase,
        'status': status or ('error' if error else ('ok' if phase == 'completed' else phase)),
        'http_status': http_status,
        'execution_mode': execution_mode,
        'args': redact_secrets(args or {}),
        'count': count,
        'has_next_cursor': bool(next_cursor),
        'next_cursor_masked': mask_token(next_cursor),
        'next_cursor_digest': token_digest(next_cursor),
        'error': redact_secrets(error),
        'duration_ms': duration_ms,
    }
    with open(trace_path, 'a', encoding='utf-8') as f:
        f.write(canonical_json(entry) + '\n')
        f.flush()
    return entry
