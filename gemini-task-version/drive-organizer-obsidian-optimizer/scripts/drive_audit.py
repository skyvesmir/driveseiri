#!/usr/bin/env python3
"""Unified CLI for Drive Organizer v4.1: commit-page, recover, resume-status, trace, merge, stats, candidates, root-files, completeness, freshness, analyze-all."""
import argparse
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

from inventory_common import read_inventory, real, record_digest
from inventory_stats import summarize, evaluate_scan_coverage
from find_candidates import analyze as analyze_candidates
from checkpoint_manager import commit_page, recover_shard, record_trace, mask_token, canonical_json, _load_valid_commits


def _parse_iso(ts):
    if not ts or not isinstance(ts, str):
        return None
    s = ts.strip()
    if s.endswith('Z'):
        s = s[:-1] + '+00:00'
    try:
        dt = datetime.fromisoformat(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except ValueError:
        return None


def _bounded_summary(obj, max_bytes):
    """P1 fix: Enforce verifiable UTF-8 byte cap without ever slicing raw JSON into invalid syntax."""
    text = json.dumps(obj, ensure_ascii=False, indent=2)
    if len(text.encode('utf-8')) <= max_bytes:
        return text
    trimmed = dict(obj)
    trimmed['summary_truncated'] = True
    for limit in (10, 5, 3, 1, 0):
        for k, v in list(trimmed.items()):
            if isinstance(v, list) and len(v) > limit:
                trimmed[k] = v[:limit]
            elif isinstance(v, dict):
                for sk, sv in list(v.items()):
                    if isinstance(sv, list) and len(sv) > limit:
                        v[sk] = sv[:limit]
        text = json.dumps(trimmed, ensure_ascii=False, indent=2)
        if len(text.encode('utf-8')) <= max_bytes:
            return text
    for minimal in (
        {'summary_truncated': True, 'coverage': obj.get('coverage'), 'integrity': obj.get('integrity'), 'file_count': obj.get('file_count')},
        {'summary_truncated': True, 'coverage': obj.get('coverage'), 'integrity': obj.get('integrity')},
        {'summary_truncated': True},
    ):
        compact = json.dumps(minimal, ensure_ascii=False, separators=(',', ':'))
        if len(compact.encode('utf-8')) <= max_bytes:
            return compact
    raise ValueError(f'max_summary_bytes={max_bytes} is too small to emit valid JSON')


def extract_root_files(rows, root_id=None):
    direct_root = []
    unparented_or_missing = []
    for r in rows:
        if not real(r):
            continue
        ps = r.get('parent_ids') or []
        if not ps:
            unparented_or_missing.append(r)
        elif root_id and root_id in ps:
            direct_root.append(r)
    return {
        'root_id': root_id,
        'direct_root_count': len(direct_root),
        'direct_root_files': [{'file_id': r['file_id'], 'name': r['name'], 'mime': r['mime'], 'size_bytes': r['size_bytes'], 'owner_status': r['owner_status'], 'owner_account': r.get('owner_account')} for r in direct_root],
        'unparented_or_missing_parent_count': len(unparented_or_missing),
        'unparented_or_missing_parent_files': [{'file_id': r['file_id'], 'name': r['name'], 'mime': r['mime'], 'size_bytes': r['size_bytes'], 'note': 'missing parent_ids is not proof of orphan'} for r in unparented_or_missing],
    }


_QUERY_PARENT_EQ_RE = re.compile(r"parentId\s*=\s*'([^']+)'")
_QUERY_IN_PARENTS_RE = re.compile(r"'([^']+)'\s+in\s+parents")
_QUERY_OR_RE = re.compile(r"\bor\b", re.IGNORECASE)
_QUERY_NEG_PARENT_RE = re.compile(r"(?:\bnot\b\s+(?:'[^']+'\s+in\s+parents|parentId\s*=)|parentId\s*!=)", re.IGNORECASE)
_WRITE_TOOL_RE = re.compile(r"(create|update|delete|trash|move|copy|share|add_comment|write|modify)", re.IGNORECASE)


def _extract_query_parent_ids(query):
    if not isinstance(query, str):
        return []
    ids = _QUERY_PARENT_EQ_RE.findall(query) + _QUERY_IN_PARENTS_RE.findall(query)
    return list(dict.fromkeys(ids))


def _verify_commit_query_scope(commit, allowed_parents, require_explicit):
    q = commit.get('query')
    extracted = _extract_query_parent_ids(q)
    errs = []
    if isinstance(q, str) and _QUERY_NEG_PARENT_RE.search(q):
        errs.append(f"commit {commit.get('commit_id', '?')[:12]} query uses negated parent filter")
    for pid in extracted:
        if pid not in allowed_parents:
            errs.append(f"commit {commit.get('commit_id', '?')[:12]} query targets out-of-scope parent {pid!r}")
    if (require_explicit or commit.get('connector') == 'drive:search_files') and not extracted:
        errs.append(f"commit {commit.get('commit_id', '?')[:12]} query missing explicit allowed parentId")
    if extracted and isinstance(q, str) and _QUERY_OR_RE.search(q):
        errs.append(f"commit {commit.get('commit_id', '?')[:12]} query contains 'or' widening clause")
    return errs


def _atomic_write_text(path, text):
    path = Path(path)
    fd, tmp_name = tempfile.mkstemp(prefix=path.name + '.', dir=str(path.parent))
    with os.fdopen(fd, 'w', encoding='utf-8') as f:
        f.write(text)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp_name, path)


def merge_workers(part_paths, *, out_dir, me=None, scan_path=None, trace_paths=(), allow_legacy_import=False, parent_phase_elapsed_sec=None):
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    scan = json.loads(Path(scan_path).read_text(encoding='utf-8')) if scan_path else None
    expected_scan_id = scan.get('scan_id') if scan else None
    expected_account = scan.get('account') if scan else None
    expected_shards = list(scan.get('expected_shards') or []) if scan else []
    scope_obj = (scan.get('scope') or {}) if isinstance(scan, dict) else {}
    scope_root_id = scope_obj.get('root_id') if isinstance(scope_obj, dict) else None
    # I1: allowed_parents derived strictly from scan.scope (NEVER expanded by visited_ids)
    allowed_parents = set()
    if scope_root_id:
        allowed_parents.add(scope_root_id)
    if isinstance(scope_obj, dict):
        allowed_parents.update(scope_obj.get('allowed_parent_ids') or [])
    excluded_ids = {e.get('folder_id') for e in (scan.get('exclusions') or []) if isinstance(e, dict) and e.get('folder_id')} if isinstance(scan, dict) else set()
    allowed_parents -= excluded_ids
    raw_shard_parents = (scope_obj.get('shard_parents') or {}) if isinstance(scope_obj, dict) else {}
    shard_parents_map = {}
    scope_verification_errors = []
    if isinstance(raw_shard_parents, dict):
        for sh_k, sh_v in raw_shard_parents.items():
            vals = [sh_v] if isinstance(sh_v, str) else (list(sh_v) if isinstance(sh_v, list) else [])
            s_set = set(vals) - excluded_ids
            if not s_set or not s_set.issubset(allowed_parents):
                scope_verification_errors.append(f"shard {sh_k!r} assigned parents {sorted(s_set)} outside allowed scope")
            shard_parents_map[sh_k] = s_set
    if expected_scan_id and not allowed_parents:
        scope_verification_errors.append("missing scope.root_id / allowed_parent_ids for scoped scan")
    require_explicit_query_scope = bool(scope_obj.get('require_explicit_query_scope')) if isinstance(scope_obj, dict) else False
    shard_allowed_map = {}
    shard_queried_parents = {}
    all_terminal_queried_parents = set()

    combined_lines = []
    provenance = 'verified_worker_parts' if expected_scan_id else 'legacy_unverified'
    seen_shards = set()
    verified_terminal_shards = []
    incomplete_shards = []

    for p in part_paths:
        pp = Path(p)
        if not pp.exists():
            raise FileNotFoundError(f'missing worker part file: {p}')
        shard = pp.stem[len('part_'):] if pp.name.startswith('part_') else pp.stem
        if shard in seen_shards:
            raise ValueError(f'duplicate shard_id {shard!r} in merge inputs')
        seen_shards.add(shard)

        if expected_scan_id:
            if not pp.name.startswith('part_'):
                if not allow_legacy_import:
                    raise ValueError(f'worker part without shard journal rejected: {pp}')
                provenance = 'legacy_unverified'
                incomplete_shards.append(shard)
            else:
                commits_p = pp.parent / f'page_commits_{shard}.jsonl'
                if not commits_p.exists():
                    if not allow_legacy_import:
                        raise ValueError(f'missing page_commits journal for shard {shard!r} in scan {expected_scan_id!r}')
                    provenance = 'legacy_unverified'
                    incomplete_shards.append(shard)
                else:
                    # E2/E3: verify journal provenance, chain, offsets, and data_hash before merging
                    rec = recover_shard(pp.parent, shard)
                    if rec.get('integrity_error'):
                        raise ValueError(f'shard {shard!r} integrity error: {rec["integrity_error"]}')
                    if rec.get('valid_commits', 0) == 0:
                        if not allow_legacy_import:
                            raise ValueError(f'shard {shard!r} has 0 valid commits')
                        provenance = 'legacy_unverified'
                        incomplete_shards.append(shard)
                    else:
                        commits, _ = _load_valid_commits(commits_p)
                        for c in commits:
                            if c.get('shard_id') != shard:
                                raise ValueError(f'journal shard mismatch: {c.get("shard_id")!r} != {shard!r}')
                            if c.get('scan_id') != expected_scan_id:
                                raise ValueError(f'cross-scan journal rejected: {commits_p} has scan_id={c.get("scan_id")!r}, expected {expected_scan_id!r}')
                            if expected_account and c.get('account') != expected_account:
                                raise ValueError(f'cross-account journal rejected: {commits_p} has account={c.get("account")!r}, expected {expected_account!r}')
                        shard_allowed = shard_parents_map.get(shard, allowed_parents)
                        shard_allowed_map[shard] = shard_allowed
                        if shard_parents_map and shard not in shard_parents_map:
                            scope_verification_errors.append(f"shard {shard!r} missing from scope.shard_parents")
                        q_parents = set()
                        for c in commits:
                            q_parents.update(_extract_query_parent_ids(c.get('query')))
                            if shard_allowed:
                                scope_verification_errors.extend(_verify_commit_query_scope(c, shard_allowed, require_explicit_query_scope))
                        shard_queried_parents[shard] = q_parents
                        if rec.get('terminal'):
                            if not shard_allowed and expected_scan_id:
                                scope_verification_errors.append(f"terminal shard {shard!r} lacks scope proof")
                            all_terminal_queried_parents.update(q_parents)
                            verified_terminal_shards.append(shard)
                        else:
                            incomplete_shards.append(shard)
        else:
            incomplete_shards.append(shard)

        pp_lines = [line for line in pp.read_text(encoding='utf-8-sig').splitlines() if line.strip()]
        eff_shard_allow = shard_parents_map.get(shard) or shard_queried_parents.get(shard)
        if expected_scan_id and eff_shard_allow:
            for ln in pp_lines:
                try:
                    raw_obj = json.loads(ln)
                    fid_val = raw_obj.get('file_id') or raw_obj.get('id')
                    p_list = raw_obj.get('parent_ids') or raw_obj.get('parents') or ([raw_obj['parentId']] if raw_obj.get('parentId') else [])
                    if not p_list or not any(pv in eff_shard_allow for pv in p_list):
                        scope_verification_errors.append(f"shard {shard!r} record {fid_val!r} parents {p_list!r} outside shard query/scope {sorted(eff_shard_allow)}")
                except ValueError:
                    pass
        combined_lines.extend(pp_lines)

    missing_shards = sorted(set(expected_shards) - seen_shards) if expected_shards else []
    unexpected_shards = sorted(seen_shards - set(expected_shards)) if expected_shards else []
    if expected_scan_id and expected_shards and provenance == 'verified_worker_parts' and not missing_shards and not incomplete_shards and not unexpected_shards:
        worker_completeness = 'complete'
    elif expected_scan_id or missing_shards or incomplete_shards:
        worker_completeness = 'partial'
    else:
        worker_completeness = 'unknown'

    raw_combined_path = out_dir / '_combined_raw.jsonl'
    raw_combined_path.write_text('\n'.join(combined_lines) + ('\n' if combined_lines else ''), encoding='utf-8')
    rows, diag = read_inventory(raw_combined_path, me=me)
    raw_combined_path.unlink(missing_ok=True)

    if expected_scan_id and allowed_parents and (require_explicit_query_scope or (isinstance(scope_obj, dict) and scope_obj.get('allowed_parent_ids'))):
        if all_terminal_queried_parents and not allowed_parents.issubset(all_terminal_queried_parents):
            missing_ap = sorted(allowed_parents - all_terminal_queried_parents)
            scope_verification_errors.append(f"allowed parent(s) {missing_ap} not covered by any verified terminal shard query")
    if expected_scan_id and allowed_parents:
        for r in rows:
            pids = r.get('parent_ids') or []
            if not pids or not any(pid in allowed_parents for pid in pids):
                scope_verification_errors.append(f"record {r['file_id']} parent_ids {pids} missing or outside allowed scope")
    scope_verified = (len(scope_verification_errors) == 0) if (expected_scan_id and allowed_parents) else False
    merge_integrity = 'ok' if diag['integrity'] == 'unmanifested_unverified' else diag['integrity']
    canonical_path = out_dir / 'canonical_inventory.jsonl'
    canonical_text = ''.join(canonical_json(r) + '\n' for r in sorted(rows, key=lambda x: x['file_id']))
    _atomic_write_text(canonical_path, canonical_text)
    canonical_sha = hashlib.sha256(canonical_text.encode('utf-8')).hexdigest()

    inv_digest = record_digest(rows)
    merge_run_id = hashlib.sha256(f'{expected_scan_id or "unscoped"}:{canonical_sha}:{",".join(sorted(seen_shards))}'.encode('utf-8')).hexdigest()[:16]

    conflicts_path = out_dir / 'conflicts.json'
    conflicts_text = json.dumps({
        'merge_run_id': merge_run_id,
        'canonical_inventory_sha256': canonical_sha,
        'conflicting_ids': diag['conflicting_ids'],
        'conflict_reasons': diag['conflict_reasons'],
        'unresolved_conflicts': diag['unresolved_conflicts'],
        'invalid_rows': diag['invalid_rows'],
    }, ensure_ascii=False, indent=2)
    _atomic_write_text(conflicts_path, conflicts_text)
    conflicts_sha = hashlib.sha256(conflicts_text.encode('utf-8')).hexdigest()

    manifest_path = out_dir / 'inventory_manifest.json'
    manifest_text = json.dumps({
        'schema_version': 'v4.1',
        'merge_run_id': merge_run_id,
        'scan_id': expected_scan_id,
        'account': expected_account,
        'scope': scan.get('scope') if isinstance(scan, dict) else None,
        'scope_verified': scope_verified,
        'scope_verification_errors': scope_verification_errors,
        'provenance': provenance,
        'canonical_inventory_path': canonical_path.name,
        'canonical_inventory_sha256': canonical_sha,
        'conflicts_path': conflicts_path.name,
        'conflicts_sha256': conflicts_sha,
        'inventory_digest': inv_digest,
        'expected_shards': expected_shards,
        'verified_terminal_shards': sorted(verified_terminal_shards),
        'incomplete_shards': sorted(incomplete_shards),
        'missing_shards': missing_shards,
        'unexpected_shards': unexpected_shards,
        'worker_completeness': worker_completeness,
        'conflicting_ids': diag['conflicting_ids'],
        'invalid_rows_count': len(diag['invalid_rows']),
        'integrity': merge_integrity,
        'input_integrity_ok': diag['input_integrity_ok'],
    }, ensure_ascii=False, indent=2)
    _atomic_write_text(manifest_path, manifest_text)

    recorded_calls = 0
    completed_calls = 0
    failed_calls = 0
    write_calls_detected = 0
    rate_limit_hits = 0
    timestamps = []
    monotonic_samples = []
    execution_modes = set()
    worker_intervals = []
    missing_timing_calls = 0
    for tp in trace_paths:
        tpp = Path(tp)
        if not tpp.exists():
            continue
        for line in tpp.read_text(encoding='utf-8').splitlines():
            if not line.strip():
                continue
            ev = json.loads(line)
            if ev.get('phase') in ('completed', 'failed'):
                recorded_calls += 1
                if ev.get('phase') == 'completed' and ev.get('status') != 'error':
                    completed_calls += 1
                else:
                    failed_calls += 1
            if ev.get('tool') and _WRITE_TOOL_RE.search(str(ev.get('tool'))):
                write_calls_detected += 1
            if ev.get('execution_mode'):
                execution_modes.add(str(ev.get('execution_mode')))
            if ev.get('error') and '429' in str(ev.get('error')) or ev.get('http_status') == 429:
                rate_limit_hits += 1
            ev_ts_keys = ('start_utc', 'end_utc') if (ev.get('start_utc') or ev.get('end_utc')) else ('timestamp',)
            for ts_key in ev_ts_keys:
                if ev.get(ts_key):
                    dt = _parse_iso(ev[ts_key])
                    if dt:
                        timestamps.append(dt)
            if ev.get('start_utc') and ev.get('end_utc') and ev.get('worker_id'):
                s_dt = _parse_iso(ev['start_utc'])
                e_dt = _parse_iso(ev['end_utc'])
                if s_dt and e_dt and e_dt > s_dt:
                    worker_intervals.append((str(ev['worker_id']), s_dt, e_dt))
            m_ms = ev.get('monotonic_ms') if ev.get('monotonic_ms') is not None else ev.get('duration_ms')
            has_m = isinstance(m_ms, (int, float)) and m_ms >= 0
            if has_m:
                monotonic_samples.append(float(m_ms))
            if ev.get('phase') in ('completed', 'failed') and not (ev.get('start_utc') and ev.get('end_utc') and has_m):
                missing_timing_calls += 1

    overlapping_pairs = 0
    for i in range(len(worker_intervals)):
        w1, s1, e1 = worker_intervals[i]
        for j in range(i + 1, len(worker_intervals)):
            w2, s2, e2 = worker_intervals[j]
            if w1 != w2 and s1 < e2 and s2 < e1:
                overlapping_pairs += 1
    concurrency_verified = overlapping_pairs > 0

    trace_span_sec = round((max(timestamps) - min(timestamps)).total_seconds(), 3) if len(timestamps) >= 2 else None
    sum_monotonic_ms = round(sum(monotonic_samples), 3) if monotonic_samples else None
    # I2: phase wall-clock elapsed time (trace_span_sec) is strictly separated from cumulative API call duration (sum_monotonic_ms)
    wall_clock_sec = trace_span_sec
    raw_records = diag['input_records']
    valid_unique = diag['unique_valid_records']
    distinct_ids = valid_unique + len(diag['conflicting_ids'])
    valid_or_conflicted_raw = raw_records - len(diag['invalid_rows'])
    dup_rate = round((valid_or_conflicted_raw - distinct_ids) / valid_or_conflicted_raw, 4) if valid_or_conflicted_raw > 0 else 0.0

    telemetry = {
        'raw_records': raw_records,
        'invalid_rows_count': len(diag['invalid_rows']),
        'unique_valid_ids': valid_unique,
        'unresolved_conflict_ids_count': len(diag['conflicting_ids']),
        'distinct_observed_ids': distinct_ids,
        'type_normalized_merges': diag['type_normalized_merges'],
        'enriched_merges': diag['enriched_merges'],
        'duplicate_fetch_rate': dup_rate,
        'recorded_tool_calls': recorded_calls,
        'completed_calls': completed_calls,
        'failed_calls': failed_calls,
        'write_calls_detected': write_calls_detected,
        'execution_modes': sorted(execution_modes),
        'labeled_execution_modes': sorted(execution_modes),
        'overlapping_worker_intervals_count': overlapping_pairs,
        'concurrency_verified': concurrency_verified,
        'rate_limit_hits': rate_limit_hits,
        'cumulative_api_ms': sum_monotonic_ms,
        'sum_monotonic_ms': sum_monotonic_ms,
        'trace_span_sec': trace_span_sec,
        'phase_wall_clock_sec': wall_clock_sec,
        'wall_clock_sec': wall_clock_sec,
        'parent_phase_elapsed_sec': round(float(parent_phase_elapsed_sec), 3) if parent_phase_elapsed_sec is not None else None,
        'missing_timing_calls_count': missing_timing_calls,
        'inventory_digest': inv_digest,
    }
    return {
        'canonical_inventory_path': str(canonical_path),
        'conflicts_path': str(conflicts_path),
        'manifest_path': str(manifest_path),
        'provenance': provenance,
        'telemetry': telemetry,
        'integrity': merge_integrity,
        'input_integrity_ok': diag['input_integrity_ok'],
    }


def check_freshness(scan, *, account, root_id, exclusions, schema_version='v4', connector=None, ttl_hours=24, now_iso=None):
    now = _parse_iso(now_iso) or datetime.now(timezone.utc)
    if not isinstance(scan, dict):
        return {'status': 'needs_rescan', 'rough_capacity_only': False, 'incremental_eligible': False, 'reason': 'missing or invalid scan record'}
    if scan.get('account') != account:
        if scan.get('account') or account:
            return {'status': 'needs_rescan', 'rough_capacity_only': False, 'incremental_eligible': False, 'reason': 'account mismatch'}
    if (scan.get('scope') or {}).get('root_id') != root_id:
        return {'status': 'needs_rescan', 'rough_capacity_only': False, 'incremental_eligible': False, 'reason': 'root_id mismatch'}
    if (scan.get('exclusions') or []) != (exclusions or []):
        return {'status': 'needs_rescan', 'rough_capacity_only': False, 'incremental_eligible': False, 'reason': 'exclusions changed'}
    if connector and scan.get('connector') != connector:
        return {'status': 'needs_rescan', 'rough_capacity_only': False, 'incremental_eligible': False, 'reason': 'connector mismatch or unknown'}
    if scan.get('schema_version') and scan.get('schema_version') != schema_version:
        return {'status': 'needs_rescan', 'rough_capacity_only': False, 'incremental_eligible': False, 'reason': 'schema_version mismatch'}

    wm = scan.get('completed_watermark') or scan.get('started_at')
    wm_dt = _parse_iso(wm)
    if wm_dt is None:
        return {'status': 'needs_rescan', 'rough_capacity_only': False, 'incremental_eligible': False, 'reason': 'missing or invalid watermark'}
    age_hours = round((now - wm_dt).total_seconds() / 3600.0, 2)
    # D3: Reject negative/future watermarks
    if age_hours < 0:
        return {
            'status': 'needs_rescan',
            'rough_capacity_only': False,
            'incremental_eligible': False,
            'age_hours': age_hours,
            'reason': 'future watermark detected; clock skew or invalid record',
        }
    within_ttl = age_hours <= ttl_hours

    if scan.get('completeness') != 'complete':
        return {
            'status': 'needs_rescan',
            'rough_capacity_only': False,
            'incremental_eligible': False,
            'age_hours': age_hours,
            'reason': 'prior scan was not complete; cannot advance watermark or reuse safely',
        }

    supports_dual_time = bool(scan.get('supports_created_and_modified_query'))
    supports_changes = bool(scan.get('supports_changes_feed'))
    if supports_changes or supports_dual_time:
        return {
            'status': 'incremental_eligible',
            'rough_capacity_only': within_ttl,
            'incremental_eligible': True,
            'age_hours': age_hours,
            'requires_live_preflight_before_mutation': True,
            'note': 'Date-only search cannot prove no deletion/move/other-owner change; periodic full scan and preflight required.',
        }
    return {
        'status': 'rough_capacity_only' if within_ttl else 'needs_rescan',
        'rough_capacity_only': within_ttl,
        'incremental_eligible': False,
        'age_hours': age_hours,
        'note': 'TTL allows rough capacity estimates only, never mutation or completeness claims.',
    }


def main():
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest='cmd', required=True)

    cp = sub.add_parser('commit-page')
    cp.add_argument('--state-dir', required=True)
    cp.add_argument('--scan-id', required=True)
    cp.add_argument('--shard-id', required=True)
    cp.add_argument('--account', required=True)
    cp.add_argument('--connector', required=True)
    cp.add_argument('--query', required=True)
    cp.add_argument('--page-size', type=int, required=True)
    cp.add_argument('--generation', type=int, default=1)
    cp.add_argument('--in-cursor')
    cp.add_argument('--out-cursor')
    cp.add_argument('--records-json', required=True)
    cp.add_argument('--me')
    cp.add_argument('--search-cap-hit', action='store_true')

    rc = sub.add_parser('recover')
    rc.add_argument('--state-dir', required=True)
    rc.add_argument('--shard-id', required=True)

    rs = sub.add_parser('resume-status')
    rs.add_argument('--state-dir', required=True)

    tr = sub.add_parser('trace')
    tr.add_argument('--state-dir', required=True)
    tr.add_argument('--worker-id', required=True)
    tr.add_argument('--tool', required=True)
    tr.add_argument('--phase', choices=['started', 'completed', 'failed'], required=True)
    tr.add_argument('--args-json', default='{}')
    tr.add_argument('--count', type=int)
    tr.add_argument('--next-cursor')
    tr.add_argument('--error')
    tr.add_argument('--duration-ms', type=float)

    mg = sub.add_parser('merge')
    mg.add_argument('--out-dir', required=True)
    mg.add_argument('--parts', nargs='+', required=True)
    mg.add_argument('--traces', nargs='*', default=[])
    mg.add_argument('--scan')
    mg.add_argument('--me')
    mg.add_argument('--allow-legacy-import', action='store_true')

    rf = sub.add_parser('root-files')
    rf.add_argument('inventory')
    rf.add_argument('--root-id')
    rf.add_argument('--me')

    cm = sub.add_parser('completeness')
    cm.add_argument('inventory')
    cm.add_argument('--scan', required=True)
    cm.add_argument('--me')

    fr = sub.add_parser('freshness')
    fr.add_argument('--scan', required=True)
    fr.add_argument('--account')
    fr.add_argument('--root-id')
    fr.add_argument('--exclusions-json')
    fr.add_argument('--connector')
    fr.add_argument('--ttl-hours', type=float, default=24.0)
    fr.add_argument('--now')

    aa = sub.add_parser('analyze-all')
    aa.add_argument('inventory')
    aa.add_argument('--out-dir', required=True)
    aa.add_argument('--me')
    aa.add_argument('--root-id')
    aa.add_argument('--scan')
    aa.add_argument('--conflicts')
    aa.add_argument('--manifest')
    aa.add_argument('--unit', choices=['MB', 'MiB'], default='MB')
    aa.add_argument('--summary-only', action='store_true')
    aa.add_argument('--max-summary-bytes', type=int, default=16384)

    a = p.parse_args()

    try:
        if a.cmd == 'commit-page':
            recs = json.loads(Path(a.records_json).read_text(encoding='utf-8'))
            res = commit_page(
                a.state_dir, scan_id=a.scan_id, shard_id=a.shard_id, account=a.account,
                connector=a.connector, query=a.query, page_size=a.page_size, generation=a.generation,
                in_cursor=a.in_cursor, out_cursor=a.out_cursor, records=recs, me=a.me, search_cap_hit=a.search_cap_hit,
            )
            print(json.dumps(res, ensure_ascii=False, indent=2))
            return 0 if res['status'] in ('committed', 'idempotent_skip') else 2

        if a.cmd == 'recover':
            res = recover_shard(a.state_dir, a.shard_id)
            res['next_cursor_masked'] = mask_token(res.pop('next_cursor', None))
            print(json.dumps(res, ensure_ascii=False, indent=2))
            return 0 if not res.get('integrity_error') else 2

        if a.cmd == 'resume-status':
            sd = Path(a.state_dir)
            shard_ids = sorted(
                {ck.stem[len('checkpoint_'):] for ck in sd.glob('checkpoint_*.json')}
                | {pc.stem[len('page_commits_'):] for pc in sd.glob('page_commits_*.jsonl')}
            )
            shards = []
            has_err = False
            for shard_id in shard_ids:
                rec = recover_shard(sd, shard_id)
                if rec.get('integrity_error'):
                    has_err = True
                rec['next_cursor_masked'] = mask_token(rec.pop('next_cursor', None))
                shards.append(rec)
            print(json.dumps({'state_dir': str(sd), 'shards': shards}, ensure_ascii=False, indent=2))
            return 2 if has_err else 0

        if a.cmd == 'trace':
            entry = record_trace(
                a.state_dir, a.worker_id, tool=a.tool, phase=a.phase,
                args=json.loads(a.args_json), count=a.count, next_cursor=a.next_cursor,
                error=a.error, duration_ms=a.duration_ms,
            )
            print(json.dumps(entry, ensure_ascii=False, indent=2))
            return 0

        if a.cmd == 'merge':
            res = merge_workers(a.parts, out_dir=a.out_dir, me=a.me, scan_path=a.scan, trace_paths=a.traces, allow_legacy_import=a.allow_legacy_import)
            print(json.dumps(res, ensure_ascii=False, indent=2))
            return 0 if res['input_integrity_ok'] else 2

        if a.cmd == 'root-files':
            rows, diag = read_inventory(a.inventory, a.me)
            res = extract_root_files(rows, a.root_id)
            res['integrity'] = diag['integrity']
            print(json.dumps(res, ensure_ascii=False, indent=2))
            return 0 if diag['input_integrity_ok'] else 2

        if a.cmd == 'completeness':
            rows, diag = read_inventory(a.inventory, a.me)
            scan = json.loads(Path(a.scan).read_text(encoding='utf-8'))
            res = evaluate_scan_coverage(rows, diag, scan)
            print(json.dumps(res, ensure_ascii=False, indent=2))
            return 0 if res['coverage'] == 'reported_complete_scope' and diag['input_integrity_ok'] else 2

        if a.cmd == 'freshness':
            scan = json.loads(Path(a.scan).read_text(encoding='utf-8'))
            cur_excl = json.loads(Path(a.exclusions_json).read_text(encoding='utf-8')) if a.exclusions_json else []
            res = check_freshness(scan, account=a.account, root_id=a.root_id, exclusions=cur_excl, connector=a.connector, ttl_hours=a.ttl_hours, now_iso=a.now)
            print(json.dumps(res, ensure_ascii=False, indent=2))
            return 0

        if a.cmd == 'analyze-all':
            out_dir = Path(a.out_dir)
            out_dir.mkdir(parents=True, exist_ok=True)
            rows, diag = read_inventory(a.inventory, a.me, conflicts_path=a.conflicts, manifest_path=a.manifest)
            scan = json.loads(Path(a.scan).read_text(encoding='utf-8')) if a.scan else None
            stats_out = summarize(rows, diag, unit=a.unit, scan=scan)
            cand_out = analyze_candidates(rows, diag)
            root_out = extract_root_files(rows, a.root_id or ((scan or {}).get('scope') or {}).get('root_id'))

            stats_path = out_dir / 'stats.json'
            cand_path = out_dir / 'candidates.json'
            root_path = out_dir / 'root_files.json'
            conflicts_path = out_dir / 'conflicts.json'
            stats_path.write_text(json.dumps(stats_out, ensure_ascii=False, indent=2), encoding='utf-8')
            cand_path.write_text(json.dumps(cand_out, ensure_ascii=False, indent=2), encoding='utf-8')
            root_path.write_text(json.dumps(root_out, ensure_ascii=False, indent=2), encoding='utf-8')
            conflicts_path.write_text(json.dumps({
                'conflicting_ids': diag['conflicting_ids'],
                'conflict_reasons': diag['conflict_reasons'],
                'unresolved_conflicts': diag['unresolved_conflicts'],
                'invalid_rows': diag['invalid_rows'],
            }, ensure_ascii=False, indent=2), encoding='utf-8')

            summary = {
                'coverage': stats_out['scope_coverage'],
                'integrity': stats_out['integrity'],
                'file_count': stats_out['file_count'],
                'known_size_count': stats_out['known_size_count'],
                'unknown_size_count': stats_out['unknown_size_count'],
                'logical_bytes': stats_out['logical_bytes'],
                'owners_by_account': stats_out['owners_by_account'],
                'excluded_folders_summary': stats_out['excluded_folders_summary'],
                'direct_root_count': root_out['direct_root_count'],
                'sha256_duplicate_groups': len(cand_out['groups']['SHA256']),
                'unresolved_conflict_ids': diag['conflicting_ids'][:20],
                'output_files': {
                    'stats': str(stats_path),
                    'candidates': str(cand_path),
                    'root_files': str(root_path),
                    'conflicts': str(conflicts_path),
                },
            }
            if a.summary_only:
                print(_bounded_summary(summary, a.max_summary_bytes))
            else:
                print(json.dumps(summary, ensure_ascii=False, indent=2))
            return 0 if diag['input_integrity_ok'] else 2
    except (ValueError, OSError, KeyError) as e:
        print(json.dumps({'error': str(e)}, ensure_ascii=False), file=sys.stderr)
        return 2


if __name__ == '__main__':
    sys.exit(main())
