"""Read-only normalization and C1-safe 3-way merge shared by analysis scripts. No network or credentials."""
import csv
import hashlib
import json
import re
import sys
from pathlib import Path

_SCRIPT_DIR = str(Path(__file__).resolve().parent)
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)

NATIVE = 'application/vnd.google-apps.'
FOLDER = NATIVE + 'folder'
SHORTCUT = NATIVE + 'shortcut'
SHORT_MIME = {
    'folder': FOLDER, 'shortcut': SHORTCUT, 'gdoc': NATIVE + 'document',
    'gsheet': NATIVE + 'spreadsheet', 'gslides': NATIVE + 'presentation',
    'gform': NATIVE + 'form', 'gdraw': NATIVE + 'drawing',
    'md': 'text/markdown', 'pdf': 'application/pdf', 'jpg': 'image/jpeg',
    'jpeg': 'image/jpeg', 'png': 'image/png', 'mp3': 'audio/mpeg',
    'wav': 'audio/wav', 'zip': 'application/zip', 'json': 'application/json',
    'txt': 'text/plain',
}

SECURITY_FIELDS = (
    'name', 'mime', 'size_bytes', 'parent_ids', 'owner_account',
    'owner_status', 'trashed', 'modified_at', 'version', 'sha256', 'md5',
)
DISPLAY_EXTRA_KEYS = ('view_url', 'viewUrl', 'webViewLink', 'file_extension', 'fileExtension', 'shared_with_me', 'sharedWithMe', 'drive_id', 'driveId', 'path')


def pick(row, *names):
    for name in names:
        if name in row:
            return row[name]
    return None


def pick_all_present(row, *names):
    return [(name, row[name]) for name in names if name in row and row[name] is not None]


def size(value):
    if type(value) is int and value >= 0:
        return value
    if isinstance(value, str) and re.fullmatch(r'[0-9]+', value.strip()):
        return int(value.strip())
    return None


def checksum(value, length):
    if isinstance(value, str) and re.fullmatch(r'[0-9a-fA-F]{%d}' % length, value.strip()):
        return value.strip().lower()
    return None


def norm_bool(value):
    if type(value) is bool:
        return value
    if isinstance(value, str):
        v = value.strip().lower()
        if v == 'true':
            return True
        if v == 'false':
            return False
    return None


def norm_mime(mime):
    return SHORT_MIME.get(mime.lower(), mime.lower() if '/' in mime else 'ext/' + mime.lower())


def norm_parents(raw):
    if isinstance(raw, str):
        return sorted({raw}) if raw else []
    if raw is None:
        return []
    if isinstance(raw, list) and all(isinstance(x, str) and x for x in raw):
        return sorted(set(raw))
    raise ValueError('invalid parents')


def _check_alias_conflicts(row):
    conflicts = list(row.get('alias_conflicts') or [])
    # ID aliases
    id_vals = [v.strip() if isinstance(v, str) else v for _, v in pick_all_present(row, 'file_id', 'id') if v != '']
    if len(set(id_vals)) > 1:
        conflicts.append('alias_conflict:file_id')
    # Name aliases
    name_vals = [v for _, v in pick_all_present(row, 'name', 'title') if isinstance(v, str) and v != '']
    if len(set(name_vals)) > 1:
        conflicts.append('alias_conflict:name')
    # MIME aliases
    mime_vals = [norm_mime(v) for _, v in pick_all_present(row, 'mime', 'mimeType', 'mime_type') if isinstance(v, str) and v]
    if len(set(mime_vals)) > 1:
        conflicts.append('alias_conflict:mime')
    # Size aliases (compare after type normalization)
    norm_sizes = []
    for _, v in pick_all_present(row, 'size_bytes', 'size', 'fileSize'):
        if v == '':
            continue
        sv = size(v)
        norm_sizes.append(sv if sv is not None else ('INVALID', str(v)))
    if len(set(norm_sizes)) > 1:
        conflicts.append('alias_conflict:size_bytes')
    # Parent aliases
    norm_ps = []
    for _, v in pick_all_present(row, 'parent_ids', 'parents', 'parentId'):
        try:
            p_tup = tuple(norm_parents(v))
            if p_tup:
                norm_ps.append(p_tup)
        except ValueError:
            norm_ps.append(('INVALID', str(v)))
    if len(set(norm_ps)) > 1:
        conflicts.append('alias_conflict:parent_ids')
    # Owner aliases
    owner_vals = [v.strip() for _, v in pick_all_present(row, 'owner_account', 'owner') if isinstance(v, str) and v.strip()]
    if len(set(owner_vals)) > 1:
        conflicts.append('alias_conflict:owner_account')
    # Modified time / version / visibility aliases
    mod_vals = [v.strip() for _, v in pick_all_present(row, 'modified_at', 'modifiedTime', 'modified_time') if isinstance(v, str) and v.strip()]
    if len(set(mod_vals)) > 1:
        conflicts.append('alias_conflict:modified_at')
    ver_vals = [str(v).strip() for _, v in pick_all_present(row, 'version', 'etag', 'headRevisionId', 'revision_id') if str(v).strip()]
    if len(set(ver_vals)) > 1:
        conflicts.append('alias_conflict:version')
    vis_vals = [v.strip() for _, v in pick_all_present(row, 'visibility_status', 'source_visibility_status') if isinstance(v, str) and v.strip() and v.strip() != 'unknown']
    if len(set(vis_vals)) > 1:
        conflicts.append('alias_conflict:visibility_status')
    # Checksum aliases
    for kind, keys, length in (('sha256', ('sha256', 'sha256_checksum', 'sha256Checksum'), 64), ('md5', ('md5', 'md5_checksum', 'md5Checksum'), 32)):
        vals = []
        for _, v in pick_all_present(row, *keys):
            if v == '':
                continue
            cv = checksum(v, length)
            vals.append(cv if cv is not None else ('INVALID', str(v)))
        if len(set(vals)) > 1:
            conflicts.append(f'alias_conflict:{kind}')
    return sorted(set(conflicts))


def normalize(row, me=None):
    if not isinstance(row, dict):
        raise ValueError('record must be an object')
    ident = pick(row, 'file_id', 'id')
    name = pick(row, 'name', 'title')
    mime = pick(row, 'mime', 'mimeType', 'mime_type')
    if not isinstance(ident, str) or not ident or ident.strip() != ident or not isinstance(name, str) or not isinstance(mime, str) or not mime:
        raise ValueError('valid full ID, raw name and MIME required')
    alias_conflicts = _check_alias_conflicts(row)
    mime = norm_mime(mime)
    parents = norm_parents(pick(row, 'parent_ids', 'parents', 'parentId'))
    own = pick(row, 'owner_status')
    owner = pick(row, 'owner_account', 'owner')
    if isinstance(owner, str):
        owner = owner.strip() or None
    elif owner is not None:
        owner = None
    if own not in ('managed', 'other', 'unknown'):
        own = ('managed' if owner == me else 'other') if me and owner else 'unknown'
    elif me and owner and own != 'unknown' and own != ('managed' if owner == me else 'other'):
        raise ValueError('contradictory ownership evidence')

    raw_size = pick(row, 'size_bytes', 'size', 'fileSize')
    raw_sha = pick(row, 'sha256', 'sha256_checksum', 'sha256Checksum')
    raw_md5 = pick(row, 'md5', 'md5_checksum', 'md5Checksum')
    b = size(raw_size)
    sha = checksum(raw_sha, 64)
    md5 = checksum(raw_md5, 32)

    raw_trashed = pick(row, 'trashed')
    trashed = norm_bool(raw_trashed)

    unknown = set(row.get('unknown_fields') or [])
    if b is None:
        unknown.add('size_bytes')
        if raw_size not in (None, ''):
            unknown.add('invalid_size')
    if own == 'unknown':
        unknown.add('owner_status')
    if owner is None:
        unknown.add('owner_account')
    if not parents:
        unknown.add('parent_ids')
    if raw_sha not in (None, '') and sha is None:
        unknown.add('invalid_sha256')
    if raw_md5 not in (None, '') and md5 is None:
        unknown.add('invalid_md5')
    if raw_trashed is not None and trashed is None:
        unknown.add('invalid_trashed')
    elif trashed is None:
        unknown.add('trashed')

    modified = pick(row, 'modified_at', 'modifiedTime', 'modified_time')
    if not modified:
        modified = None
        unknown.add('modified_at')
    version = pick(row, 'version', 'etag', 'headRevisionId', 'revision_id')
    if version == '':
        version = None
    observed_at = row.get('observed_at')
    observed_by = row.get('observed_by_account') or me
    vis_status = pick(row, 'visibility_status', 'source_visibility_status') or 'unknown'
    perms = row.get('permissions')
    vis_by_acct = dict(row.get('visibility_by_account') or {})
    if observed_by and (vis_status != 'unknown' or perms is not None):
        vis_by_acct[observed_by] = {'visibility_status': vis_status, 'permissions': perms}

    src = row.get('source') or 'provided_inventory'
    sources = list(row.get('sources') or ([src] if src else []))
    extras = dict(row.get('extras') or {})
    for k in DISPLAY_EXTRA_KEYS:
        if k in row and row[k] is not None:
            extras[k] = row[k]

    rec = {
        'file_id': ident,
        'name': name,
        'mime': mime,
        'parent_ids': parents,
        'size_bytes': b,
        'modified_at': modified,
        'created_at': pick(row, 'created_at', 'createdTime', 'created_time'),
        'observed_at': observed_at,
        'first_observed_at': row.get('first_observed_at') or observed_at,
        'last_observed_at': row.get('last_observed_at') or observed_at,
        'owner_status': own,
        'owner_account': owner,
        'observed_by_account': observed_by,
        'visibility_status': vis_status,
        'visibility_by_account': vis_by_acct,
        'trashed': trashed,
        'version': version,
        'sha256': sha,
        'md5': md5,
        'source': src,
        'sources': sorted(set(sources)),
        'unknown_fields': sorted(unknown),
        'path': row.get('path'),
        'extras': extras,
        'alias_conflicts': alias_conflicts,
    }
    if alias_conflicts:
        # Preserve raw conflicting fields immutably so re-reading never loses evidence
        rec['raw_alias_snapshot'] = {k: v for k, v in row.items() if k != 'raw_alias_snapshot'}
    return rec


def _has_affirmative_identity_match(a, b):
    if a['sha256'] and b['sha256'] and a['sha256'] == b['sha256'] and a['size_bytes'] is not None and a['size_bytes'] == b['size_bytes']:
        return True
    if a['version'] and b['version'] and a['version'] == b['version'] and a['size_bytes'] is not None and a['size_bytes'] == b['size_bytes']:
        return True
    if a['modified_at'] and b['modified_at'] and a['modified_at'] == b['modified_at'] and a['size_bytes'] is not None and a['size_bytes'] == b['size_bytes'] and a['name'] == b['name']:
        return True
    return False


def _merge_observations(old, new):
    if old.get('alias_conflicts') or new.get('alias_conflicts'):
        return 'substantive_conflict', None, 'intra_record_alias_conflict'

    for inv in ('invalid_sha256', 'invalid_md5', 'invalid_size', 'invalid_trashed'):
        if inv in old.get('unknown_fields', ()) or inv in new.get('unknown_fields', ()):
            return 'substantive_conflict', None, inv

    missing_fill_needed = False
    for k in SECURITY_FIELDS:
        va, vb = old.get(k), new.get(k)
        is_a_missing = (va is None) or (k == 'owner_status' and va == 'unknown') or (k == 'parent_ids' and va == [])
        is_b_missing = (vb is None) or (k == 'owner_status' and vb == 'unknown') or (k == 'parent_ids' and vb == [])
        if is_a_missing and is_b_missing:
            continue
        if is_a_missing != is_b_missing:
            missing_fill_needed = True
            continue
        if va != vb:
            return 'substantive_conflict', None, f'mismatch:{k}'

    vis_a = old.get('visibility_by_account') or {}
    vis_b = new.get('visibility_by_account') or {}
    for acct in set(vis_a) & set(vis_b):
        if vis_a[acct] != vis_b[acct]:
            return 'substantive_conflict', None, f'visibility_conflict:{acct}'

    if missing_fill_needed and not _has_affirmative_identity_match(old, new):
        return 'substantive_conflict', None, 'unconfirmed_enrichment_no_affirmative_anchor'

    merged = dict(old)
    for k in SECURITY_FIELDS + ('created_at', 'path'):
        va, vb = old.get(k), new.get(k)
        is_a_missing = (va is None) or (k == 'owner_status' and va == 'unknown') or (k == 'parent_ids' and va == [])
        is_b_missing = (vb is None) or (k == 'owner_status' and vb == 'unknown') or (k == 'parent_ids' and vb == [])
        if is_a_missing and not is_b_missing:
            merged[k] = vb

    unknown = set()
    if merged['size_bytes'] is None:
        unknown.add('size_bytes')
    if merged['owner_status'] == 'unknown':
        unknown.add('owner_status')
    if merged['owner_account'] is None:
        unknown.add('owner_account')
    if not merged['parent_ids']:
        unknown.add('parent_ids')
    if merged['trashed'] is None:
        unknown.add('trashed')
    if not merged['modified_at']:
        unknown.add('modified_at')
    merged['unknown_fields'] = sorted(unknown)

    merged['sources'] = sorted(set(old.get('sources', [])) | set(new.get('sources', [])))
    times = [t for t in (old.get('first_observed_at'), new.get('first_observed_at'), old.get('last_observed_at'), new.get('last_observed_at'), old.get('observed_at'), new.get('observed_at')) if t]
    if times:
        merged['first_observed_at'] = min(times)
        merged['last_observed_at'] = max(times)
        merged['observed_at'] = merged['last_observed_at']

    merged_vis = dict(vis_a)
    merged_vis.update(vis_b)
    merged['visibility_by_account'] = merged_vis
    if merged['visibility_status'] == 'unknown' and new.get('visibility_status', 'unknown') != 'unknown':
        merged['visibility_status'] = new['visibility_status']

    merged_extras = dict(old.get('extras') or {})
    merged_extras.update(new.get('extras') or {})
    merged['extras'] = merged_extras
    status = 'enriched' if missing_fill_needed else 'type_normalized'
    return status, merged, None


def read_inventory(path, me=None, *, conflicts_path=None, manifest_path=None):
    rows = {}
    conflicts = set()
    unresolved_conflicts = {}
    conflict_reasons = {}
    errors = []
    repeats = 0
    raw_count = 0
    type_normalized_count = 0
    enriched_count = 0

    def add(raw, location):
        nonlocal repeats, raw_count, type_normalized_count, enriched_count
        raw_count += 1
        try:
            r = normalize(raw, me)
        except (ValueError, TypeError, OverflowError) as e:
            errors.append({'location': location, 'error': str(e)})
            return
        ident = r['file_id']
        if r.get('alias_conflicts'):
            conflicts.add(ident)
            unresolved_conflicts.setdefault(ident, []).append(r)
            conflict_reasons[ident] = r['alias_conflicts'][0]
            rows.pop(ident, None)
            return
        if ident in conflicts:
            repeats += 1
            unresolved_conflicts[ident].append(r)
            return
        old = rows.get(ident)
        if old is not None:
            repeats += 1
            status, merged, reason = _merge_observations(old, r)
            if status == 'substantive_conflict':
                conflicts.add(ident)
                unresolved_conflicts[ident] = [old, r]
                conflict_reasons[ident] = reason
                del rows[ident]
            else:
                if status == 'enriched':
                    enriched_count += 1
                else:
                    type_normalized_count += 1
                rows[ident] = merged
            return
        rows[ident] = r

    p_obj = Path(path)
    with open(p_obj, encoding='utf-8-sig', newline='') as f:
        if p_obj.suffix.lower() in ('.tsv', '.tab'):
            reader = csv.DictReader(f, delimiter='\t', strict=True)
            if not reader.fieldnames or not {'id', 'title', 'mimeType', 'size', 'modifiedTime', 'parentId'}.issubset(reader.fieldnames):
                raise ValueError('legacy TSV header requires id,title,mimeType,size,modifiedTime,parentId')
            if len(set(reader.fieldnames)) != len(reader.fieldnames):
                raise ValueError('duplicate TSV headers')
            try:
                for raw in reader:
                    if None in raw or any(v is None for v in raw.values()):
                        errors.append({'location': reader.line_num, 'error': 'incorrect column count'})
                        raw_count += 1
                    else:
                        add(raw, reader.line_num)
            except csv.Error as e:
                errors.append({'location': reader.line_num, 'error': str(e)})
        else:
            for n, line in enumerate(f, 1):
                if not line.strip():
                    continue
                try:
                    raw = json.loads(line)
                except (ValueError, TypeError):
                    errors.append({'location': n, 'error': 'invalid JSON'})
                    raw_count += 1
                    continue
                add(raw, n)

    # E1 fix: bind canonical_inventory.jsonl to inventory_manifest.json and conflicts.json via SHA-256 & merge_run_id
    is_canonical_bundle = (p_obj.name == 'canonical_inventory.jsonl' or manifest_path is not None)
    comp_manifest = Path(manifest_path) if manifest_path else (p_obj.parent / 'inventory_manifest.json' if is_canonical_bundle else None)
    comp_conflicts = Path(conflicts_path) if conflicts_path else (p_obj.parent / 'conflicts.json' if is_canonical_bundle else None)

    manifest_verified = False
    provenance = 'unmanifested_input'
    worker_completeness = 'unknown'
    incomplete_shards = []
    missing_shards = []
    verified_terminal_shards = []
    manifest_scan_id = None
    manifest_account = None
    manifest_scope = None
    scope_verified = False
    scope_verification_errors = []
    manifest_errors = []

    if is_canonical_bundle:
        if not comp_manifest or not comp_manifest.exists():
            manifest_errors.append({'location': 'inventory_manifest.json', 'error': 'missing inventory_manifest.json for canonical inventory'})
        if not comp_conflicts or not comp_conflicts.exists():
            manifest_errors.append({'location': 'conflicts.json', 'error': 'missing conflicts.json for canonical inventory'})
        if not manifest_errors:
            try:
                mdata = json.loads(comp_manifest.read_text(encoding='utf-8'))
                cdata = json.loads(comp_conflicts.read_text(encoding='utf-8'))
                actual_inv_sha = hashlib.sha256(p_obj.read_bytes()).hexdigest()
                actual_conf_sha = hashlib.sha256(comp_conflicts.read_bytes()).hexdigest()
                if mdata.get('canonical_inventory_sha256') != actual_inv_sha:
                    manifest_errors.append({'location': str(p_obj.name), 'error': 'canonical_inventory_sha256 mismatch against inventory_manifest.json'})
                if mdata.get('conflicts_sha256') != actual_conf_sha:
                    manifest_errors.append({'location': 'conflicts.json', 'error': 'conflicts_sha256 mismatch against inventory_manifest.json'})
                if mdata.get('merge_run_id') != cdata.get('merge_run_id'):
                    manifest_errors.append({'location': 'merge_run_id', 'error': 'merge_run_id mismatch between manifest and conflicts.json'})
                if not manifest_errors:
                    manifest_verified = True
                    provenance = mdata.get('provenance', 'legacy_unverified')
                    worker_completeness = mdata.get('worker_completeness', 'unknown')
                    incomplete_shards = list(mdata.get('incomplete_shards') or [])
                    missing_shards = list(mdata.get('missing_shards') or [])
                    verified_terminal_shards = list(mdata.get('verified_terminal_shards') or [])
                    manifest_scan_id = mdata.get('scan_id')
                    manifest_account = mdata.get('account')
                    manifest_scope = mdata.get('scope')
                    scope_verified = bool(mdata.get('scope_verified', False))
                    scope_verification_errors = list(mdata.get('scope_verification_errors') or [])
            except (ValueError, TypeError, OSError) as exc:
                manifest_errors.append({'location': 'manifest_bundle', 'error': f'invalid manifest or conflicts JSON: {exc}'})
        if manifest_errors:
            provenance = 'manifest_or_sidecar_invalid'
            errors.extend(manifest_errors)

    if comp_conflicts and comp_conflicts.exists():
        try:
            cdata = json.loads(comp_conflicts.read_text(encoding='utf-8'))
            for cid in cdata.get('conflicting_ids') or []:
                conflicts.add(cid)
                rows.pop(cid, None)
            for cid, obs in (cdata.get('unresolved_conflicts') or {}).items():
                unresolved_conflicts.setdefault(cid, []).extend(obs)
            for cid, reason in (cdata.get('conflict_reasons') or {}).items():
                conflict_reasons.setdefault(cid, reason)
            if cdata.get('invalid_rows'):
                errors.extend(cdata['invalid_rows'])
        except (ValueError, TypeError, OSError) as exc:
            if not manifest_errors:
                errors.append({'location': 'conflicts.json', 'error': f'invalid conflicts.json: {exc}'})

    integrity_ok = not (errors or conflicts or manifest_errors)
    integrity_status = 'ok'
    if manifest_errors:
        integrity_status = 'manifest_or_sidecar_invalid'
    elif errors and conflicts:
        integrity_status = 'has_invalid_rows_and_conflicts'
    elif conflicts:
        integrity_status = 'has_unresolved_conflicts'
    elif errors:
        integrity_status = 'has_invalid_rows'
    elif not is_canonical_bundle:
        integrity_status = 'unmanifested_unverified'

    verification = (
        'verified_canonical' if (manifest_verified and provenance == 'verified_worker_parts')
        else ('manifest_invalid' if manifest_errors else 'unverified_legacy_or_raw')
    )

    return list(rows.values()), {
        'input_records': raw_count,
        'unique_valid_records': len(rows),
        'repeated_observations': repeats,
        'type_normalized_merges': type_normalized_count,
        'enriched_merges': enriched_count,
        'conflicting_ids': sorted(conflicts),
        'conflict_reasons': conflict_reasons,
        'unresolved_conflicts': unresolved_conflicts,
        'invalid_rows': errors,
        'input_integrity_ok': integrity_ok,
        'integrity': integrity_status,
        'verification': verification,
        'manifest_verified': manifest_verified,
        'provenance': provenance,
        'scan_id': manifest_scan_id,
        'account': manifest_account,
        'manifest_scope': manifest_scope,
        'scope_verified': scope_verified,
        'scope_verification_errors': scope_verification_errors,
        'worker_completeness': worker_completeness,
        'incomplete_shards': incomplete_shards,
        'missing_shards': missing_shards,
        'verified_terminal_shards': verified_terminal_shards,
        'scope_completeness': worker_completeness if worker_completeness in ('complete', 'partial') else 'unknown',
    }


def record_digest(rows):
    canonical = json.dumps(sorted(rows, key=lambda r: r['file_id']), ensure_ascii=False, sort_keys=True, separators=(',', ':'))
    return hashlib.sha256(canonical.encode('utf-8')).hexdigest()


def binary(r):
    return not r['mime'].startswith(NATIVE)


def real(r):
    return r['mime'] not in (FOLDER, SHORTCUT)
