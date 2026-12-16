#!/usr/bin/env python3
"""Exact integer logical-byte counts for an observed inventory, not quota usage."""
import argparse
import json
import sys
from pathlib import Path

_SCRIPT_DIR = str(Path(__file__).resolve().parent)
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)

from inventory_common import read_inventory, real, binary, FOLDER, SHORTCUT


def evaluate_scan_coverage(rows, diag, scan=None):
    reasons = []
    unvisited_parents = []
    inaccessible_parents = []
    excluded_summary = []

    if scan is None:
        coverage = 'unknown'
        reasons.append('no scan record provided')
    else:
        if not isinstance(scan, dict):
            raise ValueError('scan must be an object')
        exclusions = scan.get('exclusions') or []
        excluded_ids = {e.get('folder_id') for e in exclusions if isinstance(e, dict) and e.get('folder_id')}
        inaccessible_ids = set(scan.get('inaccessible_ids') or [])
        visited_ids = set(scan.get('visited_ids') or [])
        root_id = (scan.get('scope') or {}).get('root_id')

        for e in exclusions:
            if isinstance(e, dict):
                excluded_summary.append({
                    'folder_id': e.get('folder_id'),
                    'name': e.get('name'),
                    'reason': e.get('reason', 'excluded'),
                    'shallow_count': e.get('shallow_count'),
                    'shallow_bytes': e.get('shallow_bytes'),
                    'subtree_unscanned': e.get('subtree_unscanned', True),
                })

        for r in rows:
            for p in r.get('parent_ids') or []:
                if p not in visited_ids and p not in excluded_ids and p != root_id:
                    if p in inaccessible_ids:
                        if p not in inaccessible_parents:
                            inaccessible_parents.append(p)
                    elif p not in unvisited_parents:
                        unvisited_parents.append(p)
        for iid in sorted(inaccessible_ids):
            if iid not in inaccessible_parents:
                inaccessible_parents.append(iid)

        # E4: derive shard completion from verified worker manifest when present, never trust self-reported completed_shards blindly
        expected_shards = scan.get('expected_shards')
        manifest_verified = bool(diag.get('manifest_verified'))
        if manifest_verified:
            completed_shards = set(diag.get('verified_terminal_shards') or [])
        else:
            completed_shards = set(scan.get('completed_shards') or [])

        shards_ok = isinstance(expected_shards, list) and len(expected_shards) > 0 and set(expected_shards).issubset(completed_shards)
        if not isinstance(expected_shards, list) or len(expected_shards) == 0:
            reasons.append('missing or empty expected_shards')
        elif not set(expected_shards).issubset(completed_shards):
            missing = sorted(set(expected_shards) - completed_shards)
            reasons.append(f'incomplete or unverified shards: {missing}')

        manifest_ok = True
        if diag.get('integrity') == 'manifest_or_sidecar_invalid':
            manifest_ok = False
            reasons.append('manifest or sidecar integrity invalid')
        elif not manifest_verified:
            manifest_ok = False
            reasons.append('unmanifested input: self-reported completion is unverified')
        else:
            if diag.get('scan_id') is not None and scan.get('scan_id') != diag.get('scan_id'):
                manifest_ok = False
                reasons.append(f'scan_id mismatch against manifest: {scan.get("scan_id")!r} != {diag.get("scan_id")!r}')
            if diag.get('account') is not None and scan.get('account') != diag.get('account'):
                manifest_ok = False
                reasons.append(f'account mismatch against manifest: {scan.get("account")!r} != {diag.get("account")!r}')
            if diag.get('manifest_scope') is not None and scan.get('scope') != diag.get('manifest_scope'):
                manifest_ok = False
                reasons.append('scope mismatch against manifest')
            if not diag.get('scope_verified'):
                manifest_ok = False
                errs = diag.get('scope_verification_errors') or ['query/record scope unverified']
                reasons.extend(errs)
            if diag.get('provenance') != 'verified_worker_parts':
                manifest_ok = False
                reasons.append(f'unverified worker provenance: {diag.get("provenance")}')
            if diag.get('worker_completeness') != 'complete':
                manifest_ok = False
                reasons.append(f'worker completeness is {diag.get("worker_completeness")}')
            if diag.get('incomplete_shards'):
                manifest_ok = False
                reasons.append(f'non-terminal shards: {diag.get("incomplete_shards")}')
            if diag.get('missing_shards'):
                manifest_ok = False
                reasons.append(f'missing expected shards: {diag.get("missing_shards")}')

        search_cap_hit = bool(scan.get('search_cap_hit'))
        loop_detected = bool(scan.get('loop_detected'))
        incomplete_enum = bool(scan.get('incomplete_enumeration'))
        empty_page_with_token = bool(scan.get('empty_page_with_token_abort'))

        if (
            scan.get('completeness') == 'complete'
            and not any(scan.get(k) for k in ('queue', 'failures', 'per_folder_cursor'))
            and all(k in scan for k in ('scope', 'exclusions', 'queue', 'failures', 'per_folder_cursor'))
            and shards_ok
            and manifest_ok
            and not search_cap_hit
            and not loop_detected
            and not incomplete_enum
            and not empty_page_with_token
            and not unvisited_parents
            and not inaccessible_parents
        ):
            coverage = 'reported_complete_scope'
        else:
            coverage = 'partial_or_unknown'
            if scan.get('completeness') != 'complete' or any(scan.get(k) for k in ('queue', 'failures', 'per_folder_cursor')):
                reasons.append('scan not confirmed complete')
            if search_cap_hit:
                reasons.append('search cap hit')
            if loop_detected:
                reasons.append('pagination loop detected')
            if incomplete_enum:
                reasons.append('incomplete enumeration connector')
            if empty_page_with_token:
                reasons.append('aborted on empty page with next token')
            if unvisited_parents:
                reasons.append(f'unvisited parent folders: {len(unvisited_parents)}')
            if inaccessible_parents:
                reasons.append(f'inaccessible parent folders: {len(inaccessible_parents)}')

    if not diag['input_integrity_ok']:
        reasons.append('input conflicts or invalid records')

    return {
        'coverage': coverage,
        'verification': diag.get('verification', 'unverified_legacy_or_raw'),
        'integrity': diag.get('integrity', 'ok' if diag['input_integrity_ok'] else 'invalid'),
        'coverage_notes': reasons,
        'unvisited_parents': sorted(unvisited_parents),
        'inaccessible_parents': sorted(inaccessible_parents),
        'excluded_folders_summary': excluded_summary,
    }


def summarize(rows, diag, thresholds=(100, 50, 10, 1), unit='MB', scan=None):
    scale = 1000000 if unit == 'MB' else 1048576
    cuts = [x * scale for x in thresholds]
    bins = [{'lower_bytes': lo, 'upper_bytes': hi, 'count': 0, 'bytes': 0} for lo, hi in zip(cuts + [0], [None] + cuts)]
    owners = {k: {'count': 0, 'known_size_count': 0, 'unknown_size_count': 0, 'bytes': 0} for k in ('managed', 'other', 'unknown')}
    owners_by_account = {}
    native = {'count': 0, 'known_size_count': 0, 'bytes': 0}
    known = unknown = total = 0

    for r in rows:
        if not real(r):
            continue
        n = r['size_bytes']
        o = owners[r['owner_status']]
        o['count'] += 1
        acct_key = r.get('owner_account') or f"({r['owner_status']})"
        oa = owners_by_account.setdefault(acct_key, {
            'owner_status': r['owner_status'],
            'count': 0, 'known_size_count': 0, 'unknown_size_count': 0, 'bytes': 0, 'native_count': 0,
        })
        oa['count'] += 1
        if not binary(r):
            native['count'] += 1
            oa['native_count'] += 1
        if n is None:
            unknown += 1
            o['unknown_size_count'] += 1
            oa['unknown_size_count'] += 1
            continue
        known += 1
        total += n
        o['known_size_count'] += 1
        o['bytes'] += n
        oa['known_size_count'] += 1
        oa['bytes'] += n
        if not binary(r):
            native['known_size_count'] += 1
            native['bytes'] += n
        b = next(x for x in bins if n >= x['lower_bytes'] and (x['upper_bytes'] is None or n < x['upper_bytes']))
        b['count'] += 1
        b['bytes'] += n

    cov_info = evaluate_scan_coverage(rows, diag, scan)
    coverage = cov_info['coverage']
    if not diag['input_integrity_ok']:
        coverage = 'partial_or_unknown'

    return {
        'unit': unit,
        'file_count': known + unknown,
        'known_size_count': known,
        'unknown_size_count': unknown,
        'logical_bytes': total,
        'folder_count': sum(r['mime'] == FOLDER for r in rows),
        'shortcut_count': sum(r['mime'] == SHORTCUT for r in rows),
        'bins': bins,
        'owners': owners,
        'owners_by_account': owners_by_account,
        'native': native,
        'coverage': coverage,
        'scope_coverage': cov_info['coverage'],
        'integrity': cov_info['integrity'],
        'coverage_notes': cov_info['coverage_notes'],
        'unvisited_parents': cov_info['unvisited_parents'],
        'inaccessible_parents': cov_info['inaccessible_parents'],
        'exclusions': scan.get('exclusions', []) if isinstance(scan, dict) else None,
        'excluded_folders_summary': cov_info['excluded_folders_summary'],
        'diagnostics': diag,
        'actual_quota_bytes': None,
        'actual_freed_bytes': None,
        'duplicate_potential_bytes': None,
        'isolated_bytes': None,
    }


def add_disposition_estimates(out, rows, plan, approvals=(), journal=(), policy=None):
    """Conditional recorded logical bytes, never proof of released quota."""
    from validate_ledger import validate
    result = validate(plan, approvals, journal, policy_record=policy, inventory_rows=rows, unresolved_ids=set(out['diagnostics'].get('conflicting_ids') or []))
    if not result['valid']:
        out['disposition_estimates'] = {'status': 'invalid_ledger', 'errors': result['errors']}
        return
    if not out['diagnostics']['input_integrity_ok']:
        out['disposition_estimates'] = {'status': 'invalid_inventory'}
        return
    byid = {r['file_id']: r for r in rows}
    proposed = {}
    isolated = {}
    skipped = []
    for op in plan['operations']:
        if op['action'] not in ('quarantine', 'trash'):
            continue
        ident = op.get('file_id')
        r = byid.get(ident)
        k = byid.get(op.get('keep_id'))
        state = result['states'][op['operation_id']]
        if not r or not real(r) or r['owner_status'] != 'managed' or r['size_bytes'] is None or r['sha256'] != op.get('expected_hash'):
            skipped.append(op['operation_id'])
            continue
        if state == 'verified' and op['action'] == 'quarantine':
            isolated[ident] = r['size_bytes']
            continue
        if op.get('reason_kind') != 'duplicate' or op.get('eligibility') != 'eligible' or state not in ('planned', 'approved', 'preflight_passed', 'reconciled_not_applied'):
            skipped.append(op['operation_id'])
            continue
        if not k or not binary(r) or not binary(k) or k['owner_status'] != 'managed' or not r['sha256'] or k['sha256'] != r['sha256'] or k['size_bytes'] != r['size_bytes']:
            skipped.append(op['operation_id'])
            continue
        proposed[ident] = r['size_bytes']
    out['duplicate_potential_bytes'] = sum(proposed.values())
    out['isolated_bytes'] = sum(isolated.values())
    out['disposition_estimates'] = {
        'status': 'recorded_logical_bytes_only',
        'proposed_ids': sorted(proposed),
        'isolated_ids': sorted(isolated),
        'skipped_operations': skipped,
        'note': 'Not quota, not proof of current isolation or safe disposal; only eligible managed binary duplicates with matching retained managed copy are estimated.',
    }


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('inventory')
    p.add_argument('--me')
    p.add_argument('--unit', choices=['MB', 'MiB'], default='MB')
    p.add_argument('--thresholds', default='100,50,10,1')
    p.add_argument('--scan')
    p.add_argument('--plan')
    p.add_argument('--approvals')
    p.add_argument('--journal')
    p.add_argument('--policy')
    a = p.parse_args()
    try:
        t = [int(x) for x in a.thresholds.split(',')]
        if not t or t != sorted(set(t), reverse=True) or min(t) <= 0:
            raise ValueError('thresholds must be distinct positive integers in descending order')
        rows, d = read_inventory(a.inventory, a.me)
        scan = None
        if a.scan:
            with open(a.scan, encoding='utf-8') as f:
                scan = json.load(f)
    except (ValueError, OSError) as e:
        p.error(str(e))
    out = summarize(rows, d, t, a.unit, scan)
    if a.plan:
        try:
            from validate_ledger import load, loadl
        except ImportError as e:
            out['disposition_estimates'] = {'status': 'missing_dependency', 'errors': [f'validate_ledger.py is required when --plan is specified: {e}']}
            print(json.dumps(out, ensure_ascii=False, indent=2))
            return 2
        try:
            add_disposition_estimates(out, rows, load(a.plan), loadl(a.approvals), loadl(a.journal), load(a.policy) if a.policy else None)
        except (ValueError, TypeError, KeyError, AttributeError, OSError, RecursionError) as e:
            out['disposition_estimates'] = {'status': 'invalid_ledger', 'errors': [str(e)]}
    elif a.approvals or a.journal or a.policy:
        p.error('--plan required for disposition estimates')
    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0 if d['input_integrity_ok'] and not out.get('disposition_estimates', {}).get('status', '').startswith(('invalid', 'missing')) else 2


if __name__ == '__main__':
    sys.exit(main())
