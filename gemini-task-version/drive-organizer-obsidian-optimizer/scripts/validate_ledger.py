#!/usr/bin/env python3
"""Validate a recorded plan/approvals/journal/checkpoint locally. Not proof of live state or consent."""
import argparse
import hashlib
import json
import sys
from pathlib import Path

_SCRIPT_DIR = str(Path(__file__).resolve().parent)
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)

ACTIONS = {'move', 'rename', 'create_folder', 'quarantine', 'trash', 'frontmatter_patch'}
FOLDER_MIME = 'application/vnd.google-apps.folder'
TRANSITIONS = {
    'planned': {'approved', 'declined', 'blocked', 'satisfied_unattributed'},
    'approved': {'preflight_passed', 'blocked', 'declined', 'satisfied_unattributed'},
    'preflight_passed': {'in_flight', 'blocked', 'satisfied_unattributed'},
    'in_flight': {'applied_unverified', 'unknown', 'failed'},
    'applied_unverified': {'verified', 'unknown'},
    'unknown': {'reconciled_not_applied', 'reconciled_at_target', 'blocked'},
    'reconciled_not_applied': {'preflight_passed', 'blocked'},
    'reconciled_at_target': {'verified', 'satisfied_unattributed', 'blocked'},
    'failed': set(),
    'blocked': set(),
    'verified': set(),
    'declined': set(),
    'satisfied_unattributed': set(),
}
TERMINAL = {'verified', 'failed', 'blocked', 'declined', 'satisfied_unattributed'}


def digest(obj, excluded):
    return hashlib.sha256(
        json.dumps({k: v for k, v in obj.items() if k != excluded}, ensure_ascii=False, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()
    ).hexdigest()


def valid_id(x):
    return isinstance(x, str) and bool(x.strip()) and x == x.strip()


def sha(x):
    return isinstance(x, str) and len(x) == 64 and all(c in '0123456789abcdef' for c in x)


def load(path):
    return json.loads(Path(path).read_text(encoding='utf-8-sig'))


def loadl(path):
    return [json.loads(s) for s in Path(path).read_text(encoding='utf-8-sig').splitlines() if s.strip()] if path else []


def _resolve_owner_role(rec, account_roles):
    if not rec:
        return 'unknown'
    acct = rec.get('owner_account')
    if acct and isinstance(account_roles, dict) and acct in account_roles:
        return account_roles[acct]
    st = rec.get('owner_status')
    if st == 'managed':
        return 'personal_managed'
    return st or 'unknown'


def _has_excluded_ancestor(start_ids, inv_by_id, excluded_set, *, root_ids=('root',)):
    queue = list(start_ids or [])
    seen = set()
    missing_anc = None
    while queue:
        cur = queue.pop(0)
        if not cur or cur in seen:
            continue
        seen.add(cur)
        if excluded_set and cur in excluded_set:
            return True, None
        if cur in root_ids:
            continue
        rec = inv_by_id.get(cur) if inv_by_id else None
        if rec is None:
            if missing_anc is None:
                missing_anc = cur
        else:
            queue.extend(rec.get('parent_ids') or [])
    return False, missing_anc


def validate(plan, approvals=(), events=(), checkpoint=None, policy_record=None, *, inventory_rows=None, unresolved_ids=None, inventory_digest=None, strict=False):
    errors = []
    warnings = []
    states = {}
    ops = {}
    groups = {}
    folders = {}
    approved = set()
    seen_events = set()
    attempted = set()
    success_receipt = set()
    verified_folders = {}
    mutated = {}
    keep_ids = set()
    disposed = set()

    def error(msg):
        errors.append(msg)

    if not isinstance(plan, dict):
        return {'valid': False, 'errors': ['plan is not an object'], 'execution_authorized': False}
    pid = plan.get('plan_id')
    rev = plan.get('revision')
    pd = plan.get('plan_digest')
    policy = plan.get('policy_version')
    if plan.get('schema_version') != 3 or not valid_id(pid) or type(rev) != int or rev < 1 or not valid_id(policy) or not valid_id(plan.get('inventory_ref')):
        error('invalid plan identity/version/inventory reference')
    if not sha(pd) or pd != digest(plan, 'plan_digest'):
        error('plan digest mismatch')

    # D4: Enforce inventory-bound & policy-bound checks when both policy_record and inventory_rows are supplied, or in strict mode
    enforce_evidence_gates = strict or (policy_record is not None and inventory_rows is not None)
    if strict and (policy_record is None or inventory_rows is None):
        error('strict mode requires both policy_record and inventory_rows')

    if inventory_digest is not None:
        if strict and plan.get('inventory_digest') != inventory_digest:
            error('strict mode requires matching plan.inventory_digest')
        elif plan.get('inventory_digest') is not None and plan.get('inventory_digest') != inventory_digest:
            error('inventory digest mismatch')

    policy_digest = None
    account_roles = {}
    personal_priority = False
    excluded_set = set()
    if policy_record is not None:
        if not isinstance(policy_record, dict) or policy_record.get('version') != policy or not isinstance(policy_record.get('permitted_actions'), list):
            error('policy record/version invalid')
        else:
            policy_digest = digest(policy_record, 'policy_digest')
            if policy_record.get('policy_digest') and policy_record.get('policy_digest') != policy_digest:
                error('policy digest mismatch')
            if strict and plan.get('policy_digest') != policy_digest:
                error('strict mode requires matching plan.policy_digest')
            elif plan.get('policy_digest') is not None and plan.get('policy_digest') != policy_digest:
                error('plan policy_digest mismatch')
            account_roles = policy_record.get('account_roles') or {}
            personal_priority = bool(policy_record.get('personal_account_priority', True))
            excluded_set = set(policy_record.get('excluded_roots') or [])

    inv_by_id = {r['file_id']: r for r in inventory_rows} if inventory_rows is not None else None
    unresolved_set = set(unresolved_ids or ())

    rawops = plan.get('operations')
    rawgroups = plan.get('groups')
    if not isinstance(rawops, list) or not isinstance(rawgroups, list):
        return {'valid': False, 'errors': errors + ['operations/groups must be arrays'], 'execution_authorized': False}

    for op in rawops:
        if not isinstance(op, dict):
            error('non-object operation')
            continue
        oid = op.get('operation_id')
        action = op.get('action')
        fid = op.get('file_id')
        if not valid_id(oid) or oid in ops:
            error('invalid/duplicate operation ID')
            continue
        ops[oid] = op
        states[oid] = 'planned'
        if action not in ACTIONS:
            error(f'{oid}: forbidden/unsupported action')
        if isinstance(policy_record, dict):
            if action not in (policy_record.get('permitted_actions') or []):
                error(f'{oid}: action disallowed by policy')
            if action == 'trash' and policy_record.get('disposition') != 'trash_explicit_only':
                error(f'{oid}: trash disallowed by policy')
            if action == 'quarantine' and policy_record.get('disposition') not in ('quarantine', 'trash_explicit_only'):
                error(f'{oid}: quarantine disallowed by policy')
            excluded = policy_record.get('excluded_roots') or []
            if not isinstance(excluded, list) or not all(valid_id(x) for x in excluded):
                error(f'{oid}: invalid excluded roots')
            elif any(x in excluded for x in [fid, op.get('target_parent'), op.get('keep_id'), *(op.get('expected_source_parents') or [])]):
                error(f'{oid}: explicit excluded root or direct child; ancestry must also be checked live')

        # D4: Unresolved conflict exclusion
        for ref_id in [fid, op.get('target_parent'), op.get('keep_id'), *(op.get('expected_source_parents') or [])]:
            if ref_id and ref_id in unresolved_set:
                error(f'{oid}: references unresolved conflicted ID {ref_id}')

        # D4/E5: Bind operation source, target, keep, and ancestor exclusions to inventory evidence
        root_ids = {'root'}
        if isinstance(policy_record, dict) and policy_record.get('root_id'):
            root_ids.add(policy_record['root_id'])
        if enforce_evidence_gates and inv_by_id is not None:
            if action != 'create_folder':
                rec = inv_by_id.get(fid)
                if rec is None:
                    error(f'{oid}: file_id {fid} missing from verified inventory')
                else:
                    if rec.get('trashed') is True or (strict and rec.get('trashed') is not False):
                        error(f'{oid}: file_id {fid} has trashed={rec.get("trashed")!r}')
                    if rec.get('name') != op.get('expected_name'):
                        error(f'{oid}: expected_name {op.get("expected_name")!r} mismatches inventory {rec.get("name")!r}')
                    if sorted(op.get('expected_source_parents') or []) != sorted(rec.get('parent_ids') or []):
                        error(f'{oid}: expected_source_parents mismatches inventory parent_ids')
                    excl, miss_anc = _has_excluded_ancestor(rec.get('parent_ids'), inv_by_id, excluded_set, root_ids=root_ids)
                    if excl:
                        error(f'{oid}: source file has excluded ancestor')
                    elif strict and miss_anc is not None:
                        error(f'{oid}: source file has unverified ancestor {miss_anc!r}')
                    role = _resolve_owner_role(rec, account_roles)
                    if personal_priority and role in ('school_owned', 'other', 'unknown'):
                        error(f'{oid}: protected/unknown owner role ({role}) cannot be mutated under personal_account_priority')
            target_p = op.get('target_parent')
            if target_p:
                excl_t, miss_anc_t = _has_excluded_ancestor([target_p], inv_by_id, excluded_set, root_ids=root_ids)
                if excl_t:
                    error(f'{oid}: target_parent {target_p} is under excluded root')
                trec = inv_by_id.get(target_p)
                if trec is None:
                    if strict and target_p not in root_ids:
                        error(f'{oid}: target_parent {target_p} missing from verified inventory')
                else:
                    if trec.get('mime') != FOLDER_MIME:
                        error(f'{oid}: target_parent {target_p} is not a folder')
                    if trec.get('trashed') is True or (strict and trec.get('trashed') is not False):
                        error(f'{oid}: target_parent {target_p} has trashed={trec.get("trashed")!r}')
                    if strict and miss_anc_t is not None:
                        error(f'{oid}: target_parent {target_p} has unverified ancestor {miss_anc_t!r}')
                    trole = _resolve_owner_role(trec, account_roles)
                    if personal_priority and trole in ('school_owned', 'other', 'unknown'):
                        error(f'{oid}: target_parent {target_p} has non-personal role ({trole})')

        if op.get('operation_digest') != digest(op, 'operation_digest'):
            error(f'{oid}: operation digest mismatch')
        if not isinstance(op.get('conditions'), list) or not isinstance(op.get('depends_on'), list) or not isinstance(op.get('evidence'), dict):
            error(f'{oid}: missing conditions/dependencies/evidence')
        if op.get('eligibility') not in ('eligible', 'held'):
            error(f'{oid}: invalid eligibility')
        if action == 'create_folder':
            key = op.get('folder_key')
            if not valid_id(key) or key in folders or not valid_id(op.get('target_parent')) or not valid_id(op.get('target_name')):
                error(f'{oid}: invalid folder creation')
            else:
                folders[key] = oid
        else:
            if not valid_id(fid):
                error(f'{oid}: missing file ID')
            else:
                if fid in mutated:
                    error(f'{oid}: file appears in multiple mutations: {mutated[fid]}')
                mutated[fid] = oid
            if not isinstance(op.get('expected_source_parents'), list) or not op.get('expected_source_parents') or not all(valid_id(x) for x in op['expected_source_parents']) or not isinstance(op.get('expected_name'), str):
                error(f'{oid}: missing source identity')
            if action in ('move', 'quarantine'):
                parent = op.get('target_parent')
                key = op.get('target_folder_key')
                if valid_id(parent) == valid_id(key):
                    error(f'{oid}: specify exactly one target parent or folder key')
                if parent and parent in (op.get('expected_source_parents') or []):
                    error(f'{oid}: target already source; reconcile instead')
            if action == 'rename' and not valid_id(op.get('target_name')):
                error(f'{oid}: missing target name')
        if action in ('trash', 'quarantine') and valid_id(fid):
            disposed.add(fid)
        keep = op.get('keep_id')
        if keep is not None:
            if not valid_id(keep) or keep == fid:
                error(f'{oid}: invalid keep ID')
            else:
                keep_ids.add(keep)
                if enforce_evidence_gates and inv_by_id is not None:
                    krec = inv_by_id.get(keep)
                    if krec is None:
                        error(f'{oid}: keep_id {keep} missing from verified inventory')
                    else:
                        if krec.get('trashed') is True or (strict and krec.get('trashed') is not False):
                            error(f'{oid}: keep_id {keep} has trashed={krec.get("trashed")!r}')
                        k_excl, k_miss = _has_excluded_ancestor(krec.get('parent_ids'), inv_by_id, excluded_set, root_ids=root_ids)
                        if k_excl:
                            error(f'{oid}: keep_id {keep} has excluded ancestor')
                        elif strict and k_miss is not None:
                            error(f'{oid}: keep_id {keep} has unverified ancestor {k_miss!r}')
                        krole = _resolve_owner_role(krec, account_roles)
                        if personal_priority and krole in ('school_owned', 'other', 'unknown'):
                            error(f'{oid}: keep_id {keep} has non-personal role ({krole})')
        if action in ('trash', 'quarantine') and op.get('reason_kind') == 'duplicate':
            ev = op.get('evidence') or {}
            match = ev.get('raw_sha256')
            kb = ev.get('keep_size_bytes')
            fb = ev.get('file_size_bytes')
            if not keep or not sha(match) or match != op.get('expected_hash') or match != ev.get('keep_sha256') or type(kb) != int or type(fb) != int or kb < 0 or kb != fb or not isinstance(ev.get('keep_observation'), dict) or ev['keep_observation'].get('file_id') != keep or (op.get('expected_size_bytes') is not None and op.get('expected_size_bytes') != fb):
                error(f'{oid}: duplicate disposition requires raw SHA-256, equal known sizes, matching keep evidence')
            elif enforce_evidence_gates and inv_by_id is not None:
                rec = inv_by_id.get(fid)
                krec = inv_by_id.get(keep)
                if rec is not None:
                    r_sha = rec.get('sha256')
                    r_sz = rec.get('size_bytes')
                    if (strict and (not sha(r_sha) or type(r_sz) != int)) or (r_sha and r_sha != match) or (r_sz is not None and r_sz != fb):
                        error(f'{oid}: source inventory sha256/size_bytes missing or mismatches duplicate evidence')
                if krec is not None:
                    k_sha = krec.get('sha256')
                    k_sz = krec.get('size_bytes')
                    if (strict and (not sha(k_sha) or type(k_sz) != int)) or (k_sha and k_sha != ev.get('keep_sha256')) or (k_sz is not None and k_sz != kb):
                        error(f'{oid}: keep inventory sha256/size_bytes missing or mismatches duplicate evidence')
        if action in ('trash', 'quarantine') and op.get('reason_kind') not in ('duplicate', 'explicit_isolation', 'explicit_unneeded'):
            error(f'{oid}: disposition lacks explicit reason kind')

    for k in sorted(keep_ids & disposed):
        error(f'canonical copy scheduled for disposition: {k}')
    for g in rawgroups:
        if not isinstance(g, dict):
            error('invalid group')
            continue
        gid = g.get('group_id')
        members = g.get('operation_ids')
        if not valid_id(gid) or gid in groups or not isinstance(members, list) or not all(valid_id(x) for x in members) or len(set(members)) != len(members):
            error('invalid group identity/membership')
            continue
        groups[gid] = set(members)
        for oid in members:
            if oid not in ops or ops[oid].get('group_id') != gid:
                error(f'{gid}: invalid member {oid}')
    graph = {}
    for oid, op in ops.items():
        gid = op.get('group_id')
        if gid is not None and (gid not in groups or oid not in groups[gid]):
            error(f'{oid}: group not reciprocal')
        dep = op.get('depends_on') or []
        if not isinstance(dep, list) or not all(valid_id(x) for x in dep):
            dep = []
        graph[oid] = dep
        if any(x not in ops or x == oid for x in dep):
            error(f'{oid}: unknown/self dependency')
        key = op.get('target_folder_key')
        if key and (key not in folders or folders[key] not in dep):
            error(f'{oid}: missing creation dependency')

    visiting = set()
    done = set()

    def visit(n):
        if n in visiting:
            error(f'dependency cycle at {n}')
            return
        if n in done or n not in graph:
            return
        visiting.add(n)
        for d in graph[n]:
            visit(d)
        visiting.remove(n)
        done.add(n)

    for n in graph:
        visit(n)

    for a in approvals:
        if not isinstance(a, dict):
            error('invalid approval')
            continue
        if (a.get('plan_id'), a.get('revision'), a.get('plan_digest'), a.get('policy_version')) != (pid, rev, pd, policy):
            error('approval is stale or for another plan/policy')
            continue
        # D4: When policy_record is active in evidence-gated mode, require policy_digest on approval
        if policy_digest:
            if enforce_evidence_gates and a.get('policy_digest') != policy_digest:
                error('approval missing or mismatched policy_digest')
                continue
            elif a.get('policy_digest') and a.get('policy_digest') != policy_digest:
                error('approval policy_digest mismatch (policy content changed without version bump)')
                continue
        ids = a.get('operation_ids')
        dig = a.get('operation_digests')
        explicit = a.get('explicit_trash_ids', [])
        if not isinstance(ids, list) or not all(valid_id(x) for x in ids) or len(set(ids)) != len(ids) or not isinstance(dig, dict) or set(ids) != set(dig) or not valid_id(a.get('approval_ref')) or not valid_id(a.get('recorded_at')) or not isinstance(a.get('conditions'), list) or not isinstance(explicit, list):
            error('invalid approval record')
            continue
        for oid in ids:
            op = ops.get(oid)
            if not op or dig[oid] != op.get('operation_digest') or op.get('eligibility') != 'eligible' or a.get('conditions') != op.get('conditions'):
                error(f'{oid}: approval does not match eligible operation/conditions')
                continue
            if op.get('action') == 'trash' and oid not in explicit:
                error(f'{oid}: trash needs explicit item approval')
                continue
            approved.add(oid)

    last_event = None
    for e in events:
        if not isinstance(e, dict):
            error('invalid event')
            continue
        eid = e.get('event_id')
        oid = e.get('operation_id')
        old = e.get('previous_state')
        new = e.get('next_state')
        ev = e.get('evidence')
        op = ops.get(oid)
        if not valid_id(eid) or eid in seen_events or not op or (e.get('plan_id'), e.get('revision')) != (pid, rev) or not valid_id(e.get('timestamp')) or not isinstance(ev, dict):
            error('invalid/duplicate journal event')
            continue
        seen_events.add(eid)
        last_event = eid
        if states[oid] != old or new not in TRANSITIONS.get(old, set()):
            error(f'{oid}: illegal transition {old} -> {new}, actual {states[oid]}')
            continue
        if new in ('approved', 'preflight_passed', 'in_flight', 'applied_unverified', 'verified') and oid not in approved:
            error(f'{oid}: missing matching approval')
        if new == 'preflight_passed':
            if any(states.get(x) != 'verified' for x in graph[oid]):
                error(f'{oid}: dependency not verified')
            gates = ev.get('gates', {})
            if not isinstance(gates, dict) or any(gates.get(k) is not True for k in ('ownership', 'visibility', 'dependency', 'collision', 'sync', 'current_state', 'authorization')):
                error(f'{oid}: recorded preflight gates not all true')
            before = e.get('observed_before')
            if not isinstance(before, dict) or not before:
                error(f'{oid}: missing preflight observation')
            elif op.get('action') != 'create_folder' and (
                before.get('file_id') != op.get('file_id')
                or sorted(before.get('parent_ids') or []) != sorted(op.get('expected_source_parents') or [])
                or before.get('name') != op.get('expected_name')
                or (op.get('expected_hash') is not None and before.get('sha256') != op.get('expected_hash'))
                or (op.get('expected_modified') is not None and before.get('modified_at') != op.get('expected_modified'))
                or (op.get('expected_size_bytes') is not None and before.get('size_bytes') != op.get('expected_size_bytes'))
            ):
                error(f'{oid}: preflight source changed')
            if op.get('keep_id') and ev.get('canonical_preserved') is not True:
                error(f'{oid}: canonical preservation unconfirmed')
        if new == 'in_flight':
            attempted.add(oid)
        if new == 'applied_unverified':
            if ev.get('success_receipt') is not True:
                error(f'{oid}: missing success receipt')
            else:
                success_receipt.add(oid)
        if new in ('reconciled_not_applied', 'reconciled_at_target', 'failed') and ev.get('live_reconciled') is not True:
            error(f'{oid}: missing live reconciliation')
        if new in ('reconciled_not_applied', 'failed') and op.get('action') != 'create_folder':
            b = e.get('observed_after')
            if not isinstance(b, dict) or b.get('file_id') != op.get('file_id') or sorted(b.get('parent_ids') or []) != sorted(op.get('expected_source_parents') or []) or b.get('name') != op.get('expected_name') or (op.get('expected_hash') is not None and b.get('sha256') != op.get('expected_hash')):
                error(f'{oid}: not-applied state not supported by source readback')
        if new == 'satisfied_unattributed':
            b = e.get('observed_after')
            action = op.get('action')
            target = op.get('target_parent') or verified_folders.get(op.get('target_folder_key'))
            if not isinstance(b, dict) or ev.get('live_reconciled') is not True or ev.get('readback') is not True:
                error(f'{oid}: missing already-at-target readback')
            elif action in ('move', 'quarantine') and (b.get('file_id') != op.get('file_id') or set(b.get('parent_ids') or []) != {target} or b.get('name') != op.get('expected_name') or (op.get('expected_hash') is not None and b.get('sha256') != op.get('expected_hash'))):
                error(f'{oid}: already-at-target mismatch')
            elif action == 'rename' and (b.get('file_id') != op.get('file_id') or b.get('name') != op.get('target_name') or sorted(b.get('parent_ids') or []) != sorted(op.get('expected_source_parents') or []) or (op.get('expected_hash') is not None and b.get('sha256') != op.get('expected_hash'))):
                error(f'{oid}: already-renamed mismatch')
            elif action not in ('move', 'quarantine', 'rename'):
                error(f'{oid}: unattributed disposition not supported; hold for explicit review')
            if isinstance(b, dict) and op.get('expected_size_bytes') is not None and b.get('size_bytes') != op.get('expected_size_bytes'):
                error(f'{oid}: already-at-target size mismatch')
        if new == 'verified':
            after = e.get('observed_after')
            gates = ev.get('gates', {})
            if oid not in attempted or (oid not in success_receipt and ev.get('attributed_attempt') is not True):
                error(f'{oid}: result not attributed to an attempt')
            if not isinstance(after, dict) or ev.get('readback') is not True or not isinstance(gates, dict) or any(gates.get(k) is not True for k in ('ownership', 'visibility', 'dependency')):
                error(f'{oid}: missing readback evidence')
            else:
                action = op.get('action')
                fid = op.get('file_id')
                if action != 'create_folder' and after.get('file_id') != fid:
                    error(f'{oid}: readback identity mismatch')
                if action in ('move', 'quarantine'):
                    target = op.get('target_parent') or verified_folders.get(op.get('target_folder_key'))
                    if not target or set(after.get('parent_ids') or []) != {target} or after.get('name') != op.get('expected_name'):
                        error(f'{oid}: move readback mismatch')
                elif action == 'rename' and (after.get('name') != op.get('target_name') or sorted(after.get('parent_ids') or []) != sorted(op.get('expected_source_parents') or [])):
                    error(f'{oid}: rename readback mismatch')
                elif action == 'trash' and after.get('trashed') is not True:
                    error(f'{oid}: trash readback not established')
                elif action == 'create_folder':
                    if not valid_id(after.get('file_id')) or after.get('name') != op.get('target_name') or set(after.get('parent_ids') or []) != {op.get('target_parent')}:
                        error(f'{oid}: creation readback mismatch')
                    else:
                        verified_folders[op.get('folder_key')] = after['file_id']
                elif action == 'frontmatter_patch' and ev.get('body_unchanged') is not True:
                    error(f'{oid}: body preservation unconfirmed')
                if action in ('move', 'rename', 'quarantine', 'trash') and op.get('expected_size_bytes') is not None and after.get('size_bytes') != op.get('expected_size_bytes'):
                    error(f'{oid}: size mismatch')
                if action in ('move', 'rename', 'quarantine', 'trash') and op.get('expected_hash') is not None and after.get('sha256') != op.get('expected_hash'):
                    error(f'{oid}: content hash mismatch')
                if op.get('keep_id') and ev.get('canonical_preserved') is not True:
                    error(f'{oid}: canonical readback missing')
        states[oid] = new

    if checkpoint is not None:
        if not isinstance(checkpoint, dict):
            error('invalid checkpoint')
        else:
            if checkpoint.get('last_event_id') != last_event:
                error('checkpoint last event mismatch')
            pending = checkpoint.get('pending_operation_ids')
            expected = {k for k, v in states.items() if v not in TERMINAL}
            if not isinstance(pending, list) or set(pending) != expected:
                error('checkpoint pending set mismatch')
            if checkpoint.get('incomplete_scan_ref') and checkpoint.get('watermark_advanced') is not False:
                error('incomplete scan cannot advance watermark')

    warnings.append('Structural integrity only; records may be false, incomplete, stale or lack actual consent. Verify live and never execute from this result alone.')
    is_valid = not errors
    return {
        'valid': is_valid,
        'structurally_valid': is_valid,
        'execution_authorized': False,
        'requires_live_preflight_and_consent': True,
        'errors': errors,
        'warnings': warnings,
        'states': states,
        'approved_count': len(approved),
        'verified_count': sum(v == 'verified' for v in states.values()) if is_valid else 0,
        'recorded_verified_count': sum(v == 'verified' for v in states.values()),
        'pending_count': sum(v not in TERMINAL for v in states.values()),
    }


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('plan')
    p.add_argument('--approvals')
    p.add_argument('--journal')
    p.add_argument('--checkpoint')
    p.add_argument('--policy')
    p.add_argument('--inventory')
    p.add_argument('--manifest')
    p.add_argument('--me')
    p.add_argument('--strict', action='store_true')
    p.add_argument('--digest-only', action='store_true', help='print computed digests, never create approval records')
    a = p.parse_args()
    try:
        plan = load(a.plan)
        if a.digest_only:
            print(json.dumps({
                'operations': {o['operation_id']: digest(o, 'operation_digest') for o in plan['operations']},
                'plan_digest_with_current_operation_digests': digest(plan, 'plan_digest'),
            }, indent=2))
            return 0
        inv_rows = unresolved_ids = inv_digest = inv_diag = None
        if a.inventory:
            from inventory_common import read_inventory, record_digest
            inv_rows, d = read_inventory(a.inventory, a.me, manifest_path=a.manifest)
            inv_diag = d
            unresolved_ids = set(d.get('conflicting_ids') or [])
            inv_digest = record_digest(inv_rows)
        out = validate(
            plan, loadl(a.approvals), loadl(a.journal),
            load(a.checkpoint) if a.checkpoint else None,
            load(a.policy) if a.policy else None,
            inventory_rows=inv_rows, unresolved_ids=unresolved_ids, inventory_digest=inv_digest, strict=a.strict,
        )
        if a.strict and inv_diag is not None:
            if not inv_diag.get('input_integrity_ok') or inv_diag.get('integrity') == 'manifest_or_sidecar_invalid':
                out['errors'].append(f"inventory integrity invalid: {inv_diag.get('integrity')}")
                out['valid'] = False
                out['structurally_valid'] = False
                out['execution_authorized'] = False
            elif not inv_diag.get('manifest_verified'):
                out['errors'].append('strict validation requires a verified canonical inventory manifest')
                out['valid'] = False
                out['structurally_valid'] = False
                out['execution_authorized'] = False
    except (ValueError, TypeError, KeyError, AttributeError, OSError, RecursionError) as e:
        out = {'valid': False, 'execution_authorized': False, 'errors': [str(e)]}
    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0 if out['valid'] else 2


if __name__ == '__main__':
    sys.exit(main())
