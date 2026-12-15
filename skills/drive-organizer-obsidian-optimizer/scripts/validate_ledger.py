#!/usr/bin/env python3
"""Validate a recorded plan/approvals/journal/checkpoint locally. Not proof of live state or consent."""
import argparse,hashlib,json,sys
from pathlib import Path

ACTIONS={'move','rename','create_folder','quarantine','trash','frontmatter_patch'}
TRANSITIONS={
 'planned':{'approved','declined','blocked','satisfied_unattributed'},'approved':{'preflight_passed','blocked','declined','satisfied_unattributed'},'preflight_passed':{'in_flight','blocked','satisfied_unattributed'},'in_flight':{'applied_unverified','unknown','failed'},'applied_unverified':{'verified','unknown'},'unknown':{'reconciled_not_applied','reconciled_at_target','blocked'},'reconciled_not_applied':{'preflight_passed','blocked'},'reconciled_at_target':{'verified','satisfied_unattributed','blocked'},'failed':set(),'blocked':set(),'verified':set(),'declined':set(),'satisfied_unattributed':set()}
TERMINAL={'verified','failed','blocked','declined','satisfied_unattributed'}
def digest(obj,excluded):
    return hashlib.sha256(json.dumps({k:v for k,v in obj.items() if k!=excluded},ensure_ascii=False,sort_keys=True,separators=(',',':'),allow_nan=False).encode()).hexdigest()
def valid_id(x):return isinstance(x,str) and bool(x.strip()) and x==x.strip()
def sha(x):return isinstance(x,str) and len(x)==64 and all(c in '0123456789abcdef' for c in x)
def load(path):
    return json.loads(Path(path).read_text(encoding='utf-8-sig'))
def loadl(path):
    return [json.loads(s) for s in Path(path).read_text(encoding='utf-8-sig').splitlines() if s.strip()] if path else []

def validate(plan,approvals=(),events=(),checkpoint=None,policy_record=None):
    errors=[];warnings=[];states={};ops={};groups={};folders={};approved=set();seen_events=set();attempted=set();success_receipt=set();verified_folders={};targets={};mutated={};keep_ids=set();disposed=set()
    def error(msg):errors.append(msg)
    if not isinstance(plan,dict):return {'valid':False,'errors':['plan is not an object']}
    pid=plan.get('plan_id');rev=plan.get('revision');pd=plan.get('plan_digest');policy=plan.get('policy_version')
    if plan.get('schema_version')!=3 or not valid_id(pid) or type(rev)!=int or rev<1 or not valid_id(policy) or not valid_id(plan.get('inventory_ref')):error('invalid plan identity/version/inventory reference')
    if not sha(pd) or pd!=digest(plan,'plan_digest'):error('plan digest mismatch')
    if policy_record is not None:
        if not isinstance(policy_record,dict) or policy_record.get('version')!=policy or not isinstance(policy_record.get('permitted_actions'),list):error('policy record/version invalid')
    rawops=plan.get('operations');rawgroups=plan.get('groups')
    if not isinstance(rawops,list) or not isinstance(rawgroups,list):return {'valid':False,'errors':errors+['operations/groups must be arrays']}
    for op in rawops:
        if not isinstance(op,dict):error('non-object operation');continue
        oid=op.get('operation_id');action=op.get('action');fid=op.get('file_id')
        if not valid_id(oid) or oid in ops:error('invalid/duplicate operation ID');continue
        ops[oid]=op;states[oid]='planned'
        if action not in ACTIONS:error(f'{oid}: forbidden/unsupported action')
        if isinstance(policy_record,dict):
            if action not in (policy_record.get('permitted_actions') or []):error(f'{oid}: action disallowed by policy')
            if action=='trash' and policy_record.get('disposition')!='trash_explicit_only':error(f'{oid}: trash disallowed by policy')
            if action=='quarantine' and policy_record.get('disposition') not in ('quarantine','trash_explicit_only'):error(f'{oid}: quarantine disallowed by policy')
            excluded=policy_record.get('excluded_roots') or []
            if not isinstance(excluded,list) or not all(valid_id(x) for x in excluded):error(f'{oid}: invalid excluded roots')
            elif any(x in excluded for x in [fid,op.get('target_parent'),op.get('keep_id'),*(op.get('expected_source_parents') or [])]):error(f'{oid}: explicit excluded root or direct child; ancestry must also be checked live')
        if op.get('operation_digest')!=digest(op,'operation_digest'):error(f'{oid}: operation digest mismatch')
        if not isinstance(op.get('conditions'),list) or not isinstance(op.get('depends_on'),list) or not isinstance(op.get('evidence'),dict):error(f'{oid}: missing conditions/dependencies/evidence')
        if op.get('eligibility') not in ('eligible','held'):error(f'{oid}: invalid eligibility')
        if action=='create_folder':
            key=op.get('folder_key')
            if not valid_id(key) or key in folders or not valid_id(op.get('target_parent')) or not valid_id(op.get('target_name')):error(f'{oid}: invalid folder creation')
            else:folders[key]=oid
        else:
            if not valid_id(fid):error(f'{oid}: missing file ID')
            else:
                # Different mutations of a file require separate revisions and fresh preflight.
                if fid in mutated:error(f'{oid}: file appears in multiple mutations: {mutated[fid]}')
                mutated[fid]=oid
            if not isinstance(op.get('expected_source_parents'),list) or not op.get('expected_source_parents') or not all(valid_id(x) for x in op['expected_source_parents']) or not isinstance(op.get('expected_name'),str):error(f'{oid}: missing source identity')
            if action in ('move','quarantine'):
                parent=op.get('target_parent');key=op.get('target_folder_key')
                if valid_id(parent)==valid_id(key):error(f'{oid}: specify exactly one target parent or folder key')
                if parent and parent in (op.get('expected_source_parents') or []):error(f'{oid}: target already source; reconcile instead')
            if action=='rename' and not valid_id(op.get('target_name')):error(f'{oid}: missing target name')
        if action in ('trash','quarantine') and valid_id(fid):disposed.add(fid)
        keep=op.get('keep_id')
        if keep is not None:
            if not valid_id(keep) or keep==fid:error(f'{oid}: invalid keep ID')
            else:keep_ids.add(keep)
        if action in ('trash','quarantine') and op.get('reason_kind')=='duplicate':
            ev=op.get('evidence') or {}; match=ev.get('raw_sha256'); kb=ev.get('keep_size_bytes');fb=ev.get('file_size_bytes')
            if not keep or not sha(match) or match!=op.get('expected_hash') or match!=ev.get('keep_sha256') or type(kb)!=int or type(fb)!=int or kb<0 or kb!=fb or not isinstance(ev.get('keep_observation'),dict) or ev['keep_observation'].get('file_id')!=keep or (op.get('expected_size_bytes') is not None and op.get('expected_size_bytes')!=fb):error(f'{oid}: duplicate disposition requires raw SHA-256, equal known sizes, matching keep evidence')
        if action in ('trash','quarantine') and op.get('reason_kind') not in ('duplicate','explicit_isolation','explicit_unneeded'):error(f'{oid}: disposition lacks explicit reason kind')
    for k in sorted(keep_ids&disposed):error(f'canonical copy scheduled for disposition: {k}')
    for g in rawgroups:
        if not isinstance(g,dict):error('invalid group');continue
        gid=g.get('group_id');members=g.get('operation_ids')
        if not valid_id(gid) or gid in groups or not isinstance(members,list) or not all(valid_id(x) for x in members) or len(set(members))!=len(members):error('invalid group identity/membership');continue
        groups[gid]=set(members)
        for oid in members:
            if oid not in ops or ops[oid].get('group_id')!=gid:error(f'{gid}: invalid member {oid}')
    graph={}
    for oid,op in ops.items():
        gid=op.get('group_id')
        if gid is not None and (gid not in groups or oid not in groups[gid]):error(f'{oid}: group not reciprocal')
        dep=op.get('depends_on') or []
        if not isinstance(dep,list) or not all(valid_id(x) for x in dep):dep=[]
        graph[oid]=dep
        if any(x not in ops or x==oid for x in dep):error(f'{oid}: unknown/self dependency')
        key=op.get('target_folder_key')
        if key and (key not in folders or folders[key] not in dep):error(f'{oid}: missing creation dependency')
    visiting=set();done=set()
    def visit(n):
        if n in visiting:error(f'dependency cycle at {n}');return
        if n in done or n not in graph:return
        visiting.add(n)
        for d in graph[n]:visit(d)
        visiting.remove(n);done.add(n)
    for n in graph:visit(n)
    for a in approvals:
        if not isinstance(a,dict):error('invalid approval');continue
        if (a.get('plan_id'),a.get('revision'),a.get('plan_digest'),a.get('policy_version'))!=(pid,rev,pd,policy):error('approval is stale or for another plan/policy');continue
        ids=a.get('operation_ids');dig=a.get('operation_digests');explicit=a.get('explicit_trash_ids',[])
        if not isinstance(ids,list) or not all(valid_id(x) for x in ids) or len(set(ids))!=len(ids) or not isinstance(dig,dict) or set(ids)!=set(dig) or not valid_id(a.get('approval_ref')) or not valid_id(a.get('recorded_at')) or not isinstance(a.get('conditions'),list) or not isinstance(explicit,list):error('invalid approval record');continue
        for oid in ids:
            op=ops.get(oid)
            if not op or dig[oid]!=op.get('operation_digest') or op.get('eligibility')!='eligible' or a.get('conditions')!=op.get('conditions'):error(f'{oid}: approval does not match eligible operation/conditions');continue
            if op.get('action')=='trash' and oid not in explicit:error(f'{oid}: trash needs explicit item approval');continue
            approved.add(oid)
    last_event=None
    for e in events:
        if not isinstance(e,dict):error('invalid event');continue
        eid=e.get('event_id');oid=e.get('operation_id');old=e.get('previous_state');new=e.get('next_state');ev=e.get('evidence');op=ops.get(oid)
        if not valid_id(eid) or eid in seen_events or not op or (e.get('plan_id'),e.get('revision'))!=(pid,rev) or not valid_id(e.get('timestamp')) or not isinstance(ev,dict):error('invalid/duplicate journal event');continue
        seen_events.add(eid);last_event=eid
        if states[oid]!=old or new not in TRANSITIONS.get(old,set()):error(f'{oid}: illegal transition {old} -> {new}, actual {states[oid]}');continue
        if new in ('approved','preflight_passed','in_flight','applied_unverified','verified') and oid not in approved:error(f'{oid}: missing matching approval')
        if new=='preflight_passed':
            if any(states.get(x)!='verified' for x in graph[oid]):error(f'{oid}: dependency not verified')
            gates=ev.get('gates',{})
            if not isinstance(gates,dict) or any(gates.get(k) is not True for k in ('ownership','visibility','dependency','collision','sync','current_state','authorization')):error(f'{oid}: recorded preflight gates not all true')
            before=e.get('observed_before')
            if not isinstance(before,dict) or not before:error(f'{oid}: missing preflight observation')
            elif op.get('action')!='create_folder' and (before.get('file_id')!=op.get('file_id') or sorted(before.get('parent_ids') or [])!=sorted(op.get('expected_source_parents') or []) or before.get('name')!=op.get('expected_name') or (op.get('expected_hash') is not None and before.get('sha256')!=op.get('expected_hash')) or (op.get('expected_modified') is not None and before.get('modified_at')!=op.get('expected_modified')) or (op.get('expected_size_bytes') is not None and before.get('size_bytes')!=op.get('expected_size_bytes'))):error(f'{oid}: preflight source changed')
            if op.get('keep_id') and ev.get('canonical_preserved') is not True:error(f'{oid}: canonical preservation unconfirmed')
        if new=='in_flight':attempted.add(oid)
        if new=='applied_unverified':
            if ev.get('success_receipt') is not True:error(f'{oid}: missing success receipt')
            else:success_receipt.add(oid)
        if new in ('reconciled_not_applied','reconciled_at_target','failed') and ev.get('live_reconciled') is not True:error(f'{oid}: missing live reconciliation')
        if new in ('reconciled_not_applied','failed') and op.get('action')!='create_folder':
            b=e.get('observed_after')
            if not isinstance(b,dict) or b.get('file_id')!=op.get('file_id') or sorted(b.get('parent_ids') or [])!=sorted(op.get('expected_source_parents') or []) or b.get('name')!=op.get('expected_name') or (op.get('expected_hash') is not None and b.get('sha256')!=op.get('expected_hash')):error(f'{oid}: not-applied state not supported by source readback')
        if new=='satisfied_unattributed':
            b=e.get('observed_after');action=op.get('action');target=op.get('target_parent') or verified_folders.get(op.get('target_folder_key'))
            if not isinstance(b,dict) or ev.get('live_reconciled') is not True or ev.get('readback') is not True:error(f'{oid}: missing already-at-target readback')
            elif action in ('move','quarantine') and (b.get('file_id')!=op.get('file_id') or set(b.get('parent_ids') or [])!={target} or b.get('name')!=op.get('expected_name') or (op.get('expected_hash') is not None and b.get('sha256')!=op.get('expected_hash'))):error(f'{oid}: already-at-target mismatch')
            elif action=='rename' and (b.get('file_id')!=op.get('file_id') or b.get('name')!=op.get('target_name') or sorted(b.get('parent_ids') or [])!=sorted(op.get('expected_source_parents') or []) or (op.get('expected_hash') is not None and b.get('sha256')!=op.get('expected_hash'))):error(f'{oid}: already-renamed mismatch')
            elif action not in ('move','quarantine','rename'):error(f'{oid}: unattributed disposition not supported; hold for explicit review')
            if isinstance(b,dict) and op.get('expected_size_bytes') is not None and b.get('size_bytes')!=op.get('expected_size_bytes'):error(f'{oid}: already-at-target size mismatch')
        if new=='verified':
            after=e.get('observed_after');gates=ev.get('gates',{})
            if oid not in attempted or (oid not in success_receipt and ev.get('attributed_attempt') is not True):error(f'{oid}: result not attributed to an attempt')
            if not isinstance(after,dict) or ev.get('readback') is not True or not isinstance(gates,dict) or any(gates.get(k) is not True for k in ('ownership','visibility','dependency')):error(f'{oid}: missing readback evidence')
            else:
                action=op.get('action');fid=op.get('file_id')
                if action!='create_folder' and after.get('file_id')!=fid:error(f'{oid}: readback identity mismatch')
                if action in ('move','quarantine'):
                    target=op.get('target_parent') or verified_folders.get(op.get('target_folder_key'))
                    if not target or set(after.get('parent_ids') or [])!={target} or after.get('name')!=op.get('expected_name'):error(f'{oid}: move readback mismatch')
                elif action=='rename' and (after.get('name')!=op.get('target_name') or sorted(after.get('parent_ids') or [])!=sorted(op.get('expected_source_parents') or [])):error(f'{oid}: rename readback mismatch')
                elif action=='trash' and after.get('trashed') is not True:error(f'{oid}: trash readback not established')
                elif action=='create_folder':
                    if not valid_id(after.get('file_id')) or after.get('name')!=op.get('target_name') or set(after.get('parent_ids') or [])!={op.get('target_parent')}:error(f'{oid}: creation readback mismatch')
                    else:verified_folders[op.get('folder_key')]=after['file_id']
                elif action=='frontmatter_patch' and ev.get('body_unchanged') is not True:error(f'{oid}: body preservation unconfirmed')
                if action in ('move','rename','quarantine','trash') and op.get('expected_size_bytes') is not None and after.get('size_bytes')!=op.get('expected_size_bytes'):error(f'{oid}: size mismatch')
                if action in ('move','rename','quarantine','trash') and op.get('expected_hash') is not None and after.get('sha256')!=op.get('expected_hash'):error(f'{oid}: content hash mismatch')
                if op.get('keep_id') and ev.get('canonical_preserved') is not True:error(f'{oid}: canonical readback missing')
        states[oid]=new
    if checkpoint is not None:
        if not isinstance(checkpoint,dict):error('invalid checkpoint')
        else:
            if checkpoint.get('last_event_id')!=last_event:error('checkpoint last event mismatch')
            pending=checkpoint.get('pending_operation_ids')
            expected={k for k,v in states.items() if v not in TERMINAL}
            if not isinstance(pending,list) or set(pending)!=expected:error('checkpoint pending set mismatch')
            if checkpoint.get('incomplete_scan_ref') and checkpoint.get('watermark_advanced') is not False:error('incomplete scan cannot advance watermark')
    warnings.append('Structural integrity only; records may be false, incomplete, stale or lack actual consent. Verify live and never execute from this result alone.')
    return {'valid':not errors,'errors':errors,'warnings':warnings,'states':states,'approved_count':len(approved),'verified_count':sum(v=='verified' for v in states.values()) if not errors else 0,'recorded_verified_count':sum(v=='verified' for v in states.values()),'pending_count':sum(v not in TERMINAL for v in states.values())}

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('plan');p.add_argument('--approvals');p.add_argument('--journal');p.add_argument('--checkpoint');p.add_argument('--policy');p.add_argument('--digest-only',action='store_true',help='print computed digests, never create approval records');a=p.parse_args()
    try:
        plan=load(a.plan)
        if a.digest_only:
            print(json.dumps({'operations':{o['operation_id']:digest(o,'operation_digest') for o in plan['operations']},'plan_digest_with_current_operation_digests':digest(plan,'plan_digest')},indent=2));return 0
        out=validate(plan,loadl(a.approvals),loadl(a.journal),load(a.checkpoint) if a.checkpoint else None,load(a.policy) if a.policy else None)
    except (ValueError,TypeError,KeyError,AttributeError,OSError,RecursionError) as e:out={'valid':False,'errors':[str(e)]}
    print(json.dumps(out,ensure_ascii=False,indent=2));return 0 if out['valid'] else 2
if __name__=='__main__':sys.exit(main())
