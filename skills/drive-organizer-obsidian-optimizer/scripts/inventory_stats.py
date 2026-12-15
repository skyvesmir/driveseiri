#!/usr/bin/env python3
"""Exact integer logical-byte counts for an observed inventory, not quota usage."""
import argparse,json,sys
from validate_ledger import validate,load,loadl
from inventory_common import read_inventory,real,binary,FOLDER,SHORTCUT

def summarize(rows,diag,thresholds=(100,50,10,1),unit='MB',scan=None):
    scale=1000000 if unit=='MB' else 1048576
    cuts=[x*scale for x in thresholds]; bins=[{'lower_bytes':lo,'upper_bytes':hi,'count':0,'bytes':0} for lo,hi in zip(cuts+[0],[None]+cuts)]
    owners={k:{'count':0,'known_size_count':0,'unknown_size_count':0,'bytes':0} for k in ('managed','other','unknown')}
    native={'count':0,'known_size_count':0,'bytes':0}; known=unknown=total=0
    for r in rows:
        if not real(r):continue
        n=r['size_bytes']; o=owners[r['owner_status']];o['count']+=1
        if not binary(r):native['count']+=1
        if n is None:unknown+=1;o['unknown_size_count']+=1;continue
        known+=1;total+=n;o['known_size_count']+=1;o['bytes']+=n
        if not binary(r):native['known_size_count']+=1;native['bytes']+=n
        b=next(x for x in bins if n>=x['lower_bytes'] and (x['upper_bytes'] is None or n<x['upper_bytes']))
        b['count']+=1;b['bytes']+=n
    coverage='unknown'; reasons=[]
    if scan is not None:
        if not isinstance(scan,dict):raise ValueError('scan must be an object')
        if scan.get('completeness')=='complete' and not any(scan.get(k) for k in ('queue','failures','per_folder_cursor')) and all(k in scan for k in ('scope','exclusions','queue','failures','per_folder_cursor')):coverage='reported_complete_scope'
        else:coverage='partial_or_unknown';reasons.append('scan not confirmed complete')
    if not diag['input_integrity_ok']:coverage='partial_or_unknown';reasons.append('input conflicts or invalid records')
    return {'unit':unit,'file_count':known+unknown,'known_size_count':known,'unknown_size_count':unknown,'logical_bytes':total,'folder_count':sum(r['mime']==FOLDER for r in rows),'shortcut_count':sum(r['mime']==SHORTCUT for r in rows),'bins':bins,'owners':owners,'native':native,'coverage':coverage,'coverage_notes':reasons,'exclusions':scan.get('exclusions',[]) if isinstance(scan,dict) else None,'diagnostics':diag,'actual_quota_bytes':None,'actual_freed_bytes':None,'duplicate_potential_bytes':None,'isolated_bytes':None}

def add_disposition_estimates(out,rows,plan,approvals=(),journal=(),policy=None):
    """Conditional recorded logical bytes, never proof of released quota."""
    result=validate(plan,approvals,journal,policy_record=policy)
    if not result['valid']:
        out['disposition_estimates']={'status':'invalid_ledger','errors':result['errors']};return
    if not out['diagnostics']['input_integrity_ok']:
        out['disposition_estimates']={'status':'invalid_inventory'};return
    byid={r['file_id']:r for r in rows};proposed={};isolated={};skipped=[]
    for op in plan['operations']:
        if op['action'] not in ('quarantine','trash'):continue
        ident=op.get('file_id');r=byid.get(ident);k=byid.get(op.get('keep_id'));state=result['states'][op['operation_id']]
        if not r or not real(r) or r['owner_status']!='managed' or r['size_bytes'] is None or r['sha256']!=op.get('expected_hash'):
            skipped.append(op['operation_id']);continue
        if state=='verified' and op['action']=='quarantine':isolated[ident]=r['size_bytes'];continue
        if op.get('reason_kind')!='duplicate' or op.get('eligibility')!='eligible' or state not in ('planned','approved','preflight_passed','reconciled_not_applied'):continue
        if not k or not binary(r) or not binary(k) or k['owner_status']!='managed' or not r['sha256'] or k['sha256']!=r['sha256'] or k['size_bytes']!=r['size_bytes']:
            skipped.append(op['operation_id']);continue
        proposed[ident]=r['size_bytes']
    out['duplicate_potential_bytes']=sum(proposed.values());out['isolated_bytes']=sum(isolated.values());out['disposition_estimates']={'status':'recorded_logical_bytes_only','proposed_ids':sorted(proposed),'isolated_ids':sorted(isolated),'skipped_operations':skipped,'note':'Not quota, not proof of current isolation or safe disposal; only eligible managed binary duplicates with matching retained managed copy are estimated.'}

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('inventory');p.add_argument('--me');p.add_argument('--unit',choices=['MB','MiB'],default='MB');p.add_argument('--thresholds',default='100,50,10,1');p.add_argument('--scan');p.add_argument('--plan');p.add_argument('--approvals');p.add_argument('--journal');p.add_argument('--policy');a=p.parse_args()
    try:
        t=[int(x) for x in a.thresholds.split(',')]
        if not t or t!=sorted(set(t),reverse=True) or min(t)<=0:raise ValueError('thresholds must be distinct positive integers in descending order')
        rows,d=read_inventory(a.inventory,a.me)
        scan=None
        if a.scan:
            with open(a.scan,encoding='utf-8') as f:scan=json.load(f)
    except (ValueError,OSError) as e:p.error(str(e))
    out=summarize(rows,d,t,a.unit,scan)
    if a.plan:
        try:add_disposition_estimates(out,rows,load(a.plan),loadl(a.approvals),loadl(a.journal),load(a.policy) if a.policy else None)
        except (ValueError,TypeError,KeyError,AttributeError,OSError,RecursionError) as e:out['disposition_estimates']={'status':'invalid_ledger','errors':[str(e)]}
    elif a.approvals or a.journal or a.policy:p.error('--plan required for disposition estimates')
    print(json.dumps(out,ensure_ascii=False,indent=2));return 0 if d['input_integrity_ok'] and not out.get('disposition_estimates',{}).get('status','').startswith('invalid') else 2
if __name__=='__main__':sys.exit(main())
