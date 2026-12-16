"""Synthetic local unit/regression checks. No live connector, no account data."""
import unittest,tempfile,json,csv,sys,copy
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
from inventory_common import read_inventory,normalize
from find_candidates import analyze
from inventory_stats import summarize,add_disposition_estimates
from validate_ledger import digest,validate

def row(i,n='a.mp3',size=100,**kw):return {'file_id':i,'name':n,'mime':'audio/mpeg','parent_ids':['p'],'size_bytes':size,'modified_at':'2026-01-01T00:00:00Z',**kw}
def data(rs):
    with tempfile.TemporaryDirectory() as d:
        p=Path(d)/'data.jsonl';p.write_text('\n'.join(json.dumps(r,ensure_ascii=False) for r in rs));return read_inventory(p)

def plan():
    o={'operation_id':'M1','action':'move','file_id':'file-01','expected_source_parents':['p'],'expected_name':'a','expected_modified':'2026-01-01T00:00:00Z','expected_hash':'a'*64,'target_parent':'q','conditions':[],'depends_on':[],'evidence':{},'eligibility':'eligible'}
    o['operation_digest']=digest(o,'operation_digest');p={'schema_version':3,'plan_id':'p1','revision':1,'policy_version':'v1','inventory_ref':'inventory.jsonl','operations':[o],'groups':[]};p['plan_digest']=digest(p,'plan_digest');return p

def approval(p):return {'plan_id':p['plan_id'],'revision':p['revision'],'plan_digest':p['plan_digest'],'policy_version':p['policy_version'],'operation_ids':['M1'],'operation_digests':{'M1':p['operations'][0]['operation_digest']},'approval_ref':'synthetic-user-confirmation','recorded_at':'2026-01-01T00:00:00Z','conditions':[]}
def events(p):
    before={'file_id':'file-01','name':'a','parent_ids':['p'],'sha256':'a'*64,'modified_at':'2026-01-01T00:00:00Z'};after={**before,'parent_ids':['q']};gates={k:True for k in ('ownership','visibility','dependency','collision','sync','current_state','authorization')}; transitions=[('planned','approved',{}),('approved','preflight_passed',{'gates':gates}),('preflight_passed','in_flight',{}),('in_flight','applied_unverified',{'success_receipt':True}),('applied_unverified','verified',{'readback':True,'gates':gates})];return [{'event_id':str(i),'plan_id':p['plan_id'],'revision':p['revision'],'operation_id':'M1','previous_state':old,'next_state':new,'timestamp':'2026-01-01T00:00:00Z','evidence':ev,'observed_before':before,'observed_after':after} for i,(old,new,ev) in enumerate(transitions)]
class Tests(unittest.TestCase):
    def test_cross_mime_date_size(self):
        rows,d=data([row('a','a'),row('b','b'),row('c','c',modified_at='new'),row('d','d',mime='text/plain',modified_at='new')]);o=analyze(rows,d);self.assertIn(['a','b','c','d'],o['groups']['Z'])
    def test_hash_and_conflicts(self):
        rows,d=data([row('a',sha256='a'*64),row('b',sha256='A'*64),row('c',sha256='b'*64),row('d',sha256='b'*64,size=200),row('e',sha256=''),row('f',sha256='')]);o=analyze(rows,d);self.assertEqual(o['groups']['SHA256'],[['a','b']]);self.assertEqual(o['diagnostics']['sha_conflicts'],[['c','d']])
    def test_full_ids_conflict(self):
        r=row('same-prefix-a');rows,d=data([r,r,row('same-prefix-b'),row('other'),row('other',size=12)]);self.assertEqual(len(rows),2);self.assertEqual(d['conflicting_ids'],['other']);self.assertFalse(d['input_integrity_ok'])
    def test_quoted_tsv(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'i.tsv'
            with p.open('w',newline='',encoding='utf-8') as f: w=csv.writer(f,delimiter='\t');w.writerow(['id','title','mimeType','size','modifiedTime','parentId']);w.writerow(['a','foo\tbar\nbaz','mp3','001','t','p'])
            rows,d=read_inventory(p);self.assertEqual(rows[0]['name'],'foo\tbar\nbaz');self.assertEqual(rows[0]['size_bytes'],1)
    def test_bins(self):
        rows,d=data([row(str(i),size=n) for i,n in enumerate([100000000,50000000,10000000,1000000,0,None,-1])]+[row('folder',mime='folder',size=10),row('shortcut',mime='shortcut',size=10)]);o=summarize(rows,d);self.assertEqual([b['count'] for b in o['bins']],[1,1,1,1,1]);self.assertEqual(o['unknown_size_count'],2);self.assertEqual(o['logical_bytes'],161000000);self.assertIsNone(o['actual_freed_bytes'])
    def test_unknown_owner(self):
        r=normalize(row('x'));self.assertEqual(r['owner_status'],'unknown')
    def test_compare_budget(self):
        rows,d=data([row(str(i),'file'+str(i)) for i in range(401)]);o=analyze(rows,d,10);self.assertTrue(o['diagnostics']['similarity_skipped'])
    def test_similarity_edges(self):
        rows,d=data([row('a','abcdefghij_v1.md'),row('b','abcdefghiX_v2.md'),row('c','abcdefghYX_v3.md')]);o=analyze(rows,d);self.assertEqual({tuple(e['ids']) for e in o['similarity_edges']},{('a','b'),('b','c')})
    def test_folder_no_doublecount(self):
        rs=[]
        for i in range(5):
            for p in ('x','y'):
                rs.append(row(f'{p}{i}',f'file{i}',size=100+i,parent_ids=[p]))
        rows,d=data(rs);o=analyze(rows,d);self.assertEqual(o['folder_duplicates'][0]['unique_evidence_count'],5)
    def test_vault_scope(self):
        rows,d=data([row('a','README#.md',mime='text/markdown'),row('b','note#.md',mime='text/markdown',parent_ids=['vault'])]);o=analyze(rows,d,vault_ids=['vault']);self.assertEqual([x['id'] for x in o['naming'] if 'vault_name_characters' in x['issues']],['b'])
    def test_valid_journal(self):
        p=plan();o=validate(p,[approval(p)],events(p));self.assertTrue(o['valid'],o);self.assertEqual(o['verified_count'],1)
    def test_stale_approval(self):
        p=plan();a=approval(p);a['revision']=2;self.assertFalse(validate(p,[a],events(p))['valid'])
    def test_wrong_target(self):
        p=plan();es=events(p);es[-1]['observed_after']['parent_ids']=['wrong'];self.assertFalse(validate(p,[approval(p)],es)['valid'])
    def test_missing_approval(self):
        p=plan();self.assertFalse(validate(p,[],events(p))['valid'])
    def test_repeat_verified(self):
        p=plan();es=events(p);es.append({**es[2],'event_id':'new'});self.assertFalse(validate(p,[approval(p)],es)['valid'])
    def test_watermark(self):
        p=plan();cp={'last_event_id':None,'pending_operation_ids':['M1'],'incomplete_scan_ref':'scan.json','watermark_advanced':True};self.assertFalse(validate(p,[],[],cp)['valid'])
    def test_unsafe_action(self):
        p=plan();op=p['operations'][0];op['action']='delete_file';op['operation_digest']=digest(op,'operation_digest');p['plan_digest']=digest(p,'plan_digest');self.assertFalse(validate(p)['valid'])
    def test_unknown_result(self):
        p=plan();es=events(p)[:3];es.append({**es[-1],'event_id':'3','previous_state':'in_flight','next_state':'unknown','evidence':{}});out=validate(p,[approval(p)],es);self.assertTrue(out['valid']);self.assertEqual(out['verified_count'],0);self.assertEqual(out['pending_count'],1)
    def test_already_at_target_not_execution(self):
        p=plan();e=events(p)[-1];e.update(event_id='existing',previous_state='planned',next_state='satisfied_unattributed',evidence={'live_reconciled':True,'readback':True});o=validate(p,[],[e]);self.assertTrue(o['valid'],o);self.assertEqual(o['verified_count'],0);self.assertEqual(o['states']['M1'],'satisfied_unattributed')
    def test_policy_blocks_action(self):
        p=plan();self.assertFalse(validate(p,policy_record={'version':'v1','permitted_actions':[],'disposition':'keep'})['valid'])
    def test_disposition_estimate_is_not_quota(self):
        p=plan();op=p['operations'][0];op.update(action='quarantine',reason_kind='duplicate',keep_id='keep-01',evidence={'raw_sha256':'a'*64,'keep_sha256':'a'*64,'file_size_bytes':100,'keep_size_bytes':100,'keep_observation':{'file_id':'keep-01'}});op['operation_digest']=digest(op,'operation_digest');p['plan_digest']=digest(p,'plan_digest')
        rows,d=data([row('file-01',sha256='a'*64,owner_status='managed'),row('keep-01',sha256='a'*64,owner_status='managed')]);o=summarize(rows,d);add_disposition_estimates(o,rows,p);self.assertEqual(o['duplicate_potential_bytes'],100);self.assertIsNone(o['actual_freed_bytes']);self.assertEqual(o['isolated_bytes'],0)
    def test_no_canonical_disposal(self):
        p=plan();op=p['operations'][0];op.update(action='quarantine',reason_kind='explicit_isolation',keep_id='file-02');op['operation_digest']=digest(op,'operation_digest');other={**op,'operation_id':'M2','file_id':'file-02','keep_id':'file-01'};other['operation_digest']=digest(other,'operation_digest');p['operations'].append(other);p['plan_digest']=digest(p,'plan_digest');self.assertFalse(validate(p)['valid'])
    def test_compound_extension(self):
        from find_candidates import split
        self.assertEqual(split('backup.tar.gz'),('backup','.tar.gz'))
if __name__=='__main__':unittest.main(verbosity=2)
