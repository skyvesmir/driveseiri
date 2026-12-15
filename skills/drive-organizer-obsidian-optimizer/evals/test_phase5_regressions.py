"""Additional adversarial regressions found during phase 5; synthetic only."""
import unittest
from test_scripts import row,data,plan,approval,events
from find_candidates import analyze
from validate_ledger import validate,digest

def redigest(p):
    for o in p['operations']:o['operation_digest']=digest(o,'operation_digest')
    p['plan_digest']=digest(p,'plan_digest')
    return p

class RegressionTests(unittest.TestCase):
    def test_known_different_hashes_not_folder_evidence(self):
        rs=[row(f'{p}{i}',f'f{i}',size=100+i,parent_ids=[p],sha256=hex(i*2+(p=='y'))[2:].zfill(64)) for i in range(5) for p in ('x','y')]
        rows,d=data(rs); self.assertEqual(analyze(rows,d)['folder_duplicates'],[])
    def test_resolved_size_group_no_hash_lookup(self):
        rows,d=data([row('a','a',sha256='a'*64),row('b','b',sha256='b'*64)])
        g=analyze(rows,d)['size_groups'][0];self.assertFalse(g['raw_hash_lookup_needed']);self.assertEqual(g['raw_hash_lookup_ids'],[])
    def test_unhashed_lookup_only(self):
        rows,d=data([row('a','a',sha256='a'*64),row('b','b')]);g=analyze(rows,d)['size_groups'][0];self.assertTrue(g['raw_hash_lookup_needed']);self.assertEqual(g['raw_hash_lookup_ids'],['b'])
    def test_keep_policy_blocks_quarantine(self):
        p=plan();p['operations'][0].update(action='quarantine',reason_kind='explicit_isolation');redigest(p)
        self.assertFalse(validate(p,policy_record={'version':'v1','permitted_actions':['quarantine'],'disposition':'keep'})['valid'])
    def test_direct_excluded_root(self):
        p=plan(); self.assertFalse(validate(p,policy_record={'version':'v1','permitted_actions':['move'],'disposition':'keep','excluded_roots':['p']})['valid'])
    def test_duplicate_keep_identity(self):
        p=plan();p['operations'][0].update(action='quarantine',reason_kind='duplicate',keep_id='keep-01',evidence={'raw_sha256':'a'*64,'keep_sha256':'a'*64,'file_size_bytes':100,'keep_size_bytes':100,'keep_observation':{'file_id':'wrong'}});redigest(p)
        self.assertFalse(validate(p)['valid'])
    def test_preflight_size_change(self):
        p=plan();p['operations'][0]['expected_size_bytes']=100;redigest(p);es=events(p);es[1]['observed_before']['size_bytes']=101
        self.assertFalse(validate(p,[approval(p)],es[:2])['valid'])
    def test_rename_at_target_hash_changed(self):
        p=plan();p['operations'][0].update(action='rename',target_name='b');redigest(p);e=events(p)[-1];e.update(previous_state='planned',next_state='satisfied_unattributed',evidence={'live_reconciled':True,'readback':True},observed_after={'file_id':'file-01','name':'b','parent_ids':['p'],'sha256':'b'*64})
        self.assertFalse(validate(p,[],[e])['valid'])
