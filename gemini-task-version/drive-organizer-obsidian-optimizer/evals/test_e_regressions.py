import json
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parent.parent / 'scripts'
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

from checkpoint_manager import commit_page, recover_shard
from drive_audit import merge_workers
from inventory_common import normalize, read_inventory, record_digest
from inventory_stats import evaluate_scan_coverage
from validate_ledger import digest, validate


def _rec(fid='a', **kw):
    return {
        'id': fid,
        'title': f'{fid}.txt',
        'mimeType': 'text/plain',
        'fileSize': 10,
        'parentId': 'root',
        'owner': 'me',
        'trashed': False,
        **kw,
    }


def _cp(sd, inc, out, records, **kwargs):
    return commit_page(
        sd,
        scan_id=kwargs.pop('scan_id', 's1'),
        shard_id=kwargs.pop('shard_id', 'a'),
        account=kwargs.pop('account', 'me'),
        connector=kwargs.pop('connector', 'c'),
        query=kwargs.pop('query', 'q'),
        page_size=kwargs.pop('page_size', 50),
        generation=kwargs.pop('generation', 1),
        in_cursor=inc,
        out_cursor=out,
        records=records,
        **kwargs,
    )


class R3RegressionAndIntegrationTests(unittest.TestCase):
    def test_t1_merge_manifest_read_strict_and_sidecar_tamper(self):
        with tempfile.TemporaryDirectory() as d:
            sd = Path(d)
            scan_p = sd / 'scan.json'
            scan_p.write_text(json.dumps({
                'scan_id': 's1', 'account': 'me',
                'expected_shards': ['a', 'b'], 'completed_shards': ['a', 'b'],
                'scope': {'root_id': 'root'}, 'exclusions': [], 'queue': [], 'failures': [], 'per_folder_cursor': {},
                'visited_ids': ['root', 'fld1'], 'completeness': 'complete',
            }), encoding='utf-8')
            _cp(sd, None, None, [
                _rec('f1', sha256='1' * 64),
                _rec('fld1', title='Target', mimeType='application/vnd.google-apps.folder'),
            ], shard_id='a')
            _cp(sd, None, None, [_rec('c1'), _rec('c1', owner='school')], shard_id='b')

            res = merge_workers([sd / 'part_a.jsonl', sd / 'part_b.jsonl'], out_dir=sd / 'out', me='me', scan_path=scan_p)
            canonical = Path(res['canonical_inventory_path'])
            manifest = json.loads(Path(res['manifest_path']).read_text(encoding='utf-8'))
            self.assertEqual(manifest['provenance'], 'verified_worker_parts')
            self.assertEqual(manifest['integrity'], 'has_unresolved_conflicts')
            self.assertIn('c1', manifest['conflicting_ids'])

            # Missing conflicts.json must fail manifest verification
            (sd / 'out/conflicts.json').unlink()
            _, d_missing = read_inventory(canonical, me='me')
            self.assertEqual(d_missing['integrity'], 'manifest_or_sidecar_invalid')
            self.assertFalse(d_missing['manifest_verified'])

    def test_t2_unscoped_merge_provenance_and_digest_tamper(self):
        with tempfile.TemporaryDirectory() as d:
            sd = Path(d)
            part = sd / 'part_a.jsonl'
            part.write_text(json.dumps(_rec('f1')) + '\n', encoding='utf-8')
            res = merge_workers([part], out_dir=sd / 'out', me='me', scan_path=None)
            manifest = json.loads(Path(res['manifest_path']).read_text(encoding='utf-8'))
            self.assertEqual(manifest['provenance'], 'legacy_unverified')

            # Tamper canonical_inventory.jsonl after merge
            canonical = Path(res['canonical_inventory_path'])
            canonical.write_text(canonical.read_text(encoding='utf-8').replace('"size_bytes":10', '"size_bytes":99'), encoding='utf-8')
            _, d_tampered = read_inventory(canonical, me='me')
            self.assertEqual(d_tampered['integrity'], 'manifest_or_sidecar_invalid')
            self.assertFalse(d_tampered['input_integrity_ok'])

    def test_t3_first_page_crash_recover_reacquire_flow(self):
        with tempfile.TemporaryDirectory() as d:
            sd = Path(d) / 'first'
            sd.mkdir()
            (sd / 'part_a.jsonl').write_text(json.dumps(_rec('uncommitted')) + '\n{"broken":', encoding='utf-8')
            r1 = recover_shard(sd, 'a')
            self.assertGreater(r1['rolled_back_uncommitted_bytes'], 0)
            self.assertEqual(r1['valid_commits'], 0)
            self.assertIsNone(r1['integrity_error'])

            c1 = _cp(sd, None, 't1', [_rec('f1')])
            self.assertEqual(c1['status'], 'committed')
            c2 = _cp(sd, 't1', None, [_rec('f2')])
            self.assertTrue(c2['terminal'])
            r2 = recover_shard(sd, 'a')
            self.assertIsNone(r2['integrity_error'])
            self.assertEqual(r2['valid_commits'], 2)
            self.assertEqual(r2['completeness'], 'complete')

    def test_t4_zero_commit_corrupt_journal_and_orphan_part(self):
        with tempfile.TemporaryDirectory() as d:
            sd = Path(d) / 'corrupt0'
            sd.mkdir()
            (sd / 'part_a.jsonl').write_text(json.dumps(_rec('orphan')) + '\n', encoding='utf-8')
            (sd / 'page_commits_a.jsonl').write_text('{"commit_id":', encoding='utf-8')
            r1 = recover_shard(sd, 'a')
            self.assertTrue(r1['corrupt_commit_tail_repaired'])
            self.assertGreater(r1['rolled_back_uncommitted_bytes'], 0)
            self.assertEqual(r1['valid_commits'], 0)
            c1 = _cp(sd, None, None, [_rec('f1')])
            self.assertTrue(c1['terminal'])
            self.assertIsNone(recover_shard(sd, 'a')['integrity_error'])

    def test_t5_missing_journal_with_checkpoint_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            sd = Path(d)
            _cp(sd, None, None, [_rec('f1')])
            (sd / 'page_commits_a.jsonl').unlink()
            scan_p = sd / 'scan.json'
            scan_p.write_text(json.dumps({'scan_id': 's1', 'account': 'me'}), encoding='utf-8')
            with self.assertRaises(ValueError):
                merge_workers([sd / 'part_a.jsonl'], out_dir=sd / 'out', me='me', scan_path=scan_p)

    def test_t6_journal_cross_scan_and_cross_account_without_checkpoint(self):
        with tempfile.TemporaryDirectory() as d:
            sd = Path(d)
            _cp(sd, None, None, [_rec('f1')], scan_id='foreign')
            (sd / 'checkpoint_a.json').unlink()
            scan_p = sd / 'scan.json'
            scan_p.write_text(json.dumps({'scan_id': 's1', 'account': 'me'}), encoding='utf-8')
            with self.assertRaises(ValueError):
                merge_workers([sd / 'part_a.jsonl'], out_dir=sd / 'out', me='me', scan_path=scan_p)

    def test_t7_missing_and_non_terminal_worker_coverage_partial(self):
        with tempfile.TemporaryDirectory() as d:
            sd = Path(d)
            _cp(sd, None, 't1', [_rec('f1')], shard_id='a')
            scan_p = sd / 'scan.json'
            scan_data = {
                'scan_id': 's1', 'account': 'me',
                'scope': {'root_id': 'root'}, 'exclusions': [], 'queue': [], 'failures': [], 'per_folder_cursor': {},
                'visited_ids': ['root'], 'completeness': 'complete',
                'expected_shards': ['a', 'b'], 'completed_shards': ['a', 'b'],
            }
            scan_p.write_text(json.dumps(scan_data), encoding='utf-8')
            res = merge_workers([sd / 'part_a.jsonl'], out_dir=sd / 'out', me='me', scan_path=scan_p)
            rows, diag = read_inventory(res['canonical_inventory_path'], me='me')
            cov = evaluate_scan_coverage(rows, diag, scan_data)
            self.assertEqual(cov['coverage'], 'partial_or_unknown')

    def test_t8_duplicate_shard_id_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            sd = Path(d)
            d1, d2 = sd / 'd1', sd / 'd2'
            _cp(d1, None, None, [_rec('f1')], shard_id='a')
            _cp(d2, None, None, [_rec('f2')], shard_id='a')
            scan_p = sd / 'scan.json'
            scan_p.write_text(json.dumps({'scan_id': 's1', 'account': 'me'}), encoding='utf-8')
            with self.assertRaises(ValueError):
                merge_workers([d1 / 'part_a.jsonl', d2 / 'part_a.jsonl'], out_dir=sd / 'out', me='me', scan_path=scan_p)

    def test_t9_strict_unknown_trashed_missing_target_and_broken_ancestor(self):
        policy = {'version': 'v1', 'permitted_actions': ['move', 'create_folder'], 'disposition': 'keep', 'personal_account_priority': True, 'account_roles': {'me': 'personal_managed'}, 'excluded_roots': ['excl']}
        rr = [
            normalize({'id': 'f1', 'title': 'f1.txt', 'mimeType': 'text/plain', 'fileSize': 10, 'parentId': 'mid', 'owner': 'me'}, me='me'),
            normalize({'id': 'fld_unk', 'title': 'fld', 'mimeType': 'application/vnd.google-apps.folder', 'parentId': 'root', 'owner': 'me'}, me='me'),
        ]
        op = {'operation_id': 'M1', 'action': 'move', 'file_id': 'f1', 'expected_source_parents': ['mid'], 'expected_name': 'f1.txt', 'target_parent': 'missing_target', 'conditions': [], 'depends_on': [], 'evidence': {}, 'eligibility': 'eligible'}
        op['operation_digest'] = digest(op, 'operation_digest')
        plan = {'schema_version': 3, 'plan_id': 'p1', 'revision': 1, 'policy_version': 'v1', 'policy_digest': digest(policy, 'policy_digest'), 'inventory_ref': 'inv', 'inventory_digest': record_digest(rr), 'operations': [op], 'groups': []}
        plan['plan_digest'] = digest(plan, 'plan_digest')
        res = validate(plan, policy_record=policy, inventory_rows=rr, inventory_digest=record_digest(rr), strict=True)
        self.assertFalse(res['valid'])
        self.assertTrue(any('trashed=None' in e for e in res['errors']))
        self.assertTrue(any('unverified ancestor' in e for e in res['errors']))
        self.assertTrue(any('missing from verified inventory' in e for e in res['errors']))

    def test_t10_strict_duplicate_sha256_isolated_with_valid_folder(self):
        policy = {'version': 'v1', 'permitted_actions': ['quarantine'], 'disposition': 'quarantine', 'personal_account_priority': True, 'account_roles': {'me': 'personal_managed'}, 'excluded_roots': ['excl']}
        rr = [
            normalize(_rec('a', sha256='b' * 64), me='me'),
            normalize(_rec('keep', sha256='c' * 64), me='me'),
            normalize(_rec('q_fld', mimeType='application/vnd.google-apps.folder'), me='me'),
        ]
        op = {
            'operation_id': 'Q1', 'action': 'quarantine', 'file_id': 'a',
            'expected_source_parents': ['root'], 'expected_name': 'a.txt', 'target_parent': 'q_fld',
            'reason_kind': 'duplicate', 'keep_id': 'keep', 'expected_hash': 'a' * 64,
            'evidence': {'raw_sha256': 'a' * 64, 'keep_sha256': 'a' * 64, 'file_size_bytes': 10, 'keep_size_bytes': 10, 'keep_observation': {'file_id': 'keep'}},
            'conditions': [], 'depends_on': [], 'eligibility': 'eligible',
        }
        op['operation_digest'] = digest(op, 'operation_digest')
        plan = {'schema_version': 3, 'plan_id': 'p1', 'revision': 1, 'policy_version': 'v1', 'policy_digest': digest(policy, 'policy_digest'), 'inventory_ref': 'inv', 'inventory_digest': record_digest(rr), 'operations': [op], 'groups': []}
        plan['plan_digest'] = digest(plan, 'plan_digest')
        res = validate(plan, policy_record=policy, inventory_rows=rr, inventory_digest=record_digest(rr), strict=True)
        self.assertFalse(res['valid'])
        self.assertTrue(any('sha256/size_bytes' in e for e in res['errors']))


    def test_t11_validate_cli_strict_rejects_broken_manifest_and_ckpt_only_commit(self):
        import subprocess
        with tempfile.TemporaryDirectory() as d:
            sd = Path(d)
            # 1. checkpoint-only (journal & part missing) must fail commit_page via missing_journal
            _cp(sd / 'ckpt_only', None, None, [_rec('f1')])
            (sd / 'ckpt_only/page_commits_a.jsonl').unlink()
            (sd / 'ckpt_only/part_a.jsonl').unlink()
            cp_res = _cp(sd / 'ckpt_only', None, None, [_rec('f2')])
            self.assertEqual(cp_res['status'], 'integrity_error')
            self.assertEqual(cp_res['error'], 'missing_journal')

            # 2. validate_ledger.py --strict rejects canonical_inventory.jsonl if conflicts.json is deleted
            _cp(sd / 'sh', None, None, [_rec('f1', sha256='1'*64), _rec('fld1', title='T', mimeType='application/vnd.google-apps.folder')])
            scan_p = sd / 'scan.json'
            scan_p.write_text(json.dumps({'scan_id': 's1', 'account': 'me', 'expected_shards': ['a']}), encoding='utf-8')
            m = merge_workers([sd / 'sh/part_a.jsonl'], out_dir=sd / 'out', me='me', scan_path=scan_p)
            policy = {'version': 'v1', 'permitted_actions': ['move'], 'disposition': 'keep', 'personal_account_priority': True, 'account_roles': {'me': 'personal_managed'}, 'excluded_roots': ['excl']}
            op = {'operation_id': 'M1', 'action': 'move', 'file_id': 'f1', 'expected_source_parents': ['root'], 'expected_name': 'f1.txt', 'target_parent': 'fld1', 'conditions': [], 'depends_on': [], 'evidence': {}, 'eligibility': 'eligible'}
            op['operation_digest'] = digest(op, 'operation_digest')
            plan = {'schema_version': 3, 'plan_id': 'p1', 'revision': 1, 'policy_version': 'v1', 'policy_digest': digest(policy, 'policy_digest'), 'inventory_ref': 'inv', 'inventory_digest': m['telemetry']['inventory_digest'], 'operations': [op], 'groups': []}
            plan['plan_digest'] = digest(plan, 'plan_digest')
            (sd / 'policy.json').write_text(json.dumps(policy), encoding='utf-8')
            (sd / 'plan.json').write_text(json.dumps(plan), encoding='utf-8')
            (sd / 'out/conflicts.json').unlink()
            r_val = subprocess.run([
                sys.executable, str(SCRIPTS / 'validate_ledger.py'), str(sd / 'plan.json'),
                '--policy', str(sd / 'policy.json'), '--inventory', m['canonical_inventory_path'], '--strict',
            ], capture_output=True, text=True)
            self.assertEqual(r_val.returncode, 2)
            self.assertIn('manifest_or_sidecar_invalid', r_val.stdout)

if __name__ == '__main__':
    unittest.main(verbosity=2)
