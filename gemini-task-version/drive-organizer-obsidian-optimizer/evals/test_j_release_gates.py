import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parents[1] / 'scripts'
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

from checkpoint_manager import commit_page, record_trace
from drive_audit import merge_workers
from inventory_common import read_inventory
from inventory_stats import evaluate_scan_coverage
from validate_ledger import digest, validate


def _rec(fid='f1', parent='root', owner='me', **kw):
    return {
        'id': fid,
        'title': f'{fid}.png',
        'mimeType': 'image/png',
        'fileSize': 100,
        'parentId': parent,
        'owner': owner,
        'trashed': False,
        **kw,
    }


def _scan(**kw):
    return {
        'scan_id': 's1',
        'account': 'me',
        'scope': {'root_id': 'root', 'allowed_parent_ids': ['root'], 'require_explicit_query_scope': True},
        'exclusions': [],
        'queue': [],
        'failures': [],
        'per_folder_cursor': {},
        'visited_ids': ['root'],
        'completeness': 'complete',
        'expected_shards': ['a'],
        'completed_shards': ['a'],
        **kw,
    }


class J1J2AndMutationSafetyGateTests(unittest.TestCase):
    def test_j1_portable_manifest_and_missing_timing_detection(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            sc = _scan()
            sp = p / 'scan.json'
            sp.write_text(json.dumps(sc), encoding='utf-8')
            sd = p / 'state'
            commit_page(sd, scan_id='s1', shard_id='a', account='me', connector='drive:search_files', query="parentId = 'root'", page_size=50, generation=1, in_cursor=None, out_cursor=None, records=[_rec()])
            # One trace with full timing, one without monotonic_ms/start_utc/end_utc
            record_trace(sd, 'a', tool='drive:search_files', phase='completed', execution_mode='sequential', start_utc='2026-12-16T05:00:00Z', end_utc='2026-12-16T05:00:01Z', monotonic_ms=1000.0)
            record_trace(sd, 'a', tool='drive:search_files', phase='completed', execution_mode='sequential')

            m = merge_workers([sd / 'part_a.jsonl'], out_dir=p / 'merged', me='me', scan_path=sp, trace_paths=[sd / 'trace_a.jsonl'], parent_phase_elapsed_sec=12.345)
            man = json.loads(Path(m['manifest_path']).read_text(encoding='utf-8'))
            self.assertEqual(man['canonical_inventory_path'], 'canonical_inventory.jsonl')
            self.assertEqual(man['conflicts_path'], 'conflicts.json')
            self.assertEqual(m['telemetry']['missing_timing_calls_count'], 1)
            self.assertEqual(m['telemetry']['parent_phase_elapsed_sec'], 12.345)

            # Copy merged dir to another path and verify read_inventory still works portably
            moved = p / 'moved_bundle'
            shutil.copytree(p / 'merged', moved)
            rows, diag = read_inventory(moved / 'canonical_inventory.jsonl', 'me')
            cov = evaluate_scan_coverage(rows, diag, sc)
            self.assertTrue(diag['manifest_verified'])
            self.assertTrue(diag['scope_verified'])
            self.assertEqual(cov['coverage'], 'reported_complete_scope')

    def test_j2_parent_elapsed_separated_from_trace_and_cumulative(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            sc = _scan(expected_shards=['a', 'b'], completed_shards=['a', 'b'])
            sp = p / 'scan.json'
            sp.write_text(json.dumps(sc), encoding='utf-8')
            sd = p / 'state'
            commit_page(sd, scan_id='s1', shard_id='a', account='me', connector='drive:search_files', query="parentId = 'root'", page_size=50, generation=1, in_cursor=None, out_cursor=None, records=[_rec('f1')])
            commit_page(sd, scan_id='s1', shard_id='b', account='me', connector='drive:search_files', query="parentId = 'root'", page_size=50, generation=1, in_cursor=None, out_cursor=None, records=[_rec('f2')])
            record_trace(sd, 'a', tool='drive:search_files', phase='completed', execution_mode='parallel', start_utc='2026-12-16T05:00:00Z', end_utc='2026-12-16T05:00:02Z', monotonic_ms=2000.0)
            record_trace(sd, 'b', tool='drive:search_files', phase='completed', execution_mode='parallel', start_utc='2026-12-16T05:00:01Z', end_utc='2026-12-16T05:00:03Z', monotonic_ms=2000.0)

            m = merge_workers([sd / 'part_a.jsonl', sd / 'part_b.jsonl'], out_dir=p / 'merged', me='me', scan_path=sp, trace_paths=[sd / 'trace_a.jsonl', sd / 'trace_b.jsonl'], parent_phase_elapsed_sec=9.876)
            tel = m['telemetry']
            self.assertEqual(tel['cumulative_api_ms'], 4000.0)
            self.assertEqual(tel['trace_span_sec'], 3.0)
            self.assertEqual(tel['phase_wall_clock_sec'], 3.0)
            self.assertEqual(tel['parent_phase_elapsed_sec'], 9.876)
            self.assertEqual(tel['missing_timing_calls_count'], 0)
            self.assertTrue(tel['concurrency_verified'])

    def test_simulated_mutation_safety_gates_final_verification(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            sc = _scan(account='me@gmail')
            sp = p / 'scan.json'
            sp.write_text(json.dumps(sc), encoding='utf-8')
            sd = p / 'state'
            records = [
                _rec('personal_file', parent='root', owner='me@gmail', sha256='a' * 64),
                _rec('dup_personal', parent='root', owner='me@gmail', sha256='a' * 64),
                _rec('q1', parent='root', owner='me@gmail', mimeType='application/vnd.google-apps.folder', fileSize=None),
            ]
            commit_page(sd, scan_id='s1', shard_id='a', account='me@gmail', connector='drive:search_files', query="parentId = 'root'", page_size=50, generation=1, in_cursor=None, out_cursor=None, records=records)
            m = merge_workers([sd / 'part_a.jsonl'], out_dir=p / 'merged', me='me@gmail', scan_path=sp)
            rows, diag = read_inventory(m['canonical_inventory_path'], 'me@gmail')
            inv_digest = m['telemetry']['inventory_digest']

            policy_rec = {
                'version': 'v4.1-release',
                'permitted_actions': ['quarantine'],
                'disposition': 'quarantine',
                'personal_account_priority': True,
                'account_roles': {'school@edu': 'school_owned', 'me@gmail': 'personal_managed'},
            }
            policy_dig = digest(policy_rec, 'policy_digest')
            policy_rec['policy_digest'] = policy_dig

            op_ok = {
                'operation_id': 'Q1', 'action': 'quarantine', 'file_id': 'dup_personal',
                'expected_source_parents': ['root'], 'expected_name': 'dup_personal.png',
                'expected_hash': 'a' * 64, 'target_parent': 'q1', 'keep_id': 'personal_file',
                'reason_kind': 'duplicate', 'conditions': [], 'depends_on': [],
                'evidence': {'raw_sha256': 'a' * 64, 'keep_sha256': 'a' * 64, 'file_size_bytes': 100, 'keep_size_bytes': 100, 'keep_observation': {'file_id': 'personal_file'}},
                'eligibility': 'eligible',
            }
            op_ok['operation_digest'] = digest(op_ok, 'operation_digest')
            plan = {
                'schema_version': 3, 'plan_id': 'p1', 'revision': 1, 'policy_version': 'v4.1-release', 'policy_digest': policy_dig,
                'inventory_ref': 'canonical_inventory.jsonl', 'inventory_digest': inv_digest,
                'operations': [op_ok], 'groups': [],
            }
            plan['plan_digest'] = digest(plan, 'plan_digest')

            # 1. Missing approval -> blocked
            res_no_app = validate(plan, approvals=[], events=[{"operation_id": "Q1", "action": "quarantine", "file_id": "dup_personal", "status": "ok", "result": "applied"}], policy_record=policy_rec, inventory_rows=rows, inventory_digest=inv_digest, strict=True)
            self.assertFalse(res_no_app['valid'])

            # 2. Policy digest mismatch -> blocked
            app_bad_pol = [{'plan_id': 'p1', 'revision': 1, 'policy_version': 'v4.1-release', 'plan_digest': plan['plan_digest'], 'policy_digest': 'wrong', 'operation_ids': ['Q1'], 'approval_ref': 'app_1', 'recorded_at': '2026-12-16T05:00:00Z', 'conditions': [], 'operation_digests': {'Q1': op_ok['operation_digest']}}]
            res_bad_pol = validate(plan, approvals=app_bad_pol, policy_record=policy_rec, inventory_rows=rows, inventory_digest=inv_digest, strict=True)
            self.assertFalse(res_bad_pol['valid'])

            # 3. Unsafe / unpermitted permanent delete -> blocked
            op_del = {**op_ok, 'operation_id': 'D1', 'action': 'permanent_delete'}
            op_del['operation_digest'] = digest(op_del, 'operation_digest')
            plan_del = {**plan, 'operations': [op_del]}
            plan_del['plan_digest'] = digest(plan_del, 'plan_digest')
            app_del = [{'plan_id': 'p1', 'revision': 1, 'policy_version': 'v4.1-release', 'plan_digest': plan_del['plan_digest'], 'policy_digest': policy_dig, 'operation_ids': ['D1'], 'approval_ref': 'app_1', 'recorded_at': '2026-12-16T05:00:00Z', 'conditions': [], 'operation_digests': {'D1': op_del['operation_digest']}}]
            res_del = validate(plan_del, approvals=app_del, policy_record=policy_rec, inventory_rows=rows, inventory_digest=inv_digest, strict=True)
            self.assertFalse(res_del['valid'])

            # 4. Valid approved small-batch quarantine -> passes strict gate
            app_ok = [{'plan_id': 'p1', 'revision': 1, 'policy_version': 'v4.1-release', 'plan_digest': plan['plan_digest'], 'policy_digest': policy_dig, 'operation_ids': ['Q1'], 'approval_ref': 'app_1', 'recorded_at': '2026-12-16T05:00:00Z', 'conditions': [], 'operation_digests': {'Q1': op_ok['operation_digest']}}]
            res_ok = validate(plan, approvals=app_ok, policy_record=policy_rec, inventory_rows=rows, inventory_digest=inv_digest, strict=True)
            self.assertTrue(res_ok['valid'], res_ok.get('errors'))


if __name__ == '__main__':
    unittest.main()
