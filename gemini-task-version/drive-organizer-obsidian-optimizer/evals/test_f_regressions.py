import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parents[1] / 'scripts'
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

from checkpoint_manager import commit_page, recover_shard
from drive_audit import merge_workers
from inventory_common import read_inventory, record_digest
from inventory_stats import evaluate_scan_coverage, summarize
from validate_ledger import digest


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


def _scan(**kw):
    return {
        'scan_id': 's',
        'account': 'me',
        'scope': {'root_id': 'root'},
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


class F1ToF3RegressionTests(unittest.TestCase):
    def test_f1_stale_checkpoint_prefix_recovery_and_rejects(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            # 1. Valid 1-page-behind and 2-pages-behind prefix checkpoint recovery
            d = p / 'worker_ok'
            commit_page(d, scan_id='s', shard_id='a', account='me', connector='c', query='q', page_size=50, generation=1, in_cursor=None, out_cursor='c1', records=[_rec('f1')])
            old_ckpt = (d / 'checkpoint_a.json').read_bytes()
            commit_page(d, scan_id='s', shard_id='a', account='me', connector='c', query='q', page_size=50, generation=1, in_cursor='c1', out_cursor='c2', records=[_rec('f2')])
            c3 = commit_page(d, scan_id='s', shard_id='a', account='me', connector='c', query='q', page_size=50, generation=1, in_cursor='c2', out_cursor=None, records=[_rec('f3')])
            (d / 'checkpoint_a.json').write_bytes(old_ckpt)

            rec = recover_shard(d, 'a')
            self.assertIsNone(rec['integrity_error'])
            self.assertEqual(rec['valid_commits'], 3)
            self.assertTrue(rec['terminal'])
            self.assertEqual(rec['completeness'], 'complete')
            self.assertEqual(rec['last_commit_id'], c3['commit_id'])
            rebuilt = json.loads((d / 'checkpoint_a.json').read_text(encoding='utf-8'))
            self.assertEqual(rebuilt['last_commit_id'], c3['commit_id'])
            self.assertEqual(rebuilt['valid_commits'], 3)

            # 2. Unknown last_commit_id must fail
            d_unk = p / 'worker_unk'
            commit_page(d_unk, scan_id='s', shard_id='a', account='me', connector='c', query='q', page_size=50, generation=1, in_cursor=None, out_cursor=None, records=[_rec('f1')])
            ck = json.loads((d_unk / 'checkpoint_a.json').read_text(encoding='utf-8'))
            ck['last_commit_id'] = '0' * 64
            (d_unk / 'checkpoint_a.json').write_text(json.dumps(ck), encoding='utf-8')
            self.assertEqual(recover_shard(d_unk, 'a')['integrity_error'], 'checkpoint_journal_mismatch')

            # 3. Checkpoint ahead of journal (valid_commits > len(commits)) must fail
            d_ahead = p / 'worker_ahead'
            commit_page(d_ahead, scan_id='s', shard_id='a', account='me', connector='c', query='q', page_size=50, generation=1, in_cursor=None, out_cursor=None, records=[_rec('f1')])
            ck_a = json.loads((d_ahead / 'checkpoint_a.json').read_text(encoding='utf-8'))
            ck_a['valid_commits'] = 99
            (d_ahead / 'checkpoint_a.json').write_text(json.dumps(ck_a), encoding='utf-8')
            self.assertEqual(recover_shard(d_ahead, 'a')['integrity_error'], 'checkpoint_journal_mismatch')

            # 4. Foreign account in checkpoint must fail
            d_acct = p / 'worker_acct'
            commit_page(d_acct, scan_id='s', shard_id='a', account='me', connector='c', query='q', page_size=50, generation=1, in_cursor=None, out_cursor=None, records=[_rec('f1')])
            ck_ac = json.loads((d_acct / 'checkpoint_a.json').read_text(encoding='utf-8'))
            ck_ac['account'] = 'other'
            (d_acct / 'checkpoint_a.json').write_text(json.dumps(ck_ac), encoding='utf-8')
            self.assertEqual(recover_shard(d_acct, 'a')['integrity_error'], 'checkpoint_journal_mismatch')

            # 5. Corrupt committed part slice must still fail even with stale prefix checkpoint
            d_cor = p / 'worker_cor'
            commit_page(d_cor, scan_id='s', shard_id='a', account='me', connector='c', query='q', page_size=50, generation=1, in_cursor=None, out_cursor='c1', records=[_rec('f1')])
            old_cor = (d_cor / 'checkpoint_a.json').read_bytes()
            commit_page(d_cor, scan_id='s', shard_id='a', account='me', connector='c', query='q', page_size=50, generation=1, in_cursor='c1', out_cursor=None, records=[_rec('f2')])
            (d_cor / 'checkpoint_a.json').write_bytes(old_cor)
            part_bytes = (d_cor / 'part_a.jsonl').read_bytes()
            (d_cor / 'part_a.jsonl').write_bytes(part_bytes.replace(b'f2.txt', b'XX.txt'))
            self.assertEqual(recover_shard(d_cor, 'a')['integrity_error'], 'data_hash_mismatch')

    def test_f2_scan_coverage_manifest_binding_and_inaccessible_scope(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            d = p / 'complete'
            commit_page(d, scan_id='s', shard_id='a', account='me', connector='c', query='q', page_size=50, generation=1, in_cursor=None, out_cursor=None, records=[_rec('a')])
            s_path = p / 'scan.json'
            s_path.write_text(json.dumps(_scan()), encoding='utf-8')
            merged = merge_workers([d / 'part_a.jsonl'], out_dir=p / 'merged', me='me', scan_path=s_path)
            rows, diag = read_inventory(merged['canonical_inventory_path'], 'me')

            # Control
            cov_ok = evaluate_scan_coverage(rows, diag, _scan())
            self.assertEqual(cov_ok['coverage'], 'reported_complete_scope')
            self.assertEqual(cov_ok['verification'], 'verified_canonical')

            # Foreign scan_id / account / scope
            cov_foreign = evaluate_scan_coverage(rows, diag, _scan(scan_id='different', account='other'))
            self.assertEqual(cov_foreign['coverage'], 'partial_or_unknown')
            self.assertTrue(any('scan_id mismatch' in n for n in cov_foreign['coverage_notes']))
            self.assertTrue(any('account mismatch' in n for n in cov_foreign['coverage_notes']))

            cov_scope = evaluate_scan_coverage(rows, diag, _scan(scope={'root_id': 'other_root'}))
            self.assertEqual(cov_scope['coverage'], 'partial_or_unknown')
            self.assertTrue(any('scope mismatch' in n for n in cov_scope['coverage_notes']))

            # Inaccessible IDs even when no observed row references them
            cov_inacc = evaluate_scan_coverage(rows, diag, _scan(inaccessible_ids=['hidden']))
            self.assertEqual(cov_inacc['coverage'], 'partial_or_unknown')
            self.assertEqual(cov_inacc['inaccessible_parents'], ['hidden'])

            # Unmanifested raw JSONL: numeric aggregation works, coverage is partial_or_unknown
            raw = p / 'raw.jsonl'
            raw.write_text(json.dumps(_rec('a')) + '\n', encoding='utf-8')
            rows_raw, diag_raw = read_inventory(raw, 'me')
            cov_raw = evaluate_scan_coverage(rows_raw, diag_raw, _scan())
            self.assertEqual(cov_raw['coverage'], 'partial_or_unknown')
            self.assertEqual(cov_raw['verification'], 'unverified_legacy_or_raw')
            summary_raw = summarize(rows_raw, diag_raw, scan=_scan())
            self.assertEqual(summary_raw['file_count'], 1)
            self.assertEqual(summary_raw['logical_bytes'], 10)
            self.assertEqual(summary_raw['coverage'], 'partial_or_unknown')

    def test_f3_renamed_canonical_and_strict_manifest_requirement(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            d = p / 'conflict'
            commit_page(d, scan_id='s', shard_id='a', account='me', connector='c', query='q', page_size=50, generation=1, in_cursor=None, out_cursor=None, records=[_rec('a'), _rec('a', owner='school'), _rec('b')])
            s_path = p / 'scan.json'
            s_path.write_text(json.dumps(_scan()), encoding='utf-8')
            merged = merge_workers([d / 'part_a.jsonl'], out_dir=p / 'merged', me='me', scan_path=s_path)

            original = Path(merged['canonical_inventory_path'])
            _, d_orig = read_inventory(original, 'me')
            self.assertEqual(d_orig['integrity'], 'has_unresolved_conflicts')
            self.assertTrue(d_orig['manifest_verified'])

            # Renamed copy without manifest_path is marked unmanifested_unverified, not 'ok'
            copied = p / 'renamed.jsonl'
            shutil.copyfile(original, copied)
            rows_ren, d_ren = read_inventory(copied, 'me')
            self.assertEqual(d_ren['integrity'], 'unmanifested_unverified')
            self.assertFalse(d_ren['manifest_verified'])
            self.assertEqual(d_ren['verification'], 'unverified_legacy_or_raw')

            # Renamed copy WITH explicit manifest_path & conflicts_path preserves conflict detection
            _, d_explicit = read_inventory(
                copied,
                'me',
                manifest_path=merged['manifest_path'],
                conflicts_path=merged['conflicts_path'],
            )
            self.assertEqual(d_explicit['integrity'], 'has_unresolved_conflicts')
            self.assertTrue(d_explicit['manifest_verified'])

            # CLI validate_ledger.py --strict rejects unmanifested inventory without --manifest
            policy = {'version': 'v1', 'permitted_actions': ['move'], 'disposition': 'keep', 'personal_account_priority': True, 'account_roles': {'me': 'personal_managed'}, 'excluded_roots': ['protected']}
            pol_p = p / 'policy.json'
            pol_p.write_text(json.dumps(policy), encoding='utf-8')
            op = {'operation_id': 'M1', 'action': 'move', 'file_id': 'b', 'expected_source_parents': ['root'], 'expected_name': 'b.txt', 'target_parent': 'root', 'conditions': [], 'depends_on': [], 'evidence': {}, 'eligibility': 'eligible'}
            op['operation_digest'] = digest(op, 'operation_digest')
            plan = {'schema_version': 3, 'plan_id': 'p1', 'revision': 1, 'policy_version': 'v1', 'policy_digest': digest(policy, 'policy_digest'), 'inventory_ref': 'inv', 'inventory_digest': record_digest(rows_ren), 'operations': [op], 'groups': []}
            plan['plan_digest'] = digest(plan, 'plan_digest')
            plan_p = p / 'plan.json'
            plan_p.write_text(json.dumps(plan), encoding='utf-8')

            res = subprocess.run(
                [sys.executable, str(SCRIPTS / 'validate_ledger.py'), str(plan_p), '--policy', str(pol_p), '--inventory', str(copied), '--me', 'me', '--strict'],
                capture_output=True, text=True,
            )
            self.assertEqual(res.returncode, 2)
            out = json.loads(res.stdout)
            self.assertFalse(out['valid'])
            self.assertTrue(any('manifest' in e for e in out['errors']))


if __name__ == '__main__':
    unittest.main()
