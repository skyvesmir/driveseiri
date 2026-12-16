import hashlib
import json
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


def _rec(fid='a', parent='root', **kw):
    d = {
        'id': fid,
        'title': f'{fid}.txt',
        'mimeType': 'text/plain',
        'fileSize': 10,
        'owner': 'me',
        'trashed': False,
        **kw,
    }
    if parent is not None:
        d['parentId'] = parent
    return d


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


class I1AndI2RegressionTests(unittest.TestCase):
    def test_i1_shard_parent_binding_no_visited_expansion_and_missing_parent_reject(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)

            # 1. visited_ids must NOT expand allowed_parents
            sc_vis = _scan(visited_ids=['root', 'rogue_visited'])
            sp1 = p / 'scan_vis.json'
            sp1.write_text(json.dumps(sc_vis), encoding='utf-8')
            d1 = p / 'd1'
            commit_page(d1, scan_id='s', shard_id='a', account='me', connector='drive:search_files', query="parentId = 'rogue_visited'", page_size=50, generation=1, in_cursor=None, out_cursor=None, records=[_rec(parent='rogue_visited')])
            m1 = merge_workers([d1 / 'part_a.jsonl'], out_dir=p / 'out1', me='me', scan_path=sp1)
            r1, diag1 = read_inventory(m1['canonical_inventory_path'], 'me')
            cov1 = evaluate_scan_coverage(r1, diag1, sc_vis)
            self.assertFalse(diag1['scope_verified'])
            self.assertEqual(cov1['coverage'], 'partial_or_unknown')

            # 2. shard_parents cross-shard mismatch rejected, exact match accepted
            sc_sh = _scan(
                scope={'root_id': 'root', 'allowed_parent_ids': ['root', 'sub1'], 'shard_parents': {'a': ['root'], 'b': ['sub1']}},
                visited_ids=['root', 'sub1'],
                expected_shards=['a', 'b'],
                completed_shards=['a', 'b'],
            )
            sp2 = p / 'scan_sh.json'
            sp2.write_text(json.dumps(sc_sh), encoding='utf-8')
            da_bad = p / 'da_bad'
            db_ok = p / 'db_ok'
            commit_page(da_bad, scan_id='s', shard_id='a', account='me', connector='drive:search_files', query="parentId = 'sub1'", page_size=50, generation=1, in_cursor=None, out_cursor=None, records=[_rec('f1', parent='sub1')])
            commit_page(db_ok, scan_id='s', shard_id='b', account='me', connector='drive:search_files', query="parentId = 'sub1'", page_size=50, generation=1, in_cursor=None, out_cursor=None, records=[_rec('f2', parent='sub1')])
            m2 = merge_workers([da_bad / 'part_a.jsonl', db_ok / 'part_b.jsonl'], out_dir=p / 'out2', me='me', scan_path=sp2)
            r2, diag2 = read_inventory(m2['canonical_inventory_path'], 'me')
            cov2 = evaluate_scan_coverage(r2, diag2, sc_sh)
            self.assertFalse(diag2['scope_verified'])
            self.assertEqual(cov2['coverage'], 'partial_or_unknown')

            da_ok = p / 'da_ok'
            commit_page(da_ok, scan_id='s', shard_id='a', account='me', connector='drive:search_files', query="parentId = 'root'", page_size=50, generation=1, in_cursor=None, out_cursor=None, records=[_rec('f1', parent='root')])
            m2_ok = merge_workers([da_ok / 'part_a.jsonl', db_ok / 'part_b.jsonl'], out_dir=p / 'out2_ok', me='me', scan_path=sp2)
            r2_ok, diag2_ok = read_inventory(m2_ok['canonical_inventory_path'], 'me')
            cov2_ok = evaluate_scan_coverage(r2_ok, diag2_ok, sc_sh)
            self.assertTrue(diag2_ok['scope_verified'])
            self.assertEqual(cov2_ok['coverage'], 'reported_complete_scope')

            # 3. Record with missing parentId rejected
            sp3 = p / 'scan3.json'
            sp3.write_text(json.dumps(_scan()), encoding='utf-8')
            d3 = p / 'd3'
            commit_page(d3, scan_id='s', shard_id='a', account='me', connector='drive:search_files', query="parentId = 'root'", page_size=50, generation=1, in_cursor=None, out_cursor=None, records=[_rec('f3', parent=None)])
            m3 = merge_workers([d3 / 'part_a.jsonl'], out_dir=p / 'out3', me='me', scan_path=sp3)
            r3, diag3 = read_inventory(m3['canonical_inventory_path'], 'me')
            cov3 = evaluate_scan_coverage(r3, diag3, _scan())
            self.assertFalse(diag3['scope_verified'])
            self.assertEqual(cov3['coverage'], 'partial_or_unknown')

            # 4. Missing scope_verified key in manifest must NOT default to True
            man_p = Path(m2_ok['manifest_path'])
            man_obj = json.loads(man_p.read_text(encoding='utf-8'))
            man_obj.pop('scope_verified', None)
            man_p.write_text(json.dumps(man_obj), encoding='utf-8')
            r4, diag4 = read_inventory(m2_ok['canonical_inventory_path'], 'me')
            cov4 = evaluate_scan_coverage(r4, diag4, sc_sh)
            self.assertFalse(diag4['scope_verified'])
            self.assertEqual(cov4['coverage'], 'partial_or_unknown')

    def test_i2_cumulative_vs_wall_clock_and_concurrency_interval_overlap(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            sc = _scan(expected_shards=['a', 'b'], completed_shards=['a', 'b'])
            sp = p / 'scan.json'
            sp.write_text(json.dumps(sc), encoding='utf-8')

            # Non-overlapping intervals even with execution_mode='parallel'
            sd_seq = p / 'seq_labeled_par'
            commit_page(sd_seq, scan_id='s', shard_id='a', account='me', connector='drive:search_files', query="parentId = 'root'", page_size=50, generation=1, in_cursor=None, out_cursor=None, records=[_rec('f1')])
            commit_page(sd_seq, scan_id='s', shard_id='b', account='me', connector='drive:search_files', query="parentId = 'root'", page_size=50, generation=1, in_cursor=None, out_cursor=None, records=[_rec('f2')])
            record_trace(sd_seq, 'a', tool='drive:search_files', phase='completed', execution_mode='parallel', start_utc='2026-12-16T04:00:00Z', end_utc='2026-12-16T04:00:01Z', monotonic_ms=1000.0)
            record_trace(sd_seq, 'b', tool='drive:search_files', phase='completed', execution_mode='parallel', start_utc='2026-12-16T04:00:02Z', end_utc='2026-12-16T04:00:03Z', monotonic_ms=1000.0)
            m_seq = merge_workers([sd_seq / 'part_a.jsonl', sd_seq / 'part_b.jsonl'], out_dir=p / 'out_seq', me='me', scan_path=sp, trace_paths=[sd_seq / 'trace_a.jsonl', sd_seq / 'trace_b.jsonl'])
            tel_seq = m_seq['telemetry']
            self.assertFalse(tel_seq['concurrency_verified'])
            self.assertEqual(tel_seq['overlapping_worker_intervals_count'], 0)
            self.assertEqual(tel_seq['cumulative_api_ms'], 2000.0)
            self.assertEqual(tel_seq['phase_wall_clock_sec'], 3.0)

            # Overlapping intervals across distinct workers -> concurrency_verified=True
            sd_par = p / 'real_par'
            commit_page(sd_par, scan_id='s', shard_id='a', account='me', connector='drive:search_files', query="parentId = 'root'", page_size=50, generation=1, in_cursor=None, out_cursor=None, records=[_rec('f1')])
            commit_page(sd_par, scan_id='s', shard_id='b', account='me', connector='drive:search_files', query="parentId = 'root'", page_size=50, generation=1, in_cursor=None, out_cursor=None, records=[_rec('f2')])
            record_trace(sd_par, 'a', tool='drive:search_files', phase='completed', execution_mode='parallel', start_utc='2026-12-16T04:00:00Z', end_utc='2026-12-16T04:00:02Z', monotonic_ms=2000.0)
            record_trace(sd_par, 'b', tool='drive:search_files', phase='completed', execution_mode='parallel', start_utc='2026-12-16T04:00:01Z', end_utc='2026-12-16T04:00:03Z', monotonic_ms=2000.0)
            m_par = merge_workers([sd_par / 'part_a.jsonl', sd_par / 'part_b.jsonl'], out_dir=p / 'out_par', me='me', scan_path=sp, trace_paths=[sd_par / 'trace_a.jsonl', sd_par / 'trace_b.jsonl'])
            tel_par = m_par['telemetry']
            self.assertTrue(tel_par['concurrency_verified'])
            self.assertEqual(tel_par['overlapping_worker_intervals_count'], 1)
            self.assertEqual(tel_par['cumulative_api_ms'], 4000.0)
            self.assertEqual(tel_par['phase_wall_clock_sec'], 3.0)


    def test_i1_negated_parent_and_duplicate_query_missing_sub(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)

            # 5. Negated parent filter rejected
            sp_neg = p / 'scan_neg.json'
            sp_neg.write_text(json.dumps(_scan()), encoding='utf-8')
            d_neg = p / 'd_neg'
            commit_page(d_neg, scan_id='s', shard_id='a', account='me', connector='drive:search_files', query="not 'root' in parents", page_size=50, generation=1, in_cursor=None, out_cursor=None, records=[])
            m_neg = merge_workers([d_neg / 'part_a.jsonl'], out_dir=p / 'out_neg', me='me', scan_path=sp_neg)
            r_neg, diag_neg = read_inventory(m_neg['canonical_inventory_path'], 'me')
            cov_neg = evaluate_scan_coverage(r_neg, diag_neg, _scan())
            self.assertFalse(diag_neg['scope_verified'])
            self.assertEqual(cov_neg['coverage'], 'partial_or_unknown')

            # 6. Duplicate query skipping allowed sub parent rejected
            sc_dup = _scan(
                scope={'root_id': 'root', 'allowed_parent_ids': ['root', 'sub'], 'require_explicit_query_scope': True},
                visited_ids=['root', 'sub'],
                expected_shards=['a', 'b'],
                completed_shards=['a', 'b'],
            )
            sp_dup = p / 'scan_dup.json'
            sp_dup.write_text(json.dumps(sc_dup), encoding='utf-8')
            da = p / 'da'
            db = p / 'db'
            commit_page(da, scan_id='s', shard_id='a', account='me', connector='drive:search_files', query="parentId = 'root'", page_size=50, generation=1, in_cursor=None, out_cursor=None, records=[])
            commit_page(db, scan_id='s', shard_id='b', account='me', connector='drive:search_files', query="parentId = 'root'", page_size=50, generation=1, in_cursor=None, out_cursor=None, records=[])
            m_dup = merge_workers([da / 'part_a.jsonl', db / 'part_b.jsonl'], out_dir=p / 'out_dup', me='me', scan_path=sp_dup)
            r_dup, diag_dup = read_inventory(m_dup['canonical_inventory_path'], 'me')
            cov_dup = evaluate_scan_coverage(r_dup, diag_dup, sc_dup)
            self.assertFalse(diag_dup['scope_verified'])
            self.assertEqual(cov_dup['coverage'], 'partial_or_unknown')

if __name__ == '__main__':
    unittest.main()
