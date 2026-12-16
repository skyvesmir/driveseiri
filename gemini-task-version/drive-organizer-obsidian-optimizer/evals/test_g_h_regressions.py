import json
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parents[1] / 'scripts'
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

from checkpoint_manager import commit_page, record_trace, token_digest
from drive_audit import merge_workers
from inventory_common import read_inventory
from inventory_stats import evaluate_scan_coverage


def _rec(fid='a', parent='root', **kw):
    return {
        'id': fid,
        'title': f'{fid}.txt',
        'mimeType': 'text/plain',
        'fileSize': 10,
        'parentId': parent,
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


class G1AndH1H2RegressionTests(unittest.TestCase):
    def test_g1_out_of_scope_query_and_record_parent_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            s_path = p / 'scan.json'
            s_path.write_text(json.dumps(_scan()), encoding='utf-8')

            # 1. Exact G1 repro: query targets 'other_root', empty records
            d1 = p / 'g1_other_query'
            commit_page(d1, scan_id='s', shard_id='a', account='me', connector='drive:search_files', query="parentId = 'other_root'", page_size=50, generation=1, in_cursor=None, out_cursor=None, records=[])
            m1 = merge_workers([d1 / 'part_a.jsonl'], out_dir=p / 'out1', me='me', scan_path=s_path)
            rows1, diag1 = read_inventory(m1['canonical_inventory_path'], 'me')
            cov1 = evaluate_scan_coverage(rows1, diag1, _scan())
            self.assertFalse(diag1['scope_verified'])
            self.assertEqual(cov1['coverage'], 'partial_or_unknown')
            self.assertTrue(any('other_root' in n for n in cov1['coverage_notes']))

            # 2. Unscoped drive:search_files query (missing parentId)
            d2 = p / 'g1_unscoped'
            commit_page(d2, scan_id='s', shard_id='a', account='me', connector='drive:search_files', query="mimeType = 'image/png'", page_size=50, generation=1, in_cursor=None, out_cursor=None, records=[_rec()])
            m2 = merge_workers([d2 / 'part_a.jsonl'], out_dir=p / 'out2', me='me', scan_path=s_path)
            rows2, diag2 = read_inventory(m2['canonical_inventory_path'], 'me')
            cov2 = evaluate_scan_coverage(rows2, diag2, _scan())
            self.assertFalse(diag2['scope_verified'])
            self.assertEqual(cov2['coverage'], 'partial_or_unknown')

            # 3. Record with parentId outside allowed scope even under valid query
            d3 = p / 'g1_bad_record_parent'
            commit_page(d3, scan_id='s', shard_id='a', account='me', connector='drive:search_files', query="parentId = 'root'", page_size=50, generation=1, in_cursor=None, out_cursor=None, records=[_rec(parent='foreign_folder')])
            m3 = merge_workers([d3 / 'part_a.jsonl'], out_dir=p / 'out3', me='me', scan_path=s_path)
            rows3, diag3 = read_inventory(m3['canonical_inventory_path'], 'me')
            cov3 = evaluate_scan_coverage(rows3, diag3, _scan())
            self.assertFalse(diag3['scope_verified'])
            self.assertEqual(cov3['coverage'], 'partial_or_unknown')

            # 4. Control: valid scoped drive:search_files query and matching record parent
            d4 = p / 'g1_ok'
            commit_page(d4, scan_id='s', shard_id='a', account='me', connector='drive:search_files', query="parentId = 'root'", page_size=50, generation=1, in_cursor=None, out_cursor=None, records=[_rec(parent='root')])
            m4 = merge_workers([d4 / 'part_a.jsonl'], out_dir=p / 'out4', me='me', scan_path=s_path)
            rows4, diag4 = read_inventory(m4['canonical_inventory_path'], 'me')
            cov4 = evaluate_scan_coverage(rows4, diag4, _scan())
            self.assertTrue(diag4['scope_verified'])
            self.assertEqual(cov4['coverage'], 'reported_complete_scope')

    def test_h1_h2_trace_audit_trail_token_digest_and_monotonic_timing(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            sd = p / 'state'
            raw_tok = 'secret_next_page_token_xyz123456'
            ev1 = record_trace(
                sd, 'a',
                tool='drive:search_files',
                phase='completed',
                args={'query': "parentId = 'root'", 'page_token': raw_tok},
                count=10,
                next_cursor=raw_tok,
                call_id='call_001',
                status='ok',
                http_status=200,
                execution_mode='parallel',
                start_utc='2026-12-16T04:00:00Z',
                end_utc='2026-12-16T04:00:01Z',
                monotonic_ms=123.4,
            )
            self.assertNotIn(raw_tok, json.dumps(ev1))
            self.assertEqual(ev1['next_cursor_digest'], token_digest(raw_tok))
            self.assertEqual(ev1['execution_mode'], 'parallel')
            self.assertEqual(ev1['monotonic_ms'], 123.4)
            self.assertTrue(ev1['timestamp'].endswith('Z'))

            record_trace(
                sd, 'a',
                tool='drive:create_file',
                phase='failed',
                error='429 rate limit',
                call_id='call_002',
                http_status=429,
                execution_mode='parallel',
                start_utc='2026-12-16T04:00:01Z',
                end_utc='2026-12-16T04:00:02Z',
                monotonic_ms=50.0,
            )

            commit_page(sd, scan_id='s', shard_id='a', account='me', connector='drive:search_files', query="parentId = 'root'", page_size=50, generation=1, in_cursor=None, out_cursor=None, records=[_rec()])
            s_path = p / 'scan.json'
            s_path.write_text(json.dumps(_scan()), encoding='utf-8')
            merged = merge_workers([sd / 'part_a.jsonl'], out_dir=p / 'out', me='me', scan_path=s_path, trace_paths=[sd / 'trace_a.jsonl'])
            tel = merged['telemetry']
            self.assertEqual(tel['recorded_tool_calls'], 2)
            self.assertEqual(tel['completed_calls'], 1)
            self.assertEqual(tel['failed_calls'], 1)
            self.assertEqual(tel['write_calls_detected'], 1)
            self.assertEqual(tel['rate_limit_hits'], 1)
            self.assertEqual(tel['execution_modes'], ['parallel'])
            self.assertEqual(tel['sum_monotonic_ms'], 173.4)
            self.assertEqual(tel['trace_span_sec'], 2.0)


if __name__ == '__main__':
    unittest.main()
