"""v4.1 C1-C4 and additional condition regression tests. Synthetic only, no live Drive access."""
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / 'scripts'
sys.path.insert(0, str(SCRIPTS))

from inventory_common import read_inventory, normalize, record_digest
from find_candidates import analyze
from inventory_stats import summarize
from validate_ledger import validate, digest
from checkpoint_manager import commit_page, recover_shard, compute_commit_id
from drive_audit import merge_workers, check_freshness


def _write_jsonl(path, rows):
    Path(path).write_text('\n'.join(json.dumps(r, ensure_ascii=False) for r in rows) + '\n', encoding='utf-8')


class V41RegressionTests(unittest.TestCase):
    def test_c1_type_norm_vs_intra_row_alias_conflict(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / 'inv.jsonl'
            _write_jsonl(p, [
                # Same value across int/str aliases -> valid
                {'id': 'f1', 'title': 'doc.pdf', 'name': 'doc.pdf', 'mimeType': 'application/pdf', 'fileSize': '666452', 'size': 666452, 'parentId': 'p1', 'owner': 'me'},
                # Different values in same row -> intra-row alias conflict
                {'id': 'f2', 'title': 'a.pdf', 'name': 'b.pdf', 'mimeType': 'application/pdf', 'fileSize': '100', 'parentId': 'p1', 'owner': 'me'},
            ])
            rows, diag = read_inventory(p, me='me')
            self.assertEqual([r['file_id'] for r in rows], ['f1'])
            self.assertEqual(diag['conflicting_ids'], ['f2'])
            self.assertFalse(diag['input_integrity_ok'])

    def test_c1_no_synthesis_without_affirmative_anchor(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / 'inv.jsonl'
            # Same size only, no modified_at/version/sha256 common anchor -> must NOT synthesize sha256!
            _write_jsonl(p, [
                {'id': 'f1', 'title': 'a.bin', 'mimeType': 'application/octet-stream', 'fileSize': 100, 'parentId': 'p1'},
                {'id': 'f1', 'title': 'a.bin', 'mimeType': 'application/octet-stream', 'fileSize': 100, 'parentId': 'p1', 'sha256': 'a' * 64},
            ])
            rows, diag = read_inventory(p)
            self.assertEqual(rows, [])
            self.assertEqual(diag['conflicting_ids'], ['f1'])
            self.assertEqual(diag['conflict_reasons']['f1'], 'unconfirmed_enrichment_no_affirmative_anchor')

    def test_c1_affirmative_enrichment_and_third_obs_keeps_conflict(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / 'inv.jsonl'
            _write_jsonl(p, [
                # f1: matching modified_at + size + name -> affirmative anchor allows enriching sha256
                {'id': 'f1', 'title': 'ok.bin', 'mimeType': 'application/octet-stream', 'fileSize': 100, 'modifiedTime': '2026-01-01T00:00:00Z', 'parentId': 'p1', 'source': 'search_files'},
                {'id': 'f1', 'title': 'ok.bin', 'mimeType': 'application/octet-stream', 'fileSize': '100', 'modifiedTime': '2026-01-01T00:00:00Z', 'parentId': 'p1', 'sha256': 'a' * 64, 'source': 'get_file_metadata'},
                # f2: conflict on obs 1 vs 2, then 3rd obs matches obs 1 -> conflict MUST NOT disappear
                {'id': 'f2', 'title': 'bad.bin', 'mimeType': 'application/octet-stream', 'fileSize': 100, 'parentId': 'p1'},
                {'id': 'f2', 'title': 'bad.bin', 'mimeType': 'application/octet-stream', 'fileSize': 200, 'parentId': 'p1'},
                {'id': 'f2', 'title': 'bad.bin', 'mimeType': 'application/octet-stream', 'fileSize': 100, 'parentId': 'p1'},
            ])
            rows, diag = read_inventory(p)
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]['sha256'], 'a' * 64)
            self.assertEqual(rows[0]['sources'], ['get_file_metadata', 'search_files'])
            self.assertEqual(diag['conflicting_ids'], ['f2'])
            self.assertEqual(len(diag['unresolved_conflicts']['f2']), 3)

    def test_c1_distinct_external_owners_trashed_and_per_account_visibility(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / 'inv.jsonl'
            _write_jsonl(p, [
                # Distinct external owners (owner-a vs owner-b) -> conflict!
                {'id': 'f_own', 'title': 'x.pdf', 'mimeType': 'application/pdf', 'fileSize': 10, 'parentId': 'p', 'owner': 'owner-a'},
                {'id': 'f_own', 'title': 'x.pdf', 'mimeType': 'application/pdf', 'fileSize': 10, 'parentId': 'p', 'owner': 'owner-b'},
                # trashed False vs True -> conflict!
                {'id': 'f_tr', 'title': 'y.pdf', 'mimeType': 'application/pdf', 'fileSize': 10, 'parentId': 'p', 'trashed': False},
                {'id': 'f_tr', 'title': 'y.pdf', 'mimeType': 'application/pdf', 'fileSize': 10, 'parentId': 'p', 'trashed': True},
                # Different observing accounts visibility -> preserved per account, NOT conflict
                {'id': 'f_vis', 'title': 'z.pdf', 'mimeType': 'application/pdf', 'fileSize': 10, 'parentId': 'p', 'owner': 'me', 'observed_by_account': 'me', 'visibility_status': 'private'},
                {'id': 'f_vis', 'title': 'z.pdf', 'mimeType': 'application/pdf', 'fileSize': 10, 'parentId': 'p', 'owner': 'me', 'observed_by_account': 'school', 'visibility_status': 'shared'},
            ])
            rows, diag = read_inventory(p, me='me')
            self.assertEqual([r['file_id'] for r in rows], ['f_vis'])
            self.assertEqual(diag['conflicting_ids'], ['f_own', 'f_tr'])
            self.assertIn('me', rows[0]['visibility_by_account'])
            self.assertIn('school', rows[0]['visibility_by_account'])
            cand = analyze(rows, diag)
            self.assertEqual(cand['diagnostics']['excluded_unresolved_conflict_ids'], ['f_own', 'f_tr'])

    def test_c2_commit_crash_recovery_loop_and_generation(self):
        with tempfile.TemporaryDirectory() as d:
            sd = Path(d)
            r1 = [{'id': 'a', 'title': 'a.txt', 'mimeType': 'text/plain', 'fileSize': 10, 'parentId': 'root'}]
            res1 = commit_page(sd, scan_id='s1', shard_id='sh1', account='me', connector='c1', query='q1', page_size=100, generation=1, in_cursor=None, out_cursor='tok1', records=r1)
            self.assertEqual(res1['status'], 'committed')

            # Same generation + same cursor + different data -> conflict_on_recommit
            r1_diff = [{'id': 'a', 'title': 'a.txt', 'mimeType': 'text/plain', 'fileSize': 99, 'parentId': 'root'}]
            res_conf = commit_page(sd, scan_id='s1', shard_id='sh1', account='me', connector='c1', query='q1', page_size=100, generation=1, in_cursor=None, out_cursor='tok1', records=r1_diff)
            self.assertEqual(res_conf['status'], 'conflict_on_recommit')

            # Generation 2 has distinct commit_id
            cid1 = compute_commit_id(scan_id='s1', shard_id='sh1', account='me', connector='c1', query='q1', page_size=100, generation=1, in_cursor=None)
            cid2 = compute_commit_id(scan_id='s1', shard_id='sh1', account='me', connector='c1', query='q1', page_size=100, generation=2, in_cursor=None)
            self.assertNotEqual(cid1, cid2)

            # Simulate crash after writing complete JSONL line to part_sh1.jsonl + corrupt commit tail
            part_p = sd / 'part_sh1.jsonl'
            commits_p = sd / 'page_commits_sh1.jsonl'
            orig_size = part_p.stat().st_size
            with open(part_p, 'a', encoding='utf-8') as f:
                f.write(json.dumps({'id': 'uncommitted'}) + '\n')
            with open(commits_p, 'a', encoding='utf-8') as f:
                f.write('{"corrupt_partial": ')
            rec = recover_shard(sd, 'sh1')
            self.assertTrue(rec['corrupt_commit_tail_repaired'])
            self.assertGreater(rec['rolled_back_uncommitted_bytes'], 0)
            self.assertEqual(part_p.stat().st_size, orig_size)
            self.assertEqual(rec['next_cursor'], 'tok1')

            # Loop detection on repeated out_cursor
            res_loop = commit_page(sd, scan_id='s1', shard_id='sh1', account='me', connector='c1', query='q1', page_size=100, generation=1, in_cursor='tok1', out_cursor='tok1', records=r1)
            self.assertEqual(res_loop['status'], 'loop_detected')
            self.assertEqual(res_loop['completeness'], 'partial')

    def test_c3_strict_completeness_and_freshness(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / 'inv.jsonl'
            _write_jsonl(p, [{'id': 'f1', 'title': 'a', 'mimeType': 'text/plain', 'fileSize': 10, 'parentId': 'unvisited_dir'}])
            rows, diag = read_inventory(p)
            scan = {
                'scan_id': 's1', 'scope': {'root_id': 'root'}, 'exclusions': [],
                'queue': [], 'visited_ids': ['root'], 'per_folder_cursor': {}, 'failures': [],
                'started_at': '2026-12-15T00:00:00Z', 'completeness': 'complete',
                'expected_shards': ['sh1', 'sh2'], 'completed_shards': ['sh1'],
            }
            out = summarize(rows, diag, scan=scan)
            self.assertEqual(out['coverage'], 'partial_or_unknown')
            self.assertIn('unvisited_dir', out['unvisited_parents'])

            # Freshness: TTL alone -> rough_capacity_only, not incremental_eligible
            fr = check_freshness(
                {'completeness': 'complete', 'scope': {'root_id': 'root'}, 'exclusions': [], 'completed_watermark': '2026-12-16T00:00:00Z'},
                account=None, root_id='root', exclusions=[], ttl_hours=24, now_iso='2026-12-16T05:00:00Z',
            )
            self.assertEqual(fr['status'], 'rough_capacity_only')
            self.assertFalse(fr['incremental_eligible'])

    def test_c4_personal_priority_and_policy_digest_gates(self):
        op = {
            'operation_id': 'Q1', 'action': 'quarantine', 'file_id': 'school_file',
            'expected_source_parents': ['p1'], 'expected_name': 'hw.pdf',
            'expected_hash': 'a' * 64, 'target_parent': 'q1', 'keep_id': 'personal_file',
            'reason_kind': 'duplicate', 'conditions': [], 'depends_on': [],
            'evidence': {'raw_sha256': 'a' * 64, 'keep_sha256': 'a' * 64, 'file_size_bytes': 100, 'keep_size_bytes': 100, 'keep_observation': {'file_id': 'personal_file'}},
            'eligibility': 'eligible',
        }
        op['operation_digest'] = digest(op, 'operation_digest')
        plan = {'schema_version': 3, 'plan_id': 'p1', 'revision': 1, 'policy_version': 'v1', 'inventory_ref': 'inv.jsonl', 'operations': [op], 'groups': []}
        plan['plan_digest'] = digest(plan, 'plan_digest')
        policy = {
            'version': 'v1', 'permitted_actions': ['quarantine'], 'disposition': 'quarantine',
            'personal_account_priority': True,
            'account_roles': {'school@edu': 'school_owned', 'me@gmail': 'personal_managed'},
        }
        inv_rows = [
            {'file_id': 'school_file', 'owner_account': 'school@edu', 'owner_status': 'other'},
            {'file_id': 'personal_file', 'owner_account': 'me@gmail', 'owner_status': 'managed'},
        ]
        res = validate(plan, policy_record=policy, inventory_rows=inv_rows)
        self.assertFalse(res['valid'])
        self.assertFalse(res['execution_authorized'])
        self.assertTrue(any('school_owned' in e for e in res['errors']))

    def test_lazy_import_isolated_dir(self):
        with tempfile.TemporaryDirectory() as d:
            iso = Path(d) / 'iso'
            iso.mkdir()
            shutil.copy2(SCRIPTS / 'inventory_common.py', iso / 'inventory_common.py')
            shutil.copy2(SCRIPTS / 'inventory_stats.py', iso / 'inventory_stats.py')
            inv = Path(d) / 'inv.jsonl'
            _write_jsonl(inv, [{'id': 'f1', 'title': 'a.txt', 'mimeType': 'text/plain', 'fileSize': 10, 'parentId': 'root'}])
            plan_p = Path(d) / 'plan.json'
            plan_p.write_text('{}', encoding='utf-8')

            # Without --plan from a different CWD -> must succeed!
            r_ok = subprocess.run([sys.executable, str(iso / 'inventory_stats.py'), str(inv)], cwd=d, capture_output=True, text=True)
            self.assertEqual(r_ok.returncode, 0, r_ok.stderr)

            # With --plan and missing validate_ledger.py -> clean exit 2 with missing_dependency (no NameError!)
            r_plan = subprocess.run([sys.executable, str(iso / 'inventory_stats.py'), str(inv), '--plan', str(plan_p)], cwd=d, capture_output=True, text=True)
            self.assertEqual(r_plan.returncode, 2)
            self.assertNotIn('NameError', r_plan.stderr)
            self.assertIn('missing_dependency', r_plan.stdout)

    def test_merge_cross_scan_reject_and_summary_byte_cap(self):
        with tempfile.TemporaryDirectory() as d:
            sd = Path(d)
            part1 = sd / 'part_sh1.jsonl'
            _write_jsonl(part1, [{'id': f'f{i}', 'title': f'file_{i}_long_name.txt', 'mimeType': 'text/plain', 'fileSize': 1000 + i, 'parentId': 'root'} for i in range(60)])
            (sd / 'checkpoint_sh1.json').write_text(json.dumps({'scan_id': 'wrong_scan'}), encoding='utf-8')
            scan_p = sd / 'scan.json'
            scan_p.write_text(json.dumps({'scan_id': 'expected_scan'}), encoding='utf-8')
            with self.assertRaises(ValueError):
                merge_workers([part1], out_dir=sd / 'out', scan_path=scan_p)

            # Test --summary-only byte cap via CLI
            r = subprocess.run(
                [sys.executable, str(SCRIPTS / 'drive_audit.py'), 'analyze-all', str(part1), '--out-dir', str(sd / 'out2'), '--summary-only', '--max-summary-bytes', '1024'],
                capture_output=True, text=True,
            )
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertLessEqual(len(r.stdout.encode('utf-8')), 1024)



    def test_d1_alias_conflict_persistence_and_manifest_handoff(self):
        from inventory_common import normalize, read_inventory
        from drive_audit import merge_workers
        with tempfile.TemporaryDirectory() as d:
            sd = Path(d)
            raw = {'id': 'a', 'title': 'a.txt', 'name': 'DIFFERENT', 'mimeType': 'text/plain', 'fileSize': 10, 'parentId': 'root', 'owner': 'me'}
            norm = normalize(raw, me='me')
            inv = sd / 'inv.jsonl'
            _write_jsonl(inv, [norm])
            rows, diag = read_inventory(inv, me='me')
            self.assertEqual(rows, [])
            self.assertEqual(diag['conflicting_ids'], ['a'])

            # owner vs owner_account alias conflict on same row
            _write_jsonl(inv, [{'id': 'b', 'title': 'b.txt', 'mimeType': 'text/plain', 'fileSize': 10, 'parentId': 'root', 'owner': 'me', 'owner_account': 'school'}])
            rows2, diag2 = read_inventory(inv, me='me')
            self.assertEqual(rows2, [])
            self.assertEqual(diag2['conflicting_ids'], ['b'])

            # merge_workers -> canonical_inventory.jsonl + conflicts.json auto-attached
            part = sd / 'part_a.jsonl'
            _write_jsonl(part, [
                {'id': 'a', 'title': 'a.txt', 'mimeType': 'text/plain', 'fileSize': 10, 'parentId': 'root', 'owner': 'me'},
                {'id': 'a', 'title': 'a.txt', 'mimeType': 'text/plain', 'fileSize': 10, 'parentId': 'root', 'owner': 'school'},
                {'id': 'ok1', 'title': 'ok1.txt', 'mimeType': 'text/plain', 'fileSize': 10, 'parentId': 'root', 'owner': 'me'},
            ])
            res = merge_workers([part], out_dir=sd / 'out', me='me', allow_legacy_import=True)
            self.assertEqual(res['integrity'], 'has_unresolved_conflicts')
            self.assertTrue(Path(res['manifest_path']).exists())
            r_rows, r_diag = read_inventory(Path(res['canonical_inventory_path']), me='me')
            self.assertEqual(r_diag['integrity'], 'has_unresolved_conflicts')
            self.assertEqual(r_diag['conflicting_ids'], ['a'])
            self.assertEqual([r['file_id'] for r in r_rows], ['ok1'])

            # Duplicate fetch rate with conflicts (P1): distinct valid + conflicting = 2, raw = 3 -> (3-2)/3
            self.assertAlmostEqual(res['telemetry']['duplicate_fetch_rate'], round(1 / 3, 4))

    def test_d2_commit_chain_tamper_missing_part_uncommitted_and_idempotency(self):
        from checkpoint_manager import commit_page, recover_shard
        from drive_audit import merge_workers
        with tempfile.TemporaryDirectory() as d:
            sd = Path(d)
            rec = lambda fid='a': {'id': fid, 'title': f'{fid}.txt', 'mimeType': 'text/plain', 'fileSize': 10, 'parentId': 'root', 'owner': 'me'}

            # Skipped cursor chain rejected
            sd_gap = sd / 'gap'
            commit_page(sd_gap, scan_id='s', shard_id='a', account='me', connector='c', query='q', page_size=50, generation=1, in_cursor=None, out_cursor='t1', records=[rec('a')])
            gap_res = commit_page(sd_gap, scan_id='s', shard_id='a', account='me', connector='c', query='q', page_size=50, generation=1, in_cursor='wrong', out_cursor=None, records=[rec('b')])
            self.assertEqual(gap_res['status'], 'cursor_chain_mismatch')
            self.assertFalse(gap_res['terminal'])

            # search_cap_hit=True -> recover_shard terminal=False, completeness=partial
            sd_cap = sd / 'cap'
            commit_page(sd_cap, scan_id='s', shard_id='a', account='me', connector='c', query='q', page_size=50, generation=1, in_cursor=None, out_cursor=None, records=[rec('a')], search_cap_hit=True)
            cap_rec = recover_shard(sd_cap, 'a')
            self.assertFalse(cap_rec['terminal'])
            self.assertEqual(cap_rec['completeness'], 'partial')

            # Tampered data file -> data_hash_mismatch
            sd_tamper = sd / 'tamper'
            commit_page(sd_tamper, scan_id='s', shard_id='a', account='me', connector='c', query='q', page_size=50, generation=1, in_cursor=None, out_cursor=None, records=[rec('a')])
            pf = sd_tamper / 'part_a.jsonl'
            pf.write_bytes(pf.read_bytes().replace(b'a.txt', b'b.txt'))
            t_rec = recover_shard(sd_tamper, 'a')
            self.assertEqual(t_rec['integrity_error'], 'data_hash_mismatch')
            self.assertEqual(t_rec['completeness'], 'partial')

            # Missing part file -> missing_part_file
            sd_miss = sd / 'miss'
            commit_page(sd_miss, scan_id='s', shard_id='a', account='me', connector='c', query='q', page_size=50, generation=1, in_cursor=None, out_cursor=None, records=[rec('a')])
            (sd_miss / 'part_a.jsonl').unlink()
            m_rec = recover_shard(sd_miss, 'a')
            self.assertEqual(m_rec['integrity_error'], 'missing_part_file')
            self.assertEqual(m_rec['completeness'], 'partial')

            # Uncommitted trailing line cleaned up before next commit + idempotent recover
            sd_retry = sd / 'retry'
            commit_page(sd_retry, scan_id='s', shard_id='a', account='me', connector='c', query='q', page_size=50, generation=1, in_cursor=None, out_cursor='t1', records=[rec('a')])
            rf = sd_retry / 'part_a.jsonl'
            with rf.open('a', encoding='utf-8') as wf:
                wf.write(json.dumps(rec('uncommitted')) + '\n')
            commit_page(sd_retry, scan_id='s', shard_id='a', account='me', connector='c', query='q', page_size=50, generation=1, in_cursor='t1', out_cursor=None, records=[rec('b')])
            self.assertNotIn('uncommitted', rf.read_text(encoding='utf-8'))
            r1 = recover_shard(sd_retry, 'a')
            r2 = recover_shard(sd_retry, 'a')
            self.assertEqual(r1, r2)
            self.assertTrue(r1['terminal'])
            self.assertEqual(r1['completeness'], 'complete')

            # Missing checkpoint/commits rejected by merge_workers when scan_id is present
            scan_p = sd / 'scan.json'
            scan_p.write_text(json.dumps({'scan_id': 'expected'}), encoding='utf-8')
            orphan_part = sd / 'part_orphan.jsonl'
            _write_jsonl(orphan_part, [rec('x')])
            with self.assertRaises(ValueError):
                merge_workers([orphan_part], out_dir=sd / 'out_orphan', scan_path=scan_p)

    def test_d3_coverage_inaccessible_future_freshness_and_bounded_summary(self):
        from inventory_common import read_inventory
        from inventory_stats import evaluate_scan_coverage
        from drive_audit import _bounded_summary, check_freshness
        with tempfile.TemporaryDirectory() as d:
            sd = Path(d)
            inv = sd / 'inv.jsonl'
            _write_jsonl(inv, [{'id': 'a', 'title': 'a.txt', 'mimeType': 'text/plain', 'fileSize': 10, 'parentId': 'hidden', 'owner': 'me'}])
            rows, diag = read_inventory(inv, me='me')
            scan = {'scope': {'root_id': 'root'}, 'exclusions': [], 'queue': [], 'failures': [], 'per_folder_cursor': {}, 'visited_ids': ['root'], 'inaccessible_ids': ['hidden'], 'completeness': 'complete', 'expected_shards': ['a'], 'completed_shards': ['a']}
            cov = evaluate_scan_coverage(rows, diag, scan)
            self.assertEqual(cov['coverage'], 'partial_or_unknown')
            self.assertEqual(cov['inaccessible_parents'], ['hidden'])

            # Future watermark rejected
            fr = check_freshness({'completeness': 'complete', 'scope': {'root_id': 'root'}, 'exclusions': [], 'completed_watermark': '2027-01-01T00:00:00Z'}, account=None, root_id='root', exclusions=[], now_iso='2026-12-16T00:00:00Z')
            self.assertEqual(fr['status'], 'needs_rescan')
            self.assertFalse(fr['rough_capacity_only'])

            # _bounded_summary with tight 64-byte UTF-8 limit emits valid JSON <= 64 bytes
            s_out = _bounded_summary({'coverage': '日本語' * 100, 'output_files': {'x': '日本語' * 100}}, 64)
            self.assertLessEqual(len(s_out.encode('utf-8')), 64)
            parsed = json.loads(s_out)
            self.assertTrue(parsed.get('summary_truncated'))

    def test_d4_strict_evidence_gates_and_policy_digest_approval(self):
        from inventory_common import normalize
        from validate_ledger import validate, digest
        op = {'operation_id': 'M1', 'action': 'move', 'file_id': 'a', 'expected_source_parents': ['root'], 'expected_name': 'a.txt', 'target_parent': 'target', 'conditions': [], 'depends_on': [], 'evidence': {}, 'eligibility': 'eligible'}
        op['operation_digest'] = digest(op, 'operation_digest')
        plan = {'schema_version': 3, 'plan_id': 'p1', 'revision': 1, 'policy_version': 'v1', 'inventory_ref': 'inv', 'operations': [op], 'groups': []}
        plan['plan_digest'] = digest(plan, 'plan_digest')
        policy = {'version': 'v1', 'permitted_actions': ['move'], 'disposition': 'keep', 'personal_account_priority': True, 'account_roles': {'me': 'personal_managed'}, 'excluded_roots': ['protected']}
        rr = [
            normalize({'id': 'a', 'title': 'different.txt', 'mimeType': 'text/plain', 'fileSize': 10, 'parentId': 'actual', 'owner': 'me'}, me='me'),
            normalize({'id': 'target', 'title': 'target', 'mimeType': 'application/vnd.google-apps.folder', 'parentId': 'protected', 'owner': 'me'}, me='me'),
        ]
        res = validate(plan, policy_record=policy, inventory_rows=rr)
        self.assertFalse(res['valid'])
        self.assertFalse(res['execution_authorized'])
        self.assertTrue(any('expected_name' in e for e in res['errors']))
        self.assertTrue(any('expected_source_parents' in e for e in res['errors']))
        self.assertTrue(any('excluded root' in e for e in res['errors']))

        # Approval without matching policy_digest must not approve after policy content changes
        approval = {'plan_id': 'p1', 'revision': 1, 'plan_digest': plan['plan_digest'], 'policy_version': 'v1', 'operation_ids': ['M1'], 'operation_digests': {'M1': op['operation_digest']}, 'explicit_trash_ids': [], 'approval_ref': 'synthetic', 'recorded_at': '2026-12-16T00:00:00Z', 'conditions': []}
        policy['visibility_constraints'] = ['changed constraint']
        res2 = validate(plan, [approval], policy_record=policy, inventory_rows=rr)
        self.assertFalse(res2['valid'])
        self.assertEqual(res2['approved_count'], 0)
        self.assertTrue(any('policy_digest' in e for e in res2['errors']))

    def test_end_to_end_cli_pipeline_and_strict_validation(self):
        from validate_ledger import digest
        with tempfile.TemporaryDirectory() as d:
            wd = Path(d)
            shard_dir = wd / 'shards'
            out_dir = wd / 'merged'
            scan_p = wd / 'scan.json'
            scan_p.write_text(json.dumps({
                'scan_id': 'e2e_scan',
                'scope': {'root_id': 'root'},
                'exclusions': ['protected'],
                'expected_shards': ['s1'],
                'completed_shards': ['s1'],
                'visited_ids': ['root', 'target_dir'],
                'inaccessible_ids': [],
                'queue': [],
                'failures': [],
                'per_folder_cursor': {},
                'completeness': 'complete',
            }), encoding='utf-8')

            # 1. commit-page via CLI
            page_in = wd / 'page1.json'
            page_in.write_text(json.dumps([
                {'id': 'f_move', 'title': 'notes.txt', 'mimeType': 'text/plain', 'fileSize': 128, 'parentId': 'root', 'owner': 'me', 'modifiedTime': '2026-01-01T00:00:00Z', 'trashed': False},
                {'id': 'target_dir', 'title': 'Organized', 'mimeType': 'application/vnd.google-apps.folder', 'parentId': 'root', 'owner': 'me', 'trashed': False},
            ]), encoding='utf-8')
            r_cp = subprocess.run([
                sys.executable, str(SCRIPTS / 'drive_audit.py'), 'commit-page',
                '--state-dir', str(shard_dir), '--scan-id', 'e2e_scan', '--shard-id', 's1',
                '--account', 'me', '--connector', 'local_test', '--query', 'root',
                '--page-size', '50', '--records-json', str(page_in), '--me', 'me',
            ], capture_output=True, text=True)
            self.assertEqual(r_cp.returncode, 0, r_cp.stderr)

            # 2. trace CLI
            r_tr = subprocess.run([
                sys.executable, str(SCRIPTS / 'drive_audit.py'), 'trace',
                '--state-dir', str(shard_dir), '--worker-id', 's1', '--tool', 'list_folder_page',
                '--phase', 'completed', '--args-json', '{"folder_id": "root"}', '--count', '2',
            ], capture_output=True, text=True)
            self.assertEqual(r_tr.returncode, 0, r_tr.stderr)

            # 3. recover CLI
            r_rec = subprocess.run([
                sys.executable, str(SCRIPTS / 'drive_audit.py'), 'recover',
                '--state-dir', str(shard_dir), '--shard-id', 's1',
            ], capture_output=True, text=True)
            self.assertEqual(r_rec.returncode, 0, r_rec.stderr)
            self.assertEqual(json.loads(r_rec.stdout)['completeness'], 'complete')

            # 4. merge CLI
            r_m = subprocess.run([
                sys.executable, str(SCRIPTS / 'drive_audit.py'), 'merge',
                '--parts', str(shard_dir / 'part_s1.jsonl'), '--traces', str(shard_dir / 'trace_s1.jsonl'),
                '--out-dir', str(out_dir), '--scan', str(scan_p), '--me', 'me',
            ], capture_output=True, text=True)
            self.assertEqual(r_m.returncode, 0, r_m.stderr)
            m_json = json.loads(r_m.stdout)
            self.assertEqual(m_json['integrity'], 'ok')
            inv_digest = m_json['telemetry']['inventory_digest']

            # 5. analyze-all CLI
            r_an = subprocess.run([
                sys.executable, str(SCRIPTS / 'drive_audit.py'), 'analyze-all',
                m_json['canonical_inventory_path'], '--out-dir', str(wd / 'analysis'),
                '--scan', str(scan_p), '--me', 'me', '--root-id', 'root', '--summary-only',
            ], capture_output=True, text=True)
            self.assertEqual(r_an.returncode, 0, r_an.stderr)
            an_json = json.loads(r_an.stdout)
            self.assertEqual(an_json['file_count'], 1)
            self.assertEqual(an_json['coverage'], 'reported_complete_scope')

            # 6. validate_ledger --strict CLI (valid candidate -> exit 0)
            policy = {'version': 'v1', 'permitted_actions': ['move'], 'disposition': 'keep', 'personal_account_priority': True, 'account_roles': {'me': 'personal_managed'}, 'excluded_roots': ['protected']}
            pol_digest = digest(policy, 'policy_digest')
            policy_p = wd / 'policy.json'
            policy_p.write_text(json.dumps(policy), encoding='utf-8')
            op = {'operation_id': 'M1', 'action': 'move', 'file_id': 'f_move', 'expected_source_parents': ['root'], 'expected_name': 'notes.txt', 'target_parent': 'target_dir', 'conditions': [], 'depends_on': [], 'evidence': {}, 'eligibility': 'eligible'}
            op['operation_digest'] = digest(op, 'operation_digest')
            plan = {'schema_version': 3, 'plan_id': 'p_e2e', 'revision': 1, 'policy_version': 'v1', 'policy_digest': pol_digest, 'inventory_ref': 'inv', 'inventory_digest': inv_digest, 'operations': [op], 'groups': []}
            plan['plan_digest'] = digest(plan, 'plan_digest')
            plan_p = wd / 'plan.json'
            plan_p.write_text(json.dumps(plan), encoding='utf-8')
            app = {'plan_id': 'p_e2e', 'revision': 1, 'plan_digest': plan['plan_digest'], 'policy_version': 'v1', 'policy_digest': pol_digest, 'operation_ids': ['M1'], 'operation_digests': {'M1': op['operation_digest']}, 'explicit_trash_ids': [], 'approval_ref': 'user_cli', 'recorded_at': '2026-12-16T00:00:00Z', 'conditions': []}
            app_p = wd / 'approvals.jsonl'
            app_p.write_text(json.dumps(app) + '\n', encoding='utf-8')

            r_val = subprocess.run([
                sys.executable, str(SCRIPTS / 'validate_ledger.py'), str(plan_p),
                '--approvals', str(app_p), '--policy', str(policy_p),
                '--inventory', m_json['canonical_inventory_path'], '--strict',
            ], capture_output=True, text=True)
            self.assertEqual(r_val.returncode, 0, r_val.stdout + r_val.stderr)
            val_json = json.loads(r_val.stdout)
            self.assertTrue(val_json['valid'])
            self.assertEqual(val_json['approved_count'], 1)


if __name__ == '__main__':
    unittest.main(verbosity=2)
