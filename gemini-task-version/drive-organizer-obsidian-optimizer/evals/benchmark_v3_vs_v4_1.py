#!/usr/bin/env python3
"""Fixed synthetic benchmark comparing v3 vs v4.1 on identical inputs (no live Drive)."""
import argparse
import json
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

DEFAULT_V4_SCRIPTS = Path(__file__).resolve().parent.parent / 'scripts'
def _find_default_v3_scripts():
    here = Path(__file__).resolve()
    for p in here.parents:
        cand = p / 'skills/user/drive-organizer-obsidian-optimizer/scripts'
        if cand.is_dir():
            return cand
        cand2 = p / 'v3_reference/scripts'
        if cand2.is_dir():
            return cand2
    return here.parent.parent / 'v3_scripts_not_found'

DEFAULT_V3_SCRIPTS = _find_default_v3_scripts()

# Fixed synthetic dataset reproducing c_4b8e50cec15e993b + C1-C4 cases (100 records: 40 ok_i + 10 ext_i)
EXPECTED_OK_IDS = {f'ok_{i}' for i in range(40)}
EXPECTED_CONFLICT_IDS = {f'ext_{i}' for i in range(10)}
RECORDS = []
for i in range(40):
    RECORDS.append({'id': f'ok_{i}', 'title': f'doc_{i}.pdf', 'mimeType': 'application/pdf', 'fileSize': 1000 + i, 'modifiedTime': '2026-01-01T00:00:00Z', 'parentId': 'root', 'owner': 'me', 'viewUrl': f'https://x/{i}'})
    RECORDS.append({'id': f'ok_{i}', 'title': f'doc_{i}.pdf', 'mimeType': 'application/pdf', 'fileSize': str(1000 + i), 'modifiedTime': '2026-01-01T00:00:00Z', 'parentId': 'root', 'owner': 'me', 'sha256': f'{i:064x}'})
for i in range(10):
    RECORDS.append({'id': f'ext_{i}', 'title': f'ext_{i}.pdf', 'mimeType': 'application/pdf', 'fileSize': 500, 'parentId': 'root', 'owner': 'owner-a', 'trashed': False})
    RECORDS.append({'id': f'ext_{i}', 'title': f'ext_{i}.pdf', 'mimeType': 'application/pdf', 'fileSize': 500, 'parentId': 'root', 'owner': 'owner-b', 'trashed': True})


def _timed_run(cmd, runs):
    times = []
    last = None
    for _ in range(runs):
        t0 = time.perf_counter()
        last = subprocess.run(cmd, capture_output=True, text=True)
        times.append(round((time.perf_counter() - t0) * 1000, 2))
    return last, round(statistics.median(times), 2), times


def run_benchmark(v3_scripts: Path, v4_scripts: Path, runs: int = 3):
    if not v3_scripts.is_dir():
        raise FileNotFoundError(f'v3 scripts directory not found: {v3_scripts}')
    if not v4_scripts.is_dir():
        raise FileNotFoundError(f'v4.1 scripts directory not found: {v4_scripts}')

    with tempfile.TemporaryDirectory() as d:
        inv = Path(d) / 'fixed_input.jsonl'
        inv.write_text('\n'.join(json.dumps(r, ensure_ascii=False) for r in RECORDS) + '\n', encoding='utf-8')

        v3_res, v3_med_ms, v3_times = _timed_run(
            [sys.executable, str(v3_scripts / 'inventory_stats.py'), str(inv), '--me', 'me'],
            runs,
        )
        v3_json = json.loads(v3_res.stdout)
        v3_conflict_ids = set(v3_json.get('diagnostics', {}).get('conflicting_ids', []))

        # Same-tool comparison: v4.1 inventory_stats.py vs v3 inventory_stats.py
        v4_stats_res, v4_stats_med_ms, v4_stats_times = _timed_run(
            [sys.executable, str(v4_scripts / 'inventory_stats.py'), str(inv), '--me', 'me'],
            runs,
        )
        v4_stats_json = json.loads(v4_stats_res.stdout)
        v4_stats_conflict_ids = set(v4_stats_json.get('diagnostics', {}).get('conflicting_ids', []))

        # Unified CLI with --summary-only
        v4_cli_res, v4_cli_med_ms, v4_cli_times = _timed_run(
            [sys.executable, str(v4_scripts / 'drive_audit.py'), 'analyze-all', str(inv), '--out-dir', str(Path(d) / 'v4_out'), '--me', 'me', '--root-id', 'root', '--summary-only'],
            runs,
        )
        v4_cli_json = json.loads(v4_cli_res.stdout)
        v4_cli_conflict_ids = set(v4_cli_json.get('unresolved_conflict_ids', []))

        # Also extract accepted valid IDs via v3/v4 inventory_common to compute exact set diffs
        v3_ids_out = subprocess.check_output(
            [sys.executable, '-c', f'import sys,json;sys.path.insert(0,{str(v3_scripts)!r});from inventory_common import read_inventory;r,_=read_inventory({str(inv)!r},"me");print(json.dumps([x["file_id"] for x in r]))'],
            text=True,
        )
        v3_valid_ids = set(json.loads(v3_ids_out))

        v4_ids_out = subprocess.check_output(
            [sys.executable, '-c', f'import sys,json;sys.path.insert(0,{str(v4_scripts)!r});from inventory_common import read_inventory;r,_=read_inventory({str(inv)!r},"me");print(json.dumps([x["file_id"] for x in r]))'],
            text=True,
        )
        v4_valid_ids = set(json.loads(v4_ids_out))

        report = {
            'input_records': len(RECORDS),
            'expected_ok_count': len(EXPECTED_OK_IDS),
            'expected_conflict_count': len(EXPECTED_CONFLICT_IDS),
            'runs_per_command': runs,
            'v3_inventory_stats': {
                'exit_code': v3_res.returncode,
                'median_ms': v3_med_ms,
                'all_ms': v3_times,
                'stdout_bytes': len(v3_res.stdout.encode('utf-8')),
                'valid_files': v3_json['file_count'],
                'detected_conflicts': len(v3_conflict_ids),
                'true_positive_ok': len(v3_valid_ids & EXPECTED_OK_IDS),
                'false_conflicts_on_enrichment': len(EXPECTED_OK_IDS & v3_conflict_ids),
                'missed_conflicts': len(EXPECTED_CONFLICT_IDS - v3_conflict_ids),
                'false_ok_accepts': len(v3_valid_ids & EXPECTED_CONFLICT_IDS),
            },
            'v4_1_inventory_stats_same_mode': {
                'exit_code': v4_stats_res.returncode,
                'median_ms': v4_stats_med_ms,
                'all_ms': v4_stats_times,
                'stdout_bytes': len(v4_stats_res.stdout.encode('utf-8')),
                'valid_files': v4_stats_json['file_count'],
                'detected_conflicts': len(v4_stats_conflict_ids),
                'true_positive_ok': len(v4_valid_ids & EXPECTED_OK_IDS),
                'false_conflicts_on_enrichment': len(EXPECTED_OK_IDS & v4_stats_conflict_ids),
                'missed_conflicts': len(EXPECTED_CONFLICT_IDS - v4_stats_conflict_ids),
                'false_ok_accepts': len(v4_valid_ids & EXPECTED_CONFLICT_IDS),
            },
            'v4_1_drive_audit_summary_only': {
                'exit_code': v4_cli_res.returncode,
                'median_ms': v4_cli_med_ms,
                'all_ms': v4_cli_times,
                'stdout_bytes': len(v4_cli_res.stdout.encode('utf-8')),
                'valid_files': v4_cli_json['file_count'],
                'detected_conflicts': len(v4_cli_conflict_ids),
                'missed_conflicts': len(EXPECTED_CONFLICT_IDS - v4_cli_conflict_ids),
                'integrity': v4_cli_json['integrity'],
            },
        }
        print(json.dumps(report, ensure_ascii=False, indent=2))


def main():
    ap = argparse.ArgumentParser(description='Compare v3 vs v4.1 on fixed synthetic input')
    ap.add_argument('--v3-scripts', type=Path, default=DEFAULT_V3_SCRIPTS)
    ap.add_argument('--v4-scripts', type=Path, default=DEFAULT_V4_SCRIPTS)
    ap.add_argument('--runs', type=int, default=3)
    args = ap.parse_args()
    run_benchmark(args.v3_scripts.resolve(), args.v4_scripts.resolve(), runs=max(1, args.runs))


if __name__ == '__main__':
    main()
