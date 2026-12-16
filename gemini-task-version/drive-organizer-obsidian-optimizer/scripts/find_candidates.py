#!/usr/bin/env python3
"""Read-only duplicate/name/version/theme candidate extraction. No action authorization."""
import argparse
import collections
import difflib
import itertools
import json
import re
import sys
import unicodedata
from pathlib import Path

_SCRIPT_DIR = str(Path(__file__).resolve().parent)
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)

from inventory_common import read_inventory, binary, real

VERSION_WORDS = r'最終版|最新版|最終稿|完成版|確定版|改訂版|修正版|決定版|旧版|最終|最新|新規|final|latest|new|old'
DERIVED = r'要約|抜粋|あらすじ|圧縮版|圧縮|英語版|英訳|和訳|翻訳|書き出し|エクスポート|summary|excerpt|export'
MARKERS = [
    r'^copy of\s+', r'^コピー\s*[-－~〜]?\s*', r'\s*の\s*コピー$', r'\s*[-－]\s*コピー$',
    r'\s*\(\d+\)$', r'[\s_\-・]+copy(?:\s*\d+)?$',
    r'\s*[\(【\[]\s*(?:' + VERSION_WORDS + r'|コピー|copy|v\d+(?:\.\d+)*|' + DERIVED + r')\s*\d*\s*[\)】\]]$',
    r'[\s_\-・]+(?:' + VERSION_WORDS + r'|' + DERIVED + r')\s*\d*$',
    r'(?<=\S)(?:最終版|最新版|最終稿|完成版|確定版|改訂版|修正版|決定版|旧版)\d*$',
    r'^(?:' + VERSION_WORDS + r')[\s_\-・]+',
    r'[\s_\-・]+v(?:er)?\.?\d+(?:\.\d+)*$',
]
TOKEN_RUNS = re.compile(r'[\u30a1-\u30fa\u30fc-\u30ff]+|[\u4e00-\u9fff々]+|[a-z][a-z0-9]*')


def norm(s):
    return re.sub(r'\s+', ' ', unicodedata.normalize('NFKC', s).casefold()).strip()


def split(name):
    m = re.search(r'(\.tar\.(?:gz|bz2|xz|zst)|\.excalidraw\.md|\.[A-Za-z0-9]{1,12})$', name, re.I)
    return (name[:m.start()], m.group().lower()) if m and m.start() > 0 else (name, '')


def stripped(r):
    base, ext = split(r['name']) if binary(r) else (r['name'], '')
    n = norm(base)
    for _ in range(4):
        old = n
        for pat in MARKERS + [r'^\s*[\(【\[]\s*(?:' + VERSION_WORDS + r')\s*[\)】\]]\s*']:
            s = re.sub(pat, '', n, flags=re.I).strip(' _-・')
            if s:
                n = s
        if old == n:
            break
    return n, ext


def grouped(rows, key):
    d = collections.defaultdict(list)
    for r in rows:
        d[key(r)].append(r)
    return [g for g in d.values() if len(g) > 1]


def ids(g):
    return sorted(r['file_id'] for r in g)


def analyze(rows, diag, budget=80000, vault_ids=()):
    unresolved_set = set(diag.get('conflicting_ids') or [])
    # Never allow unresolved conflicted IDs into candidate groups
    data = [r for r in rows if real(r) and r['file_id'] not in unresolved_set]
    comp = [r for r in data if binary(r) and r['size_bytes'] is not None]
    bases = {r['file_id']: stripped(r) for r in data}

    sha_clusters = grouped([r for r in comp if r['sha256']], lambda r: r['sha256'])
    sha_conflicts = []
    strong = []
    for g in sha_clusters:
        if len({r['size_bytes'] for r in g}) > 1 or len({r['md5'] for r in g if r['md5']}) > 1:
            sha_conflicts.append(ids(g))
        elif g[0]['size_bytes'] > 0:
            strong.append(g)

    md5_groups = grouped([r for r in comp if r['md5'] and r['size_bytes'] > 0], lambda r: (r['md5'], r['size_bytes']))
    md5_conflicts = [ids(g) for g in md5_groups if len({r['sha256'] for r in g if r['sha256']}) > 1]
    s = grouped([r for r in comp if r['size_bytes'] > 0 and r['modified_at']], lambda r: (r['mime'], r['size_bytes'], r['modified_at']))
    names = grouped(data, lambda r: norm(r['name']))

    def weak(g):
        if all(not binary(r) for r in g):
            return len(g) >= 4 and len({tuple(r['parent_ids']) for r in g}) == len(g)
        return all(binary(r) and r['size_bytes'] is not None for r in g) and len({r['size_bytes'] for r in g}) == len(g)

    v = [g for g in grouped(data, lambda r: bases[r['file_id']]) if len({norm(r['name']) for r in g}) > 1]
    z = grouped([r for r in comp if r['size_bytes'] > 0], lambda r: r['size_bytes'])

    folders = collections.defaultdict(list)
    for r in data:
        for p in r['parent_ids']:
            folders[p].append(r)
    seen = set()
    edges = []
    skipped = []
    checks = 0
    for p, g in sorted(folders.items()):
        if len(g) < 2:
            continue
        total = len(g) * (len(g) - 1) // 2
        visited = 0
        for a, b in itertools.combinations(sorted(g, key=lambda r: r['file_id']), 2):
            if checks >= budget:
                break
            visited += 1
            pair = tuple(sorted((a['file_id'], b['file_id'])))
            if pair in seen:
                continue
            seen.add(pair)
            checks += 1
            na, nb = bases[a['file_id']][0], bases[b['file_id']][0]
            if na == nb or min(len(na), len(nb)) < 4 or re.sub(r'\d', '#', na) == re.sub(r'\d', '#', nb):
                continue
            score = difflib.SequenceMatcher(None, na, nb).ratio()
            if score >= 0.85:
                edges.append({'ids': list(pair), 'ratio': round(score, 5), 'parent_id': p})
        if visited < total:
            skipped.append({'parent_id': p, 'unvisited_pair_slots': total - visited})

    folder_evidence = collections.defaultdict(set)
    for g in strong:
        ps = {p for r in g for p in r['parent_ids']}
        for a, b in itertools.combinations(sorted(ps), 2):
            folder_evidence[(a, b)].add(('sha', g[0]['sha256']))
    for g in s + names:
        partition = collections.defaultdict(list)
        for r in g:
            if not binary(r) or not r['size_bytes']:
                continue
            partition[(r['size_bytes'], norm(r['name']))].append(r)
        for signature, members in partition.items():
            pp = collections.defaultdict(list)
            for r in members:
                for p in r['parent_ids']:
                    pp[p].append(r)
            for a, b in itertools.combinations(sorted(pp), 2):
                ah = {r['sha256'] for r in pp[a] if r['sha256']}
                bh = {r['sha256'] for r in pp[b] if r['sha256']}
                if any(('sha', h) in folder_evidence[(a, b)] for h in ah & bh):
                    continue
                if any(not r['sha256'] for r in pp[a] + pp[b]):
                    folder_evidence[(a, b)].add(('candidate', *signature))

    themes = collections.defaultdict(list)
    for r in data:
        for token in set(TOKEN_RUNS.findall(bases[r['file_id']][0])):
            if len(token) >= (3 if token.isascii() else 2):
                themes[token].append(r)
    theme_rows = [
        {'token': t, 'ids': ids(g), 'folders': len({p for r in g for p in r['parent_ids']})}
        for t, g in themes.items()
        if 3 <= len(g) <= 50 and len({re.sub(r'[\d\s_\-・.]+', '', bases[r['file_id']][0].replace(t, '')) for r in g}) >= 2
    ]

    naming = []
    vault = set(vault_ids)
    for r in data:
        n = r['name']
        base, ext = split(n)
        issues = []
        if re.match(r'^(無題|untitled)', norm(base)):
            issues.append('untitled')
        if n != n.strip() or '  ' in n or base != base.rstrip():
            issues.append('whitespace')
        if len(base) > 60:
            issues.append('long_name')
        if re.search(r'\s[0-9a-f]{32}$', base, re.I):
            issues.append('notion_export_id')
        if re.search(r'(?:最終版|最新版|最終稿|完成版|確定版|改訂版|修正版|決定版|旧版|のコピー|\b(?:final|latest|copy)\b)', base, re.I):
            issues.append('version_or_copy_marker_review')
        if ext == '.md' and vault.intersection(r['parent_ids']) and set('#^[]|\\/:*?"<>').intersection(base):
            issues.append('vault_name_characters')
        if issues:
            naming.append({'id': r['file_id'], 'title': n, 'issues': issues})

    return {
        'total': len(data),
        'diagnostics': {
            **diag,
            'similarity_comparisons': checks,
            'similarity_skipped': skipped,
            'sha_conflicts': sha_conflicts,
            'md5_conflicts': md5_conflicts,
            'excluded_unresolved_conflict_ids': sorted(unresolved_set),
            'candidate_scope': 'provided inventory only',
        },
        'broken_rows': len(diag['invalid_rows']),
        'groups': {
            'SHA256': [ids(g) for g in strong],
            'MD5': [ids(g) for g in md5_groups if ids(g) not in md5_conflicts],
            'S': [ids(g) for g in s],
            'N': [ids(g) for g in names if not weak(g)],
            'N_weak': [ids(g) for g in names if weak(g)],
            'V': [ids(g) for g in v],
            'P': [e['ids'] for e in edges],
            'Z': [ids(g) for g in z],
        },
        'similarity_edges': edges,
        'size_groups': [
            {
                'size_bytes': g[0]['size_bytes'],
                'ids': ids(g),
                'unhashed_ids': ids([r for r in g if not r['sha256']]),
                'raw_hash_lookup_ids': ids([r for r in g if not r['sha256']]),
                'raw_hash_lookup_needed': any(not r['sha256'] for r in g),
            }
            for g in z
        ],
        'folder_duplicates': [
            {'folders': list(pair), 'unique_evidence_count': len(signatures), 'pairs': len(signatures)}
            for pair, signatures in sorted(folder_evidence.items())
            if len(signatures) >= 5
        ],
        'themes': sorted(theme_rows, key=lambda x: (-x['folders'], -len(x['ids']), x['token'])),
        'naming': naming,
        'empty': ids([r for r in comp if r['size_bytes'] == 0]),
        'unknown_sizes': ids([r for r in data if r['size_bytes'] is None]),
        'others': ids([r for r in data if r['owner_status'] == 'other']),
        'owner_unknown': ids([r for r in data if r['owner_status'] == 'unknown']),
        'candidate_only': True,
    }


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('inventory')
    p.add_argument('--me')
    p.add_argument('--json', action='store_true')
    p.add_argument('--comparison-budget', type=int, default=80000)
    p.add_argument('--vault-parent', action='append', default=[])
    a = p.parse_args()
    if a.comparison_budget < 0:
        p.error('budget must be nonnegative')
    try:
        rows, d = read_inventory(a.inventory, a.me)
        out = analyze(rows, d, a.comparison_budget, a.vault_parent)
    except (ValueError, OSError) as e:
        p.error(str(e))
    if a.json:
        print(json.dumps(out, ensure_ascii=False, indent=2))
    else:
        print('# 候補一覧（処置・完全性を保証しない）')
        print(f"入力内実ファイル: {out['total']} 件 / integrity: {d['input_integrity_ok']}")
        mapping = {r['file_id']: r for r in rows}

        def label(i):
            r = mapping[i]
            return f"{r['name']!r} | {r.get('path') or ','.join(r['parent_ids'])} | {r['size_bytes']} bytes | id {i}"

        for key, groups in out['groups'].items():
            print(f'\n## {key}: {len(groups)} groups')
            for i, g in enumerate(groups, 1):
                print(f'### {key}{i} ({len(g)} files)')
                for ident in g[:10]:
                    print('- ' + label(ident))
                if len(g) > 10:
                    print(f'- ... +{len(g)-10} (display only; --json has full members)')
        for key in ('folder_duplicates', 'themes', 'naming', 'empty', 'unknown_sizes', 'others', 'owner_unknown'):
            print(f'\n## {key}: {len(out[key])}')
            for x in out[key][:30]:
                print('- ' + (label(x) if isinstance(x, str) and x in mapping else json.dumps(x, ensure_ascii=False)))
            if len(out[key]) > 30:
                print(f'- ... +{len(out[key])-30} (display only)')
        print('\n診断・全件は --json で取得。')
        print(json.dumps({k: v for k, v in out['diagnostics'].items() if k != 'unresolved_conflicts'}, ensure_ascii=False))
    return 0 if d['input_integrity_ok'] else 2


if __name__ == '__main__':
    sys.exit(main())
