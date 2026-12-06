"""Cross-validate complete Python witnesses against unmodified upstream RTRlib."""
from _bootstrap import ROOT
import argparse
import hashlib
import ipaddress
import json
import resource
import subprocess
import sys
import time
from collections import Counter
from pathlib import Path
from rov_delta.datasets import cases, read_pair, stats, digest, environment, write_json, panels as panel_paths
from rov_delta.certificate import cert, transition, content_sha256, witness_payload
from rov_delta.triage_projection import mixed_panel, unfold, affect
from rov_delta.direct_eval import Direct, hist, prefix, evidence, semantic_metrics
COMMIT = 'de65985c782ee747bf21a250f9565f019b70d766'
DATA_DIR = Path('data')
DATA = Path('output/crossval')
BIN = DATA / 'rtrlib_rov_cli'


def file_identity(paths):
    return {p.name: digest(p) for p in paths}


def compile_cli(source, compiler='cc'):
    source = Path(source).resolve()
    commit = subprocess.check_output(['git', '--no-optional-locks', '-C', str(source), 'rev-parse', 'HEAD'],
        text=True).strip()
    if commit != COMMIT:
        raise ValueError('RTRlib commit does not match the pinned revision')
    status = subprocess.check_output(['git', '--no-optional-locks', '-C', str(source), 'status', '--porcelain'],
        text=True)
    if status.strip():
        raise ValueError('RTRlib checkout must be unmodified')
    names = ['pfx/trie/trie.c', 'pfx/trie/trie-pfx.c', 'lib/ip.c', 'lib/ipv4.c',
             'lib/ipv6.c', 'lib/alloc_utils.c', 'lib/utils.c', 'lib/convert_byte_order.c', 'lib/log.c']
    files = [source / 'rtrlib' / name for name in names]
    driver = ROOT / 'external/rtrlib_rov_cli.c'
    DATA.mkdir(parents=True, exist_ok=True)
    subprocess.run([compiler, '-O3', '-std=gnu11', '-pthread', '-I', str(source),
                    str(driver), *map(str, files), '-o', str(BIN)], check=True)
    return dict(commit=commit, optimization='-O3', api='rtr_pfx_table_validate',
                source_sha256=file_identity(files + [driver]), binary_sha256=digest(BIN))

def export_snapshot(s, w, path):
    cls = ipaddress.IPv4Address if w == 32 else ipaddress.IPv6Address
    with path.open('w') as f:
        for n in sorted(s):
            for (x, d, m) in sorted(s[n]):
                f.write(f'{n} {cls(x)} {d} {m}\n')

def run_c(a, b, w, queries, stem):
    pa = DATA / f'{stem}.old.vrp'
    pb = DATA / f'{stem}.new.vrp'
    pq = DATA / f'{stem}.queries'
    ps = DATA / f'{stem}.states'
    pc = DATA / f'{stem}.changes.tsv'
    export_snapshot(a, w, pa)
    export_snapshot(b, w, pb)
    cls = ipaddress.IPv4Address if w == 32 else ipaddress.IPv6Address
    with pq.open('w') as f:
        for (x, d, n) in queries:
            f.write(f'{cls(x)} {d} {n}\n')
    result = json.loads(subprocess.check_output([str(BIN), str(pa), str(pb), str(pq), str(ps), str(pc)],
        text=True))
    result['artifacts'] = file_identity([pa, pb, pq, ps, pc])
    result['query_summary_ms'] = stats(result['query_ms'])
    result['single_total_ms'] = result['build_ms'] + result['query_ms'][0]
    result['seven_total_ms'] = result['build_ms'] + sum(result['query_ms'])
    result['seven_amortized_ms'] = result['seven_total_ms'] / 7
    return (result, ps.read_bytes())

def unit_test():
    a = {0: {(int(ipaddress.IPv4Address('10.0.0.0')), 8, 24)},
        1: {(int(ipaddress.IPv4Address('192.0.2.0')), 24, 24)}}
    q = [(int(ipaddress.IPv4Address(x)),
        d,
        n) for (x,
        d,
        n) in [('10.0.0.0', 8, 0),
        ('10.1.0.0', 16, 1),
        ('192.0.2.0', 24, 1),
        ('192.0.2.0', 25, 1),
        ('192.0.0.0', 16, 1)]]
    (_, states) = run_c(a, a, 32, q, 'unit4')
    assert states == b'IIIIVVIINN', states
    a = {0: {(0, 128, 128)}, 4294967295: {(1, 128, 128)}}
    (_, states) = run_c(a, a, 128, [(0, 128, 0), (1, 128, 4294967295), (2, 128, 1)], 'unit6')
    assert states == b'IIVVNN', states
    return dict(ipv4=5, ipv6=3, passed=True)

def calculate(c, ci):
    (a, b, _) = read_pair(c)
    w = c['width']
    parse = Counter()
    keys = sorted(mixed_panel(panel_paths(c, DATA_DIR), 'strict', parse)[w])
    queries = [unfold(k) for k in keys]
    (cr, states) = run_c(a, b, w, queries, f'case{ci}')
    t = time.perf_counter()
    (cv, gg) = cert(a, b, w)
    build = (time.perf_counter() - t) * 1000
    times = []
    gold = None
    for rep in range(-1, 7):
        t = time.perf_counter()
        changed = [i for (i, (x, d, n)) in enumerate(queries) if affect(cv, gg, w, x, d, n)]
        elapsed = (time.perf_counter() - t) * 1000
        if gold is None:
            gold = changed
        assert gold == changed
        if rep < 0:
            warm = elapsed
        else:
            times.append(elapsed)
    rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / (1024 ** 2 if sys.platform == 'darwin' else 1024)
    direct = Direct(a, w)
    out = bytearray()
    counts = Counter()
    changes = []
    for (i, (x, d, n)) in enumerate(queries):
        before = direct.state(x, d, n)
        after = transition(cv, gg, w, x, d, n, before)
        out.extend((before + after).encode())
        if before != after:
            counts[before + after] += 1
            changes.append(i)
    assert bytes(out) == states, 'full old/new state stream mismatch'
    assert gold == changes and hist(counts) == cr['transitions']
    path = DATA / f'case{ci}.witness_changes.jsonl'
    with path.open('w') as f:
        for i in changes:
            (x, d, n) = queries[i]
            f.write(json.dumps(dict(index=i,
                prefix=prefix(x, d, w),
                asn=n,
                transition=states[2 * i:2 * i + 2].decode())) + '\n')
    absent = []
    keyset = set(keys)
    dn = Direct(b, w)
    for (n, sides) in sorted(gg.items()):
        if len(absent) >= 6:
            break
        for side in sides:
            for (d, xs) in sorted(side.items()):
                for (lo, hi) in xs:
                    for q in {lo, hi - 1, (lo + hi) // 2}:
                        x = q << w - d
                        k = x << 40 | d << 32 | n
                        if k in keyset:
                            continue
                        before = direct.state(x, d, n)
                        after = dn.state(x, d, n)
                        if before != after:
                            item = dict(prefix=prefix(x, d, w),
                                asn=n,
                                transition=before + after,
                                observed=False,
                                **evidence(a, b, w, x, d, n, (direct, dn)))
                            if item not in absent:
                                absent.append(item)
                            if len(absent) >= 6:
                                break
                    if len(absent) >= 6:
                        break
                if len(absent) >= 6:
                    break
            if len(absent) >= 6:
                break
    metrics = semantic_metrics(a, b, w, (cv, gg))
    public_case = {k: v for k, v in c.items() if k not in ('old_files', 'new_files')}
    return dict(**public_case,
        panel_files=['data/' + str(Path(p).relative_to(DATA_DIR)) for p in panel_paths(c, DATA_DIR)],
        panel_date='2026-12-02' if c['left'].endswith('.csv') else c['right'],
        parsing=dict(parse),
        queries=len(queries),
        transitions=hist(counts),
        changed=len(changes),
        state_mismatches=0,
        changed_index_mismatches=0,
        state_stream_sha256=hashlib.sha256(out).hexdigest(),
        rtrlib=cr,
        rov_delta=dict(build_ms=build, query_ms=times, query_summary_ms=stats(times), warmup_ms=warm, peak_rss_mib=rss, single_total_ms=build + times[0], seven_total_ms=build + sum(times), seven_amortized_ms=(build + sum(times)) / 7, witness_sha256=content_sha256(witness_payload((cv, gg)))),
        nonobserved_examples=absent,
        semantic_metrics=metrics,
        changed_evidence='output/crossval/' + path.name)

def main():
    global DATA_DIR, DATA, BIN
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--data-dir', type=Path, default=Path('data'))
    parser.add_argument('--rtrlib-dir', type=Path, default=Path('data/rtrlib'))
    parser.add_argument('--compiler', default='cc')
    parser.add_argument('--out', type=Path, default=Path('output/rtrlib_crossval.json'))
    parser.add_argument('--work-dir', type=Path, default=Path('output/crossval'))
    parser.add_argument('--worker', type=int, help=argparse.SUPPRESS)
    parser.add_argument('--unit-only', action='store_true')
    args = parser.parse_args()
    DATA_DIR, DATA = args.data_dir, args.work_dir.resolve()
    DATA.mkdir(parents=True, exist_ok=True)
    BIN = DATA / 'rtrlib_rov_cli'
    selected = [c for c in cases('holdout', DATA_DIR) if c['right'] in ('2025-09-03', '2026-09-02')] + cases('console',
        DATA_DIR)
    if args.worker is not None:
        print(json.dumps(calculate(selected[args.worker], args.worker)))
        return
    build = compile_cli(args.rtrlib_dir, args.compiler)
    report = dict(environment=environment(), build=build, tests=unit_test(), cases=[])
    if not args.unit_only:
        for index in range(len(selected)):
            command = [sys.executable, '-B', __file__, '--worker', str(index),
                       '--data-dir', str(DATA_DIR), '--work-dir', str(DATA)]
            row = json.loads(subprocess.check_output(command, text=True))
            report['cases'].append(row)
            write_json(args.out, report)
            print(f"PASS case {index + 1}: {row['queries']} queries")
    report['total_queries'] = sum(c['queries'] for c in report['cases'])
    report['complete'] = not args.unit_only
    write_json(args.out, report)
    print('RTRlib validation PASS')


if __name__ == '__main__':
    main()
