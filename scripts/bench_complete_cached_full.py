"""Three complete-witness modes with fresh fork-child isolation per run."""
from _bootstrap import ROOT
from rov_delta.datasets import environment
DATA_DIR = ROOT / "data"
import sys
import argparse
import gc
import hashlib
import json
import multiprocessing
import os
import platform
import random
import resource
import time
import traceback
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from statistics import median, quantiles
from rov_delta.diff import antichain, cover_rank, load, address
from rov_delta.certificate import auth, cert, subtract, canonical_json, witness_payload
from rov_delta.selective_cert import prepare_old, cert_selective, prepare_cached_full, cached_full_cert, wire
from rov_delta.datasets import PAIRS, TALS

def stats(values):
    (q1, _, q3) = quantiles(values, n=4, method='inclusive') if len(values) > 1 else [values[0]] * 3
    return dict(n=len(values),
        median=median(values),
        q1=q1,
        q3=q3,
        iqr=q3 - q1,
        min=min(values),
        max=max(values))

def read_snapshot(paths, w):
    out = defaultdict(set)
    raw = 0
    for p in paths:
        (g, n) = load(Path(p))
        raw += n
        for (asn, rows) in g[w].items():
            out[asn].update(rows)
    return (out, raw)

def holdout_cases(dates_filter=None):
    out = []
    for (a, b) in PAIRS:
        if dates_filter and b not in dates_filter:
            continue
        for w in (32, 128):
            out.append(dict(left=a,
                right=b,
                old_files=[str(DATA_DIR / 'holdout' / f'{a}-{t}.csv.xz') for t in TALS],
                new_files=[str(DATA_DIR / 'holdout' / f'{b}-{t}.csv.xz') for t in TALS],
                width=w))
    return out

def worker(conn, a, b, w, mode, gold):
    try:
        t0 = time.perf_counter()
        if mode == 'full_cert':
            state = None
        elif mode == 'cached_full_cert':
            state = prepare_cached_full(a, w)
        elif mode == 'cert_selective':
            state = prepare_old(a, w)
        else:
            raise ValueError(f'unknown mode {mode}')
        setup_ms = (time.perf_counter() - t0) * 1000.0
        t1 = time.perf_counter()
        if mode == 'full_cert':
            out = cert(a, b, w)
        elif mode == 'cached_full_cert':
            out = cached_full_cert(state, b)
        else:
            out = cert_selective(state, b)
        elapsed_ms = (time.perf_counter() - t1) * 1000.0
        raw = wire(out)
        if raw != gold:
            raise AssertionError(f'witness byte mismatch in {mode}')
        rss_mib = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / (1024 ** 2 if sys.platform == 'darwin' else 1024)
        conn.send(dict(elapsed_ms=elapsed_ms,
            setup_ms=setup_ms,
            setup_inclusive_ms=setup_ms + elapsed_ms,
            peak_rss_mib=rss_mib,
            byte_equal=True,
            sha256=hashlib.sha256(raw).hexdigest()))
    except BaseException:
        conn.send(dict(error=traceback.format_exc()))
    finally:
        conn.close()

def main():
    global DATA_DIR
    ap = argparse.ArgumentParser()
    ap.add_argument('--out', default='output/complete_cached_bench.json')
    ap.add_argument('--repeats', type=int, default=5)
    ap.add_argument('--dates', nargs='*', default=None)
    ap.add_argument('--data-dir', type=Path, default=Path('data'))
    args = ap.parse_args()
    DATA_DIR = args.data_dir
    if args.repeats < 2:
        ap.error('--repeats must be at least 2')
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    rng = random.Random(20261206)
    modes_all = ['full_cert', 'cached_full_cert', 'cert_selective']
    report = dict(environment=dict(**environment()),
        protocol=dict(warmup=1, repeats=args.repeats, modes=modes_all, isolation='fresh fork child per mode and repetition; serial execution', cached_full_setup='immutable old groups + precomputed old coverage rank antichain; no future awareness', selective_setup='immutable old groups + full old prefix occupancy counts and sorted keys; no future awareness', wire='100% canonical JSON byte equality of complete (coverage, authorization) payload across all 3 modes', ordering_seed=20261206),
        cases=[])
    selected = holdout_cases(args.dates)
    if not selected:
        ap.error('No holdout pairs match --dates')
    for c in selected:
        (a, na) = read_snapshot(c['old_files'], c['width'])
        (b, nb) = read_snapshot(c['new_files'], c['width'])
        address.cache_clear()
        gold = wire(cert(a, b, c['width']))
        runs = {m: [] for m in modes_all}
        warmups = {m: [] for m in modes_all}
        order = []
        for rep in range(-1, args.repeats):
            ms = list(modes_all)
            rng.shuffle(ms)
            order.append(ms)
            for mode in ms:
                ctx = multiprocessing.get_context('fork')
                (recv, send) = ctx.Pipe(False)
                proc = ctx.Process(target=worker, args=(send, a, b, c['width'], mode, gold))
                proc.start()
                send.close()
                row = recv.recv()
                recv.close()
                proc.join()
                if proc.exitcode != 0 or 'error' in row:
                    raise RuntimeError(f'worker failed: {row}')
                (warmups if rep < 0 else runs)[mode].append(row)
        summary = {m: {k: stats([r[k] for r in rows]) for k in ['elapsed_ms', 'setup_ms', 'setup_inclusive_ms', 'peak_rss_mib']} for (m,
            rows) in runs.items()}
        med_full = summary['full_cert']['elapsed_ms']['median']
        med_cf = summary['cached_full_cert']['elapsed_ms']['median']
        med_sel = summary['cert_selective']['elapsed_ms']['median']
        med_sel_inc = summary['cert_selective']['setup_inclusive_ms']['median']
        med_cf_inc = summary['cached_full_cert']['setup_inclusive_ms']['median']
        entry = dict(left=c['left'],
            right=c['right'],
            width=c['width'],
            raw_counts=[na, nb],
            wire_bytes=len(gold),
            wire_sha256=hashlib.sha256(gold).hexdigest(),
            runs=runs,
            warmups=warmups,
            ordering=order,
            summary=summary,
            speedup_sel_vs_full=med_full / med_sel,
            speedup_sel_vs_cached_full=med_cf / med_sel,
            speedup_cached_full_vs_full=med_full / med_cf,
            speedup_sel_inc_vs_full=med_full / med_sel_inc,
            speedup_sel_inc_vs_cached_full_inc=med_cf_inc / med_sel_inc,
            saved_ms_vs_full=med_full - med_sel,
            saved_ms_vs_cached_full=med_cf - med_sel)
        report['cases'].append(entry)
        out_path.write_text(json.dumps(report, indent=2, allow_nan=False) + '\n')
        print(f"{c['right']} w={c['width']:3d} | full={med_full:7.1f}ms  cached_full={med_cf:7.1f}ms  sel={med_sel:6.1f}ms | sel/cf={med_cf / med_sel:.2f}x  sel/full={med_full / med_sel:.2f}x",
            flush=True)
        del a, b, gold
        gc.collect()

    def agg(subset):
        return dict(count=len(subset),
            full_ms_median=median([x['summary']['full_cert']['elapsed_ms']['median'] for x in subset]),
            cached_full_ms_median=median([x['summary']['cached_full_cert']['elapsed_ms']['median'] for x in subset]),
            selective_ms_median=median([x['summary']['cert_selective']['elapsed_ms']['median'] for x in subset]),
            selective_setup_ms_median=median([x['summary']['cert_selective']['setup_ms']['median'] for x in subset]),
            cached_full_setup_ms_median=median([x['summary']['cached_full_cert']['setup_ms']['median'] for x in subset]),
            speedup_sel_vs_full=stats([x['speedup_sel_vs_full'] for x in subset]),
            speedup_sel_vs_cached_full=stats([x['speedup_sel_vs_cached_full'] for x in subset]),
            speedup_sel_inc_vs_full=stats([x['speedup_sel_inc_vs_full'] for x in subset]),
            wins_sel_vs_cached_full=sum((1 for x in subset if x['speedup_sel_vs_cached_full'] > 1.0)),
            wins_sel_vs_full=sum((1 for x in subset if x['speedup_sel_vs_full'] > 1.0)),
            wins_sel_inc_vs_full=sum((1 for x in subset if x['speedup_sel_inc_vs_full'] > 1.0)),
            all_byte_equal=all((r['byte_equal'] for x in subset for m in modes_all for r in x['runs'][m])))
    report['aggregate'] = dict(all=agg(report['cases']),
        ipv4=agg([x for x in report['cases'] if x['width'] == 32]),
        ipv6=agg([x for x in report['cases'] if x['width'] == 128]))
    report['complete'] = True
    out_path.write_text(json.dumps(report, indent=2, allow_nan=False) + '\n')
    print('DONE ->', out_path, flush=True)
if __name__ == '__main__':
    main()
