"""Seven daily snapshots, complete witnesses, and six-hop envelope composition."""
from _bootstrap import ROOT
import argparse
import gc
import time
import resource
import sys
import json
from pathlib import Path
from statistics import median
from rov_delta.datasets import CHAIN_DATES as DATES, TALS, digest, read_snapshot, environment, write_json
from rov_delta.certificate import (cert, cert_envelope, canonical_json, verify_envelope_metadata,
    witness_payload, snapshot_identity, _seal_envelope, SCHEMA_VERSION, CANONICAL_VERSION)
from rov_delta.compose import compose_envelopes
from rov_delta.selective_cert import prepare_old, cert_selective, prepare_cached_full, cached_full_cert
DATA_DIR = Path('data')


def day_files(day):
    return [DATA_DIR / 'chain' / f'{day}-{tal}.csv.xz' for tal in TALS]


def load_day(day, width):
    return read_snapshot(day_files(day), width)


def verify_inputs():
    lock = json.loads((ROOT / 'manifests/chain_7day_inputs_sha256.json').read_text())
    verified = {}
    for day in DATES:
        for path in day_files(day):
            key = 'data/chain/' + path.name
            actual = digest(path)
            if actual != lock[key]['sha256']:
                raise ValueError(f'SHA-256 mismatch: {key}')
            verified[key] = dict(sha256=actual, locked_sha256_verified=True, size_bytes=path.stat().st_size)
    return verified

def count_intervals(w_pair):
    (cov, grp) = w_pair
    cov_iv = len(cov[0]) + len(cov[1])
    auth_iv = sum((len(xs) for sides in grp.values() for side in sides for xs in side.values()))
    return (cov_iv, auth_iv, len(grp))

def count_vrp_churn(a, b):
    added = 0
    removed = 0
    changed_asns = 0
    for n in a.keys() | b.keys():
        sa = a.get(n, set())
        sb = b.get(n, set())
        if sa != sb:
            changed_asns += 1
            removed += len(sa - sb)
            added += len(sb - sa)
    return dict(added=added, removed=removed, total_churn=added + removed, changed_asns=changed_asns)

def run_family(w: int, repeats: int=3):
    family = 'ipv4' if w == 32 else 'ipv6'
    print(f'=== 7-day chain ({family}, w={w}) ===', flush=True)
    snaps = {}
    snap_meta = {}
    for d in DATES:
        (s, raw_rows) = load_day(d, w)
        (sh, sc) = snapshot_identity(s, w)
        snaps[d] = s
        snap_meta[d] = dict(date=d, unique_vrps=sc, raw_rows_all_families=raw_rows, snapshot_sha256=sh)
    daily_hops = []
    daily_envelopes = []
    for i in range(len(DATES) - 1):
        (d0, d1) = (DATES[i], DATES[i + 1])
        (a, b) = (snaps[d0], snaps[d1])
        t0 = time.perf_counter()
        sel_cache = prepare_old(a, w)
        sel_setup_ms = (time.perf_counter() - t0) * 1000.0
        t0 = time.perf_counter()
        cf_state = prepare_cached_full(a, w)
        cf_setup_ms = (time.perf_counter() - t0) * 1000.0
        (sel_times, cf_times, full_times) = ([], [], [])
        w_sel = w_cf = w_full = None
        for r in range(-1, repeats):
            t = time.perf_counter()
            w_sel = cert_selective(sel_cache, b)
            dt = (time.perf_counter() - t) * 1000.0
            if r >= 0:
                sel_times.append(dt)
            t = time.perf_counter()
            w_cf = cached_full_cert(cf_state, b)
            dt = (time.perf_counter() - t) * 1000.0
            if r >= 0:
                cf_times.append(dt)
            t = time.perf_counter()
            w_full = cert(a, b, w)
            dt = (time.perf_counter() - t) * 1000.0
            if r >= 0:
                full_times.append(dt)
        raw_sel = canonical_json(witness_payload(w_sel))
        raw_cf = canonical_json(witness_payload(w_cf))
        raw_full = canonical_json(witness_payload(w_full))
        assert raw_sel == raw_full and raw_cf == raw_full, f'byte mismatch on {d0}->{d1}'
        env = _seal_envelope(dict(schema_version=SCHEMA_VERSION, canonical_version=CANONICAL_VERSION, family=family, scope='global', old_snapshot_sha256=snap_meta[d0]['snapshot_sha256'], new_snapshot_sha256=snap_meta[d1]['snapshot_sha256'], old_count=snap_meta[d0]['unique_vrps'], new_count=snap_meta[d1]['unique_vrps']),
            w_sel)
        verify_envelope_metadata(env, old=a, new=b, scope='global')
        daily_envelopes.append(env)
        (cov_iv, auth_iv, n_asns) = count_intervals(w_sel)
        churn = count_vrp_churn(a, b)
        hop = dict(hop=i + 1,
            left=d0,
            right=d1,
            churn=churn,
            witness_wire_bytes=len(raw_sel),
            envelope_bytes=len(canonical_json(env)),
            envelope_sha256=env['envelope_sha256'],
            content_sha256=env['content_sha256'],
            coverage_intervals=cov_iv,
            auth_intervals=auth_iv,
            changed_witness_asns=n_asns,
            selective_setup_ms=sel_setup_ms,
            cached_full_setup_ms=cf_setup_ms,
            selective_ms_median=median(sel_times),
            cached_full_ms_median=median(cf_times),
            full_ms_median=median(full_times),
            speedup_sel_vs_full=median(full_times) / median(sel_times),
            speedup_sel_vs_cached_full=median(cf_times) / median(sel_times))
        daily_hops.append(hop)
        print(f"  hop {i + 1} ({d0}->{d1}): churn={churn['total_churn']:5d}  wire={len(raw_sel) / 1024:6.1f} KiB  sel={hop['selective_ms_median']:6.1f}ms  cf={hop['cached_full_ms_median']:6.1f}ms  full={hop['full_ms_median']:6.1f}ms",
            flush=True)
    acc = daily_envelopes[0]
    compose_steps = []
    for i in range(1, len(daily_envelopes)):
        t = time.perf_counter()
        acc = compose_envelopes(acc, daily_envelopes[i])
        comp_ms = (time.perf_counter() - t) * 1000.0
        verify_envelope_metadata(acc, scope='global')
        compose_steps.append(dict(hops_composed=i + 1,
            span_left=DATES[0],
            span_right=DATES[i + 1],
            compose_ms=comp_ms,
            composed_witness_bytes=len(canonical_json(acc['witness'])),
            composed_envelope_bytes=len(canonical_json(acc)),
            composed_envelope_sha256=acc['envelope_sha256']))
    t = time.perf_counter()
    direct_env = cert_envelope(snaps[DATES[0]], snaps[DATES[-1]], w, scope='global')
    direct_ms = (time.perf_counter() - t) * 1000.0
    composed_bytes = canonical_json(acc)
    direct_bytes = canonical_json(direct_env)
    assert composed_bytes == direct_bytes, '6-hop composed envelope != direct 7-day envelope!'
    assert acc['envelope_sha256'] == direct_env['envelope_sha256']
    cum_daily_wire = sum((h['witness_wire_bytes'] for h in daily_hops))
    net_7day_wire = len(canonical_json(direct_env['witness']))
    cum_daily_env = sum((h['envelope_bytes'] for h in daily_hops))
    net_7day_env = len(direct_bytes)
    rss_mib = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / (1024 ** 2 if sys.platform == 'darwin' else 1024)
    summary = dict(family=family,
        width=w,
        dates=DATES,
        snapshots=snap_meta,
        daily_hops=daily_hops,
        compose_steps=compose_steps,
        six_hop_equals_direct_byte_exact=True,
        six_hop_envelope_sha256=acc['envelope_sha256'],
        direct_7day_envelope_sha256=direct_env['envelope_sha256'],
        direct_7day_build_ms=direct_ms,
        total_compose_ms=sum((s['compose_ms'] for s in compose_steps)),
        median_daily_selective_ms=median([h['selective_ms_median'] for h in daily_hops]),
        median_daily_cached_full_ms=median([h['cached_full_ms_median'] for h in daily_hops]),
        median_daily_full_ms=median([h['full_ms_median'] for h in daily_hops]),
        cumulative_6day_witness_bytes=cum_daily_wire,
        net_7day_witness_bytes=net_7day_wire,
        cancellation_reduction_pct=(1.0 - net_7day_wire / cum_daily_wire) * 100.0,
        cumulative_6day_envelope_bytes=cum_daily_env,
        net_7day_envelope_bytes=net_7day_env,
        peak_rss_mib=rss_mib)
    print(f"  6-hop == direct EXACT MATCH! cum_wire={cum_daily_wire / 1024:.1f} KiB -> net_7day={net_7day_wire / 1024:.1f} KiB (cancel={summary['cancellation_reduction_pct']:.1f}%), total_compose={summary['total_compose_ms']:.2f}ms",
        flush=True)
    del snaps
    gc.collect()
    return summary

def main():
    global DATA_DIR
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--data-dir', type=Path, default=Path('data'))
    parser.add_argument('--out', type=Path, default=Path('output/chain_7day_composition.json'))
    parser.add_argument('--repeats', type=int, default=3)
    args = parser.parse_args()
    if args.repeats < 1:
        parser.error('--repeats must be positive')
    DATA_DIR = args.data_dir
    verified = verify_inputs()
    report = dict(environment=environment(), input_files=verified,
                  ipv4=run_family(32, args.repeats), ipv6=run_family(128, args.repeats), complete=True)
    write_json(args.out, report)
    print('PASS: 35 input digests and both six-hop compositions')


if __name__ == '__main__':
    main()
