"""Recompute RIS collector differences and complete-witness storage ratios."""
from _bootstrap import ROOT
import argparse
import json
import lzma
from pathlib import Path
from statistics import median
from rov_delta.datasets import cases, read_pair, frozen, write_json
from rov_delta.certificate import cert
from rov_delta.selective_cert import wire
from rov_delta.triage_projection import mixed_panel, run_check
DATA_DIR = Path('data')
RIS_RESULTS = ROOT / 'results/ris_panel_projection.jsonl'

def audit_ris():
    p = RIS_RESULTS
    rows = [json.loads(line) for line in p.read_text().splitlines() if line.strip()]
    summary = []
    tot_both = tot_only_ref = tot_only_sec = 0
    tot_only_ref_vi = tot_only_sec_vi = 0
    tot_only_ref_bnd = tot_only_sec_bnd = 0
    for r in rows:
        b = sum(r['both']['changed'].values())
        o_ref = sum(r['only_reference']['changed'].values())
        o_sec = sum(r['only_second']['changed'].values())
        o_ref_b = sum(r['only_reference']['bounded_changed'].values())
        o_sec_b = sum(r['only_second']['bounded_changed'].values())
        o_ref_vi = r['only_reference']['changed'].get('VI', 0)
        o_sec_vi = r['only_second']['changed'].get('VI', 0)
        tot_both += b
        tot_only_ref += o_ref
        tot_only_sec += o_sec
        tot_only_ref_bnd += o_ref_b
        tot_only_sec_bnd += o_sec_b
        tot_only_ref_vi += o_ref_vi
        tot_only_sec_vi += o_sec_vi
        summary.append(dict(date=r['date'],
            family='ipv4' if r['width'] == 32 else 'ipv6',
            width=r['width'],
            both_total=r['both']['total'],
            both_changed=b,
            both_transitions=r['both']['changed'],
            only_rrc03_total=r['only_reference']['total'],
            only_rrc03_changed=o_ref,
            only_rrc03_bounded_changed=o_ref_b,
            only_rrc03_transitions=r['only_reference']['changed'],
            only_rrc12_total=r['only_second']['total'],
            only_rrc12_changed=o_sec,
            only_rrc12_bounded_changed=o_sec_b,
            only_rrc12_transitions=r['only_second']['changed'],
            collector_unique_changed=o_ref + o_sec,
            collector_unique_share_pct=(o_ref + o_sec) / (b + o_ref + o_sec) * 100.0))
    return dict(source='results/ris_panel_projection.jsonl',
        collectors=dict(reference='RRC03 (Amsterdam)', second='RRC12 (Frankfurt)'),
        cases=summary,
        totals=dict(both_changed=tot_both, only_rrc03_changed=tot_only_ref, only_rrc12_changed=tot_only_sec, only_rrc03_bounded_changed=tot_only_ref_bnd, only_rrc12_bounded_changed=tot_only_sec_bnd, only_rrc03_vi=tot_only_ref_vi, only_rrc12_vi=tot_only_sec_vi, total_collector_unique_changed=tot_only_ref + tot_only_sec, total_union_changed=tot_both + tot_only_ref + tot_only_sec, collector_unique_share_pct=(tot_only_ref + tot_only_sec) / (tot_both + tot_only_ref + tot_only_sec) * 100.0))

def audit_compactness():
    sel = {'cases': []}
    for case in cases('holdout', DATA_DIR):
        a, b, _ = read_pair(case)
        sel['cases'].append(dict(case, wire_bytes=len(wire(cert(a, b, case['width'])))))
    date_sizes = {}
    for c in sel['cases']:
        for key in ('old_files', 'new_files'):
            d = c['left'] if key == 'old_files' else c['right']
            if d in date_sizes:
                continue
            xz_bytes = 0
            raw_bytes = 0
            for fp in c[key]:
                p = Path(fp)
                xz_bytes += p.stat().st_size
                with lzma.open(p, 'rb') as f:
                    for chunk in iter(lambda : f.read(1 << 20), b''):
                        raw_bytes += len(chunk)
            date_sizes[d] = dict(xz_bytes=xz_bytes, raw_csv_bytes=raw_bytes)
    items = []
    for c in sel['cases']:
        pair_raw = date_sizes[c['left']]['raw_csv_bytes'] + date_sizes[c['right']]['raw_csv_bytes']
        pair_xz = date_sizes[c['left']]['xz_bytes'] + date_sizes[c['right']]['xz_bytes']
        wb = c['wire_bytes']
        items.append(dict(left=c['left'],
            right=c['right'],
            width=c['width'],
            family='ipv4' if c['width'] == 32 else 'ipv6',
            wire_bytes=wb,
            wire_kib=wb / 1024.0,
            pair_raw_csv_bytes=pair_raw,
            pair_raw_csv_mib=pair_raw / 1024 ** 2,
            pair_xz_bytes=pair_xz,
            pair_xz_mib=pair_xz / 1024 ** 2,
            ratio_vs_pair_raw=pair_raw / wb,
            ratio_vs_pair_xz=pair_xz / wb))

    def fam_agg(sub):
        ws = [x['wire_bytes'] for x in sub]
        rr = [x['ratio_vs_pair_raw'] for x in sub]
        rx = [x['ratio_vs_pair_xz'] for x in sub]
        return dict(count=len(sub),
            wire_kib_median=median(ws) / 1024.0,
            wire_kib_min=min(ws) / 1024.0,
            wire_kib_max=max(ws) / 1024.0,
            pair_raw_mib_median=median([x['pair_raw_csv_mib'] for x in sub]),
            pair_xz_mib_median=median([x['pair_xz_mib'] for x in sub]),
            compression_vs_pair_raw_median=median(rr),
            compression_vs_pair_xz_median=median(rx))
    by_pair = {}
    for x in items:
        k = f"{x['left']}->{x['right']}"
        by_pair.setdefault(k,
            dict(wire_bytes=0, pair_raw=x['pair_raw_csv_bytes'], pair_xz=x['pair_xz_bytes']))
        by_pair[k]['wire_bytes'] += x['wire_bytes']
    combined_ratios = [v['pair_raw'] / v['wire_bytes'] for v in by_pair.values()]
    combined_kib = [v['wire_bytes'] / 1024.0 for v in by_pair.values()]
    return dict(date_snapshot_sizes=date_sizes,
        cases=items,
        ipv4=fam_agg([x for x in items if x['width'] == 32]),
        ipv6=fam_agg([x for x in items if x['width'] == 128]),
        combined_ipv4_ipv6=dict(wire_kib_median=median(combined_kib), wire_kib_min=min(combined_kib), wire_kib_max=max(combined_kib), ratio_vs_pair_raw_median=median(combined_ratios), ratio_vs_pair_raw_min=min(combined_ratios), ratio_vs_pair_raw_max=max(combined_ratios)))

def main():
    global DATA_DIR, RIS_RESULTS
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--data-dir', type=Path, default=Path('data'))
    parser.add_argument('--ris-results', type=Path, default=RIS_RESULTS)
    parser.add_argument('--recompute-panels',
        action='store_true',
        help='Read data/panel/rrc03 and rrc12 normalized panels.')
    parser.add_argument('--out', type=Path, default=Path('output/ris_and_compactness.json'))
    args = parser.parse_args()
    DATA_DIR, RIS_RESULTS = args.data_dir, args.ris_results
    if args.recompute_panels:
        rows = []
        for left, right in [('2025-09-02', '2025-09-03'), ('2026-09-01', '2026-09-02')]:
            stamp = right.replace('-', '')
            p, q = [mixed_panel([DATA_DIR / 'panel' / f'{collector}-{stamp}.tsv.gz'])
                    for collector in ('rrc03', 'rrc12')]
            a, _ = frozen(left, data_dir=DATA_DIR)
            b, _ = frozen(right, data_dir=DATA_DIR)
            for width in (32, 128):
                rows.append(dict(mode='ris', date=right, width=width, origin_mode='strict',
                                 **run_check(a[width], b[width], width, p[width], q[width])))
        RIS_RESULTS = args.out.parent / 'ris_panel_projection.jsonl'
        RIS_RESULTS.parent.mkdir(parents=True, exist_ok=True)
        RIS_RESULTS.write_text(''.join(json.dumps(r) + '\n' for r in rows))
    report = dict(ris_spatial_blind_spots=audit_ris(), witness_compactness=audit_compactness(), complete=True)
    write_json(args.out, report)
    print(json.dumps(report['ris_spatial_blind_spots']['totals'], indent=2))


if __name__ == '__main__':
    main()
