"""Archived TWNIC hold analysis, Console metadata filtering, and SLURM scenarios."""
from _bootstrap import ROOT
import argparse
import csv
import json
import lzma
import re
from collections import Counter, defaultdict
from pathlib import Path
from urllib.parse import urlsplit
from rov_delta.datasets import cases, read_pair, panels, digest, write_json, environment
from rov_delta.diff import load, address, both
from rov_delta.certificate import cert, cert_envelope, encode
from rov_delta.direct_eval import Direct, hist, semantic_metrics
from rov_delta.triage_projection import mixed_panel, unfold
from run_slurm_repair import run as run_slurm


def log_summary(data_dir):
    manifest = json.loads((ROOT / 'manifests/ripe_routinator_logs_sha256.json').read_text())
    rows = []
    patterns = [('dns_failure', r'dns error|failed to lookup|getaddrinfo'),
                ('rsync_socket_failure', r'rsync error:.*socket'),
                ('http_404',
                    r'404 Not Found'), ('manifest_missing',
                    r'no valid manifest|not found in local repository'),
                ('fallback',
                    r'Falling back to rsync'), ('rrdp_completed',
                    r'snapshot update completed|delta update completed'),
                ('no_current_copy', r'no current copy')]
    for item in manifest['files']:
        path = Path(data_dir) / 'logs' / Path(item['file']).name
        if digest(path) != item['sha256']:
            raise ValueError(f'Log checksum mismatch: {path.name}')
        events = Counter()
        for line in path.read_text().splitlines():
            if 'twnic' in line.lower():
                events.update(name for name, pattern in patterns if re.search(pattern, line, re.I))
        failure = {'dns_failure', 'rsync_socket_failure', 'http_404', 'manifest_missing'} & events.keys()
        status = 'success_recorded' if events['rrdp_completed'] else 'collection_failure' if failure else 'unknown'
        rows.append(dict(date=item['date'],
            sha256=item['sha256'],
            twnic_status=status,
            event_counts=dict(events)))
    return rows


def read_records(path):
    opener = lzma.open if str(path).endswith('.xz') else open
    grouped = defaultdict(list)
    records = set()
    with opener(path, 'rt', newline='') as stream:
        reader = csv.DictReader(stream)
        fields = reader.fieldnames
        for row in reader:
            grouped[row['ASN'], row['IP Prefix'], row['Max Length']].append(row)
            records.add(tuple(row[k] for k in fields))
    return grouped, records, fields


def hold_analysis(data_dir, logs):
    results = []
    for day in ('2025-09-03', '2025-10-08'):
        case = next(c for c in cases('holdout', data_dir) if c['right'] == day and c['width'] == 32)
        paths = [Path(data_dir) / 'holdout' / f'{date}-apnic.csv.xz' for date in (case['left'], day)]
        before, _, _ = read_records(paths[0])
        after, _, _ = read_records(paths[1])
        removed = before.keys() - after.keys()
        removed_rows = [row for key in removed for row in before[key]]
        hosts = Counter(urlsplit(row['URI']).hostname for row in removed_rows)
        expired = sum(row['Not After'] <= day + ' 00:00:00' for row in removed_rows)
        apnic_old, _ = load(paths[0])
        apnic_new, _ = load(paths[1])
        losses = cert(apnic_old[32], apnic_new[32], 32)[1]
        host_groups = defaultdict(set)
        for row in removed_rows:
            if urlsplit(row['URI']).hostname != 'rpkica.twnic.tw':
                continue
            width, depth, x = address(row['IP Prefix'])
            asn = int(row['ASN'].removeprefix('AS'))
            if width == 32 and asn:
                host_groups[asn].add((x, depth, int(row['Max Length'])))
        host_loss = sum(both(xs, losses.get(n, ({}, {}))[0].get(d, []))
                        for n, group in host_groups.items() for d, xs in encode(group, 32).items())
        old, new, _ = read_pair(case)
        indexes = Direct(old, 32), Direct(new, 32)
        counts = Counter()
        panel = mixed_panel(panels(case, data_dir))[32]
        for key in panel:
            x, depth, asn = unfold(key)
            a, b = (index.state(x, depth, asn) for index in indexes)
            if a != b:
                counts[a+b] += 1
        identity = cert_envelope(old, old, 32)
        assert identity['witness'] == {'coverage': [[], []], 'authorization': {}}
        fraction = hosts['rpkica.twnic.tw'] / len(removed_rows) if removed_rows else 0
        status = next(row for row in logs if row['date'] == day)
        triggered = len(removed) > 3800 and fraction > .98 and host_loss > 420000 and expired == 0 and counts['VN'] > 8000
        results.append(dict(date=day, payload_removed=len(removed), removed_raw_rows=len(removed_rows),
                            twnic_fraction=fraction, host_ipv4_authorization_loss=host_loss, expired=expired,
                            day0=hist(counts), log_status=status['twnic_status'],
                            decision='HOLD_ADOPTION' if triggered else 'THRESHOLD_NOT_MET',
                            hold_identity_envelope_sha256=identity['envelope_sha256'], after_hold_changed=0,
                            counterfactual_prevented_VN=counts['VN'], counterfactual_prevented_VI=counts['VI'],
                            deferred_new_Valid=counts['IV']+counts['NV']))
    return results


def console_analysis(data_dir):
    results = []
    for case in cases('console', data_dir):
        if case['width'] != 32:
            continue
        a, ra, fields = read_records(case['old_files'][0])
        b, rb, _ = read_records(case['new_files'][0])
        changed_fields = Counter()
        for key in a.keys() & b.keys():
            for field in fields:
                if {r[field] for r in a[key]} != {r[field] for r in b[key]}:
                    changed_fields[field] += 1
        expiry = []
        for snapshot in (a, b):
            values = [int(row['Expires']) for rows in snapshot.values() for row in rows if row.get('Expires')]
            expiry.append(dict(min=min(values), max=max(values)) if values else None)
        metrics = {}
        for width in (32, 128):
            old, new, _ = read_pair(dict(case, width=width))
            metrics[str(width)] = semantic_metrics(old, new, width)
        results.append(dict(left=case['left'], right=case['right'],
                            full_csv_record_removed=len(ra-rb), full_csv_record_added=len(rb-ra),
                            payload_removed=len(a.keys()-b.keys()), payload_added=len(b.keys()-a.keys()),
                            unchanged_payload_metadata_changed_by_field=dict(changed_fields),
                            expires_range=expiry, semantic_metrics=metrics))
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--data-dir', type=Path, default=Path('data'))
    parser.add_argument('--section', choices=['all', 'logs', 'hold', 'console', 'slurm'], default='all')
    parser.add_argument('--out', type=Path, default=Path('output/operational_audit_summary.json'))
    args = parser.parse_args()
    report = dict(environment=environment(), evidence_scope='Offline archived observations and constructed local policies.',
                  threshold_scope='Hold thresholds are retrospective scenario parameters, without prospective calibration.')
    if args.section in ('all', 'logs', 'hold'):
        report['log_audit'] = log_summary(args.data_dir)
    if args.section in ('all', 'hold'):
        report['hold_analysis'] = hold_analysis(args.data_dir, report['log_audit'])
    if args.section in ('all', 'console'):
        report['console_analysis'] = console_analysis(args.data_dir)
    if args.section in ('all', 'slurm'):
        report['slurm_scenarios'] = run_slurm(args.data_dir, args.out.parent / 'slurm')
    report['complete'] = True
    write_json(args.out, report)
    print('Operational audit complete')


if __name__ == '__main__':
    main()
