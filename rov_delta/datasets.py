"""Portable dataset locations, snapshot loading, and aggregate serialization."""
import hashlib
import json
import os
import platform
from collections import defaultdict
from pathlib import Path
from statistics import median, quantiles
from .diff import load, address

ROOT = Path(__file__).resolve().parents[1]
PAIRS = [('2025-09-02', '2025-09-03'), ('2025-10-07', '2025-10-08'),
         ('2025-11-04', '2025-11-05'), ('2025-12-02', '2025-12-03'),
         ('2026-03-03', '2026-03-04'), ('2026-04-07', '2026-04-08'),
         ('2026-06-02', '2026-06-03'), ('2026-09-01', '2026-09-02')]
TALS = ('afrinic', 'apnic', 'arin', 'lacnic', 'ripencc')
CHAIN_DATES = [f'2026-09-{day:02d}' for day in range(1, 8)]


def cases(dataset='holdout', data_dir='data'):
    base = Path(data_dir)
    pairs = [('console.csv', 'console-ams.csv'), ('console.csv', 'console-fra.csv'),
             ('console-fra.csv', 'console-ams.csv')] if dataset == 'console' else PAIRS
    def paths(day):
        return [str(base / day)] if dataset == 'console' else [
            str(base / 'holdout' / f'{day}-{tal}.csv.xz') for tal in TALS]
    return [dict(left=a, right=b, width=w, old_files=paths(a), new_files=paths(b))
            for a, b in pairs for w in (32, 128)]


def read_snapshot(paths, width):
    out = defaultdict(set)
    raw = 0
    for path in paths:
        snap, count = load(path)
        raw += count
        for asn, rows in snap[width].items():
            out[asn].update(rows)
    address.cache_clear()
    return dict(out), raw


def read_pair(case):
    a, na = read_snapshot(case['old_files'], case['width'])
    b, nb = read_snapshot(case['new_files'], case['width'])
    return a, b, [na, nb]


def frozen(day, folder='holdout', data_dir='data'):
    out = {32: defaultdict(set), 128: defaultdict(set)}
    totals = {}
    for tal in TALS:
        snap, totals[tal] = load(Path(data_dir) / folder / f'{day}-{tal}.csv.xz')
        for width in out:
            for asn, rows in snap[width].items():
                out[width][asn].update(rows)
    return out, totals


def digest(path):
    h = hashlib.sha256()
    with Path(path).open('rb') as stream:
        for chunk in iter(lambda: stream.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def stats(values):
    q1, _, q3 = quantiles(values, n=4, method='inclusive') if len(values) > 1 else [values[0]] * 3
    return dict(n=len(values), median=median(values), q1=q1, q3=q3,
                iqr=q3-q1, min=min(values), max=max(values))


def environment():
    system = 'macOS' if platform.system() == 'Darwin' else platform.system()
    return dict(python=platform.python_version(), platform=f'{system}-{platform.machine()}',
                machine=platform.machine(), cpu_count=os.cpu_count())


def write_json(path, data):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, allow_nan=False) + '\n')


def panels(case, data_dir='data'):
    base = Path(data_dir)
    if case['left'].endswith('.csv'):
        return [base / ('console_bgp/routeviews-rv2-20261202-1200.pfx2as.gz'
                        if case['width'] == 32 else 'rib6-20261202.pfx2as.gz')]
    return [base / 'future' / f"{case['width']}-{case['right'].replace('-', '')}.gz"]
