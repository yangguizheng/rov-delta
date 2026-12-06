"""Fetch public RIPE archives and verify pinned SHA-256 digests."""
from _bootstrap import ROOT
import argparse
import json
from pathlib import Path
from urllib.request import Request, urlopen
from rov_delta.datasets import digest


def entries(group):
    rows = []
    if group in ('holdout', 'all'):
        lock = json.loads((ROOT / 'manifests/inputs.lock.json').read_text())
        rows.extend(r for r in lock['inputs'] if r['path'].startswith('data/holdout/'))
    if group in ('chain', 'all'):
        lock = json.loads((ROOT / 'manifests/chain_7day_inputs_sha256.json').read_text())
        rows.extend(dict(path=p, **row) for p, row in lock.items())
    if group == 'logs':
        lock = json.loads((ROOT / 'manifests/ripe_routinator_logs_sha256.json').read_text())
        rows.extend(dict(path=r['file'], url=r['url'], sha256=r['sha256']) for r in lock['files'])
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--data-dir', type=Path, default=Path('data'))
    parser.add_argument('--group', choices=['holdout', 'chain', 'all', 'logs'], default='all')
    parser.add_argument('--verify-only', action='store_true')
    args = parser.parse_args()
    rows = entries(args.group)
    for row in rows:
        relative = Path(row['path']).relative_to('data')
        target = args.data_dir / relative
        if target.exists():
            if digest(target) != row['sha256']:
                raise ValueError(f'Existing file fails SHA-256: {relative}')
        else:
            if args.verify_only:
                raise FileNotFoundError(relative)
            target.parent.mkdir(parents=True, exist_ok=True)
            partial = target.with_name(target.name + '.part')
            request = Request(row['url'], headers={'User-Agent': 'ROV-Delta/1.0'})
            with urlopen(request, timeout=120) as response, partial.open('wb') as stream:
                while chunk := response.read(1 << 20):
                    stream.write(chunk)
            if digest(partial) != row['sha256']:
                raise ValueError(f'Download fails SHA-256: {relative}')
            partial.replace(target)
        print(f'PASS {relative}')
    print(f'{len(rows)} files verified')


if __name__ == '__main__':
    main()
