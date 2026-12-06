"""Audit two-step RFC 8416 composition and clipped historical authorization repair."""
from _bootstrap import ROOT
import argparse
import csv
import ipaddress
import json
import lzma
from pathlib import Path
from urllib.parse import urlsplit
from rov_delta.datasets import cases, read_pair, write_json
from rov_delta.certificate import cert, cert_envelope, canonical_json, content_sha256, encode, subtract
from rov_delta.compose import compose_envelopes
from rov_delta.diff import antichain, cover_rank, union, both
from rov_delta.direct_eval import rank_lower, semantic_metrics
from rov_delta.slurm import apply_slurm, empty_policy, historical_closure, tighten_policy


def rescue_policy(old, new, width, data_dir):
    policy = empty_policy()
    selected = set()
    with lzma.open(Path(data_dir) / 'holdout/2025-09-02-apnic.csv.xz', 'rt') as stream:
        for row in csv.DictReader(stream):
            asn = int(row['ASN'].removeprefix('AS'))
            net = ipaddress.ip_network(row['IP Prefix'])
            maximum = int(row['Max Length'])
            if net.max_prefixlen != width or asn not in (3462, 9924):
                continue
            if urlsplit(row['URI']).hostname != 'rpkica.twnic.tw':
                continue
            item = (int(net.network_address), net.prefixlen, maximum)
            if item in old.get(asn, set()) - new.get(asn, set()):
                assert row['Not After'] > '2025-09-03 23:59:59'
                selected.add((asn, str(net), maximum))
    if not selected:
        raise ValueError('No historical rescue assertions match the pinned scenario')
    policy['locallyAddedAssertions']['prefixAssertions'] = [
        dict(asn=n, prefix=p, maxPrefixLength=m) for n, p, m in sorted(selected)]
    return policy


def audit_policy(old, new, width, policy):
    effective = apply_slurm(new, width, policy)
    first, second = cert_envelope(old, new, width), cert_envelope(new, effective, width)
    composed = compose_envelopes(first, second)
    direct = cert_envelope(old, effective, width)
    assert canonical_json(composed) == canonical_json(direct)
    scope = dict(kind='slurm', sha256=content_sha256(policy))
    local_old = apply_slurm(old, width, policy)
    assert apply_slurm(effective, width, policy) == effective
    fixed = cert_envelope(local_old, effective, width, scope=scope)
    identity = cert_envelope(effective, effective, width, scope=scope)
    assert compose_envelopes(fixed, identity) == fixed
    try:
        compose_envelopes(first, identity)
    except ValueError:
        pass
    else:
        raise AssertionError('Mixed scopes accepted')
    return dict(width=width, assertion_count=len(policy['locallyAddedAssertions']['prefixAssertions']),
                policy_sha256=scope['sha256'], composition_byte_equal=True,
                fixed_policy_scope_byte_equal=True, scope_mismatch_rejected=True,
                global_patch_semantics=semantic_metrics(new, effective, width)), effective


def audit_repair(old, new, width, initial):
    core = apply_slurm(new, width, initial)
    policy = historical_closure(old, width, initial)
    result, effective = audit_policy(old, new, width, policy)
    correction = cert(core, effective, width)
    assert correction[0] == [[], []] and all(not side[0] for side in correction[1].values())
    patch, final = cert(new, effective, width), cert(old, effective, width)
    assert not patch[0][0] and all(not side[0] for side in patch[1].values())
    assert not subtract(patch[0][1], cover_rank(antichain(old, width), width))
    for asn, sides in patch[1].items():
        layers = encode(old.get(asn, ()), width, sides[1])
        assert all(not subtract(xs, layers.get(d, ())) for d, xs in sides[1].items())
    depths = {d for sides in final[1].values() for d in sides[0]}
    coverage = {d: union((rank_lower(a, d, width), rank_lower(b, d, width))
                         for a, b in patch[0][1] if rank_lower(a, d, width) < rank_lower(b, d, width))
                for d in depths}
    collateral = sum(both(xs, coverage[d]) for sides in final[1].values() for d, xs in sides[0].items())
    assert collateral == 0
    result.update(global_VN_promoted_to_VI=collateral, correction_coverage_delta=[0, 0],
                  global_stable_points_unchanged=True, global_no_new_authorization_beyond_old=True,
                  global_no_new_coverage_beyond_old=True)
    return result, policy


def run(data_dir, out_dir):
    results = []
    for case in cases('holdout', data_dir):
        if case['right'] not in ('2025-09-03', '2026-09-02'):
            continue
        old, new, _ = read_pair(case)
        width = case['width']
        if case['right'] == '2025-09-03':
            initial = rescue_policy(old, new, width, data_dir)
        else:
            initial, _ = tighten_policy(old, new, width)
        base, _ = audit_policy(old, new, width, initial)
        base.update(date=case['right'],
            scenario='core_rescue' if case['right'] == '2025-09-03' else 'maxLength_tightening')
        results.append(base)
        write_json(Path(out_dir) / f"{case['right']}-{width}.slurm.json", initial)
        if case['right'] == '2025-09-03':
            repaired, policy = audit_repair(old, new, width, initial)
            repaired.update(date=case['right'], scenario='historical_closure')
            results.append(repaired)
            write_json(Path(out_dir) / f'repaired-{width}.slurm.json', policy)
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--data-dir', type=Path, default=Path('data'))
    parser.add_argument('--out', type=Path, default=Path('output/slurm_repair.json'))
    args = parser.parse_args()
    results = run(args.data_dir, args.out.parent / 'slurm')
    write_json(args.out, dict(cases=results, complete=True))
    print('PASS: two-step composition, fixed-policy scope, and historical closure')


if __name__ == '__main__':
    main()
