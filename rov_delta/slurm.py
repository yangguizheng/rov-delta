"""RFC 8416 prefix filters, assertions, and historical subtree closure."""
import ipaddress
from collections import defaultdict
from bisect import bisect_left
from rov_delta.direct_eval import Direct, prefix
from rov_delta.diff import antichain
def empty_policy():
    return dict(slurmVersion=1,
        validationOutputFilters=dict(prefixFilters=[], bgpsecFilters=[]),
        locallyAddedAssertions=dict(prefixAssertions=[], bgpsecAssertions=[]))

def apply_slurm(s, w, p):
    """Apply RFC 8416 conjunctive prefix/ASN filters before local assertions."""
    assert set(p) == {'slurmVersion',
        'validationOutputFilters',
        'locallyAddedAssertions'} and type(p['slurmVersion']) is int and (p['slurmVersion'] == 1)
    f = p['validationOutputFilters']
    a = p['locallyAddedAssertions']
    assert set(f) == {'prefixFilters', 'bgpsecFilters'} and set(a) == {'prefixAssertions', 'bgpsecAssertions'}
    assert f['bgpsecFilters'] == a['bgpsecAssertions'] == [], 'BGPsec not supported in this ROA-only adapter'
    parsed = []
    for row in f['prefixFilters']:
        assert set(row) <= {'prefix', 'asn', 'comment'} and ('prefix' in row or 'asn' in row)
        if 'asn' in row:
            assert type(row['asn']) is int and 0 <= row['asn'] < 2 ** 32
        if 'comment' in row:
            assert isinstance(row['comment'], str)
        net = ipaddress.ip_network(row['prefix']) if 'prefix' in row else None
        parsed.append((row, net))

    def match(n, x, d):
        for (r, net) in parsed:
            if 'asn' in r and n != r['asn']:
                continue
            if net is not None and (net.max_prefixlen != w or d < net.prefixlen or x >> w - net.prefixlen != int(net.network_address) >> w - net.prefixlen):
                continue
            return True
        return False
    out = {n: {(x, d, m) for (x, d, m) in rows if not match(n, x, d)} for (n, rows) in s.items()}
    for row in a['prefixAssertions']:
        assert {'prefix', 'asn'} <= set(row) <= {'prefix', 'asn', 'maxPrefixLength', 'comment'}
        assert type(row['asn']) is int and 0 <= row['asn'] < 2 ** 32
        if 'comment' in row:
            assert isinstance(row['comment'], str)
        net = ipaddress.ip_network(row['prefix'])
        m = row.get('maxPrefixLength', net.prefixlen)
        assert type(m) is int and net.prefixlen <= m <= net.max_prefixlen
        if net.max_prefixlen == w:
            out.setdefault(row['asn'], set()).add((int(net.network_address), net.prefixlen, m))
    return out

def policy_tests():
    s = {1: {(0, 8, 24), (0, 16, 24)}, 2: {(0, 16, 24)}}
    p = empty_policy()
    p['validationOutputFilters']['prefixFilters'] = [dict(prefix='0.0.0.0/8', asn=1)]
    p['locallyAddedAssertions']['prefixAssertions'] = [dict(prefix='0.0.0.0/8', asn=1, maxPrefixLength=16)]
    assert apply_slurm(s, 32, p) == {1: {(0, 8, 16)}, 2: {(0, 16, 24)}}
    p['validationOutputFilters']['prefixFilters'] = [dict(prefix='0.0.0.0/8')]
    assert apply_slurm(s, 32, p) == {1: {(0, 8, 16)}, 2: set()}
    p['validationOutputFilters']['prefixFilters'] = [dict(asn=2)]
    assert apply_slurm(s, 32, p)[2] == set()
    p['locallyAddedAssertions']['prefixAssertions'][0]['maxPrefixLength'] = 7
    try:
        apply_slurm(s, 32, p)
    except AssertionError:
        pass
    else:
        raise AssertionError('invalid maxLength accepted')
    return True

def tighten_policy(a, b, w):
    candidates = [(n,
        x,
        d,
        m) for n in sorted(b) if n for (x,
        d,
        m) in sorted(b[n] - a.get(n, set())) if m > d and d >= (8 if w == 32 else 16)]
    assert candidates
    (n, x, d, m) = max(candidates, key=lambda t: (t[3] - t[2], -t[0], -t[1]))
    matched = [row for row in sorted(b[n]) if row[1] >= d and row[0] >> w - d == x >> w - d]
    p = empty_policy()
    p['validationOutputFilters']['prefixFilters'] = [dict(asn=n,
        prefix=prefix(x, d, w),
        comment='Offline operator-selected maxLength tightening; no claim that original rule is erroneous')]
    p['locallyAddedAssertions']['prefixAssertions'] = [dict(asn=n,
        prefix=prefix(z, l, w),
        maxPrefixLength=d if (z, l, k) == (x, d, m) else k,
        comment='Reassert exact descendant rules; tighten selected rule only') for (z,
        l,
        k) in matched]
    return (p,
        dict(selection='Largest maxLength span among newly added real VRPs, deterministic ties; constructed policy, not proof of misconfiguration', target=dict(asn=n, prefix=prefix(x, d, w), old_maxLength=m, new_maxLength=d), matched_and_reasserted=len(matched)))


def historical_closure(old, width, initial_policy):
    """Clip historical ancestor authorizations to the initial rescued subtrees."""
    index = Direct(old, width)
    ordered = sorted(index.cover)
    groups = defaultdict(set)
    for rule in initial_policy['locallyAddedAssertions']['prefixAssertions']:
        net = ipaddress.ip_network(rule['prefix'])
        if net.max_prefixlen == width:
            groups[rule['asn']].add((int(net.network_address), net.prefixlen,
                                     rule.get('maxPrefixLength', net.prefixlen)))
    assertions = defaultdict(set)
    targets = antichain(groups, width)
    for x, depth, _ in targets:
        upper = x + (1 << (width-depth))
        lo, hi = bisect_left(ordered, (x, depth)), bisect_left(ordered, (upper, 0))
        for z, length in ordered[lo:hi]:
            for asn, maximum in index.cover[z, length]:
                if asn:
                    assertions[asn].add((z, length, maximum))
        z = x
        for length in range(depth-1, -1, -1):
            z &= ~(1 << (width-length-1))
            for asn, maximum in index.cover.get((z, length), ()):
                if asn and maximum >= depth:
                    assertions[asn].add((x, depth, maximum))
    policy = empty_policy()
    policy['locallyAddedAssertions']['prefixAssertions'] = [
        dict(asn=n, prefix=prefix(x, d, width), maxPrefixLength=m)
        for n in sorted(assertions) for x, d, m in sorted(assertions[n])]
    return policy
