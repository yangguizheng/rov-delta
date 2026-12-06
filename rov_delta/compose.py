"""Endpoint witness composition with matching snapshot and scope contracts."""
from rov_delta.certificate import cert, subtract
from rov_delta.diff import union

def compose_intervals(first, second):
    (rem, add) = first
    (rm, ad) = second
    return [union(subtract(rem, ad) + subtract(rm, add)), union(subtract(add, rm) + subtract(ad, rem))]

def compose(a, b):
    """Cancel intermediate additions and removals over a common semantic domain."""
    (c, g) = a
    (d, h) = b
    owners = {}
    for n in g.keys() | h.keys():
        u = g.get(n, ({}, {}))
        v = h.get(n, ({}, {}))
        o = [{}, {}]
        for w in u[0].keys() | u[1].keys() | v[0].keys() | v[1].keys():
            (rr,
                aa) = compose_intervals([u[0].get(w, ()), u[1].get(w, ())],
                [v[0].get(w, ()), v[1].get(w, ())])
            if rr:
                o[0][w] = rr
            if aa:
                o[1][w] = aa
        if any(o):
            owners[n] = o
    return (compose_intervals(c, d), owners)

def size(d):
    (cv, au) = d
    return [len(cv[0]) + len(cv[1]), sum((len(z) for x in au.values() for y in x for z in y.values()))]

def compose_envelopes(first, second):
    """Require matching contracts and intermediate snapshots before composition."""
    from rov_delta.certificate import verify_envelope_metadata, payload_witness, _width, _seal_envelope
    verify_envelope_metadata(first)
    verify_envelope_metadata(second)
    for key in ('schema_version', 'family', 'canonical_version', 'scope'):
        if first[key] != second[key]:
            raise ValueError(key + ' mismatch between envelopes')
    if first['new_snapshot_sha256'] != second['old_snapshot_sha256']:
        raise ValueError('intermediate snapshot mismatch: new_snapshot_sha256 != old_snapshot_sha256')
    if first['new_count'] != second['old_count']:
        raise ValueError('intermediate snapshot count mismatch')
    metadata = {k: first[k] for k in ('schema_version',
        'canonical_version',
        'family',
        'scope',
        'old_snapshot_sha256',
        'old_count')}
    from copy import deepcopy
    metadata['scope'] = deepcopy(metadata['scope'])
    metadata.update(new_snapshot_sha256=second['new_snapshot_sha256'], new_count=second['new_count'])
    w = _width(first['family'])
    result = _seal_envelope(metadata,
        compose(payload_witness(first['witness'], w), payload_witness(second['witness'], w)))
    verify_envelope_metadata(result)
    return result
