"""Canonical complete witnesses and content-addressed snapshot envelopes."""
from rov_delta.diff import union, cover_rank, antichain, layer
from bisect import bisect_left, bisect_right

def subtract(left, right):
    """Subtract canonical disjoint half-open intervals."""
    j = 0
    out = []
    for (a, b) in left:
        while j < len(right) and right[j][1] <= a:
            j += 1
        i = j
        while i < len(right) and right[i][0] < b:
            (l, r) = right[i]
            if l > a:
                out.append((a, min(b, l)))
            a = max(a, r)
            if a >= b:
                break
            i += 1
        if a < b:
            out.append((a, b))
        j = i
    return out

def encode(rows, w, depths=None):
    """Encode authorized prefix identifiers at each requested depth."""
    depths = sorted(depths) if depths is not None else list(range(w + 1))
    bins = {q: [] for q in depths}
    for (x, l, m) in rows:
        i = bisect_left(depths, l)
        j = bisect_right(depths, m, i)
        root = x >> w - l
        for k in range(i, j):
            d = depths[k]
            sh = d - l
            bins[d].append((root << sh, root + 1 << sh))
    return {d: union(xs) for (d, xs) in bins.items() if xs}

def auth(a, b, w, selective=True):
    """Return exact removed and added authorization intervals for one origin."""
    result = []
    for (src, other) in [(a, b), (b, a)]:
        d = encode(src - other, w)
        ref = encode(other, w, d if selective else None)
        result.append({depth: vals for (depth,
            xs) in d.items() if (vals := subtract(xs, ref.get(depth, ())))})
    return result

def cert(old, new, w):
    """Build a complete coverage and nonzero-origin authorization witness."""
    a = cover_rank(antichain(old, w), w)
    b = cover_rank(antichain(new, w), w)
    c = [subtract(a, b), subtract(b, a)]
    group = {}
    for n in old.keys() | new.keys():
        if not n:
            continue
        aa = old.get(n, set())
        bb = new.get(n, set())
        if aa != bb:
            d = auth(aa, bb, w)
            if any(d):
                group[n] = d
    return (c, group)

def in_intervals(xs, q):
    k = bisect_right(xs, (q, float('inf'))) - 1
    return k >= 0 and q < xs[k][1]

def transition(c, group, w, x, d, n, before):
    """Reconstruct one RFC 6811 state from a correct prior state and witness."""
    rank = 2 * x + d - x.bit_count()
    cover_before = before != 'N'
    if in_intervals(c[0], rank):
        cover_after = False
    elif in_intervals(c[1], rank):
        cover_after = True
    else:
        cover_after = cover_before
    origin_changes = group.get(n, ({}, {}))
    q = x >> w - d
    if in_intervals(origin_changes[0].get(d, ()), q):
        valid_after = False
    elif in_intervals(origin_changes[1].get(d, ()), q):
        valid_after = True
    else:
        valid_after = before == 'V'
    return 'V' if valid_after else 'I' if cover_after else 'N'
import hashlib
import json
import re
SCHEMA_VERSION = 1
CANONICAL_VERSION = 'rov-delta-v1'

def canonical_json(value):
    """Serialize deterministic ASCII JSON bytes without nonfinite numbers."""
    return json.dumps(value,
        sort_keys=True,
        separators=(',', ':'),
        ensure_ascii=True,
        allow_nan=False).encode('ascii')

def content_sha256(value):
    return hashlib.sha256(canonical_json(value)).hexdigest()

def _width(family):
    if family not in ('ipv4', 'ipv6'):
        raise ValueError('family must be ipv4 or ipv6')
    return 32 if family == 'ipv4' else 128

def _scope(scope):
    if scope == 'global':
        return
    if not isinstance(scope,
        dict) or set(scope) != {'kind',
        'sha256'} or scope['kind'] != 'slurm' or (not isinstance(scope['sha256'], str)) or (not re.fullmatch('[0-9a-f]{64}', scope['sha256'])):
        raise ValueError('scope must be global or {kind: slurm, sha256: canonical filter digest}')

def snapshot_identity(snapshot, w):
    """Hash sorted unique canonical VRPs with the address-family domain."""
    if w not in (32, 128):
        raise ValueError('family width must be 32 or 128')
    h = hashlib.sha256(canonical_json([CANONICAL_VERSION, w]) + b'\n')
    count = 0
    for n in sorted(snapshot):
        if type(n) is not int or not 0 <= n < 2 ** 32:
            raise ValueError('invalid ASN')
        for (x, d, m) in sorted(set(snapshot[n])):
            if any((type(v) is not int for v in (x,
                d,
                m))) or not 0 <= d <= m <= w or (not 0 <= x < 2 ** w) or x % (1 << w - d):
                raise ValueError('invalid canonical VRP')
            h.update(canonical_json([n, x, d, m]) + b'\n')
            count += 1
    return (h.hexdigest(), count)

def witness_payload(witness):
    (c, g) = witness
    return {'coverage': [[list(z) for z in side] for side in c],
        'authorization': {str(n): [{str(d): [list(z) for z in xs] for (d, xs) in side.items()} for side in sides] for (n, sides) in g.items()}}

def payload_witness(payload, w):

    def intervals(xs, limit):
        if not isinstance(xs, list):
            raise ValueError('interval sequence must be a list')
        out = []
        last = -1
        for pair in xs:
            if not isinstance(pair, list) or len(pair) != 2 or any((type(x) is not int for x in pair)):
                raise ValueError('invalid interval')
            (a, b) = pair
            if not 0 <= a < b <= limit or a <= last:
                raise ValueError('noncanonical or out-of-domain intervals')
            out.append((a, b))
            last = b
        return out

    def sides(pair, limit):
        if not isinstance(pair, list) or len(pair) != 2:
            raise ValueError('expected two sides')
        out = [intervals(xs, limit) for xs in pair]
        if subtract(out[0], out[1]) != out[0]:
            raise ValueError('opposite sides overlap')
        return out
    if not isinstance(payload, dict) or set(payload) != {'coverage', 'authorization'}:
        raise ValueError('invalid witness payload')
    cv = sides(payload['coverage'], (1 << w + 1) - 1)
    groups = {}
    if not isinstance(payload['authorization'], dict):
        raise ValueError('invalid authorization')
    for (n, pair) in payload['authorization'].items():
        if not isinstance(n,
            str) or not n.isascii() or (not n.isdecimal()) or (str(int(n)) != n) or (not 0 < int(n) < 2 ** 32):
            raise ValueError('invalid authorization ASN')
        if not isinstance(pair, list) or len(pair) != 2 or any((not isinstance(s, dict) for s in pair)):
            raise ValueError('invalid authorization sides')
        out = [{}, {}]
        for (i, side) in enumerate(pair):
            for (d, xs) in side.items():
                if not isinstance(d,
                    str) or not d.isascii() or (not d.isdecimal()) or (str(int(d)) != d) or (not 0 <= int(d) <= w):
                    raise ValueError('invalid authorization depth')
                if not xs:
                    raise ValueError('empty canonical layer')
                out[i][int(d)] = intervals(xs, 1 << int(d))
        if not any(out):
            raise ValueError('empty canonical origin')
        for d in out[0].keys() & out[1].keys():
            if subtract(out[0][d], out[1][d]) != out[0][d]:
                raise ValueError('authorization sides overlap')
        groups[int(n)] = out
    return (cv, groups)

def _seal_envelope(metadata, witness):
    result = dict(metadata)
    result['witness'] = witness_payload(witness)
    result['content_sha256'] = content_sha256(result['witness'])
    result['envelope_sha256'] = content_sha256(result)
    return result

def cert_envelope(old, new, w, scope='global'):
    """Bind a complete witness to canonical endpoint snapshots and policy scope."""
    _scope(scope)
    (ah, ac) = snapshot_identity(old, w)
    (bh, bc) = snapshot_identity(new, w)
    return _seal_envelope(dict(schema_version=SCHEMA_VERSION, canonical_version=CANONICAL_VERSION, family='ipv4' if w == 32 else 'ipv6', scope=json.loads(canonical_json(scope)), old_snapshot_sha256=ah, new_snapshot_sha256=bh, old_count=ac, new_count=bc),
        cert(old, new, w))

def verify_envelope_metadata(envelope, old=None, new=None, scope=None):
    """Validate canonical structure, digests, and optional endpoint bindings."""
    required = {'schema_version',
        'canonical_version',
        'family',
        'scope',
        'old_snapshot_sha256',
        'new_snapshot_sha256',
        'old_count',
        'new_count',
        'witness',
        'content_sha256',
        'envelope_sha256'}
    if not isinstance(envelope, dict) or set(envelope) != required:
        raise ValueError('envelope fields mismatch')
    e = envelope
    if type(e['schema_version']) is not int or e['schema_version'] != SCHEMA_VERSION:
        raise ValueError('schema_version mismatch')
    if e['canonical_version'] != CANONICAL_VERSION:
        raise ValueError('canonical_version mismatch')
    w = _width(e['family'])
    _scope(e['scope'])
    if scope is not None and e['scope'] != scope:
        raise ValueError('scope mismatch')
    for field in ('old_snapshot_sha256', 'new_snapshot_sha256', 'content_sha256', 'envelope_sha256'):
        if not isinstance(e[field], str) or not re.fullmatch('[0-9a-f]{64}', e[field]):
            raise ValueError(field + ' invalid')
    for (side, snapshot) in (('old', old), ('new', new)):
        if type(e[side + '_count']) is not int or e[side + '_count'] < 0:
            raise ValueError(side + '_count invalid')
        if snapshot is not None:
            (h, c) = snapshot_identity(snapshot, w)
            if (h, c) != (e[side + '_snapshot_sha256'], e[side + '_count']):
                raise ValueError(side + ' snapshot identity/count mismatch')
    if content_sha256(e['witness']) != e['content_sha256']:
        raise ValueError('content_sha256 mismatch')
    if content_sha256({k: v for (k, v) in e.items() if k != 'envelope_sha256'}) != e['envelope_sha256']:
        raise ValueError('envelope_sha256 mismatch')
    payload_witness(e['witness'], w)
    return True

def verify_envelope(envelope, old, new, scope=None):
    """Verify the envelope and recompute its complete endpoint witness."""
    verify_envelope_metadata(envelope, old, new, scope)
    if witness_payload(cert(old, new, _width(envelope['family']))) != envelope['witness']:
        raise ValueError('witness semantic mismatch')
    return True
