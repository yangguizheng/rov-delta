"""Independent prefix-ancestor evaluator and exact semantic transition metrics."""
import ipaddress
from collections import Counter
from rov_delta.certificate import cert, encode, subtract
from rov_delta.diff import union, both, antichain, cover_rank
TRANS = ('VI', 'VN', 'IV', 'IN', 'NV', 'NI')

def hist(c):
    return {k: c.get(k, 0) for k in TRANS}

def plus(*cs):
    c = Counter()
    for x in cs:
        c.update(x)
    return hist(c)

def prefix(x, d, w):
    return str(ipaddress.ip_network((ipaddress.IPv4Address(x) if w == 32 else ipaddress.IPv6Address(x), d)))

def rules(rows, w):
    return [dict(prefix=prefix(x, d, w), maxLength=m) for (x, d, m) in sorted(rows)]

class Direct:

    """Evaluate RFC 6811 by independent prefix-ancestor walks."""
    def __init__(self, s, w):
        self.s = s
        self.w = w
        self.cover = {}
        self.cache = {}
        for (n, rows) in s.items():
            for (x, d, m) in rows:
                self.cover.setdefault((x, d), []).append((n, m))

    def group(self, n):
        if n in self.cache:
            return self.cache[n]
        g = {}
        for (x, d, m) in self.s.get(n, ()):
            g[x, d] = max(m, g.get((x, d), -1))
        self.cache[n] = g
        return g

    def state(self, x, d, n):
        a = x
        has = False
        g = self.group(n)
        for depth in range(d, -1, -1):
            if n and g.get((a, depth), -1) >= d:
                return 'V'
            if (a, depth) in self.cover:
                has = True
            if depth:
                a &= ~(1 << self.w - depth)
        return 'I' if has else 'N'


def evidence(old, new, w, x, d, n, indexes=None):

    def covering(s, idx):
        out = []
        if idx is not None:
            z = x
            for l in range(d, -1, -1):
                for (a, m) in idx.cover.get((z, l), ()):
                    out.append(dict(asn=a,
                        prefix=prefix(z, l, w),
                        maxLength=m,
                        validates=a == n and d <= m and (n != 0)))
                if l:
                    z &= ~(1 << w - l)
        else:
            for (a, rows) in s.items():
                for (z, l, m) in rows:
                    if l <= d and z >> w - l == x >> w - l:
                        out.append(dict(asn=a,
                            prefix=prefix(z, l, w),
                            maxLength=m,
                            validates=a == n and d <= m and (n != 0)))
        return sorted(out,
            key=lambda r: (not r['validates'], r['asn'] != n, -int(r['prefix'].split('/')[1]), r['asn']))
    a = covering(old, indexes[0] if indexes else None)
    b = covering(new, indexes[1] if indexes else None)
    removed = [r for r in a if r not in b]
    added = [r for r in b if r not in a]
    before_valid = [r for r in a if r['validates']]
    after_valid = [r for r in b if r['validates']]
    if before_valid and (not after_valid):
        if any((s['asn'] == n and s['prefix'] == r['prefix'] and (s['maxLength'] < d <= r['maxLength']) for r in before_valid for s in b)):
            reason = 'maxLength_tightening'
        elif not b:
            reason = 'authorization_withdrawal_and_no_cover'
        elif any((s['asn'] != n and s['prefix'] == r['prefix'] for r in before_valid for s in added)):
            reason = 'origin_replacement_at_same_prefix'
        else:
            reason = 'authorization_withdrawal_with_remaining_cover'
    else:
        reason = 'other_transition'
    return dict(old_covering=a, new_covering=b, removed=removed, added=added, reason=reason)

def rank_lower(r, d, w):
    lo = 0
    hi = 1 << d
    while lo < hi:
        k = (lo + hi) // 2
        x = k << w - d
        v = 2 * x + d - x.bit_count()
        if v < r:
            lo = k + 1
        else:
            hi = k
    return lo

def example_scope(cv, gg, w, x, d, n, st):
    side = 0 if st[0] == 'V' else 1
    xs = gg.get(n, ({}, {}))[side].get(d, [])
    dc = union(((rank_lower(a, d, w),
        rank_lower(b, d, w)) for (a,
        b) in cv[side] if rank_lower(a,
        d,
        w) < rank_lower(b,
        d,
        w)))
    exact = subtract(xs,
        dc) if st in ('VI',
        'IV') else subtract(xs,
        subtract(xs, dc)) if st in ('VN',
        'NV') else []
    y = x >> w - d
    for (a, b) in exact:
        if a <= y < b:
            return dict(prefix_length=d,
                first_prefix=prefix(a << w - d, d, w),
                last_prefix=prefix(b - 1 << w - d, d, w),
                prefix_origin_pairs=b - a,
                asn=n,
                transition=st,
                meaning='exact contiguous changed cell at THIS prefix length, not the whole multi-depth scope')
    return None

def semantic_metrics(old, new, w, witness=None):
    """Count full-domain transitions and directional batch-context masking."""
    (cv, gg) = witness or cert(old, new, w)
    depths = {d for sides in gg.values() for side in sides for d in side}
    cvdepth = [{d: union(((rank_lower(a, d, w),
        rank_lower(b, d, w)) for (a,
        b) in side if rank_lower(a,
        d,
        w) < rank_lower(b,
        d,
        w))) for d in depths} for side in cv]
    losses = gains = vn = nv = 0
    for sides in gg.values():
        for (d, xs) in sides[0].items():
            losses += sum((b - a for (a, b) in xs))
            vn += both(xs, cvdepth[0].get(d, []))
        for (d, xs) in sides[1].items():
            gains += sum((b - a for (a, b) in xs))
            nv += both(xs, cvdepth[1].get(d, []))
    counts = [sum((b - a for (a, b) in side)) for side in cv]
    full = dict(VI=losses - vn,
        VN=vn,
        IV=gains - nv,
        NV=nv,
        IN=counts[0] * (2 ** 32 - 1) - vn,
        NI=counts[1] * (2 ** 32 - 1) - nv)
    noise = Counter()
    noisy_examples = []
    active_examples = []
    changed_origins = 0
    for n in sorted(old.keys() | new.keys()):
        (a, b) = (old.get(n, set()), new.get(n, set()))
        if a == b:
            continue
        changed_origins += 1
        for (side, delta) in enumerate((a - b, b - a)):
            for row in sorted(delta):
                (x, d, m) = row
                ar = encode({row}, w) if n else {}
                auth_effect = any((both(xs,
                    gg.get(n, ({}, {}))[side].get(dep, [])) for (dep,
                    xs) in ar.items()))
                cr = cover_rank([row], w)
                coverage_effect = bool(both(cr, cv[side]))
                typ = 'removed' if side == 0 else 'added'
                noise[typ] += 1
                item = dict(direction=typ,
                    asn=n,
                    prefix=prefix(x, d, w),
                    maxLength=m,
                    authorization_effect=auth_effect,
                    coverage_effect=coverage_effect)
                if not auth_effect and (not coverage_effect):
                    noise['zero_semantic_' + typ] += 1
                    if len(noisy_examples) < 20:
                        opposite = new if side == 0 else old
                        support = [r for r in opposite.get(n,
                            ()) if r[0] < x + (1 << w - d) and x < r[0] + (1 << w - r[1])]
                        item['opposite_same_origin_overlapping_rules'] = rules(support, w)
                        noisy_examples.append(item)
                else:
                    noise['effective_' + typ] += 1
                    if len(active_examples) < 20:
                        active_examples.append(item)
    return dict(raw_vrp_diff=dict(noise),
        changed_origin_groups=changed_origins,
        semantic_origin_groups=len(gg),
        coverage_changed_prefixes=counts,
        authorization_changed_prefix_origin_pairs=[losses, gains],
        symbolic_transition_counts=full,
        symbolic_domain='all aligned prefixes at lengths 0..width, origin ASN 1..4294967295; not observed routes or addresses',
        witness_intervals=dict(coverage=sum(map(len, cv)), authorization=sum((len(xs) for ss in gg.values() for s in ss for xs in s.values()))),
        zero_effect_definition='directional edit candidate intersects neither corresponding authorization-delta nor coverage-delta; batch-context masking, not causal attribution',
        zero_effect_examples=noisy_examples,
        effective_examples=active_examples)
