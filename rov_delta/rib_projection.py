"""Strict single-origin parsing and fixed-panel validation-state projection."""
from rov_delta.diff import *
from bisect import bisect_right
from collections import Counter
from contextlib import nullcontext
import re, sys

def coverage(a, w):
    t = cover_rank(antichain(a, w), w)
    return (tuple((z[0] for z in t)), tuple((z[1] for z in t)))

def is_covered(z, x, d):
    r = 2 * x + d - x.bit_count()
    i = bisect_right(z[0], r) - 1
    return i >= 0 and r < z[1][i]
ORIGIN_COUNTERS = ('total_rows',
    'single_asn_expansions',
    'as_set_rows',
    'excluded_as_set_components',
    'legacy_pseudo_asn_expansions',
    'legacy_extra_unique_expansions',
    'blank_rows',
    'malformed_rows',
    'invalid_origin_components')

def origin_asns(text, origin_mode='strict', stats=None):
    """Expand MOAS components and exclude AS_SETs in strict single-origin mode."""
    if origin_mode not in ('strict', 'legacy'):
        raise ValueError('origin_mode must be strict or legacy')
    stats = stats if stats is not None else Counter()
    for name in ORIGIN_COUNTERS:
        stats.setdefault(name, 0)

    def valid(s):
        return s.isascii() and s.isdecimal() and (0 < int(s) < 2 ** 32)
    singles = set()
    pseudo = set()
    has_set = False
    for component in text.split('_'):
        if ',' in component:
            has_set = True
            tokens = {s for s in component.split(',') if valid(s)}
            pseudo.update(map(int, tokens))
            stats['legacy_pseudo_asn_expansions'] += len(tokens)
            if origin_mode == 'strict':
                stats['excluded_as_set_components'] += 1
        elif valid(component):
            singles.add(int(component))
        else:
            stats['invalid_origin_components'] += 1
    stats['as_set_rows'] += int(has_set)
    stats['legacy_extra_unique_expansions'] += len(pseudo - singles)
    out = singles | pseudo if origin_mode == 'legacy' else singles
    stats['single_asn_expansions'] += len(out)
    return sorted(out)

def observed_rows(fn, origin_mode='strict', stats=None):
    for (w, x, d, n) in observed_rows_family(fn, origin_mode, stats):
        yield (x, d, n)

def observed_rows_family(fn, origin_mode='strict', stats=None):
    if origin_mode not in ('strict', 'legacy'):
        raise ValueError('origin_mode must be strict or legacy')
    stats = stats if stats is not None else Counter()
    for name in ORIGIN_COUNTERS:
        stats.setdefault(name, 0)
    with gzip.open(fn, 'rt') as f:
        for row in f:
            stats['total_rows'] += 1
            if not row.strip():
                stats['blank_rows'] += 1
                continue
            try:
                (addr, length, origins_text) = row.split()
                d = int(length)
                ip = ipaddress.ip_address(addr)
                if not 0 <= d <= ip.max_prefixlen:
                    raise ValueError('prefix length')
                x = int(ip)
                if x % (1 << ip.max_prefixlen - d):
                    raise ValueError('host bits')
            except ValueError:
                stats['malformed_rows'] += 1
                continue
            for n in origin_asns(origins_text, origin_mode, stats):
                yield (ip.max_prefixlen, x, d, n)

def ribkey(x, d, n):
    """Pack an aligned prefix, depth, and ASN into one immutable integer key."""
    return (x << 8 | d) << 32 | n

def eval_pair(a, b, w, fn, held=None, origin_mode='strict'):
    (old, new) = (a[w], b[w])
    (t, u) = (coverage(old, w), coverage(new, w))

    @lru_cache(maxsize=None)
    def amap(n, side):
        out = {}
        curr = (old if side == 0 else new).get(n, ())
        for (x, l, m) in curr:
            out[x, l] = max(m, out.get((x, l), -1))
        return out

    @lru_cache(maxsize=None)
    def same(n):
        return old.get(n) == new.get(n)

    def auth(p, d, m):
        if not m:
            return False
        x = p
        for e in range(d, -1, -1):
            if m.get((x, e), -1) >= d:
                return True
            if e:
                x = x & ~(1 << w - e)
        return False
    c = Counter()
    origins = Counter()
    nerr = 0
    fresh = Counter()
    parsing = Counter()
    for (x, d, n) in observed_rows(fn, origin_mode, parsing):
        if not n:
            nerr += 1
            continue
        vx = is_covered(t, x, d)
        vy = is_covered(u, x, d)
        if vx == vy and (not vx or same(n)):
            transition = 'unchanged'
        else:
            ax = auth(x, d, amap(n, 0)) if vx else False
            ay = auth(x, d, amap(n, 1)) if vy else False
            if ax != ay:
                origins[n] += 1
            p = 'V' if ax else 'I' if vx else 'N'
            q = 'V' if ay else 'I' if vy else 'N'
            transition = 'unchanged' if p == q else p + '->' + q
        c[transition] += 1
        if held is not None and ribkey(x, d, n) not in held:
            fresh[transition] += 1
    return dict(total=sum(c.values()),
        skipped_non_numeric=nerr + parsing['invalid_origin_components'],
        states=dict(c),
        new_origs_not_seen_in_reference=dict(fresh),
        observed_auth_change_origins=len(origins),
        origin_mode=origin_mode,
        origin_parsing=dict(parsing))
