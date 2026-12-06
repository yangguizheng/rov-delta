"""Exact changed-query predicates and disjoint observation-panel projections."""
from pathlib import Path
from collections import Counter
from datetime import date, timedelta
from rov_delta.datasets import frozen, PAIRS, TALS
from rov_delta.certificate import cert as make_witness, in_intervals, transition
from rov_delta.rib_projection import observed_rows_family, ribkey, ORIGIN_COUNTERS
from rov_delta.diff import cover_rank, antichain
from bisect import bisect_right
from itertools import chain
import json, sys, os


def mixed_panel(paths, origin_mode='strict', stats=None):
    if origin_mode not in ('strict', 'legacy'):
        raise ValueError('origin_mode must be strict or legacy')
    if stats is not None:
        for name in ORIGIN_COUNTERS:
            stats.setdefault(name, 0)
    out = {32: set(), 128: set()}
    for p in paths:
        for (w, x, d, n) in observed_rows_family(p, origin_mode, stats):
            out[w].add(ribkey(x, d, n))
    return out

def unfold(key):
    return (key >> 40, key >> 32 & 255, key & 4294967295)

def covered(c, x, d):
    rank = 2 * x + d - x.bit_count()
    return bool(in_intervals(c, rank))

def affect(cv, groups, w, x, d, n):
    if covered(cv[0], x, d) or covered(cv[1], x, d):
        return True
    a = groups.get(n)
    if a is None:
        return False
    return in_intervals(a[0].get(d, ()), x >> w - d) or in_intervals(a[1].get(d, ()), x >> w - d)

def run_check(old, new, w, p, q):
    (cv, groups) = make_witness(old, new, w)
    cov_old = cover_rank(antichain(old, w), w)

    def lookup(key):
        (x, d, n) = unfold(key)
        y = x >> w - d
        if not affect(cv, groups, w, x, d, n):
            return None
        seen = covered(cov_old, x, d)
        m = old.get(n, ())
        as_valid = seen and any((l <= d <= lim and z >> w - l == x >> w - l for (z, l, lim) in m))
        prev = 'V' if as_valid else 'I' if seen else 'N'
        return prev + transition(cv, groups, w, x, d, n, prev)

    def bins(z):
        hist = Counter()
        sel = Counter()
        tot = 0
        (low, high) = (8, 24) if w == 32 else (12, 48)
        for key in z:
            (x, d, n) = unfold(key)
            narrow = low <= d <= high
            if narrow:
                tot += 1
            h = lookup(key)
            if h:
                assert h[0] != h[1]
                hist[h] += 1
                if narrow:
                    sel[h] += 1
        return dict(total=len(z), changed=dict(hist), bounded_total=tot, bounded_changed=dict(sel))
    return dict(both=bins(p & q), only_reference=bins(p - q), only_second=bins(q - p))
