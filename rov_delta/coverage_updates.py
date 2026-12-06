"""Counted prefix occupancy and local coverage updates."""
from collections import Counter
from bisect import bisect_left
from rov_delta.diff import antichain, cover_rank, cover_linear
def batch(a, b, w):
    dirty = Counter()
    auth = []
    raw = 0
    for origin in a.keys() | b.keys():
        (u, v) = (a.get(origin, frozenset()), b.get(origin, frozenset()))
        if u == v:
            continue
        if origin:
            auth.append((u, v))
        for (x, d, m) in u - v:
            dirty[x, d] -= 1
            raw += 1
        for (x, d, m) in v - u:
            dirty[x, d] += 1
            raw += 1
    return ([(x, d, k) for ((x, d), k) in sorted(dirty.items()) if k], auth, raw)

def group_antichain(a, w):
    return antichain({0: ((x, d, w) for (x, d) in a)}, w)

def count_pre(a):
    return Counter(((x, d) for rows in a.values() for (x, d, m) in rows))

def state_updates(counts, edit):
    out = []
    for (x, d, k) in edit:
        c = counts[x, d]
        n = c + k
        assert n >= 0
        if bool(c) != bool(n):
            out.append((x, d, bool(n)))
    return out

def local_ordered(old, ordered, edits, w):
    proposed = {(x, d): on for (x, d, on) in edits}
    regions = group_antichain(proposed, w)
    editkeys = sorted(proposed)
    result = [0, 0]
    for (x, d, _) in regions:
        z = x
        for q in range(d - 1, -1, -1):
            z &= ~(1 << w - q - 1)
            if old.get((z, q), 0):
                break
        else:
            upper = x + (1 << w - d)
            i = bisect_left(ordered, (x, d))
            j = bisect_left(ordered, (upper, 0), i)
            i1 = bisect_left(editkeys, (x, d))
            j1 = bisect_left(editkeys, (upper, 0), i1)
            left = set(ordered[i:j])
            right = left.copy()
            for k in editkeys[i1:j1]:
                if proposed[k]:
                    right.add(k)
                else:
                    right.remove(k)
            (a, b) = cover_linear(group_antichain(left, w), group_antichain(right, w), w)
            result[0] += a
            result[1] += b
    return tuple(result)
