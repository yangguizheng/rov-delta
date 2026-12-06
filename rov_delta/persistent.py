"""Persistent compressed coverage trie with subtree cardinalities."""
from rov_delta.diff import antichain, cover_linear
from bisect import bisect_left
from dataclasses import dataclass

@dataclass(frozen=True, slots=True)
class Node:
    addr: int
    depth: int
    own: bool
    lo: object
    hi: object
    n: int

def full(w, d):
    return (1 << w - d + 1) - 1

def mp(x, d, w):
    return x & -(1 << w - d)

def mk(x, d, own, lo, hi, w):
    if not own and (lo is None or hi is None):
        return lo if hi is None else hi
    n = full(w, d) if own else lo.n + hi.n
    return Node(x, d, own, lo, hi, n)

def build(points, w):
    ss = sorted(set(points))
    xx = [x for (x, _) in ss]

    def walk(i, j):
        (x, d) = ss[i]
        d = min(d, w - (x ^ ss[j - 1][0]).bit_length())
        x = mp(x, d, w)
        own = ss[i] == (x, d)
        if own:
            i += 1
        if i == j:
            return mk(x, d, own, None, None, w)
        k = bisect_left(xx, x + (1 << w - d - 1), i, j)
        return mk(x, d, own, walk(i, k) if i < k else None, walk(k, j) if k < j else None, w)
    return walk(0, len(ss)) if ss else None

def change(z, x, d, value, w):
    if z is None:
        return mk(x, d, True, None, None, w) if value else None
    a = z.addr
    l = z.depth
    k = min(l, d, w - (a ^ x).bit_length())
    if k == l:
        if k == d:
            return mk(a, l, value, z.lo, z.hi, w)
        if x >> w - l - 1 & 1:
            return mk(a, l, z.own, z.lo, change(z.hi, x, d, value, w), w)
        return mk(a, l, z.own, change(z.lo, x, d, value, w), z.hi, w)
    if not value:
        return z
    if k == d:
        return mk(x, d, True, None, z, w) if a >> w - d - 1 & 1 else mk(x, d, True, z, None, w)
    y = mk(x, d, True, None, None, w)
    return mk(mp(x, k, w), k, False, z, y, w) if x >> w - k - 1 & 1 else mk(mp(x, k, w), k, False, y, z, w)

def common(a, b, w):
    if a is b:
        return 0 if a is None else a.n
    if a is None or b is None:
        return 0
    d = min(a.depth, b.depth)
    if mp(a.addr, d, w) != mp(b.addr, d, w):
        return 0
    if a.depth == b.depth:
        if a.own:
            return b.n
        if b.own:
            return a.n
        return common(a.lo, b.lo, w) + common(a.hi, b.hi, w)
    if a.depth > b.depth:
        (a, b) = (b, a)
    if a.own:
        return b.n
    side = a.hi if b.addr >> w - a.depth - 1 & 1 else a.lo
    return common(side, b, w)

def delta(a, b, w):
    q = common(a, b, w)
    return ((0 if a is None else a.n) - q, (0 if b is None else b.n) - q)
