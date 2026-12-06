"""Deterministic offline semantic checks."""
import tempfile
import random
from rov_delta.diff import *

def spec(rows, w):
    return {(d,
        x) for d in range(w + 1) for x in range(0,
        1 << w,
        1 << w - d) if any((l <= d <= m and x >> w - l == p >> w - l for (p, l, m) in rows))}
rng = random.Random(3819)
for i in range(700):
    w = rng.choice([3, 4, 5, 6, 7])

    def inputs():
        data = set()
        for _ in range(rng.randrange(0, 19)):
            l = rng.randrange(w + 1)
            x = rng.randrange(1 << l) << w - l
            data.add((x, l, rng.randrange(l, w + 1)))
        return data
    (a, b) = (inputs(), inputs())
    (ea, eb) = (spec(a, w), spec(b, w))
    gold = (len(ea - eb), len(eb - ea))
    cert = []
    assert bands(a,
        b,
        w,
        cert) == ld(a,
        b,
        w) == radix(a,
        b,
        w) == scopes(a,
        b,
        w) == sparse(a,
        b,
        w) == indexed_scopes(a,
        b,
        w) == gold
    emitted = [set(), set()]
    for (x, d, lo, hi, side) in cert:
        new = {p for p in spec([(x, d, hi)], w) if p[0] >= lo}
        assert not emitted[side] & new
        emitted[side] |= new
    assert emitted == [ea - eb, eb - ea]
    ca = antichain({1: a}, w)
    cb = antichain({1: b}, w)
    la = spec([(x, l, w) for (x, l, m) in a], w)
    lb = spec([(x, l, w) for (x, l, m) in b], w)
    (aa, bb) = (cover_rank(ca, w), cover_rank(cb, w))
    c = both(aa, bb)
    assert (size(aa) - c, size(bb) - c) == (len(la - lb), len(lb - la)) == cover_linear(ca, cb, w)
    assert dirty_counts(a - b, Integral(bb), w) == len(la - lb)
    assert dirty_counts(b - a, Integral(aa), w) == len(lb - la)
print('700 exhaustive small-domain cases passed.')
from rov_delta.persistent import build, change, delta, cover_linear
for i in range(1100):
    w = rng.choice([3, 4, 5, 6, 7, 32, 128])
    g = {}
    for side in range(2):
        g[side] = set()
        for _ in range(rng.randrange(0, 70)):
            l = rng.randrange(w + 1)
            x = rng.randrange(1 << l) << w - l
            g[side].add((x, l))
    (a, b) = (g[0], g[1])
    old = build(a, w)
    new = old
    for (x, l) in sorted(a - b):
        new = change(new, x, l, False, w)
    for (x, l) in sorted(b - a):
        new = change(new, x, l, True, w)
    fresh = build(b, w)
    baseline = cover_linear(antichain({0: [(x, d, w) for (x, d) in a]}, w),
        antichain({0: [(x, d, w) for (x, d) in b]}, w),
        w)
    assert delta(new, fresh, w) == (0, 0)
    assert delta(old, new, w) == baseline
print('1100 persistent compressed-trie update cases passed.')
