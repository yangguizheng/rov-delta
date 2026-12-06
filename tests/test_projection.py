"""Deterministic offline semantic checks."""
import tempfile
from collections import defaultdict, Counter
from random import Random
from rov_delta.triage_projection import run_check, affect, unfold
from rov_delta.certificate import cert
from rov_delta.rib_projection import ribkey
r = Random(3774)
names = range(1, 7)

def val(s, w, x, d, n):
    hit = False
    for (k, rows) in s.items():
        for (a, l, m) in rows:
            if d >= l and a >> w - l == x >> w - l:
                hit = True
                if n == k != 0 and d <= m:
                    return 'V'
    return 'I' if hit else 'N'
for i in range(220):
    w = r.randrange(2, 8)

    def gen():
        z = defaultdict(set)
        for _ in range(r.randrange(0, 32)):
            d = r.randrange(w + 1)
            z[r.randrange(5)].add((r.randrange(1 << d) << w - d, d, r.randrange(d, w + 1)))
        return z
    (a, b) = (gen(), gen())
    (c, g) = cert(a, b, w)
    universe = [ribkey(x, d, n) for d in range(w + 1) for x in range(0, 1 << w, 1 << w - d) for n in names]
    pp = {k for k in universe if r.random() < 0.19}
    qq = {k for k in universe if r.random() < 0.13}
    for k in universe:
        (x, d, n) = unfold(k)
        assert affect(c, g, w, x, d, n) == (val(a, w, x, d, n) != val(b, w, x, d, n))
    ans = run_check(a, b, w, pp, qq)
    for (label, items) in [('both', pp & qq), ('only_reference', pp - qq), ('only_second', qq - pp)]:
        z = Counter()
        for k in items:
            (x, d, n) = unfold(k)
            u = val(a, w, x, d, n)
            v = val(b, w, x, d, n)
            if u != v:
                z[u + v] += 1
        assert ans[label]['total'] == len(items) and ans[label]['changed'] == dict(z)
print('220 independent full decisions and panel projections passed.')
