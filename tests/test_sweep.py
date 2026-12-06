"""Deterministic offline semantic checks."""
import tempfile
from rov_delta.address_sweep import sweep, union_coupon
from rov_delta.certificate import auth
import random
from itertools import chain
r = random.Random(98242)
for _ in range(500):
    w = r.choice([3, 4, 5, 6, 7, 32, 128])

    def rows():
        out = set()
        for __ in range(r.randrange(60)):
            d = r.randrange(w + 1)
            m = r.randrange(d, w + 1)
            x = r.randrange(1 << d) << w - d
            out.add((x, d, m))
        return out
    a = rows()
    b = rows()
    res = sweep(a, b, w)
    assert res == tuple(auth(a, b, w))
    aa = {(x, d) for (x, d, m) in a}
    bb = {(x, d) for (x, d, m) in b}
    (ca, cb) = ({(x, d, w) for (x, d) in x} for x in (aa, bb))
    cc = auth(ca, cb, w)
    assert union_coupon(aa,
        bb,
        w) == tuple((sum((y - x for (x, y) in chain.from_iterable(s.values()))) for s in cc))
print('500 independent address-event sweep authorization and coverage cases passed.')
