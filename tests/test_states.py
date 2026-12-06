"""Deterministic offline semantic checks."""
import tempfile
from rov_delta.diff import *
from rov_delta.persistent import build, change, delta
from rov_delta.certificate import cert, transition
from rov_delta.rib_projection import coverage, is_covered
from rov_delta.coverage_updates import batch, state_updates, count_pre, local_ordered
from collections import Counter
import random
rng = random.Random(43307)

def outcome(policy, w, x, d, asn):
    adj = [(n,
        m) for (n,
        rows) in policy.items() for (y,
        l,
        m) in rows if l <= d and x >> w - l == y >> w - l]
    if asn and any((n == asn and m >= d for (n, m) in adj)):
        return 'V'
    return 'I' if adj else 'N'

def synth(w):
    result = defaultdict(set)
    for _ in range(rng.randrange(1, 70)):
        d = rng.randrange(w + 1)
        m = rng.randrange(d, w + 1)
        result[rng.randrange(8)].add((rng.randrange(1 << d) << w - d, d, m))
    return result
for _ in range(400):
    w = rng.randrange(2, 7)
    (a, b) = (synth(w), synth(w))
    (cv, changes) = cert(a, b, w)
    diff_map = defaultdict(list)
    for n in range(1, 11):
        bands(a.get(n, set()), b.get(n, set()), w, diff_map[n])
    old = count_pre(a)
    new = count_pre(b)
    t = build(old, w)
    u = t
    (log, _, _) = batch(a, b, w)
    edits = state_updates(old, log)
    for (p, d, on) in edits:
        u = change(u, p, d, on, w)
    ca = coverage(a, w)
    cb = coverage(b, w)
    check_cov = [0, 0]
    go = [0, 0]
    for d in range(w + 1):
        for x in range(0, 1 << w, 1 << w - d):
            (p, q) = (is_covered(ca, x, d), is_covered(cb, x, d))
            assert p == (outcome(a, w, x, d, 0) == 'I') and q == (outcome(b, w, x, d, 0) == 'I')
            if p != q:
                check_cov[int(q)] += 1
            for n in range(1, 11):
                s = outcome(a, w, x, d, n)
                z = outcome(b, w, x, d, n)
                changed = [side for (y,
                    k,
                    l,
                    m,
                    side) in diff_map[n] if l <= d <= m and x >> w - k == y >> w - k]
                assert len(changed) < 2
                assert transition(cv, changes, w, x, d, n, s) == z
                if changed:
                    go[changed[0]] += 1
                valid_after = bool(changed[0]) if changed else s == 'V'
                assert ('V' if valid_after else 'I' if q else 'N') == z
    assert delta(t, u, w) == tuple(check_cov) == local_ordered(old, sorted(old), edits, w)
    assert tuple((sum((sparse(a.get(n, set()), b.get(n, set()), w)[j] for n in range(1, 11))) for j in (0,
        1))) == tuple(go)
print('400 model-checked full three-state policy transitions passed.')
