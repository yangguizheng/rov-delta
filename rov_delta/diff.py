"""Exact RFC 6811 coverage and origin-authorization set differences."""
import csv, gzip, ipaddress, lzma, time, sys, json, itertools
from collections import defaultdict
from bisect import bisect_left
from functools import lru_cache
from pathlib import Path

@lru_cache(maxsize=300000)
def address(s):
    """Return address-family width, prefix length, and aligned integer address."""
    n = ipaddress.ip_network(s)
    return (n.max_prefixlen, n.prefixlen, int(n.network_address))

def load(f):
    """Load and deduplicate VRPs by address family and ASN; return raw row count."""
    op = lzma.open if str(f).endswith('.xz') else gzip.open if str(f).endswith('.gz') else open
    snap = {32: defaultdict(set), 128: defaultdict(set)}
    n = 0
    with op(f, 'rt', newline='') as g:
        d = csv.DictReader(g)
        keys = {k.lower().strip(): k for k in d.fieldnames}
        get = lambda names: next((keys[k] for k in names if k in keys), None)
        a = get(['asn', 'as', 'as id'])
        p = get(['ip prefix', 'prefix'])
        m = get(['max length', 'maxlen', 'maxlength'])
        assert a and p and m, d.fieldnames
        for r in d:
            (w, l, x) = address(r[p])
            ml = int(r[m] or l)
            asn = int(r[a].upper().removeprefix('AS'))
            assert l <= ml <= w and 0 <= asn < 2 ** 32
            snap[w][asn].add((x, l, ml))
            n += 1
    return (snap, n)

def union(xs):
    """Canonicalize half-open intervals by merging overlap and adjacency."""
    out = []
    for (x, y) in sorted(xs):
        if out and x <= out[-1][1]:
            if y > out[-1][1]:
                out[-1] = (out[-1][0], y)
        else:
            out.append((x, y))
    return out

def size(xs):
    return sum((y - x for (x, y) in xs))

def both(a, b):
    """Count the intersection of two canonical interval sequences."""
    i = j = s = 0
    while i < len(a) and j < len(b):
        (x, y) = a[i]
        (u, v) = b[j]
        s += max(0, min(y, v) - max(x, u))
        if y < v:
            i += 1
        elif v < y:
            j += 1
        else:
            i += 1
            j += 1
    return s

def antichain(g, w):
    """Retain maximal coverage subtrees; maxLength does not restrict coverage."""
    out = []
    end = -1
    for (x, l) in sorted({(x, l) for rows in g.values() for (x, l, _) in rows}):
        if x < end:
            continue
        out.append((x, l, w))
        end = x + (1 << w - l)
    return out

def cover_linear(a, b, w):
    a = sorted(a)
    b = sorted(b)
    i = j = common = 0
    full = lambda l: (1 << w - l + 1) - 1
    while i < len(a) and j < len(b):
        (x, l, _) = a[i]
        (y, k, _) = b[j]
        ex = x + (1 << w - l)
        ey = y + (1 << w - k)
        if max(x, y) < min(ex, ey):
            common += full(max(l, k))
        if ex <= ey:
            i += 1
        if ey <= ex:
            j += 1
    return (sum((full(l) for (_, l, _) in a)) - common, sum((full(l) for (_, l, _) in b)) - common)

def cover_rank(rows, w):
    """Map coverage subtrees to contiguous preorder-rank intervals."""
    return union(((2 * x + l - x.bit_count(),
        2 * x + l - x.bit_count() + (1 << w - l + 1) - 1) for (x,
        l,
        _) in rows))

def layer(rows, w):
    buckets = [[] for i in range(w + 1)]
    for (x, l, m) in rows:
        q = x >> w - l
        for depth in range(l, m + 1):
            k = depth - l
            buckets[depth].append((q << k, q + 1 << k))
    return [union(b) for b in buckets]

def ld(a, b, w):
    (aa, bb) = (layer(a, w), layer(b, w))
    c = sum((both(x, y) for (x, y) in zip(aa, bb)))
    return (size(itertools.chain.from_iterable(aa)) - c, size(itertools.chain.from_iterable(bb)) - c)

def bands(a, b, w, certificate=None):
    """Compare inherited maxLength bounds on a binary prefix trie."""
    trie = [-1, -1, None, None]
    for (side, rows) in enumerate([a, b]):
        for (x, l, m) in rows:
            node = trie
            for i in range(l):
                k = x >> w - 1 - i & 1
                child = node[2 + k]
                if child is None:
                    child = node[2 + k] = [-1, -1, None, None]
                node = child
            node[side] = max(node[side], m)
    totals = [0, 0]

    def emit(x, d, lo, hi, s):
        if lo <= hi:
            totals[s] += (1 << hi - d + 1) - (1 << lo - d)
            if certificate is not None:
                certificate.append((x, d, lo, hi, s))

    def walk(node, d, x, h, k):
        if node is None:
            if h > k:
                emit(x, d, max(d, k + 1), h, 0)
            elif k > h:
                emit(x, d, max(d, h + 1), k, 1)
            return
        h = max(h, node[0])
        k = max(k, node[1])
        if h >= d > k:
            emit(x, d, d, d, 0)
        if k >= d > h:
            emit(x, d, d, d, 1)
        if d < w:
            if node[2] is not None or node[3] is not None or (max(h, k) > d and h != k):
                walk(node[2], d + 1, x, h, k)
                walk(node[3], d + 1, x + (1 << w - 1 - d), h, k)
    walk(trie, 0, 0, -1, -1)
    return tuple(totals)

def radix(a, b, w):
    if a == b:
        return (0, 0)
    hist = {}
    for (x, d, m) in a:
        g = hist.setdefault((x, d), [-1, -1])
        g[0] = max(g[0], m)
    for (x, d, m) in b:
        g = hist.setdefault((x, d), [-1, -1])
        g[1] = max(g[1], m)
    points = sorted(hist)
    addrs = [x for (x, d) in points]
    totals = [0, 0]

    def acc(d, h, k, sign):
        hi = max(h, k)
        if hi >= d and h != k:
            totals[int(k > h)] += sign * ((1 << hi - d + 1) - (1 << max(d, min(h, k) + 1) - d))

    def walk(i, j, h, k):
        (x, d) = points[i]
        d = min(d, w - (x ^ points[j - 1][0]).bit_length())
        x = x >> w - d << w - d
        acc(d, h, k, -1)
        if points[i] == (x, d):
            g = hist[x, d]
            h = max(h, g[0])
            k = max(k, g[1])
            i += 1
        acc(d, h, k, 1)
        if i < j:
            q = bisect_left(addrs, x + (1 << w - d - 1), i, j)
            if i < q:
                walk(i, q, h, k)
            if q < j:
                walk(q, j, h, k)
    walk(0, len(points), -1, -1)
    return tuple(totals)

def scopes(x, y, w, engine=radix):
    delta = x ^ y
    if not delta:
        return (0, 0)
    roots = antichain({0: delta}, w)
    totals = [0, 0]
    if len(roots) > len(x | y) // 3:
        return engine(x, y, w)
    for (a, d, _) in roots:
        hi = a + (1 << w - d)

        def restrict(gg):
            out = set()
            for (b, l, m) in gg:
                if a <= b < hi and l >= d:
                    out.add((b, l, m))
                elif l < d <= m and a >> w - l == b >> w - l:
                    out.add((a, d, m))
            return out
        (g, h) = engine(restrict(x), restrict(y), w)
        totals[0] += g
        totals[1] += h
    return tuple(totals)

def sparse(x, y, w):
    """Count exact authorization differences in the edited prefix subtrees."""
    removed = x - y
    added = y - x
    if len(removed) + len(added) >= 0.8 * (len(x) + len(y)):
        return ld(x, y, w)

    def side(delta, ref):
        candidate = {}
        for (x, l, m) in delta:
            p = x >> w - l
            for q in range(l, m + 1):
                n = q - l
                candidate.setdefault(q, []).append((p << n, p + 1 << n))
        if not candidate:
            return 0
        active = sorted(candidate)
        covered = {q: [] for q in active}
        for (x, l, m) in ref:
            lo = bisect_left(active, l)
            hi = bisect_left(active, m + 1, lo)
            if lo >= hi:
                continue
            p = x >> w - l
            for j in range(lo, hi):
                q = active[j]
                n = q - l
                covered[q].append((p << n, p + 1 << n))
        answer = 0
        for (q, xx) in candidate.items():
            v = union(xx)
            answer += size(v) - both(v, union(covered[q]))
        return answer
    return (side(removed, y), side(added, x))

def indexed_scopes(x, y, w):
    delta = x ^ y
    if not delta:
        return (0, 0)
    roots = antichain({0: delta}, w)
    if len(roots) > len(x | y) // 3:
        return sparse(x, y, w)

    def idx(rows):
        g = {}
        for (p, d, m) in rows:
            g[p, d] = max(m, g.get((p, d), -1))
        ordered = sorted(g)
        return (g, ordered)
    (ga, sa) = idx(x)
    (gb, sb) = idx(y)

    def local(a, d, hi, g, s):
        out = set()
        l = bisect_left(s, (a, d))
        r = bisect_left(s, (hi, 0), l)
        for (p, q) in s[l:r]:
            out.add((p, q, g[p, q]))
        h = -1
        a0 = a
        for q in range(d - 1, -1, -1):
            a0 &= ~(1 << w - q - 1)
            h = max(h, g.get((a0, q), -1))
        if h >= d:
            out.add((a, d, h))
        return out
    totals = [0, 0]
    for (a, d, _) in roots:
        hi = a + (1 << w - d)
        xa = local(a, d, hi, ga, sa)
        yb = local(a, d, hi, gb, sb)
        if xa == yb:
            continue
        if all((l == m for (_, l, m) in xa)) and all((l == m for (_, l, m) in yb)):
            (rem, add) = (len(xa - yb), len(yb - xa))
        else:
            (rem, add) = radix(xa, yb, w)
        totals[0] += rem
        totals[1] += add
    return tuple(totals)

class Integral:

    def __init__(self, intervals):
        self.starts = []
        self.ends = []
        self.prefix = [0]
        for (l, r) in intervals:
            self.starts.append(l)
            self.ends.append(r)
            self.prefix.append(self.prefix[-1] + r - l)

    def query(self, x):
        k = bisect_left(self.starts, x)
        if not k:
            return 0
        return self.prefix[k] - max(0, self.ends[k - 1] - x)

def dirty_counts(changed, index, w):
    parts = cover_rank(changed, w)
    return sum((b - a - index.query(b) + index.query(a) for (a, b) in parts))

def paired(a, b, mode):
    auth = [0, 0]
    cover = [0, 0]
    detail = []
    tc = ta = 0
    for w in (32, 128):
        (aa, bb) = (a[w], b[w])
        t = time.perf_counter()
        (ca, cb) = (antichain(aa, w), antichain(bb, w))
        (ca, cb) = (set(ca), set(cb))
        if ca != cb:
            if mode.startswith('layer'):
                cd = cover_linear(ca, cb, w)
            else:
                (ia, ib) = (cover_rank(ca, w), cover_rank(cb, w))
                i = both(ia, ib)
                cd = (size(ia) - i, size(ib) - i)
        else:
            cd = (0, 0)
        tc += time.perf_counter() - t
        t = time.perf_counter()
        add = rem = changed = 0
        for n in aa.keys() | bb.keys():
            if n == 0:
                continue
            (x, y) = (aa.get(n, set()), bb.get(n, set()))
            if x == y and mode != 'layer_full':
                continue
            if x != y:
                changed += 1
            (r,
                s) = {'band_filter': bands,
                'radix_filter': radix,
                'scopes_filter': scopes}.get(mode,
                ld)(x,
                y,
                w)
            rem += r
            add += s
        ta += time.perf_counter() - t
        detail.append(dict(width=w, coverage=cd, auth=(rem, add), changed_groups=changed))
    return dict(detail=detail, auth_s=ta, cov_s=tc, total_s=ta + tc)
