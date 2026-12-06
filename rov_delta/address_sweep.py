"""Independent address-event sweep for prefix authorization differences."""
from collections import defaultdict

def sweep(old, new, width):
    if old == new:
        return ({}, {})
    events = []
    for (side, rows) in enumerate((old, new)):
        for (x, l, m) in rows:
            end = x + (1 << width - l)
            events.append((x, side, l, m, 1))
            events.append((end, side, l, m, -1))
    events.sort(key=lambda item: item[0])
    bitmap = [0, 0]
    active = [[0] * (width + 1), [0] * (width + 1)]
    output = ({}, {})
    previous = 0

    def emit(start, end, bits, side):
        bucket = output[side]
        while bits:
            low = bits & -bits
            depth = low.bit_length() - 1
            sh = width - depth
            a = (start - 1 >> sh) + 1
            b = (end - 1 >> sh) + 1
            if a < b:
                lst = bucket.setdefault(depth, [])
                if lst and a <= lst[-1][1]:
                    lst[-1] = (lst[-1][0], max(b, lst[-1][1]))
                else:
                    lst.append((a, b))
            bits ^= low
    for (p, side, l, m, sign) in events:
        if p > previous:
            emit(previous, p, bitmap[0] & ~bitmap[1], 0)
            emit(previous, p, bitmap[1] & ~bitmap[0], 1)
            previous = p
        for d in range(l, m + 1):
            n = active[side][d]
            k = n + sign
            if bool(n) != bool(k):
                bitmap[side] ^= 1 << d
            active[side][d] = k
    assert bitmap == [0, 0]
    return output

def union_coupon(a, b, width):
    import heapq
    ev = defaultdict(list)
    for (side, rows) in enumerate((a, b)):
        for (x, d) in rows:
            ev[x].append((side, d, 1))
            ev[x + (1 << width - d)].append((side, d, -1))
    active = [[0] * (width + 1), [0] * (width + 1)]
    heaps = [[], []]
    previous = 0
    totals = [0, 0]

    def top(side):
        h = heaps[side]
        while h and (not active[side][h[0]]):
            heapq.heappop(h)
        return h[0] if h else width + 1
    for (end, todo) in sorted(ev.items()):
        (lo, hi) = (top(0), top(1))
        if lo != hi:
            side = int(hi < lo)
            for d in range(min(lo, hi), max(lo, hi)):
                sh = width - d
                totals[side] += (end - 1 >> sh) - (previous - 1 >> sh)
        for (side, d, sign) in todo:
            old = active[side][d]
            active[side][d] += sign
            if not old and sign == 1:
                heapq.heappush(heaps[side], d)
        previous = end
    return tuple(totals)
