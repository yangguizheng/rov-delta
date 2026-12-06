"""Immutable snapshot caches for selective and cached-full complete witnesses."""
from dataclasses import dataclass
from collections import Counter
from bisect import bisect_left
from rov_delta.certificate import auth, subtract
from rov_delta.diff import antichain, cover_rank, union

@dataclass(frozen=True)
class SnapshotCache:
    old: dict
    width: int
    counts: Counter
    ordered: tuple

def prepare_old(old, width):
    """Copy VRP groups and build counted, ordered prefix occupancy."""
    owned = {n: frozenset(rows) for (n, rows) in old.items()}
    counts = Counter(((x, d) for rows in owned.values() for (x, d, m) in rows))
    return SnapshotCache(owned, width, counts, tuple(sorted(counts)))

def cert_selective(cache, new):
    """Recompute unmasked changed subtrees and edited authorization depths."""
    (old, w, counts, ordered) = (cache.old, cache.width, cache.counts, cache.ordered)
    dirty = Counter()
    groups = {}
    for n in old.keys() | new.keys():
        (a, b) = (old.get(n, frozenset()), new.get(n, frozenset()))
        if a == b:
            continue
        for (x, d, m) in a - b:
            dirty[x, d] -= 1
        for (x, d, m) in b - a:
            dirty[x, d] += 1
        if n:
            sides = auth(a, b, w, selective=True)
            if any(sides):
                groups[n] = sides
    proposed = {}
    for (key, change) in dirty.items():
        after = counts[key] + change
        if after < 0:
            raise ValueError('inconsistent occupancy cache')
        if bool(counts[key]) != bool(after):
            proposed[key] = bool(after)
    editkeys = sorted(proposed)
    regions = antichain({0: ((x, d, w) for (x, d) in editkeys)}, w)
    coverage = [[], []]
    for (x, d, _) in regions:
        z = x
        for q in range(d - 1, -1, -1):
            z &= ~(1 << w - q - 1)
            if counts.get((z, q), 0):
                break
        else:
            upper = x + (1 << w - d)
            (i, j) = (bisect_left(ordered, (x, d)), bisect_left(ordered, (upper, 0)))
            (ei, ej) = (bisect_left(editkeys, (x, d)), bisect_left(editkeys, (upper, 0)))
            left = set(ordered[i:j])
            right = left - {k for k in editkeys[ei:ej] if not proposed[k]} | {k for k in editkeys[ei:ej] if proposed[k]}
            a = cover_rank(antichain({0: ((x, d, w) for (x, d) in left)}, w), w)
            b = cover_rank(antichain({0: ((x, d, w) for (x, d) in right)}, w), w)
            coverage[0].extend(subtract(a, b))
            coverage[1].extend(subtract(b, a))
    return ([union(side) for side in coverage], groups)

from rov_delta.certificate import canonical_json, witness_payload
@dataclass(frozen=True)
class CachedFullState:
    old: dict
    width: int
    old_cov: list

def prepare_cached_full(old, width):
    """Copy old groups and precompute the complete old coverage antichain."""
    owned = {n: frozenset(rows) for (n, rows) in old.items()}
    old_cov = cover_rank(antichain(owned, width), width)
    return CachedFullState(owned, width, old_cov)

def cached_full_cert(state, new):
    """Reuse old coverage while recomputing the complete new coverage."""
    (old, w, old_cov) = (state.old, state.width, state.old_cov)
    new_cov = cover_rank(antichain(new, w), w)
    coverage = [subtract(old_cov, new_cov), subtract(new_cov, old_cov)]
    groups = {}
    for n in old.keys() | new.keys():
        if not n:
            continue
        a = old.get(n, frozenset())
        b = new.get(n, frozenset())
        if a != b:
            sides = auth(a, b, w, selective=True)
            if any(sides):
                groups[n] = sides
    return (coverage, groups)

def wire(witness):
    """Return the canonical complete-witness payload bytes."""
    return canonical_json(witness_payload(witness))
