"""Run the complete deterministic offline semantic verification suite."""
from _bootstrap import ROOT
import argparse
import importlib
import random
import runpy
import unittest
from collections import defaultdict
from rov_delta.certificate import cert, cert_envelope, canonical_json
from rov_delta.compose import compose, compose_envelopes
from rov_delta.selective_cert import prepare_old, cert_selective, prepare_cached_full, cached_full_cert, wire
from rov_delta.slurm import policy_tests


def randomized_cache_checks():
    rng = random.Random(20261206)
    def snapshot(width):
        out = defaultdict(set)
        for _ in range(rng.randrange(75)):
            depth = rng.randrange(width + 1)
            out[rng.randrange(8)].add((rng.randrange(1 << depth) << (width-depth),
                                      depth, rng.randrange(depth, width+1)))
        return out
    for _ in range(150):
        width = rng.choice([3, 5, 8, 32, 128])
        old, new, alternate = (snapshot(width) for _ in range(3))
        selective, full = prepare_old(old, width), prepare_cached_full(old, width)
        for target in (new, alternate, old, {}, new):
            expected = wire(cert(old, target, width))
            assert wire(cert_selective(selective, target)) == expected
            assert wire(cached_full_cert(full, target)) == expected
        for prepare, evaluate in [(prepare_old, cert_selective), (prepare_cached_full, cached_full_cert)]:
            empty = prepare({}, width)
            assert wire(evaluate(empty, {})) == wire(cert({}, {}, width))
            assert wire(evaluate(empty, new)) == wire(cert({}, new, width))
        old.clear()
        assert wire(cert_selective(selective, new)) == wire(cached_full_cert(full, new))
    print('150 randomized pairs: selective + cached-full, reuse/empty/ownership byte equality PASS')
    for _ in range(250):
        width = rng.choice([5, 8, 16, 32, 128])
        a, b, c = (snapshot(width) for _ in range(3))
        assert compose(cert(a, b, width), cert(b, c, width)) == cert(a, c, width)
        if width in (32, 128):
            result = compose_envelopes(cert_envelope(a, b, width), cert_envelope(b, c, width))
            assert canonical_json(result) == canonical_json(cert_envelope(a, c, width))
    print('250 exact certificate composition cases PASS')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--data-dir', default='data', help='Reserved dataset root; this suite is offline.')
    parser.parse_args()
    for name in ['test_diff', 'test_states', 'test_sweep', 'test_projection']:
        runpy.run_module('tests.' + name, run_name='__main__')
    suite = unittest.TestSuite(unittest.defaultTestLoader.loadTestsFromModule(
        importlib.import_module('tests.' + name)) for name in ['test_contracts', 'test_origins', 'test_slurm'])
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    if not result.wasSuccessful():
        raise SystemExit(1)
    assert policy_tests()
    randomized_cache_checks()
    print('ALL CHECKS PASS (100%)')


if __name__ == '__main__':
    main()
