"""RFC 8416 filtering, subtree clipping, and scope composition checks."""
import unittest
from rov_delta.slurm import empty_policy, apply_slurm, historical_closure
from rov_delta.certificate import cert, cert_envelope
from rov_delta.compose import compose_envelopes


class Slurm(unittest.TestCase):
    def test_clipped_ancestor_and_descendant(self):
        for width in (32, 128):
            old = {1: {(0, 0, width)}, 2: {(0, 3, width)}, 0: {(0, 1, width)}}
            new = {}
            policy = empty_policy()
            prefix = '0.0.0.0/2' if width == 32 else '::/2'
            policy['locallyAddedAssertions']['prefixAssertions'] = [
                dict(asn=2, prefix=prefix, maxPrefixLength=width)]
            closed = historical_closure(old, width, policy)
            effective = apply_slurm(new, width, closed)
            self.assertEqual(effective, {1: {(0, 2, width)}, 2: {(0, 3, width)}})
            first = cert_envelope(old, new, width)
            second = cert_envelope(new, effective, width)
            self.assertEqual(compose_envelopes(first, second), cert_envelope(old, effective, width))
            self.assertFalse(cert(old, effective, width)[0][1])

    def test_filter_conjunction_and_family(self):
        policy = empty_policy()
        policy['validationOutputFilters']['prefixFilters'] = [dict(prefix='0.0.0.0/8', asn=1)]
        old = {1: {(0, 8, 24), (0, 4, 24)}, 2: {(0, 8, 24)}}
        self.assertEqual(apply_slurm(old, 32, policy), {1: {(0, 4, 24)}, 2: {(0, 8, 24)}})
        self.assertEqual(apply_slurm(old, 128, policy), old)
