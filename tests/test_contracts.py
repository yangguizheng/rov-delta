"""Deterministic offline semantic checks."""
import tempfile
import sys
sys.dont_write_bytecode = True
from pathlib import Path
import unittest, json, copy, random
from rov_delta.certificate import cert, cert_envelope, verify_envelope_metadata, verify_envelope, content_sha256, snapshot_identity
from rov_delta.compose import compose_envelopes

def reseal(e):
    e['content_sha256'] = content_sha256(e['witness'])
    e['envelope_sha256'] = content_sha256({k: v for (k, v) in e.items() if k != 'envelope_sha256'})
    return e

class Contracts(unittest.TestCase):

    def setUp(self):
        self.a = {10: {(0, 0, 8)}, 0: {(0, 1, 2)}}
        self.b = {10: {(0, 0, 9)}, 20: {(0, 2, 8)}}
        self.c = {20: {(0, 2, 10)}}
        self.ab = cert_envelope(self.a, self.b, 32)
        self.bc = cert_envelope(self.b, self.c, 32)

    def test_roundtrip_and_composition(self):
        ab = json.loads(json.dumps(self.ab))
        self.assertTrue(verify_envelope(ab, self.a, self.b))
        ac = compose_envelopes(ab, self.bc)
        self.assertEqual(ac, cert_envelope(self.a, self.c, 32))
        self.assertTrue(verify_envelope(ac, self.a, self.c))

    def test_mismatches(self):
        for (key,
            val) in [('new_snapshot_sha256', '0' * 64),
            ('family', 'ipv6'),
            ('scope', {'kind': 'slurm', 'sha256': 'a' * 64}),
            ('new_count', 999)]:
            e = copy.deepcopy(self.ab)
            e[key] = val
            reseal(e)
            with self.subTest(key=key), self.assertRaises(ValueError):
                compose_envelopes(e, self.bc)
        for (key, val) in [('schema_version', 2), ('canonical_version', 'other')]:
            e = copy.deepcopy(self.ab)
            e[key] = val
            reseal(e)
            with self.assertRaisesRegex(ValueError, key):
                compose_envelopes(e, self.bc)

    def test_tampering(self):
        for (key,
            val) in [('old_count', 999),
            ('scope', {'kind': 'slurm', 'sha256': 'a' * 64}),
            ('old_snapshot_sha256', 'a' * 64)]:
            e = copy.deepcopy(self.ab)
            e[key] = val
            with self.assertRaises(ValueError):
                verify_envelope_metadata(e)
        e = copy.deepcopy(self.ab)
        e['witness']['coverage'][0].append([0, 1])
        with self.assertRaises(ValueError):
            verify_envelope_metadata(e)

    def test_identity_binding_and_semantic_audit(self):
        with self.assertRaises(ValueError):
            verify_envelope_metadata(self.ab, old=self.c)
        with self.assertRaises(ValueError):
            verify_envelope_metadata(self.ab, scope={'kind': 'slurm', 'sha256': 'a' * 64})
        e = copy.deepcopy(self.ab)
        e['witness']['authorization'] = {}
        reseal(e)
        self.assertTrue(verify_envelope_metadata(e))
        with self.assertRaisesRegex(ValueError, 'semantic'):
            verify_envelope(e, self.a, self.b)

    def test_canonical_validation(self):
        for intervals in ([[0, 1], [1, 2]], [[2, 3], [0, 1]], [[0, 2 ** 34]], [[True, 2]]):
            e = copy.deepcopy(self.ab)
            e['witness']['coverage'][0] = intervals
            reseal(e)
            with self.assertRaises(ValueError):
                verify_envelope_metadata(e)
        self.assertEqual(snapshot_identity({10: list(self.a[10]) * 2, 0: self.a[0], 99: set()}, 32),
            snapshot_identity(self.a, 32))
        with self.assertRaises(ValueError):
            cert_envelope({1: {(1, 0, 1)}}, {}, 32)

    def test_random_composition(self):
        r = random.Random(841)
        for w in (32, 128):
            for _ in range(30):

                def gen():
                    out = {}
                    for _ in range(30):
                        d = r.randrange(w + 1)
                        x = r.randrange(1 << d) << w - d
                        out.setdefault(r.randrange(5), set()).add((x, d, r.randrange(d, w + 1)))
                    return out
                (a, b, c) = (gen(), gen(), gen())
                self.assertEqual(compose_envelopes(cert_envelope(a, b, w), cert_envelope(b, c, w)),
                    cert_envelope(a, c, w))

    def test_slurm_scope_and_ownership(self):
        scope = {'kind': 'slurm', 'sha256': 'a' * 64}
        ab = cert_envelope(self.a, self.b, 32, scope)
        bc = cert_envelope(self.b, self.c, 32, scope)
        ac = compose_envelopes(ab, bc)
        self.assertTrue(verify_envelope(ac, self.a, self.c, scope))
        ac['scope']['sha256'] = 'b' * 64
        self.assertEqual(ab['scope'], scope)
        self.assertTrue(verify_envelope_metadata(ab))
if __name__ == '__main__':
    unittest.main()
