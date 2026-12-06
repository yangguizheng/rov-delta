"""Deterministic offline semantic checks."""
import tempfile
import sys
sys.dont_write_bytecode = True
from pathlib import Path
import gzip, unittest
from collections import Counter
from rov_delta.rib_projection import origin_asns, observed_rows
from rov_delta.triage_projection import mixed_panel, unfold

class Origins(unittest.TestCase):

    def test_components(self):
        for (text,
            strict,
            legacy) in [('10', [10], [10]),
            ('10_20', [10, 20], [10, 20]),
            ('32,54', [], [32, 54]),
            ('64500_64501,64502', [64500], [64500, 64501, 64502]),
            ('10_10,20', [10], [10, 20]),
            ('10__bad_0_4294967296', [10], [10]),
            ('', [], []),
            ('  ', [], []),
            ('\uff11\uff12', [], [])]:
            with self.subTest(text=text):
                self.assertEqual(origin_asns(text), strict)
                self.assertEqual(origin_asns(text, 'legacy'), legacy)

    def test_counts_and_family(self):
        p = Path(tempfile.mkdtemp(prefix='rov-origin-')) / 'origin_fixture.tsv.gz'
        with gzip.open(p, 'wt') as f:
            f.write('192.0.2.0\t24\t10\n192.0.2.0 24 10_20\n192.0.2.0 24 32,54\n192.0.2.0 24 64500_64501,64502\n:: 0 10\n\nbad 24 10\n192.0.2.1 24 10\n192.0.2.0 33 10\n192.0.2.0 24 10 20\n192.0.2.0 24 bad__0\n')
        s = Counter()
        rows = list(observed_rows(p, stats=s))
        self.assertEqual(len(rows), 5)
        self.assertEqual({k: s[k] for k in ('total_rows', 'single_asn_expansions', 'as_set_rows', 'excluded_as_set_components', 'legacy_pseudo_asn_expansions')},
            dict(total_rows=11, single_asn_expansions=5, as_set_rows=2, excluded_as_set_components=2, legacy_pseudo_asn_expansions=4))
        self.assertEqual(s['malformed_rows'], 4)
        self.assertEqual(s['blank_rows'], 1)
        c = Counter()
        legacy = list(observed_rows(p, 'legacy', c))
        self.assertEqual(len(legacy), 9)
        self.assertEqual(c['excluded_as_set_components'], 0)
        panel = mixed_panel([p])
        self.assertEqual(len(panel[32]), 3)
        self.assertEqual([unfold(x) for x in panel[128]], [(0, 0, 10)])

    def test_invalid_mode(self):
        with self.assertRaises(ValueError):
            origin_asns('10', 'typo')
        with self.assertRaises(ValueError):
            mixed_panel([], 'typo')

    def test_overlap_accounting(self):
        s = {}
        origin_asns('10_10,20_20,30', stats=s)
        self.assertEqual(s['legacy_pseudo_asn_expansions'], 4)
        self.assertEqual(s['legacy_extra_unique_expansions'], 2)
        s = {}
        self.assertEqual(mixed_panel([], stats=s), {32: set(), 128: set()})
        self.assertEqual(s['total_rows'], 0)
if __name__ == '__main__':
    unittest.main()
