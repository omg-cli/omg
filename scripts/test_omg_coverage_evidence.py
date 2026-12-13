"""Verify the LLVM observer independent of Rust source comparison."""

import copy
import unittest

import omg_coverage_evidence as coverage


class ExactObserverTests(unittest.TestCase):
    def fixture(self):
        source = b"fn work() {\n    step();\n}\n"
        filename = '/src/example.rs'
        owners = [dict(name=name, count=count, filenames=[filename], branches=[], mcdc_records=[],
                       regions=[[1, 1, 3, 2, count, 0, 0, 0]])
                  for name, count in [('live', 5), ('cold', 0)]]
        record = dict(filename=filename, branches=[], mcdc_records=[], expansions=[],
                      segments=[[1, 1, 5, True, True, False], [3, 2, 0, False, False, False]],
                      summary={'lines': {'count': 3, 'covered': 3},
                               'regions': {'count': 1, 'covered': 1},
                               'functions': {'count': 1, 'covered': 1},
                               'instantiations': {'count': 2, 'covered': 1}})
        lcov = dict(LF=3, LH=3, counts={1: 5, 2: 5, 3: 5})
        return filename, source, owners, record, lcov

    def test_exact_observer_preserves_cold_copies_and_separate_surfaces(self):
        observed = coverage.observe_llvm22_file(*self.fixture())
        self.assertEqual(observed.summary, (3, 3))
        self.assertEqual(observed.rows, ((1, 5), (2, 5), (3, 5)))
        self.assertEqual([owner.count for owner in observed.owners], [5, 0])
        self.assertEqual(observed.groups, (((1, 1), (0, 1)),))

    def test_observer_reconciles_every_segment_and_da_count(self):
        for kind in ('segment-count', 'segment-entry', 'segment-gap', 'missing-segment',
                     'da-count', 'missing-da', 'summary-found', 'summary-hit'):
            with self.subTest(kind=kind):
                args = list(self.fixture())
                if kind == 'segment-count': args[3]['segments'][0][2] = 4
                if kind == 'segment-entry': args[3]['segments'][0][4] = False
                if kind == 'segment-gap': args[3]['segments'][0][5] = True
                if kind == 'missing-segment': args[3]['segments'].pop()
                if kind == 'da-count': args[4]['counts'][2] = 4
                if kind == 'missing-da': del args[4]['counts'][2]
                if kind == 'summary-found': args[3]['summary']['lines']['count'] = 4; args[4]['LF'] = 4
                if kind == 'summary-hit': args[3]['summary']['lines']['covered'] = 2; args[4]['LH'] = 2
                with self.assertRaisesRegex(ValueError, 'reconciliation'):
                    coverage.observe_llvm22_file(*args)

    def test_observer_requires_complete_compiled_inventory_even_for_zero_owners(self):
        for kind in ('drop-cold-copy', 'duplicate-copy', 'change-cold-entry', 'missing-owner-count'):
            with self.subTest(kind=kind):
                args = list(self.fixture())
                if kind == 'drop-cold-copy': args[2].pop()
                if kind == 'duplicate-copy': args[2].append(copy.deepcopy(args[2][1]))
                if kind == 'change-cold-entry': args[2][1]['count'] = 1
                if kind == 'missing-owner-count': del args[2][1]['count']
                with self.assertRaisesRegex(ValueError, 'inventory|reconciliation'):
                    coverage.observe_llvm22_file(*args)

    def test_observer_refuses_unsupported_schema_geometry_and_saturation(self):
        mutations = {
            'foreign-file': lambda a: a[2][0]['filenames'].append('/src/foreign.rs'),
            'file-id': lambda a: a[2][0]['regions'][0].__setitem__(5, 1),
            'expanded-file': lambda a: a[2][0]['regions'][0].__setitem__(6, 1),
            'gap': lambda a: a[2][0]['regions'][0].__setitem__(7, 3),
            'reversed': lambda a: a[2][0]['regions'][0].__setitem__(2, 0),
            'column': lambda a: a[2][0]['regions'][0].__setitem__(3, 3),
            'negative': lambda a: a[2][0]['regions'][0].__setitem__(4, -1),
            'bool-count': lambda a: a[2][0]['regions'][0].__setitem__(4, True),
            'saturated-region': lambda a: a[2][0]['regions'][0].__setitem__(4, coverage.COUNTER_LIMIT),
            'saturated-entry': lambda a: a[2][0].__setitem__('count', coverage.COUNTER_LIMIT),
            'branch': lambda a: a[2][0]['branches'].append([1]),
            'expansion': lambda a: a[3]['expansions'].append({}),
            'record-filename': lambda a: a[3].__setitem__('filename', '/src/other.rs'),
            'source-crlf': lambda a: a.__setitem__(1, a[1].replace(b'\n', b'\r\n')),
        }
        for kind, mutate in mutations.items():
            with self.subTest(kind=kind):
                args = list(self.fixture()); mutate(args)
                with self.assertRaises(ValueError):
                    coverage.observe_llvm22_file(*args)

    def test_observer_rejects_counter_sum_that_would_saturate(self):
        args = list(self.fixture())
        args[2][0]['regions'][0][4] = coverage.COUNTER_LIMIT - 1
        args[2][1]['regions'][0][4] = 1
        with self.assertRaisesRegex(ValueError, 'saturated'):
            coverage.observe_llvm22_file(*args)

    def test_observer_validates_utf8_byte_boundaries(self):
        args = list(self.fixture())
        args[1] = b'fn work() {\n    step();\n}\xc3\xa9\n'
        for owner in args[2]: owner['regions'][0][3] = 3
        with self.assertRaisesRegex(ValueError, 'boundary'):
            coverage.observe_llvm22_file(*args)

    def test_group_maxima_do_not_require_identical_geometry_or_equal_da_hit_totals(self):
        filename, _, _, record, _ = self.fixture()
        source = b'fn work() {\n    a();\n    b();\n}\n'
        owners = [dict(name='wide', count=1, filenames=[filename], branches=[], mcdc_records=[],
                       regions=[[1, 1, 4, 2, 1, 0, 0, 0], [2, 1, 4, 1, 0, 0, 0, 0]]),
                  dict(name='short', count=2, filenames=[filename], branches=[], mcdc_records=[],
                       regions=[[1, 1, 3, 9, 2, 0, 0, 0]])]
        record['segments'] = [[1, 1, 2, True, True, False], [2, 1, 0, True, True, False],
                              [3, 9, 0, True, False, False], [4, 1, 1, True, False, False],
                              [4, 2, 0, False, False, False]]
        record['summary'] = {'lines': {'count': 4, 'covered': 3},
                             'regions': {'count': 2, 'covered': 1},
                             'functions': {'count': 1, 'covered': 1},
                             'instantiations': {'count': 2, 'covered': 2}}
        observed = coverage.observe_llvm22_file(filename, source, owners, record,
                                                dict(LF=4, LH=3, counts={1: 2, 2: 2, 3: 0, 4: 0}))
        self.assertEqual(observed.summary, (4, 3))
        self.assertEqual(sum(count > 0 for _, count in observed.rows), 2)
        self.assertEqual([len(owner.rows) for owner in observed.owners], [4, 3])

    def test_owner_order_is_preserved_without_changing_reconstructed_observations(self):
        args = list(self.fixture())
        original = coverage.observe_llvm22_file(*args)
        args[2].reverse()
        reordered = coverage.observe_llvm22_file(*args)
        self.assertEqual([owner.name for owner in reordered.owners], ['cold', 'live'])
        self.assertEqual((original.summary, original.rows, original.segments),
                         (reordered.summary, reordered.rows, reordered.segments))
        self.assertNotEqual(original.inventory_sha256, reordered.inventory_sha256)

    def test_whole_group_projection_preserves_all_compiled_copies_and_both_metrics(self):
        args = list(self.fixture())
        observed = coverage.observe_llvm22_file(*args)
        kept = coverage.project_observer_groups(observed, ())
        self.assertEqual((kept.summary, kept.rows), (observed.summary, observed.rows))
        removed = coverage.project_observer_groups(observed, ((1, 1),))
        self.assertEqual(removed.removed_owners, ('live', 'cold'))
        self.assertEqual((removed.summary, removed.rows), ((0, 0), ()))
        with self.assertRaisesRegex(ValueError, 'whole observer group'):
            coverage.project_observer_groups(observed, ('cold',))

    def test_overlap_projection_does_not_sum_mapped_rows_or_use_summary_as_da(self):
        filename, source, _, record, _ = self.fixture()
        owners = [dict(name='parent', count=5, filenames=[filename], branches=[], mcdc_records=[],
                       regions=[[1, 1, 3, 2, 5, 0, 0, 0]]),
                  dict(name='cold-closure', count=0, filenames=[filename], branches=[], mcdc_records=[],
                       regions=[[2, 5, 2, 9, 0, 0, 0, 0]])]
        record['segments'] = [[1, 1, 5, True, True, False], [2, 5, 0, True, True, False],
                              [2, 9, 5, True, False, False], [3, 2, 0, False, False, False]]
        record['summary'] = {'lines': {'count': 4, 'covered': 3},
                             'regions': {'count': 2, 'covered': 1},
                             'functions': {'count': 2, 'covered': 1},
                             'instantiations': {'count': 2, 'covered': 1}}
        observed = coverage.observe_llvm22_file(filename, source, owners, record,
                                                dict(LF=4, LH=3, counts={1: 5, 2: 5, 3: 5}))
        projected = coverage.project_observer_groups(observed, ((2, 5),))
        self.assertEqual(projected.summary, (3, 3))
        self.assertEqual(projected.rows, observed.rows)
        self.assertEqual(projected.removed_owners, ('cold-closure',))

    def test_projection_work_budget_is_shared_and_fails_closed(self):
        observed = coverage.observe_llvm22_file(*self.fixture())
        work = coverage._ObserverWork()
        work.remaining = 0
        with self.assertRaisesRegex(ValueError, 'work bound exceeded'):
            coverage.project_observer_groups(observed, (), _work=work)
