"""Line coverage checks for reports."""

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from .support import SCRIPT, coverage, report


class LineCoverageTests(unittest.TestCase):
    def test_region_archive_read_is_bounded_before_decompression(self):
        limit = 32 * 1024 * 1024
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "oversized.json.gz"
            with path.open("wb") as archive:
                archive.truncate(limit + 1)
            with patch.object(Path, "read_bytes", side_effect=AssertionError("unbounded archive read")):
                with self.assertRaisesRegex(ValueError, "Region archive exceeds bound"):
                    coverage._read_region_document(path)

    def test_identical_repeated_sources_keep_all_retained_lines_without_alignment(self):
        source = ['fn retained() {', *['    same();'] * 64, '}']
        mapped = dict.fromkeys(range(1, len(source) + 1), 1)
        with patch.object(coverage.difflib, 'SequenceMatcher', side_effect=AssertionError('redundant diff')):
            rows = list(coverage.source_opcodes(source, source.copy(), [], mapped))
            empty = list(coverage.source_opcodes([], [], [], {}))
        self.assertEqual([row[:5] for row in rows], [('equal', 0, len(source), 0, len(source))])
        self.assertEqual(empty, [])

    def test_single_validated_owner_reuses_its_raw_span_without_sorting_one_shape(self):
        name = 'src/example.rs'
        filename = '/artifact/src/example.rs'
        source = ['fn retained() {', '    sample();', '}']
        fields = [filename]
        regions = [[1, 1, 1, 14, 1, 0, 0, 0],
                   *([[2, 5, 2, 11, 1, 0, 0, 0]] * 80),
                   [3, 1, 3, 2, 1, 0, 0, 0]]
        owner = dict(name='compiled', filenames=fields, regions=regions)
        files = {filename: name}
        spans = {id(owner): coverage.source_owner_span(owner, name, files, source)}
        structure = coverage._source_structural_map(source)
        prefixes = coverage.source_function_prefixes(source, [(1, 3)], structure=structure)
        _, groups, _ = coverage._compiled_function_groups(name, [owner], files, source, [12],
            source_structure=structure, validated_spans=spans, shared_prefixes=prefixes)
        self.assertEqual(list(groups.values()), [(1, 3, [owner])])

        owner['regions'] = [regions[-1], *regions[:-1]]
        self.assertEqual(coverage.source_owner_span(owner, name, files, source), spans[id(owner)])
        _, reversed_groups, _ = coverage._compiled_function_groups(
            name, [owner], files, source, [200], source_structure=structure,
            validated_spans=spans, shared_prefixes=prefixes)
        self.assertEqual(reversed_groups, groups)

    def test_invalid_validated_span_stops_before_charging_for_source_parsing(self):
        name = 'src/example.rs'
        path = '/artifact/src/example.rs'
        source = ['fn retained() {', '    example("' + 'a' * 10000 + '");', '}']
        owner = dict(name='compiled', filenames=[path], regions=[])
        with patch.object(coverage, '_source_structural_map', side_effect=AssertionError('invalid span parsed')):
            result = coverage._compiled_function_groups(name, [owner], {path: name}, source,
                                                        [16], validated_spans={})
        self.assertIsNone(result)

    def test_valid_span_cannot_parse_before_source_size_admission(self):
        name = 'src/example.rs'
        path = '/artifact/src/example.rs'
        source = ['fn retained() {', '    example("' + 'a' * 10000 + '");', '}']
        owner = dict(name='compiled', filenames=[path], regions=[[1, 1, 3, 2, 1, 0, 0, 0]])
        with patch.object(coverage, '_source_structural_map', side_effect=AssertionError('source parsed before admission')):
            with self.assertRaisesRegex(ValueError, 'work bound exceeded'):
                coverage._compiled_function_groups(name, [owner], {path: name}, source, [16])

    def test_replacement_and_retained_rows_share_the_same_full_source_diff(self):
        old = ['fn retained() {', '    before();', '    keep();', '}']
        new = ['fn retained() {', '    after();', '    keep();', '}']
        with patch.object(coverage.difflib, 'SequenceMatcher', wraps=coverage.difflib.SequenceMatcher) as match:
            rows = list(coverage.source_opcodes(old, new, [], {1: 1, 3: 1, 4: 1}))
        self.assertEqual([row[:5] for row in rows], [
            ('equal', 0, 1, 0, 1),
            ('replace', 1, 2, 1, 2),
            ('equal', 2, 4, 2, 4),
        ])
        full_diffs = [call for call in match.call_args_list if call.args[1] is old and call.args[2] is new]
        self.assertEqual(len(full_diffs), 1)

    def test_module_tokens_keep_the_same_bounded_lexical_scope(self):
        code = coverage._boolean_source([
            'mod outer {',
            '    fn example() {',
            '        /* mod ignored */ log("mod ignored");',
            '        mod local {} r#mod();',
            '    }',
            '}',
        ])
        self.assertEqual(len(code.module_tokens), 3)
        work = [100_000]
        for start in range(len(code.words) + 1):
            for end in range(start, len(code.words) + 1):
                self.assertEqual(code.has_module_token(start, end, work),
                                 'mod' in code.words[start:end], (start, end))

    def test_foreign_compiled_regions_respect_half_open_utf8_line_boundaries(self):
        source = ['abc', '', 'é', '𐀀', 'xy']
        positions = [(line, column) for line, row in enumerate(source, 1)
                     for column in range(1, len(row.encode('utf-8')) + 2)]
        for selected in ([], [2], [3], [1, 3, 4], [2, 3, 4, 5]):
            ends = [(line, len(source[line - 1].encode('utf-8')) + 1) for line in selected]
            for index, start in enumerate(positions):
                for end in positions[index + 1:]:
                    expected = any(start < (line, width) and end > (line, 1)
                                   for line, width in ends)
                    self.assertEqual(coverage.region_overlaps_observed_lines((*start, *end), ends),
                                     expected, (selected, start, end))

    def read(self, text):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "lcov.info"
            path.write_text(text, encoding="utf-8")
            return coverage.read_coverage(path)

    def test_equal_and_improved_coverage(self):
        base = self.read(report())
        coverage.require_no_regression(base, base)
        coverage.require_no_regression(base, self.read(report(2, 2, (1, 1))))

    def test_llvm_instantiation_summary_and_mapping_are_both_preserved(self):
        value = self.read(report(2, 3, (1, 0)))
        self.assertEqual((value.hit, value.found), (2, 3))
        self.assertEqual((value.mapped_hit, value.mapped), (1, 2))

    def test_summary_drop_is_fatal_even_when_mapping_improves(self):
        with self.assertRaisesRegex(ValueError, "Line coverage decreased"):
            coverage.require_no_regression(
                self.read(report(2, 3)), self.read(report(1, 3, (1, 1))))

    def test_mapping_drop_is_fatal_even_when_summary_improves(self):
        with self.assertRaisesRegex(ValueError, "Mapped line coverage decreased"):
            coverage.require_no_regression(
                self.read(report(1, 2, (1, 1))), self.read(report(2, 2)))

    def test_integer_comparison_rejects_drop_hidden_by_float_rounding(self):
        n = 10**20
        base = coverage.Coverage(1, n, n - 1, 2, 1, "base")
        head = coverage.Coverage(1, n, n - 2, 2, 1, "head")
        self.assertEqual(float(base.hit / n), float(head.hit / n))
        with self.assertRaisesRegex(ValueError, "Line coverage decreased"):
            coverage.require_no_regression(base, head)

    def test_all_file_sections_count(self):
        value = self.read(report() + report(0, 2, (0, 0)).replace("a.rs", "b.rs"))
        self.assertEqual((value.files, value.found, value.hit), (2, 4, 1))
        self.assertEqual((value.mapped, value.mapped_hit), (4, 1))

    def test_wrapped_or_saturated_lcov_counter_is_invalid_evidence(self):
        maximum = 2**63 - 1
        self.assertEqual(self.read(report(counts=(maximum - 1, 0))).mapped_hit, 1)
        for count in (maximum, 18446744073709551614, 2**64):
            with self.subTest(count=count), self.assertRaisesRegex(
                    ValueError, r"Invalid LCOV coverage counter.*?/src/a\.rs:1"):
                self.read(report(counts=(count, 0)))

    def test_cli_identifies_the_side_with_invalid_counter_without_comparing_it(self):
        with tempfile.TemporaryDirectory() as directory:
            base, head = Path(directory) / 'base.info', Path(directory) / 'head.info'
            for side in ('base', 'head'):
                base.write_text(report(), encoding='utf-8')
                head.write_text(report(), encoding='utf-8')
                (base if side == 'base' else head).write_text(
                    report(counts=(18446744073709551614, 0)), encoding='utf-8')
                result = subprocess.run([sys.executable, str(SCRIPT), '--base', str(base), '--head', str(head)],
                    capture_output=True, text=True, timeout=10)
                with self.subTest(side=side):
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn(f'Invalid LCOV coverage counter ({side}) at /src/a.rs:1', result.stderr)
                    self.assertNotIn('Retained covered line lost', result.stderr)
                    self.assertNotIn('PASS:', result.stdout)

    def test_corrupt_or_missing_records_are_fatal(self):
        valid = report()
        bad = ["", valid.replace("end_of_record\n", ""), valid + valid,
               valid.replace("SF:/src/a.rs", "SF:"),
               valid.replace("LF:2\n", ""), valid.replace("LH:1\n", ""),
               valid.replace("LF:2", "LF:-2"), valid.replace("LH:1", "LH:3"),
               valid.replace("LF:2", "LF:2\nLF:2"),
               valid.replace("DA:1,1", "DA:0,1"),
               valid.replace("DA:2,0", "DA:1,0"),
               valid.replace("DA:1,1\nDA:2,0\n", ""),
               "DA:1,1\n" + valid, valid.replace("DA:1,1", "DA:1,-1"),
               valid.replace("DA:1,1", "DA:1,1,checksum,extra"),
               valid.replace("SF:/src/a.rs", "SF:/src/a.rs\nTN:late"),
               valid + "FNF:1\n", valid + "unknown:1\n"]
        for text in bad:
            with self.subTest(text=text), self.assertRaises(ValueError):
                self.read(text)

    def test_cli_regression_exits_nonzero(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory) / "base.info"
            head = Path(directory) / "head.info"
            base.write_text(report(), encoding="utf-8")
            head.write_text(report(0, 2, (0, 0)), encoding="utf-8")
            result = subprocess.run(
                [sys.executable, str(SCRIPT), "--base", str(base), "--head", str(head)],
                capture_output=True, text=True, timeout=10)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("Line coverage decreased", result.stderr)


class CompiledMethodParentFilesTests(unittest.TestCase):
    symbol = ('_RNvXNtNtNtNtNtCs40j12eeWnis_7omg_lib3cli8packages7install4arch5tests'
              'NtB2_13FixtureSourceNtNtNtNtBc_4core8security13vulnerability'
              '19VulnerabilitySource12scan_package')

    def test_complete_index_keeps_cross_file_copies_callbacks_and_impl_identity(self):
        child = '_RNC' + self.symbol[2:].replace('B2_', 'B4_').replace('Bc_', 'Be_') + '0Be_'
        foreign = self.symbol.replace('13FixtureSource', '13AnotherSource')
        owners = [dict(name=name, filenames=paths) for name, paths in (
            (self.symbol, ['/src/first.rs']),
            (self.symbol.replace('s40j12eeWnis_', 's99_'), ['/src/second.rs']),
            (child, ['/src/callback.rs']),
            (self.symbol, ['/unattributed.rs']),
            (foreign, ['/src/foreign.rs']),
            (self.symbol + '.llvm.1', ['/src/suffixed.rs']),
            ('_Rinvalid', ['/src/malformed.rs']),
            ('_ZNlegacy', ['/src/legacy.rs']))]
        files = {path: path[5:] for owner in owners for path in owner['filenames']
                 if path.startswith('/src/')}
        index, unknown = coverage.compiled_method_parent_files(owners, files, [64_000_000])
        key = coverage.nominal_method_parent(self.symbol, inventory=True)[1]
        other = coverage.nominal_method_parent(foreign, inventory=True)[1]
        self.assertEqual(index[key], {'first.rs', 'second.rs', 'callback.rs', 'suffixed.rs', '<unattributed source>'})
        self.assertEqual(index[other], {'foreign.rs'})
        self.assertEqual(set(index), {key, other})
        self.assertEqual(unknown, set())

    def test_unrecognized_owner_locations_remain_conservative_for_every_scope(self):
        owners = [dict(name='unknown', filenames=['/src/opaque.rs', '/unattributed.rs'])]
        index, unknown = coverage.compiled_method_parent_files(
            owners, {'/src/opaque.rs': 'opaque.rs'}, [64_000_000])
        self.assertEqual(index, {})
        self.assertEqual(unknown, {'opaque.rs', '<unattributed source>'})

    def test_bounded_prefix_scan_still_accounts_for_long_opaque_owners(self):
        owners = [
            dict(name='_RNvNtC' + 'x' * 512, filenames=['/src/free.rs']),
            dict(name='opaque-' + 'x' * 512, filenames=['/unknown.rs']),
            dict(name=self.symbol, filenames=['/src/method.rs']),
        ]
        files = {'/src/free.rs': 'free.rs', '/src/method.rs': 'method.rs'}
        index, unknown = coverage.compiled_method_parent_files(owners, files, [len(self.symbol) + 96])
        key = coverage.nominal_method_parent(self.symbol, inventory=True)[1]
        self.assertEqual(index, {key: {'method.rs'}})
        self.assertEqual(unknown, {'<unattributed source>'})

    def test_index_refuses_exhaustion_before_symbol_decoding(self):
        owners = [dict(name=self.symbol, filenames=['/src/example.rs'])]
        with patch.object(coverage, 'nominal_method_parent',
                          side_effect=AssertionError('decode before admission')):
            for budget in (len(owners), len(owners) + coverage._NOMINAL_METHOD_PREFIX_WORK):
                with self.subTest(budget=budget), self.assertRaisesRegex(ValueError, 'work bound exceeded'):
                    coverage.compiled_method_parent_files(owners, {}, [budget])


class ConstructTokenDigestTests(unittest.TestCase):
    def test_compact_ranges_preserve_the_original_tuple_fingerprints(self):
        import hashlib

        words = ['fn', 'name', '(', ')', '{', '"a\\nb"', "'", 'λ', ';', '}'] * 30
        work = [10_000]
        digest = coverage.construct_token_digests(words, work)
        for start in (0, 4, 7, 274, 299):
            for end in (start, min(start + 10, len(words) - 1), len(words) - 1):
                with self.subTest(start=start, end=end):
                    original = repr(tuple(words[start:end + 1])).encode()
                    self.assertEqual(digest(start, end), hashlib.sha256(original).hexdigest())

    def test_charges_before_serializing_input_and_before_hashing_a_range(self):
        with self.assertRaisesRegex(ValueError, 'work bound exceeded'):
            coverage.construct_token_digests(['private'] * 256, [0])
        work = [10_000]
        digest = coverage.construct_token_digests(['fn', 'name', '(', ')'] * 64, work)
        work[0] = 0
        with self.assertRaisesRegex(ValueError, 'work bound exceeded'):
            digest(0, 3)
