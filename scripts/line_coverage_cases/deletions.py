"""Line coverage checks for deletions."""

import copy
import gzip
import json
import subprocess
import sys
import tempfile
from pathlib import Path

from .support import SCRIPT, SourceComparison, coverage, report


class SourceAwareCoverageTests(SourceComparison):
    def shared_brace_compare(self, mutate=None, after=None):
        old = b"fn unrelated() {\n  unavailable();\n}\nfn obsolete() {\n  exercise();\n}\nfn retained() {\n  keep();\n}\n"
        new = b"fn unrelated() {\n  unavailable();\n}\nfn retained() {\n  keep();\n}\n"
        before = [(2, 0), (4, 3), (5, 3), (6, 3), (8, 1), (9, 1)]
        after = [(2, 0), (5, 1), (6, 1)] if after is None else after
        def owners(br, hr):
            br["data"][0]["functions"] = [
                {"name": "obsolete", "filenames": ["/src/example.rs"],
                 "regions": [[line, 1, line, 2, 3, 0, 0, 0] for line in (4, 5, 6)]},
                {"name": "retained", "filenames": ["/src/example.rs"],
                 "regions": [[line, 1, line, 2, count, 0, 0, 0]
                             for line, count in before if line not in (4, 5, 6)]}]
            if mutate:
                mutate(br, hr)
        return self.compare(before=before, after=after, mutate=owners,
                            sources=({"example.rs": old}, {"example.rs": new}))

    def test_deleted_helper_brace_is_not_an_unrelated_retained_brace(self):
        self.assertEqual(self.shared_brace_compare(), {
            "deleted_summary_found": 3, "deleted_summary_hit": 3,
            "deleted_mapped": 3, "deleted_mapped_hit": 3})

    def test_shared_brace_without_deleted_owner_is_refused(self):
        with self.assertRaises(ValueError):
            self.shared_brace_compare(mutate=lambda b, h: b["data"][0]["functions"].pop(0))

    def test_shared_brace_with_retained_owner_is_refused(self):
        with self.assertRaises(ValueError):
            self.shared_brace_compare(mutate=lambda b, h: h["data"][0]["functions"].append(
                copy.deepcopy(b["data"][0]["functions"][0])))

    def test_shared_brace_with_duplicate_owner_is_refused(self):
        with self.assertRaises(ValueError):
            self.shared_brace_compare(mutate=lambda b, h: b["data"][0]["functions"].append(
                copy.deepcopy(b["data"][0]["functions"][0])))

    def test_shared_brace_with_non_deleted_owner_region_is_refused(self):
        with self.assertRaises(ValueError):
            self.shared_brace_compare(mutate=lambda b, h: b["data"][0]["functions"][0]["regions"].append(
                [8, 1, 8, 2, 1, 0, 0, 0]))

    def test_shared_brace_with_unmapped_owner_span_is_refused(self):
        with self.assertRaises(ValueError):
            self.shared_brace_compare(mutate=lambda b, h: b["data"][0]["functions"][0]["regions"][0].__setitem__(2, 7))

    def test_shared_brace_does_not_excuse_real_retained_loss(self):
        with self.assertRaises(ValueError):
            self.shared_brace_compare(after=[(2, 0), (5, 0), (6, 1)])

    def multiline_boundary_compare(self, mutate=None):
        old = b'fn unrelated() {\n  unavailable();\n}\nfn obsolete() {\n  exercise(\n    "x");\n}\nfn retained() {\n  keep();\n}\nfn obsolete_test() {\n  cases(\n    "x");\n}\n'
        new = b"fn unrelated() {\n  unavailable();\n}\nfn retained() {\n  keep();\n}\n"
        tail = b"fn tail() {\n" + b"".join(f"  tail{i}();\n".encode() for i in range(8)) + b"}\n"
        before = [(2, 0)] + [(line, 1) for line in (*range(4, 15), 16)]
        after = [(2, 0)] + [(line, 1) for line in (4, 5, 6, 8)]
        def function(name, regions):
            return {"name": name, "filenames": ["/src/example.rs"], "regions": regions}
        def line(number):
            return [number, 1, number, 2, 1, 0, 0, 0]
        br, hr = self.regions(before, False), self.regions(after, False)
        br["data"][0]["files"][0]["summary"]["lines"] = {"count": 14, "covered": 13}
        br["data"][0]["functions"] = [
            function("obsolete", [line(4), [5, 1, 6, 8, 1, 0, 0, 0], line(7)]),
            function("closure", [line(5)]),
            function("retained", [line(n) for n in (8, 9, 10)]),
            function("obsolete_test", [line(11), [12, 1, 13, 8, 1, 0, 0, 0], line(14)]),
            function("tail", [line(16)])]
        hr["data"][0]["functions"] = [
            function("retained", [line(n) for n in (4, 5, 6)]), function("tail", [line(8)])]
        if mutate:
            mutate(br, hr)
        def lcov(rows, found, hit):
            return "SF:/src/example.rs\n" + "".join(f"DA:{n},{c}\n" for n, c in rows) + f"LF:{found}\nLH:{hit}\nend_of_record\n"
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            bp, hp, bg, hg = (root / name for name in ("b", "h", "br.gz", "hr.gz"))
            bp.write_text(lcov(before, 14, 13)); hp.write_text(lcov(after, 5, 4))
            bg.write_bytes(gzip.compress(json.dumps(br).encode())); hg.write_bytes(gzip.compress(json.dumps(hr).encode()))
            return coverage.require_source_no_regression(
                coverage.read_coverage(bp), coverage.read_coverage(hp), bg, hg,
                {"example.rs": old + tail}, {"example.rs": new + tail})

    def test_multiline_deletion_restores_retained_boundary_and_counts_both_surfaces(self):
        self.assertEqual(self.multiline_boundary_compare(), {
            "deleted_summary_found": 9, "deleted_summary_hit": 9,
            "deleted_mapped": 8, "deleted_mapped_hit": 8})

    def test_multiline_expansion_region_is_refused(self):
        with self.assertRaises(ValueError):
            self.multiline_boundary_compare(mutate=lambda b, h: b["data"][0]["functions"][0]["regions"][1].__setitem__(6, 1))

    def test_multiline_end_column_one_is_not_inclusively_expanded(self):
        with self.assertRaises(ValueError):
            self.multiline_boundary_compare(mutate=lambda b, h: b["data"][0]["functions"][0]["regions"][1].__setitem__(3, 1))

    def test_retained_loss_is_fatal_despite_compensating_gain(self):
        with self.assertRaisesRegex(ValueError, "Retained covered line"):
            self.compare(after=[(1, 0), (2, 1), (3, 1), (4, 0)])

    def test_missing_retained_mapping_is_fatal(self):
        with self.assertRaisesRegex(ValueError, "Retained covered line"):
            self.compare(after=[(2, 1), (3, 0), (4, 0)])

    def test_new_uncovered_line_is_fatal(self):
        with self.assertRaisesRegex(ValueError, "New uncovered"):
            self.compare(after=[(1, 1), (2, 1), (3, 0), (4, 0), (5, 0)],
                         sources=({"example.rs": self.old_source}, {"example.rs": self.new_source + b"untested_new();\n"}))

    def new_uncovered_diagnostic(self, added_lines):
        source_name = "src/runtimes/common.rs"
        before = [(1, 1)]
        after = [(1, 1)] + [(line, 0) for line in range(2, added_lines + 2)]
        def lcov(rows):
            return "SF:/checkout/src/runtimes/common.rs\n" + "".join(
                f"DA:{line},{count}\n" for line, count in rows
            ) + f"LF:{len(rows)}\nLH:1\nend_of_record\n"
        def regions(rows):
            value = self.regions(rows, False)
            value["data"][0]["files"][0]["filename"] = "/checkout/src/runtimes/common.rs"
            value["data"][0]["functions"] = []
            return gzip.compress(json.dumps(value).encode("utf-8"))
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            bp, hp, bg, hg = (root / name for name in ("b.info", "h.info", "b.gz", "h.gz"))
            bp.write_text(lcov(before), encoding="utf-8")
            hp.write_text(lcov(after), encoding="utf-8")
            bg.write_bytes(regions(before))
            hg.write_bytes(regions(after))
            with self.assertRaises(ValueError) as caught:
                coverage.require_source_no_regression(
                    coverage.read_coverage(bp), coverage.read_coverage(hp), bg, hg,
                    {source_name: b"keep();\n"},
                    {source_name: b"keep();\n" + b"uncovered();\n" * added_lines})
            return str(caught.exception)

    def test_new_uncovered_diagnostic_identifies_actual_source_and_line(self):
        self.assertEqual(
            self.new_uncovered_diagnostic(1),
            "New uncovered instrumented line: src/runtimes/common.rs:2")

    def test_new_uncovered_diagnostic_reports_one_location_for_many_zeroes(self):
        self.assertEqual(
            self.new_uncovered_diagnostic(1000),
            "New uncovered instrumented line: src/runtimes/common.rs:2")

    def test_missing_region_owner_is_fatal(self):
        with self.assertRaisesRegex(ValueError, "lacks region"):
            self.compare(mutate=lambda b, h: b["data"][0]["functions"].pop())

    def test_retained_function_region_cannot_be_called_deletion(self):
        with self.assertRaisesRegex(ValueError, "retained or ambiguous"):
            self.compare(mutate=lambda b, h: h["data"][0]["functions"].append(copy.deepcopy(b["data"][0]["functions"][-1])))

    def test_duplicate_deleted_function_owner_is_fatal(self):
        with self.assertRaisesRegex(ValueError, "retained or ambiguous"):
            self.compare(mutate=lambda b, h: b["data"][0]["functions"].append(copy.deepcopy(b["data"][0]["functions"][-1])))

    def test_summary_substitution_is_fatal(self):
        with self.assertRaisesRegex(ValueError, "summary mismatch"):
            self.compare(mutate=lambda b, h: b["data"][0]["files"][0]["summary"]["lines"].update(covered=1))

    def test_unsupported_region_schema_is_fatal(self):
        with self.assertRaisesRegex(ValueError, "Unsupported region schema"):
            self.compare(mutate=lambda b, h: b.update(version="future"))

    def test_multi_line_deleted_region_cannot_include_retained_source(self):
        with self.assertRaisesRegex(ValueError, "Unsupported deleted region"):
            self.compare(mutate=lambda b, h: b["data"][0]["functions"][-1]["regions"][0].__setitem__(2, 3))

    def test_ambiguous_repository_source_is_fatal(self):
        with self.assertRaisesRegex(ValueError, "Ambiguous or missing"):
            self.compare(sources=({}, {"example.rs": self.new_source}))

    def test_exact_source_commit_is_required(self):
        with self.assertRaisesRegex(ValueError, "Exact source commit"):
            coverage.source_blobs(Path("."), "main")

    def test_deleted_gap_region_is_not_counted_as_covered_code(self):
        with self.assertRaisesRegex(ValueError, "Unsupported deleted region"):
            self.compare(mutate=lambda b, h: b["data"][0]["functions"][-1]["regions"][0].__setitem__(7, 3))

    def test_deleted_expansion_region_is_not_counted_as_a_simple_line(self):
        with self.assertRaisesRegex(ValueError, "Unsupported deleted region"):
            self.compare(mutate=lambda b, h: b["data"][0]["functions"][-1]["regions"][0].__setitem__(6, 1))

    def test_partial_cli_evidence_is_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); bp, hp = root / "b.info", root / "h.info"
            bp.write_text(report()); hp.write_text(report())
            result = subprocess.run([sys.executable, str(SCRIPT), "--base", str(bp), "--head", str(hp),
                                     "--base-sha", "a" * 40], capture_output=True, text=True, timeout=10)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("Complete exact source/region evidence required", result.stderr)

    def test_tested_replacement_is_not_normalized_as_deletion(self):
        old = b"fn original() {\n  exercise_old();\n}\n"
        new = b"fn replacement() {\n  exercise_new();\n}\n"
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); bp, hp = root / "b.info", root / "h.info"
            bp.write_text(report(2, 2, (1, 1))); hp.write_text(report(2, 2, (1, 1)))
            region = {"type": "llvm.coverage.json.export", "version": "3.1.0", "data": [{
                "files": [{"filename": "/src/a.rs", "summary": {"lines": {"count": 2, "covered": 2}}}],
                "functions": []}]}
            bg, hg = root / "b.gz", root / "h.gz"
            bg.write_bytes(gzip.compress(json.dumps(region).encode())); hg.write_bytes(bg.read_bytes())
            result = coverage.require_source_no_regression(coverage.read_coverage(bp), coverage.read_coverage(hp),
                bg, hg, {"a.rs": old}, {"a.rs": new})
            self.assertEqual(result, {"deleted_summary_found": 0, "deleted_summary_hit": 0,
                                      "deleted_mapped": 0, "deleted_mapped_hit": 0})

    def phantom_owner_compare(self, extra, base_hit=6, head_hit=4):
        before, after = self.fixture()
        def lcov(rows, hit):
            return "SF:/src/example.rs\n" + "".join(f"DA:{line},{count}\n" for line, count in rows) + f"LF:8\nLH:{hit}\nend_of_record\n"
        def regions(hit):
            return {"type": "llvm.coverage.json.export", "version": "3.1.0", "data": [{
                "files": [{"filename": "/src/example.rs", "summary": {"lines": {"count": 8, "covered": hit}}}],
                "functions": []}]}
        br, hr = regions(base_hit), regions(head_hit)
        br["data"][0]["functions"] = [{"name": "obsolete", "filenames": ["/src/example.rs"],
            "regions": [[1, 1, 1, 2, 3, 0, 0, 0], [2, 1, 2, 2, 3, 0, 0, 0]]}]
        for index in range(extra):
            owner = copy.deepcopy(br["data"][0]["functions"][0])
            owner["name"] = f"extra_owner_{index}"
            br["data"][0]["functions"].append(owner)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); bp, hp, bg, hg = (root / name for name in ("b", "h", "br", "hr"))
            bp.write_text(lcov(before, base_hit)); hp.write_text(lcov(after, head_hit))
            bg.write_bytes(gzip.compress(json.dumps(br).encode())); hg.write_bytes(gzip.compress(json.dumps(hr).encode()))
            return coverage.require_source_no_regression(coverage.read_coverage(bp), coverage.read_coverage(hp),
                bg, hg, {"example.rs": self.old_source}, {"example.rs": self.new_source})

    def test_distinct_name_duplicate_deleted_owner_cannot_mask_regression(self):
        with self.assertRaises(ValueError):
            self.phantom_owner_compare(1)

    def test_phantom_owners_cannot_create_negative_normalized_coverage(self):
        with self.assertRaises(ValueError):
            self.phantom_owner_compare(2, 4, 2)

    def test_same_file_unexplained_instantiation_movement_refuses_deletion(self):
        with self.assertRaises(ValueError):
            self.phantom_owner_compare(0)

    def test_negative_or_excess_normalized_counts_are_fatal(self):
        valid = coverage.Coverage(1, 2, 1, 2, 1, "fixture")
        for invalid in (coverage.Coverage(1, 2, -1, 2, 1, "fixture"),
                        coverage.Coverage(1, 2, 3, 2, 1, "fixture"),
                        coverage.Coverage(1, 2, 1, 2, -1, "fixture"),
                        coverage.Coverage(1, 2, 1, 2, 3, "fixture")):
            with self.subTest(invalid=invalid), self.assertRaisesRegex(ValueError, "Invalid normalized"):
                coverage.require_no_regression(invalid, valid)

    def test_real_git_unicode_rust_path_is_not_silently_omitted(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); subprocess.run(["git", "-C", str(root), "init"], check=True, capture_output=True)
            (root / "src").mkdir(); (root / "src" / "café.rs").write_text("fn main() {}\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(root), "add", "."], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(root), "-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "-m", "fixture"], check=True, capture_output=True)
            commit = subprocess.check_output(["git", "-C", str(root), "rev-parse", "HEAD"]).decode().strip()
            self.assertEqual(coverage.source_blobs(root, commit), {"src/café.rs": b"fn main() {}\n"})

    def test_uninstrumented_repeated_braces_do_not_invalidate_unique_covered_join(self):
        old = b"fn a() {\n olda();\n}\nfn b() {\n oldb();\n}\nfn kept() {\n keep();\n}\n"
        new = b"fn changed_a() {\n newa();\n}\nfn changed_b() {\n newb();\n}\nfn kept() {\n keep();\n}\n"
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); info, region_path = root / "lcov", root / "regions.gz"
            info.write_text("SF:/src/example.rs\nDA:8,1\nLF:1\nLH:1\nend_of_record\n")
            region = {"type": "llvm.coverage.json.export", "version": "3.1.0", "data": [{
                "files": [{"filename": "/src/example.rs", "summary": {"lines": {"count": 1, "covered": 1}}}], "functions": []}]}
            region_path.write_bytes(gzip.compress(json.dumps(region).encode()))
            value = coverage.read_coverage(info)
            try:
                actual = coverage.require_source_no_regression(value, value, region_path, region_path,
                    {"example.rs": old}, {"example.rs": new})
            except ValueError as error:
                actual = str(error)
            self.assertEqual(actual, {"deleted_summary_found": 0, "deleted_summary_hit": 0,
                                      "deleted_mapped": 0, "deleted_mapped_hit": 0})

    def test_ambiguous_covered_brace_remains_refused(self):
        old = b"fn a() {\n olda();\n}\nfn b() {\n oldb();\n}\nfn kept() {\n keep();\n}\n"
        new = b"fn changed_a() {\n newa();\n}\nfn changed_b() {\n newb();\n}\nfn kept() {\n keep();\n}\n"
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); info, region_path = root / "lcov", root / "regions.gz"
            info.write_text("SF:/src/example.rs\nDA:3,1\nLF:1\nLH:1\nend_of_record\n")
            region = {"type": "llvm.coverage.json.export", "version": "3.1.0", "data": [{
                "files": [{"filename": "/src/example.rs", "summary": {"lines": {"count": 1, "covered": 1}}}], "functions": []}]}
            region_path.write_bytes(gzip.compress(json.dumps(region).encode()))
            value = coverage.read_coverage(info)
            with self.assertRaisesRegex(ValueError, "Ambiguous unchanged source"):
                coverage.require_source_no_regression(value, value, region_path, region_path,
                    {"example.rs": old}, {"example.rs": new})

    def repeated_owned_brace_compare(self, missing=None, lost=False, mutate=None):
        old = b"fn first(old: bool) {\n  consume(old);\n}\nfn second(old: bool) {\n  consume_again(old);\n}\nfn kept() {\n  keep();\n}\n"
        new = old.replace(b"old", b"new")
        before = [(line, 1) for line in range(1, 10)]
        after = [(line, int(not lost or line != 3)) for line in range(1, 10)]

        def owners(base, head):
            for value, rows in [(base, before), (head, after)]:
                counts = dict(rows)
                value["data"][0]["functions"] = [
                    {"name": name, "filenames": ["/src/example.rs"],
                     "regions": [[line, 1, line, 2, counts[line], 0, 0, 0]
                                 for line in range(start, start + 3)]}
                    for name, start in [("first", 1), ("second", 4), ("kept", 7)]]
            if missing == "missing":
                head["data"][0]["functions"].pop(0)
            elif missing == "duplicate":
                head["data"][0]["functions"].append(
                    copy.deepcopy(head["data"][0]["functions"][0]))
            elif missing == "multifile":
                head["data"][0]["functions"][0]["filenames"].append("/src/other.rs")
            if mutate:
                mutate(base, head)

        return self.compare(before=before, after=after, mutate=owners,
                            sources=({"example.rs": old}, {"example.rs": new}))

    def test_unique_function_owners_resolve_repeated_covered_braces(self):
        self.assertEqual(self.repeated_owned_brace_compare(), {
            "deleted_summary_found": 0, "deleted_summary_hit": 0,
            "deleted_mapped": 0, "deleted_mapped_hit": 0})

    def test_owned_repeated_brace_still_rejects_coverage_loss(self):
        with self.assertRaisesRegex(ValueError, "Retained covered line"):
            self.repeated_owned_brace_compare(lost=True)

    def test_repeated_brace_without_unique_same_file_owner_is_refused(self):
        for missing in ["missing", "duplicate", "multifile"]:
            with self.subTest(missing=missing), self.assertRaisesRegex(
                    ValueError, "Ambiguous unchanged source"):
                self.repeated_owned_brace_compare(missing=missing)

    def test_malformed_function_region_cannot_resolve_repeated_text(self):
        invalid = [
            [1, 1, 1, 2, -1, 0, 0, 0],
            [2, 1, 1, 2, 1, 0, 0, 0],
            [1, 1, 1, 0, 1, 0, 0, 0],
            [1, 1, 1, 2, True, 0, 0, 0],
            [1, 999, 1, 1000, 1, 0, 0, 0],
            [1, 1, 99, 2, 1, 0, 0, 0],
        ]
        for side in [0, 1]:
            for region in invalid:
                def corrupt(base, head):
                    [base, head][side]["data"][0]["functions"][0]["regions"][0] = region
                with self.subTest(side=side, region=region), self.assertRaisesRegex(
                        ValueError, "Ambiguous unchanged source"):
                    self.repeated_owned_brace_compare(mutate=corrupt)

    def test_exclusive_endpoint_cannot_prove_repeated_brace_ownership(self):
        def exclusive(base, head):
            for value in [base, head]:
                value["data"][0]["functions"][0]["regions"] = [[1, 1, 3, 1, 1, 0, 0, 0]]
        with self.assertRaises(ValueError):
            self.repeated_owned_brace_compare(mutate=exclusive)

    def duplicated_owned_calls_compare(self, before=None, after=None, head_source=None, mutate=None):
        old = b"fn retained(old: bool) {\n  first_input(old);\n  collect();\n  finish();\n  first_expected(old);\n  second_input(old);\n  collect();\n  finish();\n  second_expected(old);\n}\nfn tail() {\n  keep();\n}\n"
        new = head_source or old.replace(b"old", b"new")
        before = before if before is not None else [(line, 1) for line in range(1, 14)]
        after = after if after is not None else [(line, 1) for line in range(1, 14)]

        def owners(base, head):
            for value, rows in [(base, before), (head, after)]:
                counts = dict(rows)
                value["data"][0]["functions"] = [
                    {"name": name, "filenames": ["/src/example.rs"],
                     "regions": [[line, 1, line, 2, counts.get(line, 0), 0, 0, 0]
                                 for line in range(start, end + 1)]}
                    for name, start, end in [("retained", 1, 10), ("tail", 11, 13)]]
            if mutate:
                mutate(base, head)

        return self.compare(before=before, after=after, mutate=owners,
                            sources=({"example.rs": old}, {"example.rs": new}))

    def test_covered_duplicates_within_the_same_function_preserve_coverage(self):
        self.assertEqual(self.duplicated_owned_calls_compare(), {
            "deleted_summary_found": 0, "deleted_summary_hit": 0,
            "deleted_mapped": 0, "deleted_mapped_hit": 0})

    def test_every_in_owner_duplicate_requires_a_positive_head_counter(self):
        for line in [3, 4, 7, 8]:
            for missing in [False, True]:
                rows = [(at, int(at != line)) for at in range(1, 14)
                        if not missing or at != line]
                with self.subTest(line=line, missing=missing), self.assertRaises(ValueError):
                    self.duplicated_owned_calls_compare(after=rows)

    def test_covered_duplicates_cannot_exempt_an_unanchored_zero_head(self):
        with self.assertRaises(ValueError):
            self.duplicated_owned_calls_compare(
                before=[(line, int(line not in (4, 8))) for line in range(1, 14)],
                after=[(line, int(line not in (4, 8))) for line in range(1, 14)])

    def test_duplicate_candidate_outside_its_profile_regions_is_refused(self):
        def missing_region(base, head):
            owner = head["data"][0]["functions"][0]
            owner["regions"] = [region for region in owner["regions"] if region[0] != 7]
        with self.assertRaises(ValueError):
            self.duplicated_owned_calls_compare(mutate=missing_region)

    def test_owned_duplicate_can_improve_from_uncovered_to_covered(self):
        self.assertEqual(self.duplicated_owned_calls_compare(
            before=[(line, int(line != 4)) for line in range(1, 14)]), {
                "deleted_summary_found": 0, "deleted_summary_hit": 0,
                "deleted_mapped": 0, "deleted_mapped_hit": 0})

    def test_duplicate_text_from_another_function_does_not_prove_retention(self):
        new = b"fn retained(new: bool) {\n  only_new(new);\n}\nfn foreign() {\n  collect();\n  finish();\n  gap();\n  collect();\n  finish();\n}\nfn tail() {\n  keep();\n}\n"
        def foreign_owner(base, head):
            first = head["data"][0]["functions"][0]
            first["regions"] = first["regions"][:3]
            head["data"][0]["functions"].append({
                "name": "foreign", "filenames": ["/src/example.rs"],
                "regions": [[line, 1, line, 2, 1, 0, 0, 0] for line in range(4, 11)]})
        with self.assertRaises(ValueError):
            self.duplicated_owned_calls_compare(head_source=new, mutate=foreign_owner)

    def test_covered_duplicates_do_not_excuse_unrelated_new_zero_lines(self):
        base = b"fn retained(old: bool) {\n  first_input(old);\n  collect();\n  finish();\n  first_expected(old);\n  second_input(old);\n  collect();\n  finish();\n  second_expected(old);\n}\nfn tail() {\n  keep();\n}\n"
        new = base.replace(b"old", b"new") + b"fn untested() {\n  missed();\n}\n"
        rows = [(line, int(line < 14)) for line in range(1, 17)]
        with self.assertRaisesRegex(ValueError, "New uncovered"):
            self.duplicated_owned_calls_compare(after=rows, head_source=new)
