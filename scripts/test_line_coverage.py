"""Exercise exact coverage comparison, diff coverage, and refusal of incomplete evidence."""
import importlib.util
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

SCRIPT = Path(__file__).with_name("check-line-coverage.py")
SPEC = importlib.util.spec_from_file_location("line_coverage", SCRIPT)
coverage = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = coverage
SPEC.loader.exec_module(coverage)


def report(hit=1, found=2, counts=(1, 0)):
    return "SF:/src/a.rs\n" + "".join(
        f"DA:{i},{count}\n" for i, count in enumerate(counts, 1)
    ) + f"LF:{found}\nLH:{hit}\nend_of_record\n"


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


class DiffCoverageUnitTests(unittest.TestCase):
    def _init_repo(self, directory, base_files, head_files):
        repo = Path(directory) / "repo"
        repo.mkdir()

        def git(*args):
            return subprocess.check_output(
                ["git", "-c", "maintenance.auto=false", "-c", "gc.auto=0", "-C", str(repo), *args],
                stderr=subprocess.DEVNULL,
            ).decode().strip()

        git("init")
        for rel, content in base_files.items():
            path = repo / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8")
        git("add", ".")
        git("-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "-m", "base")
        base_sha = git("rev-parse", "HEAD")

        for rel in set(base_files) - set(head_files):
            (repo / rel).unlink()
        for rel, content in head_files.items():
            path = repo / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8")
        git("add", "-A")
        git("-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "-m", "head")
        head_sha = git("rev-parse", "HEAD")
        return repo, base_sha, head_sha

    def _read_lcov(self, directory, name, text):
        path = Path(directory) / name
        path.write_text(text, encoding="utf-8")
        return coverage.read_coverage(path)

    def test_diff_changed_lines_tracks_added_and_modified_rust_lines_only(self):
        with tempfile.TemporaryDirectory() as directory:
            repo, base_sha, head_sha = self._init_repo(
                directory,
                {
                    "src/lib.rs": "fn a() {}\nfn b() {}\nfn c() {}\nfn d() {}\n",
                    "src/removed.rs": "fn gone() {}\n",
                    "README.md": "hello\n",
                },
                {
                    "src/lib.rs": "fn a() {}\nfn b_mod() {}\nfn d() {}\nfn e() {}\nfn f() {}\n",
                    "src/new.rs": "fn fresh() {}\n",
                    "README.md": "hello world\n",
                },
            )
            changed = coverage._diff_changed_lines(repo, base_sha, head_sha)
            self.assertEqual(changed, {
                "src/lib.rs": {2, 4, 5},
                "src/new.rs": {1},
            })

    def test_diff_changed_lines_ignores_pure_deletions(self):
        with tempfile.TemporaryDirectory() as directory:
            repo, base_sha, head_sha = self._init_repo(
                directory,
                {"src/lib.rs": "fn a() {}\nfn b() {}\nfn c() {}\n"},
                {"src/lib.rs": "fn a() {}\nfn c() {}\n"},
            )
            self.assertEqual(coverage._diff_changed_lines(repo, base_sha, head_sha), {})

    def test_diff_changed_lines_rejects_invalid_or_zero_commit(self):
        with tempfile.TemporaryDirectory() as directory:
            for bad in ("", "main", "0" * 40, "a" * 39):
                with self.subTest(bad=bad), self.assertRaisesRegex(ValueError, "Exact source commit required"):
                    coverage._diff_changed_lines(directory, bad, "a" * 40)

    def test_require_diff_coverage_clean_pass(self):
        with tempfile.TemporaryDirectory() as directory:
            repo, base_sha, head_sha = self._init_repo(
                directory,
                {"src/lib.rs": "pub fn a() {}\npub fn b() {}\n"},
                {"src/lib.rs": "pub fn a() {}\npub fn b() {}\npub fn c() {}\n"},
            )
            base = self._read_lcov(
                directory, "base.info",
                "SF:/repo/src/lib.rs\nDA:1,1\nDA:2,0\nLF:2\nLH:1\nend_of_record\n",
            )
            head = self._read_lcov(
                directory, "head.info",
                "SF:/repo/src/lib.rs\nDA:1,1\nDA:2,0\nDA:3,2\nLF:3\nLH:2\nend_of_record\n",
            )
            receipt = coverage.require_diff_coverage(base, head, repo, base_sha, head_sha)
            self.assertEqual(receipt, {
                "mode": "diff-coverage",
                "checked_files": 1,
                "checked_changed_instrumented_lines": 1,
                "uninstrumented_changed_files": [],
            })

    def test_require_diff_coverage_detects_uncovered_changed_lines(self):
        with tempfile.TemporaryDirectory() as directory:
            repo, base_sha, head_sha = self._init_repo(
                directory,
                {"src/lib.rs": "pub fn a() {}\npub fn b() {}\npub fn c() {}\n"},
                {"src/lib.rs": "pub fn a() {}\npub fn b() {}\npub fn c() {}\npub fn d() {}\npub fn e() {}\n"},
            )
            base = self._read_lcov(
                directory, "base.info",
                "SF:/repo/src/lib.rs\nDA:1,1\nDA:2,0\nDA:3,0\nLF:3\nLH:1\nend_of_record\n",
            )
            head = self._read_lcov(
                directory, "head.info",
                "SF:/repo/src/lib.rs\nDA:1,1\nDA:2,1\nDA:3,1\nDA:4,0\nDA:5,0\nLF:5\nLH:3\nend_of_record\n",
            )
            with self.assertRaisesRegex(
                ValueError, r"New uncovered instrumented lines \(2\): src/lib\.rs:4, src/lib\.rs:5"
            ):
                coverage.require_diff_coverage(base, head, repo, base_sha, head_sha)

    def test_require_diff_coverage_records_uninstrumented_changed_files(self):
        with tempfile.TemporaryDirectory() as directory:
            repo, base_sha, head_sha = self._init_repo(
                directory,
                {"src/covered.rs": "pub fn keep() {}\n", "src/extra.rs": "pub fn x() {}\n"},
                {"src/covered.rs": "pub fn keep() {}\n", "src/extra.rs": "pub fn x() {}\npub fn y() {}\n"},
            )
            lcov = "SF:/repo/src/covered.rs\nDA:1,1\nLF:1\nLH:1\nend_of_record\n"
            base = self._read_lcov(directory, "base.info", lcov)
            head = self._read_lcov(directory, "head.info", lcov)
            receipt = coverage.require_diff_coverage(base, head, repo, base_sha, head_sha)
            self.assertEqual(receipt, {
                "mode": "diff-coverage",
                "checked_files": 0,
                "checked_changed_instrumented_lines": 0,
                "uninstrumented_changed_files": ["src/extra.rs"],
            })


if __name__ == "__main__":
    unittest.main()
