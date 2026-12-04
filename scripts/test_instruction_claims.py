import hashlib
import importlib.util
import io
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
import zipfile


SCRIPT = Path(__file__).resolve().parents[1] / "docs/benchmarks/verify-instruction-claims.py"
SPEC = importlib.util.spec_from_file_location("instruction_claims", SCRIPT)
CLAIMS = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CLAIMS)


class ClaimEvidenceTests(unittest.TestCase):
    def test_partial_ledger_cannot_silently_become_inventory_only(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "evidence.zip"
            with zipfile.ZipFile(path, "w") as archive:
                header = "path\tprovenance\taudience\tbytes\tsha256\n"
                archive.writestr("inventory/frozen.tsv", header + "guide.md\tgit:old\thuman-reference\t15\tunused\n")
                archive.writestr("inventory/supplemental-sources.tsv", header)
                archive.writestr("inventory/classification-coverage.tsv",
                                 "path\taudience\tbytes\tspans\tstatus\tunclassified_nonwhitespace_bytes\n"
                                 "guide.md\thuman-reference\t15\t1\tpartial\t4\n")
                for name in ("baseline", "resolutions"):
                    archive.writestr(f"claims/{name}.tsv", "path\tdecision\n")
            with patch.object(CLAIMS, "ARCHIVE", path), patch.object(sys, "argv", ["verify"]), \
                    patch.object(CLAIMS, "git_source", return_value=b'{"files":{}}'):
                with self.assertRaisesRegex(ValueError, "guide.md: .*coverage"):
                    CLAIMS.main()

    def test_inventory_checks_root_even_when_its_entire_ledger_is_missing(self):
        source = b"Use the existing checkout.\n"
        with tempfile.TemporaryDirectory() as directory:
            archive_path = Path(directory) / "evidence.zip"
            with zipfile.ZipFile(archive_path, "w") as archive:
                header = "path\tprovenance\taudience\tbytes\tsha256\n"
                archive.writestr("inventory/frozen.tsv", header + f"AGENTS.md\tgit:{CLAIMS.REVISION}\t"
                                 f"checkout-agent-guidance\t{len(source)}\t{hashlib.sha256(source).hexdigest()}\n")
                archive.writestr("inventory/supplemental-sources.tsv", header)
                archive.writestr("inventory/classification-coverage.tsv",
                                 "path\taudience\tbytes\tspans\tstatus\tunclassified_nonwhitespace_bytes\n")
                for name in ("baseline", "resolutions"):
                    archive.writestr(f"claims/{name}.tsv", "path\tdecision\n")
            blobs = {"vendor/ci-coder-skills/bundle.json": b'{"files":{}}', "AGENTS.md": source}
            with patch.object(CLAIMS, "ARCHIVE", archive_path), patch.object(sys, "argv", ["verify"]), \
                    patch.object(CLAIMS, "git_source", side_effect=blobs.__getitem__):
                with self.assertRaisesRegex(ValueError, "AGENTS.md: .*unclassified"):
                    CLAIMS.main()

    def test_ledger_rows_require_a_classification(self):
        with zipfile.ZipFile(io.BytesIO(), "w") as archive:
            for column in ("classification", "decision"):
                name = "claims/" + column + ".tsv"
                archive.writestr(name, f"path\t{column}\nguide.md\t \n")
                with self.subTest(column=column), self.assertRaisesRegex(ValueError, "missing classification"):
                    CLAIMS.table(archive, name)

    def test_complete_sources_cannot_lose_first_middle_last_or_all_claims(self):
        source = b"one\n two\t three\n"
        rows = [dict(byte_start=start, byte_end_exclusive=end, start_line=line, end_line=line,
                     source_clause="sha256:" + hashlib.sha256(source[start:end]).hexdigest())
                for start, end, line in [(0, 3, 1), (5, 8, 2), (10, 15, 2)]]
        for missing in ([0], [1], [2], [0, 1, 2]):
            partial = [row for i, row in enumerate(rows) if i not in missing]
            with self.subTest(missing=missing), self.assertRaisesRegex(ValueError, "unclassified"):
                CLAIMS.verify_spans("guide.md", source, partial, complete=True)
        self.assertEqual(CLAIMS.verify_spans("guide.md", source, rows, complete=True), 0)
        self.assertEqual(CLAIMS.verify_spans("guide.md", source, rows[:1]), 8)

    def test_spans_match_original_bytes_lines_and_hashes(self):
        source = "α\r\nbeta\n".encode()
        claim = dict(byte_start="4", byte_end_exclusive="8", start_line="2", end_line="2",
                     source_clause="sha256:" + hashlib.sha256(b"beta").hexdigest())
        CLAIMS.verify_spans("guide.md", source, [claim])
        for change in ({"byte_start": "-1"}, {"byte_end_exclusive": "10"},
                       {"start_line": "1"}, {"end_line": "3"},
                       {"source_clause": "sha256:" + "0" * 64}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                CLAIMS.verify_spans("guide.md", source, [claim | change])
        with self.assertRaises(ValueError):
            CLAIMS.verify_spans("guide.md", source, [claim, claim])

    def test_baseline_normalizes_whitespace_and_supplement_preserves_it(self):
        source = b"  constraint  \r\n"
        row = dict(byte_start="0", byte_end_exclusive="14", start_line="1", end_line="1")
        normalized = hashlib.sha256(b"constraint").hexdigest()
        raw = hashlib.sha256(source[:14]).hexdigest()
        CLAIMS.verify_spans("guide.md", source, [row | {"clause_sha256": normalized}])
        CLAIMS.verify_spans("guide.md", source, [row | {"source_clause": "sha256:" + raw}])
        with self.assertRaises(ValueError):
            CLAIMS.verify_spans("guide.md", source, [row | {"source_clause": "sha256:" + normalized}])
