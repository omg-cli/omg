import csv
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import subprocess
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
    def setUp(self):
        listing = patch.object(CLAIMS, "frozen_paths", return_value=[])
        listing.start()
        self.addCleanup(listing.stop)

    def test_current_inventory_uses_git_visibility_working_bytes_and_bundle_members(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            subprocess.run(["git", "init", "-q"], cwd=root, check=True)
            schedule = ".pi/subagents/schedules/omg-prebeta-merge-loop/schedule.json"
            bundle = "vendor/ci-coder-skills/bundle.json"
            for name, content in {
                ".gitignore": "node_modules/\n.pi/subagents/\n",
                schedule: "private", "node_modules/pkg/README.md": "dep", "keep.md": "new",
                "misc.toml": "", ".pi/skills/check/run": "run",
                bundle: json.dumps({"files": {"one.md": {"content": "é"}}}),
            }.items():
                dest = root / name
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_bytes(content.encode())
            subprocess.run(["git", "add", "keep.md", "misc.toml", bundle], cwd=root, check=True)
            archive_path = root / "fixture.zip"
            with zipfile.ZipFile(archive_path, "w") as archive:
                header = "path\tprovenance\tbytes\tsha256\n"
                old = [("keep.md", "git", b"old"), ("gone.md", "git", b"gone"),
                       (schedule, "ignored-local", b"private"), (bundle + "!gone", "virtual-member", b"x")]
                archive.writestr("inventory/frozen.tsv", header + "".join(
                    f"{p}\t{origin}\t{len(data)}\t{hashlib.sha256(data).hexdigest()}\n" for p, origin, data in old))
                archive.writestr("inventory/supplemental-sources.tsv", header +
                                 f"misc.toml\tgit\t0\t{hashlib.sha256(b'').hexdigest()}\n")
            output = root / "inventory.tsv"

            def export():
                with patch.object(CLAIMS, "ROOT", root), patch.object(CLAIMS, "ARCHIVE", archive_path), \
                        patch.object(sys, "argv", ["verify", "--current-inventory-tsv", str(output)]):
                    self.assertEqual(CLAIMS.main(), 0)
                with output.open(encoding="utf-8", newline="") as stream:
                    return {row["path"]: row for row in csv.DictReader(stream, delimiter="\t")}

            rows = export()
            self.assertEqual({p: r["status"] for p, r in rows.items()}, {
                "keep.md": "changed", "gone.md": "retired", "misc.toml": "unchanged",
                ".pi/skills/check/run": "new", bundle + "!one.md": "new", bundle + "!gone": "retired",
                schedule: "unchanged",
            })
            self.assertEqual(rows[bundle + "!one.md"]["current_bytes"], "2")
            self.assertEqual(rows["keep.md"]["current_sha256"], hashlib.sha256(b"new").hexdigest())
            self.assertEqual(rows["gone.md"]["current_bytes"], "")
            self.assertEqual(rows[".pi/skills/check/run"]["current_role"], "untracked")
            self.assertEqual(rows[schedule]["current_role"], "ignored-local")
            (root / schedule).unlink()
            local = export()[schedule]
            self.assertEqual((local["status"], local["current_sha256"]), ("unavailable", ""))

    def test_doc_and_skill_members_cannot_disappear_from_both_inventory_and_coverage(self):
        paths = ["guide.MD", ".cursor/rules/package.mdc", ".cursorrules", "notes.md.twig",
                 ".pi/skills/check/bin/check", "docs/usage.rst", "src/main.rs"]
        prefix = "vendor/ci-coder-skills/bundle.json!"
        required = {"guide.MD", ".cursor/rules/package.mdc", ".cursorrules", ".pi/skills/check/bin/check",
                    "docs/usage.rst", prefix + "workerd/ADAPTER.md", prefix + "rust/LICENSE"}
        bundle = {"workerd/ADAPTER.md": {}, "rust/LICENSE": {}}
        CLAIMS.verify_inventory_paths(required, paths, bundle)
        for missing in required:
            with self.subTest(missing=missing), self.assertRaisesRegex(ValueError, "Missing frozen inventory"):
                CLAIMS.verify_inventory_paths(required - {missing}, paths, bundle)

    def test_inventory_only_requires_original_bytes_even_without_claims(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / "evidence.zip"
            digest = hashlib.sha256(b"old").hexdigest()
            with zipfile.ZipFile(path, "w") as archive:
                header = "path\tprovenance\taudience\tbytes\tsha256\n"
                archive.writestr("inventory/frozen.tsv", header + f"note.md\tauthored-untracked\thuman-reference\t3\t{digest}\n")
                archive.writestr("inventory/supplemental-sources.tsv", header)
                archive.writestr("inventory/classification-coverage.tsv", "\t".join(CLAIMS.COVERAGE_FIELDS)
                                 + "\nnote.md\thuman-reference\t3\t0\tinventory only\t\n")
                for name in ("baseline", "resolutions"):
                    archive.writestr(f"claims/{name}.tsv", "path\tdecision\n")
            with patch.object(CLAIMS, "ROOT", root), patch.object(CLAIMS, "ARCHIVE", path), \
                    patch.object(sys, "argv", ["verify"]), patch.object(CLAIMS, "git_source", return_value=b'{"files":{}}'):
                self.assertEqual(CLAIMS.main(), 1)
                (root / "note.md").write_bytes(b"new")
                with self.assertRaisesRegex(ValueError, "source differs"):
                    CLAIMS.main()
                (root / "note.md").write_bytes(b"old")
                self.assertEqual(CLAIMS.main(), 0)
                with patch.object(CLAIMS, "frozen_paths", return_value=["note.md"]), \
                        self.assertRaisesRegex(ValueError, "note.md.*provenance"):
                    CLAIMS.main()

    def test_partial_ledger_cannot_silently_become_inventory_only(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "evidence.zip"
            with zipfile.ZipFile(path, "w") as archive:
                header = "path\tprovenance\taudience\tbytes\tsha256\n"
                digest = hashlib.sha256(b'{"files":{}}').hexdigest()
                archive.writestr("inventory/frozen.tsv", header + f"guide.md\tgit:{CLAIMS.REVISION}\thuman-reference\t12\t{digest}\n")
                archive.writestr("inventory/supplemental-sources.tsv", header)
                archive.writestr("inventory/classification-coverage.tsv",
                                 "path\taudience\tbytes\tspans\tstatus\tunclassified_nonwhitespace_bytes\n"
                                 "guide.md\thuman-reference\t12\t1\tpartial\t4\n")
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

    def test_bundle_member_cannot_substitute_a_local_file_with_the_same_name(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            archive_path = root / "fixture.zip"
            name = CLAIMS.BUNDLE + "!guide.md"
            local = root / name
            local.parent.mkdir(parents=True)
            local.write_bytes(b"local")
            with zipfile.ZipFile(archive_path, "w") as archive:
                header = "path\tprovenance\taudience\tbytes\tsha256\n"
                archive.writestr("inventory/frozen.tsv", header + f"{name}\tignored-local\thuman-reference\t5\t"
                                 f"{hashlib.sha256(b'local').hexdigest()}\n")
                archive.writestr("inventory/supplemental-sources.tsv", header)
                archive.writestr("inventory/classification-coverage.tsv", "\t".join(CLAIMS.COVERAGE_FIELDS)
                                 + f"\n{name}\thuman-reference\t5\t0\tinventory only\t\n")
                for ledger in ("baseline", "resolutions"):
                    archive.writestr(f"claims/{ledger}.tsv", "path\tdecision\n")
            bundle = b'{"files":{"guide.md":{"content":"original"}}}'
            with patch.object(CLAIMS, "ROOT", root), patch.object(CLAIMS, "ARCHIVE", archive_path), \
                    patch.object(sys, "argv", ["verify"]), patch.object(CLAIMS, "git_source", return_value=bundle), \
                    self.assertRaisesRegex(ValueError, "guide.md.*provenance"):
                CLAIMS.main()

    def test_section_label_cannot_substitute_for_classification(self):
        with zipfile.ZipFile(io.BytesIO(), "w") as archive:
            name = "claims/review.tsv"
            archive.writestr(name, "path\tclassification\nguide.md\tfirst-time checkout example\n")
            with self.assertRaisesRegex(ValueError, "unknown classification"):
                CLAIMS.table(archive, name)

    def test_supplement_requires_its_own_frozen_source_digest(self):
        with zipfile.ZipFile(io.BytesIO(), "w") as archive:
            name = "claims/supplement.tsv"
            archive.writestr(name, "path\tclassification\tsource_clause\n"
                             "guide.md\trestates code or types\tsha256:" + "0" * 64 + "\n")
            with self.assertRaisesRegex(ValueError, "frozen_file_sha256"):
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
