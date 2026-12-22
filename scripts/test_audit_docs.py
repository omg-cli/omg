"""Contract tests for scripts/audit_docs.py, which is wired as a CI gate.

The gate has to fail on real drift and stay green on the current tree; these
tests keep it from silently degrading into a no-op that always exits 0.
"""

import importlib.util
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "audit_docs.py"
SPEC = importlib.util.spec_from_file_location("audit_docs", SCRIPT)
AUDIT = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(AUDIT)


class AuditDocumentReadTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.repo = Path(self.temp.name)
        (self.repo / "docs").mkdir()
        (self.repo / "examples").mkdir()
        (self.repo / "examples" / "config.toml").write_text("", encoding="utf-8")
        settings = Path("src/config/settings.rs")
        (self.repo / settings).parent.mkdir(parents=True)
        (self.repo / settings).write_bytes((ROOT / settings).read_bytes())
        (self.repo / "src" / "cli").mkdir(parents=True)
        (self.repo / "src" / "cli" / "args.rs").write_bytes(
            (ROOT / "src" / "cli" / "args.rs").read_bytes()
        )
        self.checks = (
            AUDIT.check_broken_links, AUDIT.check_forbidden_patterns,
            AUDIT.check_config_keys, AUDIT.check_all_command_references,
        )

    def assert_read_failure(self, path, cause):
        for check in self.checks:
            with self.subTest(check=check.__name__):
                findings = check(self.repo)
                self.assertEqual(len(findings), 1, findings)
                self.assertIn(path, findings[0])
                self.assertIn(cause, findings[0])

    def test_invalid_utf8_fails_every_pass(self):
        (self.repo / "docs" / "bad.md").write_bytes(b"\xff[hidden](missing.md)\n")
        self.assert_read_failure("docs/bad.md", "UnicodeDecodeError")

    def test_style_guide_links_receive_the_same_checks_as_other_pages(self):
        guide = self.repo / "docs" / "documentation-style.md"
        guide.write_text("[Reference](unrelated.md)\n", encoding="utf-8")
        findings = AUDIT.check_broken_links(self.repo)
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("broken file link 'unrelated.md'", findings[0])

    def test_skill_links_resolve_encoded_and_bracketed_destinations(self):
        guide = self.repo / ".pi/skills/demo/SKILL.md"
        guide.parent.mkdir(parents=True)
        notes = self.repo / "reference/Build notes (Linux).md"
        notes.parent.mkdir()
        notes.write_text("# Build steps\n", encoding="utf-8")
        guide.write_text(
            '[encoded](../../../reference/Build%20notes%20%28Linux%29.md#build-steps)\n'
            '[bracketed](<../../../reference/Build notes (Linux).md#build-steps>)\n'
            '[stale](../../../reference/Build%20notes%20%28Linux%29.md#old-steps)\n',
            encoding="utf-8")
        findings = AUDIT.check_broken_links(self.repo)
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("SKILL.md:3: anchor #old-steps not found", findings[0])

    def test_malformed_encoded_file_link_is_reported(self):
        (self.repo / "AGENTS.md").write_text("[bad](bad%00.md)\n", encoding="utf-8")
        findings = AUDIT.check_broken_links(self.repo)
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("AGENTS.md:1:", findings[0])

    def test_root_agent_instructions_cannot_recommend_a_removed_feature(self):
        (self.repo / "AGENTS.md").write_text("Run `omg workspace sync`.\n", encoding="utf-8")
        findings = AUDIT.check_forbidden_patterns(self.repo)
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("AGENTS.md:1:", findings[0])

    def test_duplicate_heading_fragments_share_the_page_namespace(self):
        guide = self.repo / "docs" / "guide.md"
        guide.write_text(
            "# Setup\n# Setup-1\n# Setup\n# Setup-1\n"
            "[third](#setup-2) [fourth](#setup-1-1) [missing](#setup-3)\n",
            encoding="utf-8")
        self.assertEqual(AUDIT.check_broken_links(self.repo),
                         ["docs/guide.md:5: broken local anchor #setup-3"])

    def test_atx_heading_indent_and_level_boundaries(self):
        guide = self.repo / "docs" / "guide.md"
        guide.write_text(
            "   ###### Real heading ######\n####### Plain text\n"
            "    # Indented code\n[real](#real-heading) "
            "[plain](#plain-text) [code](#indented-code)\n", encoding="utf-8")
        self.assertEqual(AUDIT.check_broken_links(self.repo), [
            "docs/guide.md:4: broken local anchor #plain-text",
            "docs/guide.md:4: broken local anchor #indented-code",
        ])

    def test_fenced_examples_do_not_define_headings_or_live_links(self):
        page = self.repo / "docs" / "guide.md"
        for fence in ("````", "~~~~"):
            with self.subTest(fence=fence):
                page.write_text(
                    f"  {fence}sh\n{fence[:3]}\n# Example only\n[example](absent.md)\n"
                    f"{fence}\n# Actual heading\n[valid](#actual-heading)\n"
                    "[invalid](#example-only)\n", encoding="utf-8")
                self.assertEqual(AUDIT.check_broken_links(self.repo),
                                 ["docs/guide.md:8: broken local anchor #example-only"])

    def test_script_guide_direct_invocations_require_executable_git_mode(self):
        scripts = self.repo / "scripts"
        scripts.mkdir()
        (scripts / "README.md").write_text(
            "Run `./scripts/check.sh`.\nRun `bash ./scripts/library.sh`.\n", encoding="utf-8")
        for name in ("check.sh", "library.sh"):
            (scripts / name).write_text("#!/bin/sh\n", encoding="utf-8")
        def git(*args):
            subprocess.run(["git", *args], cwd=self.repo, check=True, capture_output=True)
        git("init", "-q")
        git("add", "--chmod=-x", "scripts/check.sh", "scripts/library.sh")
        self.assertEqual(AUDIT.check_script_examples(self.repo),
                         ["scripts/README.md:1: direct invocation requires executable scripts/check.sh"])
        git("update-index", "--chmod=+x", "scripts/check.sh")
        self.assertEqual(AUDIT.check_script_examples(self.repo), [])

    def test_service_readme_links_to_retired_plans_fail(self):
        service = self.repo / "services" / "worker"
        service.mkdir(parents=True)
        guide = service / "README.md"
        guide.write_text("[Plan](../../docs/retired.md)\n", encoding="utf-8")
        findings = AUDIT.check_broken_links(self.repo)
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("services/worker/README.md:1", findings[0])
        self.assertIn("broken file link '../../docs/retired.md'", findings[0])

    def test_contributor_and_service_instructions_are_link_checked(self):
        paths = ("AGENTS.md", "scripts/README.md", "tests/contracts/README.md",
                 "services/worker/VERIFICATION.md", "services/worker/skills/tool/ADAPTER.md",
                 "services/worker/skills/tool/nested/example.md", ".pi/skills/tool/SKILL.md",
                 ".cursor/rules/tool/setup.mdc", ".cursorrules", ".github/pull_request_template.md",
                 ".github/ISSUE_TEMPLATE/bug_report.md")
        for name in paths:
            guide = self.repo / name
            guide.parent.mkdir(parents=True, exist_ok=True)
            guide.write_text("[Instructions](missing.md)\n", encoding="utf-8")
        findings = AUDIT.check_broken_links(self.repo)
        self.assertCountEqual([finding.split(":1:")[0] for finding in findings], paths)

    def test_specification_links_to_removed_source_fail(self):
        specs = self.repo / "docs" / "superpowers" / "specs"
        specs.mkdir(parents=True)
        (specs / "release.md").write_text("[Verifier](../../../src/old.rs)\n", encoding="utf-8")
        findings = AUDIT.check_broken_links(self.repo)
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("docs/superpowers/specs/release.md:1", findings[0])

    def test_filesystem_read_failure_fails_every_pass(self):
        # A selected directory produces a real OS read error on Windows and Linux.
        (self.repo / "docs" / "unreadable.md").mkdir()
        self.assert_read_failure("docs/unreadable.md", "Error")

    def test_exempt_prose_still_requires_readable_document(self):
        (self.repo / "docs" / "mise-compatibility.md").write_bytes(b"\xff")
        findings = AUDIT.check_forbidden_patterns(self.repo)
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("docs/mise-compatibility.md", findings[0])
        self.assertIn("UnicodeDecodeError", findings[0])

    def test_invalid_example_config_fails_config_pass(self):
        (self.repo / "examples" / "config.toml").write_bytes(b"\xff")
        findings = AUDIT.check_config_keys(self.repo)
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("examples/config.toml", findings[0])
        self.assertIn("UnicodeDecodeError", findings[0])

    def test_config_examples_follow_the_rust_fields_and_limit(self):
        path = self.repo / "src/config/settings.rs"
        path.write_text("pub struct AurBuildSettings {\n    pub enable_network: bool,\n}\n"
                        "pub(crate) const MAX_BUILD_CONCURRENCY: usize = 4;\n", encoding="utf-8")
        guide = self.repo / "docs" / "config.md"
        guide.write_text("Use `aur.enable_network`.\nUse `aur.allow_network`.\n"
                         "build_concurrency = 4\nbuild_concurrency = 5\n"
                         "build_concurrency = 0\nbuild_concurrency = -1\n", encoding="utf-8")
        findings = AUDIT.check_config_keys(self.repo)
        self.assertEqual([item.split(":")[1] for item in findings], ["2", "4", "5", "6"])

    def test_example_checks_bare_keys_in_active_and_commented_aur_tables(self):
        example = self.repo / "examples/config.toml"
        example.write_text("[aur]\n#allow_network = false\n#missing_option = false\n"
                           "another_typo = 2\n", encoding="utf-8")
        findings = AUDIT.check_config_keys(self.repo)
        self.assertEqual([item.split(":")[1] for item in findings], ["3", "4"])

    def test_valid_utf8_documents_pass_every_pass(self):
        (self.repo / "docs" / "valid.md").write_text(
            "# Café\n[local](#café)\nRun `omg install ripgrep`.\n", encoding="utf-8"
        )
        for check in self.checks:
            with self.subTest(check=check.__name__):
                self.assertEqual(check(self.repo), [])


def run_audit(repo=ROOT):
    return subprocess.run(
        [sys.executable, str(repo / "scripts/audit_docs.py")],
        cwd=repo,
        check=False,
        capture_output=True,
        text=True,
        timeout=180,
    )


class AuditDocsGateTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.repo = Path(temporary.name)
        for name in ("scripts/audit_docs.py", "scripts/check-docs-alignment.py",
                     "src/config/settings.rs", "src/cli/args.rs"):
            target = self.repo / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes((ROOT / name).read_bytes())
        (self.repo / "scripts/README.md").write_text("", encoding="utf-8")
        (self.repo / "examples").mkdir()
        (self.repo / "examples/config.toml").write_text("", encoding="utf-8")
        (self.repo / "docs").mkdir()
        self.fixture = self.repo / "docs/zz-audit-docs-gate-fixture.md"

    def test_invalid_utf8_fails_the_gate_with_path_and_cause(self):
        self.fixture.write_bytes(b"\xff[hidden](missing.md)\n")
        result = run_audit(self.repo)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("docs/zz-audit-docs-gate-fixture.md", result.stdout)
        self.assertIn("UnicodeDecodeError", result.stdout)
        self.assertNotIn("All doc audits passed successfully!", result.stdout)

    def test_filesystem_read_failure_fails_the_gate_with_path_and_cause(self):
        self.fixture.mkdir()
        result = run_audit(self.repo)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("docs/zz-audit-docs-gate-fixture.md", result.stdout)
        self.assertIn("cannot read", result.stdout)
        self.assertNotIn("All doc audits passed successfully!", result.stdout)

    def test_current_tree_passes_every_audit(self):
        result = run_audit()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("All doc audits passed successfully!", result.stdout)

    def test_broken_link_fails_the_gate(self):
        self.fixture.write_text(
            "[missing](../docs/zz-does-not-exist.md)\n", encoding="utf-8"
        )
        result = run_audit(self.repo)
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("Broken links: 1", result.stdout)

    def test_inline_phantom_option_fails_the_gate(self):
        self.fixture.write_text(
            "Run `omg install --definitely-not-a-real-flag` now.\n",
            encoding="utf-8",
        )
        result = run_audit(self.repo)
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("Command reference issues: 1", result.stdout)

    def test_code_block_phantom_option_fails_the_gate(self):
        self.fixture.write_text(
            "```bash\nomg install --definitely-not-a-real-flag\n```\n",
            encoding="utf-8",
        )
        result = run_audit(self.repo)
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("Command reference issues: 1", result.stdout)
        self.assertIn("code block option --definitely-not-a-real-flag", result.stdout)


if __name__ == "__main__":
    unittest.main()
