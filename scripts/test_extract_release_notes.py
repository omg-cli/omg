import os
from pathlib import Path
import subprocess
import tempfile
import unittest

BASH = 'C:/Program Files/Git/bin/bash.exe' if os.name == 'nt' else 'bash'


class ReleaseNotesTests(unittest.TestCase):
    def test_extractor_usage_errors_leave_release_notes_empty(self):
        script = Path(__file__).with_name('extract-release-notes.sh').resolve()
        with tempfile.TemporaryDirectory() as directory:
            (Path(directory) / 'changelog.md').write_text('## [1.2.3]\nReady.\n', encoding='utf-8')
            for args in ([], [''], ['1.2.3', 'unexpected']):
                with self.subTest(args=args):
                    result = subprocess.run(
                        [BASH, str(script), *args], cwd=directory,
                        env=dict(os.environ, CHANGELOG_FILE='changelog.md'),
                        capture_output=True, text=True, timeout=10)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertEqual(result.stdout, '')
                    self.assertIn('Usage:', result.stderr)

    def test_build_metadata_selects_its_exact_changelog_section(self):
        script = Path(__file__).with_name('extract-release-notes.sh').resolve()
        with tempfile.TemporaryDirectory() as directory:
            changelog = Path(directory) / 'changelog.md'
            changelog.write_text(
                '## [1.2.33] - 2026-01-01\nOther release.\n'
                '## [1.2.3+3] - 2026-01-01\nBuild three.\n'
                '## [1.2.3]\nBase release.\n', encoding='utf-8')
            result = subprocess.run(
                [BASH, str(script), 'v1.2.3+3'], cwd=directory,
                env=dict(os.environ, CHANGELOG_FILE=changelog.name),
                capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, 'Build three.\n')

    def test_missing_changelog_diagnostic_stays_out_of_published_notes(self):
        script = Path(__file__).with_name('gen-release-notes.sh').resolve()
        with tempfile.TemporaryDirectory() as directory:
            result = subprocess.run(
                [BASH, str(script), '1.2.3'], cwd=directory,
                env=dict(os.environ, CHANGELOG_FILE='absent-changelog.md'),
                capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('See [full changelog]', result.stdout)
        self.assertNotIn('absent-changelog.md', result.stdout)
        self.assertIn('absent-changelog.md', result.stderr)
