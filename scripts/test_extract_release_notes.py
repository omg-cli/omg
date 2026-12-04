import os
from pathlib import Path
import subprocess
import tempfile
import unittest


class ReleaseNotesTests(unittest.TestCase):
    def test_build_metadata_selects_its_exact_changelog_section(self):
        script = Path(__file__).with_name('extract-release-notes.sh').resolve()
        bash = 'C:/Program Files/Git/bin/bash.exe' if os.name == 'nt' else 'bash'
        with tempfile.TemporaryDirectory() as directory:
            changelog = Path(directory) / 'changelog.md'
            changelog.write_text(
                '## [1.2.33] - 2026-01-01\nOther release.\n'
                '## [1.2.3+3] - 2026-01-01\nBuild three.\n'
                '## [1.2.3]\nBase release.\n', encoding='utf-8')
            result = subprocess.run(
                [bash, str(script), 'v1.2.3+3'], cwd=directory,
                env=dict(os.environ, CHANGELOG_FILE=changelog.name),
                capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, 'Build three.\n')
