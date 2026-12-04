import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest


FIXTURES = Path(__file__).resolve().parents[1] / "tests/data/xz-subset"


@unittest.skipUnless(sys.platform.startswith("linux"), "fixture generator uses GNU tar and xz")
class XzFixtureTests(unittest.TestCase):
    def test_encoder_failure_leaves_existing_fixtures_intact(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            script = output / "generate.sh"
            shutil.copyfile(FIXTURES / "generate.sh", script)
            for fixture in FIXTURES.glob("*.xz"):
                (output / fixture.name).write_bytes(b"original fixture")
            encoder = output / "xz"
            encoder.write_text(
                '#!/bin/sh\nfor arg do [ "$arg" != "--check=sha256" ] || exit 42; done\n'
                'exec "$SYSTEM_XZ" "$@"\n', encoding="utf-8",
            )
            encoder.chmod(0o755)
            environment = {**os.environ, "PATH": f"{output}:{os.environ['PATH']}", "SYSTEM_XZ": shutil.which("xz")}
            result = subprocess.run(["bash", str(script)], env=environment, capture_output=True)
            self.assertEqual(result.returncode, 42)
            for fixture in FIXTURES.glob("*.xz"):
                self.assertEqual((output / fixture.name).read_bytes(), b"original fixture", fixture.name)

    def test_regeneration_matches_checked_in_bytes_with_local_tool_defaults(self):
        expected = {p.name: p.read_bytes() for p in FIXTURES.glob("*.xz")}
        self.assertTrue(expected)
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            script = output / "generate.sh"
            shutil.copyfile(FIXTURES / "generate.sh", script)
            subprocess.run(
                ["bash", str(script)], check=True, capture_output=True, umask=0o077,
                env={**os.environ, "TAR_OPTIONS": "--format=posix", "XZ_OPT": "--check=none"},
            )
            self.assertEqual({p.name for p in output.glob("*.xz")}, expected.keys())
            for name, original in expected.items():
                with self.subTest(name=name):
                    self.assertTrue((output / name).read_bytes() == original, name)
