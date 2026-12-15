import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest


class BenchmarkChartCliTests(unittest.TestCase):
    def test_help_and_invalid_options_finish_before_rendering(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            scripts = root / "scripts"
            scripts.mkdir()
            script = scripts / "generate-benchmark-chart.py"
            shutil.copyfile(Path(__file__).with_name(script.name), script)
            for args, status, message in [
                (["--help"], 0, "historical"),
                (["--data", "current/"], 2, "unrecognized arguments"),
                (["--output", "charts/"], 2, "unrecognized arguments"),
            ]:
                with self.subTest(args=args):
                    result = subprocess.run([sys.executable, "-I", "-S", script, *args],
                                            cwd=root, capture_output=True, text=True,
                                            env={**os.environ, "MPLBACKEND": "Agg"})
                    self.assertEqual(result.returncode, status, result.stderr)
                    self.assertIn(message, result.stdout + result.stderr)
                    self.assertFalse((root / "docs").exists())
