import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from test_ci_gates import job_block
from test_release_workflow_boundaries import BASH, step_script

ROOT = Path(__file__).resolve().parent.parent


class AdvisoryReleaseBoundaryTests(unittest.TestCase):
    def test_publication_has_no_live_advisory_readiness_dependency(self):
        release = (ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8")
        self.assertNotIn("advisory-baseline.py status", release)

    def test_pending_advisory_baseline_does_not_block_verified_tag_creation(self):
        workflow = (ROOT / ".github/workflows/authorize-release.yml").read_text(encoding="utf-8")
        script = step_script(job_block(workflow, "tag"), "Verify and authorize the release candidate")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "Cargo.toml").write_text('version = "0.1.225"\n', encoding="utf-8", newline="\n")
            (root / "bin").mkdir()
            (root / "scripts").mkdir()
            fixtures = {
                "bin/git": '#!/bin/sh\ncase "$1" in\n'
                           'ls-remote) case "$*" in\n'
                           '*refs/heads/main) printf "%s\\trefs/heads/main\\n" "$GITHUB_SHA";;\n'
                           '*) test -f pushed;; esac;;\n'
                           'tag) touch tag-created;; push) touch pushed;; esac\n',
                "bin/gh": "#!/bin/sh\nexit 0\n",
                "bin/python3": '#!/bin/sh\n'
                               'if [ "$1" = scripts/require-release-evidence.py ]; then exit 0; fi\n'
                               'touch readiness-called\nexit 1\n',
            }
            for name, text in fixtures.items():
                path = root / name
                path.write_text(text, encoding="utf-8", newline="\n")
                path.chmod(0o700)
            environment = dict(os.environ, PATH=str(root / "bin") + os.pathsep + os.environ["PATH"],
                               GITHUB_SHA="a" * 40, GITHUB_REF="refs/heads/main",
                               GITHUB_EVENT_NAME="workflow_dispatch", GITHUB_RUN_ATTEMPT="1",
                               RELEASE_CANDIDATE="v0.1.225@" + "a" * 40,
                               GITHUB_STEP_SUMMARY=str(root / "summary"), PUBLISH_RELEASE="true")
            result = subprocess.run([BASH, "-e", "-o", "pipefail", "-c", script], cwd=root,
                                    env=environment, capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertTrue((root / "tag-created").exists())
            self.assertTrue((root / "pushed").exists())
            self.assertFalse((root / "readiness-called").exists())


if __name__ == "__main__":
    unittest.main()
