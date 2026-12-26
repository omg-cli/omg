"""Behavioral regressions for installer, benchmark and verification boundaries."""
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


def function(path, name):
    text = (ROOT / path).read_text()
    match = re.search(rf"^{re.escape(name)}\(\) \{{\n.*?^\}}", text, re.M | re.S)
    if match is None:
        raise AssertionError(f"Missing production function {name}")
    return match.group()


@unittest.skipUnless(os.name == "posix", "requires Bash and POSIX filesystem")
class AuditShellRepairs(unittest.TestCase):
    def run_bash(self, script, **env):
        return subprocess.run(["bash", "-c", script], env={**os.environ, **env},
                              text=True, capture_output=True, timeout=20)

    def benchmark(self, stubs):
        return self.run_bash(function("benches/aur_install_bench.sh", "uninstall_package") +
                             "\n" + function("benches/aur_install_bench.sh", "benchmark_install") +
                             "\n" + stubs + '\nbenchmark_install yay fixture')

    def extract_hook_fn(self, shell_arm):
        text = (ROOT / "src/hooks/templates.rs").read_text()
        section = text.split(f"HookShell::{shell_arm} =>", 1)[1]
        hook = section.split('r#"', 1)[1].split('"#', 1)[0]
        hook = hook.replace("{{", "{").replace("}}", "}")
        return re.search(r"^_omg_hook\(\) \{\n.*?^\}", hook, re.M | re.S).group()

    def test_bash_prompt_preserves_existing_interrupt_trap(self):
        code = self.extract_hook_fn("Bash")
        with tempfile.TemporaryDirectory() as directory:
            binary = Path(directory) / "omg"
            binary.write_text("#!/bin/sh\nexit 0\n")
            binary.chmod(0o755)
            result = self.run_bash(code + '''
trap 'printf original-handler' INT
before=$(trap -p INT)
_omg_hook
after=$(trap -p INT)
[[ "$before" == "$after" ]]
''', PATH=directory + ":" + os.environ["PATH"])
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def zsh_trap_check(self, trap_setup, snapshot):
        code = self.extract_hook_fn("Zsh")
        with tempfile.TemporaryDirectory() as directory:
            binary = Path(directory) / "omg"
            binary.write_text("#!/bin/sh\nexit 0\n")
            binary.chmod(0o755)
            script = code + '\n_omg_refresh_cache() { :; }\n' + trap_setup + '\n' + snapshot + ' > "$TRAP_FILE.before"\n_omg_hook\n' + snapshot + ' > "$TRAP_FILE.after"\n[[ -s "$TRAP_FILE.before" ]] && cmp -s "$TRAP_FILE.before" "$TRAP_FILE.after"'
            result = subprocess.run(["zsh", "-f", "-c", script], text=True, capture_output=True,
                                    env={**os.environ, "PATH": directory + ":" + os.environ["PATH"], "TRAP_FILE": str(Path(directory) / "trap")}, timeout=20)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    @unittest.skipUnless(shutil.which("zsh"), "requires Zsh")
    def test_zsh_prompt_preserves_existing_interrupt_trap(self):
        self.zsh_trap_check("trap 'printf original-handler' INT", "trap")

    @unittest.skipUnless(shutil.which("zsh"), "requires Zsh")
    def test_zsh_prompt_preserves_function_interrupt_trap(self):
        self.zsh_trap_check("TRAPINT() { printf original-handler; return 130; }", "functions TRAPINT")

    def test_benchmark_stdout_is_only_the_duration(self):
        result = self.benchmark('''
pacman() { return 1; }
yay() { printf 'installer progress\\n'; }
bc() { printf '1.25\\n'; }
''')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "1.25\n")

    def test_benchmark_refuses_failed_removal(self):
        result = self.benchmark('''
pacman() { return 0; }
sudo() { return 42; }
yay() { printf 'INSTALL EXECUTED\\n'; }
bc() { printf '1.25\\n'; }
''')
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertNotIn("INSTALL EXECUTED", result.stdout + result.stderr)

    def test_benchmark_refuses_package_remaining_after_removal(self):
        result = self.benchmark('''
pacman() { return 0; }
sudo() { return 0; }
yay() { printf 'INSTALL EXECUTED\\n'; }
bc() { printf '1.25\\n'; }
''')
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertNotIn("INSTALL EXECUTED", result.stdout + result.stderr)

    def test_uninstall_preserves_rc_when_backup_fails(self):
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory)
            rc = home / ".bashrc"
            original = '# keep me\neval "$(omg hook bash)"\n'
            rc.write_text(original)
            (home / ".bashrc.omg-backup").symlink_to(home / "absent" / "backup")
            script = 'source <(sed \'$d\' "$INSTALLER")\nuninstall_omg'
            result = self.run_bash(script, HOME=directory, INSTALL_DIR=str(home / "bin"),
                                   INSTALLER=str(ROOT / "install.sh"))
            self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertEqual(rc.read_text(), original)
            self.assertNotIn("Removed OMG integration", result.stdout)

    def test_verification_paths_require_a_distinct_run_directory(self):
        helper = Path(".pi/skills/verify-omg/bin/verify-omg")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            script = root / helper
            script.parent.mkdir(parents=True)
            shutil.copyfile(ROOT / helper, script)
            for run_id in (".", "..", "run.1"):
                with self.subTest(run_id=run_id):
                    result = subprocess.run(
                        ["bash", str(script), "paths"], text=True, capture_output=True,
                        env={**os.environ, "HOME": directory, "OMG_VERIFY_RUN_ID": run_id},
                        timeout=10)
                    self.assertEqual(result.returncode, 0 if run_id == "run.1" else 2)
                    if run_id == "run.1":
                        self.assertTrue((root / ".cache/omg-verification/run.1/data").is_dir())

    def test_outdated_json_drive_validates_stdout_and_retains_diagnostics(self):
        helper = ".pi/skills/verify-omg/bin/verify-omg"
        with tempfile.TemporaryDirectory() as directory:
            script = """
set -eu
assert_read_only_command() { :; }
prepare_run() { :; }
require_fresh_binary() { :; }
sandbox_dir() { echo "$FIXTURE"; }
evidence_dir() { echo "$FIXTURE"; }
source_digest() { echo fixture; }
host_pacman_db_fingerprint() { echo fixture; }
run_omg() { echo diagnostic >&2; printf '%s' "$PAYLOAD"; return "$CLI_STATUS"; }
""" + function(helper, "drive") + "\ndrive updates-json -- outdated --json"
            for payload, cli_status, expected in [
                ('[]', 0, 0),
                ('[{"name":"foo","current_version":"1","new_version":"2"}]', 0, 0),
                ('[{"name":"foo","new_version":2}]', 0, 1),
                ('[{"name":"x","current_version":"1","new_version":"2","extra":NaN}]', 0, 1),
                ('{}', 0, 1), ('[] []', 0, 1), ('malformed', 7, 7),
            ]:
                with self.subTest(payload=payload, cli_status=cli_status):
                    result = self.run_bash(script, REPO_ROOT=str(ROOT), OMG_BIN="/bin/true",
                                           SCRIPT_DIR=str((ROOT / helper).parent), FIXTURE=directory,
                                           PAYLOAD=payload, CLI_STATUS=str(cli_status))
                    self.assertEqual(result.returncode, expected, result.stdout + result.stderr)
                    self.assertIn("diagnostic", result.stdout)
                    self.assertIn(payload, result.stdout)

    def test_drive_rejects_invalid_evidence_labels_before_creating_state(self):
        helper = Path(".pi/skills/verify-omg/bin/verify-omg")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            script = root / helper
            script.parent.mkdir(parents=True)
            shutil.copyfile(ROOT / helper, script)
            for label in ("", "nested/file", "bad\nlabel"):
                result = subprocess.run(
                    ["bash", str(script), "drive", label, "--", "status"], capture_output=True,
                    env={**os.environ, "HOME": directory, "OMG_VERIFY_RUN_ID": "fixture"})
                self.assertEqual(result.returncode, 2)
                self.assertFalse((root / ".cache").exists())

    def test_named_recipes_use_the_existing_read_only_drive(self):
        helper = ".pi/skills/verify-omg/bin/verify-omg"
        for label, args in [("inspect-size", "size --tree glibc"),
                            ("search-official", "search zsh --no-aur --limit 3"),
                            ("updates-json", "outdated --json")]:
            script = function(helper, "recipe") + '\ndrive() { printf "%s\\n" "$@"; }\nrecipe "$LABEL"'
            result = self.run_bash(script, LABEL=label, SCRIPT_DIR=str((ROOT / helper).parent))
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout.splitlines(), [label, "--", *args.split()])
        script = function(helper, "recipe") + '\ndrive() { exit 99; }\nrecipe nonexistent'
        self.assertEqual(self.run_bash(script, SCRIPT_DIR=str((ROOT / helper).parent)).returncode, 2)

    def test_named_recipes_enable_their_output_checks(self):
        helper = ".pi/skills/verify-omg/bin/verify-omg"
        script = function(helper, "recipe") + """
drive() { printf '%s' "$recipe_check"; }
recipe "$LABEL"
"""
        for label in ("runtime-list-available", "runtime-list-installed", "search-detailed"):
            with self.subTest(label=label):
                result = self.run_bash(script, LABEL=label, SCRIPT_DIR=str((ROOT / helper).parent))
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout, label)

    def test_repeated_drive_retains_each_transcript_within_the_same_second(self):
        helper = ".pi/skills/verify-omg/bin/verify-omg"
        with tempfile.TemporaryDirectory() as directory:
            script = """
set -eu
assert_read_only_command() { :; }
prepare_run() { :; }
require_fresh_binary() { :; }
sandbox_dir() { echo "$FIXTURE"; }
evidence_dir() { echo "$FIXTURE"; }
source_digest() { echo fixture; }
host_pacman_db_fingerprint() { echo fixture; }
date() { echo 20261204T000000Z; }
run_omg() { echo "$OBSERVATION"; }
""" + function(helper, "drive") + """
OBSERVATION=first drive sample -- status
OBSERVATION=second drive sample -- status
"""
            result = self.run_bash(script, REPO_ROOT=str(ROOT), OMG_BIN="/bin/true", FIXTURE=directory)
            self.assertEqual(result.returncode, 0, result.stderr)
            receipts = [p.read_text() for p in Path(directory).glob("*-sample.txt")]
            self.assertEqual(len(receipts), 2)
            for observation in ("first", "second"):
                self.assertEqual(sum(f"\n{observation}\n" in receipt for receipt in receipts), 1)

    @unittest.skipUnless(os.name == "posix" and Path("/proc/self/uid_map").exists()
                         and os.geteuid() == 0, "requires Linux root")
    def test_verifier_refuses_host_root_before_executing_omg(self):
        if Path("/proc/self/uid_map").read_text().split() != ["0", "0", "4294967295"]:
            self.skipTest("already in a user namespace")
        helper = ".pi/skills/verify-omg/bin/verify-omg"
        script = ('sandbox_dir() { echo /tmp; }\n' + function(helper, "require_isolated_state")
                  + "\n" + function(helper, "run_omg") + "\nrun_omg status")
        result = self.run_bash(script, OMG_BIN="/bin/echo")
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn("status", result.stdout)

    def test_doctor_accepts_a_target_directory_with_spaces(self):
        helper = ".pi/skills/verify-omg/bin/verify-omg"
        with tempfile.TemporaryDirectory(prefix="omg verification ") as directory:
            root = Path(directory)
            binary = root / "omg"
            binary.write_text('#!/bin/sh\ncase "$1" in\n--version) echo "omg 1.0.0";;\n'
                              'doctor) echo "health check completed";;\n*) exit 1;;\nesac\n')
            binary.chmod(0o755)
            result = self.run_bash(
                'set -eu\nprepare_run() { :; }\nrequire_fresh_binary() { :; }\n'
                'expected_version() { echo 1.0.0; }\nsource_digest() { echo fixture; }\n'
                'sandbox_dir() { echo "$FIXTURE"; }\nevidence_dir() { echo "$FIXTURE"; }\n'
                + 'require_isolated_state() { :; }\n' + function(helper, "run_omg")
                + "\n" + function(helper, "doctor") + "\ndoctor",
                REPO_ROOT=str(ROOT), OMG_BIN=str(binary), FIXTURE=directory)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("health check completed", (root / "doctor.txt").read_text())

    def test_verify_rejects_newer_vendored_build_input(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "src").mkdir()
            vendor = root / "vendor" / "rust-apt-0.11.3"
            vendor.mkdir(parents=True)
            for name in ("Cargo.toml", "Cargo.lock", "src/lib.rs"):
                (root / name).write_text("fixture")
                os.utime(root / name, (100, 100))
            binary = root / "omg"
            binary.write_text("#!/bin/sh\nexit 0\n")
            binary.chmod(0o755)
            os.utime(binary, (200, 200))
            (vendor / "build.rs").write_text("changed build input")
            os.utime(vendor / "build.rs", (300, 300))
            result = self.run_bash(function(".pi/skills/verify-omg/bin/verify-omg",
                                            "require_fresh_binary") + '\nrequire_fresh_binary',
                                   REPO_ROOT=str(root), OMG_BIN=str(binary))
            self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_verify_rejects_changed_bytes_even_with_preserved_mtime(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "src").mkdir()
            (root / "vendor").mkdir()
            for name in ("Cargo.toml", "Cargo.lock", "src/lib.rs"):
                (root / name).write_text("fixture")
                os.utime(root / name, (100, 100))
            binary = root / "omg"
            binary.write_text("#!/bin/sh\nexit 0\n")
            binary.chmod(0o755)
            os.utime(binary, (200, 200))
            helper = ".pi/skills/verify-omg/bin/verify-omg"
            functions = "\n".join(function(helper, name) for name in
                                  ("build_input_paths", "source_digest", "build_receipt", "require_fresh_binary"))
            receipt = self.run_bash(functions + '\nbuild_receipt > "$OMG_BIN.source-sha256"\nrequire_fresh_binary',
                                    REPO_ROOT=str(root), OMG_BIN=str(binary))
            self.assertEqual(receipt.returncode, 0, receipt.stdout + receipt.stderr)
            (root / "src/lib.rs").write_text("different bytes, same file timestamp")
            os.utime(root / "src/lib.rs", (100, 100))
            result = self.run_bash(functions + '\nrequire_fresh_binary',
                                   REPO_ROOT=str(root), OMG_BIN=str(binary))
            self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_verify_rejects_replaced_binary_with_unchanged_sources(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "src").mkdir()
            (root / "vendor").mkdir()
            for name in ("Cargo.toml", "Cargo.lock", "src/lib.rs"):
                (root / name).write_text("fixture")
                os.utime(root / name, (100, 100))
            binary = root / "omg"
            binary.write_text("#!/bin/sh\nprintf original\n")
            binary.chmod(0o755)
            os.utime(binary, (200, 200))
            helper = ".pi/skills/verify-omg/bin/verify-omg"
            functions = "\n".join(function(helper, name) for name in
                                  ("build_input_paths", "source_digest", "build_receipt", "require_fresh_binary"))
            receipt = self.run_bash(functions + '\nbuild_receipt > "$OMG_BIN.source-sha256"\nrequire_fresh_binary',
                                    REPO_ROOT=str(root), OMG_BIN=str(binary))
            self.assertEqual(receipt.returncode, 0, receipt.stdout + receipt.stderr)
            binary.write_text("#!/bin/sh\nprintf different-build\n")
            os.utime(binary, (200, 200))
            result = self.run_bash(functions + '\nrequire_fresh_binary',
                                   REPO_ROOT=str(root), OMG_BIN=str(binary))
            self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
