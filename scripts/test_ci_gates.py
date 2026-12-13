# pyright: strict
from __future__ import annotations

import ast
import json
import os
import re
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path

CI_YML = Path(__file__).resolve().parent.parent / ".github" / "workflows" / "ci.yml"


class ReleaseLockstepTests(unittest.TestCase):
    def test_fuzz_lock_tracks_root_crate_version(self) -> None:
        root = CI_YML.parents[2]
        manifest = tomllib.loads((root / "Cargo.toml").read_text(encoding="utf-8"))
        fuzz_lock = tomllib.loads((root / "fuzz" / "Cargo.lock").read_text(encoding="utf-8"))
        local_omg = [
            package["version"]
            for package in fuzz_lock["package"]
            if package["name"] == "omg" and "source" not in package
        ]
        self.assertEqual(local_omg, [manifest["package"]["version"]])


def job_block(text: str, job: str) -> str:
    """Return the YAML block for `job:` up to the next top-level job key."""
    start = text.index(f"\n  {job}:")
    rest = text[start + 1 :]
    nxt = re.search(r"\n  [a-zA-Z0-9_-]+:\n", rest[1:])
    end = start + 1 + nxt.start() + 1 if nxt else len(text)
    return text[start:end]


class NativePhaseMatrixTests(unittest.TestCase):
    def setUp(self) -> None:
        self.workflow = CI_YML.read_text(encoding="utf-8")
        self.job = job_block(self.workflow, "linux-matrix")
        self.steps = dict(re.findall(
            r"^      - name: ([^\n]+)\n(.*?)(?=^      - (?:name:|uses:)|\Z)",
            self.job, re.MULTILINE | re.DOTALL,
        ))

    def test_all_five_platforms_reuse_native_targets_for_required_clippy(self) -> None:
        proof = job_block(self.workflow, "linux-clippy")
        arch = job_block(self.workflow, "linux-arch")
        self.assertIn("    needs: [quick-gate, linux-matrix, linux-arch]\n", proof)
        expected_name = '    name: "Linux (${{ matrix.platform }})"\n'
        self.assertIn(expected_name, self.job)
        self.assertIn(expected_name, arch)
        self.assertIn("        platform: [arch]\n", arch)
        for key in ("env", "container", "steps"):
            self.assertIn(f"    {key}: &native-linux-{key}\n", self.job)
            self.assertIn(f"    {key}: *native-linux-{key}\n", arch)
        platforms = ["debian", "debian-trixie", "ubuntu-2604", "fedora"]
        match = re.search(r"^        platform: \[([^\]]+)\]$", self.job, re.MULTILINE)
        self.assertIsNotNone(match)
        assert match is not None
        self.assertEqual(match.group(1).split(", "), platforms)
        self.assertIn("      max-parallel: 5\n", self.job)
        self.assertIn("      fail-fast: false\n", self.job)
        self.assertNotIn("continue-on-error", self.job)
        self.assertNotIn("exclude:", self.job)
        self.assertIn("    timeout-minutes: ${{ matrix.platform == 'ubuntu-2604' && 75 || 60 }}", self.job)
        self.assertNotIn("container:", proof)
        self.assertNotIn("strategy:", proof)
        self.assertIn("native-build-artifact.py clippy-verify", proof)
        self.assertLess(self.job.index("- name: Upload native release pair"), self.job.index("- name: Platform clippy"))
        self.assertLess(self.job.index("- name: Run serial library and binary contracts"), self.job.index("- name: Platform clippy"))
        self.assertIn("id: native-clippy", self.steps["Platform clippy"])
        self.assertIn("native-build-artifact.py clippy-record", self.job)
        self.assertIn("NATIVE_CLIPPY_OUTCOME: ${{ steps.native-clippy.outcome }}", self.job)
        self.assertIn("name: native-clippy-${{ matrix.platform }}-${{ github.run_attempt }}", self.job)
        final = job_block(self.workflow, "ci-success").split("    steps:", 1)[0]
        self.assertIn("linux-matrix", final)
        self.assertIn("linux-arch", final)
        self.assertIn("linux-clippy", final)
        self.assertIn("needs: [qemu-preflight]", job_block(self.workflow, "qemu"))
        self.assertIn("needs: [qemu-preflight, fedora-sqlite]", job_block(self.workflow, "qemu-fedora"))

    def test_native_validation_and_clippy_keep_all_existing_commands(self) -> None:
        validation = "matrix.phase == 'validation'"
        conditions = {
            "Run unit tests": validation,
            "Build release": validation + " && matrix.platform != 'ubuntu-2604'",
            "Build Ubuntu 26.04 validation binary": validation + " && matrix.platform == 'ubuntu-2604'",
            "Verify complete native APT daemon catalogue": validation + " && contains(matrix.features, 'debian')",
            "Preserve native APT catalogue proof": "always() && " + validation + " && contains(matrix.features, 'debian')",
            "Upload native release pair": validation + " && matrix.platform != 'ubuntu-2604'",
            "Test emitted shell hooks": validation + " && matrix.platform == 'fedora'",
            "Run serial library and binary contracts": validation + " && matrix.platform != 'debian-trixie' && matrix.platform != 'ubuntu-2604'",
            "Native Fedora ignored integration fixtures": validation + " && matrix.platform == 'fedora'",
            "Upload native Fedora ignored integration evidence": "always() && " + validation + " && matrix.platform == 'fedora'",
            "Prepare sandbox regression executable": validation + " && matrix.platform == 'arch'",
            "Upload sandbox regression executable": validation + " && matrix.platform == 'arch'",
            "Debian deterministic benchmark regression check": validation + " && matrix.platform == 'debian'",
            "Upload Debian benchmark artifact": validation + " && matrix.platform == 'debian'",
            "Publish Debian benchmark summary": validation + " && matrix.platform == 'debian'",
            "Verify binary": validation,
            "Upload binary": validation + " && matrix.platform == 'ubuntu-2604'",
            "Preserve compiled parser surfaces": "always() && " + validation,
            "Platform clippy": "${{ !cancelled() }}",
        }
        for name, condition in conditions.items():
            with self.subTest(step=name):
                self.assertIn(f"        if: {condition}\n", self.steps[name])
        clippy = self.steps["Platform clippy"]
        self.assertIn("cargo clippy --all-targets --no-default-features --features ${{ matrix.features }} \\\n"
                      '            "${cargo_source[@]}" --profile ', clippy)
        self.assertIn("${{ matrix.platform == 'debian' && 'dev' || 'ci' }} --locked -- -D warnings", clippy)
        self.assertIn("if [ '${{ matrix.platform }}' = debian ]; then\n", clippy)
        self.assertIn('cargo_source=(--config "$RUNNER_TEMP/omg-alpm-source/cargo-config.toml")', clippy)
        for name, command in {
            "Run unit tests": "python3 scripts/run-native-contracts.py --features ${{ matrix.features }}",
            "Run serial library and binary contracts": "--locked --no-fail-fast -- --test-threads=1",
            "Debian deterministic benchmark regression check": "cargo test --test bench_debian --no-default-features --features ${{ matrix.features }} --locked",
            "Prepare sandbox regression executable": "cargo test --lib --no-run --no-default-features --features arch,pgp,license",
        }.items():
            self.assertIn(command, self.steps[name])
        self.assertIn("--cargo-profile ${{ matrix.platform == 'debian' && 'test' || 'ci' }}", self.steps["Run unit tests"])
        serial = self.steps["Run serial library and binary contracts"]
        self.assertIn("--profile ci --locked --no-fail-fast --message-format=json", serial)
        self.assertIn("--profile ${{ matrix.platform == 'debian' && 'test' || 'ci' }}", serial)
        self.assertIn("${{ github.workspace }}/target/ci/omg", self.steps["Test emitted shell hooks"])
        self.assertIn("name: native-release-${{ matrix.platform }}-${{ github.run_attempt }}", self.steps["Upload native release pair"])
        self.assertIn("name: cli-surfaces-${{ matrix.platform }}", self.steps["Preserve compiled parser surfaces"])

    def test_fedora_installs_the_verified_alpm_source_before_cargo_metadata(self) -> None:
        name = "Prepare pinned Rust ALPM source for Fedora"
        self.assertLess(self.job.index(f"- name: {name}"), self.job.index("- name: Run unit tests"))
        prepare = self.steps[name]
        self.assertIn("if: matrix.platform == 'fedora'", prepare)
        self.assertIn('python3 scripts/check-alpm-pins.py --prepare-cargo-source "$source"', prepare)
        self.assertIn('cat "$source/cargo-config.toml"', prepare)
        self.assertIn('} >> "$config"', prepare)

    def test_native_profiles_keep_existing_compatible_cache_names(self) -> None:
        self.assertIn("          prefix-key: v2-platform-dependencies\n", self.steps["Cache Rust dependencies"])
        ubuntu = job_block(self.workflow, "ubuntu")
        cache = ubuntu.split("      - name: Setup cache\n", 1)[1].split("\n      - name:", 1)[0]
        self.assertIn('          prefix-key: "v1-ubuntu-debian"\n', cache)

    def test_cache_keeps_compatibility_hash_without_run_specific_diagnostics_or_extra_writers(self) -> None:
        cache = self.steps["Cache Rust dependencies"]
        self.assertIn("          RUSTUP_DIAGNOSTICS_DIR: \"\"\n", cache)
        self.assertIn("          ZSTD_CLEVEL: \"6\"\n", cache)
        self.assertIn("save-if: ${{ github.ref == 'refs/heads/main' && matrix.phase == 'validation' }}", cache)
        self.assertIn("shared-key: ${{ steps.cache-key.outputs.key }}", cache)
        self.assertNotIn("add-rust-environment-hash-key", cache)
        self.assertNotIn("env-vars:", cache)
        self.assertEqual(self.job.count('RUSTUP_DIAGNOSTICS_DIR: ""'), 1)
        self.assertIn("RUSTUP_DIAGNOSTICS_DIR: /tmp/rustup-diagnostics-${{ github.run_id }}-${{ github.run_attempt }}-${{ matrix.phase }}-${{ matrix.platform }}", self.job)
        self.assertIn("name: rustup-diagnostics-${{ github.run_id }}-${{ github.run_attempt }}-${{ matrix.phase }}-${{ matrix.platform }}", self.steps["Preserve Rustup diagnostics"])
        self.assertIn("path: ${{ env.RUSTUP_DIAGNOSTICS_DIR }}/", self.steps["Preserve Rustup diagnostics"])
        for platform, row in re.findall(
            r"^          - platform: (\S+)\n(.*?)(?=^          - platform:|^    container:)",
            self.job, re.MULTILINE | re.DOTALL,
        ):
            if platform in ("debian", "debian-trixie", "ubuntu-2604"):
                setup = row.split("            setup: |\n", 1)[1].split("            rust_install:", 1)[0]
                self.assertRegex(setup, r"\bzstd\b")


class QuickGateOfflineTests(unittest.TestCase):
    def test_quick_gate_does_no_network_install_and_keeps_gate_fast(self) -> None:
        text = CI_YML.read_text(encoding="utf-8")
        gate = job_block(text, "quick-gate")
        self.assertNotIn(
            "apt-get",
            gate,
            "quick-gate must not apt-install (network); "
            "shell-completion check belongs in the portable job",
        )
        self.assertNotIn(
            "shell_completion.zsh",
            gate,
            "quick-gate must not run the interactive zsh completion test",
        )
        m = re.search(r"timeout-minutes:\s*(\d+)", gate)
        if m is None:
            self.fail("quick-gate must declare timeout-minutes")
        self.assertLessEqual(
            int(m.group(1)),
            10,
            f"quick-gate timeout must stay <= 10 min, got {m.group(1)}",
        )
        self.assertNotIn("Swatinem/rust-cache", gate)
        self.assertNotIn("cargo check", gate)
        self.assertNotIn("cargo clippy", gate)
        self.assertNotIn("rust-toolchain@", gate)
        self.assertIn("components: rustfmt", job_block(text, "workflow-checks"))
        portable = job_block(text, "portable")
        self.assertIn(
            "shell_completion.zsh",
            portable,
            "portable job must own the relocated shell-completion check",
        )
        self.assertIn("uses: ./.github/actions/ubuntu-apt", portable)
        archive_setup = (CI_YML.parents[2] / ".github/actions/ubuntu-apt/setup.sh").read_text()
        self.assertIn("APT::Update::Error-Mode=any", archive_setup)
        self.assertIn(
            "timeout -k 10s 30s zsh tests/shell_completion.zsh",
            portable,
            "relocated completion check must keep its timeout bound",
        )


class UbuntuMirrorSetupTests(unittest.TestCase):
    def test_ca_bootstrap_precedes_exact_https_rewrite_and_stops_failures(self) -> None:
        from test_ubuntu_apt_setup import UbuntuAptSetup

        workflow = CI_YML.read_text(encoding="utf-8")
        matrix = job_block(workflow, "linux-matrix")
        self.assertLess(matrix.index("Configure signed Ubuntu archive before checkout"),
                        matrix.index("name: Setup environment"))
        self.assertRegex(matrix, r"uses: omg-cli/omg/\.github/actions/ubuntu-apt@[a-f0-9]{40}")
        row = matrix.split("          - platform: ubuntu-2604\n", 1)[1]
        setup = row.split("            setup: |\n", 1)[1].split("            rust_install:", 1)[0]
        install = "\n".join(line[14:] for line in setup.splitlines())
        install = install[install.index("DEBIAN_FRONTEND=noninteractive"):install.index("ldconfig -p")]
        expected_packages = [
            "ca-certificates", "curl", "git", "build-essential", "pkg-config", "sudo",
            "python3", "python3-apt", "python3-venv", "fish", "jq", "zstd",
            "libssl-dev", "libapt-pkg-dev", "clang", "cmake", "zlib1g-dev", "liblzma-dev", "libbz2-dev",
        ]
        canonical = "archive.ubuntu.com"
        alternate = "mirrors.edge.kernel.org"
        install_prefix = ["install", "-y", "--no-install-recommends"]
        http_update = ("http", canonical, ["update"])
        https_update = ("https", canonical, ["update"])
        ca_install = ("http", canonical, [*install_prefix, "ca-certificates"])
        package_install = ("https", canonical, [*install_prefix, *expected_packages])
        healthy = [http_update, ca_install, https_update, package_install]
        scenarios = [
            ("success", "", 0, healthy),
            ("success-slash", "/", 0, healthy),
            ("canonical-dns", "", 0, [
                http_update, ("http", alternate, ["update"]),
                ("http", alternate, [*install_prefix, "ca-certificates"]),
                https_update, ("https", alternate, ["update"]),
                ("https", alternate, [*install_prefix, *expected_packages]),
            ]),
            ("http-index-failure", "", 1, [http_update, ("http", alternate, ["update"])]),
            ("ca-install-failure", "", 42, healthy[:2]),
            ("https-index-failure", "", 1, [*healthy[:3], ("https", alternate, ["update"])]),
            ("package-install-failure", "", 44, healthy),
            ("missing-ca", "", 1, healthy[:2]),
            ("unknown-archive", "", 1, []),
            ("unknown-security", "", 1, []),
        ]
        helper = UbuntuAptSetup("test_dns_failure_uses_independent_mirror")
        for scenario, slash, status, expected in scenarios:
            with self.subTest(scenario=scenario), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                fixture = helper.fixture(root, ca=False, codename="resolute")
                original = fixture["source"].read_text().replace("/ubuntu/\n", "/ubuntu" + slash + "\n")
                if scenario == "unknown-archive":
                    original = original.replace("archive.ubuntu.com", "unexpected.example")
                if scenario == "unknown-security":
                    original = original.replace("security.ubuntu.com", "unexpected.example")
                fixture["source"].write_text(original)
                receipt = root / "apt.jsonl"
                apt = root / "bin/apt-get"
                apt.write_text(
                    f"#!{sys.executable}\n"
                    "import json,os,sys\nfrom pathlib import Path\n"
                    "receipt=Path(os.environ['APT_RECEIPT'])\n"
                    "sources=Path(os.environ['SOURCE_PATH']).read_text()\n"
                    "with receipt.open('a') as out:out.write(json.dumps({'args':sys.argv[1:],'sources':sources})+'\\n')\n"
                    "scenario=os.environ['APT_SCENARIO']\n"
                    "if sys.argv[-1]=='update':\n"
                    " if scenario=='canonical-dns' and 'archive.ubuntu.com' in sources:sys.exit(100)\n"
                    " if scenario=='http-index-failure' and 'URIs: http:' in sources:sys.exit(41)\n"
                    " if scenario=='https-index-failure' and 'URIs: https:' in sources:sys.exit(43)\n"
                    "elif sys.argv[-1]=='ca-certificates':\n"
                    " if scenario=='ca-install-failure':sys.exit(42)\n"
                    " if scenario!='missing-ca':Path(os.environ['CA_PATH']).write_text('fixture CA')\n"
                    "elif scenario=='package-install-failure':sys.exit(44)\n",
                    encoding="utf-8",
                )
                apt.chmod(0o755)
                fixture["script"] += "\n" + install
                for forbidden in ("Verify-Peer", "Verify-Host", "trusted=yes", "--allow-unauthenticated"):
                    self.assertNotIn(forbidden, fixture["script"])
                result = helper.execute(fixture, APT_RECEIPT=str(receipt), APT_SCENARIO=scenario)
                self.assertEqual(result.returncode, status, result.stdout + result.stderr)
                calls = [json.loads(line) for line in receipt.read_text().splitlines()] if receipt.exists() else []
                self.assertEqual(len(calls), len(expected))
                for call, (scheme, host, args) in zip(calls, expected, strict=True):
                    command = call["args"]
                    if args == ["update"]:
                        self.assertEqual(command[-1:], args)
                        self.assertIn("APT::Update::Error-Mode=any", command)
                    elif args[-1] == "ca-certificates":
                        self.assertEqual(command[-len(args):], args)
                    else:
                        self.assertEqual(command, args)
                    sources = re.sub(r"(?m)^URIs: http://(?:archive|security)\.ubuntu\.com/ubuntu/?$",
                                     f"URIs: {scheme}://{host}/ubuntu/", original)
                    self.assertEqual(call["sources"], sources)
                if not calls:
                    self.assertEqual(fixture["source"].read_text(), original)


class FedoraSetupSourceTests(unittest.TestCase):
    def test_fedora_setup_preserves_metalinks_and_fails_missing_repositories(self) -> None:
        commands: list[tuple[str, str]] = []
        for workflow in [CI_YML, CI_YML.with_name("release.yml")]:
            source = workflow.read_text(encoding="utf-8")
            matches = re.findall(r"timeout -k 10s 12m dnf(?:[^\n]*\\\n)*[^\n]*", source)
            self.assertEqual(len(matches), 1)
            commands.append((workflow.name, matches[0]))
        matrix = CI_YML.with_name("qemu-matrix.yml").read_text(encoding="utf-8")
        for encoded in re.findall(r'"setup":\s*("(?:\\.|[^"\\])*")', matrix):
            setup = json.loads(encoded)
            if "12m dnf" in setup:
                command = re.search(r"timeout -k 10s 12m dnf(?:[^\n]*\\\n)*[^\n]*", setup)
                self.assertIsNotNone(command)
                if command is not None:
                    commands.append(("qemu-matrix.yml", command.group()))
        self.assertEqual(len(commands), 4)
        for workflow, command in commands:
            with self.subTest(workflow=workflow, command=command):
                with tempfile.TemporaryDirectory() as directory:
                    root = Path(directory)
                    executable = root / "dnf"
                    executable.write_text(
                        f"#!{sys.executable}\n"
                        "import json,os,sys\n"
                        "from pathlib import Path\n"
                        "args=sys.argv[1:]\n"
                        "Path(os.environ['DNF_CALL']).write_text(json.dumps(args))\n"
                        "overrides=[arg for arg in args if arg.startswith('--setopt=') and any(name in arg for name in ('.metalink=', '.baseurl='))]\n"
                        "if overrides or '--setopt=*.skip_if_unavailable=False' not in args:\n"
                        " print('setup refused: image metalinks and fatal repository failures required',file=sys.stderr)\n"
                        " sys.exit(42)\n"
                        "if '--nogpgcheck' in args:\n"
                        " sys.exit(43)\n"
                        "disabled=[arg.split('=',1)[1] for arg in args if arg.startswith('--disable-repo=')]\n"
                        "if any(repo != 'fedora-cisco-openh264' for repo in disabled):\n"
                        " sys.exit(45)\n"
                        "if os.environ['DNF_UNAVAILABLE_REPO'] not in disabled:\n"
                        " sys.exit(44)\n",
                        encoding="utf-8",
                    )
                    executable.chmod(0o755)
                    receipt = root / "call.json"
                    for unavailable in ["fedora-cisco-openh264", "fedora", "updates"]:
                        with self.subTest(unavailable=unavailable):
                            result = subprocess.run(
                                ["bash", "-e", "-c", command],
                                cwd=root,
                                env=dict(os.environ, PATH=f"{root}:{os.environ['PATH']}",
                                         DNF_CALL=str(receipt), DNF_UNAVAILABLE_REPO=unavailable),
                                capture_output=True,
                                text=True,
                                timeout=10,
                                check=False,
                            )
                            self.assertEqual(result.returncode, 0 if unavailable == "fedora-cisco-openh264" else 44, result.stderr)
                    arguments = json.loads(receipt.read_text(encoding="utf-8"))
                    package_index = arguments.index("--setopt=install_weak_deps=False") + 1
                    expected = ["git", "clang", "cmake", "make", "perl-core", "openssl-devel", "pkgconfig", "findutils", "curl"]
                    if workflow != "release.yml":
                        expected.append("procps-ng")
                    if workflow == "ci.yml":
                        expected.extend(["python3", "zsh", "fish"])
                    elif workflow == "qemu-matrix.yml":
                        expected.extend(["python3", "fish"])
                    expected.extend(["rpm", "dnf", "sqlite", "yum-utils", "fedora-release"])
                    self.assertEqual(arguments[package_index:], expected)
                    self.assertEqual(arguments.count("install"), 1)
                    self.assertEqual(arguments.count("-y"), 1)

    def test_fedora_build_setup_keeps_mirror_policy_and_bounded_install_once(self) -> None:
        workflows = [
            CI_YML,
            CI_YML.with_name("qemu-matrix.yml"),
            CI_YML.with_name("release.yml"),
        ]
        for workflow in workflows:
            with self.subTest(workflow=workflow.name):
                source = workflow.read_text(encoding="utf-8")
                expected = 2 if workflow.name == "qemu-matrix.yml" else 1
                build_source = source
                if workflow.name == "qemu-matrix.yml":
                    build_source = "\n".join(
                        json.loads(encoded)
                        for encoded in re.findall(r'"setup":\s*("(?:\\.|[^"\\])*")', source)
                    )
                commands = re.findall(r"timeout -k 10s 12m dnf(?:[^\n]*\\\n)*[^\n]*", build_source)
                self.assertEqual(len(commands), expected)
                for command in commands:
                    self.assertEqual(command.count("--setopt='*.skip_if_unavailable=False'"), 1)
                self.assertNotIn("--setopt=fedora.metalink=", source)
                self.assertNotIn("--setopt=updates.metalink=", source)
                self.assertNotIn("--setopt=fedora.baseurl=", source)
                self.assertNotIn("--setopt=updates.baseurl=", source)
                self.assertEqual(source.count("timeout -k 10s 12m dnf"), expected)
                self.assertNotIn("dnf makecache --refresh", source)
                self.assertNotIn("--nogpgcheck", source)


    def test_fedora_fixture_provision_argv_and_failure_stop_helper(self) -> None:
        source = CI_YML.read_text(encoding="utf-8")
        step = source.split("      - name: Native Fedora ignored integration fixtures\n", 1)[1]
        step = step.split("\n      - name:", 1)[0]
        script = step.split("        run: |\n", 1)[1]
        script = "\n".join(line[10:] for line in script.splitlines())
        # Exercise provisioning, receipt accounting, and the helper gate together.
        script = "set -euo pipefail\n" + script[script.index("mkdir -p"):]
        script = script.replace("${{ matrix.features }}", "fedora,pgp,license")
        helper_source = (CI_YML.parents[2] / "scripts/run-fedora-ignored-integrations.py").read_text(encoding="utf-8")
        main = next(node for node in ast.parse(helper_source).body
                    if isinstance(node, ast.FunctionDef) and node.name == "main")
        allocation = next(index for index, node in enumerate(main.body)
                          if isinstance(node, ast.Assign) and ast.unparse(node.targets[0]) == "out")
        # Execute the helper's actual fresh-directory allocation before native RPM work.
        allocation_source = "\n".join(ast.unparse(node) for node in main.body[allocation:allocation + 2])
        self.assertIn("exist_ok=False", allocation_source)
        upload = source.split("      - name: Upload native Fedora ignored integration evidence\n", 1)[1]
        upload = upload.split("\n      - name:", 1)[0]
        serial_upload = source.split("      - name: Upload native Fedora serial libtest diagnostics\n", 1)[1]
        serial_upload = serial_upload.split("\n      - name:", 1)[0]
        for uploader, artifact, path in [
            (upload, "fedora-ignored-integrations", "${{ env.FEDORA_IGNORED_EVIDENCE_DIR }}/"),
            (serial_upload, "fedora-serial-libtest", "target/fedora-serial-libtest.jsonl"),
        ]:
            self.assertIn("        if: always() && matrix.phase == 'validation' && matrix.platform == 'fedora'\n", uploader)
            self.assertIn("uses: actions/upload-artifact@043fb46d1a93c77aae656e7c1c64a875d1fc6a0a", uploader)
            self.assertIn(f"          name: {artifact}\n", uploader)
            self.assertEqual(re.findall(r"^          path: (.+)$", uploader, re.M), [path])
            self.assertIn("          retention-days: 7\n", uploader)
            self.assertIn("          if-no-files-found: error\n", uploader)
        self.assertIn(
            "      FEDORA_IGNORED_EVIDENCE_DIR: /tmp/omg-fedora-ignored-${{ github.run_id }}-${{ github.run_attempt }}\n",
            job_block(source, "linux-matrix"),
        )
        self.assertNotIn("target/fedora-serial-libtest.jsonl", upload)
        for stale_path in ("target/fedora-ignored", "RUNNER_TEMP", "runner.temp"):
            self.assertNotIn(stale_path, step + upload)
        for dnf_exit, missing_receipt, expected_exit in [(0, False, 0), (42, False, 42), (0, True, 1)]:
            with self.subTest(dnf_exit=dnf_exit, missing_receipt=missing_receipt):
                with tempfile.TemporaryDirectory() as directory:
                    root = Path(directory)
                    cached = root / "target/fedora-ignored/fixture"
                    cached.mkdir(parents=True)
                    marker = cached / "unrelated-cache-marker"
                    marker.write_text("preserve cached evidence", encoding="utf-8")
                    evidence = root / "explicit evidence dir"
                    container_temp = root / "container default temp"
                    host_temp = root / "host default temp"
                    (root / "dnf").write_text(
                        f"#!{sys.executable}\n"
                        "import json,os,sys\n"
                        "from pathlib import Path\n"
                        "Path(os.environ['DNF_CALL']).write_text(json.dumps(sys.argv[1:]))\n"
                        "sys.exit(int(os.environ['DNF_EXIT']))\n",
                        encoding="utf-8",
                    )
                    (root / "python3").write_text(
                        f"#!{sys.executable}\n"
                        "import os,sys\nfrom pathlib import Path\nfrom types import SimpleNamespace\n"
                        "assert sys.argv[sys.argv.index('--cargo-profile')+1] == 'ci'\n"
                        "args=SimpleNamespace(evidence_dir=Path(sys.argv[sys.argv.index('--evidence-dir')+1]))\n"
                        + allocation_source + "\n"
                        "Path(os.environ['HELPER_CALL']).write_text(str(out))\n"
                        "if os.environ['MISSING_RECEIPT']=='False':(out/'receipt.json').write_text('{\"fixture\":true}\\n')\n",
                        encoding="utf-8",
                    )
                    for name in ["dnf", "python3"]:
                        (root / name).chmod(0o755)
                    receipt = root / "call.json"
                    helper = root / "helper.txt"
                    environment = dict(os.environ, PATH=f"{root}:{os.environ['PATH']}", RUNNER_TEMP=str(container_temp),
                                       RUNNER_CONTEXT_TEMP=str(host_temp), FEDORA_IGNORED_EVIDENCE_DIR=str(evidence),
                                       DNF_CALL=str(receipt), DNF_EXIT=str(dnf_exit), HELPER_CALL=str(helper),
                                       MISSING_RECEIPT=str(missing_receipt))
                    result = subprocess.run(
                        ["bash", "-e", "-c", script],
                        cwd=root,
                        env=environment,
                        capture_output=True, text=True, timeout=10, check=False,
                    )
                    self.assertEqual(result.returncode, expected_exit, result.stderr)
                    self.assertEqual(json.loads(receipt.read_text(encoding="utf-8")), [
                        "--setopt=*.skip_if_unavailable=False", "--disable-repo=fedora-cisco-openh264", "install", "-y",
                        "--setopt=install_weak_deps=False", "tree", "createrepo_c", "gnupg2",
                    ])
                    provision = json.loads((evidence / "provision.json").read_text(encoding="utf-8"))
                    self.assertEqual(provision["exit_code"], dnf_exit)
                    self.assertGreaterEqual(provision["elapsed_seconds"], 0)
                    if dnf_exit == 0:
                        fresh = evidence / "fixture"
                        self.assertEqual(helper.read_text(encoding="utf-8"), str(fresh))
                        self.assertTrue(fresh.is_dir())
                        self.assertEqual((fresh / "receipt.json").exists(), not missing_receipt)
                        if not missing_receipt:
                            self.assertGreater((fresh / "receipt.json").stat().st_size, 0)
                        repeated = subprocess.run(
                            ["bash", "-e", "-c", script], cwd=root, env=environment,
                            capture_output=True, text=True, timeout=10, check=False,
                        )
                        self.assertNotEqual(repeated.returncode, 0)
                        self.assertIn("FileExistsError", repeated.stderr)
                    else:
                        self.assertFalse(helper.exists(), "failed provisioning must stop before the helper")
                    self.assertEqual(marker.read_text(encoding="utf-8"), "preserve cached evidence")
                    self.assertFalse(container_temp.exists())
                    self.assertFalse(host_temp.exists())


class QemuConcurrencyTests(unittest.TestCase):
    def test_dispatches_are_independent_at_workflow_and_arm_job_scope(self) -> None:
        workflow = CI_YML.with_name("qemu-matrix.yml").read_text(encoding="utf-8")
        groups = re.findall(r"^ +group: (qemu-.+)$", workflow, re.MULTILINE)
        self.assertEqual(len(groups), 3)
        self.assertIn("inputs.partition", groups[0])
        for group in groups:
            self.assertIn("github.event_name == 'workflow_dispatch' && github.run_id || github.event_name", group)
            self.assertIn("github.ref", group)
            self.assertIn("github.workflow", group)

    def test_matrix_jobs_have_distinct_concurrency_groups(self) -> None:
        workflow = CI_YML.with_name("qemu-matrix.yml").read_text(encoding="utf-8")
        groups: list[str] = []
        # x64 lanes inherit parent-workflow cancellation. A reusable workflow
        # must not reuse the parent's group and cancel its own caller.
        lane = CI_YML.with_name("qemu-lane.yml").read_text(encoding="utf-8")
        self.assertNotIn("concurrency:", lane)
        self.assertIn("uses: ./.github/workflows/qemu-lane.yml", job_block(workflow, "guest"))
        for job in ["build-staged-arm", "guest-arm"]:
            block = job_block(workflow, job)
            match = re.search(r"^      group: (.+)$", block, re.MULTILINE)
            if match is None:
                self.fail(f"{job} must declare its concurrency group")
            group = match.group(1)
            self.assertNotIn(
                "github.job", group, "github.job is empty during group evaluation"
            )
            self.assertIn("github.workflow", group)
            self.assertIn("github.event_name", group)
            self.assertIn("matrix.distro", group)
            groups.append(group)
        self.assertEqual(
            len(set(groups)),
            len(groups),
            "architecture/job legs must not cancel each other",
        )


class LocalCiGateExecutesTests(unittest.TestCase):
    def test_local_ci_gate_executes_recipes_instead_of_dry_run(self) -> None:
        text = CI_YML.read_text(encoding="utf-8")
        gate = job_block(text, "workflow-checks")
        self.assertNotIn(
            "make -n",
            gate,
            "workflow checks must not use `make -n` dry-run: it never executes recipes",
        )
        self.assertRegex(
            gate,
            r"run:\s*make ci-workflow-static",
            "the first helper owner must execute static recipes",
        )
        self.assertIn('python3 -B scripts/workflow-helpers.py run --shard', gate)
        self.assertIn('--shards 2', gate)
        self.assertIn('shard: [0, 1]', gate)


class CiDeduplicationTests(unittest.TestCase):
    def test_portable_roles_keep_matching_admission_and_bounds(self) -> None:
        workflow = CI_YML.read_text(encoding="utf-8")
        admissions = []
        for role in ("portable", "portable-release"):
            with self.subTest(role=role):
                block = job_block(workflow, role)
                self.assertRegex(block, r"(?m)^    timeout-minutes: 40$")
                self.assertEqual(block.count("timeout-minutes:"), 1)
                self.assertNotIn("continue-on-error:", block)
                self.assertIn("runs-on: ubuntu-24.04", block)
                self.assertIn("needs: quick-gate", block)
                self.assertIn('toolchain: "1.95.0"', block)
                admissions.append(next(line for line in block.splitlines() if line.startswith("    if:")))
        self.assertEqual(admissions[0], admissions[1])
        gate = job_block(workflow, "ci-success")
        needs = next(line for line in gate.splitlines() if line.startswith("    needs:"))
        self.assertIn("portable-release", needs.split("[", 1)[1].split("]", 1)[0].split(", "))
        self.assertIn("PORTABLE_RELEASE: ${{ needs.portable-release.result }}", gate)

    def test_workflow_checks_execute_shared_checks_only_once(self) -> None:
        gate = job_block(CI_YML.read_text(encoding="utf-8"), "workflow-checks")
        self.assertEqual(gate.count("run: make ci-workflow-static"), 1)
        self.assertEqual(gate.count('python3 -B scripts/workflow-helpers.py run --shard'), 1)
        self.assertIn('--static-complete --worker-checks --privileged-receipt', gate)
        result = subprocess.run(
            ["make", "--no-print-directory", "--dry-run", "ci-workflow-quick"],
            cwd=CI_YML.parents[2],
            capture_output=True,
            text=True,
            timeout=10,
            check=True,
        )
        for command in [
            "cargo fmt --all -- --check",
            "python3 -B scripts/workflow-helpers.py run --static-complete",
            "./scripts/test-release-smoke.sh",
            "./scripts/test-qa-file-issue.sh",
            "./scripts/test-qa-audit.sh",
            "./scripts/test-qa-open-pr.sh",
        ]:
            with self.subTest(command=command):
                self.assertNotIn(command, gate)
                self.assertEqual(result.stdout.count(command), 1)
        self.assertNotIn("run: make check-shell-syntax", gate)
        self.assertEqual(result.stdout.count("bash -n"), 1)
        self.assertNotIn("cargo check", result.stdout)
        self.assertNotIn("cargo clippy", result.stdout)

    def test_helper_manifest_keeps_every_former_python_selection(self) -> None:
        import importlib.util

        driver = CI_YML.parents[2] / 'scripts/workflow-helpers.py'
        spec = importlib.util.spec_from_file_location('gate_helper_driver', driver)
        helpers = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(helpers)
        explicit = (
            'test_benchmark_records.py', 'test_terminal_update_notice.py', 'test_audit_repair_shell.py',
            'test_changelog_workflow_security.py', 'test_ci_config_path_security.py',
            'test_container_path_security.py', 'test_daemon_path_security.py', 'test_shell_backup_safety.py',
        )
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'scripts').mkdir(); (root / 'tests').mkdir()
            paths = ['scripts/test_gate_owned.py', 'tests/test_qemu_gate_owned.py'] + ['tests/' + name for name in explicit]
            for path in paths:
                (root / path).write_text('import unittest\nclass Owned(unittest.TestCase):\n def test_owned(self): pass\n')
            manifest = helpers.discover(root)
            self.assertEqual({row['path'] for row in manifest}, set(paths))
            selected = [identity for shard in range(2) for row in helpers.selection(manifest, shard, 2)
                        for identity in row['identities']]
            self.assertEqual(len(selected), len(set(selected)))
            self.assertEqual(set(selected), {identity for row in manifest for identity in row['identities']})

    def test_portable_keeps_tests_and_lints_without_repeating_gate_compilation(
        self,
    ) -> None:
        portable = job_block(CI_YML.read_text(encoding="utf-8"), "portable")
        self.assertIn("needs: quick-gate", portable)
        fuzz = "cargo check --manifest-path fuzz/Cargo.toml --all-targets --locked"
        self.assertEqual(portable.count("cargo check"), 1)
        self.assertIn(fuzz, portable)
        self.assertIn("CARGO_TARGET_DIR: ${{ github.workspace }}/target", portable)
        self.assertIn("cargo clippy --all-targets", portable)
        self.assertIn("--features debian-pure", portable)
        self.assertIn("OMG_PORTABLE_CARGO_PROFILE: ci\n", portable)
        self.assertNotIn("OMG_PORTABLE_CLIPPY_PROFILE", portable)
        lint = portable.split("- name: Clippy\n", 1)[1].split(
            "- name: Verify Node authentication fails closed without PGP\n", 1
        )[0]
        self.assertEqual(lint.count('--profile "$OMG_PORTABLE_CARGO_PROFILE"'), 2)
        self.assertEqual(lint.count("--locked -- -D warnings"), 2)
        self.assertIn("python3 scripts/run-native-contracts.py --features pgp,license", portable)
        makefile = (CI_YML.parents[2] / "Makefile").read_text(encoding="utf-8")
        self.assertIn(
            fuzz,
            makefile,
        )

    def test_local_quick_retains_compilation_and_shared_checks(self) -> None:
        result = subprocess.run(
            ["make", "--no-print-directory", "--dry-run", "ci-local-quick"],
            cwd=CI_YML.parents[2], capture_output=True, text=True, check=True,
        )
        for command in (
            "cargo fmt --all -- --check",
            "cargo check --all-targets --no-default-features --features pgp,license --locked",
            "cargo check --manifest-path fuzz/Cargo.toml --all-targets --locked",
            "python3 -B scripts/workflow-helpers.py run --static-complete",
        ):
            self.assertEqual(result.stdout.count(command), 1, command)

    def test_workflow_recipe_executes_checks_and_propagates_failure(self) -> None:
        commands = [
            ["cargo", "fmt", "--all", "--", "--check"],
            ["./scripts/test-release-smoke.sh"],
            ["./scripts/test-qa-file-issue.sh"],
            ["./scripts/test-qa-audit.sh"],
            ["./scripts/test-qa-open-pr.sh"],
            ["python3", "-B", "scripts/workflow-helpers.py", "run", "--static-complete"],
        ]
        for failed in range(len(commands) + 1):
            with self.subTest(failed=failed), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                (root / "Makefile").write_bytes((CI_YML.parents[2] / "Makefile").read_bytes())
                (root / "scripts").mkdir()
                for name in ("install.sh", "benchmark-hyperfine.sh", "scripts/probe.sh"):
                    (root / name).write_text("exit 99\n", encoding="utf-8")
                runner = root / "record.py"
                runner.write_text(
                    "import json, os, pathlib, sys\n"
                    "log = pathlib.Path(os.environ['CHECK_LOG'])\n"
                    "rows = log.read_text().splitlines() if log.exists() else []\n"
                    "with log.open('a') as out: out.write(json.dumps(sys.argv[1:]) + '\\n')\n"
                    "sys.exit(17 if len(rows) + 1 == int(os.environ['FAIL_CHECK']) else 0)\n",
                    encoding="utf-8",
                )
                for command in ("cargo", "python3"):
                    stub = root / (command + (".cmd" if os.name == "nt" else ""))
                    if os.name == "nt":
                        content = f'@"{sys.executable}" "{runner}" {command} %*\n'
                    else:
                        content = f'#!/bin/sh\nexec "{sys.executable}" "{runner}" {command} "$@"\n'
                    stub.write_text(content, encoding="utf-8")
                    stub.chmod(0o755)
                for command in ("test-release-smoke.sh", "test-qa-file-issue.sh", "test-qa-audit.sh", "test-qa-open-pr.sh"):
                    stub = root / "scripts" / command
                    stub.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{runner}" ./scripts/{command} "$@"\n', encoding="utf-8")
                    stub.chmod(0o755)
                log = root / "checks.jsonl"
                make = ["make", "--no-print-directory", "ci-workflow-quick"]
                if os.name == "nt":
                    make.append("SHELL=C:/Program Files/Git/bin/bash.exe")
                result = subprocess.run(
                    make, cwd=root,
                    env=dict(os.environ, PATH=str(root) + os.pathsep + os.environ["PATH"],
                             CHECK_LOG=str(log), FAIL_CHECK=str(failed)),
                    capture_output=True, text=True, timeout=15,
                )
                self.assertEqual(result.returncode == 0, failed == 0, result.stderr)
                self.assertTrue(log.exists(), result.stderr)
                recorded = [json.loads(line) for line in log.read_text().splitlines()]
                self.assertEqual(recorded, commands[:failed or len(commands)])

    def test_arch_combination_has_one_platform_lane(self) -> None:
        text = CI_YML.read_text(encoding="utf-8")
        linux = job_block(text, "linux-matrix")
        arch = job_block(text, "linux-arch")
        intersections = job_block(text, "feature-intersections")
        self.assertIn("features: arch,pgp,license", arch)
        self.assertIn("steps: *native-linux-steps", arch)
        self.assertNotIn("features: arch,pgp,license", linux)
        self.assertIn("cargo clippy --all-targets", linux)
        self.assertIn("python3 scripts/run-native-contracts.py --features ${{ matrix.features }}", linux)
        self.assertNotIn("features: arch,pgp,license", intersections)
        self.assertIn("features: debian,pgp\n", intersections)
        self.assertIn("cargo check --all-targets", intersections)


class ShellSyntaxGateTests(unittest.TestCase):
    def test_gate_checks_every_file_without_executing_scripts(self) -> None:
        makefile = CI_YML.parents[2] / "Makefile"
        scripts = [
            "install.sh",
            "benchmark-hyperfine.sh",
            "scripts/last.sh",
        ]
        for broken in [None, *scripts]:
            with (
                self.subTest(broken=broken),
                tempfile.TemporaryDirectory() as directory,
            ):
                root = Path(directory)
                (root / "scripts").mkdir()
                for name in scripts:
                    content = (
                        "if then\n" if name == broken else "touch should-not-run\n"
                    )
                    (root / name).write_text(content, encoding="utf-8")
                result = subprocess.run(
                    [
                        "make",
                        "--no-print-directory",
                        "-f",
                        str(makefile),
                        "check-shell-syntax",
                    ],
                    cwd=root,
                    capture_output=True,
                    text=True,
                    timeout=10,
                    check=False,
                )
                if broken is None:
                    self.assertEqual(result.returncode, 0, result.stderr)
                else:
                    self.assertNotEqual(result.returncode, 0, f"gate ignored {broken}")
                    self.assertIn(broken, result.stderr)
                self.assertFalse((root / "should-not-run").exists())


class OwnerInventoryError(AssertionError):
    pass


class NormalPrOriginalOwners(unittest.TestCase):
    EXPECTED = {
        "portable": [
            ["cargo", "test", "--test", "distro_override", "--no-default-features",
             "--features", "pgp,license", "--locked", "--profile", "$OMG_PORTABLE_CARGO_PROFILE"],
            ["cargo", "test", "--doc", "--no-default-features", "--features",
             "pgp,license", "--locked", "--profile", "$OMG_PORTABLE_CARGO_PROFILE"],
        ],
        "portable-release": [
            ["cargo", "test", "--release", "--test", "distro_override",
             "--no-default-features", "--features", "pgp,license", "--locked"],
        ],
    }

    @classmethod
    def owners(cls, text: str) -> dict[str, list[tuple[str, str, list[str]]]]:
        import shlex

        owners: dict[str, list[tuple[str, str, list[str]]]] = {}
        for job, expected in cls.EXPECTED.items():
            try:
                block = job_block(text, job)
            except ValueError as error:
                raise OwnerInventoryError("Missing required owner job: " + job) from error
            steps = re.split(r"(?=^      - )", block, flags=re.M)
            commands: list[tuple[str, str, list[str]]] = []
            for step in steps:
                run = re.search(r"^        run: (cargo .+)$", step, re.M)
                if not run:
                    continue
                argv = shlex.split(run[1])
                if "--doc" in argv or (
                    "--test" in argv
                    and argv[argv.index("--test") + 1] == "distro_override"
                ):
                    if re.search(r"^        (if:|continue-on-error:)", step, re.M):
                        raise OwnerInventoryError("Owner has independent conditional/error suppression")
                    commands.append((step, run[1], argv))
            if [argv for _, _, argv in commands] != expected:
                raise OwnerInventoryError("Missing/duplicate/changed original owner inventory: " + job)
            owners[job] = commands
        return owners

    def test_selected_original_owners_execute_literal_argv_and_stop_each_failure(self) -> None:
        owners = self.owners(CI_YML.read_text(encoding="utf-8"))
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            record = root / "record.py"
            record.write_text(
                'import json,os,pathlib,sys\n'
                'p=pathlib.Path(os.environ["OWNER_LOG"])\n'
                'rows=p.read_text().splitlines() if p.exists() else []\n'
                'with p.open("a") as f:f.write(json.dumps(["cargo"]+sys.argv[1:])+"\\n")\n'
                'sys.exit(23 if len(rows)+1==int(os.environ["FAIL_OWNER"]) else 0)\n',
                encoding="utf-8",
            )
            cargo = root / "cargo"
            cargo.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{record}" "$@"\n', encoding="utf-8")
            cargo.chmod(0o755)
            log = root / "rows.jsonl"
            bash = "C:/Program Files/Git/bin/bash.exe" if os.name == "nt" else "bash"
            for job in ("portable", "portable-release"):
                commands = owners[job]
                expected = [
                    ["ci" if arg == "$OMG_PORTABLE_CARGO_PROFILE" else arg for arg in argv]
                    for argv in self.EXPECTED[job]
                ]
                for failed in range(len(commands) + 1):
                    with self.subTest(job=job, failed=failed):
                        log.unlink(missing_ok=True)
                        result = subprocess.run(
                            [bash, "-e", "-c", "\n".join(x[1] for x in commands)],
                            env=dict(os.environ, PATH=str(root) + os.pathsep + os.environ["PATH"],
                                     OWNER_LOG=str(log), FAIL_OWNER=str(failed),
                                     OMG_PORTABLE_CARGO_PROFILE="ci"),
                            capture_output=True, timeout=10,
                        )
                        self.assertEqual(result.returncode, 0 if failed == 0 else 23, result.stderr)
                        self.assertEqual([json.loads(x) for x in log.read_text().splitlines()],
                                         expected[:failed or len(commands)])

    def test_missing_each_named_owner_refuses_even_when_other_owners_succeed(self) -> None:
        text = CI_YML.read_text(encoding="utf-8")
        for job, commands in self.owners(text).items():
            with self.subTest(omitted=job), self.assertRaises(OwnerInventoryError):
                self.owners(text.replace(job_block(text, job), "", 1))
            for step, _, _ in commands:
                with self.subTest(omitted=step.splitlines()[0]), self.assertRaises(OwnerInventoryError):
                    self.owners(text.replace(step, "", 1))

    def test_original_source_paths_select_normal_pr_owner_using_real_git_diff(self) -> None:
        import importlib.util

        spec = importlib.util.spec_from_file_location(
            "actual_scope", Path(__file__).with_name("ci-change-scope.py")
        )
        assert spec is not None and spec.loader is not None
        scope = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(scope)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)

            def git(*args: str) -> str:
                return subprocess.check_output(
                    [
                        "git", "-c", "maintenance.auto=false", "-c", "gc.auto=0",
                        "-c", "user.name=Owner Fixture", "-c",
                        "user.email=fixture@example.invalid", *args,
                    ],
                    cwd=root,
                ).decode().strip()

            git("init", "-q")
            (root / "README.md").write_text("base", encoding="utf-8")
            git("add", ".")
            git("commit", "-qm", "baseline")
            base = git("rev-parse", "HEAD")
            for name, expected in [
                ("tests/distro_override.rs", True),
                ("src/core/env/distro.rs", True),
                ("src/core/client.rs", True),
                ("src/core/sudoloop.rs", True),
                ("src/cli/tea/mod.rs", True),
                ("README.md", False),
            ]:
                with self.subTest(path=name):
                    git("checkout", "-q", "--detach", base)
                    path = root / name
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_text("changed", encoding="utf-8")
                    git("add", ".")
                    git("commit", "-qm", name)
                    event = {
                        "pull_request": {
                            "base": {"sha": base},
                            "head": {"sha": git("rev-parse", "HEAD")},
                        }
                    }
                    self.assertEqual(scope.changed_paths(event, root), [name])
                    self.assertEqual(
                        scope.classify_scope("pull_request", event, root),
                        (expected, expected, False),
                    )


if __name__ == "__main__":
    unittest.main()
