from __future__ import annotations

import json
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile
import unittest


CHECKER = Path(__file__).with_name("check-perf-regression.py").resolve()


def run_gate(
    *,
    baseline_search_ms: float,
    baseline_speedup: str | None,
    current_search_ms: float,
    current_pacman_ms: float | None,
    daemon_command: str = "OMG (Daemon)",
    current_search_stddev_ms: float | None = None,
    current_pacman_stddev_ms: float | None = None,
    search_samples: int | None = None,
    pacman_samples: int | None = None,
    baseline_status_ms: float | None = None,
    current_status_ms: float | None = None,
    current_status_stddev_ms: float | None = None,
    status_samples: int | None = None,
    search_overrides: dict[str, object] | None = None,
    extra_result: dict[str, object] | None = None,
) -> subprocess.CompletedProcess[str]:
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        (root / "benchmarks").mkdir()
        (root / "benchmark_results").mkdir()

        baseline: dict[str, object] = {"search_ms": baseline_search_ms}
        if baseline_speedup is not None:
            baseline["speedup"] = baseline_speedup
        if baseline_status_ms is not None:
            baseline["status_ms"] = baseline_status_ms
        (root / "benchmarks" / "summary.json").write_text(
            json.dumps(baseline), encoding="utf-8"
        )

        search_result: dict[str, object] = {
            "command": daemon_command,
            "mean": current_search_ms / 1000,
        }
        if current_search_stddev_ms is not None:
            search_result["stddev"] = current_search_stddev_ms / 1000
        if search_samples is not None:
            search_result["times"] = [current_search_ms / 1000] * search_samples
        if search_overrides is not None:
            search_result.update(search_overrides)
        results: list[dict[str, object]] = [search_result]
        if current_pacman_ms is not None:
            pacman_result: dict[str, object] = {
                "command": "pacman",
                "mean": current_pacman_ms / 1000,
            }
            if current_pacman_stddev_ms is not None:
                pacman_result["stddev"] = current_pacman_stddev_ms / 1000
            if pacman_samples is not None:
                pacman_result["times"] = [current_pacman_ms / 1000] * pacman_samples
            results.append(pacman_result)
        if extra_result is not None:
            results.append(extra_result)
        (root / "benchmark_results" / "search.json").write_text(
            json.dumps({"results": results}), encoding="utf-8"
        )
        if current_status_ms is not None:
            status_result: dict[str, object] = {
                "command": daemon_command,
                "mean": current_status_ms / 1000,
            }
            if current_status_stddev_ms is not None:
                status_result["stddev"] = current_status_stddev_ms / 1000
            if status_samples is not None:
                status_result["times"] = [current_status_ms / 1000] * status_samples
            (root / "benchmark_results" / "status.json").write_text(
                json.dumps({"results": [status_result]}), encoding="utf-8"
            )

        environment = os.environ.copy()
        environment.pop("OMG_PERF_THRESHOLD", None)
        return subprocess.run(
            [sys.executable, str(CHECKER)],
            cwd=root,
            env=environment,
            capture_output=True,
            text=True,
            check=False,
        )


class PerformanceRegressionGateTests(unittest.TestCase):
    def test_documented_verification_command_requires_a_baseline(self) -> None:
        guide = CHECKER.with_name("README.md").read_text(encoding="utf-8")
        row = next(line for line in guide.splitlines()
                   if line.startswith("| [check-perf-regression.py]"))
        command = shlex.split(row.split("`")[1])
        self.assertIn("python3", command)
        executable = command.index("python3")
        environment = {**os.environ, "OMG_PERF_REQUIRE_BASELINE": ""}
        environment.update(token.split("=", 1) for token in command[:executable])
        self.assertEqual(command[executable + 1], "scripts/check-perf-regression.py")
        with tempfile.TemporaryDirectory() as directory:
            result = subprocess.run([sys.executable, str(CHECKER), *command[executable + 2:]],
                                    cwd=directory, env=environment, capture_output=True, text=True)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("required baseline missing", result.stdout)

    def test_missing_baseline_only_skips_optional_local_checks(self) -> None:
        workflow = CHECKER.parents[1] / ".github/workflows/benchmark.yml"
        step = workflow.read_text(encoding="utf-8").split("name: Performance Regression Gate\n")[1]
        self.assertIn('OMG_PERF_REQUIRE_BASELINE: "1"', step.split("\n      - name:")[0])
        with tempfile.TemporaryDirectory() as directory:
            for flag, expected in [("1", 1), ("", 0)]:
                with self.subTest(flag=flag):
                    result = subprocess.run([sys.executable, str(CHECKER)], cwd=directory,
                                            env={**os.environ, "OMG_PERF_REQUIRE_BASELINE": flag},
                                            capture_output=True, text=True)
                    self.assertEqual(result.returncode, expected, result.stdout + result.stderr)

    def test_unreadable_search_json_uses_valid_legacy_measurement(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "benchmarks").mkdir()
            (root / "benchmarks/summary.json").write_text('{"search_ms": 5}', encoding="utf-8")
            (root / "benchmark_results.json").write_bytes(b"\xff")
            (root / "benchmark_report.md").write_text("| search | 5 ms |\n", encoding="utf-8")
            result = subprocess.run([sys.executable, str(CHECKER)], cwd=root,
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn("Current Search: 5.0ms", result.stdout)

    def test_out_of_range_baseline_reports_invalid_input_without_traceback(self) -> None:
        result = run_gate(
            baseline_search_ms=10**400,
            baseline_speedup=None,
            current_search_ms=9.4,
            current_pacman_ms=None,
        )

        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("Invalid baseline search time", result.stdout)
        self.assertNotIn("Traceback", result.stderr)

    def test_fast_search_requires_successful_exit_codes_when_reported(self) -> None:
        for codes, expected in (([0, 0], 0), ([0, 1], 1), ([0], 1), ([False, 0], 1), (None, 1)):
            with self.subTest(codes=codes):
                result = run_gate(
                    baseline_search_ms=5,
                    baseline_speedup=None,
                    current_search_ms=1,
                    current_pacman_ms=None,
                    search_samples=2,
                    search_overrides={"exit_codes": codes},
                )
                self.assertEqual(result.returncode, expected, result.stdout + result.stderr)
                if expected:
                    self.assertIn("exit codes", result.stderr)
                self.assertNotIn("Traceback", result.stderr)

    def test_first_success_cannot_mask_another_failed_measurement(self) -> None:
        for command in ("OMG", "OMG (Daemon)", "pacman"):
            with self.subTest(command=command):
                result = run_gate(
                    baseline_search_ms=5,
                    baseline_speedup=None,
                    current_search_ms=1,
                    current_pacman_ms=2,
                    daemon_command="OMG",
                    extra_result={"command": command, "times": [0.001], "exit_codes": [1]},
                )
                self.assertEqual(result.returncode, 1)
                self.assertIn("duplicate measurements", result.stderr)

    def test_malformed_variance_cannot_hide_an_absolute_regression(self) -> None:
        for evidence in ({"stddev": 1e308}, {"stddev": 0.02, "times": ["invalid"] * 15}):
            with self.subTest(evidence=evidence):
                result = run_gate(
                    baseline_search_ms=6.4,
                    baseline_speedup=None,
                    current_search_ms=9.4,
                    current_pacman_ms=None,
                    search_samples=15,
                    search_overrides=evidence,
                )

                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertIn("PERFORMANCE REGRESSION DETECTED", result.stdout)

    def test_shared_runner_slowdown_passes_when_control_ratio_is_stable(self) -> None:
        result = run_gate(
            baseline_search_ms=6.4,
            baseline_speedup="29.4x",
            current_search_ms=9.4,
            current_pacman_ms=219.0,
        )

        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("runner noise", result.stdout)

    def test_borderline_ratio_with_observed_variance_is_not_credible(self) -> None:
        result = run_gate(
            baseline_search_ms=6.4,
            baseline_speedup="29.4x",
            current_search_ms=10.158,
            current_pacman_ms=220.7,
            current_search_stddev_ms=0.8,
            current_pacman_stddev_ms=1.8,
            search_samples=15,
            pacman_samples=13,
        )

        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("measurement uncertainty", result.stdout)

    def test_broad_short_command_slowdown_passes_matched_control(self) -> None:
        result = run_gate(
            baseline_search_ms=6.4,
            baseline_speedup="29.4x",
            baseline_status_ms=6.3,
            current_search_ms=11.488,
            current_pacman_ms=237.212,
            current_status_ms=10.719,
            current_search_stddev_ms=0.802,
            current_pacman_stddev_ms=1.435,
            current_status_stddev_ms=0.736,
            search_samples=15,
            pacman_samples=12,
            status_samples=15,
        )

        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("matched status control", result.stdout)

    def test_search_specific_regression_fails_against_control_ratio(self) -> None:
        result = run_gate(
            baseline_search_ms=6.4,
            baseline_speedup="29.4x",
            baseline_status_ms=6.3,
            current_search_ms=12.0,
            current_pacman_ms=180.0,
            current_status_ms=6.5,
            current_search_stddev_ms=0.1,
            current_pacman_stddev_ms=1.0,
            current_status_stddev_ms=0.1,
            search_samples=15,
            pacman_samples=13,
            status_samples=15,
        )

        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("PERFORMANCE REGRESSION DETECTED", result.stdout)

    def test_missing_control_falls_back_to_absolute_regression(self) -> None:
        result = run_gate(
            baseline_search_ms=6.4,
            baseline_speedup="29.4x",
            current_search_ms=9.4,
            current_pacman_ms=None,
        )

        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)

    def test_stable_absolute_time_passes_without_a_control(self) -> None:
        result = run_gate(
            baseline_search_ms=6.4,
            baseline_speedup=None,
            current_search_ms=7.0,
            current_pacman_ms=None,
        )

        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_current_omg_label_is_accepted(self) -> None:
        result = run_gate(
            baseline_search_ms=6.4,
            baseline_speedup="29.4x",
            current_search_ms=7.0,
            current_pacman_ms=219.0,
            daemon_command="OMG",
        )

        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
