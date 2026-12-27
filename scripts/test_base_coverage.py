"""Refuse source/run/artifact substitution before coverage comparison."""
from contextlib import redirect_stderr
import copy
from datetime import datetime, timedelta
import io
import json
import os
import sys
import subprocess
import tempfile
import time
import importlib.util
from pathlib import Path
import unittest
import textwrap
from unittest.mock import call, patch

SPEC = importlib.util.spec_from_file_location(
    "base_coverage", Path(__file__).with_name("require-base-coverage.py"))
coverage = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(coverage)
SHA = "a" * 40


class BaseCoverageTests(unittest.TestCase):
    def run_fixture(self):
        return {"id": 101, "head_sha": SHA, "event": "push", "head_branch": "main",
                "path": coverage.WORKFLOW, "workflow_id": 123,
                "repository": {"full_name": coverage.REPOSITORY},
                "status": "completed", "conclusion": "success"}

    def artifact_fixture(self):
        return {"id": 102, "name": "coverage-lcov", "expired": False,
                "workflow_run": {"id": 101, "head_sha": SHA}}

    def test_exact_base_is_acquired_after_multi_commit_push_into_shallow_checkout(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); origin = root / "origin"; origin.mkdir()
            def git(*args):
                return subprocess.check_output(["git", "-c", "maintenance.auto=false", "-c", "gc.auto=0", *args], stderr=subprocess.DEVNULL).decode().strip()
            git("-C", str(origin), "init")
            (origin / "source.rs").write_text("fn baseline() {}\n")
            git("-C", str(origin), "add", ".")
            git("-C", str(origin), "-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "-m", "base")
            base = git("-C", str(origin), "rev-parse", "HEAD")
            for index in range(3):
                (origin / "sequence.txt").write_text(str(index)); git("-C", str(origin), "add", ".")
                git("-C", str(origin), "-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "-m", str(index))
            shallow = root / "shallow"; git("clone", "--depth", "2", origin.as_uri(), str(shallow))
            self.assertNotEqual(subprocess.run(["git", "-C", str(shallow), "cat-file", "-e", base + "^{commit}"], capture_output=True).returncode, 0)
            acquire = getattr(coverage, "ensure_source_commit", None)
            self.assertIsNotNone(acquire, "Exact source acquisition must handle a pushed base outside depth2")
            acquire(shallow, base)
            self.assertEqual(git("-C", str(shallow), "show", base + ":source.rs"), "fn baseline() {}")

    def test_exact_base_run(self):
        coverage.validate_run(self.run_fixture(), SHA, "push", 123, base=True)

    def test_wrong_or_failed_base_is_refused(self):
        for key, value in [("head_sha", "b" * 40), ("event", "pull_request"),
                           ("head_branch", "feature"), ("path", "other.yml"),
                           ("workflow_id", 999), ("repository", {"full_name": "fork/omg"}),
                           ("status", "in_progress"), ("conclusion", "failure")]:
            run = self.run_fixture()
            run[key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                coverage.validate_run(run, SHA, "push", 123, base=True)

    def test_waits_for_the_exact_running_main_baseline(self):
        completed = self.run_fixture()
        pending = dict(completed, status="in_progress", conclusion=None)
        with patch.object(coverage, "api", side_effect=[
                {"workflow_runs": [pending]}, {"workflow_runs": [completed]}]) as request:
            with patch.object(time, "monotonic", side_effect=[0, 260, 270]), patch.object(time, "sleep") as sleep:
                self.assertEqual(coverage.successful_base_run(SHA, 123), completed)
        sleep.assert_called_once()
        endpoint = request.call_args.args[0]
        self.assertIn(f"head_sha={SHA}", endpoint)
        self.assertIn("branch=main", endpoint)
        self.assertIn("event=push", endpoint)

    def test_does_not_wait_for_missing_failed_or_substituted_baseline(self):
        failed = dict(self.run_fixture(), conclusion="failure")
        pending = dict(self.run_fixture(), status="queued", conclusion=None)
        for runs in ([], [failed], [dict(pending, head_sha="b" * 40)],
                     [dict(pending, head_branch="feature")]):
            with self.subTest(runs=runs), patch.object(coverage, "api", return_value={"workflow_runs": runs}):
                with patch.object(time, "sleep") as sleep, self.assertRaises(ValueError):
                    coverage.successful_base_run(SHA, 123)
                sleep.assert_not_called()

    def test_wait_for_running_baseline_is_bounded(self):
        pending = dict(self.run_fixture(), status="in_progress", conclusion=None)
        with patch.object(coverage, "api", return_value={"workflow_runs": [pending]}):
            with patch.object(time, "monotonic", side_effect=[0, 1000]), \
                    patch.object(time, "sleep") as sleep, self.assertRaises(TimeoutError):
                coverage.successful_base_run(SHA, 123)
            sleep.assert_not_called()

    def test_baseline_wait_deadline_prevents_another_request(self):
        completed = self.run_fixture()
        pending = dict(completed, status="queued", conclusion=None)
        with patch.object(coverage, "api", side_effect=[
                {"workflow_runs": [pending]}, {"workflow_runs": [completed]}]) as request:
            with patch.object(time, "monotonic", side_effect=[0, 299, 300]), \
                    patch.object(time, "sleep") as sleep, self.assertRaises(TimeoutError):
                coverage.successful_base_run(SHA, 123)
        sleep.assert_called_once_with(1)
        self.assertEqual(request.call_count, 1)

    def test_baseline_request_timeout_respects_remaining_budget(self):
        completed = self.run_fixture()
        pending = dict(completed, status="queued", conclusion=None)
        with patch.object(coverage, "api", side_effect=[
                {"workflow_runs": [pending]}, {"workflow_runs": [completed]}]) as request:
            with patch.object(time, "monotonic", side_effect=[0, 285, 295]), patch.object(time, "sleep"):
                self.assertEqual(coverage.successful_base_run(SHA, 123), completed)
        self.assertEqual(request.call_args.kwargs.get("timeout"), 5)

    def test_current_run_can_be_in_progress_while_its_result_job_executes(self):
        run = self.run_fixture()
        run.update(event="pull_request", head_branch="feature", status="in_progress", conclusion=None)
        coverage.validate_run(run, SHA, "pull_request", 123)

    def test_current_job_cannot_admit_a_newer_consumer_attempt(self):
        with tempfile.TemporaryDirectory() as directory:
            event = Path(directory) / "event.json"
            event.write_text(json.dumps({"before": "b" * 40}))
            environment = {"GITHUB_REPOSITORY": coverage.REPOSITORY, "GITHUB_EVENT_NAME": "push",
                           "GITHUB_EVENT_PATH": str(event), "GITHUB_SHA": SHA,
                           "GITHUB_RUN_ID": "101", "GITHUB_RUN_ATTEMPT": "2"}
            with patch.object(coverage.os, "environ", {**os.environ, **environment}), patch.object(coverage, "ensure_source_commit"):
                with patch.object(coverage, "api", return_value={"id": 101, "run_attempt": 3}):
                    with self.assertRaisesRegex(ValueError, "Current coverage run attempt no longer matches"):
                        coverage.main()

    def test_regions_require_the_same_exact_run_and_commit(self):
        artifact = self.artifact_fixture()
        artifact["name"] = "coverage-regions"
        self.assertEqual(coverage.validate_artifact([artifact], 101, SHA, "coverage-regions"), artifact)
        with self.assertRaises(ValueError):
            coverage.validate_artifact([artifact], 101, "b" * 40, "coverage-regions")
        with self.assertRaises(ValueError):
            coverage.validate_artifact([artifact], 101, SHA)
        artifact["expired"] = True
        with self.assertRaises(ValueError):
            coverage.validate_artifact([artifact], 101, SHA, "coverage-regions")

    def test_exact_artifact(self):
        artifact = self.artifact_fixture()
        self.assertEqual(coverage.validate_artifact([artifact], 101, SHA), artifact)

    def test_missing_duplicate_expired_or_substituted_artifact_is_refused(self):
        artifact = self.artifact_fixture()
        bad = [[], [artifact, artifact]]
        for key, value in [("expired", True), ("expired", None), ("name", "wrong"),
                           ("workflow_run", {"id": 999, "head_sha": SHA}),
                           ("workflow_run", {"id": 101, "head_sha": "b" * 40})]:
            altered = copy.deepcopy(artifact)
            altered[key] = value
            bad.append([altered])
        for artifacts in bad:
            with self.subTest(artifacts=artifacts), self.assertRaises(ValueError):
                coverage.validate_artifact(artifacts, 101, SHA)

    def test_exact_event_commits(self):
        base, head = "a" * 40, "b" * 40
        self.assertEqual(coverage.identities("pull_request", {
            "pull_request": {"base": {"sha": base}, "head": {"sha": head}}}, "c" * 40),
            (base, head))
        self.assertEqual(coverage.identities("merge_group", {
            "merge_group": {"base_sha": base, "head_sha": head}}, head), (base, head))
        self.assertEqual(coverage.identities("push", {"before": base}, head), (base, head))

    def test_missing_invalid_or_initial_commit_is_refused(self):
        for value in (None, "", "0" * 40, "main", "a" * 39, "A" * 40):
            with self.subTest(value=value), self.assertRaises(ValueError):
                coverage.sha(value)
        with self.assertRaises(ValueError):
            coverage.identities("schedule", {}, SHA)

    def test_resolve_base_run_falls_back_to_first_parent_when_exact_base_failed(self):
        parent_sha = "b" * 40
        parent_run = dict(self.run_fixture(), id=99, head_sha=parent_sha)
        def lookup(commit, workflow_id):
            if commit == SHA:
                raise ValueError("No successful main coverage run for the exact base commit")
            if commit == parent_sha:
                return parent_run
            raise AssertionError(f"Unexpected commit lookup: {commit}")
        with patch.object(coverage, "successful_base_run", side_effect=lookup), \
                patch.object(coverage, "first_parent", return_value=parent_sha):
            resolved_sha, resolved_run = coverage.resolve_base_run(Path.cwd(), SHA, 123)
        self.assertEqual(resolved_sha, parent_sha)
        self.assertEqual(resolved_run, parent_run)

    def test_resolve_base_run_raises_when_no_ancestor_succeeded(self):
        with patch.object(coverage, "successful_base_run",
                          side_effect=ValueError("No successful main coverage run for the exact base commit")), \
                patch.object(coverage, "first_parent", side_effect=["b" * 40, None]):
            with self.assertRaisesRegex(ValueError, "No successful main coverage run for the exact base commit"):
                coverage.resolve_base_run(Path.cwd(), SHA, 123)

    def test_first_parent_fetches_parent_in_shallow_clone(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); origin = root / "origin"; origin.mkdir()
            def git(*args):
                return subprocess.check_output(
                    ["git", "-c", "maintenance.auto=false", "-c", "gc.auto=0", *args],
                    stderr=subprocess.DEVNULL,
                ).decode().strip()
            git("-C", str(origin), "init")
            (origin / "a.txt").write_text("1\n", encoding="utf-8")
            git("-C", str(origin), "add", ".")
            git("-C", str(origin), "-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "-m", "p1")
            parent_sha = git("-C", str(origin), "rev-parse", "HEAD")
            (origin / "a.txt").write_text("2\n", encoding="utf-8")
            git("-C", str(origin), "add", ".")
            git("-C", str(origin), "-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "-m", "p2")
            head_sha = git("-C", str(origin), "rev-parse", "HEAD")
            shallow = root / "shallow"
            git("clone", "--depth", "1", origin.as_uri(), str(shallow))
            self.assertEqual(coverage.first_parent(shallow, head_sha), parent_sha)


class ApiRetryTests(unittest.TestCase):
    def test_api_retries_transient_http_errors_and_succeeds(self):
        attempts = []
        def fake_run(argv, **kwargs):
            attempts.append(kwargs.get("timeout"))
            if len(attempts) == 1:
                raise subprocess.CalledProcessError(1, argv, stderr=b"gh: Bad Gateway (HTTP 502)\n")
            if len(attempts) == 2:
                raise subprocess.CalledProcessError(1, argv, stderr="gh: Service Unavailable (HTTP 503)\n")
            kwargs["stdout"].write(b'{"ok": true}')
            return subprocess.CompletedProcess(argv, 0)

        stderr = io.StringIO()
        with patch.object(coverage.subprocess, "run", side_effect=fake_run), \
                patch.object(coverage.time, "monotonic", side_effect=[0.0, 0.5, 1.5, 2.0, 4.0]), \
                patch.object(coverage.time, "sleep") as sleep, \
                redirect_stderr(stderr):
            result = coverage.api("repos/omg-cli/omg/actions/runs/1", timeout=60)
        self.assertEqual(result, {"ok": True})
        self.assertEqual(attempts, [60, 58.5, 56.0])
        self.assertEqual(sleep.call_args_list, [call(1), call(2)])
        self.assertIn("attempt 1/4", stderr.getvalue())
        self.assertIn("attempt 2/4", stderr.getvalue())

    def test_api_does_not_retry_non_transient_errors(self):
        for message in (b"gh: Not Found (HTTP 404)\n", b"gh: Forbidden (HTTP 403)\n",
                        b"gh: Unauthorized (HTTP 401)\n", b"", None):
            with self.subTest(message=message):
                stderr = io.StringIO()
                error = subprocess.CalledProcessError(1, ["gh", "api", "endpoint"], stderr=message)
                with patch.object(coverage.subprocess, "run", side_effect=error) as run, \
                        patch.object(coverage.time, "sleep") as sleep, \
                        redirect_stderr(stderr):
                    with self.assertRaises(subprocess.CalledProcessError):
                        coverage.api("endpoint")
                self.assertEqual(run.call_count, 1)
                sleep.assert_not_called()

    def test_api_stops_after_max_attempts_on_persistent_transient_error(self):
        error = subprocess.CalledProcessError(1, ["gh", "api", "endpoint"],
                                              stderr=b"gh: Gateway Timeout (HTTP 504)\n")
        stderr = io.StringIO()
        with patch.object(coverage.subprocess, "run", side_effect=error) as run, \
                patch.object(coverage.time, "monotonic", return_value=0.0), \
                patch.object(coverage.time, "sleep") as sleep, \
                redirect_stderr(stderr):
            with self.assertRaises(subprocess.CalledProcessError):
                coverage.api("endpoint", timeout=60)
        self.assertEqual(run.call_count, coverage.API_MAX_ATTEMPTS)
        self.assertEqual(sleep.call_args_list, [call(1), call(2), call(4)])
        self.assertIn("Gateway Timeout (HTTP 504)", stderr.getvalue())

    def test_api_respects_remaining_timeout_budget_before_retrying(self):
        error = subprocess.CalledProcessError(1, ["gh", "api", "endpoint"],
                                              stderr=b"gh: Too Many Requests (HTTP 429)\n")
        stderr = io.StringIO()
        with patch.object(coverage.subprocess, "run", side_effect=error) as run, \
                patch.object(coverage.time, "monotonic", side_effect=[0.0, 1.5]), \
                patch.object(coverage.time, "sleep") as sleep, \
                redirect_stderr(stderr):
            with self.assertRaises(subprocess.CalledProcessError):
                coverage.api("endpoint", timeout=2)
        self.assertEqual(run.call_count, 1)
        sleep.assert_not_called()

    def test_api_rejects_oversized_response_and_invalid_max_attempts(self):
        def huge_run(argv, **kwargs):
            kwargs["stdout"].write(b"x" * (1024 * 1024 + 1))
            return subprocess.CompletedProcess(argv, 0)

        with patch.object(coverage.subprocess, "run", side_effect=huge_run) as run, \
                patch.object(coverage.time, "sleep") as sleep:
            with self.assertRaisesRegex(ValueError, "Coverage GitHub response exceeds limit"):
                coverage.api("endpoint")
        self.assertEqual(run.call_count, 1)
        sleep.assert_not_called()
        with self.assertRaisesRegex(ValueError, "max_attempts"):
            coverage.api("endpoint", max_attempts=0)

    def test_api_enforces_deadline_and_does_not_retry_timeout_expired(self):
        timeout_error = subprocess.TimeoutExpired(["gh", "api", "endpoint"], 5)
        with patch.object(coverage.subprocess, "run", side_effect=timeout_error) as run, \
                patch.object(coverage.time, "sleep") as sleep:
            with self.assertRaises(subprocess.TimeoutExpired):
                coverage.api("endpoint", timeout=5)
        self.assertEqual(run.call_count, 1)
        sleep.assert_not_called()

        transient = subprocess.CalledProcessError(1, ["gh", "api", "endpoint"],
                                                  stderr=b"gh: Bad Gateway (HTTP 502)\n")
        stderr = io.StringIO()
        with patch.object(coverage.subprocess, "run", side_effect=transient) as run, \
                patch.object(coverage.time, "monotonic", side_effect=[0.0, 0.5, 5.5]), \
                patch.object(coverage.time, "sleep") as sleep, \
                redirect_stderr(stderr):
            with self.assertRaises(TimeoutError):
                coverage.api("endpoint", timeout=5)
        self.assertEqual(run.call_count, 1)
        sleep.assert_called_once_with(1)


class GenuineNodeCoverageTests(unittest.TestCase):
    def test_actual_workflow_admits_only_one_executed_first_attempt(self):
        repository = Path(__file__).resolve().parent.parent
        workflow = (repository / '.github/workflows/coverage.yml').read_text()
        step = workflow.split('      - name: Cover genuine Node installation and activation\n', 1)[1]
        program = textwrap.dedent(step.split("python3 - <<'PY'\n", 1)[1].split('\n          PY', 1)[0])
        case = '<testcase classname="omg::e2e_runtime_management" name="test_use_node_with_version" time="0.1">{}</testcase>'
        for body, accepted in [
            (case.format(''), True),
            ('', False),
            (case.format('') * 2, False),
            (case.format('<skipped/>'), False),
            (case.format('<failure>install failed</failure>'), False),
            (case.format('<system-err>[omg-skip] network unavailable</system-err>'), False),
            (case.format('<flakyFailure time="0.1">first failure</flakyFailure>'), False),
        ]:
            with self.subTest(body=body), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                (root / 'scripts').mkdir()
                for name in ('check-test-selection.py', 'check-contract-coverage.py'):
                    (root / 'scripts' / name).write_bytes((repository / 'scripts' / name).read_bytes())
                report = root / 'target/nextest/ci/junit.xml'
                report.parent.mkdir(parents=True)
                report.write_text('<testsuites><testsuite name="omg::e2e_runtime_management">' + body + '</testsuite></testsuites>')
                result = subprocess.run([sys.executable, '-I', '-c', program], cwd=root, capture_output=True, text=True)
                self.assertEqual(result.returncode == 0, accepted, result.stderr)
                self.assertEqual((root / 'node-install-coverage.receipt.json').exists(), accepted)


class DownloadMemberBehaviorTests(unittest.TestCase):
    payload = b"SF:/fixture/src/shared.rs\nDA:1,1\nLF:1\nLH:1\nend_of_record\n"

    def test_archive_fixture_is_stable_across_zip_clock_boundary(self):
        spec = importlib.util.spec_from_file_location(
            "coverage_transport_fixture", Path(__file__).parent / "fixtures" / "coverage_gh.py")
        fixture = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(fixture)
        for extra in (False, True):
            with self.subTest(extra=extra):
                with patch("zipfile.time.localtime", return_value=(2026, 11, 10, 12, 0, 0, 1, 314, -1)):
                    first = fixture.archive("lcov.info", extra=extra)
                with patch("zipfile.time.localtime", return_value=(2026, 11, 10, 12, 0, 2, 1, 314, -1)):
                    second = fixture.archive("lcov.info", extra=extra)
                self.assertEqual(first, second)

    def download(self, destination, extra=False, kind="coverage-lcov", **scenario):
        real_run = subprocess.run
        fixture = Path(__file__).parent / "fixtures" / "coverage_gh.py"
        def transport(argv, **kwargs):
            if not argv or argv[0] != "gh":
                raise AssertionError("Undeclared transport command: " + repr(argv))
            return real_run([sys.executable, "-X", "utf8", "-I", "-B",
                             str(fixture), *argv[1:]], env=fixture_env, **kwargs)
        scenario["extra"] = extra
        fixture_env = {**os.environ, "COVERAGE_GH_SCENARIO": json.dumps(scenario)}
        with patch.object(coverage.subprocess, "run", side_effect=transport):
            return coverage.download({"id": 101, "head_sha": "a" * 40,
                                      "run_attempt": scenario.get("attempt", 2),
                                      "run_started_at": (datetime(2026, 11, 10) + timedelta(
                                          minutes=scenario.get("attempt", 2) * 10 - 1)).strftime("%Y-%m-%dT%H:%M:%SZ")},
                                     "a" * 40, destination, kind)

    def test_download_refuses_unexpected_artifact_member(self):
        for kind, leaf in (("coverage-lcov", "lcov.info"), ("coverage-regions", "coverage-regions.json.gz")):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as directory:
                destination = Path(directory) / "download"
                with self.assertRaisesRegex(
                        ValueError, f"^Coverage artifact must contain one bounded {leaf.replace('.', '[.]')} report$"):
                    self.download(destination, extra=True, kind=kind)

    def test_download_returns_exact_single_payload(self):
        with tempfile.TemporaryDirectory() as directory:
            destination = Path(directory) / "download"
            artifact, report = self.download(destination, extra=False)
            self.assertEqual(artifact["id"], 122)
            self.assertEqual(report, destination / "lcov.info")
            self.assertEqual(report.read_bytes(), self.payload)

    def test_full_producer_rerun_selects_current_pair_from_legacy_duplicates(self):
        with tempfile.TemporaryDirectory() as directory:
            artifact, report = self.download(Path(directory) / "download",
                                             legacy=True, old_artifacts=True)
            self.assertEqual(artifact["id"], 122)
            self.assertEqual(report.read_bytes(), self.payload)

    def test_report_only_rerun_accepts_carried_producer_despite_relabelled_job(self):
        with tempfile.TemporaryDirectory() as directory:
            artifact, report = self.download(Path(directory) / "download", attempt=3,
                                             producer_attempt=2, old_artifacts=True)
            self.assertEqual(artifact["name"], "coverage-lcov-101-2")
            self.assertEqual(report.read_bytes(), self.payload)

    def test_newer_failed_cancelled_or_incomplete_producer_cannot_reuse_old_pair(self):
        for conclusion in ("failure", "cancelled", None):
            with self.subTest(conclusion=conclusion), tempfile.TemporaryDirectory() as directory:
                with self.assertRaises(ValueError):
                    self.download(Path(directory) / "download", legacy=True,
                                  old_artifacts=True, conclusion=conclusion)

    def test_legacy_single_pair_still_requires_successful_owner(self):
        for conclusion in ("failure", "cancelled", None):
            with self.subTest(conclusion=conclusion), tempfile.TemporaryDirectory() as directory:
                with self.assertRaises(ValueError):
                    self.download(Path(directory) / "download", legacy=True, conclusion=conclusion)

    def test_transport_faults_refuse_admission(self):
        for fault in ("mixed_regions", "duplicate", "bad_digest", "wrong_source", "wrong_name",
                      "outside", "wrong_owner", "incomplete", "incomplete_jobs", "attempt_changed", "symlink",
                      "invalid_archive", "missing_digest", "oversize_member", "mixed_names",
                      "bad_size", "boolean_size", "string_size", "changing_total", "duplicate_page",
                      "wrong_job_source", "wrong_job_run"):
            with self.subTest(fault=fault), tempfile.TemporaryDirectory() as directory:
                destination = Path(directory) / "download"
                with self.assertRaises(ValueError):
                    self.download(destination, **{fault: True})
                self.assertFalse((destination / "lcov.info").exists())

    def test_legacy_pair_is_admitted_inside_its_owner_window(self):
        with tempfile.TemporaryDirectory() as directory:
            artifact, report = self.download(Path(directory) / "download", legacy=True)
            self.assertEqual(artifact["id"], 122)
            self.assertEqual(report.read_bytes(), self.payload)

    def test_full_rerun_does_not_require_a_cancelled_previous_attempt_to_have_created_a_producer(self):
        with tempfile.TemporaryDirectory() as directory:
            artifact, _ = self.download(Path(directory) / "download", missing_previous=True)
            self.assertEqual(artifact["id"], 122)

    def test_paginated_artifact_listing_and_region_id_download(self):
        with tempfile.TemporaryDirectory() as directory:
            artifact, report = self.download(Path(directory) / "download", kind="coverage-regions", paginate=True)
            self.assertEqual(artifact["id"], 123)
            self.assertEqual(report.name, "coverage-regions.json.gz")
            self.assertEqual(report.read_bytes(), self.payload)

    def test_fiftieth_rerun_has_no_invented_attempt_limit(self):
        with tempfile.TemporaryDirectory() as directory:
            artifact, _ = self.download(Path(directory) / "download", attempt=51)
            self.assertEqual(artifact["name"], "coverage-lcov-101-51")

    def test_report_only_legacy_pair_retains_original_producer(self):
        with tempfile.TemporaryDirectory() as directory:
            artifact, _ = self.download(Path(directory) / "download", attempt=3,
                                        producer_attempt=2, legacy=True)
            self.assertEqual(artifact["id"], 122)

    def test_changed_carried_owner_is_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaisesRegex(ValueError, "Carried coverage producer execution changed"):
                self.download(Path(directory) / "download", attempt=3, producer_attempt=2,
                              changed_carried_owner=True)


class DiffCoverageTests(unittest.TestCase):
    def _run_diff_coverage(self, base_lcov, head_lcov, base_src, head_src):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            repo = root / "repo"
            repo.mkdir()
            def git(*args):
                return subprocess.check_output(
                    ["git", "-c", "maintenance.auto=false", "-c", "gc.auto=0", "-C", str(repo), *args],
                    stderr=subprocess.DEVNULL,
                ).decode().strip()
            git("init")
            (repo / "src").mkdir()
            (repo / "src/lib.rs").write_text(base_src, encoding="utf-8")
            git("add", ".")
            git("-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "-m", "base")
            base_sha = git("rev-parse", "HEAD")
            (repo / "src/lib.rs").write_text(head_src, encoding="utf-8")
            git("add", ".")
            git("-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "-m", "head")
            head_sha = git("rev-parse", "HEAD")
            base_file = root / "base.info"
            head_file = root / "head.info"
            base_file.write_text(base_lcov, encoding="utf-8")
            head_file.write_text(head_lcov, encoding="utf-8")
            return subprocess.run(
                [sys.executable, str(Path(__file__).with_name("check-line-coverage.py")),
                 "--diff-coverage",
                 "--base", str(base_file), "--head", str(head_file),
                 "--source-repo", str(repo), "--base-sha", base_sha, "--head-sha", head_sha],
                capture_output=True, text=True,
            )

    def test_diff_coverage_passes_when_changed_lines_hit_and_no_regression(self):
        base_lcov = "SF:/repo/src/lib.rs\nDA:1,1\nDA:2,0\nLF:2\nLH:1\nend_of_record\n"
        head_lcov = "SF:/repo/src/lib.rs\nDA:1,1\nDA:2,0\nDA:3,1\nLF:3\nLH:2\nend_of_record\n"
        result = self._run_diff_coverage(
            base_lcov, head_lcov,
            "pub fn a() {}\npub fn b() {}\n",
            "pub fn a() {}\npub fn b() {}\npub fn c() {}\n",
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("PASS: complete line coverage meets the exact base report", result.stdout)
        self.assertIn('"checked_changed_instrumented_lines": 1', result.stdout)

    def test_diff_coverage_rejects_new_uncovered_changed_line(self):
        base_lcov = "SF:/repo/src/lib.rs\nDA:1,1\nDA:2,1\nLF:2\nLH:2\nend_of_record\n"
        head_lcov = "SF:/repo/src/lib.rs\nDA:1,1\nDA:2,1\nDA:3,0\nLF:3\nLH:2\nend_of_record\n"
        result = self._run_diff_coverage(
            base_lcov, head_lcov,
            "pub fn a() {}\npub fn b() {}\n",
            "pub fn a() {}\npub fn b() {}\npub fn c() {}\n",
        )
        self.assertNotEqual(result.returncode, 0)
        # Fails on overall regression or uncovered line; test explicit uncovered line with non-regressing overall ratio
        base_lcov2 = "SF:/repo/src/lib.rs\nDA:1,1\nDA:2,0\nDA:3,0\nLF:3\nLH:1\nend_of_record\n"
        head_lcov2 = "SF:/repo/src/lib.rs\nDA:1,1\nDA:2,1\nDA:3,0\nDA:4,0\nLF:4\nLH:2\nend_of_record\n"
        result2 = self._run_diff_coverage(
            base_lcov2, head_lcov2,
            "pub fn a() {}\npub fn b() {}\npub fn c() {}\n",
            "pub fn a() {}\npub fn b() {}\npub fn c() {}\npub fn d() {}\n",
        )
        self.assertNotEqual(result2.returncode, 0)
        self.assertIn("New uncovered instrumented lines (1): src/lib.rs:4", result2.stderr)

    def test_diff_coverage_rejects_overall_regression(self):
        base_lcov = "SF:/repo/src/lib.rs\nDA:1,1\nDA:2,1\nLF:2\nLH:2\nend_of_record\n"
        head_lcov = "SF:/repo/src/lib.rs\nDA:1,1\nDA:2,0\nDA:3,1\nLF:3\nLH:2\nend_of_record\n"
        result = self._run_diff_coverage(
            base_lcov, head_lcov,
            "pub fn a() {}\npub fn b() {}\n",
            "pub fn a() {}\npub fn b() {}\npub fn c() {}\n",
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Line coverage decreased", result.stderr)

    def test_diff_coverage_records_uninstrumented_changed_files_and_rejects_region_flags(self):
        base_lcov = "SF:/repo/src/other.rs\nDA:1,1\nLF:1\nLH:1\nend_of_record\n"
        head_lcov = "SF:/repo/src/other.rs\nDA:1,1\nLF:1\nLH:1\nend_of_record\n"
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            repo = root / "repo"
            repo.mkdir()
            def git(*args):
                return subprocess.check_output(
                    ["git", "-c", "maintenance.auto=false", "-c", "gc.auto=0", "-C", str(repo), *args],
                    stderr=subprocess.DEVNULL,
                ).decode().strip()
            git("init")
            (repo / "src").mkdir()
            (repo / "src/other.rs").write_text("pub fn keep() {}\n", encoding="utf-8")
            (repo / "src/lib.rs").write_text("pub fn a() {}\n", encoding="utf-8")
            git("add", ".")
            git("-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "-m", "base")
            base_sha = git("rev-parse", "HEAD")
            (repo / "src/lib.rs").write_text("pub fn a() {}\npub fn b() {}\n", encoding="utf-8")
            git("add", ".")
            git("-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "-m", "head")
            head_sha = git("rev-parse", "HEAD")
            base_file = root / "base.info"
            head_file = root / "head.info"
            base_file.write_text(base_lcov, encoding="utf-8")
            head_file.write_text(head_lcov, encoding="utf-8")
            result = subprocess.run(
                [sys.executable, str(Path(__file__).with_name("check-line-coverage.py")),
                 "--diff-coverage", "--base", str(base_file), "--head", str(head_file),
                 "--source-repo", str(repo), "--base-sha", base_sha, "--head-sha", head_sha],
                capture_output=True, text=True,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn('"uninstrumented_changed_files": ["src/lib.rs"]', result.stdout)
            bad = subprocess.run(
                [sys.executable, str(Path(__file__).with_name("check-line-coverage.py")),
                 "--diff-coverage", "--base", str(base_file), "--head", str(head_file),
                 "--base-regions", str(root / "base.json.gz"), "--head-regions", str(root / "head.json.gz"),
                 "--source-repo", str(repo), "--base-sha", base_sha, "--head-sha", head_sha],
                capture_output=True, text=True,
            )
            self.assertNotEqual(bad.returncode, 0)
            self.assertIn("Diff coverage does not compare region files", bad.stderr)

if __name__ == "__main__":
    unittest.main()
