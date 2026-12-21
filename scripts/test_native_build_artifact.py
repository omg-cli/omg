"""Bounded fixture archives are not release or product execution evidence."""
import copy
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import tarfile
import tempfile
import threading
import unittest
import zipfile
from unittest.mock import patch

import github_artifact_transport as transport

SPEC = importlib.util.spec_from_file_location(
    'native_build', Path(__file__).with_name('native-build-artifact.py'))
BUILD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(BUILD)


def fixture(distro='debian', *, binary=None):
    if binary is None:
        binary = b'fixture, never executed'
    macos = distro == 'macos'
    target = 'aarch64-apple-darwin' if macos else 'x86_64-unknown-linux-gnu'
    features = 'macos,pgp,license' if macos else 'debian,pgp,license'
    archive = io.BytesIO()
    base = 'omg-v1.2.3-aarch64-darwin' if macos else 'omg-v1.2.3-x86_64-linux-' + distro
    with tarfile.open(fileobj=archive, mode='w:gz') as stream:
        for name, content in [('omg', binary), ('omgd', binary), ('README.md', b'readme'), ('LICENSE', b'license')]:
            entry = tarfile.TarInfo(base + '/' + name)
            entry.size = len(content)
            entry.mode = 0o755 if name in ('omg', 'omgd') else 0o644
            stream.addfile(entry, io.BytesIO(content))
    payload = archive.getvalue()
    expected = {
        'repository': 'omg-cli/omg', 'source_sha': 'a' * 40, 'run_id': '123', 'run_attempt': 1,
        'distro': distro, 'image': ('debian:trixie' if distro == 'debian-trixie' else 'debian:bookworm') + '@sha256:' + 'b' * 64,
        'features': sorted(features.split(',')), 'target': target,
        'profile': 'release', 'instrumentation': 'none', 'cpu': 'generic', 'toolchain': '1.95.0',
        'workflow_path': '.github/workflows/ci.yml',
    }
    if macos:
        expected['image'] = 'macos-15'
    provenance = dict(expected, schema_version=1, version='1.2.3', archive=base + '.tar.gz',
                      compiler=f'rustc 1.95.0 (fixture)\nhost: {target}',
                      build_argv=['cargo', 'build', '--timings', '--release', '--no-default-features',
                                  '--features', features, '--locked'],
                      archive_sha256=hashlib.sha256(payload).hexdigest(),
                      binaries={name: hashlib.sha256(binary).hexdigest() for name in ('omg', 'omgd')})
    return expected, provenance, payload


def bundle(provenance, payload, extra=None):
    result = io.BytesIO()
    with zipfile.ZipFile(result, 'w', compression=zipfile.ZIP_STORED) as archive:
        archive.writestr('native-build.json', json.dumps(provenance))
        archive.writestr(provenance['archive'], payload)
        archive.writestr(provenance['archive'] + '.sha256', provenance['archive_sha256'] + '  ' + provenance['archive'] + '\n')
        if extra:
            archive.writestr(*extra)
    return result.getvalue()


class NativeReleaseStaging(unittest.TestCase):
    repository = 'omg-cli/omg'
    source = 'a' * 40
    run_id = 123
    attempt = 1

    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.destination = self.root / 'candidate'
        self.run = {
            'id': self.run_id, 'run_attempt': self.attempt, 'workflow_id': 10,
            'event': 'push', 'head_branch': 'main', 'head_sha': self.source,
            'path': '.github/workflows/ci.yml', 'repository': {'id': 101, 'full_name': self.repository},
            'status': 'completed', 'conclusion': 'success',
            'created_at': '2026-06-01T00:00:00Z', 'run_started_at': '2026-06-01T00:00:01Z',
        }
        identity = dict(id=self.run_id, repository_id=101, head_repository_id=101,
                        head_branch='main', head_sha=self.source)
        self.rows = []
        self.downloads = {}
        for identifier, (distro, image) in enumerate(BUILD.RELEASE_IMAGES.items(), start=201):
            _, provenance, payload = fixture(distro)
            features = BUILD.FEATURES[distro]
            provenance.update(image=image, features=features.split(','),
                              cpu='x86-64-v2' if distro == 'arch' else 'generic',
                              build_argv=BUILD.build_command(distro, features, {})[0])
            content = bundle(provenance, payload)
            self.rows.append(dict(id=identifier, name=f'native-release-{distro}-1',
                                  digest='sha256:' + BUILD.sha256(content), size_in_bytes=len(content),
                                  workflow_run=dict(identity), expired=False, created_at='2026-06-01T00:01:00Z'))
            self.downloads[f'repos/{self.repository}/actions/artifacts/{identifier}/zip'] = content
        self.lookup = self.enterContext(patch.object(BUILD, 'api_json', side_effect=self.metadata))
        self.download = self.enterContext(patch.object(BUILD, 'download_artifact', side_effect=self.downloads.__getitem__))
        source_files = {
            self.source + ':Cargo.toml': '[package]\nversion = "1.2.3"\n',
            self.source + ':rust-toolchain.toml': '[toolchain]\nchannel = "1.95.0"\n',
        }
        self.enterContext(patch.object(BUILD, 'command_output', side_effect=lambda argv: source_files[argv[-1]]))

    def metadata(self, path):
        if path.endswith('/workflows/ci.yml'):
            return {'path': '.github/workflows/ci.yml', 'id': 10}
        if path.endswith('/artifacts?per_page=100'):
            return {'total_count': len(self.rows), 'artifacts': self.rows}
        if path.endswith(f'/runs/{self.run_id}'):
            return copy.deepcopy(self.run)
        raise AssertionError(f'Unexpected metadata request {path}')

    def stage(self):
        return BUILD.stage_release(self.root, self.destination, self.repository,
                                   self.source, self.run_id, self.attempt)

    def test_one_successful_main_attempt_stages_all_five_archive_pairs(self):
        self.stage()
        self.assertEqual(self.download.call_count, 5)
        self.assertEqual(sum(call.args[0].endswith('/artifacts?per_page=100')
                             for call in self.lookup.call_args_list), 1)
        receipt = json.loads((self.destination / 'native-release-provenance.json').read_text())
        self.assertEqual(set(receipt['archives']), {'arch', 'debian', 'debian-trixie', 'ubuntu', 'fedora'})
        for row, distro in zip(self.rows, BUILD.RELEASE_IMAGES, strict=True):
            directory = self.destination / f'{distro}-build'
            archive = directory / f'omg-v1.2.3-x86_64-linux-{distro}.tar.gz'
            self.assertTrue(archive.is_file())
            self.assertEqual({path.name for path in directory.iterdir()},
                             {archive.name, archive.name + '.sha256'})
            self.assertEqual(receipt['archives'][distro]['artifact_id'], row['id'])
            self.assertEqual(receipt['archives'][distro]['archive_sha256'], BUILD.sha256(archive.read_bytes()))

    def test_release_staging_overlaps_independent_downloads(self):
        first_batch = set(list(self.downloads)[:3])
        rendezvous = threading.Barrier(3, timeout=2)
        lock = threading.Lock()
        active = peak = 0

        def download(path):
            nonlocal active, peak
            with lock:
                active += 1
                peak = max(peak, active)
            try:
                if path in first_batch:
                    rendezvous.wait()
                return self.downloads[path]
            finally:
                with lock:
                    active -= 1

        self.download.side_effect = download
        receipt = self.stage()
        self.assertEqual(peak, 3)
        self.assertEqual(active, 0)
        self.assertEqual(tuple(receipt['archives']), tuple(BUILD.RELEASE_IMAGES))

    def test_rejects_in_progress_failed_foreign_or_replaced_run(self):
        original = dict(self.run)
        for change in ({'status': 'in_progress', 'conclusion': None}, {'conclusion': 'failure'},
                       {'head_branch': 'other'}, {'run_attempt': 2}):
            with self.subTest(change=change):
                self.run = dict(original, **change)
                with self.assertRaises(ValueError):
                    self.stage()
        self.download.assert_not_called()
        self.assertFalse(self.destination.exists())

    def test_failed_last_archive_never_exposes_a_partial_batch(self):
        self.rows[-1]['digest'] = 'sha256:' + '0' * 64
        with self.assertRaisesRegex(ValueError, 'artifact digest'):
            self.stage()
        self.assertEqual(self.download.call_count, 5)
        self.assertEqual(list(self.root.iterdir()), [])

    def test_release_staging_requires_a_complete_macos_archive_when_requested(self):
        def stage_all():
            return BUILD.stage_release(self.root, self.destination, self.repository,
                                       self.source, self.run_id, self.attempt, include_macos=True)

        with self.assertRaisesRegex(ValueError, 'required macos release artifact'):
            stage_all()
        self.assertFalse(self.destination.exists())
        self.download.assert_not_called()
        arm64_macho = bytes.fromhex('cffaedfe0c0000010000000002000000') + bytes(16)
        _, provenance, payload = fixture('macos', binary=arm64_macho)
        content = bundle(provenance, payload)
        self.rows.append(dict(self.rows[0], id=777, name='native-release-macos-1',
                              digest='sha256:' + BUILD.sha256(content), size_in_bytes=len(content)))
        self.downloads[f'repos/{self.repository}/actions/artifacts/777/zip'] = content
        receipt = stage_all()
        self.assertEqual(self.download.call_count, 6)
        archive = self.destination / 'macos-build' / 'omg-v1.2.3-aarch64-darwin.tar.gz'
        self.assertEqual(archive.read_bytes(), payload)
        self.assertEqual(receipt['archives']['macos']['archive_sha256'], BUILD.sha256(payload))

    def test_macos_archive_rejects_a_foreign_binary_even_with_matching_digests(self):
        x86_macho = bytes.fromhex('cffaedfe070000010000000002000000') + bytes(16)
        expected, provenance, payload = fixture('macos', binary=x86_macho)
        content = bundle(provenance, payload)
        with self.assertRaisesRegex(ValueError, 'not an ARM64 Mach-O executable'):
            BUILD.validate_bundle(content, 'sha256:' + BUILD.sha256(content), expected)

    def test_refuses_foreign_artifact_or_changed_attempt_after_download(self):
        self.rows[0]['workflow_run']['head_sha'] = 'b' * 40
        with self.assertRaisesRegex(ValueError, 'artifact identity'):
            self.stage()
        self.download.assert_not_called()
        self.rows[0]['workflow_run']['head_sha'] = self.source
        download = self.download.side_effect

        def rerun_on_download(path):
            self.run['run_attempt'] += 1
            return download(path)

        self.download.side_effect = rerun_on_download
        with self.assertRaisesRegex(ValueError, 'attempt'):
            self.stage()
        self.assertEqual(list(self.root.iterdir()), [])


class NativeBuildAdmission(unittest.TestCase):
    def test_inconsistent_artifact_snapshot_requests_fresh_complete_metadata(self):
        url = 'repos/omg-cli/omg/actions/runs/10/artifacts?per_page=100'
        artifact = {'name': 'native-release-arch-1', 'id': 45}
        complete = {'total_count': 1, 'artifacts': [artifact]}
        for incomplete in ({'total_count': 1, 'artifacts': []},
                           {'total_count': 0, 'artifacts': [artifact]}):
            with self.subTest(incomplete=incomplete), \
                    patch.object(BUILD, 'api_json', side_effect=[incomplete, complete]) as lookup, \
                    patch.object(BUILD.time, 'sleep') as sleep:
                self.assertEqual(BUILD.read_native_artifact_listing('omg-cli/omg', 10), complete)
                self.assertEqual([call.args for call in lookup.call_args_list], [(url,), (url,)])
                sleep.assert_called_once_with(1)

    def test_artifact_listing_rejects_malformed_or_unresolved_metadata(self):
        for listing, requests in (({'total_count': 101, 'artifacts': []}, 1),
                                  ({'total_count': True, 'artifacts': []}, 1),
                                  ({'total_count': 1, 'artifacts': [None]}, 1),
                                  ({'total_count': 1, 'artifacts': []}, 3)):
            with self.subTest(listing=listing), patch.object(BUILD, 'api_json', return_value=listing) as lookup, \
                    patch.object(BUILD.time, 'sleep') as sleep:
                with self.assertRaisesRegex(ValueError, 'artifact list'):
                    BUILD.read_native_artifact_listing('omg-cli/omg', 10)
                self.assertEqual(lookup.call_count, requests)
                self.assertEqual(sleep.call_count, requests - 1)

    def test_metadata_attempts_share_the_original_wall_clock_deadline(self):
        clock = [0.0]
        timeouts = []
        response = self.metadata_response([(503, b'partial error'), (502, b'other error'),
                                           (200, b'{"id":42}')])
        elapsed = iter((30, 20, 1))

        def request(argv, *, stdout, check, timeout, stderr=None):
            timeouts.append(timeout)
            clock[0] += next(elapsed)
            return response(argv, stdout=stdout, check=check, timeout=timeout)

        with patch.object(BUILD.time, 'monotonic', side_effect=lambda: clock[0]), \
                patch.object(BUILD.time, 'sleep', side_effect=lambda seconds: clock.__setitem__(0, clock[0] + seconds)), \
                patch.object(BUILD.subprocess, 'run', side_effect=request):
            self.assertEqual(BUILD.api_json('repos/omg-cli/omg/actions/runs/10'), {'id': 42})
        self.assertEqual(timeouts, [90, 59, 37])

    def test_metadata_deadline_exhaustion_cannot_start_another_attempt(self):
        path = 'repos/omg-cli/omg/actions/runs/10'
        for elapsed, failure in ((89.5, subprocess.CalledProcessError),
                                 (90, subprocess.TimeoutExpired)):
            clock = [0.0]
            response = self.metadata_response([(503, b'{}'), (200, b'{"id":42}')])

            def request(argv, *, stdout, check, timeout, stderr=None):
                clock[0] += elapsed
                if failure is subprocess.TimeoutExpired:
                    raise subprocess.TimeoutExpired(argv, timeout)
                return response(argv, stdout=stdout, check=check, timeout=timeout)

            with self.subTest(failure=failure.__name__), \
                    patch.object(BUILD.time, 'monotonic', side_effect=lambda: clock[0]), \
                    patch.object(BUILD.time, 'sleep') as sleep, \
                    patch.object(BUILD.subprocess, 'run', side_effect=request) as run:
                with self.assertRaises(failure):
                    BUILD.api_json(path)
                self.assertEqual(run.call_count, 1)
                sleep.assert_not_called()

    @staticmethod
    def metadata_response(responses):
        responses = iter(responses)

        def request(argv, *, stdout, check, timeout, stderr=None):
            response = next(responses)
            if isinstance(response, subprocess.TimeoutExpired):
                stdout.write(b'partial response, never reusable')
                raise response
            status, body = response
            if '--include' in argv:
                stdout.write(f'HTTP/2.0 {status}\r\nContent-Type: application/json\r\n\r\n'.encode())
            stdout.write(body)
            if status >= 400:
                raise subprocess.CalledProcessError(1, argv)
            return subprocess.CompletedProcess(argv, 0)

        return request

    def test_metadata_recovers_from_gateway_failure_without_reusing_error_body(self):
        path = 'repos/omg-cli/omg/actions/workflows/ci.yml'
        for status in (502, 503, 504):
            with self.subTest(status=status), \
                    patch.object(BUILD.subprocess, 'run', side_effect=self.metadata_response(
                        [(status, b'{"id":999}'), (200, b'{"id":42}')])) as request, \
                    patch.object(BUILD.time, 'sleep') as sleep:
                try:
                    actual = BUILD.api_json(path)
                except subprocess.CalledProcessError as error:
                    self.fail(f'metadata status {status} stopped before recovery: {error}')
                self.assertEqual(actual, {'id': 42})
                self.assertEqual(request.call_count, 2)
                sleep.assert_called_once_with(1)

    def test_truncated_github_metadata_retries_without_using_the_partial_response(self):
        path = 'repos/omg-cli/omg/actions/runs/10/attempts/2/jobs?per_page=100'
        for header, status, expected_calls in [
            (b'', None, 2),
            (b'HTTP/2.0 200\r\nContent-Type: application/json\r\n\r\n', 200, 2),
            (b'HTTP/2.0 403\r\nRetry-After: 10\r\n\r\n', 403, 1),
        ]:
            with self.subTest(status=status):
                response = self.metadata_response([(200, b'{"total_count":0,"jobs":[]}')])
                first = True

                def run(argv, *, stdout, check, timeout, stderr=None):
                    nonlocal first
                    if not first:
                        return response(argv, stdout=stdout, check=check, timeout=timeout)
                    first = False
                    stdout.write(header)
                    diagnostic = b'unexpected end of JSON input\n'
                    if stderr is not None:
                        stderr.write(diagnostic)
                    raise subprocess.CalledProcessError(1, argv, stderr=diagnostic)

                with patch.object(BUILD.subprocess, 'run', side_effect=run) as request, \
                        patch.object(BUILD.time, 'sleep') as sleep:
                    if expected_calls == 1:
                        with self.assertRaises(subprocess.CalledProcessError):
                            BUILD.api_json(path)
                        sleep.assert_not_called()
                    else:
                        self.assertEqual(BUILD.api_json(path), {'total_count': 0, 'jobs': []})
                        sleep.assert_called_once_with(1)
                    self.assertEqual(request.call_count, expected_calls)

    def test_metadata_timeouts_and_gateway_failures_share_three_attempt_budget(self):
        path = 'repos/omg-cli/omg/actions/workflows/ci.yml'
        timeout = subprocess.TimeoutExpired(['gh', 'api', path], 90)
        with patch.object(BUILD.subprocess, 'run', side_effect=self.metadata_response(
                [timeout, (503, b'{"id":999}'), (200, b'{"id":42}')])) as request, \
                patch.object(BUILD.time, 'sleep') as sleep:
            try:
                actual = BUILD.api_json(path)
            except (subprocess.TimeoutExpired, subprocess.CalledProcessError) as error:
                self.fail(f'metadata transport stopped before bounded recovery: {error}')
            self.assertEqual(actual, {'id': 42})
            self.assertEqual(request.call_count, 3)
            self.assertEqual([call.args for call in sleep.call_args_list], [(1,), (2,)])

        for responses, exception in (
            ([timeout, timeout, timeout, (200, b'{}')], subprocess.TimeoutExpired),
            ([(503, b'{}')] * 3 + [(200, b'{}')], subprocess.CalledProcessError),
        ):
            with self.subTest(exception=exception.__name__), \
                    patch.object(BUILD.subprocess, 'run', side_effect=self.metadata_response(responses)) as request, \
                    patch.object(BUILD.time, 'sleep') as sleep:
                with self.assertRaises(exception):
                    BUILD.api_json(path)
                self.assertEqual(request.call_count, 3)
                self.assertEqual([call.args for call in sleep.call_args_list], [(1,), (2,)])

    def test_metadata_retries_never_clear_refusals_or_invalid_json(self):
        path = 'repos/omg-cli/omg/actions/workflows/ci.yml'
        for status in (401, 403, 404, 429, 500, 501):
            with self.subTest(status=status), \
                    patch.object(BUILD.subprocess, 'run', side_effect=self.metadata_response(
                        [(status, b'{}'), (200, b'{}')])) as request, \
                    patch.object(BUILD.time, 'sleep') as sleep:
                with self.assertRaises(subprocess.CalledProcessError):
                    BUILD.api_json(path)
                self.assertEqual(request.call_count, 1)
                sleep.assert_not_called()
        for body in (b'{"id":1,"id":2}', b'{"id":NaN}', b'not json', b' ' * (1024 * 1024 + 1)):
            with self.subTest(body=body[:25]), \
                    patch.object(BUILD.subprocess, 'run', side_effect=self.metadata_response(
                        [(200, body), (200, b'{}')])) as request, \
                    patch.object(BUILD.time, 'sleep') as sleep:
                with self.assertRaises(ValueError):
                    BUILD.api_json(path)
                self.assertEqual(request.call_count, 1)
                sleep.assert_not_called()

    def test_metadata_process_errors_and_server_delays_remain_failures(self):
        path = 'repos/omg-cli/omg/actions/workflows/ci.yml'
        for data in (b'', b'HTTP/2.0 200 OK\nContent-Type: application/json\r\n\r\n{}',
                     b'HTTP/2.0 503 Unavailable\nRetry-After: 60\r\n\r\n{}'):
            def failed_process(argv, *, stdout, check, timeout, stderr=None):
                stdout.write(data)
                raise subprocess.CalledProcessError(1, argv)

            with self.subTest(data=data), patch.object(BUILD.subprocess, 'run', side_effect=failed_process) as request, \
                    patch.object(BUILD.time, 'sleep') as sleep:
                with self.assertRaises(subprocess.CalledProcessError):
                    BUILD.api_json(path)
                request.assert_called_once()
                sleep.assert_not_called()

    def test_merge_group_admits_only_the_exact_candidate_native_owner(self):
        run = dict(id=123, run_attempt=1, repository={'full_name': 'omg-cli/omg'},
                   path='.github/workflows/ci.yml', workflow_id=42, event='merge_group',
                   head_sha='a'*40, pull_requests=[], created_at='2026-09-20T08:55:00Z',
                   run_started_at='2026-09-20T09:00:00Z', status='in_progress', conclusion=None)
        artifact = dict(id=9, name='native-release-debian-1', size_in_bytes=100, expired=False,
                        created_at='2026-09-20T09:01:00Z')
        context = dict(GITHUB_REPOSITORY='omg-cli/omg', GITHUB_SHA='a'*40,
                       GITHUB_EVENT_NAME='merge_group', GITHUB_RUN_ID='123', GITHUB_RUN_ATTEMPT='1')
        event = {'merge_group': {'head_sha': 'a'*40}}
        artifacts = [dict(artifact, name='native-release-arch-1', id=8), artifact]

        def lookup(path):
            if path.endswith('/workflows/ci.yml'):
                return {'id': 42, 'path': '.github/workflows/ci.yml'}
            if path.endswith('/runs/123'):
                return run
            if '/artifacts?' in path:
                return {'total_count': len(artifacts), 'artifacts': artifacts}
            self.fail('unexpected API request: ' + path)
        with tempfile.TemporaryDirectory() as directory, \
                patch.object(BUILD, 'api_json', side_effect=lookup), \
                patch.object(BUILD, 'command_output', return_value='a'*40):
            selected, _, identity, attempt = BUILD.find_native_artifact(
                Path(directory), 'debian', context, event)
            self.assertEqual((selected['id'], attempt, identity['head_sha']), (9, 1, 'a'*40))
            # An API lookup may begin within budget and return after the cutoff.
            with patch.object(BUILD.time, 'monotonic', side_effect=[0, 1, 6]), \
                    self.assertRaisesRegex(BUILD.ArtifactUnavailable, 'deadline'):
                BUILD.find_native_artifact(Path(directory), 'debian', context, event, timeout=5)
            for change in ({'head_sha': 'b'*40}, {'event': 'push'}, {'id': 456}, {'run_attempt': 2}):
                original = dict(run)
                run.update(change)
                with self.assertRaisesRegex(ValueError, 'producer (mismatch|does not match)'):
                    BUILD.find_native_artifact(Path(directory), 'debian', context, event)
                run.update(original)

            artifacts.pop()
            run.update(status='completed', conclusion='failure')
            with self.assertRaisesRegex(BUILD.ArtifactUnavailable, 'required native artifact'):
                BUILD.find_native_artifact(Path(directory), 'debian', context, event)

    def test_artifact_download_recovers_with_a_fresh_response_after_gateway_failure(self):
        path = 'repos/omg-cli/omg/actions/artifacts/123/zip'
        archive = b'PK\x03\x04fixture-bytes\r\n\r\nwith-binary-separators'
        replies = self.metadata_response([(503, b'service unavailable'), (200, archive)])
        with patch.object(BUILD.subprocess, 'run', side_effect=replies) as request, \
                patch.object(BUILD.time, 'sleep') as sleep:
            self.assertEqual(BUILD.download_artifact(path), archive)
        self.assertEqual(request.call_count, 2)
        sleep.assert_called_once_with(1)

        for status in (401, 403, 404, 429):
            with self.subTest(status=status), patch.object(BUILD.subprocess, 'run',
                    side_effect=self.metadata_response([(status, b'refused')])) as request:
                with self.assertRaises(subprocess.CalledProcessError):
                    BUILD.download_artifact(path)
                self.assertEqual(request.call_count, 1)

    def test_artifact_download_retries_transport_timeouts(self):
        path = 'repos/omg-cli/omg/actions/artifacts/123/zip'
        timeout = subprocess.TimeoutExpired(['gh', 'api', path], 90)
        response = b'HTTP/1.1 200 OK\r\n\r\nverified bundle'
        limit = BUILD.MAX_DOWNLOAD + transport.MAX_HTTP_HEADERS
        with patch.object(transport, 'api', side_effect=[timeout, response]) as request, \
                patch.object(BUILD.time, 'sleep') as sleep:
            self.assertEqual(BUILD.download_artifact(path), b'verified bundle')
        self.assertEqual(request.call_count, 2)
        self.assertEqual(request.call_args.args, (path, limit))
        self.assertTrue(request.call_args.kwargs['include_status'])
        sleep.assert_called_once_with(1)

        with patch.object(transport, 'api', side_effect=timeout) as request, \
                patch.object(BUILD.time, 'sleep') as sleep:
            with self.assertRaises(subprocess.TimeoutExpired):
                BUILD.download_artifact(path)
        self.assertEqual(request.call_count, 3)
        self.assertEqual([call.args for call in sleep.call_args_list], [(1,), (2,)])

        rejected = subprocess.CalledProcessError(22, ['gh', 'api', path])
        with patch.object(transport, 'api', side_effect=rejected) as request:
            with self.assertRaises(subprocess.CalledProcessError):
                BUILD.download_artifact(path)
        self.assertEqual(request.call_count, 1)
        self.assertEqual(request.call_args.args, (path, limit))

    def test_trixie_pair_retains_its_native_abi_recipe_identity(self):
        expected, provenance, payload = fixture('debian-trixie')
        argv, environment = BUILD.build_command('debian-trixie', 'debian,pgp,license', {})
        self.assertEqual(argv, provenance['build_argv'])
        self.assertEqual(environment['RUSTFLAGS'], '')
        data = bundle(provenance, payload)
        digest = 'sha256:' + hashlib.sha256(data).hexdigest()
        admitted, _ = BUILD.validate_bundle(data, digest, expected)
        self.assertEqual(admitted, provenance)
        for field, foreign in [('distro', 'debian'), ('image', 'debian:bookworm@sha256:' + 'b' * 64),
                               ('features', ['debian-pure'])]:
            wrong_recipe = dict(expected, **{field: foreign})
            with self.subTest(field=field), self.assertRaises(ValueError):
                BUILD.validate_bundle(data, digest, wrong_recipe)
        with self.assertRaises(ValueError):
            BUILD.build_command('debian-trixie', 'debian-pure', {})

    def test_reuse_failure_preserves_diagnostic_for_lifecycle_issue(self):
        from test_ci_optimization import BASH, step_script
        script = step_script('qemu-lane.yml', 'Reuse verified native CI binaries')
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            mock = '''python3() {
                if [[ "$2" == reuse ]]; then
                    echo 'Native build admission failed: archive checksum mismatch'
                    return 23
                fi
                printf '%s\\n' "$*" > "$RUNNER_TEMP/report-call"
            }
            '''
            result = subprocess.run([BASH, '-e', '-o', 'pipefail', '-c', mock + script],
                                    env=dict(os.environ, RUNNER_TEMP=root.as_posix(), DISTRO='debian',
                                             BUILD_IMAGE='fixture', BUILD_FEATURES='debian,pgp,license',
                                             QEMU_EVIDENCE_NAME='qemu-evidence-123-1-debian'),
                                    capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode, 23, result.stderr)
            log = root / 'qemu-evidence-123-1-debian/run-native-build/guest-check.log'
            self.assertIn('archive checksum mismatch', log.read_text())
            self.assertIn('status --distro debian --case-id qemu-debian-lifecycle --status failure',
                          (root / 'report-call').read_text())

    def test_automatic_lanes_reuse_ci_while_manual_keeps_serial_test_owner(self):
        from test_ci_gates import job_block
        root = Path(__file__).resolve().parents[1]
        ci = (root / '.github/workflows/ci.yml').read_text(encoding='utf-8')
        lane = (root / '.github/workflows/qemu-lane.yml').read_text(encoding='utf-8')
        matrix = (root / '.github/workflows/qemu-matrix.yml').read_text(encoding='utf-8')
        self.assertNotIn('native-build-artifact.py ready', job_block(matrix, 'prepare'))
        self.assertIn('needs: [qemu-preflight]', job_block(ci, 'qemu'))
        self.assertIn('needs: [qemu-preflight, fedora-sqlite]', job_block(ci, 'qemu-fedora'))
        for owner in ('linux-matrix', 'ubuntu'):
            block = job_block(ci, owner)
            self.assertIn('native-build-artifact.py build', block)
            self.assertLess(block.index('name: Upload native release pair'), block.index('name: Platform clippy'))
            self.assertIn('--locked --no-fail-fast -- --test-threads=1', block)
        for owner in ('build-staged', 'build-staged-ubuntu'):
            block = job_block(lane, owner)
            self.assertIn('!inputs.reuse-ci', block)
            if owner == 'build-staged-ubuntu':
                self.assertIn('--locked --no-fail-fast -- --test-threads=1', block)
                continue
            from test_native_contracts import NATIVE
            import shlex
            self.assertIn('run: python3 scripts/run-native-contracts.py ', block)
            command = block.split('run: python3 scripts/run-native-contracts.py ', 1)[1].splitlines()[0]
            with tempfile.TemporaryDirectory() as directory:
                arguments = shlex.split(command.replace('${{ inputs.features }}', 'debian,pgp,license')
                                       .replace('$RUNNER_TEMP', directory))
                self.assertIn('--staged-units', arguments)
                self.assertEqual(arguments[arguments.index('--output') + 1],
                                 directory + '/staged-unit-tests')
                for status in (0, 37):
                    with self.subTest(owner=owner, status=status), \
                            patch('sys.argv', ['run-native-contracts.py', *arguments]), \
                            patch.object(NATIVE.subprocess, 'run',
                                         return_value=subprocess.CompletedProcess([], status)) as run:
                        self.assertEqual(NATIVE.main(), status)
                        run.assert_called_once_with(
                            ['cargo', 'test', '--lib', '--bins', '--no-default-features',
                             '--features', 'debian,pgp,license', '--locked', '--no-fail-fast',
                             '--', '--test-threads=1'], check=False)
        guest = job_block(lane, 'guest')
        self.assertIn('native-build-artifact.py reuse', guest)
        self.assertIn('--timeout 60', guest)
        self.assertIn('actions: read', guest)
        self.assertNotIn('issues: write', lane)
        self.assertIn('inputs.staged && inputs.reuse-ci', guest)
        self.assertIn('if: inputs.staged && !inputs.reuse-ci', guest)
        self.assertIn("reuse-ci: ${{ github.event_name == 'push' || github.event_name == 'pull_request' || github.event_name == 'merge_group' }}", matrix)
        self.assertIn('  pull_request:\n  merge_group:', ci)
        self.assertIn('python3 scripts/ci-change-scope.py', ci)

    def test_cli_dispatches_build_and_reuse_with_exact_inputs(self):
        with tempfile.TemporaryDirectory() as directory:
            event_path = Path(directory) / 'event.json'
            event_path.write_text('{"number":440}', encoding='utf-8')
            for mode, method in [('build', 'build_and_package'), ('reuse', 'reuse')]:
                with self.subTest(mode=mode), patch.dict(os.environ, {'GITHUB_EVENT_PATH': str(event_path)}), \
                        patch.object(BUILD, method) as operation:
                    BUILD.main([mode, '--distro', 'ubuntu', '--image', 'ubuntu-24.04',
                                '--features', 'debian,pgp,license', '--destination', directory + '/staged'])
                    args = operation.call_args.args
                    self.assertEqual(args[:5], (Path.cwd(), 'ubuntu', 'ubuntu-24.04',
                                                'debian,pgp,license', Path(directory) / 'staged'))
                    if mode == 'reuse':
                        self.assertEqual(args[6], {'number': 440})

    def test_reuse_checks_live_attempt_and_writes_only_validated_files(self):
        for mode in ('valid', 'in-progress', 'queued', 'queued-artifact', 'waiting-artifact',
                     'incomplete-listing',
                     'rerun-artifact', 'changed-attempt', 'expired', 'older-attempt',
                     'invalid-artifact-timestamp', 'future-attempt', 'missing'):
            expected, provenance, payload = fixture()
            data = bundle(provenance, payload)
            run = dict(id=123, run_attempt=1, repository={'full_name': 'omg-cli/omg'},
                       path='.github/workflows/ci.yml', workflow_id=42, event='pull_request',
                       head_sha='c'*40, pull_requests=[{'number': 440}],
                       created_at='2026-09-20T08:55:00Z',
                       run_started_at='2026-09-20T09:00:00Z', status='completed', conclusion='success')
            if mode == 'in-progress':
                # Main CI's release job waits for QEMU; requiring workflow
                # completion before admitting its early artifact would deadlock.
                run.update(status='in_progress', conclusion=None)
            if mode in ('queued-artifact', 'waiting-artifact'):
                run.update(status=mode.split('-')[0], conclusion=None)
            if mode == 'rerun-artifact':
                run.update(run_attempt=2, run_started_at='2026-09-20T09:20:00Z',
                           status='in_progress', conclusion=None)
            artifact = dict(id=9, name='native-release-debian-1', size_in_bytes=len(data), expired=False,
                            created_at='2026-09-20T09:01:00Z', digest='sha256:' + hashlib.sha256(data).hexdigest())
            if mode == 'expired':
                artifact['expired'] = True
            if mode == 'older-attempt':
                artifact['created_at'] = '2026-09-20T08:54:59Z'
            if mode == 'invalid-artifact-timestamp':
                artifact['created_at'] = 'later'
            if mode == 'future-attempt':
                artifact['name'] = 'native-release-debian-2'
            run_lookups = 0
            artifact_lookups = 0
            def lookup(path):
                nonlocal run_lookups, artifact_lookups
                if path.endswith('/workflows/ci.yml'):
                    return {'id': 42, 'path': '.github/workflows/ci.yml'}
                if '/artifacts?' in path:
                    artifact_lookups += 1
                    if mode == 'incomplete-listing' and artifact_lookups == 1:
                        return {'total_count': 1, 'artifacts': []}
                    return {'total_count': 0 if mode == 'missing' else 1,
                            'artifacts': [] if mode == 'missing' else [artifact]}
                if path.endswith('/runs/123'):
                    run_lookups += 1
                    if mode == 'queued' and run_lookups == 1:
                        return dict(run, status='queued', conclusion=None, run_started_at=None)
                    if mode == 'changed-attempt' and run_lookups == 2:
                        return dict(run, run_attempt=2)
                    return run
                if mode == 'rerun-artifact' and path.endswith('/attempts/2/jobs?per_page=100'):
                    return {'total_count': 0, 'jobs': []}
                if mode == 'rerun-artifact' and path.endswith('/attempts/1'):
                    return dict(run, run_attempt=1, run_started_at='2026-09-20T09:00:00Z')
                if mode == 'rerun-artifact' and path.endswith('/attempts/1/jobs?per_page=100'):
                    return {'total_count': 0, 'jobs': []}
                self.fail('unexpected API request: ' + path)
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                (root / 'Cargo.toml').write_text('[package]\nversion="1.2.3"\n')
                (root / 'rust-toolchain.toml').write_text('[toolchain]\nchannel="1.95.0"\n')
                destination = root / 'staged'
                context = dict(GITHUB_REPOSITORY='omg-cli/omg', GITHUB_SHA='a'*40,
                               GITHUB_EVENT_NAME='pull_request', GITHUB_RUN_ID='123',
                               GITHUB_RUN_ATTEMPT=str(run['run_attempt']))
                event = {'number': 440, 'pull_request': {'head': {'sha': 'c'*40}}}
                response = b'HTTP/1.1 200 OK\r\n\r\n' + data
                with patch.object(BUILD, 'api_json', side_effect=lookup), patch.object(transport, 'api', return_value=response), \
                        patch.object(BUILD, 'command_output', return_value='a'*40), patch.object(BUILD.time, 'sleep'), \
                        patch.object(BUILD.time, 'monotonic', side_effect=range(0, 10000, 100)):
                    if mode in ('valid', 'in-progress', 'queued', 'queued-artifact',
                                'waiting-artifact', 'incomplete-listing'):
                        result = BUILD.reuse(root, 'debian', expected['image'], 'debian,pgp,license', destination, context, event)
                        self.assertEqual(result, provenance)
                        if mode == 'incomplete-listing':
                            self.assertEqual(artifact_lookups, 2)
                        self.assertEqual({path.name for path in destination.iterdir()},
                                         {provenance['archive'], provenance['archive']+'.sha256', 'native-build.json'})
                        self.assertEqual((destination / provenance['archive']).read_bytes(), payload)
                    else:
                        error_type = BUILD.ArtifactUnavailable if mode in ('missing', 'future-attempt') else ValueError
                        with self.assertRaises(error_type):
                            BUILD.reuse(root, 'debian', expected['image'], 'debian,pgp,license', destination, context, event)
                        self.assertFalse(destination.exists())

    def test_rerun_prefers_current_attempt_and_rejects_duplicate_current_artifact(self):
        run = dict(id=123, run_attempt=3, repository={'full_name': 'omg-cli/omg'},
                   path='.github/workflows/ci.yml', workflow_id=42, event='pull_request',
                   head_sha='c'*40, pull_requests=[{'number': 440}],
                   created_at='2026-09-20T08:55:00Z',
                   run_started_at='2026-09-20T09:30:00Z', status='in_progress', conclusion=None)
        artifacts = [dict(id=attempt, name=f'native-release-debian-{attempt}',
                          size_in_bytes=10, expired=False,
                          created_at=('2026-09-20T09:31:00Z' if attempt == 3 else
                                      f'2026-09-20T09:{attempt:02d}:00Z')) for attempt in (1, 2, 3)]
        context = dict(GITHUB_REPOSITORY='omg-cli/omg', GITHUB_SHA='a'*40,
                       GITHUB_EVENT_NAME='pull_request', GITHUB_RUN_ID='123', GITHUB_RUN_ATTEMPT='3')
        event = {'number': 440, 'pull_request': {'head': {'sha': 'c'*40}}}

        def lookup(path):
            if path.endswith('/workflows/ci.yml'):
                return {'id': 42, 'path': '.github/workflows/ci.yml'}
            if path.endswith('/runs/123'):
                return run
            if '/artifacts?' in path:
                return {'total_count': len(artifacts), 'artifacts': artifacts}
            self.fail('unexpected API request: ' + path)

        with tempfile.TemporaryDirectory() as directory:
            with patch.object(BUILD, 'api_json', side_effect=lookup), \
                    patch.object(BUILD, 'command_output', return_value='a'*40):
                selected, _, _, attempt = BUILD.find_native_artifact(
                    Path(directory), 'debian', context, event)
                self.assertEqual((selected['id'], attempt), (3, 3))
                artifacts.append(dict(artifacts[2], id=99))
                with self.assertRaisesRegex(ValueError, 'ambiguous native artifact'):
                    BUILD.find_native_artifact(Path(directory), 'debian', context, event)
    def test_partial_rerun_reuses_only_successful_unrerun_native_owner(self):
        expected, provenance, payload = fixture()
        data = bundle(provenance, payload)
        run = dict(id=123, run_attempt=2, repository={'full_name': 'omg-cli/omg'},
                   path='.github/workflows/ci.yml', workflow_id=42, event='pull_request',
                   head_sha='c'*40, pull_requests=[{'number': 440}],
                   created_at='2026-09-20T08:55:00Z',
                   run_started_at='2026-09-20T10:00:00Z', status='completed', conclusion='failure')
        prior_run = dict(run, run_attempt=1, run_started_at='2026-09-20T09:00:00Z')
        job = dict(id=17, name='Linux (debian)', run_id=123, run_attempt=1,
                   head_sha='c'*40, status='completed', conclusion='success',
                   started_at='2026-09-20T09:00:30Z', completed_at='2026-09-20T09:02:00Z')
        artifact = dict(id=9, name='native-release-debian-1', size_in_bytes=len(data),
                        expired=False, created_at='2026-09-20T09:01:00Z',
                        digest='sha256:' + hashlib.sha256(data).hexdigest())
        for mode in ('valid', 'reran-owner', 'queued-owner', 'unlisted-owner', 'failed-owner', 'wrong-head',
                     'late-artifact', 'intermediate-reran-owner', 'latest-failed', 'latest-pending',
                     'latest-wrong-head', 'latest-wrong-interval', 'latest-zero-id'):
            selected_run = dict(run, run_attempt=3,
                                run_started_at='2026-09-20T11:00:00Z') \
                if mode == 'intermediate-reran-owner' else run
            native_job = dict(job)
            candidate_artifact = dict(artifact)
            # GitHub includes the carried job in attempt 2 and rewrites its
            # run_attempt field, but its start time remains in attempt 1.
            current_jobs = [dict(job, id=117, run_attempt=2)]
            if mode == 'latest-failed': current_jobs[0]['conclusion'] = 'failure'
            if mode == 'latest-pending': current_jobs[0]['status'] = 'in_progress'
            if mode == 'latest-wrong-head': current_jobs[0]['head_sha'] = 'd'*40
            if mode == 'latest-wrong-interval': current_jobs[0]['completed_at'] = '2026-09-20T09:03:00Z'
            if mode == 'latest-zero-id': current_jobs[0]['id'] = 0
            if mode == 'reran-owner':
                current_jobs.append(dict(job, id=18, run_attempt=2,
                                         started_at='2026-09-20T10:00:30Z'))
            if mode == 'queued-owner':
                current_jobs.append(dict(job, id=18, run_attempt=2, started_at=None, status='queued'))
            if mode == 'unlisted-owner':
                current_jobs.clear()
            if mode == 'failed-owner':
                native_job['conclusion'] = 'failure'
            if mode == 'wrong-head':
                native_job['head_sha'] = 'd'*40
            if mode == 'late-artifact':
                candidate_artifact['created_at'] = '2026-09-20T09:03:00Z'
            def lookup(path):
                if path.endswith('/workflows/ci.yml'):
                    return {'id': 42, 'path': '.github/workflows/ci.yml'}
                if path.endswith('/runs/123'):
                    return selected_run
                if path.endswith('/attempts/1'):
                    return prior_run
                if path.endswith('/attempts/1/jobs?per_page=100'):
                    return {'total_count': 1, 'jobs': [native_job]}
                if path.endswith('/attempts/2'):
                    return dict(run, run_started_at='2026-09-20T10:00:00Z')
                if path.endswith('/attempts/2/jobs?per_page=100'):
                    if mode == 'intermediate-reran-owner':
                        return {'total_count': 1, 'jobs': [dict(job, id=18, run_attempt=2,
                            started_at='2026-09-20T10:00:30Z', conclusion='failure')]}
                    return {'total_count': len(current_jobs), 'jobs': current_jobs}
                if path.endswith('/attempts/3/jobs?per_page=100'):
                    return {'total_count': len(current_jobs), 'jobs': current_jobs}
                if '/artifacts?' in path:
                    return {'total_count': 1, 'artifacts': [candidate_artifact]}
                self.fail('unexpected API request: ' + path)
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                (root / 'Cargo.toml').write_text('[package]\nversion="1.2.3"\n')
                (root / 'rust-toolchain.toml').write_text('[toolchain]\nchannel="1.95.0"\n')
                destination = root / 'staged'
                context = dict(GITHUB_REPOSITORY='omg-cli/omg', GITHUB_SHA='a'*40,
                               GITHUB_EVENT_NAME='pull_request', GITHUB_RUN_ID='123',
                               GITHUB_RUN_ATTEMPT=str(selected_run['run_attempt']))
                event = {'number': 440, 'pull_request': {'head': {'sha': 'c'*40}}}
                response = b'HTTP/1.1 200 OK\r\n\r\n' + data
                with patch.object(BUILD, 'api_json', side_effect=lookup), patch.object(transport, 'api', return_value=response), \
                        patch.object(BUILD, 'command_output', return_value='a'*40), patch.object(BUILD.time, 'sleep'), \
                        patch.object(BUILD.time, 'monotonic', side_effect=range(0, 10000, 100)):
                    if mode == 'valid':
                        result = BUILD.reuse(root, 'debian', expected['image'], 'debian,pgp,license',
                                             destination, context, event)
                        self.assertEqual(result, provenance)
                        self.assertEqual((destination / provenance['archive']).read_bytes(), payload)
                    else:
                        with self.assertRaises((ValueError, BUILD.ArtifactUnavailable)):
                            BUILD.reuse(root, 'debian', expected['image'], 'debian,pgp,license',
                                        destination, context, event)
                        self.assertFalse(destination.exists())

    def test_producer_run_identity_uses_api_head_but_archive_uses_checkout_sha(self):
        expected = dict(repository='omg-cli/omg', workflow_id=42, event='pull_request',
                        head_sha='c' * 40, pr_number=440)
        run = dict(id=123, run_attempt=1, repository={'full_name': 'omg-cli/omg'},
                   path='.github/workflows/ci.yml', workflow_id=42, event='pull_request',
                   head_sha='c' * 40, pull_requests=[{'number': 440}],
                   created_at='2026-09-20T08:55:00Z',
                   run_started_at='2026-09-20T09:00:00Z', status='in_progress', conclusion=None)
        BUILD.validate_producer_run(run, expected)
        for key, value in [('id', True), ('run_attempt', 0), ('workflow_id', 99),
                           ('path', '.github/workflows/other.yml'), ('event', 'workflow_dispatch'),
                           ('head_sha', 'a'*40), ('pull_requests', [{'number': 441}]),
                           ('repository', {'full_name': 'foreign/repo'}),
                           ('created_at', 'invalid')]:
            candidate = dict(run, **{key: value})
            with self.subTest(key=key), self.assertRaises(ValueError):
                BUILD.validate_producer_run(candidate, expected)

    def test_rerun_creation_timestamp_may_follow_start_by_one_second(self):
        # Observed in GitHub's attempt-4 API response for run 35808194836.
        expected = dict(repository='omg-cli/omg', workflow_id=42, event='pull_request',
                        head_sha='c' * 40, pr_number=440)
        run = dict(id=123, run_attempt=4, repository={'full_name': 'omg-cli/omg'},
                   path='.github/workflows/ci.yml', workflow_id=42, event='pull_request',
                   head_sha='c' * 40, pull_requests=[{'number': 440}],
                   created_at='2026-09-23T03:26:12Z',
                   run_started_at='2026-09-23T03:26:11Z',
                   status='completed', conclusion='failure')
        BUILD.validate_producer_run(run, expected)

        malformed = dict(run, run_started_at='not-a-timestamp')
        with self.assertRaisesRegex(ValueError, '^invalid producer timestamp$'):
            BUILD.validate_producer_run(malformed, expected)

    def test_packager_proves_build_invocation_and_exact_pair_before_admission(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'target/release').mkdir(parents=True)
            for name in ('omg', 'omgd'):
                (root / 'target/release' / name).write_bytes(('fixture-' + name).encode())
            for name in ('README.md', 'LICENSE'):
                (root / name).write_text(name)
            (root / 'Cargo.toml').write_text('[package]\nversion = "1.2.3"\n')
            (root / 'rust-toolchain.toml').write_text('[toolchain]\nchannel = "1.95.0"\n')
            context = dict(GITHUB_SHA='a' * 40, GITHUB_RUN_ID='123', GITHUB_RUN_ATTEMPT='1',
                           GITHUB_REPOSITORY='omg-cli/omg',
                           GITHUB_WORKFLOW_REF='omg-cli/omg/.github/workflows/ci.yml@refs/heads/main')
            def output(argv):
                if argv[0] == 'git':
                    return 'a' * 40
                return 'rustc 1.95.0 (fixture)\nhost: x86_64-unknown-linux-gnu'
            with patch.object(BUILD, 'command_output', side_effect=output), patch.object(BUILD.subprocess, 'run') as run:
                provenance = BUILD.build_and_package(root, 'debian', 'debian:bookworm@sha256:' + 'b'*64,
                                                     'debian,pgp,license', root / 'output', context)
            self.assertEqual(run.call_count, 1)
            self.assertEqual(run.call_args.args[0][0:4], ['cargo', 'build', '--timings', '--release'])
            self.assertEqual(run.call_args.kwargs['env']['RUSTFLAGS'], '')
            payload = (root / 'output' / provenance['archive']).read_bytes()
            checksum = root / 'output' / (provenance['archive'] + '.sha256')
            self.assertEqual(checksum.read_bytes(),
                             f"{BUILD.sha256(payload)}  {provenance['archive']}\n".encode())
            data = bundle(provenance, payload)
            expected = {key: provenance[key] for key in fixture()[0]}
            self.assertEqual(BUILD.validate_bundle(data, 'sha256:' + hashlib.sha256(data).hexdigest(), expected)[0], provenance)

    def test_build_command_matches_published_recipe_and_rejects_instrumentation(self):
        for distro, features, cpu in (
            ('arch', 'arch,pgp,license', '-C target-cpu=x86-64-v2'),
            ('debian', 'debian,pgp,license', ''),
            ('ubuntu', 'debian,pgp,license', ''),
            ('fedora', 'fedora,pgp,license', ''),
        ):
            with self.subTest(distro=distro):
                argv, env = BUILD.build_command(distro, features, {'CARGO_PROFILE_DEV_LTO': 'off'})
                self.assertEqual(argv, ['cargo', 'build', '--timings', '--release',
                                        '--no-default-features', '--features', features, '--locked'])
                self.assertEqual(env['RUSTFLAGS'], cpu)
                self.assertEqual(env['CARGO_PROFILE_DEV_LTO'], 'off')
        for overrides in ({'CARGO_PROFILE_RELEASE_LTO': 'off'}, {'RUSTFLAGS': '-Cinstrument-coverage'},
                          {'CARGO_ENCODED_RUSTFLAGS': '-Zsomething'}, {'RUSTC_WRAPPER': 'unknown'},
                          {'CARGO_TARGET_DIR': '/foreign'}, {'CARGO_BUILD_TARGET_DIR': '/foreign'},
                          {'CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS': '-Cinstrument-coverage'},
                          {'CARGO_BUILD_RUSTFLAGS': '-Cinstrument-coverage'}):
            with self.subTest(overrides=overrides), self.assertRaises(ValueError):
                BUILD.build_command('debian', 'debian,pgp,license', overrides)
        with self.assertRaises(ValueError):
            BUILD.build_command('debian', 'arch,pgp,license', {})

    def test_exact_pair_recipe_and_server_digest_admitted(self):
        expected, provenance, payload = fixture()
        data = bundle(provenance, payload)
        result, files = BUILD.validate_bundle(data, 'sha256:' + hashlib.sha256(data).hexdigest(), expected)
        self.assertEqual(result, provenance)
        self.assertEqual(files[provenance['archive']], payload)

    def test_every_compatibility_dimension_is_enforced(self):
        expected, provenance, payload = fixture()
        for field in expected:
            forged = copy.deepcopy(provenance)
            forged[field] = [] if field == 'features' else 2 if field == 'run_attempt' else 'foreign'
            data = bundle(forged, payload)
            with self.subTest(field=field), self.assertRaises(ValueError):
                BUILD.validate_bundle(data, 'sha256:' + hashlib.sha256(data).hexdigest(), expected)

    def test_archive_and_each_binary_digest_cannot_be_substituted(self):
        for field in ('archive_sha256', 'omg', 'omgd'):
            expected, provenance, payload = fixture()
            if field == 'archive_sha256':
                provenance[field] = 'f' * 64
            else:
                provenance['binaries'][field] = 'f' * 64
            data = bundle(provenance, payload)
            with self.subTest(field=field), self.assertRaises(ValueError):
                BUILD.validate_bundle(data, 'sha256:' + hashlib.sha256(data).hexdigest(), expected)

    def test_recorded_compiler_and_invocation_must_match_the_recipe(self):
        for field, value in [('compiler', 'rustc 1.94.0 (foreign)\nhost: x86_64-unknown-linux-gnu'),
                             ('compiler', 'rustc 1.95.0 (foreign)\nhost: aarch64-unknown-linux-gnu'),
                             ('build_argv', ['cargo', 'build', '--profile', 'dev'])]:
            expected, provenance, payload = fixture()
            provenance[field] = value
            data = bundle(provenance, payload)
            with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                BUILD.validate_bundle(data, 'sha256:' + hashlib.sha256(data).hexdigest(), expected)

    def test_missing_wrong_server_digest_and_extra_members_rejected(self):
        expected, provenance, payload = fixture()
        data = bundle(provenance, payload)
        for digest in (None, 'sha256:' + 'f' * 64):
            with self.subTest(digest=digest), self.assertRaises(ValueError):
                BUILD.validate_bundle(data, digest, expected)
        for name in ('../escape', '/absolute', 'extra.json', 'nested/native-build.json'):
            data = bundle(provenance, payload, (name, 'extra'))
            with self.subTest(name=name), self.assertRaises(ValueError):
                BUILD.validate_bundle(data, 'sha256:' + hashlib.sha256(data).hexdigest(), expected)

    def test_archive_links_and_foreign_members_rejected_even_with_updated_hashes(self):
        for kind in (tarfile.SYMTYPE, tarfile.LNKTYPE, tarfile.FIFOTYPE, tarfile.REGTYPE):
            expected, provenance, _ = fixture()
            buffer = io.BytesIO()
            with tarfile.open(fileobj=buffer, mode='w:gz') as stream:
                member = tarfile.TarInfo('../escape')
                member.type = kind
                member.linkname = '/etc/shadow'
                stream.addfile(member)
            payload = buffer.getvalue()
            provenance['archive_sha256'] = hashlib.sha256(payload).hexdigest()
            data = bundle(provenance, payload)
            with self.subTest(kind=kind), self.assertRaises(ValueError):
                BUILD.validate_bundle(data, 'sha256:' + hashlib.sha256(data).hexdigest(), expected)

        expected, provenance, safe_payload = fixture()
        buffer = io.BytesIO()
        with tarfile.open(fileobj=io.BytesIO(safe_payload), mode='r:gz') as safe, \
                tarfile.open(fileobj=buffer, mode='w:gz') as output:
            for member in safe:
                output.addfile(member, safe.extractfile(member))
            foreign = tarfile.TarInfo('../escape')
            foreign.size = len(b'foreign')
            output.addfile(foreign, io.BytesIO(b'foreign'))
        payload = buffer.getvalue()
        provenance['archive_sha256'] = hashlib.sha256(payload).hexdigest()
        data = bundle(provenance, payload)
        with self.assertRaises(ValueError):
            BUILD.validate_bundle(data, 'sha256:' + hashlib.sha256(data).hexdigest(), expected)


if __name__ == '__main__':
    unittest.main()
