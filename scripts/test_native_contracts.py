"""Receipts must derive from observed executions of reviewed assertions."""
import contextlib
import io
import sys
import xml.etree.ElementTree as ET
import importlib.util
import copy
import hashlib
import json
from pathlib import Path
import unittest
import tempfile
import os
import shutil
import subprocess
from unittest.mock import patch

from test_contract_coverage import fixture

SPEC = importlib.util.spec_from_file_location(
    'native_contracts', Path(__file__).with_name('run-native-contracts.py'))
NATIVE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(NATIVE)


class WholeSuiteAdmission(unittest.TestCase):
    def test_staged_cargo_run_does_not_republish_fedora_receipts(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            for name in ('selection.json', 'source-tests.json', 'junit.xml', 'operator-note.txt'):
                (output / name).write_text('previous run')
            with patch.object(NATIVE.subprocess, 'run', return_value=subprocess.CompletedProcess([], 1)):
                self.assertEqual(NATIVE.staged_units('arch,license', output), 1)
            self.assertEqual([path.name for path in output.iterdir()], ['operator-note.txt'])

    def test_ubuntu_2604_requires_native_apt_candidate_execution(self):
        workflow = (Path(__file__).resolve().parents[1]
                    / '.github/workflows/ci.yml').read_text()
        lane = workflow.split('- platform: ubuntu-2604\n', 1)[1]
        platform_id = lane.split('contract_platform:', 1)[1].splitlines()[0].strip()
        self.assertEqual(platform_id, 'ubuntu')
        identity = 'omg::debian_tests::debian_specific::test_debian_stable_packages'
        execution = {'counts': {'selected': 2, 'passed': 1, 'failed': 0, 'retried': 0},
                     'tests': {identity: {'selection_state': 'selected', 'runtime_skip': True,
                                          'runtime_skip_reason': 'requires Debian',
                                          'attempts': [{'result': 'SKIPPED'}]}}}
        with patch.dict(os.environ, {'OMG_CONTRACT_PLATFORM': platform_id}):
            with self.assertRaisesRegex(ValueError, 'unexplained native runtime skip'):
                NATIVE.admission_exit_code(0, execution, True)
            executed = copy.deepcopy(execution)
            executed['counts']['passed'] = 2
            executed['tests'][identity].update(
                runtime_skip=False, runtime_skip_reason=None,
                attempts=[{'result': 'PASS'}])
            self.assertEqual(NATIVE.admission_exit_code(0, executed, True), 0)
        with patch.dict(os.environ, {'OMG_CONTRACT_PLATFORM': 'debian-trixie'}):
            with self.assertRaisesRegex(ValueError, 'unexplained native runtime skip'):
                NATIVE.admission_exit_code(0, execution, True)

    def test_unmapped_first_failure_survives_a_successful_retry(self):
        binary = 'omg::unmapped'
        listing = {'test-count': 1, 'rust-suites': {binary: {
            'binary-id': binary, 'status': 'listed', 'testcases': {
                'behavior': {'ignored': False, 'filter-match': {'status': 'matches'}}}}}}
        for history, expected in (('', 0), ('<flakyFailure time="0.1"/>', 1),
                                  ('<failure/>', 1)):
            with self.subTest(history=history):
                xml = (f'<testsuites><testsuite name="{binary}"><testcase '
                       f'classname="{binary}" name="behavior" time="0.2">'
                       f'{history}</testcase></testsuite></testsuites>').encode()
                execution = NATIVE.SELECTION.reconcile(listing, xml, [binary])
                self.assertEqual(NATIVE.admission_exit_code(0, execution, True), expected)
                self.assertEqual(NATIVE.admission_exit_code(17, execution, True), 1)
                self.assertEqual(NATIVE.admission_exit_code(0, execution, False), 1)

    def test_selected_unmapped_runtime_skip_blocks_native_summary(self):
        binary = 'omg::unmapped'
        listing = {'test-count': 1, 'rust-suites': {binary: {
            'binary-id': binary, 'status': 'listed', 'testcases': {
                'behavior': {'ignored': False, 'filter-match': {'status': 'matches'}}}}}}
        xml = (f'<testsuites><testsuite name="{binary}"><testcase '
               f'classname="{binary}" name="behavior" time="0.2">'
               '<skipped/></testcase></testsuite></testsuites>').encode()
        execution = NATIVE.SELECTION.reconcile(listing, xml, [binary])
        self.assertEqual(execution['counts']['selected'], 1)
        self.assertEqual(execution['counts']['skipped'], 1)
        with self.assertRaisesRegex(ValueError, 'unexplained selected native test skip'):
            NATIVE.admission_exit_code(0, execution, True)

    def test_only_named_and_explained_host_skips_can_leave_native_contracts_green(self):
        known = 'omg::cli::self_update::tests::elevated_verifier_rejects_another_users_helper'
        reason = 'elevated verifier ownership test requires root'
        execution = {'counts': {'selected': 2, 'passed': 1, 'failed': 0, 'retried': 0},
                     'tests': {known: {'selection_state': 'selected', 'runtime_skip': True,
                                       'runtime_skip_reason': reason,
                                       'attempts': [{'result': 'SKIPPED'}]}}}
        for uid in (0, 1000):
            with self.subTest(uid=uid), \
                    patch.dict(os.environ, {'OMG_CONTRACT_PLATFORM': 'portable'}), \
                    patch.object(NATIVE.os, 'geteuid', return_value=uid, create=True):
                if uid == 0:
                    with self.assertRaisesRegex(ValueError, 'root-only test skipped on root runner'):
                        NATIVE.admission_exit_code(0, execution, True)
                else:
                    self.assertEqual(NATIVE.admission_exit_code(0, execution, True), 0)
                    self.assertEqual(NATIVE.explained_runtime_skips(execution),
                                     [{'test_id': known, 'reason': reason}])
                for mutation in ('unknown-id', 'wrong-reason', 'unexpected-pass'):
                    invalid = copy.deepcopy(execution)
                    if mutation == 'unknown-id':
                        invalid['tests']['omg::unknown'] = invalid['tests'].pop(known)
                    elif mutation == 'wrong-reason':
                        invalid['tests'][known]['runtime_skip_reason'] = 'unexpected environment failure'
                    else:
                        invalid['counts']['passed'] = 2
                    with self.subTest(mutation=mutation):
                        if mutation == 'unexpected-pass' and uid != 0:
                            self.assertEqual(NATIVE.admission_exit_code(0, invalid, True), 1)
                        else:
                            message = ('root-only test skipped on root runner'
                                       if mutation == 'unexpected-pass'
                                       else 'unexplained native runtime skip')
                            with self.assertRaisesRegex(ValueError, message):
                                NATIVE.admission_exit_code(0, invalid, True)

    def test_ignored_known_skip_cannot_offset_unexplained_selected_skip(self):
        known = 'omg::e2e_runtime_management::test_use_node_lts'
        execution = {'counts': {'selected': 2, 'passed': 1, 'failed': 0, 'retried': 0},
                     'tests': {
                         known: {'selection_state': 'ignored', 'runtime_skip': True,
                                 'runtime_skip_reason': NATIVE.NETWORK_SKIP_REASON,
                                 'attempts': [{'result': 'SKIPPED'}]},
                         'omg::selected::unexpected': {'selection_state': 'selected',
                                                       'runtime_skip': False,
                                                       'runtime_skip_reason': None,
                                                       'attempts': [{'result': 'SKIPPED'}]},
                     }}
        with patch.dict(os.environ, {'OMG_CONTRACT_PLATFORM': 'portable'}):
            with self.assertRaisesRegex(ValueError, 'unselected native runtime skip marker'):
                NATIVE.admission_exit_code(0, execution, True)


@unittest.skipUnless(os.name == 'posix' and shutil.which('runuser'), 'requires Linux runuser')
class NativeRunner(unittest.TestCase):
    def test_cli_runner_drops_root_and_preserves_arguments_and_exit(self):
        runner = Path(__file__).with_name('native-test-runner.sh').resolve()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            root.chmod(0o755)
            for name in ('cli_comprehensive-fixture', 'install_update_comprehensive-fixture',
                         'update_integration-fixture',
                         'coverage_10-fixture', 'e2e_runtime_management-fixture',
                         'env_lockfile_integrity-fixture', 'init_daemon_startup-fixture', 'other-fixture'):
                binary = root / name
                binary.write_text('#!/bin/sh\nid -u\nprintf "%s\\n" "$1"\nexit 23\n')
                binary.chmod(0o755)
                result = subprocess.run(['bash', str(runner), str(binary), 'argument with spaces'],
                                        capture_output=True, text=True, timeout=10)
                self.assertEqual(result.returncode, 23, result.stderr)
                uid, argument = result.stdout.splitlines()
                self.assertEqual(argument, 'argument with spaces')
                if os.getuid() == 0 and name != 'other-fixture':
                    self.assertNotEqual(int(uid), 0)
                else:
                    self.assertEqual(int(uid), os.getuid())


def parser_fixture():
    manifest, _, _, provenance, required = fixture()
    contract = manifest['contracts'][0]
    contract['requires'] = ['parser']
    contract['assertions'] = {'parser': ['value-preserved']}
    contract['tests'][0].update(lane='native-parser', evidence=['parser'], assertions=['value-preserved'])
    provenance['lane'] = 'native-parser'
    report = {'tests': {'install-dry-run-state': {
        'runtime_skip': False, 'attempts': [{'result': 'PASS', 'duration_ms': 2}]}}}
    return manifest, provenance, report, required


class NativeReceipts(unittest.TestCase):
    def test_debian_native_recipe_selects_ubuntu_compatibility(self):
        args = NATIVE.cargo_test_args('debian,pgp,license')
        suites = [args[index + 1] for index, value in enumerate(args) if value == '--test']
        self.assertEqual(suites.count('ubuntu_compatibility_tests'), 1)

    def test_debian_pure_native_recipe_selects_ubuntu_compatibility(self):
        args = NATIVE.cargo_test_args('debian-pure')
        suites = [args[index + 1] for index, value in enumerate(args) if value == '--test']
        self.assertEqual(suites.count('ubuntu_compatibility_tests'), 1)

    def test_incompatible_native_recipes_do_not_select_ubuntu_compatibility(self):
        for features in ('pgp,license', 'arch,pgp,license', 'fedora,pgp,license', 'macos,pgp,license'):
            with self.subTest(features=features):
                args = NATIVE.cargo_test_args(features)
                suites = [args[index + 1] for index, value in enumerate(args) if value == '--test']
                self.assertEqual(suites.count('ubuntu_compatibility_tests'), 0)

    def test_every_native_owner_selects_daemon_cache_and_concurrency_suites(self):
        for features in ('pgp,license', 'arch,pgp,license', 'debian,pgp,license',
                         'debian-pure', 'fedora,pgp,license', 'macos,pgp,license'):
            with self.subTest(features=features):
                args = NATIVE.cargo_test_args(features)
                suites = [args[index + 1] for index, value in enumerate(args) if value == '--test']
                for suite in ('daemon_e2e_caching', 'daemon_e2e_concurrency'):
                    self.assertEqual(suites.count(suite), 1)

    def test_reviewed_cli_fault_contracts_are_admitted_without_general_fault_credit(self):
        manifest, provenance, report, _ = parser_fixture()
        actual = json.loads((Path(__file__).resolve().parents[1] / 'tests/contracts/manifest.json').read_text())
        contracts = [c for c in actual['contracts'] if any(
            b['lane'] == 'native-cli-fixture' and 'fault' in b['evidence'] for b in c['tests'])]
        self.assertEqual(len(contracts), 12)
        manifest['contracts'] = contracts
        provenance.update(platform='arch', features=['arch', 'pgp', 'license'], lane='native-cli-fixture')
        execution = report['tests']['install-dry-run-state']
        report['tests'] = {b['id']: execution for c in contracts for b in c['tests']}
        rows, required = NATIVE.behavior_receipts(manifest, provenance, report)
        self.assertEqual(len(required), 12)
        self.assertTrue(all('fault' in row['evidence'] for row in rows))
        unrelated = 'omg::e2e_runtime_management::test_detect_nvmrc'
        contracts[0]['tests'][0]['id'] = unrelated
        report['tests'][unrelated] = execution
        with self.assertRaisesRegex(ValueError, 'unsupported fixture evidence'):
            NATIVE.behavior_receipts(manifest, provenance, report)

    def test_fault_and_concurrency_receipts_require_reviewed_daemon_owners(self):
        for name, kind in (
            ('concurrent_pings_preserve_boundary_ids_and_backend_state', 'concurrency'),
            ('incomplete_frames_disconnect_without_breaking_a_fresh_client', 'fault'),
        ):
            manifest, provenance, report, _ = parser_fixture()
            identity = 'omg::coverage_18::' + name
            contract = manifest['contracts'][0]
            contract.update(binary='omgd', requires=[kind], assertions={kind: ['observed-condition']})
            contract['tests'][0].update(lane='native-daemon-fixture', id=identity,
                evidence=[kind], assertions=['observed-condition', 'fixture-cleanup'])
            provenance.update(lane='native-daemon-fixture', binaries={'omgd': 'd' * 64})
            report['tests'][identity] = report['tests'].pop('install-dry-run-state')
            rows, _ = NATIVE.behavior_receipts(manifest, provenance, report)
            self.assertEqual(rows[0]['evidence'], [kind])
            provenance['lane'] = 'native-cli-fixture'
            contract['tests'][0]['lane'] = 'native-cli-fixture'
            with self.assertRaises(ValueError):
                NATIVE.behavior_receipts(manifest, provenance, report)

    def test_daemon_subject_is_the_owned_production_server_harness(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / 'target'
            target.mkdir()
            harness = target / 'coverage-18'
            harness.write_bytes(b'production server inside integration harness')
            before = NATIVE.sha256_file(harness)
            _, _, _, provenance, _ = fixture()
            observed = NATIVE.daemon_provenance(provenance, {'source': 'fixture'}, harness, before)
            self.assertEqual(observed['binaries']['omgd'], before)
            self.assertEqual(observed['subject_kind'], 'production-server-test-harness-injected-backend')
            harness.write_bytes(b'replaced harness')
            with self.assertRaisesRegex(ValueError, 'changed during execution'):
                NATIVE.daemon_provenance(provenance, {'source': 'fixture'}, harness, before)
            listing = {'rust-build-meta': {'target-directory': str(target)}, 'rust-suites': {
                'omg::bin/omgd': {'package-id': 'omg'},
                'omg::coverage_18': {'package-id': 'omg', 'binary-path': str(harness)}}}
            self.assertEqual(NATIVE.daemon_subject(listing, root), harness)
            listing['rust-suites']['omg::coverage_18']['package-id'] = 'foreign'
            with self.assertRaisesRegex(ValueError, 'package'):
                NATIVE.daemon_subject(listing, root)
            listing['rust-suites']['omg::coverage_18']['package-id'] = 'omg'
            listing['rust-suites']['omg::coverage_18']['binary-path'] = str(root / 'outside')
            (root / 'outside').write_bytes(b'foreign')
            with self.assertRaisesRegex(ValueError, 'harness'):
                NATIVE.daemon_subject(listing, root)

    def test_daemon_receipts_preserve_failures_skips_and_harness_identity(self):
        manifest, provenance, report, required = parser_fixture()
        identity = 'omg::coverage_18::package_inventory_and_updates_survive_the_production_transport'
        contract = manifest['contracts'][0]
        contract.update(binary='omgd', requires=['success'], assertions={'success': ['exact-inventory']})
        contract['tests'][0].update(lane='native-daemon-fixture', id=identity,
            evidence=['success'], assertions=['exact-inventory', 'fixture-cleanup'])
        provenance.update(lane='native-daemon-fixture', binaries={'omgd': 'd' * 64})
        report['tests'][identity] = report['tests'].pop('install-dry-run-state')
        rows, selected = NATIVE.behavior_receipts(manifest, provenance, report)
        self.assertEqual(selected, required)
        self.assertEqual(rows[0]['binary_sha256'], 'd' * 64)
        self.assertEqual(rows[0]['evidence'], ['success'])
        contract['surface'] = 'ipc:Status'
        contract['source'] = 'src/daemon/protocol.rs'
        manifest['interfaces'] = [dict(id='ipc:Status', binary='omgd', source='src/daemon/protocol.rs', platforms=['arch'])]
        manifest['gaps'] = [dict(surface='omgd', platforms=['arch'], owner='daemon',
                                reason='process behavior remains unverified', missing=['success'])]
        surface = dict(schema_version=1, binary='omgd', available=True,
                       build={key: provenance[key] for key in ('source_sha', 'platform', 'os', 'arch', 'features')},
                       commands=[dict(path='omgd', arguments=[])])
        manifest['surface_digests'] = [dict(binary='omgd', platform='arch', features=provenance['features'],
            sha256=hashlib.sha256(json.dumps({key: value for key, value in surface.items() if key != 'build'},
                sort_keys=True, separators=(',', ':')).encode()).hexdigest())]
        admitted = NATIVE.COVERAGE.admit(manifest, [surface], rows, provenance, selected)
        self.assertTrue(admitted['passed'])
        self.assertFalse(admitted['behavioral_progress']['target_met'])
        report['tests'][identity]['attempts'].insert(0, {'result': 'FAIL', 'duration_ms': 1})
        rows, _ = NATIVE.behavior_receipts(manifest, provenance, report)
        self.assertEqual([row['result'] for row in rows], ['FAIL', 'PASS'])
        self.assertEqual(rows[0]['assertions'], [])
        self.assertFalse(NATIVE.COVERAGE.admit(manifest, [surface], rows, provenance, selected)['passed'])
        report['tests'][identity]['runtime_skip'] = True
        rows, _ = NATIVE.behavior_receipts(manifest, provenance, report)
        self.assertEqual([row['result'] for row in rows], ['BLOCKED', 'BLOCKED'])
        self.assertTrue(all(not row['evidence'] for row in rows))
        contract['tests'][0]['id'] = 'omg::coverage_18::unreviewed'
        with self.assertRaises(ValueError):
            NATIVE.behavior_receipts(manifest, provenance, report)

    def test_real_daemon_manifest_has_only_reviewed_production_server_assertions(self):
        root = Path(__file__).resolve().parents[1]
        manifest = json.loads((root / 'tests/contracts/manifest.json').read_text())
        mapped = [contract for contract in manifest['contracts']
                  if any(binding['lane'] == 'native-daemon-fixture' for binding in contract['tests'])]
        self.assertEqual(len(mapped), 26)
        selected = set()
        for contract in mapped:
            self.assertEqual(contract['binary'], 'omgd')
            self.assertTrue(contract['critical'])
            self.assertIn('not native package transactions', contract['scope'])
            for binding in contract['tests']:
                self.assertIn(binding['id'], NATIVE.DAEMON_TESTS)
                self.assertIn('fixture-cleanup', binding['assertions'])
                promised = {assertion for kind in binding['evidence']
                            for assertion in contract['assertions'][kind]}
                self.assertTrue(promised <= set(binding['assertions']))
                selected.add(binding['id'])
        self.assertEqual(selected, NATIVE.DAEMON_TESTS)
        health = next(c for c in mapped if c['id'] == 'omgd.health-live-process.server-fixture')
        policy = json.loads((root / 'tests/contracts/platforms.json').read_text())
        self.assertEqual(set(health['platforms']), {o['id'] for o in policy['owners'] if o['os'] == 'linux'})
        capacity = next(c for c in mapped if c['id'] == 'omgd.connection-capacity.server-fixture')
        self.assertEqual(capacity['source'], 'src/daemon/server.rs')
        self.assertEqual(set(capacity['requires']), {'concurrency', 'state'})
        gaps = list(NATIVE.COVERAGE.expand_gaps(json.loads((root / 'tests/contracts/gaps.json').read_text())['gaps']))
        self.assertTrue(any(g['surface'] == capacity['surface'] for g in gaps),
                        'one capacity test does not exhaust the broader transport contract')

    def test_reviewed_ping_requires_all_contracts_before_surface_credit(self):
        root = Path(__file__).resolve().parents[1]
        manifest = json.loads((root / 'tests/contracts/manifest.json').read_text())
        gaps = list(NATIVE.COVERAGE.expand_gaps(json.loads((root / 'tests/contracts/gaps.json').read_text())['gaps']))
        contracts = {c['id']: c for c in manifest['contracts'] if c['surface'] == 'ipc:Ping'}
        self.assertEqual(len(contracts), 3)
        self.assertFalse(any(g['surface'] == 'ipc:Ping' for g in gaps))
        for identity in contracts:
            partial = NATIVE.COVERAGE.behavioral_progress(contracts, [], set(contracts) - {identity})
            self.assertEqual(partial['covered'], 0)
        complete = NATIVE.COVERAGE.behavioral_progress(contracts, [], set(contracts))
        self.assertEqual(complete['covered_surfaces'], ['ipc:Ping'])
        self.assertFalse(complete['target_met'], 'one domain cannot certify inventory review')

    def test_entrypoint_loads_contracts_before_binding_and_reports_binding_failure(self):
        manifest = {'contracts': [{'id': 'reviewed-contract'}]}
        gaps = [{'id': 'known-gap'}]
        listing = {'rust-suites': {
            name: {'binary-path': name, 'package-id': 'fixture-package'}
            for name in ('omg::cli_surface', 'omg::bin/omgd')}}

        def read_json(path):
            return {'manifest.json': manifest, 'gaps.json': {'gaps': gaps},
                    'list.json': listing}[Path(path).name]

        def reject_binding(loaded, provenance, observed, root):
            self.assertEqual(loaded['contracts'], manifest['contracts'])
            self.assertEqual(loaded['gaps'], gaps)
            self.assertEqual(observed, listing)
            raise ValueError('owning behavior harness is missing')

        with tempfile.TemporaryDirectory() as directory, \
                patch.dict(os.environ, {'OMG_CONTRACT_SURFACE_OUT': directory,
                    'OMG_CONTRACT_SOURCE_SHA': 'current-source', 'GITHUB_RUN_ID': '123',
                    'GITHUB_RUN_ATTEMPT': '1', 'OMG_CONTRACT_PLATFORM': 'test-owner'}), \
                patch.object(NATIVE.sys, 'argv', ['runner', '--features', 'arch']), \
                patch.object(NATIVE.sys, 'platform', 'win32'), \
                patch.object(NATIVE, 'command_output', return_value='current-source'), \
                patch.object(NATIVE, 'sha256_file', return_value='a' * 64), \
                patch.object(NATIVE.COVERAGE, 'read_json', side_effect=read_json), \
                patch.object(NATIVE.SELECTION, 'selected_tests'), \
                patch.object(NATIVE, 'mapped_behavior_subjects', side_effect=reject_binding) as binding, \
                patch.object(NATIVE.subprocess, 'run') as command, contextlib.chdir(directory):
            target = Path(directory) / 'target'
            target.mkdir()
            library = target / 'omg_lib'
            library.write_bytes(b'owning library fixture')
            listing['rust-build-meta'] = {'target-directory': str(target)}
            listing['rust-suites']['omg'] = {
                'binary-id': 'omg', 'binary-name': 'omg_lib', 'kind': 'lib',
                'package-name': 'omg', 'package-id': 'fixture-package',
                'binary-path': str(library),
            }
            stale_outputs = [Path(directory) / name for name in ('omg.json', 'omgd.json')]
            for lane in ('behavior', 'daemon'):
                lane_dir = Path(directory) / 'execution' / lane
                lane_dir.mkdir(parents=True)
                stale_outputs.extend(lane_dir / name for name in
                                     ('provenance.json', 'receipts.json', 'required.json', 'coverage.json'))
            for path in stale_outputs:
                path.write_text('{"passed": true}')
            self.assertEqual(NATIVE.main(), 2)
            self.assertEqual([path for path in stale_outputs if path.exists()], [])
            binding.assert_called_once()
            self.assertEqual(command.call_count, 1)
            self.assertEqual(command.call_args.args[0][:3], ['cargo', 'nextest', 'list'])
            error = json.loads((Path(directory) / 'execution/admission-error.json').read_text())
            self.assertEqual(error['error'], 'owning behavior harness is missing')

    def test_runtime_and_environment_contracts_have_all_platform_owners(self):
        policy = json.loads((Path(__file__).resolve().parents[1] / 'tests/contracts/platforms.json').read_text())
        required = {'e2e_runtime_management', 'env_lockfile_integrity'}
        for owner in policy['owners']:
            with self.subTest(owner=owner['id']):
                args = NATIVE.cargo_test_args(','.join(owner['features']))
                selected = {args[index + 1] for index, value in enumerate(args) if value == '--test'}
                self.assertTrue(required <= selected)
                self.assertTrue(required <= set(owner['native_integration_suites']))

    def test_behavior_subjects_bind_real_product_pair_and_owning_harness(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / 'target'
            (target / 'debug').mkdir(parents=True)
            for name in ('omg', 'omgd', 'suite'):
                (target / 'debug' / name).write_bytes(name.encode())
            listing = {
                'rust-build-meta': {'target-directory': str(target), 'non-test-binaries': {
                    'owning-package': [dict(name=name, kind='bin-exe', path='debug/' + name,
                                           **{'build-platform': 'target'}) for name in ('omg', 'omgd')]}},
                'rust-suites': {'omg::debian_e2e_tests': {
                    'package-id': 'owning-package', 'binary-path': str(target / 'debug/suite')}}}
            subjects = NATIVE.behavior_subjects(listing, root)
            self.assertEqual(set(subjects), {'omg', 'omgd', 'harness'})
            self.assertEqual(subjects['omg'], target / 'debug/omg')
            (target / 'debug/search-suite').write_bytes(b'search harness')
            listing['rust-suites']['omg::cli_comprehensive'] = {
                'package-id': 'owning-package', 'binary-path': str(target / 'debug/search-suite')}
            (target / 'debug/runtime-suite').write_bytes(b'runtime harness')
            listing['rust-suites']['omg::e2e_runtime_management'] = {
                'package-id': 'owning-package', 'binary-path': str(target / 'debug/runtime-suite')}
            (target / 'debug/env-suite').write_bytes(b'environment harness')
            listing['rust-suites']['omg::env_lockfile_integrity'] = {
                'package-id': 'owning-package', 'binary-path': str(target / 'debug/env-suite')}
            (target / 'debug/security-suite').write_bytes(b'security harness')
            listing['rust-suites']['omg::security_daemon_optional'] = {
                'package-id': 'owning-package', 'binary-path': str(target / 'debug/security-suite')}
            manifest, _, _, provenance, _ = fixture()
            manifest['contracts'][0]['tests'] = [
                {'lane': 'native-cli-fixture', 'id': name} for name in sorted(NATIVE.BEHAVIOR_TESTS)]
            # Nextest includes the library suite under the bare package name.
            # It is not the owner of every integration identity with that prefix.
            listing['rust-suites']['omg'] = {
                'package-id': 'owning-package', 'binary-path': str(target / 'debug/suite')}
            combined = NATIVE.mapped_behavior_subjects(manifest, provenance, listing, root)
            self.assertEqual(set(combined), {'omg', 'omgd',
                'harness:omg::debian_e2e_tests', 'harness:omg::cli_comprehensive',
                'harness:omg::e2e_runtime_management', 'harness:omg::env_lockfile_integrity',
                'harness:omg::security_daemon_optional'})
            missing = copy.deepcopy(listing)
            ambiguous = copy.deepcopy(listing)
            ambiguous['rust-suites']['omg::cli_comprehensive::system_tests'] = dict(
                listing['rust-suites']['omg::cli_comprehensive'])
            with self.assertRaisesRegex(ValueError, 'ambiguous identity'):
                NATIVE.mapped_behavior_subjects(manifest, provenance, ambiguous, root)
            del missing['rust-suites']['omg::cli_comprehensive']
            with self.assertRaisesRegex(ValueError, 'missing owning'):
                NATIVE.mapped_behavior_subjects(manifest, provenance, missing, root)
            foreign = copy.deepcopy(listing)
            (target / 'debug/foreign-omg').write_bytes(b'wrong product')
            foreign['rust-suites']['omg::cli_comprehensive']['package-id'] = 'other-package'
            foreign['rust-build-meta']['non-test-binaries']['other-package'] = [
                dict(row, path='debug/foreign-omg' if row['name'] == 'omg' else row['path'])
                for row in foreign['rust-build-meta']['non-test-binaries']['owning-package']]
            with self.assertRaisesRegex(ValueError, 'different product'):
                NATIVE.mapped_behavior_subjects(manifest, provenance, foreign, root)
            for fault in ('missing', 'duplicate', 'kind', 'platform', 'foreign-harness'):
                invalid = copy.deepcopy(listing)
                binaries = invalid['rust-build-meta']['non-test-binaries']['owning-package']
                if fault == 'missing':
                    binaries.pop()
                elif fault == 'duplicate':
                    binaries.append(dict(binaries[0]))
                elif fault == 'kind':
                    binaries[0]['kind'] = 'lib'
                elif fault == 'platform':
                    binaries[0]['build-platform'] = 'host'
                else:
                    (root / 'foreign').write_bytes(b'foreign harness')
                    invalid['rust-suites']['omg::debian_e2e_tests']['binary-path'] = str(root / 'foreign')
                with self.subTest(fault=fault), self.assertRaises(ValueError):
                    NATIVE.behavior_subjects(invalid, root)
            for path in ('../foreign', str(root / 'foreign')):
                listing['rust-build-meta']['non-test-binaries']['owning-package'][0]['path'] = path
                with self.subTest(path=path), self.assertRaises(ValueError):
                    NATIVE.behavior_subjects(listing, root)

    def test_behavior_adapter_cannot_promote_unreviewed_test_or_skip(self):
        manifest, provenance, report, _ = parser_fixture()
        contract = manifest['contracts'][0]
        contract.update(requires=['success', 'state'], assertions={'success': ['exact-status'], 'state': ['read-only']})
        binding = contract['tests'][0]
        identity = 'omg::debian_e2e_tests::test_cli_status_shows_debian_info'
        binding.update(lane='native-cli-fixture', id=identity, evidence=['success', 'state'],
                       assertions=['exact-status', 'read-only', 'fixture-cleanup'])
        provenance['lane'] = 'native-cli-fixture'
        report['tests'][identity] = report['tests'].pop('install-dry-run-state')
        receipts, _ = NATIVE.behavior_receipts(manifest, provenance, report)
        self.assertEqual(receipts[0]['evidence'], ['success', 'state'])
        self.assertEqual(receipts[0]['cleanup'], 'PASS')
        _, surfaces, _, _, _ = fixture()
        admission = NATIVE.COVERAGE.admit(manifest, surfaces, receipts, provenance, [contract['id']])
        self.assertTrue(admission['passed'])
        self.assertEqual(admission['evidence']['parser']['passed'], 0)
        self.assertEqual(admission['evidence']['state']['passed'], 1)
        binding['assertions'].remove('fixture-cleanup')
        with self.assertRaisesRegex(ValueError, 'cleanup'):
            NATIVE.behavior_receipts(manifest, provenance, report)
        binding['assertions'].append('fixture-cleanup')
        report['tests'][identity]['attempts'].insert(0, {'result': 'FAIL', 'duration_ms': 1})
        receipts, _ = NATIVE.behavior_receipts(manifest, provenance, report)
        self.assertEqual([row['result'] for row in receipts], ['FAIL', 'PASS'])
        self.assertEqual(receipts[0]['cleanup'], 'NOT_STARTED')
        self.assertEqual(receipts[0]['evidence'], [])
        report['tests'][identity]['runtime_skip'] = True
        receipts, _ = NATIVE.behavior_receipts(manifest, provenance, report)
        self.assertEqual(receipts[0]['result'], 'BLOCKED')
        self.assertEqual(receipts[0]['evidence'], [])
        binding['id'] = 'unreviewed-test'
        with self.assertRaises(ValueError):
            NATIVE.behavior_receipts(manifest, provenance, report)

    def test_real_behavior_manifest_has_only_reviewed_mappings_and_explicit_cleanup(self):
        root = Path(__file__).resolve().parents[1]
        manifest = json.loads((root / 'tests/contracts/manifest.json').read_text())
        mapped = [contract for contract in manifest['contracts']
                  if any(binding['lane'] == 'native-cli-fixture' for binding in contract['tests'])]
        self.assertEqual({contract['id'] for contract in mapped}, {
            'omg.config.validate.access-error.fixture',
            'omg.config.reset.linked-backup.fixture',
            'omg.config.reset.backup.fixture',
            'omg.config.set.persistence.fixture',
            'omg.audit.sbom.empty-recovery.fixture',
            'omg.audit.verify.integrity.fixture',
            'omg.audit.policy.configuration.fixture',
            'omg.audit.scan.empty-recovery.fixture',
            'omg.audit.fix.empty-recovery.fixture',
            'omg.status.fixture', 'omg.status.json.fixture', 'omg.install.consent.fixture',
            'omg.search.records.fixture', 'omg.search.query.fixture',
            'omg.search.limit.fixture', 'omg.search.json.fixture',
            'omg.explicit.records.fixture', 'omg.explicit.count.fixture'} | {
                'omg.counter.' + name + '.fixture' for name in ('ec', 'tc', 'oc', 'uc')} | {
                'omg.runtime.' + name + '.fixture' for name in (
                    'nvmrc', 'python-pin', 'tool-versions', 'go-mod', 'multi-runtime',
                    'pin-precedence', 'rust-pin', 'rust-pin-locked', 'engines-range', 'which-node',
                    'uninstall-lifecycle', 'which-registry', 'list-installed', 'list-runtime', 'list-json',
                    'list-installed-backend-errors', 'list-runtime-backend-errors', 'list-json-backend-errors')} | {
                'omg.environment.' + name + '.fixture' for name in (
                    'capture-registry', 'php-restore', 'registry-restore', 'unsupported-capture',
                    'export.portable', 'export.source-target', 'plan.portable', 'plan.target')} | {
                'omg.snapshot.list-index-failures.fixture',
                'omg.snapshot.delete-index-failures.fixture'})
        for contract in mapped:
            self.assertTrue(contract['critical'])
            self.assertIn('not native package transactions', contract['scope'])
            for binding in contract['tests']:
                self.assertIn(binding['id'], NATIVE.BEHAVIOR_TESTS)
                self.assertIn('fixture-cleanup', binding['assertions'])
                promised = {assertion for kind in binding['evidence']
                            for assertion in contract['assertions'][kind]}
                self.assertTrue(promised <= set(binding['assertions']),
                                f"{contract['id']}: {binding['id']} lacks {promised - set(binding['assertions'])}")

    def test_platform_policy_matches_real_native_selection(self):
        root = Path(__file__).resolve().parents[1]
        policy = json.loads((root / 'tests/contracts/platforms.json').read_text())
        for owner in policy['owners']:
            args = NATIVE.cargo_test_args(','.join(owner['features']))
            actual = {args[index + 1] for index, value in enumerate(args) if value == '--test'}
            with self.subTest(owner=owner['id']):
                self.assertEqual(actual, set(owner['native_integration_suites']) | {'cli_surface'})

    def test_native_backend_files_are_selected_on_compatible_owners(self):
        common_debian = {'debian_tests', 'debian_daemon_tests', 'debian_ipc_tests',
                         'debian_search_integration', 'debian_cache_tests', 'debian_e2e_tests',
                         'ubuntu_compatibility_tests'}
        for features, expected in (
            ('pgp,license', set()),
            ('arch,pgp,license', {'security_daemon_optional', 'install_update_comprehensive', 'update_integration'}),
            ('debian,pgp,license', common_debian | {'security_daemon_optional', 'apt_version_ordering'}),
            ('debian-pure', common_debian | {'debian_pure_integration'}),
            ('fedora,pgp,license', {'fedora_tests', 'security_daemon_optional', 'metadata_backend_routing'}),
        ):
            with self.subTest(features=features):
                args = NATIVE.cargo_test_args(features)
                tests = {args[index + 1] for index, value in enumerate(args) if value == '--test'}
                shared = {'cli_surface', 'git_hooks_contract', 'coverage_10', 'coverage_18',
                          'e2e_runtime_management', 'env_lockfile_integrity',
                          'daemon_e2e_caching', 'daemon_e2e_concurrency', 'init_daemon_startup'}
                if set(features.split(',')) & {'arch', 'debian', 'debian-pure', 'fedora'}:
                    shared.add('cli_comprehensive')
                self.assertEqual(tests, expected | shared)

    def test_receipt_binds_reviewed_parser_assertion_and_harness_identity(self):
        manifest, provenance, report, required = parser_fixture()
        receipts, selected = NATIVE.parser_receipts(manifest, provenance, report)
        self.assertEqual(selected, required)
        self.assertEqual(len(receipts), 1)
        receipt = receipts[0]
        for key in ('source_sha', 'run_attempt', 'recipe_sha256', 'features', 'platform'):
            self.assertEqual(receipt[key], provenance[key])
        self.assertEqual(receipt['binary_sha256'], provenance['binaries']['omg'])
        self.assertEqual(receipt['assertions'], ['value-preserved'])
        self.assertEqual(receipt['attempt_count'], 1)
        _, surfaces, _, _, _ = fixture()
        admitted = NATIVE.COVERAGE.admit(manifest, surfaces, receipts, provenance, selected)
        self.assertTrue(admitted['passed'])
        self.assertEqual(admitted['evidence']['parser']['passed'], 1)
        self.assertEqual(admitted['evidence']['state']['passed'], 0)

    def test_missing_execution_and_nonparser_mapping_rejected(self):
        for mode in ('missing', 'state', 'empty'):
            manifest, provenance, report, _ = parser_fixture()
            if mode == 'missing':
                report['tests'].clear()
            elif mode == 'state':
                manifest['contracts'][0]['requires'] = ['state']
            else:
                manifest['contracts'].clear()
            with self.subTest(mode=mode), self.assertRaises(ValueError):
                NATIVE.parser_receipts(manifest, provenance, report)

    def test_retry_failure_remains_and_cannot_claim_pass_assertions(self):
        manifest, provenance, report, _ = parser_fixture()
        report['tests']['install-dry-run-state']['attempts'].insert(0, {'result': 'FAIL', 'duration_ms': 1})
        receipts, _ = NATIVE.parser_receipts(manifest, provenance, report)
        self.assertEqual([row['result'] for row in receipts], ['FAIL', 'PASS'])
        self.assertEqual(receipts[0]['assertions'], [])
        self.assertEqual(receipts[0]['attempt_count'], 2)

    def test_runtime_skip_is_blocked_not_a_pass(self):
        manifest, provenance, report, _ = parser_fixture()
        report['tests']['install-dry-run-state'].update(runtime_skip=True, attempts=[{'result': 'SKIPPED', 'duration_ms': 0}])
        receipts, _ = NATIVE.parser_receipts(manifest, provenance, report)
        self.assertEqual(receipts[0]['result'], 'BLOCKED')
        self.assertEqual(receipts[0]['assertions'], [])
        self.assertEqual(receipts[0]['cleanup'], 'NOT_STARTED')


SOURCE = '1' * 40
LIBRARY_BYTES = b'library-A'
PACKAGE = 'path+file:///fixture#0.1.224'
DAEMON_CASE = 'package_inventory_and_updates_survive_the_production_transport'
SUITES = ('cli_surface', 'git_hooks_contract', 'coverage_10', 'coverage_18',
          'e2e_runtime_management', 'env_lockfile_integrity', 'daemon_e2e_caching',
          'daemon_e2e_concurrency', 'init_daemon_startup', 'cli_comprehensive',
          'security_daemon_optional', 'fedora_tests', 'metadata_backend_routing')


class LibraryIdentity(unittest.TestCase):
    def exercise(self, fault=None):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / 'target'
            deps = target / 'debug/deps'
            deps.mkdir(parents=True)
            out = target / 'contract-surfaces'
            out.mkdir()
            for name in ('Cargo.toml', 'Cargo.lock', '.config/nextest.toml',
                         '.github/workflows/ci.yml', 'scripts/native-test-runner.sh'):
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(b'fixture configuration')
            suites = {}
            for identity in ('omg', 'omg::bin/omg', 'omg::bin/omgd') + tuple(
                    'omg::' + name for name in SUITES):
                name = 'omg_lib' if identity == 'omg' else identity.replace('::', '-').replace('/', '-')
                path = deps / name
                path.write_bytes(LIBRARY_BYTES if identity == 'omg' else identity.encode())
                case = DAEMON_CASE if identity == 'omg::coverage_18' else 'fixture_case'
                suites[identity] = {
                    'binary-id': identity, 'binary-name': name, 'binary-path': str(path),
                    'package-name': 'omg', 'package-id': PACKAGE,
                    'kind': 'lib' if identity == 'omg' else 'test',
                    'build-platform': 'target', 'cwd': str(root), 'status': 'listed',
                    'testcases': {case: {'ignored': False, 'filter-match': {'status': 'matches'}}},
                }
            library = Path(suites['omg']['binary-path'])
            if fault in ('missing', 'stale-missing'):
                del suites['omg']
            elif fault == 'wrong-kind':
                suites['omg']['kind'] = 'bin'
            elif fault == 'wrong-package':
                suites['omg']['package-id'] = 'path+file:///foreign#0.1.224'
            if fault == 'zero-selected':
                suites['omg']['testcases']['fixture_case'].update(
                    ignored=True, **{'filter-match': {'status': 'mismatch', 'reason': 'expression'}})
            if fault == 'stale-missing':
                stale = out / 'execution/library-identity.json'
                stale.parent.mkdir()
                stale.write_text('{"matched": true, "source_sha": "old"}')
            listing = {'rust-build-meta': {'target-directory': str(target)},
                       'rust-suites': suites, 'test-count': len(suites)}
            build = dict(source_sha=SOURCE, platform='fedora', os='win32', arch='x86_64',
                         features=['fedora', 'license', 'pgp'])
            surfaces = [dict(schema_version=1, binary=binary, available=True, build=build,
                             commands=[dict(path=binary, arguments=[])])
                        for binary in ('omg', 'omgd')]
            contracts = []
            for binary in ('omg', 'omgd'):
                contracts.append(dict(
                    id=binary + '.parser', source='fixture.rs', binary=binary, surface=binary,
                    platforms=['fedora'], requires=['parser'], critical=False,
                    assertions={'parser': ['literal-parser']}, tests=[dict(
                        lane='native-parser', id=('omg::cli_surface' if binary == 'omg'
                        else 'omg::bin/omgd') + '::fixture_case', evidence=['parser'],
                        assertions=['literal-parser'])]))
            contracts.append(dict(
                id='omgd.fixture', source='fixture.rs', binary='omgd', surface='omgd',
                platforms=['fedora'], requires=['success'], critical=False,
                assertions={'success': ['literal-response']}, tests=[dict(
                    lane='native-daemon-fixture', id='omg::coverage_18::' + DAEMON_CASE,
                    evidence=['success'], assertions=['literal-response', 'fixture-cleanup'])]))
            manifest = dict(schema_version=1, contracts=contracts, surface_digests=[dict(
                binary=surface['binary'], platform='fedora', features=build['features'],
                sha256=hashlib.sha256(json.dumps(
                    {k: v for k, v in surface.items() if k != 'build'}, sort_keys=True,
                    separators=(',', ':')).encode()).hexdigest()) for surface in surfaces])
            contracts_dir = root / 'tests/contracts'
            contracts_dir.mkdir(parents=True)
            (contracts_dir / 'manifest.json').write_text(json.dumps(manifest))
            (contracts_dir / 'gaps.json').write_text('{"gaps": []}')

            events = []

            def command(argv, **kwargs):
                if argv == ['git', 'rev-parse', 'HEAD']:
                    return subprocess.CompletedProcess(argv, 0, SOURCE + '\n', '')
                if argv == ['rustc', '-vV']:
                    return subprocess.CompletedProcess(argv, 0, 'rustc 1.95.0\nhost: x86_64-pc-windows-msvc\n', '')
                if argv in (['cargo', '--version'], ['cargo', 'nextest', '--version']):
                    return subprocess.CompletedProcess(argv, 0, 'fixture tool version\n', '')
                if argv[:3] == ['cargo', 'nextest', 'list']:
                    events.append('list')
                    kwargs['stdout'].write(json.dumps(listing).encode())
                    return subprocess.CompletedProcess(argv, 0)
                if argv[:3] == ['cargo', 'nextest', 'run']:
                    events.append('run')
                    if fault == 'same-size-change':
                        library.write_bytes(b'library-B')
                    junit = ET.Element('testsuites')
                    for identity, suite in suites.items():
                        group = ET.SubElement(junit, 'testsuite', name=identity)
                        for name, case in suite['testcases'].items():
                            if case['ignored'] or case['filter-match']['status'] != 'matches':
                                continue
                            ET.SubElement(group, 'testcase', classname=identity, name=name, time='0.001')
                    report = target / 'nextest/ci/junit.xml'
                    report.parent.mkdir(parents=True)
                    report.write_bytes(ET.tostring(junit))
                    for surface in surfaces:
                        (out / (surface['binary'] + '.json')).write_text(json.dumps(surface))
                    return subprocess.CompletedProcess(argv, 0)
                raise AssertionError('unexpected external command: ' + repr(argv))

            environment = dict(OMG_CONTRACT_SURFACE_OUT=str(out), OMG_CONTRACT_SOURCE_SHA=SOURCE,
                               OMG_CONTRACT_PLATFORM='fedora', GITHUB_RUN_ID='123', GITHUB_RUN_ATTEMPT='1')
            stdout, stderr = io.StringIO(), io.StringIO()
            previous = Path.cwd()
            try:
                os.chdir(root)
                with patch.dict(os.environ, environment, clear=True), \
                        patch.object(sys, 'argv', ['run-native-contracts.py', '--features', 'fedora,pgp,license',
                                                   '--cargo-profile', 'ci']), \
                        patch.object(NATIVE.sys, 'platform', 'win32'), \
                        patch.object(NATIVE.platform, 'machine', return_value='AMD64'), \
                        patch.object(NATIVE.subprocess, 'run', side_effect=command), \
                        contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                    status = NATIVE.main()
            finally:
                os.chdir(previous)
            evidence = out / 'execution'
            retained = {name: json.loads((evidence / name).read_text()) for name in
                        ('recipe.json', 'selection.json', 'provenance.json', 'library-identity.json',
                         'admission-error.json') if (evidence / name).exists()}
            file_hashes = {name: hashlib.sha256((evidence / name).read_bytes()).hexdigest()
                           for name in ('list.json', 'selection.json') if (evidence / name).exists()}
            result = dict(file_hashes=file_hashes, status=status, events=events, stdout=stdout.getvalue(),
                          stderr=stderr.getvalue(), evidence=retained)
            receipt_dir = os.environ.get('LIBRARY_TEST_RECEIPTS')
            if receipt_dir:
                path = Path(receipt_dir) / ((fault or 'intact') + '.json')
                path.write_text(json.dumps(result, indent=2) + '\n')
            return result

    def test_main_emits_separate_owning_library_identity(self):
        result = self.exercise()
        self.assertEqual(result['status'], 0, result['stderr'])
        self.assertEqual(result['events'], ['list', 'run'])
        args = result['evidence']['recipe.json']['args']
        self.assertEqual(args[args.index('--profile') + 1], 'ci')
        self.assertEqual(args[args.index('--cargo-profile') + 1], 'ci')
        self.assertIn('library-identity.json', result['evidence'])
        receipt = result['evidence']['library-identity.json']
        self.assertEqual(receipt.get('subject_kind'), 'nextest-library-test-harness')
        self.assertEqual(receipt.get('os'), 'win32')
        self.assertEqual(receipt.get('arch'), 'x86_64')
        self.assertEqual(receipt['binary_id'], 'omg')
        self.assertEqual(receipt['binary_name'], 'omg_lib')
        self.assertEqual(receipt['kind'], 'lib')
        self.assertEqual(receipt['package_id'], PACKAGE)
        self.assertEqual(receipt['source_sha'], SOURCE)
        self.assertEqual((receipt['run_id'], receipt['run_attempt']), ('123', 1))
        self.assertEqual(receipt['sha256_before'], hashlib.sha256(LIBRARY_BYTES).hexdigest())
        self.assertEqual(receipt['sha256_after'], hashlib.sha256(LIBRARY_BYTES).hexdigest())
        self.assertEqual(receipt['recipe_sha256'], hashlib.sha256(json.dumps(
            result['evidence']['recipe.json'], sort_keys=True, separators=(',', ':')).encode()).hexdigest())
        self.assertEqual(receipt['listing_sha256'], result['file_hashes']['list.json'])
        self.assertEqual(receipt['selection_sha256'], result['file_hashes']['selection.json'])
        self.assertEqual(receipt['platform'], 'fedora')
        self.assertEqual(receipt['features'], ['fedora', 'license', 'pgp'])
        self.assertTrue(receipt['matched'])
        self.assertNotEqual(receipt['sha256_before'], result['evidence']['provenance.json']['binaries']['omg'])

    def test_main_refuses_same_size_library_change(self):
        result = self.exercise('same-size-change')
        self.assertEqual(result['events'], ['list', 'run'])
        self.assertNotEqual(result['status'], 0)
        self.assertIn('admission-error.json', result['evidence'])
        self.assertNotIn('library-identity.json', result['evidence'])

    def test_main_refuses_missing_library_before_run(self):
        result = self.exercise('missing')
        self.assertNotEqual(result['status'], 0)
        self.assertEqual(result['events'], ['list'])
        self.assertIn('admission-error.json', result['evidence'])

    def test_main_refuses_wrong_library_kind_before_run(self):
        result = self.exercise('wrong-kind')
        self.assertNotEqual(result['status'], 0)
        self.assertEqual(result['events'], ['list'])
        self.assertIn('admission-error.json', result['evidence'])

    def test_main_refuses_foreign_library_package_before_run(self):
        result = self.exercise('wrong-package')
        self.assertNotEqual(result['status'], 0)
        self.assertEqual(result['events'], ['list'])
        self.assertIn('admission-error.json', result['evidence'])


    def test_main_refuses_zero_selected_library_before_run(self):
        result = self.exercise('zero-selected')
        self.assertNotEqual(result['status'], 0)
        self.assertEqual(result['events'], ['list'])
        self.assertIn('admission-error.json', result['evidence'])

    def test_main_clears_stale_library_receipt_on_refusal(self):
        result = self.exercise('stale-missing')
        self.assertNotIn('library-identity.json', result['evidence'])
        self.assertNotEqual(result['status'], 0)
        self.assertEqual(result['events'], ['list'])
        self.assertIn('admission-error.json', result['evidence'])




class ArchInstallAdmission(unittest.TestCase):
    def test_arch_install_suite_is_selected_only_for_arch(self):
        for features, expected in (
                ('arch,pgp,license', 1), ('license,arch,pgp', 1),
                ('pgp,license', 0), ('debian,pgp,license', 0),
                ('debian-pure', 0), ('fedora,pgp,license', 0),
                ('macos,pgp,license', 0)):
            with self.subTest(features=features):
                args = NATIVE.cargo_test_args(features)
                suites = [args[i + 1] for i, value in enumerate(args) if value == '--test']
                self.assertEqual(suites.count('install_update_comprehensive'), expected)

    def test_arch_runner_routes_root_and_preserves_ordinary_arguments_and_exit(self):
        if os.name == 'nt':
            bash = Path(os.environ.get('ProgramFiles', 'C:/Program Files')) / 'Git/bin/bash.exe'
            if not bash.is_file():
                raise RuntimeError('Installed Git Bash required for contained runner test')
            bash = str(bash)
        else:
            bash = shutil.which('bash')
            if not bash:
                raise RuntimeError('Bash required for contained runner test')
        def shell_path(path):
            if os.name != 'nt':
                return str(path)
            result = subprocess.run([bash, '-c', 'cygpath -u -- "$1"', 'fixture', str(path)],
                                    capture_output=True, text=True, timeout=5, check=True)
            return result.stdout.strip()
        runner = Path(__file__).with_name('native-test-runner.sh').resolve()
        with tempfile.TemporaryDirectory(prefix='omg-native-runner-fixture-') as name:
            root = Path(name).resolve()
            bins = root / 'bin'
            bins.mkdir()
            files = {'id': '#!/bin/sh\nprintf "%s\\n" "$FIXTURE_UID"\n',
                     'runuser': '#!/bin/sh\n[ "$1" = "-u" ] && [ "$2" = "nobody" ] && [ "$3" = "--" ] || exit 99\nshift 3\nexport FIXTURE_UID=65534\nexec "$@"\n'}
            for filename, content in files.items():
                path = bins / filename
                path.write_bytes(content.encode())
                path.chmod(0o755)
            payload = '#!/bin/sh\nprintf "%s\\n" "$FIXTURE_UID" "$1"\nexit 23\n'
            for binary_name, uid, expected in (
                    ('install_update_comprehensive-fixture', '0', '65534'),
                    ('install_update_comprehensive-fixture', '1000', '1000'),
                    ('other-fixture', '0', '0')):
                with self.subTest(binary=binary_name, uid=uid):
                    binary = root / binary_name
                    binary.write_bytes(payload.encode())
                    binary.chmod(0o755)
                    environment = dict(os.environ, PATH=shell_path(bins) + ':/usr/bin:/bin',
                                       FIXTURE_UID=uid)
                    result = subprocess.run([bash, '-c',
                                             'export PATH="$1:/usr/bin:/bin"; shift; exec "$@"',
                                             'fixture', shell_path(bins), shell_path(Path(bash)),
                                             shell_path(runner), shell_path(binary),
                                             'literal argument with spaces'], env=environment,
                                            capture_output=True, text=True, timeout=10)
                    self.assertEqual(result.returncode, 23, result.stderr)
                    self.assertEqual(result.stdout.splitlines(),
                                     [expected, 'literal argument with spaces'])


if __name__ == '__main__':
    unittest.main()
