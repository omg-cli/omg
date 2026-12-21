"""Submit one immutable CI job and verify its private evidence."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import time
import urllib.error
import urllib.request

LIMIT = 8 * 1024 * 1024


def require(condition, message):
    if not condition:
        raise ValueError(message)


def validate(evidence, identity, image, mode, logs, workflow_status='complete', artifact_manifest_sha256=None):
    require(evidence.get('schemaVersion') == 1 and evidence.get('input') == identity,
            'receipt identity mismatch')
    require(evidence.get('imageDigest') == image and evidence.get('mode') == mode,
            'receipt image or recipe mismatch')
    for stream, content in logs.items():
        row = evidence['logs'][stream]
        require(row['bytes'] == len(content) and row['sha256'] == hashlib.sha256(content).hexdigest(),
                'log digest mismatch: ' + stream)
    require(evidence.get('accepted') is True and evidence.get('exitCode') == 0 and
            evidence.get('containerDestroyed') is True and evidence.get('error') is None,
            'hosted job failed or cleanup was not confirmed')
    require(workflow_status in ('complete', 'completed'), 'Workflow did not complete successfully')
    report = evidence['report']
    require(isinstance(report, dict) and report.get('accepted') is True, 'missing accepted report')
    if mode == 'canary':
        require(report.get('ubuntu') == '24.04' and report.get('uid') == report.get('gid') == 10001 and
                report.get('effectiveCapabilities') == 0 and report.get('rootWriteDenied') is True,
                'native permission canary proof is incomplete')
    else:
        require(report.get('candidateProcessesStopped') is True, 'candidate cleanup was not confirmed')
        require(report.get('runtimeOnly') is True and report.get('buildExecutor') == 'github-actions-image-build' and
                report.get('buildSourceSha') == identity['sourceSha'], 'build and runtime provenance differ')
        require(isinstance(artifact_manifest_sha256, str) and re.fullmatch('[a-f0-9]{64}', artifact_manifest_sha256) and
                report.get('artifactManifestSha256') == artifact_manifest_sha256,
                'runtime artifacts differ from the verified image manifest')
        require(isinstance(report.get('libtestSha256'), str) and re.fullmatch('[a-f0-9]{64}', report['libtestSha256']),
                'missing compiled test executable identity')
        metadata = report.get('buildMetadata')
        manifest = metadata.get('manifest') if isinstance(metadata, dict) else None
        # Match the serialized bytes published by run.py, independently of the reported digest.
        require(isinstance(manifest, dict) and manifest.get('sourceSha') == identity['sourceSha'] and
                hashlib.sha256(json.dumps(manifest, sort_keys=True).encode()).hexdigest() == artifact_manifest_sha256,
                'runtime manifest does not match the verified image')
        files = manifest.get('files')
        require(isinstance(files, dict) and set(files) == {'omg', 'omgd', 'libtest'} and
                all(isinstance(entry, dict) for entry in files.values()) and
                files['libtest'].get('sha256') == report['libtestSha256'] and
                report.get('binaryHashes') == {name: files[name].get('sha256') for name in ('omg', 'omgd')},
                'runtime executable identities differ from manifest')
        require(report.get('sourceSha') == identity['sourceSha'] and report.get('profile') == 'release' and
                report.get('features') == 'debian,pgp,license', 'native recipe mismatch')
        oracle = runpy.run_path(str(Path(__file__).resolve().parents[2] / 'scripts/build-comparison.py'))
        require([row['name'] for row in report['tests']] == list(oracle['TESTS']), 'selected tests differ')
        for row in report['tests']:
            oracle['verify_test'](row['stdout'], row['name'])
        inventory, daemon = report['inventory'], report['daemon']
        require(inventory['completeNamesEqual'] is True and inventory['nativeStateUnchanged'] is True and
                isinstance(inventory.get('beforeSha256'), str) and re.fullmatch('[a-f0-9]{64}', inventory['beforeSha256']) and
                inventory['beforeSha256'] == inventory.get('afterSha256'), 'native inventory was not verified')
        state = daemon.get('native_state_unchanged')
        require(daemon['accepted'] is True and daemon['source_sha'] == identity['sourceSha'] and
                daemon['native_candidate_count'] >= 25000 and daemon['info_requests_delta'] == 2 and
                daemon['shutdown_returncode'] == 0 and daemon['socket_absent_after_shutdown'] is True and
                isinstance(state, dict) and '/var/lib/dpkg/status' in state and
                all(isinstance(value, str) and re.fullmatch('[a-f0-9]{64}', value) for value in state.values()) and
                state == daemon.get('native_state_after_shutdown'), 'daemon proof failed')
        require(set(report['binaryHashes']) == {'omg', 'omgd'}, 'both binary identities are required')
        for name, digest in report['binaryHashes'].items():
            require(re.fullmatch('[a-f0-9]{64}', digest) and daemon[name + '_sha256'] == digest,
                    'daemon binary identity mismatch')


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, file, code, message, headers, new_url):
        raise ValueError('CI endpoint redirected')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--mode', choices=('canary', 'run'), required=True)
    parser.add_argument('--source-sha', required=True)
    parser.add_argument('--image-digest', required=True)
    parser.add_argument('--artifact-manifest-sha256')
    parser.add_argument('--evidence-dir', type=Path, required=True)
    args = parser.parse_args()
    require(re.fullmatch('[a-f0-9]{40}', args.source_sha), 'invalid source SHA')
    require(re.fullmatch('sha256:[a-f0-9]{64}', args.image_digest), 'invalid image digest')
    if args.mode == 'run':
        require(isinstance(args.artifact_manifest_sha256, str) and
                re.fullmatch('[a-f0-9]{64}', args.artifact_manifest_sha256), 'verified artifact manifest is required')
    identity = {'sourceSha': args.source_sha, 'runId': os.environ['GITHUB_RUN_ID'],
                'attempt': int(os.environ['GITHUB_RUN_ATTEMPT'])}
    token = os.environ['OMG_NATIVE_CI_TOKEN']
    require(len(token) >= 32 and '\n' not in token, 'missing dedicated CI token')
    endpoint = 'https://omg-native-ci.latham.workers.dev'
    opener = urllib.request.build_opener(NoRedirect)
    def request(path, method='GET', payload=None):
        require(path.startswith('/runs') or path == '/canary', 'invalid API path')
        req = urllib.request.Request(endpoint + path, method=method,
            data=None if payload is None else json.dumps(payload).encode(),
            headers={'Authorization': 'Bearer ' + token, 'Content-Type': 'application/json',
                     'User-Agent': 'omg-ci-courier/1'})
        with opener.open(req, timeout=60) as response:
            content = response.read(LIMIT + 1)
        require(len(content) <= LIMIT, 'API response exceeds output budget')
        return content
    args.evidence_dir.mkdir(parents=True, exist_ok=False)
    job = json.loads(request('/canary' if args.mode == 'canary' else '/runs', 'POST', identity))
    require(isinstance(job.get('id'), str) and re.fullmatch('[a-zA-Z0-9_-]{1,100}', job['id']), 'invalid job ID')
    path = '/runs/' + job['id']
    accepted = False
    try:
        (args.evidence_dir / 'submitted.json').write_text(json.dumps(job, indent=2))
        deadline = time.monotonic() + (300 if args.mode == 'canary' else 2500)
        while True:
            status = json.loads(request(path))
            (args.evidence_dir / 'status.json').write_text(json.dumps(status, indent=2))
            state = status.get('status')
            print('Cloudflare CI status: ' + str(state), flush=True)
            if state in ('complete', 'completed', 'errored', 'terminated', 'failed'):
                break
            require(time.monotonic() < deadline, 'GitHub polling deadline exceeded')
            time.sleep(15)
        evidence = json.loads(request(path + '/evidence'))
        (args.evidence_dir / 'receipt.json').write_text(json.dumps(evidence, indent=2))
        logs = {}
        for stream in ('stdout', 'stderr'):
            logs[stream] = request(path + '/logs/' + stream)
            (args.evidence_dir / stream).write_bytes(logs[stream])
        validate(evidence, identity, args.image_digest, args.mode, logs, state, args.artifact_manifest_sha256)
        accepted = True
        print('Cloudflare CI accepted; exact-source evidence and container cleanup verified.', flush=True)
    finally:
        if not accepted:
            try:
                request(path + '/cancel', 'POST', {})
            except (OSError, ValueError) as error:
                print('Cleanup request failed; server deadline remains active: ' + str(error), flush=True)


if __name__ == '__main__':
    main()
