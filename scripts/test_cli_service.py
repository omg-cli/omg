"""Offline controls for the live CLI service check."""
from contextlib import redirect_stdout
from email.message import Message
import importlib.util
import json
from io import BytesIO, StringIO
from pathlib import Path
import unittest
from unittest.mock import Mock, patch
from urllib.error import HTTPError
from urllib.request import Request

SPEC = importlib.util.spec_from_file_location(
    'cli_service', Path(__file__).with_name('check-cli-service.py'))
SERVICE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(SERVICE)


def headers(mime='text/html', location=None):
    result = Message()
    result['Content-Type'] = mime
    if location:
        result['Location'] = location
    return result


class ServiceCheck(unittest.TestCase):
    def test_only_signed_out_get_routes_and_expected_responses(self):
        seen = []

        def fetch(url):
            seen.append(url)
            if url.startswith(SERVICE.API + '/api/license/'):
                return HTTPError(url, 401, '', headers('application/json'), BytesIO(b'{}'))
            if url.endswith('/dashboard/'):
                return HTTPError(url, 302, '', headers(location='/login/?next=/dashboard/'), BytesIO())
            if url.endswith('/login/'):
                return HTTPError(url, 200, '', headers(), BytesIO(b'<button>Continue with <span>GitHub</span></button>'))
            self.assertEqual(url, SERVICE.SITE + '/install.sh')
            script = (SERVICE.ROOT / 'install.sh').read_bytes().replace(b'\r\n', b'\n')
            return HTTPError(url, 200, '', headers('application/x-sh'), BytesIO(script))

        with redirect_stdout(StringIO()):
            self.assertEqual(SERVICE.main(fetch), 0)
        self.assertEqual(len(set(seen)), 6)

    def test_contract_drift_stops_before_any_network_calls(self):
        source = (SERVICE.ROOT / 'contracts/service-api-v1.json').read_bytes()
        for path in ('/api/license/members', '/api/license/other', '/api/license/audit?extra',
                     '/api/license/../other', None):
            with self.subTest(path=path):
                contract = json.loads(source)
                contract['cliEndpoints']['teamAuditLog']['path'] = path
                fetch = Mock(side_effect=AssertionError('request made before checking all routes'))
                with patch.object(Path, 'read_bytes', return_value=json.dumps(contract).encode()):
                    with self.assertRaisesRegex(ValueError, 'teamAuditLog'):
                        SERVICE.main(fetch)
                fetch.assert_not_called()

    def test_sign_in_copy_must_belong_to_a_control(self):
        for body in (b'<!-- Continue with GitHub -->', b'<script>"Continue with GitHub"</script>',
                     b'<p>Continue with GitHub is unavailable</p>',
                     b'<button disabled>Continue with GitHub</button>',
                     b'<template><button>Continue with GitHub</button></template>',
                     b'<button><script>Continue with GitHub</script></button>',
                     b'<button aria-disabled="true">Continue with GitHub</button>',
                     b'<a>Continue with GitHub</a>'):
            with self.subTest(body=body):
                self.assertTrue(SERVICE.verify('login', 200, headers(), body))
        self.assertIsNone(SERVICE.verify('login', 200, headers(),
                                         b'<a href="/api/auth/signin/github">Continue with&nbsp;GitHub</a>'))

    def test_no_redirect_following_or_offsite_account_success(self):
        url = SERVICE.SITE + '/dashboard/'
        for target in ('https://elsewhere.invalid/login/', '//elsewhere.invalid/login/',
                       'http://getomg.dev/login/', 'https://getomg.dev.example/login/', '/'):
            with self.subTest(target=target):
                hdr = headers(location=target)
                self.assertIsNone(SERVICE.NoRedirect().redirect_request(
                    Request(url), None, 307, '', hdr, target))
                self.assertTrue(SERVICE.verify('dashboard', 307, hdr, b''))

    def test_github_source_link_is_not_a_sign_in_page(self):
        body = b'<title>Maintenance</title><a href="https://github.com/example/project">Source</a>'
        self.assertTrue(SERVICE.verify('login', 200, headers(), body))

    def test_server_failures_and_html_are_never_api_success(self):
        for status, mime, body in [(500, 'application/json', b'{}'), (401, 'text/html', b'{}'),
                                   (401, 'application/json', b'not-json'), (200, 'text/html', b'OK'),
                                   (401, 'application/json', b'[]')]:
            with self.subTest(status=status, mime=mime):
                self.assertTrue(SERVICE.verify('protected', status, headers(mime), body))
        self.assertTrue(SERVICE.verify('installer', 200, headers(), b'stale copy'))

    def test_failures_report_no_body_or_redirect_query_and_continue(self):
        def failed(url):
            return HTTPError(url, 500, '', headers(location='/login/?token=private'),
                             BytesIO(b'private data'))

        stream = StringIO()
        with redirect_stdout(stream):
            self.assertEqual(SERVICE.main(failed), 1)
        self.assertEqual(len(stream.getvalue().splitlines()), 6)
        self.assertNotIn('private', stream.getvalue())


if __name__ == '__main__':
    unittest.main()
