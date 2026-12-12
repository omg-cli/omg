"""Read-only, signed-out smoke check for the production OMG CLI.

No cookies, retries, redirect following, credentials, writes or installer execution.
A 401 on a protected API proves only its anonymous response.
"""
import hashlib
from html.parser import HTMLParser
from http.client import HTTPException
import json
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import urljoin, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

ROOT = Path(__file__).resolve().parents[1]
SITE = 'https://getomg.dev'
API = 'https://omg-api.latham.cloud'
LIMIT = 512 * 1024
PROTECTED = {
    'teamMembers': '/api/license/members',
    'teamPolicies': '/api/license/policies',
    'teamAuditLog': '/api/license/audit',
}


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def request(url):
    try:
        return build_opener(NoRedirect).open(
            Request(url, headers={'User-Agent': 'omg-cli/service-check'}), timeout=15)
    except HTTPError as error:
        # Status, media type and location are evidence, including for expected 401s.
        return error


def checks():
    contract = json.loads((ROOT / 'contracts/service-api-v1.json').read_bytes())
    if contract['origin'] != API:
        raise ValueError('Review the production API origin before probing it')
    # Validate the whole set first. A partially changed contract must not
    # send even the first request or probe a route that hasn't been reviewed.
    for key, path in PROTECTED.items():
        endpoint = contract['cliEndpoints'].get(key)
        if (not isinstance(endpoint, dict) or endpoint.get('method') != 'GET'
                or endpoint.get('authentication') != 'license-key' or endpoint.get('path') != path):
            raise ValueError(f'Review the service contract for {key}')
    protected = [(API + path, 'protected') for path in PROTECTED.values()]
    return protected + [
        (SITE + '/dashboard/', 'dashboard'),
        (SITE + '/login/', 'login'),
        (SITE + '/install.sh', 'installer'),
    ]


class LoginPage(HTMLParser):
    """Check the server-rendered sign-in control, without executing scripts."""

    def __init__(self):
        super().__init__()
        self.control = None
        self.label = []
        self.ignored = 0
        self.found = False

    def handle_starttag(self, tag, attrs):
        if tag in ('template', 'script', 'style'):
            self.ignored += 1
        if self.ignored or tag not in ('a', 'button'):
            return
        attrs = dict(attrs)
        if ('hidden' in attrs or 'disabled' in attrs or attrs.get('aria-disabled') == 'true'
                or (tag == 'a' and not attrs.get('href'))):
            return
        self.control = tag
        self.label = []

    def handle_data(self, data):
        if self.control and not self.ignored:
            self.label.append(data)

    def handle_endtag(self, tag):
        if tag in ('template', 'script', 'style') and self.ignored:
            self.ignored -= 1
        if not self.ignored and tag == self.control:
            label = ' '.join(''.join(self.label).casefold().split())
            self.found |= label == 'continue with github'
            self.control = None


def verify(kind, status, headers, body):
    if len(body) > LIMIT:
        return 'response exceeds limit'
    if kind == 'protected':
        if status != 401 or headers.get_content_type() != 'application/json':
            return 'expected JSON 401 without credentials'
        try:
            if isinstance(json.loads(body), dict):
                return None
        except (ValueError, RecursionError):
            pass
        return 'invalid JSON error object'
    if kind == 'dashboard':
        target = urlsplit(urljoin(SITE + '/dashboard/', headers.get('Location', '')))
        if (status not in (302, 303, 307) or target.scheme != 'https'
                or target.netloc != 'getomg.dev' or target.path.rstrip('/') != '/login'):
            return 'expected a same-site redirect to login'
    elif kind == 'login':
        if status != 200 or headers.get_content_type() != 'text/html':
            return 'expected the GitHub sign-in page'
        page = LoginPage()
        page.feed(body.decode('utf-8', errors='replace'))
        page.close()
        if not page.found:
            return 'expected the GitHub sign-in page'
    elif kind == 'installer':
        if status != 200 or body != (ROOT / 'install.sh').read_bytes().replace(b'\r\n', b'\n'):
            return 'published installer differs from this checkout'
    else:
        raise ValueError('unknown check')
    return None


def main(fetch=request):
    failed = False
    for url, kind in checks():
        result = {'url': url, 'check': kind}
        try:
            with fetch(url) as response:
                body = response.read(LIMIT + 1)
                result.update(status=response.status, ray=response.headers.get('CF-Ray'))
                if kind == 'installer':
                    result['sha256'] = hashlib.sha256(body).hexdigest()
                issue = verify(kind, response.status, response.headers, body)
        except (HTTPException, OSError, ValueError) as error:
            issue = type(error).__name__
        if issue:
            result['error'] = issue
            failed = True
        print(json.dumps(result))
    return int(failed)


if __name__ == '__main__':
    raise SystemExit(main())
