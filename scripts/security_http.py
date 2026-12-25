#!/usr/bin/env python3
"""Loopback-only negative security checks for a disposable NetFusion console.

No target scanning, real credentials, external requests, or mutations. The
anonymous writes must be denied at the origin or authentication boundary.
"""
from __future__ import annotations
import argparse
from pathlib import Path
import re
import urllib.error
import urllib.request


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--port', type=int, default=3000)
    args = parser.parse_args()
    if not 1 <= args.port <= 65535:
        parser.error('Invalid local port')
    root = f'http://localhost:{args.port}'
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    def request(path, method='GET', headers=None):
        req = urllib.request.Request(root + path, method=method, headers=headers or {}, data=b'{}' if method in {'POST','PUT','PATCH','DELETE'} else None)
        try:
            with opener.open(req, timeout=10) as response:
                response.read(1024)
                return response.status, response.headers
        except urllib.error.HTTPError as response:
            return response.code, response.headers
    def check(condition, label):
        if not condition:
            raise AssertionError(label)
        print('PASS', label)
    status, headers = request('/login')
    check(status == 200, 'login page available')
    check(headers.get('X-Frame-Options') == 'DENY', 'anti-framing response header')
    check("frame-ancestors 'none'" in headers.get('Content-Security-Policy', ''), 'CSP frame protection')
    check(headers.get('X-Content-Type-Options') == 'nosniff', 'content type protection')
    check(headers.get('Referrer-Policy') == 'no-referrer', 'no-referrer privacy policy')
    check(headers.get('X-Powered-By') is None, 'framework banner suppressed')
    status, headers = request('/api/projects')
    check(status == 401, 'anonymous project data denied')
    check('no-store' in headers.get('Cache-Control', ''), 'protected API response not cacheable')
    for route in ('/api/projects', '/api/auth/register'):
        status, _ = request(route, 'POST', {'Origin':'https://example.invalid', 'Content-Type':'application/json', 'Sec-Fetch-Site':'cross-site'})
        check(status == 403, 'foreign-origin mutation denied: ' + route)
    status, _ = request('/api/projects', 'POST', {'Origin':root, 'Content-Type':'application/json', 'Sec-Fetch-Site':'same-origin'})
    check(status == 401, 'same-origin anonymous mutation still denied by auth')
    status, _ = request('/api/projects', 'POST', {'Origin':'null', 'Content-Type':'application/json'})
    check(status == 403, 'opaque-origin mutation denied')
    print('12/12 loopback HTTP checks passed')
    # Discover released routes from this checkout, not from any external host.
    route_root = Path(__file__).resolve().parents[1] / 'frontend/src/app/api/projects'
    total = 0
    for file in sorted(route_root.rglob('route.ts')):
        path = '/api/projects' + ('/' + file.parent.relative_to(route_root).as_posix() if file.parent != route_root else '')
        if '/agent/[...path]' in path:
            path = path.replace('[...path]', 'evidence/comparisons')
        elif '/telemetry/[...path]' in path:
            path = path.replace('[...path]', 'imports')
        path = re.sub(r'\[[^\]]+\]', '11111111-1111-4111-8111-111111111111', path)
        methods = set(re.findall(r'export\s+(?:async\s+function|const)\s+(GET|POST|PUT|PATCH|DELETE)\b', file.read_text(encoding='utf-8')))
        for method in sorted(methods):
            status, _ = request(path, method, {'Origin':root, 'Content-Type':'application/json'})
            if status not in (401,403):
                raise AssertionError(f'Anonymous route not denied: {method} {path} ({status})')
            total += 1
    if total < 60:
        raise AssertionError('Expected full project route inventory')
    print(f'{total}/{total} anonymous project route/method combinations denied')


if __name__ == '__main__':
    main()
