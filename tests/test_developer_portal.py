#!/usr/bin/env python3
"""Generated public portal and its fixed OpenAPI contract."""
import argparse
import copy
import html
import http.client
import json
import os
import pathlib
import re
import select
import subprocess
import tempfile
from html.parser import HTMLParser

from auth_h2_fixture import request


ROOT = pathlib.Path(__file__).resolve().parent.parent
GENERATOR = ROOT / 'scripts/generate_developer_portal.py'
SPEC = ROOT / 'examples/portal/openapi.json'
EXAMPLE = ROOT / 'examples/developer-portal.rut'


class Page(HTMLParser):
    def __init__(self):
        super().__init__()
        self.tags = []
        self.text = []
        self.links = []

    def handle_starttag(self, tag, attrs):
        self.tags.append(tag)
        if tag == 'a':
            self.links.append(dict(attrs).get('href'))

    def handle_data(self, value):
        self.text.append(value)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--server', required=True)
    parser.add_argument('--backend', required=True)
    parser.add_argument('--opt', required=True)
    args = parser.parse_args()
    subprocess.run(['python3', str(GENERATOR), '--check'], check=True)
    spec = json.loads(SPEC.read_text(encoding='utf-8'))

    def start(source):
        return subprocess.Popen([args.server, '0', str(source), '--backend', args.backend,
                                 '--opt', args.opt, '--shards', '1', '--no-pin', '--drain',
                                 '0', '--h2'], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)

    def listen(process):
        output = ''
        for _ in range(30):
            if not select.select([process.stdout], [], [], 45)[0]:
                raise RuntimeError('startup timeout ' + output)
            chunk = os.read(process.stdout.fileno(), 2048).decode()
            if not chunk:
                raise RuntimeError('startup failed ' + output)
            output += chunk
            if 'io_uring is unavailable' in output:
                raise SystemExit(77)
            match = re.search(r'Listening on port ([0-9]+) with', output)
            if match:
                return int(match[1])
        raise RuntimeError('startup failed ' + output)

    def fetch(port, path, h2, method='GET'):
        if h2:
            return request(port, path, [], b'', method)
        conn = http.client.HTTPConnection('127.0.0.1', port, timeout=5)
        conn.request(method, path)
        reply = conn.getresponse()
        status, body = reply.status, reply.read()
        if status == 200:
            assert reply.getheader('X-Content-Type-Options') == 'nosniff'
            if path == '/portal':
                assert reply.getheader('Content-Type') == 'text/html; charset=utf-8'
                assert reply.getheader('Content-Security-Policy') == "default-src 'none'; frame-ancestors 'none'"
            else:
                assert reply.getheader('Content-Type') == 'application/json'
            if path == '/reports':
                assert reply.getheader('Cache-Control') == 'no-store'
        conn.close()
        return status, body

    def exercise(source, expected):
        process = start(source)
        try:
            port = listen(process)
            for h2 in (False, True):
                status, raw = fetch(port, '/portal', h2)
                assert status == 200
                html_body = raw.decode('utf-8')
                page = Page()
                page.feed(html_body)
                assert page.links == ['/openapi.json']
                assert 'script' not in page.tags and 'iframe' not in page.tags
                info = expected['info']
                get_op = expected['paths']['/reports']['get']
                summary = get_op['summary']
                response_description = get_op['responses']['200']['description']
                assert info['title'] in page.text
                assert info['description'] in page.text
                assert f"Version {info['version']}" in page.text
                assert 'GET /reports' in page.text
                assert summary in page.text
                assert f'200 application/json — {response_description}' in page.text
                for value in (info['title'], info['description'], info['version'],
                              summary, response_description):
                    assert html.escape(value, quote=True) in html_body
                status, raw = fetch(port, '/openapi.json', h2)
                assert status == 200 and json.loads(raw) == expected
                status, raw = fetch(port, '/reports', h2)
                assert status == 200
                result = json.loads(raw)
                media = expected['paths']['/reports']['get']['responses']['200']['content']['application/json']
                assert result == media['example'] == {'orders': 12}
                assert set(result) == set(media['schema']['required']) == {'orders'}
                assert type(result['orders']) is int and media['schema']['properties']['orders']['type'] == 'integer'
                assert media['schema']['additionalProperties'] is False
                for path in ('/portal?x=1', '/openapi.json?x=1', '/reports?x=1', '/missing'):
                    assert fetch(port, path, h2)[0] == 404
                assert fetch(port, '/reports', h2, 'POST')[0] == 404
        finally:
            process.terminate()
            process.wait(timeout=5)

    exercise(EXAMPLE, spec)
    with tempfile.TemporaryDirectory() as directory:
        temp = pathlib.Path(directory)
        alternate = copy.deepcopy(spec)
        alternate['info']['title'] = 'Reports "<script>alert(1)</script>" & \\(value) 東京'
        alternate['info']['version'] = '2.1.0-beta'
        alternate['info']['description'] = "Text <b> & 'quoted' \\ marker"
        alternate['paths']['/reports']['get']['summary'] = 'Read <orders> & "metrics"'
        alternate['paths']['/reports']['get']['responses']['200']['description'] = 'Bounded & escaped report'
        source = temp / 'input.json'
        generated = temp / 'portal.rut'
        source.write_text(json.dumps(alternate, ensure_ascii=False), encoding='utf-8')
        subprocess.run(['python3', str(GENERATOR), '--spec', str(source), '--output', str(generated)],
                       check=True)
        exercise(generated, alternate)
        generated.write_text('stale\n', encoding='utf-8')
        stale = subprocess.run(['python3', str(GENERATOR), '--spec', str(source), '--output',
                                str(generated), '--check'], capture_output=True)
        assert stale.returncode != 0
        invalid_specs = []
        invalid = copy.deepcopy(spec)
        invalid['paths']['/reports']['get']['parameters'] = []
        invalid_specs.append(invalid)
        invalid = copy.deepcopy(spec)
        invalid['paths']['/reports']['get']['responses']['200']['content']['application/json']['schema']['properties']['orders']['minimum'] = 10
        invalid_specs.append(invalid)
        invalid = copy.deepcopy(spec)
        invalid['paths']['/reports']['get']['responses']['200']['content']['application/json']['schema']['additionalProperties'] = 0
        invalid_specs.append(invalid)
        invalid = copy.deepcopy(spec)
        invalid['paths']['/reports']['get']['responses']['200']['content']['application/json']['example']['orders'] = True
        invalid_specs.append(invalid)
        invalid = copy.deepcopy(spec)
        invalid['paths']['/admin'] = {}
        invalid_specs.append(invalid)
        invalid = copy.deepcopy(spec)
        invalid['info']['title'] = 'bad\nheader'
        invalid_specs.append(invalid)
        for invalid in invalid_specs:
            source.write_text(json.dumps(invalid), encoding='utf-8')
            result = subprocess.run(['python3', str(GENERATOR), '--spec', str(source), '--output',
                                     str(generated)], capture_output=True)
            assert result.returncode != 0 and generated.read_text(encoding='utf-8') == 'stale\n'
        source.write_text('{"openapi":"3.0.3","openapi":"3.0.3"}', encoding='utf-8')
        result = subprocess.run(['python3', str(GENERATOR), '--spec', str(source), '--output',
                                 str(generated)], capture_output=True)
        assert result.returncode != 0 and generated.read_text(encoding='utf-8') == 'stale\n'


if __name__ == '__main__':
    main()
