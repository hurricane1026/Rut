#!/usr/bin/env python3
"""Offline OpenAPI subset conversion and real generated-route validation."""
import argparse
import contextlib
import copy
import http.client
import http.server
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import threading
import time

from auth_h2_fixture import request as h2_request
from test_cli_access_log_host import known_io_uring_environment_failure

ROOT = Path(__file__).resolve().parent.parent
CONVERTER = ROOT / 'helpers/openapi/convert.py'
FIXTURES = ROOT / 'helpers/openapi/fixtures'


class Origin(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    lock = threading.Lock()
    received = []

    def log_message(self, *args):
        pass

    def do_POST(self):
        data = self.rfile.read(int(self.headers['Content-Length']))
        with self.lock:
            self.received.append((self.path, data))
        self.send_response(200)
        self.send_header('Content-Length', '2')
        self.end_headers()
        self.wfile.write(b'ok')


def convert(path, port, output=None):
    command = [sys.executable, str(CONVERTER), str(path), '--upstream-port', str(port)]
    if output is not None:
        command += ['--output', str(output)]
    return subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=20)


def source_cases(root, port):
    first = json.loads((FIXTURES / 'orders.json').read_text())
    source = root / 'input.json'
    destination = root / 'gateway.rut'
    source.write_text(json.dumps(first))
    result = convert(source, port)
    assert result.returncode == 0 and result.stderr == b'' and result.stdout
    again = convert(source, port)
    assert again.returncode == 0 and again.stdout == result.stdout
    reordered = json.dumps(first, sort_keys=True, indent=1)
    source.write_text(reordered)
    assert convert(source, port).stdout == result.stdout
    changed = copy.deepcopy(first)
    changed['info']['title'] = 'unsafe "text"; injected'
    changed['paths']['/orders']['post']['responses']['200']['description'] = '\nroute GET /bad'
    source.write_text(json.dumps(changed))
    assert convert(source, port).stdout == result.stdout
    source.write_text(json.dumps(first))
    written = convert(source, port, destination)
    assert written.returncode == 0 and not written.stdout and destination.read_bytes() == result.stdout
    raw = json.dumps(first).encode()
    source.write_bytes(raw + b' ' * (65536 - len(raw)))
    assert convert(source, port).returncode == 0

    def reject_bytes(raw, expected):
        source.write_bytes(raw)
        destination.write_bytes(b'unchanged')
        failed = convert(source, port, destination)
        assert failed.returncode != 0 and failed.stdout == b'' and destination.read_bytes() == b'unchanged', failed
        assert expected.encode() in failed.stderr, failed.stderr
        failed_stdout = convert(source, port)
        assert failed_stdout.returncode != 0 and failed_stdout.stdout == b'' and expected.encode() in failed_stdout.stderr

    def reject(doc, expected):
        reject_bytes(json.dumps(doc).encode(), expected)

    bad = copy.deepcopy(first)
    bad['paths']['/orders']['post']['responses']['200']['content'] = {}
    reject(bad, '/paths/~1orders/post/responses/200/content')
    bad = copy.deepcopy(first)
    bad['paths']['/orders']['post']['parameters'] = []
    reject(bad, '/parameters')
    bad = copy.deepcopy(first)
    bad['paths']['/orders']['get'] = bad['paths']['/orders']['post']
    reject(bad, '/get')
    bad = copy.deepcopy(first)
    bad['paths']['/orders']['post']['requestBody']['content']['text/plain'] = {}
    reject(bad, '/text~1plain')
    for field in ('servers', 'security', 'components', 'tags'):
        bad = copy.deepcopy(first)
        bad[field] = []
        reject(bad, '/' + field)
    for field in ('$ref', 'nullable', 'oneOf', 'format', 'pattern', 'minLength', 'maxLength'):
        bad = copy.deepcopy(first)
        node = bad['paths']['/orders']['post']['requestBody']['content']['application/json']['schema']['properties']['name']
        node[field] = True
        reject(bad, '/' + field)
    for field, value in [('minimum', True), ('maximum', 2147483648), ('minimum', -2147483649),
                         ('maximum', 2.0)]:
        bad = copy.deepcopy(first)
        node = bad['paths']['/orders']['post']['requestBody']['content']['application/json']['schema']['properties']['priority']
        node[field] = value
        reject(bad, '/' + field)
    for value in (None, [], ['ok', 'ok'], ['x&y'], ['";bad']):
        bad = copy.deepcopy(first)
        bad['paths']['/orders']['post']['requestBody']['content']['application/json']['schema']['properties']['name']['enum'] = value
        reject(bad, '/enum')
    bad = copy.deepcopy(first)
    bad['paths']['/orders']['post']['requestBody']['content']['application/json']['schema']['required'].append('name')
    reject(bad, '/required')
    bad = copy.deepcopy(first)
    bad['paths']['/orders']['post']['requestBody']['content']['application/json']['schema']['additionalProperties'] = True
    reject(bad, '/additionalProperties')
    bad = copy.deepcopy(first)
    bad['paths']['/orders']['post']['requestBody']['content']['application/json']['schema']['properties']['items']['maxItems'] = 17
    reject(bad, '/maxItems')
    bad = copy.deepcopy(first)
    schema = bad['paths']['/orders']['post']['requestBody']['content']['application/json']['schema']
    del schema['properties']['name']
    schema['properties']['unsafe-key'] = {'type': 'string'}
    reject(bad, '/unsafe-key')
    for path in ('/orders/{id}', '/a/../b', '/a/./b', '/a//b', '/a?x=1', '/a\nroute', '/' + 'a' * 63,
                 '/' + 'a' * 32 + '/' + 'b' * 30, '/a' * 32):
        bad = copy.deepcopy(first)
        bad['paths'] = {path: bad['paths']['/orders']}
        reject(bad, '/paths/')
    text = json.dumps(first)
    reject_bytes(text.replace('"openapi":', '"openapi":"3.0.3","openapi":', 1).encode(), '/openapi')
    reject_bytes(text.replace('"name": {"type": "string"', '"\\u006eame": {}, "name": {"type": "string"', 1).encode(), '/name')
    reject_bytes(b'{"openapi":NaN}', '/openapi')
    reject_bytes(b'\xff', '/')
    reject_bytes(b' ' * 65537, '/')
    reject_bytes(b'[' * 70 + b'0' + b']' * 70, '/')
    reject_bytes(b'{"\\ud800":1}', '/')
    source.write_text(json.dumps(first))
    destination.write_bytes(b'unchanged')
    failed = convert(source, 0, destination)
    assert failed.returncode != 0 and not failed.stdout and destination.read_bytes() == b'unchanged'
    return first


@contextlib.contextmanager
def gateway(args, source):
    with tempfile.TemporaryDirectory(prefix='rut-openapi-') as directory:
        root = Path(directory)
        program = root / 'gateway.rut'
        program.write_bytes(source)
        log = root / 'runtime.log'
        command = [args.server, '0', str(program), '--backend', args.backend, '--opt', str(args.opt),
                   '--shards', '1', '--no-pin', '--drain', '0']
        with log.open('wb') as output:
            process = subprocess.Popen(command, stdout=output, stderr=subprocess.STDOUT)
        try:
            deadline = time.monotonic() + 60
            while time.monotonic() < deadline:
                text = log.read_text(errors='replace')
                match = re.search(r'Listening on port (\d+) with', text)
                if match:
                    yield int(match[1])
                    return
                if process.poll() is not None:
                    if args.backend == 'io_uring' and known_io_uring_environment_failure(text):
                        raise SystemExit(77)
                    raise AssertionError(text)
                time.sleep(.025)
            raise AssertionError(log.read_text(errors='replace'))
        finally:
            if process.poll() is None:
                process.terminate()
                process.wait(timeout=10)


def request(port, protocol, path, body, fields, method='POST'):
    if protocol == 'h2':
        return h2_request(port, path, fields, body, method)
    conn = http.client.HTTPConnection('127.0.0.1', port, timeout=8)
    try:
        conn.putrequest(method, path)
        conn.putheader('Content-Length', str(len(body)))
        for name, value in fields:
            conn.putheader(name, value)
        conn.endheaders(body)
        response = conn.getresponse()
        return response.status, response.read()
    finally:
        conn.close()


def check(port, protocol, path, body, expected, fields=(('Content-Type', 'application/json'),), method='POST'):
    with Origin.lock:
        before = len(Origin.received)
    status, response = request(port, protocol, path, body, list(fields), method)
    if expected is not None:
        assert status == expected, (protocol, path, body[:80], status, expected)
    with Origin.lock:
        forwarded = expected == 200
        assert len(Origin.received) == before + int(forwarded), (path, status, Origin.received)
        if forwarded:
            assert Origin.received[-1] == (path, body) and response == b'ok'


def runtime_cases(port, protocol, changed):
    path = '/shipments' if changed else '/orders'
    name = b'express' if changed else b'rush'
    item = b'{"sku":"x","quantity":1}'
    def body(label=name, priority=b'2', items=item, active=b'true'):
        return b'{"name":"' + label + b'","priority":' + priority + b',"active":' + active + b',"items":[' + items + b']}'
    valid = body()
    check(port, protocol, path, valid, 200)
    check(port, protocol, path + '?q=1', valid, 200)
    check(port, protocol, path, body(label=b'rush' if changed else b'express'), 422)
    check(port, protocol, path, body(priority=b'3'), 422 if changed else 200)
    check(port, protocol, path, body(items=b','.join([item] * 16)), 200)
    check(port, protocol, path, body(items=b''), 422)
    check(port, protocol, path, body(items=b','.join([item] * 17)), 422)
    check(port, protocol, path, body(items=b','.join([item] * 15 + [b'{"sku":"x","quantity":0}'])), 422)
    check(port, protocol, path, body(items=b'{"sku":"x","quantity":1,"extra":0}'), 422)
    check(port, protocol, path, body(items=b'{"sku":"x"}'), 422)
    check(port, protocol, path, body(active=b'null'), 422)
    check(port, protocol, path, body(active=b'1'), 422)
    for number in (b'1.0', b'1e0', b'"1"', b'true', b'0', b'9223372036854775808'):
        check(port, protocol, path, body(priority=number), 422)
    check(port, protocol, path, valid[:-1] + b',"other":1}', 422)
    check(port, protocol, path, b'{"name":"rush","\\u006eame":"regular"}', 400)
    check(port, protocol, path, b'{invalid', 400)
    check(port, protocol, path, valid + b' ' * (4096 - len(valid)), 200)
    check(port, protocol, path, valid + b' ' * (4097 - len(valid)), 413)
    check(port, protocol, path, valid, 415, ())
    check(port, protocol, path, valid, 415, (('Content-Type', 'application/xml'),))
    check(port, protocol, path, valid, 415, (('Content-Type', 'application/json'), ('Content-Encoding', 'identity')))
    check(port, protocol, path, valid, 415, (('Content-Type', 'application/json'), ('content-type', 'application/json')))
    check(port, protocol, path + '/extra', valid, 404)
    check(port, protocol, path + '/', valid, 404)
    check(port, protocol, '/unlisted', valid, None)
    check(port, protocol, path, b'', None, method='GET')
    check(port, protocol, '/checks', b'{"enabled":false}', 200)
    check(port, protocol, '/checks', b'{"enabled":"false"}', 422)
    check(port, protocol, path, valid, 200)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--server', required=True)
    parser.add_argument('--backend', choices=('epoll', 'io_uring'), required=True)
    parser.add_argument('--opt', type=int, choices=(0, 2), required=True)
    args = parser.parse_args()
    origin = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Origin)
    threading.Thread(target=origin.serve_forever, daemon=True).start()
    try:
        with tempfile.TemporaryDirectory(prefix='rut-oas-input-') as directory:
            root = Path(directory)
            base = source_cases(root, origin.server_port)
            for filename, changed in [('orders.json', False), ('shipments.json', True)]:
                converted = convert(FIXTURES / filename, origin.server_port)
                assert converted.returncode == 0, converted.stderr
                with gateway(args, converted.stdout) as port:
                    for protocol in ('h1', 'h2'):
                        runtime_cases(port, protocol, changed)
            # Both maximum accepted static-path shapes must also load and route.
            long_path = '/' + 'a' * 62
            many_segments = '/a' * 31
            assert len(long_path) == 63
            op = base['paths']['/checks']
            root_doc = copy.deepcopy(base)
            root_doc['paths'] = {'/': op}
            root_input = root / 'root.json'
            root_input.write_text(json.dumps(root_doc))
            root_source = convert(root_input, origin.server_port)
            assert root_source.returncode == 0, root_source.stderr
            with gateway(args, root_source.stdout) as port:
                for protocol in ('h1', 'h2'):
                    check(port, protocol, '/', b'{"enabled":true}', 200)
                    check(port, protocol, '/other', b'{"enabled":true}', 404)
                    check(port, protocol, '/', b'', None, method='GET')
            base['paths'] = {long_path: op, many_segments: op}
            boundary = root / 'boundaries.json'
            boundary.write_text(json.dumps(base))
            converted = convert(boundary, origin.server_port)
            assert converted.returncode == 0, converted.stderr
            with gateway(args, converted.stdout) as port:
                for protocol in ('h1', 'h2'):
                    for path in (long_path, many_segments):
                        check(port, protocol, path, b'{"enabled":true}', 200)
                        check(port, protocol, path + '?view=1', b'{"enabled":true}', 200)
    finally:
        origin.shutdown()
        origin.server_close()


if __name__ == '__main__':
    main()
