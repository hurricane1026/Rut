#!/usr/bin/env python3
"""Generated request and response contracts over verified TLS and HTTP/1 + H2."""
import argparse
import contextlib
import copy
import http.client
import http.server
import json
import os
from pathlib import Path
import re
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time

from auth_h2_fixture import frame, status as h2_status, string
from test_cli_access_log_host import known_io_uring_environment_failure

ROOT = Path(__file__).resolve().parent.parent
CONVERTER = ROOT / 'helpers/openapi/convert.py'
FIXTURE = ROOT / 'helpers/openapi/fixtures/response-checked.json'
GOOD = b'{ "message": "ok", "results": [ {"ok": true, "score": 3} ] }'
REQUEST = b'{ "token": "alpha", "items": [ {"qty": 1} ] }'


class State:
    lock = threading.Lock()
    status = 200
    body = GOOD
    headers = [('Content-Type', 'application/json'), ('Connection', 'close')]
    delay = 0
    truncated = False
    hits = []

    @classmethod
    def configure(cls, body=GOOD, status=200, headers=None, delay=0, truncated=False):
        with cls.lock:
            cls.body, cls.status, cls.delay, cls.truncated = body, status, delay, truncated
            cls.headers = headers if headers is not None else [('Content-Type', 'application/json'), ('Connection', 'close')]


class Origin(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

    def log_message(self, *args):
        pass

    def do_POST(self):
        body = self.rfile.read(int(self.headers['Content-Length']))
        with State.lock:
            State.hits.append((self.path, dict(self.headers), body))
            response, status, headers = State.body, State.status, list(State.headers)
            delay, truncated = State.delay, State.truncated
        if delay:
            time.sleep(delay)
        try:
            if truncated:
                self.connection.sendall(b'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{"message":"source-secret"}')
                self.close_connection = True
                return
            self.send_response(status)
            for key, value in headers:
                self.send_header(key, value)
            self.send_header('X-Secret-Upstream', 'source-secret')
            self.send_header('Set-Cookie', 'upstream=secret')
            self.send_header('Content-Length', str(len(response)))
            self.end_headers()
            self.wfile.write(response)
        except (OSError, ssl.SSLError):
            pass


def convert(path, *args):
    return subprocess.run([sys.executable, str(CONVERTER), str(path), *args],
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=20)


def conversion_cases(root):
    doc = json.loads(FIXTURE.read_text())
    source = root / 'spec.json'
    output = root / 'gateway.rut'
    source.write_text(json.dumps(doc))
    result = convert(source, '--validate-response')
    assert result.returncode == 0 and result.stdout and not result.stderr, result.stderr
    assert convert(source, '--validate-response').stdout == result.stdout
    written = convert(source, '--validate-response', '-o', str(output))
    assert written.returncode == 0 and not written.stdout and output.read_bytes() == result.stdout
    # The original mode continues to reject response content.
    old = convert(source)
    assert old.returncode != 0 and not old.stdout and b'/responses/200/content' in old.stderr
    output.write_bytes(b'unchanged')
    conflict = convert(source, '--validate-response', '--upstream-port', '9000', '-o', str(output))
    assert conflict.returncode != 0 and not conflict.stdout and output.read_bytes() == b'unchanged'

    def reject(changed, pointer):
        source.write_text(json.dumps(changed))
        output.write_bytes(b'unchanged')
        failed = convert(source, '--validate-response', '-o', str(output))
        assert failed.returncode != 0 and not failed.stdout and output.read_bytes() == b'unchanged'
        assert pointer.encode() in failed.stderr, failed.stderr
    for status in ('default', '201', '500'):
        bad = copy.deepcopy(doc)
        bad['paths']['/orders']['post']['responses'][status] = {'description': 'other'}
        reject(bad, '/responses')
    for key in ('headers', '$ref', 'links'):
        bad = copy.deepcopy(doc)
        bad['paths']['/orders']['post']['responses']['200'][key] = {}
        reject(bad, '/' + key)
    bad = copy.deepcopy(doc)
    del bad['paths']['/orders']['post']['responses']['200']['content']
    reject(bad, '/content')
    bad = copy.deepcopy(doc)
    bad['paths']['/orders']['post']['responses']['200']['content']['text/plain'] = {}
    reject(bad, '/text~1plain')
    bad = copy.deepcopy(doc)
    bad['paths']['/orders']['post']['responses']['200']['content']['application/json']['schema'] = {'$ref': '#/components/schemas/Result'}
    reject(bad, '/$ref')
    bad = copy.deepcopy(doc)
    bad['paths']['/other'] = copy.deepcopy(bad['paths']['/orders'])
    reject(bad, '/paths')
    for side in ('request', 'response'):
        bad = copy.deepcopy(doc)
        op = bad['paths']['/orders']['post']
        schema = (op['requestBody']['content']['application/json']['schema'] if side == 'request'
                  else op['responses']['200']['content']['application/json']['schema'])
        key = 'items' if side == 'request' else 'results'
        schema['properties'][key]['maxItems'] = 5
        reject(bad, '/maxItems')
    return result.stdout


@contextlib.contextmanager
def gateway(args, source, endpoint):
    with tempfile.TemporaryDirectory(prefix='rut-openapi-response-') as directory:
        root = Path(directory)
        program = root / 'main.rut'
        program.write_bytes(source)
        log = root / 'runtime.log'
        env = dict(os.environ, OPENAPI_ENDPOINT=json.dumps(endpoint))
        command = [args.server, '0', str(program), '--backend', args.backend, '--opt', str(args.opt),
                   '--shards', '1', '--no-pin', '--drain', '0']
        with log.open('wb') as output:
            process = subprocess.Popen(command, env=env, stdout=output, stderr=subprocess.STDOUT)
        try:
            deadline = time.monotonic() + 60
            while time.monotonic() < deadline:
                text = log.read_text(errors='replace')
                found = re.search(r'Listening on port (\d+) with', text)
                if found:
                    yield int(found[1])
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


def hpack_fields(block):
    """Extract literal header values from one fresh HPACK response block."""
    def integer(pos, bits):
        limit = (1 << bits) - 1
        value = block[pos] & limit
        pos += 1
        if value == limit:
            shift = 0
            while True:
                byte = block[pos]
                pos += 1
                value += (byte & 127) << shift
                if not byte & 128:
                    break
                shift += 7
        return value, pos
    def text(pos):
        encoded = bool(block[pos] & 128)
        size, pos = integer(pos, 7)
        return (encoded, block[pos:pos + size]), pos + size
    fields, dynamic, pos = {}, [], 0
    while pos < len(block):
        byte = block[pos]
        if byte & 128:
            index, pos = integer(pos, 7)
            if index >= 62:
                name, value = dynamic[index - 62]
                fields.setdefault(name, []).append(value)
            continue
        if byte & 32 and not byte & 64:
            _, pos = integer(pos, 5)
            continue
        index, pos = integer(pos, 6 if byte & 64 else 4)
        name = index
        if not index:
            name, pos = text(pos)
        value, pos = text(pos)
        fields.setdefault(name, []).append(value)
        if byte & 64:
            dynamic.insert(0, (name, value))
    return fields


def h2_request(port, path, data, fields):
    block = b'\x83\x86\x04' + string(path) + b'\x01' + string('localhost')
    for key, value in [*fields, ('content-length', str(len(data)))]:
        block += b'\x00' + string(key.lower()) + string(value)
    with socket.create_connection(('127.0.0.1', port), timeout=8) as sock:
        sock.sendall(b'PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n' + frame(4, 0, 0) +
                     frame(1, 4 if data else 5, 1, block) + (frame(0, 1, 1, data) if data else b''))
        def exact(n):
            result = b''
            while len(result) < n:
                chunk = sock.recv(n - len(result))
                assert chunk
                result += chunk
            return result
        code, body, headers = None, b'', {}
        for _ in range(80):
            head = exact(9)
            payload = exact(int.from_bytes(head[:3], 'big'))
            kind, flags = head[3:5]
            stream = int.from_bytes(head[5:], 'big') & 0x7fffffff
            assert kind not in (3, 7), (kind, payload)
            if kind == 4 and not flags & 1:
                sock.sendall(frame(4, 1, 0))
            if stream == 1 and kind == 1:
                assert flags & 4
                code, headers = h2_status(payload), hpack_fields(payload)
            if stream == 1 and kind == 0:
                body += payload
            if stream == 1 and kind in (0, 1) and flags & 1:
                return code, body, headers
        raise AssertionError('missing HTTP/2 response')


def request(port, protocol, path, body, fields):
    if protocol == 'h2':
        return h2_request(port, path, body, fields)
    conn = http.client.HTTPConnection('127.0.0.1', port, timeout=8)
    try:
        conn.putrequest('POST', path)
        conn.putheader('Content-Length', str(len(body)))
        for key, value in fields:
            conn.putheader(key, value)
        conn.endheaders(body)
        reply = conn.getresponse()
        return reply.status, reply.read(), reply.headers
    finally:
        conn.close()


def check(port, protocol, request_body, expected, response_body=None, path='/orders',
          fields=(('Content-Type', 'application/json'),), hit=True):
    with State.lock:
        before = len(State.hits)
    code, body, headers = request(port, protocol, path, request_body, list(fields))
    assert code == expected, (protocol, path, code, expected, body[:100])
    if expected == 200:
        assert body == response_body
        if protocol == 'h1':
            assert headers.get_all('Content-Type') == ['application/json']
            assert headers.get_all('Cache-Control') == ['no-store']
            assert headers.get('X-Secret-Upstream') is None and headers.get('Set-Cookie') is None
        else:
            assert headers.get(31) in ([(False, b'application/json')], [(True, bytes.fromhex('1d75d0620d263d4c7441ea'))]), headers
            assert headers.get(24) in ([(False, b'no-store')], [(True, bytes.fromhex('a8eb2127b0bf'))]), headers
            assert headers.get(55) is None, headers
            assert (False, b'x-secret-upstream') not in headers
            assert (True, bytes.fromhex('f2b20a4b0a95adad09b0a3a7')) not in headers
    else:
        assert b'source-secret' not in body
        if protocol == 'h1':
            assert headers.get('X-Secret-Upstream') is None and headers.get('Set-Cookie') is None
        else:
            assert headers.get(55) is None, headers
            assert (False, b'x-secret-upstream') not in headers
            assert (True, bytes.fromhex('f2b20a4b0a95adad09b0a3a7')) not in headers
    with State.lock:
        assert len(State.hits) == before + int(hit), (expected, State.hits)
        if hit:
            actual_path, request_headers, actual_body = State.hits[-1]
            assert actual_path == '/backend' and actual_body == request_body
            lower = {key.lower(): value for key, value in request_headers.items()}
            assert lower.get('content-type') == 'application/json'
            assert not ({'authorization', 'cookie', 'user-agent', 'x-private'} & lower.keys())


def exercise(port, protocol):
    content = [('Content-Type', 'application/json')]
    State.configure()
    check(port, protocol, REQUEST, 200, GOOD, fields=content +
          [('Authorization', 'Bearer secret'), ('Cookie', 'session=secret'), ('X-Private', 'secret')])
    check(port, protocol, REQUEST, 200, GOOD, fields=[('Content-Type', 'Application/JSON')])
    request_items = b','.join([b'{"qty":1}'] * 4)
    full_request = b'{"token":"alpha","items":[' + request_items + b']}'
    check(port, protocol, full_request, 200, GOOD)
    check(port, protocol, REQUEST + b' ' * (2048 - len(REQUEST)), 200, GOOD)
    check(port, protocol, REQUEST + b' ' * (2049 - len(REQUEST)), 413, hit=False)
    check(port, protocol, b'{invalid', 400, hit=False)
    check(port, protocol, b'{"token":"alpha","items":[{"qty":1.0}]}', 422, hit=False)
    check(port, protocol, b'{"token":"alpha","items":[{"qty":1},{"qty":0}]}', 422, hit=False)
    check(port, protocol, b'{"token":"alpha","items":[' + b','.join([b'{"qty":1}'] * 5) + b']}', 422, hit=False)
    check(port, protocol, b'{"token":"alpha","\\u0074oken":"beta","items":[]}', 400, hit=False)
    check(port, protocol, REQUEST, 415, fields=[], hit=False)
    check(port, protocol, REQUEST, 415, fields=[('Content-Type', 'application/json; charset=utf-8')], hit=False)
    check(port, protocol, REQUEST, 415, fields=content + [('content-type', 'application/json')], hit=False)
    check(port, protocol, REQUEST, 415, fields=content + [('Content-Encoding', 'gzip')], hit=False)
    check(port, protocol, REQUEST, 400, path='/orders?q=1', hit=False)
    check(port, protocol, REQUEST, 400, path='/orders?', hit=False)
    check(port, protocol, REQUEST, 404, path='/orders/extra', hit=False)

    def upstream(response, expected=502, **kwargs):
        State.configure(body=response, **kwargs)
        check(port, protocol, REQUEST, expected, response if expected == 200 else None)
    upstream(b'{"message":"source-secret","results":[{"ok":true,"score":10}]}')
    upstream(b'{"message":"x","results":[{"ok":true,"score":1},{"ok":true,"score":1},{"ok":true,"score":1},{"ok":true,"score":10}]}')
    upstream(b'{"message":"x","results":[]}')
    upstream(b'{"message":"x","results":[' + b','.join([b'{"ok":true,"score":1}'] * 5) + b']}')
    upstream(b'{"message":"x","results":[{"ok":1,"score":1}]}')
    upstream(b'{"message":"x","results":[{"ok":true,"score":1.0}]}')
    upstream(b'{"message":"x","results":[{"ok":true,"score":1e0}]}')
    upstream(b'{"message":"x","\\u006dessage":"y","results":[{"ok":true,"score":1}]}')
    upstream(b'{"message":"x","results":[{"ok":true,"score":1}],"extra":0}')
    upstream(b'{invalid')
    upstream(GOOD, status=201)
    upstream(b'', status=204)
    upstream(GOOD, status=302)
    upstream(GOOD, status=503)
    upstream(GOOD, headers=[])
    upstream(GOOD, headers=[('Content-Type', 'application/json'), ('content-type', 'application/json')])
    upstream(GOOD, headers=[('Content-Type', 'application/json; charset=utf-8')])
    upstream(GOOD, headers=[('Content-Type', 'application/json'), ('Content-Encoding', 'gzip')])
    upstream(GOOD, headers=[('Content-Type', 'application/json'), ('Content-Encoding', 'identity')])
    upstream(GOOD, headers=[('Content-Type', 'application/json'), ('Connection', 'content-type')])
    upstream(GOOD, headers=[('Content-Type', 'application/json'), ('Connection', 'close'), ('connection', 'close')])
    upstream(GOOD, headers=[('Content-Type', 'application/json'), ('Proxy-Connection', 'close')])
    upstream(GOOD, 200, headers=[('Content-Type', 'application/json')])
    upstream(GOOD, 200, headers=[('Content-Type', 'Application/JSON'), ('Connection', 'keep-alive')])
    maximum = GOOD + b' ' * (4096 - len(GOOD))
    upstream(maximum, 200)
    upstream(maximum + b' ')
    prefix = b'{"message":"'
    suffix = b'","results":[{"ok":true,"score":3}]}'
    remaining = 4096 - len(prefix) - len(suffix)
    heavy = prefix + b'\\\\' * (remaining // 2) + b'x' * (remaining % 2) + suffix
    assert len(heavy) == 4096 and json.loads(heavy)
    upstream(heavy)
    upstream(GOOD, truncated=True)
    upstream(GOOD, delay=1.3)
    State.configure()
    check(port, protocol, REQUEST, 200, GOOD)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--server', required=True)
    parser.add_argument('--testdata', required=True)
    parser.add_argument('--backend', choices=('epoll', 'io_uring'), required=True)
    parser.add_argument('--opt', type=int, choices=(0, 2), required=True)
    args = parser.parse_args()
    origin = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Origin)
    cert = str(Path(args.testdata).resolve() / 'localhost_cert.pem')
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, str(Path(args.testdata).resolve() / 'localhost_key.pem'))
    origin.socket = context.wrap_socket(origin.socket, server_side=True)
    threading.Thread(target=origin.serve_forever, daemon=True).start()
    endpoint = dict(address='127.0.0.1', port=origin.server_port, serverName='localhost',
                    caFile=cert, path='/backend')
    try:
        with tempfile.TemporaryDirectory(prefix='rut-openapi-response-input-') as directory:
            source = conversion_cases(Path(directory))
        with gateway(args, source, endpoint) as port:
            exercise(port, 'h1')
            exercise(port, 'h2')
        bad_endpoint = dict(endpoint, serverName='wrong.invalid')
        with gateway(args, source, bad_endpoint) as port:
            State.configure()
            for protocol in ('h1', 'h2'):
                check(port, protocol, REQUEST, 502, hit=False)
    finally:
        origin.shutdown()
        origin.server_close()


if __name__ == '__main__':
    main()
