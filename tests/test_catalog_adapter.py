#!/usr/bin/env python3
"""Fixed REST/GraphQL adapter through two verified TLS callout endpoints."""
import argparse
import contextlib
import http.client
import http.server
import json
import os
from pathlib import Path
import re
import socket
import ssl
import subprocess
import tempfile
import threading
import time

from auth_h2_fixture import frame, status, string
from test_cli_access_log_host import known_io_uring_environment_failure

QUERY = 'query Product($id:ID!){product(id:$id){id name}}'
NAME = 'Lamp "été"'


class State:
    lock = threading.Lock()
    mode = 'ok'
    headers = [('Content-Type', 'application/json'), ('Connection', 'close')]
    hits = []

    @classmethod
    def configure(cls, mode='ok', headers=None):
        with cls.lock:
            cls.mode = mode
            cls.headers = headers if headers is not None else [('Content-Type', 'application/json'), ('Connection', 'close')]


class Origin(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

    def log_message(self, *args):
        pass

    def do_POST(self):
        raw = self.rfile.read(int(self.headers['Content-Length']))
        with State.lock:
            State.hits.append((self.path, list(self.headers.items()), raw))
            mode, headers = State.mode, list(State.headers)
        request = json.loads(raw)
        graph = self.path == '/graph'
        key = request['variables']['id'] if graph else request['id']
        product = {'id': 'other' if mode == 'wrong' else key, 'name': NAME}
        if mode == 'large_name':
            product['name'] = 'é' * 129
        if mode == 'extra_product':
            product['extra'] = True
        if mode == 'empty_name':
            product['name'] = ''
        if graph:
            response = {'data': {'product': None if mode in ('missing', 'null_errors') else product}}
            if mode in ('errors', 'null_errors'):
                response['errors'] = [{'message': 'source-secret'}]
            if mode == 'extra_data':
                response['data']['extra'] = 1
            code = 404 if mode == 'graph404' else 200
        else:
            response = product
            code = 200
            if mode in ('missing', 'wrong_missing', 'infrastructure404', 'missing_extra', 'missing_code', 'missing_duplicate', 'missing_null'):
                code = 404
                response = {'code': 'NOT_FOUND', 'id': 'other' if mode == 'wrong_missing' else key}
                if mode == 'infrastructure404':
                    response = {'error': 'source-secret'}
                if mode == 'missing_extra':
                    response['extra'] = 1
                if mode == 'missing_code':
                    response['code'] = 'NOT_FOUND_OTHER'
        body = json.dumps(response, ensure_ascii=False).encode()
        if mode == 'missing_duplicate':
            body = b'{"code":"NOT_FOUND","id":"sku-1","\\u0069d":"other"}'
        if mode == 'missing_null':
            body = b'null'
        if mode == 'badjson':
            body = b'{"source-secret":'
        if mode == 'duplicate':
            body = b'{"id":"x","\\u0069d":"y","name":"source-secret"}'
        if mode == 'padded':
            body += b' ' * (2048 - len(body))
        if mode == 'oversize':
            body += b' ' * (2049 - len(body))
        if mode == 'non200':
            code = 503
        if mode == 'delay':
            time.sleep(1.3)
        try:
            if mode == 'truncated':
                self.connection.sendall(b'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{"secret":"source-secret"}')
                self.close_connection = True
                return
            self.send_response(code)
            for name, value in headers:
                self.send_header(name, value)
            self.send_header('X-Secret-Upstream', 'source-secret')
            self.send_header('Set-Cookie', 'upstream=secret')
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        except (OSError, ssl.SSLError):
            pass


@contextlib.contextmanager
def gateway(args, endpoint):
    examples = Path(__file__).resolve().parent.parent / 'examples'
    with tempfile.TemporaryDirectory(prefix='rut-catalog-adapter-') as directory:
        root = Path(directory)
        source = (examples / 'catalog-adapter.rut').read_text()
        source = source.replace('import "middleware/catalog_adapter.rut"',
                                'import "' + str(examples / 'middleware/catalog_adapter.rut') + '"')
        program = root / 'main.rut'
        program.write_text(source)
        log = root / 'runtime.log'
        env = dict(os.environ, GRAPH_ORIGIN=json.dumps(dict(endpoint, path='/graph')),
                   REST_ORIGIN=json.dumps(dict(endpoint, path='/lookup')))
        command = [args.server, '0', str(program), '--backend', args.backend, '--opt', str(args.opt),
                   '--shards', '1', '--no-pin', '--drain', '0']
        with log.open('wb') as output:
            process = subprocess.Popen(command, env=env, stdout=output, stderr=subprocess.STDOUT)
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


def hpack_fields(block):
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


def request(port, protocol, method, path, body=b'', headers=()):
    if protocol == 'h1':
        conn = http.client.HTTPConnection('127.0.0.1', port, timeout=8)
        try:
            conn.putrequest(method, path)
            conn.putheader('Content-Length', str(len(body)))
            for key, value in headers:
                conn.putheader(key, value)
            conn.endheaders(body)
            response = conn.getresponse()
            return response.status, response.read(), response.headers
        finally:
            conn.close()
    method_field = b'\x82' if method == 'GET' else b'\x83' if method == 'POST' else b'\x02' + string(method)
    block = method_field + b'\x86\x04' + string(path) + b'\x01' + string('localhost')
    for key, value in [*headers, ('content-length', str(len(body)))]:
        block += b'\x00' + string(key.lower()) + string(value)
    with socket.create_connection(('127.0.0.1', port), timeout=8) as sock:
        sock.sendall(b'PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n' + frame(4, 0, 0) +
                     frame(1, 4 if body else 5, 1, block) + (frame(0, 1, 1, body) if body else b''))
        def exact(size):
            out = b''
            while len(out) < size:
                part = sock.recv(size - len(out))
                assert part
                out += part
            return out
        code, output, fields = None, b'', {}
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
                code, fields = status(payload), hpack_fields(payload)
            if stream == 1 and kind == 0:
                output += payload
            if stream == 1 and kind in (0, 1) and flags & 1:
                return code, output, fields
        raise AssertionError('missing H2 response')


def graph_request(key='sku-1'):
    return json.dumps({'query': QUERY, 'operationName': 'Product', 'variables': {'id': key}}).encode()


def check(port, protocol, direction, expected, mode='ok', key='sku-1', path=None, body=None,
          headers=None, call=True, expected_body=None):
    State.configure(mode)
    if direction == 'rest':
        method = 'GET'
        path = path if path is not None else '/products/' + key
        body = b'' if body is None else body
        headers = [] if headers is None else headers
    else:
        method = 'POST'
        path = path if path is not None else '/graphql'
        body = graph_request(key) if body is None else body
        headers = [('Content-Type', 'application/json')] if headers is None else headers
    with State.lock:
        before = len(State.hits)
    code, output, downstream_headers = request(port, protocol, method, path, body, headers)
    assert code == expected, (protocol, direction, mode, code, expected, output[:120])
    assert b'source-secret' not in output
    if expected_body is not None:
        assert json.loads(output) == expected_body, output
    if protocol == 'h1':
        assert downstream_headers.get('X-Secret-Upstream') is None and downstream_headers.get('Set-Cookie') is None
        if expected == 200:
            assert downstream_headers.get('Content-Type') == 'application/json'
            assert downstream_headers.get('Cache-Control') == 'no-store'
    else:
        assert downstream_headers.get(55) is None
        assert (False, b'x-secret-upstream') not in downstream_headers
        assert (True, bytes.fromhex('f2b20a4b0a95adad09b0a3a7')) not in downstream_headers
        if expected == 200:
            assert downstream_headers.get(31) in ([(False, b'application/json')], [(True, bytes.fromhex('1d75d0620d263d4c7441ea'))])
            assert downstream_headers.get(24) in ([(False, b'no-store')], [(True, bytes.fromhex('a8eb2127b0bf'))])
    with State.lock:
        assert len(State.hits) == before + int(call), (direction, mode, State.hits)
        if call:
            source_path, source_headers, raw = State.hits[-1]
            expected_path = '/graph' if direction == 'rest' else '/lookup'
            expected_request = ({'query': QUERY, 'operationName': 'Product', 'variables': {'id': key}}
                                if direction == 'rest' else {'id': key})
            assert source_path == expected_path and json.loads(raw) == expected_request
            lower = [(name.lower(), value) for name, value in source_headers]
            assert ('content-type', 'application/json') in lower
            assert not ({'authorization', 'cookie', 'x-api-key', 'x-private', 'proxy-authorization'} &
                        {name for name, _ in lower})
    if mode == 'delay' and call:
        time.sleep(.4)
        with State.lock:
            assert len(State.hits) == before + 1


def exercise(port, protocol):
    product = {'id': 'sku-1', 'name': NAME}
    creds = [('Authorization', 'Bearer secret'), ('authorization', 'other'),
             ('Cookie', 'secret=1'), ('cookie', 'other=1'), ('X-API-Key', 'secret'),
             ('x-api-key', 'other'), ('X-Private', 'secret'), ('Proxy-Authorization', 'Basic secret')]
    check(port, protocol, 'rest', 200, headers=creds, expected_body=product)
    check(port, protocol, 'graph', 200, headers=[('Content-Type', 'application/json')] + creds,
          expected_body={'data': {'product': product}})
    check(port, protocol, 'rest', 404, mode='missing')
    check(port, protocol, 'graph', 200, mode='missing', expected_body={'data': {'product': None}})
    long_id = 'a' * 32
    long_product = {'id': long_id, 'name': NAME}
    check(port, protocol, 'rest', 200, key=long_id, expected_body=long_product)
    check(port, protocol, 'graph', 200, key=long_id, expected_body={'data': {'product': long_product}})
    for direction in ('rest', 'graph'):
        for mode in ('wrong', 'extra_product', 'empty_name', 'large_name', 'badjson', 'duplicate',
                     'non200', 'oversize', 'truncated', 'delay'):
            check(port, protocol, direction, 502, mode=mode)
        check(port, protocol, direction, 200, mode='padded', expected_body=(product if direction == 'rest' else {'data': {'product': product}}))
    for mode in ('errors', 'null_errors', 'extra_data', 'graph404'):
        check(port, protocol, 'rest', 502, mode=mode)
    for mode in ('wrong_missing', 'infrastructure404', 'missing_extra', 'missing_code', 'missing_duplicate', 'missing_null'):
        check(port, protocol, 'graph', 502, mode=mode)
    for headers in ([], [('Content-Type', 'application/json'), ('content-type', 'application/json')],
                    [('Content-Type', 'application/json; charset=utf-8')],
                    [('Content-Type', 'application/json'), ('Content-Encoding', 'gzip')],
                    [('Content-Type', 'application/json'), ('Content-Encoding', 'identity')],
                    [('Content-Type', 'application/json'), ('Connection', 'content-type')],
                    [('Content-Type', 'application/json'), ('Connection', 'close'), ('connection', 'close')],
                    [('Content-Type', 'application/json'), ('Proxy-Connection', 'close')]):
        for direction in ('rest', 'graph'):
            State.configure('ok', headers)
            # Keep this explicit to avoid resetting source headers inside check.
            with State.lock:
                before = len(State.hits)
            method, path, body = ('GET', '/products/sku-1', b'') if direction == 'rest' else ('POST', '/graphql', graph_request())
            client_headers = [] if direction == 'rest' else [('Content-Type', 'application/json')]
            code, output, _ = request(port, protocol, method, path, body, client_headers)
            assert code == 502 and b'source-secret' not in output, (direction, headers, code)
            with State.lock:
                assert len(State.hits) == before + 1
    for headers in ([('Content-Type', 'Application/JSON')],
                    [('Content-Type', 'application/json'), ('Connection', 'keep-alive')]):
        State.configure('ok', headers)
        code, output, _ = request(port, protocol, 'GET', '/products/sku-1')
        assert code == 200 and json.loads(output) == product
    for headers in ([], [('Content-Type', 'text/html')],
                    [('Content-Type', 'application/json'), ('Content-Encoding', 'identity')],
                    [('Content-Type', 'application/json'), ('Connection', 'content-type')]):
        State.configure('missing', headers)
        with State.lock:
            before = len(State.hits)
        code, output, _ = request(port, protocol, 'POST', '/graphql', graph_request(),
                                  [('Content-Type', 'application/json')])
        assert code == 502 and b'source-secret' not in output
        with State.lock:
            assert len(State.hits) == before + 1
    check(port, protocol, 'rest', 400, path='/products/sku-1?x=1', call=False)
    check(port, protocol, 'rest', 400, path='/products/sku-1?', call=False)
    check(port, protocol, 'rest', 400, path='/products/sku-1/extra', call=False)
    check(port, protocol, 'rest', 400, path='/products/' + 'a' * 33, call=False)
    check(port, protocol, 'rest', 400, path='/products/a%2Fb', call=False)
    check(port, protocol, 'rest', 400, path='/products/%73ku-1', call=False)
    check(port, protocol, 'graph', 400, path='/graphql?', call=False)
    check(port, protocol, 'graph', 400, path='/graphql/extra', call=False)
    valid = graph_request()
    bad_queries = [
        {'query': 'query Product($id:ID!){alias:product(id:$id){id name}}', 'operationName': 'Product', 'variables': {'id': 'sku-1'}},
        {'query': QUERY + ' ', 'operationName': 'Product', 'variables': {'id': 'sku-1'}},
        {'query': QUERY, 'operationName': 'Other', 'variables': {'id': 'sku-1'}},
        {'query': QUERY, 'operationName': 'Product', 'variables': {'id': 'sku-1', 'extra': 1}},
        {'query': QUERY, 'operationName': 'Product', 'variables': {'id': 1}},
        {'query': QUERY, 'operationName': 'Product', 'variables': {'id': 'sku-1'}, 'extensions': {}},
    ]
    for obj in bad_queries:
        check(port, protocol, 'graph', 422, body=json.dumps(obj).encode(), call=False)
    for bad_id in ('sku-1\n', 'sku-1\r', 'sku-1\x00'):
        check(port, protocol, 'graph', 422, body=graph_request(bad_id), call=False)
    check(port, protocol, 'graph', 422, body=graph_request('a' * 33), call=False)
    check(port, protocol, 'graph', 400, body=b'{bad', call=False)
    check(port, protocol, 'graph', 400, body=b'{"query":"x","\\u0071uery":"y"}', call=False)
    check(port, protocol, 'graph', 415, headers=[], call=False)
    check(port, protocol, 'graph', 415, headers=[('Content-Type', 'application/xml')], call=False)
    check(port, protocol, 'graph', 415, headers=[('Content-Type', 'application/json'), ('content-type', 'application/json')], call=False)
    check(port, protocol, 'graph', 415, headers=[('Content-Type', 'application/json'), ('Content-Encoding', 'identity')], call=False)
    check(port, protocol, 'graph', 400, headers=[('Content-Type', 'application/json'), ('Content-Length', '1')], call=False)
    check(port, protocol, 'graph', 200, body=valid + b' ' * (2048 - len(valid)),
          expected_body={'data': {'product': product}})
    check(port, protocol, 'graph', 413, body=valid + b' ' * (2049 - len(valid)), call=False)
    check(port, protocol, 'graph', 200, expected_body={'data': {'product': product}})
    check(port, protocol, 'rest', 200, expected_body=product)
    with State.lock:
        before = len(State.hits)
    code, _, _ = request(port, protocol, 'HEAD', '/products/sku-1')
    assert code == 404
    with State.lock:
        assert len(State.hits) == before


def reuse(port, protocol):
    State.configure()
    with State.lock:
        before = len(State.hits)
    if protocol == 'h1':
        conn = http.client.HTTPConnection('127.0.0.1', port, timeout=8)
        try:
            conn.request('POST', '/graphql', b'{bad', {'Content-Type': 'application/json'})
            first = conn.getresponse()
            assert first.status == 400
            first.read()
            sock = conn.sock
            assert sock is not None
            conn.request('GET', '/products/sku-1')
            second = conn.getresponse()
            assert second.status == 200 and json.loads(second.read()) == {'id': 'sku-1', 'name': NAME}
            assert conn.sock is sock
        finally:
            conn.close()
    else:
        with socket.create_connection(('127.0.0.1', port), timeout=8) as sock:
            post = (b'\x83\x86\x04' + string('/graphql') + b'\x01' + string('localhost') +
                    b'\x00' + string('content-type') + string('application/json') +
                    b'\x00' + string('content-length') + string('4'))
            get = b'\x82\x86\x04' + string('/products/sku-1') + b'\x01' + string('localhost')
            sock.sendall(b'PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n' + frame(4, 0, 0) +
                         frame(1, 4, 1, post) + frame(0, 1, 1, b'{bad'))
            def exact(size):
                out = b''
                while len(out) < size:
                    part = sock.recv(size - len(out))
                    assert part
                    out += part
                return out
            def receive(target):
                code, body = None, b''
                for _ in range(80):
                    head = exact(9)
                    payload = exact(int.from_bytes(head[:3], 'big'))
                    kind, flags = head[3:5]
                    stream = int.from_bytes(head[5:], 'big') & 0x7fffffff
                    assert kind != 7 and not (kind == 3 and stream == target), (kind, payload)
                    if kind == 4 and not flags & 1:
                        sock.sendall(frame(4, 1, 0))
                    if stream == target and kind == 1:
                        code = status(payload)
                    if stream == target and kind == 0:
                        body += payload
                    if stream == target and kind in (0, 1) and flags & 1:
                        return code, body
                raise AssertionError('missing response')
            assert receive(1)[0] == 400
            sock.sendall(frame(1, 5, 3, get))
            code, body = receive(3)
            assert code == 200 and json.loads(body) == {'id': 'sku-1', 'name': NAME}
    with State.lock:
        assert len(State.hits) == before + 1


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
    endpoint = dict(address='127.0.0.1', port=origin.server_port, serverName='localhost', caFile=cert)
    try:
        with gateway(args, endpoint) as port:
            exercise(port, 'h1')
            exercise(port, 'h2')
            reuse(port, 'h1')
            reuse(port, 'h2')
        with gateway(args, dict(endpoint, serverName='wrong.invalid')) as port:
            for protocol in ('h1', 'h2'):
                check(port, protocol, 'rest', 502, call=False)
                check(port, protocol, 'graph', 502, call=False)
    finally:
        origin.shutdown()
        origin.server_close()


if __name__ == '__main__':
    main()
