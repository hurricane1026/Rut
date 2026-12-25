#!/usr/bin/env python3
"""Exercise the fixed WAF body decision and original-body forwarding."""
import argparse
from contextlib import closing
import http.client
import http.server
import json
import os
from pathlib import Path
import re
import shutil
import socket
import ssl
import subprocess
import tempfile
import threading
import time
from auth_h2_fixture import frame, request as h2_request, string


def main():
    parser = argparse.ArgumentParser()
    for arg in ('server', 'testdata', 'backend'):
        parser.add_argument('--' + arg, required=True)
    args = parser.parse_args()
    examples = Path(__file__).resolve().parent.parent / 'examples'
    state = {'mode': 'allow', 'policy': [], 'upstream': []}
    entered = threading.Event()
    release = threading.Event()
    class Policy(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            data = self.rfile.read(int(self.headers['Content-Length']))
            state['policy'].append((self.path, dict(self.headers), data))
            mode = state['mode']
            if mode == 'hold':
                entered.set()
                release.wait(5)
            if mode in ('timeout', 'cancel'):
                if mode == 'cancel': entered.set()
                time.sleep(1)
            if mode == 'close':
                self.close_connection = True
                return
            responses = {'allow': b'allow', 'deny': b'deny', 'unknown': b'allow ',
                         'timeout': b'allow', 'http-error': b'allow',
                         'hold': b'allow', 'cancel': b'allow'}
            output = responses.get(mode, b'')
            try:
                self.send_response(500 if mode == 'http-error' else 200)
                self.send_header('Content-Length', str(len(output)))
                self.end_headers()
                self.wfile.write(output)
            except OSError:
                pass
        def log_message(self, *args):
            pass
    class Upstream(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            data = self.rfile.read(int(self.headers['Content-Length']))
            state['upstream'].append((dict(self.headers), data))
            self.send_response(204)
            self.send_header('Content-Length', '0')
            self.end_headers()
        def log_message(self, *args):
            pass
    policy = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Policy)
    upstream = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Upstream)
    certs = Path(args.testdata)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(certs / 'localhost_cert.pem', certs / 'localhost_key.pem')
    policy.socket = tls.wrap_socket(policy.socket, server_side=True)
    for server in (policy, upstream):
        threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        with tempfile.TemporaryDirectory(prefix='rut-waf-') as tmp:
            root = Path(tmp)
            shutil.copytree(examples / 'middleware', root / 'middleware')
            source = root / 'waf-auth.rut'
            program = (examples / 'waf-auth.rut').read_text()
            program = program.replace('listen :8080', '').replace(':9000"', f':{upstream.server_port}"')
            source.write_text(program)
            endpoint = dict(address='127.0.0.1', port=policy.server_port, serverName='localhost',
                            caFile=str(certs / 'localhost_cert.pem'), path='/inspect/orders')
            env = dict(os.environ, WAF_ENDPOINT=json.dumps(endpoint))
            log_path = root / 'log'
            with log_path.open('w+') as log:
                proc = subprocess.Popen([args.server, '0', str(source), '--backend', args.backend, '--shards', '1',
                                         '--no-pin', '--drain', '0', '--h2', '--tls-cert', str(certs / 'localhost_cert.pem'),
                                         '--tls-key', str(certs / 'localhost_key.pem')], env=env, stdout=log, stderr=log)
                try:
                    deadline = time.monotonic() + 60
                    while time.monotonic() < deadline:
                        output = log_path.read_text()
                        if proc.poll() is not None:
                            if args.backend == 'io_uring' and 'io_uring is unavailable' in output:
                                return 77
                            raise RuntimeError(output)
                        match = re.search(r'Listening on port (\d+) with', output)
                        if match:
                            break
                        time.sleep(.05)
                    else:
                        raise RuntimeError('startup timeout')
                    port = int(match[1])
                    ctx = ssl.create_default_context(cafile=str(certs / 'localhost_cert.pem'))
                    h2 = ssl.create_default_context(cafile=str(certs / 'localhost_cert.pem'))
                    h2.set_alpn_protocols(['h2'])
                    def call(body, h2_mode, path='/orders', headers=None):
                        fields = [('content-type', 'application/json')] if headers is None else headers
                        if h2_mode:
                            return h2_request(port, path, fields, body, 'POST', h2)
                        with closing(http.client.HTTPSConnection('localhost', port, context=ctx, timeout=8)) as conn:
                            conn.request('POST', path, body, dict(fields))
                            response = conn.getresponse()
                            return response.status, response.read()
                    body = '{ "note": "é\\ntext",\n "n": 3 }'.encode()
                    exact_limit = b'{"x":"' + b'a' * 1016 + b'"}'
                    assert len(exact_limit) == 1024
                    assert call(exact_limit, False)[0] == 204
                    assert state['policy'][-1][2] == exact_limit
                    assert state['upstream'][-1][1] == exact_limit
                    assert call(exact_limit, True)[0] == 204
                    assert state['policy'][-1][2] == exact_limit
                    assert state['upstream'][-1][1] == exact_limit
                    state['mode'] = 'cancel'
                    entered.clear()
                    before = len(state['upstream'])
                    raw = ctx.wrap_socket(socket.create_connection(('127.0.0.1', port), timeout=8), server_hostname='localhost')
                    raw.sendall(b'POST /orders HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}')
                    assert entered.wait(5)
                    raw.close()
                    time.sleep(1.2)
                    assert len(state['upstream']) == before
                    state['mode'] = 'allow'
                    assert call(body, False)[0] == 204
                    state['mode'] = 'hold'
                    entered.clear()
                    release.clear()
                    before = len(state['upstream'])
                    completed = []
                    worker = threading.Thread(target=lambda: completed.append(call(body, False)))
                    worker.start()
                    assert entered.wait(5)
                    assert len(state['upstream']) == before
                    release.set()
                    worker.join(8)
                    assert not worker.is_alive() and completed[0][0] == 204
                    state['mode'] = 'allow'
                    for mode in (False, True):
                        state['mode'] = 'allow'
                        credentials = [('content-type', 'application/json'),
                                       ('authorization', 'Bearer secret'), ('cookie', 'session=secret')]
                        result = call(body, mode, headers=credentials)
                        assert result[0] == 204, (mode, result, state)
                        assert state['policy'][-1][0] == '/inspect/orders' and state['policy'][-1][2] == body
                        assert state['upstream'][-1][1] == body
                        for observed in (state['policy'][-1][1], state['upstream'][-1][0]):
                            assert not ({k.lower() for k in observed} & {'authorization', 'cookie'})
                        for fault, expected in [('deny', 403), ('unknown', 503), ('http-error', 503), ('close', 503), ('timeout', 503)]:
                            before = len(state['upstream'])
                            state['mode'] = fault
                            assert call(body, mode)[0] == expected, fault
                            assert len(state['upstream']) == before
                            state['mode'] = 'allow'
                            assert call(body, mode)[0] == 204
                        for invalid, path, headers, expected in [(b'', '/orders', None, 400), (b'[]', '/orders', None, 400), (b'{bad', '/orders', None, 400),
                            (b'{}', '/orders', [('content-type', 'text/plain')], 415),
                            (b'{}', '/orders?x=1', None, 400), (b'{}', '/orders', [], 415),
                            (b'{}', '/orders', [('content-type', 'application/json'), ('content-encoding', 'gzip')], 415),
                            (b'{' + b' ' * 1023 + b'}', '/orders', None, 413)]:
                            before = (len(state['policy']), len(state['upstream']))
                            assert call(invalid, mode, path, headers)[0] == expected
                            assert before == (len(state['policy']), len(state['upstream']))
                    state['mode'] = 'allow'
                    before = (len(state['policy']), len(state['upstream']))
                    duplicate = [('content-type', 'application/json')] * 2
                    assert call(b'{}', True, headers=duplicate)[0] == 415
                    assert before == (len(state['policy']), len(state['upstream']))
                    state['mode'] = 'cancel'
                    entered.clear()
                    before_upstream = len(state['upstream'])
                    with socket.create_connection(('127.0.0.1', port), timeout=8) as transport:
                        with h2.wrap_socket(transport, server_hostname='localhost') as stream:
                            headers = b'\x83\x87\x04' + string('/orders') + b'\x01' + string('localhost')
                            headers += b'\x00' + string('content-type') + string('application/json')
                            headers += b'\x00' + string('content-length') + string('2')
                            stream.sendall(b'PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n' + frame(4, 0, 0) +
                                           frame(1, 4, 1, headers) + frame(0, 1, 1, b'{}'))
                            assert entered.wait(5)
                            stream.sendall(frame(3, 0, 1, (8).to_bytes(4, 'big')))
                    time.sleep(1.2)
                    assert len(state['upstream']) == before_upstream
                    state['mode'] = 'allow'
                    assert call(body, True)[0] == 204
                finally:
                    proc.terminate()
                    try: proc.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait()
    finally:
        policy.shutdown()
        upstream.shutdown()
        policy.server_close()
        upstream.server_close()
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
