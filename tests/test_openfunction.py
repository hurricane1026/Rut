#!/usr/bin/env python3
"""Fixed OpenFunction call over local verified HTTPS."""
import argparse
import http.client
import http.server
import json
import os
import pathlib
import re
import select
import ssl
import subprocess
import threading
import time

from auth_h2_fixture import request


FAKE_BASIC = 'dGVzdDp0ZXN0'


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--server', required=True)
    parser.add_argument('--testdata', required=True)
    parser.add_argument('--backend', required=True)
    parser.add_argument('--opt', required=True)
    args = parser.parse_args()
    calls = []
    state = {'mode': 'ok'}

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            length = int(self.headers.get('Content-Length', '0'))
            body = self.rfile.read(length)
            calls.append((self.path, body, dict(self.headers)))
            assert self.path == '/default/function-sample/test' and body == b''
            assert self.headers.get_all('Authorization') == ['Basic ' + FAKE_BASIC]
            assert not any(self.headers.get(h) for h in ('Cookie', 'X-API-Key', 'traceparent'))
            mode = state['mode']
            if mode == 'disconnect':
                self.connection.shutdown(2)
                self.connection.close()
                return
            if mode == 'timeout':
                time.sleep(0.8)
            body = b'wrong' if mode == 'wrong' else b'hello, test!'
            code = 500 if mode == 'status' else 201 if mode == 'created' else 200
            self.send_response(code)
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Content-Type', 'application/json' if mode == 'type'
                             else 'text/plain' if mode == 'plain' else 'text/plain; charset=UTF-8')
            if mode == 'duplicate-type':
                self.send_header('Content-Type', 'text/plain')
            if mode == 'encoding':
                self.send_header('Content-Encoding', 'gzip')
            if mode == 'connection':
                self.send_header('Connection', 'X-Secret')
            try:
                self.end_headers()
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError, ssl.SSLError):
                pass

        def log_message(self, *args):
            pass

    fixture = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    cert = os.path.abspath(os.path.join(args.testdata, 'localhost_cert.pem'))
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, os.path.join(args.testdata, 'localhost_key.pem'))
    fixture.socket = context.wrap_socket(fixture.socket, server_side=True)
    threading.Thread(target=fixture.serve_forever, daemon=True).start()
    endpoint = dict(address='127.0.0.1', port=fixture.server_port, serverName='localhost',
                    caFile=cert, path='/default/function-sample/test')
    environment = dict(os.environ, OPEN=json.dumps(endpoint), OPEN_BASIC=FAKE_BASIC)
    example = pathlib.Path(__file__).resolve().parent.parent / 'examples/openfunction.rut'

    def start(env):
        return subprocess.Popen([args.server, '0', str(example), '--backend', args.backend,
                                 '--opt', args.opt, '--shards', '1', '--no-pin', '--drain',
                                 '0', '--h2'], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                env=env)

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

    process = start(environment)
    try:
        port = listen(process)

        def send(status, expected_calls, h2, body=b'', path='/open', extra=None):
            headers = {'Authorization': 'Bearer secret', 'Cookie': 'secret',
                       'X-API-Key': 'secret', 'traceparent': 'secret'}
            if extra:
                headers.update(extra)
            before = len(calls)
            if h2:
                code, response = request(port, path, [(k.lower(), v) for k, v in headers.items()],
                                         body, 'GET')
            else:
                conn = http.client.HTTPConnection('127.0.0.1', port, timeout=5)
                conn.request('GET', path, body, headers)
                reply = conn.getresponse()
                code, response = reply.status, reply.read()
                if code == 200:
                    assert reply.getheader('Content-Type') == 'text/plain'
                    assert reply.getheader('Cache-Control') == 'no-store'
                conn.close()
            assert (code, len(calls) - before) == (status, expected_calls), (
                args.backend, args.opt, h2, state, code, response)
            assert b'secret' not in response and FAKE_BASIC.encode() not in response
            if code == 200:
                assert response == b'hello, test!'

        for h2 in (False, True):
            for mode in ('ok', 'plain'):
                state['mode'] = mode
                send(200, 1, h2)
            for mode in ('wrong', 'status', 'created', 'type', 'duplicate-type', 'encoding',
                         'connection', 'disconnect', 'timeout'):
                state['mode'] = mode
                send(502, 1, h2)
            state['mode'] = 'ok'
            send(400, 0, h2, body=b'x')
            send(400, 0, h2, path='/open?x=1')
            send(415, 0, h2, extra={'Content-Encoding': 'gzip'})
        for invalid in ('bad token', 'Zh==', ''):
            process.terminate()
            process.wait(timeout=5)
            process = start(dict(environment, OPEN_BASIC=invalid))
            port = listen(process)
            for h2 in (False, True):
                send(503, 0, h2)
    finally:
        process.terminate()
        process.wait(timeout=5)
        fixture.shutdown()
        fixture.server_close()


if __name__ == '__main__':
    main()
