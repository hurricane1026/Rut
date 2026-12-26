#!/usr/bin/env python3
"""Fixed Dynatrace metric ingestion over local verified HTTPS."""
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


FAKE_TOKEN = 'test'
LINE = b'rut.lookup.validated.count,operation=lookup count,delta=1'


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--server', required=True)
    parser.add_argument('--testdata', required=True)
    parser.add_argument('--backend', required=True)
    parser.add_argument('--opt', required=True)
    args = parser.parse_args()
    calls = []
    state = {'primary': 'ok', 'metrics': 'ok'}

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            body = self.rfile.read(int(self.headers['Content-Length']))
            calls.append((self.path, body, dict(self.headers)))
            assert self.path in ('/main', '/api/v2/metrics/ingest')
            assert not any(self.headers.get(h) for h in ('Cookie', 'X-API-Key', 'traceparent'))
            role = 'primary' if self.path == '/main' else 'metrics'
            mode = state[role]
            if role == 'primary':
                assert self.headers.get('Authorization') is None
                assert self.headers.get('Content-Type') == 'application/json'
                assert self.headers.get('Accept') == 'application/json'
                assert json.loads(body) == {'id': '1'}
            else:
                assert self.headers.get_all('Authorization') == ['Api-Token ' + FAKE_TOKEN]
                assert self.headers.get('Content-Type') == 'text/plain' and body == LINE
            if mode == 'disconnect':
                self.connection.shutdown(2)
                self.connection.close()
                return
            if mode == 'timeout':
                time.sleep(0.8)
            if role == 'primary':
                result = {'id': 'wrong' if mode == 'mismatch' else '1', 'name': 'primary'}
                if mode == 'extra':
                    result['private'] = 'sensitive'
            else:
                result = {'linesOk': 1, 'linesInvalid': 0, 'error': None, 'warnings': None}
                if mode == 'no-optional':
                    del result['error']
                    del result['warnings']
                elif mode == 'error-null-only':
                    del result['warnings']
                elif mode == 'warnings-null-only':
                    del result['error']
                elif mode == 'bad-ok':
                    result['linesOk'] = 0
                elif mode == 'bad-invalid':
                    result['linesInvalid'] = 1
                elif mode == 'ok-float':
                    result['linesOk'] = 1.0
                elif mode == 'invalid-bool':
                    result['linesInvalid'] = False
                elif mode == 'string':
                    result['linesOk'] = '1'
                elif mode == 'error':
                    result['error'] = {'code': 400, 'message': 'sensitive'}
                elif mode == 'error-string':
                    result['error'] = 'sensitive'
                elif mode == 'warnings':
                    result['warnings'] = ['sensitive']
                elif mode == 'warnings-empty':
                    result['warnings'] = []
                elif mode == 'extra':
                    result['other'] = 'sensitive'
                elif mode == 'extra-no-optional':
                    del result['error']
                    del result['warnings']
                    result['other'] = 'sensitive'
                elif mode == 'extra-error-only':
                    del result['warnings']
                    result['other'] = 'sensitive'
                elif mode == 'missing':
                    del result['linesInvalid']
                elif mode == 'missing-with-extra':
                    del result['linesInvalid']
                    result['other'] = 'sensitive'
            wire = json.dumps(result).encode()
            if mode == 'duplicate':
                wire = wire[:-1] + b',"linesOk":1}'
            elif mode == 'malformed':
                wire = b'{'
            code = (500 if mode == 'status' else 200 if mode == 'wrong-status' and role == 'metrics'
                    else 202 if role == 'metrics' else 200)
            self.send_response(code)
            self.send_header('Content-Length', str(len(wire)))
            self.send_header('Content-Type', 'text/plain' if mode == 'type'
                             else 'application/json' if mode == 'plain' else 'application/json; charset=UTF-8')
            if mode == 'duplicate-type':
                self.send_header('Content-Type', 'application/json')
            if mode == 'encoding':
                self.send_header('Content-Encoding', 'gzip')
            if mode == 'connection':
                self.send_header('Connection', 'X-Secret')
            try:
                self.end_headers()
                self.wfile.write(wire)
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
    environment = dict(os.environ, DT_TOKEN=FAKE_TOKEN)
    for name, path in [('PRIMARY', '/main'), ('METRICS', '/api/v2/metrics/ingest')]:
        environment[name] = json.dumps(dict(address='127.0.0.1', port=fixture.server_port,
                                             serverName='localhost', caFile=cert, path=path))
    example = pathlib.Path(__file__).resolve().parent.parent / 'examples/dynatrace-metrics.rut'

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

        def send(body, status, paths, h2, path='/audit', extra=None):
            wire = body if isinstance(body, bytes) else json.dumps(body).encode()
            headers = {'Content-Type': 'application/json', 'Authorization': 'Bearer secret',
                       'Cookie': 'secret', 'X-API-Key': 'secret', 'traceparent': 'secret'}
            if extra:
                headers.update(extra)
            before = len(calls)
            if h2:
                code, response = request(port, path, [(k.lower(), v) for k, v in headers.items()],
                                         wire, 'POST')
            else:
                conn = http.client.HTTPConnection('127.0.0.1', port, timeout=5)
                conn.request('POST', path, wire, headers)
                reply = conn.getresponse()
                code, response = reply.status, reply.read()
                conn.close()
            observed = calls[before:]
            assert (code, [item[0] for item in observed]) == (status, paths), (
                args.backend, args.opt, h2, state, code, response)
            assert b'secret' not in response and b'sensitive' not in response
            if code == 200:
                assert json.loads(response) == {'id': '1', 'name': 'primary'}

        for h2 in (False, True):
            for mode in ('ok', 'plain', 'no-optional', 'error-null-only', 'warnings-null-only'):
                state.update(primary='ok', metrics=mode)
                send({'id': '1'}, 200, ['/main', '/api/v2/metrics/ingest'], h2)
            for mode in ('bad-ok', 'bad-invalid', 'ok-float', 'invalid-bool', 'string', 'error',
                         'error-string', 'warnings', 'warnings-empty', 'extra',
                         'extra-no-optional', 'extra-error-only', 'missing', 'missing-with-extra',
                         'duplicate', 'malformed', 'status', 'wrong-status', 'type',
                         'duplicate-type', 'encoding', 'connection', 'disconnect', 'timeout'):
                state.update(primary='ok', metrics=mode)
                send({'id': '1'}, 503, ['/main', '/api/v2/metrics/ingest'], h2)
            for mode in ('mismatch', 'extra', 'status', 'type', 'duplicate-type', 'encoding',
                         'connection', 'disconnect', 'timeout'):
                state.update(primary=mode, metrics='ok')
                send({'id': '1'}, 502, ['/main'], h2)
            state.update(primary='ok', metrics='ok')
            for body in ({'id': ''}, {'id': '12345'}, {'id': 'a'}, {'id': 1},
                         {'id': '1', 'other': True}):
                send(body, 422, [], h2)
            send(b'{', 400, [], h2)
            send(b'{"id":"1","id":"2"}', 400, [], h2)
            send({'id': '1'}, 415, [], h2, path='/audit?x=1')
            send({'id': '1'}, 415, [], h2, extra={'Content-Type': 'text/plain'})
            send({'id': '1'}, 415, [], h2, extra={'Content-Encoding': 'gzip'})
        process.terminate()
        process.wait(timeout=5)
        process = start(dict(environment, DT_TOKEN='bad token'))
        port = listen(process)
        state.update(primary='ok', metrics='ok')
        for h2 in (False, True):
            send({'id': '1'}, 503, ['/main'], h2)
    finally:
        process.terminate()
        process.wait(timeout=5)
        fixture.shutdown()
        fixture.server_close()


if __name__ == '__main__':
    main()
