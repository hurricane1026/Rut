#!/usr/bin/env python3
"""Fixed Azure Functions adapter over local verified HTTPS."""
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


FAKE_KEY = 'test-key'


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
        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
            calls.append((self.path, body, dict(self.headers)))
            assert self.path == '/api/Lookup'
            assert body == {'id': '1'}
            assert self.headers.get('Content-Type') == 'application/json'
            assert self.headers.get_all('x-functions-key') == [FAKE_KEY]
            assert not any(self.headers.get(h) for h in ('Authorization', 'Cookie', 'X-API-Key',
                                                         'traceparent'))
            mode = state['mode']
            if mode == 'disconnect':
                self.connection.shutdown(2)
                self.connection.close()
                return
            if mode == 'timeout':
                time.sleep(0.8)
            result = {'id': 'wrong' if mode == 'mismatch' else '1', 'name': 'primary'}
            if mode == 'extra':
                result['secret'] = 'sensitive'
            elif mode == 'missing':
                del result['name']
            elif mode == 'invalid-name':
                result['name'] = 'Bad Name'
            elif mode == 'max-name':
                result['name'] = 'a' * 32
            elif mode == 'long-name':
                result['name'] = 'a' * 33
            elif mode == 'wrong-id-type':
                result['id'] = 1
            wire = json.dumps(result).encode()
            if mode == 'duplicate':
                wire = wire[:-1] + b',"id":"1"}'
            elif mode == 'malformed':
                wire = b'{'
            code = 500 if mode == 'status' else 201 if mode == 'created' else 200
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
    endpoint = dict(address='127.0.0.1', port=fixture.server_port, serverName='localhost',
                    caFile=cert, path='/api/Lookup')
    environment = dict(os.environ, AZURE=json.dumps(endpoint), AZ_KEY=FAKE_KEY)
    example = pathlib.Path(__file__).resolve().parent.parent / 'examples/azure-function.rut'
    process = subprocess.Popen([args.server, '0', str(example), '--backend', args.backend,
                                '--opt', args.opt, '--shards', '1', '--no-pin', '--drain',
                                '0', '--h2'], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                               env=environment)
    try:
        output = ''
        port = None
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
                port = int(match[1])
                break
        assert port is not None, output

        def send(body, status, expected_calls, h2, path='/azure', extra=None):
            wire = body if isinstance(body, bytes) else json.dumps(body).encode()
            headers = {'Content-Type': 'application/json', 'Authorization': 'Bearer secret',
                       'Cookie': 'secret', 'X-API-Key': 'secret', 'traceparent': 'secret',
                       'x-functions-key': 'client-supplied'}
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
            assert (code, len(calls) - before) == (status, expected_calls), (
                args.backend, args.opt, h2, state, code, response)
            assert b'secret' not in response and b'sensitive' not in response and FAKE_KEY.encode() not in response
            if code == 200:
                assert json.loads(response) == {'id': '1',
                                                'name': 'a' * 32 if state['mode'] == 'max-name'
                                                else 'primary'}

        for h2 in (False, True):
            for mode in ('ok', 'plain', 'max-name'):
                state['mode'] = mode
                send({'id': '1'}, 200, 1, h2)
            for mode in ('mismatch', 'extra', 'missing', 'invalid-name', 'long-name', 'wrong-id-type',
                         'duplicate', 'malformed', 'status', 'created', 'type', 'duplicate-type',
                         'encoding', 'connection', 'disconnect', 'timeout'):
                state['mode'] = mode
                send({'id': '1'}, 502, 1, h2)
            state['mode'] = 'ok'
            for body in ({'id': ''}, {'id': '12345'}, {'id': 'a'}, {'id': 1},
                         {'id': '1', 'other': True}):
                send(body, 422, 0, h2)
            send(b'{', 400, 0, h2)
            send(b'{"id":"1","id":"2"}', 400, 0, h2)
            send({'id': '1'}, 415, 0, h2, path='/azure?x=1')
            send({'id': '1'}, 415, 0, h2, extra={'Content-Type': 'text/plain'})
            send({'id': '1'}, 415, 0, h2, extra={'Content-Encoding': 'gzip'})
        process.terminate()
        process.wait(timeout=5)
        invalid_environment = dict(environment, AZ_KEY='bad key')
        process = subprocess.Popen([args.server, '0', str(example), '--backend', args.backend,
                                    '--opt', args.opt, '--shards', '1', '--no-pin', '--drain',
                                    '0', '--h2'], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                   env=invalid_environment)
        output = ''
        port = None
        for _ in range(30):
            if not select.select([process.stdout], [], [], 45)[0]:
                raise RuntimeError('invalid-key startup timeout ' + output)
            chunk = os.read(process.stdout.fileno(), 2048).decode()
            if not chunk:
                raise RuntimeError('invalid-key startup failed ' + output)
            output += chunk
            match = re.search(r'Listening on port ([0-9]+) with', output)
            if match:
                port = int(match[1])
                break
        assert port is not None, output
        for h2 in (False, True):
            send({'id': '1'}, 502, 0, h2)
    finally:
        process.terminate()
        process.wait(timeout=5)
        fixture.shutdown()
        fixture.server_close()


if __name__ == '__main__':
    main()
