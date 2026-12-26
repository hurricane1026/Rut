#!/usr/bin/env python3
"""Read-only traffic mirror with local verified HTTPS fixtures."""
import argparse
import http.client
import http.server
import json
import os
import pathlib
import re
import select
import socket
import ssl
import subprocess
import threading
import time

from auth_h2_fixture import frame, request, string


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--server', required=True)
    parser.add_argument('--testdata', required=True)
    parser.add_argument('--backend', required=True)
    parser.add_argument('--opt', required=True)
    args = parser.parse_args()
    calls = []
    state = {'primary': 'ok', 'mirror': 'ok'}
    arrived = threading.Event()

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
            calls.append((self.path, body, dict(self.headers)))
            role = 'primary' if self.path == '/main' else 'mirror'
            assert self.path in ('/main', '/mirror')
            assert self.headers.get('Content-Type') == 'application/json'
            assert self.headers.get('Accept') == 'application/json'
            assert not any(self.headers.get(h) for h in
                           ('Authorization', 'Cookie', 'X-API-Key', 'traceparent'))
            mode = state[role]
            if mode == 'hold' and len(calls) - state['cancel_before'] >= 2:
                arrived.set()
            if mode == 'disconnect':
                self.connection.shutdown(2)
                self.connection.close()
                return
            if mode in ('slow', 'hold'):
                time.sleep(0.8)
            result = {'id': body['id'], 'name': role}
            if mode == 'mismatch':
                result['id'] = '9998'
            elif mode == 'extra':
                result['extra'] = 'sensitive'
            elif mode == 'bad-name':
                result['name'] = 'bad name'
            wire = json.dumps(result).encode()
            if mode == 'duplicate':
                wire = wire[:-1] + b',"id":"1"}'
            self.send_response(500 if mode == 'status' else 200)
            self.send_header('Content-Length', str(len(wire)))
            self.send_header('Content-Type', 'text/plain' if mode == 'type' else 'application/json')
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
    environment = dict(os.environ)
    for name, path in [('PRIMARY', '/main'), ('MIRROR', '/mirror')]:
        environment[name] = json.dumps(dict(address='127.0.0.1', port=fixture.server_port,
                                             serverName='localhost', caFile=cert, path=path))
    example = pathlib.Path(__file__).resolve().parent.parent / 'examples/traffic-mirror.rut'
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

        def send(payload, status, h2, expected_calls, path='/mirror', extra=None):
            body = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
            headers = {'Content-Type': 'application/json', 'Authorization': 'secret',
                       'Cookie': 'secret', 'X-API-Key': 'secret', 'traceparent': 'secret'}
            if extra:
                headers.update(extra)
            before = len(calls)
            started = time.monotonic()
            if h2:
                code, response = request(port, path, [(k.lower(), v) for k, v in headers.items()],
                                         body, 'POST')
            else:
                conn = http.client.HTTPConnection('127.0.0.1', port, timeout=5)
                conn.request('POST', path, body, headers)
                reply = conn.getresponse()
                code, response = reply.status, reply.read()
                conn.close()
            elapsed = time.monotonic() - started
            observed = calls[before:]
            assert (code, len(observed)) == (status, expected_calls), (
                args.backend, args.opt, h2, state, payload, code, response, observed)
            assert b'secret' not in response and b'sensitive' not in response
            if observed:
                assert sorted(item[0] for item in observed) == ['/main', '/mirror']
                assert all(item[1] == payload for item in observed)
            if code == 200:
                assert json.loads(response) == {'id': payload['id'], 'name': 'primary'}
            return elapsed

        for h2 in (False, True):
            for mode in ('ok', 'status', 'disconnect', 'slow', 'extra', 'type'):
                state.update(primary='ok', mirror=mode)
                elapsed = send({'id': '1'}, 200, h2, 2)
                if mode == 'slow':
                    assert 0.3 <= elapsed < 2.0, elapsed
            for mode in ('status', 'disconnect', 'slow', 'mismatch', 'extra', 'bad-name',
                         'duplicate', 'type', 'duplicate-type', 'encoding', 'connection'):
                state.update(primary=mode, mirror='ok')
                send({'id': '1'}, 502, h2, 2)
            state.update(primary='ok', mirror='ok')
            for body in ({'id': ''}, {'id': '12345'}, {'id': 'a'}, {'id': 1},
                         {'id': '1', 'other': True}):
                send(body, 422, h2, 0)
            send(b'{', 400, h2, 0)
            send(b'{"id":"1","id":"2"}', 400, h2, 0)
            send({'id': '1'}, 415, h2, 0, path='/mirror?x=1')
            send({'id': '1'}, 415, h2, 0, extra={'Content-Type': 'text/plain'})
            send({'id': '1'}, 415, h2, 0, extra={'Content-Encoding': 'gzip'})

            state.update(primary='hold', mirror='hold')
            arrived.clear()
            start = len(calls)
            state['cancel_before'] = start
            conn = socket.create_connection(('127.0.0.1', port), timeout=5)
            if h2:
                headers = (b'\x83\x86\x04' + string('/mirror') + b'\x01' + string('localhost') +
                           b'\x00' + string('content-type') + string('application/json') +
                           b'\x00' + string('content-length') + string('13'))
                conn.sendall(b'PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n' + frame(4, 0, 0) +
                             frame(1, 4, 1, headers) + frame(0, 1, 1, b'{"id":"9999"}'))
            else:
                conn.sendall(b'POST /mirror HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\n'
                             b'Content-Length: 13\r\n\r\n{"id":"9999"}')
            assert arrived.wait(2), (h2, calls[start:])
            if h2:
                conn.sendall(frame(3, 0, 1, b'\x00\x00\x00\x08'))
            conn.close()
            state.update(primary='ok', mirror='ok')
            assert sorted(item[0] for item in calls[start:]) == ['/main', '/mirror']
            send({'id': '1234'}, 200, h2, 2)
    finally:
        process.terminate()
        process.wait(timeout=5)
        fixture.shutdown()
        fixture.server_close()


if __name__ == '__main__':
    main()
