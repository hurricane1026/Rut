#!/usr/bin/env python3
"""One-way persistent Solace publish over local verified HTTPS."""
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


PATH = '/TOPIC/test/news'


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
            assert self.path == PATH
            assert set(body) == {'id'} and re.fullmatch(r'[0-9]{1,4}', body['id'])
            assert self.headers.get('Content-Type') == 'application/json'
            assert self.headers.get_all('Solace-Delivery-Mode') == ['persistent']
            assert not any(self.headers.get(h) for h in ('Authorization', 'Cookie', 'X-API-Key',
                                                         'Solace-Reply-To-Destination',
                                                         'Solace-Reply-Wait-Time-In-ms',
                                                         'traceparent'))
            mode = state['mode']
            if mode == 'disconnect':
                self.connection.shutdown(2)
                self.connection.close()
                return
            if mode == 'timeout':
                time.sleep(0.8)
            body = b'reply sensitive' if mode == 'nonempty' else b''
            code = 500 if mode == 'error' else 202 if mode == 'accepted' else 204 if mode == 'no-content' else 200
            self.send_response(code)
            self.send_header('Content-Length', str(len(body)))
            self.send_header('X-Private-Upstream', 'sensitive')
            if mode == 'encoding':
                self.send_header('Content-Encoding', 'gzip')
            if mode == 'connection':
                self.send_header('Connection', 'X-Secret')
            if mode == 'proxy-connection':
                self.send_header('Proxy-Connection', 'keep-alive')
            if mode == 'duplicate-connection':
                self.send_header('Connection', 'close')
                self.send_header('Connection', 'keep-alive')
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
                    caFile=cert, path=PATH)
    environment = dict(os.environ, SOL=json.dumps(endpoint))
    example = pathlib.Path(__file__).resolve().parent.parent / 'examples/solace-publish.rut'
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

        def send(body, status, expected_calls, h2, path='/send', extra=None):
            wire = body if isinstance(body, bytes) else json.dumps(body).encode()
            headers = {'Content-Type': 'application/json', 'Authorization': 'Bearer secret',
                       'Cookie': 'secret', 'X-API-Key': 'secret', 'traceparent': 'secret',
                       'Solace-Delivery-Mode': 'direct',
                       'Solace-Reply-To-Destination': '/QUEUE/secret',
                       'Solace-Reply-Wait-Time-In-ms': '10000'}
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
                assert reply.getheader('X-Private-Upstream') is None
                conn.close()
            observed = calls[before:]
            assert (code, len(observed)) == (status, expected_calls), (
                args.backend, args.opt, h2, state, code, response)
            assert b'secret' not in response and b'sensitive' not in response
            if observed:
                assert observed[0][1] == body
            if code == 204:
                assert response == b''

        for h2 in (False, True):
            state['mode'] = 'ok'
            for ident in ('0', '1234'):
                send({'id': ident}, 204, 1, h2)
            for mode in ('error', 'accepted', 'no-content', 'nonempty', 'encoding', 'connection',
                         'proxy-connection', 'duplicate-connection', 'disconnect', 'timeout'):
                state['mode'] = mode
                send({'id': '1'}, 502, 1, h2)
            state['mode'] = 'ok'
            for body in ({'id': ''}, {'id': '12345'}, {'id': 'a'}, {'id': 1},
                         {'id': '1', 'other': True}):
                send(body, 422, 0, h2)
            send(b'{', 422, 0, h2)
            send(b'{"id":"1","id":"2"}', 422, 0, h2)
            send({'id': '1'}, 415, 0, h2, path='/send?x=1')
            send({'id': '1'}, 415, 0, h2, extra={'Content-Type': 'text/plain'})
            send({'id': '1'}, 415, 0, h2, extra={'Content-Encoding': 'gzip'})
    finally:
        process.terminate()
        process.wait(timeout=5)
        fixture.shutdown()
        fixture.server_close()


if __name__ == '__main__':
    main()
