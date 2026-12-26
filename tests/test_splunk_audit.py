#!/usr/bin/env python3
"""Bounded Splunk HEC audit example with local verified HTTPS."""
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


FAKE_TOKEN = 'fake'


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--server', required=True)
    parser.add_argument('--testdata', required=True)
    parser.add_argument('--backend', required=True)
    parser.add_argument('--opt', required=True)
    args = parser.parse_args()
    calls = []
    state = {'primary': 'ok', 'hec': 'ok'}

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
            calls.append((self.path, body, dict(self.headers)))
            assert self.path in ('/main', '/services/collector/event')
            assert not any(self.headers.get(h) for h in ('Cookie', 'X-API-Key', 'traceparent'))
            role = 'primary' if self.path == '/main' else 'hec'
            mode = state[role]
            if role == 'primary':
                assert not self.headers.get('Authorization')
                assert body == {'id': '1'} and self.headers.get('Accept') == 'application/json'
            else:
                assert self.headers.get_all('Authorization') == ['Splunk ' + FAKE_TOKEN]
                assert body == {'source': 'rut', 'sourcetype': 'rut:lookup',
                                'event': {'operation': 'lookup', 'upstreamStatus': 200}}
            if mode == 'disconnect':
                self.connection.shutdown(2)
                self.connection.close()
                return
            if mode == 'timeout':
                time.sleep(0.8)
            if role == 'primary':
                result = {'id': 'wrong' if mode == 'mismatch' else '1', 'name': 'primary'}
                if mode == 'extra':
                    result['extra'] = 'sensitive'
            else:
                result = {'text': 'Success', 'code': 0}
                if mode == 'badcode':
                    result['code'] = 1
                elif mode == 'string-code':
                    result['code'] = '0'
                elif mode == 'float-code':
                    result['code'] = 0.0
                elif mode == 'boolean-code':
                    result['code'] = False
                elif mode == 'badtext':
                    result['text'] = 'success'
                elif mode == 'extra':
                    result['secret'] = 'sensitive'
                elif mode == 'missing':
                    del result['code']
            wire = json.dumps(result).encode()
            if mode == 'duplicate':
                wire = wire[:-1] + b',"code":0}'
            elif mode == 'malformed':
                wire = b'{'
            self.send_response(500 if mode == 'status' else 200)
            self.send_header('Content-Length', str(len(wire)))
            content_type = ('text/plain' if mode == 'type' else
                            'application/json; charset=utf-8' if mode == 'charset' else
                            'application/json')
            self.send_header('Content-Type', content_type)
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
    environment = dict(os.environ, HEC_TOKEN=FAKE_TOKEN)
    for name, path in [('PRIMARY', '/main'), ('HEC', '/services/collector/event')]:
        environment[name] = json.dumps(dict(address='127.0.0.1', port=fixture.server_port,
                                             serverName='localhost', caFile=cert, path=path))
    example = pathlib.Path(__file__).resolve().parent.parent / 'examples/splunk-audit.rut'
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
            for primary, hec in [('ok', 'ok'), ('charset', 'charset')]:
                state.update(primary=primary, hec=hec)
                send({'id': '1'}, 200, ['/main', '/services/collector/event'], h2)
            for mode in ('badcode', 'string-code', 'float-code', 'boolean-code', 'badtext',
                         'extra', 'missing', 'duplicate', 'malformed', 'status', 'type',
                         'duplicate-type', 'encoding', 'connection', 'disconnect', 'timeout'):
                state.update(primary='ok', hec=mode)
                send({'id': '1'}, 503, ['/main', '/services/collector/event'], h2)
            for mode in ('mismatch', 'extra', 'status', 'type', 'duplicate-type',
                         'encoding', 'connection', 'disconnect', 'timeout'):
                state.update(primary=mode, hec='ok')
                send({'id': '1'}, 502, ['/main'], h2)
            state.update(primary='ok', hec='ok')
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
        invalid_environment = dict(environment, HEC_TOKEN='bad token')
        process = subprocess.Popen([args.server, '0', str(example), '--backend', args.backend,
                                    '--opt', args.opt, '--shards', '1', '--no-pin', '--drain',
                                    '0', '--h2'], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                   env=invalid_environment)
        output = ''
        port = None
        for _ in range(30):
            if not select.select([process.stdout], [], [], 45)[0]:
                raise RuntimeError('invalid-token startup timeout ' + output)
            chunk = os.read(process.stdout.fileno(), 2048).decode()
            if not chunk:
                raise RuntimeError('invalid-token startup failed ' + output)
            output += chunk
            match = re.search(r'Listening on port ([0-9]+) with', output)
            if match:
                port = int(match[1])
                break
        assert port is not None, output
        state.update(primary='ok', hec='ok')
        for h2 in (False, True):
            send({'id': '1'}, 503, ['/main'], h2)
    finally:
        process.terminate()
        process.wait(timeout=5)
        fixture.shutdown()
        fixture.server_close()


if __name__ == '__main__':
    main()
