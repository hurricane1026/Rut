#!/usr/bin/env python3
"""Fixed read-only Kafka audit event over local verified HTTPS."""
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


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--server', required=True)
    parser.add_argument('--testdata', required=True)
    parser.add_argument('--backend', required=True)
    parser.add_argument('--opt', required=True)
    args = parser.parse_args()
    calls = []
    state = {'primary': 'ok', 'kafka': 'ok'}

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
            calls.append((self.path, body, dict(self.headers)))
            assert self.path in ('/main', '/topics/lookup')
            assert not any(self.headers.get(h) for h in ('Authorization', 'Cookie', 'X-API-Key',
                                                         'traceparent'))
            role = 'primary' if self.path == '/main' else 'kafka'
            mode = state[role]
            if role == 'primary':
                assert body == {'id': '1'}
                assert self.headers.get('Content-Type') == 'application/json'
                assert self.headers.get('Accept') == 'application/json'
            else:
                assert body == {'records': [{'value': {'operation': 'lookup', 'upstreamStatus': 200}}]}
                assert self.headers.get('Content-Type') == 'application/vnd.kafka.json.v2+json'
                assert self.headers.get('Accept') == 'application/vnd.kafka.v2+json'
            if mode == 'disconnect':
                self.connection.shutdown(2)
                self.connection.close()
                return
            if mode == 'timeout':
                time.sleep(0.8)
            if role == 'primary':
                result = {'id': 'wrong' if mode == 'mismatch' else '1', 'name': 'primary'}
                if mode == 'extra':
                    result['secret'] = 'sensitive'
            else:
                row = {'partition': 1, 'offset': 4294967297}
                result = {'key_schema_id': None, 'value_schema_id': None, 'offsets': [row]}
                if mode == 'null':
                    row.update(error=None, error_code=None)
                elif mode == 'max':
                    row.update(partition=2147483647, offset=9223372036854775807)
                elif mode == 'partition-over':
                    row['partition'] = 2147483648
                elif mode == 'offset-over':
                    row['offset'] = 9223372036854775808
                elif mode == 'offset-negative':
                    row['offset'] = -1
                elif mode == 'offset-float':
                    row['offset'] = 1.0
                elif mode == 'offset-bool':
                    row['offset'] = True
                elif mode == 'offset-string':
                    row['offset'] = '1'
                elif mode == 'error':
                    row.update(error='sensitive', error_code=2)
                elif mode == 'two':
                    result['offsets'].append(row)
                elif mode == 'extra':
                    result['secret'] = 'sensitive'
            wire = json.dumps(result).encode()
            if mode == 'duplicate':
                wire = wire[:-1] + b',"value_schema_id":null}'
            elif mode == 'malformed':
                wire = b'{'
            self.send_response(500 if mode == 'status' else 200)
            media = ('application/json' if role == 'primary' else 'application/vnd.kafka.v2+json')
            self.send_header('Content-Length', str(len(wire)))
            self.send_header('Content-Type', 'text/plain' if mode == 'type' else media)
            if mode == 'duplicate-type':
                self.send_header('Content-Type', media)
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
    for name, path in [('PRIMARY', '/main'), ('KAFKA', '/topics/lookup')]:
        environment[name] = json.dumps(dict(address='127.0.0.1', port=fixture.server_port,
                                             serverName='localhost', caFile=cert, path=path))
    example = pathlib.Path(__file__).resolve().parent.parent / 'examples/kafka-audit.rut'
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
            for mode in ('ok', 'null', 'max'):
                state.update(primary='ok', kafka=mode)
                send({'id': '1'}, 200, ['/main', '/topics/lookup'], h2)
            for mode in ('partition-over', 'offset-over', 'offset-negative', 'offset-float',
                         'offset-bool', 'offset-string', 'error', 'two', 'extra', 'duplicate',
                         'malformed', 'status', 'type', 'duplicate-type', 'encoding', 'connection',
                         'disconnect', 'timeout'):
                state.update(primary='ok', kafka=mode)
                send({'id': '1'}, 503, ['/main', '/topics/lookup'], h2)
            for mode in ('mismatch', 'extra', 'status', 'type', 'duplicate-type', 'encoding',
                         'connection', 'disconnect', 'timeout'):
                state.update(primary=mode, kafka='ok')
                send({'id': '1'}, 502, ['/main'], h2)
            state.update(primary='ok', kafka='ok')
            for body in ({'id': ''}, {'id': '12345'}, {'id': 'a'}, {'id': 1},
                         {'id': '1', 'other': True}):
                send(body, 422, [], h2)
            send(b'{', 400, [], h2)
            send(b'{"id":"1","id":"2"}', 400, [], h2)
            send({'id': '1'}, 415, [], h2, path='/audit?x=1')
            send({'id': '1'}, 415, [], h2, extra={'Content-Type': 'text/plain'})
            send({'id': '1'}, 415, [], h2, extra={'Content-Encoding': 'gzip'})
    finally:
        process.terminate()
        process.wait(timeout=5)
        fixture.shutdown()
        fixture.server_close()


if __name__ == '__main__':
    main()
