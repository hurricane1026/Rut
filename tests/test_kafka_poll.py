#!/usr/bin/env python3
"""Bounded Kafka REST consumer poll over local verified HTTPS."""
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


POLL_PATH = '/consumers/group/instances/reader/records?timeout=200&max_bytes=2048'


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--server', required=True)
    parser.add_argument('--testdata', required=True)
    parser.add_argument('--backend', required=True)
    parser.add_argument('--opt', required=True)
    args = parser.parse_args()
    calls = []
    state = {'mode': 'two'}

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            calls.append((self.path, dict(self.headers)))
            assert self.path == POLL_PATH
            assert self.headers.get('Accept') == 'application/vnd.kafka.json.v2+json'
            assert not any(self.headers.get(h) for h in ('Authorization', 'Cookie', 'X-API-Key',
                                                         'traceparent'))
            mode = state['mode']
            if mode == 'disconnect':
                self.connection.shutdown(2)
                self.connection.close()
                return
            if mode == 'timeout':
                time.sleep(1.3)
            first = {'topic': 'lookup', 'key': None, 'value': {'id': '1'},
                     'partition': 0, 'offset': 4294967297}
            second = {'topic': 'lookup', 'key': None, 'value': {'id': '2'},
                      'partition': 1, 'offset': 4294967298}
            rows = [first, second]
            if mode == 'empty':
                rows = []
            elif mode == 'one':
                rows = [first]
            elif mode == 'limits':
                second.update(partition=2147483647, offset=9223372036854775807)
            elif mode == 'many':
                rows.append(first)
            elif mode == 'wrong-topic':
                second['topic'] = 'other'
            elif mode == 'non-null-key':
                second['key'] = 'private'
            elif mode == 'extra-value':
                second['value']['other'] = 'sensitive'
            elif mode == 'missing-value':
                del second['value']
            elif mode == 'bad-id':
                second['value']['id'] = 'x'
            elif mode == 'extra-row':
                second['other'] = 'sensitive'
            elif mode == 'partition-over':
                second['partition'] = 2147483648
            elif mode == 'partition-negative':
                second['partition'] = -1
            elif mode == 'partition-float':
                second['partition'] = 1.0
            elif mode == 'offset-over':
                second['offset'] = 9223372036854775808
            elif mode == 'offset-negative':
                second['offset'] = -1
            elif mode == 'offset-float':
                second['offset'] = 1.0
            elif mode == 'offset-bool':
                second['offset'] = True
            elif mode == 'offset-string':
                second['offset'] = '1'
            wire = json.dumps(rows).encode()
            if mode == 'duplicate':
                wire = b'[{"topic":"lookup","topic":"lookup","key":null,"value":{"id":"1"},"partition":0,"offset":1}]'
            elif mode == 'malformed':
                wire = b'['
            elif mode == 'object':
                wire = b'{}'
            self.send_response(404 if mode == 'missing' else 200)
            self.send_header('Content-Length', str(len(wire)))
            self.send_header('Content-Type', 'application/json' if mode == 'type'
                             else 'application/vnd.kafka.json.v2+json')
            if mode == 'duplicate-type':
                self.send_header('Content-Type', 'application/vnd.kafka.json.v2+json')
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
    for name, path in [('POLL', POLL_PATH), ('KAFKA', '/must-not-produce')]:
        environment[name] = json.dumps(dict(address='127.0.0.1', port=fixture.server_port,
                                             serverName='localhost', caFile=cert, path=path))
    example = pathlib.Path(__file__).resolve().parent.parent / 'examples/kafka-poll.rut'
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

        def send(status, expected_calls, h2, body=b'', path='/poll'):
            headers = {'Authorization': 'Bearer secret', 'Cookie': 'secret',
                       'X-API-Key': 'secret', 'traceparent': 'secret'}
            before = len(calls)
            if h2:
                code, response = request(port, path, [(k.lower(), v) for k, v in headers.items()],
                                         body, 'POST')
            else:
                conn = http.client.HTTPConnection('127.0.0.1', port, timeout=5)
                conn.request('POST', path, body, headers)
                reply = conn.getresponse()
                code, response = reply.status, reply.read()
                if code == 200:
                    assert reply.getheader('Content-Type') == 'application/json'
                    assert reply.getheader('Cache-Control') == 'no-store'
                conn.close()
            assert (code, len(calls) - before) == (status, expected_calls), (
                args.backend, args.opt, h2, state, code, response)
            assert b'secret' not in response and b'sensitive' not in response
            if code == 200:
                return json.loads(response)
            return None

        for h2 in (False, True):
            for mode, count in [('empty', 0), ('one', 1), ('two', 2), ('limits', 2)]:
                state['mode'] = mode
                rows = send(200, 1, h2)
                assert len(rows) == count
                if count:
                    assert rows[0] == {'topic': 'lookup', 'key': None, 'value': {'id': '1'},
                                       'partition': 0, 'offset': 4294967297}
                if mode == 'limits':
                    assert rows[1]['partition'] == 2147483647
                    assert rows[1]['offset'] == 9223372036854775807
            for mode in ('many', 'wrong-topic', 'non-null-key', 'extra-value', 'missing-value',
                         'bad-id', 'extra-row', 'partition-over', 'partition-negative',
                         'partition-float', 'offset-over', 'offset-negative', 'offset-float',
                         'offset-bool', 'offset-string', 'duplicate', 'malformed', 'object',
                         'missing', 'type', 'duplicate-type', 'encoding', 'connection',
                         'disconnect', 'timeout'):
                state['mode'] = mode
                send(502, 1, h2)
            state['mode'] = 'two'
            send(400, 0, h2, body=b'{}')
            send(400, 0, h2, path='/poll?x=1')
    finally:
        process.terminate()
        process.wait(timeout=5)
        fixture.shutdown()
        fixture.server_close()


if __name__ == '__main__':
    main()
