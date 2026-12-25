#!/usr/bin/env python3
"""Bounded W3C trace context and Zipkin export over local verified HTTPS."""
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


TRACE = 'a' * 32
PARENT = 'b' * 16


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--server', required=True)
    parser.add_argument('--testdata', required=True)
    parser.add_argument('--backend', required=True)
    parser.add_argument('--opt', required=True)
    args = parser.parse_args()
    calls = []
    state = {'primary': 'ok', 'zip': 'ok'}

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
            calls.append((self.path, body, dict(self.headers)))
            assert self.path in ('/main', '/api/v2/spans')
            assert not any(self.headers.get(h) for h in ('Authorization', 'Cookie', 'X-API-Key',
                                                         'tracestate', 'baggage'))
            role = 'primary' if self.path == '/main' else 'zip'
            mode = state[role]
            if mode == 'disconnect':
                self.connection.shutdown(2)
                self.connection.close()
                return
            if mode == 'timeout':
                time.sleep(0.8)
            if role == 'primary':
                assert body == {'id': '1'}
                assert self.headers.get('traceparent')
                result = {'id': 'other' if mode == 'mismatch' else '1', 'name': 'primary'}
                if mode == 'extra':
                    result['extra'] = 'sensitive'
                wire = json.dumps(result).encode()
                status = 500 if mode == 'status' else 200
            else:
                assert self.headers.get('traceparent') is None
                assert self.headers.get('Content-Type') == 'application/json'
                assert self.headers.get('Accept') == 'application/json'
                wire = b''
                status = 500 if mode == 'status' else 202
            self.send_response(status)
            self.send_header('Content-Length', str(len(wire)))
            self.send_header('Content-Type', 'text/plain' if mode == 'type' else 'application/json')
            if role == 'primary' and mode == 'encoding':
                self.send_header('Content-Encoding', 'gzip')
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
    for name, path in [('PRIMARY', '/main'), ('ZIP', '/api/v2/spans')]:
        environment[name] = json.dumps(dict(address='127.0.0.1', port=fixture.server_port,
                                             serverName='localhost', caFile=cert, path=path))
    example = pathlib.Path(__file__).resolve().parent.parent / 'examples/zipkin-trace.rut'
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

        def send(trace, status, paths, h2, data=b'{"id":"1"}', path='/trace', extra=None):
            headers = {'Content-Type': 'application/json', 'Authorization': 'secret',
                       'Cookie': 'secret', 'X-API-Key': 'secret', 'tracestate': 'secret',
                       'baggage': 'secret'}
            if trace is not None:
                headers['traceparent'] = trace
            if extra:
                headers.update(extra)
            before = len(calls)
            if h2:
                code, response = request(port, path, [(k.lower(), v) for k, v in headers.items()],
                                         data, 'POST')
            else:
                conn = http.client.HTTPConnection('127.0.0.1', port, timeout=5)
                conn.request('POST', path, data, headers)
                reply = conn.getresponse()
                code, response = reply.status, reply.read()
                conn.close()
            observed = calls[before:]
            assert (code, [item[0] for item in observed]) == (status, paths), (
                args.backend, args.opt, h2, state, trace, code, response)
            assert b'secret' not in response and b'sensitive' not in response
            if code == 200:
                assert json.loads(response) == {'id': '1', 'name': 'primary'}
            return observed

        for h2 in (False, True):
            for flags in ('01', '03', 'ff', '00', '02'):
                sampled = flags in ('01', '03', 'ff')
                inbound = '00-' + TRACE + '-' + PARENT + '-' + flags
                state.update(primary='ok', zip='ok')
                observed = send(inbound, 200,
                                ['/main', '/api/v2/spans'] if sampled else ['/main'], h2)
                wire = observed[0][2]['traceparent']
                assert re.fullmatch(r'00-[0-9a-f]{32}-[0-9a-f]{16}-(01|00)', wire)
                assert wire[3:35] == TRACE and wire[36:52] != PARENT
                assert wire[36:52] != '0' * 16 and wire[-2:] == ('01' if sampled else '00')
                if sampled:
                    batch = observed[1][1]
                    assert len(batch) == 1
                    assert batch[0] == {'traceId': TRACE, 'id': wire[36:52], 'parentId': PARENT,
                                        'name': 'lookup', 'kind': 'CLIENT',
                                        'timestamp': batch[0]['timestamp'],
                                        'localEndpoint': {'serviceName': 'rut'}}
                    assert batch[0]['timestamp'] % 1000000 == 0
                    assert abs(batch[0]['timestamp'] / 1000000 - time.time()) < 5
            for invalid in (None, '', 'bad', '00-' + '0' * 32 + '-' + PARENT + '-01',
                            '00-' + TRACE + '-' + '0' * 16 + '-01',
                            '01-' + TRACE + '-' + PARENT + '-01',
                            '00-' + TRACE.upper() + '-' + PARENT + '-01',
                            '00-' + TRACE + '-' + PARENT + '-01-extra'):
                observed = send(invalid, 200, ['/main'], h2)
                wire = observed[0][2]['traceparent']
                assert re.fullmatch(r'00-[0-9a-f]{32}-[0-9a-f]{16}-00', wire)
                assert wire[3:35] != '0' * 32 and wire[36:52] != '0' * 16
            sampled = '00-' + TRACE + '-' + PARENT + '-01'
            for mode in ('status', 'disconnect', 'timeout'):
                state.update(primary='ok', zip=mode)
                send(sampled, 200, ['/main', '/api/v2/spans'], h2)
            for mode in ('status', 'disconnect', 'timeout', 'mismatch', 'extra', 'type', 'encoding'):
                state.update(primary=mode, zip='ok')
                send(sampled, 502, ['/main', '/api/v2/spans'], h2)
            state.update(primary='ok', zip='ok')
            for raw in (b'{', b'{"id":"1","id":"2"}', b'{"id":"1","extra":true}',
                        b'{"id":"a"}', b'{"id":"12345"}'):
                send(sampled, 422, [], h2, data=raw)
            send(sampled, 415, [], h2, path='/trace?x=1')
            send(sampled, 415, [], h2, extra={'Content-Type': 'text/plain'})
            send(sampled, 415, [], h2, extra={'Content-Encoding': 'gzip'})
            duplicate = [('content-type', 'application/json'), ('traceparent', sampled),
                         ('traceparent', sampled)]
            before = len(calls)
            if h2:
                code, _ = request(port, '/trace', duplicate, b'{"id":"1"}', 'POST')
            else:
                conn = http.client.HTTPConnection('127.0.0.1', port, timeout=5)
                conn.putrequest('POST', '/trace')
                for key, value in duplicate:
                    conn.putheader(key, value)
                conn.putheader('Content-Length', '10')
                conn.endheaders(b'{"id":"1"}')
                reply = conn.getresponse()
                code = reply.status
                reply.read()
                conn.close()
            observed = calls[before:]
            assert code == 200 and [item[0] for item in observed] == ['/main']
            assert observed[0][2]['traceparent'].endswith('-00')
    finally:
        process.terminate()
        process.wait(timeout=5)
        fixture.shutdown()
        fixture.server_close()


if __name__ == '__main__':
    main()
