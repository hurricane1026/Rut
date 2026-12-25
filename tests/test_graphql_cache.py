#!/usr/bin/env python3
"""Public fixed GraphQL cache over real Redis and a local HTTPS origin."""
import argparse
import concurrent.futures
import http.client
import http.server
import json
import os
import pathlib
import re
import select
import socket
import socketserver
import ssl
import subprocess
import threading
import time
from types import SimpleNamespace

from auth_h2_fixture import request
from test_redis_commands import packet, read_value, real_redis

QUERY = 'query ProductAvailability($id:ID!){product(id:$id){id available}}'
MUTATION = 'mutation RecordView($id:ID!){recordView(id:$id){id accepted}}'
PREFIX = b'rut:gql:availability:v1:'


def main():
    parser = argparse.ArgumentParser()
    for arg in ('server', 'testdata', 'backend', 'opt'):
        parser.add_argument('--' + arg, required=True)
    args = parser.parse_args()
    calls, frames, errors = [], [], []
    mode = ['normal']
    redis_port = [0]
    race = [None]
    race_lock = threading.Lock()
    race_index = [0]

    class Proxy(socketserver.StreamRequestHandler):
        def handle(self):
            try:
                frame = read_value(self.rfile)
                with socket.create_connection(('127.0.0.1', redis_port[0]), timeout=3) as conn, conn.makefile('rb') as stream:
                    conn.sendall(packet(frame))
                    result = read_value(stream)
                frames.append((frame, result))
                phase = 'write' if frame[-2] == b'put' else 'read'
                if mode[0] == phase + '-drop':
                    return
                if mode[0] == phase + '-bad':
                    wire = b'+OK\r\n'
                elif isinstance(result, int):
                    wire = b':' + str(result).encode() + b'\r\n'
                else:
                    wire = b'-ERR failure\r\n'
                self.wfile.write(wire)
            except (BrokenPipeError, ConnectionResetError):
                pass
            except Exception as error:
                errors.append(error)
                raise

    class ProxyServer(socketserver.ThreadingTCPServer):
        allow_reuse_address = True
        daemon_threads = True

    proxy = ProxyServer(('127.0.0.1', 0), Proxy)
    threading.Thread(target=proxy.serve_forever, daemon=True).start()

    class Origin(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            data = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
            calls.append((self.path, data, dict(self.headers)))
            ident = data['variables']['id']
            mutation = data['operationName'] == 'RecordView'
            if ident == 'race' and not mutation:
                with race_lock:
                    index = race_index[0]
                    race_index[0] += 1
                race[0].wait(timeout=5)
                available = index == 0
            else:
                available = ident != 'no'
            if mutation:
                result = {'data': {'recordView': {'id': ident, 'accepted': True}}}
                if ident == 'mut-false':
                    result['data']['recordView']['accepted'] = False
            else:
                result = {'data': {'product': {'id': 'other' if ident == 'wrong' else ident, 'available': available}}}
                if ident == 'string':
                    result['data']['product']['available'] = 'true'
                if ident == 'extra':
                    result['data']['product']['price'] = 1
                if ident == 'errors':
                    result['errors'] = [{'message': 'no'}]
                if ident == 'missing':
                    del result['data']['product']['available']
            if ident == 'delay':
                time.sleep(1.5)
            body = json.dumps(result).encode()
            if ident == 'duplicate':
                body = body[:-1] + b',"data":{}}'
            try:
                self.send_response(500 if ident == 'status' else 200)
                self.send_header('Content-Type', 'text/plain' if ident == 'media' else 'application/json')
                if ident == 'type-duplicate':
                    self.send_header('Content-Type', 'application/json')
                if ident == 'encoding':
                    self.send_header('Content-Encoding', 'gzip')
                headers = {'cookie': ('Set-Cookie', 'secret=x'), 'cookie2': ('Set-Cookie2', 'secret=x'),
                           'vary': ('Vary', 'Accept-Language'), 'age': ('Age', '1'),
                           'range': ('Content-Range', 'bytes 0-1/2'), 'trailer': ('Trailer', 'x'),
                           'connection': ('Connection', 'X-Secret'), 'proxy': ('Proxy-Connection', 'close'),
                           'auth': ('WWW-Authenticate', 'Basic'), 'proxyauth': ('Proxy-Authenticate', 'Basic'),
                           'authinfo': ('Authentication-Info', 'secret'), 'proxyauthinfo': ('Proxy-Authentication-Info', 'secret')}
                if ident in headers:
                    self.send_header(*headers[ident])
                if ident == 'dup-cache':
                    self.send_header('Cache-Control', 'public, max-age=2')
                self.send_header('Cache-Control', ident if ident in ('private', 'no-store') else 'public, max-age=2')
                self.send_header('Content-Length', str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError, ssl.SSLError):
                pass

        def log_message(self, *args):
            pass

    origin = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Origin)
    cert = os.path.abspath(os.path.join(args.testdata, 'localhost_cert.pem'))
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, os.path.join(args.testdata, 'localhost_key.pem'))
    origin.socket = context.wrap_socket(origin.socket, server_side=True)
    threading.Thread(target=origin.serve_forever, daemon=True).start()
    env = dict(os.environ, REDIS_ENDPOINT=json.dumps(dict(address='127.0.0.1', port=proxy.server_address[1])), GRAPH_ENDPOINT=json.dumps(dict(address='127.0.0.1', port=origin.server_port, serverName='localhost', caFile=cert, path='/graph')))

    def start(environment):
        proc = subprocess.Popen([args.server, '0', str(pathlib.Path(__file__).resolve().parent.parent / 'examples/graphql-cache.rut'), '--backend', args.backend, '--opt', args.opt, '--shards', '2', '--no-pin', '--drain', '0', '--h2'], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=environment)
        output = ''
        for _ in range(30):
            if not select.select([proc.stdout], [], [], 45)[0]:
                proc.kill()
                raise RuntimeError('startup timeout ' + output)
            output += os.read(proc.stdout.fileno(), 2048).decode()
            match = re.search(r'Listening on port ([0-9]+) with', output)
            if match:
                return proc, int(match[1])
            if 'io_uring is unavailable' in output:
                proc.wait(timeout=3)
                raise SystemExit(77)
            if proc.poll() is not None or 'fail' in output.lower():
                raise RuntimeError(output)
        raise RuntimeError(output)

    def document(ident, mutation=False):
        return {'query': MUTATION if mutation else QUERY, 'operationName': 'RecordView' if mutation else 'ProductAvailability', 'variables': {'id': ident}}

    def send(port, proto, raw, path='/graphql', headers=None):
        headers = headers if headers is not None else [('content-type', 'application/json')]
        if proto == 'h2':
            code, body = request(port, path, headers, raw, 'POST')
            return code, body, None
        conn = http.client.HTTPConnection('127.0.0.1', port, timeout=7)
        conn.putrequest('POST', path)
        for name, value in headers:
            conn.putheader(name, value)
        conn.putheader('Content-Length', str(len(raw)))
        conn.endheaders(raw)
        response = conn.getresponse()
        result = response.status, response.read(), dict(response.getheaders())
        conn.close()
        return result

    def run(port, proto, ident, mutation=False, **kwargs):
        return send(port, proto, json.dumps(document(ident, mutation)).encode(), **kwargs)

    def key(ident):
        return PREFIX + ident.encode()

    try:
        with real_redis(SimpleNamespace(tls=False)) as (port, command):
            redis_port[0] = port
            procs, ports = [], []
            try:
                for _ in range(2):
                    proc, listen_port = start(env)
                    procs.append(proc)
                    ports.append(listen_port)
                for proto in ('h1', 'h2'):
                    command(b'DEL', key('yes'), key('no'))
                    for ident, available in (('yes', True), ('no', False)):
                        before = len(calls)
                        status, body, headers = run(ports[0], proto, ident)
                        expected = {'data': {'product': {'id': ident, 'available': available}}}
                        assert status == 200 and json.loads(body) == expected
                        assert len(calls) == before + 1 and calls[-1][1] == document(ident)
                        assert calls[-1][0] == '/graph' and not any(k.lower() in ('authorization', 'cookie', 'x-api-key') for k in calls[-1][2])
                        if headers is not None:
                            assert {k.lower(): v for k, v in headers.items()}['cache-control'] == 'no-store'
                        cached = command(b'GET', key(ident))
                        assert cached == body and 0 < command(b'PTTL', key(ident)) <= 2000
                        deadline = command(b'PEXPIRETIME', key(ident))
                        status, repeated, _ = run(ports[1], proto, ident)
                        assert status == 200 and repeated == body and len(calls) == before + 1
                        assert command(b'PEXPIRETIME', key(ident)) == deadline
                    if proto == 'h2':
                        command(b'DEL', key('proxy-isolation'))
                        before = len(calls)
                        status, body, _ = run(ports[0], proto, 'proxy-isolation', headers=[('content-type', 'application/json'), ('proxy-authorization', 'secret')])
                        assert status == 200 and len(calls) == before + 1
                        assert not any(k.lower() == 'proxy-authorization' for k in calls[-1][2])
                        assert run(ports[1], proto, 'proxy-isolation')[1] == body and len(calls) == before + 1
                    before = len(calls)
                    frame_count = len(frames)
                    rejected = ('authorization', 'cookie', 'x-api-key', 'cache-control', 'pragma', 'range')
                    if proto == 'h1':
                        rejected += ('proxy-authorization',)
                    for header in rejected:
                        status = run(ports[0], proto, 'yes', headers=[('content-type', 'application/json'), (header, 'x')])[0]
                        assert status == 400, (proto, header, status)
                    assert run(ports[0], proto, 'yes', path='/graphql?x=1')[0] == 400
                    for headers in ([('content-type', 'application/json; charset=utf-8')], [('content-type', 'application/json'), ('content-type', 'application/json')], [('content-type', 'application/json'), ('content-encoding', 'gzip')]):
                        assert run(ports[0], proto, 'yes', headers=headers)[0] == 415
                    for raw in (b'{', b'{"query":"x","query":"y"}', json.dumps(dict(document('yes'), extra=1)).encode(), json.dumps(document('bad.id')).encode(), json.dumps(dict(document('yes'), query=QUERY+' ')).encode()):
                        assert send(ports[0], proto, raw)[0] in (400, 422)
                    assert send(ports[0], proto, b'x' * 2049)[0] == 413
                    assert len(calls) == before and len(frames) == frame_count
                    before = len(calls)
                    frame_count = len(frames)
                    cached = command(b'GET', key('yes'))
                    deadline = command(b'PEXPIRETIME', key('yes'))
                    for _ in range(2):
                        status, body, _ = run(ports[0], proto, 'yes', True)
                        assert status == 200 and json.loads(body) == {'data': {'recordView': {'id': 'yes', 'accepted': True}}}
                    assert len(calls) == before + 2 and len(frames) == frame_count
                    assert command(b'GET', key('yes')) == cached and command(b'PEXPIRETIME', key('yes')) == deadline
                    assert run(ports[0], proto, 'mut-false', True)[0] == 502
                    for ident in ('private', 'no-store', 'vary', 'cookie', 'cookie2', 'age', 'range', 'trailer', 'connection', 'proxy', 'auth', 'proxyauth', 'authinfo', 'proxyauthinfo', 'dup-cache', 'errors', 'wrong', 'string', 'extra', 'missing', 'duplicate', 'status', 'media', 'type-duplicate', 'encoding', 'delay'):
                        command(b'DEL', key(ident))
                        status, body, _ = run(ports[1], proto, ident)
                        assert status == 502, (ident, status, body)
                        assert command(b'GET', key(ident)) is None
                    for value, ttl in [(b'invalid', b'1500'), (b'{"data":{"product":{"id":"other","available":true}}}', b'1500'), (b'{"data":{"product":{"id":"poison","available":1}}}', b'1500'), (b'{"data":{"product":{"id":"poison","available":true}}}', None), (b'{"data":{"product":{"id":"poison","available":true}}}', b'12000')]:
                        command(b'SET', key('poison'), value)
                        if ttl:
                            command(b'PEXPIRE', key('poison'), ttl)
                        before = len(calls)
                        assert run(ports[0], proto, 'poison')[0] == 503 and len(calls) == before
                        assert command(b'GET', key('poison')) == value
                        assert run(ports[1], proto, 'poison', True)[0] == 200
                    command(b'DEL', key('poison'))
                    command(b'LPUSH', key('poison'), b'x')
                    before = len(calls)
                    assert run(ports[0], proto, 'poison')[0] == 503 and len(calls) == before
                command(b'DEL', key('expiry'))
                before = len(calls)
                assert run(ports[0], 'h1', 'expiry')[0] == 200
                assert 0 < command(b'PTTL', key('expiry')) <= 2000
                time.sleep(2.1)
                assert command(b'GET', key('expiry')) is None
                assert run(ports[1], 'h2', 'expiry')[0] == 200 and len(calls) == before + 2
                command(b'DEL', key('race'))
                race[0] = threading.Barrier(2)
                race_index[0] = 0
                before = len(calls)
                with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                    a = pool.submit(run, ports[0], 'h1', 'race')
                    b = pool.submit(run, ports[1], 'h2', 'race')
                    results = [a.result(), b.result()]
                assert [r[0] for r in results] == [200, 200] and len(calls) == before + 2
                bodies = [r[1] for r in results]
                assert {json.loads(body)['data']['product']['available'] for body in bodies} == {True, False}
                winner = command(b'GET', key('race'))
                assert winner in bodies
                assert run(ports[0], 'h1', 'race')[1] == winner and len(calls) == before + 2
                for setting in ('read-bad', 'read-drop', 'write-bad', 'write-drop'):
                    command(b'DEL', key('fault'))
                    mode[0] = setting
                    before_calls, before_frames = len(calls), len(frames)
                    status, body, _ = run(ports[0], 'h1', 'fault')
                    assert status == 503 and b'product' not in body
                    assert len(calls) == before_calls + (setting.startswith('write'))
                    assert len(frames) == before_frames + (2 if setting.startswith('write') else 1)
                    if setting.startswith('write'):
                        assert command(b'GET', key('fault')) is not None
                mode[0] = 'normal'
                assert not errors, errors
            finally:
                for proc in procs:
                    proc.terminate()
                    proc.wait(timeout=5)
            command(b'DEL', key('tls'))
            bad_env = dict(env)
            bad_env['GRAPH_ENDPOINT'] = json.dumps(dict(json.loads(env['GRAPH_ENDPOINT']), serverName='wrong.invalid'))
            proc, listen_port = start(bad_env)
            try:
                before = len(calls)
                assert run(listen_port, 'h1', 'tls')[0] == 502
                assert len(calls) == before and command(b'GET', key('tls')) is None
            finally:
                proc.terminate()
                proc.wait(timeout=5)
    finally:
        origin.shutdown()
        origin.server_close()
        proxy.shutdown()
        proxy.server_close()


if __name__ == '__main__':
    main()
