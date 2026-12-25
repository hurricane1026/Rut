#!/usr/bin/env python3
"""Pinned Consul service discovery over local verified HTTPS."""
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


CONSUL_PATH = '/v1/health/service/lookup?passing=true'
FAKE_TOKEN = 'demo'


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--server', required=True)
    parser.add_argument('--testdata', required=True)
    parser.add_argument('--backend', required=True)
    parser.add_argument('--opt', required=True)
    args = parser.parse_args()
    calls = []
    state = {'mode': 'a', 'origin': 'ok'}
    servers = {}

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            calls.append((self.path, dict(self.headers)))
            assert self.path == CONSUL_PATH
            assert self.headers.get_all('X-Consul-Token') == [FAKE_TOKEN]
            assert not any(self.headers.get(h) for h in ('Authorization', 'Cookie', 'X-API-Key',
                                                         'traceparent'))
            mode = state['mode']
            if mode == 'disconnect':
                self.connection.shutdown(2)
                self.connection.close()
                return
            if mode == 'timeout':
                time.sleep(0.8)

            def row(ident, port):
                return {'Service': {'Service': 'lookup', 'ID': ident, 'Address': '127.0.0.1',
                                    'Port': port},
                        'Checks': [{'ServiceID': ident, 'ServiceName': 'lookup', 'Status': 'passing'}]}

            a = row('a', servers['primary'].server_port)
            b = row('b', servers['second'].server_port)
            node = {'CheckID': 'serfHealth', 'ServiceID': '', 'Status': 'passing'}
            b['Checks'].insert(0, node)
            if mode in ('both', 'both-failover'):
                a['Checks'].append(node)
                data = [b, a]
            elif mode == 'b':
                data = [b]
            elif mode == 'duplicate':
                data = [a, a]
            elif mode == 'empty':
                data = []
            elif mode == 'many':
                data = [a, b, a]
            else:
                data = [a]
            if mode == 'address':
                a['Service']['Address'] = '127.0.0.2'
            elif mode == 'port':
                a['Service']['Port'] = servers['second'].server_port
            elif mode == 'port-string':
                a['Service']['Port'] = str(servers['primary'].server_port)
            elif mode == 'port-float':
                a['Service']['Port'] = float(servers['primary'].server_port)
            elif mode == 'port-missing':
                del a['Service']['Port']
            elif mode == 'bad-service':
                a['Service']['Service'] = 'other'
            elif mode == 'unknown-id':
                a['Service']['ID'] = 'z'
                a['Checks'][0]['ServiceID'] = 'z'
            elif mode == 'critical':
                a['Checks'][0]['Status'] = 'critical'
            elif mode == 'wrong-check-id':
                a['Checks'][0]['ServiceID'] = 'b'
            elif mode == 'wrong-check-name':
                a['Checks'][0]['ServiceName'] = 'other'
            elif mode == 'bad-node':
                a['Checks'].append(dict(node, Status='critical'))
            elif mode == 'extra-check':
                a['Checks'] += [node, node]
            elif mode == 'mixed-invalid':
                b['Service']['Address'] = '127.0.0.2'
                data = [a, b]
            wire = json.dumps(data).encode()
            if mode == 'malformed':
                wire = b'['
            elif mode == 'object':
                wire = b'{}'
            self.send_response(500 if mode == 'status' else 200)
            self.send_header('Content-Length', str(len(wire)))
            self.send_header('Content-Type', 'text/plain' if mode == 'type' else 'application/json; charset=UTF-8')
            if mode == 'acl':
                self.send_header('X-Consul-Results-Filtered-By-ACLs', 'true')
            if mode == 'acl-false':
                self.send_header('X-Consul-Results-Filtered-By-ACLs', 'false')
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

        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
            calls.append((self.path, dict(self.headers)))
            assert self.path in ('/main', '/other') and body == {'id': '1'}
            assert self.headers.get('Content-Type') == 'application/json'
            assert self.headers.get('Accept') == 'application/json'
            assert not any(self.headers.get(h) for h in ('Authorization', 'Cookie', 'X-API-Key',
                                                         'traceparent', 'X-Consul-Token'))
            mode = state['origin']
            if mode == 'disconnect':
                self.connection.shutdown(2)
                self.connection.close()
                return
            if mode == 'timeout':
                time.sleep(0.8)
            data = {'id': 'wrong' if mode == 'mismatch' else '1', 'name': 'primary'}
            if mode == 'extra':
                data['secret'] = 'sensitive'
            wire = json.dumps(data).encode()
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

    cert = os.path.abspath(os.path.join(args.testdata, 'localhost_cert.pem'))
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, os.path.join(args.testdata, 'localhost_key.pem'))
    for name in ('primary', 'second'):
        server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        server.socket = context.wrap_socket(server.socket, server_side=True)
        servers[name] = server
        threading.Thread(target=server.serve_forever, daemon=True).start()
    environment = dict(os.environ, ACL_TOKEN=FAKE_TOKEN)
    for name, server, path in [('PRIMARY', servers['primary'], '/main'),
                               ('SECOND', servers['second'], '/other'),
                               ('CONSUL', servers['primary'], CONSUL_PATH)]:
        environment[name] = json.dumps(dict(address='127.0.0.1', port=server.server_port,
                                             serverName='localhost', caFile=cert, path=path))
    example = pathlib.Path(__file__).resolve().parent.parent / 'examples/consul-discovery.rut'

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

        def send(body, status, paths, h2, path='/lookup', extra=None):
            wire = body if isinstance(body, bytes) else json.dumps(body).encode()
            headers = {'Content-Type': 'application/json', 'Authorization': 'Bearer secret',
                       'Cookie': 'secret', 'X-API-Key': 'secret', 'traceparent': 'secret',
                       'X-Consul-Token': 'client-supplied'}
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
            assert b'secret' not in response and b'sensitive' not in response and FAKE_TOKEN.encode() not in response
            if code == 200:
                assert json.loads(response) == {'id': '1', 'name': 'primary'}

        for h2 in (False, True):
            for mode, target in [('a', '/main'), ('b', '/other'), ('both', '/main')]:
                state.update(mode=mode, origin='ok')
                send({'id': '1'}, 200, [CONSUL_PATH, target], h2)
            for mode in ('duplicate', 'empty', 'many', 'address', 'port', 'port-string', 'port-float',
                         'port-missing', 'bad-service', 'unknown-id', 'critical', 'wrong-check-id',
                         'wrong-check-name', 'bad-node', 'extra-check', 'mixed-invalid', 'malformed',
                         'object', 'status', 'acl', 'acl-false', 'type', 'duplicate-type', 'encoding',
                         'connection', 'disconnect', 'timeout'):
                state.update(mode=mode, origin='ok')
                send({'id': '1'}, 503, [CONSUL_PATH], h2)
            for mode in ('status', 'mismatch', 'extra', 'type', 'duplicate-type', 'encoding',
                         'connection', 'disconnect', 'timeout'):
                state.update(mode='both-failover', origin=mode)
                send({'id': '1'}, 502, [CONSUL_PATH, '/main'], h2)
            state.update(mode='a', origin='ok')
            for body in ({'id': ''}, {'id': '12345'}, {'id': 'a'}, {'id': 1},
                         {'id': '1', 'other': True}):
                send(body, 422, [], h2)
            send(b'{', 400, [], h2)
            send(b'{"id":"1","id":"2"}', 400, [], h2)
            send({'id': '1'}, 415, [], h2, path='/lookup?x=1')
            send({'id': '1'}, 415, [], h2, extra={'Content-Type': 'text/plain'})
            send({'id': '1'}, 415, [], h2, extra={'Content-Encoding': 'gzip'})
        process.terminate()
        process.wait(timeout=5)
        missing_port = json.loads(environment['PRIMARY'])
        del missing_port['port']
        process = start(dict(environment, PRIMARY=json.dumps(missing_port)))
        port = listen(process)
        state.update(mode='a', origin='ok')
        for h2 in (False, True):
            send({'id': '1'}, 503, [CONSUL_PATH], h2)
        process.terminate()
        process.wait(timeout=5)
        process = start(dict(environment, ACL_TOKEN='bad token'))
        port = listen(process)
        for h2 in (False, True):
            send({'id': '1'}, 503, [], h2)
    finally:
        process.terminate()
        process.wait(timeout=5)
        for server in servers.values():
            server.shutdown()
            server.server_close()


if __name__ == '__main__':
    main()
