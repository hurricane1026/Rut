#!/usr/bin/env python3
"""Protected MCP resource with local verified introspection and product fixtures."""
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
import urllib.parse

from auth_h2_fixture import request


RESOURCE = 'https://catalog.example/mcp'
METADATA = 'https://catalog.example/.well-known/oauth-protected-resource/mcp'
ISSUER = 'https://auth.example'
SERVICE_AUTH = 'Bearer local-test-only'


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--server', required=True)
    parser.add_argument('--testdata', required=True)
    parser.add_argument('--backend', required=True)
    parser.add_argument('--opt', required=True)
    args = parser.parse_args()
    calls = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            body = self.rfile.read(int(self.headers['Content-Length']))
            calls.append((self.path, body, dict(self.headers)))
            if self.path == '/check':
                assert self.headers.get('Authorization') == SERVICE_AUTH
                assert not self.headers.get('Cookie') and not self.headers.get('X-API-Key')
                assert self.headers.get('Content-Type') == 'application/x-www-form-urlencoded'
                values = urllib.parse.parse_qs(body.decode(), strict_parsing=True)
                assert set(values) == {'token', 'token_type_hint'}
                assert values['token_type_hint'] == ['access_token']
                token = values['token'][0]
                if token == 'disconnect':
                    self.connection.shutdown(2)
                    self.connection.close()
                    return
                if token == 'timeout':
                    time.sleep(1.3)
                data = {'active': token != 'inactive', 'exp': int(time.time()) + 300,
                        'aud': RESOURCE, 'iss': ISSUER, 'scope': 'catalog:read'}
                if token == 'expired':
                    data['exp'] = int(time.time()) - 60
                elif token == 'no-exp':
                    del data['exp']
                elif token == 'float-exp':
                    data['exp'] = 9999999999.0
                elif token == 'aud':
                    data['aud'] = 'elsewhere'
                elif token == 'mixed-aud':
                    data['aud'] = [RESOURCE, 7]
                elif token == 'iss':
                    data['iss'] = 'other'
                elif token == 'no-iss':
                    del data['iss']
                elif token == 'multiple-scope':
                    data['scope'] = 'other catalog:read'
                elif token == 'scope':
                    data['scope'] = 'catalog:none'
                elif token == 'scope-prefix':
                    data['scope'] = 'catalog:readmore'
                elif token == 'missing-scope':
                    del data['scope']
                elif token == 'scope-malformed':
                    data['scope'] = 'catalog:read\nother'
                elif token == 'active-string':
                    data['active'] = 'true'
                elif token == 'future-nbf':
                    data['nbf'] = int(time.time()) + 300
                elif token == 'future-iat':
                    data['iat'] = int(time.time()) + 300
                elif token == 'token-type':
                    data['token_type'] = 'Basic'
                result = json.dumps(data).encode()
                if token == 'malformed':
                    result = b'{'
                elif token == 'duplicate':
                    result = result[:-1] + b',"active":true}'
                status = 503 if token == 'error' else 200
            else:
                assert self.path == '/products'
                assert not any(self.headers.get(h) for h in
                               ('Authorization', 'Cookie', 'X-API-Key'))
                data = json.loads(body)
                assert data == {'id': 'A'}
                result = json.dumps({'id': 'A', 'name': 'Book 東京'}, ensure_ascii=False).encode()
                token = ''
                status = 200
            self.send_response(status)
            self.send_header('Content-Length', str(len(result)))
            self.send_header('Content-Type', 'text/plain' if token == 'type' else 'application/json')
            if token == 'duplicate-type':
                self.send_header('Content-Type', 'application/json')
            if token == 'encoding':
                self.send_header('Content-Encoding', 'gzip')
            if token == 'connection':
                self.send_header('Connection', 'X-Secret')
            self.end_headers()
            try:
                self.wfile.write(result)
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
    environment = dict(os.environ, INTROSPECTION_AUTH=SERVICE_AUTH)
    for name, path in [('INTROSPECTION_ENDPOINT', '/check'), ('PRODUCT_ENDPOINT', '/products')]:
        environment[name] = json.dumps(dict(address='127.0.0.1', port=fixture.server_port,
                                             serverName='localhost', caFile=cert, path=path))
    example = pathlib.Path(__file__).resolve().parent.parent / 'examples/mcp-protected.rut'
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

        def send(payload, status, h2, expected_paths, token='good', verb='POST', path='/mcp', extra=None):
            body = payload if isinstance(payload, bytes) else json.dumps(payload, ensure_ascii=False).encode()
            headers = {'Content-Type': 'application/json', 'Accept': 'application/json, text/event-stream',
                       'MCP-Protocol-Version': '2025-06-18', 'Authorization': 'Bearer ' + token,
                       'Cookie': 'secret', 'X-API-Key': 'secret'}
            if extra:
                headers.update(extra)
            before = len(calls)
            if h2:
                code, response = request(port, path, [(k.lower(), v) for k, v in headers.items()],
                                         body, verb)
            else:
                conn = http.client.HTTPConnection('127.0.0.1', port, timeout=5)
                conn.request(verb, path, body, headers)
                reply = conn.getresponse()
                code, response = reply.status, reply.read()
                if code == 401:
                    assert reply.getheader('WWW-Authenticate') == 'Bearer resource_metadata="' + METADATA + '"'
                if code == 403 and expected_paths:
                    assert 'insufficient_scope' in reply.getheader('WWW-Authenticate')
                if code == 202:
                    assert reply.getheader('Cache-Control') == 'no-store'
                conn.close()
            observed = calls[before:]
            assert (code, [item[0] for item in observed]) == (status, expected_paths), (
                args.backend, args.opt, h2, token, code, response)
            assert SERVICE_AUTH.encode() not in response and b'Bearer good' not in response
            if code == 202:
                assert response == b''
            if code == 200:
                return json.loads(response)
            return None

        def message(method, ident=1, params=None):
            body = {'jsonrpc': '2.0', 'id': ident, 'method': method}
            if params is not None:
                body['params'] = params
            return body

        tool = message('tools/call', '東京', {'name': 'product_lookup', 'arguments': {'id': 'A'}})
        for h2 in (False, True):
            metadata = send(b'', 200, h2, [], verb='GET',
                            path='/.well-known/oauth-protected-resource/mcp')
            assert metadata == {'resource': RESOURCE, 'authorization_servers': [ISSUER],
                                'scopes_supported': ['catalog:read'], 'bearer_methods_supported': ['header']}
            send(tool, 401, h2, [], extra={'Authorization': ''})
            send(tool, 401, h2, [], extra={'Authorization': 'Basic abc'})
            duplicate_headers = [('content-type', 'application/json'),
                                 ('accept', 'application/json, text/event-stream'),
                                 ('mcp-protocol-version', '2025-06-18'),
                                 ('authorization', 'Bearer good'), ('authorization', 'Bearer other')]
            before = len(calls)
            encoded = json.dumps(tool).encode()
            if h2:
                status, _ = request(port, '/mcp', duplicate_headers, encoded, 'POST')
            else:
                conn = http.client.HTTPConnection('127.0.0.1', port, timeout=5)
                conn.putrequest('POST', '/mcp')
                for key, value in duplicate_headers:
                    conn.putheader(key, value)
                conn.putheader('Content-Length', str(len(encoded)))
                conn.endheaders(encoded)
                reply = conn.getresponse()
                status = reply.status
                reply.read()
                conn.close()
            assert status == 401 and len(calls) == before
            for token in ('inactive', 'expired', 'no-exp', 'float-exp', 'aud', 'mixed-aud',
                          'iss', 'no-iss', 'active-string', 'future-nbf', 'future-iat',
                          'token-type', 'scope-malformed'):
                send(tool, 401, h2, ['/check'], token)
            for token in ('scope', 'scope-prefix', 'missing-scope'):
                send(tool, 403, h2, ['/check'], token)
            for token in ('error', 'malformed', 'duplicate', 'type', 'duplicate-type',
                          'encoding', 'connection', 'disconnect', 'timeout'):
                send(tool, 503, h2, ['/check'], token)
            init = message('initialize', 0, {'protocolVersion': '2025-06-18', 'capabilities': {},
                                             'clientInfo': {'name': 'test', 'version': 'v1'}})
            assert send(init, 200, h2, ['/check'])['result']['protocolVersion'] == '2025-06-18'
            send({'jsonrpc': '2.0', 'method': 'notifications/initialized'}, 202, h2, ['/check'])
            assert send(message('tools/list'), 200, h2, ['/check'])['result']['tools'][0]['name'] == 'product_lookup'
            send(tool, 200, h2, ['/check', '/products'], 'multiple-scope')
            send(tool, 200, h2, ['/check', '/products'], 'abc+/=')
            result = send(tool, 200, h2, ['/check', '/products'])
            assert result['id'] == '東京' and result['result']['content'][0]['text'] == 'Book 東京'
            send(b'', 405, h2, ['/check'], verb='GET')
            send(tool, 403, h2, [], extra={'Origin': 'https://evil.example'})
            send(message('ping', True), 400, h2, ['/check'])
            assert send(message('tools/list', params={'cursor': 'x'}), 200, h2, ['/check'])['error']['code'] == -32602
    finally:
        process.terminate()
        process.wait(timeout=5)
        fixture.shutdown()
        fixture.server_close()


if __name__ == '__main__':
    main()
