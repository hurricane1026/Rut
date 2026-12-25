#!/usr/bin/env python3
"""Stateless MCP aggregation against local verified HTTPS fixtures."""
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


VERSION = '2025-06-18'


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--server', required=True)
    parser.add_argument('--testdata', required=True)
    parser.add_argument('--backend', required=True)
    parser.add_argument('--opt', required=True)
    args = parser.parse_args()
    calls = []
    state = {'stage': 'none', 'mode': 'ok'}

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            data = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
            calls.append((self.path, data, dict(self.headers)))
            assert self.path in ('/products', '/stock')
            assert self.headers.get('Accept') == 'application/json, text/event-stream'
            assert self.headers.get('Content-Type') == 'application/json'
            assert self.headers.get('Mcp-Session-Id') is None
            assert not any(self.headers.get(h) for h in ('Authorization', 'Cookie', 'X-API-Key'))
            method = data['method']
            if method == 'initialize':
                stage = 'init'
                assert self.headers.get('MCP-Protocol-Version') is None
                assert data == {'jsonrpc': '2.0', 'id': 1, 'method': 'initialize',
                                'params': {'protocolVersion': VERSION, 'capabilities': {},
                                           'clientInfo': {'name': 'rut', 'version': '1'}}}
                result = {'protocolVersion': VERSION, 'capabilities': {'tools': {}},
                          'serverInfo': {'name': 'demo', 'version': '1'}}
            elif method == 'notifications/initialized':
                stage = 'ack'
                assert self.headers.get('MCP-Protocol-Version') == VERSION
                assert data == {'jsonrpc': '2.0', 'method': method}
                result = None
            else:
                stage = 'call'
                assert self.headers.get('MCP-Protocol-Version') == VERSION
                assert data == {'jsonrpc': '2.0', 'id': 2, 'method': 'tools/call',
                                'params': {'name': 'lookup', 'arguments': {'id': 'A'}}}
                result = {'content': [{'type': 'text', 'text': self.path + ' 東京'}]}
            mode = state['mode'] if state['stage'] == stage else 'ok'
            if mode == 'disconnect':
                self.connection.shutdown(2)
                self.connection.close()
                return
            if mode == 'timeout':
                time.sleep(1.3)
            if stage == 'init':
                if mode == 'version':
                    result['protocolVersion'] = 'wrong'
                elif mode == 'no-info':
                    del result['serverInfo']
                elif mode == 'bad-info':
                    result['serverInfo'] = {'name': '', 'version': '1'}
                elif mode == 'extra-info':
                    result['serverInfo']['extra'] = True
                elif mode == 'numeric-info':
                    result['serverInfo']['version'] = 1
                elif mode == 'long-info':
                    result['serverInfo']['name'] = 'x' * 129
                elif mode == 'bad-tools':
                    result['capabilities']['tools'] = []
                elif mode == 'extra':
                    result['secret'] = 'sensitive'
            if stage == 'call':
                if mode == 'false':
                    result['isError'] = False
                elif mode == 'true':
                    result['isError'] = True
                elif mode == 'bad-error':
                    result['isError'] = 0
                elif mode == 'extra':
                    result['secret'] = 'sensitive'
                elif mode == 'bad-item':
                    result['content'][0]['type'] = 'image'
                elif mode == 'long':
                    result['content'][0]['text'] = 'x' * 257
                elif mode == 'two':
                    result['content'] *= 2
            if stage == 'ack':
                body = b'bad' if mode == 'body' else b''
            else:
                envelope = {'jsonrpc': '2.0', 'id': data['id'], 'result': result}
                if mode == 'id':
                    envelope['id'] = 'wrong'
                elif mode == 'float-id':
                    envelope['id'] = float(data['id'])
                if mode == 'envelope-extra':
                    envelope['extra'] = True
                body = json.dumps(envelope, ensure_ascii=False).encode()
            self.send_response(500 if mode == 'status' else (202 if stage == 'ack' else 200))
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Content-Type', 'text/plain' if mode == 'type' else 'application/json')
            if mode == 'session':
                self.send_header('Mcp-Session-Id', 'session')
            if mode == 'duplicate-type':
                self.send_header('Content-Type', 'application/json')
            if mode == 'encoding':
                self.send_header('Content-Encoding', 'gzip')
            if mode == 'connection':
                self.send_header('Connection', 'X-Secret')
            self.end_headers()
            try:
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
    environment = dict(os.environ)
    for name, path in [('PRODUCT_ENDPOINT', '/products'), ('SECOND_ENDPOINT', '/stock')]:
        environment[name] = json.dumps(dict(address='127.0.0.1', port=fixture.server_port,
                                             serverName='localhost', caFile=cert, path=path))
    example = pathlib.Path(__file__).resolve().parent.parent / 'examples/mcp-aggregate.rut'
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

        def send(payload, status, h2, expected_paths, extra=None, verb='POST'):
            data = payload if isinstance(payload, bytes) else json.dumps(payload, ensure_ascii=False).encode()
            headers = {'Content-Type': 'application/json', 'Accept': 'application/json, text/event-stream',
                       'MCP-Protocol-Version': VERSION, 'Authorization': 'secret',
                       'Cookie': 'secret', 'X-API-Key': 'secret'}
            if extra:
                headers.update(extra)
            before = len(calls)
            if h2:
                code, response = request(port, '/mcp', [(k.lower(), v) for k, v in headers.items()],
                                         data, verb)
            else:
                conn = http.client.HTTPConnection('127.0.0.1', port, timeout=6)
                conn.request(verb, '/mcp', data, headers)
                reply = conn.getresponse()
                code, response = reply.status, reply.read()
                if code == 202:
                    assert reply.getheader('Cache-Control') == 'no-store'
                conn.close()
            observed = calls[before:]
            assert (code, [item[0] for item in observed]) == (status, expected_paths), (
                args.backend, args.opt, h2, payload, state, code, response, observed)
            assert b'sensitive' not in response
            if status == 202:
                assert response == b''
            if status == 200:
                result = json.loads(response)
                assert result['jsonrpc'] == '2.0' and result['id'] == payload['id']
                assert type(result['id']) is type(payload['id'])
                return result
            return None

        def message(method, ident=1, params=None):
            body = {'jsonrpc': '2.0', 'id': ident, 'method': method}
            if params is not None:
                body['params'] = params
            return body

        for h2 in (False, True):
            init = message('initialize', 0, {'protocolVersion': VERSION, 'capabilities': {},
                                             'clientInfo': {'name': 'test', 'version': 'v1'}})
            assert send(init, 200, h2, [])['result']['protocolVersion'] == VERSION
            send({'jsonrpc': '2.0', 'method': 'notifications/initialized'}, 202, h2, [])
            send(b'', 405, h2, [], verb='GET')
            send(message('ping'), 403, h2, [], extra={'Origin': 'https://evil.example'})
            assert send(message('ping', '東京'), 200, h2, [])['result'] == {}
            assert send(message('tools/list', params={}), 200, h2, [])['result']['tools'][0]['name'] == 'catalog_lookup'
            assert send(message('tools/list', params={'cursor': 'x'}), 200, h2, [])['error']['code'] == -32602
            assert send(message('tools/call', params={'name': 'bad', 'arguments': {'id': 'A'}}), 200, h2, [])['error']['code'] == -32602
            send(message('ping', True), 400, h2, [])
            for name, path in [('catalog_lookup', '/products'), ('stock_lookup', '/stock')]:
                tool = message('tools/call', 'x"漢', {'name': name, 'arguments': {'id': 'A'}})
                for mode in ('ok', 'false'):
                    state.update(stage='call', mode=mode)
                    result = send(tool, 200, h2, [path] * 3)['result']
                    assert result['content'] == [{'type': 'text', 'text': path + ' 東京'}]
                    if mode == 'false':
                        assert result['isError'] is False
                for stage, modes in [('init', ('version', 'no-info', 'bad-info', 'extra-info',
                                               'bad-tools', 'numeric-info', 'long-info', 'extra', 'id',
                                               'float-id', 'envelope-extra')),
                                     ('ack', ('body',)),
                                     ('call', ('true', 'bad-error', 'extra', 'bad-item', 'long',
                                               'two', 'id', 'float-id', 'envelope-extra'))]:
                    for mode in modes:
                        state.update(stage=stage, mode=mode)
                        count = {'init': 1, 'ack': 2, 'call': 3}[stage]
                        assert send(tool, 200, h2, [path] * count)['result']['isError'] is True
                for stage in ('init', 'ack', 'call'):
                    for mode in ('session', 'status', 'type', 'duplicate-type', 'encoding',
                                 'connection', 'disconnect', 'timeout'):
                        state.update(stage=stage, mode=mode)
                        count = {'init': 1, 'ack': 2, 'call': 3}[stage]
                        assert send(tool, 200, h2, [path] * count)['result']['isError'] is True
    finally:
        process.terminate()
        process.wait(timeout=5)
        fixture.shutdown()
        fixture.server_close()


if __name__ == '__main__':
    main()
