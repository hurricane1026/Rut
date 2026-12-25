#!/usr/bin/env python3
"""Stateless MCP product tool over HTTP/1 and HTTP/2."""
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
    state = {'mode': 'ok'}

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            data = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
            calls.append((self.path, data, dict(self.headers)))
            mode = state['mode']
            if mode == 'disconnect':
                self.connection.shutdown(2)
                self.connection.close()
                return
            if mode == 'timeout':
                time.sleep(1.3)
            result = {'id': data['id'], 'name': 'Book "A" 東京'}
            if mode == 'mismatch':
                result['id'] = 'different'
            elif mode == 'extra':
                result['secret'] = 'sensitive'
            elif mode == 'missing':
                del result['name']
            elif mode == 'long':
                result['name'] = 'x' * 257
            body = json.dumps(result, ensure_ascii=False).encode()
            if mode == 'duplicate':
                body = body[:-1] + b',"name":"secret"}'
            self.send_response(500 if mode == 'error' else 200)
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Content-Type', 'text/plain' if mode == 'type' else 'application/json')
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
    endpoint = dict(address='127.0.0.1', port=fixture.server_port, serverName='localhost',
                    caFile=cert, path='/products')
    environment = dict(os.environ, PRODUCT_ENDPOINT=json.dumps(endpoint))
    example = pathlib.Path(__file__).resolve().parent.parent / 'examples/mcp-product.rut'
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

        def send(payload, status, h2, expected_calls=0, extra=None, verb='POST', authority='localhost'):
            data = payload if isinstance(payload, bytes) else json.dumps(payload, ensure_ascii=False).encode()
            headers = {'Content-Type': 'application/json', 'Accept': 'application/json, text/event-stream',
                       'MCP-Protocol-Version': '2025-06-18', 'Authorization': 'secret',
                       'Cookie': 'secret', 'X-API-Key': 'secret'}
            if extra:
                headers.update(extra)
            before = len(calls)
            if h2:
                code, response = request(port, '/mcp', [(k.lower(), v) for k, v in headers.items()],
                                         data, verb, authority=authority)
            else:
                conn = http.client.HTTPConnection('127.0.0.1', port, timeout=5)
                headers['Host'] = authority
                conn.request(verb, '/mcp', data, headers)
                reply = conn.getresponse()
                code, response = reply.status, reply.read()
                if code == 200:
                    assert reply.getheader('Content-Type') == 'application/json'
                if code == 202:
                    assert reply.getheader('Cache-Control') == 'no-store'
                conn.close()
            observed = calls[before:]
            assert (code, len(observed)) == (status, expected_calls), (
                args.backend, args.opt, h2, payload, state, code, response)
            assert b'sensitive' not in response and b'secret' not in response
            for target, wire, sent_headers in observed:
                assert target == '/products' and wire == {'id': payload['params']['arguments']['id']}
                assert not {'authorization', 'cookie', 'x-api-key'} & {
                    key.lower() for key in sent_headers}
            if code == 202:
                assert response == b''
            if code == 200:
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
            init = message('initialize', 0, {'protocolVersion': '2025-11-25', 'capabilities': {},
                                             'clientInfo': {'name': 'test', 'version': 'v1'}})
            result = send(init, 200, h2)
            assert result['result']['protocolVersion'] == '2025-06-18'
            assert result['result']['capabilities'] == {'tools': {}}
            send({'jsonrpc': '2.0', 'method': 'notifications/initialized'}, 202, h2)
            send(b'', 405, h2, verb='GET')
            send(b'', 403, h2, verb='GET', extra={'Origin': 'https://evil.example'})
            assert send(message('ping'), 200, h2, authority='127.0.0.1:' + str(port))['result'] == {}
            send(message('ping'), 403, h2, authority='evil.example')
            send(message('ping'), 403, h2, extra={'Origin': 'https://evil.example'})
            send(message('ping'), 400, h2, extra={'MCP-Protocol-Version': 'wrong'})
            send(message('ping'), 406, h2, extra={'Accept': 'application/json'})
            assert send(message('ping', 'hello 東京'), 200, h2)['result'] == {}
            assert send(message('unknown'), 200, h2)['error']['code'] == -32601
            assert len(send(message('tools/list', params={}), 200, h2)['result']['tools']) == 1
            assert send(message('tools/list', params={'cursor': 'unknown'}), 200, h2)['error']['code'] == -32602
            assert send(message('ping', params={'extra': 1}), 200, h2)['error']['code'] == -32602
            for invalid in (True, None, 1.5, 'x' * 129, {}, []):
                send(message('ping', invalid), 400, h2)
            for invalid in ({'jsonrpc': '2.0', 'method': 'ping'},
                            {'jsonrpc': '2.0', 'method': 'notifications/initialized', 'id': 1},
                            {'jsonrpc': '2.0', 'id': 1, 'method': 'ping', 'extra': 1},
                            {'jsonrpc': '2.0', 'id': 1, 'method': 'ping', 'params': []},
                            {'jsonrpc': '2.0', 'method': 'notifications/initialized', 'params': {'x': 1}}):
                send(invalid, 400, h2)
            send(b'{', 400, h2)
            send(b'{"jsonrpc":"2.0","method":"ping","id":1,"id":2}', 400, h2)
            for params in ({'name': 'unknown', 'arguments': {'id': 'x'}},
                           {'name': 'product_lookup', 'arguments': {'id': 'a/b'}},
                           {'name': 'product_lookup', 'arguments': {'id': 'x', 'extra': 1}},
                           {'name': 'product_lookup', 'arguments': {'id': 'x'}, 'extra': 1}):
                assert send(message('tools/call', params=params), 200, h2)['error']['code'] == -32602
            tool = message('tools/call', 'x"漢', {'name': 'product_lookup', 'arguments': {'id': 'A'}})
            state['mode'] = 'ok'
            assert send(tool, 200, h2, 1)['result'] == {'content': [{'type': 'text', 'text': 'Book "A" 東京'}]}
            for mode in ('mismatch', 'extra', 'missing', 'long', 'duplicate', 'error', 'type',
                         'duplicate-type', 'encoding', 'connection', 'disconnect', 'timeout'):
                state['mode'] = mode
                assert send(tool, 200, h2, 1)['result']['isError'] is True
    finally:
        process.terminate()
        process.wait(timeout=5)
        fixture.shutdown()
        fixture.server_close()


if __name__ == '__main__':
    main()
