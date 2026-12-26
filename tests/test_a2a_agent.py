#!/usr/bin/env python3
"""Bounded A2A agent proxy over local verified HTTPS."""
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
            body = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
            calls.append((self.path, body, dict(self.headers)))
            assert self.path == '/agent'
            assert not any(self.headers.get(h) for h in ('Authorization', 'Cookie', 'X-API-Key'))
            mode = state['mode']
            if mode == 'disconnect':
                self.connection.shutdown(2)
                self.connection.close()
                return
            if mode == 'timeout':
                time.sleep(1.3)
            item = {'kind': 'message', 'messageId': 'out', 'role': 'agent',
                    'parts': [{'kind': 'text', 'text': 'A "book" 東京'}]}
            result = {'jsonrpc': '2.0', 'id': body['id'], 'result': item}
            if mode == 'badrole':
                item['role'] = 'user'
            elif mode == 'task':
                item['kind'] = 'task'
            elif mode == 'extra':
                item['metadata'] = {'hidden': 'sensitive'}
            elif mode == 'badid':
                result['id'] = str(body['id'])
            elif mode == 'number-id':
                result['id'] = 1
            elif mode == 'changed-id':
                result['id'] = body['id'] + 1
            elif mode == 'float-id':
                result['id'] = 1.0
            elif mode == 'extra-envelope':
                result['other'] = 'sensitive'
            elif mode == 'bad-jsonrpc':
                result['jsonrpc'] = '1.0'
            elif mode == 'boundary':
                item['parts'][0]['text'] = 'é' * 256
            elif mode == 'long':
                item['parts'][0]['text'] = 'x' * 513
            elif mode == 'two':
                item['parts'] *= 2
            wire = json.dumps(result, ensure_ascii=False).encode()
            if mode == 'negative-zero':
                wire = wire.replace(b'"id": 0', b'"id": -0', 1)
            if mode == 'duplicate':
                wire = wire[:-1] + b',"id":1}'
            self.send_response(500 if mode == 'status' else 200)
            self.send_header('Content-Length', str(len(wire)))
            self.send_header('Content-Type', 'text/plain' if mode == 'type' else 'application/json')
            if mode == 'duplicate-type':
                self.send_header('Content-Type', 'application/json')
            if mode == 'encoding':
                self.send_header('Content-Encoding', 'gzip')
            if mode == 'connection':
                self.send_header('Connection', 'X-Secret')
            self.end_headers()
            try:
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
    registry = {'version': 1,
                'consumers': [{'id': 'test', 'enabled': True, 'groups': ['agent']},
                              {'id': 'other', 'enabled': True, 'groups': []},
                              {'id': 'disabled', 'enabled': False, 'groups': ['agent']}],
                'credentials': [{'id': 'one', 'consumerId': 'test', 'method': 'bearer',
                                 'secret': 'local-test', 'enabled': True},
                                {'id': 'two', 'consumerId': 'other', 'method': 'bearer',
                                 'secret': 'other-test', 'enabled': True},
                                {'id': 'three', 'consumerId': 'disabled', 'method': 'bearer',
                                 'secret': 'disabled-test', 'enabled': True},
                                {'id': 'four', 'consumerId': 'test', 'method': 'bearer',
                                 'secret': 'restricted-test', 'enabled': True, 'groups': []}]}
    endpoint = {'address': '127.0.0.1', 'port': fixture.server_port,
                'serverName': 'localhost', 'caFile': cert, 'path': '/agent'}
    environment = dict(os.environ, AUTH_REGISTRY=json.dumps(registry),
                       AGENT_ENDPOINT=json.dumps(endpoint))
    example = pathlib.Path(__file__).resolve().parent.parent / 'examples/a2a-agent.rut'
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

        def send(payload, status, h2, expected_calls, path='/a2a', verb='POST', extra=None):
            body = payload if isinstance(payload, bytes) else json.dumps(payload, ensure_ascii=False).encode()
            headers = {'Content-Type': 'application/json', 'Authorization': 'Bearer local-test',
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
                    assert reply.getheader('WWW-Authenticate') == 'Bearer'
                if code == 200:
                    assert reply.getheader('Content-Type') == 'application/json'
                conn.close()
            observed = calls[before:]
            assert (code, len(observed)) == (status, expected_calls), (
                args.backend, args.opt, h2, state, payload, code, response)
            assert b'local-test' not in response and b'sensitive' not in response
            if observed:
                expected_payload = json.loads(body) if isinstance(payload, bytes) else payload
                assert observed[0][1] == expected_payload
            if code == 200:
                return json.loads(response)
            return None

        def message(ident=1, text='question'):
            return {'jsonrpc': '2.0', 'id': ident, 'method': 'message/send',
                    'params': {'message': {'kind': 'message', 'messageId': 'input', 'role': 'user',
                                           'parts': [{'kind': 'text', 'text': text}]}}}

        for h2 in (False, True):
            card = send(b'', 200, h2, 0, path='/.well-known/agent-card.json', verb='GET',
                        extra={'Authorization': ''})
            assert card['protocolVersion'] == '0.3.0' and len(card['skills']) == 1
            assert card['url'] == 'https://catalog.example/a2a' and card['security'] == [{'bearer': []}]
            for auth, status in [('', 401), ('Basic abc', 401), ('Bearer other-test', 403),
                                 ('Bearer disabled-test', 401), ('Bearer invalid', 401),
                                 ('Bearer restricted-test', 403)]:
                send(message(), status, h2, 0, extra={'Authorization': auth})
            duplicate_headers = [('content-type', 'application/json'),
                                 ('authorization', 'Bearer local-test'),
                                 ('authorization', 'Bearer other-test')]
            before = len(calls)
            encoded = json.dumps(message()).encode()
            if h2:
                code, _ = request(port, '/a2a', duplicate_headers, encoded, 'POST')
            else:
                conn = http.client.HTTPConnection('127.0.0.1', port, timeout=5)
                conn.putrequest('POST', '/a2a')
                for key, value in duplicate_headers:
                    conn.putheader(key, value)
                conn.putheader('Content-Length', str(len(encoded)))
                conn.endheaders(encoded)
                reply = conn.getresponse()
                code = reply.status
                reply.read()
                conn.close()
            assert code == 401 and len(calls) == before
            for ident in (True, None, 1.0, {}, [], 'x' * 129):
                send(message(ident), 400, h2, 0)
            for malformed in (b'{', b'{"jsonrpc":"2.0","id":1,"id":2,"method":"message/send"}'):
                send(malformed, 400, h2, 0)
            invalid = message()
            invalid['extra'] = 1
            send(invalid, 400, h2, 0)
            unknown = message()
            unknown['method'] = 'message/stream'
            assert send(unknown, 200, h2, 0)['error']['code'] == -32601
            for field, value in [('role', 'agent'), ('kind', 'task'), ('messageId', 'a/b')]:
                invalid = message()
                invalid['params']['message'][field] = value
                assert send(invalid, 200, h2, 0)['error']['code'] == -32602
            invalid = message(text='x' * 513)
            assert send(invalid, 200, h2, 0)['error']['code'] == -32602
            invalid = message()
            invalid['params']['configuration'] = {}
            assert send(invalid, 200, h2, 0)['error']['code'] == -32602
            for ident in (1, 'x"ü'):
                state['mode'] = 'ok'
                result = send(message(ident, '東京'), 200, h2, 1)
                assert result['id'] == ident and type(result['id']) is type(ident)
                assert result['result']['parts'][0]['text'] == 'A "book" 東京'
            for raw_id, expected_id, mode in (
                    (b'-0', 0, 'ok'), (b'0', 0, 'negative-zero'),
                    (b'"x\\u0022\\u00fc"', 'x"ü', 'ok'),
                    (b'-9223372036854775808', -(1 << 63), 'ok'),
                    (b'9223372036854775807', (1 << 63) - 1, 'ok')):
                state['mode'] = mode
                raw = (b'{"jsonrpc":"2.0","id":' + raw_id +
                       b',"method":"message/send","params":{"message":{"kind":"message",'
                       b'"messageId":"input","role":"user","parts":[{"kind":"text",'
                       b'"text":"question"}]}}}')
                result = send(raw, 200, h2, 1)
                assert result['id'] == expected_id
            for raw_id, mode in ((b'"1"', 'number-id'), (b'1', 'changed-id')):
                state['mode'] = mode
                raw = (b'{"jsonrpc":"2.0","id":' + raw_id +
                       b',"method":"message/send","params":{"message":{"kind":"message",'
                       b'"messageId":"input","role":"user","parts":[{"kind":"text",'
                       b'"text":"question"}]}}}')
                send(raw, 502, h2, 1)
            for raw_id in (b'1.0', b'1e0', b'null', b'9223372036854775808',
                           b'-9223372036854775809'):
                send(b'{"jsonrpc":"2.0","id":' + raw_id +
                     b',"method":"message/send","params":{"message":{"kind":"message",'
                     b'"messageId":"input","role":"user","parts":[{"kind":"text",'
                     b'"text":"question"}]}}}', 400, h2, 0)
            state['mode'] = 'boundary'
            result = send(message(1, 'ü' * 256), 200, h2, 1)
            assert result['result']['parts'][0]['text'] == 'é' * 256
            for mode in ('badrole', 'task', 'extra', 'badid', 'float-id', 'extra-envelope',
                         'bad-jsonrpc', 'long', 'two', 'duplicate', 'status', 'type',
                         'duplicate-type', 'encoding', 'connection', 'disconnect', 'timeout'):
                state['mode'] = mode
                send(message(), 502, h2, 1)
            send(message(), 415, h2, 0, extra={'Content-Type': 'text/plain'})
            send(message(), 415, h2, 0, extra={'Content-Encoding': 'gzip'})
            send(message(), 415, h2, 0, path='/a2a?x=1')
    finally:
        process.terminate()
        process.wait(timeout=5)
        fixture.shutdown()
        fixture.server_close()


if __name__ == '__main__':
    main()
