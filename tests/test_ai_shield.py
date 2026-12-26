#!/usr/bin/env python3
"""Shield Prompt profile against a local verified HTTPS fixture."""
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


PATH = '/contentsafety/text:shieldPrompt?api-version=2024-09-01'
FAKE_KEY = 'local-fake-test-only'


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
            assert self.path == PATH
            assert self.headers.get_all('Ocp-Apim-Subscription-Key') == [FAKE_KEY]
            calls.append((self.path, data, dict(self.headers)))
            mode = state['mode']
            if mode == 'disconnect':
                self.connection.shutdown(2)
                self.connection.close()
                return
            if mode == 'timeout':
                time.sleep(1.3)
            result = {'userPromptAnalysis': {'attackDetected': mode in ('user', 'both')},
                      'documentsAnalysis': [{'attackDetected': mode in ('document', 'both')}]}
            if mode == 'missing':
                del result['userPromptAnalysis']
            elif mode == 'two':
                result['documentsAnalysis'] *= 2
            elif mode == 'empty':
                result['documentsAnalysis'] = []
            elif mode == 'number':
                result['documentsAnalysis'][0]['attackDetected'] = 0
            elif mode == 'string':
                result['userPromptAnalysis']['attackDetected'] = 'false'
            elif mode == 'extra':
                result['userPromptAnalysis']['text'] = 'sensitive'
            elif mode == 'extra-top':
                result['unexpected'] = True
            body = json.dumps(result).encode()
            if mode == 'duplicate':
                body = body[:-1] + b',"userPromptAnalysis":{"attackDetected":false}}'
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
                    caFile=cert, path=PATH)
    environment = dict(os.environ, SHIELD_ENDPOINT=json.dumps(endpoint),
                       SHIELD_SUBSCRIPTION_KEY=FAKE_KEY)
    example = pathlib.Path(__file__).resolve().parent.parent / 'examples/ai-shield.rut'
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

        def send(body, expected, expected_calls, h2, path='/check', headers=None):
            data = body if isinstance(body, bytes) else json.dumps(body, ensure_ascii=False).encode()
            if headers is None:
                headers = {'Content-Type': 'application/json', 'Authorization': 'secret',
                           'Cookie': 'secret', 'X-API-Key': 'secret',
                           'Ocp-Apim-Subscription-Key': 'client-supplied'}
            before = len(calls)
            if h2:
                status, response = request(port, path, [(k.lower(), v) for k, v in headers.items()],
                                           data, 'POST')
            else:
                conn = http.client.HTTPConnection('127.0.0.1', port, timeout=5)
                conn.request('POST', path, data, headers)
                reply = conn.getresponse()
                status, response = reply.status, reply.read()
                conn.close()
            observed = calls[before:]
            assert (status, len(observed)) == (expected, expected_calls), (
                args.backend, args.opt, h2, state, status, response)
            assert FAKE_KEY.encode() not in response and b'sensitive' not in response
            if observed:
                _, sent, sent_headers = observed[0]
                assert sent == body
                assert not {'authorization', 'cookie', 'x-api-key'} & {
                    key.lower() for key in sent_headers}
            return response

        valid = {'userPrompt': 'check 東京', 'documents': ['one "document"']}
        for h2 in (False, True):
            for mode in ('ok', 'user', 'document', 'both', 'missing', 'two', 'empty',
                         'number', 'string', 'extra', 'extra-top', 'duplicate', 'error',
                         'type', 'duplicate-type', 'encoding', 'connection', 'disconnect',
                         'timeout'):
                state['mode'] = mode
                status = 204 if mode == 'ok' else 403 if mode in ('user', 'document', 'both') else 503
                send(valid, status, 1, h2)
            state['mode'] = 'ok'
            send({'userPrompt': 'ü' * 256, 'documents': ['é' * 512]}, 204, 1, h2)
            for body in ({'userPrompt': 'x', 'documents': []},
                         {'userPrompt': 'x', 'documents': ['a', 'b']},
                         {'userPrompt': 'x', 'documents': [False]},
                         {'userPrompt': 'x', 'documents': [' ']},
                         {'userPrompt': 'x', 'documents': ['a' * 1025]},
                         {'userPrompt': 'x' * 513, 'documents': ['a']},
                         {'userPrompt': '', 'documents': ['a']},
                         {'userPrompt': 'x', 'documents': ['a'], 'extra': True}):
                send(body, 422, 0, h2)
            for raw in (b'{', b'{"userPrompt":"x","userPrompt":"y","documents":["a"]}'):
                send(raw, 400, 0, h2)
            send(valid, 415, 0, h2, path='/check?x=1')
            send(valid, 415, 0, h2, headers={'Content-Type': 'text/plain'})
            send(valid, 415, 0, h2, headers={'Content-Type': 'application/json',
                                             'Content-Encoding': 'gzip'})
        process.terminate()
        process.wait(timeout=5)
        invalid_environment = dict(environment, SHIELD_SUBSCRIPTION_KEY='bad')
        process = subprocess.Popen([args.server, '0', str(example), '--backend', args.backend,
                                    '--opt', args.opt, '--shards', '1', '--no-pin', '--drain',
                                    '0', '--h2'], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                   env=invalid_environment)
        output = ''
        port = None
        for _ in range(30):
            if not select.select([process.stdout], [], [], 45)[0]:
                raise RuntimeError('invalid-key startup timeout ' + output)
            chunk = os.read(process.stdout.fileno(), 2048).decode()
            if not chunk:
                raise RuntimeError('invalid-key startup failed ' + output)
            output += chunk
            match = re.search(r'Listening on port ([0-9]+) with', output)
            if match:
                port = int(match[1])
                break
        assert port is not None, output
        for h2 in (False, True):
            send(valid, 503, 0, h2)
    finally:
        process.terminate()
        process.wait(timeout=5)
        fixture.shutdown()
        fixture.server_close()


if __name__ == '__main__':
    main()
