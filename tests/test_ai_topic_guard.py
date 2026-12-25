#!/usr/bin/env python3
"""Exercise the fixed topic guard with verified local HTTPS peers."""
import argparse
import hashlib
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
    prompt = 'track my "parcel" 東京'
    answer = 'delivery update café'
    state = {'target': 'input', 'mode': 'allow'}
    calls = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            data = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
            calls.append((self.path, data, dict(self.headers)))
            mode = state['mode']
            target = state['target']
            if self.path == '/chat':
                assert data == {'model': 'alpha', 'messages': [{'role': 'user', 'content': prompt}],
                                'stream': False, 'max_completion_tokens': 128}
                content = ('x' * 1025 if mode == 'model-long' else
                           'x\ny' if mode == 'model-control' else answer)
                result = {'model': 'wrong' if mode == 'model' else 'alpha',
                          'choices': [{'finish_reason': 'stop',
                                       'message': {'role': 'assistant', 'content': content}}]}
                selected = False
            else:
                assert self.path == '/classify'
                stage = data['stage']
                text = prompt if stage == 'input' else answer
                digest = hashlib.sha256(text.encode()).hexdigest()
                assert data == {'stage': stage, 'text': text, 'digest': digest,
                                'policy': 'delivery-v1'}
                result = {'stage': stage, 'digest': digest, 'policy': 'delivery-v1',
                          'label': 'delivery', 'confidence': 9000}
                selected = stage == target
                if selected:
                    if mode == 'deny':
                        result['label'] = 'other'
                    elif mode == 'unknown':
                        result['label'] = 'other-result'
                    elif mode == 'policy':
                        result['policy'] = 'old'
                    elif mode == 'stage':
                        result['stage'] = 'output' if stage == 'input' else 'input'
                    elif mode == 'digest':
                        result['digest'] = '0' * 64
                    elif mode == 'float':
                        result['confidence'] = 9000.0
                    elif mode == 'high':
                        result['confidence'] = 10000
                    elif mode == 'low-deny':
                        result.update(label='other', confidence=8999)
                    elif mode == 'low':
                        result['confidence'] = 8999
                    elif mode == 'over':
                        result['confidence'] = 10001
                    elif mode == 'extra':
                        result['raw'] = 'sensitive'
                    elif mode == 'missing':
                        del result['label']
                    elif mode == 'disconnect':
                        self.connection.shutdown(2)
                        self.connection.close()
                        return
                    elif mode == 'timeout':
                        time.sleep(0.8)
            body = json.dumps(result).encode()
            if selected and mode == 'duplicate':
                body = body[:-1] + b',"label":"delivery"}'
            self.send_response(500 if selected and mode == 'error' else 200)
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Content-Type', 'text/plain' if selected and mode == 'type'
                             else 'application/json')
            if selected and mode == 'encoding':
                self.send_header('Content-Encoding', 'gzip')
            if selected and mode == 'connection':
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
    for name, path in [('CLASSIFIER_ENDPOINT', '/classify'), ('CHAT_ENDPOINT', '/chat'),
                       ('MESSAGES_ENDPOINT', '/messages')]:
        environment[name] = json.dumps(dict(address='127.0.0.1', port=fixture.server_port,
                                             serverName='localhost', caFile=cert, path=path))
    example = pathlib.Path(__file__).resolve().parent.parent / 'examples/ai-topic-guard.rut'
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

        def send(body, expected, paths, h2, path='/generate', headers=None):
            data = body if isinstance(body, bytes) else json.dumps(body).encode()
            if headers is None:
                headers = {'Content-Type': 'application/json', 'Authorization': 'secret',
                           'Cookie': 'secret', 'X-API-Key': 'secret'}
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
            assert (status, [item[0] for item in observed]) == (expected, paths), (
                args.backend, args.opt, h2, state, status, response, observed)
            for _, _, sent_headers in observed:
                assert not {'authorization', 'cookie', 'x-api-key'} & {
                    key.lower() for key in sent_headers}
            if status != 200:
                assert answer.encode() not in response and b'sensitive' not in response
            return response

        path = ['/classify', '/chat', '/classify']
        for h2 in (False, True):
            state.update(target='input', mode='allow')
            response = send({'prompt': prompt}, 200, path, h2)
            assert json.loads(response) == {'model': 'chat', 'text': answer}
            state['mode'] = 'high'
            response = send({'prompt': prompt}, 200, path, h2)
            assert json.loads(response) == {'model': 'chat', 'text': answer}
            for mode in ('model', 'model-long', 'model-control'):
                state['mode'] = mode
                send({'prompt': prompt}, 502, path[:2], h2)
            for target in ('input', 'output'):
                state['target'] = target
                for mode in ('deny', 'unknown', 'policy', 'stage', 'digest', 'low', 'over',
                             'float', 'low-deny', 'missing', 'extra', 'duplicate', 'error', 'type',
                             'encoding', 'connection', 'disconnect', 'timeout'):
                    state['mode'] = mode
                    send({'prompt': prompt}, 403 if mode == 'deny' else 503,
                         path[:1] if target == 'input' else path, h2)
            state['mode'] = 'allow'
            for raw, status in [(b'{', 400), (b'{"prompt":"x","prompt":"y"}', 400),
                                (b'{"prompt":7}', 422), (b'{"prompt":"x","model":"chat"}', 422)]:
                send(raw, status, [], h2)
            for text in ('', '  ', 'x\ny', 'x\0y', 'a' * 513):
                send({'prompt': text}, 422, [], h2)
            send({'prompt': prompt}, 415, [], h2, path='/generate?x=1')
            send({'prompt': prompt}, 415, [], h2, headers={'Content-Type': 'text/plain'})
            send({'prompt': prompt}, 415, [], h2, headers={'Content-Type': 'application/json',
                                                           'Content-Encoding': 'gzip'})
    finally:
        process.terminate()
        process.wait(timeout=5)
        fixture.shutdown()
        fixture.server_close()


if __name__ == '__main__':
    main()
