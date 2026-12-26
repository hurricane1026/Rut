#!/usr/bin/env python3
"""Fixed prompt compression over local verified HTTPS fixtures."""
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
    calls = []
    state = {'mode': 'ok'}

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            data = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
            calls.append((self.path, data, dict(self.headers)))
            mode = state['mode']
            if self.path == '/aux':
                text = data['text']
                digest = hashlib.sha256(text.encode()).hexdigest()
                assert data == {'policy': 'extract-v1', 'digest': digest, 'text': text,
                                'maxBytes': 512}
                if mode == 'disconnect':
                    self.connection.shutdown(2)
                    self.connection.close()
                    return
                if mode == 'timeout':
                    time.sleep(1.3)
                compressed = '\n'.join(dict.fromkeys(text.splitlines()))
                result = {'policy': 'extract-v1', 'digest': digest, 'compressed': compressed}
                if mode == 'wrong':
                    result['digest'] = '0' * 64
                elif mode == 'policy':
                    result['policy'] = 'other'
                elif mode == 'huge':
                    result['compressed'] = 'ü' * 257
                elif mode == 'empty':
                    result['compressed'] = '  '
                elif mode == 'control':
                    result['compressed'] = 'invalid\0'
                elif mode == 'extra':
                    result['meta'] = 1
                elif mode == 'missing':
                    del result['compressed']
                elif mode == 'boundary':
                    result['compressed'] = 'ü' * 256
            else:
                assert self.path == '/chat'
                if mode == 'model-disconnect':
                    self.connection.shutdown(2)
                    self.connection.close()
                    return
                if mode == 'model-timeout':
                    time.sleep(1.3)
                result = {'model': 'wrong' if mode == 'badmodel' else 'alpha',
                          'choices': [{'finish_reason': 'stop',
                                       'message': {'role': 'assistant', 'content': 'approved'}}]}
            body = json.dumps(result).encode()
            if self.path == '/aux' and mode == 'duplicate':
                body = body[:-1] + b',"policy":"extract-v1"}'
            self.send_response(500 if self.path == '/aux' and mode == 'error' else 200)
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Content-Type', 'text/plain' if self.path == '/aux' and mode == 'type'
                             else 'application/json')
            if self.path == '/aux' and mode == 'encoding':
                self.send_header('Content-Encoding', 'gzip')
            if self.path == '/aux' and mode == 'connection':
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
    for name, path in [('AUX_ENDPOINT', '/aux'), ('CHAT_ENDPOINT', '/chat'),
                       ('MESSAGES_ENDPOINT', '/messages')]:
        environment[name] = json.dumps(dict(address='127.0.0.1', port=fixture.server_port,
                                             serverName='localhost', caFile=cert, path=path))
    example = pathlib.Path(__file__).resolve().parent.parent / 'examples/ai-compression.rut'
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

        def send(body, expected, paths, h2, forwarded=None, path='/generate', headers=None):
            data = body if isinstance(body, bytes) else json.dumps(body, ensure_ascii=False).encode()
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
            if '/chat' in paths:
                model_request = observed[-1][1]
                assert model_request == {'model': 'alpha',
                                         'messages': [{'role': 'user', 'content': forwarded}],
                                         'stream': False, 'max_completion_tokens': 128}
            if status == 200:
                assert json.loads(response) == {'model': 'chat', 'text': 'approved'}
            return response

        for h2 in (False, True):
            state['mode'] = 'ok'
            for source in ('x' * 512, 'ü' * 256, 'ü' * 256 + '\n',
                           'same "ü"\n' * 75 + 'keep final', 'x\n' * 512):
                if len(source.encode()) <= 512:
                    paths, forwarded = ['/chat'], source
                else:
                    paths = ['/aux', '/chat']
                    forwarded = '\n'.join(dict.fromkeys(source.splitlines()))
                send({'prompt': source}, 200, paths, h2, forwarded)
            for source in ('x' * 1025, '\0', ' ', '', 'a\x7fb'):
                send({'prompt': source}, 422, [], h2)
            send({'prompt': 'x' * 513}, 503, ['/aux'], h2)
            state['mode'] = 'boundary'
            send({'prompt': 'x\n' * 300}, 200, ['/aux', '/chat'], h2, 'ü' * 256)
            for mode in ('error', 'wrong', 'policy', 'huge', 'empty', 'control', 'extra',
                         'missing', 'duplicate', 'type', 'encoding', 'connection',
                         'disconnect', 'timeout'):
                state['mode'] = mode
                send({'prompt': 'x\n' * 300}, 503, ['/aux'], h2)
            for mode in ('badmodel', 'model-disconnect', 'model-timeout'):
                state['mode'] = mode
                send({'prompt': 'x\n' * 300}, 502, ['/aux', '/chat'], h2, 'x')
            state['mode'] = 'ok'
            for raw, status in [(b'{', 400), (b'{"prompt":"x","prompt":"y"}', 400),
                                (b'{"prompt":7}', 422), (b'{"prompt":"x","model":"chat"}', 422)]:
                send(raw, status, [], h2)
            send({'prompt': 'x'}, 415, [], h2, path='/generate?x=1')
            send({'prompt': 'x'}, 415, [], h2, headers={'Content-Type': 'text/plain'})
            send({'prompt': 'x'}, 415, [], h2, headers={'Content-Type': 'application/json',
                                                        'Content-Encoding': 'gzip'})
    finally:
        process.terminate()
        process.wait(timeout=5)
        fixture.shutdown()
        fixture.server_close()


if __name__ == '__main__':
    main()
