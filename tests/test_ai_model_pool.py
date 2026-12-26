#!/usr/bin/env python3
"""Exercise the fixed model pool with local verified HTTPS peers."""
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
    nonces = set()
    state = {'mode': 'both'}

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            data = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
            calls.append((self.path, data, dict(self.headers)))
            mode = state['mode']
            if self.path == '/health':
                assert set(data) == {'pool', 'nonce'}
                assert data['pool'] == 'alpha-beta-v1' and data['nonce'] not in nonces
                nonces.add(data['nonce'])
                if mode == 'disconnect':
                    self.connection.shutdown(2)
                    self.connection.close()
                    return
                if mode == 'timeout':
                    time.sleep(0.8)
                now = int(time.time())
                result = dict(data, chat=mode not in ('none', 'beta'),
                              messages=mode not in ('none', 'alpha'),
                              issued=now, expires=now + 5)
                if mode == 'nonce':
                    result['nonce'] = 'wrong'
                elif mode == 'pool':
                    result['pool'] = 'wrong'
                elif mode == 'expired':
                    result.update(issued=now - 8, expires=now - 2)
                elif mode == 'future':
                    result.update(issued=now + 20, expires=now + 25)
                elif mode == 'long':
                    result['expires'] = now + 40
                elif mode == 'extra':
                    result['unknown'] = 1
                elif mode == 'invalid':
                    result['chat'] = 1
                body = json.dumps(result).encode()
                if mode == 'duplicate':
                    body = body[:-1] + b',"chat":true}'
                status = 503 if mode == 'badhealth' else 200
            else:
                chat = self.path == '/chat'
                text = data['messages'][0]['content']
                assert data == {'model': 'alpha' if chat else 'beta',
                                'messages': [{'role': 'user', 'content': text}],
                                'stream': False,
                                'max_completion_tokens' if chat else 'max_tokens': 128}
                if text == 'drop':
                    self.connection.shutdown(2)
                    self.connection.close()
                    return
                if text == 'timeout':
                    time.sleep(1.3)
                if chat:
                    result = dict(model='alpha', choices=[dict(finish_reason='stop',
                                  message=dict(role='assistant', content=text + '-a'))])
                else:
                    result = dict(model='beta', stop_reason='end_turn', role='assistant',
                                  content=[dict(type='text', text=text + '-b')])
                if text == 'wrong':
                    result['model'] = 'unexpected'
                if text == 'extra':
                    result['choices' if chat else 'content'].append({})
                body = json.dumps(result).encode()
                status = 500 if text == 'failure' else 200
            self.send_response(status)
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Content-Type',
                             'text/plain' if self.path == '/health' and mode == 'type'
                             else 'application/json')
            if self.path == '/health' and mode == 'encoding':
                self.send_header('Content-Encoding', 'gzip')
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
    for name, path in [('HEALTH_ENDPOINT', '/health'), ('CHAT_ENDPOINT', '/chat'),
                       ('MESSAGES_ENDPOINT', '/messages')]:
        environment[name] = json.dumps(dict(address='127.0.0.1', port=fixture.server_port,
                                             serverName='localhost', caFile=cert, path=path))
    example = pathlib.Path(__file__).resolve().parent.parent / 'examples/ai-model-pool.rut'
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

        def send(value, expected, paths, h2):
            body = json.dumps(value if isinstance(value, dict) else {'prompt': value}).encode()
            headers = {'Content-Type': 'application/json', 'Authorization': 'secret',
                       'Cookie': 'secret', 'X-API-Key': 'secret'}
            before = len(calls)
            if h2:
                status, response = request(port, '/generate',
                                           [(k.lower(), v) for k, v in headers.items()],
                                           body, 'POST')
            else:
                conn = http.client.HTTPConnection('127.0.0.1', port, timeout=5)
                conn.request('POST', '/generate', body, headers)
                reply = conn.getresponse()
                status, response = reply.status, reply.read()
                conn.close()
            observed = calls[before:]
            assert (status, [call[0] for call in observed]) == (expected, paths), (
                args.backend, args.opt, h2, state['mode'], value, status, observed, response)
            for _, _, sent_headers in observed:
                assert not {'authorization', 'cookie', 'x-api-key'} & {
                    name.lower() for name in sent_headers}
            if status == 200:
                model = paths[1][1:]
                assert json.loads(response) == {'model': model, 'text': value + (
                    '-a' if model == 'chat' else '-b')}

        for h2 in (False, True):
            state['mode'] = 'both'
            send({'prompt': 'hi', 'model': 'chat'}, 422, [], h2)
            for model in ['chat', 'chat', 'messages'] * 2:
                send('hello', 200, ['/health', '/' + model], h2)
            for mode in ('none', 'nonce', 'pool', 'expired', 'future', 'long', 'extra',
                         'invalid', 'duplicate', 'type', 'encoding', 'badhealth',
                         'disconnect', 'timeout'):
                state['mode'] = mode
                send('hello', 503, ['/health'], h2)
            for mode, model in [('beta', 'messages'), ('beta', 'messages'), ('alpha', 'chat')]:
                state['mode'] = mode
                send('hello', 200, ['/health', '/' + model], h2)
            state['mode'] = 'both'
            for text, model in [('failure', 'chat'), ('wrong', 'chat'), ('drop', 'messages'),
                                ('extra', 'chat'), ('timeout', 'chat'), ('hello', 'messages')]:
                send(text, 200 if text == 'hello' else 502, ['/health', '/' + model], h2)
    finally:
        process.terminate()
        process.wait(timeout=5)
        fixture.shutdown()
        fixture.server_close()


if __name__ == '__main__':
    main()
