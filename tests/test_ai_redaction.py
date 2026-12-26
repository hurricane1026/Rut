#!/usr/bin/env python3
"""Fixed AI redaction profile over local verified HTTPS."""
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
    state = {'answer': 'Send to x@y.z or +19876543210 please', 'mode': 'normal'}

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
            answer = state['answer']
            result = {'model': 'alpha', 'choices': [{'finish_reason': 'stop',
                      'message': {'role': 'assistant', 'content': answer}}]}
            if mode == 'wrong-model':
                result['model'] = 'other'
            elif mode == 'extra':
                result['choices'].append({})
            elif mode == 'finish':
                result['choices'][0]['finish_reason'] = 'length'
            body = json.dumps(result).encode()
            if mode == 'duplicate':
                body = body[:-1] + b',"model":"alpha"}'
            self.send_response(500 if mode == 'status' else 200)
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
                    caFile=cert, path='/chat')
    environment = dict(os.environ, CHAT_ENDPOINT=json.dumps(endpoint),
                       MESSAGES_ENDPOINT=json.dumps(endpoint))
    example = pathlib.Path(__file__).resolve().parent.parent / 'examples/ai-redaction.rut'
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

        def send(body, expected, h2, wire=None, path='/generate', headers=None):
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
            assert status == expected, (args.backend, args.opt, h2, body, status, response)
            assert len(observed) == (1 if wire is not None else 0), observed
            if observed:
                target, sent, sent_headers = observed[0]
                assert target == '/chat'
                assert sent == {'model': 'alpha', 'messages': [{'role': 'user', 'content': wire}],
                                'stream': False, 'max_completion_tokens': 128}
                assert not {'authorization', 'cookie', 'x-api-key'} & {
                    key.lower() for key in sent_headers}
            return response

        for h2 in (False, True):
            state.update(mode='normal', answer='Send to x@y.z or +19876543210 please')
            for raw, clean in [({'prompt': 'Contact a+b@e.co or +1234567890 and x@y'},
                                'Contact [email] or [phone] and [email]'),
                               (b'{"prompt":"x\\u0040y \\u002b1234567890"}', '[email] [phone]'),
                               ({'prompt': 'a@b ' * 64}, '[email] ' * 64),
                               ({'prompt': 'Safe prompt'}, 'Safe prompt'),
                               ({'prompt': 'a' * 512}, 'a' * 512)]:
                response = send(raw, 200, h2, clean)
                assert json.loads(response) == {'model': 'chat',
                                                'text': 'Send to [email] or [phone] please'}
            for text in ('a@b ' * 65, 'bad @ address', '@', 'x@', '@x', '123',
                         'x@y +123',
                         '+1234567890123456', 'a\nb', 'a\0b', 'ä@example.org', '    ',
                         'a@b ' * 64 + 'x'):
                send({'prompt': text}, 403, h2)
            send({'prompt': 'a' * 513}, 422, h2)
            send({'prompt': ''}, 422, h2)
            for raw in (b'{', b'{"prompt":"safe","prompt":"other"}',
                        b'{"prompt":7}', b'{"prompt":"safe","model":"chat"}'):
                data = raw
                status = 400 if raw in (b'{', b'{"prompt":"safe","prompt":"other"}') else 422
                send(data, status, h2)
            send({'prompt': 'safe'}, 415, h2, path='/generate?x=1')
            send({'prompt': 'safe'}, 415, h2, headers={'Content-Type': 'text/plain'})
            send({'prompt': 'safe'}, 415, h2, headers={'Content-Type': 'application/json',
                                                       'Content-Encoding': 'gzip'})
            for answer in ('@', '555', 'x@y +123', 'a@b ' * 65, 'ä', 'x\nz',
                           'a' * 1025, 'a@b ' * 64 + 'a' * 513):
                state['answer'] = answer
                send({'prompt': 'safe'}, 502, h2, 'safe')
            state['answer'] = 'a' * 1024
            response = send({'prompt': 'safe'}, 200, h2, 'safe')
            assert json.loads(response)['text'] == 'a' * 1024
            state['answer'] = 'a@b ' * 64 + 'a' * 512
            response = send({'prompt': 'safe'}, 200, h2, 'safe')
            assert json.loads(response)['text'] == '[email] ' * 64 + 'a' * 512
            state['answer'] = 'safe'
            for mode in ('wrong-model', 'extra', 'finish', 'duplicate', 'status', 'type',
                         'duplicate-type', 'encoding', 'connection', 'disconnect', 'timeout'):
                state['mode'] = mode
                send({'prompt': 'safe'}, 502, h2, 'safe')
    finally:
        process.terminate()
        process.wait(timeout=5)
        fixture.shutdown()
        fixture.server_close()


if __name__ == '__main__':
    main()
