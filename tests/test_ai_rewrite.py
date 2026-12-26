#!/usr/bin/env python3
"""Exercise the fixed rewrite pipeline with two local HTTPS services."""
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

PREFIX = 'Translate the following text to English. Return only the translation.\n'


def main():
    parser = argparse.ArgumentParser()
    for arg in ('server', 'testdata', 'backend', 'opt'):
        parser.add_argument('--' + arg, required=True)
    args = parser.parse_args()
    calls = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            data = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
            calls.append((self.path, data, dict(self.headers)))
            if self.path == '/business':
                self.send_response(500 if data['translation'] == 'business-failure' else 204)
                self.end_headers()
                return
            text = data['messages'][0]['content'][len(PREFIX):]
            answer = {'empty': '', 'large': 'a' * 1025, 'business-failure': 'business-failure'}.get(text, 'translated "é"')
            result = {'model': 'alpha', 'choices': [{'finish_reason': 'stop', 'message': {'role': 'assistant', 'content': answer}}]}
            if text == 'wrong':
                result['model'] = 'wrong'
            if text == 'tool':
                result['choices'][0]['message']['tool_calls'] = []
            if text == 'delay':
                time.sleep(1.5)
            body = json.dumps(result, ensure_ascii=False).encode()
            if text == 'duplicate':
                body = body[:-1] + b',"model":"alpha"}'
            self.send_response(500 if text == 'failure' else 200)
            self.send_header('Content-Type', 'text/plain' if text == 'type' else 'application/json')
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            try:
                self.wfile.write(body)
            except (BrokenPipeError, ssl.SSLError):
                pass

        def log_message(self, *args):
            pass

    server = http.server.HTTPServer(('127.0.0.1', 0), Handler)
    cert = os.path.abspath(os.path.join(args.testdata, 'localhost_cert.pem'))
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, os.path.join(args.testdata, 'localhost_key.pem'))
    server.socket = context.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    endpoint = dict(address='127.0.0.1', port=server.server_port, serverName='localhost', caFile=cert)
    env = dict(os.environ)
    for name, path in [('CHAT_ENDPOINT', '/chat'), ('MESSAGES_ENDPOINT', '/messages'), ('BUSINESS_ENDPOINT', '/business')]:
        env[name] = json.dumps(dict(endpoint, path=path))

    def start(environment):
        proc = subprocess.Popen([args.server, '0', str(pathlib.Path(__file__).resolve().parent.parent / 'examples/ai-rewrite.rut'), '--backend', args.backend, '--opt', args.opt, '--shards', '1', '--no-pin', '--drain', '0', '--h2'], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=environment)
        output = ''
        for _ in range(30):
            if not select.select([proc.stdout], [], [], 30)[0]:
                proc.kill()
                raise RuntimeError('startup timeout: ' + output)
            output += os.read(proc.stdout.fileno(), 2048).decode()
            match = re.search(r'Listening on port ([0-9]+) with', output)
            if match:
                return proc, int(match[1])
            if 'io_uring is unavailable' in output:
                proc.wait(timeout=3)
                raise SystemExit(77)
            if proc.poll() is not None or 'fail' in output.lower():
                raise RuntimeError(output)
        raise RuntimeError(output)

    def send(port, proto, raw, path='/rewrite', headers=None):
        headers = headers if headers is not None else [('content-type', 'application/json')]
        if proto == 'h2':
            return request(port, path, headers, raw, 'POST')
        conn = http.client.HTTPConnection('127.0.0.1', port, timeout=5)
        conn.putrequest('POST', path)
        for key, value in headers:
            conn.putheader(key, value)
        conn.putheader('Content-Length', str(len(raw)))
        conn.endheaders(raw)
        response = conn.getresponse()
        result = response.status, response.read()
        conn.close()
        return result

    try:
        proc, port = start(env)
        try:
            for proto in ('h1', 'h2'):
                bad = [(b'{', '/rewrite', None), (b'{"text":"a","text":"b"}', '/rewrite', None),
                       (b'{"text":"a","extra":1}', '/rewrite', None), (b'{"text":7}', '/rewrite', None),
                       (b'{"text":""}', '/rewrite', None), (json.dumps({'text': 'a' * 513}).encode(), '/rewrite', None),
                       (b'{"text":"a"}', '/rewrite?x=1', None), (b'{"text":"a"}', '/rewrite', [('content-type', 'application/json; charset=utf-8')]),
                       (b'{"text":"a"}', '/rewrite', [('content-type', 'application/json'), ('content-type', 'application/json')]),
                       (b'{"text":"a"}', '/rewrite', [('content-type', 'application/json'), ('content-encoding', 'gzip')]),
                       (b'x' * 2049, '/rewrite', None)]
                for raw, path, headers in bad:
                    before = len(calls)
                    status, _ = send(port, proto, raw, path, headers)
                    assert status in (400, 413, 415, 422), (proto, status, raw[:30])
                    assert len(calls) == before
                for text in ('hello "é"', 'a' * 512, 'wrong', 'tool', 'duplicate', 'failure', 'type', 'empty', 'large', 'delay', 'business-failure'):
                    before = len(calls)
                    headers = [('content-type', 'application/json'), ('authorization', 'Bearer secret'), ('cookie', 'secret'), ('x-api-key', 'secret')]
                    status, out = send(port, proto, json.dumps({'text': text}).encode(), headers=headers)
                    success = text in ('hello "é"', 'a' * 512)
                    assert status == (204 if success else 502), (proto, text[:20], status, out)
                    observed = calls[before:]
                    reached_business = success or text == 'business-failure'
                    assert [call[0] for call in observed] == (['/chat', '/business'] if reached_business else ['/chat'])
                    assert observed[0][1] == {'model': 'alpha', 'messages': [{'role': 'user', 'content': PREFIX + text}], 'stream': False, 'max_completion_tokens': 128}
                    for _, _, received in observed:
                        assert not any(k.lower() in ('authorization', 'cookie', 'x-api-key') for k in received)
                    if reached_business:
                        assert observed[1][1] == {'translation': 'business-failure' if text == 'business-failure' else 'translated "é"'}
        finally:
            proc.terminate()
            proc.wait(timeout=3)
        for name in ('CHAT_ENDPOINT', 'BUSINESS_ENDPOINT'):
            bad_env = dict(env)
            bad_env[name] = json.dumps(dict(json.loads(env[name]), serverName='wrong.invalid'))
            proc, port = start(bad_env)
            try:
                before = len(calls)
                status, _ = send(port, 'h1', b'{"text":"hello"}')
                assert status == 502
                assert [call[0] for call in calls[before:]] == ([] if name == 'CHAT_ENDPOINT' else ['/chat'])
            finally:
                proc.terminate()
                proc.wait(timeout=3)
    finally:
        server.shutdown()
        server.server_close()


if __name__ == '__main__':
    main()
