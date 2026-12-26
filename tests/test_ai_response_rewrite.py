#!/usr/bin/env python3
"""Fixed article response rewriting with verified local HTTPS fixtures."""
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

PREFIX = 'Summarize the following article. Return only the summary.\n'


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
            if self.path == '/article':
                ident = data['id']
                text = {'source-empty': '', 'source-long': 'x' * 401,
                        'source-max': 'x' * 400, 'source-utf': 'é' * 200,
                        'source-utf-long': 'é' * 200 + 'x'}.get(ident, ident)
                result = {'id': ident, 'text': text}
                if ident == 'source-mismatch':
                    result['id'] = 'other'
                if ident == 'source-extra':
                    result['private'] = 'secret'
                if ident == 'source-type':
                    result['text'] = 1
                if ident == 'source-delay':
                    time.sleep(1.5)
                body = json.dumps(result, ensure_ascii=False).encode()
                if ident == 'source-duplicate':
                    body = body[:-1] + b',"id":"source-duplicate"}'
                status = 500 if ident == 'source-status' else 200
                media = 'text/plain' if ident == 'source-media' else 'application/json'
                encoding = ident == 'source-encoding'
            else:
                text = data['messages'][0]['content'][len(PREFIX):]
                summary = {'model-empty': '', 'model-long': 's' * 1025,
                           'model-max': 's' * 1024, 'model-utf': 'é' * 512,
                           'model-utf-long': 'é' * 512 + 'x',
                           'model-echo': text}.get(text, 'summary "é"')
                result = {'model': 'alpha', 'choices': [{'finish_reason': 'stop', 'message': {'role': 'assistant', 'content': summary}}]}
                if text == 'model-wrong':
                    result['model'] = 'wrong'
                if text == 'model-tool':
                    result['choices'][0]['message']['tool_calls'] = []
                if text == 'model-delay':
                    time.sleep(1.5)
                body = json.dumps(result, ensure_ascii=False).encode()
                if text == 'model-duplicate':
                    body = body[:-1] + b',"model":"alpha"}'
                status = 500 if text == 'model-status' else 200
                media = 'text/plain' if text == 'model-media' else 'application/json'
                encoding = text == 'model-encoding'
            self.send_response(status)
            self.send_header('Content-Type', media)
            if encoding:
                self.send_header('Content-Encoding', 'gzip')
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
    for name, path in [('ARTICLE_ENDPOINT', '/article'), ('CHAT_ENDPOINT', '/chat'), ('MESSAGES_ENDPOINT', '/messages')]:
        env[name] = json.dumps(dict(endpoint, path=path))

    def start(environment):
        proc = subprocess.Popen([args.server, '0', str(pathlib.Path(__file__).resolve().parent.parent / 'examples/ai-response-rewrite.rut'), '--backend', args.backend, '--opt', args.opt, '--shards', '1', '--no-pin', '--drain', '0', '--h2'], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=environment)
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

    def send(port, proto, path, method='GET'):
        headers = [('authorization', 'Bearer secret'), ('cookie', 'secret'), ('x-api-key', 'secret')]
        if proto == 'h2':
            code, body = request(port, path, headers, method=method)
            return code, body, None
        conn = http.client.HTTPConnection('127.0.0.1', port, timeout=5)
        conn.request(method, path, headers=dict(headers))
        response = conn.getresponse()
        result = response.status, response.read(), dict(response.getheaders())
        conn.close()
        return result

    try:
        proc, port = start(env)
        try:
            source_bad = ('source-empty', 'source-long', 'source-utf-long', 'source-mismatch', 'source-extra', 'source-type', 'source-delay', 'source-duplicate', 'source-status', 'source-media', 'source-encoding')
            model_bad = ('model-empty', 'model-long', 'model-utf-long', 'model-wrong', 'model-tool', 'model-delay', 'model-duplicate', 'model-status', 'model-media', 'model-encoding')
            good = ('hello', 'source-max', 'source-utf', 'model-max', 'model-utf', 'model-echo', 'a' * 32)
            for proto in ('h1', 'h2'):
                for path in ('/articles/a?x=1', '/articles/' + 'a' * 33, '/articles/a%2Fb', '/articles/a.b', '/articles/a/b'):
                    before = len(calls)
                    status, _, _ = send(port, proto, path)
                    assert status in (400, 404), (proto, path, status)
                    assert len(calls) == before
                for ident in good + source_bad + model_bad:
                    before = len(calls)
                    status, body, headers = send(port, proto, '/articles/' + ident)
                    assert status == (200 if ident in good else 502), (proto, ident, status, body[:200])
                    observed = calls[before:]
                    assert [c[0] for c in observed] == (['/article'] if ident in source_bad else ['/article', '/chat']), (ident, observed)
                    assert observed[0][1] == {'id': ident}
                    for _, _, received in observed:
                        assert not any(k.lower() in ('authorization', 'cookie', 'x-api-key') for k in received)
                    if ident not in source_bad:
                        text = {'source-max': 'x' * 400, 'source-utf': 'é' * 200}.get(ident, ident)
                        assert observed[1][1] == {'model': 'alpha', 'messages': [{'role': 'user', 'content': PREFIX + text}], 'stream': False, 'max_completion_tokens': 128}
                    if ident in good:
                        expected = {'model-max': 's' * 1024, 'model-utf': 'é' * 512, 'model-echo': ident}.get(ident, 'summary "é"')
                        assert json.loads(body) == {'id': ident, 'summary': expected}
                        if headers is not None:
                            assert {k.lower(): v for k, v in headers.items()}['cache-control'] == 'no-store'
                before = len(calls)
                assert send(port, proto, '/articles/hello', method='POST')[0] in (404, 405)
                assert len(calls) == before
        finally:
            proc.terminate()
            proc.wait(timeout=3)
        for name in ('ARTICLE_ENDPOINT', 'CHAT_ENDPOINT'):
            bad_env = dict(env)
            bad_env[name] = json.dumps(dict(json.loads(env[name]), serverName='wrong.invalid'))
            proc, port = start(bad_env)
            try:
                before = len(calls)
                status, _, _ = send(port, 'h1', '/articles/hello')
                assert status == 502
                assert [c[0] for c in calls[before:]] == ([] if name == 'ARTICLE_ENDPOINT' else ['/article'])
            finally:
                proc.terminate()
                proc.wait(timeout=3)
    finally:
        server.shutdown()
        server.server_close()


if __name__ == '__main__':
    main()
