#!/usr/bin/env python3
"""Fixed AI proxy contract over local verified HTTPS fixtures."""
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
    """Fixed AI proxy contract over local verified HTTPS fixtures."""
    parser = argparse.ArgumentParser()
    parser.add_argument('--server', required=True)
    parser.add_argument('--testdata', required=True)
    parser.add_argument('--backend', required=True)
    parser.add_argument('--opt', required=True)
    args = parser.parse_args()
    calls = []

    class H(http.server.BaseHTTPRequestHandler):

        def do_POST(self):
            data = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
            calls.append((self.path, data, dict(self.headers)))
            chat = self.path == '/chat'
            text = data['messages'][0]['content'] if 'messages' in data else 'demo'
            answer = text if len(text) < 500 else 'long'
            if text == 'output1024':
                answer = 'a' * 1022
            if text == 'output1025':
                answer = 'a' * 1023
            if text == 'utf1024':
                answer = 'é' * 511
            if text == 'utf1025':
                answer = 'é' * 511 + 'x'
            if chat:
                resp = dict(model='alpha', choices=[dict(finish_reason='stop', message=dict(role='assistant', content=answer + '-a'))])
            else:
                resp = dict(model='beta', stop_reason='end_turn', role='assistant', content=[dict(type='text', text=answer + '-b')])
            if text == 'error':
                resp['error'] = {}
            if text == 'refusal' and chat:
                resp['choices'][0]['message']['refusal'] = 'no'
            if text == 'tool' and chat:
                resp['choices'][0]['message']['tool_calls'] = []
            if text == 'wrong':
                resp['model'] = 'unexpected'
            if text == 'extra':
                resp['choices' if chat else 'content'].append({})
            if text == 'limit':
                if chat:
                    resp['choices'][0]['finish_reason'] = 'length'
                else:
                    resp['stop_reason'] = 'length'
            if text == 'delay':
                time.sleep(1.5)
            body = json.dumps(resp, ensure_ascii=False).encode()
            if text == 'duplicate':
                body = body[:-1] + b',"model":"alpha"}'
            self.send_response(200 if text != 'failure' else 500)
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Content-Type', 'text/plain' if text == 'type' else 'application/json')
            if text == 'duplicate-type':
                self.send_header('Content-Type', 'application/json')
            if text == 'encoding':
                self.send_header('Content-Encoding', 'gzip')
            if text == 'connection':
                self.send_header('Connection', 'X-Secret')
            self.end_headers()
            try:
                self.wfile.write(body)
            except (BrokenPipeError, ssl.SSLError):
                pass

        def log_message(self, *args):
            pass
    s = http.server.HTTPServer(('127.0.0.1', 0), H)
    crt = os.path.abspath(os.path.join(args.testdata, 'localhost_cert.pem'))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(crt, os.path.join(args.testdata, 'localhost_key.pem'))
    s.socket = ctx.wrap_socket(s.socket, server_side=True)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    try:
        for env, path in [('CHAT_ENDPOINT', '/chat'), ('MESSAGES_ENDPOINT', '/messages')]:
            os.environ[env] = json.dumps(dict(address='127.0.0.1', port=s.server_port, serverName='localhost', caFile=crt, path=path))
        b = args.backend
        opt = args.opt
        p = subprocess.Popen([args.server, '0', str(pathlib.Path(__file__).resolve().parent.parent / 'examples/ai-proxy.rut'), '--backend', b, '--opt', opt, '--shards', '1', '--no-pin', '--drain', '0', '--h2'], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        try:
            line = ''
            for _ in range(30):
                if not select.select([p.stdout], [], [], 45)[0]:
                    raise RuntimeError('timeout')
                line += os.read(p.stdout.fileno(), 2048).decode()
                m = re.search('Listening on port ([0-9]+) with', line)
                if m:
                    break
                if 'io_uring is unavailable' in line:
                    raise SystemExit(77)
                if 'fail' in line:
                    raise RuntimeError(line)
            port = int(m[1])
            for proto in ['h1', 'h2']:
                for raw in (b'{', b'{"model":"chat","model":"messages","prompt":"x"}',
                            b'{"model":"chat","prompt":7}'):
                    before = len(calls)
                    if proto == 'h1':
                        c = http.client.HTTPConnection('127.0.0.1', port, timeout=3)
                        c.request('POST', '/generate', raw, {'Content-Type': 'application/json'})
                        response = c.getresponse()
                        status = response.status
                        response.read()
                        c.close()
                    else:
                        status, _ = request(port, '/generate', [('content-type', 'application/json')], raw, 'POST')
                    assert status in (400, 422)
                    assert len(calls) == before
            for proto in ['h1', 'h2']:
                for model in ['chat', 'messages']:
                    for v in ['text "ü"', 'wrong', 'extra', 'limit', 'failure', 'error', 'refusal', 'tool', 'type', 'duplicate-type', 'encoding', 'connection', 'duplicate', 'delay', 'output1024', 'output1025', 'utf1024', 'utf1025', '', 512 * 'a', 513 * 'a', 'unknown', 'stream']:
                        doc = dict(model=model, prompt=v)
                        if v == 'unknown':
                            doc['model'] = 'other'
                        if v == 'stream':
                            doc['stream'] = True
                        data = json.dumps(doc).encode()
                        headers = {'Content-Type': 'application/json', 'Authorization': 'Bearer ignored', 'Cookie': 'secret', 'X-API-Key': 'secret'}
                        before = len(calls)
                        if proto == 'h1':
                            c = http.client.HTTPConnection('127.0.0.1', port, timeout=3)
                            c.request('POST', '/generate', data, headers)
                            r = c.getresponse()
                            status, out = (r.status, r.read())
                            c.close()
                        else:
                            status, out = request(port, '/generate', [(k.lower(), v) for k, v in headers.items()], data, 'POST')
                        expected = 422 if not v or len(v) > 512 or v in ('unknown', 'stream') else 502 if v in ('wrong', 'extra', 'limit', 'failure', 'error', 'type', 'duplicate-type', 'encoding', 'connection', 'duplicate', 'delay', 'output1025', 'utf1025') or (model == 'chat' and v in ('refusal', 'tool')) else 200
                        assert status == expected, (b, opt, proto, model, v[:15], status, out[:120])
                        assert len(calls) == before + (expected != 422)
                        if expected != 422:
                            path, wire, headers_received = calls[-1]
                            assert path == '/' + model and (not any((k.lower() in ('authorization', 'cookie', 'x-api-key') for k in headers_received)))
                            assert wire == {'model': 'alpha' if model == 'chat' else 'beta', 'messages': [dict(role='user', content=v)], 'stream': False, 'max_completion_tokens' if model == 'chat' else 'max_tokens': 128}, wire
                        if status == 200:
                            expected_text = ('a' * 1022 if v == 'output1024' else 'é' * 511 if v == 'utf1024' else v if len(v) < 500 else 'long') + ('-a' if model == 'chat' else '-b')
                            assert json.loads(out) == dict(model=model, text=expected_text)
                    print(b, opt, proto, model, 'ok')
        finally:
            p.terminate()
            p.wait(timeout=3)
        before = len(calls)
        bad = json.loads(os.environ['CHAT_ENDPOINT'])
        bad['serverName'] = 'wrong.invalid'
        environment = dict(os.environ, CHAT_ENDPOINT=json.dumps(bad))
        p = subprocess.Popen([args.server, '0', str(pathlib.Path(__file__).resolve().parent.parent / 'examples/ai-proxy.rut'), '--backend', args.backend, '--opt', args.opt, '--shards', '1', '--no-pin', '--drain', '0'], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=environment)
        try:
            line = ''
            for _ in range(30):
                if not select.select([p.stdout], [], [], 30)[0]:
                    raise RuntimeError('startup timeout ' + line)
                line += os.read(p.stdout.fileno(), 2048).decode()
                m = re.search('Listening on port ([0-9]+) with', line)
                if m:
                    break
                if 'fail' in line:
                    raise RuntimeError(line)
            c = http.client.HTTPConnection('127.0.0.1', int(m[1]), timeout=5)
            c.request('POST', '/generate', json.dumps(dict(model='chat', prompt='hello')), {'Content-Type': 'application/json'})
            r = c.getresponse()
            assert r.status == 502
            r.read()
            c.close()
            assert len(calls) == before
        finally:
            p.terminate()
            p.wait(timeout=3)
    finally:
        s.shutdown()
        s.server_close()
if __name__ == '__main__':
    main()
