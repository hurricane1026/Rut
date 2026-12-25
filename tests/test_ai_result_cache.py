#!/usr/bin/env python3
"""Public exact AI label cache with real Redis and local verified HTTPS."""
import argparse
import concurrent.futures
import hashlib
import http.client
import http.server
import json
import os
import pathlib
import re
import select
import socket
import socketserver
import ssl
import subprocess
import threading
import time
from types import SimpleNamespace

from auth_h2_fixture import request
from test_redis_commands import packet, read_value, real_redis

PREFIX = b'rut:classify:alpha:v1:'
INSTRUCTION = 'Classify: delivery or billing only. Input: '


def key(prompt):
    return PREFIX + hashlib.sha256(prompt.encode()).hexdigest().encode()


def main():
    parser = argparse.ArgumentParser()
    for arg in ('server', 'testdata', 'backend', 'opt'):
        parser.add_argument('--' + arg, required=True)
    args = parser.parse_args()
    calls, frames, errors = [], [], []
    mode, redis_port = ['normal'], [0]
    race = [None]
    race_lock = threading.Lock()
    race_index = [0]

    class Proxy(socketserver.StreamRequestHandler):
        def handle(self):
            try:
                frame = read_value(self.rfile)
                with socket.create_connection(('127.0.0.1', redis_port[0]), timeout=3) as conn, conn.makefile('rb') as stream:
                    conn.sendall(packet(frame))
                    result = read_value(stream)
                frames.append((frame, result))
                phase = 'write' if frame[-2] == b'put' else 'read'
                if mode[0] == phase + '-drop':
                    return
                if mode[0] == phase + '-bad':
                    wire = b'+OK\r\n'
                elif isinstance(result, int):
                    wire = b':' + str(result).encode() + b'\r\n'
                else:
                    wire = b'-ERR failure\r\n'
                self.wfile.write(wire)
            except (BrokenPipeError, ConnectionResetError):
                pass
            except Exception as error:
                errors.append(error)
                raise

    class ProxyServer(socketserver.ThreadingTCPServer):
        allow_reuse_address = True
        daemon_threads = True

    proxy = ProxyServer(('127.0.0.1', 0), Proxy)
    threading.Thread(target=proxy.serve_forever, daemon=True).start()

    class Provider(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            data = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
            calls.append((self.path, data, dict(self.headers)))
            prompt = data['messages'][0]['content'][len(INSTRUCTION):]
            setting = mode[0]
            if setting == 'race':
                with race_lock:
                    index = race_index[0]
                    race_index[0] += 1
                race[0].wait(timeout=5)
                label = 'delivery' if index == 0 else 'billing'
            else:
                label = 'billing' if any(x in prompt.split() for x in ('bill', 'payment', 'invoice', 'charge')) else 'delivery'
            if setting == 'badlabel':
                label = 'uncertain'
            if setting == 'delay':
                time.sleep(1.5)
            result = {'model': 'wrong' if setting == 'wrong' else 'alpha', 'choices': [{'finish_reason': 'stop', 'message': {'role': 'assistant', 'content': label}}]}
            if setting == 'tool':
                result['choices'][0]['message']['tool_calls'] = []
            if setting == 'extra':
                result['secret'] = 'value'
            body = json.dumps(result).encode()
            if setting == 'duplicate':
                body = body[:-1] + b',"model":"alpha"}'
            try:
                self.send_response(500 if setting == 'status' else 200)
                self.send_header('Content-Type', 'text/plain' if setting == 'media' else 'application/json')
                if setting == 'type-duplicate':
                    self.send_header('Content-Type', 'application/json')
                if setting == 'encoding':
                    self.send_header('Content-Encoding', 'gzip')
                headers = {'cookie': ('Set-Cookie', 'secret=x'), 'cookie2': ('Set-Cookie2', 'secret=x'),
                           'vary': ('Vary', 'Accept-Language'), 'age': ('Age', '1'),
                           'range': ('Content-Range', 'bytes 0-1/2'), 'trailer': ('Trailer', 'x'),
                           'connection': ('Connection', 'X-Secret'), 'proxy': ('Proxy-Connection', 'close'),
                           'auth': ('WWW-Authenticate', 'Basic'), 'proxyauth': ('Proxy-Authenticate', 'Basic'),
                           'authinfo': ('Authentication-Info', 'secret'), 'proxyauthinfo': ('Proxy-Authentication-Info', 'secret'),
                           'pragma-source': ('Pragma', 'no-cache'), 'surrogate': ('Surrogate-Control', 'no-store'),
                           'cdn': ('CDN-Cache-Control', 'no-store'), 'expires': ('Expires', 'Thu, 01 Jan 1970 00:00:00 GMT')}
                if setting in headers:
                    self.send_header(*headers[setting])
                if setting == 'dup-cache':
                    self.send_header('Cache-Control', 'public, max-age=2')
                self.send_header('Cache-Control', setting if setting in ('private', 'no-store') else 'public, max-age=2')
                self.send_header('Content-Length', str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError, ssl.SSLError):
                pass

        def log_message(self, *args):
            pass

    provider = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Provider)
    cert = os.path.abspath(os.path.join(args.testdata, 'localhost_cert.pem'))
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, os.path.join(args.testdata, 'localhost_key.pem'))
    provider.socket = context.wrap_socket(provider.socket, server_side=True)
    threading.Thread(target=provider.serve_forever, daemon=True).start()
    env = dict(os.environ, REDIS_ENDPOINT=json.dumps(dict(address='127.0.0.1', port=proxy.server_address[1])))
    for name, path in [('CHAT_ENDPOINT', '/chat'), ('MESSAGES_ENDPOINT', '/unused')]:
        env[name] = json.dumps(dict(address='127.0.0.1', port=provider.server_port, serverName='localhost', caFile=cert, path=path))

    def start(environment):
        proc = subprocess.Popen([args.server, '0', str(pathlib.Path(__file__).resolve().parent.parent / 'examples/ai-result-cache.rut'), '--backend', args.backend, '--opt', args.opt, '--shards', '2', '--no-pin', '--drain', '0', '--h2'], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=environment)
        output = ''
        for _ in range(30):
            if not select.select([proc.stdout], [], [], 90)[0]:
                proc.kill()
                raise RuntimeError('startup timeout ' + output)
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

    def send(port, proto, raw, path='/classify', headers=None):
        headers = headers if headers is not None else [('content-type', 'application/json')]
        if proto == 'h2':
            status, body = request(port, path, headers, raw, 'POST')
            return status, body, None
        conn = http.client.HTTPConnection('127.0.0.1', port, timeout=7)
        conn.putrequest('POST', path)
        for name, value in headers:
            conn.putheader(name, value)
        conn.putheader('Content-Length', str(len(raw)))
        conn.endheaders(raw)
        response = conn.getresponse()
        result = response.status, response.read(), dict(response.getheaders())
        conn.close()
        return result

    def run(port, proto, prompt, **kwargs):
        return send(port, proto, json.dumps({'prompt': prompt}).encode(), **kwargs)

    try:
        with real_redis(SimpleNamespace(tls=False)) as (port, command):
            redis_port[0] = port
            procs, ports = [], []
            try:
                for _ in range(2):
                    proc, listen_port = start(env)
                    procs.append(proc)
                    ports.append(listen_port)
                for proto in ('h1', 'h2'):
                    prompt = 'track parcel'
                    command(b'DEL', key(prompt), key('find package'), key('find invoice'))
                    before = len(calls)
                    status, body, headers = run(ports[0], proto, prompt)
                    assert status == 200 and json.loads(body) == {'label': 'delivery'}
                    assert len(calls) == before + 1
                    path, wire, received = calls[-1]
                    assert path == '/chat' and wire == {'model': 'alpha', 'messages': [{'role': 'user', 'content': INSTRUCTION + prompt}], 'stream': False, 'max_completion_tokens': 128}
                    assert not any(k.lower() in ('authorization', 'proxy-authorization', 'cookie', 'x-api-key') for k in received)
                    if headers is not None:
                        assert {k.lower(): v for k, v in headers.items()}['cache-control'] == 'no-store'
                    assert command(b'GET', key(prompt)) == b'delivery:track parcel'
                    assert 0 < command(b'PTTL', key(prompt)) <= 2000
                    deadline = command(b'PEXPIRETIME', key(prompt))
                    status, repeated, _ = send(ports[1], proto, b'{"prompt":"track \\u0070arcel"}')
                    assert status == 200 and repeated == body and len(calls) == before + 1
                    assert command(b'PEXPIRETIME', key(prompt)) == deadline
                    assert run(ports[0], proto, 'find package')[0] == 200
                    assert run(ports[1], proto, 'find invoice')[1] == b'{"label":"billing"}'
                    assert command(b'GET', key('find package')) == b'delivery:find package'
                    assert command(b'GET', key('find invoice')) == b'billing:find invoice'
                    assert len(calls) == before + 3
                    longest = 'ship send package parcel track find'
                    command(b'DEL', key(longest))
                    assert run(ports[0], proto, longest)[0] == 200
                    assert command(b'GET', key(longest)) == b'delivery:' + longest.encode()
                    if proto == 'h2':
                        command(b'DEL', key('send package'))
                        before_proxy = len(calls)
                        status, body, _ = run(ports[0], proto, 'send package', headers=[('content-type', 'application/json'), ('proxy-authorization', 'secret')])
                        assert status == 200 and len(calls) == before_proxy + 1
                        assert not any(k.lower() == 'proxy-authorization' for k in calls[-1][2])
                        assert run(ports[1], proto, 'send package')[1] == body and len(calls) == before_proxy + 1
                    before_calls, before_frames = len(calls), len(frames)
                    rejected = ('authorization', 'cookie', 'x-api-key', 'cache-control', 'pragma', 'range')
                    if proto == 'h1':
                        rejected += ('proxy-authorization',)
                    for header in rejected:
                        status = run(ports[0], proto, prompt, headers=[('content-type', 'application/json'), (header, 'x')])[0]
                        assert status == 400, (proto, header, status)
                    assert run(ports[0], proto, prompt, path='/classify?x=1')[0] == 400
                    for headers in ([('content-type', 'application/json; charset=utf-8')], [('content-type', 'application/json'), ('content-type', 'application/json')], [('content-type', 'application/json'), ('content-encoding', 'gzip')]):
                        assert run(ports[0], proto, prompt, headers=headers)[0] == 415
                    for raw in (b'{', b'{"prompt":"ship","prompt":"bill"}', b'{"prompt":3}', b'{"prompt":"ship","extra":1}', b'{"prompt":""}', b'{"prompt":"Ship"}', b'{"prompt":"ship  parcel"}', b'{"prompt":"ship parcel ship parcel ship parcel ship"}', b'{"prompt":"alice@example.com"}'):
                        assert send(ports[0], proto, raw)[0] in (400, 422)
                    assert send(ports[0], proto, b'x' * 2049)[0] == 413
                    assert len(calls) == before_calls and len(frames) == before_frames
                    for setting in ('private', 'no-store', 'vary', 'cookie', 'cookie2', 'age', 'range', 'trailer', 'connection', 'proxy', 'auth', 'proxyauth', 'authinfo', 'proxyauthinfo', 'pragma-source', 'surrogate', 'cdn', 'expires', 'dup-cache', 'badlabel', 'wrong', 'tool', 'extra', 'duplicate', 'status', 'media', 'type-duplicate', 'encoding', 'delay'):
                        command(b'DEL', key('track payment'))
                        mode[0] = setting
                        status, body, _ = run(ports[0], proto, 'track payment')
                        assert status == 502, (setting, status, body)
                        assert command(b'GET', key('track payment')) is None
                    mode[0] = 'normal'
                    for value, ttl in [(b'invalid', b'1500'), (b'delivery:find package', b'1500'), (b'bad:track parcel', b'1500'), (b'delivery:track parcel', None), (b'delivery:track parcel', b'12000')]:
                        command(b'SET', key(prompt), value)
                        if ttl:
                            command(b'PEXPIRE', key(prompt), ttl)
                        before = len(calls)
                        assert run(ports[0], proto, prompt)[0] == 503 and len(calls) == before
                        assert command(b'GET', key(prompt)) == value
                    command(b'DEL', key(prompt))
                    command(b'LPUSH', key(prompt), b'x')
                    before = len(calls)
                    assert run(ports[0], proto, prompt)[0] == 503 and len(calls) == before
                prompt = 'ship track'
                alternate = b'rut:classify:alpha:v2:' + hashlib.sha256(prompt.encode()).hexdigest().encode()
                command(b'DEL', key(prompt), alternate)
                command(b'SET', alternate, b'billing:ship track', b'PX', b'2000')
                before = len(calls)
                assert run(ports[0], 'h1', prompt)[1] == b'{"label":"delivery"}'
                assert len(calls) == before + 1 and command(b'GET', key(prompt)) == b'delivery:ship track'
                prompt = 'ship parcel'
                command(b'DEL', key(prompt))
                before = len(calls)
                assert run(ports[0], 'h1', prompt)[0] == 200
                assert 0 < command(b'PTTL', key(prompt)) <= 2000
                time.sleep(2.1)
                assert command(b'GET', key(prompt)) is None
                assert run(ports[1], 'h2', prompt)[0] == 200 and len(calls) == before + 2
                prompt = 'find ship'
                command(b'DEL', key(prompt))
                race[0] = threading.Barrier(2)
                race_index[0] = 0
                mode[0] = 'race'
                before = len(calls)
                with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                    a = pool.submit(run, ports[0], 'h1', prompt)
                    b = pool.submit(run, ports[1], 'h2', prompt)
                    results = [a.result(), b.result()]
                mode[0] = 'normal'
                assert [r[0] for r in results] == [200, 200] and len(calls) == before + 2
                labels = {json.loads(result[1])['label'] for result in results}
                assert labels == {'billing', 'delivery'}
                winner = command(b'GET', key(prompt))
                assert winner in (b'delivery:find ship', b'billing:find ship')
                assert json.loads(run(ports[0], 'h1', prompt)[1])['label'].encode() == winner.split(b':')[0]
                assert len(calls) == before + 2
                for setting in ('read-bad', 'read-drop', 'write-bad', 'write-drop'):
                    prompt = 'bill track'
                    command(b'DEL', key(prompt))
                    mode[0] = setting
                    before_calls, before_frames = len(calls), len(frames)
                    status, body, _ = run(ports[0], 'h1', prompt)
                    assert status == 503 and b'label' not in body
                    assert len(calls) == before_calls + (setting.startswith('write'))
                    assert len(frames) == before_frames + (2 if setting.startswith('write') else 1)
                    if setting.startswith('write'):
                        assert command(b'GET', key(prompt)) is not None
                mode[0] = 'normal'
                assert not errors, errors
            finally:
                for proc in procs:
                    proc.terminate()
                    proc.wait(timeout=5)
            prompt = 'send invoice'
            command(b'DEL', key(prompt))
            bad_env = dict(env)
            bad_env['CHAT_ENDPOINT'] = json.dumps(dict(json.loads(env['CHAT_ENDPOINT']), serverName='wrong.invalid'))
            proc, listen_port = start(bad_env)
            try:
                before = len(calls)
                assert run(listen_port, 'h1', prompt)[0] == 502
                assert len(calls) == before and command(b'GET', key(prompt)) is None
            finally:
                proc.terminate()
                proc.wait(timeout=5)
    finally:
        provider.shutdown()
        provider.server_close()
        proxy.shutdown()
        proxy.server_close()


if __name__ == '__main__':
    main()
