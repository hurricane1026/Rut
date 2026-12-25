#!/usr/bin/env python3
"""Shared conservative output budget against real Redis and local HTTPS."""
import argparse
import concurrent.futures
import http.client
import http.server
import json
import os
import pathlib
import re
import select
import socket
import ssl
import subprocess
import threading
import time
from types import SimpleNamespace

from auth_h2_fixture import request
from test_redis_commands import read_value, real_redis

KEY = b'rut:example:token:v1'


def main():
    parser = argparse.ArgumentParser()
    for arg in ('server', 'testdata', 'backend', 'opt'):
        parser.add_argument('--' + arg, required=True)
    args = parser.parse_args()
    calls = []
    arrived = threading.Event()

    class Provider(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
            calls.append((self.path, body, dict(self.headers)))
            prompt = body['messages'][0]['content']
            arrived.set()
            if prompt == 'delay' or prompt == 'disconnect':
                time.sleep(1.5)
            result = {'model': 'alpha', 'choices': [{'finish_reason': 'stop', 'message': {'role': 'assistant', 'content': 'answer'}}]}
            if prompt == 'wrong':
                result['model'] = 'wrong'
            raw = json.dumps(result).encode()
            try:
                self.send_response(500 if prompt == 'fail' else 200)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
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
    env = dict(os.environ)
    for name, path in [('CHAT_ENDPOINT', '/chat'), ('MESSAGES_ENDPOINT', '/unused')]:
        env[name] = json.dumps(dict(address='127.0.0.1', port=provider.server_port, serverName='localhost', caFile=cert, path=path))

    def start(redis_port):
        environment = dict(env, TOKEN_REDIS_ENDPOINT=json.dumps(dict(address='127.0.0.1', port=redis_port)))
        proc = subprocess.Popen([args.server, '0', str(pathlib.Path(__file__).resolve().parent.parent / 'examples/ai-token-quota.rut'), '--backend', args.backend, '--opt', args.opt, '--shards', '2', '--no-pin', '--drain', '0', '--h2'], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=environment)
        output = ''
        for _ in range(30):
            if not select.select([proc.stdout], [], [], 45)[0]:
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

    def stop(proc):
        proc.terminate()
        proc.wait(timeout=5)

    def send(port, proto, raw, path='/generate', headers=None):
        headers = headers if headers is not None else [('content-type', 'application/json'), ('authorization', 'Bearer secret'), ('cookie', 'secret'), ('x-api-key', 'secret')]
        if proto == 'h2':
            return request(port, path, headers, raw, 'POST')
        conn = http.client.HTTPConnection('127.0.0.1', port, timeout=7)
        conn.putrequest('POST', path)
        for name, value in headers:
            conn.putheader(name, value)
        conn.putheader('Content-Length', str(len(raw)))
        conn.endheaders(raw)
        response = conn.getresponse()
        result = response.status, response.read()
        conn.close()
        return result

    def doc(prompt, cap):
        return json.dumps({'prompt': prompt, 'maxTokens': cap}, ensure_ascii=False).encode()

    try:
        with real_redis(SimpleNamespace(tls=False)) as (redis_port, command):
            procs = []
            try:
                ports = []
                for _ in range(2):
                    proc, port = start(redis_port)
                    procs.append(proc)
                    ports.append(port)
                for proto in ('h1', 'h2'):
                    command(b'DEL', KEY)
                    invalid = [b'{', b'{"prompt":"x","maxTokens":32,"maxTokens":128}',
                               b'{"prompt":"x","maxTokens":"32"}', b'{"prompt":"x","maxTokens":true}',
                               b'{"prompt":"x","maxTokens":32.0}', b'{"prompt":"x","maxTokens":32e0}',
                               b'{"prompt":"x","maxTokens":4294967328}', b'{"prompt":"x","maxTokens":64}',
                               b'{"prompt":"x","maxTokens":32,"extra":1}', doc('', 32), doc('x' * 513, 32)]
                    for raw in invalid:
                        before = len(calls)
                        assert send(ports[0], proto, raw)[0] in (400, 422)
                        assert len(calls) == before and command(b'GET', KEY) is None
                    before = len(calls)
                    assert send(ports[0], proto, b'x' * 2049)[0] == 413
                    assert len(calls) == before and command(b'GET', KEY) is None
                    for path, headers in [('/generate?x=1', None), ('/generate', [('content-type', 'application/json; charset=utf-8')]),
                                          ('/generate', [('content-type', 'application/json'), ('content-type', 'application/json')]),
                                          ('/generate', [('content-type', 'application/json'), ('content-encoding', 'gzip')])]:
                        before = len(calls)
                        assert send(ports[0], proto, doc('x', 32), path, headers)[0] == 415
                        assert len(calls) == before and command(b'GET', KEY) is None
                    for index, cap in ((0, 32), (1, 128)):
                        before = len(calls)
                        status, body = send(ports[index], proto, doc('hi "世界"', cap))
                        assert status == 200 and json.loads(body) == {'model': 'chat', 'text': 'answer'}
                        assert len(calls) == before + 1
                        path, wire, received = calls[-1]
                        assert path == '/chat' and wire == {'model': 'alpha', 'messages': [{'role': 'user', 'content': 'hi "世界"'}], 'stream': False, 'max_completion_tokens': cap}
                        assert type(wire['max_completion_tokens']) is int
                        assert not any(k.lower() in ('authorization', 'cookie', 'x-api-key') for k in received)
                        if index == 0:
                            ttl = command(b'PTTL', KEY)
                            deadline = command(b'PEXPIRETIME', KEY)
                            assert 58000 < ttl <= 60000
                    assert command(b'GET', KEY) == b'160'
                    before = len(calls)
                    assert send(ports[1], proto, doc('x', 128))[0] == 429
                    assert len(calls) == before and command(b'GET', KEY) == b'160'
                    assert send(ports[0], proto, doc('fail', 32))[0] == 502
                    assert command(b'GET', KEY) == b'192'
                    assert send(ports[1], proto, doc('x', 32))[0] == 429
                    assert command(b'PEXPIRETIME', KEY) == deadline
                    for value, ttl in [(b'0', 60000), (b'01', 60000), (b'33', 60000), (b'224', 60000), (b'32', None), (b'32', 120000)]:
                        command(b'SET', KEY, value)
                        if ttl is not None:
                            command(b'PEXPIRE', KEY, str(ttl).encode())
                        before = len(calls)
                        assert send(ports[0], proto, doc('x', 32))[0] == 503
                        assert command(b'GET', KEY) == value and len(calls) == before
                    command(b'DEL', KEY)
                    command(b'LPUSH', KEY, b'x')
                    before = len(calls)
                    assert send(ports[0], proto, doc('x', 32))[0] == 503 and len(calls) == before
                    command(b'DEL', KEY)
                    before = len(calls)
                    status, _ = send(ports[0], proto, doc('wrong', 32))
                    assert status == 502 and command(b'GET', KEY) == b'32' and len(calls) == before + 1
                    status, _ = send(ports[1], proto, doc('delay', 32))
                    assert status == 502 and command(b'GET', KEY) == b'64'
                command(b'DEL', KEY)
                barrier = threading.Barrier(12)
                before = len(calls)
                def concurrent_send(index):
                    barrier.wait()
                    return send(ports[index % 2], 'h2' if index % 2 else 'h1', doc('parallel', 32))[0]
                with concurrent.futures.ThreadPoolExecutor(max_workers=12) as pool:
                    statuses = list(pool.map(concurrent_send, range(12)))
                assert statuses.count(200) == 6 and statuses.count(429) == 6, statuses
                assert command(b'GET', KEY) == b'192' and len(calls) == before + 6
                assert command(b'PEXPIRE', KEY, b'100') == 1
                time.sleep(.2)
                barrier = threading.Barrier(4)
                with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
                    statuses = list(pool.map(concurrent_send, range(4)))
                assert statuses == [200] * 4 and command(b'GET', KEY) == b'128'
                command(b'DEL', KEY)
                arrived.clear()
                raw = doc('disconnect', 32)
                sock = socket.create_connection(('127.0.0.1', ports[0]), timeout=5)
                sock.sendall(b'POST /generate HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: ' + str(len(raw)).encode() + b'\r\n\r\n' + raw)
                assert arrived.wait(5)
                sock.close()
                assert command(b'GET', KEY) == b'32'
                time.sleep(1.6)
                assert command(b'GET', KEY) == b'32'
            finally:
                for proc in procs:
                    stop(proc)
            probe = socket.socket()
            probe.bind(('127.0.0.1', 0))
            unused_port = probe.getsockname()[1]
            probe.close()
            proc, port = start(unused_port)
            try:
                before = len(calls)
                assert send(port, 'h1', doc('x', 32))[0] == 503 and len(calls) == before
            finally:
                stop(proc)
            fake = socket.socket()
            fake.bind(('127.0.0.1', 0))
            fake.listen()
            proc, port = start(fake.getsockname()[1])
            fake.settimeout(15)
            def fake_redis():
                for reply in (b':2\r\n', b'-ERR denied\r\n', b''):
                    conn, _ = fake.accept()
                    with conn, conn.makefile('rb') as stream:
                        conn.settimeout(5)
                        request_frame = read_value(stream)
                        assert len(request_frame) == 6
                        assert request_frame[0] == b'EVAL' and request_frame[1]
                        assert request_frame[2:] == [b'1', KEY, b'32', b'60000']
                        if reply:
                            conn.sendall(reply)
            try:
                with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
                    future = pool.submit(fake_redis)
                    for _ in range(3):
                        before = len(calls)
                        assert send(port, 'h1', doc('x', 32))[0] == 503
                        assert len(calls) == before
                    future.result(timeout=20)
            finally:
                fake.close()
                stop(proc)
    finally:
        provider.shutdown()
        provider.server_close()


if __name__ == '__main__':
    main()
