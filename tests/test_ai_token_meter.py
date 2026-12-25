#!/usr/bin/env python3
"""Fixed shared output metering against real Redis and local TLS."""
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
import socketserver
import ssl
import subprocess
import threading
import time
from types import SimpleNamespace

from auth_h2_fixture import request
from test_redis_commands import packet, read_value, real_redis

KEY = b'rut:example:tokens:v1'


def main():
    parser = argparse.ArgumentParser()
    for arg in ('server', 'testdata', 'backend', 'opt'):
        parser.add_argument('--' + arg, required=True)
    args = parser.parse_args()
    calls, records, errors = [], [], []
    mode = ['normal']
    entered, release = threading.Event(), threading.Event()
    redis_port = [0]

    class Proxy(socketserver.StreamRequestHandler):
        def handle(self):
            try:
                frame = read_value(self.rfile)
                with socket.create_connection(('127.0.0.1', redis_port[0]), timeout=3) as conn, conn.makefile('rb') as stream:
                    conn.sendall(packet(frame))
                    reply = read_value(stream)
                records.append((frame, reply))
                phase = 'hold' if frame[-1] == b'hold' else 'settle'
                setting = mode[0]
                if setting == phase + '-drop':
                    return
                if setting == phase + '-bad':
                    wire = b'+OK\r\n'
                elif isinstance(reply, int):
                    wire = b':' + str(reply).encode() + b'\r\n'
                else:
                    wire = b'-ERR invalid\r\n'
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
            prompt = data['messages'][0]['content']
            if prompt == 'block':
                entered.set()
                release.wait(5)
            if prompt == 'delay':
                time.sleep(1.5)
            result = {'model': 'alpha', 'choices': [{'finish_reason': 'stop', 'message': {'role': 'assistant', 'content': 'answer'}}]}
            usage = {'prompt_tokens': 12, 'completion_tokens': 32, 'total_tokens': 44}
            changes = {'mismatch': {'total_tokens': 43}, 'float': {'completion_tokens': 32.0},
                       'string': {'completion_tokens': '32'}, 'zero': {'completion_tokens': 0, 'total_tokens': 12},
                       'over': {'completion_tokens': 129, 'total_tokens': 141}, 'extra': {'other': 1},
                       'max': {'completion_tokens': 128, 'total_tokens': 140},
                       'prompt-max': {'prompt_tokens': 4096, 'total_tokens': 4128},
                       'prompt-over': {'prompt_tokens': 4097, 'total_tokens': 4129}}
            usage.update(changes.get(prompt, {}))
            if prompt == 'wrong':
                result['model'] = 'wrong'
            if prompt == 'tool':
                result['choices'][0]['message']['tool_calls'] = []
            if prompt != 'missing':
                result['usage'] = usage
            body = json.dumps(result).encode()
            if prompt == 'duplicate':
                body = body[:-1] + b',"usage":{}}'
            try:
                self.send_response(500 if prompt == 'fail' else 200)
                self.send_header('Content-Type', 'text/plain' if prompt == 'media' else 'application/json')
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
    env = dict(os.environ, TOKEN_REDIS_ENDPOINT=json.dumps(dict(address='127.0.0.1', port=proxy.server_address[1])))
    for name, path in [('CHAT_ENDPOINT', '/chat'), ('MESSAGES_ENDPOINT', '/unused')]:
        env[name] = json.dumps(dict(address='127.0.0.1', port=provider.server_port, serverName='localhost', caFile=cert, path=path))

    def start(environment):
        proc = subprocess.Popen([args.server, '0', str(pathlib.Path(__file__).resolve().parent.parent / 'examples/ai-token-meter.rut'), '--backend', args.backend, '--opt', args.opt, '--shards', '2', '--no-pin', '--drain', '0', '--h2'], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=environment)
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

    def send(port, proto, raw, path='/generate', headers=None):
        headers = headers if headers is not None else [('content-type', 'application/json'), ('authorization', 'Bearer secret'), ('cookie', 'secret'), ('x-api-key', 'secret')]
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

    def doc(prompt):
        return json.dumps({'prompt': prompt}, ensure_ascii=False).encode()

    try:
        with real_redis(SimpleNamespace(tls=False)) as (port, command):
            redis_port[0] = port
            procs, ports = [], []
            def clear():
                command(b'DEL', KEY)
                calls.clear()
                records.clear()
            def state():
                return sorted(command(b'HVALS', KEY))
            try:
                for _ in range(2):
                    proc, listen_port = start(env)
                    procs.append(proc)
                    ports.append(listen_port)
                for proto in ('h1', 'h2'):
                    clear()
                    for raw in (b'{', b'{"prompt":"a","prompt":"b"}', b'{"prompt":7}', b'{"prompt":"a","extra":1}', doc(''), doc('x' * 513)):
                        assert send(ports[0], proto, raw)[0] in (400, 422)
                        assert not calls and not records and command(b'EXISTS', KEY) == 0
                    assert send(ports[0], proto, b'x' * 2049)[0] == 413
                    for path, headers in [('/generate?x=1', None), ('/generate', [('content-type', 'application/json; charset=utf-8')]),
                                          ('/generate', [('content-type', 'application/json'), ('content-type', 'application/json')]),
                                          ('/generate', [('content-type', 'application/json'), ('content-encoding', 'gzip')])]:
                        assert send(ports[0], proto, doc('x'), path, headers)[0] == 415
                        assert not calls and not records and command(b'EXISTS', KEY) == 0
                    status, body, headers = send(ports[0], proto, doc('hello "世界"'))
                    assert status == 200 and json.loads(body) == {'model': 'chat', 'text': 'answer'}
                    if headers is not None:
                        assert {k.lower(): v for k, v in headers.items()}['cache-control'] == 'no-store'
                    assert state() == [b'12:32'] and len(records) == 2
                    ttl = command(b'PTTL', KEY)
                    deadline = command(b'PEXPIRETIME', KEY)
                    assert 58000 < ttl <= 60000
                    path, wire, received = calls[0]
                    assert path == '/chat' and wire == {'model': 'alpha', 'messages': [{'role': 'user', 'content': 'hello "世界"'}], 'stream': False, 'max_completion_tokens': 128}
                    assert not any(k.lower() in ('authorization', 'cookie', 'x-api-key') for k in received)
                    frames = [frame for frame, _ in records]
                    for frame in frames:
                        assert frame[0] == b'EVAL' and frame[2] == b'1' and frame[3] == KEY
                        assert re.fullmatch(rb'[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}', frame[4])
                        assert command(*frame)[0] == 'error'
                    assert state() == [b'12:32']
                    assert send(ports[1], proto, doc('max'))[0] == 200
                    assert state() == [b'12:128', b'12:32']
                    before = len(calls)
                    assert send(ports[0], proto, doc('x'))[0] == 429
                    assert len(calls) == before and command(b'PEXPIRETIME', KEY) == deadline
                    for prompt in ('mismatch', 'float', 'string', 'zero', 'over', 'prompt-over', 'extra', 'missing', 'wrong', 'tool', 'duplicate', 'fail', 'media', 'delay'):
                        clear()
                        status, out, _ = send(ports[1], proto, doc(prompt))
                        assert status == 502 and b'answer' not in out, (prompt, status, out)
                        assert state() == [b'hold'] and len(records) == 1 and len(calls) == 1
                    clear()
                    assert send(ports[0], proto, doc('prompt-max'))[0] == 200
                    assert state() == [b'4096:32']
                for setting in ('hold-bad', 'hold-drop', 'settle-bad', 'settle-drop'):
                    clear()
                    mode[0] = setting
                    status, out, _ = send(ports[0], 'h1', doc('x'))
                    assert status == 503 and b'answer' not in out
                    assert state() == ([b'hold'] if setting.startswith('hold') else [b'12:32'])
                    assert len(records) == (1 if setting.startswith('hold') else 2)
                    assert len(calls) == (0 if setting.startswith('hold') else 1)
                mode[0] = 'normal'
                clear()
                entered.clear()
                release.clear()
                with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
                    futures = [pool.submit(send, ports[i % 2], 'h2' if i >= 3 else 'h1', doc('block')) for i in range(6)]
                    assert entered.wait(5)
                    until = time.monotonic() + 2
                    while len(records) < 6 and time.monotonic() < until:
                        time.sleep(.01)
                    assert len(records) == 6 and state() == [b'hold', b'hold']
                    release.set()
                    statuses = [future.result()[0] for future in futures]
                assert statuses.count(200) == 2 and statuses.count(429) == 4
                assert state() == [b'12:32', b'12:32'] and len(calls) == 2
                clear()
                entered.clear()
                release.clear()
                with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
                    late = pool.submit(send, ports[1], 'h2', doc('block'))
                    assert entered.wait(5) and state() == [b'hold']
                    assert command(b'PEXPIRE', KEY, b'30') == 1
                    time.sleep(.08)
                    assert send(ports[0], 'h1', doc('x'))[0] == 200
                    current = command(b'HGETALL', KEY)
                    release.set()
                    status, out, _ = late.result()
                    assert status == 503 and b'answer' not in out and command(b'HGETALL', KEY) == current
                clear()
                for i in range(128):
                    ident = ('%08x-0000-4000-8000-000000000000' % i).encode()
                    assert command(b'HSET', KEY, ident, b'1:1') == 1
                command(b'PEXPIRE', KEY, b'60000')
                assert send(ports[0], 'h1', doc('x'))[0] == 200 and len(state()) == 129
                assert send(ports[1], 'h2', doc('x'))[0] == 429
                command(b'HSET', KEY, b'extra', b'hold')
                before = len(calls)
                assert send(ports[0], 'h1', doc('x'))[0] == 503 and len(calls) == before
                valid_id = b'00000000-0000-4000-8000-000000000000'
                for value, ttl in ((b'hold', None), (b'hold', 120000), (b'0:1', 60000),
                                   (b'01:1', 60000), (b'1:129', 60000), (b'4097:1', 60000)):
                    clear()
                    command(b'HSET', KEY, valid_id, value)
                    if ttl is not None:
                        command(b'PEXPIRE', KEY, str(ttl).encode())
                    assert send(ports[0], 'h1', doc('x'))[0] == 503 and not calls
                    assert state() == [value]
                clear()
                for i in range(3):
                    ident = ('%08x-0000-4000-8000-000000000000' % i).encode()
                    command(b'HSET', KEY, ident, b'hold')
                command(b'PEXPIRE', KEY, b'60000')
                assert send(ports[0], 'h1', doc('x'))[0] == 503 and not calls
                assert state() == [b'hold'] * 3
                for bad in (b'0' * 36, b'00000000-0000-1000-8000-000000000000', b'00000000-0000-4000-0000-000000000000'):
                    clear()
                    command(b'HSET', KEY, bad, b'1:1')
                    command(b'PEXPIRE', KEY, b'60000')
                    assert send(ports[0], 'h1', doc('x'))[0] == 503 and not calls
                clear()
                entered.clear()
                release.clear()
                raw = doc('block')
                downstream = socket.create_connection(('127.0.0.1', ports[0]), timeout=5)
                downstream.sendall(b'POST /generate HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: ' + str(len(raw)).encode() + b'\r\n\r\n' + raw)
                assert entered.wait(5) and state() == [b'hold']
                downstream.close()
                release.set()
                time.sleep(.3)
                assert state() in ([b'hold'], [b'12:32'])
                assert len(calls) == 1
                assert not errors, errors
            finally:
                release.set()
                for proc in procs:
                    proc.terminate()
                    proc.wait(timeout=5)
            clear()
            bad_env = dict(env)
            bad_env['CHAT_ENDPOINT'] = json.dumps(dict(json.loads(env['CHAT_ENDPOINT']), serverName='wrong.invalid'))
            proc, port = start(bad_env)
            try:
                status, out, _ = send(port, 'h1', doc('x'))
                assert status == 502 and b'answer' not in out
                assert state() == [b'hold'] and len(records) == 1 and not calls
            finally:
                proc.terminate()
                proc.wait(timeout=5)
    finally:
        release.set()
        provider.shutdown()
        provider.server_close()
        proxy.shutdown()
        proxy.server_close()


if __name__ == '__main__':
    main()
