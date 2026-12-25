#!/usr/bin/env python3
"""Fixed public availability cache with a TLS origin and RESP2 peer."""
import argparse
import contextlib
import http.client
import http.server
import json
import os
from pathlib import Path
import re
import socket
import ssl
import subprocess
import tempfile
import threading
import time

from test_redis_commands import Fixture, read_value, real_redis

KEY = b'rut:example:availability:v1'


class RedisPeer(Fixture):
    def __init__(self):
        self.get_reply = b'$-1\r\n'
        self.set_reply = b'+OK\r\n'
        self.get_mode = 'whole'
        self.set_mode = 'whole'
        super().__init__()

    def serve(self, connection):
        try:
            with connection, connection.makefile('rb') as stream:
                command = read_value(stream)
                self.observed.append(command)
                if command == [b'GET', KEY]:
                    reply, mode = self.get_reply, self.get_mode
                elif command[:2] == [b'SET', KEY]:
                    assert command[2] in (b'open', b'closed')
                    assert command[3:] == [b'NX', b'EX', b'2'], command
                    reply, mode = self.set_reply, self.set_mode
                else:
                    raise AssertionError(command)
                if mode == 'close':
                    return
                if mode == 'timeout':
                    self.stop.wait(1.4)
                    return
                if mode == 'split':
                    connection.sendall(reply[:2])
                    time.sleep(.04)
                    connection.sendall(reply[2:])
                elif mode == 'split4':
                    for part in (reply[:1], reply[1:2], reply[2:4], reply[4:]):
                        connection.sendall(part)
                        time.sleep(.04)
                else:
                    connection.sendall(reply)
        except (EOFError, ConnectionError, OSError):
            pass
        except Exception as error:
            self.errors.append(error)


class Origin(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    mode = 'valid'
    value = 'open'
    count = 0

    def log_message(self, *args):
        pass

    def do_GET(self):
        type(self).count += 1
        assert self.path == '/status'
        mode = type(self).mode
        if mode == 'timeout':
            time.sleep(1.3)
        if mode == 'truncated':
            self.connection.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: 8\r\nCache-Control: public, max-age=2\r\n\r\nx')
            self.close_connection = True
            return
        body = type(self).value.encode()
        if mode == 'body':
            body = b'unknown'
        self.send_response(503 if mode == 'status' else 200)
        self.send_header('Content-Length', str(len(body)))
        if mode != 'no-public':
            self.send_header('Cache-Control', 'public, max-age=2')
        if mode == 'duplicate':
            self.send_header('Cache-Control', 'public, max-age=2')
        if mode == 'cookie2':
            self.send_header('Set-Cookie2', 'id=x')
        if mode == 'range':
            self.send_header('Content-Range', 'bytes 0-3/10')
        if mode == 'vary':
            self.send_header('Vary', 'Accept')
        if mode == 'cookie':
            self.send_header('Set-Cookie', 'id=x')
        if mode == 'age':
            self.send_header('Age', '1')
        if mode == 'encoding':
            self.send_header('Content-Encoding', 'identity')
        self.end_headers()
        with contextlib.suppress(OSError, ssl.SSLError):
            self.wfile.write(body)


@contextlib.contextmanager
def gateway(args, redis_port, origin_port):
    root = Path(__file__).resolve().parent.parent
    source = root / 'examples/redis-availability-cache.rut'
    env = dict(os.environ,
               REDIS_ENDPOINT=json.dumps(dict(address='127.0.0.1', port=redis_port)),
               AVAILABILITY_ORIGIN=json.dumps(dict(address='127.0.0.1', port=origin_port,
                   serverName='localhost', caFile=str(Path(args.testdata).resolve() / 'localhost_cert.pem'),
                   path='/status')))
    with tempfile.TemporaryDirectory(prefix='rut-availability-') as directory:
        log = Path(directory) / 'runtime.log'
        with log.open('wb') as output:
            proc = subprocess.Popen([args.server, '0', str(source), '--backend', args.backend,
                                     '--opt', args.opt, '--no-pin', '--shards', '1', '--drain', '0'],
                                    env=env, stdout=output, stderr=subprocess.STDOUT, start_new_session=True)
        try:
            deadline = time.monotonic() + 120
            while time.monotonic() < deadline:
                text = log.read_bytes()
                match = re.search(rb'Listening on port ([0-9]+) with', text)
                if match:
                    port = int(match[1])
                    break
                if proc.poll() is not None:
                    if args.backend == 'io_uring' and b'io_uring is unavailable' in text:
                        raise SystemExit(77)
                    raise AssertionError(text.decode(errors='replace'))
                time.sleep(.05)
            else:
                raise AssertionError(log.read_text(errors='replace'))

            def request(path='/availability', headers=None):
                conn = http.client.HTTPConnection('127.0.0.1', port, timeout=8)
                try:
                    conn.request('GET', path, headers=headers or {})
                    response = conn.getresponse()
                    data = response.read()
                    assert response.getheader('Cache-Control') == 'no-store', response.getheaders()
                    return response.status, data
                finally:
                    conn.close()
            yield request
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()


def fake_checks(request, peer):
    def run(expected_status, expected_body=None, get=b'$-1\r\n', set_reply=b'+OK\r\n',
            get_mode='whole', set_mode='whole', origin_mode='valid', origin_value='open',
            origin_calls=0, writes=0):
        peer.get_reply, peer.set_reply = get, set_reply
        peer.get_mode, peer.set_mode = get_mode, set_mode
        Origin.mode, Origin.value = origin_mode, origin_value
        before, base = len(peer.observed), Origin.count
        status, body = request()
        assert status == expected_status, (status, body, peer.observed[before:])
        if expected_body is not None:
            assert body == expected_body, body
        commands = peer.observed[before:]
        assert sum(cmd[0] == b'SET' for cmd in commands) == writes, commands
        assert sum(cmd[0] == b'GET' for cmd in commands) == 1, commands
        assert Origin.count == base + origin_calls, (Origin.count, base, commands)
    for value in (b'open', b'closed'):
        run(200, value, get=b'$%d\r\n' % len(value) + value + b'\r\n')
        run(200, value, get=b'$%d\r\n' % len(value) + value + b'\r\n', get_mode='split')
        run(200, value, get=b'$%d\r\n' % len(value) + value + b'\r\n', get_mode='split4')
    for reply in (b'$7\r\nunknown\r\n', b'-ERR fault\r\n', b'+OK\r\n', b'$x\r\n', b'$4\r\nop', b'$-1\r\n+OK\r\n'):
        run(503, get=reply)
    for mode in ('close', 'timeout'):
        run(503, get_mode=mode)
    for value in ('open', 'closed'):
        run(200, value.encode(), origin_value=value, origin_calls=1, writes=1)
    run(200, b'open', set_mode='split', origin_calls=1, writes=1)
    for reply in (b'$-1\r\n', b'-ERR fault\r\n', b'+WRONG\r\n', b'$x\r\n'):
        run(503, set_reply=reply, origin_calls=1, writes=1)
    for mode in ('close', 'timeout'):
        run(503, set_mode=mode, origin_calls=1, writes=1)
    for mode in ('status', 'no-public', 'duplicate', 'vary', 'cookie', 'cookie2', 'range', 'age', 'encoding', 'body', 'timeout', 'truncated'):
        run(503, origin_mode=mode, origin_calls=1)
    peer.get_reply, peer.get_mode = b'$4\r\nopen\r\n', 'whole'
    Origin.mode = 'valid'
    for headers in ({'Cookie': 'sid=x'}, {'Authorization': 'Bearer x'}, {'X-API-Key': 'x'},
                    {'X-Auth-Token': 'x'}, {'X-Access-Token': 'x'},
                    {'Range': 'bytes=0-1'}, {'If-None-Match': '"x"'}, {'Accept': 'text/plain'},
                    {'Accept-Language': 'en'}, {'Accept-Charset': 'ascii'}, {'Prefer': 'respond-async'},
                    {'Content-Type': 'application/json'}, {'Accept-Encoding': 'gzip'},
                    {'Cache-Control': 'no-cache'}, {'Origin': 'https://example.com'},
                    {'Content-Length': '1'}):
        count, calls = len(peer.observed), Origin.count
        assert request(headers=headers)[0] == 503, headers
        assert len(peer.observed) == count and Origin.count == calls
    count, calls = len(peer.observed), Origin.count
    assert request('/availability?x=1')[0] == 503
    assert len(peer.observed) == count and Origin.count == calls
    assert request(headers={'Accept': '*/*'}) == (200, b'open')


def real_checks(request, command):
    assert command(b'DEL', KEY) in (0, 1)
    Origin.mode, Origin.value = 'valid', 'open'
    before = Origin.count
    assert request() == (200, b'open')
    assert command(b'GET', KEY) == b'open'
    first = command(b'PTTL', KEY)
    assert 0 < first <= 2000, first
    Origin.value = 'closed'
    time.sleep(.25)
    assert request() == (200, b'open')
    second = command(b'PTTL', KEY)
    assert 0 < second < first, (first, second)
    assert Origin.count == before + 1
    time.sleep(2.1)
    assert command(b'GET', KEY) is None
    assert request() == (200, b'closed')
    assert Origin.count == before + 2
    assert command(b'DEL', KEY) == 1
    Origin.value = 'open'
    assert request() == (200, b'open')
    assert Origin.count == before + 3
    assert command(b'GET', KEY) == b'open'


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--server', required=True)
    parser.add_argument('--testdata', required=True)
    parser.add_argument('--backend', choices=('epoll', 'io_uring'), required=True)
    parser.add_argument('--opt', choices=('0', '2'), required=True)
    parser.add_argument('--real-redis', action='store_true')
    args = parser.parse_args()
    args.tls = False
    origin = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Origin)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(str(Path(args.testdata) / 'localhost_cert.pem'),
                            str(Path(args.testdata) / 'localhost_key.pem'))
    origin.socket = context.wrap_socket(origin.socket, server_side=True)
    threading.Thread(target=origin.serve_forever, daemon=True).start()
    try:
        if args.real_redis:
            with real_redis(args) as (port, command):
                with gateway(args, port, origin.server_port) as request:
                    real_checks(request, command)
        else:
            peer = RedisPeer()
            try:
                with gateway(args, peer.port, origin.server_port) as request:
                    fake_checks(request, peer)
            finally:
                peer.close()
    finally:
        origin.shutdown()
        origin.server_close()
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
