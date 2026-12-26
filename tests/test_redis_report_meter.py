#!/usr/bin/env python3
"""Fixed TLS report metering against RESP2 peers and a real Redis writer."""
import argparse
from concurrent.futures import ThreadPoolExecutor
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

KEY = b'rut:example:report:balance:v1'


class RedisPeer(Fixture):
    def __init__(self):
        self.reply = b':1\r\n'
        self.mode = 'whole'
        super().__init__()

    def serve(self, connection):
        try:
            with connection, connection.makefile('rb') as stream:
                command = read_value(stream)
                self.observed.append(command)
                assert len(command) == 6 and command[0] == b'EVAL', command
                assert command[2:4] == [b'1', KEY] and command[5] == b'1000000', command
                assert command[4] in (b'1', b'3', b'7', b'8', b'1000'), command
                if self.mode == 'close':
                    return
                if self.mode == 'late':
                    self.stop.wait(1.5)
                if self.mode == 'split':
                    connection.sendall(self.reply[:1])
                    time.sleep(.05)
                    connection.sendall(self.reply[1:])
                else:
                    connection.sendall(self.reply)
        except (EOFError, ConnectionError, OSError):
            pass
        except Exception as error:
            self.errors.append(error)


class Origin(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    mode = 'valid'
    units = '3'
    count = 0
    seen = []
    lock = threading.Lock()

    def log_message(self, *args):
        pass

    def do_GET(self):
        with self.lock:
            type(self).count += 1
            type(self).seen.append(dict(self.headers))
        assert self.path == '/report-source'
        mode = type(self).mode
        units = type(self).units
        try:
            if mode == 'timeout':
                time.sleep(1.3)
            if mode == 'chunked':
                self.connection.sendall(b'HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n'
                                        b'X-Usage-Units: 3\r\n\r\n9\r\nreport-ok\r\n0\r\n\r\n')
                return
            body = b'wrong' if mode == 'body' else b'report-ok'
            self.send_response(503 if mode == 'status' else 200)
            self.send_header('Content-Length', '20' if mode == 'truncated' else str(len(body)))
            if mode != 'missing':
                self.send_header('X-Usage-Units', units)
            if mode == 'duplicate':
                self.send_header('x-uSaGe-UnItS', units)
            if mode == 'trailer':
                self.send_header('Trailer', 'X-Foo')
            if mode == 'connection':
                self.send_header('Connection', 'X-Usage-Units')
            if mode == 'connection-close':
                self.send_header('Connection', 'CLOSE')
            if mode == 'connection-duplicate':
                self.send_header('Connection', 'close')
                self.send_header('connection', 'X-Usage-Units')
            if mode == 'proxy-connection':
                self.send_header('Proxy-Connection', 'X-Usage-Units')
            if mode == 'cookie':
                self.send_header('Set-Cookie', 'private=value')
            if mode == 'vary':
                self.send_header('Vary', 'Accept')
            if mode == 'encoding':
                self.send_header('Content-Encoding', 'identity')
            if mode == 'duplicate-length':
                self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            if mode == 'truncated':
                self.close_connection = True
        except (OSError, ssl.SSLError):
            pass


@contextlib.contextmanager
def gateways(args, redis_port, origin_port, count):
    root = Path(__file__).resolve().parent.parent
    source = root / 'examples/redis-report-meter.rut'
    env = dict(os.environ,
               REPORT_REDIS_ENDPOINT=json.dumps(dict(address='127.0.0.1', port=redis_port)),
               REPORT_ORIGIN=json.dumps(dict(address='127.0.0.1', port=origin_port,
                   serverName='localhost', caFile=str(Path(args.testdata).resolve() / 'localhost_cert.pem'),
                   path='/report-source')))
    with tempfile.TemporaryDirectory(prefix='rut-report-meter-') as directory:
        path = Path(directory)
        processes, ports = [], []
        try:
            for index in range(count):
                log = path / f'{index}.log'
                with log.open('wb') as output:
                    process = subprocess.Popen([args.server, '0', str(source), '--backend', args.backend,
                                                '--opt', args.opt, '--no-pin', '--shards', '2', '--drain', '0'],
                                               env=env, stdout=output, stderr=subprocess.STDOUT,
                                               start_new_session=True)
                processes.append(process)
                deadline = time.monotonic() + 180
                while time.monotonic() < deadline:
                    content = log.read_bytes()
                    match = re.search(rb'Listening on port ([0-9]+) with', content)
                    if match:
                        ports.append(int(match[1]))
                        break
                    if process.poll() is not None:
                        if args.backend == 'io_uring' and b'io_uring is unavailable' in content:
                            raise SystemExit(77)
                        raise AssertionError(content.decode(errors='replace'))
                    time.sleep(.05)
                else:
                    raise AssertionError(log.read_text(errors='replace'))
            yield ports
        finally:
            for process in processes:
                process.terminate()
            for process in processes:
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()


def request(port, path='/report', method='GET', headers=None, barrier=None):
    conn = http.client.HTTPConnection('127.0.0.1', port, timeout=8)
    try:
        conn.connect()
        if barrier is not None:
            barrier.wait(timeout=10)
        conn.request(method, path, headers=headers or {})
        response = conn.getresponse()
        body = response.read()
        assert response.getheader('Cache-Control') == 'no-store', response.getheaders()
        if response.status == 200:
            assert body == b'report-ok', body
        else:
            assert b'report-ok' not in body, (response.status, body)
        return response.status
    finally:
        conn.close()


def fake_checks(port, peer):
    Origin.mode, Origin.units = 'valid', '3'
    for reply, mode, expected in ((b':1\r\n', 'whole', 200),
                                  (b':1\r\n', 'split', 200),
                                  (b':0\r\n', 'whole', 429),
                                  (b':2\r\n', 'whole', 503),
                                  (b':01\r\n', 'whole', 503),
                                  (b':+1\r\n', 'whole', 503),
                                  (b'-ERR unavailable\r\n', 'whole', 503),
                                  (b':bad\r\n', 'whole', 503),
                                  (b':1\r\n:1\r\n', 'whole', 503),
                                  (b'', 'close', 503),
                                  (b':1\r\n', 'late', 503)):
        peer.reply, peer.mode = reply, mode
        before, upstream = len(peer.observed), Origin.count
        assert request(port) == expected, (reply, mode)
        assert len(peer.observed) == before + 1, peer.observed[before:]
        assert Origin.count == upstream + 1
    time.sleep(.6)
    peer.reply, peer.mode = b':1\r\n', 'whole'
    for mode, units in (('missing', '3'), ('duplicate', '3'), ('valid', '+1'), ('valid', '01'),
                        ('valid', '0'), ('valid', '-1'), ('valid', '1001'),
                        ('valid', '2147483648'), ('valid', '999999999999999999999999'),
                        ('status', '3'), ('truncated', '3'), ('body', '3'), ('trailer', '3'),
                        ('chunked', '3'), ('connection', '3'), ('connection-duplicate', '3'), ('proxy-connection', '3'), ('cookie', '3'), ('vary', '3'), ('encoding', '3'),
                        ('duplicate-length', '3'), ('timeout', '3')):
        Origin.mode, Origin.units = mode, units
        before, upstream = len(peer.observed), Origin.count
        assert request(port) == 503, (mode, units)
        assert len(peer.observed) == before and Origin.count == upstream + 1, (mode, units)
    Origin.mode, Origin.units = 'connection-close', '3'
    before = len(peer.observed)
    assert request(port) == 200 and len(peer.observed) == before + 1
    Origin.mode, Origin.units = 'valid', '1000'
    assert request(port) == 200
    Origin.units = '1'
    assert request(port, headers={'Authorization': 'Bearer secret', 'Cookie': 'sid=secret'}) == 200
    observed = {name.lower(): value for name, value in Origin.seen[-1].items()}
    assert 'authorization' not in observed and 'cookie' not in observed, observed
    for method, path, headers in (('HEAD', '/report', {}), ('GET', '/report?x=1', {}),
                                  ('GET', '/report', {'Range': 'bytes=0-1'}),
                                  ('GET', '/report', {'If-None-Match': '"x"'}),
                                  ('GET', '/report', {'If-Modified-Since': 'x'}),
                                  ('GET', '/report', {'If-Match': '"x"'}),
                                  ('GET', '/report', {'If-Unmodified-Since': 'x'}),
                                  ('GET', '/report', {'If-Range': 'x'}),
                                  ('GET', '/report', {'X-Usage-Units': '1'}),
                                  ('GET', '/report', {'Content-Length': '1'})):
        before, upstream = len(peer.observed), Origin.count
        assert request(port, path, method, headers) in (400, 405), (method, path, headers)
        assert len(peer.observed) == before and Origin.count == upstream


def real_checks(ports, command):
    assert command(b'CONFIG', b'GET', b'maxmemory-policy') == [b'maxmemory-policy', b'noeviction']
    Origin.mode = 'valid'
    assert command(b'SET', KEY, b'10') == b'OK'
    Origin.units = '3'
    assert request(ports[0]) == 200 and command(b'GET', KEY) == b'7'
    Origin.units = '8'
    assert request(ports[1]) == 429 and command(b'GET', KEY) == b'7'
    Origin.units = '7'
    assert request(ports[0]) == 200 and command(b'GET', KEY) == b'0'
    assert command(b'PTTL', KEY) == -1
    assert command(b'SET', KEY, b'10') == b'OK'
    Origin.units = '3'
    barrier = threading.Barrier(8)
    def contend(index):
        return request(ports[index % 2], barrier=barrier)
    before = Origin.count
    with ThreadPoolExecutor(max_workers=8) as executor:
        results = list(executor.map(contend, range(8)))
    assert results.count(200) == 3 and results.count(429) == 5, results
    assert Origin.count == before + 8 and command(b'GET', KEY) == b'1'
    assert command(b'PTTL', KEY) == -1
    assert command(b'SET', KEY, b'1000000') == b'OK'
    assert request(ports[0]) == 200 and command(b'GET', KEY) == b'999997'
    assert command(b'SET', KEY, b'0') == b'OK'
    assert request(ports[1]) == 429 and command(b'GET', KEY) == b'0'
    for value in (b'-1', b'+1', b'01', b'', b'1000001', b'garbage'):
        assert command(b'SET', KEY, value) == b'OK'
        assert request(ports[0]) == 503 and command(b'GET', KEY) == value
    assert command(b'SET', KEY, b'10', b'PX', b'60000') == b'OK'
    assert request(ports[0]) == 503 and command(b'GET', KEY) == b'10'
    assert command(b'PTTL', KEY) > 0
    assert command(b'DEL', KEY) == 1
    assert request(ports[1]) == 503 and command(b'GET', KEY) is None
    assert command(b'LPUSH', KEY, b'1') == 1
    assert request(ports[0]) == 503
    assert command(b'TYPE', KEY) == b'list'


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
            with real_redis(args) as (redis_port, command):
                with gateways(args, redis_port, origin.server_port, 2) as ports:
                    real_checks(ports, command)
        else:
            peer = RedisPeer()
            try:
                with gateways(args, peer.port, origin.server_port, 1) as ports:
                    fake_checks(ports[0], peer)
            finally:
                peer.close()
    finally:
        origin.shutdown()
        origin.server_close()
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
