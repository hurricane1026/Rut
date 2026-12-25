#!/usr/bin/env python3
"""Shared service admission with a single Redis writer and a real upstream."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import contextlib
import http.client
import http.server
import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import tempfile
import threading
import time

from test_redis_commands import Fixture, read_value, real_redis

KEY = b'rut:example:quota:service:v1'
OTHER = b'rut:example:quota:other:v1'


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
                assert command[2:] == [b'1', KEY, b'3', b'60000'], command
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
    count = 0
    paths = []
    lock = threading.Lock()

    def log_message(self, *args):
        pass

    def do_GET(self):
        with self.lock:
            type(self).count += 1
            type(self).paths.append(self.path)
        body = b'upstream'
        self.send_response(200)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@contextlib.contextmanager
def gateways(args, redis_port, upstream_port, count):
    root = Path(__file__).resolve().parent.parent
    text = (root / 'examples/redis-service-quota.rut').read_text().replace(
        '127.0.0.1:9000', f'127.0.0.1:{upstream_port}')
    env = dict(os.environ, QUOTA_REDIS_ENDPOINT=json.dumps(dict(address='127.0.0.1', port=redis_port)))
    with tempfile.TemporaryDirectory(prefix='rut-service-quota-') as directory:
        path = Path(directory)
        (path / 'clients').mkdir()
        for name in ('redis-client.rut', 'resp2.rut', 'resp2-command.rut'):
            shutil.copyfile(root / 'examples/clients' / name, path / 'clients' / name)
        program = path / 'main.rut'
        program.write_text(text)
        processes = []
        ports = []
        try:
            for index in range(count):
                log = path / f'{index}.log'
                with log.open('wb') as output:
                    process = subprocess.Popen([args.server, '0', str(program), '--backend', args.backend,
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


def request(port, path, barrier=None):
    conn = http.client.HTTPConnection('127.0.0.1', port, timeout=8)
    try:
        conn.connect()
        if barrier is not None:
            barrier.wait(timeout=10)
        conn.request('GET', path)
        response = conn.getresponse()
        body = response.read()
        if response.status == 200:
            assert body == b'upstream', body
        return response.status
    finally:
        conn.close()


def fake_checks(port, peer):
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
        assert request(port, '/orders') == expected, (reply, mode)
        assert len(peer.observed) == before + 1, peer.observed[before:]
        assert Origin.count == upstream + (expected == 200), (reply, mode)
    # A late success cannot resume forwarding after the deadline.
    time.sleep(.6)
    assert Origin.count == 2


def real_checks(ports, command):
    assert command(b'CONFIG', b'GET', b'maxmemory-policy') == [b'maxmemory-policy', b'noeviction']
    command(b'DEL', KEY, OTHER)
    assert request(ports[0], '/orders') == 200
    first_ttl = command(b'PTTL', KEY)
    deadline = command(b'PEXPIRETIME', KEY)
    assert 0 < first_ttl <= 60000
    assert request(ports[1], '/inventory') == 200
    assert command(b'PEXPIRETIME', KEY) == deadline
    assert command(b'GET', KEY) == b'2'
    barrier = threading.Barrier(6)
    def contend(index):
        return request(ports[index % 2], '/orders' if index % 2 == 0 else '/inventory', barrier)
    with ThreadPoolExecutor(max_workers=6) as executor:
        results = list(executor.map(contend, range(6)))
    assert results.count(200) == 1 and results.count(429) == 5, results
    assert Origin.count == 3 and command(b'GET', KEY) == b'3'
    assert command(b'PEXPIRETIME', KEY) == deadline
    assert 0 < command(b'PTTL', KEY) <= first_ttl
    assert request(ports[0], '/orders') == 429
    assert command(b'PEXPIRETIME', KEY) == deadline
    assert request(ports[1], '/other-service') == 200
    assert command(b'GET', OTHER) == b'1' and command(b'GET', KEY) == b'3'
    assert command(b'PEXPIRE', KEY, b'200') == 1
    expiry_deadline = time.monotonic() + 5
    while command(b'GET', KEY) is not None:
        assert time.monotonic() < expiry_deadline
        time.sleep(.02)
    assert request(ports[0], '/inventory') == 200
    assert command(b'GET', KEY) == b'1'
    # Corrupt, persistent, overlong, and wrong-type state all fail closed.
    for value, ttl in ((b'0', b'60000'), (b'4', b'60000'), (b'01', b'60000'),
                       (b'1', b'120000')):
        assert command(b'SET', KEY, value, b'PX', ttl) == b'OK'
        before = Origin.count
        assert request(ports[0], '/orders') == 503
        assert Origin.count == before and command(b'GET', KEY) == value
    assert command(b'SET', KEY, b'1') == b'OK'
    before = Origin.count
    assert request(ports[1], '/inventory') == 503 and Origin.count == before
    assert command(b'PTTL', KEY) == -1
    assert command(b'DEL', KEY) == 1
    assert command(b'LPUSH', KEY, b'1') == 1
    before = Origin.count
    assert request(ports[0], '/orders') == 503 and Origin.count == before


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--server', required=True)
    parser.add_argument('--backend', choices=('epoll', 'io_uring'), required=True)
    parser.add_argument('--opt', choices=('0', '2'), required=True)
    parser.add_argument('--real-redis', action='store_true')
    args = parser.parse_args()
    args.tls = False
    origin = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Origin)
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
