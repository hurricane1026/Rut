#!/usr/bin/env python3
"""Fixed GraphQL cost admission against real Redis and faulty RESP peers."""
import argparse
import contextlib
from concurrent.futures import ThreadPoolExecutor
import http.client
import http.server
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import tempfile
import threading
import time
from types import SimpleNamespace

from auth_h2_fixture import request as h2_request
from test_cli_access_log_host import known_io_uring_environment_failure
from test_redis_commands import read_value, real_redis

KEY = b'rut:example:gql:cost:v1'
PRODUCT = 'query Product($id:ID!){product(id:$id){id name}}'
PRODUCTS = 'query Products($first:Int!){products(first:$first){id name}}'
REMOVED = {'x-http-method-override', 'x-method-override', 'x-http-method',
           'x-original-url', 'x-rewrite-url', 'x-graphql-query',
           'x-graphql-variables', 'x-graphql-operation-name'}


def operation(first=None):
    return ({'query': PRODUCT, 'operationName': 'Product', 'variables': {'id': 'item-1'}}
            if first is None else
            {'query': PRODUCTS, 'operationName': 'Products', 'variables': {'first': first}})


def wire(first=None):
    return json.dumps(operation(first), separators=(',', ':')).encode()


class Origin(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    seen = []
    lock = threading.Lock()

    def log_message(self, *args):
        pass

    def do_POST(self):
        size = int(self.headers['Content-Length'])
        body = self.rfile.read(size)
        with self.lock:
            self.seen.append((self.path, list(self.headers.items()), body, size))
        self.send_response(200)
        self.send_header('Content-Length', '2')
        self.end_headers()
        self.wfile.write(b'{}')


class FakeRedis:
    def __init__(self):
        self.listener = socket.socket()
        self.listener.bind(('127.0.0.1', 0))
        self.listener.listen()
        self.listener.settimeout(.1)
        self.port = self.listener.getsockname()[1]
        self.lock = threading.Lock()
        self.reply = b':1\r\n'
        self.delay = 0
        self.split = False
        self.commands = []
        self.errors = []
        self.stop = threading.Event()
        self.threads = []
        self.acceptor = threading.Thread(target=self.accept, daemon=True)
        self.acceptor.start()

    def configure(self, reply, delay=0, split=False):
        with self.lock:
            self.reply, self.delay, self.split = reply, delay, split

    def accept(self):
        while not self.stop.is_set():
            try:
                sock, _ = self.listener.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            thread = threading.Thread(target=self.serve, args=(sock,), daemon=True)
            self.threads.append(thread)
            thread.start()

    def serve(self, sock):
        with sock:
            sock.settimeout(5)
            try:
                with sock.makefile('rb') as stream:
                    command = read_value(stream)
                    with self.lock:
                        self.commands.append(command)
                        reply, delay, split = self.reply, self.delay, self.split
                    if delay:
                        time.sleep(delay)
                    if reply is not None:
                        if split:
                            for part in (reply[:1], reply[1:2], reply[2:]):
                                sock.sendall(part)
                                time.sleep(.005)
                        else:
                            sock.sendall(reply)
            except (OSError, EOFError):
                pass
            except Exception as exc:
                with self.lock:
                    self.errors.append(repr(exc))

    def close(self):
        self.stop.set()
        self.listener.close()
        self.acceptor.join(timeout=2)
        for thread in self.threads:
            thread.join(timeout=3)
        assert not self.errors, self.errors


@contextlib.contextmanager
def gateway(args, redis_port, origin, backend, opt, shards=1):
    examples = Path(__file__).resolve().parent.parent / 'examples'
    with tempfile.TemporaryDirectory(prefix='rut-graphql-cost-') as directory:
        root = Path(directory)
        source = (examples / 'graphql-cost-limit.rut').read_text()
        source = source.replace('import "clients/redis-client.rut"',
                                'import "' + str(examples / 'clients/redis-client.rut') + '"')
        source = source.replace('127.0.0.1:9000', '127.0.0.1:' + str(origin.server_port))
        program = root / 'main.rut'
        program.write_text(source)
        log = root / 'runtime.log'
        env = dict(os.environ, GQL_REDIS_ENDPOINT=json.dumps({'address': '127.0.0.1', 'port': redis_port}))
        command = [args.server, '0', str(program), '--backend', backend, '--opt', str(opt),
                   '--shards', str(shards), '--no-pin', '--drain', '0']
        with log.open('wb') as output:
            process = subprocess.Popen(command, env=env, stdout=output, stderr=subprocess.STDOUT)
        try:
            deadline = time.monotonic() + 120
            while time.monotonic() < deadline:
                text = log.read_text(errors='replace')
                match = re.search(r'Listening on port (\d+) with', text)
                if match:
                    yield int(match[1])
                    return
                if process.poll() is not None:
                    if backend == 'io_uring' and known_io_uring_environment_failure(text):
                        raise SystemExit(77)
                    raise AssertionError(text)
                time.sleep(.025)
            raise AssertionError(log.read_text(errors='replace'))
        finally:
            if process.poll() is None:
                process.terminate()
                process.wait(timeout=10)


def request(port, protocol, body, fields=(('Content-Type', 'application/json'),), path='/graphql'):
    if protocol == 'h2':
        return h2_request(port, path, list(fields), body, 'POST')
    conn = http.client.HTTPConnection('127.0.0.1', port, timeout=8)
    try:
        conn.putrequest('POST', path)
        conn.putheader('Content-Length', str(len(body)))
        for name, value in fields:
            conn.putheader(name, value)
        conn.endheaders(body)
        response = conn.getresponse()
        return response.status, response.read()
    finally:
        conn.close()


def invalid_cases(port, protocol, calls):
    content = [('Content-Type', 'application/json')]
    def rejected(body, expected, fields=content, path='/graphql'):
        before = calls()
        seen = len(Origin.seen)
        status, _ = request(port, protocol, body, fields, path)
        assert status == expected, (protocol, body[:120], status, expected)
        assert calls() == before and len(Origin.seen) == seen
    rejected(wire(10), 429)
    rejected(wire(20), 429)
    rejected(wire(0), 422)
    rejected(wire(21), 422)
    rejected(wire(1.0), 422)
    rejected(wire(True), 422)
    invalid_id = operation()
    invalid_id['variables']['id'] = 'item-1\n'
    rejected(json.dumps(invalid_id).encode(), 422)
    rejected(b'{"query":"x"}', 422)
    malformed = operation()
    malformed['extensions'] = {}
    rejected(json.dumps(malformed).encode(), 422)
    malformed = operation(1)
    malformed['variables']['extra'] = 1
    rejected(json.dumps(malformed).encode(), 422)
    malformed = operation()
    malformed['query'] = PRODUCT.replace('product(', 'alias:product(')
    rejected(json.dumps(malformed).encode(), 422)
    rejected(b'{"query":"x","\\u0071uery":"y"}', 400)
    rejected(b'{invalid', 400)
    rejected(wire(), 415, [])
    rejected(wire(), 415, [('Content-Type', 'application/xml')])
    rejected(wire(), 415, content + [('content-type', 'application/json')])
    rejected(wire(), 415, content + [('Content-Encoding', 'identity')])
    rejected(wire(), 400, path='/graphql?x=1')
    rejected(wire(), 400, path='/graphql?')
    rejected(wire(), 400, path='/graphql/extra')
    raw = wire()
    rejected(raw + b' ' * (2049 - len(raw)), 413)


def validate_origin(record, body, trace=None):
    path, headers, raw, length = record
    assert path == '/graphql' and raw == body and length == len(body)
    normalized = [(name.lower(), value) for name, value in headers]
    assert not (REMOVED & {name for name, _ in normalized}), normalized
    if trace is not None:
        assert ('x-trace', trace) in normalized


def fake_cases(args, origin):
    peer = FakeRedis()
    try:
        with gateway(args, peer.port, origin, args.backend, args.opt) as port:
            for protocol in ('h1', 'h2'):
                invalid_cases(port, protocol, lambda: len(peer.commands))
                for reply, expected, delay, split in (
                    (b':1\r\n', 200, 0, True),
                    (b':0\r\n', 429, 0, False),
                    (b':2\r\n', 503, 0, False),
                    (b':-1\r\n', 503, 0, False),
                    (b':+1\r\n', 503, 0, False),
                    (b':01\r\n', 503, 0, False),
                    (b'-ERR failure\r\n', 503, 0, False),
                    (b'$1\r\n1\r\n', 503, 0, False),
                    (b':no\r\n', 503, 0, False),
                    (None, 503, 0, False),
                    (b':1\r\n', 503, 1.4, False),
                ):
                    peer.configure(reply, delay, split)
                    before, old = len(peer.commands), len(Origin.seen)
                    fields = [('Content-Type', 'application/json'), ('X-Trace', 'retained')]
                    for name in sorted(REMOVED):
                        fields.extend([(name, 'DELETE'), (name, 'other')])
                    result, body = request(port, protocol, wire(), fields)
                    assert result == expected, (protocol, reply, result, expected)
                    assert len(peer.commands) == before + 1 and len(Origin.seen) == old + int(expected == 200)
                    command = peer.commands[-1]
                    assert len(command) == 6 and command[0] == b'EVAL' and command[2:] == [b'1', KEY, b'3', b'60000'], command
                    if expected == 200:
                        assert body == b'{}'
                        validate_origin(Origin.seen[-1], wire(), 'retained')
                    if delay:
                        time.sleep(.5)
                        assert len(peer.commands) == before + 1 and len(Origin.seen) == old
                peer.configure(b':1\r\n')
                old = len(Origin.seen)
                assert request(port, protocol, wire())[0] == 200
                assert len(Origin.seen) == old + 1
    finally:
        peer.close()


def real_cases(args, origin):
    with real_redis(SimpleNamespace(tls=False)) as (redis_port, command):
        with contextlib.ExitStack() as stack:
            ports = [stack.enter_context(gateway(args, redis_port, origin, backend, opt, shards=2))
                     for backend, opt in (('epoll', args.opt), ('io_uring', 2 - args.opt))]
            def exists():
                return 0 if command(b'GET', KEY) is None else 1
            for index, protocol in ((0, 'h1'), (1, 'h2')):
                invalid_cases(ports[index], protocol, exists)
                assert command(b'GET', KEY) is None
            source_start = len(Origin.seen)
            assert request(ports[0], 'h1', wire())[0] == 200
            assert command(b'GET', KEY) == b'3'
            expiry = command(b'PEXPIRETIME', KEY)
            assert request(ports[1], 'h2', wire(5))[0] == 200
            assert command(b'GET', KEY) == b'14' and command(b'PEXPIRETIME', KEY) == expiry
            assert request(ports[0], 'h2', wire(3))[0] == 429
            assert command(b'GET', KEY) == b'14' and command(b'PEXPIRETIME', KEY) == expiry
            barrier = threading.Barrier(6)
            def compete(index):
                barrier.wait(timeout=10)
                return request(ports[index % 2], 'h2' if index >= 3 else 'h1', wire())[0]
            with ThreadPoolExecutor(max_workers=6) as executor:
                results = list(executor.map(compete, range(6)))
            assert results.count(200) == 2 and results.count(429) == 4, results
            assert len(Origin.seen) == source_start + 4
            assert command(b'GET', KEY) == b'20' and command(b'PEXPIRETIME', KEY) == expiry
            assert 0 < command(b'PTTL', KEY) <= 60000
            assert command(b'PEXPIRE', KEY, b'100') == 1
            deadline = time.monotonic() + 3
            while command(b'GET', KEY) is not None:
                assert time.monotonic() < deadline
                time.sleep(.02)
            assert request(ports[1], 'h2', wire(9))[0] == 200
            assert command(b'GET', KEY) == b'19'
            assert request(ports[0], 'h1', wire())[0] == 429
            assert command(b'GET', KEY) == b'19'
            old = len(Origin.seen)
            for value in (b'0', b'1', b'2', b'4', b'01', b'+3', b'-1', b'21', b'bad', b''):
                assert command(b'SET', KEY, value, b'PX', b'59000') == b'OK'
                expiry = command(b'PEXPIRETIME', KEY)
                assert request(ports[0], 'h2', wire())[0] == 503, value
                assert command(b'GET', KEY) == value and command(b'PEXPIRETIME', KEY) == expiry
            assert command(b'SET', KEY, b'3') == b'OK'
            assert request(ports[1], 'h1', wire())[0] == 503
            assert command(b'GET', KEY) == b'3' and command(b'PTTL', KEY) == -1
            assert command(b'SET', KEY, b'3', b'PX', b'120000') == b'OK'
            assert request(ports[1], 'h2', wire())[0] == 503
            assert command(b'GET', KEY) == b'3'
            assert command(b'DEL', KEY) == 1
            assert command(b'LPUSH', KEY, b'x') == 1
            assert request(ports[0], 'h1', wire())[0] == 503
            assert command(b'TYPE', KEY) == b'list'
            assert len(Origin.seen) == old


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--server', required=True)
    parser.add_argument('--backend', choices=('epoll', 'io_uring'), required=True)
    parser.add_argument('--opt', choices=(0, 2), type=int, required=True)
    parser.add_argument('--real', action='store_true')
    args = parser.parse_args()
    origin = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Origin)
    threading.Thread(target=origin.serve_forever, daemon=True).start()
    try:
        if args.real:
            real_cases(args, origin)
        else:
            fake_cases(args, origin)
    finally:
        origin.shutdown()
        origin.server_close()


if __name__ == '__main__':
    main()
