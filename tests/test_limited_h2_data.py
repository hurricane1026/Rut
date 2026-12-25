#!/usr/bin/env python3
"""Opt-in HTTP/2 DATA admission with actual lengths and deferred dispatch."""
import argparse
import contextlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import re
import select
import socket
import subprocess
import tempfile
import threading
import time

from auth_h2_fixture import frame, request as h2_request, status, string
from test_cli_access_log_host import known_io_uring_environment_failure


class Origin(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    seen = []
    lock = threading.Lock()

    def log_message(self, *args):
        pass

    def do_POST(self):
        lengths = self.headers.get_all('Content-Length', [])
        assert len(lengths) == 1, lengths
        body = self.rfile.read(int(lengths[0]))
        with self.lock:
            self.seen.append((self.path, lengths[0], body))
        self.send_response(200)
        self.send_header('Content-Length', '2')
        self.end_headers()
        self.wfile.write(b'ok')


@contextlib.contextmanager
def gateway(args, origin, h2_origin, enabled):
    with tempfile.TemporaryDirectory(prefix='rut-h2-data-') as directory:
        root = Path(directory)
        source = root / 'main.rut'
        source.write_text(f'''upstream api at "127.0.0.1:{origin.server_port}"
upstream api2 {{ host: "127.0.0.1" port: {h2_origin.getsockname()[1]} protocol: .http2 }}
@requestBodyLimit(max: 4b)
route POST "/local" {{ return 204 }}
@requestBodyLimit(max: 4b)
route POST "/direct" {{ return forward(api, load_balance: .roundRobin) }}
@requestBodyLimit(max: 4b)
route POST "/jit" {{ if req.header("x-test").or("") == "yes" {{ return forward(api, load_balance: .roundRobin) }} else {{ return 400 }} }}
@requestBodyLimit(max: 4b)
route POST "/wait" {{ wait(10)
 return forward(api, load_balance: .roundRobin) }}
@requestBodyLimit(max: 4b)
route POST "/h2" {{ if req.header("x-test").or("") == "yes" {{ return forward(api2, load_balance: .roundRobin) }} else {{ return 400 }} }}
@requestBodyLimit(max: 4b)
route POST "/h2wait" {{ wait(10)
 return forward(api2, load_balance: .roundRobin) }}
@requestBodyLimit(max: 4b)
route POST "/body" {{ let body = req.body
 if body == "abcd" {{ return 204 }} else {{ return 400 }} }}
@requestBodyLimit(max: 20kb)
route POST "/big" {{ let body = req.body
 if body == "ok" {{ return 204 }} else {{ return 400 }} }}
route POST "/next" {{ return 204 }}
''')
        log = root / 'runtime.log'
        command = [args.server, '0', str(source), '--backend', args.backend,
                   '--shards', '1', '--no-pin', '--drain', '0']
        if enabled:
            command.append('--allow-limited-h2-data')
        with log.open('wb') as output:
            process = subprocess.Popen(command, stdout=output, stderr=subprocess.STDOUT)
        try:
            deadline = time.monotonic() + 60
            while time.monotonic() < deadline:
                text = log.read_text(errors='replace')
                found = re.search(r'Listening on port (\d+) with', text)
                if found:
                    yield int(found[1])
                    return
                if process.poll() is not None:
                    if args.backend == 'io_uring' and known_io_uring_environment_failure(text):
                        raise SystemExit(77)
                    raise AssertionError(text)
                time.sleep(.025)
            raise AssertionError(log.read_text(errors='replace'))
        finally:
            if process.poll() is None:
                process.terminate()
                process.wait(timeout=10)


def headers(path, fields=()):
    block = b'\x83\x86\x04' + string(path) + b'\x01' + string('localhost')
    for name, value in fields:
        block += b'\x00' + string(name) + string(value)
    return block


class Client:
    def __init__(self, port):
        self.sock = socket.create_connection(('127.0.0.1', port), timeout=5)
        self.sock.sendall(b'PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n' + frame(4, 0, 0))

    def close(self):
        self.sock.close()

    def send(self, data):
        self.sock.sendall(data)

    def exact(self, length):
        result = b''
        while len(result) < length:
            part = self.sock.recv(length - len(result))
            assert part, result
            result += part
        return result

    def result(self, target):
        code, body = None, b''
        for _ in range(80):
            head = self.exact(9)
            payload = self.exact(int.from_bytes(head[:3], 'big'))
            kind, flags = head[3:5]
            stream = int.from_bytes(head[5:], 'big') & 0x7fffffff
            assert kind != 7 and not (kind == 3 and stream == target), (kind, stream, payload)
            if kind == 4 and not flags & 1:
                self.send(frame(4, 1, 0))
            if stream == target and kind == 1:
                code = status(payload)
            if stream == target and kind == 0:
                body += payload
            if stream == target and kind in (0, 1) and flags & 1:
                assert code is not None
                return code, body
        raise AssertionError('response did not finish')

    def assert_no_response(self):
        deadline = time.monotonic() + .1
        while time.monotonic() < deadline:
            ready, _, _ = select.select([self.sock], [], [], max(0, deadline - time.monotonic()))
            if not ready:
                return
            head = self.exact(9)
            payload = self.exact(int.from_bytes(head[:3], 'big'))
            kind, flags = head[3:5]
            stream = int.from_bytes(head[5:], 'big') & 0x7fffffff
            assert kind not in (0, 1, 3, 7), (kind, stream, payload)
            if kind == 4 and not flags & 1:
                self.send(frame(4, 1, 0))


def one(port, path, body=b'abcd', fields=(), trailers=False):
    client = Client(port)
    try:
        client.send(frame(1, 4, 1, headers(path, fields)))
        if trailers:
            client.send(frame(0, 0, 1, body) + frame(1, 5, 1, b'\x00' + string('x-end') + string('yes')))
        else:
            client.send(frame(0, 1, 1, body))
        return client.result(1)
    finally:
        client.close()


def exercise(port, h2_origin):
    count = len(Origin.seen)
    client = Client(port)
    try:
        client.send(frame(1, 4, 1, headers('/jit', [('x-test', 'yes')])) + frame(0, 0, 1, b'ab'))
        client.assert_no_response()
        assert len(Origin.seen) == count
        client.send(frame(0, 1, 1, b'cd'))
        assert client.result(1) == (200, b'ok')
    finally:
        client.close()
    assert Origin.seen[count:] == [('/jit', '4', b'abcd')], Origin.seen
    assert one(port, '/wait', b'abcd') == (200, b'ok')
    assert Origin.seen[-1] == ('/wait', '4', b'abcd')
    assert one(port, '/jit', b'', [('x-test', 'yes')]) == (200, b'ok')
    assert Origin.seen[-1] == ('/jit', '0', b'')
    assert one(port, '/body', b'abcd') == (204, b'')
    assert one(port, '/big', b'a' * 16350) == (413, b'')
    # Four pseudo-headers and 60 ordinary fields fill the H2 header limit;
    # :authority becomes one Host, and the injected length adds one more.
    assert one(port, '/jit', b'a', [('x-test', 'yes')] + [('x%d' % i, 'v') for i in range(59)]) == (200, b'ok')
    assert one(port, '/h2', b'abcd', [('x-test', 'yes')]) == (503, b'')
    assert one(port, '/h2wait', b'abcd') == (503, b'')
    assert not select.select([h2_origin], [], [], 0)[0]
    assert one(port, '/local', b'abcd', trailers=True) == (204, b'')
    assert one(port, '/direct') == (200, b'ok')
    assert one(port, '/local', fields=[('expect', '100-continue')]) == (411, b'')
    assert one(port, '/local', fields=[('content-type', 'application/grpc')]) == (411, b'')
    count = len(Origin.seen)
    client = Client(port)
    try:
        client.send(frame(1, 4, 1, headers('/jit', [('x-test', 'yes')])) +
                    frame(0, 8, 1, b'\x03abcxyz') + frame(0, 0, 1, b'de'))
        assert client.result(1) == (413, b'')
        client.send(frame(0, 1, 1, b'ignored') + frame(1, 5, 3, headers('/next')))
        assert client.result(3) == (204, b'')
        client.send(frame(1, 4, 5, headers('/local')) + frame(0, 0, 5, b'ab') +
                    frame(3, 0, 5, b'\x00\x00\x00\x08') + frame(1, 5, 7, headers('/next')))
        assert client.result(7) == (204, b'')
    finally:
        client.close()
    assert len(Origin.seen) == count


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--server', required=True)
    parser.add_argument('--backend', choices=('epoll', 'io_uring'), required=True)
    args = parser.parse_args()
    origin = ThreadingHTTPServer(('127.0.0.1', 0), Origin)
    h2_origin = socket.socket()
    h2_origin.bind(('127.0.0.1', 0))
    h2_origin.listen()
    threading.Thread(target=origin.serve_forever, daemon=True).start()
    try:
        with gateway(args, origin, h2_origin, False) as port:
            assert one(port, '/local') == (411, b'')
            assert one(port, '/jit', fields=[('x-test', 'yes')]) == (411, b'')
            assert h2_request(port, '/jit', [('x-test', 'yes')], b'abcd', 'POST') == (503, b'')
        with gateway(args, origin, h2_origin, True) as port:
            exercise(port, h2_origin)
    finally:
        origin.shutdown()
        origin.server_close()
        h2_origin.close()


if __name__ == '__main__':
    main()
