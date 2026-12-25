#!/usr/bin/env python3
"""Opt-in bounded HTTP/1 chunked request admission through real sockets."""
import argparse
import contextlib
import http.server
from pathlib import Path
import re
import select
import socket
import subprocess
import tempfile
import threading
import time

from test_cli_access_log_host import known_io_uring_environment_failure


class Origin(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    seen = []
    lock = threading.Lock()

    def log_message(self, *args):
        pass

    def do_POST(self):
        assert self.headers.get('Transfer-Encoding', '').lower() == 'chunked', self.headers
        body = b''
        trailers = []
        while True:
            line = self.rfile.readline()
            assert line.endswith(b'\r\n'), line
            size = int(line.split(b';', 1)[0], 16)
            if not size:
                while True:
                    trailer = self.rfile.readline()
                    if trailer == b'\r\n':
                        break
                    assert trailer.endswith(b'\r\n'), trailer
                    trailers.append(trailer)
                break
            body += self.rfile.read(size)
            assert self.rfile.read(2) == b'\r\n'
        with self.lock:
            type(self).seen.append((self.path, body, trailers))
        self.send_response(200)
        self.send_header('Content-Length', '2')
        self.end_headers()
        self.wfile.write(b'ok')


@contextlib.contextmanager
def gateway(args, origin, enabled):
    with tempfile.TemporaryDirectory(prefix='rut-limited-chunk-') as directory:
        path = Path(directory)
        program = path / 'main.rut'
        program.write_text(f'''upstream api at "127.0.0.1:{origin.server_port}"
@requestBodyLimit(max: 4b)
route POST "/proxy" {{ return forward(api, load_balance: .roundRobin) }}
@requestBodyLimit(max: 4b)
route POST "/jit/:id" {{ if req.param("id").or("") == "ok" {{ return forward(api, load_balance: .roundRobin) }} else {{ return 400 }} }}
@requestBodyLimit(max: 4b)
route POST "/local" {{ return 204 }}
@requestBodyLimit(max: 4b)
route POST "/needs" {{ let body = req.body
 return response(200, body: body) }}
route GET "/next" {{ return 204 }}
''')
        log = path / 'runtime.log'
        command = [args.server, '0', str(program), '--backend', args.backend,
                   '--shards', '1', '--no-pin', '--drain', '0']
        if enabled:
            command.append('--allow-limited-chunked-requests')
        with log.open('wb') as output:
            process = subprocess.Popen(command, stdout=output, stderr=subprocess.STDOUT)
        try:
            deadline = time.monotonic() + 60
            while time.monotonic() < deadline:
                text = log.read_text(errors='replace')
                match = re.search(r'Listening on port (\d+) with', text)
                if match:
                    yield int(match[1])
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


def receive(sock, pending=b''):
    while b'\r\n\r\n' not in pending:
        chunk = sock.recv(8192)
        assert chunk, pending
        pending += chunk
    head, pending = pending.split(b'\r\n\r\n', 1)
    lines = head.split(b'\r\n')
    status = int(lines[0].split()[1])
    lengths = [int(x.split(b':', 1)[1]) for x in lines[1:]
               if x.lower().startswith(b'content-length:')]
    length = lengths[0] if lengths else 0
    while len(pending) < length:
        chunk = sock.recv(8192)
        assert chunk
        pending += chunk
    return status, pending[length:]


def start(path='/proxy', extra=b''):
    return (b'POST ' + path.encode() + b' HTTP/1.1\r\nHost: test\r\n'
            b'Transfer-Encoding: chunked\r\n' + extra + b'\r\n')


def request(port, payload, expected):
    with socket.create_connection(('127.0.0.1', port), timeout=5) as sock:
        sock.sendall(payload)
        status, _ = receive(sock)
        assert status == expected, (status, expected)


def exercise(port):
    before = len(Origin.seen)
    with socket.create_connection(('127.0.0.1', port), timeout=5) as sock:
        sock.sendall(start() + b'2\r\na')
        time.sleep(.1)
        assert len(Origin.seen) == before and not select.select([sock], [], [], 0)[0]
        sock.sendall(b'b\r\n2\r\ncd\r\n0\r\nX-Test: yes\r\n\r\n'
                     b'GET /next HTTP/1.1\r\nHost: test\r\n\r\n')
        first, pending = receive(sock)
        second, pending = receive(sock, pending)
        assert (first, second, pending) == (200, 204, b'')
        sock.sendall(start('/local') + b'0\r\n\r\n')
        assert receive(sock)[0] == 204
    assert Origin.seen[before:] == [('/proxy', b'abcd', [b'X-Test: yes\r\n'])], Origin.seen
    with socket.create_connection(('127.0.0.1', port), timeout=5) as sock:
        sock.sendall(start('/jit/ok') + b'1\r\n')
        time.sleep(.05)
        assert not select.select([sock], [], [], 0)[0]
        sock.sendall(b'a\r\n0\r\n\r\n')
        assert receive(sock)[0] == 200
    request(port, start('/needs') + b'0\r\n\r\n', 411)
    request(port, start(extra=b'Expect: 100-continue\r\n') + b'0\r\n\r\n', 411)
    request(port, start(extra=b'Connection: upgrade\r\n') + b'0\r\n\r\n', 411)
    request(port, start(extra=b'Connection: close, upgrade\r\n') + b'0\r\n\r\n', 411)
    request(port, start().replace(b'Transfer-Encoding: chunked', b'Transfer-Encoding: gzip, chunked') + b'0\r\n\r\n', 411)
    count = len(Origin.seen)
    request(port, start() + b'5\r\nabcdeX', 413)
    with socket.create_connection(('127.0.0.1', port), timeout=5) as sock:
        sock.sendall(start() + b'5\r\nabcde')
        assert receive(sock)[0] == 413
    request(port, start() + b'2\r\nabX', 400)
    with socket.create_connection(('127.0.0.1', port), timeout=5) as sock:
        sock.sendall(start() + b'0\r\nX-Large: ' + b'a' * 16350)
        assert receive(sock)[0] == 413
    with socket.create_connection(('127.0.0.1', port), timeout=5) as sock:
        sock.sendall(start() + b'2\r\na')
        sock.shutdown(socket.SHUT_WR)
        assert sock.recv(1024) == b''
    assert len(Origin.seen) == count


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--server', required=True)
    parser.add_argument('--backend', choices=('epoll', 'io_uring'), required=True)
    args = parser.parse_args()
    origin = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Origin)
    threading.Thread(target=origin.serve_forever, daemon=True).start()
    try:
        with gateway(args, origin, False) as port:
            request(port, start() + b'0\r\n\r\n', 411)
        with gateway(args, origin, True) as port:
            exercise(port)
    finally:
        origin.shutdown()
        origin.server_close()
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
