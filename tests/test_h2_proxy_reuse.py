#!/usr/bin/env python3
"""Sequential H2 streams reuse one client connection across H1 upstreams."""
import argparse
import http.server
from pathlib import Path
import re
import socket
import subprocess
import tempfile
import threading
import time

from auth_h2_fixture import frame, status, string
from test_cli_access_log_host import known_io_uring_environment_failure


class Origin(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    seen = []
    lock = threading.Lock()

    def log_message(self, *args):
        pass

    def respond(self):
        body = self.rfile.read(int(self.headers.get('Content-Length', '0')))
        with self.lock:
            type(self).seen.append((self.command, self.path, body))
        output = ('reply:' + self.path).encode()
        self.send_response(200)
        self.send_header('Content-Length', str(len(output)))
        self.end_headers()
        self.wfile.write(output[:1])
        self.wfile.flush()
        time.sleep(.025)
        self.wfile.write(output[1:])
        self.wfile.flush()
        # Keep the upstream HTTP/1 connection alive until the gateway closes it.

    do_GET = respond
    do_POST = respond


def run_streams(port):
    def headers(method, path, size=None):
        block = (b'\x82' if method == 'GET' else b'\x83') + b'\x86\x04' + string(path)
        block += b'\x01' + string('localhost')
        if size is not None:
            block += b'\x00' + string('content-length') + string(str(size))
        return block

    with socket.create_connection(('127.0.0.1', port), timeout=8) as client:
        client.sendall(b'PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n' + frame(4, 0, 0))
        def exact(n):
            data = b''
            while len(data) < n:
                chunk = client.recv(n - len(data))
                assert chunk, 'connection closed before response'
                data += chunk
            return data
        def response(stream_id):
            result, body = None, b''
            for _ in range(100):
                head = exact(9)
                payload = exact(int.from_bytes(head[:3], 'big'))
                kind, flags = head[3:5]
                stream = int.from_bytes(head[5:], 'big') & 0x7fffffff
                assert kind not in (3, 7), (kind, stream, payload)
                if kind == 4 and not flags & 1:
                    client.sendall(frame(4, 1, 0))
                if stream == stream_id and kind == 1:
                    result = status(payload)
                if stream == stream_id and kind == 0:
                    body += payload
                if stream == stream_id and kind in (0, 1) and flags & 1:
                    return result, body
            raise AssertionError('response did not end')
        client.sendall(frame(1, 5, 1, headers('GET', '/first')))
        assert response(1) == (200, b'reply:/first')
        client.sendall(frame(1, 5, 3, headers('GET', '/second')))
        assert response(3) == (200, b'reply:/second')
        trailers = b'\x00' + string('x-end') + string('yes')
        client.sendall(frame(1, 4, 5, headers('POST', '/trailer', 4)) +
                       frame(0, 0, 5, b'ab') + frame(0, 0, 5, b'cd') +
                       frame(1, 5, 5, trailers))
        assert response(5) == (200, b'reply:/trailer')
        client.sendall(frame(1, 5, 7, headers('GET', '/last')))
        assert response(7) == (200, b'reply:/last')


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--server', required=True)
    parser.add_argument('--backend', choices=('epoll', 'io_uring'), required=True)
    args = parser.parse_args()
    origin = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Origin)
    threading.Thread(target=origin.serve_forever, daemon=True).start()
    process = None
    try:
        with tempfile.TemporaryDirectory(prefix='rut-h2-reuse-') as directory:
            path = Path(directory)
            source = path / 'main.rut'
            source.write_text(f'upstream service at "127.0.0.1:{origin.server_port}"\n'
                              'route GET "/" { return forward(service, load_balance: .roundRobin) }\n'
                              'route POST "/" { return forward(service, load_balance: .roundRobin, '
                              'target_transform: { strip_prefix: "/", replace_prefix: "/", mode: .rawPrefix }) }\n')
            log = path / 'server.log'
            with log.open('wb') as output:
                process = subprocess.Popen([args.server, '0', str(source), '--backend', args.backend,
                                            '--no-pin', '--shards', '1', '--drain', '0'],
                                           stdout=output, stderr=subprocess.STDOUT)
            deadline = time.monotonic() + 60
            while time.monotonic() < deadline:
                text = log.read_text(errors='replace')
                match = re.search(r'Listening on port (\d+) with', text)
                if match:
                    port = int(match[1])
                    break
                if process.poll() is not None:
                    if args.backend == 'io_uring' and known_io_uring_environment_failure(text):
                        return 77
                    raise AssertionError(text)
                time.sleep(.025)
            else:
                raise AssertionError(log.read_text(errors='replace'))
            run_streams(port)
            assert Origin.seen == [('GET', '/first', b''), ('GET', '/second', b''),
                                   ('POST', '/trailer', b'abcd'), ('GET', '/last', b'')], Origin.seen
    finally:
        if process is not None and process.poll() is None:
            process.terminate()
            process.wait(timeout=10)
        origin.shutdown()
        origin.server_close()
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
