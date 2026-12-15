#!/usr/bin/env python3
"""A persistent H2 TLS connection can forward multiple H1 upstream requests."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import http.server
from pathlib import Path
import re
import socket
import ssl
import subprocess
import tempfile
import threading
import time

from auth_h2_fixture import frame, status, string


class H2Client:
    def __init__(self, port, testdata):
        context = ssl.create_default_context(cafile=str(testdata / 'localhost_cert.pem'))
        context.set_alpn_protocols(['h2'])
        self.socket = context.wrap_socket(socket.create_connection(('127.0.0.1', port), timeout=5),
                                          server_hostname='localhost')
        assert self.socket.selected_alpn_protocol() == 'h2'
        self.socket.sendall(b'PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n' + frame(4, 0, 0))
        self.stream = 1

    def request(self, path):
        stream = self.stream
        self.stream += 2
        fields = b'\x82\x87\x04' + string(path) + b'\x01' + string('localhost')
        self.socket.sendall(frame(1, 5, stream, fields))
        def exact(length):
            output = b''
            while len(output) < length:
                chunk = self.socket.recv(length - len(output))
                assert chunk, 'H2 connection closed'
                output += chunk
            return output
        code, body = None, b''
        for _ in range(80):
            header = exact(9)
            payload = exact(int.from_bytes(header[:3], 'big'))
            kind, flags = header[3:5]
            current = int.from_bytes(header[5:], 'big') & 0x7fffffff
            assert kind not in (3, 7), (kind, current)
            if kind == 4 and not flags & 1:
                self.socket.sendall(frame(4, 1, 0))
            if current == stream and kind == 1:
                code = status(payload)
            if current == stream and kind == 0:
                body += payload
            if current == stream and kind in (0, 1) and flags & 1:
                assert code is not None
                return code, body
        raise AssertionError('H2 response incomplete')

    def close(self):
        self.socket.close()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--server', required=True)
    parser.add_argument('--testdata', required=True)
    parser.add_argument('--backend', choices=('epoll', 'io_uring'), required=True)
    args = parser.parse_args()
    data = Path(args.testdata).resolve()
    received = []
    stalled_closed = threading.Event()
    split_entered, split_release = threading.Event(), threading.Event()
    class Origin(http.server.BaseHTTPRequestHandler):
        protocol_version = 'HTTP/1.1'
        def do_GET(self):
            received.append(self.path)
            if self.path == '/stalled':
                # Keep the old origin open past the gateway's upstream deadline.
                self.connection.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\na')
                self.connection.settimeout(50)
                self.close_connection = True
                if self.connection.recv(1) == b'':
                    stalled_closed.set()
                return
            if self.path == '/split':
                self.connection.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\na')
                split_entered.set()
                assert split_release.wait(5)
                self.connection.sendall(b'bcdef')
                return
            if self.path == '/truncated':
                self.connection.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nx')
                self.close_connection = True
                return
            body = f'response-{len(received)}'.encode()
            self.connection.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: ' +
                                    str(len(body)).encode() + b'\r\n\r\n' + body)
        def log_message(self, *unused):
            pass
    origin = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Origin)
    worker = threading.Thread(target=origin.serve_forever, daemon=True)
    worker.start()
    process = None
    try:
        with tempfile.TemporaryDirectory(prefix='rut-h2-repeat-') as directory:
            root = Path(directory)
            program, log = root / 'gateway.rut', root / 'gateway.log'
            program.write_text(f'''upstream backend at "127.0.0.1:{origin.server_port}"
route GET "/proxy" {{ return forward(backend, load_balance: .roundRobin) }}
route GET "/truncated" {{ return forward(backend, load_balance: .roundRobin) }}
route GET "/split" {{ return forward(backend, load_balance: .roundRobin) }}
route GET "/stalled" {{ return forward(backend, load_balance: .roundRobin) }}
route GET "/deny" {{ return 401 }}
''')
            with log.open('wb') as out:
                process = subprocess.Popen([args.server, '0', str(program), '--backend', args.backend,
                    '--shards', '1', '--no-pin', '--drain', '0', '--h2',
                    '--tls-cert', str(data / 'localhost_cert.pem'),
                    '--tls-key', str(data / 'localhost_key.pem')], stdout=out, stderr=subprocess.STDOUT)
            deadline = time.monotonic() + 45
            while True:
                startup = log.read_text(errors='replace')
                found = re.search(r'Listening on port ([0-9]+) with', startup)
                if found:
                    port = int(found.group(1))
                    break
                if process.poll() is not None:
                    if args.backend == 'io_uring' and 'io_uring is unavailable' in startup:
                        return 77
                    raise AssertionError(startup)
                assert time.monotonic() < deadline, startup
                time.sleep(.025)
            program.unlink()
            client = H2Client(port, data)
            try:
                for path, expected in (('/proxy', (200, b'response-1')), ('/deny', (401, b'')),
                                       ('/proxy', (200, b'response-2')), ('/truncated', (502, b'')),
                                       ('/proxy', (200, b'response-4'))):
                    result = client.request(path)
                    assert result == expected, (args.backend, path, result, received)
                with ThreadPoolExecutor(max_workers=1) as pool:
                    pending = pool.submit(client.request, '/split')
                    assert split_entered.wait(5)
                    split_release.set()
                    assert pending.result(timeout=5) == (200, b'abcdef')
                assert client.request('/proxy') == (200, b'response-6')
                assert received == ['/proxy', '/proxy', '/truncated', '/proxy', '/split', '/proxy'], received
                client.socket.settimeout(45)
                assert client.request('/stalled') == (504, b'')
                client.socket.settimeout(5)
                assert client.request('/proxy') == (200, b'response-8')
                assert received[-2:] == ['/stalled', '/proxy']
                assert stalled_closed.wait(3), 'timed-out upstream socket still open'
            finally:
                client.close()
        return 0
    finally:
        split_release.set()
        if process:
            process.terminate()
            try:
                process.wait(timeout=8)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
        origin.shutdown()
        origin.server_close()
        worker.join()


if __name__ == '__main__':
    raise SystemExit(main())
