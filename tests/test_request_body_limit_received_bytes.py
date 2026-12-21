#!/usr/bin/env python3
"""Dual-backend E2E test for @requestBodyLimit(max: ..., mode: .receivedBytes) on H1 chunked & H2 DATA."""
import argparse
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import re
import socket
import subprocess
import tempfile
import threading
import time

from auth_h2_fixture import frame, status, string
from test_cli_access_log_host import known_io_uring_environment_failure


def h2_stream_no_cl(port, path, chunks):
    block = b'\x83\x86\x04' + string(path) + b'\x01' + string('localhost')
    with socket.create_connection(('127.0.0.1', port), timeout=8) as client:
        client.sendall(b'PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n' + frame(4, 0, 0) +
                       frame(1, 4, 1, block))
        for idx, chunk in enumerate(chunks):
            end = 1 if idx == len(chunks) - 1 else 0
            client.sendall(frame(0, end, 1, chunk))
            if not end:
                time.sleep(0.01)

        def exact(n):
            data = b''
            while len(data) < n:
                part = client.recv(n - len(data))
                assert part, 'unexpected EOF'
                data += part
            return data

        while True:
            hdr = exact(9)
            payload = exact(int.from_bytes(hdr[:3], 'big'))
            kind, flags = hdr[3:5]
            stream = int.from_bytes(hdr[5:9], 'big') & 0x7fffffff
            if kind == 4 and not (flags & 1):
                client.sendall(frame(4, 1, 0))
            if kind == 1 and stream == 1:
                return status(payload)


def h1_chunked_request(port, path, chunks, split=False):
    with socket.create_connection(('127.0.0.1', port), timeout=5) as client:
        client.settimeout(5)
        head = (
            f'POST {path} HTTP/1.1\r\n'
            f'Host: test\r\n'
            f'Transfer-Encoding: chunked\r\n'
            f'Connection: close\r\n\r\n'
        ).encode()
        if not split:
            body = b''.join(f'{len(c):x}\r\n'.encode() + c + b'\r\n' for c in chunks) + b'0\r\n\r\n'
            client.sendall(head + body)
        else:
            client.sendall(head)
            for c in chunks:
                time.sleep(0.02)
                try:
                    client.sendall(f'{len(c):x}\r\n'.encode() + c + b'\r\n')
                except OSError:
                    break
            try:
                time.sleep(0.02)
                client.sendall(b'0\r\n\r\n')
            except OSError:
                pass
        resp = bytearray()
        while True:
            try:
                part = client.recv(4096)
            except OSError:
                break
            if not part:
                break
            resp.extend(part)
        return bytes(resp)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--server', required=True)
    parser.add_argument('--backend', choices=('epoll', 'io_uring'), required=True)
    args = parser.parse_args()

    lock = threading.Lock()
    received = []

    class Origin(BaseHTTPRequestHandler):
        protocol_version = 'HTTP/1.1'

        def do_POST(self):
            if self.headers.get('Transfer-Encoding', '').lower() == 'chunked':
                buf = bytearray()
                while True:
                    line = self.rfile.readline().strip()
                    size = int(line, 16)
                    if size == 0:
                        self.rfile.readline()
                        break
                    buf.extend(self.rfile.read(size))
                    self.rfile.read(2)
                data = bytes(buf)
            else:
                data = self.rfile.read(int(self.headers.get('Content-Length', '0')))
            with lock:
                received.append((self.path, data))
            self.send_response(200)
            self.send_header('Content-Length', '2')
            self.end_headers()
            self.wfile.write(b'ok')

        def log_message(self, *unused):
            pass

    origin = ThreadingHTTPServer(('127.0.0.1', 0), Origin)
    thread = threading.Thread(target=origin.serve_forever, daemon=True)
    thread.start()
    process = None
    try:
        with tempfile.TemporaryDirectory(prefix='rut-body-limit-rx-') as tmp:
            root = Path(tmp)
            source, log = root / 'app.rut', root / 'server.log'
            source.write_text(f'''
upstream backend {{ host: "127.0.0.1", port: {origin.server_port} }}

@requestBodyLimit(max: 4b, mode: .receivedBytes)
route POST "/proxy" {{ return forward(backend, load_balance: .roundRobin) }}

@requestBodyLimit(max: 4b, mode: .receivedBytes)
route POST "/local" {{ return 204 }}

@requestBodyLimit(max: 4b, mode: .receivedBytes)
route POST "/jit" {{
    if req.header("X-Allow").or("") == "1" {{ return 204 }} else {{ return 403 }}
}}

@requestBodyLimit(max: 4b, mode: .contentLength)
route POST "/strict" {{ return 204 }}
''')
            with log.open('wb') as stream:
                process = subprocess.Popen(
                    [args.server, '0', str(source), '--shards', '1',
                     '--no-pin', '--drain', '0', '--backend', args.backend],
                    stdout=stream, stderr=subprocess.STDOUT)
            deadline = time.monotonic() + 30
            while time.monotonic() < deadline:
                text = log.read_text(errors='replace')
                m = re.search(r'Listening on port (\d+) with', text)
                if m:
                    port = int(m[1])
                    break
                if process.poll() is not None:
                    if args.backend == 'io_uring' and known_io_uring_environment_failure(text):
                        return 77
                    raise AssertionError(text)
                time.sleep(0.025)
            else:
                raise AssertionError(log.read_text(errors='replace'))

            # 1. H1 chunked <= 4 bytes (single packet & multi-packet split) succeeds and forwards!
            r = h1_chunked_request(port, '/proxy', [b'ab', b'cd'], split=False)
            assert r.startswith(b'HTTP/1.1 200 '), r
            r = h1_chunked_request(port, '/proxy', [b'a', b'bc', b'd'], split=True)
            assert r.startswith(b'HTTP/1.1 200 '), r
            r = h1_chunked_request(port, '/local', [b'12', b'34'], split=True)
            assert r.startswith(b'HTTP/1.1 204 '), r

            # 2. H1 chunked > 4 bytes (single & split) rejected with 413 and NOT forwarded!
            r = h1_chunked_request(port, '/proxy', [b'ab', b'cde'], split=False)
            assert r.startswith(b'HTTP/1.1 413 '), r
            r = h1_chunked_request(port, '/proxy', [b'ab', b'cd', b'e'], split=True)
            assert r.startswith(b'HTTP/1.1 413 '), r
            r = h1_chunked_request(port, '/local', [b'123', b'45'], split=True)
            assert r.startswith(b'HTTP/1.1 413 '), r

            # 3. H1 Content-Length > 4 still fast-fails with 413 on receivedBytes mode
            conn = http.client.HTTPConnection('127.0.0.1', port, timeout=5)
            conn.request('POST', '/proxy', body=b'abcde')
            assert conn.getresponse().status == 413
            conn.close()

            # 4. H1 strict contentLength mode still rejects chunked with 411
            r = h1_chunked_request(port, '/strict', [b'a'], split=False)
            assert r.startswith(b'HTTP/1.1 411 '), r

            # 5. H2 DATA without Content-Length: <= 4 bytes succeeds, > 4 bytes returns 413!
            assert h2_stream_no_cl(port, '/local', [b'ab', b'cd']) == 204
            assert h2_stream_no_cl(port, '/local', [b'ab', b'cd', b'e']) == 413
            assert h2_stream_no_cl(port, '/jit', [b'12', b'34']) == 403
            assert h2_stream_no_cl(port, '/jit', [b'12', b'345']) == 413
            assert h2_stream_no_cl(port, '/strict', [b'a']) == 411

            # Verify origin NEVER received any >4 byte payload
            with lock:
                assert received == [('/proxy', b'abcd'), ('/proxy', b'abcd')], received
            print(f'PASS: {args.backend} @requestBodyLimit(mode: .receivedBytes) H1 chunked & H2 DATA')
    finally:
        if process is not None and process.poll() is None:
            process.terminate()
            process.wait(timeout=10)
        origin.shutdown()
        origin.server_close()
        thread.join(timeout=2)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
