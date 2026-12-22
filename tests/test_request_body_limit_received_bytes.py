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


def h2_stream_no_cl(port, path, chunks, grpc=False):
    block = b'\x83\x86\x04' + string(path) + b'\x01' + string('localhost')
    if grpc:
        block += b'\x00' + string('content-type') + string('application/grpc')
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


def start_h2_grpc_origin(received, lock):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(('127.0.0.1', 0))
    sock.listen(16)
    stop = threading.Event()

    def exact(conn, n):
        buf = bytearray()
        while len(buf) < n:
            part = conn.recv(n - len(buf))
            if not part:
                return None
            buf.extend(part)
        return bytes(buf)

    def serve_conn(conn):
        conn.settimeout(5)
        try:
            preface = exact(conn, 24)
            if preface != b'PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n':
                return
            conn.sendall(frame(4, 0, 0))
            streams = {}
            while not stop.is_set():
                hdr = exact(conn, 9)
                if hdr is None:
                    break
                length = int.from_bytes(hdr[:3], 'big')
                kind, flags = hdr[3:5]
                sid = int.from_bytes(hdr[5:9], 'big') & 0x7fffffff
                payload = exact(conn, length) if length else b''
                if payload is None:
                    break
                if kind == 4 and not (flags & 1):
                    conn.sendall(frame(4, 1, 0))
                elif kind == 1 and sid:
                    streams.setdefault(sid, bytearray())
                    if flags & 1:
                        with lock:
                            received.append((sid, bytes(streams.pop(sid))))
                        reply = b'\x88' + b'\x00' + string('content-type') + string('application/grpc') + b'\x00' + string('grpc-status') + string('0')
                        conn.sendall(frame(1, 5, sid, reply))
                elif kind == 0 and sid:
                    streams.setdefault(sid, bytearray()).extend(payload)
                    conn.sendall(frame(8, 0, 0, length.to_bytes(4, 'big')))
                    conn.sendall(frame(8, 0, sid, length.to_bytes(4, 'big')))
                    if flags & 1:
                        with lock:
                            received.append((sid, bytes(streams.pop(sid))))
                        reply = b'\x88' + b'\x00' + string('content-type') + string('application/grpc') + b'\x00' + string('grpc-status') + string('0')
                        conn.sendall(frame(1, 5, sid, reply))
        except OSError:
            pass
        finally:
            conn.close()

    def accept_loop():
        sock.settimeout(0.1)
        while not stop.is_set():
            try:
                conn, _ = sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=serve_conn, args=(conn,), daemon=True).start()

    thread = threading.Thread(target=accept_loop, daemon=True)
    thread.start()
    return sock.getsockname()[1], stop, sock, thread


def h1_chunked_request(port, path, chunks, split=False, ext=b''):
    with socket.create_connection(('127.0.0.1', port), timeout=5) as client:
        client.settimeout(5)
        head = (
            f'POST {path} HTTP/1.1\r\n'
            f'Host: test\r\n'
            f'Transfer-Encoding: chunked\r\n'
            f'Connection: close\r\n\r\n'
        ).encode()
        suffix = (b';' + ext) if ext else b''
        if not split:
            body = b''.join(f'{len(c):x}'.encode() + suffix + b'\r\n' + c + b'\r\n' for c in chunks) + b'0\r\n\r\n'
            client.sendall(head + body)
        else:
            client.sendall(head)
            for c in chunks:
                time.sleep(0.02)
                try:
                    client.sendall(f'{len(c):x}'.encode() + suffix + b'\r\n' + c + b'\r\n')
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
    grpc_received = []

    class Origin(BaseHTTPRequestHandler):
        protocol_version = 'HTTP/1.1'

        def do_POST(self):
            if self.headers.get('Transfer-Encoding', '').lower() == 'chunked':
                buf = bytearray()
                while True:
                    line = self.rfile.readline().strip()
                    semi = line.find(b';')
                    if semi >= 0:
                        line = line[:semi]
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
    grpc_port, grpc_stop, grpc_sock, grpc_thread = start_h2_grpc_origin(grpc_received, lock)
    process = None
    try:
        with tempfile.TemporaryDirectory(prefix='rut-body-limit-rx-') as tmp:
            root = Path(tmp)
            source, log, access_log = root / 'app.rut', root / 'server.log', root / 'access.log'
            source.write_text(f'''
upstream backend {{ host: "127.0.0.1", port: {origin.server_port} }}
upstream grpc_backend {{ host: "127.0.0.1", port: {grpc_port}, protocol: .http2 }}

@requestBodyLimit(max: 4b, mode: .receivedBytes)
route POST "/proxy" {{ return forward(backend, load_balance: .roundRobin) }}

@requestBodyLimit(max: 64kb, mode: .receivedBytes)
route POST "/proxy64" {{ return forward(backend, load_balance: .roundRobin) }}

@requestBodyLimit(max: 4b, mode: .receivedBytes)
route POST "/grpc" {{ return forward(grpc_backend, load_balance: .roundRobin) }}

@requestBodyLimit(max: 4b, mode: .receivedBytes)
route POST "/local" {{ return 204 }}

@requestBodyLimit(max: 64kb, mode: .receivedBytes)
route POST "/local64" {{ return 204 }}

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
                     '--no-pin', '--drain', '0', '--metrics',
                     '--access-log', str(access_log), '--backend', args.backend],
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
            expected_local_head = (
                b'POST /local HTTP/1.1\r\n'
                b'Host: test\r\n'
                b'Transfer-Encoding: chunked\r\n'
                b'Connection: close\r\n\r\n'
            )
            expected_local_body = b'2\r\n12\r\n2\r\n34\r\n0\r\n\r\n'
            expected_local_req_size = len(expected_local_head) + len(expected_local_body)
            # Split chunked request followed by pipelined bytes in the final packet
            # must count only this request's framing and body in the access log.
            with socket.create_connection(('127.0.0.1', port), timeout=5) as client:
                client.sendall(expected_local_head)
                time.sleep(0.02)
                client.sendall(expected_local_body + b'GET /ignored HTTP/1.1\r\nHost: test\r\n\r\n')
                resp = client.recv(4096)
                assert resp.startswith(b'HTTP/1.1 204 '), resp

            # 2. H1 chunked > 4 bytes (single & split) rejected with 413 and NOT forwarded!
            r = h1_chunked_request(port, '/proxy', [b'ab', b'cde'], split=False)
            assert r.startswith(b'HTTP/1.1 413 '), r
            r = h1_chunked_request(port, '/proxy', [b'ab', b'cd', b'e'], split=True)
            assert r.startswith(b'HTTP/1.1 413 '), r
            r = h1_chunked_request(port, '/local', [b'123', b'45'], split=True)
            assert r.startswith(b'HTTP/1.1 413 '), r

            # 2b. Verify split chunked verification did NOT double-increment rut_requests_active.
            conn = http.client.HTTPConnection('127.0.0.1', port, timeout=5)
            conn.request('GET', '/metrics')
            mresp = conn.getresponse()
            mtext = mresp.read().decode()
            conn.close()
            m_active = re.search(r'^rut_requests_active\s+(\d+)$', mtext, re.MULTILINE)
            assert m_active is not None, mtext
            assert int(m_active.group(1)) == 1, f'leaked requests_active: {m_active.group(1)}'

            # 2c. In-limit 32 KiB chunked uploads (> 16 KiB slice) succeed via bulk promotion / compaction.
            body32 = b'x' * (32 * 1024)
            r = h1_chunked_request(port, '/proxy64', [body32[:16384], body32[16384:]], split=False)
            assert r.startswith(b'HTTP/1.1 200 '), r[:120]
            r = h1_chunked_request(port, '/local64', [body32[:16384], body32[16384:]], split=False)
            assert r.startswith(b'HTTP/1.1 204 '), r[:120]

            # 2d. Large chunk extensions with tiny decoded body must NOT be rejected with 413.
            r = h1_chunked_request(port, '/proxy', [b'ab'], split=False, ext=b'e' * (32 * 1024))
            assert r.startswith(b'HTTP/1.1 200 '), r[:120]
            r = h1_chunked_request(port, '/local', [b'ab'], split=False, ext=b'e' * (300 * 1024))
            assert r.startswith(b'HTTP/1.1 204 '), r[:120]
            r = h1_chunked_request(port, '/proxy64', [b'ab'], split=False, ext=b'e' * (300 * 1024))
            assert r.startswith(b'HTTP/1.1 503 '), r[:120]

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

            # 6. H2 upstream route (compiled JitHandler) enforces receivedBytes limit without CL
            assert h2_stream_no_cl(port, '/grpc', [b'ab', b'cd'], grpc=True) == 200
            assert h2_stream_no_cl(port, '/grpc', [b'ab', b'cd', b'e'], grpc=True) == 413

            # Verify delayed chunked /local uploads account for exact framing+body bytes
            # and exclude pipelined successor bytes.
            expected_proxy_head = (
                b'POST /proxy HTTP/1.1\r\n'
                b'Host: test\r\n'
                b'Transfer-Encoding: chunked\r\n'
                b'Connection: close\r\n\r\n'
            )
            expected_proxy_single = (
                len(expected_proxy_head) + len(b'2\r\nab\r\n2\r\ncd\r\n0\r\n\r\n')
            )
            expected_proxy_split = (
                len(expected_proxy_head) + len(b'1\r\na\r\n2\r\nbc\r\n1\r\nd\r\n0\r\n\r\n')
            )
            expected_proxy_ext = (
                len(expected_proxy_head) + len(b'2;' + b'e' * (32 * 1024) + b'\r\nab\r\n0\r\n\r\n')
            )
            expected_ext_req_size = (
                len(expected_local_head) + len(b'2;' + b'e' * (300 * 1024) + b'\r\nab\r\n0\r\n\r\n')
            )
            deadline = time.monotonic() + 5
            local_sizes = []
            proxy_sizes = []
            while time.monotonic() < deadline:
                if access_log.exists():
                    lines = access_log.read_text(errors='replace').splitlines()
                    local_sizes = [
                        int(m.group(1))
                        for line in lines
                        if (m := re.search(r' POST /local 204 \d+us (\d+) ', line))
                    ]
                    proxy_sizes = [
                        int(m.group(1))
                        for line in lines
                        if (m := re.search(r' POST /proxy 200 \d+us (\d+) ', line))
                    ]
                    if len(local_sizes) >= 3 and len(proxy_sizes) >= 3:
                        break
                time.sleep(0.025)
            assert local_sizes == [
                expected_local_req_size,
                expected_local_req_size,
                expected_ext_req_size,
            ], local_sizes
            assert proxy_sizes == [
                expected_proxy_single,
                expected_proxy_split,
                expected_proxy_ext,
            ], proxy_sizes

            # Verify origin NEVER received any >4 byte payload on /proxy and received full 32 KiB on /proxy64
            with lock:
                assert received == [
                    ('/proxy', b'abcd'),
                    ('/proxy', b'abcd'),
                    ('/proxy64', body32),
                    ('/proxy', b'ab'),
                ], received
                assert grpc_received == [(1, b'abcd')], grpc_received
            print(f'PASS: {args.backend} @requestBodyLimit(mode: .receivedBytes) H1 chunked & H2 DATA')
    finally:
        if process is not None and process.poll() is None:
            process.terminate()
            process.wait(timeout=10)
        grpc_stop.set()
        grpc_sock.close()
        grpc_thread.join(timeout=2)
        origin.shutdown()
        origin.server_close()
        thread.join(timeout=2)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
