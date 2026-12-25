#!/usr/bin/env python3
"""HTTP/1 chunked SSE progress, stalls, backpressure and cancellation."""
import argparse
from contextlib import closing
import http.client
import http.server
from pathlib import Path
import re
import socket
import struct
import subprocess
import tempfile
import threading
import time

FIRST = b'data: first\n\n'
LAST = 'data: euro \u20ac\nline: two\n\n'.encode()
HEARTBEAT = b': keepalive\n\n'
BULK = b'z' * 8192
BULK_COUNT = 1024


def chunk(data):
    return f'{len(data):x}\r\n'.encode() + data + b'\r\n'


class Origin(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

    def log_message(self, *args):
        pass

    def do_GET(self):
        state = self.server.state
        path = self.path
        try:
            self.connection.sendall(b'HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n'
                                    b'Transfer-Encoding: chunked\r\n'
                                    b'Cache-Control: no-cache, no-transform\r\n\r\n')
            if path.endswith('/paced'):
                state['last_id'] = self.headers.get('Last-Event-ID')
                self.connection.sendall(chunk(FIRST))
                assert state['next'].wait(8)
                # A Unicode scalar and line delimiters cross chunk boundaries.
                for part in (LAST[:12], LAST[12:13], LAST[13:]):
                    self.connection.sendall(chunk(part))
                for _ in range(6):
                    self.connection.sendall(chunk(HEARTBEAT))
                    time.sleep(.4)
                self.connection.sendall(b'0\r\n\r\n')
            elif path.endswith('/stall') or path.endswith('/partial'):
                self.connection.sendall(chunk(FIRST) if path.endswith('/stall') else b'8\r\nabc')
                self.connection.settimeout(8)
                try:
                    data = self.connection.recv(1)
                    if data == b'':
                        state['closed'].set()
                except socket.timeout:
                    pass
                except ConnectionError:
                    state['closed'].set()
            elif path.endswith('/unlimited'):
                self.connection.sendall(chunk(FIRST))
                time.sleep(3)
                self.connection.sendall(chunk(LAST) + b'0\r\n\r\n')
            elif path.endswith('/backpressure'):
                self.connection.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 16384)
                self.connection.sendall(chunk(FIRST))
                state['bulk_started'].set()
                for _ in range(BULK_COUNT):
                    self.connection.sendall(chunk(BULK))
                self.connection.sendall(b'0\r\n\r\n')
                state['bulk_sent'].set()
            elif path.endswith('/reset'):
                self.connection.sendall(chunk(FIRST))
                state['reset_started'].set()
                for _ in range(200):
                    self.connection.sendall(chunk(HEARTBEAT))
                    time.sleep(.05)
            else:
                self.connection.sendall(chunk(b'data: ok\n\n') + b'0\r\n\r\n')
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
            if path.endswith('/reset'):
                state['reset_closed'].set()
        except BaseException as exc:
            state['errors'].append((path, repr(exc)))


def open_request(port, path, headers=None):
    conn = http.client.HTTPConnection('127.0.0.1', port, timeout=10)
    conn.request('GET', path, headers=headers or {})
    response = conn.getresponse()
    assert response.status == 200, (path, response.status)
    return conn, response


def recovery(port):
    conn, response = open_request(port, '/limited/ok')
    with closing(conn):
        assert response.read() == b'data: ok\n\n'


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--server', required=True)
    parser.add_argument('--backend', required=True, choices=('epoll', 'io_uring'))
    args = parser.parse_args()
    state = {'next': threading.Event(), 'closed': threading.Event(),
             'bulk_started': threading.Event(), 'bulk_sent': threading.Event(),
             'reset_started': threading.Event(), 'reset_closed': threading.Event(),
             'last_id': None, 'errors': []}
    origin = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Origin)
    origin.daemon_threads = True
    origin.state = state
    thread = threading.Thread(target=origin.serve_forever, daemon=True)
    thread.start()
    process = None
    try:
        with tempfile.TemporaryDirectory(prefix='rut-sse-') as directory:
            root = Path(directory)
            source = root / 'gateway.rut'
            source.write_text(
                f'upstream limited {{ host: "127.0.0.1", port: {origin.server_port}, response_body_idle_timeout: 2s }}\n'
                f'upstream unlimited {{ host: "127.0.0.1", port: {origin.server_port} }}\n'
                'route "/limited" { return forward(limited, load_balance: .roundRobin) }\n'
                'route "/unlimited" { return forward(unlimited, load_balance: .roundRobin) }\n')
            log = root / 'gateway.log'
            with log.open('wb') as output:
                process = subprocess.Popen([args.server, '0', str(source), '--backend', args.backend,
                                            '--no-pin', '--shards', '1', '--drain', '0'],
                                           stdout=output, stderr=subprocess.STDOUT)
            deadline = time.monotonic() + 30
            while time.monotonic() < deadline:
                text = log.read_text(errors='replace')
                match = re.search(r'Listening on port (\d+)', text)
                if match:
                    port = int(match[1])
                    break
                if process.poll() is not None:
                    if args.backend == 'io_uring' and 'io_uring is unavailable' in text:
                        return 77
                    raise AssertionError(text)
                time.sleep(.025)
            else:
                raise AssertionError(log.read_text(errors='replace'))

            conn, response = open_request(port, '/limited/paced', {'Last-Event-ID': 'event-42'})
            with closing(conn):
                assert response.read(len(FIRST)) == FIRST
                assert state['last_id'] == 'event-42'
                state['next'].set()
                assert response.read() == LAST + HEARTBEAT * 6
                conn.request('GET', '/limited/ok')
                assert conn.getresponse().read() == b'data: ok\n\n'
            for path, marker in (('/limited/stall', chunk(FIRST)), ('/limited/partial', b'8\r\nabc')):
                state['closed'].clear()
                with closing(socket.create_connection(('127.0.0.1', port), timeout=8)) as client:
                    client.sendall(f'GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n'.encode())
                    wire = bytearray()
                    while True:
                        part = client.recv(4096)
                        if not part:
                            break
                        wire.extend(part)
                    assert wire.startswith(b'HTTP/1.1 200'), wire
                    assert marker in wire, (path, wire)
                    assert not wire.endswith(b'0\r\n\r\n'), wire
                assert state['closed'].wait(5), path
                recovery(port)
            conn, response = open_request(port, '/unlimited/unlimited')
            with closing(conn):
                assert response.read(len(FIRST)) == FIRST
                assert response.read() == LAST
            conn, response = open_request(port, '/limited/backpressure')
            with closing(conn):
                assert response.read(len(FIRST)) == FIRST
                assert state['bulk_started'].wait(3)
                time.sleep(3)
                assert not state['bulk_sent'].is_set(), 'source did not experience backpressure'
                assert response.read() == BULK * BULK_COUNT
                assert state['bulk_sent'].wait(3)
            conn, response = open_request(port, '/limited/reset')
            assert response.read(len(FIRST)) == FIRST
            assert state['reset_started'].wait(3)
            conn.sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack('ii', 1, 0))
            response.close()
            conn.close()
            assert state['reset_closed'].wait(8), 'upstream did not observe reset'
            recovery(port)
            assert not state['errors'], state['errors']
        return 0
    finally:
        if process is not None:
            process.terminate()
            process.wait(timeout=10)
        origin.shutdown()
        origin.server_close()
        thread.join(timeout=5)


if __name__ == '__main__':
    raise SystemExit(main())
