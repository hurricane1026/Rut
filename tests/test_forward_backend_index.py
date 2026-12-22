#!/usr/bin/env python3
"""Dual-backend E2E test for programmable forward(upstream, backend: expr)."""
import argparse
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import re
import subprocess
import tempfile
import threading
import time

from test_cli_access_log_host import known_io_uring_environment_failure


def start_origin(label: bytes):
    class Origin(BaseHTTPRequestHandler):
        protocol_version = 'HTTP/1.1'

        def do_GET(self):
            self.send_response(200)
            self.send_header('Content-Length', str(len(label)))
            self.end_headers()
            self.wfile.write(label)

        def log_message(self, *unused):
            pass

    srv = ThreadingHTTPServer(('127.0.0.1', 0), Origin)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, t


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--server', required=True)
    parser.add_argument('--backend', choices=('epoll', 'io_uring'), required=True)
    args = parser.parse_args()

    origins = [start_origin(f'backend-{i}'.encode()) for i in range(3)]
    process = None
    try:
        ports = [s.server_port for s, _ in origins]
        with tempfile.TemporaryDirectory(prefix='rut-fwd-backend-') as tmp:
            root = Path(tmp)
            source, log = root / 'app.rut', root / 'server.log'
            source.write_text(f'''
upstream pool {{
    backends: ["127.0.0.1:{ports[0]}", "127.0.0.1:{ports[1]}", "127.0.0.1:{ports[2]}"]
}}

route GET "/dyn" {{
    guard let idx = parseInt(req.header("X-Backend").or("")) else {{ return 400 }}
    return forward(pool, backend: idx)
}}

route GET "/fixed" {{
    return forward(pool, backend: 1)
}}

route GET "/dyn-int" {{
    guard let parsed = parseInt(req.header("X-Big").or("")) else {{ return 400 }}
    let idx: int = int(parsed)
    return forward(pool, backend: idx)
}}

route GET "/dyn-int-huge" {{
    guard let parsed = parseInt(req.header("X-Big").or("")) else {{ return 400 }}
    let idx: int = int(parsed) + 18446744073709551616
    return forward(pool, backend: idx)
}}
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

            conn = http.client.HTTPConnection('127.0.0.1', port, timeout=5)
            try:
                # Dynamic selection hits exact backend 0, 1, 2
                for idx in (2, 0, 1, 0, 2):
                    conn.request('GET', '/dyn', headers={'X-Backend': str(idx)})
                    r = conn.getresponse()
                    data = r.read()
                    assert (r.status, data) == (200, f'backend-{idx}'.encode()), (idx, r.status, data)

                # Fixed literal backend: 1
                conn.request('GET', '/fixed')
                r = conn.getresponse()
                assert (r.status, r.read()) == (200, b'backend-1')

                # Out-of-range indices fail closed with 503
                for bad in ('-1', '3', '99'):
                    conn.request('GET', '/dyn', headers={'X-Backend': bad})
                    r = conn.getresponse()
                    r.read()
                    assert r.status == 503, (bad, r.status)

                # Nonconstant 128-bit Int backend: expression selects valid indices
                # and fails closed on negative and >= 2^64 values (not blindly truncated).
                for idx in (0, 1, 2):
                    conn.request('GET', '/dyn-int', headers={'X-Big': str(idx)})
                    r = conn.getresponse()
                    data = r.read()
                    assert (r.status, data) == (200, f'backend-{idx}'.encode()), (idx, r.status, data)
                conn.request('GET', '/dyn-int', headers={'X-Big': '-1'})
                r = conn.getresponse()
                r.read()
                assert r.status == 503, r.status
                conn.request('GET', '/dyn-int-huge', headers={'X-Big': '0'})
                r = conn.getresponse()
                r.read()
                assert r.status == 503, r.status
            finally:
                conn.close()

            print(f'PASS: {args.backend} forward(upstream, backend: idx) programmable selection')
    finally:
        if process is not None and process.poll() is None:
            process.terminate()
            process.wait(timeout=10)
        for srv, t in origins:
            srv.shutdown()
            srv.server_close()
            t.join(timeout=2)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
