#!/usr/bin/env python3
"""Dual-backend E2E test for forward(upstream, buffered: true) and dynamic response(status, body: ...)."""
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

from test_cli_access_log_host import known_io_uring_environment_failure


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--server', required=True)
    parser.add_argument('--backend', choices=('epoll', 'io_uring'), required=True)
    args = parser.parse_args()

    class Origin(BaseHTTPRequestHandler):
        protocol_version = 'HTTP/1.1'

        def do_GET(self):
            if self.path == '/ok':
                payload = b'{"secret":"token123","public":"hello"}'
                self.send_response(201)
                self.send_header('Content-Type', 'application/json')
                self.send_header('X-Origin', 'v1')
                self.send_header('Content-Length', str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
            elif self.path == '/fail500':
                payload = b'internal stack trace'
                self.send_response(500)
                self.send_header('Content-Length', str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
            elif self.path == '/slow':
                time.sleep(0.5)
                self.send_response(200)
                self.send_header('Content-Length', '2')
                self.end_headers()
                self.wfile.write(b'ok')
            else:
                self.send_response(404)
                self.send_header('Content-Length', '0')
                self.end_headers()

        def do_POST(self):
            n = int(self.headers.get('Content-Length', '0'))
            body = self.rfile.read(n)
            hdr = self.headers.get('X-Client', '')
            out = (hdr + ':' + body.decode()).encode()
            self.send_response(202)
            self.send_header('Content-Length', str(len(out)))
            self.end_headers()
            self.wfile.write(out)

        def log_message(self, *unused):
            pass

    origin = ThreadingHTTPServer(('127.0.0.1', 0), Origin)
    thread = threading.Thread(target=origin.serve_forever, daemon=True)
    thread.start()

    # Reserve a closed port for unreachable upstream test
    closed = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    closed.bind(('127.0.0.1', 0))
    dead_port = closed.getsockname()[1]
    closed.close()

    process = None
    try:
        with tempfile.TemporaryDirectory(prefix='rut-fwd-buf-') as tmp:
            root = Path(tmp)
            source, log = root / 'app.rut', root / 'server.log'
            source.write_text(f'''
upstream backend {{ host: "127.0.0.1", port: {origin.server_port} }}
upstream dead {{ host: "127.0.0.1", port: {dead_port} }}

route GET "/ok" {{
    let upOpt = forward(backend, buffered: true)
    guard let up = upOpt else {{ return 502 }}
    guard let statusNode = json.get(up, "/status") else {{ return 502 }}
    let status = json.int(statusNode).or(502)
    guard let rawNode = json.get(up, "/body") else {{ return 500 }}
    guard let raw = json.string(rawNode) else {{ return 500 }}
    guard let hdrNode = json.get(up, "/headers/x-origin/0") else {{ return 500 }}
    guard json.string(hdrNode).or("") == "v1" else {{ return 500 }}
    guard let doc = json.parse(raw) else {{ return 500 }}
    guard let pubNode = json.get(doc, "/public") else {{ return 500 }}
    let pub = json.string(pubNode).or("")
    return response(status, body: pub, headers: {{ "X-Transformed": "1" }})
}}

route POST "/echo" {{
    let upOpt = forward(backend, buffered: true)
    guard let up = upOpt else {{ return 502 }}
    guard let statusNode = json.get(up, "/status") else {{ return 502 }}
    let status = json.int(statusNode).or(502)
    guard let bodyNode = json.get(up, "/body") else {{ return 500 }}
    guard let body = json.string(bodyNode) else {{ return 500 }}
    return response(status, body: body, headers: {{ "X-Buffered-Post": "yes" }})
}}

route GET "/fail500" {{
    let upOpt = forward(backend, buffered: true)
    guard let up = upOpt else {{ return 502 }}
    guard let statusNode = json.get(up, "/status") else {{ return 502 }}
    let status = json.int(statusNode).or(502)
    if status >= 500 {{
        return response(503, body: "sanitized error", headers: {{ "X-Exit-Transform": "1" }})
    }} else {{
        return response(status)
    }}
}}

route GET "/slow" {{
    let upOpt = forward(backend, buffered: true, timeoutMs: 80)
    guard let up = upOpt else {{ return 504 }}
    guard let statusNode = json.get(up, "/status") else {{ return 502 }}
    let status = json.int(statusNode).or(502)
    return response(status)
}}

route GET "/dead" {{
    let upOpt = forward(dead, buffered: true, timeoutMs: 300)
    guard let up = upOpt else {{ return 502 }}
    return 200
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
                # 1. Buffered GET + JSON body redaction + dynamic status (201) + custom header
                conn.request('GET', '/ok')
                r = conn.getresponse()
                data = r.read()
                assert r.status == 201, (r.status, data)
                assert data == b'hello', data
                assert r.getheader('X-Transformed') == '1', r.getheaders()

                # 2. Buffered POST forwarding body + custom request header + dynamic status (202)
                conn.request('POST', '/echo', body=b'payload', headers={'X-Client': 'rut'})
                r = conn.getresponse()
                data = r.read()
                assert r.status == 202, (r.status, data)
                assert data == b'rut:payload', data
                assert r.getheader('X-Buffered-Post') == 'yes', r.getheaders()

                # 3. Exit transformer: upstream 500 -> 503 with sanitized body
                conn.request('GET', '/fail500')
                r = conn.getresponse()
                data = r.read()
                assert r.status == 503, (r.status, data)
                assert data == b'sanitized error', data
                assert r.getheader('X-Exit-Transform') == '1', r.getheaders()

                # 4. Timeout fail-closed -> nil -> 504
                conn.request('GET', '/slow')
                r = conn.getresponse()
                r.read()
                assert r.status == 504, r.status

                # 5. Unreachable upstream fail-closed -> nil -> 502
                conn.request('GET', '/dead')
                r = conn.getresponse()
                r.read()
                assert r.status == 502, r.status
            finally:
                conn.close()

            print(f'PASS: {args.backend} forward(buffered: true) & dynamic response(status, body: ...)')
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
