#!/usr/bin/env python3
"""Dual-backend E2E test for forward(upstream, buffered: true) and dynamic response(status, body: ...)."""
import argparse
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import re
import socket
import ssl
import subprocess
import tempfile
import threading
import time

from test_cli_access_log_host import known_io_uring_environment_failure


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--server', required=True)
    parser.add_argument('--testdata', required=True)
    parser.add_argument('--backend', choices=('epoll', 'io_uring'), required=True)
    args = parser.parse_args()

    lock = threading.Lock()
    seen_requests = []
    mtls_peer_certs = []

    class Origin(BaseHTTPRequestHandler):
        protocol_version = 'HTTP/1.1'

        def do_GET(self):
            hdrs = {k.lower(): v for k, v in self.headers.items()}
            with lock:
                seen_requests.append((self.path, hdrs, b''))
            if self.path == '/ok':
                payload = b'{"secret":"token123","public":"hello"}'
                self.send_response(201)
                self.send_header('Content-Type', 'application/json')
                self.send_header('X-Origin', 'v1')
                self.send_header('Content-Length', str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
            elif self.path == '/auth-check':
                user = hdrs.get('x-consumer-id', '')
                has_auth = 'authorization' in hdrs
                out = f'{user}:auth={1 if has_auth else 0}'.encode()
                self.send_response(200)
                self.send_header('Content-Length', str(len(out)))
                self.end_headers()
                self.wfile.write(out)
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
            elif self.path == '/repeat-hdr':
                tags = self.headers.get_all('X-Tag') or []
                out = '|'.join(tags).encode()
                self.send_response(200)
                self.send_header('Content-Length', str(len(out)))
                self.end_headers()
                self.wfile.write(out)
            elif self.path == '/early-hints':
                self.wfile.write(
                    b'HTTP/1.1 103 Early Hints\r\nLink: </style.css>; rel=preload\r\n\r\n'
                    b'HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhints'
                )
                self.wfile.flush()
            else:
                self.send_response(404)
                self.send_header('Content-Length', '0')
                self.end_headers()

        def do_HEAD(self):
            hdrs = {k.lower(): v for k, v in self.headers.items()}
            with lock:
                seen_requests.append(('HEAD:' + self.path, hdrs, b''))
            self.send_response(200)
            self.send_header('Content-Length', '123')
            self.send_header('X-Head-Ok', '1')
            self.end_headers()

        def do_POST(self):
            n = int(self.headers.get('Content-Length', '0'))
            body = self.rfile.read(n)
            hdrs = {k.lower(): v for k, v in self.headers.items()}
            with lock:
                seen_requests.append((self.path, hdrs, body))
            hdr = self.headers.get('X-Client', '')
            out = (hdr + ':' + body.decode()).encode()
            self.send_response(202)
            self.send_header('Content-Length', str(len(out)))
            self.end_headers()
            self.wfile.write(out)

        def log_message(self, *unused):
            pass

    class MtlsOrigin(BaseHTTPRequestHandler):
        protocol_version = 'HTTP/1.1'

        def do_GET(self):
            cert = self.connection.getpeercert()
            with lock:
                mtls_peer_certs.append(cert)
            payload = b'mtls-ok'
            self.send_response(200)
            self.send_header('Content-Length', str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, *unused):
            pass

    class Authorizer(BaseHTTPRequestHandler):
        protocol_version = 'HTTP/1.1'

        def do_GET(self):
            self.send_response(200)
            self.send_header('Content-Length', '0')
            self.send_header('Connection', 'close')
            self.send_header('X-Consumer-ID', 'alice')
            self.end_headers()

        def log_message(self, *unused):
            pass

    cert_path = str(Path(args.testdata) / 'localhost_cert.pem')
    key_path = str(Path(args.testdata) / 'localhost_key.pem')

    origin = ThreadingHTTPServer(('127.0.0.1', 0), Origin)
    mtls_origin = ThreadingHTTPServer(('127.0.0.1', 0), MtlsOrigin)
    mtls_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    mtls_ctx.load_cert_chain(cert_path, key_path)
    mtls_ctx.load_verify_locations(cert_path)
    mtls_ctx.verify_mode = ssl.CERT_REQUIRED
    mtls_origin.socket = mtls_ctx.wrap_socket(mtls_origin.socket, server_side=True)

    authorizer = ThreadingHTTPServer(('127.0.0.1', 0), Authorizer)
    auth_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    auth_ctx.load_cert_chain(cert_path, key_path)
    authorizer.socket = auth_ctx.wrap_socket(authorizer.socket, server_side=True)

    threads = [threading.Thread(target=s.serve_forever, daemon=True)
               for s in (origin, mtls_origin, authorizer)]
    for t in threads:
        t.start()

    # Reserve a closed port for unreachable upstream test
    closed = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    closed.bind(('127.0.0.1', 0))
    dead_port = closed.getsockname()[1]
    closed.close()

    auth_policy = {
        'address': '127.0.0.1',
        'port': authorizer.server_port,
        'serverName': 'localhost',
        'caFile': cert_path,
        'path': '/authorize',
        'identityHeader': 'X-Consumer-ID',
    }
    auth_policy_lit = json.dumps(json.dumps(auth_policy))

    process = None
    try:
        with tempfile.TemporaryDirectory(prefix='rut-fwd-buf-') as tmp:
            root = Path(tmp)
            source, log = root / 'app.rut', root / 'server.log'
            source.write_text(f'''
upstream backend {{ host: "127.0.0.1", port: {origin.server_port} }}
upstream mtls_backend {{
    host: "127.0.0.1",
    port: {mtls_origin.server_port},
    tls: {{ ca: "{cert_path}", server_name: "localhost", cert: "{cert_path}", key: "{key_path}" }}
}}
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

route GET "/pipe" {{
    let upOpt = forward(backend, buffered: true)
    guard let up = upOpt else {{ return 502 }}
    guard let statusNode = json.get(up, "/status") else {{ return 502 }}
    let status = json.int(statusNode).or(502)
    guard let bodyNode = json.get(up, "/body") else {{ return 500 }}
    guard let body = json.string(bodyNode) else {{ return 500 }}
    return response(status, body: body)
}}

route GET "/auth-check" {{
    let authResult = forwardAuthHeader("Authorization", {auth_policy_lit}, 400)
    guard authResult == 1 else {{ return 401 }}
    let upOpt = forward(backend, buffered: true)
    guard let up = upOpt else {{ return 502 }}
    guard let statusNode = json.get(up, "/status") else {{ return 502 }}
    let status = json.int(statusNode).or(502)
    guard let bodyNode = json.get(up, "/body") else {{ return 500 }}
    guard let body = json.string(bodyNode) else {{ return 500 }}
    return response(status, body: body)
}}

route GET "/mtls" {{
    let upOpt = forward(mtls_backend, buffered: true)
    guard let up = upOpt else {{ return 502 }}
    guard let statusNode = json.get(up, "/status") else {{ return 502 }}
    let status = json.int(statusNode).or(502)
    guard let bodyNode = json.get(up, "/body") else {{ return 500 }}
    guard let body = json.string(bodyNode) else {{ return 500 }}
    return response(status, body: body)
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

route HEAD "/head" {{
    let upOpt = forward(backend, buffered: true)
    guard let up = upOpt else {{ return 502 }}
    guard let statusNode = json.get(up, "/status") else {{ return 502 }}
    let status = json.int(statusNode).or(502)
    guard let hdrNode = json.get(up, "/headers/x-head-ok/0") else {{ return 500 }}
    guard json.string(hdrNode).or("") == "1" else {{ return 500 }}
    return response(status)
}}

route GET "/repeat-hdr" {{
    let upOpt = forward(backend, buffered: true)
    guard let up = upOpt else {{ return 502 }}
    guard let statusNode = json.get(up, "/status") else {{ return 502 }}
    let status = json.int(statusNode).or(502)
    guard let bodyNode = json.get(up, "/body") else {{ return 500 }}
    guard let body = json.string(bodyNode) else {{ return 500 }}
    return response(status, body: body)
}}

type WideStatus = Int<0...18446744073709551616>

route GET "/status-i32" {{
    guard let code = parseInt(req.query("status").or("")) else {{ return 400 }}
    return response(code)
}}

route GET "/status-i128" {{
    let q = req.query("big").or("")
    if q == "1" {{
        let code: WideStatus = 18446744073709551616
        return response(code)
    }} else {{
        let code: WideStatus = 201
        return response(code)
    }}
}}

route GET "/early-hints" {{
    let upOpt = forward(backend, buffered: true)
    guard let up = upOpt else {{ return 502 }}
    guard let statusNode = json.get(up, "/status") else {{ return 502 }}
    let status = json.int(statusNode).or(502)
    guard let bodyNode = json.get(up, "/body") else {{ return 500 }}
    guard let body = json.string(bodyNode) else {{ return 500 }}
    return response(status, body: body)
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

                # 6. forwardAuthHeader overrides applied & Authorization stripped before buffered forward
                conn.request('GET', '/auth-check', headers={
                    'Authorization': 'Bearer secret-token',
                    'X-Consumer-ID': 'mallory',
                })
                r = conn.getresponse()
                data = r.read()
                assert r.status == 200, (r.status, data)
                assert data == b'alice:auth=0', data

                # 7. mTLS upstream preserves client cert and key in buffered forward policy
                conn.request('GET', '/mtls')
                r = conn.getresponse()
                data = r.read()
                assert r.status == 200, (r.status, data)
                assert data == b'mtls-ok', data
                with lock:
                    assert len(mtls_peer_certs) == 1 and mtls_peer_certs[0], mtls_peer_certs

                # 7b. Buffered HEAD forwards HEAD verb and ignores representation Content-Length
                conn.request('HEAD', '/head')
                r = conn.getresponse()
                data = r.read()
                assert r.status == 200, (r.status, data)
                assert data == b'', data

                # 7d. Dynamic i32 response status validates [100, 599] and falls back to 502
                for raw_status, expected in [('0', 502), ('700', 502), ('-1', 502), ('201', 201)]:
                    conn.request('GET', f'/status-i32?status={raw_status}')
                    r = conn.getresponse()
                    r.read()
                    assert r.status == expected, (raw_status, r.status, expected)

                # 7e. Wide Int (i128) dynamic response status compiles and validates [100, 599]
                for flag, expected in [('1', 502), ('0', 201)]:
                    conn.request('GET', f'/status-i128?big={flag}')
                    r = conn.getresponse()
                    r.read()
                    assert r.status == expected, (flag, r.status, expected)

                # 7f. Informational 103 Early Hints before final 200 OK is discarded cleanly
                conn.request('GET', '/early-hints')
                r = conn.getresponse()
                data = r.read()
                assert r.status == 200, (r.status, data)
                assert data == b'hints', data
            finally:
                conn.close()

            # 7c. Repeated end-to-end request headers are preserved losslessly as separate field lines
            with socket.create_connection(('127.0.0.1', port), timeout=5) as raw:
                raw.sendall(
                    b'GET /repeat-hdr HTTP/1.1\r\nHost: test\r\n'
                    b'X-Tag: one\r\nX-Tag: two,3\r\nConnection: close\r\n\r\n'
                )
                buf = bytearray()
                while True:
                    chunk = raw.recv(4096)
                    if not chunk:
                        break
                    buf.extend(chunk)
                text = buf.decode(errors='replace')
                assert text.startswith('HTTP/1.1 200 '), text
                assert text.endswith('\r\n\r\none|two,3'), text

            # 8. Pipelined HTTP/1 GET followed by successor in the same packet must NOT leak
            # successor bytes as the first request's forwarded body.
            with socket.create_connection(('127.0.0.1', port), timeout=5) as raw:
                raw.sendall(
                    b'GET /pipe HTTP/1.1\r\nHost: test\r\n\r\n'
                    b'GET /pipe HTTP/1.1\r\nHost: test\r\nX-Secret: leak\r\n'
                    b'Connection: close\r\n\r\n'
                )
                buf = bytearray()
                while True:
                    chunk = raw.recv(4096)
                    if not chunk:
                        break
                    buf.extend(chunk)
                text = buf.decode(errors='replace')
                assert text.count('HTTP/1.1 404 ') == 2, text
            with lock:
                pipe_reqs = [entry for entry in seen_requests if entry[0] == '/pipe']
                assert len(pipe_reqs) == 2, pipe_reqs
                for path, hdrs, body in pipe_reqs:
                    assert hdrs.get('content-length', '0') == '0', (path, hdrs, body)
                    assert body == b'', (path, hdrs, body)
                auth_reqs = [entry for entry in seen_requests if entry[0] == '/auth-check']
                assert len(auth_reqs) == 1, auth_reqs
                assert auth_reqs[0][1].get('x-consumer-id') == 'alice', auth_reqs[0]
                assert 'authorization' not in auth_reqs[0][1], auth_reqs[0]
                head_reqs = [entry for entry in seen_requests if entry[0] == 'HEAD:/head']
                assert len(head_reqs) == 1, head_reqs

            print(f'PASS: {args.backend} forward(buffered: true) & dynamic response(status, body: ...)')
    finally:
        if process is not None and process.poll() is None:
            process.terminate()
            process.wait(timeout=10)
        for s in (origin, mtls_origin, authorizer):
            s.shutdown()
            s.server_close()
        for t in threads:
            t.join(timeout=2)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
