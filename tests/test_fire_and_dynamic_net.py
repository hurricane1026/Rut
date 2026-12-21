#!/usr/bin/env python3
"""S2.2 dual-backend E2E: non-blocking sidecar fire (traffic mirror, async log, drop-on-full) and dynamic tcp/udp endpoints."""
import argparse
import http.client
import http.server
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import tempfile
import threading
import time


def start_tcp_echo(prefix: bytes):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(('127.0.0.1', 0))
    srv.listen(16)
    port = srv.getsockname()[1]
    stop = threading.Event()

    def serve():
        srv.settimeout(0.2)
        while not stop.is_set():
            try:
                conn, _ = srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                data = conn.recv(4096)
                if data:
                    conn.sendall(prefix + data)
            except OSError:
                pass
            finally:
                conn.close()

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    return srv, port, stop


def start_udp_echo(prefix: bytes):
    srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    srv.bind(('127.0.0.1', 0))
    port = srv.getsockname()[1]
    stop = threading.Event()

    def serve():
        srv.settimeout(0.2)
        while not stop.is_set():
            try:
                data, addr = srv.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                srv.sendto(prefix + data, addr)
            except OSError:
                pass

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    return srv, port, stop


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--server', required=True)
    parser.add_argument('--testdata', required=True)
    parser.add_argument('--backend', choices=('epoll', 'io_uring'), required=True)
    args = parser.parse_args()

    # Primary plaintext HTTP upstream for traffic mirror test
    class PrimaryOrigin(http.server.BaseHTTPRequestHandler):
        protocol_version = 'HTTP/1.1'

        def do_POST(self):
            body = self.rfile.read(int(self.headers.get('Content-Length', '0')))
            out = b'primary:' + body
            self.send_response(200)
            self.send_header('Content-Length', str(len(out)))
            self.send_header('Connection', 'close')
            self.end_headers()
            self.wfile.write(out)

        def log_message(self, *unused):
            pass

    primary = http.server.ThreadingHTTPServer(('127.0.0.1', 0), PrimaryOrigin)
    threading.Thread(target=primary.serve_forever, daemon=True).start()

    # Sidecar HTTPS mirror/log origin
    mirrored = []
    mirror_lock = threading.Lock()
    mirror_got = threading.Event()
    slow_hold = threading.Event()

    class MirrorOrigin(http.server.BaseHTTPRequestHandler):
        protocol_version = 'HTTP/1.1'

        def do_POST(self):
            body = self.rfile.read(int(self.headers.get('Content-Length', '0')))
            mode = self.headers.get('X-Mode', '')
            if mode == 'slow_mirror':
                time.sleep(0.35)
            elif mode == 'hold':
                slow_hold.wait(2.0)
            with mirror_lock:
                mirrored.append((self.path, mode, body))
                if mode == 'slow_mirror':
                    mirror_got.set()
            try:
                self.send_response(204)
                self.send_header('Content-Length', '0')
                self.send_header('Connection', 'close')
                self.end_headers()
            except (OSError, ssl.SSLError):
                pass

        def log_message(self, *unused):
            pass

    mirror = http.server.ThreadingHTTPServer(('127.0.0.1', 0), MirrorOrigin)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(Path(args.testdata) / 'localhost_cert.pem'),
                        str(Path(args.testdata) / 'localhost_key.pem'))
    mirror.socket = ctx.wrap_socket(mirror.socket, server_side=True)
    threading.Thread(target=mirror.serve_forever, daemon=True).start()

    tcp_srv_a, tcp_port_a, tcp_stop_a = start_tcp_echo(b'A:')
    tcp_srv_b, tcp_port_b, tcp_stop_b = start_tcp_echo(b'B:')
    udp_srv, udp_port, udp_stop = start_udp_echo(b'UDP:')

    mirror_policy = dict(address='127.0.0.1', port=mirror.server_port, serverName='localhost',
                         caFile=str(Path(args.testdata) / 'localhost_cert.pem'), path='/mirror')

    source = f'''
upstream primary {{
    backends: ["127.0.0.1:{primary.server_port}"]
}}

route GET "/ready" {{ return 204 }}

route POST "/mirror" {{
    guard let request = json.parse(req.body) else {{ return 400 }}
    fire httpCall(env("MIRROR_POLICY"), request, 1500)
    return forward(primary, load_balance: .roundRobin)
}}

route POST "/fire-status" {{
    guard let request = json.parse(req.body) else {{ return 400 }}
    let queued = fire httpCall(env("MIRROR_POLICY"), request, 1500)
    if queued {{
        return 200
    }} else {{
        return 202
    }}
}}

route POST "/dyn-tcp" {{
    let target = req.header("X-Target-Policy").or("")
    let pending = tcp(target, 1000)
    guard let conn = pending else {{
        if netError() == -4 {{ return 400 }} else {{ return 503 }}
    }}
    let pendingSend = conn.send(b"ping\\n", 1000)
    guard let sent = pendingSend else {{ return 502 }}
    let pendingRead = conn.readLine(128, 1000)
    guard let reply = pendingRead else {{ return 502 }}
    let closed = conn.close()
    return response(200, body: reply)
}}

route POST "/dyn-udp" {{
    let target = req.header("X-Target-Policy").or("")
    let pending = udp(target, 1000)
    guard let sock = pending else {{
        if netError() == -4 {{ return 400 }} else {{ return 503 }}
    }}
    let pendingSend = sock.send(b"ping", 1000)
    guard let sent = pendingSend else {{ return 502 }}
    let pendingRead = sock.receive(128, 1000)
    guard let reply = pendingRead else {{ return 502 }}
    let closed = sock.close()
    return response(200, body: reply)
}}
'''

    with tempfile.TemporaryDirectory(prefix='rut_s22_') as tmp:
        script = Path(tmp) / 's22.rut'
        script.write_text(source, encoding='utf-8')
        log = Path(tmp) / 'rut.log'
        probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        probe.bind(('127.0.0.1', 0))
        port = probe.getsockname()[1]
        probe.close()
        env = dict(os.environ)
        env['MIRROR_POLICY'] = json.dumps(mirror_policy)
        cmd = [args.server, '--port', str(port), '--shards', '1',
               '--backend', args.backend, str(script)]
        with open(log, 'wb') as log_file:
            process = subprocess.Popen(cmd, stdout=log_file, stderr=subprocess.STDOUT, env=env)
            try:
                deadline = time.monotonic() + 20
                ready = False
                while time.monotonic() < deadline:
                    if process.poll() is not None:
                        text = log.read_text(errors='replace')
                        if process.returncode == 77 or ('io_uring' in text and 'ENOSYS' in text):
                            return 77
                        raise AssertionError((process.returncode, text))
                    try:
                        conn = http.client.HTTPConnection('127.0.0.1', port, timeout=1)
                        conn.request('GET', '/ready')
                        if conn.getresponse().status == 204:
                            ready = True
                            conn.close()
                            break
                        conn.close()
                    except OSError:
                        time.sleep(0.05)
                assert ready, log.read_text(errors='replace')

                def post(path, body=b'', headers=None):
                    conn = http.client.HTTPConnection('127.0.0.1', port, timeout=5)
                    conn.request('POST', path, body=body, headers=headers or {})
                    resp = conn.getresponse()
                    data = resp.read()
                    conn.close()
                    return resp.status, data

                # 1. Traffic mirror: slow mirror (350ms) must NOT block main forward(primary)
                payload = json.dumps({
                    'method': 'POST',
                    'headers': {'X-Mode': 'slow_mirror'},
                    'body': 'm1',
                }).encode()
                t0 = time.monotonic()
                st, data = post('/mirror', body=payload)
                elapsed = time.monotonic() - t0
                assert st == 200, (st, data)
                assert data == b'primary:' + payload, data
                assert elapsed < 0.25, f'main request blocked by slow mirror: {elapsed:.3f}s'
                assert mirror_got.wait(3.0), 'mirror did not receive sidecar request'

                # 2. Guard rejection must NOT fire sidecar request
                with mirror_lock:
                    before_count = len(mirrored)
                st, _ = post('/mirror', body=b'not-json')
                assert st == 400, st
                time.sleep(0.05)
                with mirror_lock:
                    assert len(mirrored) == before_count

                # 3. Bounded fire queue saturation: 40 holds -> some accepted (200), overflow dropped (202), never blocks
                hold_payload = json.dumps({
                    'method': 'POST',
                    'headers': {'X-Mode': 'hold'},
                    'body': 'h',
                }).encode()
                statuses = []
                t0 = time.monotonic()
                for _ in range(40):
                    st, _ = post('/fire-status', body=hold_payload)
                    statuses.append(st)
                elapsed = time.monotonic() - t0
                assert elapsed < 1.0, f'fire queue blocked caller: {elapsed:.3f}s'
                assert statuses.count(200) == 32, statuses
                assert statuses.count(202) == 8, statuses
                slow_hold.set()
                time.sleep(0.15)
                # Slots drained -> next fire is accepted again
                st, _ = post('/fire-status', body=json.dumps({'method': 'POST', 'body': 'ok'}).encode())
                assert st == 200, st

                # 4. Dynamic runtime-selected TCP endpoints (port A and port B)
                st, data = post('/dyn-tcp', headers={
                    'X-Target-Policy': json.dumps({'address': '127.0.0.1', 'port': tcp_port_a})
                })
                assert st == 200 and data == b'A:ping\n', (st, data)

                st, data = post('/dyn-tcp', headers={
                    'X-Target-Policy': json.dumps({'address': '127.0.0.1', 'port': tcp_port_b})
                })
                assert st == 200 and data == b'B:ping\n', (st, data)

                # Invalid dynamic TCP policy fails closed with netError() == -4 -> 400
                st, _ = post('/dyn-tcp', headers={'X-Target-Policy': '{"address":"bad host","port":0}'})
                assert st == 400, st

                # 5. Dynamic runtime-selected UDP endpoint + invalid UDP TLS rejection
                st, data = post('/dyn-udp', headers={
                    'X-Target-Policy': json.dumps({'address': '127.0.0.1', 'port': udp_port})
                })
                assert st == 200 and data == b'UDP:ping', (st, data)

                st, _ = post('/dyn-udp', headers={
                    'X-Target-Policy': json.dumps({'address': '127.0.0.1', 'port': udp_port, 'tls': True})
                })
                assert st == 400, st

                print(f'PASS: {args.backend} S2.2 fire (mirror, non-blocking, drop-on-full) & dynamic tcp/udp')
            finally:
                slow_hold.set()
                if process.poll() is None:
                    process.terminate()
                try:
                    process.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    process.kill(); process.wait()
                    raise AssertionError('gateway shutdown did not join workers')
                if process.returncode not in (0, 77):
                    raise AssertionError((process.returncode, log.read_text(errors='replace')))

    tcp_stop_a.set(); tcp_srv_a.close()
    tcp_stop_b.set(); tcp_srv_b.close()
    udp_stop.set(); udp_srv.close()
    primary.shutdown(); primary.server_close()
    mirror.shutdown(); mirror.server_close()
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
