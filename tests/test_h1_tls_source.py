#!/usr/bin/env python3
"""Verify source forward lowering and keep-alive against an HTTPS origin."""
import argparse
from contextlib import closing
import http.client
import http.server
import json
from pathlib import Path
import re
import ssl
import subprocess
import tempfile
import threading
import time


class Origin(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        self.reply()

    def do_POST(self):
        self.reply()

    def reply(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        with self.server.lock:
            self.server.requests.append((self.server.serial_by_peer[self.client_address], self.command, self.path, body))
        result = json.dumps([self.command, self.path, body.decode()]).encode()
        if self.path in ("/secure/one-write", "/secure/surplus"):
            header = (b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                      + f"Content-Length: {len(result)}\r\n\r\n".encode())
            extra = b"unexpected-tail" if self.path == "/secure/surplus" else b""
            self.wfile.write(header + result + extra)
            self.wfile.flush()
            return
        self.send_response(200)
        self.send_header("Content-Length", str(len(result)))
        self.send_header("Content-Type", "application/json")
        if self.path == "/secure/close":
            self.send_header("Connection", "close")
            self.close_connection = True
        self.end_headers()
        if self.path == "/secure/split":
            time.sleep(.02)
        self.wfile.write(result)
        self.wfile.flush()
        if self.path == "/secure/idle-close":
            self.close_connection = True

    def log_message(self, *args):
        pass


class TrackingOrigin(http.server.ThreadingHTTPServer):
    def __init__(self, address, context):
        super().__init__(address, Origin)
        self.context = context
        self.lock = threading.Lock()
        self.accepts = []
        self.handshakes = []
        self.requests = []
        self.names = {}
        self.serial_by_peer = {}
        self.sni_events = []
        self.daemon_threads = True
        context.set_servername_callback(self.record_sni)

    def record_sni(self, sock, name, _context):
        with self.lock:
            self.names[sock.fileno()] = name
            self.sni_events.append(name)

    def get_request(self):
        sock, address = self.socket.accept()
        with self.lock:
            serial = len(self.accepts) + 1
            self.accepts.append((serial, address))
            self.serial_by_peer[address] = serial
        return sock, address

    def finish_request(self, sock, address):
        try:
            wrapped = self.context.wrap_socket(sock, server_side=True)
        except (ssl.SSLError, OSError):
            return
        try:
            with self.lock:
                self.handshakes.append((self.serial_by_peer[address], address,
                                        self.names.pop(wrapped.fileno(), None)))
            try:
                super().finish_request(wrapped, address)
            except (ssl.SSLError, ConnectionError):
                pass
        finally:
            wrapped.close()


def exercise(args, pool_size):
    fixtures = Path(args.fixtures).resolve()
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(fixtures / "localhost_cert.pem", fixtures / "localhost_key.pem")
    origin = TrackingOrigin(("127.0.0.1", 0), context)
    worker = threading.Thread(target=origin.serve_forever, daemon=True)
    worker.start()
    try:
        with tempfile.TemporaryDirectory(prefix="rut-h1-https-", dir="/var/tmp") as directory:
            root = Path(directory)
            source = root / "gateway.rut"
            source.write_text(
                f'upstream secure {{ host: "127.0.0.1", port: {origin.server_port}, '
                f'tls: {{ ca: "{fixtures / "localhost_cert.pem"}", server_name: "localhost" }} }}\n'
                f'upstream invalid {{ host: "127.0.0.1", port: {origin.server_port}, '
                f'tls: {{ ca: "{fixtures / "localhost_cert.pem"}", server_name: "wrong.example" }} }}\n'
                'route "/secure" { return forward(secure, load_balance: .roundRobin) }\n'
                'route GET "/wrong-name" { return forward(invalid, load_balance: .roundRobin) }\n'
                'route GET "/connect-ok" { let ev = wait(upstream(secure).connect()) '
                'if ev.ok { return 204 } else { return 502 } }\n'
                'route GET "/connect-fail" { let ev = wait(upstream(invalid).connect()) '
                'if ev.ok { return 204 } else { return 502 } }\n'
                'route GET "/ready" { return 204 }\n'
            )
            with (root / "gateway.log").open("w+") as log:
                process = subprocess.Popen(
                    [args.server, "0", str(source), "--backend", args.backend,
                     "--shards", "1", "--no-pin", "--drain", "0",
                     "--max-connections-per-shard", "32",
                     "--upstream-keepalive-pool-size", str(pool_size)],
                    stdout=log, stderr=subprocess.STDOUT)
                try:
                    port = None
                    deadline = time.monotonic() + 30
                    while time.monotonic() < deadline and process.poll() is None:
                        log.seek(0)
                        output = log.read()
                        matched = re.search(r"Listening on port (\d+)", output)
                        if matched:
                            port = int(matched[1])
                            break
                        time.sleep(0.02)
                    if port is None:
                        log.seek(0)
                        raise AssertionError(log.read())
                    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
                    try:
                        connection.connect()
                        downstream_socket = connection.sock
                        assert downstream_socket is not None
                        for index in range(12):
                            method = "GET" if index % 2 == 0 else "POST"
                            path = f"/secure/{index}?q=a%2Fb"
                            data = "" if method == "GET" else "b" * 4096
                            connection.request(method, path, body=data)
                            response = connection.getresponse()
                            actual = response.read()
                            assert response.status == 200, (response.status, actual)
                            assert json.loads(actual) == [method, path, data]
                            assert connection.sock is downstream_socket
                        for index in range(4):
                            path = f"/secure/consecutive-{index}"
                            connection.request("GET", path)
                            response = connection.getresponse()
                            assert response.status == 200 and json.loads(response.read()) == ["GET", path, ""]
                            assert connection.sock is downstream_socket
                        for path in ("/secure/close", "/secure/after-close"):
                            connection.request("GET", path)
                            response = connection.getresponse()
                            assert response.status == 200 and json.loads(response.read()) == ["GET", path, ""]
                            if path == "/secure/close":
                                assert connection.sock is None
                            else:
                                assert connection.sock is not None
                        with origin.lock:
                            requests = list(origin.requests)
                            handshakes = list(origin.handshakes)
                            accepts = list(origin.accepts)
                        expected = [("GET" if i % 2 == 0 else "POST", f"/secure/{i}?q=a%2Fb", b"" if i % 2 == 0 else b"b" * 4096) for i in range(12)]
                        expected += [("GET", f"/secure/consecutive-{i}", b"") for i in range(4)]
                        expected += [("GET", "/secure/close", b""), ("GET", "/secure/after-close", b"")]
                        assert [(method, path, body) for _, method, path, body in requests] == expected
                        assert len({serial for serial, _, _, _ in requests}) == len(expected), requests
                        assert len(accepts) == len(expected) and len(handshakes) == len(expected), (accepts, handshakes)
                        assert len({serial for serial, _, _ in handshakes}) == len(expected)
                        assert all(name == 'localhost' for _, _, name in handshakes), handshakes
                        connection.request("GET", "/wrong-name")
                        response = connection.getresponse()
                        assert response.status == 502, response.status
                        response.read()
                        assert connection.sock is None
                        with origin.lock:
                            assert origin.requests == requests, origin.requests
                            assert 'wrong.example' in origin.sni_events, origin.sni_events
                        connection.request("GET", "/secure/recovery")
                        response = connection.getresponse()
                        assert response.status == 200
                        assert json.loads(response.read()) == ["GET", "/secure/recovery", ""]
                        assert connection.sock is not None
                        for path, status in (("/connect-ok", 204), ("/connect-fail", 502)):
                            connection.request("GET", path)
                            response = connection.getresponse()
                            assert response.status == status, (path, response.status)
                            response.read()
                        connection.request("GET", "/ready")
                        response = connection.getresponse()
                        assert response.status == 204 and response.read() == b""
                    finally:
                        connection.close()
                finally:
                    process.terminate()
                    try:
                        process.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait(timeout=5)
                    assert process.returncode == 0, process.returncode
    finally:
        origin.shutdown()
        origin.server_close()
        worker.join(timeout=5)


def exercise_reuse(args, scenario):
    fixtures = Path(args.fixtures).resolve()
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(fixtures / "localhost_cert.pem", fixtures / "localhost_key.pem")
    origin = TrackingOrigin(("127.0.0.1", 0), context)
    worker = threading.Thread(target=origin.serve_forever, daemon=True)
    worker.start()
    try:
        with tempfile.TemporaryDirectory(prefix="rut-h1-tls-reuse-", dir="/var/tmp") as directory:
            root = Path(directory)
            source = root / "gateway.rut"
            source.write_text(
                f'upstream secure {{ host: "127.0.0.1", port: {origin.server_port}, '
                f'tls: {{ ca: "{fixtures / "localhost_cert.pem"}", server_name: "localhost" }} }}\n'
                f'upstream invalid {{ host: "127.0.0.1", port: {origin.server_port}, '
                f'tls: {{ ca: "{fixtures / "localhost_cert.pem"}", server_name: "wrong.example" }} }}\n'
                f'upstream wrongca {{ host: "127.0.0.1", port: {origin.server_port}, '
                f'tls: {{ ca: "{fixtures / "mtls_second_cert.pem"}", server_name: "localhost" }} }}\n'
                'route "/secure" { return forward(secure, load_balance: .roundRobin) }\n'
                'route GET "/wrong-name" { return forward(invalid, load_balance: .roundRobin) }\n'
                'route GET "/wrong-ca" { return forward(wrongca, load_balance: .roundRobin) }\n'
            )
            flags = [args.server, "0", str(source), "--backend", args.backend, "--shards", "1",
                     "--no-pin", "--drain", "0", "--max-connections-per-shard", "32",
                     "--upstream-keepalive-pool-size", "0" if scenario == "pool-zero" else "8"]
            if scenario != "default":
                flags.append("--h1-tls-reuse")
            if scenario == "max-one":
                flags += ["--upstream-keepalive-max-requests", "1"]
            with (root / "gateway.log").open("w+") as log:
                process = subprocess.Popen(flags, stdout=log, stderr=subprocess.STDOUT)
                try:
                    port = None
                    deadline = time.monotonic() + 30
                    while time.monotonic() < deadline and process.poll() is None:
                        log.seek(0)
                        match = re.search(r"Listening on port (\d+)", log.read())
                        if match:
                            port = int(match[1])
                            break
                        time.sleep(.02)
                    if port is None:
                        log.seek(0)
                        raise AssertionError(log.read())

                    def call(path, method="GET", body=None, expected=200):
                        with closing(http.client.HTTPConnection("127.0.0.1", port, timeout=10)) as client:
                            client.request(method, path, body=body)
                            response = client.getresponse()
                            payload = response.read()
                            assert response.status == expected, (scenario, path, response.status, payload)
                            if expected == 200:
                                assert json.loads(payload) == [method, path, body or ""]

                    if scenario in ("wrong-name", "wrong-ca"):
                        call("/secure/start")
                        with origin.lock:
                            before = list(origin.requests)
                        call("/wrong-name" if scenario == "wrong-name" else "/wrong-ca", expected=502)
                        with origin.lock:
                            assert origin.requests == before
                            if scenario == "wrong-name":
                                assert "wrong.example" in origin.sni_events
                        call("/secure/recovery")
                    else:
                        first = {
                            "origin-close": "/secure/close",
                            "idle-close": "/secure/idle-close",
                            "reuse-one-write": "/secure/one-write",
                            "reuse-split": "/secure/split",
                            "surplus": "/secure/surplus",
                        }.get(scenario, "/secure/first")
                        call(first)
                        if scenario in ("expiry", "idle-close"):
                            time.sleep(1.4 if scenario == "expiry" else .3)
                        call("/secure/second", "POST" if scenario == "post" else "GET",
                             "body" if scenario == "post" else None)
                        if scenario in ("reuse", "reuse-one-write", "reuse-split"):
                            call("/secure/third")
                        with origin.lock:
                            serials = [entry[0] for entry in origin.requests]
                        assert len(serials) == (3 if scenario in ("reuse", "reuse-one-write", "reuse-split") else 2), (scenario, serials)
                        if scenario in ("reuse", "reuse-one-write", "reuse-split"):
                            assert serials[0] == serials[1] and serials[2] != serials[1], serials
                        else:
                            assert serials[0] != serials[1], (scenario, serials)
                finally:
                    process.terminate()
                    try:
                        process.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait(timeout=5)
                    assert process.returncode == 0, process.returncode
    finally:
        origin.shutdown()
        origin.server_close()
        worker.join(timeout=5)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--server", required=True)
    parser.add_argument("--fixtures", required=True)
    parser.add_argument("--backend", required=True, choices=("epoll", "io_uring"))
    args = parser.parse_args()
    for pool_size in (0, 8):
        exercise(args, pool_size)
    for scenario in ("reuse", "default", "pool-zero", "max-one", "post",
                     "origin-close", "idle-close", "expiry", "wrong-name", "wrong-ca",
                     "reuse-one-write", "reuse-split", "surplus"):
        exercise_reuse(args, scenario)
