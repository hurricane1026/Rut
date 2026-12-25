#!/usr/bin/env python3
"""Dual-backend E2E test for Gauge exact indexed concurrency leases."""

import argparse
import http.client
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time


def find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_ready(port: int, proc: subprocess.Popen, timeout: float = 10.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            out = proc.stdout.read().decode("utf-8", errors="replace") if proc.stdout else ""
            raise RuntimeError(f"rut exited early with code {proc.returncode}: {out}")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"rut did not open port {port} within {timeout}s")


def request(port: int, path: str, method: str = "GET") -> int:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    conn.request(method, path)
    resp = conn.getresponse()
    resp.read()
    status = resp.status
    conn.close()
    return status


class GateUpstream:
    """Mock HTTP/1.1 upstream that pauses each response until released."""

    def __init__(self) -> None:
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.sock.listen(8)
        self.sock.settimeout(0.2)
        self.stop_event = threading.Event()
        self.arrived = threading.Event()
        self.release = threading.Event()
        self.thread = threading.Thread(target=self._run, daemon=True)

    def start(self) -> None:
        self.thread.start()

    def stop(self) -> None:
        self.stop_event.set()
        self.release.set()
        self.thread.join(timeout=3)
        self.sock.close()

    def _run(self) -> None:
        while not self.stop_event.is_set():
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                conn.settimeout(2.0)
                data = b""
                while b"\r\n\r\n" not in data:
                    chunk = conn.recv(4096)
                    if not chunk:
                        break
                    data += chunk
                is_large = data.startswith(b"GET /work-large ")
                body = b"x" * 32768 if is_large else b"ok"
                self.arrived.set()
                self.release.wait(timeout=5.0)
                try:
                    header = (
                        f"HTTP/1.1 200 OK\r\nContent-Length: {len(body)}\r\n"
                        "Connection: close\r\n\r\n"
                    ).encode("ascii")
                    conn.sendall(header + body)
                except OSError:
                    pass
            finally:
                conn.close()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--server", required=True)
    parser.add_argument("--backend", default="epoll", choices=["epoll", "io_uring", "kqueue"])
    args = parser.parse_args()

    upstream = GateUpstream()
    upstream.start()
    port = find_free_port()

    rut_program = f"""
upstream slow {{
    backends: ["127.0.0.1:{upstream.port}"]
}}

let inflight = Gauge(capacity: 4)
let denied = Set<CIDR>(capacity: 4)

route POST "/deny-loopback" {{
    guard denied.add("127.0.0.0/8") else {{ return 500 }}
    return 204
}}

route DELETE "/deny-loopback" {{
    guard denied.remove("127.0.0.0/8") else {{ return 404 }}
    return 204
}}

route GET "/work" {{
    guard !denied.contains(req.remoteAddr) else {{ return 403 }}
    guard inflight.acquire(0, 1) else {{ return 503 }}
    return forward(slow, load_balance: .roundRobin)
}}

route GET "/work-large" {{
    guard inflight.acquire(0, 1) else {{ return 503 }}
    return forward(slow, load_balance: .roundRobin)
}}

route GET "/check" {{
    guard let n = inflight.get(0) else {{ return 500 }}
    if n == 0 {{ return 200 }} else {{ return 202 }}
}}

route GET "/cap" {{
    if inflight.capacity == 4 {{ return 200 }} else {{ return 500 }}
}}
"""

    try:
        with tempfile.TemporaryDirectory() as td:
            rut_path = os.path.join(td, "gauge_state.rut")
            with open(rut_path, "w", encoding="utf-8") as f:
                f.write(rut_program)
            cmd = [
                args.server,
                str(port),
                rut_path,
                "--backend",
                args.backend,
                "--shards",
                "1",
                "--no-pin",
                "--drain",
                "0",
            ]
            proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            try:
                wait_ready(port, proc)
                assert request(port, "/cap") == 200
                assert request(port, "/check") == 200

                # 1. Start in-flight request #1; hold at upstream.
                upstream.arrived.clear()
                upstream.release.clear()
                res1: list[int] = []

                def run_req1() -> None:
                    res1.append(request(port, "/work"))

                t1 = threading.Thread(target=run_req1)
                t1.start()
                assert upstream.arrived.wait(timeout=5.0), "request #1 did not reach upstream"

                # While #1 is in flight, gauge == 1 (/check -> 202) and #2 is rejected (503).
                assert request(port, "/check") == 202
                assert request(port, "/work") == 503

                # Access policy is evaluated before admission, even with a full Gauge.
                assert request(port, "/deny-loopback", "POST") == 204
                assert request(port, "/work") == 403
                assert request(port, "/check") == 202
                assert request(port, "/deny-loopback", "DELETE") == 204
                assert request(port, "/work") == 503

                # Release #1 -> completes with 200 and auto-releases lease -> /check == 200.
                upstream.release.set()
                t1.join(timeout=5.0)
                assert res1 == [200]
                assert request(port, "/check") == 200

                assert request(port, "/deny-loopback", "POST") == 204
                assert request(port, "/work") == 403
                assert request(port, "/check") == 200
                assert request(port, "/deny-loopback", "DELETE") == 204

                # 2. Client disconnect mid-flight must also release the lease cleanly.
                upstream.arrived.clear()
                upstream.release.clear()
                s = socket.create_connection(("127.0.0.1", port), timeout=5.0)
                s.sendall(b"GET /work HTTP/1.1\r\nHost: localhost\r\n\r\n")
                assert upstream.arrived.wait(timeout=5.0), "request #3 did not reach upstream"
                assert request(port, "/check") == 202
                s.close()  # client aborts mid-flight
                upstream.release.set()

                deadline = time.monotonic() + 5.0
                while time.monotonic() < deadline:
                    if request(port, "/check") == 200:
                        break
                    time.sleep(0.05)
                assert request(port, "/check") == 200, "gauge lease leaked after client disconnect"

                # 3. Persistent HTTP/1 keep-alive downstream connection: after a
                #    forwarded request completes (both one-shot on_proxy_response_sent
                #    and streamed proxy_stream_complete), keeping conn1 open & idle
                #    must NOT pin the gauge lease or shed conn2 with 503.
                upstream.release.set()
                conn1 = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                try:
                    for path in ("/work", "/work-large"):
                        conn1.request("GET", path, headers={"Connection": "keep-alive"})
                        resp = conn1.getresponse()
                        body = resp.read()
                        assert resp.status == 200, f"{path} returned {resp.status}"
                        assert body == (b"x" * 32768 if path == "/work-large" else b"ok")
                        # conn1 stays open and idle here.
                        assert request(port, "/check") == 200, (
                            f"gauge lease leaked on idle keep-alive conn after {path}"
                        )
                        conn2 = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                        try:
                            conn2.request("GET", "/work", headers={"Connection": "keep-alive"})
                            resp2 = conn2.getresponse()
                            resp2.read()
                            assert resp2.status == 200, (
                                f"conn2 rejected with {resp2.status} while conn1 idle after {path}"
                            )
                        finally:
                            conn2.close()
                        assert request(port, "/check") == 200
                finally:
                    conn1.close()
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
    finally:
        upstream.stop()

    print(f"test_gauge_state ({args.backend}): PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
