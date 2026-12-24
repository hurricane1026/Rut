#!/usr/bin/env python3
"""Dual-backend E2E test for Set<CIDR> and Set<IP> exact LPM radix trie tables."""

import argparse
import http.client
import os
import socket
import subprocess
import sys
import tempfile
import time


RUT_PROGRAM = r"""
let deny = Set<CIDR>(capacity: 2)
let exact = Set<IP>(capacity: 2)

route POST "/deny" {
    let cidr = req.header("X-Cidr").or("")
    guard deny.add(cidr) else { return 503 }
    return 201
}

route DELETE "/deny" {
    let cidr = req.header("X-Cidr").or("")
    if deny.remove(cidr) { return 200 } else { return 404 }
}

route GET "/check" {
    if deny.contains(req.remoteAddr) { return 403 } else { return 200 }
}

route GET "/count" {
    if deny.count == 2 { return 202 } else { if deny.count == 1 { return 201 } else { return 200 } }
}

route POST "/block-me" {
    guard exact.add(req.remoteAddr) else { return 503 }
    return 201
}

route DELETE "/block-me" {
    if exact.remove(req.remoteAddr) { return 200 } else { return 404 }
}

route GET "/check-exact" {
    if exact.contains(req.remoteAddr) { return 403 } else { return 200 }
}
"""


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


def request(port: int, method: str, path: str, cidr: str | None = None) -> int:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    headers = {}
    if cidr is not None:
        headers["X-Cidr"] = cidr
    conn.request(method, path, headers=headers)
    resp = conn.getresponse()
    resp.read()
    status = resp.status
    conn.close()
    return status


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--server", required=True)
    parser.add_argument("--backend", default="epoll", choices=["epoll", "io_uring", "kqueue"])
    args = parser.parse_args()

    port = find_free_port()
    with tempfile.TemporaryDirectory() as td:
        rut_path = os.path.join(td, "set_state.rut")
        with open(rut_path, "w", encoding="utf-8") as f:
            f.write(RUT_PROGRAM)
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

            # Initially empty -> allowed (200).
            assert request(port, "GET", "/count") == 200
            assert request(port, "GET", "/check") == 200
            assert request(port, "GET", "/check-exact") == 200

            # Malformed CIDR rejected cleanly (503).
            assert request(port, "POST", "/deny", "127.0.0.1/33") == 503

            # Add non-matching prefix 10.0.0.0/8 -> still allowed.
            assert request(port, "POST", "/deny", "10.0.0.0/8") == 201
            assert request(port, "GET", "/count") == 201
            assert request(port, "GET", "/check") == 200

            # Add covering loopback prefix 127.0.0.0/8 -> blocked (403)!
            assert request(port, "POST", "/deny", "127.0.0.0/8") == 201
            assert request(port, "GET", "/count") == 202
            assert request(port, "GET", "/check") == 403

            # Full capacity (2/2): 3rd distinct prefix rejected visibly (503) without evicting!
            assert request(port, "POST", "/deny", "192.168.0.0/16") == 503
            assert request(port, "GET", "/check") == 403

            # Remove 127.0.0.0/8 -> allowed again (200), slot reclaimed!
            assert request(port, "DELETE", "/deny", "127.0.0.0/8") == 200
            assert request(port, "DELETE", "/deny", "127.0.0.0/8") == 404
            assert request(port, "GET", "/check") == 200
            assert request(port, "POST", "/deny", "192.168.0.0/16") == 201
            assert request(port, "GET", "/count") == 202

            # Set<IP> exact host add/contains/remove roundtrip.
            assert request(port, "POST", "/block-me") == 201
            assert request(port, "GET", "/check-exact") == 403
            assert request(port, "DELETE", "/block-me") == 200
            assert request(port, "DELETE", "/block-me") == 404
            assert request(port, "GET", "/check-exact") == 200
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()

    print(f"test_set_state ({args.backend}): PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
