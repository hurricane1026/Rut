#!/usr/bin/env python3
"""Dual-backend E2E test for Hash<K, i64> strict non-evicting per-shard tables."""

import argparse
import http.client
import os
import socket
import subprocess
import sys
import tempfile
import time


RUT_PROGRAM = r"""
let counts = Hash<str, i64>(capacity: 2, maxKeyBytes: 8)
let ipHits = Hash<IP, i64>(capacity: 4)

route GET "/inc" {
    let key = req.header("X-Key").or("")
    let prev = counts.get(key).or(0)
    let next = prev + 1
    guard !next.overflow else { return 500 }
    guard counts.set(key, next.value) else { return 503 }
    let ipPrev = ipHits.get(req.remoteAddr).or(0)
    let ipNext = ipPrev + 1
    guard !ipNext.overflow else { return 500 }
    guard ipHits.set(req.remoteAddr, ipNext.value) else { return 503 }
    if next.value == 1 { return 201 } else { return 200 }
}

route GET "/check" {
    let key = req.header("X-Key").or("")
    guard let v = counts.get(key) else { return 404 }
    if v == 2 { return 202 } else { return 200 }
}

route DELETE "/del" {
    let key = req.header("X-Key").or("")
    if counts.remove(key) { return 200 } else { return 404 }
}

route GET "/count" {
    if counts.count == 2 { return 202 } else { if counts.count == 1 { return 201 } else { return 200 } }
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
            raise RuntimeError(f"rut exited early with code {proc.returncode}")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"rut did not open port {port} within {timeout}s")


def request(port: int, method: str, path: str, key: str | None = None) -> int:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    headers = {}
    if key is not None:
        headers["X-Key"] = key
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
        rut_path = os.path.join(td, "hash_state.rut")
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

            assert request(port, "GET", "/count") == 200
            assert request(port, "GET", "/inc", "alpha") == 201
            assert request(port, "GET", "/count") == 201
            assert request(port, "GET", "/inc", "beta") == 201
            assert request(port, "GET", "/count") == 202
            # Updating existing key at full capacity succeeds (next.value == 2 -> 200).
            assert request(port, "GET", "/inc", "alpha") == 200
            assert request(port, "GET", "/check", "alpha") == 202

            # Full capacity (2/2): new key fails visibly (503) without evicting existing keys.
            assert request(port, "GET", "/inc", "gamma") == 503
            # Oversized key (9 > 8): fails visibly (503) without truncating.
            assert request(port, "GET", "/inc", "123456789") == 503
            assert request(port, "GET", "/check", "alpha") == 202
            assert request(port, "GET", "/check", "beta") == 200

            # Remove frees a slot; subsequent remove returns 404; new key now succeeds.
            assert request(port, "DELETE", "/del", "alpha") == 200
            assert request(port, "DELETE", "/del", "alpha") == 404
            assert request(port, "GET", "/check", "alpha") == 404
            assert request(port, "GET", "/count") == 201
            assert request(port, "GET", "/inc", "gamma") == 201
            assert request(port, "GET", "/count") == 202
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()

    print(f"test_hash_state ({args.backend}): PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
