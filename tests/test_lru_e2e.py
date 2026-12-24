#!/usr/bin/env python3
"""Exercise shard-local LRU semantics through a real Rut HTTP listener."""

import argparse
import http.client
from pathlib import Path
import socket
import subprocess
import tempfile
import time


def request(port, path):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
    try:
        conn.request("GET", path)
        response = conn.getresponse()
        response.read()
        return response.status
    finally:
        conn.close()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--server", required=True)
    parser.add_argument("--source", required=True)
    parser.add_argument("--backend", choices=("epoll", "io_uring"), required=True)
    parser.add_argument("--opt", type=int, choices=(0, 2), required=True)
    args = parser.parse_args()
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    with tempfile.TemporaryDirectory(prefix="rut-lru-e2e-") as directory:
        root = Path(directory)
        source = root / "lru.rut"
        source.write_text(Path(args.source).read_text().replace("listen :8080", f"listen :{port}"))
        log_path = root / "server.log"
        with log_path.open("w") as log:
            process = subprocess.Popen(
                [args.server, str(source), "--backend", args.backend, "--opt", str(args.opt),
                 "--no-pin", "--shards", "1", "--drain", "0"],
                stdout=log, stderr=subprocess.STDOUT)
        try:
            deadline = time.monotonic() + 60
            while True:
                if process.poll() is not None:
                    text = log_path.read_text()
                    if args.backend == "io_uring" and "io_uring is unavailable" in text:
                        return 77
                    raise AssertionError(text)
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=.1):
                        break
                except OSError:
                    if time.monotonic() >= deadline:
                        raise AssertionError(log_path.read_text())
                    time.sleep(.025)
            for path, expected in (("/a", 201), ("/inline", 200), ("/snapshot", 200),
                                   ("/a", 201), ("/b", 201), ("/branch", 204),
                                   ("/c", 201), ("/getA", 404), ("/getB", 200),
                                   ("/oversized", 413), ("/brief", 201)):
                actual = request(port, path)
                assert actual == expected, (path, expected, actual, log_path.read_text())
            time.sleep(1.1)
            assert request(port, "/briefGet") == 404
        finally:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
