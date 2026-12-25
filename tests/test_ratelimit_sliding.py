#!/usr/bin/env python3
"""Exercise the exact two-hit sliding window at microsecond boundaries."""

import argparse
import http.client
from pathlib import Path
import subprocess
import tempfile

from test_hash_state import find_free_port, wait_ready


EXAMPLE = Path(__file__).resolve().parents[1] / "examples" / "ratelimit-sliding.rut"
MINUTE = 60_000_000


def fixture():
    source = EXAMPLE.read_text(encoding="utf-8")
    assert source.count("capacity: 4096") == 2
    assert source.count("time.nowMicros()") == 1
    source = source.replace("capacity: 4096", "capacity: 2")
    # Only the fixture accepts a supplied clock and exposes the two timestamps.
    source = source.replace("time.nowMicros()", 'parseInt64(req.header("X-Micros").or("")).or(-1)')
    return source + """
route GET "/check" {
    let a = hitsA.get(req.remoteAddr).or(-1)
    let b = hitsB.get(req.remoteAddr).or(-1)
    guard a == parseInt64(req.header("X-A").or("")).or(-2) else { return 409 }
    guard b == parseInt64(req.header("X-B").or("")).or(-2) else { return 409 }
    return 200
}
"""


def exercise(port):
    def request(client, path, headers, status):
        source = (f"127.0.0.{client}", 0)
        conn = http.client.HTTPConnection("127.0.0.1", port, source_address=source, timeout=5)
        try:
            conn.request("GET", path, headers=headers)
            response = conn.getresponse()
            response.read()
            assert response.status == status, (source, path, headers, status, response.status)
        finally:
            conn.close()

    def hit(client, micros, status):
        request(client, "/search", {"X-Micros": str(micros)}, status)

    def state(client, a, b):
        request(client, "/check", {"X-A": str(a), "X-B": str(b)}, 200)

    hit(1, -1, 503)
    state(1, -1, -1)
    hit(1, 0, 200)
    state(1, 0, -1)
    hit(2, 0, 200)
    hit(2, 0, 200)
    hit(2, 0, 429)
    state(2, 0, 0)
    hit(3, 0, 503)
    state(3, -1, -1)

    hit(1, MINUTE - 1, 200)
    hit(1, MINUTE - 1, 429)
    hit(1, MINUTE - 2, 503)
    state(1, 0, MINUTE - 1)

    # At exactly 60 seconds, only the first timestamp has expired.
    hit(1, MINUTE, 200)
    hit(1, MINUTE, 429)
    hit(1, MINUTE - 1, 503)
    hit(1, 2 * MINUTE - 2, 429)
    state(1, MINUTE, MINUTE - 1)
    hit(1, 2 * MINUTE - 1, 200)
    hit(1, 2 * MINUTE, 200)
    state(1, 2 * MINUTE, 2 * MINUTE - 1)

    # Expired IPs retain their slots, even across a very long idle period.
    maximum = (1 << 63) - 1
    hit(3, maximum, 503)
    state(3, -1, -1)
    state(2, 0, 0)
    hit(2, maximum, 200)
    hit(2, maximum, 200)
    hit(2, maximum, 429)
    hit(2, maximum - 1, 503)
    state(2, maximum, maximum)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--server", required=True)
    parser.add_argument("--backend", required=True, choices=["epoll", "io_uring"])
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as directory:
        source = Path(directory) / EXAMPLE.name
        source.write_text(fixture(), encoding="utf-8")
        port = find_free_port()
        with subprocess.Popen([args.server, str(port), str(source), "--backend", args.backend,
                               "--shards", "1", "--no-pin", "--drain", "0"]) as proc:
            try:
                wait_ready(port, proc)
                exercise(port)
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()


if __name__ == "__main__":
    main()
