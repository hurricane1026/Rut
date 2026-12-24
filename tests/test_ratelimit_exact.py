#!/usr/bin/env python3
"""Exercise the exact fixed-window example with deterministic monotonic timestamps."""

import argparse
import http.client
from pathlib import Path
import subprocess
import tempfile

from test_hash_state import find_free_port, wait_ready


EXAMPLE = Path(__file__).resolve().parents[1] / "examples" / "ratelimit-exact.rut"
MINUTE = 60_000_000


def fixture():
    source = EXAMPLE.read_text(encoding="utf-8")
    # Only the test copy accepts a supplied clock and exposes a state check.
    for original, replacement in [
        ("capacity: 4096", "capacity: 2"),
        ("time.nowMicros()", 'parseInt64(req.header("X-Micros").or("")).or(-1)'),
    ]:
        assert source.count(original) == 1, original
        source = source.replace(original, replacement)
    return source + """
route GET "/check" {
    guard let actual = hits.get(req.remoteAddr) else { return 404 }
    let expected = parseInt64(req.header("X-Expected").or("")).or(-1)
    if actual == expected { return 200 } else { return 409 }
}
"""


def exercise(port):
    def expect(client, micros, status, *, packed=None):
        source = (f"127.0.0.{client}", 0)
        conn = http.client.HTTPConnection("127.0.0.1", port, source_address=source, timeout=5)
        try:
            if packed is None:
                conn.request("GET", "/search", headers={"X-Micros": str(micros)})
            else:
                conn.request("GET", "/check", headers={"X-Expected": str(packed)})
            response = conn.getresponse()
            response.read()
            assert response.status == status, (source, micros, packed, status, response.status)
        finally:
            conn.close()

    expect(1, 0, 200)
    expect(2, 1, 200)
    expect(1, MINUTE - 1, 200)
    expect(1, MINUTE - 1, 429)
    expect(3, MINUTE - 1, 503)
    expect(1, None, 200, packed=2)
    expect(2, None, 200, packed=1)
    expect(3, None, 404, packed=0)
    expect(2, MINUTE - 1, 200)
    expect(2, MINUTE - 1, 429)

    # Rollover is lazy, and an expired key still owns its slot.
    expect(3, MINUTE, 503)
    expect(1, MINUTE, 200)
    expect(1, None, 200, packed=(1 << 32) + 1)
    expect(2, None, 200, packed=2)
    expect(1, MINUTE, 200)
    expect(1, MINUTE, 429)
    expect(2, MINUTE, 200)

    # A non-representable timestamp must not wrap or overwrite the last window.
    boundary = (1 << 31) * MINUTE
    expect(1, boundary - 1, 200)
    expect(1, boundary, 503)
    expect(1, -1, 503)
    expect(1, None, 200, packed=(((1 << 31) - 1) << 32) + 1)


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
