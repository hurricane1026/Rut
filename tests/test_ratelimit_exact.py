#!/usr/bin/env python3
"""Exercise the exact fixed-window examples with deterministic monotonic timestamps."""

import argparse
import http.client
from pathlib import Path
import subprocess
import tempfile

from test_hash_state import find_free_port, wait_ready


EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
MINUTE = 60_000_000


def fixture(example, table):
    source = (EXAMPLES / example).read_text(encoding="utf-8")
    # Only the test copy accepts a supplied clock and exposes a state check.
    for original, replacement in [
        ("capacity: 4096", "capacity: 2"),
        ("time.nowMicros()", 'parseInt64(req.header("X-Micros").or("")).or(-1)'),
    ]:
        assert source.count(original) == 1, original
        source = source.replace(original, replacement)
    return source + """
route GET "/check" {
    guard let actual = TABLE.get(req.remoteAddr) else { return 404 }
    let expected = parseInt64(req.header("X-Expected").or("")).or(-1)
    if actual == expected { return 200 } else { return 409 }
}
""".replace("TABLE", table)


def requester(port):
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

    return expect


def single_window(expect):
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


def dual_window(expect):
    def state(client, minute, hourly, per_minute):
        packed = (minute << 24) | (hourly << 12) | per_minute
        expect(client, None, 200, packed=packed)

    expect(1, 58 * MINUTE, 200)
    expect(2, 58 * MINUTE, 200)
    expect(1, 58 * MINUTE, 200)
    state(1, 58, 2, 2)
    expect(1, 58 * MINUTE, 429)  # minute full, hour still has room
    state(1, 58, 2, 2)
    expect(3, 58 * MINUTE, 503)
    expect(3, None, 404, packed=0)
    state(2, 58, 1, 1)

    expect(1, 59 * MINUTE, 200)
    state(1, 59, 3, 1)
    expect(1, 59 * MINUTE, 429)  # hour full, minute still has room
    state(1, 59, 3, 1)
    expect(2, 59 * MINUTE, 200)
    state(2, 59, 2, 1)

    expect(3, 60 * MINUTE, 503)
    expect(1, 60 * MINUTE, 200)
    expect(1, 60 * MINUTE, 200)
    expect(1, 60 * MINUTE, 429)
    state(1, 60, 2, 2)
    state(2, 59, 2, 1)
    expect(1, 180 * MINUTE, 200)
    state(1, 180, 1, 1)

    maximum = (1 << 63) - 1
    expect(1, maximum, 200)
    expect(1, maximum, 200)
    expect(1, maximum, 429)
    expect(1, -1, 503)
    state(1, maximum // MINUTE, 2, 2)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--server", required=True)
    parser.add_argument("--backend", required=True, choices=["epoll", "io_uring"])
    args = parser.parse_args()
    run(args, "ratelimit-exact.rut", "hits", single_window)
    run(args, "ratelimit-exact-dual.rut", "dualHits", dual_window)


def run(args, example, table, exercise):
    with tempfile.TemporaryDirectory() as directory:
        source = Path(directory) / example
        source.write_text(fixture(example, table), encoding="utf-8")
        port = find_free_port()
        with subprocess.Popen([args.server, str(port), str(source), "--backend", args.backend,
                               "--shards", "1", "--no-pin", "--drain", "0"]) as proc:
            try:
                wait_ready(port, proc)
                exercise(requester(port))
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()


if __name__ == "__main__":
    main()
