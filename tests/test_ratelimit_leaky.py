#!/usr/bin/env python3
"""Exercise the service-wide delay slot with real wait continuations on one shard."""

import argparse
from contextlib import closing
import http.client
from pathlib import Path
import subprocess
import tempfile
import time

from test_hash_state import find_free_port, wait_ready


EXAMPLE = Path(__file__).resolve().parents[1] / "examples" / "ratelimit-leaky.rut"

# Only the test copy can inspect or replace a lease. Keep the actual timer and
# route intact so disconnected waiters recover using the real monotonic clock.
PROBES = """
route GET "/clock" {
    if ticks.get(0).or(-1) > 0 { return 200 } else { return 404 }
}
route GET "/pending" {
    if pending.count == 1 { return 200 } else { return 404 }
}
route POST "/replace" {
    guard pending.set(0, 9223372036854775807) else { return 503 }
    return 204
}
route GET "/replacement" {
    if pending.get(0).or(0) == 9223372036854775807 { return 200 } else { return 404 }
}
route POST "/expire" {
    guard let now = ticks.get(0) else { return 503 }
    guard pending.set(0, now) else { return 503 }
    return 204
}
"""


def exercise(port):
    def start(path="/search", *, client=1, method="GET"):
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5,
                                          source_address=(f"127.0.0.{client}", 0))
        conn.request(method, path)
        return conn

    def finish(conn):
        response = conn.getresponse()
        response.read()
        return response.status

    def request(*args, **kwargs):
        with closing(start(*args, **kwargs)) as conn:
            return finish(conn)

    def wait_for(path, retry, timeout, *, client=1):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            status = request(path, client=client)
            if status == 200:
                return
            assert status == retry, (path, status)
            time.sleep(0.01)
        raise AssertionError(f"{path} did not succeed within {timeout}s")

    wait_for("/clock", 404, 5)
    assert request("/pending") == 404
    began = time.monotonic()
    with closing(start()) as owner:
        wait_for("/pending", 404, 1)
        assert request() == 429
        assert request(client=2) == 429
        assert finish(owner) == 200
    elapsed = time.monotonic() - began
    assert 0.20 <= elapsed < 5, elapsed
    assert request("/pending") == 404

    # A stale continuation may neither succeed nor remove the new lease.
    with closing(start()) as stale:
        wait_for("/pending", 404, 1)
        assert request("/replace", method="POST") == 204
        assert finish(stale) == 503
    assert request("/replacement") == 200
    assert request(client=2) == 429
    assert request("/expire", method="POST") == 204
    assert request(client=2) == 200
    assert request("/pending") == 404

    # A disconnect may cancel the continuation, leaving its lease to expire.
    # A different IP must be able to claim the same service slot afterwards.
    with closing(start()):
        wait_for("/pending", 404, 1)
    wait_for("/search", 429, 5, client=2)
    assert request("/pending") == 404


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--server", required=True)
    parser.add_argument("--backend", required=True, choices=["epoll", "io_uring"])
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as directory:
        source = Path(directory) / EXAMPLE.name
        source.write_text(EXAMPLE.read_text(encoding="utf-8") + PROBES, encoding="utf-8")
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
