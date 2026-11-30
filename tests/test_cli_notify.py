#!/usr/bin/env python3
"""Exercise native notify on two shards over persistent HTTP connections."""

from contextlib import ExitStack
import http.client
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time

PROGRAM = """
listen 127.0.0.1:0
let marks = Cache<IP, i64>(capacity: 64)
let values = Cache<IP, i64>(capacity: 64)

timer mark, every: 10ms, shard: 0 {
    guard let key = IP.parse("127.0.0.1") else { return 500 }
    notify(1) marks.set(key, 1)
    return 204
}
route GET "/mark" {
    if marks.get(req.remoteAddr).or(0) == 1 { return 204 } else { return 404 }
}
route POST "/notify-zero" {
    guard req.header("x-allow").or("") == "yes" else { return 403 }
    notify(0) values.set(req.remoteAddr, 7)
    return 204
}
route POST "/notify" {
    guard let target = parseInt64(req.header("x-shard").or("")) else { return 400 }
    notify(target) values.set(req.remoteAddr, 9)
    return 204
}
route GET "/value" {
    let n = values.get(req.remoteAddr).or(0)
    guard n != 9 else { return 202 }
    if n == 7 { return 204 } else { return 404 }
}
"""


def request(connection, path, method="GET", headers=None):
    connection.request(method, path, headers=headers or {})
    response = connection.getresponse()
    response.read()
    assert connection.sock is not None, "expected the same connection to remain on its shard"
    return response.status


def exercise(port):
    with ExitStack() as cleanup:
        # Shard 0's timer explicitly marks shard 1.
        deadline = time.monotonic() + 5
        nodes = {}
        while len(nodes) != 2 and time.monotonic() < deadline:
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
            cleanup.callback(conn.close)
            marker = request(conn, "/mark")
            if marker in nodes or (marker == 404 and 204 not in nodes):
                conn.close()
                time.sleep(0.02)
            else:
                nodes[marker] = conn
        assert set(nodes) == {204, 404}, nodes.keys()
        shard0, shard1 = nodes[404], nodes[204]
        assert request(shard0, "/mark") == 404

        # Notify can originate on shard 1 and wake shard 0 without a broker.
        assert request(shard1, "/notify-zero", "POST") == 403
        assert request(shard0, "/value") == 404
        assert request(shard1, "/notify-zero", "POST", {"x-allow": "yes"}) == 204
        deadline = time.monotonic() + 0.75
        while request(shard0, "/value") != 204:
            assert time.monotonic() < deadline, "shard 0 did not apply notification"
            time.sleep(0.005)
        assert request(shard1, "/value") == 404

        for invalid in ("-1", "2", "4294967296", "9223372036854775807"):
            assert request(shard0, "/notify", "POST", {"x-shard": invalid}) == 503
        assert request(shard0, "/value") == 204
        assert request(shard1, "/value") == 404

        # A local target applies immediately. The same key can then be sent
        # to the other shard by changing only the target index.
        assert request(shard0, "/notify", "POST", {"x-shard": "0"}) == 204
        assert request(shard0, "/value") == 202
        assert request(shard1, "/value") == 404
        assert request(shard0, "/notify", "POST", {"x-shard": "1"}) == 204
        deadline = time.monotonic() + 0.75
        while request(shard1, "/value") != 202:
            assert time.monotonic() < deadline, "shard 1 did not apply notification"
            time.sleep(0.005)


def main():
    binary, backend = sys.argv[1:]
    with tempfile.TemporaryDirectory(prefix="rut-notify-") as directory:
        source = Path(directory) / "notify.rut"
        source.write_text(PROGRAM)
        log_path = Path(directory) / "runtime.log"
        with log_path.open("w") as log:
            process = subprocess.Popen(
                [binary, str(source), "--backend", backend, "--shards", "2", "--no-pin",
                 "--max-connections-per-shard", "128"],
                stdout=log, stderr=log,
            )
            try:
                deadline = time.monotonic() + 10
                while time.monotonic() < deadline:
                    output = log_path.read_text()
                    if process.poll() is not None:
                        if (backend == "io_uring" and
                                "--backend io_uring requested, but io_uring is unavailable" in output):
                            print(output)
                            return 77
                        raise RuntimeError(output)
                    listening = re.search(r"Listening on port (\d+) with 2 shard", output)
                    if listening:
                        exercise(int(listening[1]))
                        return 0
                    time.sleep(0.02)
                raise RuntimeError(f"gateway startup timed out: {log_path.read_text()}")
            finally:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()


if __name__ == "__main__":
    sys.exit(main())
