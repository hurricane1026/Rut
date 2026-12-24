#!/usr/bin/env python3
"""Check fixed-window quotas across Consumer credentials and live rotation."""

import argparse
import http.client
import json
import os
from pathlib import Path
import signal
import subprocess
import tempfile
import time

from test_consumer_registry import consumer, credential
from test_hash_state import find_free_port, wait_ready


EXAMPLE = Path(__file__).resolve().parents[1] / "examples" / "ratelimit-consumer.rut"
MINUTE = 60_000_000
BOB = "b" * 64


def registry(rotated=False):
    return dict(version=1, consumers=[consumer("alice"), consumer(BOB), consumer("carol")],
                credentials=[
                    credential("a1", "alice", "header", "first", enabled=not rotated),
                    credential("a2", "alice", "header", "second"),
                    credential("a3", "alice", "header", "replacement", enabled=rotated),
                    credential("b", BOB, "header", "other"),
                    credential("c", "carol", "header", "third"),
                ])


def fixture():
    source = EXAMPLE.read_text(encoding="utf-8")
    # The clock and inspection route exist only in this test copy.
    for original, replacement in [
        ("capacity: 1024", "capacity: 2"),
        ("time.nowMicros()", 'parseInt64(req.header("X-Micros").or("")).or(-1)'),
    ]:
        assert source.count(original) == 1, original
        source = source.replace(original, replacement)
    return source + """
route GET "/check" {
    guard let actual = hits.get("alice") else { return 404 }
    let expected = parseInt64(req.header("X-Expected").or("")).or(-1)
    if actual == expected { return 200 } else { return 409 }
}
"""


def exercise(port, rotate):
    def expect(status, *keys, micros=MINUTE - 1, claimed="alice", packed=None):
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        try:
            conn.putrequest("GET", "/search" if packed is None else "/check")
            for key in keys:
                conn.putheader("X-API-Key", key)
            conn.putheader("X-Consumer-ID", claimed)
            conn.putheader("X-Micros", str(micros))
            if packed is not None:
                conn.putheader("X-Expected", str(packed))
            conn.endheaders()
            response = conn.getresponse()
            response.read()
            assert response.status == status, (status, response.status, micros, packed)
        finally:
            conn.close()

    expect(401)
    expect(401, "first", "second")
    expect(401, "replacement")
    expect(401, "unknown")
    expect(404, packed=0)
    expect(200, "first", claimed=BOB)
    expect(200, "second", claimed="carol")
    expect(200, packed=2)
    expect(429, "first")
    expect(200, packed=2)
    expect(200, "other")
    expect(503, "third")
    expect(200, "other")
    expect(429, "other")
    expect(429, "second")
    if rotate:
        rotate()
        expect(401, "first")
        expect(429, "replacement")
        expect(200, packed=2)
    expect(503, "third", micros=MINUTE)
    expect(200, "replacement" if rotate else "first", micros=MINUTE)
    expect(200, "second", micros=MINUTE)
    expect(429, "second", micros=MINUTE)
    expect(503, "second", micros=(1 << 31) * MINUTE)
    expect(503, "second", micros=-1)
    expect(200, packed=(1 << 32) + 2)


def run(args, root, live):
    source = root / EXAMPLE.name
    source.write_text(fixture(), encoding="utf-8")
    snapshot = root / "registry.json"
    log = root / "gateway.log"

    def publish(rotated):
        candidate = root / "candidate.json"
        candidate.write_text(json.dumps(registry(rotated)), encoding="utf-8")
        candidate.chmod(0o600)
        candidate.replace(snapshot)

    def rotate():
        publish(True)
        proc.send_signal(signal.SIGHUP)
        deadline = time.monotonic() + 6
        while log.read_text().count("Consumer registry active on all shards") < 2:
            assert proc.poll() is None and time.monotonic() < deadline, log.read_text()
            time.sleep(0.025)

    port = find_free_port()
    command = [args.server, str(port), str(source), "--backend", args.backend,
               "--shards", "1", "--no-pin", "--drain", "0"]
    if live:
        publish(False)
        command += ["--consumer-registry-file", str(snapshot)]
    env = dict(os.environ, AUTH_REGISTRY="@live" if live else json.dumps(registry()))
    with log.open("w") as output, subprocess.Popen(
            command, env=env, stdout=output, stderr=subprocess.STDOUT) as proc:
        try:
            try:
                wait_ready(port, proc)
            except RuntimeError as error:
                if args.backend == "io_uring" and "io_uring is unavailable" in log.read_text():
                    raise SystemExit(77)
                raise AssertionError(log.read_text()) from error
            exercise(port, rotate if live else None)
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--server", required=True)
    parser.add_argument("--backend", required=True, choices=["epoll", "io_uring"])
    args = parser.parse_args()
    for live in (False, True):
        with tempfile.TemporaryDirectory() as directory:
            run(args, Path(directory), live)


if __name__ == "__main__":
    main()
