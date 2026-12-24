#!/usr/bin/env python3
"""Optional Consumer auth with strict singleton credentials on HTTP/1 and HTTP/2."""

import argparse
import json
from pathlib import Path
import signal
import tempfile
import time

from auth_h2_fixture import request as h2_request
from test_consumer_registry import consumer, credential, gateway, request as h1_request


BEARER = ("authorization", "Bearer alice-current")
BASIC = ("authorization", "Basic YWxpY2U6cGFzc3dvcmQ=")
KEY = ("x-api-key", "custom-key")
OTHER = ("x-api-key", "bob-key")
NEW = ("authorization", "Bearer carol-token")


def registry(updated=False):
    consumers = [consumer("alice", enabled=not updated), consumer("bob")]
    credentials = [
        credential("current", "alice", "bearer", "alice-current"),
        credential("password", "alice", "basic", "alice:password"),
        credential("key", "alice", "header", "custom-key"),
        credential("other", "bob", "header", "bob-key"),
    ]
    if updated:
        consumers.append(consumer("carol"))
        credentials.append(credential("new", "carol", "bearer", "carol-token"))
    return dict(version=1, consumers=consumers, credentials=credentials)


def check(port, fields, status, subject=None):
    # The HTTP/1 fixture also sends a query key, form body and X-Consumer-ID.
    wire = "".join(f"{name}: {value}\r\n" for name, value in fields)
    for protocol, (code, body) in [
        ("HTTP/1", h1_request(port, "/optional", wire)),
        ("HTTP/2", h2_request(port, "/optional", fields)),
    ]:
        assert code == status, (protocol, status, code)
        if subject is not None:
            assert body == subject, (protocol, subject, body)


def exercise(port):
    check(port, [], 204, b"")
    check(port, [("cookie", "key=custom-key"), ("x-consumer-id", "alice")], 204, b"")
    for field in (BEARER, BASIC, KEY):
        check(port, [field], 200, b"alice")
        check(port, [field, field], 401)
    check(port, [OTHER], 200, b"bob")
    for fields in (
        [("authorization", "")], [("x-api-key", "")],
        [("authorization", "Bearer")], [("authorization", "Bearer wrong")],
        [("authorization", "Basic invalid")], [("x-api-key", "unknown")],
        [BEARER, BASIC], [KEY, BEARER], [BASIC, KEY], [BEARER, OTHER],
        [KEY, ("authorization", "")], [BEARER, ("x-api-key", "")], [NEW],
    ):
        check(port, fields, 401)


def live(args, root):
    snapshot = root / "registry.json"

    def publish(updated):
        candidate = root / "candidate.json"
        candidate.write_text(json.dumps(registry(updated)), encoding="utf-8")
        candidate.chmod(0o600)
        candidate.replace(snapshot)

    publish(False)
    with gateway(args, None, root / "live", live_file=snapshot,
                 sensitive=("bob-key", "carol-token")) as (port, process, log):
        exercise(port)
        publish(True)
        process.send_signal(signal.SIGHUP)
        deadline = time.monotonic() + 6
        while log.read_text().count("Consumer registry active on all shards") < 2:
            assert process.poll() is None and time.monotonic() < deadline, log.read_text()
            time.sleep(0.025)
        for field in (KEY, BEARER, BASIC):
            check(port, [field], 401)
        check(port, [OTHER], 200, b"bob")
        check(port, [NEW], 200, b"carol")
        check(port, [NEW, OTHER], 401)
        check(port, [], 204, b"")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--server", required=True)
    parser.add_argument("--source", required=True)
    parser.add_argument("--backend", required=True, choices=["epoll", "io_uring"])
    parser.add_argument("--opt", default="2")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        with gateway(args, registry(), root / "static", sensitive=("bob-key",)) as port:
            exercise(port)
        live(args, root)


if __name__ == "__main__":
    main()
