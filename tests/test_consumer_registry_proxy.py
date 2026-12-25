#!/usr/bin/env python3
"""Check method-specific Consumer groups and forwarded identity across live reloads."""

import argparse
from contextlib import closing
import http.client
import http.server
import json
from pathlib import Path
import signal
import tempfile
import threading
import time

from auth_h2_fixture import request as h2_request
from test_consumer_registry import consumer, credential, gateway


READ = "invoices:read"
WRITE = "invoices:write"
INHERITED = "alice-current"
RESTRICTED = "alice-read"
STRIPPED = ("Authorization", "X-API-Key", "X-Groups", "X-Consumer-Groups", "X-Credential-ID")


def registry(*, writable=True, enabled=True, restricted=READ):
    groups = [READ, WRITE] if writable else [READ]
    return dict(version=1, consumers=[consumer("alice", enabled=enabled, groups=groups)],
                credentials=[
                    credential("current", "alice", "bearer", INHERITED),
                    credential("reader", "alice", "bearer", RESTRICTED, groups=[restricted]),
                ])


def exercise(args, root, received):
    snapshot = root / "registry.json"

    def publish(config):
        candidate = root / "candidate.json"
        candidate.write_text(json.dumps(config), encoding="utf-8")
        candidate.chmod(0o600)
        candidate.replace(snapshot)

    def reload(config, *, rejected=False):
        message = "Consumer registry reload rejected" if rejected else "Consumer registry active on all shards"
        before = log.read_text().count(message)
        publish(config)
        process.send_signal(signal.SIGHUP)
        deadline = time.monotonic() + 6
        while log.read_text().count(message) == before:
            assert process.poll() is None and time.monotonic() < deadline, log.read_text()
            time.sleep(0.025)

    def check(protocol, method, expected, *keys):
        fields = [("Authorization", "Bearer " + key) for key in keys]
        fields += [("X-API-Key", "ignored"), ("X-Groups", WRITE),
                   ("X-Consumer-Groups", WRITE), ("X-Credential-ID", "client"),
                   ("X-Consumer-ID", "claimed"), ("x-consumer-id", "second"),
                   ("X-Unrelated", "preserve-me")]
        # A local H1 denial may close the connection if a body is still in
        # flight. Use empty denied POSTs for the keep-alive reload assertions.
        body = b"invoice=42" if method == "POST" and (protocol == "h2" or expected == 200) else b""
        before = len(received)
        target = "/invoices?view=short"
        if protocol == "h1":
            conn.putrequest(method, target)
            for name, value in fields:
                conn.putheader(name, value)
            conn.putheader("Content-Length", str(len(body)))
            conn.endheaders(body)
            response = conn.getresponse()
            status, data = response.status, response.read()
        else:
            status, data = h2_request(port, target, fields, body, method)
        assert status == expected, (protocol, method, status, expected)
        if expected != 200:
            assert len(received) == before, "denied request reached the origin"
            return
        assert data == b"origin" and len(received) == before + 1
        verb, path, payload, headers = received[-1]
        assert (verb, path, payload) == (method, target, body)
        assert headers.get_all("X-Consumer-ID") == ["alice"]
        assert headers.get_all("X-Unrelated") == ["preserve-me"]
        for name in STRIPPED:
            assert headers.get_all(name) is None, name

    publish(registry())
    with gateway(args, None, root / "live", live_file=snapshot,
                 sensitive=(RESTRICTED,)) as (port, process, log), closing(
                     http.client.HTTPConnection("127.0.0.1", port, timeout=5)) as conn:
        for protocol in ("h1", "h2"):
            check(protocol, "GET", 401)
            check(protocol, "POST", 401, "unknown")
            check(protocol, "GET", 401, INHERITED, INHERITED)
            check(protocol, "GET", 200, RESTRICTED)
            check(protocol, "POST", 403, RESTRICTED)
            check(protocol, "GET", 200, INHERITED)
            check(protocol, "POST", 200, INHERITED)
        original = conn.sock
        assert original is not None

        reload(registry(writable=False))
        for protocol in ("h1", "h2"):
            check(protocol, "POST", 403, INHERITED)
            check(protocol, "GET", 200, INHERITED)
        assert conn.sock is original

        # A credential cannot grant a group absent from its owning Consumer.
        reload(registry(writable=False, restricted=WRITE), rejected=True)
        for protocol in ("h1", "h2"):
            check(protocol, "POST", 403, RESTRICTED)
            check(protocol, "GET", 200, RESTRICTED)
            check(protocol, "POST", 403, INHERITED)

        reload(registry(writable=False, enabled=False))
        for protocol in ("h1", "h2"):
            check(protocol, "GET", 401, RESTRICTED)
            check(protocol, "POST", 401, INHERITED)
        assert conn.sock is original


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--server", required=True)
    parser.add_argument("--source", required=True, type=Path)
    parser.add_argument("--backend", required=True, choices=["epoll", "io_uring"])
    parser.add_argument("--opt", default="2")
    args = parser.parse_args()
    received = []

    class Origin(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_GET(self):
            body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
            received.append((self.command, self.path, body, self.headers))
            self.send_response(200)
            self.send_header("Content-Length", "6")
            self.end_headers()
            self.wfile.write(b"origin")

        do_POST = do_GET

        def log_message(self, *_):
            pass

    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Origin) as origin:
        worker = threading.Thread(target=origin.serve_forever, daemon=True)
        worker.start()
        try:
            with tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                source = args.source.read_text().replace("127.0.0.1:9000", f"127.0.0.1:{origin.server_port}")
                args.source = root / "proxy.rut"
                args.source.write_text(source)
                exercise(args, root, received)
        finally:
            origin.shutdown()
            worker.join()


if __name__ == "__main__":
    main()
