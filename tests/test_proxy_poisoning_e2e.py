#!/usr/bin/env python3
"""Real-socket end-to-end proxy response-queue poisoning and smuggling tests.

Exercises the real `rut` gateway binary against a raw TCP adversarial upstream
and raw TCP adversarial clients (Python stdlib only). Verifies that malformed
upstream responses, split sticky Connection: close responses, truncated chunked
responses, and client CL+TE / bare-LF smuggling attempts NEVER poison the
upstream keep-alive pool or reach the upstream.
"""

from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import time


class RawAdversarialUpstream:
    """Raw TCP HTTP/1.1 upstream with exact connection-ID tracking."""

    def __init__(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(64)
        self.sock.settimeout(0.2)
        self.port = self.sock.getsockname()[1]
        self.stop_event = threading.Event()
        self.lock = threading.Lock()
        self.next_conn_id = 0
        self.requests = []  # list of (conn_id, path)
        self.threads = []
        self.accept_thread = threading.Thread(target=self._accept_loop, daemon=True)
        self.accept_thread.start()

    def _accept_loop(self):
        while not self.stop_event.is_set():
            try:
                client, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with self.lock:
                self.next_conn_id += 1
                cid = self.next_conn_id
            t = threading.Thread(target=self._handle_conn, args=(client, cid), daemon=True)
            t.start()
            self.threads.append(t)

    def _read_request(self, client):
        buf = bytearray()
        client.settimeout(2.0)
        while b"\r\n\r\n" not in buf:
            chunk = client.recv(4096)
            if not chunk:
                return None
            buf.extend(chunk)
        head = bytes(buf[: buf.index(b"\r\n\r\n")])
        first_line = head.split(b"\r\n", 1)[0].decode("latin1")
        parts = first_line.split(" ")
        return parts[1] if len(parts) >= 2 else ""

    def _handle_conn(self, client, cid):
        try:
            while not self.stop_event.is_set():
                try:
                    path = self._read_request(client)
                except OSError:
                    break
                if path is None:
                    break
                with self.lock:
                    self.requests.append((cid, path))

                if path == "/bad-lf":
                    # Bare LF header injection in upstream status line; keep socket open
                    # to verify Rut discards it instead of pooling.
                    client.sendall(
                        b"HTTP/1.1 200 OK\nSet-Cookie: evil=1\r\nContent-Length: 0\r\n\r\n"
                    )
                    time.sleep(0.3)
                    break
                elif path == "/split-close":
                    # Split sticky Connection: close followed by Connection: keep-alive;
                    # deliberately keep TCP open so any pooling bug is exposed.
                    client.sendall(
                        b"HTTP/1.1 200 OK\r\n"
                        b"Connection: close\r\n"
                        b"Connection: keep-alive\r\n"
                        b"Content-Length: 5\r\n\r\nfirst"
                    )
                    time.sleep(0.3)
                    break
                elif path == "/trunc-chunk":
                    # Truncated chunked body followed by immediate EOF.
                    client.sendall(
                        b"HTTP/1.1 200 OK\r\n"
                        b"Transfer-Encoding: chunked\r\n\r\n"
                        b"5\r\nhel"
                    )
                    break
                else:
                    body = f"{cid}:{path}".encode("ascii")
                    client.sendall(
                        b"HTTP/1.1 200 OK\r\n"
                        b"Connection: keep-alive\r\n"
                        + f"Content-Length: {len(body)}\r\n\r\n".encode("ascii")
                        + body
                    )
        finally:
            try:
                client.close()
            except OSError:
                pass

    def close(self):
        self.stop_event.set()
        try:
            self.sock.close()
        except OSError:
            pass
        self.accept_thread.join(timeout=2)


def _chunked_body_complete(body):
    pos = 0
    while True:
        line_end = body.find(b"\r\n", pos)
        if line_end < 0:
            return False
        size_token = body[pos:line_end].split(b";", 1)[0].strip()
        try:
            size = int(size_token, 16)
        except ValueError:
            return False
        pos = line_end + 2
        if size == 0:
            # Terminal chunk is followed by optional trailer lines and an empty CRLF line.
            if body[pos : pos + 2] == b"\r\n":
                return True
            trailer_end = body.find(b"\r\n\r\n", pos)
            return trailer_end >= 0
        if len(body) < pos + size + 2:
            return False
        pos += size + 2


def read_http_response(sock, read_timeout=1.5):
    sock.settimeout(read_timeout)
    out = bytearray()
    eof = False
    while True:
        try:
            chunk = sock.recv(4096)
            if not chunk:
                eof = True
                break
            out.extend(chunk)
            if b"\r\n\r\n" in out:
                sep = out.index(b"\r\n\r\n")
                head = bytes(out[:sep]).decode("latin1")
                cl = None
                chunked = False
                for line in head.split("\r\n")[1:]:
                    lower = line.lower()
                    if lower.startswith("content-length:"):
                        cl = int(line.split(":", 1)[1].strip())
                    elif lower.startswith("transfer-encoding:") and "chunked" in lower:
                        chunked = True
                if cl is not None and len(out) >= sep + 4 + cl:
                    break
                if chunked and _chunked_body_complete(out[sep + 4 :]):
                    break
        except socket.timeout:
            break
    return bytes(out), eof


def raw_exchange(port, payload, read_timeout=1.5):
    with socket.create_connection(("127.0.0.1", port), timeout=3.0) as s:
        s.sendall(payload)
        raw, _ = read_http_response(s, read_timeout=read_timeout)
        return raw


class KeepAliveClient:
    """Persistent HTTP/1.1 client so sequential requests serialize on one socket."""

    def __init__(self, port):
        self.port = port
        self.sock = None

    def _connect(self):
        self.sock = socket.create_connection(("127.0.0.1", self.port), timeout=3.0)

    def close(self):
        if self.sock is not None:
            try:
                self.sock.close()
            except OSError:
                pass
            self.sock = None

    def exchange(self, payload, read_timeout=1.5):
        for attempt in range(2):
            reused = self.sock is not None
            if not reused:
                self._connect()
            try:
                self.sock.sendall(payload)
                raw, eof = read_http_response(self.sock, read_timeout=read_timeout)
            except (BrokenPipeError, ConnectionResetError):
                self.close()
                if reused and attempt == 0:
                    continue
                raise
            if eof:
                self.close()
            if not raw and reused and attempt == 0:
                continue
            return raw
        raise RuntimeError("keep-alive exchange failed after reconnect")


def parse_status_and_body(raw):
    assert b"\r\n\r\n" in raw, f"incomplete HTTP response: {raw!r}"
    sep = raw.index(b"\r\n\r\n")
    head = raw[:sep].decode("latin1")
    status = int(head.split("\r\n", 1)[0].split(" ")[1])
    return status, head, raw[sep + 4 :]


def exercise(port, upstream, backend):
    client = KeepAliveClient(port)
    try:
        # 1. Baseline keep-alive pool sanity: reuse-eligible HTTP/1.1 requests
        # MUST actually share the same upstream connection ID.
        r1 = client.exchange(b"GET /ok1 HTTP/1.1\r\nHost: localhost\r\n\r\n")
        s1, _, b1 = parse_status_and_body(r1)
        assert s1 == 200 and b1.endswith(b":/ok1"), (s1, b1)
        ok1_cid = int(b1.split(b":", 1)[0])

        r2 = client.exchange(b"GET /ok2 HTTP/1.1\r\nHost: localhost\r\n\r\n")
        s2, _, b2 = parse_status_and_body(r2)
        assert s2 == 200 and b2.endswith(b":/ok2"), (s2, b2)
        ok2_cid = int(b2.split(b":", 1)[0])
        assert ok2_cid == ok1_cid, (
            f"expected upstream keep-alive reuse on baseline, got {ok1_cid} then {ok2_cid}"
        )

        # 2. Upstream malformed bare-LF response must be rejected (502) and NEVER pooled.
        before_bad = len(upstream.requests)
        r_bad = client.exchange(b"GET /bad-lf HTTP/1.1\r\nHost: localhost\r\n\r\n")
        s_bad, h_bad, _ = parse_status_and_body(r_bad)
        assert s_bad == 502, f"expected 502 on malformed upstream response, got {s_bad}: {r_bad!r}"
        assert "evil=1" not in h_bad.lower(), f"leaked injected header: {h_bad!r}"
        bad_cid = upstream.requests[before_bad][0]

        r_after_bad = client.exchange(b"GET /after-bad HTTP/1.1\r\nHost: localhost\r\n\r\n")
        s_ab, _, b_ab = parse_status_and_body(r_after_bad)
        assert s_ab == 200 and b_ab.endswith(b":/after-bad"), (s_ab, b_ab)
        after_bad_cid = int(b_ab.split(b":", 1)[0])
        assert after_bad_cid > bad_cid, (
            f"dirty upstream connection {bad_cid} was reused as {after_bad_cid}"
        )

        # 3. Upstream split sticky Connection: close\r\nConnection: keep-alive must NOT be pooled.
        r_sc = client.exchange(b"GET /split-close HTTP/1.1\r\nHost: localhost\r\n\r\n")
        s_sc, _, b_sc = parse_status_and_body(r_sc)
        assert s_sc == 200 and b_sc == b"first", (s_sc, b_sc)
        sc_cid = [cid for cid, p in upstream.requests if p == "/split-close"][-1]

        r_after_sc = client.exchange(b"GET /after-split-close HTTP/1.1\r\nHost: localhost\r\n\r\n")
        s_asc, _, b_asc = parse_status_and_body(r_after_sc)
        assert s_asc == 200 and b_asc.endswith(b":/after-split-close"), (s_asc, b_asc)
        after_sc_cid = int(b_asc.split(b":", 1)[0])
        assert after_sc_cid > sc_cid, (
            f"sticky-close upstream connection {sc_cid} was erroneously pooled as {after_sc_cid}"
        )

        # 4. Upstream truncated chunked response must not poison subsequent requests.
        client.exchange(b"GET /trunc-chunk HTTP/1.1\r\nHost: localhost\r\n\r\n")
        trunc_cid = [cid for cid, p in upstream.requests if p == "/trunc-chunk"][-1]
        r_after_tr = client.exchange(b"GET /after-trunc HTTP/1.1\r\nHost: localhost\r\n\r\n")
        s_at, _, b_at = parse_status_and_body(r_after_tr)
        assert s_at == 200 and b_at.endswith(b":/after-trunc"), (s_at, b_at)
        after_tr_cid = int(b_at.split(b":", 1)[0])
        assert after_tr_cid > trunc_cid, (
            f"truncated-chunk upstream connection {trunc_cid} was reused as {after_tr_cid}"
        )
    finally:
        client.close()

    print(
        f"{backend}: baseline reuse cid {ok1_cid}->{ok2_cid}; "
        f"retired bad-lf {bad_cid}->{after_bad_cid}, "
        f"split-close {sc_cid}->{after_sc_cid}, "
        f"trunc-chunk {trunc_cid}->{after_tr_cid}"
    )

    # 5. Client HTTP/1.1 CL+TE smuggling must be rejected with 400 and NEVER reach upstream.
    before_smuggle = len(upstream.requests)
    r_clte = raw_exchange(
        port,
        b"POST /smuggle HTTP/1.1\r\n"
        b"Host: localhost\r\n"
        b"Content-Length: 4\r\n"
        b"Transfer-Encoding: chunked\r\n\r\n"
        b"0\r\n\r\n"
        b"GET /admin HTTP/1.1\r\nHost: localhost\r\n\r\n",
    )
    s_clte, _, _ = parse_status_and_body(r_clte)
    assert s_clte == 400, f"expected 400 on CL+TE smuggling, got {s_clte}: {r_clte!r}"

    # 6. Client bare-LF header injection must be rejected with 400 and NEVER reach upstream.
    r_lf = raw_exchange(
        port, b"GET /smuggle-lf HTTP/1.1\r\nHost: localhost\nX-Evil: 1\r\n\r\n"
    )
    s_lf, _, _ = parse_status_and_body(r_lf)
    assert s_lf == 400, f"expected 400 on bare-LF request, got {s_lf}: {r_lf!r}"

    # 7. Client conflicting Content-Length (CL.CL smuggling) and embedded NUL must be rejected
    # with 400 and NEVER reach upstream.
    r_clcl = raw_exchange(
        port,
        b"POST /smuggle-clcl HTTP/1.1\r\n"
        b"Host: localhost\r\n"
        b"Content-Length: 5\r\n"
        b"Content-Length: 6\r\n\r\nhello!",
    )
    s_clcl, _, _ = parse_status_and_body(r_clcl)
    assert s_clcl == 400, f"expected 400 on CL.CL smuggling, got {s_clcl}: {r_clcl!r}"

    r_nul = raw_exchange(
        port, b"GET /smuggle-nul HTTP/1.1\r\nHost: local\x00host\r\n\r\n"
    )
    s_nul, _, _ = parse_status_and_body(r_nul)
    assert s_nul == 400, f"expected 400 on embedded-NUL request, got {s_nul}: {r_nul!r}"

    assert len(upstream.requests) == before_smuggle, (
        f"smuggled client request reached upstream: {upstream.requests[before_smuggle:]!r}"
    )


def main():
    if len(sys.argv) != 3:
        raise SystemExit(f"usage: {sys.argv[0]} RUT_BINARY BACKEND")
    binary, backend = sys.argv[1:]
    upstream = RawAdversarialUpstream()
    try:
        with tempfile.TemporaryDirectory(prefix="rut-proxy-poison-") as directory:
            path = Path(directory)
            with socket.socket() as sock:
                sock.bind(("127.0.0.1", 0))
                port = sock.getsockname()[1]
            (path / "main.rut").write_text(
                f'upstream origin at "127.0.0.1:{upstream.port}"\n'
                f"listen 127.0.0.1:{port}\n"
                'route GET "/" { return forward(origin, load_balance: .roundRobin) }\n'
                'route POST "/" { return forward(origin, load_balance: .roundRobin) }\n'
            )
            with (path / "runtime.log").open("w+") as log:
                process = subprocess.Popen(
                    [
                        binary,
                        str(path / "main.rut"),
                        "--backend",
                        backend,
                        "--shards",
                        "1",
                        "--no-pin",
                        "--max-connections-per-shard",
                        "128",
                        "--upstream-keepalive-pool-size",
                        "16",
                    ],
                    stdout=log,
                    stderr=log,
                )
                try:
                    for _ in range(200):
                        if process.poll() is not None:
                            log.seek(0)
                            output = log.read()
                            if (
                                backend == "io_uring"
                                and "--backend io_uring requested, but io_uring is unavailable"
                                in output
                            ):
                                print(output)
                                return 77
                            raise RuntimeError(output)
                        try:
                            with socket.create_connection(("127.0.0.1", port), timeout=0.1):
                                break
                        except OSError:
                            time.sleep(0.05)
                    else:
                        raise RuntimeError("gateway startup timed out")
                    exercise(port, upstream, backend)
                finally:
                    process.terminate()
                    try:
                        process.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait()
    finally:
        upstream.close()
    print(f"{backend}: real-socket proxy poisoning & smuggling e2e tests passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
