#!/usr/bin/env python3
"""End-to-end live verification of Kong DB-less -> Rut translation.

Translates a realistic Kong DB-less 3.0 configuration covering classic Kong
Gateway features (routing, strip_path, preserve_host, weighted & consistent-hash
upstreams, request/response transformers with global/service/route override,
request-termination, key-auth + ACL, ip-restriction, rate-limiting, CORS,
proxy-cache, and correlation-id) into .rut using helpers/kong, compiles and runs
the generated .rut on the real Rut JIT runtime, and verifies live HTTP behavior
across both epoll and io_uring backends.
"""

import argparse
import http.client
import http.server
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import time


class MockOrigin(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        self._handle()

    def do_POST(self):
        self._handle()

    def do_OPTIONS(self):
        self._handle()

    def _handle(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length) if length > 0 else b""
        with self.server.lock:
            self.server.hits += 1
            hit_num = self.server.hits
        payload = json.dumps({
            "origin": self.server.marker,
            "hit": hit_num,
            "method": self.command,
            "path": self.path,
            "host": self.headers.get("Host", ""),
            "policy": self.headers.get("X-Policy", ""),
            "consumer": self.headers.get("X-Consumer-Username", ""),
            "custom_id": self.headers.get("X-Consumer-Custom-ID", ""),
            "apikey_seen": self.headers.get("apikey", ""),
            "corr_id": self.headers.get("X-Request-ID", ""),
            "body": body.decode("utf-8", errors="replace"),
        }).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "max-age=60")
        self.send_header("X-Internal", "secret-backend-detail")
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, *args):
        pass


class OriginServer(http.server.ThreadingHTTPServer):
    allow_reuse_address = True

    def __init__(self, marker):
        super().__init__(("127.0.0.1", 0), MockOrigin)
        self.marker = marker
        self.hits = 0
        self.lock = threading.Lock()
        self._thread = threading.Thread(target=self.serve_forever, daemon=True)
        self._thread.start()

    @property
    def port(self):
        return self.server_address[1]

    def stop(self):
        self.shutdown()
        self.server_close()


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_port(port, timeout=10.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"port {port} did not open within {timeout}s")


def http_req(port, method, path, headers=None, body=""):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        hdrs = {"Host": "shop.example.test", **(headers or {})}
        conn.request(method, path, body=body.encode("utf-8"), headers=hdrs)
        resp = conn.getresponse()
        raw = resp.read().decode("utf-8", errors="replace")
        return resp.status, dict(resp.getheaders()), raw
    finally:
        conn.close()


def build_classic_kong_config(ports):
    return {
        "_format_version": "3.0",
        "upstreams": [
            {
                "name": "weighted-pool",
                "algorithm": "round-robin",
                "targets": [
                    {"target": f"127.0.0.1:{ports['w1']}", "weight": 3},
                    {"target": f"127.0.0.1:{ports['w2']}", "weight": 1},
                    {"target": f"127.0.0.1:{ports['w3']}", "weight": 0},
                ],
            },
            {
                "name": "hash-pool",
                "algorithm": "consistent-hashing",
                "hash_on": "header",
                "hash_on_header": "X-Tenant-ID",
                "targets": [
                    {"target": f"127.0.0.1:{ports['h1']}", "weight": 100},
                    {"target": f"127.0.0.1:{ports['h2']}", "weight": 100},
                ],
            },
        ],
        "consumers": [
            {
                "username": "alice",
                "custom_id": "cust-001",
                "keyauth_credentials": [{"key": "alice-secret"}],
                "acls": [{"group": "orders"}],
            },
            {
                "username": "bob",
                "custom_id": "cust-002",
                "keyauth_credentials": [{"key": "bob-secret"}],
                "acls": [{"group": "readonly"}],
            },
        ],
        "plugins": [
            {
                "name": "request-transformer",
                "config": {
                    "remove": {"headers": ["X-Policy"]},
                    "add": {"headers": ["X-Policy:global"]},
                },
            }
        ],
        "services": [
            {
                "name": "orders",
                "host": "weighted-pool",
                "port": 80,
                "plugins": [
                    {
                        "name": "request-transformer",
                        "config": {
                            "remove": {"headers": ["X-Policy"]},
                            "add": {"headers": ["X-Policy:service"]},
                        },
                    },
                    {
                        "name": "response-transformer",
                        "config": {
                            "remove": {"headers": ["X-Internal"]},
                            "add": {
                                "headers": [
                                    "X-Powered-By:Rut-Kong",
                                    "X-Frame-Options:DENY",
                                    "X-Content-Type-Options:nosniff",
                                    "Referrer-Policy:no-referrer",
                                ]
                            },
                        },
                    },
                ],
                "routes": [
                    {
                        "name": "orders-weighted",
                        "paths": ["/api/orders/"],
                        "methods": ["GET"],
                        "strip_path": True,
                        "preserve_host": True,
                        "plugins": [
                            {"name": "key-auth", "config": {"key_names": ["apikey"], "hide_credentials": True}},
                            {"name": "acl", "config": {"allow": ["orders"]}},
                            {"name": "ip-restriction", "config": {"allow": ["127.0.0.0/8"]}},
                            {
                                "name": "cors",
                                "config": {
                                    "origins": ["https://app.example.com"],
                                    "methods": ["GET", "POST"],
                                    "credentials": True,
                                    "max_age": 600,
                                },
                            },
                            {
                                "name": "correlation-id",
                                "config": {
                                    "header_name": "X-Request-ID",
                                    "generator": "uuid",
                                    "echo_downstream": True,
                                },
                            },
                        ],
                    },
                    {
                        "name": "orders-override",
                        "paths": ["/api/override"],
                        "strip_path": False,
                        "plugins": [
                            {
                                "name": "request-transformer",
                                "config": {
                                    "remove": {"headers": ["X-Policy"]},
                                    "add": {"headers": ["X-Policy:route"]},
                                },
                            }
                        ],
                    },
                    {
                        "name": "orders-admin-blocked",
                        "paths": ["/api/admin"],
                        "plugins": [
                            {
                                "name": "request-termination",
                                "config": {"status_code": 403, "body": "blocked"},
                            }
                        ],
                    },
                    {
                        "name": "orders-ip-denied",
                        "paths": ["/api/denied-ip"],
                        "strip_path": False,
                        "plugins": [
                            {
                                "name": "ip-restriction",
                                "config": {"deny": ["127.0.0.0/8"], "message": "ip blocked"},
                            }
                        ],
                    },
                    {
                        "name": "orders-ratelimited",
                        "paths": ["/api/limited"],
                        "methods": ["GET"],
                        "strip_path": False,
                        "plugins": [
                            {"name": "rate-limiting", "config": {"minute": 3, "policy": "local"}}
                        ],
                    },
                ],
            },
            {
                "name": "catalog-cache",
                "url": f"http://127.0.0.1:{ports['cache']}",
                "routes": [
                    {
                        "name": "cached-catalog",
                        "paths": ["/api/catalog"],
                        "methods": ["GET"],
                        "strip_path": False,
                        "plugins": [
                            {"name": "request-transformer", "enabled": False},
                            {"name": "proxy-cache", "config": {"cache_ttl": 30, "strategy": "memory"}},
                        ],
                    }
                ],
            },
            {
                "name": "tenants",
                "host": "hash-pool",
                "routes": [
                    {
                        "name": "tenant-hash",
                        "hosts": ["tenants.example.test"],
                        "paths": ["/v1/items"],
                        "headers": {"X-Variant": ["blue"]},
                        "strip_path": True,
                        "preserve_host": True,
                    }
                ],
            },
            {
                "name": "fallback",
                "url": f"http://127.0.0.1:{ports['fallback']}",
                "routes": [
                    {
                        "name": "root-fallback",
                        "paths": ["/"],
                        "strip_path": False,
                    }
                ],
            },
        ],
    }


def run_suite(rut_bin, translator_bin, backend, dump_rut=None):
    origins = {
        k: OriginServer(k) for k in ("w1", "w2", "w3", "h1", "h2", "cache", "fallback")
    }
    rut_proc = None
    try:
        ports = {k: srv.port for k, srv in origins.items()}
        listen_port = free_port()
        cfg = build_classic_kong_config(ports)

        with tempfile.TemporaryDirectory(prefix="rut-kong-e2e-") as tmp:
            kong_json = Path(tmp) / "kong.json"
            rut_file = Path(tmp) / "gateway.rut"
            kong_json.write_text(json.dumps(cfg, indent=2), encoding="utf-8")

            tr = subprocess.run(
                [
                    translator_bin,
                    "--input",
                    str(kong_json),
                    "--out-rut",
                    str(rut_file),
                    "--listen",
                    f"127.0.0.1:{listen_port}",
                ],
                capture_output=True,
                text=True,
            )
            if tr.returncode != 0:
                raise AssertionError(f"translator failed:\nSTDOUT: {tr.stdout}\nSTDERR: {tr.stderr}")

            rut_src = rut_file.read_text(encoding="utf-8")
            if dump_rut:
                Path(dump_rut).write_text(rut_src, encoding="utf-8")

            rut_proc = subprocess.Popen(
                [rut_bin, "--backend", backend, "--shards", "1", "--port", str(listen_port), str(rut_file)],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            try:
                wait_port(listen_port, timeout=10.0)
            except Exception:
                rut_proc.terminate()
                out, err = rut_proc.communicate(timeout=5)
                raise AssertionError(
                    f"rut failed to start on {backend}:\nSTDOUT:\n{out}\nSTDERR:\n{err}\nRUT:\n{rut_src}"
                )

            results = []

            # 1. key-auth: missing & invalid key -> 401
            st, _, body = http_req(listen_port, "GET", "/api/orders/1")
            assert st == 401, f"expected 401 missing key, got {st}: {body}"
            st, _, body = http_req(listen_port, "GET", "/api/orders/1", headers={"apikey": "wrong"})
            assert st == 401, f"expected 401 wrong key, got {st}: {body}"
            results.append("key-auth 401 reject: OK")

            # 2. ACL after key-auth: bob (readonly) -> 403
            st, _, body = http_req(listen_port, "GET", "/api/orders/1", headers={"apikey": "bob-secret"})
            assert st == 403, f"expected 403 ACL reject for bob, got {st}: {body}"
            results.append("acl 403 reject for unauthorized consumer group: OK")

            # 3. key-auth + acl + strip_path + preserve_host + request/response-transformer + correlation-id + weighted LB
            origin_counts = {"w1": 0, "w2": 0, "w3": 0}
            for i in range(8):
                st, hdrs, body = http_req(
                    listen_port,
                    "GET",
                    f"/api/orders/item-{i}",
                    headers={
                        "Host": "shop.example.test",
                        "apikey": "alice-secret",
                        "X-Policy": "spoofed",
                        "X-Consumer-Username": "spoofed-admin",
                    },
                )
                assert st == 200, f"expected 200 for alice, got {st}: {body}"
                data = json.loads(body)
                origin_counts[data["origin"]] += 1
                assert data["path"] == f"/item-{i}", f"strip_path failed: {data['path']}"
                assert data["host"] == "shop.example.test", f"preserve_host failed: {data['host']}"
                assert data["policy"] == "service", f"service request-transformer failed: {data['policy']}"
                assert data["consumer"] == "alice", f"consumer header failed: {data['consumer']}"
                assert data["custom_id"] == "cust-001", f"custom_id failed: {data['custom_id']}"
                assert data["apikey_seen"] == "", f"hide_credentials failed: {data['apikey_seen']}"
                assert len(data["corr_id"]) == 36, f"correlation-id UUID not generated: {data['corr_id']}"
                lower_hdrs = {k.lower(): v for k, v in hdrs.items()}
                assert "x-internal" not in lower_hdrs, f"response-transformer remove failed: {lower_hdrs}"
                assert lower_hdrs.get("x-powered-by") == "Rut-Kong", f"response-transformer add failed: {lower_hdrs}"
                assert lower_hdrs.get("x-frame-options") == "DENY", f"security header missing: {lower_hdrs}"
                assert lower_hdrs.get("x-content-type-options") == "nosniff", f"nosniff missing: {lower_hdrs}"
                assert lower_hdrs.get("referrer-policy") == "no-referrer", f"referrer-policy missing: {lower_hdrs}"
                assert lower_hdrs.get("access-control-allow-origin") == "https://app.example.com"

            # 3b. correlation-id preserve + downstream echo when client provides X-Request-ID
            st, hdrs, body = http_req(
                listen_port,
                "GET",
                "/api/orders/echo-check",
                headers={"apikey": "alice-secret", "X-Request-ID": "client-corr-42"},
            )
            assert st == 200
            edata = json.loads(body)
            elower = {k.lower(): v for k, v in hdrs.items()}
            assert edata["corr_id"] == "client-corr-42", f"correlation-id preserve failed: {edata['corr_id']}"
            assert elower.get("x-request-id") == "client-corr-42", f"correlation-id echo failed: {elower}"

            assert origin_counts == {"w1": 6, "w2": 2, "w3": 0}, f"weighted LB mismatch: {origin_counts}"
            results.append(f"weighted LB (3:1:0) + strip_path + preserve_host + auth/acl + transformers + correlation-id: OK ({origin_counts})")

            # 4. CORS preflight OPTIONS
            st, hdrs, _ = http_req(listen_port, "OPTIONS", "/api/orders/")
            lower_hdrs = {k.lower(): v for k, v in hdrs.items()}
            assert st == 204, f"expected 204 CORS preflight, got {st}"
            assert lower_hdrs.get("access-control-allow-origin") == "https://app.example.com"
            assert lower_hdrs.get("access-control-allow-credentials") == "true"
            assert lower_hdrs.get("access-control-max-age") == "600"
            results.append("cors OPTIONS preflight: OK")

            # 5. Plugin scope precedence: global vs service vs route override
            st, _, body = http_req(listen_port, "GET", "/api/override", headers={"X-Policy": "spoofed"})
            assert st == 200 and json.loads(body)["policy"] == "route"
            assert json.loads(body)["path"] == "/api/override"
            st, _, body = http_req(listen_port, "GET", "/other", headers={"X-Policy": "spoofed"})
            assert st == 200 and json.loads(body)["policy"] == "global" and json.loads(body)["origin"] == "fallback"
            results.append("plugin scope precedence (global < service < route): OK")

            # 6. request-termination
            st, _, body = http_req(listen_port, "GET", "/api/admin")
            assert st == 403 and body == "blocked", f"request-termination failed: {st} {body}"
            results.append("request-termination (403 blocked): OK")

            # 7. ip-restriction deny
            st, _, body = http_req(listen_port, "GET", "/api/denied-ip")
            assert st == 403 and body == "ip blocked", f"ip-restriction deny failed: {st} {body}"
            results.append("ip-restriction deny (403): OK")

            # 8. rate-limiting (minute: 3 -> 3x 200 then 429)
            rl_statuses = [http_req(listen_port, "GET", "/api/limited")[0] for _ in range(4)]
            assert rl_statuses == [200, 200, 200, 429], f"rate-limiting failed: {rl_statuses}"
            results.append(f"rate-limiting (3/min -> {rl_statuses}): OK")

            # 9. proxy-cache (2 GETs -> 1 upstream hit)
            st1, _, b1 = http_req(listen_port, "GET", "/api/catalog")
            st2, _, b2 = http_req(listen_port, "GET", "/api/catalog")
            assert st1 == 200 and st2 == 200
            assert json.loads(b1)["hit"] == 1 and json.loads(b2)["hit"] == 1
            assert origins["cache"].hits == 1, f"proxy-cache did not cache: hits={origins['cache'].hits}"
            results.append("proxy-cache (2 GETs, 1 upstream hit): OK")

            # 10. @host + headers condition + consistent-hashing upstream
            st, _, _ = http_req(
                listen_port,
                "GET",
                "/v1/items",
                headers={"Host": "tenants.example.test", "X-Variant": "red", "X-Tenant-ID": "acme"},
            )
            assert st == 404, f"expected 404 for wrong X-Variant, got {st}"
            sticky = set()
            for _ in range(6):
                st, _, body = http_req(
                    listen_port,
                    "GET",
                    "/v1/items/sku-9",
                    headers={"Host": "tenants.example.test", "X-Variant": "blue", "X-Tenant-ID": "acme"},
                )
                assert st == 200, f"expected 200 for tenant route, got {st}: {body}"
                tdata = json.loads(body)
                assert tdata["host"] == "tenants.example.test", f"preserve_host failed: {tdata['host']}"
                assert tdata["path"] == "/sku-9", f"strip_path with preserve_host failed: {tdata['path']}"
                sticky.add(tdata["origin"])
            assert len(sticky) == 1, f"consistent-hashing was not sticky: {sticky}"
            results.append(f"@host + header routing + preserve_host + strip_path + consistent-hashing (sticky to {next(iter(sticky))}): OK")

            print(f"[{backend}] ALL {len(results)} CLASSIC KONG SCENARIOS PASSED:")
            for r in results:
                print(f"  - {r}")
    finally:
        if rut_proc is not None:
            rut_proc.terminate()
            try:
                rut_proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                rut_proc.kill()
        for srv in origins.values():
            srv.stop()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rut", default="build/src/rut")
    ap.add_argument("--translator", default="/tmp/rut-kong-translate")
    ap.add_argument("--backends", nargs="+", default=["epoll", "io_uring"])
    ap.add_argument("--dump-rut", default="")
    args = ap.parse_args()

    for i, backend in enumerate(args.backends):
        run_suite(args.rut, args.translator, backend, dump_rut=args.dump_rut if i == 0 else None)


if __name__ == "__main__":
    main()
