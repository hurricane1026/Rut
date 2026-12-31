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
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_cli_access_log_host import known_io_uring_environment_failure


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
            "consumer_id_seen": self.headers.get("X-Consumer-ID", ""),
            "credential_id_seen": self.headers.get("X-Credential-Identifier", ""),
            "anonymous_seen": self.headers.get("X-Anonymous", ""),
            "anonymous_consumer_seen": self.headers.get("X-Anonymous-Consumer", ""),
            "consumer_groups_seen": self.headers.get("X-Consumer-Groups", ""),
            "apikey_seen": self.headers.get("apikey", ""),
            "x_api_key_seen": self.headers.get("X-API-Key", ""),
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


def http_req_all_headers(port, method, path, headers=None, body=""):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        hdrs = {"Host": "shop.example.test", **(headers or {})}
        conn.request(method, path, body=body.encode("utf-8"), headers=hdrs)
        resp = conn.getresponse()
        raw = resp.read().decode("utf-8", errors="replace")
        return resp.status, resp.getheaders(), raw
    finally:
        conn.close()


def build_classic_kong_config(ports):
    return {
        "_format_version": "3.0",
        "upstreams": [
            {
                "name": "weighted-pool",
                "algorithm": "round-robin",
                "host_header": "weighted-pool:80",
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
                            "remove": {
                                "headers": [
                                    "X-Internal",
                                    "X-Powered-By",
                                    "X-Frame-Options",
                                    "X-Content-Type-Options",
                                    "Referrer-Policy",
                                ]
                            },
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
                        "hosts": ["shop.example.test"],
                        "paths": ["/api/orders/"],
                        "methods": ["GET"],
                        "strip_path": True,
                        "preserve_host": True,
                        "plugins": [
                            {"name": "key-auth", "config": {"key_names": ["apikey", "X-API-Key"], "key_in_query": False, "hide_credentials": True}},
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
                                    "echo_downstream": False,
                                },
                            },
                        ],
                    },
                    {
                        "name": "orders-override",
                        "hosts": ["shop.example.test"],
                        "paths": ["/api/override"],
                        "methods": ["GET", "POST"],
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
                        "hosts": ["shop.example.test"],
                        "paths": ["/api/admin"],
                        "methods": ["GET", "POST"],
                        "plugins": [
                            {
                                "name": "request-termination",
                                "config": {"status_code": 403, "message": "denied", "content_type": "application/json"},
                            }
                        ],
                    },
                    {
                        "name": "orders-ip-denied",
                        "hosts": ["shop.example.test"],
                        "paths": ["/api/denied-ip"],
                        "methods": ["GET", "POST"],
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
                        "hosts": ["shop.example.test"],
                        "paths": ["/api/limited"],
                        "methods": ["GET"],
                        "strip_path": False,
                        "plugins": [
                            {"name": "rate-limiting", "config": {"minute": 3, "policy": "local", "limit_by": "ip"}}
                        ],
                    },
                    {
                        "name": "orders-https-only",
                        "hosts": ["shop.example.test"],
                        "paths": ["/api/https-only"],
                        "methods": ["GET", "POST"],
                        "protocols": ["https"],
                        "strip_path": False,
                        "preserve_host": True,
                    },
                    {
                        "name": "orders-append",
                        "hosts": ["shop.example.test"],
                        "paths": ["/api/append"],
                        "methods": ["GET"],
                        "strip_path": False,
                        "preserve_host": True,
                        "plugins": [
                            {
                                "name": "response-transformer",
                                "config": {
                                    "append": {
                                        "headers": ["Set-Cookie:a=1", "Set-Cookie:b=2"],
                                    }
                                },
                            }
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
                        "hosts": ["cache.example.test"],
                        "paths": ["/api/catalog"],
                        "strip_path": False,
                        "preserve_host": True,
                        "plugins": [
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
                "plugins": [
                    {
                        "name": "request-transformer",
                        "config": {
                            "remove": {"headers": ["X-Policy"]},
                            "add": {"headers": ["X-Policy:global"]},
                        },
                    }
                ],
                "routes": [
                    {
                        "name": "root-fallback",
                        "hosts": ["shop.example.test"],
                        "methods": ["GET", "POST"],
                        "paths": ["/"],
                        "strip_path": False,
                    }
                ],
            },
            {
                "name": "root-base",
                "url": f"http://127.0.0.1:{ports['fallback']}/base",
                "routes": [
                    {
                        "name": "root-base-route",
                        "hosts": ["base.example.test"],
                        "paths": ["/"],
                        "preserve_host": True,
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
                    "--allow-segment-prefix-paths",
                    "--allow-gcra-rate-limiting",
                    "--allow-header-only-hide-credentials",
                    "--allow-broad-proxy-cache",
                    "--allow-first-header-match",
                    "--allow-default-service-timeouts",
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
                if backend == "io_uring" and known_io_uring_environment_failure(out + "\n" + err):
                    print(f"[{backend}] SKIP: io_uring unavailable in this environment")
                    return 77
                raise AssertionError(
                    f"rut failed to start on {backend}:\nSTDOUT:\n{out}\nSTDERR:\n{err}\nRUT:\n{rut_src}"
                )

            results = []

            # 1. key-auth: missing & invalid key -> 401 JSON with WWW-Authenticate: Key
            st, hdrs, body = http_req(listen_port, "GET", "/api/orders/1")
            lh = {k.lower(): v for k, v in hdrs.items()}
            assert st == 401 and json.loads(body) == {"message": "No API key found in request"}, f"expected 401 JSON missing key, got {st}: {body}"
            assert "application/json" in lh.get("content-type", ""), f"expected JSON content-type on 401, got {lh}"
            assert lh.get("www-authenticate") == "Key", f"expected WWW-Authenticate: Key on 401, got {lh}"
            st, hdrs, body = http_req(listen_port, "GET", "/api/orders/1", headers={"apikey": "wrong"})
            lh = {k.lower(): v for k, v in hdrs.items()}
            assert st == 401 and json.loads(body) == {"message": "No API key found in request"}, f"expected 401 JSON wrong key, got {st}: {body}"
            assert lh.get("www-authenticate") == "Key", f"expected WWW-Authenticate: Key on 401, got {lh}"
            results.append("key-auth 401 JSON + WWW-Authenticate: Key reject: OK")

            # 1b. key-auth: duplicate apikey headers (valid first, invalid second) -> 401
            dup_conn = http.client.HTTPConnection("127.0.0.1", listen_port, timeout=5)
            try:
                dup_conn.putrequest("GET", "/api/orders/1", skip_host=True)
                dup_conn.putheader("Host", "shop.example.test")
                dup_conn.putheader("apikey", "alice-secret")
                dup_conn.putheader("apikey", "wrong")
                dup_conn.endheaders()
                dup_resp = dup_conn.getresponse()
                dup_body = dup_resp.read().decode("utf-8", errors="replace")
                assert dup_resp.status == 401, f"expected 401 duplicate apikey, got {dup_resp.status}: {dup_body}"
            finally:
                dup_conn.close()
            # 1c. key-auth: empty first apikey header stops search and rejects with 401 even when X-API-Key is valid
            st, _, body = http_req(
                listen_port,
                "GET",
                "/api/orders/1",
                headers={"apikey": "", "X-API-Key": "alice-secret"},
            )
            assert st == 401, f"expected 401 for empty first apikey with valid secondary X-API-Key, got {st}: {body}"
            # 1d. key-auth: valid primary apikey ignores duplicate secondary X-API-Key (200)
            dup2_conn = http.client.HTTPConnection("127.0.0.1", listen_port, timeout=5)
            try:
                dup2_conn.putrequest("GET", "/api/orders/1", skip_host=True)
                dup2_conn.putheader("Host", "shop.example.test")
                dup2_conn.putheader("apikey", "alice-secret")
                dup2_conn.putheader("X-API-Key", "bad-1")
                dup2_conn.putheader("X-API-Key", "bad-2")
                dup2_conn.endheaders()
                dup2_resp = dup2_conn.getresponse()
                dup2_body = dup2_resp.read().decode("utf-8", errors="replace")
                assert dup2_resp.status == 200, f"expected 200 with valid primary apikey and duplicate secondary X-API-Key, got {dup2_resp.status}: {dup2_body}"
            finally:
                dup2_conn.close()
            results.append("key-auth duplicate & empty-first header 401 reject + valid primary ignores dup secondary: OK")

            # 2. ACL after key-auth: bob (readonly) -> 403 JSON
            st, hdrs, body = http_req(listen_port, "GET", "/api/orders/1", headers={"apikey": "bob-secret"})
            lh = {k.lower(): v for k, v in hdrs.items()}
            assert st == 403 and json.loads(body) == {"message": "You cannot consume this service"}, f"expected 403 JSON ACL reject for bob, got {st}: {body}"
            assert "application/json" in lh.get("content-type", ""), f"expected JSON content-type on 403, got {lh}"
            results.append("acl 403 JSON reject for unauthorized consumer group: OK")

            # 2b. key-auth secondary key_name + hide_credentials strips X-API-Key
            st, _, body = http_req(
                listen_port,
                "GET",
                "/api/orders/secondary-key",
                headers={"X-API-Key": "alice-secret"},
            )
            assert st == 200, f"expected 200 for secondary X-API-Key, got {st}: {body}"
            sdata = json.loads(body)
            assert sdata["consumer"] == "alice"
            assert sdata["x_api_key_seen"] == "", f"secondary key not hidden: {sdata['x_api_key_seen']}"
            assert sdata["apikey_seen"] == ""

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
                        "X-Consumer-ID": "spoofed-id",
                        "X-Credential-Identifier": "spoofed-cred",
                        "X-Anonymous": "true",
                        "X-Anonymous-Consumer": "true",
                        "X-Consumer-Groups": "admins",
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
                assert data["consumer_id_seen"] == "", f"X-Consumer-ID not scrubbed: {data['consumer_id_seen']}"
                assert data["credential_id_seen"] == "", f"X-Credential-Identifier not scrubbed: {data['credential_id_seen']}"
                assert data["anonymous_seen"] == "", f"X-Anonymous not scrubbed: {data['anonymous_seen']}"
                assert data["anonymous_consumer_seen"] == "", f"X-Anonymous-Consumer not scrubbed: {data['anonymous_consumer_seen']}"
                assert data["consumer_groups_seen"] == "orders", f"X-Consumer-Groups expected trusted 'orders', got {data['consumer_groups_seen']!r}"
                assert data["apikey_seen"] == "", f"hide_credentials failed: {data['apikey_seen']}"
                assert len(data["corr_id"]) == 36, f"correlation-id UUID not generated: {data['corr_id']}"
                lower_hdrs = {k.lower(): v for k, v in hdrs.items()}
                assert "x-internal" not in lower_hdrs, f"response-transformer remove failed: {lower_hdrs}"
                assert lower_hdrs.get("x-powered-by") == "Rut-Kong", f"response-transformer add failed: {lower_hdrs}"
                assert lower_hdrs.get("x-frame-options") == "DENY", f"security header missing: {lower_hdrs}"
                assert lower_hdrs.get("x-content-type-options") == "nosniff", f"nosniff missing: {lower_hdrs}"
                assert lower_hdrs.get("referrer-policy") == "no-referrer", f"referrer-policy missing: {lower_hdrs}"
                assert lower_hdrs.get("access-control-allow-origin") == "https://app.example.com"

            # 3b. correlation-id preserves client-supplied X-Request-ID to upstream
            st, _, body = http_req(
                listen_port,
                "GET",
                "/api/orders/echo-check",
                headers={"apikey": "alice-secret", "X-Request-ID": "client-corr-42"},
            )
            assert st == 200
            edata = json.loads(body)
            assert edata["corr_id"] == "client-corr-42", f"correlation-id preserve failed: {edata['corr_id']}"

            assert origin_counts == {"w1": 6, "w2": 2, "w3": 0}, f"weighted LB mismatch: {origin_counts}"
            results.append(f"weighted LB (3:1:0) + multi key_names + strip_path + preserve_host + auth/acl + transformers + correlation-id: OK ({origin_counts})")

            # 4. CORS preflight OPTIONS (valid preflight reflects Access-Control-Request-Headers; non-preflight OPTIONS -> 404)
            st, hdrs, _ = http_req(
                listen_port,
                "OPTIONS",
                "/api/orders/",
                headers={
                    "Origin": "https://app.example.com",
                    "Access-Control-Request-Method": "GET",
                    "Access-Control-Request-Headers": "Authorization, X-API-Key",
                },
            )
            lower_hdrs = {k.lower(): v for k, v in hdrs.items()}
            assert st == 204, f"expected 204 CORS preflight, got {st}"
            assert lower_hdrs.get("access-control-allow-origin") == "https://app.example.com"
            assert lower_hdrs.get("access-control-allow-credentials") == "true"
            assert lower_hdrs.get("access-control-max-age") == "600"
            assert lower_hdrs.get("access-control-allow-headers") == "Authorization, X-API-Key", f"CORS Allow-Headers reflection failed: {lower_hdrs}"
            st_plain_opt, _, _ = http_req(listen_port, "OPTIONS", "/api/orders/")
            assert st_plain_opt == 404, f"expected 404 for non-preflight OPTIONS, got {st_plain_opt}"
            results.append("cors OPTIONS preflight (reflects headers, non-preflight -> 404): OK")

            # 5. Plugin scope precedence: global vs service vs route override + preserve_host=false
            st, _, body = http_req(listen_port, "GET", "/api/override", headers={"X-Policy": "spoofed"})
            odata = json.loads(body)
            assert st == 200 and odata["policy"] == "route"
            assert odata["path"] == "/api/override"
            assert odata["host"] == "weighted-pool:80", f"preserve_host=false failed on override: {odata['host']}"
            st, _, body = http_req(listen_port, "GET", "/other", headers={"X-Policy": "spoofed"})
            fdata = json.loads(body)
            assert st == 200 and fdata["policy"] == "global" and fdata["origin"] == "fallback"
            assert fdata["host"] == f"127.0.0.1:{ports['fallback']}", f"preserve_host=false failed on fallback: {fdata['host']}"
            results.append("plugin scope precedence (global < service < route) + preserve_host=false: OK")

            # 6. request-termination exact JSON bytes via b"..." and configured Content-Type
            st, hdrs, body = http_req(listen_port, "GET", "/api/admin")
            lower_hdrs = {k.lower(): v for k, v in hdrs.items()}
            assert st == 403 and body == '{"message":"denied"}', f"request-termination failed: {st} {body!r}"
            assert lower_hdrs.get("content-type") == "application/json", f"request-termination content-type failed: {lower_hdrs}"
            results.append('request-termination (403 exact JSON {"message":"denied"}, application/json): OK')

            # 6a. Fail-closed path normalization rejects traversal and duplicate slashes without hitting origin
            hits_before = origins["w1"].hits + origins["w2"].hits + origins["w3"].hits
            st, _, _ = http_req(listen_port, "GET", "/api/orders/../other", headers={"apikey": "alice-secret"})
            assert st == 400, f"expected 400 for dot-segment traversal, got {st}"
            st, _, _ = http_req(listen_port, "GET", "/api/orders//item", headers={"apikey": "alice-secret"})
            assert st == 400, f"expected 400 for duplicate slash, got {st}"
            hits_after = origins["w1"].hits + origins["w2"].hits + origins["w3"].hits
            assert hits_after == hits_before, f"unnormalized request reached origin: {hits_before} -> {hits_after}"
            results.append("path normalization rejects dot-segments & duplicate slashes (400): OK")

            # 6b. response-transformer append preserves multiple Set-Cookie values
            st, hdr_list, _ = http_req_all_headers(listen_port, "GET", "/api/append")
            assert st == 200
            cookies = [v for k, v in hdr_list if k.lower() == "set-cookie"]
            assert cookies == ["a=1", "b=2"], f"response-transformer append failed: {cookies}"
            results.append("response-transformer append (Set-Cookie preserved): OK")

            # 6c. HTTPS-only route rejects plaintext HTTP with 426
            st, _, _ = http_req(listen_port, "GET", "/api/https-only")
            assert st == 426, f"expected 426 for HTTPS-only route over plaintext HTTP, got {st}"
            results.append("https-only route rejects plaintext HTTP (426): OK")

            # 7. ip-restriction deny returns JSON error response with application/json Content-Type
            st, hdrs, body = http_req(listen_port, "GET", "/api/denied-ip", headers={"Accept": "application/json"})
            lower_hdrs = {k.lower(): v for k, v in hdrs.items()}
            assert st == 403 and json.loads(body) == {"message": "ip blocked"}, f"ip-restriction deny failed: {st} {body!r}"
            assert "application/json" in lower_hdrs.get("content-type", ""), f"ip-restriction content-type failed: {lower_hdrs}"
            results.append('ip-restriction deny (403 JSON {"message":"ip blocked"}, application/json): OK')

            # 8. rate-limiting (minute: 3 -> 3x 200 then 429)
            rl_statuses = [http_req(listen_port, "GET", "/api/limited")[0] for _ in range(4)]
            assert rl_statuses == [200, 200, 200, 429], f"rate-limiting failed: {rl_statuses}"
            results.append(f"rate-limiting (3/min -> {rl_statuses}): OK")

            # 9. proxy-cache with omitted methods (2 GETs -> 1 upstream hit; POST still reaches upstream uncached)
            st1, _, b1 = http_req(listen_port, "GET", "/api/catalog", headers={"Host": "cache.example.test"})
            st2, _, b2 = http_req(listen_port, "GET", "/api/catalog", headers={"Host": "cache.example.test"})
            assert st1 == 200 and st2 == 200
            assert json.loads(b1)["hit"] == 1 and json.loads(b2)["hit"] == 1
            assert origins["cache"].hits == 1, f"proxy-cache did not cache: hits={origins['cache'].hits}"
            stp, _, bp = http_req(listen_port, "POST", "/api/catalog", headers={"Host": "cache.example.test"}, body="ping")
            assert stp == 200 and json.loads(bp)["method"] == "POST" and json.loads(bp)["body"] == "ping"
            assert origins["cache"].hits == 2, f"proxy-cache POST fallback mismatch: hits={origins['cache'].hits}"
            results.append("proxy-cache (2 GETs -> 1 hit, POST uncached fallback): OK")

            # 10. @host + case-insensitive headers condition + strip_path exact/query/descendant + consistent-hashing upstream
            st, _, _ = http_req(
                listen_port,
                "GET",
                "/v1/items",
                headers={"Host": "tenants.example.test", "X-Variant": "red", "X-Tenant-ID": "acme"},
            )
            assert st == 404, f"expected 404 for wrong X-Variant, got {st}"
            sticky = set()
            for req_path, want_path, variant_val in (
                ("/v1/items", "/", "blue"),
                ("/v1/items?a=1", "/?a=1", "BLUE"),
                ("/v1/items/sku-9", "/sku-9", "Blue"),
                ("/v1/items/sku-9", "/sku-9", "blue"),
                ("/v1/items", "/", "BLUE"),
                ("/v1/items?a=1", "/?a=1", "blue"),
            ):
                st, _, body = http_req(
                    listen_port,
                    "GET",
                    req_path,
                    headers={"Host": "tenants.example.test", "X-Variant": variant_val, "X-Tenant-ID": "acme"},
                )
                assert st == 200, f"expected 200 for tenant route {req_path}, got {st}: {body}"
                tdata = json.loads(body)
                assert tdata["host"] == "tenants.example.test", f"preserve_host failed: {tdata['host']}"
                assert tdata["path"] == want_path, f"strip_path failed for {req_path}: got {tdata['path']}, want {want_path}"
                sticky.add(tdata["origin"])
            assert len(sticky) == 1, f"consistent-hashing was not sticky: {sticky}"
            # Missing, empty, and whitespace-only hash headers forward (200) and stay sticky to the same backend
            empty_sticky = set()
            for extra_hdrs in (
                {"Host": "tenants.example.test", "X-Variant": "blue"},
                {"Host": "tenants.example.test", "X-Variant": "blue"},
                {"Host": "tenants.example.test", "X-Variant": "blue", "X-Tenant-ID": ""},
                {"Host": "tenants.example.test", "X-Variant": "blue", "X-Tenant-ID": "   "},
            ):
                st, _, body = http_req(listen_port, "GET", "/v1/items/no-hash", headers=extra_hdrs)
                assert st == 200, f"expected 200 when hash_on_header is absent/empty ({extra_hdrs}), got {st}: {body}"
                empty_sticky.add(json.loads(body)["origin"])
            assert len(empty_sticky) == 1, f"missing/empty hash header was not sticky: {empty_sticky}"
            results.append(f"@host + header routing + preserve_host + strip_path (exact/query/descendant) + consistent-hashing (sticky to {next(iter(sticky))}, missing/empty hash header -> 200 sticky to {next(iter(empty_sticky))}): OK")

            # 11. service.path without trailing slash on root route preserves exact vs descendant slash semantics
            for req_path, want_path in (("/", "/base"), ("/?x=1", "/base?x=1"), ("/items", "/base/items")):
                st, _, body = http_req(listen_port, "GET", req_path, headers={"Host": "base.example.test"})
                assert st == 200, f"expected 200 for root-base {req_path}, got {st}: {body}"
                bdata = json.loads(body)
                assert bdata["path"] == want_path, f"root-base path mismatch for {req_path}: got {bdata['path']}, want {want_path}"
            results.append("service.path root slash semantics (/ -> /base, /?x=1 -> /base?x=1, /items -> /base/items): OK")

            print(f"[{backend}] ALL {len(results)} CLASSIC KONG SCENARIOS PASSED:")
            for r in results:
                print(f"  - {r}")
        return 0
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
    ap.add_argument("--translator", default="")
    ap.add_argument("--go", default="")
    ap.add_argument("--backends", nargs="+", default=["epoll", "io_uring"])
    ap.add_argument("--dump-rut", default="")
    args = ap.parse_args()

    def run_all(translator_bin):
        rc = 0
        for i, backend in enumerate(args.backends):
            backend_rc = run_suite(args.rut, translator_bin, backend, dump_rut=args.dump_rut if i == 0 else None)
            if backend_rc == 77:
                if len(args.backends) == 1:
                    return 77
                continue
            if backend_rc != 0:
                rc = backend_rc
        return rc

    if args.translator:
        return run_all(args.translator)

    go_bin = args.go or shutil.which("go")
    if not go_bin:
        print("SKIP: go compiler not found; cannot build rut-kong-translate")
        return 77

    kong_dir = Path(__file__).resolve().parent.parent / "helpers" / "kong"
    with tempfile.TemporaryDirectory(prefix="rut-kong-build-") as build_tmp:
        translator_bin = str(Path(build_tmp) / "rut-kong-translate")
        build = subprocess.run(
            [go_bin, "build", "-o", translator_bin, "./cmd/rut-kong-translate"],
            cwd=str(kong_dir),
            capture_output=True,
            text=True,
        )
        if build.returncode != 0:
            raise AssertionError(
                f"go build failed:\nSTDOUT: {build.stdout}\nSTDERR: {build.stderr}"
            )
        return run_all(translator_bin)


if __name__ == "__main__":
    sys.exit(main())
