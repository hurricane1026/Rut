#!/usr/bin/env python3
"""Verify that a browser sees a clear cookie only after durable logout."""
import argparse
import http.client
import json
import os
from pathlib import Path
import shutil
import ssl
import tempfile
import time

from auth_h2_fixture import request as h2_request
from test_jwt_sessions import KEY, NAMESPACE, Peer, permit_key, signed
from test_mtls_consumers import registry_gateway


CLEAR_COOKIE = "__Host-rut_session=; Path=/; Max-Age=0; Secure; HttpOnly; SameSite=Strict"
ORIGIN = "https://localhost"


def exchange(port, context, method, path, headers):
    connection = http.client.HTTPSConnection("localhost", port, timeout=5, context=context)
    try:
        connection.putrequest(method, path)
        for name, value in headers:
            connection.putheader(name, value)
        connection.putheader("Content-Length", "0")
        connection.endheaders()
        response = connection.getresponse()
        return response.status, response.headers, response.read()
    finally:
        connection.close()


def exercise(args, peer):
    cert = Path(args.testdata).resolve() / "localhost_cert.pem"
    context = ssl.create_default_context(cafile=str(cert))
    h2_context = ssl.create_default_context(cafile=str(cert))
    h2_context.set_alpn_protocols(["h2"])
    endpoint = dict(address="127.0.0.1", port=peer.port, poolIdleMs=5000, tls=True,
                    caFile=str(cert), serverName="localhost")
    environment = dict(os.environ, BROWSER_ORIGIN=ORIGIN, BROWSER_FETCH_SITE="same-origin",
                       JWT_SECRET=KEY, JWT_PREVIOUS_SECRET="", JWT_ISSUER="issuer",
                       JWT_AUDIENCE="gateway", JWT_SESSION_NAMESPACE=NAMESPACE,
                       REDIS_ENDPOINT=json.dumps(endpoint), REDIS_USERNAME="gateway",
                       REDIS_PASSWORD="service-password", REDIS_DATABASE="1")
    now = int(time.time())
    expiry = now + 300
    token = signed(dict(sub="alice", iss="issuer", aud="gateway", iat=now, exp=expiry, jti="browser"))
    key = permit_key(token)
    cookie = ("Cookie", "__Host-rut_session=" + token)
    origin = ("Origin", ORIGIN)
    fetch = ("Sec-Fetch-Site", "same-origin")
    with peer.lock:
        peer.store[key] = b"active"
    with tempfile.TemporaryDirectory(prefix="rut-browser-session-revoke-") as directory:
        root = Path(directory)
        shutil.copytree(args.source.parent / "clients", root / "clients")
        shutil.copytree(args.source.parent / "middleware", root / "middleware")
        source = root / "browser-session-revoke.rut"
        shutil.copyfile(args.source, source)
        with registry_gateway(args, source, environment, "clear", startup_timeout=60) as port:
            with peer.lock:
                calls = peer.accepted
            clear = http.client.HTTPConnection("localhost", port, timeout=5)
            try:
                clear.request("POST", "/logout", headers=dict([origin, fetch, cookie]))
                response = clear.getresponse()
                assert response.status == 503 and response.getheader("Set-Cookie") is None
                response.read()
                clear.request("GET", "/private", headers=dict([cookie]))
                response = clear.getresponse()
                assert response.status == 503
                response.read()
            finally:
                clear.close()
            with peer.lock:
                assert peer.accepted == calls
        shutil.copyfile(args.source, source)
        with registry_gateway(args, source, environment, "server-tls", startup_timeout=60) as port:
            with peer.lock:
                accepted = peer.accepted
            for headers, status in [
                ([fetch, cookie], 403),
                ([("Origin", "https://other.example"), fetch, cookie], 403),
                ([origin, cookie], 403),
                ([origin, fetch, ("Authorization", "Bearer " + token)], 401),
                ([origin, fetch, ("Cookie", "__Host-rut_session=malformed")], 401),
                ([origin, fetch, cookie, cookie], 401),
            ]:
                actual, response, _ = exchange(port, context, "POST", "/logout", headers)
                assert actual == status, (actual, status)
                assert response.get_all("Set-Cookie") is None
            with peer.lock:
                assert peer.accepted == accepted and peer.store[key] == b"active"

            status, response, body = exchange(port, context, "GET", "/private", [cookie])
            assert (status, body) == (200, b"alice")
            assert response.get("Cache-Control") == "no-store"
            assert h2_request(port, "/private", [cookie], tls_context=h2_context) == (200, b"alice")
            same_claims = signed(dict(sub="alice", iss="issuer", aud="gateway", iat=now,
                                      exp=expiry, jti="browser", nonce="other"))
            for headers in [[("Authorization", "Bearer " + token)],
                            [("Cookie", "__Host-rut_session=" + same_claims)],
                            [cookie, cookie]]:
                status, _, body = exchange(port, context, "GET", "/private", headers)
                assert status == 401 and b"alice" not in body
                h2_status, h2_body = h2_request(port, "/private", headers, tls_context=h2_context)
                assert h2_status == 401 and b"alice" not in h2_body
            with peer.lock:
                peer.mode = "reset-error"
            status, _, body = exchange(port, context, "GET", "/private", [cookie])
            assert status == 503 and b"alice" not in body

            for mode in ("aof-timeout", "reset-error", "normal", "normal"):
                with peer.lock:
                    peer.mode = mode
                status, response, _ = exchange(port, context, "POST", "/logout", [origin, fetch, cookie])
                if mode == "normal":
                    assert status == 204
                    assert response.get_all("Set-Cookie") == [CLEAR_COOKIE]
                    assert response.get("Cache-Control") == "no-store"
                    with peer.lock:
                        assert peer.store[key] == b"revoked"
                        assert peer.expiries[key] == expiry
                else:
                    assert status == 503
                    assert response.get_all("Set-Cookie") is None

            status, _, body = exchange(port, context, "GET", "/private", [cookie])
            assert status == 401 and b"alice" not in body
            h2_status, h2_body = h2_request(port, "/private", [cookie], tls_context=h2_context)
            assert h2_status == 401 and b"alice" not in h2_body


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--server", required=True)
    parser.add_argument("--source", required=True, type=Path)
    parser.add_argument("--testdata", required=True)
    parser.add_argument("--backend", choices=("epoll", "io_uring"), required=True)
    args = parser.parse_args()
    peer = Peer(Path(args.testdata), True)
    try:
        exercise(args, peer)
    finally:
        peer.close()


if __name__ == "__main__":
    main()
