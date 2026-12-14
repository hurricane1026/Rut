#!/usr/bin/env python3
"""Local HTTPS key lifecycle composed with the two verified-claims adapters.

This fixture simulates a trusted JWKS endpoint; it is not a live IdP test.
"""
import argparse
import base64
from contextlib import contextmanager
import hashlib
import http.server
import json
from pathlib import Path
import ssl
import tempfile
import threading
import time
from types import SimpleNamespace

import test_keycloak_roles as keycloak
import test_casdoor_access as casdoor


def der_items(data):
    pos = 0
    while pos < len(data):
        tag = data[pos]
        length = data[pos + 1]
        pos += 2
        if length & 128:
            count = length & 127
            assert 0 < count <= 4 and pos + count <= len(data)
            length = int.from_bytes(data[pos:pos + count], 'big')
            pos += count
        assert pos + length <= len(data)
        yield tag, data[pos:pos + length]
        pos += length


def fixture_private_key(path):
    # Test-only PKCS#8 fixture, decoded locally; no system crypto CLI or package.
    lines = path.read_text().splitlines()
    assert lines[0] == '-----BEGIN PRIVATE KEY-----' and lines[-1] == '-----END PRIVATE KEY-----'
    outer = list(der_items(base64.b64decode(''.join(lines[1:-1]), validate=True)))
    assert len(outer) == 1 and outer[0][0] == 0x30
    container = list(der_items(outer[0][1]))
    assert len(container) == 3 and container[2][0] == 4
    rsa = list(der_items(container[2][1]))
    assert len(rsa) == 1 and rsa[0][0] == 0x30
    fields = list(der_items(rsa[0][1]))
    assert len(fields) >= 4 and all(tag == 2 for tag, _ in fields[:4])
    n, e, d = (int.from_bytes(fields[i][1], 'big') for i in (1, 2, 3))
    assert n.bit_length() == 2048 and e == 65537
    return n, d


def encode(value):
    return base64.urlsafe_b64encode(value).rstrip(b'=').decode()


def jwk(kid, modulus):
    raw = modulus.to_bytes((modulus.bit_length() + 7) // 8, 'big')
    return dict(kid=kid, kty='RSA', alg='RS256', e='AQAB', n=encode(raw))


def sign(claims, kid, modulus, private):
    header = json.dumps(dict(alg='RS256', typ='JWT', kid=kid), separators=(',', ':')).encode()
    payload = json.dumps(claims, separators=(',', ':')).encode()
    message = (encode(header) + '.' + encode(payload)).encode()
    digest = bytes.fromhex('3031300d060960864801650304020105000420') + hashlib.sha256(message).digest()
    length = (modulus.bit_length() + 7) // 8
    em = b'\x00\x01' + b'\xff' * (length - len(digest) - 3) + b'\x00' + digest
    signature = pow(int.from_bytes(em, 'big'), private, modulus).to_bytes(length, 'big')
    return message.decode() + '.' + encode(signature)


@contextmanager
def jwks_origin(testdata, initial):
    lock = threading.Lock()
    state = dict(keys=initial, status=503, attempts=[])
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            assert self.path == '/keys'
            with lock:
                code = state['status']
                body = json.dumps(dict(keys=state['keys'])).encode()
                state['attempts'].append(code)
            self.send_response(code)
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Content-Type', 'application/json')
            self.end_headers()
            try:
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionError, ssl.SSLError):
                pass
        def log_message(self, *unused):
            pass
    server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(testdata / 'localhost_cert.pem'), str(testdata / 'localhost_key.pem'))
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    worker = threading.Thread(target=server.serve_forever, daemon=True)
    worker.start()
    try:
        yield server.server_port, state, lock
    finally:
        server.shutdown()
        server.server_close()
        worker.join()


def run_profile(args, root, testdata, adapter, old_key, new_key):
    provider = keycloak if adapter == 'keycloak' else casdoor
    source = Path(args.keycloak_source if adapter == 'keycloak' else args.casdoor_source).resolve()
    now = int(time.time())
    base = dict(sub='alice', iss=provider.ISSUER, aud=provider.AUDIENCE,
                iat=now, exp=now + 600, jti='good')
    if adapter == 'keycloak':
        claims = dict(base, typ='Bearer', realm_access=dict(roles=['member']),
                      resource_access=dict(orders=dict(roles=['read'])))
        unauthorized = dict(claims, realm_access=dict(roles=['other']))
        path = '/both'
    else:
        claims = dict(base, owner='tenant', tokenType='access-token', groups=['tenant/staff'])
        unauthorized = dict(claims, groups=['tenant/other'])
        path = '/group'
    first = sign(claims, 'first', *old_key)
    second = sign(claims, 'second', *new_key)
    old_denied = sign(unauthorized, 'first', *old_key)
    old_revoked = sign(dict(claims, jti='revoked'), 'first', *old_key)
    denied_claim = sign(unauthorized, 'second', *new_key)
    revoked = sign(dict(claims, jti='revoked'), 'second', *new_key)
    stale = sign(dict(claims, iat=now - 20), 'second', *new_key)
    old_jwk, new_jwk = jwk('first', old_key[0]), jwk('second', new_key[0])
    assert old_jwk['n'] != new_jwk['n']
    with jwks_origin(testdata, [old_jwk]) as (port, state, lock):
        policy = dict(issuer=provider.ISSUER, audience=provider.AUDIENCE, kids=[], jwks=dict(keys=[]),
                      revokedJtis=['revoked'], issuedAfter=now - 10,
                      remoteJwks=dict(address='127.0.0.1', port=port, serverName='localhost',
                                      ca=str(testdata / 'localhost_cert.pem'), path='/keys',
                                      refreshSeconds=1, retrySeconds=1, maxAgeSeconds=5,
                                      timeoutSeconds=2, admitNewKids=True))
        gateway_args = SimpleNamespace(server=args.server, source=str(source), backend=args.backend, opt=2)
        def publish(keys=None, status=200):
            with lock:
                if keys is not None:
                    state['keys'] = keys
                state['status'] = status
                return len(state['attempts'])
        def wait_status(token, expected, path_=path, limit=12):
            deadline = time.monotonic() + limit
            consecutive = 0
            while time.monotonic() < deadline:
                results = [provider.request(gateway_port, path_, token, protocol)
                           for protocol in ('HTTP/1.1', 'h2')]
                consecutive = consecutive + 1 if results == [expected, expected] else 0
                if consecutive == 8:
                    return
                time.sleep(.05)
            raise AssertionError((adapter, path_, expected, results))
        def expect(token, expected):
            for protocol in ('HTTP/1.1', 'h2'):
                got = provider.request(gateway_port, path, token, protocol)
                assert got == expected, (adapter, protocol, expected, got)
        with provider.gateway(gateway_args, root, policy=policy) as gateway_port:
            deadline = time.monotonic() + 10
            while True:
                with lock:
                    seen = 503 in state['attempts']
                if seen:
                    break
                assert time.monotonic() < deadline, (adapter, 'no cold JWKS fetch')
                time.sleep(.02)
            expect(first, 401)
            publish([old_jwk])
            wait_status(first, 204)
            expect(old_denied, 403)
            expect(old_revoked, 401)
            expect(second, 401)
            publish([old_jwk, new_jwk])
            wait_status(second, 204)
            expect(first, 204)
            expect(denied_claim, 403)
            expect(revoked, 401)
            expect(stale, 401)
            publish([new_jwk])
            wait_status(first, 401)
            wait_status(second, 204)
            before = publish(status=503)
            deadline = time.monotonic() + 10
            while True:
                with lock:
                    seen = 503 in state['attempts'][before:]
                if seen:
                    break
                assert time.monotonic() < deadline, (adapter, 'no failing JWKS fetch')
                time.sleep(.02)
            expect(second, 204)  # A failed refresh cannot immediately evict a fresh bank.
            expect(denied_claim, 403)
            expect(revoked, 401)
            wait_status(second, 401, limit=12)  # Fail closed at the original max age.
            publish([new_jwk])
            wait_status(second, 204)
            expect(first, 401)
            expect(denied_claim, 403)
            expect(revoked, 401)
            publish([])
            wait_status(second, 401)
            publish([new_jwk])
            wait_status(second, 204)
            expect(revoked, 401)
            expect(stale, 401)
    print(f'PASS: {adapter} local JWKS role/revocation/rotation/outage matrix ({args.backend})', flush=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--server', required=True)
    parser.add_argument('--keycloak-source', required=True)
    parser.add_argument('--casdoor-source', required=True)
    parser.add_argument('--testdata', required=True)
    parser.add_argument('--backend', choices=('epoll', 'io_uring'), required=True)
    args = parser.parse_args()
    testdata = Path(args.testdata).resolve()
    old_key = (int.from_bytes(base64.urlsafe_b64decode(keycloak.MODULUS + '=='), 'big'),
               int.from_bytes(base64.urlsafe_b64decode(keycloak.PRIVATE + '=='), 'big'))
    new_key = fixture_private_key(testdata / 'localhost_key.pem')
    with tempfile.TemporaryDirectory(prefix='rut-idp-jwks-') as directory:
        root = Path(directory)
        for adapter in ('keycloak', 'casdoor'):
            run_profile(args, root, testdata, adapter, old_key, new_key)


if __name__ == '__main__':
    main()
