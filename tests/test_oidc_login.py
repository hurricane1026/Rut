#!/usr/bin/env python3
"""Native fixed-provider OIDC login against a TLS IdP and a real AOF writer."""
import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager
import hashlib
import http.client
import http.server
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import ssl
import subprocess
import tempfile
import threading
import time
from urllib.parse import parse_qs, quote_plus, urlsplit

from test_auth_replay_durable import DurableStore
from test_browser_session_login import (ENROLL, GUARDS, NAMESPACE, ORIGIN, browser,
                                        claims, configure, cookie, exchange, provision)
from test_jwt_sessions import KEY, ISSUE_KEY
from test_keycloak_roles import MODULUS, encode, signed
from test_mtls_consumers import registry_gateway

CLIENT = 'orders+app'
SUBJECT = 'idp-subject-17'
FLOW = '__Host-rut_oidc'
REDIRECT = ORIGIN + '/oidc/callback'


class Provider(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, data, status=200):
        body = json.dumps(data).encode()
        self.send_response(status)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        try:
            self.wfile.write(body)
        except OSError:
            pass

    def do_GET(self):
        issuer = self.server.issuer
        if self.path == self.server.discovery_path:
            assert 'Cookie' not in self.headers and 'Authorization' not in self.headers
            doc = dict(issuer=issuer, authorization_endpoint=self.server.authorization,
                       token_endpoint=self.server.token, jwks_uri=self.server.jwks)
            if self.server.bad_metadata:
                doc[self.server.bad_metadata] = 'https://untrusted.invalid/'
            self.reply(doc)
            return
        if self.path == urlsplit(self.server.jwks).path:
            self.server.jwks_calls += 1
            self.reply(dict(keys=[dict(kid=kid, kty='RSA', alg='RS256', n=MODULUS, e='AQAB')
                                  for kid in self.server.kids]))
            return
        path = urlsplit(self.path)
        assert path.path == urlsplit(self.server.authorization).path
        data = parse_qs(path.query, strict_parsing=True, keep_blank_values=True)
        assert data == dict(response_type=['code'], scope=['openid'], client_id=[CLIENT],
                            redirect_uri=[REDIRECT], code_challenge_method=['S256'],
                            code_challenge=[data['code_challenge'][0]], state=[data['state'][0]],
                            nonce=[data['nonce'][0]])
        code = secrets.token_urlsafe(30)
        self.server.codes[code] = data
        self.send_response(303)
        callback = REDIRECT + '?code=' + code + '&state=' + data['state'][0]
        if self.server.realm:
            callback = REDIRECT + '?state=' + data['state'][0] + '&session_state=abc-123&iss=' + quote_plus(issuer) + '&code=' + code
        self.send_header('Location', callback)
        self.send_header('Content-Length', '0')
        self.end_headers()

    def do_POST(self):
        assert self.path == urlsplit(self.server.token).path and 'Cookie' not in self.headers
        assert self.headers.get_all('Authorization') == [
            'Basic ' + base64.b64encode(b'orders%2Bapp:secret').decode()]
        assert self.headers['Content-Type'] == 'application/x-www-form-urlencoded'
        data = parse_qs(self.rfile.read(int(self.headers['Content-Length'])).decode(),
                        keep_blank_values=True, strict_parsing=True)
        code = data['code'][0]
        verifier = data['code_verifier'][0]
        assert data == dict(grant_type=['authorization_code'], redirect_uri=[REDIRECT],
                            code_verifier=[verifier], code=[code])
        self.server.calls.append(code)
        auth = self.server.codes.pop(code, None)
        if not auth or auth['code_challenge'] != [encode(hashlib.sha256(verifier.encode()).digest()).decode()]:
            self.reply(dict(error='invalid_grant'), 400)
            return
        now = int(time.time())
        identity = dict(iss=self.server.issuer, aud=CLIENT, azp=CLIENT, sub=SUBJECT,
                        nonce=auth['nonce'][0], exp=now + 300, iat=now)
        if self.server.realm:
            identity['typ'] = 'ID'
            if self.server.mode != 'missing-broker':
                identity['rut_idp'] = ['staff'] if self.server.mode == 'broker-type' else 'staff'
        mode = self.server.mode
        if mode in identity:
            identity[mode] = {'exp': now - 1, 'iat': now + 100}.get(mode, 'wrong')
        if mode == 'payload-type':
            identity['typ'] = 'Bearer'
        if mode == 'missing-iat':
            del identity['iat']
        typ = 'at+jwt' if mode == 'type' else 'JWT'
        token = signed(identity, dict(alg='RS256', kid=self.server.kid, typ=typ))
        doc = dict(id_token=token, access_token='private-resource-token', token_type='Bearer')
        if mode == 'signature':
            doc['id_token'] = token[:-10] + ('A' if token[-10] != 'A' else 'B') + token[-9:]
        if mode == 'identical':
            doc['access_token'] = token
        if mode == 'access-only':
            doc['access_token'] = doc.pop('id_token')
        if mode == 'disconnect':
            return
        if mode in ('timeout', 'cancel'):
            self.server.started.set()
            time.sleep(1.3)
        self.reply(doc)


@contextmanager
def provider(root, realm=False):
    server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Provider)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(root / 'localhost_cert.pem', root / 'localhost_key.pem')
    server.socket = tls.wrap_socket(server.socket, server_side=True)
    server.realm = realm
    server.issuer = 'https://localhost:' + str(server.server_port) + ('/realms/test' if realm else '')
    server.discovery_path = urlsplit(server.issuer).path + '/.well-known/openid-configuration'
    prefix = server.issuer + ('/protocol/openid-connect' if realm else '')
    server.authorization = prefix + ('/auth' if realm else '/authorize')
    server.token = prefix + '/token'
    server.jwks = prefix + ('/certs' if realm else '/jwks')
    server.bad_metadata = server.mode = ''
    server.kid, server.kids, server.jwks_calls = 'current', ['current'], 0
    server.codes, server.calls = {}, []
    server.started = threading.Event()
    thread = threading.Thread(target=server.serve_forever)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


@contextmanager
def login_gateway(args, store, idp, cert):
    policy = dict(issuer=idp.issuer, audience=CLIENT, requiredType='JWT', kids=['current'],
                  jwks=dict(keys=[dict(kid='current', kty='RSA', alg='RS256', n=MODULUS, e='AQAB')]))
    if idp.realm:
        policy['remoteJwks'] = dict(address='127.0.0.1', port=idp.server_port, serverName='localhost',
                                    ca=str(cert), path=urlsplit(idp.jwks).path, refreshSeconds=1,
                                    maxAgeSeconds=10, timeoutSeconds=2, admitNewKids=True)
    base = dict(address='127.0.0.1', port=idp.server_port, serverName='localhost', caFile=str(cert))
    env = dict(os.environ, OIDC_CLIENT=CLIENT, OIDC_SECRET='secret', OIDC_SUBJECT=SUBJECT,
               OIDC_ISSUER=(json.dumps(dict(issuer=idp.issuer, authorization=idp.authorization,
                                             token=idp.token, jwks=idp.jwks, idTokenClaimType='ID',
                                             callbackProfile='keycloak', requiredBroker='staff')) if idp.realm else idp.issuer),
               OIDC_ID_POLICY=json.dumps(policy),
               OIDC_DISCOVERY=json.dumps(dict(base, path=idp.discovery_path)),
               OIDC_TOKEN=json.dumps(dict(base, path=urlsplit(idp.token).path)), OIDC_FLOW_SECRET=secrets.token_hex(32),
               BROWSER_ORIGIN=ORIGIN, PASSWORD_SUBJECT='alice', JWT_SECRET=KEY, REFRESH_SECRET=ISSUE_KEY,
               JWT_SESSION_NAMESPACE=NAMESPACE, REDIS_USERNAME='gateway', REDIS_PASSWORD='service-password',
               REDIS_DATABASE='1', REDIS_ENDPOINT=json.dumps(dict(base, port=store.port, tls=True)))
    with tempfile.TemporaryDirectory(prefix='rut-oidc-') as temp:
        root = Path(temp)
        source = root / args.source.name
        shutil.copy(args.source, source)
        for module in ('middleware', 'clients'):
            shutil.copytree(args.source.parent / module, root / module)
        with registry_gateway(args, source, env, 'server-tls', startup_timeout=70) as port:
            for module in ('middleware', 'clients'):
                shutil.rmtree(root / module)
            yield port


def wait_for_jwks(idp, minimum):
    deadline = time.monotonic() + 10
    while idp.jwks_calls < minimum and time.monotonic() < deadline:
        time.sleep(0.05)
    assert idp.jwks_calls >= minimum
    time.sleep(0.2)  # allow the completed HTTPS responses to publish on both shards


def exercise(args, store, idp, cert, port):
    tls = ssl.create_default_context(cafile=str(cert))

    def request(path, headers, expected, method='GET'):
        status, response, body = exchange(port, tls, method, path, headers)
        assert status in expected, (path.split('?')[0], status, expected)
        assert b'private-resource-token' not in body
        if status != 303:
            assert not response.get('Set-Cookie') and not response.get('Location')
            return status, {}
        assert response['Cache-Control'] == 'no-store' and response['Referrer-Policy'] == 'no-referrer'
        jar = {}
        for value in response.get_all('Set-Cookie'):
            field, attrs = value.split('; Path=/; ', 1)
            name, token = field.split('=', 1)
            assert name not in jar
            age = 60 if name == ENROLL else (300 if token else 0)
            same = 'Strict' if name == ENROLL else 'Lax'
            assert attrs == f'Max-Age={age}; Secure; HttpOnly; SameSite={same}'
            jar[name] = token
        return response['Location'], jar

    def start():
        location, jar = request('/oidc/login', GUARDS + cookie({FLOW: 'fixed'}), [303], 'POST')
        assert set(jar) == {FLOW} and jar[FLOW] != 'fixed'
        assert location.startswith(idp.authorization + '?')
        with closing(http.client.HTTPSConnection('localhost', idp.server_port, context=tls, timeout=4)) as conn:
            conn.request('GET', urlsplit(location).path + '?' + urlsplit(location).query)
            reply = conn.getresponse()
            assert reply.status == 303 and reply.headers['Location'].startswith(REDIRECT + '?')
            return reply.headers['Location'][len(ORIGIN):], cookie(jar)

    request('/oidc/login', [], [403], 'POST')
    request('/oidc/login?next=https://untrusted.invalid', GUARDS, [403], 'POST')
    for field in ('issuer', 'authorization_endpoint', 'token_endpoint', 'jwks_uri'):
        idp.bad_metadata = field
        request('/oidc/login', GUARDS, [503], 'POST')
    idp.bad_metadata = ''
    path, headers = start()
    request(path, [], [401])
    request(path, headers * 2, [401])
    state = parse_qs(urlsplit(path).query)['state'][0]
    request(path.replace('state=' + state, 'state=' + state + 'x'), headers, [401])
    if idp.realm:
        request('/oidc/callback?code=' + parse_qs(urlsplit(path).query)['code'][0] + '&state=' + state, headers, [401])
        request(path.replace('&session_state=abc-123', ''), headers, [401])
        request(path.replace('&iss=' + quote_plus(idp.issuer), ''), headers, [401])
        request(path.replace(quote_plus(idp.issuer), quote_plus('https://untrusted.invalid')), headers, [401])
        request(path + '&iss=' + quote_plus(idp.issuer), headers, [401])
        request(path.replace('session_state=abc-123', 'session_state=%zz'), headers, [401])
    request(path + '&code=extra', headers, [401])
    request(path + '&next=https://untrusted.invalid', headers, [401])
    other, other_headers = start()
    request(path, other_headers, [401])
    request(other, headers, [401])
    assert not idp.calls
    with ThreadPoolExecutor(max_workers=2) as workers:
        replies = list(workers.map(lambda _: request(path, headers, [303, 401]), range(2)))
    assert len(idp.calls) == 1
    assert sum(location == 401 for location, _ in replies) == 1
    location, jar = next(pair for pair in replies if pair[0] != 401)
    assert location == ORIGIN + '/' and jar.pop(FLOW) == '' and set(jar) == {ENROLL}
    claims(jar[ENROLL], 'enroll')
    request(path, headers, [401])
    session_args = argparse.Namespace(**vars(args), replicated=False)
    session_args.source = args.source.with_name('browser-session-login.rut')
    with browser(session_args, store) as session:
        pair = session('/session', jar)
        session('/session', jar, expected=401)
        session('/private', pair, expected=200)
        refreshed = session('/refresh', pair)
        session('/private', refreshed, expected=200, http2=True)
        session('/logout', refreshed)
        session('/private', refreshed, expected=401)

    if idp.realm:
        before = idp.jwks_calls
        idp.kids = ['rotated']
        wait_for_jwks(idp, before + 2)
        idp.kid = 'rotated'
        request(*start(), [303])
        idp.kid = 'current'
        request(*start(), [401])
        idp.kid = 'rotated'
        for mode in ('payload-type', 'nonce', 'signature', 'rut_idp', 'missing-broker', 'broker-type', 'timeout'):
            idp.mode = mode
            bad_path, bad_headers = start()
            bad_headers.append(('X-Identity-Provider', 'staff'))
            request(bad_path, bad_headers, [503] if mode == 'timeout' else [401])
            request(bad_path, bad_headers, [401])
        return

    # The other valid state cannot redeem a code issued for a different challenge.
    third, _ = start()
    swapped = third.split('&state=')[0] + '&state=' + other.split('&state=')[1]
    request(swapped, other_headers, [503])
    request(other, other_headers, [401])
    for mode in ('nonce', 'iss', 'aud', 'azp', 'sub', 'exp', 'iat', 'missing-iat',
                 'type', 'signature', 'identical', 'access-only', 'disconnect', 'timeout'):
        idp.mode = mode
        path, headers = start()
        before = len(idp.calls)
        request(path, headers, [503] if mode in ('disconnect', 'timeout') else [401])
        request(path, headers, [401])
        assert len(idp.calls) == before + 1, mode

    idp.mode = 'cancel'
    idp.started.clear()
    path, headers = start()
    with socket.create_connection(('127.0.0.1', port), timeout=5) as sock:
        with tls.wrap_socket(sock, server_hostname='localhost') as stream:
            stream.sendall(f'GET {path} HTTP/1.1\r\nHost: localhost\r\nCookie: {headers[0][1]}\r\n\r\n'.encode())
            assert idp.started.wait(4)
    request(path, headers, [401])
    idp.mode = ''
    request(*start(), [303])
    path, headers = start()
    before = len(idp.calls)
    store.command(b'ACL', b'SETUSER', b'gateway', b'-set')
    request(path, headers, [503])
    assert len(idp.calls) == before


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--server', required=True)
    parser.add_argument('--source', type=Path, required=True)
    parser.add_argument('--testdata', required=True)
    parser.add_argument('--backend', choices=('epoll', 'io_uring'), required=True)
    args = parser.parse_args()
    args.tls = True
    if not shutil.which('docker') or subprocess.run(
            ['docker', 'info', '--format', '{{.ServerVersion}}'],
            capture_output=True, timeout=15).returncode:
        return 77
    root = Path(args.testdata).resolve()
    cert = root / 'localhost_cert.pem'
    store = DurableStore(args)
    try:
        provision(store)
        configure(store)
        with provider(root) as idp, login_gateway(args, store, idp, cert) as port:
            exercise(args, store, idp, cert, port)
        configure(store)
        with provider(root, realm=True) as idp, login_gateway(args, store, idp, cert) as port:
            wait_for_jwks(idp, 2)
            exercise(args, store, idp, cert, port)
    finally:
        store.close()
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
