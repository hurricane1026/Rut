#!/usr/bin/env python3
"""Wolf 0.8.0 POST profile through a local HTTPS protocol fixture."""
import argparse
import base64
import hmac
import http.client
import http.server
import json
import os
from pathlib import Path
import re
import shutil
import socket
import ssl
import subprocess
import tempfile
import threading
import time

from auth_h2_fixture import request as h2_request


def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b'=')


def sign(claims, key, algorithm='HS256'):
    head = b64(json.dumps(dict(alg=algorithm, typ='JWT'), separators=(',', ':')).encode())
    body = b64(json.dumps(claims, separators=(',', ':')).encode())
    material = head + b'.' + body
    digest = 'sha256' if algorithm == 'HS256' else 'sha384'
    return (material + b'.' + b64(hmac.digest(key.encode(), material, digest))).decode()


def verify(token, key):
    try:
        header, body, signature = token.encode().split(b'.')
        material = header + b'.' + body
        if not hmac.compare_digest(b64(hmac.digest(key.encode(), material, 'sha256')), signature):
            return None
        def decode(part):
            return json.loads(base64.urlsafe_b64decode(part + b'=' * (-len(part) % 4)))
        if decode(header) != {'alg': 'HS256', 'typ': 'JWT'}:
            return None
        claims = decode(body)
        if claims.get('exp', 0) <= int(time.time()):
            return None
        return claims
    except (ValueError, TypeError):
        return None


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--server', required=True)
    parser.add_argument('--testdata', required=True)
    parser.add_argument('--backend', choices=('epoll', 'io_uring'), required=True)
    args = parser.parse_args()
    key = os.urandom(32).hex()
    now = int(time.time())
    base = dict(id=1, username='alice', manager='', version=2, appid='reports-app', iat=now-1, exp=now+300)
    token = sign(base, key)
    sensitive_tokens = [token]
    active = {token}
    lock = threading.Lock()
    state = dict(fault='', count=0, upstream=[], last=None, allowed=True)
    entered, release, finished = threading.Event(), threading.Event(), threading.Event()

    class Wolf(http.server.BaseHTTPRequestHandler):
        protocol_version = 'HTTP/1.1'

        def do_POST(self):
            payload = self.rfile.read(int(self.headers.get('Content-Length', '0')))
            try: body = json.loads(payload)
            except ValueError: body = None
            raw = self.headers.get('x-rbac-token', '')
            claims = verify(raw, key)
            with lock:
                state['count'] += 1
                state['last'] = (self.path, body, claims is not None)
                fault, allowed = state['fault'], state['allowed']
            if fault == 'hold':
                entered.set()
                release.wait(3)
                finished.set()
            if not claims or raw not in active:
                code, result = 401, {'ok': False, 'reason': 'invalid token'}
            elif body != {'action': 'GET', 'resName': '/report'} or claims['id'] != 1 or not allowed:
                code, result = 403, {'ok': False, 'reason': 'denied'}
            else:
                code, result = 200, {'ok': True, 'reason': '', 'data': {'userInfo': {
                    'id': claims['id'], 'username': claims['username'], 'nickname': 'example'}}}
            if fault == 'http-error': code = 500
            if fault == 'missing-ok': result.pop('ok', None)
            if fault == 'false-ok': result['ok'] = False
            if fault == 'wrong-id': result['data']['userInfo']['id'] = 99
            if fault == 'wrong-name': result['data']['userInfo']['username'] = 'other'
            if fault == 'missing-user': result['data'] = {}
            data = json.dumps(result).encode()
            if fault == 'malformed': data = b'{'
            if fault == 'duplicate': data = data[:-1] + b',"ok":true}'
            if fault == 'alias': data = data[:-1] + b',"\\u006fk":true}'
            try:
                if fault == 'truncated':
                    self.connection.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n{}')
                    self.close_connection = True
                    return
                self.send_response(code)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(data)))
                self.send_header('Connection', 'close')
                self.end_headers()
                self.wfile.write(data)
            except (OSError, ssl.SSLError):
                pass

        def log_message(self, *unused):
            pass

    class Upstream(http.server.BaseHTTPRequestHandler):
        protocol_version = 'HTTP/1.1'

        def do_GET(self):
            with lock:
                state['upstream'].append(dict(self.headers))
            self.send_response(204)
            self.send_header('Content-Length', '0')
            self.end_headers()

        def log_message(self, *unused):
            pass

    wolf = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Wolf)
    upstream = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Upstream)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(str(Path(args.testdata) / 'localhost_cert.pem'),
                        str(Path(args.testdata) / 'localhost_key.pem'))
    wolf.socket = tls.wrap_socket(wolf.socket, server_side=True)
    for server in (wolf, upstream):
        threading.Thread(target=server.serve_forever, daemon=True).start()
    endpoint = dict(address='127.0.0.1', port=wolf.server_port, serverName='localhost',
                    caFile=str(Path(args.testdata) / 'localhost_cert.pem'), path='/wolf/rbac/access_check')
    examples = Path(__file__).resolve().parent.parent / 'examples'
    try:
        with tempfile.TemporaryDirectory(prefix='rut-wolf-') as directory:
            root = Path(directory)
            (root / 'middleware').mkdir()
            shutil.copyfile(examples / 'middleware/wolf.rut', root / 'middleware/wolf.rut')
            source = (examples / 'wolf-auth.rut').read_text().replace(':9000"', f':{upstream.server_port}"')
            source += '''
route GET "/untrusted" {
    guard let token = req.uniqueHeader("X-RBAC-Token") else { return 401 }
    let pendingClaims = jwtDecode(token, env("WOLF_TOKEN_KEY"), "HS256")
    guard let claims = pendingClaims else { return 401 }
    guard wolf.claimsValid(claims, "reports-app") else { return 401 }
    guard let request = wolf.request(token) else { return 503 }
    let pending = httpCall(env("WOLF_UNTRUSTED"), request, 1000)
    guard let reply = pending else { return 503 }
    match wolf.status(reply, claims) {
        200 => { return 204 }
        _ => { return 503 }
    }
}
'''
            program, log = root / 'gateway.rut', root / 'gateway.log'
            program.write_text(source)
            env = dict(os.environ, WOLF_TOKEN_KEY=key, WOLF_ENDPOINT=json.dumps(endpoint),
                       WOLF_UNTRUSTED=json.dumps(dict(endpoint, serverName='wrong.invalid')))
            client = ssl.create_default_context(cafile=endpoint['caFile'])
            h2 = ssl.create_default_context(cafile=endpoint['caFile'])
            h2.set_alpn_protocols(['h2'])
            with log.open('wb') as output:
                process = subprocess.Popen([args.server, '0', str(program), '--backend', args.backend,
                                            '--shards', '2', '--no-pin', '--drain', '0', '--h2',
                                            '--tls-cert', endpoint['caFile'],
                                            '--tls-key', str(Path(args.testdata) / 'localhost_key.pem')],
                                           env=env, stdout=output, stderr=subprocess.STDOUT)
                try:
                    port = None
                    deadline = time.monotonic() + 45
                    while time.monotonic() < deadline:
                        startup = log.read_bytes()
                        found = re.search(rb'Listening on port ([0-9]+) with', startup)
                        if found:
                            port = int(found.group(1))
                            break
                        if process.poll() is not None:
                            if args.backend == 'io_uring' and b'io_uring is unavailable' in startup:
                                return 77
                            raise AssertionError('gateway startup failed; private log withheld')
                        time.sleep(.025)
                    assert port, 'gateway startup timeout; private log withheld'
                    program.unlink()
                    shutil.rmtree(root / 'middleware')

                    def call(value=None, extra=None):
                        connection = http.client.HTTPSConnection('localhost', port, timeout=5, context=client)
                        headers = dict(extra or {})
                        if value is not None: headers['X-RBAC-Token'] = value
                        connection.request('GET', '/report', headers=headers)
                        response = connection.getresponse()
                        code = response.status
                        response.read()
                        connection.close()
                        return code

                    # A fresh online decision is required on the same TLS connection.
                    persistent = http.client.HTTPSConnection('localhost', port, timeout=5, context=client)
                    persistent.request('GET', '/report', headers={'X-RBAC-Token': token,
                        'Authorization': 'Bearer irrelevant', 'Cookie': 'untrusted=x', 'X-Wolf-User': 'spoof'})
                    response = persistent.getresponse()
                    assert response.status == 204
                    response.read()
                    transport = persistent.sock
                    assert transport is not None
                    with lock: active.remove(token)
                    persistent.request('GET', '/report', headers={'X-RBAC-Token': token})
                    response = persistent.getresponse()
                    assert response.status == 401
                    response.read()
                    assert persistent.sock is transport
                    persistent.close()
                    with lock: active.add(token)
                    with lock:
                        assert state['last'] == ('/wolf/rbac/access_check', {'action': 'GET', 'resName': '/report'}, True)
                        assert len(state['upstream']) == 1
                        headers = state['upstream'][0]
                        assert headers.get('X-RBAC-Token') is None and headers.get('Authorization') is None
                        assert headers.get('Cookie') is None and headers.get('X-Wolf-User') == 'alice'
                        baseline = state['count']
                    bad = [None, '', sign(dict(base, appid='other-app'), key),
                           sign(dict(base, version=1), key), sign(dict(base, exp=now-1), key),
                           sign(dict(base, iat=now+60), key), sign(dict(base, id=0), key),
                           sign(dict(base, username=''), key), sign(dict(base, username='x y'), key),
                           sign(dict(base, username='x' * 257), key), 'x' * 2049, sign(dict(base, exp='invalid'), key),
                           sign(base, key, 'HS384'), sign(base, os.urandom(32).hex())]
                    sensitive_tokens.extend(value for value in bad if value)
                    for value in bad: assert call(value) == 401
                    # Duplicate headers cannot select one arbitrary token.
                    raw = client.wrap_socket(socket.create_connection(('127.0.0.1', port), timeout=5),
                                             server_hostname='localhost')
                    request = ('GET /report HTTP/1.1\r\nHost: localhost\r\nX-RBAC-Token: ' + token +
                               '\r\nX-RBAC-Token: ' + token + '\r\nConnection: close\r\n\r\n')
                    raw.sendall(request.encode())
                    with raw:
                        status = http.client.HTTPResponse(raw)
                        status.begin()
                        assert status.status == 401
                        status.read()
                    with lock: assert state['count'] == baseline
                    bob = sign(dict(base, id=2, username='bob'), key)
                    sensitive_tokens.append(bob)
                    active.add(bob)
                    assert call(bob) == 403
                    unknown = sign(dict(base, id=9, username='unknown'), key)
                    sensitive_tokens.append(unknown)
                    assert call(unknown) == 401
                    # Revocation is checked by Wolf on every request.
                    active.remove(token)
                    assert call(token) == 401
                    active.add(token)
                    with lock: state['allowed'] = False
                    assert call(token) == 403
                    with lock: state['allowed'] = True
                    for fault in ('http-error', 'missing-ok', 'false-ok', 'wrong-id', 'wrong-name',
                                  'missing-user', 'malformed', 'duplicate', 'alias', 'truncated'):
                        with lock: state['fault'] = fault
                        assert call(token) == 503, fault
                        with lock: assert len(state['upstream']) == 1
                    with lock: state['fault'] = ''
                    connection = http.client.HTTPSConnection('localhost', port, timeout=5, context=client)
                    connection.request('GET', '/untrusted', headers={'X-RBAC-Token': token})
                    response = connection.getresponse()
                    assert response.status == 503
                    response.read(); connection.close()
                    assert h2_request(port, '/report', [('x-rbac-token', token)], tls_context=h2) == (204, b'')
                    # Timeout and downstream disconnect never forward a late allow.
                    with lock: state['fault'] = 'hold'
                    entered.clear(); release.clear(); finished.clear()
                    assert call(token) == 503
                    assert entered.is_set()
                    release.set(); assert finished.wait(5)
                    with lock: state['fault'] = 'hold'
                    entered.clear(); release.clear()
                    raw = client.wrap_socket(socket.create_connection(('127.0.0.1', port), timeout=5),
                                             server_hostname='localhost')
                    raw.sendall(('GET /report HTTP/1.1\r\nHost: localhost\r\nX-RBAC-Token: ' + token + '\r\n\r\n').encode())
                    assert entered.wait(5)
                    raw.close(); time.sleep(.2)
                    with lock: state['fault'] = ''
                    release.set()
                    assert call(token) == 204
                    time.sleep(1.2)
                    with lock: assert len(state['upstream']) == 3

                    # Optional local oracle: the exact jsonwebtoken release used
                    # by Wolf signs a fresh token; neither key nor token is logged.
                    oracle = os.environ.get('RUT_WOLF_NODE_ORACLE')
                    if oracle:
                        script = '''const fs=require('fs');const p=JSON.parse(fs.readFileSync(0,'utf8'));
const j=require(p.module);if(require(p.module+'/package.json').version!=='8.5.1')process.exit(2);
process.stdout.write(j.sign(p.claims,p.key,{algorithm:'HS256',expiresIn:300}));'''
                        claims = {k: v for k, v in base.items() if k != 'exp'}
                        result = subprocess.run(['node', '-e', script], input=json.dumps(
                            dict(module=oracle, claims=claims, key=key)).encode(),
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=10)
                        assert result.returncode == 0
                        upstream_token = result.stdout.decode()
                        sensitive_tokens.append(upstream_token)
                        active.add(upstream_token)
                        assert call(upstream_token) == 204
                finally:
                    release.set()
                    process.terminate()
                    try: process.wait(5)
                    except subprocess.TimeoutExpired:
                        process.kill(); process.wait()
                    # Test-only credentials and bearer tokens never appear in logs.
                    content = log.read_bytes()
                    assert key.encode() not in content
                    assert all(value.encode() not in content for value in sensitive_tokens)
    finally:
        for server in (wolf, upstream):
            server.shutdown(); server.server_close()
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
