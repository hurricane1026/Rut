#!/usr/bin/env python3
"""Exercise cold-key RS256 issuance and verified reissue in native Rut."""
import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import hashlib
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

from auth_h2_fixture import frame, request as h2_request, string
from test_keycloak_roles import MODULUS, encode, signed


def unpack_der(data, position):
    tag = data[position]
    position += 1
    length = data[position]
    position += 1
    if length & 128:
        count = length & 127
        length = int.from_bytes(data[position:position + count], 'big')
        position += count
    return tag, data[position:position + length], position + length


def public_numbers(path):
    pem = path.read_text().splitlines()
    der = base64.b64decode(''.join(pem[1:-1]))
    tag, outer, _ = unpack_der(der, 0)
    assert tag == 0x30
    _, _, cursor = unpack_der(outer, 0)
    _, _, cursor = unpack_der(outer, cursor)
    tag, private, _ = unpack_der(outer, cursor)
    assert tag == 4
    tag, inner, _ = unpack_der(private, 0)
    assert tag == 0x30
    _, _, cursor = unpack_der(inner, 0)
    tag, modulus, cursor = unpack_der(inner, cursor)
    assert tag == 2
    tag, exponent, _ = unpack_der(inner, cursor)
    assert tag == 2
    return int.from_bytes(modulus, 'big'), int.from_bytes(exponent, 'big')


def decode(part):
    return base64.urlsafe_b64decode(part + b'=' * (-len(part) % 4))


def verified(token, n, e):
    head, body, signature = token.split(b'.')
    digest = hashlib.sha256(head + b'.' + body).digest()
    digest_info = bytes.fromhex('3031300d060960864801650304020105000420') + digest
    width = (n.bit_length() + 7) // 8
    encoded = b'\x00\x01' + b'\xff' * (width - len(digest_info) - 3) + b'\x00' + digest_info
    assert pow(int.from_bytes(decode(signature), 'big'), e, n).to_bytes(width, 'big') == encoded
    assert json.loads(decode(head)) == dict(alg='RS256', typ='JWT', kid='key-1')
    return json.loads(decode(body))


@contextmanager
def callout(testdata):
    received = []
    lock = threading.Lock()

    class Origin(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            body = self.rfile.read(int(self.headers['Content-Length']))
            with lock:
                received.append((self.path, body))
            time.sleep(.025)  # Force resumptions while the call is outstanding.
            data = b'{"accepted":true}'
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(data)))
            self.send_header('Connection', 'close')
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *unused):
            pass

    server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Origin)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(testdata / 'localhost_cert.pem', testdata / 'localhost_key.pem')
    server.socket = context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever)
    thread.start()
    try:
        yield server.server_port, received
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--server', required=True)
    parser.add_argument('--backend', choices=('epoll', 'io_uring'), required=True)
    parser.add_argument('--testdata', type=Path, required=True)
    parser.add_argument('--opt', choices=(0, 2), type=int, default=2)
    args = parser.parse_args()
    trust = dict(issuer='source', audience='gateway', requiredType='JWT', kids=['current'],
                 jwks=dict(keys=[dict(kid='current', kty='RSA', alg='RS256', n=MODULUS, e='AQAB')]))
    target = dict(issuer='target', audience='service', kid='key-1', scope='read', ttl=300)
    source = '''route GET "/issue" {
    let result = jwtIssueRs256(env("ISSUE_POLICY"), "alice", 1000)
    guard let token = result else { return 503 }
    return response(200, body: token)
}
route GET "/issue-short" {
    let result = jwtIssueRs256(env("ISSUE_POLICY"), "alice", 8)
    guard let token = result else { return 503 }
    return response(200, body: token)
}
route GET "/call-sign-call" {
    guard let firstRequest = json.value({method: "POST", body: "before"}) else { return 503 }
    let firstPending = httpCall(env("CALLOUT_FIRST"), firstRequest, 1000)
    guard let first = firstPending else { return 503 }
    guard json.int(json.get(first, "/status").or(first)).or(0) == 200 else { return 503 }
    let signedPending = jwtIssueRs256(env("ISSUE_POLICY"), "alice", 1000)
    guard let token = signedPending else { return 503 }
    guard let secondRequest = json.value({method: "POST", body: token}) else { return 503 }
    let secondPending = httpCall(env("CALLOUT_SECOND"), secondRequest, 1000)
    guard let second = secondPending else { return 503 }
    guard json.int(json.get(second, "/status").or(second)).or(0) == 200 else { return 503 }
    return response(200, body: token)
}
route GET "/reissue" {
    let auth = req.uniqueHeader("Authorization").or("")
    let source = bearerToken(auth).or("")
    let result = jwtReissueRs256(env("REISSUE_POLICY"), source, 1000)
    guard let token = result else { return 503 }
    return response(200, body: token)
}
route GET "/reissue-short" {
    let auth = req.uniqueHeader("Authorization").or("")
    let source = bearerToken(auth).or("")
    let result = jwtReissueRs256(env("REISSUE_POLICY"), source, 8)
    guard let token = result else { return 503 }
    return response(200, body: token)
}
'''
    args.testdata = args.testdata.resolve()
    with tempfile.TemporaryDirectory(prefix='rut-jwt-rs256-issue-') as tmp, \
            callout(args.testdata) as (callout_port, received):
        root = Path(tmp)
        key = root / 'key.pem'
        shutil.copy(args.testdata / 'localhost_key.pem', key)
        key.chmod(0o644)
        invalid_key = subprocess.run([args.server, '--jwt-signing-key-file', str(key),
                                      '--jwt-signing-key-id', 'key-1', '--no-pin'],
                                     stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=10)
        assert invalid_key.returncode != 0 and b'invalid JWT signing key configuration' in invalid_key.stdout
        assert b'PRIVATE KEY' not in invalid_key.stdout
        key.chmod(0o600)
        modulus, exponent = public_numbers(key)
        # Two approved kids with independent fixture keys. A valid signature
        # under one key must never satisfy the other kid.
        alternate = encode(modulus.to_bytes((modulus.bit_length() + 7) // 8, 'big')).decode()
        assert alternate != MODULUS
        trust['kids'].append('alternate')
        trust['jwks']['keys'].append(dict(kid='alternate', kty='RSA', alg='RS256', n=alternate, e='AQAB'))
        program = root / 'gateway.rut'
        example = Path(__file__).resolve().parent.parent / 'examples/jwt-rs256-reissue.rut'
        program.write_text(example.read_text() + '\n' + source)
        endpoint = dict(address='127.0.0.1', port=callout_port, serverName='localhost',
                        caFile=str(args.testdata / 'localhost_cert.pem'))
        env = dict(os.environ, ISSUE_POLICY=json.dumps(target, separators=(',', ':')),
                   REISSUE_POLICY=json.dumps(dict(target, source=trust), separators=(',', ':')),
                   CALLOUT_FIRST=json.dumps(dict(endpoint, path='/first')),
                   CALLOUT_SECOND=json.dumps(dict(endpoint, path='/second')))
        # Rejected trusted configuration must fail compilation, not turn into
        # a permissive runtime fallback.
        for changed in (dict(ISSUE_POLICY=json.dumps(dict(target, ttl=86401))),
                        dict(REISSUE_POLICY=json.dumps(dict(target, source={
                            k: v for k, v in trust.items() if k != 'requiredType'})))):
            rejected = subprocess.run([args.server, '0', str(program), '--backend', args.backend,
                                       '--shards', '1', '--no-pin', '--drain', '0'],
                                      env=dict(env, **changed), stdout=subprocess.PIPE,
                                      stderr=subprocess.STDOUT, timeout=30)
            if args.backend == 'io_uring' and b'io_uring is unavailable' in rejected.stdout:
                return 77
            assert rejected.returncode != 0 and b'failed' in rejected.stdout.lower(), rejected.stdout
        log = root / 'gateway.log'
        command = [args.server, '0', str(program), '--backend', args.backend, '--shards', '2',
                   '--no-pin', '--drain', '0', '--opt', str(args.opt), '--h2', '--tls-cert',
                   str(args.testdata / 'localhost_cert.pem'), '--tls-key',
                   str(args.testdata / 'localhost_key.pem'), '--jwt-signing-key-file', str(key),
                   '--jwt-signing-key-id', 'key-1']
        with log.open('w+') as output:
            process = subprocess.Popen(command, env=env, stdout=output, stderr=subprocess.STDOUT)
            try:
                deadline = time.monotonic() + 90
                match = None
                while time.monotonic() < deadline:
                    output.flush()
                    match = re.search(r'Listening on port (\d+)', log.read_text())
                    if match or process.poll() is not None:
                        break
                    time.sleep(.05)
                if not match:
                    text = log.read_text()
                    if args.backend == 'io_uring' and 'io_uring is unavailable' in text:
                        return 77
                    raise AssertionError(text)
                port = int(match[1])
                program.unlink()
                key.unlink()
                tls = ssl.create_default_context(cafile=str(args.testdata / 'localhost_cert.pem'))
                h2 = ssl.create_default_context(cafile=str(args.testdata / 'localhost_cert.pem'))
                h2.set_alpn_protocols(['h2'])

                def request(path, token=None, http2=False, method='GET'):
                    headers = [('Authorization', 'Bearer ' + token)] if token else []
                    if http2:
                        return h2_request(port, path, headers, method=method, tls_context=h2)
                    connection = http.client.HTTPSConnection('localhost', port, context=tls, timeout=10)
                    try:
                        connection.request(method, path, headers=dict(headers))
                        response = connection.getresponse()
                        return response.status, response.read()
                    finally:
                        connection.close()

                for use_h2 in (False, True):
                    before = len(received)
                    status, composite = request('/call-sign-call', http2=use_h2)
                    assert status == 200, status
                    assert verified(composite, modulus, exponent)['sub'] == 'alice'
                    assert received[before:] == [('/first', b'before'), ('/second', composite)]

                status, token = request('/issue')
                assert status == 200
                claims = verified(token, modulus, exponent)
                assert (claims['sub'], claims['iss'], claims['aud'], claims['scope']) == ('alice', 'target', 'service', 'read')
                assert claims['exp'] - claims['iat'] == 300
                now = int(time.time())
                base = dict(sub='alice', iss='source', aud='gateway', iat=now, exp=now + 60,
                            jti='source-id', scope='read write')
                incoming = signed(base)
                status, token = request('/reissue', incoming, http2=True)
                assert status == 200
                claims = verified(token, modulus, exponent)
                assert (claims['sub'], claims['scope']) == ('alice', 'read')
                assert claims['exp'] <= base['exp'] and claims['jti'] != base['jti']
                # Short timeouts (<10ms) must poll before the deadline expires.
                for path, source_token, use_h2 in (
                    ('/issue-short', None, False),
                    ('/reissue-short', incoming, True),
                ):
                    short_ok = False
                    for _ in range(5):
                        short_status, short_token = request(path, source_token, http2=use_h2)
                        if short_status == 200:
                            short_claims = verified(short_token, modulus, exponent)
                            assert (short_claims['sub'], short_claims['scope']) == ('alice', 'read')
                            short_ok = True
                            break
                    assert short_ok, f'{path} failed to complete within 8ms timeout'
                status, example_token = request('/token/reissue', incoming, http2=True, method='POST')
                assert status == 200 and verified(example_token, modulus, exponent)['sub'] == 'alice'
                conn = http.client.HTTPSConnection('localhost', port, context=tls, timeout=10)
                try:
                    conn.request('POST', '/token/reissue', headers={'Authorization': 'Bearer ' + incoming})
                    response = conn.getresponse()
                    assert response.status == 200 and response.getheader('Cache-Control') == 'no-store'
                    assert verified(response.read(), modulus, exponent)['sub'] == 'alice'
                finally:
                    conn.close()
                for invalid in (dict(base, scope='write'), dict(base, iss='wrong'),
                                dict(base, cnf=dict(jkt='bound')), dict(base, exp=now - 1)):
                    assert request('/reissue', signed(invalid))[0] == 503
                for header in (dict(alg='RS256', kid='current', typ='other'),
                               dict(alg='RS256', kid='alternate', typ='JWT'),
                               dict(alg='HS256', kid='current', typ='JWT'),
                               dict(alg='ES256', kid='current', typ='JWT'),
                               dict(alg='none', kid='current', typ='JWT')):
                    rejected_token = signed(base, header)
                    for use_h2 in (False, True):
                        status, body = request('/reissue', rejected_token, http2=use_h2)
                        assert status == 503 and rejected_token.encode() not in body
                broken = incoming[:-1] + ('A' if incoming[-1] != 'A' else 'B')
                assert request('/reissue', broken)[0] == 503
                # Abandon pending HTTP/1 and HTTP/2 requests. Subsequent calls
                # must still complete after the worker discards cancelled tasks.
                for _ in range(4):
                    raw = socket.create_connection(('127.0.0.1', port), timeout=5)
                    with tls.wrap_socket(raw, server_hostname='localhost') as stream:
                        stream.sendall(b'GET /issue HTTP/1.1\r\nHost: localhost\r\n\r\n')
                raw = socket.create_connection(('127.0.0.1', port), timeout=5)
                with h2.wrap_socket(raw, server_hostname='localhost') as stream:
                    headers = b'\x82\x86\x04' + string('/issue') + b'\x01' + string('localhost')
                    stream.sendall(b'PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n' + frame(4, 0, 0) +
                                   frame(1, 5, 1, headers) + frame(1, 5, 3, headers) +
                                   frame(3, 0, 1, b'\0\0\0\x08'))

                    def exact(size):
                        data = b''
                        while len(data) < size:
                            part = stream.recv(size - len(data))
                            assert part
                            data += part
                        return data

                    survivor = b''
                    while True:
                        header = exact(9)
                        size = int.from_bytes(header[:3], 'big')
                        kind, flags = header[3:5]
                        stream_id = int.from_bytes(header[5:9], 'big') & 0x7fffffff
                        content = exact(size)
                        assert not (stream_id == 3 and kind == 3), 'surviving stream reset'
                        if stream_id == 3 and kind == 0:
                            survivor += content
                            if flags & 1:
                                break
                    assert verified(survivor, modulus, exponent)['sub'] == 'alice'
                with ThreadPoolExecutor(max_workers=4) as pool:
                    results = list(pool.map(lambda _: request('/issue'), range(8)))
                for status, token in results:
                    assert status == 200
                    verified(token, modulus, exponent)
            finally:
                if process.poll() is None:
                    process.terminate()
                try:
                    process.wait(timeout=20)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
                    raise
                assert process.returncode == 0
            output_text = log.read_bytes()
            assert b'PRIVATE KEY' not in output_text and b'Bearer ' not in output_text
            assert incoming.encode() not in output_text and example_token not in output_text
            assert all(issued not in output_text for _, issued in results)
        # A compiled signing route without a configured key must fail closed.
        program.write_text(source)
        missing_log = root / 'missing.log'
        with missing_log.open('w+') as output:
            missing = subprocess.Popen(command[:-4], env=env, stdout=output, stderr=subprocess.STDOUT)
            try:
                deadline = time.monotonic() + 90
                match = None
                while time.monotonic() < deadline:
                    match = re.search(r'Listening on port (\d+)', missing_log.read_text())
                    if match or missing.poll() is not None:
                        break
                    time.sleep(.05)
                assert match, missing_log.read_text()
                conn = http.client.HTTPSConnection('localhost', int(match[1]), context=tls, timeout=10)
                try:
                    conn.request('GET', '/issue')
                    response = conn.getresponse()
                    assert response.status == 503
                    response.read()
                finally:
                    conn.close()
            finally:
                if missing.poll() is None:
                    missing.terminate()
                missing.wait(timeout=20)
                assert missing.returncode == 0, missing_log.read_text()
        # The shipped example refuses cleartext before attempting issuance.
        program.write_text(example.read_text() + '\n' + source)
        clear_log = root / 'clear.log'
        with clear_log.open('w+') as output:
            clear = subprocess.Popen([args.server, '0', str(program), '--backend', args.backend,
                                      '--shards', '1', '--no-pin', '--drain', '0'],
                                     env=env, stdout=output, stderr=subprocess.STDOUT)
            try:
                deadline = time.monotonic() + 90
                match = None
                while time.monotonic() < deadline:
                    match = re.search(r'Listening on port (\d+)', clear_log.read_text())
                    if match or clear.poll() is not None:
                        break
                    time.sleep(.05)
                assert match, clear_log.read_text()
                conn = http.client.HTTPConnection('localhost', int(match[1]), timeout=10)
                try:
                    conn.request('POST', '/token/reissue', headers={'Authorization': 'Bearer ' + incoming})
                    response = conn.getresponse()
                    assert response.status == 403
                    response.read()
                finally:
                    conn.close()
            finally:
                if clear.poll() is None:
                    clear.terminate()
                clear.wait(timeout=20)
                assert clear.returncode == 0, clear_log.read_text()
    invalid = subprocess.run([args.server, '--jwt-signing-key-id', 'key-1', '--no-pin'],
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=10)
    assert invalid.returncode != 0 and b'must be provided together' in invalid.stdout
    print('PASS: RS256 issuance and reissue', args.backend)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
