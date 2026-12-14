#!/usr/bin/env python3
"""One registered confidential client and one pre-approved certificate owner."""
import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import ssl
import subprocess
import tempfile
from urllib.parse import parse_qs, urlsplit

from auth_h2_fixture import request as h2_request
from test_auth_replay_durable import DurableStore
from test_mtls_consumers import registry_gateway

CLIENT = 'client_id=report-reader'
CALLBACK = 'https://client.example.test/callback'
BINDING = CLIENT + '&redirect_uri=https%3A%2F%2Fclient.example.test%2Fcallback'
FORM = {'Content-Type': 'application/x-www-form-urlencoded'}


def digest(text):
    return hashlib.sha256(text.encode()).hexdigest()


def configure(store):
    assert store.command(b'ACL', b'SETUSER', b'gateway', b'resetkeys',
                         b'~rut-as:*', b'+eval', b'+get', b'+getex', b'+pttl', b'+time') == b'OK'


def lifecycle(port, owner, client, h2, store, namespace, forbidden):
    verifier = secrets.token_urlsafe(32)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip('=')
    state = secrets.token_urlsafe(32)
    target = ('/authorize?response_type=code&' + BINDING + '&scope=report.read&state=' + state +
              '&code_challenge_method=S256&code_challenge=' + challenge)

    def request(path, status, body=None, identity=None, headers=FORM):
        context = identity or (owner if body is None else client)
        conn = http.client.HTTPSConnection('localhost', port, context=context, timeout=8)
        try:
            conn.request('GET' if body is None else 'POST', path, body, headers if body is not None else {})
            reply = conn.getresponse()
            data = reply.read()
            assert reply.status == status, (path.split('?')[0], reply.status, status)
            assert b'service-password' not in data and verifier.encode() not in data
            if status == 302:
                assert reply.getheader('Referrer-Policy') == 'no-referrer'
                assert reply.getheader('Cache-Control') == 'no-store'
                return reply.getheader('Location')
            if data and body is not None and status in (200, 400) and (status == 400 or path != '/revoke'):
                assert reply.getheader('Cache-Control') == 'no-store'
                assert reply.getheader('Content-Type') == 'application/json'
                if path == '/token' and status == 200:
                    assert reply.getheader('Pragma') == 'no-cache'
                return json.loads(data)
            assert reply.getheader('Location') is None
        finally:
            conn.close()

    def issue():
        location = request(target, 302)
        assert location.startswith(CALLBACK + '?code=')
        params = parse_qs(urlsplit(location).query)
        code, = params['code']
        assert params == {'code': [code], 'state': [state]} and re.fullmatch('[a-f0-9]{64}', code)
        forbidden.extend([code.encode(), verifier.encode()])
        key = (namespace + digest(code)).encode()
        assert store.command(b'GET', key) == b'code:' + challenge.encode()
        assert 0 < store.command(b'PTTL', key) <= 60000
        form = 'grant_type=authorization_code&' + BINDING + '&code=' + code + '&code_verifier=' + verifier
        return form, key

    def pair(form):
        result = request('/token', 200, form)
        token = result.pop('access_token')
        refresh = result.pop('refresh_token')
        assert refresh.startswith('R.' + token[:65])
        assert refresh[2:] != token and re.fullmatch('R[.][a-f0-9]{64}[.][a-f0-9]{64}', refresh)
        forbidden.append(refresh.encode())
        assert result == {'expires_in': 300, 'scope': 'report.read', 'token_type': 'Bearer'}
        assert re.fullmatch('[a-f0-9]{64}[.][a-f0-9]{64}', token)
        forbidden.append(token.encode())
        return CLIENT + '&token=' + token, refresh

    def redeem(form):
        return pair(form)[0]

    def renewal(refresh):
        return 'grant_type=refresh_token&' + CLIENT + '&refresh_token=' + refresh

    def check(form, active):
        status, data = h2_request(port, '/introspect', FORM.items(), form.encode(), 'POST', h2)
        assert status == 200, status
        expected = {'active': active}
        if active:
            expected.update(client_id='report-reader', scope='report.read', sub='report-owner')
        assert json.loads(data) == expected

    request(target, 400, identity=client)
    for bad in (target + '&state=' + state, target.replace('S256', 'plain'),
                target.replace('report.read&', 'report.write&'), target.replace('reader', 'writer'),
                target.replace('callback', 'other'), target.replace(state, 'x')):
        request(bad, 400)
    form, key = issue()
    assert request('/token', 400, form, headers=dict(FORM, Authorization='other')) == {'error': 'invalid_client'}
    assert request('/token', 400, form, owner) == {'error': 'invalid_client'}
    for bad in (form + '&scope=write', form.replace('callback', 'other'), form.replace('reader', 'other'),
                form.replace('authorization_code', 'password'), form + '&code=x'):
        assert request('/token', 400, bad) == {'error': 'invalid_request'}
    wrong = form.replace(verifier, secrets.token_urlsafe(32))
    assert request('/token', 400, wrong) == {'error': 'invalid_grant'}
    token_form, refresh = pair(form)
    token = token_form.split('token=')[1]
    stored = store.command(b'GET', key)
    tag, bound, deadline, hashes = stored.decode().split(':')
    assert tag == 'active' and bound == challenge
    assert 0 < int(deadline) - int(store.command(b'TIME')[0]) <= 300
    assert hashes == digest(token) + digest(refresh)
    ttl = store.command(b'PTTL', key)
    assert 0 < ttl <= 3600000
    check(token_form, True)
    assert request('/token', 400, wrong) == {'error': 'invalid_grant'}
    other = token_form[:-1] + ('1' if token_form[-1] == '0' else '0')
    request('/revoke', 200, other)
    check(other, False)
    assert request('/revoke', 400, token_form, owner) == {'error': 'invalid_client'}
    assert request('/introspect', 400, token_form, owner) == {'error': 'invalid_client'}
    check(token_form, True)
    assert store.command(b'PTTL', key) <= ttl
    store.kill()
    request('/introspect', 503, token_form)
    request(target, 503)
    store.start()
    configure(store)
    check(token_form, True)
    request('/revoke', 200, token_form)
    request('/revoke', 200, token_form)
    check(token_form, False)
    assert store.command(b'GET', key) == b'revoked'
    store.kill()
    store.start()
    configure(store)
    assert request('/token', 400, form) == {'error': 'invalid_grant'}
    check(token_form, False)
    assert store.command(b'GET', key) == b'revoked'
    assert 0 < store.command(b'PTTL', key) < ttl
    assert request('/token', 400, renewal(refresh)) == {'error': 'invalid_grant'}

    # A rotation replaces both digests but never extends absolute expiry.
    form, key = issue()
    original, refresh = pair(form)
    expires = store.command(b'PEXPIRETIME', key)
    assert request('/token', 400, renewal(refresh), owner) == {'error': 'invalid_client'}
    assert request('/token', 400, renewal(refresh) + '&scope=admin') == {'error': 'invalid_request'}
    assert request('/token', 400, renewal(original.split('token=')[1])) == {'error': 'invalid_request'}
    forged = refresh[:-1] + ('1' if refresh[-1] == '0' else '0')
    assert request('/token', 400, renewal(forged)) == {'error': 'invalid_grant'}
    request('/revoke', 200, CLIENT + '&token=' + forged)
    check(original, True)
    renewed, second = pair(renewal(refresh))
    assert original != renewed and refresh != second
    check(original, False)
    check(renewed, True)
    latest, third = pair(renewal(second))
    check(renewed, False)
    check(latest, True)
    assert store.command(b'PEXPIRETIME', key) == expires
    store.kill()
    store.start()
    configure(store)
    check(latest, True)
    assert request('/token', 400, renewal(refresh)) == {'error': 'invalid_grant'}
    check(latest, False)
    assert request('/token', 400, renewal(third)) == {'error': 'invalid_grant'}
    assert store.command(b'GET', key) == b'revoked'
    assert store.command(b'PEXPIRETIME', key) == expires

    # Active access can expire independently of the still-live family.
    form, key = issue()
    current, refresh = pair(form)
    parts = store.command(b'GET', key).split(b':')
    parts[2] = b'1'
    assert store.command(b'SET', key, b':'.join(parts), b'KEEPTTL') == b'OK'
    check(current, False)
    current, refresh = pair(renewal(refresh))
    check(current, True)
    request('/revoke', 200, CLIENT + '&token=' + refresh)
    check(current, False)
    assert request('/token', 400, renewal(refresh)) == {'error': 'invalid_grant'}

    form, key = issue()
    current, refresh = pair(form)
    for _ in range(12):
        current, refresh = pair(renewal(refresh))
    assert request('/token', 400, renewal(refresh)) == {'error': 'invalid_grant'}
    check(current, True)
    assert request('/token', 400, form) == {'error': 'invalid_grant'}
    check(current, False)

    form, key = issue()
    current, refresh = pair(form)
    assert store.command(b'PEXPIRE', key, b'290000') == 1
    assert request('/token', 400, renewal(refresh)) == {'error': 'invalid_grant'}
    assert store.command(b'PEXPIREAT', key, b'1') == 1
    assert request('/token', 400, renewal(refresh)) == {'error': 'invalid_grant'}
    check(current, False)

    for rotating in (False, True):
        form, key = issue()
        if rotating:
            current, refresh = pair(form)
            form = renewal(refresh)
        with ThreadPoolExecutor(max_workers=6) as pool:
            def race(_):
                return h2_request(port, '/token', FORM.items(), form.encode(), 'POST', h2)
            replies = list(pool.map(race, range(6)))
        assert sorted(status for status, _ in replies) == [200] + [400] * 5
        for status, payload in replies:
            if status == 200:
                result = json.loads(payload)
                forbidden.extend(result[k].encode() for k in ('access_token', 'refresh_token'))
                check(CLIENT + '&token=' + result['access_token'], False)
                assert request('/token', 400, renewal(result['refresh_token'])) == {'error': 'invalid_grant'}
            else:
                assert json.loads(payload) == {'error': 'invalid_grant'}
        assert store.command(b'GET', key) == b'revoked'

    form, key = issue()
    assert store.command(b'PEXPIREAT', key, b'1') == 1
    assert request('/token', 400, form) == {'error': 'invalid_grant'}
    form, key = issue()
    token_form = redeem(form)
    assert store.command(b'PEXPIREAT', key, b'1') == 1
    check(token_form, False)
    form, key = issue()
    token_form = redeem(form)
    assert store.command(b'DEL', key) == 1
    check(token_form, False)
    assert request('/token', 400, form) == {'error': 'invalid_grant'}
    form, key = issue()
    assert store.command(b'ACL', b'SETUSER', b'gateway', b'-waitaof') == b'OK'
    request('/token', 503, form)
    request(target, 503)
    assert store.command(b'ACL', b'SETUSER', b'gateway', b'+waitaof') == b'OK'
    assert request('/token', 400, form) == {'error': 'invalid_grant'}
    assert store.command(b'GET', key) == b'revoked'
    # A failed AOF acknowledgement can hide a committed rotation. Reusing
    # that proof revokes the whole family, and the tombstone also needs ACK.
    form, key = issue()
    previous, refresh = pair(form)
    renew = renewal(refresh)
    stored = store.command(b'GET', key)
    assert store.command(b'ACL', b'SETUSER', b'gateway', b'-waitaof') == b'OK'
    request('/token', 503, renew)
    assert store.command(b'GET', key) != stored
    check(previous, False)
    request('/token', 503, renew)
    assert store.command(b'GET', key) == b'revoked'
    assert store.command(b'ACL', b'SETUSER', b'gateway', b'+waitaof') == b'OK'
    store.kill()
    store.start()
    configure(store)
    assert store.command(b'GET', key) == b'revoked'
    assert request('/token', 400, renew) == {'error': 'invalid_grant'}
    check(previous, False)

    assert store.command(b'CONFIG', b'SET', b'maxmemory', b'1') == b'OK'
    request(target, 503)
    assert store.command(b'CONFIG', b'SET', b'maxmemory', b'0') == b'OK'

    # Capture a pre-exchange grant and a live access grant for the recovery
    # drill. The old service will be stopped before restoring either record.
    pending, code_key = issue()
    saved_code = store.command(b'GET', code_key)
    form, access_key = issue()
    token_form, refresh = pair(form)
    check(token_form, True)
    saved_access = store.command(b'GET', access_key)
    request('/revoke', 200, token_form)
    check(token_form, False)
    return pending, code_key, saved_code, token_form, access_key, saved_access, renewal(refresh)


def run(args, store, root):
    configure(store)
    cert = args.testdata / 'localhost_cert.pem'
    subprocess.run([args.helper, args.testdata, root, '--identities'], check=True, timeout=15)
    owner = root / 'owner.pem'
    second = root / 'client.pem'
    args.client_ca = cert
    assert (root / 'owner-key.pem').read_bytes() != (root / 'client-key.pem').read_bytes()

    def context(identity, h2=False):
        ctx = ssl.create_default_context(cafile=str(cert))
        ctx.load_cert_chain(str(identity), str(root / (identity.stem + '-key.pem')))
        if h2:
            ctx.set_alpn_protocols(['h2'])
        return ctx

    def fingerprint(identity):
        return hashlib.sha256(ssl.PEM_cert_to_DER_cert(identity.read_text())).hexdigest()

    user_pin, client_pin = fingerprint(owner), fingerprint(second)
    namespace = 'rut-as:' + digest('report-v2:first:' + client_pin + ':' + user_pin) + ':'
    endpoint = dict(address='127.0.0.1', port=store.port, poolIdleMs=5000, tls=True,
                    caFile=str(cert), serverName='localhost')
    env = dict(os.environ, AS_CLIENT_PIN=client_pin, AS_SUBJECT_PIN=user_pin,
               REDIS_ENDPOINT=json.dumps(endpoint), REDIS_USERNAME='gateway',
               REDIS_PASSWORD='service-password', REDIS_DATABASE='1')
    forbidden = [b'service-password', b'code_verifier=', b'access_token', b'refresh_token', b'token=', b'?code=']

    @contextmanager
    def authority(epoch):
        for module in ('clients', 'middleware'):
            shutil.copytree(args.source.parent / module, root / module)
        program = root / args.source.name
        shutil.copyfile(args.source, program)
        with registry_gateway(args, program, dict(env, AS_EPOCH=epoch), 'mtls', startup_timeout=150,
                              forbidden_log_values=forbidden) as port:
            for module in ('clients', 'middleware'):
                shutil.rmtree(root / module)
            yield port

    client = context(second, True)
    with authority('first') as port:
        snapshot = lifecycle(port, context(owner), context(second), client, store, namespace, forbidden)

    with authority('recovered') as port:
        pending, code_key, saved_code, token_form, access_key, saved_access, renew = snapshot
        # Simulate stale records returning with valid TTLs in the old namespace.
        assert store.command(b'SET', code_key, saved_code, b'EX', b'60') == b'OK'
        assert store.command(b'SET', access_key, saved_access, b'EX', b'300') == b'OK'
        for path, payload, expected, result in (
                ('/token', pending, 400, {'error': 'invalid_grant'}),
                ('/token', renew, 400, {'error': 'invalid_grant'}),
                ('/introspect', token_form, 200, {'active': False})):
            status, data = h2_request(port, path, FORM.items(), payload.encode(), 'POST', client)
            assert status == expected and json.loads(data) == result
        assert store.command(b'GET', code_key) == saved_code
        assert store.command(b'GET', access_key) == saved_access


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--server', required=True)
    parser.add_argument('--helper', required=True)
    parser.add_argument('--source', type=Path, required=True)
    parser.add_argument('--testdata', type=Path, required=True)
    parser.add_argument('--backend', choices=('epoll', 'io_uring'), required=True)
    args = parser.parse_args()
    args.tls = True
    if not shutil.which('docker') or subprocess.run(
            ['docker', 'info', '--format', '{{.ServerVersion}}'],
            capture_output=True, timeout=15).returncode:
        return 77
    store = DurableStore(args)
    try:
        with tempfile.TemporaryDirectory(prefix='rut-grant-') as tmp:
            run(args, store, Path(tmp))
    finally:
        store.close()
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
