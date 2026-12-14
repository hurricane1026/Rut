#!/usr/bin/env python3
"""Local Keycloak administration and an explicit test-only event adapter."""
import argparse
from contextlib import contextmanager
import json
from pathlib import Path
import shutil
import socket
import ssl
import subprocess
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid

from test_auth_replay_durable import DurableStore
from test_browser_session_login import NAMESPACE, PASSWORD, browser, configure, provision
from test_idp_account_revoke import CUTOFF, WATERMARK, events
from test_keycloak_live import IMAGE

ADMIN_PASSWORD = 'fixture-admin-password'
OLD_PASSWORD = 'fixture-initial-password'
NEW_PASSWORD = 'fixture-reset-password'
USER = 'fixture-alice'
CLIENT = 'fixture-login'


def docker(*args):
    result = subprocess.run(['docker', *args], text=True, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, timeout=180)
    assert result.returncode == 0, 'Docker command failed'
    return result.stdout.strip()


@contextmanager
def provider(root, testdata, smtp=None, *, reset_allowed=True):
    with socket.socket() as probe:
        probe.bind(('127.0.0.1', 0))
        port = probe.getsockname()[1]
    base = f'https://localhost:{port}'
    realm = dict(realm='lifecycle', enabled=True, sslRequired='external',
                 clients=[dict(clientId=CLIENT, enabled=True, publicClient=True,
                               directAccessGrantsEnabled=True)])
    if smtp:
        realm.update(resetPasswordAllowed=reset_allowed, smtpServer=dict(host=smtp[0], port=str(smtp[1]),
                                                                 from_='fixture@example.test'))
        realm['smtpServer']['from'] = realm['smtpServer'].pop('from_')
        realm['clients'][0].update(standardFlowEnabled=True, redirectUris=['https://localhost/callback'])
    fixtures = root / 'import'
    fixtures.mkdir(mode=0o755)
    file = fixtures / 'lifecycle-realm.json'
    file.write_text(json.dumps(realm))
    file.chmod(0o644)
    name = 'rut-keycloak-lifecycle-' + uuid.uuid4().hex
    tls = ssl.create_default_context(cafile=str(testdata / 'localhost_cert.pem'))
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}),
                                         urllib.request.HTTPSHandler(context=tls))

    def request(path, *, method='GET', data=None, token=None, expected=200, form=False):
        headers = {}
        if token:
            headers['Authorization'] = 'Bearer ' + token
        if data is not None:
            headers['Content-Type'] = 'application/x-www-form-urlencoded' if form else 'application/json'
            data = urllib.parse.urlencode(data).encode() if form else json.dumps(data).encode()
        req = urllib.request.Request(base + path, data=data, headers=headers, method=method)
        try:
            response = opener.open(req, timeout=10)
        except urllib.error.HTTPError as error:
            response = error
        with response:
            body = response.read()
            allowed = expected if isinstance(expected, tuple) else (expected,)
            assert response.status in allowed, (method, response.status, allowed)
            return response.headers, json.loads(body) if body else None

    try:
        docker('create', '--name', name, '--label', 'rut.test.suite=keycloak',
               '-e', 'KC_BOOTSTRAP_ADMIN_USERNAME=fixture-admin',
               '-e', 'KC_BOOTSTRAP_ADMIN_PASSWORD=' + ADMIN_PASSWORD,
               '-p', f'127.0.0.1:{port}:8443', IMAGE, 'start-dev', '--import-realm',
               '--hostname', base, '--https-certificate-file', '/tmp/localhost_cert.pem',
               '--https-certificate-key-file', '/tmp/localhost_key.pem')
        docker('cp', str(fixtures), name + ':/opt/keycloak/data/import')
        for filename in ('localhost_cert.pem', 'localhost_key.pem'):
            docker('cp', str(testdata / filename), name + ':/tmp/' + filename)
        docker('start', name)
        deadline = time.monotonic() + 120
        while True:
            try:
                request('/realms/lifecycle/.well-known/openid-configuration')
                break
            except OSError:
                if time.monotonic() >= deadline or docker('inspect', '-f', '{{.State.Running}}', name) != 'true':
                    raise AssertionError('Keycloak did not become ready')
                time.sleep(.25)
        request.base = base
        request.tls = tls
        request.peer = docker('inspect', '-f', '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}', name)
        yield request
    finally:
        subprocess.run(['docker', 'rm', '-fv', name], capture_output=True, timeout=30)


def exercise(args, store, root, request):
    def admin_token():
        _, admin = request('/realms/master/protocol/openid-connect/token', method='POST', form=True,
                           data=dict(grant_type='password', client_id='admin-cli',
                                     username='fixture-admin', password=ADMIN_PASSWORD))
        return admin['access_token']

    token = admin_token()
    users = '/admin/realms/lifecycle/users'
    account = dict(username=USER, enabled=True, firstName='Fixture', lastName='User',
                   email='fixture-alice@example.test', emailVerified=True,
                   credentials=[dict(type='password', value=OLD_PASSWORD, temporary=False)])
    headers, _ = request(users, method='POST', token=token, data=account, expected=201)
    user_path = users + '/' + headers['Location'].rsplit('/', 1)[1]
    request(users, method='POST', token=token, data=account, expected=409)

    def grant(password, expected):
        request('/realms/lifecycle/protocol/openid-connect/token', method='POST', form=True,
                data=dict(grant_type='password', client_id=CLIENT, username=USER, password=password),
                expected=expected)

    grant(OLD_PASSWORD, 200)
    provision(store)
    configure(store)
    assert store.command(b'SET', WATERMARK, b'0:init', b'NX') == b'OK'
    assert store.command(b'ACL', b'SETUSER', b'gateway', b'+mset') == b'OK'
    browser_args = argparse.Namespace(**vars(args), replicated=False)
    browser_args.source = args.source.with_name('browser-session-login.rut')
    with browser(browser_args, store) as session, events(args, store, root) as (send, _, _):
        ticket = session('/login', headers=PASSWORD)
        pair = session('/session', session('/login', headers=PASSWORD))
        session('/private', pair, expected=200)
        request(user_path + '/reset-password', method='PUT', token=admin_token(), expected=204,
                data=dict(type='password', value=NEW_PASSWORD, temporary=False))
        grant(OLD_PASSWORD, 401)
        grant(NEW_PASSWORD, 200)
        # Simulate a delivery failure after the IdP action and retry the same event.
        assert store.command(b'ACL', b'SETUSER', b'gateway', b'-mset') == b'OK'
        send(1, 'reset', 503)
        assert store.command(b'GET', WATERMARK) == b'0:init'
        session('/private', pair, expected=200)
        assert store.command(b'ACL', b'SETUSER', b'gateway', b'+mset') == b'OK'
        send(1, 'reset', 204)
        send(1, 'reset', 204)
        session('/session', ticket, expected=401)
        session('/private', pair, expected=401)
        session('/refresh', pair, expected=401)
        time.sleep(1.1)
        recovered = session('/session', session('/login', headers=PASSWORD))
        session('/private', recovered, expected=200)
        request(user_path, method='PUT', token=admin_token(), data=dict(enabled=False), expected=204)
        grant(NEW_PASSWORD, 400)
        send(2, 'disable', 204)
        assert store.command(b'GET', CUTOFF).startswith(b'd:')
        session('/private', recovered, expected=503)
        session('/refresh', recovered, expected=503)
        disabled_ticket = session('/login', headers=PASSWORD)
        session('/session', disabled_ticket, expected=503)
        request(user_path, method='PUT', token=admin_token(), data=dict(enabled=True), expected=204)
        grant(NEW_PASSWORD, 200)
        send(3, 'enable', 204)
        session('/session', disabled_ticket, expected=401)
        session('/private', recovered, expected=401)
        session('/refresh', recovered, expected=401)
        time.sleep(1.1)
        fresh = session('/session', session('/login', headers=PASSWORD))
        session('/private', fresh, expected=200)
        assert store.command(b'GET', WATERMARK) == b'3:enable'


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--server', required=True)
    parser.add_argument('--source', required=True, type=Path)
    parser.add_argument('--testdata', required=True)
    parser.add_argument('--backend', required=True, choices=('epoll', 'io_uring'))
    args = parser.parse_args()
    args.tls = True
    if not shutil.which('docker') or subprocess.run(['docker', 'info', '--format', '{{.ServerVersion}}'],
                                                     capture_output=True, timeout=15).returncode:
        return 77
    root = Path(args.testdata).resolve()
    with tempfile.TemporaryDirectory(prefix='rut-idp-keycloak-') as tmp:
        with provider(Path(tmp), root) as request:
            store = DurableStore(args)
            try:
                exercise(args, store, root, request)
            finally:
                store.close()
    print(f'PASS: local Keycloak lifecycle and test event adapter ({args.backend})')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
