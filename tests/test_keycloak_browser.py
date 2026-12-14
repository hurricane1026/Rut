#!/usr/bin/env python3
"""Exercise a real Keycloak authorization-code login and local session lifecycle."""
import argparse
from contextlib import contextmanager
from html.parser import HTMLParser
import http.cookiejar
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import ssl
import subprocess
import tempfile
import time
import urllib.parse
import urllib.request
import uuid

from test_auth_replay_durable import DurableStore
from test_browser_session_login import (ACCESS, ENROLL, GUARDS, NAMESPACE, ORIGIN, REFRESH,
                                        browser, claims, configure, cookie, exchange, provision)
from test_jwt_sessions import ISSUE_KEY, KEY
from test_keycloak_live import IMAGE, PASSWORD, docker
from test_mtls_consumers import registry_gateway
from test_oidc_login import FLOW

CLIENT = 'rut-browser'
SECRET = 'test-client-secret'
SUBJECT = 'a9c3839d-ff71-47f8-b580-845123456789'
REDIRECT = ORIGIN + '/oidc/callback'


class LoginForm(HTMLParser):
    def __init__(self):
        super().__init__()
        self.action = None
        self.fields = {}
        self.in_form = False

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == 'form' and attrs.get('id') == 'kc-form-login':
            self.in_form = True
            self.action = attrs['action']
        elif self.in_form and tag == 'input' and 'name' in attrs:
            self.fields[attrs['name']] = attrs.get('value', '')

    def handle_endtag(self, tag):
        if tag == 'form':
            self.in_form = False


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


@contextmanager
def provider(root, testdata, *, broker=None):
    with socket.socket() as probe:
        probe.bind(('127.0.0.1', 0))
        port = probe.getsockname()[1]
    base = f'https://localhost:{port}'
    issuer = base + '/realms/shop'
    fixture = dict(realm='shop', enabled=True, sslRequired='external',
                   clients=[dict(clientId=CLIENT, secret=SECRET, protocol='openid-connect',
                                 enabled=True, publicClient=False, standardFlowEnabled=True,
                                 directAccessGrantsEnabled=False, redirectUris=[REDIRECT],
                                 attributes={'pkce.code.challenge.method': 'S256'})],
                   users=[dict(id=SUBJECT, username='alice', firstName='Test', lastName='Fixture',
                               email='alice@example.test', enabled=True, emailVerified=True,
                               credentials=[dict(type='password', value=PASSWORD, temporary=False)])])
    fixtures = root / 'import'
    fixtures.mkdir(mode=0o755)
    if broker:
        broker(fixtures, fixture, base, testdata)
    file = fixtures / 'shop-realm.json'
    file.write_text(json.dumps(fixture))
    file.chmod(0o644)
    name = 'rut-keycloak-browser-' + uuid.uuid4().hex
    tls = ssl.create_default_context(cafile=str(testdata / 'localhost_cert.pem'))
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}),
                                         urllib.request.HTTPSHandler(context=tls))
    try:
        docker('create', '--name', name, '--label', 'rut.test.suite=keycloak',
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
                with opener.open(issuer + '/.well-known/openid-configuration', timeout=3) as response:
                    metadata = json.load(response)
                break
            except OSError:
                if time.monotonic() >= deadline or docker('inspect', '-f', '{{.State.Running}}', name) != 'true':
                    raise AssertionError(docker('logs', name))
                time.sleep(.25)
        assert metadata['issuer'] == issuer
        with opener.open(metadata['jwks_uri'], timeout=3) as response:
            keys = json.load(response)['keys']
        yield issuer, metadata, keys, tls, port
    finally:
        subprocess.run(['docker', 'rm', '-fv', name], capture_output=True, timeout=30)


@contextmanager
def gateway(args, store, idp, cert, *, required_broker=None):
    issuer, metadata, keys, _, port = idp
    signing = [key for key in keys if key.get('alg') == 'RS256' and key.get('use') == 'sig']
    assert signing
    public = [{field: key[field] for field in ('kid', 'kty', 'alg', 'n', 'e')} for key in signing]
    policy = dict(issuer=issuer, audience=CLIENT, requiredType='JWT',
                  kids=[key['kid'] for key in public], jwks=dict(keys=public))
    base = dict(address='127.0.0.1', port=port, serverName='localhost', caFile=str(cert))
    env = dict(os.environ, OIDC_CLIENT=CLIENT, OIDC_SECRET=SECRET, OIDC_SUBJECT=SUBJECT,
               OIDC_ISSUER=json.dumps(dict(issuer=issuer, authorization=metadata['authorization_endpoint'],
                                           token=metadata['token_endpoint'], jwks=metadata['jwks_uri'],
                                           idTokenClaimType='ID', callbackProfile='keycloak')),
               OIDC_ID_POLICY=json.dumps(policy),
               OIDC_DISCOVERY=json.dumps(dict(base, path='/realms/shop/.well-known/openid-configuration')),
               OIDC_TOKEN=json.dumps(dict(base, path='/realms/shop/protocol/openid-connect/token')),
               OIDC_FLOW_SECRET=secrets.token_hex(32), BROWSER_ORIGIN=ORIGIN,
               PASSWORD_SUBJECT='alice', JWT_SECRET=KEY, REFRESH_SECRET=ISSUE_KEY,
               JWT_SESSION_NAMESPACE=NAMESPACE, REDIS_USERNAME='gateway', REDIS_PASSWORD='service-password',
               REDIS_DATABASE='1', REDIS_ENDPOINT=json.dumps(dict(base, port=store.port, tls=True)))
    if required_broker is not None:
        env['OIDC_ISSUER'] = json.dumps(dict(json.loads(env['OIDC_ISSUER']), requiredBroker=required_broker))
    with tempfile.TemporaryDirectory(prefix='rut-keycloak-gateway-') as temp:
        root = Path(temp)
        source = root / args.source.name
        shutil.copy(args.source, source)
        for module in ('middleware', 'clients'):
            shutil.copytree(args.source.parent / module, root / module)
        with registry_gateway(args, source, env, 'server-tls', startup_timeout=70) as gateway_port:
            for module in ('middleware', 'clients'):
                shutil.rmtree(root / module)
            yield gateway_port


def password_login(opener, location, issuer):
    with opener.open(location, timeout=10) as reply:
        form = LoginForm()
        form.feed(reply.read().decode())
    assert form.action and form.action.startswith(issuer + '/')
    form.fields.update(username='alice', password=PASSWORD)
    request = urllib.request.Request(form.action, urllib.parse.urlencode(form.fields).encode())
    try:
        opener.open(request, timeout=10)
        raise AssertionError('Keycloak did not redirect after login')
    except urllib.error.HTTPError as reply:
        assert reply.code in (302, 303), reply.code
        return reply.headers['Location']


def exercise(args, store, idp, cert, port, *, login=None, required_broker=None, before_login=None):
    issuer, metadata, _, tls, _ = idp

    def start(port=port):
        status, response, _ = exchange(port, tls, 'POST', '/oidc/login', GUARDS)
        assert status == 303, status
        location = response['Location']
        assert location.startswith(metadata['authorization_endpoint'] + '?')
        query = urllib.parse.parse_qs(urllib.parse.urlsplit(location).query, strict_parsing=True)
        assert query['client_id'] == [CLIENT] and query['redirect_uri'] == [REDIRECT]
        assert query['response_type'] == ['code'] and query['code_challenge_method'] == ['S256']
        assert query['state'] and query['nonce'] and query['code_challenge']
        flow = response.get_all('Set-Cookie')
        assert len(flow) == 1 and flow[0].startswith(FLOW + '=')
        flow_jar = {FLOW: flow[0].split(';', 1)[0].split('=', 1)[1]}
        return location, query, flow_jar

    def new_opener():
        return urllib.request.build_opener(urllib.request.ProxyHandler({}),
                                           urllib.request.HTTPSHandler(context=tls),
                                           urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
                                           NoRedirect())

    if before_login:
        before_login(new_opener(), start()[0], issuer)
    location, query, flow_jar = start()
    opener = new_opener()
    callback = (login or password_login)(opener, location, issuer)

    def sso_callback(url):
        try:
            with opener.open(url, timeout=10) as reply:
                reply.read()
            raise AssertionError('Keycloak presented a page instead of reusing SSO')
        except urllib.error.HTTPError as reply:
            assert reply.code in (302, 303), reply.code
            return reply.headers['Location']

    def redeem(callback, query, flow_jar):
        assert callback.startswith(REDIRECT + '?'), (urllib.parse.urlsplit(callback)._replace(query='', fragment='').geturl(), sorted(urllib.parse.parse_qs(urllib.parse.urlsplit(callback).query)))
        callback_url = urllib.parse.urlsplit(callback)
        returned = urllib.parse.parse_qs(callback_url.query, strict_parsing=True)
        assert set(returned) == {'state', 'code', 'iss', 'session_state'}
        assert returned['state'] == query['state'] and returned['code'] and returned['iss'] == [issuer]
        path = callback_url.path + '?' + callback_url.query
        assert exchange(port, tls, 'GET', path, [])[0] == 401
        assert exchange(port, tls, 'GET', path + '&state=duplicate', cookie(flow_jar))[0] == 401
        fields = urllib.parse.parse_qsl(callback_url.query, strict_parsing=True)
        for invalid in ([pair for pair in fields if pair[0] not in ('iss', 'session_state')],
                        [(key, 'https://wrong.invalid' if key == 'iss' else value) for key, value in fields]):
            invalid_path = callback_url.path + '?' + urllib.parse.urlencode(invalid)
            assert exchange(port, tls, 'GET', invalid_path, cookie(flow_jar))[0] == 401
        status, response, body = exchange(port, tls, 'GET', path, cookie(flow_jar))
        assert status == 303, (status, body)
        assert response['Location'] == ORIGIN + '/'
        cookies = {v.split('=', 1)[0]: v.split(';', 1)[0].split('=', 1)[1]
                   for v in response.get_all('Set-Cookie')}
        assert set(cookies) == {FLOW, ENROLL} and cookies[FLOW] == ''
        claims(cookies[ENROLL], 'enroll')
        assert exchange(port, tls, 'GET', path, cookie(flow_jar))[0] == 401
        return returned['code'][0], cookies[ENROLL]

    code, ticket = redeem(callback, query, flow_jar)
    session_args = argparse.Namespace(**vars(args), replicated=False)
    session_args.source = args.source.with_name('browser-session-login.rut')
    with browser(session_args, store) as session:
        pair = session('/session', {ENROLL: ticket})
        session('/session', {ENROLL: ticket}, expected=401)
        session('/private', pair, expected=200)
        refreshed = session('/refresh', pair)
        assert all(pair[name] != refreshed[name] for name in (ACCESS, REFRESH))
        session('/private', pair, expected=401)
        session('/private', refreshed, expected=200, http2=True)
        session('/logout', refreshed)
        session('/private', refreshed, expected=401)
        session('/refresh', refreshed, expected=401)

        # Rut logout does not clear the provider's cookies. A fresh authorization
        # must redirect straight back without presenting a second login form.
        next_location, next_query, next_flow = start()
        assert next_query['state'] != query['state'] and next_flow != flow_jar
        next_callback = sso_callback(next_location)
        next_code, next_ticket = redeem(next_callback, next_query, next_flow)
        assert next_code != code and next_ticket != ticket
        new_pair = session('/session', {ENROLL: next_ticket})
        assert claims(new_pair[ACCESS], 'access')['jti'].split('.')[0] != \
            claims(refreshed[ACCESS], 'access')['jti'].split('.')[0]
        session('/private', new_pair, expected=200)
        session('/private', refreshed, expected=401)
        session('/refresh', refreshed, expected=401)
        session('/private', new_pair, expected=200)

    if required_broker:
        # The local state claim is required even when broker login succeeded.
        location, query, flow = start()
        callback = sso_callback(location)
        assert callback.startswith(REDIRECT + '?')
        url = urllib.parse.urlsplit(callback)
        returned = urllib.parse.parse_qs(url.query, strict_parsing=True)
        assert returned['code'] and returned['state'] == query['state'] and returned['iss'] == [issuer]
        assert store.command(b'ACL', b'SETUSER', b'gateway', b'-set') == b'OK'
        try:
            status, response, _ = exchange(port, tls, 'GET', url.path + '?' + url.query, cookie(flow))
            assert status == 503 and not response.get('Set-Cookie') and not response.get('Location')
        finally:
            assert store.command(b'ACL', b'SETUSER', b'gateway', b'+set') == b'OK'
        location, query, flow = start()
        redeem(sso_callback(location), query, flow)

        # Same issuer, client, subject and live broker SSO, different source policy.
        with gateway(args, store, idp, cert, required_broker='other') as other:
            location, query, flow = start(other)
            callback = sso_callback(location)
            assert callback.startswith(REDIRECT + '?')
            url = urllib.parse.urlsplit(callback)
            returned = urllib.parse.parse_qs(url.query, strict_parsing=True)
            assert returned['code'] and returned['state'] == query['state'] and returned['iss'] == [issuer]
            headers = cookie(flow) + [('X-Identity-Provider', 'other')]
            status, response, _ = exchange(other, tls, 'GET', url.path + '?' + url.query, headers)
            assert status == 401 and not response.get('Set-Cookie') and not response.get('Location')


def main(*, broker=None, login=None, required_broker=None, before_login=None):
    parser = argparse.ArgumentParser()
    parser.add_argument('--server', required=True)
    parser.add_argument('--source', type=Path, required=True)
    parser.add_argument('--testdata', type=Path, required=True)
    parser.add_argument('--backend', choices=('epoll', 'io_uring'), required=True)
    args = parser.parse_args()
    args.tls = True
    if not shutil.which('docker') or subprocess.run(
            ['docker', 'info', '--format', '{{.ServerVersion}}'], capture_output=True, timeout=15).returncode:
        return 77
    args.testdata = args.testdata.resolve()
    with tempfile.TemporaryDirectory(prefix='rut-keycloak-browser-') as directory:
        with provider(Path(directory), args.testdata, broker=broker) as idp:
            store = DurableStore(args)
            try:
                provision(store)
                configure(store)
                with gateway(args, store, idp, args.testdata / 'localhost_cert.pem',
                             required_broker=required_broker) as port:
                    exercise(args, store, idp, args.testdata / 'localhost_cert.pem', port,
                             login=login, required_broker=required_broker, before_login=before_login)
            finally:
                store.close()
    print(f'PASS: Keycloak browser login and local session ({args.backend})')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
