#!/usr/bin/env python3
"""Local Keycloak delivery adapter for the delegated recovery integration.

The bootstrap administrator configures a delegated test service account;
only that account is used by the test delivery adapter.
"""
from pathlib import Path
import tempfile
import urllib.parse

from test_idp_keycloak_lifecycle import ADMIN_PASSWORD, CLIENT, OLD_PASSWORD, USER, provider
from test_idp_keycloak_reset import Browser, RESET_PASSWORD, mailbox, reset_link


def configure_worker(request, token, user):
    """Configure one-user FGAP v2 permission in the disposable realm."""
    base = '/admin/realms/lifecycle'
    request(base, method='PUT', token=token, data=dict(adminPermissionsEnabled=True), expected=204)
    _, realm = request(base, token=token)
    assert realm['adminPermissionsEnabled'] is True
    secret = 'fixture-worker-secret'
    headers, _ = request(base + '/clients', method='POST', token=token, expected=201,
                         data=dict(clientId='fixture-recovery-worker', enabled=True, publicClient=False,
                                   serviceAccountsEnabled=True, standardFlowEnabled=False, secret=secret))
    worker_id = headers['Location'].rsplit('/', 1)[1]
    _, service = request(base + '/clients/' + worker_id + '/service-account-user', token=token)
    _, management = request(base + '/clients?clientId=realm-management', token=token)
    assert len(management) == 1
    _, roles = request(base + '/users/' + service['id'] + '/role-mappings/clients/' +
                       management[0]['id'] + '/composite', token=token)
    assert not roles
    _, clients = request(base + '/clients?clientId=admin-permissions', token=token)
    assert len(clients) == 1
    authz = base + '/clients/' + clients[0]['id'] + '/authz/resource-server'
    request(authz + '/policy/client', method='POST', token=token, expected=201,
            data=dict(name='fixture-worker-policy', logic='POSITIVE', clients=[worker_id]))
    request(authz + '/permission/scope', method='POST', token=token, expected=201,
            data=dict(name='fixture-user-manage', resourceType='Users', scopes=['manage'],
                      resources=[user], policies=['fixture-worker-policy']))

    def worker_token():
        _, result = request('/realms/lifecycle/protocol/openid-connect/token', method='POST', form=True,
                            data=dict(grant_type='client_credentials', client_id='fixture-recovery-worker',
                                      client_secret=secret))
        return result['access_token']

    return worker_token


def run_delivery(root, submit, claim, advance, observe, *, testdata=None):
    """Exercise queue callbacks against one isolated IdP and in-memory mailbox.

    submit() verifies a public receipt. claim() attempts an mTLS claim.
    advance() waits for the shared cooldown. observe() gets the password
    change event ID or None. No callback receives IdP credentials or mail.
    testdata optionally selects the project test TLS certificate directory.
    """
    testdata = Path(testdata) if testdata else Path(__file__).resolve().parent / 'fixtures'
    with tempfile.TemporaryDirectory(prefix='keycloak-delivery-', dir=root) as tmp, mailbox() as server:
        with provider(Path(tmp), testdata, server.server_address, reset_allowed=False) as request:
            server.allowed_peer = request.peer

            def admin_token():
                _, admin = request('/realms/master/protocol/openid-connect/token', method='POST', form=True,
                                   data=dict(grant_type='password', client_id='admin-cli',
                                             username='fixture-admin', password=ADMIN_PASSWORD))
                return admin['access_token']

            token = admin_token()
            _, realm = request('/admin/realms/lifecycle', token=token)
            assert realm['resetPasswordAllowed'] is False
            account = dict(username=USER, enabled=True, firstName='Fixture', lastName='User',
                           email='fixture-alice@example.test', emailVerified=True,
                           credentials=[dict(type='password', value=OLD_PASSWORD, temporary=False)])
            headers, _ = request('/admin/realms/lifecycle/users', method='POST', token=token,
                                 data=account, expected=201)
            user = headers['Location'].rsplit('/', 1)[1]
            other = dict(username='fixture-other', enabled=True, firstName='Other', lastName='Fixture',
                         email='fixture-other@example.test', emailVerified=True,
                         credentials=[dict(type='password', value=OLD_PASSWORD, temporary=False)])
            headers, _ = request('/admin/realms/lifecycle/users', method='POST', token=token,
                                 data=other, expected=201)
            other_user = headers['Location'].rsplit('/', 1)[1]
            worker_token = configure_worker(request, token, user)
            # Use a single event family. This version can also emit UPDATE_PASSWORD
            # for the same action. The observer runs separately from the worker.
            request('/admin/realms/lifecycle', method='PUT', token=token, expected=204,
                    data=dict(eventsEnabled=True, enabledEventTypes=['UPDATE_CREDENTIAL']))

            def password_change():
                _, records = request('/admin/realms/lifecycle/events?user=' + user +
                                     '&type=UPDATE_CREDENTIAL', token=admin_token())
                if not records:
                    return None
                assert len(records) == 1
                event = records[0]
                assert event['realmId'] == realm['id'] and event['userId'] == user
                assert event['type'] == 'UPDATE_CREDENTIAL' and 'error' not in event
                assert event['details']['credential_type'] == 'password'
                assert event['id']
                return event['id']

            # FGAP's manage scope is broader than email: demonstrate a benign
            # profile update on this synthetic account and restore it.
            request('/admin/realms/lifecycle/users/' + user, method='PUT', token=worker_token(),
                    data=dict(firstName='ScopedFixture'), expected=204)
            _, edited = request('/admin/realms/lifecycle/users/' + user, token=token)
            assert edited['firstName'] == 'ScopedFixture'
            request('/admin/realms/lifecycle/users/' + user, method='PUT', token=token,
                    data=dict(firstName='Fixture'), expected=204)

            def grant(password, expected):
                request('/realms/lifecycle/protocol/openid-connect/token', method='POST', form=True,
                        data=dict(grant_type='password', client_id=CLIENT, username=USER,
                                  password=password), expected=expected)

            def deliver(expected, target=user):
                query = urllib.parse.urlencode(dict(client_id=CLIENT, redirect_uri='https://localhost/callback',
                                                   lifespan=300))
                request('/admin/realms/lifecycle/users/' + target + '/execute-actions-email?' + query,
                        method='PUT', token=worker_token(), data=['UPDATE_PASSWORD'], expected=expected)

            # The realm's normal browser login offers no built-in forgot-password flow.
            browser = Browser(request)
            query = urllib.parse.urlencode(dict(client_id=CLIENT, response_type='code',
                                                redirect_uri='https://localhost/callback', scope='openid',
                                                state='fixture'))
            page = browser.open(request.base + '/realms/lifecycle/protocol/openid-connect/auth?' + query)
            assert 'reset-credentials' not in page.links
            direct = Browser(request).open(request.base + '/realms/lifecycle/login-actions/reset-credentials?'
                                           + urllib.parse.urlencode(dict(client_id=CLIENT)))
            assert direct.status == 400 and 'kc-reset-password-form' not in direct.forms
            grant(OLD_PASSWORD, 200)
            deliver(403, other_user)
            assert not server.messages and server.connections == 0
            server.reject = True
            submit()
            assert claim() is True
            deliver(500)
            assert server.connections >= 1 and not server.messages
            grant(OLD_PASSWORD, 200)
            grant(RESET_PASSWORD, 401)
            assert password_change() is None
            observe(None)
            attempts = server.connections
            submit()
            assert claim() is False
            assert server.connections == attempts and not server.messages
            server.reject = False
            advance()
            submit()
            assert claim() is True
            deliver(204)
            link = reset_link(server, request.base)
            reset = Browser(request)
            page = reset.open(link)
            if 'kc-passwd-update-form' not in page.forms:
                continuation = [url for url in page.hrefs if '/login-actions/action-token?' in url]
                assert len(continuation) == 1, ('confirmation link count', len(continuation))
                page = reset.open(continuation[0])
            assert 'kc-passwd-update-form' in page.forms, ('page forms', sorted(page.forms),
                                                          'link ids', sorted(page.links))
            assert password_change() is None
            observe(None)
            page = reset.submit(page, 'kc-passwd-update-form',
                                {'password-new': RESET_PASSWORD, 'password-confirm': RESET_PASSWORD})
            grant(OLD_PASSWORD, 401)
            grant(RESET_PASSWORD, 200)
            change = password_change()
            assert change is not None
            observe(change)
            replay_browser = Browser(request)
            replay = replay_browser.open(link)
            replay_links = [url for url in replay.hrefs if '/login-actions/action-token?' in url]
            assert len(replay_links) <= 1
            if replay_links:
                replay = replay_browser.open(replay_links[0])
            assert 'kc-passwd-update-form' not in replay.forms
            grant(RESET_PASSWORD, 200)
            assert password_change() == change
            observe(change)
