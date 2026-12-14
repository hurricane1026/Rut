#!/usr/bin/env python3
"""Local Keycloak delivery adapter for the delegated recovery integration.

The master administrator and execute-actions-email are synthetic test adapter
credentials and authority, not a production worker permission model.
"""
from pathlib import Path
import tempfile
import urllib.parse

from test_idp_keycloak_lifecycle import ADMIN_PASSWORD, CLIENT, OLD_PASSWORD, USER, provider
from test_idp_keycloak_reset import Browser, RESET_PASSWORD, mailbox, reset_link


def run_delivery(root, submit, claim, advance, *, testdata=None):
    """Exercise queue callbacks against one isolated IdP and in-memory mailbox.

    submit() must make and verify the public 202 request; claim() returns whether
    the independent mTLS worker claimed the delivery; advance() waits for the
    shared cooldown to expire. No callback receives IdP credentials or mail.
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

            def grant(password, expected):
                request('/realms/lifecycle/protocol/openid-connect/token', method='POST', form=True,
                        data=dict(grant_type='password', client_id=CLIENT, username=USER,
                                  password=password), expected=expected)

            def deliver(expected):
                query = urllib.parse.urlencode(dict(client_id=CLIENT, redirect_uri='https://localhost/callback',
                                                   lifespan=300))
                request('/admin/realms/lifecycle/users/' + user + '/execute-actions-email?' + query,
                        method='PUT', token=admin_token(), data=['UPDATE_PASSWORD'], expected=expected)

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
            server.reject = True
            submit()
            assert claim() is True
            deliver(500)
            assert server.connections >= 1 and not server.messages
            grant(OLD_PASSWORD, 200)
            grant(RESET_PASSWORD, 401)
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
            page = reset.submit(page, 'kc-passwd-update-form',
                                {'password-new': RESET_PASSWORD, 'password-confirm': RESET_PASSWORD})
            grant(OLD_PASSWORD, 401)
            grant(RESET_PASSWORD, 200)
            replay_browser = Browser(request)
            replay = replay_browser.open(link)
            replay_links = [url for url in replay.hrefs if '/login-actions/action-token?' in url]
            assert len(replay_links) <= 1
            if replay_links:
                replay = replay_browser.open(replay_links[0])
            assert 'kc-passwd-update-form' not in replay.forms
            grant(RESET_PASSWORD, 200)
