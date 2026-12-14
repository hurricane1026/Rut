#!/usr/bin/env python3
"""SAML POST between two isolated Keycloak realms followed by OIDC to Rut."""
import base64
from datetime import datetime, timezone
from html.parser import HTMLParser
import json
import time
import urllib.error
import urllib.parse
from xml.etree import ElementTree

from test_keycloak_browser import LoginForm, PASSWORD, REDIRECT, main

ASSERTION_TTL = 8
ASSERTION_NS = '{urn:oasis:names:tc:SAML:2.0:assertion}'
PROTOCOL_NS = '{urn:oasis:names:tc:SAML:2.0:protocol}'
NAME_ID = 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress'
EMAIL = 'alice@example.test'


def pem(path):
    return ''.join(line for line in path.read_text().splitlines() if not line.startswith('-----'))


def realms(directory, shop, base, testdata):
    upstream = base + '/realms/employee'
    service = base + '/realms/shop'
    acs = service + '/broker/staff/endpoint'
    certificate = pem(testdata / 'localhost_cert.pem')
    key = pem(testdata / 'localhost_key.pem')
    # Use the existing public test fixture only inside this disposable realm.
    signing = dict(name='fixture-rsa', providerId='rsa',
                   config=dict(priority=['200'], enabled=['true'], active=['true'],
                               privateKey=[key], certificate=[certificate], algorithm=['RS256']))
    client = dict(clientId=service, protocol='saml', enabled=True, redirectUris=[acs],
                  attributes={'saml.server.signature': 'true', 'saml.assertion.signature': 'true',
                              'saml.client.signature': 'false', 'saml.force.post.binding': 'true',
                              'saml.assertion.lifespan': str(ASSERTION_TTL),
                              'saml.signature.algorithm': 'RSA_SHA256',
                              'saml_name_id_format': 'email', 'saml_force_name_id_format': 'true',
                              'saml_assertion_consumer_url_post': acs})
    account = dict(username='alice', email=EMAIL, enabled=True, emailVerified=True,
                   firstName='Test', lastName='Fixture',
                   credentials=[dict(type='password', value=PASSWORD, temporary=False)])
    realm = dict(realm='employee', enabled=True, sslRequired='external',
                 components={'org.keycloak.keys.KeyProvider': [signing]},
                 clients=[client], users=[account])
    realm_file = directory / 'employee-realm.json'
    realm_file.write_text(json.dumps(realm))
    realm_file.chmod(0o644)
    shop['clients'][0]['protocolMappers'] = [
        dict(name='upstream', protocol='openid-connect', protocolMapper='oidc-usersessionmodel-note-mapper',
             config={'user.session.note': 'identity_provider', 'claim.name': 'rut_idp',
                     'id.token.claim': 'true', 'access.token.claim': 'false', 'jsonType.label': 'String'})]
    shop['users'][0].pop('credentials')
    shop['users'][0]['federatedIdentities'] = [
        dict(identityProvider='staff', userId=EMAIL, userName=EMAIL)]
    config = dict(entityId=service, idpEntityId=upstream,
                  singleSignOnServiceUrl=upstream + '/protocol/saml',
                  nameIDPolicyFormat=NAME_ID, principalType='SUBJECT',
                  postBindingAuthnRequest='true', postBindingResponse='true',
                  wantAuthnRequestsSigned='false', wantAssertionsSigned='true',
                  validateSignature='true', signingCertificate=certificate,
                  allowCreate='false', syncMode='IMPORT')
    shop['identityProviders'] = [dict(alias='staff', providerId='saml', enabled=True,
                                      trustEmail=False, config=config)]

    # The second realm uses its own generated signing key while its broker
    # trusts the original certificate. All other profile settings match.
    wrong = base + '/realms/rotated'
    wrong_acs = service + '/broker/rotated/endpoint'
    client2 = dict(client, redirectUris=[wrong_acs])
    client2['attributes'] = dict(client['attributes'], saml_assertion_consumer_url_post=wrong_acs)
    realm2 = dict(realm='rotated', enabled=True, sslRequired='external',
                  clients=[client2], users=[account])
    file2 = directory / 'rotated-realm.json'
    file2.write_text(json.dumps(realm2))
    file2.chmod(0o644)
    config2 = dict(config, idpEntityId=wrong, singleSignOnServiceUrl=wrong + '/protocol/saml')
    shop['identityProviders'].append(dict(shop['identityProviders'][0], alias='rotated', config=config2))
    shop['users'][0]['federatedIdentities'].append(
        dict(identityProvider='rotated', userId=EMAIL, userName=EMAIL))


class Page(HTMLParser):
    def __init__(self):
        super().__init__()
        self.action = None
        self.links = {}
        self.fields = {}

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == 'a':
            for alias in ('staff', 'rotated'):
                if '/broker/' + alias + '/login?' in attrs.get('href', ''):
                    self.links[alias] = attrs['href']
        if tag == 'form' and attrs.get('method', '').lower() == 'post':
            self.action = attrs['action']
        if tag == 'input' and 'name' in attrs:
            self.fields[attrs['name']] = attrs.get('value', '')


def page(opener, url, fields=None, parser=Page, redirect=None):
    data = None if fields is None else urllib.parse.urlencode(fields).encode()
    try:
        with opener.open(url, data, timeout=12) as response:
            result = parser()
            result.feed(response.read().decode())
            return result
    except urllib.error.HTTPError as response:
        target = response.headers.get('Location', '')
        if redirect and response.code in (302, 303) and target.startswith(redirect + '?'):
            return page(opener, target, parser=parser)
        raise AssertionError(('unexpected transition', urllib.parse.urlsplit(url).path,
                              response.code, urllib.parse.urlsplit(response.headers.get('Location', '')).path)) from None


def assertion(opener, location, issuer, alias, realm, *, wait_for_expiry=False):
    upstream = issuer.removesuffix('/shop') + '/' + realm
    provider = issuer + '/broker/' + alias
    acs = provider + '/endpoint'
    initial = page(opener, location)
    link = urllib.parse.urljoin(issuer, initial.links[alias])
    assert link.startswith(provider + '/login?')
    request = page(opener, link)
    assert request.action == upstream + '/protocol/saml'
    assert 'SAMLRequest' in request.fields and 'RelayState' in request.fields
    form = page(opener, request.action, request.fields, LoginForm,
                upstream + '/login-actions/authenticate')
    assert form.action and form.action.startswith(upstream + '/login-actions/')
    form.fields.update(username='alice', password=PASSWORD)
    reply = page(opener, form.action, form.fields)
    assert reply.action == acs, sorted(reply.fields)
    assert reply.fields['RelayState'] == request.fields['RelayState']
    document = base64.b64decode(reply.fields['SAMLResponse'], validate=True)
    assert b'SignatureValue' in document and b'Assertion' in document
    if wait_for_expiry:
        # Inspect only fixture-generated documents. The broker verifies
        # the untouched signed response with its original relay state.
        authn = ElementTree.fromstring(base64.b64decode(request.fields['SAMLRequest'], validate=True))
        response = ElementTree.fromstring(document)
        assert authn.tag == PROTOCOL_NS + 'AuthnRequest'
        assert response.tag == PROTOCOL_NS + 'Response'
        assert response.attrib['InResponseTo'] == authn.attrib['ID']
        assert response.attrib['Destination'] == acs
        signed = response.find(ASSERTION_NS + 'Assertion')
        assert signed.findtext(ASSERTION_NS + 'Issuer') == upstream
        conditions = signed.find(ASSERTION_NS + 'Conditions')
        assert conditions.findtext('.//' + ASSERTION_NS + 'Audience') == issuer
        starts = datetime.fromisoformat(conditions.attrib['NotBefore'].replace('Z', '+00:00'))
        expires = datetime.fromisoformat(conditions.attrib['NotOnOrAfter'].replace('Z', '+00:00'))
        assert (expires - starts).total_seconds() == ASSERTION_TTL
        remaining = (expires - datetime.now(timezone.utc)).total_seconds()
        assert 0 < remaining <= ASSERTION_TTL + 1
        time.sleep(remaining + 1)
        assert datetime.now(timezone.utc) >= expires
    return acs, urllib.parse.urlencode(reply.fields).encode()


def rejected(opener, acs, data, restart=None):
    try:
        with opener.open(acs, data, timeout=10) as response:
            raise AssertionError(('unexpected assertion response', response.status))
    except urllib.error.HTTPError as response:
        target = response.headers.get('Location')
        if restart and response.code in (302, 303):
            # Keycloak can restart authentication instead of serving an error.
            assert target.startswith(restart + '?')
            assert 'code' not in urllib.parse.parse_qs(urllib.parse.urlsplit(target).query)
            return
        assert response.code in (400, 401, 403) and target is None


def expired_login(opener, location, issuer):
    acs, data = assertion(opener, location, issuer, 'staff', 'employee', wait_for_expiry=True)
    rejected(opener, acs, data)


def saml_login(opener, location, issuer):
    rejected(opener, *assertion(opener, location, issuer, 'rotated', 'rotated'))
    acs, data = assertion(opener, location, issuer, 'staff', 'employee')
    try:
        with opener.open(acs, data, timeout=10):
            raise AssertionError('broker did not finish the login')
    except urllib.error.HTTPError as response:
        assert response.code in (302, 303), response.code
        callback = response.headers['Location']
    assert callback.startswith(REDIRECT + '?'), urllib.parse.urlsplit(callback).path
    # Reposting a consumed response must never yield another authorization code.
    rejected(opener, acs, data, issuer + '/login-actions/authenticate')
    return callback


if __name__ == '__main__':
    raise SystemExit(main(broker=realms, login=saml_login, required_broker='staff',
                              before_login=expired_login))
