#!/usr/bin/env python3
"""Keycloak self-service reset with an isolated in-memory SMTP mailbox."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import copy
from email import policy
from email.parser import BytesParser
import html
from html.parser import HTMLParser
import http.cookiejar
from pathlib import Path
import re
import shutil
import socketserver
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

from test_idp_keycloak_lifecycle import (ADMIN_PASSWORD, CLIENT, OLD_PASSWORD, USER,
                                         docker, provider)

RESET_PASSWORD = 'fixture-self-service-password'
RACE_PASSWORDS = ('fixture-race-first', 'fixture-race-second')


class MailHandler(socketserver.StreamRequestHandler):
    def handle(self):
        if self.client_address[0] != self.server.allowed_peer:
            return
        with self.server.lock:
            self.server.connections += 1
        if self.server.reject:
            return
        self.wfile.write(b'220 local fixture\r\n')
        while True:
            line = self.rfile.readline(8192)
            if not line:
                return
            command = line.split(None, 1)[0].upper()
            if command in (b'EHLO', b'HELO'):
                self.wfile.write(b'250 fixture\r\n')
            elif command == b'QUIT':
                self.wfile.write(b'221 bye\r\n')
                return
            elif command == b'RCPT':
                with self.server.lock:
                    self.server.recipients += 1
                if line.strip().lower() != b'rcpt to:<fixture-alice@example.test>':
                    self.wfile.write(b'550 unavailable\r\n')
                else:
                    self.wfile.write(b'250 ok\r\n')
            elif command == b'DATA':
                self.wfile.write(b'354 send\r\n')
                message = bytearray()
                while True:
                    line = self.rfile.readline(8192)
                    if not line:
                        return
                    if line == b'.\r\n':
                        break
                    message.extend(line[1:] if line.startswith(b'..') else line)
                    if len(message) > 100000:
                        return
                with self.server.lock:
                    self.server.messages.append(bytes(message))
                self.wfile.write(b'250 accepted\r\n')
            else:
                self.wfile.write(b'250 ok\r\n')


class MailServer(socketserver.TCPServer):
    allow_reuse_address = True

    def __init__(self, address):
        self.messages = []
        self.reject = False
        self.allowed_peer = None
        self.connections = 0
        self.recipients = 0
        self.lock = threading.Lock()
        super().__init__(address, MailHandler)

    def handle_error(self, request, client_address):
        pass


@contextmanager
def mailbox():
    gateway = docker('network', 'inspect', 'bridge', '--format', '{{range .IPAM.Config}}{{.Gateway}}{{end}}')
    with MailServer((gateway, 0)) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield server
        finally:
            server.shutdown()
            thread.join()


class Page(HTMLParser):
    def __init__(self, content):
        super().__init__()
        self.forms = {}
        self.links = {}
        self.hrefs = []
        self.current = None
        self.feedback = []
        self.feedback_depth = 0
        self.feed(content.decode('utf-8'))

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == 'a' and attrs.get('href'):
            self.hrefs.append(html.unescape(attrs['href']))
        if self.feedback_depth:
            self.feedback_depth += 1
        elif 'kc-feedback-text' in attrs.get('class', '').split():
            self.feedback_depth = 1
        if tag == 'form':
            self.current = attrs.get('id')
            if self.current:
                self.forms[self.current] = [html.unescape(attrs.get('action', '')), {}]
        elif tag == 'input' and self.current and attrs.get('name'):
            self.forms[self.current][1][attrs['name']] = attrs.get('value', '')
        elif tag == 'a' and attrs.get('id'):
            self.links[attrs['id']] = html.unescape(attrs.get('href', ''))
        if tag == 'a' and '/login-actions/reset-credentials' in attrs.get('href', ''):
            self.links['reset-credentials'] = html.unescape(attrs['href'])

    def handle_endtag(self, tag):
        if self.feedback_depth:
            self.feedback_depth -= 1
        if tag == 'form':
            self.current = None

    def handle_data(self, data):
        if self.feedback_depth:
            self.feedback.append(data)


class Browser:
    def __init__(self, request):
        self.base = request.base
        self.jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}),
                                                 urllib.request.HTTPSHandler(context=request.tls),
                                                 CallbackRedirect(self.base),
                                                 urllib.request.HTTPCookieProcessor(self.jar))

    def open(self, url, data=None):
        url = urllib.parse.urljoin(self.base + '/', url)
        assert url.startswith(self.base + '/')
        body = urllib.parse.urlencode(data).encode() if data is not None else None
        try:
            try:
                response = self.opener.open(url, data=body, timeout=10)
            except urllib.error.HTTPError as error:
                response = error
            with response:
                page = Page(response.read())
                page.status = response.status
                return page
        except (OSError, ValueError):
            raise AssertionError('Keycloak browser request failed') from None

    def submit(self, page, form, fields):
        assert form in page.forms, ('missing form', form)
        url, defaults = page.forms[form]
        defaults = dict(defaults)
        defaults.update(fields)
        return self.open(url, defaults)

    def reset_request(self, username=USER):
        query = urllib.parse.urlencode(dict(client_id=CLIENT, response_type='code',
                                           redirect_uri='https://localhost/callback', scope='openid',
                                           state='fixture'))
        page = self.open(self.base + '/realms/lifecycle/protocol/openid-connect/auth?' + query)
        assert 'reset-credentials' in page.links, ('reset link ids', sorted(page.links))
        page = self.open(page.links['reset-credentials'])
        return self.submit(page, 'kc-reset-password-form', {'username': username})


class CallbackRedirect(urllib.request.HTTPRedirectHandler):
    def __init__(self, base):
        self.base = base

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not newurl.startswith(self.base + '/'):
            return None
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def reset_link(server, base):
    with server.lock:
        assert len(server.messages) == 1
        message = BytesParser(policy=policy.default).parsebytes(server.messages.pop())
    urls = []
    for part in message.walk():
        if part.get_content_type() == 'text/plain':
            urls += re.findall(r'https://[^\s<>]+', part.get_content())
    urls = [url for url in urls if url.startswith(base + '/realms/lifecycle/login-actions/action-token?')]
    assert len(urls) == 1
    return urls[0]


def run(request, server):
    _, admin = request('/realms/master/protocol/openid-connect/token', method='POST', form=True,
                       data=dict(grant_type='password', client_id='admin-cli',
                                 username='fixture-admin', password=ADMIN_PASSWORD))
    account = dict(username=USER, enabled=True, firstName='Fixture', lastName='User',
                   email='fixture-alice@example.test', emailVerified=True,
                   credentials=[dict(type='password', value=OLD_PASSWORD, temporary=False)])
    request('/admin/realms/lifecycle/users', method='POST', token=admin['access_token'],
            data=account, expected=201)

    def grant(password, expected):
        _, result = request('/realms/lifecycle/protocol/openid-connect/token', method='POST', form=True,
                            data=dict(grant_type='password', client_id=CLIENT, username=USER, password=password),
                            expected=expected)
        return 'access_token' in result

    server.reject = True
    failed = Browser(request).reset_request()
    absent_during_failure = Browser(request).reset_request('fixture-absent')
    # Keycloak 26.2.5 exposes a 500 for delivery failure only for the existing user.
    assert failed.status == 500 and absent_during_failure.status == 200
    assert server.connections >= 1 and server.recipients == 0 and not server.messages
    grant(OLD_PASSWORD, 200)
    grant(RESET_PASSWORD, 401)
    server.reject = False
    browser = Browser(request)
    present_receipt = browser.reset_request()
    absent_receipt = Browser(request).reset_request('fixture-absent')
    assert present_receipt.status == absent_receipt.status == 200
    assert present_receipt.feedback and present_receipt.feedback == absent_receipt.feedback
    assert server.recipients == 1
    link = reset_link(server, request.base)
    page = browser.open(link)
    page = browser.submit(page, 'kc-passwd-update-form',
                          {'password-new': RESET_PASSWORD, 'password-confirm': RESET_PASSWORD})
    grant(OLD_PASSWORD, 401)
    grant(RESET_PASSWORD, 200)
    replay = Browser(request).open(link)
    assert 'kc-passwd-update-form' not in replay.forms
    grant(RESET_PASSWORD, 200)
    racing = Browser(request)
    racing.reset_request()
    race_link = reset_link(server, request.base)
    form = racing.open(race_link)
    assert 'kc-passwd-update-form' in form.forms
    contenders = [Browser(request), Browser(request)]
    for contender in contenders:
        for cookie in racing.jar:
            contender.jar.set_cookie(copy.copy(cookie))
    barrier = threading.Barrier(2)

    def submit(index):
        barrier.wait(timeout=10)
        page = contenders[index].submit(form, 'kc-passwd-update-form',
                                        {'password-new': RACE_PASSWORDS[index],
                                         'password-confirm': RACE_PASSWORDS[index]})
        return page.status

    with ThreadPoolExecutor(max_workers=2) as pool:
        statuses = list(pool.map(submit, range(2)))
    assert sum(status == 302 for status in statuses) == 1, ('concurrent reset statuses', statuses)
    accepted = [grant(password, (200, 401)) for password in RACE_PASSWORDS]
    assert sum(accepted) == 1
    current = RACE_PASSWORDS[accepted.index(True)]
    grant(RESET_PASSWORD, 401)
    # Two ordinary requests already produce two messages in this default realm;
    # this is not a test of a threshold or an exhaustive rate-limit probe.
    first_receipt = Browser(request).reset_request()
    second_receipt = Browser(request).reset_request()
    assert first_receipt.status == second_receipt.status == 200
    with server.lock:
        assert len(server.messages) == 2
        server.messages.clear()
    grant(current, 200)
    # Configure a short user-initiated action lifetime in this test realm only.
    def lifetime(seconds):
        _, admin = request('/realms/master/protocol/openid-connect/token', method='POST', form=True,
                           data=dict(grant_type='password', client_id='admin-cli',
                                     username='fixture-admin', password=ADMIN_PASSWORD))
        request('/admin/realms/lifecycle', method='PUT', token=admin['access_token'], expected=204,
                data=dict(actionTokenGeneratedByUserLifespan=seconds))
        _, settings = request('/admin/realms/lifecycle', token=admin['access_token'])
        assert settings['actionTokenGeneratedByUserLifespan'] == seconds

    lifetime(8)
    expiring = Browser(request)
    expiring.reset_request()
    expired_link = reset_link(server, request.base)
    time.sleep(10)
    assert 'kc-passwd-update-form' not in expiring.open(expired_link).forms
    grant(current, 200)
    lifetime(300)
    renewed = Browser(request)
    renewed.reset_request()
    fresh_link = reset_link(server, request.base)
    form = renewed.open(fresh_link)
    renewed.submit(form, 'kc-passwd-update-form',
                   {'password-new': RESET_PASSWORD, 'password-confirm': RESET_PASSWORD})
    grant(current, 401)
    grant(RESET_PASSWORD, 200)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--testdata', required=True, type=Path)
    args = parser.parse_args()
    if not shutil.which('docker') or subprocess.run(['docker', 'info', '--format', '{{.ServerVersion}}'],
                                                     capture_output=True, timeout=15).returncode:
        return 77
    with tempfile.TemporaryDirectory(prefix='rut-keycloak-reset-') as tmp, mailbox() as server:
        with provider(Path(tmp), args.testdata.resolve(), server.server_address) as request:
            server.allowed_peer = request.peer
            run(request, server)
    print('PASS: local Keycloak self-service reset and notification recovery')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
