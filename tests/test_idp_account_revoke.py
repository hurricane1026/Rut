#!/usr/bin/env python3
"""Dedicated mTLS account-lifecycle events against a real durable Redis writer."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import shutil
import socket
import ssl
import subprocess
import tempfile
import time

from auth_h2_fixture import request as h2_request
from test_auth_replay_durable import DurableStore
from test_browser_session_login import NAMESPACE, PASSWORD, browser, configure, provision
from test_browser_session_revoke import exchange
from test_mtls_consumers import registry_gateway

CUTOFF = (NAMESPACE + ':logout-all').encode()
WATERMARK = (NAMESPACE + ':idp-event-seq').encode()


@contextmanager
def events(args, store, root, *, plaintext=False):
    cert = root / 'localhost_cert.pem'
    key = root / 'localhost_key.pem'
    second = root / 'mtls_second_cert.pem'
    pin = hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert.read_text())).hexdigest()
    endpoint = dict(address='127.0.0.1', port=store.port, tls=True,
                    caFile=str(cert), serverName='localhost')
    if plaintext:
        endpoint = dict(address='127.0.0.1', port=store.port)
    env = dict(os.environ, IDP_CLIENT_PIN=pin, PASSWORD_SUBJECT='alice', JWT_SESSION_NAMESPACE=NAMESPACE,
               REDIS_ENDPOINT=json.dumps(endpoint), REDIS_USERNAME='gateway',
               REDIS_PASSWORD='service-password', REDIS_DATABASE='1')
    with tempfile.TemporaryDirectory(prefix='rut-idp-events-') as tmp:
        tmp = Path(tmp)
        source = tmp / args.source.name
        shutil.copy(args.source, source)
        shutil.copytree(args.source.parent / 'clients', tmp / 'clients')
        bundle = tmp / 'client-ca.pem'
        bundle.write_bytes(cert.read_bytes() + second.read_bytes())
        args.client_ca = str(bundle)
        with registry_gateway(args, source, env, 'mtls', startup_timeout=90) as port:
            shutil.rmtree(tmp / 'clients')
            trusted = ssl.create_default_context(cafile=str(cert))
            trusted.load_cert_chain(cert, key)
            other = ssl.create_default_context(cafile=str(cert))
            other.load_cert_chain(second, key)
            h2 = ssl.create_default_context(cafile=str(cert))
            h2.load_cert_chain(cert, key)
            h2.set_alpn_protocols(['h2'])

            def send(sequence, kind, expected, *, context=trusted, path='/idp/revoke', extra=(), http2=False):
                headers = [('X-Idp-Sequence', str(sequence)), ('X-Idp-Event', kind), *extra]
                if http2:
                    status, body = h2_request(port, path, headers, method='POST', tls_context=h2)
                    assert status == expected, (sequence, kind, status, expected)
                    if status == 204:
                        assert not body
                    return
                status, response, body = exchange(port, context, 'POST', path, headers)
                assert status == expected, (sequence, kind, status, expected)
                assert not response.get('Set-Cookie') and b'eyJ' not in body
                if status == 204:
                    assert not body and response['Cache-Control'] == 'no-store'
            yield send, port, trusted


def exercise(args, store, root):
    provision(store)
    configure(store)
    assert store.command(b'SET', WATERMARK, b'0:init', b'NX') == b'OK'
    assert store.command(b'ACL', b'SETUSER', b'gateway', b'+mset') == b'OK'
    browser_args = argparse.Namespace(**vars(args), replicated=False)
    browser_args.source = args.source.with_name('browser-session-login.rut')
    with browser(browser_args, store) as session, events(args, store, root) as (send, port, context):
        pair = session('/session', session('/login', headers=PASSWORD))
        session('/private', pair, expected=200)
        before = store.command(b'GET', CUTOFF)
        no_certificate = ssl.create_default_context(cafile=str(root / 'localhost_cert.pem'))
        try:
            send(1, 'reset', 403, context=no_certificate)
        except (ssl.SSLError, ConnectionError, OSError):
            pass  # The listener may reject the TLS handshake before HTTP.
        else:
            raise AssertionError('mTLS listener accepted a missing certificate')
        wrong = ssl.create_default_context(cafile=str(root / 'localhost_cert.pem'))
        wrong.load_cert_chain(root / 'mtls_second_cert.pem', root / 'localhost_key.pem')
        send(1, 'reset', 403, context=wrong)
        send(1, 'reset', 403, path='/idp/revoke?account=other')
        send('01', 'reset', 400)
        send(1, 'reset', 400, extra=[('X-Idp-Sequence', '2')])
        send(1, 'enable', 400, extra=[('X-Idp-Event', 'reset')])
        send(1, 'other', 400)
        send(2, 'reset', 409)
        assert store.command(b'GET', CUTOFF) == before
        assert store.command(b'GET', WATERMARK) == b'0:init'
        send(1, 'reset', 204, http2=True)
        first = store.command(b'GET', CUTOFF)
        assert int(first) > 0 and store.command(b'GET', WATERMARK) == b'1:reset'
        send(1, 'reset', 204)
        assert store.command(b'GET', CUTOFF) == first
        send(1, 'enable', 409)
        session('/private', pair, expected=401)
        session('/refresh', pair, expected=401)
        time.sleep(1.1)
        pair = session('/session', session('/login', headers=PASSWORD))
        with ThreadPoolExecutor(max_workers=2) as pool:
            list(pool.map(lambda _: send(2, 'disable', 204), range(2)))
        disabled = store.command(b'GET', CUTOFF)
        assert disabled.startswith(b'd:') and store.command(b'GET', WATERMARK) == b'2:disable'
        # An inconsistent disable watermark must not confirm an apparently enabled cutoff.
        assert store.command(b'SET', CUTOFF, first) == b'OK'
        send(2, 'disable', 503)
        assert store.command(b'GET', WATERMARK) == b'2:disable'
        assert store.command(b'SET', CUTOFF, disabled) == b'OK'
        session('/private', pair, expected=503)
        session('/refresh', pair, expected=503)
        session('/logout-all', pair, expected=503)
        ticket = session('/login', headers=PASSWORD)
        session('/session', ticket, expected=503)
        send(3, 'reset', 204)
        assert store.command(b'GET', CUTOFF) == disabled
        store.kill()
        store.start()
        configure(store)
        assert store.command(b'ACL', b'SETUSER', b'gateway', b'+mset') == b'OK'
        assert store.command(b'GET', CUTOFF) == disabled
        assert store.command(b'GET', WATERMARK) == b'3:reset'
        # A newly started receiver has no private in-memory sequence state.
        with events(args, store, root) as (resumed, _, _):
            resumed(3, 'reset', 204)
            resumed(5, 'enable', 409)
        assert store.command(b'GET', CUTOFF) == disabled
        send(3, 'reset', 204)
        send(3, 'enable', 409)
        send(5, 'enable', 409)
        send(2, 'disable', 409)
        send(4, 'enable', 204, http2=True)
        assert store.command(b'GET', WATERMARK) == b'4:enable'
        session('/session', ticket, expected=401)
        session('/private', pair, expected=401)
        session('/refresh', pair, expected=401)
        restored = store.command(b'GET', CUTOFF)
        # The symmetric inconsistency must also fail closed on replay.
        assert store.command(b'SET', CUTOFF, b'd:' + restored) == b'OK'
        send(4, 'enable', 503)
        assert store.command(b'GET', WATERMARK) == b'4:enable'
        assert store.command(b'SET', CUTOFF, restored) == b'OK'
        store.kill()
        store.start()
        configure(store)
        assert store.command(b'ACL', b'SETUSER', b'gateway', b'+mset') == b'OK'
        assert store.command(b'GET', WATERMARK) == b'4:enable'
        assert store.command(b'GET', CUTOFF) == restored
        send(4, 'enable', 204)
        assert store.command(b'GET', CUTOFF) == restored
        time.sleep(1.1)
        fresh = session('/session', session('/login', headers=PASSWORD))
        session('/private', fresh, expected=200)
        assert store.command(b'ACL', b'SETUSER', b'gateway', b'-mset') == b'OK'
        send(5, 'reset', 503)
        assert store.command(b'GET', WATERMARK) == b'4:enable'
        assert store.command(b'GET', CUTOFF) == restored
        assert store.command(b'ACL', b'SETUSER', b'gateway', b'+mset') == b'OK'
        send(5, 'reset', 204)
        session('/private', fresh, expected=401)
        # A mutation can commit even when the AOF acknowledgement is denied.
        assert store.command(b'ACL', b'SETUSER', b'gateway', b'-waitaof') == b'OK'
        send(6, 'reset', 503)
        assert store.command(b'GET', WATERMARK) == b'6:reset'
        confirmed_cutoff = store.command(b'GET', CUTOFF)
        assert store.command(b'ACL', b'SETUSER', b'gateway', b'+waitaof') == b'OK'
        send(6, 'reset', 204)
        assert store.command(b'GET', CUTOFF) == confirmed_cutoff
        # Missing, expiring or malformed permanent state is never re-created.
        assert store.command(b'DEL', WATERMARK) == 1
        send(7, 'reset', 503)
        assert store.command(b'GET', WATERMARK) is None
        assert store.command(b'GET', CUTOFF) == confirmed_cutoff
        assert store.command(b'SET', WATERMARK, b'6:reset') == b'OK'
        assert store.command(b'EXPIRE', WATERMARK, b'60') == 1
        send(7, 'reset', 503)
        assert store.command(b'PERSIST', WATERMARK) == 1
        assert store.command(b'SET', WATERMARK, b'malformed') == b'OK'
        send(7, 'reset', 503)
        assert store.command(b'GET', CUTOFF) == confirmed_cutoff
        assert store.command(b'SET', WATERMARK, b'6:reset') == b'OK'
        assert store.command(b'SET', CUTOFF, b'malformed') == b'OK'
        send(7, 'reset', 503)
        assert store.command(b'GET', WATERMARK) == b'6:reset'
        assert store.command(b'SET', CUTOFF, confirmed_cutoff) == b'OK'
        assert store.command(b'EXPIRE', CUTOFF, b'60') == 1
        send(7, 'reset', 503)
        assert store.command(b'PERSIST', CUTOFF) == 1
        # Cancel a pending event during a paused writer, then retry safely.
        assert store.command(b'CLIENT', b'PAUSE', b'1800', b'WRITE') == b'OK'
        with socket.create_connection(('127.0.0.1', port), timeout=5) as sock:
            with context.wrap_socket(sock, server_hostname='localhost') as stream:
                stream.sendall(b'POST /idp/revoke HTTP/1.1\r\nHost: localhost\r\n'
                               b'X-Idp-Sequence: 7\r\nX-Idp-Event: reset\r\nContent-Length: 0\r\n\r\n')
        time.sleep(2)
        send(7, 'reset', 204)
        assert store.command(b'GET', WATERMARK) == b'7:reset'
    # An explicitly cleartext Redis policy is rejected before sending credentials.
    with events(args, store, root, plaintext=True) as (denied, _, _):
        denied(8, 'reset', 503)
    assert store.command(b'GET', WATERMARK) == b'7:reset'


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
    store = DurableStore(args)
    try:
        exercise(args, store, root)
    finally:
        store.close()
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
