#!/usr/bin/env python3
"""Two public gateways and a private mTLS dispatcher sharing a TLS Redis writer."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import hashlib
import hmac
import http.client
import json
import os
from pathlib import Path
import secrets
import shutil
import ssl
import subprocess
import tempfile
import time

from auth_h2_fixture import request as h2_request
from test_auth_replay_durable import DurableStore
from test_mtls_consumers import registry_gateway

ACCOUNT = b'fixture-alice'
OTHER = b'fixture-absent'
INBOX = b'recovery:fixture:inbox'
SINK = b'recovery:fixture:other'
RECEIVE = '/account/recovery'
CLAIM = '/recovery/claim'
COOLDOWN = 10


def provision(store):
    for user, rules in ((b'public', [b'~' + INBOX, b'~' + SINK]),
                        (b'dispatch', [b'~' + INBOX, b'+eval', b'+get', b'+pttl'])):
        assert store.command(b'ACL', b'SETUSER', user, b'reset', b'on', b'>' + user + b'-secret',
                             b'+auth', b'+select', b'+set', b'+waitaof', b'+reset', *rules) == b'OK'


@contextmanager
def gateway(args, store, secret, worker=False):
    cert = args.testdata / 'localhost_cert.pem'
    endpoint = dict(address='127.0.0.1', port=store.port, tls=True, caFile=str(cert), serverName='localhost')
    role = 'dispatch' if worker else 'public'
    env = dict(os.environ, RECOVERY_NAMESPACE='fixture', REDIS_ENDPOINT=json.dumps(endpoint),
               REDIS_USERNAME=role, REDIS_PASSWORD=role + '-secret', REDIS_DATABASE='1')
    with tempfile.TemporaryDirectory(prefix='rut-recovery-') as temp:
        root = Path(temp)
        name = 'account-recovery-dispatch.rut' if worker else 'account-recovery.rut'
        source = root / name
        shutil.copyfile(args.examples / name, source)
        shutil.copytree(args.examples / 'clients', root / 'clients')
        if worker:
            env['RECOVERY_WORKER_PIN'] = hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert.read_text())).hexdigest()
            trust = root / 'clients.pem'
            trust.write_bytes(cert.read_bytes() + (args.testdata / 'mtls_second_cert.pem').read_bytes())
            args.client_ca = str(trust)
        else:
            env.update(RECOVERY_COOLDOWN=str(COOLDOWN), RECOVERY_MATCH_KEY=secret,
                       RECOVERY_ACCOUNT_MAC=hmac.digest(secret.encode(), ACCOUNT, 'sha256').hex())
        mode = 'mtls' if worker else 'server-tls'
        with registry_gateway(args, source, env, mode, startup_timeout=90) as port:
            shutil.rmtree(root / 'clients')
            yield port


def post(port, tls, path, body=b''):
    conn = http.client.HTTPSConnection('localhost', port, context=tls, timeout=8)
    try:
        conn.request('POST', path, body=body, headers={'Content-Type': 'text/plain'})
        res = conn.getresponse()
        data = res.read()
        assert not res.getheader('Location') and not res.getheader('Set-Cookie')
        assert not res.getheader('Retry-After') and ACCOUNT not in data and OTHER not in data
        return res.status, data, res.getheader('Cache-Control')
    finally:
        conn.close()


def exercise(args, store, ports, worker, root):
    cert = args.testdata / 'localhost_cert.pem'
    key = args.testdata / 'localhost_key.pem'
    tls = ssl.create_default_context(cafile=str(cert))
    trusted = ssl.create_default_context(cafile=str(cert))
    trusted.load_cert_chain(cert, key)
    wrong = ssl.create_default_context(cafile=str(cert))
    wrong.load_cert_chain(args.testdata / 'mtls_second_cert.pem', key)
    h2 = ssl.create_default_context(cafile=str(cert))
    h2.set_alpn_protocols(['h2'])

    def submit(index=0, account=ACCOUNT):
        response = post(ports[index % 2], tls, RECEIVE, account)
        assert response == (202, b'', 'no-store'), response[0]

    def claim():
        status, body, cache = post(worker, trusted, CLAIM)
        assert status in (204, 404) and not body and cache == 'no-store', status
        return status == 204

    def advance():
        deadline = time.monotonic() + COOLDOWN + 3
        while store.command(b'GET', INBOX) is not None:
            assert time.monotonic() < deadline
            time.sleep(.1)

    assert post(ports[0], tls, RECEIVE + '?x=1', ACCOUNT)[0] == 403
    for invalid in (b'', b'x' * 65, b'a,b'):
        assert post(ports[0], tls, RECEIVE, invalid)[0] == 400
    submit(account=OTHER)
    assert store.command(b'GET', INBOX) is None and store.command(b'GET', SINK) == b'pending'
    assert not claim()
    with ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(submit, range(8)))
    assert store.command(b'GET', INBOX) == b'pending'
    expiry = store.command(b'PEXPIRETIME', INBOX)
    assert expiry > 0
    assert post(worker, wrong, CLAIM)[0] == 403
    assert post(worker, trusted, CLAIM, b'other')[0] == 403
    assert post(worker, trusted, CLAIM + '?x=1')[0] == 403
    try:
        post(worker, tls, CLAIM)
    except OSError:
        pass
    else:
        raise AssertionError('claim listener lacked client authentication')
    assert h2_request(ports[1], RECEIVE, [], body=ACCOUNT, method='POST', tls_context=h2) == (202, b'')
    with ThreadPoolExecutor(max_workers=6) as pool:
        assert sum(pool.map(lambda _: claim(), range(6))) == 1
    submit(1)
    assert not claim()
    assert store.command(b'GET', INBOX) == b'claimed'
    assert store.command(b'PEXPIRETIME', INBOX) == expiry
    store.kill()
    store.start()
    provision(store)
    assert not claim()
    assert store.command(b'PEXPIRETIME', INBOX) == expiry
    assert store.command(b'ACL', b'SETUSER', b'public', b'-set') == b'OK'
    for identifier in (ACCOUNT, OTHER):
        assert post(ports[1], tls, RECEIVE, identifier)[0] == 503
    provision(store)
    for value in (b'pending', b'broken'):
        assert store.command(b'SET', INBOX, value) == b'OK'
        assert post(worker, trusted, CLAIM)[0] == 503
    assert store.command(b'DEL', INBOX) == 1
    submit()
    assert store.command(b'ACL', b'SETUSER', b'dispatch', b'-waitaof') == b'OK'
    assert post(worker, trusted, CLAIM)[0] == 503
    assert store.command(b'GET', INBOX) == b'claimed'
    provision(store)
    assert not claim()
    assert store.command(b'DEL', INBOX) == 1
    assert store.command(b'ACL', b'SETUSER', b'public', b'-waitaof') == b'OK'
    for identifier in (OTHER, ACCOUNT):
        assert post(ports[0], tls, RECEIVE, identifier)[0] == 503
    # The timeout/error cannot roll back an already recorded intent.
    provision(store)
    assert store.command(b'GET', INBOX) == b'pending'
    assert claim() and not claim()
    if args.delivery:
        from test_recovery_keycloak import run_delivery
        def submit_both():
            submit(0, OTHER)
            submit(1, ACCOUNT)

        advance()
        with revocation_observer(args, store) as observe:
            run_delivery(root, submit_both, claim, advance, observe, testdata=args.testdata)


@contextmanager
def revocation_observer(args, store):
    from test_browser_session_login import PASSWORD, browser, configure, provision as provision_sessions
    from test_idp_account_revoke import CUTOFF, WATERMARK, events

    provision_sessions(store)
    configure(store)
    assert store.command(b'SET', WATERMARK, b'0:init', b'NX') == b'OK'
    browser_args = argparse.Namespace(**vars(args), replicated=False, source=args.examples / 'browser-session-login.rut')
    receiver = argparse.Namespace(**vars(args), source=args.examples / 'idp-account-revoke.rut')
    with browser(browser_args, store) as session, events(receiver, store, args.testdata) as (send, _, _):
        pair = session('/session', session('/login', headers=PASSWORD))
        session('/private', pair, expected=200)
        delivered = None
        cutoff = None

        def observe(change):
            nonlocal delivered, cutoff
            if change is None:
                assert delivered is None and store.command(b'GET', WATERMARK) == b'0:init'
                session('/private', pair, expected=200)
                return
            if delivered is None:
                # The first delivery fails before committing. A retry of the same
                # observed event is required before the old family is denied.
                assert store.command(b'ACL', b'SETUSER', b'gateway', b'-mset') == b'OK'
                send(1, 'reset', 503)
                assert store.command(b'GET', WATERMARK) == b'0:init'
                session('/private', pair, expected=200)
                assert store.command(b'ACL', b'SETUSER', b'gateway', b'+mset') == b'OK'
                send(1, 'reset', 204, http2=True)
                delivered = change
                cutoff = store.command(b'GET', CUTOFF)
                assert int(cutoff) > 0
            else:
                assert change == delivered
                send(1, 'reset', 204)
                assert store.command(b'GET', CUTOFF) == cutoff
            assert store.command(b'GET', WATERMARK) == b'1:reset'
            session('/private', pair, expected=401)
            session('/refresh', pair, expected=401)

        yield observe
        assert delivered is not None


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--server', required=True)
    parser.add_argument('--examples', type=Path, required=True)
    parser.add_argument('--testdata', type=Path, required=True)
    parser.add_argument('--backend', choices=('epoll', 'io_uring'), required=True)
    parser.add_argument('--delivery', action='store_true')
    args = parser.parse_args()
    args.tls = True
    args.testdata = args.testdata.resolve()
    if not shutil.which('docker') or subprocess.run(['docker', 'info', '--format', '{{.ServerVersion}}'],
                                                     capture_output=True, timeout=15).returncode:
        return 77
    secret = secrets.token_hex(32)
    store = DurableStore(args)
    try:
        provision(store)
        with tempfile.TemporaryDirectory(prefix='rut-recovery-idp-') as tmp:
            with gateway(args, store, secret) as first, gateway(args, store, secret) as second:
                with gateway(args, store, secret, worker=True) as worker:
                    exercise(args, store, (first, second), worker, Path(tmp))
    finally:
        store.close()
    print('PASS: shared account recovery and mTLS claim', args.backend, 'delivery', args.delivery)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
