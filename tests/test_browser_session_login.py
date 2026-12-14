#!/usr/bin/env python3
"""Fixed-account browser login, session rotation and family-wide logout."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import hashlib
import hmac
import json
import os
from pathlib import Path
import shutil
import ssl
import subprocess
import tempfile
import time
import uuid

from auth_h2_fixture import request as h2_request
from test_auth_replay_durable import DurableStore, replicated_stores, wait_replication
from test_browser_session_revoke import ORIGIN, exchange
from test_jwt_sessions import KEY, ISSUE_KEY, Peer, signed
from test_mtls_consumers import registry_gateway
from test_password_login import RECORD, decode

NAMESPACE = 'browser:test'
CUTOFF = NAMESPACE.encode() + b':logout-all'
ENROLL, ACCESS, REFRESH = ('__Host-rut_' + kind for kind in ('enroll', 'access', 'refresh'))
GUARDS = [('Origin', ORIGIN), ('Sec-Fetch-Site', 'same-origin')]
PASSWORD = [('X-Password', 'password')]
ATTRS = '; Secure; HttpOnly; SameSite=Strict'


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest().encode()


def claims(token, audience, key=None):
    header, payload, tag = token.encode().split(b'.')
    if key is None:
        key = KEY if audience == 'access' else ISSUE_KEY
    assert hmac.compare_digest(decode(tag), hmac.digest(key.encode(), header + b'.' + payload, 'sha256'))
    assert json.loads(decode(header)) == {'alg': 'HS256', 'typ': 'JWT'}
    data = json.loads(decode(payload))
    assert (data['iss'], data['sub'], data['aud']) == ('rut-browser', 'alice', audience)
    assert data['scope'] == ('private:read' if audience == 'access' else audience)
    assert data['exp'] - data['iat'] == {'enroll': 60, 'access': 300, 'refresh': 3600}[audience]
    assert abs(data['iat'] - time.time()) < 60
    return data


def cookie(jar):
    return [('Cookie', '; '.join(name + '=' + value for name, value in jar.items()))]


@contextmanager
def browser(args, store, *, namespace=NAMESPACE, access_key=KEY, refresh_key=ISSUE_KEY,
            previous_access=None, previous_refresh=None):
    cert = Path(args.testdata).resolve() / 'localhost_cert.pem'
    context = ssl.create_default_context(cafile=str(cert))
    h2 = ssl.create_default_context(cafile=str(cert))
    h2.set_alpn_protocols(['h2'])
    endpoint = dict(address='127.0.0.1', port=store.port, poolIdleMs=5000, tls=True,
                    caFile=str(cert), serverName='localhost')
    env = dict(os.environ, PASSWORD_HASH=RECORD, PASSWORD_SUBJECT='alice',
               BROWSER_ORIGIN=ORIGIN, JWT_SECRET=access_key, REFRESH_SECRET=refresh_key,
               JWT_SESSION_NAMESPACE=namespace, REDIS_ENDPOINT=json.dumps(endpoint),
               REDIS_USERNAME='gateway', REDIS_PASSWORD='service-password', REDIS_DATABASE='1')
    with tempfile.TemporaryDirectory(prefix='rut-browser-login-') as tmp:
        root = Path(tmp)
        for module in ('clients', 'middleware'):
            shutil.copytree(args.source.parent / module, root / module)
        source = root / args.source.name
        program = args.source.read_text()
        for purpose, name, value in (('Access', 'JWT_PREVIOUS_SECRET', previous_access),
                                     ('Refresh', 'REFRESH_PREVIOUS_SECRET', previous_refresh)):
            if value is not None:
                marker = f'func previous{purpose}Key() -> str {{ "" }}'
                assert program.count(marker) == 1
                program = program.replace(marker, marker.replace('""', f'env("{name}")'))
                env[name] = value
        if args.replicated:
            local = 'redisLocalAofExecute(connection, request)'
            assert program.count(local) == 1
            program = program.replace(local, 'redisReplicatedAofExecute(connection, request)')
        source.write_text(program)
        with registry_gateway(args, source, env, 'server-tls', startup_timeout=150) as port:
            for module in ('clients', 'middleware'):
                shutil.rmtree(root / module)

            def request(path, jar=None, *, headers=(), guards=GUARDS, expected=204, http2=False):
                method = 'GET' if path == '/private' else 'POST'
                fields = list(guards if method == 'POST' else []) + list(headers)
                if jar:
                    fields += cookie(jar)
                if http2:
                    status, body = h2_request(port, path, fields, method=method, tls_context=h2)
                    assert status == expected, (path, status, expected)
                    if status == 200:
                        assert body == b'alice'
                    return
                status, response, body = exchange(port, context, method, path, fields)
                allowed = expected if isinstance(expected, tuple) else (expected,)
                assert status in allowed, (path, status, expected)
                values = response.get_all('Set-Cookie') or []
                if status >= 400:
                    assert not values and b'eyJ' not in body
                    return
                assert response.get('Cache-Control') == 'no-store'
                assert body == (b'alice' if status == 200 else b'')
                issued = {}
                cleared = set()
                for value in values:
                    field, attrs = value.split('; Path=/', 1)
                    name, token = field.split('=', 1)
                    assert name not in cleared and name not in issued
                    if token:
                        assert attrs == ('; Max-Age=60' if name == ENROLL else '') + ATTRS
                        issued[name] = token
                    else:
                        assert attrs == '; Max-Age=0' + ATTRS
                        cleared.add(name)
                expected_clear = {'/session': {ENROLL}, '/logout': {ENROLL, ACCESS, REFRESH},
                                  '/logout-all': {ENROLL, ACCESS, REFRESH}}
                assert cleared == expected_clear.get(path, set()), (path, cleared)
                assert set(issued) == {'/login': {ENROLL}, '/session': {ACCESS, REFRESH},
                                       '/refresh': {ACCESS, REFRESH}}.get(path, set()), (path, set(issued))
                return issued

            request.port = port
            yield request


def provision(store, namespace=NAMESPACE):
    assert store.command(b'SET', namespace.encode() + b':logout-all', b'0', b'NX') == b'OK'


def configure(store, namespace=NAMESPACE):
    assert store.command(b'ACL', b'SETUSER', b'gateway', b'resetkeys',
                         ('~' + namespace + ':*').encode(), b'+eval', b'+get', b'+pttl', b'+set',
                         b'+expiretime', b'+time', b'+getex') == b'OK'


def race(request, path, jar):
    with ThreadPoolExecutor(max_workers=2) as workers:
        calls = [workers.submit(request, path, jar, expected=(204, 401)) for _ in range(2)]
        winners = [issued for call in calls if (issued := call.result()) is not None]
    assert len(winners) == 1, (path, len(winners))
    return winners[0]


def signing_rotation(args, store):
    provision(store)
    configure(store)
    access, refresh = KEY + '-next', ISSUE_KEY + '-next'
    keys = dict(access_key=access, refresh_key=refresh)
    with browser(args, store) as old, browser(args, store, **keys) as retired, browser(
            args, store, **keys, previous_access=KEY, previous_refresh=ISSUE_KEY) as overlap:
        ticket = old('/login', headers=PASSWORD)
        retired('/session', ticket, expected=401)
        pair = old('/session', ticket)
        family = claims(ticket[ENROLL], 'enroll')['jti']
        key = NAMESPACE.encode() + b':' + digest(family)
        expiry = store.command(b'EXPIRETIME', key)
        retired('/private', pair, expected=401)
        retired('/refresh', pair, expected=401)
        overlap('/private', pair, expected=200, http2=True)
        time.sleep(1.1)
        updated = overlap('/refresh', pair)
        assert store.command(b'EXPIRETIME', key) == expiry
        claims(updated[ACCESS], 'access', access)
        claims(updated[REFRESH], 'refresh', refresh)
        retired('/private', updated, expected=200)
        overlap('/private', pair, expected=401)
        overlap('/refresh', pair, expected=401)
        retired('/private', updated, expected=401)
        enrolled = overlap('/session', old('/login', headers=PASSWORD))
        retired('/private', enrolled, expected=200)
        fresh = overlap('/login', headers=PASSWORD)
        claims(fresh[ENROLL], 'enroll', refresh)
        retired('/session', fresh)
        single = old('/session', old('/login', headers=PASSWORD))
        overlap('/logout', single)
        old('/private', single, expected=401)
        another = old('/session', old('/login', headers=PASSWORD))
        overlap('/logout-all', another)
        retired('/private', enrolled, expected=401)

    with browser(args, store, previous_access=ISSUE_KEY) as invalid:
        invalid('/login', headers=PASSWORD, expected=503)
        invalid('/private', pair, expected=503)
        invalid('/refresh', pair, expected=503)


def live(args, store):
    provision(store)
    configure(store)
    with browser(args, store) as request:
        request('/login', headers=[('X-Password', 'wrong')], expected=401)
        ticket = request('/login', {ENROLL: 'ignored'}, headers=PASSWORD)
        family = claims(ticket[ENROLL], 'enroll')['jti']
        assert uuid.UUID(family).version == 4
        key = NAMESPACE.encode() + b':' + digest(family)
        assert store.command(b'GET', key) is None
        pair = race(request, '/session', ticket)
        access = claims(pair[ACCESS], 'access')
        refresh = claims(pair[REFRESH], 'refresh')
        assert access['jti'].split('.')[0] == refresh['jti'].split('.')[0] == family
        assert access['jti'] != refresh['jti']
        assert store.command(b'GET', key) == digest(pair[ACCESS]) + digest(pair[REFRESH])
        assert store.command(b'EXPIRETIME', key) == refresh['exp']
        request('/session', ticket, expected=401)
        request('/private', pair, expected=200)
        request('/private', pair, expected=200, http2=True)
        second = request('/session', request('/login', pair, headers=PASSWORD))
        request('/private', second, expected=200)
        # Give the new JWT a later exp so resetting the Redis lifetime is observable.
        time.sleep(1.05)
        fresh = request('/refresh', {REFRESH: pair[REFRESH]})
        assert claims(fresh[REFRESH], 'refresh')['exp'] > refresh['exp']
        assert all(pair[name] != fresh[name] for name in (ACCESS, REFRESH))
        assert store.command(b'EXPIRETIME', key) == refresh['exp']
        assert store.command(b'GET', key) == digest(fresh[ACCESS]) + digest(fresh[REFRESH])
        request('/private', pair, expected=401)
        request('/private', fresh, expected=200)
        request('/refresh', pair, expected=401)
        assert store.command(b'GET', key) == b'revoked'
        request('/session', ticket, expected=401)
        request('/private', fresh, expected=401)
        request('/refresh', fresh, expected=401)
        request('/private', second, expected=200)
        with ThreadPoolExecutor(max_workers=2) as workers:
            rotation = workers.submit(request, '/refresh', second, expected=(204, 401))
            logout = workers.submit(request, '/logout', second)
            rotated = rotation.result()
            logout.result()
        if rotated:
            request('/private', rotated, expected=401)
            request('/refresh', rotated, expected=401)
        request('/logout', second)
        request('/private', second, expected=401)
        request('/refresh', second, expected=401)
        store.kill()
        request('/private', second, expected=503)
        store.start()
        configure(store)
        request('/private', second, expected=401)
        request('/refresh', second, expected=401)
        assert store.command(b'GET', key) == b'revoked'
        third = request('/session', request('/login', headers=PASSWORD))
        winner = race(request, '/refresh', third)
        request('/private', winner, expected=401)
        request('/refresh', winner, expected=401)

        final = request('/session', request('/login', headers=PASSWORD))
        family = claims(final[ACCESS], 'access')['jti'].split('.')[0]
        key = NAMESPACE.encode() + b':' + digest(family)
        record = digest(final[ACCESS]) + digest(final[REFRESH])
        cutoff = str(store.command(b'EXPIRETIME', key)).encode()
        for value in (record, b'invalid'):
            # A permanent record and a malformed expiring record both fail closed.
            expiry = () if value == record else (b'EXAT', cutoff)
            assert store.command(b'SET', key, value, *expiry) == b'OK'
            request('/private', final, expected=503)
            request('/refresh', final, expected=503)
            request('/logout', final, expected=503)
            assert store.command(b'GET', key) == value
        assert store.command(b'SET', key, record, b'EXAT', cutoff) == b'OK'
        assert store.command(b'ACL', b'SETUSER', b'gateway', b'-waitaof') == b'OK'
        request('/refresh', final, expected=503)
        changed = store.command(b'GET', key)
        assert len(changed) == 128 and changed[:64] != record[:64] and changed[64:] != record[64:]
        request('/private', final, expected=401)
        assert store.command(b'ACL', b'SETUSER', b'gateway', b'+waitaof') == b'OK'
        request('/logout', final, http2=True)
        assert store.command(b'GET', key) == b'revoked'
        assert store.command(b'PEXPIRE', key, b'1') == 1
        time.sleep(.02)
        request('/refresh', final, expected=401)
        request('/logout', final)
        assert store.command(b'GET', key) is None
        with browser(args, store) as second_gateway:
            logout_all_live(store, second_gateway, request)


def logout_all_live(store, request, reader):
    old = request('/session', request('/login', headers=PASSWORD))
    owner = request('/refresh', old)
    other = request('/session', request('/login', headers=PASSWORD))
    ticket = request('/login', headers=PASSWORD)
    reader('/private', other, expected=200)
    request('/logout-all', old, expected=401)
    assert store.command(b'GET', CUTOFF) == b'0'
    request('/private', owner, expected=200)

    # Never interpret a lost, corrupt, future or expiring cutoff as zero.
    assert store.command(b'DEL', CUTOFF) == 1
    for value in (None, b'01', b'invalid', b'999999999999', b'0'):
        if value is not None:
            options = (b'EX', b'60') if value == b'0' else ()
            assert store.command(b'SET', CUTOFF, value, *options) == b'OK'
        for path, jar in (('/private', owner), ('/refresh', owner),
                          ('/session', ticket), ('/logout-all', owner)):
            request(path, jar, expected=503)
        assert store.command(b'GET', CUTOFF) == value
    assert store.command(b'SET', CUTOFF, b'0') == b'OK'

    # A refresh ordered before logout can win but its pair must then be denied.
    with ThreadPoolExecutor(max_workers=2) as workers:
        rotation = workers.submit(reader, '/refresh', other, expected=(204, 401))
        request('/logout-all', owner)
        rotated = rotation.result()
    cutoff = store.command(b'GET', CUTOFF)
    assert int(cutoff) >= claims(ticket[ENROLL], 'enroll')['iat']
    assert store.command(b'PTTL', CUTOFF) == -1
    for pair in (owner, other, rotated):
        if pair:
            reader('/private', pair, expected=401, http2=True)
            reader('/refresh', pair, expected=401)
    reader('/session', ticket, expected=401)
    # Test the inclusive second even if the race crossed a clock tick.
    same_second = dict(claims(ticket[ENROLL], 'enroll'), iat=int(cutoff), exp=int(cutoff) + 60)
    reader('/session', {ENROLL: signed(same_second, ISSUE_KEY)}, expected=401)
    store.kill()
    store.start()
    configure(store)
    assert store.command(b'GET', CUTOFF) == cutoff
    request('/private', owner, expected=401)
    time.sleep(1.05)
    fresh = request('/session', request('/login', headers=PASSWORD))
    reader('/logout-all', owner, expected=401)
    reader('/private', fresh, expected=200)
    assert store.command(b'GET', CUTOFF) == cutoff
    reader('/logout-all', fresh, http2=True)
    request('/private', fresh, expected=401)


def replicated_live(args):
    def record(pair):
        return digest(pair[ACCESS]) + digest(pair[REFRESH])

    def enroll(request, replica):
        ticket = request('/login', headers=PASSWORD)
        key = NAMESPACE.encode() + b':' + digest(claims(ticket[ENROLL], 'enroll')['jti'])
        pair = request('/session', ticket)
        expiry = claims(pair[REFRESH], 'refresh')['exp']
        assert replica.command(b'GET', key) == record(pair)
        assert replica.command(b'EXPIRETIME', key) == expiry
        return pair, key, expiry

    with replicated_stores(args) as node:
        primary = node()
        replica = node(primary)
        provision(primary)
        configure(primary)
        with browser(args, primary) as request:
            original, key, expiry = enroll(request, replica)
            reused, reuse_key, reuse_expiry = enroll(request, replica)
            ended, end_key, end_expiry = enroll(request, replica)
            # An EVAL using only GET can return an active session on a read-only
            # replica. Exercise the real authority with the same ACL and records.
            configure(replica)
            assert replica.command(b'GET', CUTOFF) == b'0'
            with browser(args, replica) as misdirected:
                misdirected('/private', original, expected=503)
                misdirected('/private', original, expected=503, http2=True)
                misdirected('/refresh', original, expected=503)
                misdirected('/logout-all', original, expected=503)
            assert primary.command(b'ACL', b'SETUSER', b'gateway', b'-getex') == b'OK'
            request('/private', original, expected=503)
            assert primary.command(b'ACL', b'SETUSER', b'gateway', b'+getex') == b'OK'
            request('/private', original, expected=200)
            assert primary.command(b'PTTL', CUTOFF) == -1
            assert primary.command(b'EXPIRETIME', key) == expiry
            assert primary.command(b'GET', key) == record(original)
            # Redis with noeviction must refuse new state at capacity.
            blocked = request('/login', headers=PASSWORD)
            assert primary.command(b'CONFIG', b'SET', b'maxmemory', b'1') == b'OK'
            request('/session', blocked, expected=503)
            assert primary.command(b'CONFIG', b'SET', b'maxmemory', b'0') == b'OK'
            time.sleep(1.05)
            current = request('/refresh', original)
            assert claims(current[REFRESH], 'refresh')['exp'] > expiry
            assert replica.command(b'GET', key) == record(current)
            winner = request('/refresh', reused)
            request('/refresh', reused, expected=401)
            request('/logout', ended, http2=True)
            for revoked in (reuse_key, end_key):
                assert replica.command(b'GET', revoked) == b'revoked'
            primary.kill()
            request('/private', current, expected=503)

        # Recover the sole acknowledging replica from disk with the old writer fenced.
        replica.kill()
        replica.start()
        assert replica.command(b'REPLICAOF', b'NO', b'ONE') == b'OK'
        configure(replica)
        for family, deadline in ((key, expiry), (reuse_key, reuse_expiry), (end_key, end_expiry)):
            assert replica.command(b'EXPIRETIME', family) == deadline
        standby = node(replica)
        with browser(args, replica) as request:
            request('/private', current, expected=200, http2=True)
            for invalid in (original, winner, ended):
                request('/private', invalid, expected=401)
            for invalid in (winner, ended):
                request('/refresh', invalid, expected=401)
            fresh = request('/refresh', current)
            assert standby.command(b'GET', key) == record(fresh)
            assert standby.command(b'EXPIRETIME', key) == expiry
            expiring, short_key, _ = enroll(request, standby)
            assert replica.command(b'PEXPIRE', short_key, b'1') == 1
            time.sleep(.02)
            request('/private', expiring, expected=401)
            request('/refresh', expiring, expected=401)
            request('/logout', expiring)
            assert replica.command(b'GET', short_key) is None
            other, other_key, _ = enroll(request, standby)

            # All three mutations may apply locally while the replica is down.
            standby.kill()
            wait_replication(replica, b'connected_slaves:0')
            ticket = request('/login', headers=PASSWORD)
            pending = NAMESPACE.encode() + b':' + digest(claims(ticket[ENROLL], 'enroll')['jti'])
            request('/session', ticket, expected=503)
            assert len(replica.command(b'GET', pending)) == 128
            request('/refresh', other, expected=503)
            changed = replica.command(b'GET', other_key)
            assert len(changed) == 128 and changed != record(other)
            request('/refresh', other, expected=503)
            assert replica.command(b'GET', other_key) == b'revoked'
            request('/private', other, expected=401)
            request('/logout', fresh, expected=503)
            assert replica.command(b'GET', key) == b'revoked'
            request('/private', fresh, expected=401)

        # The standby missed logout and ticket consumption. Retire both keys
        # and the namespace before this stale node can serve any traffic.
        replica.kill()
        standby.start()
        assert standby.command(b'REPLICAOF', b'NO', b'ONE') == b'OK'
        assert standby.command(b'GET', key) == record(fresh)
        assert standby.command(b'GET', pending) is None
        namespace = 'browser:recovered'
        provision(standby, namespace)
        configure(standby, namespace)
        replacement = node(standby)
        with browser(args, standby, namespace=namespace, access_key=KEY + '-new',
                     refresh_key=ISSUE_KEY + '-new') as request:
            request('/private', fresh, expected=401)
            request('/refresh', fresh, expected=401)
            request('/session', ticket, expected=401)
            new_ticket = request('/login', headers=PASSWORD)
            new_pair = request('/session', new_ticket)
            request('/private', new_pair, expected=200)
            another = request('/session', request('/login', headers=PASSWORD))
            request('/logout-all', new_pair)
            marker = namespace.encode() + b':logout-all'
            cutoff = standby.command(b'GET', marker)
            assert int(cutoff) > 0 and replacement.command(b'GET', marker) == cutoff
            request('/private', another, expected=401)
            assert replacement.command(b'GET', key) == record(fresh)
            time.sleep(1.05)
            latest = request('/session', request('/login', headers=PASSWORD))
            replacement.kill()
            wait_replication(standby, b'connected_slaves:0')
            request('/logout-all', latest, expected=503)
            assert int(standby.command(b'GET', marker)) > int(cutoff)
            request('/private', latest, expected=401)


def wire(args, peer):
    with browser(args, peer) as request:
        request('/login', headers=PASSWORD, guards=[], expected=403)
        request('/login', headers=PASSWORD + PASSWORD, expected=401)
        ticket = request('/login', headers=PASSWORD)
        original = claims(ticket[ENROLL], 'enroll')
        now = int(time.time())
        for change in (dict(sub='bob'), dict(iss='other'), dict(aud='refresh'),
                       dict(scope='refresh'), dict(exp=now - 1, iat=now - 61),
                       dict(exp=now + 600), dict(jti='invalid')):
            request('/session', {ENROLL: signed(dict(original, **change), ISSUE_KEY)}, expected=401)
        request('/session', ticket, headers=cookie(ticket), expected=401)
        request('/session', ticket, guards=GUARDS + GUARDS, expected=403)
        request('/refresh', {REFRESH: ticket[ENROLL]}, expected=401)
        with peer.lock:
            assert not peer.commands
        pair = request('/session', ticket)
        with peer.lock:
            commands = peer.commands[:]
        assert [c[0] for c in commands] == [b'AUTH', b'SELECT', b'EVAL', b'WAITAOF', b'RESET']
        assert commands[2][3] == NAMESPACE.encode() + b':' + digest(original['jti'])
        assert commands[2][4] == CUTOFF
        assert commands[2][5] == digest(pair[ACCESS]) + digest(pair[REFRESH])
        expiry = claims(pair[REFRESH], 'refresh')['exp']
        assert commands[2][6] == f"{expiry}:{original['iat']}".encode()
        request('/private', {ACCESS: pair[REFRESH]}, expected=401)
        request('/private', pair, headers=cookie(pair), expected=401, http2=True)
        expired = dict(claims(pair[ACCESS], 'access'), iat=now - 301, exp=now - 1)
        request('/private', {ACCESS: signed(expired)}, expected=401)
        request('/private', headers=[('Authorization', 'Bearer ' + pair[ACCESS])], expected=401)
        for path in ('/refresh', '/logout', '/logout-all'):
            request(path, {REFRESH: pair[ACCESS]}, expected=401)
            request(path, pair, headers=cookie(pair), expected=401)
            request(path, pair, guards=[GUARDS[0], ('Sec-Fetch-Site', 'cross-site')], expected=403)
            request(path, pair, guards=[('Origin', 'https://other.example'), GUARDS[1]], expected=403)
        with peer.lock:
            assert len(peer.commands) == len(commands)
        failures = ('auth-error', 'select-error', 'eval-wrong', 'aof-timeout',
                    'aof-short', 'aof-eof', 'reset-error', 'reset-wrong')
        if args.replicated:
            failures += ('aof-primary-only', 'aof-replica-only', 'aof-replica-type',
                         'aof-trailing', 'aof-negative')
        for path, jar in (('/session', ticket), ('/refresh', pair), ('/logout', pair), ('/logout-all', pair)):
            for mode in failures:
                with peer.lock:
                    peer.mode = mode
                request(path, jar, expected=503)
        with peer.lock:
            peer.mode = 'reset-wrong'
        request('/private', pair, expected=503)
        with peer.lock:
            peer.mode = 'aof-fragmented'
            start = len(peer.commands)
        renewed = request('/refresh', pair)
        request('/private', renewed, expected=200)
        request('/logout-all', renewed)
        request('/logout', renewed)
        with peer.lock:
            mutation = [b'AUTH', b'SELECT', b'EVAL', b'WAITAOF', b'RESET']
            read = [b'AUTH', b'SELECT', b'EVAL', b'RESET']
            assert [c[0] for c in peer.commands[start:]] == mutation + read + mutation * 2
            logout_all = peer.commands[start + len(mutation) + len(read) + 2]
            assert logout_all[3:] == (commands[2][3], CUTOFF, digest(renewed[REFRESH]), b'all')
            assert all(value.encode() not in arg for command in peer.commands for arg in command
                       for value in (*ticket.values(), *pair.values(), *renewed.values()))

        with peer.lock:
            peer.mode = 'eval-nil'
        request('/logout-all', pair, expected=401)
        if args.replicated:
            with peer.lock:
                peer.mode = 'aof-hang'
            request('/refresh', pair, expected=503)
            for mode in ('aof-delayed', 'aof-multiple'):
                with peer.lock:
                    peer.mode = mode
                request('/refresh', pair)
            # A nil EVAL result may have revoked a reused refresh credential.
            for mode, status in (('eval-nil', 401), ('aof-nil-primary-only', 503)):
                with peer.lock:
                    peer.mode = mode
                request('/refresh', pair, expected=status)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--server', required=True)
    parser.add_argument('--source', type=Path, required=True)
    parser.add_argument('--testdata', required=True)
    parser.add_argument('--backend', choices=('epoll', 'io_uring'), required=True)
    parser.add_argument('--live', action='store_true')
    parser.add_argument('--replicated', action='store_true')
    parser.add_argument('--rotation', action='store_true')
    args = parser.parse_args()
    args.tls = True
    if not args.live:
        def eval_reply(arguments, mode):
            assert arguments[3].startswith(b'browser:test:')
            if len(arguments) == 4:
                assert arguments[2] == b'1'
            else:
                assert len(arguments) == 7 and arguments[2] == b'2' and arguments[4] == CUTOFF
                assert (b"redis.call('GETEX',a)" in arguments[1]) == (arguments[-1] == b'')
            if mode in ('eval-nil', 'aof-nil-primary-only'):
                return b'$-1\r\n'
            return b':1\r\n' if mode == 'eval-wrong' else b'+OK\r\n'

        peer = Peer(Path(args.testdata), True, eval_reply=eval_reply, replicated=args.replicated)
        try:
            wire(args, peer)
        finally:
            peer.close()
        return 0
    if not shutil.which('docker') or subprocess.run(
            ['docker', 'info', '--format', '{{.ServerVersion}}'],
            capture_output=True, timeout=15).returncode:
        return 77
    if args.replicated:
        replicated_live(args)
        return 0
    store = DurableStore(args)
    try:
        if args.rotation:
            signing_rotation(args, store)
        else:
            live(args, store)
    finally:
        store.close()
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
