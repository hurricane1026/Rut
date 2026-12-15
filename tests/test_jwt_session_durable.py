#!/usr/bin/env python3
"""Exact-token durable logout: independent wire faults and pinned Redis recovery."""
import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from functools import partial
import json
import http.client
import http.server
import os
from pathlib import Path
import shutil
import socket
import ssl
import subprocess
import tempfile
import threading
import time

from auth_h2_fixture import frame, status, string
from test_auth_replay_durable import DurableStore, replicated_stores, wait_replication
from test_jwt_sessions import ISSUE_KEY, KEY, NAMESPACE, Peer, exchange, permit_key, signed


@contextmanager
def gateway(args, store, directory, namespace=NAMESPACE, downstream_tls=False, origin=None):
    source = Path(args.source).resolve()
    root = directory / str(time.monotonic_ns())
    root.mkdir()
    shutil.copytree(source.parent / 'clients', root / 'clients')
    shutil.copytree(source.parent / 'middleware', root / 'middleware')
    with socket.socket() as probe:
        probe.bind(('127.0.0.1', 0))
        port = probe.getsockname()[1]
    path = root / 'auth.rut'
    listener = '' if downstream_tls else f'listen :{port}'
    program = source.read_text().replace('listen :8080', listener)
    if origin:
        # Keep the auth checks intact, then forward to a loopback business service.
        response = '    return response(200, body: subject, headers: {"Cache-Control": "no-store"})'
        assert program.count(response) == 1
        program = program.replace('route GET "/private" {', f'''upstream work at "127.0.0.1:{origin.server_port}"
route GET "/private" {{
    req.remove("Authorization")''')
        program = program.replace(response, '    return forward(work, load_balance: .roundRobin)')
    path.write_text(program)
    endpoint = dict(address='127.0.0.1', port=store.port, poolIdleMs=5000)
    if args.tls:
        endpoint.update(tls=True, caFile=str(Path(args.testdata) / 'localhost_cert.pem'),
                        serverName='localhost')
    env = dict(os.environ, JWT_SECRET=KEY, JWT_PREVIOUS_SECRET='', JWT_ISSUER='issuer',
               JWT_AUDIENCE='gateway', JWT_SESSION_NAMESPACE=namespace,
               REDIS_ENDPOINT=json.dumps(endpoint), REDIS_USERNAME='gateway',
               REDIS_PASSWORD='service-password', REDIS_DATABASE='1',
               SESSION_ISSUE_KEY=ISSUE_KEY, SESSION_SUBJECT='alice', SESSION_SCOPES='orders:read')
    log = root / 'gateway.log'
    shards = '2' if args.replicated else '1'
    with log.open('w') as output:
        command = [args.server, *([str(port)] if downstream_tls else []), str(path),
                   '--backend', args.backend,
                   '--opt', str(args.opt), '--no-pin', '--shards', shards,
                   '--drain', '0', '--max-connections-per-shard', '128']
        if downstream_tls:
            command += ['--h2', '--tls-cert', str(Path(args.testdata) / 'localhost_cert.pem'),
                        '--tls-key', str(Path(args.testdata) / 'localhost_key.pem')]
        process = subprocess.Popen(command, env=env, stdout=output, stderr=subprocess.STDOUT)
    try:
        deadline = time.monotonic() + 60
        while True:
            if process.poll() is not None:
                if args.backend == 'io_uring' and 'io_uring is unavailable' in log.read_text():
                    raise SystemExit(77)
                raise AssertionError(log.read_text())
            try:
                with socket.create_connection(('127.0.0.1', port), timeout=.1):
                    break
            except OSError:
                assert time.monotonic() < deadline, log.read_text()
                time.sleep(.025)
        path.unlink()
        shutil.rmtree(root / 'clients')
        shutil.rmtree(root / 'middleware')
        yield port
    finally:
        process.terminate()
        try:
            process.wait(5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
        assert KEY not in log.read_text() and 'service-password' not in log.read_text()


def token(lifetime=240, **extra):
    now = int(time.time())
    return signed(dict(sub='alice', iss='issuer', aud='gateway', iat=now,
                       exp=now + lifetime, jti='same-jti', **extra))


def revoke(port, value, expected=204, version='HTTP/1.1', *, path='/logout-durable', **kwargs):
    status, body, challenges, cache = exchange(port, version, value, method='POST',
                                              path=path, **kwargs)
    assert status == expected, (status, expected, body)
    if expected == 204:
        assert body == b'' and cache == ['no-store']
    if expected == 503:
        assert challenges == []


class H2Connection:
    def __init__(self, port, context):
        self.socket = context.wrap_socket(socket.create_connection(('127.0.0.1', port), timeout=5),
                                          server_hostname='localhost')
        assert self.socket.selected_alpn_protocol() == 'h2'
        self.socket.sendall(b'PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n' + frame(4, 0, 0))
        self.next_stream = 1

    def start(self, value):
        stream = self.next_stream
        self.next_stream += 2
        fields = (b'\x82\x87\x04' + string('/private') + b'\x01' + string('localhost') +
                  b'\x00' + string('authorization') + string('Bearer ' + value))
        self.socket.sendall(frame(1, 5, stream, fields))
        return stream

    def finish(self, target):
        def exact(length):
            data = b''
            while len(data) < length:
                part = self.socket.recv(length - len(data))
                assert part, 'HTTP/2 connection closed'
                data += part
            return data
        code, body = None, b''
        for _ in range(80):
            header = exact(9)
            payload = exact(int.from_bytes(header[:3], 'big'))
            kind, flags = header[3:5]
            stream = int.from_bytes(header[5:], 'big') & 0x7fffffff
            assert kind not in (3, 7), (kind, stream)
            if kind == 4 and not flags & 1:
                self.socket.sendall(frame(4, 1, 0))
            if stream == target and kind == 1:
                code = status(payload)
            if stream == target and kind == 0:
                body += payload
            if stream == target and kind in (0, 1) and flags & 1:
                assert code is not None
                return code, body
        raise AssertionError('HTTP/2 response did not finish')

    def close(self):
        self.socket.close()


@contextmanager
def held_origin():
    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_GET(self):
            self.server.calls.append((self.path, 'Authorization' in self.headers))
            self.server.arrived.set()
            if self.server.release.wait(8):
                self.wfile.write(b'HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok')

        def log_message(self, *unused):
            pass

    with http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler) as server:
        server.arrived = threading.Event()
        server.release = threading.Event()
        server.calls = []
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield server
        finally:
            server.release.set()
            server.shutdown()
            thread.join()


def same_connection_boundary(args, peer, root, writer, other, origin=None):
    cert = str(Path(args.testdata) / 'localhost_cert.pem')
    arrived = origin.arrived if origin else peer.permit_read
    release = origin.release if origin else peer.release_permit
    with gateway(args, peer, root, downstream_tls=True, origin=origin) as reader:
        for protocol in ('http/1.1', 'h2'):
            value = token(nonce=('work-' if origin else 'held-') + protocol)
            if origin:
                origin.calls.clear()
            with peer.lock:
                peer.store[permit_key(value)] = b'active'
                peer.mode = 'normal' if origin else 'hold-permit'
            arrived.clear()
            release.clear()
            context = ssl.create_default_context(cafile=cert)
            context.set_alpn_protocols([protocol])
            if protocol == 'h2':
                connection = H2Connection(reader, context)
                stream = connection.start(value)
                transport = connection.socket
            else:
                connection = http.client.HTTPSConnection('localhost', reader, timeout=5, context=context)
                connection.request('GET', '/private', headers={'Authorization': 'Bearer ' + value})
                transport = connection.sock
                assert transport is not None
            try:
                assert arrived.wait(3), 'request did not reach the expected barrier'
                if origin:
                    assert origin.calls == [('/private', False)]
                with peer.lock:
                    peer.mode = 'normal'
                revoke(writer, value, path='/logout-replicated')
                with peer.lock:
                    assert peer.store[permit_key(value)] == b'revoked'
                release.set()
                expected_body = b'ok' if origin else b'alice'
                if protocol == 'h2':
                    assert connection.finish(stream) == (200, expected_body)
                else:
                    response = connection.getresponse()
                    assert (response.status, response.read()) == (200, expected_body)
                    assert connection.sock is transport
                for credential, expected in ((value, 401), (other, 200)):
                    with peer.lock:
                        before = len(peer.commands)
                    if protocol == 'h2':
                        result = connection.finish(connection.start(credential))
                        assert result[0] == expected, (expected, result[0], origin.calls if origin else None)
                        assert connection.socket is transport
                    else:
                        connection.request('GET', '/private', headers={'Authorization': 'Bearer ' + credential})
                        response = connection.getresponse()
                        assert response.status == expected
                        response.read()
                        assert connection.sock is transport
                    if origin:
                        assert origin.calls == [('/private', False)] * (2 if expected == 200 else 1)
                    with peer.lock:
                        lookups = [command for command in peer.commands[before:] if command[0] == b'GETEX']
                        assert lookups == [(b'GETEX', permit_key(credential))], lookups
            finally:
                with peer.lock:
                    peer.mode = 'normal'
                release.set()
                connection.close()


def wire(args, root):
    path = '/logout-replicated' if args.replicated else '/logout-durable'
    logout = partial(revoke, path=path)
    peer = Peer(Path(args.testdata), args.tls, replicated=args.replicated,
                permit_command=b'GETEX' if args.replicated else b'GET')
    try:
        with gateway(args, peer, root) as port:
            first, other = token(), token(nonce='other')
            with peer.lock:
                peer.store[permit_key(first)] = peer.store[permit_key(other)] = b'active'
            assert exchange(port, 'HTTP/1.1', first)[0] == 200
            for version in ('HTTP/1.0', 'HTTP/1.1'):
                with peer.lock:
                    before = len(peer.commands)
                logout(port, first, version=version, fallback_token=other)
                with peer.lock:
                    commands = peer.commands[before:]
                    assert [c[0] for c in commands] == [b'AUTH', b'SELECT', b'SET', b'WAITAOF', b'RESET'], commands
                    assert peer.store[permit_key(first)] == b'revoked'
                    assert peer.store[permit_key(other)] == b'active'
                    assert peer.expiries[permit_key(first)] == json.loads(
                        base64.urlsafe_b64decode(first.split('.')[1] + '=='))['exp']
                assert exchange(port, version, first)[0] == 401
                assert exchange(port, version, other)[0] == 200
            logout(port, token(nonce='absent'))  # An absent permit also gets a real write.
            with peer.lock:
                before = len(peer.commands)
            for invalid in (None, '', 'bad', token(lifetime=-1)):
                logout(port, invalid, 401, fallback_token=other)
            logout(port, other, 401, duplicate=True)
            assert exchange(port, 'HTTP/1.1', other, path=path)[0] == 404
            with peer.lock:
                assert len(peer.commands) == before
            if args.replicated:
                for weaker in ('/logout', '/logout-durable'):
                    logout_response = exchange(port, 'HTTP/1.1', other, method='POST', path=weaker)
                    assert logout_response[0] == 404
                with peer.lock:
                    assert len(peer.commands) == before
                # Hold a GETEX after the authority took its snapshot, then
                # confirm logout on another connection before releasing it.
                inflight = token(nonce='in-flight')
                with peer.lock:
                    peer.store[permit_key(inflight)] = b'active'
                    peer.mode = 'hold-permit'
                with ThreadPoolExecutor(max_workers=1) as worker:
                    pending = worker.submit(exchange, port, 'HTTP/1.1', inflight)
                    try:
                        assert peer.permit_read.wait(3)
                        with peer.lock:
                            peer.mode = 'normal'
                        logout(port, inflight)
                        assert not pending.done()
                    finally:
                        peer.release_permit.set()
                    assert pending.result(timeout=3)[0] == 200
                assert exchange(port, 'HTTP/1.1', inflight)[0] == 401
                same_connection_boundary(args, peer, root, port, other)
                with held_origin() as origin:
                    same_connection_boundary(args, peer, root, port, other, origin)
            failures = ('auth-error', 'select-error', 'set-error', 'set-bulk', 'set-integer',
                        'set-trailing', 'set-eof', 'set-timeout', 'aof-error', 'aof-timeout',
                        'aof-type', 'aof-local', 'aof-negative', 'aof-overflow', 'aof-arity',
                        'aof-trailing', 'aof-short', 'aof-eof', 'aof-hang', 'reset-error', 'reset-wrong')
            if args.replicated:
                failures += ('aof-primary-only', 'aof-replica-only', 'aof-replica-type')
            for mode in failures:
                value = token(nonce=mode)
                with peer.lock:
                    peer.mode = mode
                    before = len(peer.commands)
                logout(port, value, 503)
                with peer.lock:
                    peer.mode = 'normal'
                    if mode == 'aof-primary-only':
                        assert peer.store[permit_key(value)] == b'revoked'
                        assert [c[0] for c in peer.commands[before:]] == [
                            b'AUTH', b'SELECT', b'SET', b'WAITAOF']
                # Each poisoned lease must leave a subsequent initialized session usable.
                assert exchange(port, 'HTTP/1.1', other)[0] == 200
            for mode in ('set-fragmented', 'aof-fragmented', 'aof-delayed', 'aof-multiple'):
                with peer.lock:
                    peer.mode = mode
                started = time.monotonic()
                logout(port, token(nonce=mode))
                if mode == 'aof-delayed':
                    assert time.monotonic() - started >= (1.1 if args.replicated else .28)
    finally:
        peer.close()


class SessionStore(DurableStore):
    def start(self):
        super().start()
        # Test ACL changes are in-memory; reinstall after every crash/restart.
        assert self.command(b'ACL', b'SETUSER', b'gateway',
                            ('~' + NAMESPACE + ':*').encode(), b'+get', b'+getex') == b'OK'


def replicated_recovery(args, root):
    logout = partial(revoke, path='/logout-replicated')
    with replicated_stores(args, SessionStore) as node:
        primary = node()
        replica = node(primary)
        with gateway(args, primary, root) as writer, gateway(args, primary, root) as reader:
            # Separate gateway processes and two JWTs with the same subject and jti.
            first, other = token(), token(nonce='other')
            for value in (first, other):
                assert primary.command(b'SET', permit_key(value), b'active', b'EX', b'240') == b'OK'
            expires = primary.command(b'PEXPIRETIME', permit_key(first))
            assert expires > 0
            assert primary.command(b'ACL', b'SETUSER', b'gateway', b'-getex') == b'OK'
            assert exchange(reader, 'HTTP/1.1', first)[0] == 503
            assert primary.command(b'ACL', b'SETUSER', b'gateway', b'+getex', b'-get') == b'OK'
            assert exchange(reader, 'HTTP/1.1', first)[0] == 200
            assert primary.command(b'PEXPIRETIME', permit_key(first)) == expires
            # The replica has a readable active permit. A gateway misdirected
            # there must fail closed before and after the writer revokes it.
            deadline = time.monotonic() + 5
            while replica.command(b'GET', permit_key(first)) != b'active':
                assert time.monotonic() < deadline
                time.sleep(.025)
            with gateway(args, replica, root) as misdirected:
                assert exchange(misdirected, 'HTTP/1.1', first)[0] == 503
                logout(writer, first)
                assert exchange(misdirected, 'HTTP/1.1', first)[0] == 503
            assert exchange(reader, 'HTTP/1.1', first)[0] == 401
            assert exchange(reader, 'HTTP/1.1', other)[0] == 200
            key = permit_key(first)
            expiry = replica.command(b'EXPIRETIME', key)
            assert expiry == json.loads(base64.urlsafe_b64decode(first.split('.')[1] + '=='))['exp']
            logout(reader, first)
            assert replica.command(b'GET', key) == b'revoked'
            assert replica.command(b'EXPIRETIME', key) == expiry
            assert primary.command(b'SET', key, b'active', b'NX', b'EX', b'240') is None
            assert primary.command(b'CONFIG', b'SET', b'maxmemory', b'1') == b'OK'
            logout(writer, token(nonce='capacity'), 503)
            assert primary.command(b'CONFIG', b'SET', b'maxmemory', b'0') == b'OK'

            # Replica loss must not turn a local-only write into a success.
            replica.kill()
            wait_replication(primary, b'connected_slaves:0')
            absent = token(nonce='never-enrolled')
            logout(writer, absent, 503)
            assert primary.command(b'GET', permit_key(absent)) == b'revoked'
            assert exchange(reader, 'HTTP/1.1', absent)[0] == 401
            primary.kill()
            assert exchange(reader, 'HTTP/1.1', other)[0] == 503

        # Fence the old writer and promote only the single acknowledging node.
        replica.start()
        assert replica.command(b'REPLICAOF', b'NO', b'ONE') == b'OK'
        assert replica.command(b'GET', key) == b'revoked'
        assert replica.command(b'EXPIRETIME', key) == expiry
        assert replica.command(b'GET', permit_key(absent)) is None
        with gateway(args, replica, root) as port:
            assert exchange(port, 'HTTP/1.1', first)[0] == 401
            assert exchange(port, 'HTTP/1.1', other)[0] == 200
            logout(port, first, 503)
            standby = node(replica)
            logout(port, first)
            assert standby.command(b'EXPIRETIME', key) == expiry
            short = token(lifetime=4, nonce='short')
            logout(port, short)
            assert standby.command(b'GET', permit_key(short)) == b'revoked'
            time.sleep(4.1)
            assert replica.command(b'GET', permit_key(short)) is None
            assert exchange(port, 'HTTP/1.1', short)[0] == 401

            # The next replica misses a revocation of an active permit. A 503
            # cannot justify serving its old keyspace after losing the writer.
            assert standby.command(b'GET', permit_key(other)) == b'active'
            standby.kill()
            wait_replication(replica, b'connected_slaves:0')
            logout(port, other, 503)
            assert exchange(port, 'HTTP/1.1', other)[0] == 401
        replica.kill()
        standby.start()
        assert standby.command(b'REPLICAOF', b'NO', b'ONE') == b'OK'
        assert standby.command(b'GET', permit_key(other)) == b'active'
        fresh = NAMESPACE + ':recovered'
        assert standby.command(b'ACL', b'SETUSER', b'gateway', b'resetkeys',
                               ('~' + fresh + ':*').encode()) == b'OK'
        with gateway(args, standby, root, namespace=fresh) as port:
            assert exchange(port, 'HTTP/1.1', other)[0] == 401
            replacement = token(nonce='replacement')
            assert standby.command(b'SET', permit_key(replacement, fresh), b'active',
                                   b'EX', b'240') == b'OK'
            assert exchange(port, 'HTTP/1.1', replacement)[0] == 200
            assert standby.command(b'GET', permit_key(other)) == b'active'


def live(args, root):
    store = SessionStore(args)
    try:
        first, other = token(), token(nonce='other')
        expiry = str(int(time.time()) + 240).encode()
        for value in (first, other):
            assert store.command(b'SET', permit_key(value), b'active', b'EXAT', expiry) == b'OK'
        with gateway(args, store, root) as port:
            assert exchange(port, 'HTTP/1.1', first)[0] == 200
            revoke(port, first)
            revoke(port, first)  # Repeated writes retain the exact signed expiry.
            ttl = store.command(b'PTTL', permit_key(first))
            assert 0 < ttl <= 240000
            store.kill()
            assert exchange(port, 'HTTP/1.1', first)[0] == 503
            store.start()
            assert store.command(b'GET', permit_key(first)) == b'revoked'
            assert 0 < store.command(b'PTTL', permit_key(first)) < ttl
            assert exchange(port, 'HTTP/1.1', first)[0] == 401
            assert exchange(port, 'HTTP/1.1', other)[0] == 200
        with gateway(args, store, root) as port:
            assert exchange(port, 'HTTP/1.1', first)[0] == 401
            assert store.command(b'ACL', b'SETUSER', b'gateway', b'-waitaof') == b'OK'
            revoke(port, other, 503)
            assert store.command(b'GET', permit_key(other)) == b'revoked'
            assert store.command(b'ACL', b'SETUSER', b'gateway', b'+waitaof') == b'OK'
            revoke(port, other)
            assert store.command(b'CONFIG', b'SET', b'maxmemory', b'1') == b'OK'
            revoke(port, token(nonce='full'), 503)
            assert store.command(b'CONFIG', b'SET', b'maxmemory', b'0') == b'OK'
            assert store.command(b'REPLICAOF', b'127.0.0.1', b'1') == b'OK'
            revoke(port, token(nonce='replica'), 503)
            assert store.command(b'REPLICAOF', b'NO', b'ONE') == b'OK'
            short = token(lifetime=3, nonce='expires')
            revoke(port, short)
            time.sleep(3.1)
            assert store.command(b'GET', permit_key(short)) is None
            assert exchange(port, 'HTTP/1.1', short)[0] == 401
            assert store.command(b'CONFIG', b'SET', b'appendonly', b'no') == b'OK'
            revoke(port, token(nonce='aof-disabled'), 503)
    finally:
        store.close()



def cutover(args, root):
    store = SessionStore(args)
    try:
        stale = token(nonce='prior-authority')
        old_key = permit_key(stale)
        new_namespace = NAMESPACE + ':recovery-1'
        selector = ('~' + new_namespace + ':*').encode()
        assert store.command(b'SET', old_key, b'active', b'EX', b'240') == b'OK'
        # Only the new namespace is available to the restarted gateway.
        assert store.command(b'ACL', b'SETUSER', b'gateway', b'resetkeys', selector) == b'OK'
        with gateway(args, store, root, namespace=new_namespace) as port:
            assert exchange(port, 'HTTP/1.1', stale)[0] == 401
            status, body, _, cache = exchange(
                port, 'HTTP/1.1', ISSUE_KEY, method='POST', path='/sessions')
            assert status == 200 and cache == ['no-store']
            issued = body.decode('ascii')
            issued_key = permit_key(issued, new_namespace)
            assert store.command(b'GET', issued_key) == b'active'
            assert exchange(port, 'HTTP/1.1', issued)[0] == 200
            revoke(port, issued)
            assert store.command(b'GET', issued_key) == b'revoked'
            assert exchange(port, 'HTTP/1.1', issued)[0] == 401
        assert store.command(b'GET', old_key) == b'active'
    finally:
        store.close()


def cleanup_recovery(args, root):
    store = SessionStore(args, disable_reset=True)
    try:
        value = token(nonce='cleanup-failed')
        with gateway(args, store, root) as port:
            revoke(port, value, 503)
            assert store.command(b'GET', permit_key(value)) == b'revoked'
            store.kill()
            store.start()
            assert store.command(b'GET', permit_key(value)) == b'revoked'
            # Cleanup remains unavailable: never publish an allow or an ack.
            assert exchange(port, 'HTTP/1.1', value)[0] == 503
            revoke(port, value, 503)
    finally:
        store.close()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--server', required=True)
    parser.add_argument('--source', required=True)
    parser.add_argument('--testdata', required=True)
    parser.add_argument('--backend', choices=('epoll', 'io_uring'), required=True)
    parser.add_argument('--opt', type=int, choices=(0, 2), default=2)
    parser.add_argument('--tls', action='store_true')
    parser.add_argument('--live', action='store_true')
    parser.add_argument('--replicated', action='store_true')
    args = parser.parse_args()
    if args.replicated and not args.tls:
        parser.error('--replicated requires --tls')
    with tempfile.TemporaryDirectory(prefix='rut-jwt-durable-') as directory:
        root = Path(directory)
        if not args.live:
            wire(args, root)
        elif args.replicated:
            replicated_recovery(args, root)
        else:
            live(args, root)
            cleanup_recovery(args, root)
            cutover(args, root)
    print('PASS: durable exact-token logout, fail-closed replies and recovery' if args.live else
          'PASS: durable exact-token logout, wire faults and acknowledgement ordering')


if __name__ == '__main__':
    main()
