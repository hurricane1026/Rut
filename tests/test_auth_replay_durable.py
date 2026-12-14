#!/usr/bin/env python3
"""Confirmed replay admission against pinned Redis, including SIGKILL/AOF recovery."""
import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
from email.utils import formatdate
from functools import partial
import hashlib
from pathlib import Path
import socket
import ssl
import subprocess
import tempfile
import time
import uuid

import test_auth_replay
from test_auth_replay import KEY, NEXT_ID, NEXT_KEY, configure_rotation, exchange, gateway
from test_redis_commands import REDIS_IMAGE, packet, read_value


class DurableStore:
    def __init__(self, args, disable_reset=False, *, network=None, replica_of=None):
        self.name = 'rut-auth-replay-' + uuid.uuid4().hex
        self.context = None
        if args.tls:
            self.context = ssl.create_default_context(
                cafile=str(Path(args.testdata) / 'localhost_cert.pem'))
        with socket.socket() as probe:
            probe.bind(('127.0.0.1', 0))
            self.port = probe.getsockname()[1]
        settings = ['--save', '', '--appendonly', 'yes', '--appendfsync', 'always',
                    '--aof-use-rdb-preamble', 'no', '--maxmemory-policy', 'noeviction',
                    '--user', 'default', 'on', '>service-password', '~*', '+@all',
                    '--user', 'gateway', 'on', '>service-password', '~replay:billing:*',
                    '+auth', '+select', '+set', '+waitaof', '+reset']
        if disable_reset:
            settings += ['--rename-command', 'RESET', '']
        if args.tls:
            settings += ['--port', '0', '--tls-port', '6379', '--tls-auth-clients', 'no',
                         '--tls-cert-file', '/tmp/localhost_cert.pem',
                         '--tls-key-file', '/tmp/localhost_key.pem',
                         '--tls-ca-cert-file', '/tmp/localhost_cert.pem']
        network_flags = []
        if network:
            network_flags = ['--network', network]
            settings += ['--repl-diskless-sync-delay', '0']
            if args.tls:
                settings += ['--tls-replication', 'yes']
        if replica_of:
            settings += ['--replicaof', replica_of.name, '6379',
                         '--masterauth', 'service-password']
        try:
            self.docker('create', '--name', self.name, '--label',
                        'rut.test.suite=auth-durable-replay', '-p', f'127.0.0.1:{self.port}:6379',
                        *network_flags, REDIS_IMAGE, 'redis-server', *settings)
            if args.tls:
                for filename in ('localhost_cert.pem', 'localhost_key.pem'):
                    self.docker('cp', str(Path(args.testdata) / filename),
                                self.name + ':/tmp/' + filename)
            self.start()
        except BaseException:
            self.close()
            raise

    @staticmethod
    def docker(*arguments):
        return subprocess.check_output(['docker', *arguments], stderr=subprocess.STDOUT, timeout=30)

    def start(self):
        self.docker('start', self.name)
        deadline = time.monotonic() + 15
        while True:
            try:
                assert self.command(b'PING') == b'PONG'
                return
            except (OSError, EOFError):
                assert time.monotonic() < deadline, self.docker('logs', self.name)
                time.sleep(.05)

    def kill(self):
        self.docker('kill', '--signal', 'KILL', self.name)
        self.docker('wait', self.name)

    def command(self, *arguments):
        return self.pipeline(arguments)[0]

    def pipeline(self, *commands):
        connection = socket.create_connection(('127.0.0.1', self.port), timeout=2)
        if self.context:
            connection = self.context.wrap_socket(connection, server_hostname='localhost')
        with connection, connection.makefile('rb') as stream:
            connection.sendall(packet([b'AUTH', b'service-password']) +
                               packet([b'SELECT', b'1']) +
                               b''.join(packet(list(command)) for command in commands))
            assert read_value(stream) == b'OK'
            assert read_value(stream) == b'OK'
            return [read_value(stream) for _ in commands]

    def close(self):
        subprocess.run(['docker', 'rm', '-fv', self.name], capture_output=True, timeout=30)


def key(message):
    return b'replay:billing:' + hashlib.sha256(message.encode()).hexdigest().encode()


def signed_key(message, timestamp):
    target = '/signed?event=' + message
    digest = base64.b64encode(hashlib.sha256(b'event').digest()).decode()
    claim_input = f'{target}\n{formatdate(timestamp, usegmt=True)}\nSHA-256={digest}'
    return b'replay:billing:signed-post:' + hashlib.sha256(claim_input.encode()).hexdigest().encode()


def wait_replication(store, expected_line):
    deadline = time.monotonic() + 15
    while True:
        info = store.command(b'INFO', b'REPLICATION')
        if expected_line in info.splitlines():
            return
        assert time.monotonic() < deadline, info
        time.sleep(.05)


def wait_replica_fsync(primary):
    # A newly synchronized replica can report link up before its AOF is ready.
    deadline = time.monotonic() + 15
    while True:
        written, acknowledgements = primary.pipeline(
            (b'SET', b'rut:test:replica-ready', b'1', b'EX', b'10'),
            (b'WAITAOF', b'1', b'1', b'1500'))
        assert written == b'OK'
        if acknowledgements == [1, 1]:
            return
        assert time.monotonic() < deadline, acknowledgements
        time.sleep(.05)


@contextmanager
def replicated_stores(args, store_type=DurableStore):
    """Create a private Redis network and wait for each new replica to fsync."""
    network = 'rut-auth-replication-' + uuid.uuid4().hex
    docker = DurableStore.docker
    with ExitStack() as cleanup:
        docker('network', 'create', '--label', 'rut.test.suite=auth-durable-replay', network)
        cleanup.callback(docker, 'network', 'rm', network)

        def node(writer=None):
            store = store_type(args, network=network, replica_of=writer)
            cleanup.callback(store.close)
            if writer:
                wait_replication(store, b'master_link_status:up')
                wait_replica_fsync(writer)
            return store

        yield node


def replicated_recovery(args, source, root):
    rotating = args.rotation or args.signed_rotation
    claim_key = partial(signed_key, timestamp=test_auth_replay.SIGNED_TIME) if args.signed_rotation else key
    current = partial(exchange, key=NEXT_KEY, key_id=NEXT_ID) if rotating else exchange
    if rotating:
        args.current_key, args.previous_key = KEY, ''
        if args.signed_rotation:
            args.current_key_id, args.previous_key_id = 'billing-key', ''
    with replicated_stores(args) as node:
        primary = node()
        replica = node(primary)
        admitted = 'replicated-before-crash'
        uncertain = 'local-only-after-replica-loss'
        with gateway(args, source, primary, root) as port:
            assert exchange(port, admitted) == 204
            assert exchange(port, admitted, h2=True) == 409
            assert replica.command(b'GET', claim_key(admitted)) == b'claimed'
            original_ttl = replica.command(b'PTTL', claim_key(admitted))
            assert 590000 < original_ttl <= 601000
            if rotating:
                # A second gateway rolls forward while the old one is still serving.
                configure_rotation(args, True)
                with gateway(args, source, primary, root) as rolling:
                    assert current(rolling, admitted, h2=True) == 409
                    assert exchange(rolling, 'overlap-old') == 204
                    assert current(rolling, 'overlap-old') == 409
                    with ThreadPoolExecutor(max_workers=2) as pool:
                        old = pool.submit(exchange, port, 'same-event')
                        new = pool.submit(current, rolling, 'same-event', h2=True)
                        assert sorted([old.result(), new.result()]) == [204, 409]
                    assert replica.command(b'GET', claim_key('same-event')) == b'claimed'
                configure_rotation(args, False)
            replica.kill()
            wait_replication(primary, b'connected_slaves:0')
            assert exchange(port, uncertain, h2=True) == 503
            assert primary.command(b'GET', claim_key(uncertain)) == b'claimed'
            assert exchange(port, admitted) == 503

        # Keep the old writer stopped throughout promotion and verification.
        primary.kill()
        replica.start()
        assert replica.command(b'REPLICAOF', b'NO', b'ONE') == b'OK'
        assert replica.command(b'GET', claim_key(admitted)) == b'claimed'
        assert replica.command(b'GET', claim_key(uncertain)) is None
        recovered_ttl = replica.command(b'PTTL', claim_key(admitted))
        assert 0 < recovered_ttl < original_ttl

        with gateway(args, source, replica, root) as port:
            assert current(port, admitted, h2=True) == 503
            if rotating:
                assert exchange(port, 'retired') == 401
            standby = node(replica)
            if rotating:
                assert current(port, 'same-event') == 409
                assert current(port, 'overlap-old', h2=True) == 409
            assert current(port, admitted, h2=True) == 409
            assert 0 < replica.command(b'PTTL', claim_key(admitted)) <= recovered_ttl
            assert current(port, 'after-promotion') == 204
            assert standby.command(b'GET', claim_key('after-promotion')) == b'claimed'
    print('PASS: replica fsync, crash recovery, fenced promotion and restored redundancy')


def cleanup_failure_recovery(args, root):
    # RESET is an unauthenticated recovery command; ordinary ACL denial does
    # not disable it. An isolated instance removes the command at startup.
    store = DurableStore(args, disable_reset=True)
    try:
        with gateway(args, Path(args.source).resolve(), store, root) as port:
            name = 'persisted-before-cleanup-error'
            assert exchange(port, name) == 503
            assert store.command(b'GET', key(name)) == b'claimed'
            ttl = store.command(b'PTTL', key(name))
            store.kill()
            store.start()
            assert store.command(b'GET', key(name)) == b'claimed'
            remaining = store.command(b'PTTL', key(name))
            assert 0 < remaining < ttl
            assert exchange(port, name) == 503  # Cleanup still unavailable.
            assert 0 < store.command(b'PTTL', key(name)) <= remaining
    finally:
        store.close()


def signed_rotation_recovery(args, store, root):
    source = Path(args.source).resolve()
    # The original fixed-key route and the rotating route use the same claim
    # format. Keep the signed timestamp, target and body fixed across both.
    original = source.with_name('signed-request-durable-replay-auth.rut')
    timestamp = int(time.time())
    next_key = 'signed-request-next-fixture-9876543210'
    next_id = 'billing-key-next'
    claim = signed_key('rotation-persisted', timestamp)

    with gateway(args, original, store, root) as port:
        assert exchange(port, 'rotation-persisted', timestamp=timestamp) == 204
        ttl = store.command(b'PTTL', claim)
        assert 590000 < ttl <= 601000

    store.kill()
    store.start()
    assert store.command(b'GET', claim) == b'claimed'
    recovered_ttl = store.command(b'PTTL', claim)
    assert 0 < recovered_ttl < ttl

    args.current_key_id, args.current_key = next_id, next_key
    args.previous_key_id, args.previous_key = 'billing-key', KEY
    with gateway(args, source, store, root) as port:
        assert exchange(port, 'rotation-persisted', timestamp=timestamp,
                        key=next_key, key_id=next_id, h2=True) == 409
        assert exchange(port, 'overlap-old', timestamp=timestamp) == 204
        assert exchange(port, 'overlap-new', timestamp=timestamp,
                        key=next_key, key_id=next_id) == 204

    args.previous_key_id, args.previous_key = '', ''
    with gateway(args, source, store, root) as port:
        assert exchange(port, 'old-retired', timestamp=timestamp) == 401
        assert exchange(port, 'overlap-old', timestamp=timestamp,
                        key=next_key, key_id=next_id, h2=True) == 409
        assert exchange(port, 'old-retired', timestamp=timestamp,
                        key=next_key, key_id=next_id) == 204
    assert 0 < store.command(b'PTTL', claim) <= recovered_ttl
    print('PASS: TLS Redis durable signed-request replay across signing-key rotation and restarts')


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--server', required=True)
    parser.add_argument('--source', required=True)
    parser.add_argument('--testdata', required=True)
    parser.add_argument('--backend', choices=('epoll', 'io_uring'), required=True)
    parser.add_argument('--tls', action='store_true')
    rotation = parser.add_mutually_exclusive_group()
    rotation.add_argument('--rotation', action='store_true')
    rotation.add_argument('--signed-rotation', action='store_true')
    parser.add_argument('--replicated', action='store_true')
    parser.add_argument('--opt', type=int, choices=(0, 2), default=2)
    args = parser.parse_args()
    test_auth_replay.SIGNED = args.signed_rotation
    if args.replicated:
        if not args.tls:
            parser.error('--replicated requires --tls')
        with tempfile.TemporaryDirectory(prefix='rut-auth-replicated-') as directory:
            replicated_recovery(args, Path(args.source).resolve(), Path(directory))
        return
    if args.signed_rotation:
        if not args.tls:
            parser.error('--signed-rotation requires --tls')
    store = DurableStore(args)
    try:
        assert store.command(b'CONFIG', b'GET', b'appendonly') == [b'appendonly', b'yes']
        assert store.command(b'CONFIG', b'GET', b'appendfsync') == [b'appendfsync', b'always']
        assert store.command(b'CONFIG', b'GET', b'maxmemory-policy') == [b'maxmemory-policy', b'noeviction']
        with tempfile.TemporaryDirectory(prefix='rut-auth-durable-') as directory:
            root = Path(directory)
            if args.signed_rotation:
                signed_rotation_recovery(args, store, root)
                return
            if args.rotation:
                assert args.tls
                next_key = 'standard-webhook-next-fixture-9876543210'
                args.current_key = KEY
                args.previous_key = ''
                with gateway(args, Path(args.source).resolve(), store, root) as port:
                    assert exchange(port, 'rotation-persisted', key=KEY) == 204
                    ttl = store.command(b'PTTL', key('rotation-persisted'))
                store.kill()
                store.start()
                assert store.command(b'GET', key('rotation-persisted')) == b'claimed'
                assert 0 < store.command(b'PTTL', key('rotation-persisted')) < ttl
                args.current_key, args.previous_key = next_key, KEY
                with gateway(args, Path(args.source).resolve(), store, root) as port:
                    assert exchange(port, 'rotation-persisted', key=next_key, h2=True) == 409
                    assert exchange(port, 'overlap-old', key=KEY) == 204
                    assert exchange(port, 'overlap-new', key=next_key) == 204
                args.previous_key = ''
                with gateway(args, Path(args.source).resolve(), store, root) as port:
                    assert exchange(port, 'old-retired', key=KEY) == 401
                    assert exchange(port, 'overlap-old', key=next_key) == 409
                    assert exchange(port, 'after-retirement', key=next_key) == 204
                print('PASS: TLS Redis durable replay across signing-key rotation and restarts')
                return
            with gateway(args, Path(args.source).resolve(), store, root) as port:
                assert exchange(port, 'persisted') == 204
                assert exchange(port, 'persisted', h2=True) == 409
                assert store.command(b'GET', key('persisted')) == b'claimed'
                ttl = store.command(b'PTTL', key('persisted'))
                assert 590000 < ttl <= 601000
                with ThreadPoolExecutor(max_workers=8) as pool:
                    results = list(pool.map(lambda _: exchange(port, 'concurrent'), range(12)))
                assert results.count(204) == 1 and results.count(409) == 11, results
                # There is no graceful shutdown or final save. Recovery must use
                # the exact data volume retained by this container's AOF.
                store.kill()
                assert exchange(port, 'persisted') == 503
                assert exchange(port, 'while-down') == 503
                store.start()
                assert store.command(b'GET', key('persisted')) == b'claimed'
                assert 0 < store.command(b'PTTL', key('persisted')) < ttl
                assert exchange(port, 'persisted') == 409
                assert exchange(port, 'concurrent', h2=True) == 409
                assert exchange(port, 'while-down') == 204
            with gateway(args, Path(args.source).resolve(), store, root) as port:
                assert exchange(port, 'persisted') == 409
                assert exchange(port, 'after-both-restarts', h2=True) == 204
                # An applied SET cannot allow if the principal cannot confirm
                # persistence. Restoring the permission reveals the kept claim.
                assert store.command(b'ACL', b'SETUSER', b'gateway', b'-waitaof') == b'OK'
                assert exchange(port, 'denied-barrier') == 503
                assert store.command(b'GET', key('denied-barrier')) == b'claimed'
                assert store.command(b'ACL', b'SETUSER', b'gateway', b'+waitaof') == b'OK'
                assert exchange(port, 'denied-barrier') == 409
                assert store.command(b'CONFIG', b'SET', b'maxmemory', b'1') == b'OK'
                assert exchange(port, 'full-store') == 503
                assert store.command(b'GET', key('full-store')) is None
                assert store.command(b'CONFIG', b'SET', b'maxmemory', b'0') == b'OK'
                assert exchange(port, 'full-store') == 204
                # A fixed endpoint that becomes a read-only replica must fail
                # closed. No stale read can turn a missing claim into admission.
                assert store.command(b'REPLICAOF', b'127.0.0.1', b'1') == b'OK'
                assert exchange(port, 'replica-role') == 503
                assert store.command(b'REPLICAOF', b'NO', b'ONE') == b'OK'
                assert exchange(port, 'replica-role') == 204
                assert store.command(b'CONFIG', b'SET', b'appendonly', b'no') == b'OK'
                assert exchange(port, 'aof-disabled') == 503
                assert store.command(b'GET', key('aof-disabled')) == b'claimed'
                assert exchange(port, 'aof-disabled') == 503
            cleanup_failure_recovery(args, root)
        print('PASS: confirmed local AOF replay, SIGKILL recovery, TTL, concurrency and fail-closed service policy')
    finally:
        store.close()


if __name__ == '__main__':
    main()
