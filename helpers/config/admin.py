#!/usr/bin/env python3
"""Local UID-authenticated next-start snapshot administration."""
import argparse
import json
import os
from pathlib import Path
import re
import signal
import socket
import stat
import struct
import sys
import uuid

from config import MAX_REVISION, SnapshotStore, StoreError, checked_id, json_object, secure_file


MAX_PACKET = 2048
TEAM = re.compile(r'[a-z][a-z0-9-]{0,31}\Z')
REQUEST = re.compile(r'[A-Za-z0-9_-]{8,64}\Z')
ROLES = {'reader', 'release', 'blocked'}


def private_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    info = os.fstat(fd)
    if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) & 0o022:
        os.close(fd)
        raise StoreError('unsafe parent directory')
    return fd


def read_policy(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    try:
        info = secure_file(fd)
        if info.st_size > 65536:
            raise StoreError('policy too large')
        with os.fdopen(fd, 'rb', closefd=False) as stream:
            raw = stream.read(65537)
        if len(raw) > 65536:
            raise StoreError('policy too large')
    finally:
        os.close(fd)
    try:
        doc = json.loads(raw, object_pairs_hook=json_object)
    except (ValueError, UnicodeDecodeError, RecursionError) as exc:
        raise StoreError('invalid policy') from exc
    if (type(doc) is not dict or set(doc) != {'version', 'rules'}
            or type(doc['version']) is not int or doc['version'] != 1
            or type(doc['rules']) is not list or len(doc['rules']) > 1024):
        raise StoreError('invalid policy')
    policy = {}
    for rule in doc['rules']:
        if (type(rule) is not dict or set(rule) != {'uid', 'team', 'roles'}
                or type(rule['uid']) is not int or not 0 <= rule['uid'] <= 4294967295
                or type(rule['team']) is not str or not TEAM.fullmatch(rule['team'])
                or type(rule['roles']) is not list or not rule['roles']
                or any(type(role) is not str or role not in ROLES for role in rule['roles'])):
            raise StoreError('invalid policy')
        policy.setdefault((rule['uid'], rule['team']), set()).update(rule['roles'])
    return policy


class Audit:
    def __init__(self, path):
        path = Path(path).absolute()
        parent = private_directory(path.parent)
        try:
            flags = os.O_RDWR | os.O_APPEND | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
            try:
                fd = os.open(path.name, flags | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=parent)
                created = True
            except FileExistsError:
                fd = os.open(path.name, flags, dir_fd=parent)
                created = False
            try:
                info = secure_file(fd)
                if info.st_size and os.pread(fd, 1, info.st_size - 1) != b'\n':
                    raise StoreError('incomplete audit record')
                if created:
                    os.fsync(fd)
                    os.fsync(parent)
            except BaseException:
                os.close(fd)
                raise
            self.fd = fd
        finally:
            os.close(parent)

    def append(self, row):
        import fcntl
        wire = (json.dumps(row, sort_keys=True, separators=(',', ':')) + '\n').encode()
        fcntl.flock(self.fd, fcntl.LOCK_EX)
        try:
            offset = 0
            while offset < len(wire):
                written = os.write(self.fd, wire[offset:])
                if written <= 0:
                    raise OSError('audit write failed')
                offset += written
            os.fsync(self.fd)
        finally:
            fcntl.flock(self.fd, fcntl.LOCK_UN)

    def close(self):
        os.close(self.fd)


def parse_request(wire):
    try:
        doc = json.loads(wire, object_pairs_hook=json_object)
    except (ValueError, UnicodeDecodeError, RecursionError) as exc:
        raise StoreError('invalid request') from exc
    if type(doc) is not dict:
        raise StoreError('invalid request')
    action = doc.get('action')
    expected = {'action', 'team', 'requestId'}
    if action == 'select':
        expected |= {'target', 'expectedId', 'expectedRevision'}
    if (set(doc) != expected or action not in ('show', 'select')
            or type(doc['team']) is not str or not TEAM.fullmatch(doc['team'])
            or type(doc['requestId']) is not str or not REQUEST.fullmatch(doc['requestId'])):
        raise StoreError('invalid request')
    if action == 'select':
        checked_id(doc['target'])
        revision = doc['expectedRevision']
        if type(revision) is not int or not 0 <= revision <= MAX_REVISION:
            raise StoreError('invalid request')
        if revision == 0:
            if doc['expectedId'] is not None:
                raise StoreError('invalid request')
        else:
            checked_id(doc['expectedId'])
    return doc


class Admin:
    def __init__(self, store, policy, audit, team, workspace=None):
        self.store = store
        self.policy = policy
        self.audit = audit
        self.team = team
        self.workspace = workspace
        self.healthy = True

    def record(self, row, phase, status):
        if not self.healthy:
            return False
        try:
            self.audit.append(dict(row, phase=phase, status=status))
            return True
        except OSError:
            self.healthy = False
            return False

    def handle(self, uid, wire, truncated=False):
        common = {'uid': uid, 'eventId': uuid.uuid4().hex, 'requestId': uuid.uuid4().hex, 'team': None,
                  'action': None, 'expectedRevision': None, 'expectedId': None, 'target': None}
        if self.workspace is not None:
            common['workspace'] = self.workspace

        def finish(status, **fields):
            if not self.record(common, 'result', status):
                return {'status': 'audit-unavailable'}
            return dict(status=status, **fields)

        if truncated or len(wire) > MAX_PACKET:
            return finish('invalid')
        try:
            doc = parse_request(wire)
        except (StoreError, KeyError, TypeError):
            return finish('invalid')
        common.update(requestId=doc['requestId'], team=doc['team'], action=doc['action'])
        if doc['action'] == 'select':
            common.update(expectedRevision=doc['expectedRevision'], expectedId=doc['expectedId'],
                          target=doc['target'])
        roles = self.policy.get((uid, doc['team']), set())
        if 'blocked' in roles or not roles or (doc['action'] == 'select' and 'release' not in roles):
            return finish('denied')
        if doc['team'] != self.team:
            return finish('unavailable')
        try:
            if doc['action'] == 'show':
                return finish('ok', **self.store.head())
            expected = {'id': doc['expectedId'], 'revision': doc['expectedRevision']}
            with self.store.lock():
                current = self.store.current()
                if current != expected:
                    return finish('conflict')
                self.store.read_snapshot(doc['target'])
        except FileNotFoundError:
            return finish('invalid-snapshot')
        except (StoreError, OSError):
            return finish('store-failure')
        if not self.record(common, 'intent', 'pending'):
            return {'status': 'audit-unavailable'}
        try:
            new = self.store.activate(doc['target'], expected)
        except StoreError as exc:
            return finish('conflict' if str(exc) == 'stale expected head' else 'store-failure')
        except OSError:
            return finish('store-failure')
        return finish('selected-for-next-start', **new)


def serve(args):
    if not TEAM.fullmatch(args.team):
        raise StoreError('invalid team')
    policy = read_policy(args.policy)
    store = SnapshotStore(args.store, args.compiler)
    audit = None
    server = None
    parent = None
    bound = False
    try:
        audit = Audit(args.audit)
        admin = Admin(store, policy, audit, args.team)
        path = Path(args.socket).absolute()
        parent = private_directory(path.parent)
        server = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        server.bind(str(path))
        bound = True
        os.chmod(path, int(args.socket_mode, 8), follow_symlinks=False)
        server.listen(32)
        print('{"status":"ready"}', flush=True)
        while True:
            conn, _ = server.accept()
            with conn:
                conn.settimeout(2)
                try:
                    _, uid, _ = struct.unpack('iII', conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
                    wire, _, flags, _ = conn.recvmsg(MAX_PACKET + 1)
                    reply = admin.handle(uid, wire, bool(flags & socket.MSG_TRUNC))
                    conn.sendall(json.dumps(reply, separators=(',', ':')).encode())
                except (OSError, TimeoutError):
                    continue
    finally:
        if server is not None:
            server.close()
        if bound:
            os.unlink(path.name, dir_fd=parent)
        if parent is not None:
            os.close(parent)
        if audit is not None:
            audit.close()
        store.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('store', 'compiler', 'policy', 'audit', 'socket', 'team'):
        parser.add_argument('--' + name, required=True)
    parser.add_argument('--socket-mode', choices=('0600', '0660'), default='0600')
    args = parser.parse_args()
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    try:
        serve(args)
        return 0
    except (StoreError, OSError) as exc:
        message = str(exc) if isinstance(exc, StoreError) else 'service operation failed'
        print(json.dumps({'error': message}), file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
