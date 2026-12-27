#!/usr/bin/env python3
"""Local workspace-scoped management over a trusted static manifest."""
import argparse
import json
import os
import re
from pathlib import Path
import signal
import socket
import stat
import struct
import sys
import time
import uuid

from admin import Admin, Audit, MAX_PACKET, TEAM, private_directory, read_policy
from config import SnapshotStore, StoreError, json_object, secure_file


MAX_MANIFEST = 65536


def checked_path(value):
    if (type(value) is not str or not os.path.isabs(value)
            or os.path.normpath(value) != value or value == '/'):
        raise StoreError('invalid manifest path')
    parts = Path(value).parts[1:]
    fd = os.open('/', os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC)
    ancestors = []
    try:
        info = os.fstat(fd)
        ancestors.append((info.st_dev, info.st_ino))
        for index, part in enumerate(parts):
            next_fd = os.open(part, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
            os.close(fd)
            fd = next_fd
            info = os.fstat(fd)
            if stat.S_ISLNK(info.st_mode):
                raise StoreError('linked manifest path')
            if index < len(parts) - 1 and not stat.S_ISDIR(info.st_mode):
                raise StoreError('invalid manifest path')
            ancestors.append((info.st_dev, info.st_ino))
        return info, tuple(ancestors)
    finally:
        os.close(fd)


def read_manifest(path):
    info, chain = checked_path(path)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    try:
        secure_file(fd)
        if (os.fstat(fd).st_dev, os.fstat(fd).st_ino) != chain[-1] or info.st_size > MAX_MANIFEST:
            raise StoreError('invalid manifest')
        with os.fdopen(fd, 'rb', closefd=False) as stream:
            raw = stream.read(MAX_MANIFEST + 1)
        if len(raw) > MAX_MANIFEST:
            raise StoreError('invalid manifest')
    finally:
        os.close(fd)
    try:
        doc = json.loads(raw, object_pairs_hook=json_object)
    except (ValueError, UnicodeDecodeError, RecursionError) as exc:
        raise StoreError('invalid manifest') from exc
    if (type(doc) is not dict or set(doc) != {'version', 'workspaces'}
            or type(doc['version']) is not int or doc['version'] != 1
            or type(doc['workspaces']) is not list or not 1 <= len(doc['workspaces']) <= 64):
        raise StoreError('invalid manifest')
    paths = [chain]
    names = set()
    result = []
    for item in doc['workspaces']:
        if (type(item) is not dict or set(item) != {'name', 'team', 'store', 'policy', 'audit'}
                or type(item['name']) is not str or not TEAM.fullmatch(item['name'])
                or item['name'] in names or type(item['team']) is not str
                or not TEAM.fullmatch(item['team'])):
            raise StoreError('invalid manifest')
        names.add(item['name'])
        for kind in ('store', 'policy', 'audit'):
            entry, ancestors = checked_path(item[kind])
            if kind == 'store':
                if (not stat.S_ISDIR(entry.st_mode) or entry.st_uid != os.geteuid()
                        or stat.S_IMODE(entry.st_mode) != 0o700):
                    raise StoreError('unsafe workspace store')
            elif (not stat.S_ISREG(entry.st_mode) or entry.st_uid != os.geteuid()
                  or stat.S_IMODE(entry.st_mode) != 0o600 or entry.st_nlink != 1):
                raise StoreError('unsafe workspace file')
            for prior in paths:
                if ancestors[-1] in prior or prior[-1] in ancestors:
                    raise StoreError('overlapping or aliased workspace paths')
            paths.append(ancestors)
        result.append(item)
    return result


def load_catalog(path, instances):
    if (type(path) is not str or '\0' in path or not os.path.isabs(path)
            or os.path.normpath(path) != path or path == '/'):
        raise StoreError('invalid catalog path')
    checked_path(path)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        secure_file(fd)
        with os.fdopen(fd, 'rb', closefd=False) as stream:
            raw = stream.read(MAX_MANIFEST + 1)
    finally:
        os.close(fd)
    if len(raw) > MAX_MANIFEST:
        raise StoreError('invalid catalog')
    try:
        doc = json.loads(raw, object_pairs_hook=json_object)
    except (ValueError, UnicodeDecodeError, RecursionError) as exc:
        raise StoreError('invalid catalog') from exc
    if (type(doc) is not dict or set(doc) != {'version', 'maxAgeSeconds', 'entries'}
            or type(doc['version']) is not int or doc['version'] != 1
            or type(doc['maxAgeSeconds']) is not int or not 1 <= doc['maxAgeSeconds'] <= 86400
            or type(doc['entries']) is not list or len(doc['entries']) > 64):
        raise StoreError('invalid catalog')
    keys = set()
    entries = []
    for item in doc['entries']:
        if (type(item) is not dict or set(item) != {'team', 'workspace', 'environment',
                'cluster', 'apiId', 'apiVersion', 'observation'}):
            raise StoreError('invalid catalog')
        for field in ('team', 'workspace', 'environment', 'cluster', 'apiId', 'apiVersion'):
            if type(item[field]) is not str or not TEAM.fullmatch(item[field]):
                raise StoreError('invalid catalog')
        agent = instances.get(item['workspace'])
        if agent is None or agent.team != item['team']:
            raise StoreError('invalid catalog workspace')
        observation = item['observation']
        if (type(observation) is not str or '\0' in observation or not os.path.isabs(observation)
                or os.path.normpath(observation) != observation or observation == '/'):
            raise StoreError('invalid observation path')
        key = tuple(item[field] for field in ('team', 'workspace', 'environment', 'cluster', 'apiId', 'apiVersion'))
        if key in keys:
            raise StoreError('duplicate catalog entry')
        keys.add(key)
        entries.append(item)
    entries.sort(key=lambda item: tuple(item[field] for field in ('team', 'workspace', 'environment', 'cluster', 'apiId', 'apiVersion')))
    return doc['maxAgeSeconds'], entries


def observation(path, desired, max_age):
    try:
        checked_path(path)
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            secure_file(fd)
            with os.fdopen(fd, 'rb', closefd=False) as stream:
                raw = stream.read(1025)
        finally:
            os.close(fd)
        if len(raw) > 1024:
            return 'unknown', None, None
        doc = json.loads(raw, object_pairs_hook=json_object)
        if (type(doc) is not dict or set(doc) != {'id', 'observedAt'}
                or type(doc['id']) is not str or not re.fullmatch('[0-9a-f]{64}', doc['id'])
                or type(doc['observedAt']) is not int or doc['observedAt'] < 0):
            return 'unknown', None, None
        now = int(time.time())
        if doc['observedAt'] > now:
            return 'unknown', None, None
        if now - doc['observedAt'] > max_age:
            return 'stale', doc['id'], doc['observedAt']
        return ('match' if desired is not None and doc['id'] == desired else 'drift'), doc['id'], doc['observedAt']
    except (OSError, StoreError, ValueError, UnicodeDecodeError, RecursionError):
        return 'unknown', None, None


class Workspaces:
    def __init__(self, manifest, compiler, catalog=None):
        self.instances = {}
        self.resources = []
        self.store_ids = set()
        try:
            for item in read_manifest(manifest):
                self.store_ids.add(checked_path(item['store'])[1][-1])
                policy = read_policy(item['policy'])
                store = SnapshotStore(item['store'], compiler)
                self.resources.append(store)
                audit = Audit(item['audit'])
                self.resources.append(audit)
                self.instances[item['name']] = Admin(store, policy, audit, item['team'], item['name'])
            self.catalog = load_catalog(catalog, self.instances) if catalog else None
        except BaseException:
            self.close()
            raise

    def close(self):
        for resource in reversed(self.resources):
            resource.close()
        self.resources.clear()

    def handle(self, uid, wire, truncated=False):
        if truncated or len(wire) > MAX_PACKET:
            return {'status': 'invalid'}
        try:
            doc = json.loads(wire, object_pairs_hook=json_object)
        except (ValueError, UnicodeDecodeError, RecursionError, StoreError):
            return {'status': 'invalid'}
        if (type(doc) is not dict or type(doc.get('workspace')) is not str
                or not TEAM.fullmatch(doc['workspace'])):
            return {'status': 'invalid'}
        workspace = doc.pop('workspace')
        admin = self.instances.get(workspace)
        if admin is None:
            return {'status': 'denied'}
        if doc.get('action') == 'catalog':
            return self.catalog_request(admin, uid, workspace, doc)
        # The delegated agent authorizes UID and team before reading its store.
        return admin.handle(uid, json.dumps(doc, separators=(',', ':')).encode())

    def catalog_request(self, admin, uid, workspace, doc):
        common = {'uid': uid, 'workspace': workspace, 'team': None, 'action': 'catalog',
                  'requestId': uuid.uuid4().hex, 'eventId': uuid.uuid4().hex,
                  'expectedRevision': None, 'expectedId': None, 'target': None}

        def finish(status, **fields):
            if not admin.record(common, 'result', status):
                return {'status': 'audit-unavailable'}
            return dict(status=status, **fields)

        if (set(doc) != {'action', 'team', 'requestId'} or type(doc['team']) is not str
                or type(doc['requestId']) is not str or not TEAM.fullmatch(doc['team'])
                or not re.fullmatch('[A-Za-z0-9_-]{8,64}', doc['requestId'])):
            return finish('invalid')
        common['team'] = doc['team']
        common['requestId'] = doc['requestId']
        roles = admin.policy.get((uid, doc['team']), set())
        if 'blocked' in roles or not roles:
            return finish('denied')
        if doc['team'] != admin.team or self.catalog is None:
            return finish('unavailable')
        try:
            head = admin.store.head()
        except (OSError, StoreError):
            return finish('store-failure')
        max_age, entries = self.catalog
        rows = []
        for item in entries:
            if item['team'] == doc['team'] and item['workspace'] == workspace:
                row = {field: item[field] for field in ('team', 'workspace', 'environment', 'cluster', 'apiId', 'apiVersion')}
                row['desiredId'] = head['id']
                row['desiredRevision'] = head['revision']
                row['state'], row['observedId'], row['observedAt'] = observation(
                    item['observation'], head['id'], max_age)
                rows.append(row)
        if len(json.dumps({'status': 'ok', 'entries': rows}, separators=(',', ':')).encode()) > 32768:
            return finish('response-too-large')
        return finish('ok', entries=rows)


def serve(args):
    service = Workspaces(args.manifest, args.compiler, args.catalog)
    server = None
    parent = None
    bound = False
    try:
        path = Path(args.socket).absolute()
        _, parent_chain = checked_path(str(path.parent))
        if any(store_id in parent_chain for store_id in service.store_ids):
            raise StoreError('socket overlaps workspace store')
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
                    reply = service.handle(uid, wire, bool(flags & socket.MSG_TRUNC))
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
        service.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('manifest', 'compiler', 'socket'):
        parser.add_argument('--' + name, required=True)
    parser.add_argument('--catalog')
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
