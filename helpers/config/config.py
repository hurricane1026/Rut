#!/usr/bin/env python3
"""Private, next-start Rut source snapshots with optimistic concurrency."""
import argparse
import contextlib
from collections import Counter
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile


MAX_SOURCE = 65536
MAX_REVISION = (1 << 63) - 1
ID_PATTERN = re.compile(r'[0-9a-f]{64}\Z')
FORBIDDEN = re.compile(rb'\b(?:import|env)\b')


class StoreError(Exception):
    pass


def checked_id(value):
    if not isinstance(value, str) or not ID_PATTERN.fullmatch(value):
        raise StoreError('invalid snapshot id')
    return value


def source_check(data):
    if not 0 < len(data) <= MAX_SOURCE or b'\0' in data or FORBIDDEN.search(data):
        raise StoreError('source outside supported profile')
    try:
        data.decode('utf-8')
    except UnicodeDecodeError as exc:
        raise StoreError('source is not UTF-8') from exc


def secure_file(fd):
    info = os.fstat(fd)
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
            or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o600):
        raise StoreError('unsafe store file')
    return info


def json_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise StoreError('duplicate JSON key')
        result[key] = value
    return result


class SnapshotStore:
    """Store operations for other local tools. The directory is caller-owned."""

    def __init__(self, directory, compiler, *, create=True, readonly=False):
        self.directory = Path(directory).absolute()
        self.compiler = str(Path(compiler).absolute())
        self.readonly = readonly
        if create:
            try:
                os.mkdir(self.directory, 0o700)
            except FileExistsError:
                pass
        self.dirfd = os.open(self.directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        info = os.fstat(self.dirfd)
        if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
            os.close(self.dirfd)
            raise StoreError('unsafe store directory')

    def close(self):
        os.close(self.dirfd)

    @contextlib.contextmanager
    def lock(self, *, shared=False):
        flags = os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
        if shared:
            flags |= os.O_RDONLY | os.O_NOATIME
        else:
            if self.readonly:
                raise StoreError('read-only store')
            flags |= os.O_RDWR | os.O_CREAT
        fd = os.open('lock', flags, 0o600, dir_fd=self.dirfd)
        try:
            secure_file(fd)
            fcntl.flock(fd, fcntl.LOCK_SH if shared else fcntl.LOCK_EX)
            yield
        finally:
            os.close(fd)

    def read_file(self, name, limit):
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
        if self.readonly:
            flags |= os.O_NOATIME
        fd = os.open(name, flags, dir_fd=self.dirfd)
        try:
            info = secure_file(fd)
            if info.st_size > limit:
                raise StoreError('store file too large')
            with os.fdopen(fd, 'rb', closefd=False) as stream:
                data = stream.read(limit + 1)
            if len(data) > limit:
                raise StoreError('store file too large')
            return data
        finally:
            os.close(fd)

    def current(self):
        try:
            raw = self.read_file('HEAD.json', 512)
        except FileNotFoundError:
            return {'id': None, 'revision': 0}
        try:
            value = json.loads(raw, object_pairs_hook=json_object)
        except (ValueError, UnicodeDecodeError) as exc:
            raise StoreError('invalid HEAD') from exc
        if (not isinstance(value, dict) or set(value) != {'id', 'revision'}
                or type(value['revision']) is not int
                or not 1 <= value['revision'] <= MAX_REVISION):
            raise StoreError('invalid HEAD')
        checked_id(value['id'])
        self.read_snapshot(value['id'])
        return value

    def read_snapshot(self, snapshot_id):
        checked_id(snapshot_id)
        data = self.read_file(snapshot_id + '.rut', MAX_SOURCE)
        source_check(data)
        if hashlib.sha256(data).hexdigest() != snapshot_id:
            raise StoreError('snapshot digest mismatch')
        return data

    def seal(self, name, data):
        fd, temporary = tempfile.mkstemp(prefix='.tmp-', dir=self.directory)
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, 'wb') as stream:
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, name, dst_dir_fd=self.dirfd)
            os.fsync(self.dirfd)
        finally:
            if os.path.exists(temporary):
                os.unlink(temporary)

    def snapshot(self, data, *, opt='0', compiler_fd=None):
        if self.readonly or opt not in ('0', '2'):
            raise StoreError('invalid snapshot operation')
        source_check(data)
        with tempfile.TemporaryDirectory(prefix='.compile-', dir=self.directory) as temp:
            source = Path(temp) / 'main.rut'
            fd = os.open(source, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, 'wb') as stream:
                stream.write(data)
            try:
                result = subprocess.run(
                    [self.compiler if compiler_fd is None else '/proc/self/fd/' + str(compiler_fd),
                     str(source), opt], env={}, pass_fds=() if compiler_fd is None else (compiler_fd,),
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30, check=False)
            except (OSError, subprocess.TimeoutExpired) as exc:
                raise StoreError('compiler unavailable or timed out') from exc
            if result.returncode != 0:
                raise StoreError('compiler rejected source')
        snapshot_id = hashlib.sha256(data).hexdigest()
        with self.lock():
            try:
                existing = self.read_snapshot(snapshot_id)
                if existing != data:
                    raise StoreError('snapshot collision')
            except FileNotFoundError:
                self.seal(snapshot_id + '.rut', data)
        return {'id': snapshot_id}

    def head(self):
        with self.lock():
            return self.current()

    def plan_data_unlocked(self, candidate):
        source_check(candidate)
        current = self.current()
        base = self.read_snapshot(current['id']) if current['id'] is not None else b''
        old_lines = Counter(base.splitlines())
        new_lines = Counter(candidate.splitlines())
        summary = {
            'base_bytes': len(base), 'candidate_bytes': len(candidate),
            'base_lines': sum(old_lines.values()), 'candidate_lines': sum(new_lines.values()),
            'added_lines': sum((new_lines - old_lines).values()),
            'removed_lines': sum((old_lines - new_lines).values()),
        }
        candidate_id = hashlib.sha256(candidate).hexdigest()
        return {'base': current, 'candidate': candidate_id,
                'changed': current['id'] != candidate_id, 'summary': summary}

    def plan(self, snapshot_id):
        with self.lock():
            return self.plan_data_unlocked(self.read_snapshot(snapshot_id))

    def plan_data(self, candidate):
        """Compare checked source with HEAD without creating any store files."""
        with self.lock(shared=True):
            return self.plan_data_unlocked(candidate)

    def activate(self, snapshot_id, expected):
        checked_id(snapshot_id)
        if (not isinstance(expected, dict) or set(expected) != {'id', 'revision'}
                or type(expected['revision']) is not int
                or not 0 <= expected['revision'] <= MAX_REVISION):
            raise StoreError('invalid expected head')
        if expected['revision'] == 0:
            if expected['id'] is not None:
                raise StoreError('invalid expected head')
        else:
            checked_id(expected['id'])
        with self.lock():
            current = self.current()
            if current != expected:
                raise StoreError('stale expected head')
            self.read_snapshot(snapshot_id)
            if snapshot_id != current['id']:
                if current['revision'] == MAX_REVISION:
                    raise StoreError('revision exhausted')
                current = {'id': snapshot_id, 'revision': current['revision'] + 1}
                self.seal('HEAD.json', (json.dumps(current, separators=(',', ':')) + '\n').encode())
            return current

    def snapshots(self):
        with self.lock():
            self.current()
            names = [name for name in os.listdir(self.dirfd) if name.endswith('.rut')]
            ids = sorted(checked_id(name[:-4]) for name in names)
            for snapshot_id in ids:
                self.read_snapshot(snapshot_id)
            return {'ids': ids}

    def path(self, snapshot_id):
        with self.lock():
            self.read_snapshot(snapshot_id)
            return {'path': str(self.directory / (snapshot_id + '.rut'))}


def read_source(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > MAX_SOURCE:
            raise StoreError('unsafe source file')
        with os.fdopen(fd, 'rb', closefd=False) as stream:
            data = stream.read(MAX_SOURCE + 1)
        source_check(data)
        return data
    finally:
        os.close(fd)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--store', required=True)
    parser.add_argument('--compiler', required=True)
    commands = parser.add_subparsers(dest='command', required=True)
    snapshot = commands.add_parser('snapshot')
    snapshot.add_argument('source')
    commands.add_parser('head')
    commands.add_parser('list')
    for name in ('plan', 'path', 'apply', 'rollback'):
        command = commands.add_parser(name)
        command.add_argument('id')
        if name in ('apply', 'rollback'):
            command.add_argument('--expect-id', required=True)
            command.add_argument('--expect-revision', required=True, type=int)
    args = parser.parse_args()
    store = None
    try:
        store = SnapshotStore(args.store, args.compiler)
        if args.command == 'snapshot':
            result = store.snapshot(read_source(args.source))
        elif args.command == 'head':
            result = store.head()
        elif args.command == 'list':
            result = store.snapshots()
        elif args.command == 'plan':
            result = store.plan(args.id)
        elif args.command == 'path':
            result = store.path(args.id)
        else:
            expected_id = None if args.expect_id == 'none' else checked_id(args.expect_id)
            if not 0 <= args.expect_revision <= MAX_REVISION:
                raise StoreError('invalid revision')
            result = store.activate(args.id, {'id': expected_id, 'revision': args.expect_revision})
        print(json.dumps(result, separators=(',', ':')))
        return 0
    except (StoreError, OSError) as exc:
        message = str(exc) if isinstance(exc, StoreError) else 'filesystem operation failed'
        print(json.dumps({'error': message}), file=sys.stderr)
        return 1
    finally:
        if store is not None:
            store.close()


if __name__ == '__main__':
    sys.exit(main())
