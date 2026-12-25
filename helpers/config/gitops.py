#!/usr/bin/env python3
"""Produce and apply canonical offline plans for a trusted Rut checkout."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile

from config import MAX_SOURCE, SnapshotStore, StoreError, source_check


MAX_COMPILER = 512 * 1024 * 1024


def canonical(value):
    return (json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True) + '\n').encode()


def checked_read(fd, limit):
    info = os.fstat(fd)
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > limit:
        raise StoreError('unsafe input file')
    with os.fdopen(os.dup(fd), 'rb') as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise StoreError('input file too large')
    return data


def checkout_source(directory, relative):
    path = Path(relative)
    if path.is_absolute() or not path.parts or any(part in ('.', '..') for part in path.parts):
        raise StoreError('invalid checkout path')
    directory_fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        for part in path.parts[:-1]:
            next_fd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                              dir_fd=directory_fd)
            os.close(directory_fd)
            directory_fd = next_fd
        # Checkout files may be owned by another user. O_NOATIME then fails
        # with EPERM even when the file is readable, so ordinary source reads
        # intentionally allow atime updates.
        fd = os.open(path.parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC |
                     os.O_NONBLOCK, dir_fd=directory_fd)
        try:
            data = checked_read(fd, MAX_SOURCE)
        finally:
            os.close(fd)
    finally:
        os.close(directory_fd)
    source_check(data)
    return data


def compiler_digest(fd):
    info = os.fstat(fd)
    if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= MAX_COMPILER:
        raise StoreError('invalid compiler')
    digest = hashlib.sha256()
    offset = 0
    while offset < info.st_size:
        block = os.pread(fd, min(1024 * 1024, info.st_size - offset), offset)
        if not block:
            raise StoreError('compiler changed')
        digest.update(block)
        offset += len(block)
    if os.fstat(fd).st_size != info.st_size:
        raise StoreError('compiler changed')
    return digest.hexdigest()


def compile_source(data, compiler_fd, opt):
    with tempfile.TemporaryDirectory(prefix='rut-gitops-', dir='/tmp') as directory:
        source = Path(directory) / 'main.rut'
        fd = os.open(source, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, 'wb') as stream:
            stream.write(data)
        try:
            result = subprocess.run(['/proc/self/fd/' + str(compiler_fd), str(source), opt],
                                    env={}, pass_fds=(compiler_fd,), stdout=subprocess.DEVNULL,
                                    stderr=subprocess.DEVNULL, timeout=30, check=False)
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise StoreError('compiler unavailable or timed out') from exc
        if result.returncode:
            raise StoreError('compiler rejected source')


def make_plan(store, source, compiler_fd, opt):
    compiler_id = compiler_digest(compiler_fd)
    compile_source(source, compiler_fd, opt)
    if compiler_digest(compiler_fd) != compiler_id:
        raise StoreError('compiler changed')
    compared = store.plan_data(source)
    return {'version': 1, 'baseRevision': compared['base']['revision'],
            'baseId': compared['base']['id'], 'candidateId': compared['candidate'],
            'compilerId': compiler_id, 'opt': int(opt), 'changed': compared['changed'],
            'summary': compared['summary']}


def read_plan(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    try:
        return checked_read(fd, 4096)
    finally:
        os.close(fd)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--store', required=True)
    parser.add_argument('--compiler', required=True)
    parser.add_argument('--checkout', required=True)
    parser.add_argument('--file', required=True)
    parser.add_argument('--opt', choices=('0', '2'), default='0')
    commands = parser.add_subparsers(dest='command', required=True)
    commands.add_parser('plan')
    commands.add_parser('check')
    deploy = commands.add_parser('deploy')
    deploy.add_argument('--plan', required=True)
    args = parser.parse_args()
    compiler_fd = None
    store = None
    try:
        compiler_fd = os.open(args.compiler, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
        source = checkout_source(args.checkout, args.file)
        store = SnapshotStore(args.store, args.compiler, create=False, readonly=True)
        plan = make_plan(store, source, compiler_fd, args.opt)
        if args.command in ('plan', 'check'):
            sys.stdout.buffer.write(canonical(plan))
            return 2 if args.command == 'check' and plan['changed'] else 0
        if read_plan(args.plan) != canonical(plan):
            raise StoreError('plan does not match current inputs')
        store.close()
        store = None
        store = SnapshotStore(args.store, args.compiler, create=False)
        if plan['changed']:
            candidate = store.snapshot(source, opt=args.opt, compiler_fd=compiler_fd)
            if candidate['id'] != plan['candidateId'] or compiler_digest(compiler_fd) != plan['compilerId']:
                raise StoreError('compiler or candidate changed')
        result = store.activate(plan['candidateId'], {
            'id': plan['baseId'], 'revision': plan['baseRevision']})
        sys.stdout.buffer.write(canonical(result))
        return 0
    except (StoreError, OSError) as exc:
        message = str(exc) if isinstance(exc, StoreError) else 'filesystem operation failed'
        print(json.dumps({'error': message}, separators=(',', ':')), file=sys.stderr)
        return 3
    finally:
        if store is not None:
            store.close()
        if compiler_fd is not None:
            os.close(compiler_fd)


if __name__ == '__main__':
    sys.exit(main())
