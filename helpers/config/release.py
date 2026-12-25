#!/usr/bin/env python3
"""Plan and apply one trusted local site of an offline source release."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import sys

from config import SnapshotStore, StoreError, checked_id, json_object
from gitops import canonical, checkout_source, compiler_digest, make_plan, read_plan

NAME = re.compile(r'[a-z0-9][a-z0-9-]{0,31}\Z')


def release(directory, site):
    if not NAME.fullmatch(site):
        raise StoreError('invalid site')
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        names = set(os.listdir(fd))
        if names != {'source.rut', 'release.json'}:
            raise StoreError('invalid release directory')
        metadata_fd = os.open('release.json', os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
        try:
            from gitops import checked_read
            raw = checked_read(metadata_fd, 8192)
        finally:
            os.close(metadata_fd)
    finally:
        os.close(fd)
    try:
        obj = json.loads(raw, object_pairs_hook=json_object)
    except (ValueError, UnicodeDecodeError, RecursionError) as exc:
        raise StoreError('invalid release') from exc
    if (type(obj) is not dict or set(obj) != {'version', 'release', 'sourceId', 'targets'}
            or type(obj['version']) is not int or obj['version'] != 1
            or type(obj['release']) is not str or not NAME.fullmatch(obj['release'])
            or type(obj['targets']) is not list or not 1 <= len(obj['targets']) <= 64
            or any(type(value) is not str or not NAME.fullmatch(value) for value in obj['targets'])
            or len(set(obj['targets'])) != len(obj['targets']) or site not in obj['targets']):
        raise StoreError('invalid release')
    checked_id(obj['sourceId'])
    source = checkout_source(directory, 'source.rut')
    if hashlib.sha256(source).hexdigest() != obj['sourceId']:
        raise StoreError('release source mismatch')
    return obj, source


def store_id(store):
    info = os.fstat(store.dirfd)
    return hashlib.sha256(('%d:%d' % (info.st_dev, info.st_ino)).encode()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ('release-dir', 'site', 'store', 'compiler'):
        parser.add_argument('--' + key, required=True)
    parser.add_argument('--opt', choices=('0', '2'), default='0')
    commands = parser.add_subparsers(dest='command', required=True)
    commands.add_parser('plan')
    deploy = commands.add_parser('deploy')
    deploy.add_argument('--plan', required=True)
    args = parser.parse_args()
    store = None
    compiler = None
    try:
        metadata, source = release(args.release_dir, args.site)
        compiler = os.open(args.compiler, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        store = SnapshotStore(args.store, args.compiler, create=False, readonly=True)
        plan = {'version': 1, 'site': args.site, 'release': metadata['release'],
                'sourceId': metadata['sourceId'], 'releaseId': hashlib.sha256(canonical(metadata)).hexdigest(),
                'storeId': store_id(store),
                'sitePlan': make_plan(store, source, compiler, args.opt)}
        if args.command == 'plan':
            sys.stdout.buffer.write(canonical(plan))
            return 0
        if read_plan(args.plan) != canonical(plan):
            raise StoreError('plan does not match site or current inputs')
        store.close()
        store = None
        store = SnapshotStore(args.store, args.compiler, create=False)
        if store_id(store) != plan['storeId']:
            raise StoreError('store changed')
        site_plan = plan['sitePlan']
        if site_plan['changed']:
            saved = store.snapshot(source, opt=args.opt, compiler_fd=compiler)
            if saved['id'] != plan['sourceId'] or compiler_digest(compiler) != site_plan['compilerId']:
                raise StoreError('compiler or source changed')
        head = store.activate(site_plan['candidateId'], {
            'id': site_plan['baseId'], 'revision': site_plan['baseRevision']})
        sys.stdout.buffer.write(canonical({'site': args.site, 'release': metadata['release'],
                                           'desired': head, 'live': 'unknown'}))
        return 0
    except (StoreError, OSError) as exc:
        message = str(exc) if isinstance(exc, StoreError) else 'filesystem operation failed'
        print(json.dumps({'error': message}, separators=(',', ':')), file=sys.stderr)
        return 3
    finally:
        if store is not None:
            store.close()
        if compiler is not None:
            os.close(compiler)


if __name__ == '__main__':
    sys.exit(main())
