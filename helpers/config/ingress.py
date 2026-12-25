#!/usr/bin/env python3
"""Render a narrow, offline Kubernetes Ingress profile as Rut source."""
import argparse
import ipaddress
import json
import os
import re
import stat
import sys

from config import StoreError, json_object, source_check

NAME = re.compile(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z')
PATH = re.compile(r'/[a-z0-9-]+(?:/[a-z0-9-]+)*\Z')


def closed(value, *keys):
    if type(value) is not dict or set(value) != set(keys):
        raise StoreError('unsupported object')


def name(value):
    if type(value) is not str or not NAME.fullmatch(value):
        raise StoreError('invalid name')
    return value


def port(value):
    if type(value) is not int or not 1 <= value <= 65535:
        raise StoreError('invalid port')
    return value


def read_json(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size > 65536:
            raise StoreError('invalid input file')
        with os.fdopen(fd, 'rb', closefd=False) as stream:
            raw = stream.read(65537)
        if len(raw) > 65536:
            raise StoreError('input too large')
        try:
            return json.loads(raw, object_pairs_hook=json_object)
        except (ValueError, UnicodeDecodeError, RecursionError) as exc:
            raise StoreError('invalid JSON') from exc
    finally:
        os.close(fd)


def translate(obj, table, class_name, namespace):
    name(class_name)
    name(namespace)
    closed(table, 'version', 'backends')
    if type(table['version']) is not int or table['version'] != 1 or type(table['backends']) is not list or not 1 <= len(table['backends']) <= 128:
        raise StoreError('invalid backend table')
    targets = {}
    for entry in table['backends']:
        closed(entry, 'namespace', 'service', 'port', 'address', 'targetPort')
        key = (name(entry['namespace']), name(entry['service']), port(entry['port']))
        if type(entry['address']) is not str:
            raise StoreError('invalid address')
        try:
            address = str(ipaddress.IPv4Address(entry['address']))
        except ipaddress.AddressValueError as exc:
            raise StoreError('invalid address') from exc
        if key in targets:
            raise StoreError('duplicate backend')
        targets[key] = (address, port(entry['targetPort']))
    closed(obj, 'apiVersion', 'kind', 'metadata', 'spec')
    if obj['apiVersion'] != 'networking.k8s.io/v1' or obj['kind'] != 'Ingress':
        raise StoreError('invalid ingress type')
    meta = obj['metadata']
    closed(meta, 'name', 'namespace')
    name(meta['name'])
    if name(meta['namespace']) != namespace:
        raise StoreError('namespace mismatch')
    spec = obj['spec']
    closed(spec, 'ingressClassName', 'rules')
    if spec['ingressClassName'] != class_name or type(spec['rules']) is not list or len(spec['rules']) != 1:
        raise StoreError('invalid ingress class or rules')
    rule = spec['rules'][0]
    closed(rule, 'http')
    closed(rule['http'], 'paths')
    paths = rule['http']['paths']
    if type(paths) is not list or not 1 <= len(paths) <= 12:
        raise StoreError('invalid paths')
    routes = {}
    for row in paths:
        closed(row, 'path', 'pathType', 'backend')
        path = row['path']
        if (type(path) is not str or len(path) > 48 or not PATH.fullmatch(path)
                or row['pathType'] != 'Prefix' or path in routes):
            raise StoreError('invalid path')
        closed(row['backend'], 'service')
        service = row['backend']['service']
        closed(service, 'name', 'port')
        closed(service['port'], 'number')
        key = (namespace, name(service['name']), port(service['port']['number']))
        if key not in targets:
            raise StoreError('unknown backend')
        routes[path] = targets[key]
    lines = []
    for index, path in enumerate(sorted(routes, key=lambda value: (-len(value), value))):
        address, target_port = routes[path]
        lines.append(f'upstream svc{index} at "{address}:{target_port}"')
        lines.append(f'route "{path}" {{ return forward(svc{index}, load_balance: .roundRobin) }}')
    lines.append('route "/" { return 404 }')
    output = ('\n'.join(lines) + '\n').encode()
    source_check(output)
    return output


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ('ingress', 'backends', 'class-name', 'namespace'):
        parser.add_argument('--' + key, required=True)
    args = parser.parse_args()
    try:
        output = translate(read_json(args.ingress), read_json(args.backends), args.class_name, args.namespace)
        sys.stdout.buffer.write(output)
        return 0
    except (StoreError, OSError) as exc:
        message = str(exc) if isinstance(exc, StoreError) else 'input unavailable'
        print(json.dumps({'error': message}), file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
