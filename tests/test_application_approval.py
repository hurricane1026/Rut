#!/usr/bin/env python3
"""Exercise the fixed approval workflow against the pinned Redis image."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import http.client
import json
import os
from pathlib import Path
import re
import select
import shutil
import socket
import ssl
import subprocess
import sys
import time

from auth_h2_fixture import request
from test_redis_commands import REDIS_IMAGE, packet, read_value


KEY = b'portal:v1:alice:reports'


def command(port, *args):
    with socket.create_connection(('127.0.0.1', port), timeout=2) as connection:
        with connection.makefile('rb') as stream:
            connection.sendall(packet(args))
            return read_value(stream)


def registry():
    return json.dumps({
        'version': 1,
        'consumers': [
            {'id': name, 'enabled': True, 'groups': []}
            for name in ('alice', 'bob', 'mallory')
        ],
        'credentials': [
            {'id': secret, 'consumerId': owner, 'method': 'bearer',
             'secret': secret, 'enabled': True}
            for secret, owner in (
                ('alice-old', 'alice'), ('alice-new', 'alice'),
                ('bob-key', 'bob'), ('mallory-key', 'mallory'))
        ],
    })


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--server', required=True)
    parser.add_argument('--source', required=True)
    parser.add_argument('--fixtures', required=True)
    parser.add_argument('--backend', required=True)
    parser.add_argument('--opt', required=True)
    args = parser.parse_args()
    if not shutil.which('docker') or subprocess.run(
        ['docker', 'image', 'inspect', REDIS_IMAGE], stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL, check=False
    ).returncode:
        print('Pinned Redis image or Docker unavailable')
        return 77
    container = subprocess.check_output([
        'docker', 'create', '--pull=never', '-p', '127.0.0.1::6379',
        REDIS_IMAGE, 'redis-server', '--save', '', '--appendonly', 'no'
    ], text=True).strip()
    process = None
    try:
        subprocess.run(['docker', 'start', container], check=True, stdout=subprocess.DEVNULL)
        port = int(subprocess.check_output(
            ['docker', 'port', container, '6379/tcp'], text=True).strip().split(':')[-1])
        for attempt in range(50):
            try:
                if command(port, b'PING') == b'PONG':
                    break
            except OSError:
                time.sleep(.1)
        else:
            raise RuntimeError('Redis did not start')
        fixtures = Path(args.fixtures)
        cert = str(fixtures / 'localhost_cert.pem')
        key = str(fixtures / 'localhost_key.pem')
        context = ssl.create_default_context(cafile=cert)
        h2_context = ssl.create_default_context(cafile=cert)
        h2_context.set_alpn_protocols(['h2'])
        env = dict(os.environ, AUTH_REGISTRY=registry(), PORTAL_STORE=json.dumps(
            {'address': '127.0.0.1', 'port': port}))
        process = subprocess.Popen([
            args.server, '0', args.source, '--backend', args.backend, '--opt', args.opt,
            '--shards', '2', '--no-pin', '--drain', '0', '--h2', '--tls-cert', cert,
            '--tls-key', key
        ], env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        output = b''
        deadline = time.monotonic() + 50
        while time.monotonic() < deadline:
            if select.select([process.stdout], [], [], 1)[0]:
                output += os.read(process.stdout.fileno(), 4096)
                found = re.search(rb'Listening on port (\d+) with', output)
                if found:
                    server_port = int(found.group(1))
                    break
            if process.poll() is not None:
                raise RuntimeError(output.decode(errors='replace'))
        else:
            raise RuntimeError('Server startup timed out: ' + output.decode(errors='replace'))

        def send(path, identity='alice-old', body=b'', method='POST', use_h2=False):
            headers = {'authorization': 'Bearer ' + identity}
            if use_h2:
                return request(server_port, path, list(headers.items()), body, method,
                               tls_context=h2_context)
            conn = http.client.HTTPSConnection('localhost', server_port, context=context, timeout=5)
            try:
                conn.request(method, path, body, headers)
                reply = conn.getresponse()
                return reply.status, reply.read()
            finally:
                conn.close()

        def op(name, identity='alice-old', use_h2=False, body=b'demo'):
            return send('/applications/' + name, identity, body, use_h2=use_h2)[0]

        for h2 in (False, True):
            assert command(port, b'DEL', KEY) in (0, 1)
            assert send('/applications/status', method='GET', use_h2=h2)[0] == 404
            assert op('register', 'invalid', h2) == 401
            assert op('register', 'mallory-key', h2) == 403
            assert op('register', 'alice-old', h2, b'other') == 422
            assert op('register', 'alice-old', h2) == 204
            assert op('register', 'alice-new', h2) == 409
            assert op('approve', 'bob-key', h2) == 409
            assert op('apply', 'bob-key', h2) == 403
            assert op('apply', 'alice-new', h2) == 204
            assert op('approve', 'alice-old', h2) == 403
            assert send('/reports', use_h2=h2)[0] == 409
            with ThreadPoolExecutor(max_workers=6) as pool:
                outcomes = list(pool.map(lambda _: op('approve', 'bob-key', h2), range(6)))
            assert sorted(outcomes) == [204, 409, 409, 409, 409, 409], outcomes
            status, body = send('/applications/status', 'bob-key', method='GET', use_h2=h2)
            assert status == 200 and json.loads(body) == {'state': 'approve'}
            for identity in ('alice-old', 'alice-new', 'alice-old'):
                status, body = send('/reports', identity, use_h2=h2)
                assert status == 200 and json.loads(body) == {'orders': 12}
            assert command(port, b'HLEN', KEY) == 2
            assert send('/reports', 'bob-key', use_h2=h2)[0] == 403
            assert send('/reports?x=1', use_h2=h2)[0] == 400
            assert op('revoke', 'bob-key', h2) == 204
            assert send('/reports', use_h2=h2)[0] == 409
            assert op('approve', 'bob-key', h2) == 409
            assert command(port, b'DEL', KEY) == 1
            assert op('register', use_h2=h2) == 204
            assert op('apply', use_h2=h2) == 204
            assert op('deny', 'bob-key', h2) == 204
            assert send('/reports', use_h2=h2)[0] == 409
            assert op('approve', 'bob-key', h2) == 409
            assert send('/applications/status', 'mallory-key', method='GET', use_h2=h2)[0] == 403
            assert command(port, b'HSET', KEY, b'app', b'other') == 0
            assert send('/applications/status', method='GET', use_h2=h2)[0] == 503
            assert send('/reports', use_h2=h2)[0] == 503
            assert op('approve', 'bob-key', h2) == 503
        subprocess.run(['docker', 'stop', '-t', '0', container], check=True,
                       stdout=subprocess.DEVNULL)
        assert send('/applications/status', method='GET')[0] == 503
        assert send('/reports')[0] == 503
        print('approval workflow passed for HTTP/1.1 and HTTP/2')
        return 0
    finally:
        if process is not None:
            process.terminate()
            process.wait(timeout=5)
        subprocess.run(['docker', 'rm', '-fv', container], check=False,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


if __name__ == '__main__':
    sys.exit(main())
