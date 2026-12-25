#!/usr/bin/env python3
"""Check independent local site releases and next-start runtime behavior."""
import argparse
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import select
import subprocess
import sys
import tempfile

from auth_h2_fixture import request


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--server', required=True)
    parser.add_argument('--compiler', required=True)
    parser.add_argument('--config-cli', required=True)
    parser.add_argument('--release-cli', required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        folder = root / 'release'
        folder.mkdir()
        source = folder / 'source.rut'
        manifest = folder / 'release.json'
        stores = {site: root / site for site in ('site-a', 'site-b')}

        def config(site, *args_):
            return json.loads(subprocess.check_output([sys.executable, args.config_cli, '--store',
                str(stores[site]), '--compiler', args.compiler, *args_]))

        def publish(version, release):
            source.write_text('route GET "/version" { return response(200,body:"' + version + '") }\n')
            manifest.write_text(json.dumps({'version': 1, 'release': release,
                'sourceId': hashlib.sha256(source.read_bytes()).hexdigest(), 'targets': list(stores)}))

        def call(site, *args_, code=0):
            result = subprocess.run([sys.executable, args.release_cli, '--release-dir', str(folder),
                '--site', site, '--store', str(stores[site]), '--compiler', args.compiler, *args_],
                capture_output=True)
            assert result.returncode == code, (args_, result.stderr)
            return result.stdout

        def serve(site, backend, value):
            head = config(site, 'head')
            path = config(site, 'path', head['id'])['path']
            child = subprocess.Popen([args.server, '0', path, '--backend', backend, '--opt', '0',
                '--shards', '1', '--no-pin', '--drain', '0', '--h2'], env={}, stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT)
            try:
                output = b''
                for _ in range(45):
                    if select.select([child.stdout], [], [], 1)[0]:
                        output += os.read(child.stdout.fileno(), 4096)
                        match = re.search(rb'Listening on port (\d+) with', output)
                        if match:
                            port = int(match.group(1))
                            break
                    if child.poll() is not None:
                        raise RuntimeError(output.decode(errors='replace'))
                else:
                    raise RuntimeError('startup timed out')
                conn = http.client.HTTPConnection('127.0.0.1', port, timeout=5)
                try:
                    conn.request('GET', '/version')
                    response = conn.getresponse()
                    assert (response.status, response.read()) == (200, value)
                finally:
                    conn.close()
                assert request(port, '/version', []) == (200, value)
            finally:
                child.terminate()
                child.wait(timeout=5)

        for site in stores:
            config(site, 'head')
        publish('v1', 'r1')
        plans = {site: call(site, 'plan') for site in stores}
        plan_files = {site: root / (site + '.json') for site in stores}
        for site in stores:
            plan_files[site].write_bytes(plans[site])
        call('site-b', 'deploy', '--plan', str(plan_files['site-a']), code=3)
        for site in stores:
            receipt = json.loads(call(site, 'deploy', '--plan', str(plan_files[site])))
            assert receipt['site'] == site and receipt['live'] == 'unknown' and receipt['desired']['revision'] == 1
        old_a = config('site-a', 'head')
        serve('site-a', 'epoll', b'v1')
        serve('site-b', 'io_uring', b'v1')
        publish('v2', 'r2')
        for site in stores:
            plan_files[site].write_bytes(call(site, 'plan'))
        source.write_text('tampered')
        call('site-a', 'deploy', '--plan', str(plan_files['site-a']), code=3)
        publish('v2', 'r2')
        assert json.loads(call('site-a', 'deploy', '--plan', str(plan_files['site-a'])))['desired']['revision'] == 2
        # A stale B plan fails independently and leaves A selected.
        config('site-b', 'apply', old_a['id'], '--expect-id', old_a['id'], '--expect-revision', '1')
        saved = config('site-b', 'snapshot', str(source))['id']
        config('site-b', 'apply', saved, '--expect-id', old_a['id'], '--expect-revision', '1')
        call('site-b', 'deploy', '--plan', str(plan_files['site-b']), code=3)
        assert config('site-a', 'head')['revision'] == 2
        serve('site-a', 'epoll', b'v2')
        current = config('site-a', 'head')
        config('site-a', 'rollback', old_a['id'], '--expect-id', current['id'], '--expect-revision', '2')
        serve('site-a', 'epoll', b'v1')
        assert config('site-b', 'head')['id'] == saved
        print('site releases and isolated CAS passed')
    return 0


if __name__ == '__main__':
    sys.exit(main())
