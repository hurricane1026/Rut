#!/usr/bin/env python3
"""Exercise snapshot integrity, optimistic updates and actual Rut startup."""
import argparse
from concurrent.futures import ThreadPoolExecutor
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
    parser.add_argument('--cli', required=True)
    parser.add_argument('--backend', required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        store = root / 'store'
        prefix = [sys.executable, args.cli, '--store', str(store),
                  '--compiler', args.compiler]

        def run(*arguments, ok=True):
            result = subprocess.run(prefix + list(arguments), capture_output=True, text=True)
            assert (result.returncode == 0) == ok, (arguments, result.stdout, result.stderr)
            assert 'sensitive-marker' not in result.stdout + result.stderr
            return json.loads(result.stdout if ok else result.stderr)

        def save(version):
            source = root / (version + '.rut')
            source.write_text('route GET "/version" { return response(200, body:"' + version + '") }\n')
            return run('snapshot', str(source))['id']

        def activate(action, candidate, old, ok=True):
            return run(action, candidate, '--expect-id', old['id'] or 'none',
                       '--expect-revision', str(old['revision']), ok=ok)

        def serve(snapshot_id, expected):
            source = run('path', snapshot_id)['path']
            process = subprocess.Popen([
                args.server, '0', source, '--backend', args.backend, '--opt', '0',
                '--shards', '1', '--no-pin', '--drain', '0', '--h2'
            ], env={}, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            try:
                output = b''
                for _ in range(50):
                    if select.select([process.stdout], [], [], 1)[0]:
                        output += os.read(process.stdout.fileno(), 4096)
                        match = re.search(rb'Listening on port (\d+) with', output)
                        if match:
                            port = int(match.group(1))
                            break
                    if process.poll() is not None:
                        raise RuntimeError(output.decode(errors='replace'))
                else:
                    raise RuntimeError('server did not start')
                conn = http.client.HTTPConnection('127.0.0.1', port, timeout=5)
                try:
                    conn.request('GET', '/version')
                    reply = conn.getresponse()
                    assert (reply.status, reply.read()) == (200, expected.encode())
                finally:
                    conn.close()
                assert request(port, '/version', []) == (200, expected.encode())
            finally:
                process.terminate()
                process.wait(timeout=5)

        assert run('head') == {'id': None, 'revision': 0}
        v1, v2, v3 = (save('v1'), save('v2'), save('v3'))
        assert sorted(run('list')['ids']) == sorted((v1, v2, v3))
        first = activate('apply', v1, {'id': None, 'revision': 0})
        assert first == {'id': v1, 'revision': 1}
        assert activate('apply', v1, first) == first
        plan = run('plan', v2)
        assert plan['base'] == first and plan['candidate'] == v2 and plan['changed']
        assert plan['summary']['added_lines'] == plan['summary']['removed_lines'] == 1
        serve(v1, 'v1')
        second = activate('apply', v2, first)
        assert second == {'id': v2, 'revision': 2}
        serve(v2, 'v2')
        third = activate('rollback', v1, second)
        assert third == {'id': v1, 'revision': 3}
        activate('apply', v3, first, ok=False)
        activate('rollback', v2, first, ok=False)
        activate('rollback', '0' * 64, third, ok=False)
        assert run('head') == third
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(lambda candidate: subprocess.run(
                prefix + ['apply', candidate, '--expect-id', v1, '--expect-revision', '3'],
                capture_output=True, text=True), (v2, v3)))
        assert sorted(result.returncode for result in results) == [0, 1]
        assert run('head')['revision'] == 4
        # A fake trusted compiler proves the child environment is empty and
        # neither compiler stream is forwarded to the caller.
        fake = root / 'compiler'
        fake.write_text('#!/bin/sh\n[ -z "${CONFIG_TEST_SECRET+x}" ] || exit 1\nprintf sensitive-marker\nprintf sensitive-marker >&2\n')
        fake.chmod(0o700)
        clean_env = dict(os.environ, CONFIG_TEST_SECRET='present')
        probe = subprocess.run([
            sys.executable, args.cli, '--store', str(root / 'probe'), '--compiler', str(fake),
            'snapshot', str(root / 'v1.rut')
        ], env=clean_env, capture_output=True, text=True)
        assert probe.returncode == 0 and 'sensitive-marker' not in probe.stdout + probe.stderr
        for content in (b'route GET', b'import "x"\n', b'env("KEY")\n',
                        b'sensitive-marker\0', b'x' * 65537, b'\xff'):
            source = root / 'invalid.rut'
            source.write_bytes(content)
            run('snapshot', str(source), ok=False)
        source = root / 'invalid.rut'
        source.unlink()
        source.symlink_to(root / 'v1.rut')
        run('snapshot', str(source), ok=False)
        source.unlink()
        os.mkfifo(source)
        run('snapshot', str(source), ok=False)
        source.unlink()
        os.link(root / 'v1.rut', source)
        run('snapshot', str(source), ok=False)
        source.unlink()
        target = store / (v1 + '.rut')
        target.chmod(0o644)
        run('path', v1, ok=False)
        target.chmod(0o600)
        target.write_bytes(b'tampered')
        run('path', v1, ok=False)
        target.unlink()
        target.symlink_to(root / 'v1.rut')
        run('path', v1, ok=False)
        target.unlink()
        os.mkfifo(target)
        run('path', v1, ok=False)
        target.unlink()
        os.link(root / 'v1.rut', target)
        target.chmod(0o600)
        run('path', v1, ok=False)
        target.unlink()
        (store / 'HEAD.json').chmod(0o644)
        run('head', ok=False)
        (store / 'HEAD.json').chmod(0o600)
        (store / 'HEAD.json').write_text('{"id":null,"revision":1,"revision":2}')
        run('head', ok=False)
        print('snapshot integrity and next-start behavior passed')
    return 0


if __name__ == '__main__':
    sys.exit(main())
