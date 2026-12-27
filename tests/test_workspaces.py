#!/usr/bin/env python3
"""Verify isolated workspace stores and separate running Rut processes."""
import argparse
import http.client
import json
import os
from pathlib import Path
import re
import select
import socket
import subprocess
import sys
import tempfile
import time

from auth_h2_fixture import request


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--server', required=True)
    parser.add_argument('--compiler', required=True)
    parser.add_argument('--config-cli', required=True)
    parser.add_argument('--workspace-cli', required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        uid = os.getuid()
        manifest = root / 'manifest.json'
        socket_path = root / 'manager.sock'
        entries = []
        ids = {}

        def config(name, *operation):
            return json.loads(subprocess.check_output([
                sys.executable, args.config_cli, '--store', str(root / name / 'store'),
                '--compiler', args.compiler, *operation]))

        for name in ('red', 'blue'):
            folder = root / name
            folder.mkdir(mode=0o700)
            policy = folder / 'policy.json'
            policy.write_text(json.dumps({'version': 1, 'rules': [
                {'uid': uid, 'team': name, 'roles': ['release']},
                {'uid': uid, 'team': 'denied', 'roles': ['blocked', 'release']},
            ]}))
            policy.chmod(0o600)
            audit = folder / 'audit.jsonl'
            audit.write_bytes(b'')
            audit.chmod(0o600)
            entries.append({'name': name, 'team': name, 'store': str(folder / 'store'),
                            'policy': str(policy), 'audit': str(audit)})
            for version in ('one', 'two'):
                source = folder / (version + '.rut')
                source.write_text('route GET "/catalog" { return response(200,body:"'
                                  + name + '-' + version + '") }\n')
                ids[(name, version)] = config(name, 'snapshot', str(source))['id']
            config(name, 'apply', ids[(name, 'one')], '--expect-id', 'none', '--expect-revision', '0')
        manifest.write_text(json.dumps({'version': 1, 'workspaces': entries}))
        manifest.chmod(0o600)
        catalog = root / 'catalog.json'
        observations = []
        catalog_entries = []
        for environment, cluster, mode in (('dev', 'east', 'match'), ('prod', 'east', 'drift'),
                                            ('prod', 'west', 'stale'), ('prod', 'missing', 'unknown'),
                                            ('test', 'future', 'future'), ('test', 'invalid', 'invalid')):
            path = root / (environment + '-' + cluster + '.json')
            if mode != 'unknown':
                path.write_text(json.dumps({'id': ids[('red', 'one')] if mode != 'drift' else 'a' * 64,
                                            'observedAt': int(time.time()) + (600 if mode == 'future' else -600 if mode == 'stale' else 0)}))
                if mode == 'invalid':
                    path.write_text('invalid')
                path.chmod(0o600)
            observations.append(path)
            catalog_entries.append({'team': 'red', 'workspace': 'red', 'environment': environment,
                                    'cluster': cluster, 'apiId': 'orders', 'apiVersion': 'v1',
                                    'observation': str(path)})
        dynamic_parent = root / 'dynamic' / 'nested'
        dynamic_observation = dynamic_parent / 'observation.json'
        catalog_entries.append({'team': 'red', 'workspace': 'red', 'environment': 'test',
                                'cluster': 'later', 'apiId': 'orders', 'apiVersion': 'v1',
                                'observation': str(dynamic_observation)})
        catalog.write_text(json.dumps({'version': 1, 'maxAgeSeconds': 300, 'entries': catalog_entries}))
        catalog.chmod(0o600)
        base = [sys.executable, args.workspace_cli, '--manifest', str(manifest),
                '--compiler', args.compiler, '--socket', str(socket_path), '--catalog', str(catalog)]
        process = subprocess.Popen(base, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                   env=dict(os.environ, PYTHONDONTWRITEBYTECODE='1'))
        servers = []
        try:
            ready = process.stdout.readline()
            assert ready == b'{"status":"ready"}\n', (ready, process.stderr.read())

            def send(doc):
                with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as conn:
                    conn.settimeout(4)
                    conn.connect(str(socket_path))
                    conn.sendall(json.dumps(doc).encode())
                    return json.loads(conn.recv(32768))

            def show(workspace, team=None):
                return send({'action': 'show', 'workspace': workspace, 'team': team or workspace,
                             'requestId': 'show0001'})

            def change(workspace, target, head, request_id):
                return send({'action': 'select', 'workspace': workspace, 'team': workspace,
                             'requestId': request_id, 'target': target,
                             'expectedId': head['id'], 'expectedRevision': head['revision']})

            red, blue = show('red'), show('blue')
            query = {'action': 'catalog', 'workspace': 'red', 'team': 'red', 'requestId': 'catalog01'}
            response = send(query)
            assert response['status'] == 'ok'
            rows = response['entries']
            assert [row['state'] for row in rows] == ['match', 'drift', 'unknown', 'stale', 'unknown', 'unknown', 'unknown']
            assert rows[0]['observedId'] == ids[('red', 'one')] and type(rows[0]['observedAt']) is int
            assert rows[2]['observedId'] is None and rows[2]['observedAt'] is None
            assert rows[3]['observedId'] == ids[('red', 'one')] and type(rows[3]['observedAt']) is int
            assert all(row['observedId'] is None and row['observedAt'] is None for row in rows[4:])
            assert all(row['apiId'] == 'orders' and row['desiredRevision'] == 1 for row in rows)
            assert str(root) not in json.dumps(response)

            # Known malformed catalog requests are audited once with safe fields.
            invalid_catalog_requests = [
                {'action': 'catalog'},
                {'action': 'catalog', 'team': 'red', 'requestId': 'malformed01', 'secret': '/etc/passwd'},
                {'action': 'catalog', 'team': 'not a team', 'requestId': 'bad id'},
            ]
            audit_path = root / 'red' / 'audit.jsonl'
            for malformed in invalid_catalog_requests:
                before = audit_path.read_text().splitlines()
                response = send(dict(malformed, workspace='red'))
                after = audit_path.read_text().splitlines()
                assert response == {'status': 'invalid'}
                assert len(after) == len(before) + 1
                row = json.loads(after[-1])
                assert row['phase'] == 'result' and row['status'] == 'invalid'
                assert row['workspace'] == 'red' and row['team'] is None
                assert row['action'] == 'catalog' and row['requestId'] not in ('malformed01', 'bad id')
                assert 'secret' not in row and '/etc/passwd' not in json.dumps(row)

            # A missing nested parent is unknown at startup, then observed after creation.
            later = next(row for row in rows if row['cluster'] == 'later')
            assert later['state'] == 'unknown' and later['observedId'] is None and later['observedAt'] is None
            dynamic_parent.mkdir(parents=True)
            dynamic_observation.write_text(json.dumps({'id': ids[('red', 'one')], 'observedAt': int(time.time())}))
            dynamic_observation.chmod(0o600)
            later_rows = send(query)['entries']
            assert next(row for row in later_rows if row['cluster'] == 'later')['state'] == 'match'
            linked_parent = root / 'linked-parent'
            linked_parent.mkdir()
            (linked_parent / dynamic_observation.name).write_text(dynamic_observation.read_text())
            dynamic_observation.unlink()
            dynamic_parent.rmdir()
            (root / 'dynamic').rmdir()
            (root / 'dynamic').mkdir()
            dynamic_parent.symlink_to(linked_parent, target_is_directory=True)
            later_rows = send(query)['entries']
            later = next(row for row in later_rows if row['cluster'] == 'later')
            assert later['state'] == 'unknown' and later['observedId'] is None and later['observedAt'] is None
            dynamic_parent.unlink()
            (linked_parent / dynamic_observation.name).unlink()
            linked_parent.rmdir()
            (root / 'dynamic').rmdir()
            (root / 'dynamic').write_text('not a directory')
            later_rows = send(query)['entries']
            later = next(row for row in later_rows if row['cluster'] == 'later')
            assert later['state'] == 'unknown' and later['observedId'] is None and later['observedAt'] is None
            assert send(dict(query, team='blue'))['status'] == 'denied'
            assert send(dict(query, workspace='unknown'))['status'] == 'denied'
            assert red == {'status': 'ok', 'id': ids[('red', 'one')], 'revision': 1}
            assert blue == {'status': 'ok', 'id': ids[('blue', 'one')], 'revision': 1}
            assert show('red', 'blue')['status'] == 'denied'
            assert show('blue', 'red')['status'] == 'denied'
            assert show('blue', 'denied')['status'] == 'denied'
            assert show('unknown', 'red')['status'] == 'denied'
            assert send({'action': 'show', 'workspace': 'red', 'team': 'red',
                         'requestId': 'extra001', 'path': '/etc/passwd'})['status'] == 'invalid'
            blue_head = root / 'blue' / 'store' / 'HEAD.json'
            blue_head.chmod(0o644)
            assert show('blue', 'red')['status'] == 'denied'
            assert show('blue')['status'] == 'store-failure'
            blue_head.chmod(0o600)
            red2 = change('red', ids[('red', 'two')], red, 'redtwo01')
            assert red2 == {'status': 'selected-for-next-start', 'id': ids[('red', 'two')], 'revision': 2}
            assert show('blue') == blue
            assert change('red', ids[('blue', 'two')], red2, 'cross001')['status'] == 'invalid-snapshot'

            def start_rut(name, backend):
                head = show(name)
                path = config(name, 'path', head['id'])['path']
                child = subprocess.Popen([
                    args.server, '0', path, '--backend', backend, '--opt', '0',
                    '--shards', '1', '--no-pin', '--drain', '0', '--h2'
                ], env={}, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
                servers.append(child)
                output = b''
                for _ in range(45):
                    if select.select([child.stdout], [], [], 1)[0]:
                        output += os.read(child.stdout.fileno(), 4096)
                        found = re.search(rb'Listening on port (\d+) with', output)
                        if found:
                            return int(found.group(1))
                    if child.poll() is not None:
                        raise RuntimeError(output.decode(errors='replace'))
                raise RuntimeError('Rut startup timed out')

            def verify(port, value):
                conn = http.client.HTTPConnection('127.0.0.1', port, timeout=5)
                try:
                    conn.request('GET', '/catalog')
                    response = conn.getresponse()
                    assert (response.status, response.read()) == (200, value)
                finally:
                    conn.close()
                assert request(port, '/catalog', []) == (200, value)

            red_port = start_rut('red', 'epoll')
            blue_port = start_rut('blue', 'io_uring')
            assert red_port != blue_port
            verify(red_port, b'red-two')
            verify(blue_port, b'blue-one')
            rolled = change('red', ids[('red', 'one')], red2, 'rollback1')
            assert rolled == {'status': 'selected-for-next-start', 'id': ids[('red', 'one')], 'revision': 3}
            assert show('blue') == blue
            verify(red_port, b'red-two')
            verify(blue_port, b'blue-one')
            new_red_port = start_rut('red', 'epoll')
            verify(new_red_port, b'red-one')
            assert change('red', ids[('red', 'two')], red, 'stale001')['status'] == 'conflict'
            assert show('blue') == blue
        finally:
            for server in servers:
                server.terminate()
                server.wait(timeout=5)
            process.terminate()
            assert process.wait(timeout=5) == 0
        red_rows = [json.loads(line) for line in (root / 'red' / 'audit.jsonl').read_text().splitlines()]
        blue_rows = [json.loads(line) for line in (root / 'blue' / 'audit.jsonl').read_text().splitlines()]
        assert all(row['workspace'] == 'red' for row in red_rows)
        assert all(row['workspace'] == 'blue' for row in blue_rows)
        assert any(row['phase'] == 'intent' and row['requestId'] == 'redtwo01' for row in red_rows)
        assert not any(row['requestId'] == 'redtwo01' for row in blue_rows)

        # Audit failure is scoped to the affected workspace agent.
        sys.path.insert(0, str(Path(args.workspace_cli).absolute().parent))
        from workspaces import Workspaces
        local = Workspaces(str(manifest), args.compiler)
        try:
            def fail_audit(_row):
                raise OSError('injected audit failure')

            local.instances['red'].audit.append = fail_audit
            catalog_query = {'action': 'catalog', 'team': 'red', 'workspace': 'red',
                             'requestId': 'auditcat1'}
            assert local.handle(uid, json.dumps(catalog_query).encode())['status'] == 'audit-unavailable'
            query = {'action': 'show', 'team': 'red', 'workspace': 'red', 'requestId': 'audit001'}
            assert local.handle(uid, json.dumps(query).encode())['status'] == 'audit-unavailable'
            query.update(team='blue', workspace='blue', requestId='audit002')
            assert local.handle(uid, json.dumps(query).encode())['status'] == 'ok'
        finally:
            local.close()

        def reject(items):
            manifest.write_text(json.dumps({'version': 1, 'workspaces': items}))
            result = subprocess.run(base, capture_output=True, timeout=5)
            assert result.returncode == 1 and not socket_path.exists(), result.stderr

        overlap = [dict(entry) for entry in entries]
        overlap[1]['store'] = overlap[0]['store']
        reject(overlap)
        overlap = [dict(entry) for entry in entries]
        overlap[1]['audit'] = str(root / 'red' / 'store' / 'lock')
        reject(overlap)
        alias = root / 'alias'
        alias.symlink_to(root / 'red', target_is_directory=True)
        linked = [dict(entry) for entry in entries]
        linked[0]['store'] = str(alias / 'store')
        reject(linked)
        hardlink = root / 'policy-hardlink'
        os.link(entries[0]['policy'], hardlink)
        linked = [dict(entry) for entry in entries]
        linked[0]['policy'] = str(hardlink)
        reject(linked)
        hardlink.unlink()
        manifest.write_text(json.dumps({'version': 1, 'workspaces': entries}))
        catalog.write_text(json.dumps({'version': 1, 'maxAgeSeconds': 300,
                                       'entries': catalog_entries + [catalog_entries[0]]}))
        assert subprocess.run(base, capture_output=True, timeout=5).returncode == 1
        catalog.write_text(json.dumps({'version': 1, 'maxAgeSeconds': 300, 'entries': catalog_entries}))
        inside = root / 'red' / 'store' / 'manager.sock'
        overlapping_socket = base.copy()
        overlapping_socket[overlapping_socket.index('--socket') + 1] = str(inside)
        assert subprocess.run(overlapping_socket, capture_output=True, timeout=5).returncode == 1
        assert not inside.exists()
        print('workspace authorization, isolation and runtime startup passed')
    return 0


if __name__ == '__main__':
    sys.exit(main())
