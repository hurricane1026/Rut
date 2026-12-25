#!/usr/bin/env python3
"""Test UID-scoped administration and durable audit over real Unix sockets."""
import argparse
import json
import os
from pathlib import Path
import resource
import socket
import subprocess
import sys
import tempfile


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--compiler', required=True)
    parser.add_argument('--config-cli', required=True)
    parser.add_argument('--admin-cli', required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        store = root / 'store'
        config = [sys.executable, args.config_cli, '--store', str(store), '--compiler', args.compiler]

        def command(*arguments):
            return json.loads(subprocess.check_output(config + list(arguments)))

        sources = []
        for n in (1, 2):
            source = root / ('source%d.rut' % n)
            source.write_text('route GET "/v" { return %d }\n' % (200 + n))
            sources.append(command('snapshot', str(source))['id'])
        v1, v2 = sources
        first = command('apply', v1, '--expect-id', 'none', '--expect-revision', '0')
        second = command('apply', v2, '--expect-id', v1, '--expect-revision', '1')
        assert first['revision'] == 1 and second['revision'] == 2
        policy = root / 'policy.json'
        sock = root / 'admin.sock'
        audit = root / 'audit.jsonl'
        uid = os.getuid()

        def policy_file(red_roles):
            policy.write_text(json.dumps({'version': 1, 'rules': [
                {'uid': uid, 'team': 'red', 'roles': red_roles},
                {'uid': uid, 'team': 'blue', 'roles': ['reader']},
                {'uid': uid, 'team': 'black', 'roles': ['release']},
                {'uid': uid, 'team': 'black', 'roles': ['blocked']},
                {'uid': uid + 1, 'team': 'other', 'roles': ['release']},
            ]}))
            policy.chmod(0o600)

        def start(audit_path, limit=False):
            def limited():
                resource.setrlimit(resource.RLIMIT_FSIZE, (0, 0))
            process = subprocess.Popen([
                sys.executable, args.admin_cli, '--store', str(store), '--compiler', args.compiler,
                '--policy', str(policy), '--audit', str(audit_path), '--socket', str(sock),
                '--team', 'red'
            ], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                env=dict(os.environ, PYTHONDONTWRITEBYTECODE='1'),
                preexec_fn=limited if limit else None)
            ready = process.stdout.readline()
            assert ready == b'{"status":"ready"}\n', (ready, process.stderr.read())
            return process

        def stop(process):
            process.terminate()
            assert process.wait(timeout=5) == 0
            assert not sock.exists()

        def send(doc):
            wire = doc if isinstance(doc, bytes) else json.dumps(doc).encode()
            with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as client:
                client.settimeout(3)
                client.connect(str(sock))
                client.sendall(wire)
                return json.loads(client.recv(4096))

        def show(team='red', request='show0001'):
            return {'action': 'show', 'team': team, 'requestId': request}

        def select(target, previous, request):
            return {'action': 'select', 'team': 'red', 'requestId': request,
                    'target': target, 'expectedId': previous['id'],
                    'expectedRevision': previous['revision']}

        policy_file(['release'])
        process = start(audit)
        try:
            assert send(show()) == {'status': 'ok', **second}
            assert send(show('black'))['status'] == 'denied'
            assert send(show('other'))['status'] == 'denied'
            assert send(show('blue'))['status'] == 'unavailable'
            for extra in ({'uid': uid}, {'path': '/etc/passwd'}, {'compiler': '/bin/x'},
                          {'source': 'route GET'}, {'actor': uid + 1}):
                assert send(dict(show(), **extra))['status'] == 'invalid'
            assert send(b'{"action":"show","action":"select"}')['status'] == 'invalid'
            assert send(b'x' * 5000)['status'] == 'invalid'
            assert send(b'[' * 1024 + b']' * 1024)['status'] == 'invalid'
            assert send(select('a' * 64, second, 'missing01'))['status'] == 'invalid-snapshot'
            assert command('head') == second
            request = select(v1, second, 'select001')
            third = send(request)
            assert third == {'status': 'selected-for-next-start', 'id': v1, 'revision': 3}
            assert send(request)['status'] == 'conflict'
            fourth = send(select(v2, third, 'rollback1'))
            assert fourth == {'status': 'selected-for-next-start', 'id': v2, 'revision': 4}
            assert command('head') == {'id': v2, 'revision': 4}
        finally:
            stop(process)
        rows = [json.loads(line) for line in audit.read_text().splitlines()]
        assert all(row['uid'] == uid for row in rows)
        pair = [row for row in rows if row['requestId'] == 'select001']
        assert [row['phase'] for row in pair] == ['intent', 'result', 'result']
        assert pair[0]['eventId'] == pair[1]['eventId'] != pair[2]['eventId']
        assert pair[0]['target'] == v1 and pair[0]['expectedId'] == v2
        assert pair[0]['expectedRevision'] == 2 and pair[1]['status'] == 'selected-for-next-start'
        policy_file(['reader'])
        process = start(audit)
        try:
            assert send(show())['status'] == 'ok'
            assert send(select(v1, fourth, 'reader001'))['status'] == 'denied'
        finally:
            stop(process)
        assert command('head') == {'id': v2, 'revision': 4}
        policy_file(['release'])
        process = start(root / 'failed-audit.jsonl', limit=True)
        try:
            assert send(select(v1, fourth, 'failure01'))['status'] == 'audit-unavailable'
            assert command('head') == {'id': v2, 'revision': 4}
            assert send(show())['status'] == 'audit-unavailable'
        finally:
            stop(process)
        def failed_start(audit_path):
            return subprocess.run([
                sys.executable, args.admin_cli, '--store', str(store), '--compiler', args.compiler,
                '--policy', str(policy), '--audit', str(audit_path), '--socket', str(sock),
                '--team', 'red'
            ], capture_output=True, timeout=5)

        policy.chmod(0o644)
        assert failed_start(audit).returncode == 1 and not sock.exists()
        policy.chmod(0o600)
        partial = root / 'partial.jsonl'
        partial.write_bytes(b'{"phase":"intent"')
        partial.chmod(0o600)
        assert failed_start(partial).returncode == 1 and not sock.exists()
        # The mutation can commit while the result record fails. Report the
        # audit failure, retain the durable intent, and stop further actions.
        sys.path.insert(0, str(Path(args.admin_cli).absolute().parent))
        from admin import Admin
        from config import SnapshotStore

        class FailingResult:
            def __init__(self):
                self.rows = []

            def append(self, row):
                if self.rows:
                    raise OSError('injected failure')
                self.rows.append(row)

        local_store = SnapshotStore(store, args.compiler)
        try:
            failing = FailingResult()
            local_admin = Admin(local_store, {(uid, 'red'): {'release'}}, failing, 'red')
            request = select(v1, fourth, 'resultfail1')
            assert local_admin.handle(uid, json.dumps(request).encode())['status'] == 'audit-unavailable'
            assert command('head') == {'id': v1, 'revision': 5}
            assert len(failing.rows) == 1 and failing.rows[0]['phase'] == 'intent'
            assert local_admin.handle(uid, json.dumps(show()).encode())['status'] == 'audit-unavailable'
        finally:
            local_store.close()
        print('peer credentials, authorization, audit and rollback passed')
    return 0


if __name__ == '__main__':
    sys.exit(main())
