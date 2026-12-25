#!/usr/bin/env python3
"""Verify offline GitOps plans and next-start deployment without remotes."""
import argparse
import errno
import hashlib
import json
import os
import shutil
from pathlib import Path
import subprocess
import sys
import tempfile


def test_checkout_source_without_noatime(checkout, source):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'helpers' / 'config'))
    import gitops

    original_open = os.open
    opened_source = []

    def guarded_open(path, flags, mode=0o777, *, dir_fd=None):
        if path == 'config.rut':
            # Model the EPERM behavior of O_NOATIME for a readable file owned
            # by another user, and verify the dirfd-relative source open.
            assert dir_fd is not None
            os.fstat(dir_fd)
            assert not flags & getattr(os, 'O_NOATIME', 0)
            opened_source.append(flags)
        return original_open(path, flags, mode, dir_fd=dir_fd)

    os.open = guarded_open
    try:
        assert gitops.checkout_source(str(checkout), 'config.rut') == source.read_bytes()
    finally:
        os.open = original_open
    assert len(opened_source) == 1

    def denied_open(path, flags, mode=0o777, *, dir_fd=None):
        if path == 'config.rut':
            raise PermissionError(errno.EACCES, 'permission denied', path)
        return original_open(path, flags, mode, dir_fd=dir_fd)

    os.open = denied_open
    try:
        try:
            gitops.checkout_source(str(checkout), 'config.rut')
        except PermissionError:
            pass
        else:
            raise AssertionError('checkout source permission failure was ignored')
    finally:
        os.open = original_open


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--compiler', required=True)
    parser.add_argument('--config-cli', required=True)
    parser.add_argument('--gitops-cli', required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        checkout = root / 'checkout'
        checkout.mkdir()
        subprocess.run(['git', '-c', 'init.templateDir=', 'init', '-q', str(checkout)], check=True)
        source = checkout / 'config.rut'
        source.write_text('route GET "/v" { return response(200,body:"one") }\n')
        test_checkout_source_without_noatime(checkout, source)
        subprocess.run(['git', '-C', str(checkout), 'add', 'config.rut'], check=True)
        subprocess.run(['git', '-C', str(checkout), '-c', 'user.name=Test',
                        '-c', 'user.email=test@example.invalid', '-c', 'core.hooksPath=/dev/null',
                        'commit', '-q', '-m', 'fixture'], check=True)
        compiler = root / 'compiler'
        shutil.copyfile(args.compiler, compiler)
        compiler.chmod(0o700)
        store = root / 'store'
        config = [sys.executable, args.config_cli, '--store', str(store),
                  '--compiler', args.compiler]
        base = [sys.executable, args.gitops_cli, '--store', str(store),
                '--compiler', str(compiler), '--checkout', str(checkout),
                '--file', 'config.rut', '--opt', '0']
        subprocess.run(config + ['head'], capture_output=True, check=True)

        def call(arguments, code=0):
            result = subprocess.run(base + arguments, capture_output=True)
            assert result.returncode == code, (arguments, result.returncode, result.stderr)
            assert b'sensitive-marker' not in result.stdout + result.stderr
            return result

        def store_view():
            return {p.name: (p.stat().st_mode, p.stat().st_size, p.stat().st_mtime_ns,
                             p.read_bytes()) for p in store.iterdir()}

        before = store_view()
        plan = call(['plan']).stdout
        assert plan == call(['plan']).stdout == call(['check'], 2).stdout
        assert store_view() == before
        parsed = json.loads(plan)
        assert plan == (json.dumps(parsed, sort_keys=True, separators=(',', ':')) + '\n').encode()
        assert parsed['version'] == 1 and parsed['baseId'] is None and parsed['baseRevision'] == 0
        assert parsed['changed'] and parsed['opt'] == 0
        assert parsed['candidateId'] == hashlib.sha256(source.read_bytes()).hexdigest()
        assert parsed['compilerId'] == hashlib.sha256(compiler.read_bytes()).hexdigest()
        approved = root / 'approved.json'
        approved.write_bytes(plan)
        original_compiler = compiler.read_bytes()
        compiler.write_bytes(original_compiler + b'\x00')
        call(['deploy', '--plan', str(approved)], 3)
        assert store_view() == before
        compiler.write_bytes(original_compiler)
        deployed = json.loads(call(['deploy', '--plan', str(approved)]).stdout)
        assert deployed == {'id': parsed['candidateId'], 'revision': 1}
        current = call(['check']).stdout
        assert not json.loads(current)['changed']
        approved.write_bytes(current)
        assert json.loads(call(['deploy', '--plan', str(approved)]).stdout) == deployed
        assert json.loads(call(['deploy', '--plan', str(approved)]).stdout) == deployed

        source.write_text('route GET "/v" { return response(200,body:"two") }\n')
        before = store_view()
        call(['deploy', '--plan', str(approved)], 3)
        assert store_view() == before
        drift = call(['check'], 2).stdout
        approved.write_bytes(drift)
        source.write_text('route GET "/v" { return response(200,body:"three") }\n')
        call(['deploy', '--plan', str(approved)], 3)
        assert store_view() == before
        source.write_text('route GET sensitive-marker')
        call(['plan'], 3)
        call(['check'], 3)
        assert store_view() == before
        source.write_text('route GET "/v" { return response(200,body:"two") }\n')
        assert call(['plan']).stdout == drift
        approved.write_bytes(drift + b' ')
        call(['deploy', '--plan', str(approved)], 3)
        assert store_view() == before
        approved.write_bytes(drift)
        updated = json.loads(call(['deploy', '--plan', str(approved)]).stdout)
        assert updated['revision'] == 2 and updated['id'] != deployed['id']
        # A restored ID still has a newer revision, so a saved old plan is stale.
        subprocess.run(config + ['rollback', deployed['id'], '--expect-id', updated['id'],
                                 '--expect-revision', '2'], capture_output=True, check=True)
        call(['deploy', '--plan', str(approved)], 3)
        assert json.loads(subprocess.check_output(config + ['head']))['revision'] == 3
        opt2 = base[:-1] + ['2']
        opt2_plan = subprocess.check_output(opt2 + ['plan'])
        assert json.loads(opt2_plan)['opt'] == 2
        approved.write_bytes(opt2_plan)
        opt2_result = json.loads(subprocess.check_output(opt2 + ['deploy', '--plan', str(approved)]))
        assert opt2_result['revision'] == 4 and opt2_result['id'] == updated['id']
        source.unlink()
        source.symlink_to(root / 'approved.json')
        call(['plan'], 3)
        source.unlink()
        os.mkfifo(source)
        call(['plan'], 3)
        # The plan never creates a missing target or lock.
        source.unlink()
        source.write_text('route GET "/v" { return 204 }\n')
        missing = root / 'missing'
        result = subprocess.run([sys.executable, args.gitops_cli, '--store', str(missing),
                                 '--compiler', args.compiler, '--checkout', str(checkout),
                                 '--file', 'config.rut', 'plan'], capture_output=True)
        assert result.returncode == 3 and not missing.exists()
        print('offline plans and CAS deployment passed')
    return 0


if __name__ == '__main__':
    sys.exit(main())
