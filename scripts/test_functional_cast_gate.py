#!/usr/bin/env python3
"""Exercise the explicit cast driver's functional-cast migration boundary."""

import argparse
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
MESSAGE = 'narrowing numeric functional casts are prohibited'


def run(command, cwd):
    return subprocess.run(command, cwd=cwd, text=True, capture_output=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('plugin', type=Path)
    parser.add_argument('--clang', default='clang-22')
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='rut-functional-cast-gate-') as tmp:
        root = Path(tmp)
        (root / 'src').mkdir()
        (root / 'build').mkdir()
        (root / 'bench').mkdir()
        (root / 'scripts' / 'clang').mkdir(parents=True)
        (root / 'include').symlink_to(ROOT / 'include', target_is_directory=True)
        shutil.copy2(ROOT / 'scripts' / 'check_u64_to_i64.py', root / 'scripts')
        for pattern in ('*_cases.cc', '*.h'):
            for fixture in (ROOT / 'scripts' / 'clang').glob(pattern):
                shutil.copy2(fixture, root / 'scripts' / 'clang')
        source = root / 'src' / 'probe.cc'
        source.write_text('using I = long long; using U = unsigned;\n'
                          'constexpr I a = 24, b = 8;\n'
                          'constexpr U old_value = U{\n'
                          '    a - b\n'
                          '};\n')
        bench = root / 'bench' / 'probe.cc'
        bench.write_text("using U = unsigned; constexpr U zero = U{'0'};\n")
        commands = [{'directory': str(root), 'file': str(source),
                     'arguments': [args.clang, '-std=c++23', '-c', str(source),
                                   '-o', str(root / 'build' / 'probe.o')]}]
        (root / 'build' / 'compile_commands.json').write_text(json.dumps(commands))
        for command in (['git', 'init', '-q'], ['git', 'add', 'src', 'bench', 'scripts', 'include'],
                        ['git', '-c', 'commit.gpgsign=false', '-c', 'user.name=Gate Probe', '-c', 'user.email=gate@invalid',
                         'commit', '-qm', 'functional baseline']):
            result = run(command, root)
            if result.returncode:
                raise RuntimeError(result.stderr)
        driver = [sys.executable, str(root / 'scripts' / 'check_u64_to_i64.py'),
                  str(root / 'build'), str(args.plugin.resolve()), '--clang', args.clang,
                  '--jobs', '1', '--cast-base', 'HEAD', '--functional-cast-base', 'HEAD',
                  '--strict-bench-casts']
        baseline = run(driver, root)
        if baseline.returncode or f'0 prohibited casts (1 found): {MESSAGE}' not in baseline.stdout:
            raise RuntimeError('existing functional baseline or safe bench literal failed:\n' +
                               baseline.stdout + baseline.stderr)
        source.write_text(source.read_text() + 'U added(I value) { return U(value); }\n')
        changed = run(driver, root)
        if changed.returncode != 1 or f'1 prohibited casts (2 found): {MESSAGE}' not in changed.stdout:
            raise RuntimeError('new functional cast did not fail:\n' + changed.stdout + changed.stderr)
        source.write_text(source.read_text().split('U added')[0])
        source.write_text(source.read_text().replace('    a - b\n', '    a - b + 1\n'))
        span = run(driver, root)
        if span.returncode != 1 or f'1 prohibited casts (1 found): {MESSAGE}' not in span.stdout:
            raise RuntimeError('changed operand inside functional cast did not fail:\n' + span.stdout + span.stderr)
        source.write_text(source.read_text().replace('    a - b + 1\n', '    a - b\n'))
        bench.write_text(bench.read_text() + 'using I = long long; U narrow(I n) { return U(n); }\n')
        strict = run(driver, root)
        if strict.returncode != 1 or f'1 prohibited casts (2 found): {MESSAGE}' not in strict.stdout:
            raise RuntimeError('strict bench cast did not fail:\n' + strict.stdout + strict.stderr)
    print('Functional cast driver selftest passed: baseline, changed cast and operand, strict bench')


if __name__ == '__main__':
    main()
