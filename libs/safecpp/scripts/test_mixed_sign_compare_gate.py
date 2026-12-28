#!/usr/bin/env python3
"""Exercise --mixed-sign-compare-base enforcement through the real driver."""
import argparse
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

SAFECPP_ROOT = Path(__file__).resolve().parents[1]
ROOT = (SAFECPP_ROOT.parents[1] if SAFECPP_ROOT.name == 'safecpp' and SAFECPP_ROOT.parent.name == 'libs'
        else SAFECPP_ROOT / 'tests' / 'compat')
MESSAGE = 'mixed signed and unsigned integer comparison; align operand types or widen via range_int'


def run(command, *, cwd):
    return subprocess.run(command, cwd=cwd, text=True, capture_output=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('plugin', type=Path)
    parser.add_argument('--clang', default='clang-23')
    args = parser.parse_args()
    plugin = args.plugin.resolve()
    with tempfile.TemporaryDirectory(prefix='rut-mixed-sign-compare-gate-') as tmp:
        root = Path(tmp)
        (root / 'src').mkdir()
        (root / 'build').mkdir()
        (root / 'scripts' / 'clang').mkdir(parents=True)
        (root / 'include').symlink_to(ROOT / 'include', target_is_directory=True)
        (root / 'libs').mkdir(exist_ok=True)
        (root / 'libs' / 'safecpp').symlink_to(SAFECPP_ROOT, target_is_directory=True)
        shutil.copy2(SAFECPP_ROOT / 'scripts' / 'check_ast_gates.py', root / 'scripts' / 'check_u64_to_i64.py')
        for pattern in ('*_cases.cc', '*.h'):
            for fixture in (SAFECPP_ROOT / 'clang' / 'fixtures').glob(pattern):
                shutil.copy2(fixture, root / 'scripts' / 'clang')
        source = root / 'src' / 'probe.cc'
        baseline_prefix = (
            '#include "rut/common/range_int.h"\n'
            'using WireLen = rut::u32;  // RUT_32BIT: PROTOCOL test fixture\n'
            '[[nodiscard]] bool legacy_compare(rut::i64 a, rut::u32 b) { return a < b; }\n'
        )
        source.write_text(baseline_prefix)
        commands = [{
            'directory': str(root),
            'file': str(source),
            'arguments': [args.clang, '-std=c++23', '-I' + str(root / 'include'), '-I' + str(SAFECPP_ROOT / 'include'),
                          '-c', str(source), '-o', str(root / 'build' / 'probe.o')],
        }]
        (root / 'build' / 'compile_commands.json').write_text(json.dumps(commands))
        for command in (
            ['git', 'init', '-q'],
            ['git', 'add', 'src/probe.cc', 'scripts', 'include'],
            ['git', '-c', 'user.name=Gate Probe', '-c', 'user.email=gate@invalid',
             'commit', '-qm', 'legacy baseline'],
        ):
            result = run(command, cwd=root)
            if result.returncode:
                raise RuntimeError(result.stderr)

        driver = [
            sys.executable, str(root / 'scripts' / 'check_u64_to_i64.py'),
            str(root / 'build'), str(plugin), '--clang', args.clang, '--skip-self-tests', '--jobs', '1',
            '--overflow-base', 'HEAD', '--cast-base', 'HEAD', '--nodiscard-base', 'HEAD',
            '--signed-buffer-base', 'HEAD', '--u32-parameter-base', 'HEAD',
            '--32bit-field-base', 'HEAD', '--mixed-sign-compare-base', 'HEAD',
        ]
        baseline = run(driver, cwd=root)
        if (baseline.returncode != 0 or
                '0 changed mixed signed/unsigned comparisons (1 in production)' not in baseline.stdout):
            raise RuntimeError('legacy mixed-sign baseline did not pass as expected:\n' +
                               baseline.stdout + baseline.stderr)

        # Adding a new mixed i64 < WireLen loop on a changed line must fail strictly
        # from the mixed-sign comparison gate without triggering parameter-width rejection.
        source.write_text(
            baseline_prefix +
            '[[nodiscard]] bool added_loop(const rut::u8* p, WireLen len) {\n'
            '    for (rut::i64 i = 0; i < len; i++) {\n'
            '        if (p[i] == \' \') return true;\n'
            '    }\n'
            '    return false;\n'
            '}\n'
        )
        added = run(driver, cwd=root)
        failure_lines = [line for line in added.stdout.splitlines() if line.startswith('src/probe.cc:')]
        if (added.returncode != 1 or
                '1 changed mixed signed/unsigned comparisons (2 in production)' not in added.stdout or
                '0 rejected and 0 changed type sources rejected' not in added.stdout or
                len(failure_lines) != 1 or
                not re.fullmatch(rf'src/probe\.cc:5:\d+: {re.escape(MESSAGE)}', failure_lines[0])):
            raise RuntimeError('changed mixed-sign loop did not fail as required:\n' +
                               added.stdout + added.stderr)

        # Widening via range_int{len}.value() aligns both operands to i64 and must pass.
        source.write_text(
            baseline_prefix +
            '[[nodiscard]] bool added_loop(const rut::u8* p, WireLen len) {\n'
            '    const rut::i64 bound = rut::range_int{len}.value();\n'
            '    for (rut::i64 i = 0; i < bound; i++) {\n'
            '        if (p[i] == \' \') return true;\n'
            '    }\n'
            '    return false;\n'
            '}\n'
        )
        widened = run(driver, cwd=root)
        if (widened.returncode != 0 or
                '0 changed mixed signed/unsigned comparisons (1 in production)' not in widened.stdout):
            raise RuntimeError('widened range_int loop fixture failed:\n' +
                               widened.stdout + widened.stderr)

        # Aligning the parameter directly to i64 must also pass.
        source.write_text(
            baseline_prefix +
            '[[nodiscard]] bool added_loop(const rut::u8* p, rut::i64 len) {\n'
            '    for (rut::i64 i = 0; i < len; i++) {\n'
            '        if (p[i] == \' \') return true;\n'
            '    }\n'
            '    return false;\n'
            '}\n'
        )
        fixed = run(driver, cwd=root)
        if (fixed.returncode != 0 or
                '0 changed mixed signed/unsigned comparisons (1 in production)' not in fixed.stdout):
            raise RuntimeError('aligned i64 loop fixture failed:\n' + fixed.stdout + fixed.stderr)
    print('Driver selftest passed: mixed signed/unsigned comparison gate enforced on changed lines')


if __name__ == '__main__':
    main()
