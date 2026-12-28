#!/usr/bin/env python3
"""Exercise the unbaselined Str bound diagnostic through the real driver."""
import argparse
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

SAFECPP_ROOT = Path(__file__).resolve().parents[1]
ROOT = (SAFECPP_ROOT.parents[1] if SAFECPP_ROOT.name == 'safecpp' and SAFECPP_ROOT.parent.name == 'libs'
        else SAFECPP_ROOT / 'tests' / 'compat')
MESSAGE = 'Str length bounds must use signed or checked range integers'
NARROW_MESSAGE = 'Str length narrowing requires checked conversion'


def run(command, *, cwd):
    return subprocess.run(command, cwd=cwd, text=True, capture_output=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('plugin', type=Path)
    parser.add_argument('--clang', default='clang-23')
    args = parser.parse_args()
    plugin = args.plugin.resolve()
    with tempfile.TemporaryDirectory(prefix='rut-str-bound-gate-') as tmp:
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
        source.write_text('#include "rut/common/types.h"\n'
                          '[[nodiscard]] bool probe(rut::Str s, rut::u32 cap) '
                          '{ return s.len.value() > cap; }\n')
        commands = [{'directory': str(root), 'file': str(source),
                     'arguments': [args.clang, '-std=c++23', '-I' + str(root / 'include'), '-I' + str(SAFECPP_ROOT / 'include'),
                                   '-c', str(source), '-o', str(root / 'build' / 'probe.o')]}]
        (root / 'build' / 'compile_commands.json').write_text(json.dumps(commands))
        for command in (['git', 'init', '-q'],
                        ['git', 'add', 'src/probe.cc', 'scripts', 'include'],
                        ['git', '-c', 'user.name=Gate Probe', '-c', 'user.email=gate@invalid',
                         'commit', '-qm', 'unchanged negative baseline']):
            result = run(command, cwd=root)
            if result.returncode:
                raise RuntimeError(result.stderr)
        driver = [sys.executable, str(root / 'scripts' / 'check_u64_to_i64.py'),
                  str(root / 'build'), str(plugin), '--clang', args.clang, '--skip-self-tests', '--jobs', '1',
                  '--overflow-base', 'HEAD', '--cast-base', 'HEAD', '--nodiscard-base', 'HEAD']
        negative = run(driver, cwd=root)
        if negative.returncode != 1 or MESSAGE not in negative.stdout:
            raise RuntimeError('unchanged unsigned-bound baseline did not fail as required:\n' +
                               negative.stdout + negative.stderr)
        source.write_text('#include "rut/common/types.h"\n'
                          '[[nodiscard]] bool probe(rut::Str s, rut::u32 cap) '
                          '{ return s.len > cap; }\n')
        direct_negative = run(driver, cwd=root)
        if direct_negative.returncode != 1 or MESSAGE not in direct_negative.stdout:
            raise RuntimeError('direct StrLength bound did not fail as required:\n' +
                               direct_negative.stdout + direct_negative.stderr)
        source.write_text('#include "rut/common/types.h"\n'
                          '[[nodiscard]] rut::u32 probe(rut::Str s) { return s.len.value(); }\n')
        for command in (['git', 'add', 'src/probe.cc'],
                        ['git', '-c', 'user.name=Gate Probe', '-c', 'user.email=gate@invalid',
                         'commit', '-qm', 'unchanged narrowing baseline']):
            result = run(command, cwd=root)
            if result.returncode:
                raise RuntimeError(result.stderr)
        narrow_negative = run(driver, cwd=root)
        if narrow_negative.returncode != 1 or NARROW_MESSAGE not in narrow_negative.stdout:
            raise RuntimeError('Str narrowing did not fail as required:\n' +
                               narrow_negative.stdout + narrow_negative.stderr)
        source.write_text('#include "rut/common/types.h"\n'
                          '[[nodiscard]] rut::u32 probe(rut::Str s) { rut::u32 n = 0; '
                          'return s.len.to(&n) ? n : 0; }\n')
        narrow_positive = run(driver, cwd=root)
        if narrow_positive.returncode != 0:
            raise RuntimeError('checked Str narrowing fixture failed:\n' +
                               narrow_positive.stdout + narrow_positive.stderr)
        source.write_text('#include "rut/common/types.h"\n'
                          '[[nodiscard]] bool probe(rut::Str s, rut::i64 cap) '
                          '{ return s.len.value() > cap; }\n')
        positive = run(driver, cwd=root)
        if positive.returncode != 0:
            raise RuntimeError('signed-bound fixture failed:\n' + positive.stdout + positive.stderr)
        # A test TU must be checked too, even when its bad source is already in HEAD.
        (root / 'tests').mkdir()
        test_source = root / 'tests' / 'format_probe.cc'
        test_source.write_text('#include "rut/common/types.h"\n'
                               'extern "C" { [[nodiscard]] int printf(const char*, ...); }\n'
                               'int probe_test(rut::Str s) { return printf("%.*s %u", '
                               's.len.value(), s.ptr, s.len.value()); }\n')
        commands.append({'directory': str(root), 'file': str(test_source),
                         'arguments': [args.clang, '-std=c++23', '-I' + str(root / 'include'), '-I' + str(SAFECPP_ROOT / 'include'),
                                       '-c', str(test_source), '-o',
                                       str(root / 'build' / 'format_probe.o')]})
        (root / 'build' / 'compile_commands.json').write_text(json.dumps(commands))
        for command in (['git', 'add', 'tests/format_probe.cc'],
                        ['git', '-c', 'user.name=Gate Probe', '-c', 'user.email=gate@invalid',
                         'commit', '-qm', 'unchanged test format baseline']):
            result = run(command, cwd=root)
            if result.returncode:
                raise RuntimeError(result.stderr)
        bad_test_format = run(driver, cwd=root)
        if bad_test_format.returncode == 0 or 'format' not in bad_test_format.stderr:
            raise RuntimeError('test format mismatch did not fail the driver:\n' +
                               bad_test_format.stdout + bad_test_format.stderr)
        test_source.write_text('#include "rut/common/types.h"\n'
                               'extern "C" { [[nodiscard]] int printf(const char*, ...); }\n'
                               'int probe_test(rut::Str s) { int n = 0; '
                               'if (!s.len.to(&n)) return 0; '
                               'return printf("%.*s %zu", n, s.ptr, __builtin_strlen(s.ptr)); }\n')
        good_test_format = run(driver, cwd=root)
        if good_test_format.returncode != 0:
            raise RuntimeError('checked test format fixture failed:\n' +
                               good_test_format.stdout + good_test_format.stderr)
        source.write_text('#include "rut/common/types.h"\n'
                          'extern "C" { [[nodiscard]] int printf(const char*, ...); }\n'
                          '[[nodiscard]] int probe(rut::i64 value) { return printf("%u", value); }\n')
        bad_format = run(driver, cwd=root)
        if bad_format.returncode == 0 or 'format specifies type' not in bad_format.stderr:
            raise RuntimeError('format type mismatch did not fail the driver:\n' +
                               bad_format.stdout + bad_format.stderr)
        source.write_text('extern "C" { [[nodiscard]] int printf(const char*, ...); }\n'
                          '[[nodiscard]] int probe(int value) { return printf("%d", value); }\n')
        good_format = run(driver, cwd=root)
        if good_format.returncode != 0:
            raise RuntimeError('valid format fixture failed:\n' + good_format.stdout + good_format.stderr)
        source.write_text('#include "rut/common/types.h"\n'
                          'extern "C" { [[nodiscard]] int printf(const char*, ...); }\n'
                          '[[nodiscard]] int probe(rut::i64 value) { rut::range_int<0, 100> n; '
                          'if (!n.try_set(value)) return 0; return printf("%u", n.to<rut::u32>()); }\n')
        checked_format = run(driver, cwd=root)
        if checked_format.returncode != 0:
            raise RuntimeError('checked format fixture failed:\n' + checked_format.stdout + checked_format.stderr)
        source.write_text('extern "C" { [[nodiscard]] int printf(const char*, ...); }\n'
                          '[[nodiscard]] int probe(const char* fmt) { return printf(fmt); }\n')
        security_only = run(driver, cwd=root)
        if security_only.returncode != 0:
            raise RuntimeError('format-security-only fixture unexpectedly failed:\n' +
                               security_only.stdout + security_only.stderr)
    print('Driver selftest passed: Str bounds and format diagnostics enforced')


if __name__ == '__main__':
    main()
