#!/usr/bin/env python3
"""Exercise the unbaselined radix-state check through the production driver."""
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
MESSAGE = 'Narrow radix accumulator requires checked range storage'


def run(command, cwd):
    return subprocess.run(command, cwd=cwd, text=True, capture_output=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('plugin', type=Path)
    parser.add_argument('--clang', default='clang-23')
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='rut-numeric-storage-gate-') as tmp:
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
        source.write_text('#include "rut/common/range_int.h"\n'
                          'using namespace rut;\n'
                          '[[nodiscard]] bool update(u32* raw) { '
                          'range_int<0, 6554> prefix; if (!prefix.try_set(*raw)) return false; '
                          'const auto next = prefix.scaled_by<10>() + range_int<0, 10>{}; '
                          '*raw = next.to<u32>(); return true; }\n')
        commands = [{'directory': str(root), 'file': str(source),
                     'arguments': [args.clang, '-std=c++23', '-I' + str(root / 'include'), '-I' + str(SAFECPP_ROOT / 'include'),
                                   '-c', str(source), '-o', str(root / 'build' / 'probe.o')]}]
        (root / 'build' / 'compile_commands.json').write_text(json.dumps(commands))
        for command in (['git', 'init', '-q'], ['git', 'add', 'src/probe.cc', 'scripts', 'include'],
                        ['git', '-c', 'user.name=Gate Probe', '-c', 'user.email=gate@invalid',
                         'commit', '-qm', 'unchanged negative baseline']):
            result = run(command, root)
            if result.returncode:
                raise RuntimeError(result.stderr)
        driver = [sys.executable, str(root / 'scripts' / 'check_u64_to_i64.py'),
                  str(root / 'build'), str(args.plugin.resolve()), '--clang', args.clang,
                  '--skip-self-tests', '--jobs', '1', '--overflow-base', 'HEAD', '--cast-base', 'HEAD',
                  '--nodiscard-base', 'HEAD']
        bad = run(driver, root)
        if bad.returncode != 1 or MESSAGE not in bad.stdout:
            raise RuntimeError('unchanged narrow accumulator did not fail:\n' + bad.stdout + bad.stderr)
        negatives = (
            '#include "rut/common/range_int.h"\nusing namespace rut;\n'
            '[[nodiscard]] bool another(u32* input) { u32* const alias = input; '
            'range_int<0, 6554> state; if (!state.try_set(*alias)) return false; '
            '*input = (state.scaled_by<10>() + range_int<0, 10>{}).to<u32>(); return true; }\n',
            '#include "rut/common/range_int.h"\nusing namespace rut;\n'
            'template <class T> [[nodiscard]] bool digit(T* n) { '
            'return (range_int{*n}.template scaled_by<10>() + range_int<0, 10>{}).to(n); }\n'
            '[[nodiscard]] bool call(u16* p) { return digit(p); }\n',
        )
        for number, negative in enumerate(negatives):
            source.write_text(negative)
            for command in (['git', 'add', 'src/probe.cc'],
                            ['git', '-c', 'user.name=Gate Probe', '-c', 'user.email=gate@invalid',
                             'commit', '-qm', f'unchanged negative {number}']):
                result = run(command, root)
                if result.returncode:
                    raise RuntimeError(result.stderr)
            bad = run(driver, root)
            if bad.returncode != 1 or MESSAGE not in bad.stdout:
                raise RuntimeError('unchanged alias/helper recurrence did not fail:\n' +
                                   bad.stdout + bad.stderr)
        source.write_text('#include "rut/common/range_int.h"\n'
                          'using namespace rut;\n'
                          '[[nodiscard]] bool update(range_int<0, 65536>* value) { '
                          'const auto next = value->scaled_by<10>() + range_int<0, 10>{}; '
                          'return value->try_set(next.value()); }\n')
        good = run(driver, root)
        if good.returncode:
            raise RuntimeError('checked accumulator failed:\n' + good.stdout + good.stderr)
        # Native arithmetic that predates rollout remains an explicit inventory.
        # Newly added raw arithmetic must fail even when OVERFLOW_BASE is HEAD
        # (the shape used by scheduled CI, where no event diff is available).
        source.write_text('[[nodiscard]] long long legacy(long long n) { return n + 1; }\n')
        for command in (['git', 'add', 'src/probe.cc'],
                        ['git', '-c', 'user.name=Gate Probe', '-c', 'user.email=gate@invalid',
                         'commit', '-qm', 'legacy native arithmetic snapshot']):
            result = run(command, root)
            if result.returncode:
                raise RuntimeError(result.stderr)
        baseline = run(['git', 'rev-parse', 'HEAD'], root).stdout.strip()
        proof_driver = [*driver, '--require-arithmetic-proofs', '--arithmetic-proof-base', baseline]
        legacy = run(proof_driver, root)
        if legacy.returncode:
            raise RuntimeError('unchanged legacy arithmetic failed:\n' + legacy.stdout + legacy.stderr)
        original = source.read_text()
        source.write_text(original + '[[nodiscard]] long long unchecked(long long n) { return n - 1; }\n')
        bad = run(proof_driver, root)
        if bad.returncode != 1 or 'integer arithmetic needs a range proof' not in bad.stdout:
            raise RuntimeError('new unchecked arithmetic escaped the driver:\n' + bad.stdout + bad.stderr)
        source.write_text(original + '#include "rut/common/range_int.h"\n'
                          '[[nodiscard]] long long bounded(rut::range_int<0, 100> n) { '
                          'return (n + rut::range_int<1, 2>{}).value(); }\n')
        good = run(proof_driver, root)
        if good.returncode:
            raise RuntimeError('new bounded arithmetic failed:\n' + good.stdout + good.stderr)
    print('Driver selftest passed: raw recurrences fail; typed state and arithmetic proof migration pass')


if __name__ == '__main__':
    main()
