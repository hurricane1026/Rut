#!/usr/bin/env python3
"""Exercise the driver's cast, arithmetic and parameter migration boundaries."""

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
MESSAGE = 'narrowing numeric functional casts are prohibited'
WIDENING_MESSAGE = 'widening runtime integer functional casts are prohibited'
BUFFER_MESSAGE = 'use i64 or range_int for buffer size and offset arithmetic'
ARITHMETIC_MESSAGE = 'integer arithmetic result may not fit the destination'
PARAMETER_MESSAGE = '32-bit unsigned parameter requires a named ABI or protocol type'
PARAMETER_ORIGIN_MESSAGE = 'type source introduces an unmarked 32-bit unsigned parameter'
FIELD_MESSAGE = '32-bit integer field requires a named ABI or protocol type'
FIELD_ORIGIN_MESSAGE = 'type source introduces an unmarked 32-bit integer field'


def run(command, cwd):
    return subprocess.run(command, cwd=cwd, text=True, capture_output=True)


def check_parameter_identities_in_two_checkouts(root, clang, plugin):
    observed = []
    for name in ('checkout-one', 'checkout-two'):
        checkout = root / name
        checkout.mkdir()
        source = checkout / 'probe.cc'
        source.write_text('auto first = [] {};\n'
                          'auto second = [] {};\n'
                          'void operation(decltype(first), unsigned length);\n'
                          'void operation(decltype(second), unsigned length);\n')
        result = run([clang, '-std=c++23', '-fsyntax-only', '-Xclang', '-load',
                      '-Xclang', str(plugin), '-Xclang', '-add-plugin', '-Xclang',
                      'rut-u32-parameters', '-Xclang', '-plugin-arg-rut-u32-parameters',
                      '-Xclang', str(checkout), str(source)], checkout)
        if result.returncode:
            raise RuntimeError(result.stderr)
        identities = [line.split(PARAMETER_MESSAGE, 1)[1]
                      for line in result.stderr.splitlines() if PARAMETER_MESSAGE in line]
        if len(identities) != 2 or len(set(identities)) != 2:
            raise RuntimeError('distinct overloads with anonymous parameter types must retain '
                               'distinct identities:\n' + result.stderr)
        observed.append(identities)
    if observed[0] != observed[1]:
        raise RuntimeError(f'checkout location changed parameter identities: {observed}')


def check_native_parameter_coverage(root, clang, plugin):
    headers = root / 'include/rut/runtime'
    headers.mkdir(parents=True)
    (root / 'build').mkdir()
    (root / 'scripts').mkdir()
    script = root / 'scripts/check_u64_to_i64.py'
    shutil.copyfile(SAFECPP_ROOT / 'scripts/check_ast_gates.py', script)
    backend = headers / 'kqueue_backend.h'
    event_loop = headers / 'kqueue_event_loop.h'
    backend.write_text('void legacy(unsigned count);\n')
    event_loop.write_text('void widened(long long extent);\n'
                          'struct NativeBuffer { long long capacity; };\n')
    runtime = root / 'src/runtime'
    runtime.mkdir(parents=True)
    sources = [runtime / 'kqueue_backend.cc', runtime / 'callbacks.cc']
    sources[0].write_text('#include "rut/runtime/kqueue_backend.h"\n')
    sources[1].write_text('#include "rut/runtime/kqueue_event_loop.h"\n')
    (root / 'build/compile_commands.json').write_text(json.dumps([
        dict(directory=str(root), file=str(source),
             arguments=[clang, '-Iinclude', '-c', str(source), '-o', 'probe.o'])
        for source in sources
    ]))
    for command in (['git', 'init', '-q'],
                    ['git', 'add', 'include', 'src'],
                    ['git', '-c', 'commit.gpgsign=false', '-c', 'user.name=Gate Probe',
                     '-c', 'user.email=gate@invalid', 'commit', '-qm', 'native source coverage']):
        result = run(command, root)
        if result.returncode:
            raise RuntimeError(result.stderr)
    native_driver = [sys.executable, str(script), str(root / 'build'), str(plugin), '--clang', clang,
                     '--audit-kqueue-parameters', '--u32-parameter-base', 'HEAD',
                     '--32bit-field-base', 'HEAD']
    covered = run(native_driver, root)
    if covered.returncode or '3/3 native kqueue sources covered, 1 unmarked' not in covered.stdout:
        raise RuntimeError('native parameter coverage failed:\n' + covered.stdout + covered.stderr)
    baseline = event_loop.read_text()
    event_loop.write_text(baseline.replace('long long extent', 'unsigned extent'))
    rejected = run(native_driver, root)
    if rejected.returncode != 1 or PARAMETER_MESSAGE not in rejected.stdout:
        raise RuntimeError('native changed parameter was accepted:\n' +
                           rejected.stdout + rejected.stderr)
    event_loop.write_text(baseline.replace('long long capacity', 'unsigned capacity'))
    field = run(native_driver, root)
    if field.returncode != 1 or FIELD_MESSAGE not in field.stdout:
        raise RuntimeError('native changed field was accepted:\n' + field.stdout + field.stderr)
    event_loop.write_text('#include <atomic>\n' + baseline.replace(
        'long long capacity', 'std::atomic<unsigned> capacity'))
    atomic_field = run(native_driver, root)
    if atomic_field.returncode != 1 or FIELD_MESSAGE not in atomic_field.stdout:
        raise RuntimeError('native changed atomic field was accepted:\n' +
                           atomic_field.stdout + atomic_field.stderr)
    sources[1].write_text('')
    missing = run(native_driver, root)
    if missing.returncode != 1 or 'missing native kqueue parameter coverage' not in missing.stdout:
        raise RuntimeError('native uncovered header was accepted:\n' + missing.stdout + missing.stderr)


def check_strict_prod_integer_static_casts(root, clang, plugin):
    (root / 'src').mkdir(parents=True)
    (root / 'tests').mkdir()
    (root / 'build').mkdir()
    (root / 'scripts').mkdir()
    script = root / 'scripts/check_u64_to_i64.py'
    shutil.copyfile(SAFECPP_ROOT / 'scripts/check_ast_gates.py', script)
    prod = root / 'src/prod.cc'
    test = root / 'tests/probe_test.cc'
    allowed_src = (
        'enum class Kind : unsigned char { A = 1 };\n'
        'bool to_bool(int v) { return static_cast<bool>(v); }\n'
        'void* to_void(int* p) { return static_cast<void*>(p); }\n'
        'Kind to_enum(unsigned char v) { return static_cast<Kind>(v); }\n'
    )
    prod.write_text(allowed_src)
    test.write_text('int in_test(long long v) { return static_cast<int>(v); }\n')
    (root / 'build/compile_commands.json').write_text(json.dumps([
        dict(directory=str(root), file=str(source),
             arguments=[clang, '-std=c++23', '-c', str(source), '-o', f'{source.stem}.o'])
        for source in (prod, test)
    ]))
    for command in (['git', 'init', '-q'],
                    ['git', 'add', 'src', 'tests'],
                    ['git', '-c', 'commit.gpgsign=false', '-c', 'user.name=Gate Probe',
                     '-c', 'user.email=gate@invalid', 'commit', '-qm', 'baseline']):
        result = run(command, root)
        if result.returncode:
            raise RuntimeError(result.stderr)
    driver = [sys.executable, str(script), str(root / 'build'), str(plugin), '--clang', clang,
              '--skip-self-tests', '--cast-base', 'HEAD', '--strict-prod-integer-static-casts']
    accepted = run(driver, root)
    if accepted.returncode:
        raise RuntimeError('non-integer prod static_cast or test static_cast was rejected:\n' +
                           accepted.stdout + accepted.stderr)
    prod.write_text(allowed_src + 'int bad_int(long long v) { return static_cast<int>(v); }\n')
    for command in (['git', 'add', 'src'],
                    ['git', '-c', 'commit.gpgsign=false', '-c', 'user.name=Gate Probe',
                     '-c', 'user.email=gate@invalid', 'commit', '-qm', 'unchanged bad cast']):
        result = run(command, root)
        if result.returncode:
            raise RuntimeError(result.stderr)
    rejected = run(driver, root)
    if rejected.returncode != 1 or 'integer static_cast is prohibited' not in rejected.stdout:
        raise RuntimeError('unchanged prod integer static_cast was not rejected:\n' +
                           rejected.stdout + rejected.stderr)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('plugin', type=Path)
    parser.add_argument('--clang', default='clang-23')
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='rut-functional-cast-gate-') as tmp:
        root = Path(tmp)
        check_parameter_identities_in_two_checkouts(root, args.clang, args.plugin.resolve())
        (root / 'src').mkdir()
        (root / 'build').mkdir()
        (root / 'bench').mkdir()
        (root / 'scripts' / 'clang').mkdir(parents=True)
        (root / 'include').symlink_to(ROOT / 'include', target_is_directory=True)
        (root / 'libs').mkdir(exist_ok=True)
        (root / 'libs' / 'safecpp').symlink_to(SAFECPP_ROOT, target_is_directory=True)
        shutil.copy2(SAFECPP_ROOT / 'scripts' / 'check_ast_gates.py', root / 'scripts' / 'check_u64_to_i64.py')
        for pattern in ('*_cases.cc', '*.h'):
            for fixture in (SAFECPP_ROOT / 'clang' / 'fixtures').glob(pattern):
                shutil.copy2(fixture, root / 'scripts' / 'clang')
        source = root / 'src' / 'probe.cc'
        source.write_text('using I = long long; using U = unsigned;\n'
                          'constexpr I a = 24, b = 8;\n'
                          'constexpr U old_value = U{\n'
                          '    a - b\n'
                          '};\n'
                          'U legacy_arithmetic(I value) {\n'
                          '    return value +\n'
                          '         1;\n'
                          '}\n'
                          'using Extent = U;\n'
                          'void legacy_parameter(\n'
                          '    Extent length);\n'
                          'using SafeExtent = I;\n'
                          'void indirect_parameter(SafeExtent value);\n'
                          '#define SAFE_EXTENT I\n'
                          'void macro_parameter(SAFE_EXTENT value);\n'
                          'I declared_size();\n'
                          'void declared_parameter(decltype(declared_size()) value);\n'
                          'using FieldWidth = I;\n'
                          'struct Buffer { FieldWidth capacity; };\n'
                          'struct LegacyField { int number; };\n')
        bench = root / 'bench' / 'probe.cc'
        bench.write_text("using U = unsigned; constexpr U zero = U{'0'};\n")
        commands = [{'directory': str(root), 'file': str(source),
                     'arguments': [args.clang, '-std=c++23', '-I' + str(root / 'include'), '-I' + str(SAFECPP_ROOT / 'include'), '-c', str(source),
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
                  '--skip-self-tests', '--jobs', '1', '--cast-base', 'HEAD', '--functional-cast-base', 'HEAD',
                  '--arithmetic-narrowing-base', 'HEAD', '--strict-bench-casts',
                  '--u32-parameter-base', 'HEAD', '--32bit-field-base', 'HEAD']
        original_source = source.read_text()
        baseline = run(driver, root)
        if baseline.returncode or f'0 prohibited casts (1 found): {MESSAGE}' not in baseline.stdout:
            raise RuntimeError('existing functional baseline or safe bench literal failed:\n' +
                               baseline.stdout + baseline.stderr)
        global_narrowing_driver = [arg for idx, arg in enumerate(driver)
                                   if arg != '--arithmetic-narrowing-base' and
                                   (idx == 0 or driver[idx - 1] != '--arithmetic-narrowing-base')]
        global_narrowing = run(global_narrowing_driver, root)
        if global_narrowing.returncode != 1 or not any(
            row.startswith('src/probe.cc:') and row.endswith(ARITHMETIC_MESSAGE)
            for row in global_narrowing.stdout.splitlines()
        ):
            raise RuntimeError('global arithmetic narrowing enforcement did not fail on baseline:\n' +
                               global_narrowing.stdout + global_narrowing.stderr)
        source.write_text(source.read_text() + 'U added(I value) { return U(value); }\n')
        changed = run(driver, root)
        if changed.returncode != 1 or f'1 prohibited casts (2 found): {MESSAGE}' not in changed.stdout:
            raise RuntimeError('new functional cast did not fail:\n' + changed.stdout + changed.stderr)
        source.write_text(original_source + 'int widen(unsigned char n) { return int{n}; }\n')
        widening = run(driver, root)
        if (widening.returncode != 1 or
                f'1 prohibited casts (1 found): {WIDENING_MESSAGE}' not in widening.stdout):
            raise RuntimeError('new widening brace cast did not fail:\n' +
                               widening.stdout + widening.stderr)
        source.write_text(original_source + '#include "rut/runtime/json.h"\n'
                          '[[nodiscard]] bool buffer(char* out, rut::range_int<1, 65536> cap) {\n'
                          '    U extent;\n'
                          '    if (!(cap - rut::range_int<1, 2>{}).to(&extent)) return false;\n'
                          '    rut::json::Writer writer{out, extent};\n'
                          '    return writer.ok;\n}\n')
        buffer = run([*driver, '--signed-buffer-base', 'HEAD'], root)
        if buffer.returncode != 1 or sum(
            row.startswith('src/probe.cc:') and row.endswith(BUFFER_MESSAGE)
            for row in buffer.stdout.splitlines()
        ) != 2:
            raise RuntimeError('range result narrowed before a signed writer was accepted:\n' +
                               buffer.stdout + buffer.stderr)
        source.write_text(original_source)
        strict_field = run([*driver, '--strict-32bit-fields-in', 'src/probe.cc'], root)
        if strict_field.returncode != 1 or not any(
            row.startswith('src/probe.cc:') and row.endswith(FIELD_MESSAGE)
            for row in strict_field.stdout.splitlines()
        ):
            raise RuntimeError('unchanged narrow field in a strict file was accepted:\n' +
                               strict_field.stdout + strict_field.stderr)
        source.write_text(source.read_text().replace('    a - b\n', '    a - b + 1\n'))
        span = run(driver, root)
        if span.returncode != 1 or f'1 prohibited casts (1 found): {MESSAGE}' not in span.stdout:
            raise RuntimeError('changed operand inside functional cast did not fail:\n' + span.stdout + span.stderr)
        source.write_text(source.read_text().replace('    a - b + 1\n', '    a - b\n'))
        bench.write_text(bench.read_text() + 'using I = long long; U narrow(I n) { return U(n); }\n')
        strict = run(driver, root)
        if strict.returncode != 1 or f'1 prohibited casts (2 found): {MESSAGE}' not in strict.stdout:
            raise RuntimeError('strict bench cast did not fail:\n' + strict.stdout + strict.stderr)
        bench.write_text(bench.read_text().split('using I =')[0])
        source.write_text(original_source.replace('         1;', '         2;'))
        arithmetic = run(driver, root)
        if arithmetic.returncode != 1 or not any(
            row.startswith('src/probe.cc:7:') and row.endswith(ARITHMETIC_MESSAGE)
            for row in arithmetic.stdout.splitlines()
        ):
            raise RuntimeError('changed arithmetic operand did not fail:\n' +
                               arithmetic.stdout + arithmetic.stderr)
        source.write_text(original_source.replace('U legacy_arithmetic', 'I legacy_arithmetic'))
        widened = run(driver, root)
        if widened.returncode:
            raise RuntimeError('widened arithmetic was rejected:\n' + widened.stdout + widened.stderr)
        source.write_text(original_source.replace('Extent length', 'Extent value'))
        parameter = run(driver, root)
        if parameter.returncode != 1 or not any(
            row.startswith('src/probe.cc:12:') and row.endswith(PARAMETER_MESSAGE)
            for row in parameter.stdout.splitlines()
        ):
            raise RuntimeError('changed aliased parameter did not fail:\n' +
                               parameter.stdout + parameter.stderr)
        for original, narrower, line in (
            ('using SafeExtent = I;', 'using SafeExtent = U;', 13),
            ('#define SAFE_EXTENT I', '#define SAFE_EXTENT U', 15),
        ):
            source.write_text(original_source.replace(original, narrower))
            indirect = run(driver, root)
            if indirect.returncode != 1 or not any(
                row.startswith(f'src/probe.cc:{line}:') and row.endswith(PARAMETER_ORIGIN_MESSAGE)
                for row in indirect.stdout.splitlines()
            ):
                raise RuntimeError('changed parameter type source did not fail:\n' +
                                   indirect.stdout + indirect.stderr)
        source.write_text(original_source.replace('using FieldWidth = I;', 'using FieldWidth = U;'))
        field_source = run(driver, root)
        if field_source.returncode != 1 or FIELD_ORIGIN_MESSAGE not in field_source.stdout:
            raise RuntimeError('changed field type source did not fail:\n' +
                               field_source.stdout + field_source.stderr)
        source.write_text(original_source.replace('FieldWidth capacity', 'int capacity'))
        field = run(driver, root)
        if field.returncode != 1 or FIELD_MESSAGE not in field.stdout:
            raise RuntimeError('changed signed field did not fail:\n' + field.stdout + field.stderr)
        source.write_text(original_source)
        inventory = root / 'parameters.jsonl'
        all_parameters = run([*driver, '--strict-u32-parameters',
                              '--u32-parameter-inventory', str(inventory)], root)
        if all_parameters.returncode != 1 or not any(
            row['path'] == 'src/probe.cc' and row['rejected'] and 'Extent length' in row['declaration']
            for row in map(json.loads, inventory.read_text().splitlines())
        ):
            raise RuntimeError('strict parameter scan did not include unchanged declarations:\n' +
                               all_parameters.stdout + all_parameters.stderr)
        contract = root / 'src' / 'contract.h'
        contract.write_text('void checked_contract(long long extent);\n')
        (root / 'src' / 'uncompiled.h').write_text('void absent(unsigned length);\n')
        result = run(['git', 'add', 'src/contract.h', 'src/uncompiled.h'], root)
        if result.returncode:
            raise RuntimeError(result.stderr)
        coverage_file = root / 'coverage.json'
        scoped_driver = [*driver, '--strict-u32-parameters-in', 'src/contract.h',
                         '--u32-parameter-coverage', str(coverage_file)]
        missing = run(scoped_driver, root)
        if missing.returncode != 1 or 'src/contract.h: missing production compile coverage' not in missing.stdout:
            raise RuntimeError('uncompiled strict header was accepted:\n' + missing.stdout + missing.stderr)
        standalone_driver = [*scoped_driver, '--scan-header', 'src/contract.h']
        standalone = run(standalone_driver, root)
        if standalone.returncode:
            raise RuntimeError('standalone strict header was not covered:\n' +
                               standalone.stdout + standalone.stderr)
        contract.write_text('void checked_contract(unsigned extent);\n')
        standalone_bad = run(standalone_driver, root)
        if standalone_bad.returncode != 1 or not any(
            row.startswith('src/contract.h:1:') and row.endswith(PARAMETER_MESSAGE)
            for row in standalone_bad.stdout.splitlines()
        ):
            raise RuntimeError('standalone strict header violation was accepted:\n' +
                               standalone_bad.stdout + standalone_bad.stderr)
        contract.write_text('void checked_contract(long long extent);\n')
        source.write_text(original_source + '#include "contract.h"\n')
        covered = run(scoped_driver, root)
        if covered.returncode:
            raise RuntimeError('compiled strict header was not accepted:\n' + covered.stdout + covered.stderr)
        coverage = json.loads(coverage_file.read_text())
        if (coverage['production_compile_commands'] != 1 or
                coverage['seen'] != ['src/contract.h', 'src/probe.cc'] or
                coverage['unseen'] != ['src/uncompiled.h']):
            raise RuntimeError(f'production parameter coverage report disagrees: {coverage}')
        complete_driver = [*scoped_driver, '--require-u32-parameter-source-coverage']
        incomplete = run(complete_driver, root)
        if (incomplete.returncode != 1 or
                'src/uncompiled.h: missing production compile coverage for parameter scan'
                not in incomplete.stdout):
            raise RuntimeError('uncompiled production source was accepted:\n' +
                               incomplete.stdout + incomplete.stderr)
        other_platform = run([*complete_driver, '--u32-parameter-other-platform',
                              'src/uncompiled.h'], root)
        if other_platform.returncode:
            raise RuntimeError('declared other-platform source failed coverage:\n' +
                               other_platform.stdout + other_platform.stderr)
        contract.write_text('void checked_contract(unsigned extent);\n')
        rejected = run(scoped_driver, root)
        if rejected.returncode != 1 or not any(
            row.startswith('src/contract.h:1:') and row.endswith(PARAMETER_MESSAGE)
            for row in rejected.stdout.splitlines()
        ):
            raise RuntimeError('compiled strict header violation was accepted:\n' +
                               rejected.stdout + rejected.stderr)
        source.write_text(original_source + '#include <contract.h>\n')
        system_commands = [dict(commands[0], arguments=[
            args.clang, '-isystem', 'src', *commands[0]['arguments'][1:]])]
        (root / 'build' / 'compile_commands.json').write_text(json.dumps(system_commands))
        rejected = run(scoped_driver, root)
        if rejected.returncode != 1 or not any(
            row.startswith('src/contract.h:1:') and row.endswith(PARAMETER_MESSAGE)
            for row in rejected.stdout.splitlines()
        ):
            raise RuntimeError('first-party system header violation was accepted:\n' +
                               rejected.stdout + rejected.stderr)
        (root / 'build' / 'compile_commands.json').write_text(json.dumps(commands))
        source.write_text(original_source)
        semantic_baseline = root / 'unsigned-parameters.json'
        snapshot = run([*driver, '--write-u32-parameter-baseline', str(semantic_baseline)], root)
        if snapshot.returncode or sum(json.loads(semantic_baseline.read_text()).values()) != 1:
            raise RuntimeError('semantic parameter snapshot failed:\n' +
                               snapshot.stdout + snapshot.stderr)
        guarded = [*driver, '--u32-parameter-baseline', str(semantic_baseline)]
        for command in (['git', 'add', semantic_baseline.name],
                        ['git', '-c', 'commit.gpgsign=false', '-c', 'user.name=Gate Probe',
                         '-c', 'user.email=gate@invalid', 'commit', '-qm', 'semantic baseline']):
            result = run(command, root)
            if result.returncode:
                raise RuntimeError(result.stderr)
        guarded += ['--u32-parameter-baseline-base', 'HEAD^',
                    '--u32-parameter-baseline-base', 'HEAD']
        original_budget = semantic_baseline.read_text()
        expanded_budget = {identity: count + 1
                           for identity, count in json.loads(original_budget).items()}
        semantic_baseline.write_text(json.dumps(expanded_budget))
        expanded = run(guarded, root)
        if expanded.returncode != 1 or 'baseline grew by 1 compared' not in expanded.stderr:
            raise RuntimeError('semantic parameter baseline expansion was accepted:\n' +
                               expanded.stdout + expanded.stderr)
        semantic_baseline.write_text(original_budget)
        source.write_text('\n' + original_source)
        moved = run(guarded, root)
        if moved.returncode:
            raise RuntimeError('moving a legacy declaration changed its identity:\n' +
                               moved.stdout + moved.stderr)
        source.write_text(original_source.replace('I declared_size();', 'U declared_size();'))
        indirect = run(guarded, root)
        if indirect.returncode != 1 or not any(
            row.startswith('src/probe.cc:18:') and row.endswith(PARAMETER_MESSAGE)
            for row in indirect.stdout.splitlines()
        ):
            raise RuntimeError('changed decltype dependency did not fail semantic comparison:\n' +
                               indirect.stdout + indirect.stderr)
        # Multiple parameters and repeated declarations can share one macro
        # expansion location and even one semantic identity. Both compile units
        # include the same expansion, which must be counted only once per TU.
        macro = root / 'src' / 'macro.h'
        macro.write_text('#define PARAMETER_GROUP void pair(unsigned a, unsigned b); '
                         'void duplicate(unsigned); void duplicate(unsigned);\n'
                         'PARAMETER_GROUP\n')
        source.write_text(original_source + '#include "macro.h"\n')
        second = root / 'src' / 'second.cc'
        second.write_text('#include "macro.h"\n')
        commands.append({'directory': str(root), 'file': str(second),
                         'arguments': [args.clang, '-std=c++23', '-c', str(second),
                                       '-o', str(root / 'build' / 'second.o')]})
        (root / 'build' / 'compile_commands.json').write_text(json.dumps(commands))
        for command in (['git', 'add', 'src'],
                        ['git', '-c', 'commit.gpgsign=false', '-c', 'user.name=Gate Probe',
                         '-c', 'user.email=gate@invalid', 'commit', '-qm', 'macro baseline']):
            result = run(command, root)
            if result.returncode:
                raise RuntimeError(result.stderr)
        macro_snapshot = run([*driver, '--write-u32-parameter-baseline', str(semantic_baseline),
                              '--u32-parameter-inventory', str(inventory)], root)
        rows = [json.loads(row) for row in inventory.read_text().splitlines()]
        macro_rows = [row for row in rows if row['path'] == 'src/macro.h']
        budget = json.loads(semantic_baseline.read_text())
        if macro_snapshot.returncode or len(macro_rows) != 4:
            raise RuntimeError('macro parameters were collapsed or multiplied across TUs:\n' +
                               macro_snapshot.stdout + macro_snapshot.stderr)
        repeated = [key for key, count in budget.items()
                    if key.startswith('src/macro.h:') and count == 2]
        if len(repeated) != 1:
            raise RuntimeError(f'macro semantic baseline lost repeated identity: {budget}')
        budget[repeated[0]] = 1
        semantic_baseline.write_text(json.dumps(budget))
        partial = run([*driver, '--u32-parameter-baseline', str(semantic_baseline),
                       '--u32-parameter-inventory', str(inventory)], root)
        rows = [json.loads(row) for row in inventory.read_text().splitlines()]
        repeated_rows = [row for row in rows if row.get('identity') == repeated[0]]
        if (partial.returncode != 1 or len(repeated_rows) != 2 or
                sum(row['rejected'] for row in repeated_rows) != 1 or
                '5 unmarked unsigned 32-bit parameter declarations, 1 rejected' not in partial.stdout):
            raise RuntimeError('partial macro budget did not reject exactly one parameter:\n' +
                               partial.stdout + partial.stderr)
        semantic_baseline.write_text(json.dumps({
            identity: 2 if identity == repeated[0] else count
            for identity, count in budget.items()
        }))
        for command in (['git', 'add', semantic_baseline.name],
                        ['git', '-c', 'commit.gpgsign=false', '-c', 'user.name=Gate Probe',
                         '-c', 'user.email=gate@invalid', 'commit', '-qm', 'coverage baseline']):
            result = run(command, root)
            if result.returncode:
                raise RuntimeError(result.stderr)
        guarded = [*driver, '--u32-parameter-baseline', str(semantic_baseline),
                   '--u32-parameter-baseline-base', 'HEAD~3',
                   '--u32-parameter-baseline-base', 'HEAD',
                   '--require-u32-parameter-baseline-coverage']
        covered_baseline = run(guarded, root)
        if covered_baseline.returncode:
            raise RuntimeError('fully compiled baseline was rejected:\n' +
                               covered_baseline.stdout + covered_baseline.stderr)
        source.write_text(original_source)
        second.write_text('')
        semantic_baseline.write_text(json.dumps({
            identity: count for identity, count in budget.items()
            if not identity.startswith('src/macro.h:')
        }))
        reduced_output = root / 'reduced-parameters.json'
        missed_baseline = run([*guarded, '--write-u32-parameter-baseline', str(reduced_output)], root)
        if (missed_baseline.returncode != 1 or reduced_output.exists() or
                'src/macro.h: missing production compile coverage for parameter baseline'
                not in missed_baseline.stdout):
            raise RuntimeError('a dropped header was incorrectly treated as migrated:\n' +
                               missed_baseline.stdout + missed_baseline.stderr)
        check_native_parameter_coverage(root / 'native-parameter-coverage', args.clang,
                                        args.plugin.resolve())
        check_strict_prod_integer_static_casts(root / 'strict-integer-static-cast', args.clang,
                                               args.plugin.resolve())
    print('Numeric gate selftest passed: changed casts, arithmetic, parameters, fields, and strict coverage')


if __name__ == '__main__':
    main()
