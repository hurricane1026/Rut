#!/usr/bin/env python3
"""Exercise rut-uaf-cfg-gate, --strict-uaf-cfg, --allow-uaf-cfg-in, and kqueue audit."""
import argparse
import json
from pathlib import Path
import shutil
import subprocess
import tempfile

SAFECPP_ROOT = Path(__file__).resolve().parents[1]
ROOT = (SAFECPP_ROOT.parents[1] if SAFECPP_ROOT.name == 'safecpp' and SAFECPP_ROOT.parent.name == 'libs'
        else SAFECPP_ROOT / 'tests' / 'compat')
ALIAS_MESSAGE = (
    'use of pointer or reference alias after owning lease/slot was released or overwritten'
)
CONN_MESSAGE = (
    'use of connection or pooled object after close/free on this path'
)


def run(command, *, cwd):
    return subprocess.run(command, cwd=cwd, text=True, capture_output=True)


def symlink_children(src_dir, dst_dir, *, exclude=()):
    dst_dir.mkdir(parents=True, exist_ok=True)
    for entry in src_dir.iterdir():
        if entry.name not in exclude:
            (dst_dir / entry.name).symlink_to(entry, target_is_directory=entry.is_dir())


def setup_mini_repo(root, *, exclude_runtime=()):
    (root / 'src' / 'runtime').mkdir(parents=True)
    (root / 'include' / 'rut' / 'runtime').mkdir(parents=True)
    (root / 'build').mkdir()
    (root / 'scripts' / 'clang').mkdir(parents=True)
    (root / 'include' / 'core').symlink_to(ROOT / 'include' / 'core', target_is_directory=True)
    symlink_children(ROOT / 'include' / 'rut' / 'common', root / 'include' / 'rut' / 'common')
    if not (root / 'include' / 'safecpp').exists():
        (root / 'include' / 'safecpp').symlink_to(SAFECPP_ROOT / 'include' / 'safecpp', target_is_directory=True)
    symlink_children(
        ROOT / 'include' / 'rut' / 'runtime',
        root / 'include' / 'rut' / 'runtime',
        exclude=exclude_runtime,
    )
    shutil.copy2(SAFECPP_ROOT / 'scripts' / 'check_ast_gates.py', root / 'scripts' / 'check_u64_to_i64.py')
    for case in (SAFECPP_ROOT / 'clang' / 'fixtures').glob('*.cc'):
        (root / 'scripts' / 'clang' / case.name).symlink_to(case)
    for case in (SAFECPP_ROOT / 'clang' / 'fixtures').glob('*.h'):
        (root / 'scripts' / 'clang' / case.name).symlink_to(case)

    (root / 'include' / 'rut' / 'runtime' / 'cfg_types.h').write_text(
        '#pragma once\n'
        '#include "rut/common/types.h"\n'
        'namespace rut {\n'
        'struct SlicePool {};\n'
        'struct SliceLease {\n'
        '    u8* ptr = nullptr;\n'
        '    u8* data() const { return ptr; }\n'
        '    void release(SlicePool&) { ptr = nullptr; }\n'
        '};\n'
        'struct Connection { i64 fd = -1; };\n'
        'struct FakeLoop {\n'
        '    SlicePool pool;\n'
        '    void free_conn(Connection&) {}\n'
        '};\n'
        '}  // namespace rut\n'
    )


def init_git(root):
    run(['git', 'init'], cwd=root)
    run(['git', 'config', 'user.email', 'test@example.com'], cwd=root)
    run(['git', 'config', 'user.name', 'Test'], cwd=root)
    run(['git', 'add', '.'], cwd=root)
    result = run(['git', 'commit', '-m', 'baseline'], cwd=root)
    assert result.returncode == 0, result.stderr
    return run(['git', 'rev-parse', 'HEAD'], cwd=root).stdout.strip()


def test_strict_cfg_gate(plugin, clang):
    with tempfile.TemporaryDirectory(prefix='rut-uaf-cfg-gate-') as tmp:
        root = Path(tmp)
        setup_mini_repo(root)

        buggy_h = root / 'include' / 'rut' / 'runtime' / 'buggy_cfg.h'
        clean_h = root / 'include' / 'rut' / 'runtime' / 'clean_cfg.h'
        tu_cc = root / 'src' / 'runtime' / 'unit.cc'

        buggy_h.write_text(
            '#pragma once\n'
            '#include "rut/runtime/cfg_types.h"\n'
            'namespace rut {\n'
            'inline void use_after_release(SlicePool& pool) {\n'
            '    SliceLease lease{nullptr};\n'
            '    u8* p = lease.data();\n'
            '    lease.release(pool);\n'
            '    p[0] = 1;\n'
            '}\n'
            '}  // namespace rut\n'
        )
        clean_h.write_text(
            '#pragma once\n'
            '#include "rut/runtime/cfg_types.h"\n'
            'namespace rut {\n'
            'inline void clean_release(SlicePool& pool, bool early) {\n'
            '    SliceLease lease{nullptr};\n'
            '    u8* p = lease.data();\n'
            '    if (early) { lease.release(pool); return; }\n'
            '    p[0] = 2;\n'
            '    lease.release(pool);\n'
            '}\n'
            '}  // namespace rut\n'
        )
        tu_cc.write_text(
            '#include "rut/runtime/buggy_cfg.h"\n'
            '#include "rut/runtime/clean_cfg.h"\n'
            'namespace rut {\n'
            'void entry(SlicePool& pool, bool early) {\n'
            '    use_after_release(pool);\n'
            '    clean_release(pool, early);\n'
            '}\n'
            '}  // namespace rut\n'
        )
        (root / 'build' / 'compile_commands.json').write_text(json.dumps([{
            'directory': str(root / 'build'),
            'file': str(tu_cc),
            'command': f'{clang} -std=c++23 -I{root / "include"} -c {tu_cc} -o {root / "build" / "unit.o"}',
        }]))
        base = init_git(root)

        def invoke(*extra):
            return run([
                'python3', str(root / 'scripts' / 'check_u64_to_i64.py'),
                '--skip-self-tests',
                str(root / 'build'), str(plugin), '--clang', clang, '--jobs', '1',
                '--cast-base', base, '--mixed-sign-compare-base', base,
                '--signed-buffer-base', base, '--uaf-pointer-base', base,
                '--u32-parameter-base', base, '--32bit-field-base', base,
                '--nodiscard-base', base, '--overflow-base', base,
                '--arithmetic-narrowing-base', base,
                *extra,
            ], cwd=root)

        # 1. --allow-uaf-cfg-in requires --strict-uaf-cfg.
        r = invoke('--allow-uaf-cfg-in', 'include/rut/runtime/buggy_cfg.h')
        assert r.returncode != 0, r.stdout + r.stderr
        assert '--allow-uaf-cfg-in requires --strict-uaf-cfg' in r.stderr, r.stderr

        # 2. --strict-uaf-cfg rejects alias use-after-release.
        r = invoke('--strict-uaf-cfg')
        assert r.returncode != 0, r.stdout + r.stderr
        assert ALIAS_MESSAGE in r.stdout, r.stdout + '\nSTDERR:\n' + r.stderr

        # 3. Allowlisting buggy_cfg.h passes and writes inventory.
        inv = root / 'cfg-inv.jsonl'
        r = invoke('--strict-uaf-cfg',
                   '--allow-uaf-cfg-in', 'include/rut/runtime/buggy_cfg.h',
                   '--uaf-cfg-inventory', str(inv))
        assert r.returncode == 0, r.stdout + '\nSTDERR:\n' + r.stderr
        rows = [json.loads(line) for line in inv.read_text().splitlines() if line]
        assert len(rows) == 1 and rows[0]['rejected'] is False, rows

        # 4. Stale allowlist entry for clean_cfg.h fails.
        r = invoke('--strict-uaf-cfg',
                   '--allow-uaf-cfg-in', 'include/rut/runtime/buggy_cfg.h',
                   '--allow-uaf-cfg-in', 'include/rut/runtime/clean_cfg.h')
        assert r.returncode != 0, r.stdout + r.stderr
        assert 'unused --allow-uaf-cfg-in entry' in r.stdout, r.stdout + '\nSTDERR:\n' + r.stderr

        # 5. Use-after-free on Connection in clean_cfg.h fails.
        clean_h.write_text(
            '#pragma once\n'
            '#include "rut/runtime/cfg_types.h"\n'
            'namespace rut {\n'
            'inline void clean_release(SlicePool&, bool) {\n'
            '    FakeLoop loop;\n'
            '    Connection c;\n'
            '    loop.free_conn(c);\n'
            '    c.fd = 0;\n'
            '}\n'
            '}  // namespace rut\n'
        )
        r = invoke('--strict-uaf-cfg',
                   '--allow-uaf-cfg-in', 'include/rut/runtime/buggy_cfg.h')
        assert r.returncode != 0, r.stdout + r.stderr
        assert CONN_MESSAGE in r.stdout, r.stdout + '\nSTDERR:\n' + r.stderr


def test_cfg_completion(plugin, clang):
    with tempfile.TemporaryDirectory(prefix='rut-cfg-completion-') as tmp:
        root = Path(tmp).resolve()
        unit = root / 'src/runtime/limits.cc'
        unit.parent.mkdir(parents=True)
        command = [
            clang, '-std=c++23', '-fsyntax-only', '-Xclang', '-load', '-Xclang', str(plugin),
            '-Xclang', '-add-plugin', '-Xclang', 'rut-uaf-cfg-gate',
            '-Xclang', '-plugin-arg-rut-uaf-cfg-gate', '-Xclang', str(root),
            '-Xclang', '-plugin-arg-rut-uaf-cfg-gate', '-Xclang', 'report-completion',
            str(unit),
        ]

        def check(source, failure=None):
            unit.write_text(source)
            result = run(command, cwd=root)
            markers = [line for line in result.stderr.splitlines()
                       if line.startswith('safecpp-uaf-complete: cfg ')]
            if failure is None:
                if result.returncode or markers != [f'safecpp-uaf-complete: cfg 0 {unit}']:
                    raise RuntimeError(f'expected one completed CFG analysis\n{result.stderr}')
            elif (result.returncode == 0 or markers or
                  'error: incomplete UAF CFG analysis' not in result.stderr or
                  failure not in result.stderr):
                raise RuntimeError(f'expected incomplete CFG analysis ({failure})\n{result.stderr}')

        # Independent branches grow the graph without deep AST nesting.
        def branches(count):
            return 'if (n) --n;\n' * count + 'return n;\n'

        check('int bounded(int n) {\n' + branches(2000) + '}')
        check('int large(int n) {\n' + branches(2100) + '}', 'CFG exceeds 4096 blocks')
        check('int apply(int x) { return [](auto n) {\n' + branches(2100) + '}(x); }',
              'CFG exceeds 4096 blocks')

        # Reverse assignments propagate a parameter one position per iteration.
        def shift(count):
            slots = ''.join(f'State* p{i} = nullptr;\n' for i in range(1, count + 1))
            moves = ''.join(f'p{i} = p{i - 1};\n' for i in range(count, 0, -1))
            return ('struct State {};\nvoid shift(bool active, State* p0) {\n'
                    + slots + 'while (active) {\n' + moves + '}\n}\n')

        check(shift(4))
        check(shift(96), 'dataflow step limit reached')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('plugin', type=Path)
    parser.add_argument('--clang', default='clang')
    args = parser.parse_args()
    test_cfg_completion(args.plugin.resolve(), args.clang)
    test_strict_cfg_gate(args.plugin.resolve(), args.clang)
    print('uaf cfg gate tests passed')


if __name__ == '__main__':
    main()
