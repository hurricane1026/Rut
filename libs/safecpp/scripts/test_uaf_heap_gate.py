#!/usr/bin/env python3
"""Exercise rut-uaf-heap-gate, --strict-uaf-heap, --allow-uaf-heap-in, and kqueue audit."""
import argparse
import json
from pathlib import Path
import shutil
import subprocess
import tempfile

SAFECPP_ROOT = Path(__file__).resolve().parents[1]
ROOT = (SAFECPP_ROOT.parents[1] if SAFECPP_ROOT.name == 'safecpp' and SAFECPP_ROOT.parent.name == 'libs'
        else SAFECPP_ROOT / 'tests' / 'compat')
HEAP_ALLOC_MESSAGE = (
    'runtime calls raw heap allocator/deallocator; use Arena, SlicePool, or SlabPool'
)
HEAP_NEW_DELETE_MESSAGE = (
    'runtime uses raw heap new/delete; use Arena, SlicePool, or SlabPool'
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


def init_git(root):
    run(['git', 'init'], cwd=root)
    run(['git', 'config', 'user.email', 'test@example.com'], cwd=root)
    run(['git', 'config', 'user.name', 'Test'], cwd=root)
    run(['git', 'add', '.'], cwd=root)
    result = run(['git', 'commit', '-m', 'baseline'], cwd=root)
    assert result.returncode == 0, result.stderr
    return run(['git', 'rev-parse', 'HEAD'], cwd=root).stdout.strip()


def test_strict_heap_gate(plugin, clang):
    with tempfile.TemporaryDirectory(prefix='rut-uaf-heap-gate-') as tmp:
        root = Path(tmp)
        setup_mini_repo(root)

        legacy_h = root / 'include' / 'rut' / 'runtime' / 'legacy_heap.h'
        clean_h = root / 'include' / 'rut' / 'runtime' / 'clean_arena.h'
        tu_cc = root / 'src' / 'runtime' / 'unit.cc'

        legacy_h.write_text(
            '#pragma once\n'
            'extern "C" { void* malloc(unsigned long); void free(void*); }\n'
            'namespace rut {\n'
            'inline void legacy_alloc() { void* p = malloc(16); free(p); }\n'
            '}  // namespace rut\n'
        )
        clean_h.write_text(
            '#pragma once\n'
            '#include <new>\n'
            '#include "rut/common/types.h"\n'
            'namespace rut {\n'
            'struct Box { i64 x; };\n'
            'inline Box* placement_ok(u8* buf) { return new (buf) Box{1}; }\n'
            '}  // namespace rut\n'
        )
        tu_cc.write_text(
            '#include "rut/runtime/legacy_heap.h"\n'
            '#include "rut/runtime/clean_arena.h"\n'
            'namespace rut {\n'
            'void entry(u8* buf) { legacy_alloc(); (void)placement_ok(buf); }\n'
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

        # 1. --allow-uaf-heap-in requires --strict-uaf-heap.
        r = invoke('--allow-uaf-heap-in', 'include/rut/runtime/legacy_heap.h')
        assert r.returncode != 0, r.stdout + r.stderr
        assert '--allow-uaf-heap-in requires --strict-uaf-heap' in r.stderr, r.stderr

        # 2. --strict-uaf-heap rejects unallowlisted malloc/free.
        r = invoke('--strict-uaf-heap')
        assert r.returncode != 0, r.stdout + r.stderr
        assert HEAP_ALLOC_MESSAGE in r.stdout, r.stdout + '\nSTDERR:\n' + r.stderr

        # 3. Allowlisting legacy_heap.h passes and placement new in clean_arena.h is allowed.
        inv = root / 'heap-inv.jsonl'
        r = invoke('--strict-uaf-heap',
                   '--allow-uaf-heap-in', 'include/rut/runtime/legacy_heap.h',
                   '--uaf-heap-inventory', str(inv))
        assert r.returncode == 0, r.stdout + '\nSTDERR:\n' + r.stderr
        rows = [json.loads(line) for line in inv.read_text().splitlines() if line]
        assert len(rows) == 2 and all(not row['rejected'] for row in rows), rows

        # 4. Stale allowlist entry for clean_arena.h is rejected.
        r = invoke('--strict-uaf-heap',
                   '--allow-uaf-heap-in', 'include/rut/runtime/legacy_heap.h',
                   '--allow-uaf-heap-in', 'include/rut/runtime/clean_arena.h')
        assert r.returncode != 0, r.stdout + r.stderr
        assert 'unused --allow-uaf-heap-in entry' in r.stdout, r.stdout + '\nSTDERR:\n' + r.stderr

        # 5. Adding non-placement new/delete in clean_arena.h fails.
        clean_h.write_text(
            '#pragma once\n'
            '#include <new>\n'
            '#include "rut/common/types.h"\n'
            'namespace rut {\n'
            'struct Box { i64 x; };\n'
            'inline Box* placement_ok(u8*) { Box* b = new Box{1}; delete b; return nullptr; }\n'
            '}  // namespace rut\n'
        )
        r = invoke('--strict-uaf-heap',
                   '--allow-uaf-heap-in', 'include/rut/runtime/legacy_heap.h')
        assert r.returncode != 0, r.stdout + r.stderr
        assert HEAP_NEW_DELETE_MESSAGE in r.stdout, r.stdout + '\nSTDERR:\n' + r.stderr


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('plugin', type=Path)
    parser.add_argument('--clang', default='clang')
    args = parser.parse_args()
    test_strict_heap_gate(args.plugin.resolve(), args.clang)
    print('uaf heap gate tests passed')


if __name__ == '__main__':
    main()
