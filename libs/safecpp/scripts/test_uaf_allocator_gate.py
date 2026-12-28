#!/usr/bin/env python3
"""Exercise rut-uaf-allocator-gate, --strict-uaf-allocators, --allow-uaf-escape-in, and kqueue audit."""
import argparse
import json
from pathlib import Path
import shutil
import subprocess
import tempfile

SAFECPP_ROOT = Path(__file__).resolve().parents[1]
ROOT = (SAFECPP_ROOT.parents[1] if SAFECPP_ROOT.name == 'safecpp' and SAFECPP_ROOT.parent.name == 'libs'
        else SAFECPP_ROOT / 'tests' / 'compat')
RAW_SLICE_MESSAGE = (
    'runtime calls raw SlicePool allocator/deallocator; use SliceLease or SliceSlot'
)
RAW_SLAB_MESSAGE = (
    'runtime calls raw SlabPool allocator/deallocator; use SlabLease or SlabSlot'
)
ESCAPE_MESSAGE = (
    'runtime calls raw linear-lease escape hatch; '
    'keep ownership in SliceLease, SliceSlot, or SlabLease'
)


def run(command, *, cwd):
    return subprocess.run(command, cwd=cwd, text=True, capture_output=True)


def symlink_children(src_dir, dst_dir):
    dst_dir.mkdir(parents=True, exist_ok=True)
    for entry in src_dir.iterdir():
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
    for entry in (ROOT / 'include' / 'rut' / 'runtime').iterdir():
        if entry.name not in exclude_runtime:
            (root / 'include' / 'rut' / 'runtime' / entry.name).symlink_to(
                entry, target_is_directory=entry.is_dir()
            )
    shutil.copy2(SAFECPP_ROOT / 'scripts' / 'check_ast_gates.py', root / 'scripts' / 'check_u64_to_i64.py')
    for case in (SAFECPP_ROOT / 'clang' / 'fixtures').glob('*.cc'):
        (root / 'scripts' / 'clang' / case.name).symlink_to(case)
    for case in (SAFECPP_ROOT / 'clang' / 'fixtures').glob('*.h'):
        (root / 'scripts' / 'clang' / case.name).symlink_to(case)

    tcb_h = root / 'include' / 'rut' / 'runtime' / 'tcb_pool.h'
    tcb_h.write_text(
        '#pragma once\n'
        '#include "rut/common/types.h"\n'
        'namespace rut {\n'
        'struct SlicePool;\n'
        'struct SliceLease {\n'
        '    u8* ptr = nullptr;\n'
        '    void release(SlicePool& pool);\n'
        '    u8* release_ownership() { return ptr; }\n'
        '    static SliceLease adopt_raw(u8* p, i64) { return SliceLease{p}; }\n'
        '};\n'
        'struct SliceSlot {\n'
        '    u8* ptr = nullptr;\n'
        '    static SliceSlot from_raw(u8* p, i64) { return SliceSlot{p}; }\n'
        '};\n'
        'struct SlicePool {\n'
        '    SliceLease alloc_lease() { return SliceLease{alloc()}; }\n'
        '    u8* alloc() { return nullptr; }\n'
        '    void free(u8*) {}\n'
        '};\n'
        'inline void SliceLease::release(SlicePool& pool) { if (ptr) pool.free(ptr); }\n'
        'template <typename T, typename Pool>\n'
        'struct SlabLease {\n'
        '    T* ptr = nullptr;\n'
        '    void release(Pool& pool) { if (ptr) pool.free(ptr); }\n'
        '    T* release_ownership() { return ptr; }\n'
        '};\n'
        'template <typename T, i64 Cap>\n'
        'struct SlabPool {\n'
        '    SlabLease<T, SlabPool> alloc_lease() { return SlabLease<T, SlabPool>{alloc()}; }\n'
        '    T* alloc() { return nullptr; }\n'
        '    void free(T*) {}\n'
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


def test_strict_allocator_and_escape_allowlist(plugin, clang):
    with tempfile.TemporaryDirectory(prefix='rut-uaf-alloc-gate-') as tmp:
        root = Path(tmp)
        setup_mini_repo(root)

        legacy_h = root / 'include' / 'rut' / 'runtime' / 'legacy_escape.h'
        clean_h = root / 'include' / 'rut' / 'runtime' / 'clean_linear.h'
        tu_cc = root / 'src' / 'runtime' / 'unit.cc'

        legacy_h.write_text(
            '#pragma once\n'
            '#include "rut/runtime/tcb_pool.h"\n'
            'namespace rut {\n'
            'inline u8* legacy_escape(SlicePool& pool) {\n'
            '    SliceLease lease = pool.alloc_lease();\n'
            '    return lease.release_ownership();\n'
            '}\n'
            '}  // namespace rut\n'
        )
        clean_h.write_text(
            '#pragma once\n'
            '#include "rut/runtime/tcb_pool.h"\n'
            'namespace rut {\n'
            'struct Item { i64 v; };\n'
            'inline void clean_use(SlicePool& pool, SlabPool<Item, 4>& slab) {\n'
            '    SliceLease l = pool.alloc_lease();\n'
            '    l.release(pool);\n'
            '    auto sl = slab.alloc_lease();\n'
            '    sl.release(slab);\n'
            '}\n'
            '}  // namespace rut\n'
        )
        tu_cc.write_text(
            '#include "rut/runtime/legacy_escape.h"\n'
            '#include "rut/runtime/clean_linear.h"\n'
            'namespace rut {\n'
            'void entry(SlicePool& pool, SlabPool<Item, 4>& slab) {\n'
            '    (void)legacy_escape(pool);\n'
            '    clean_use(pool, slab);\n'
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

        # 1. --allow-uaf-escape-in without --strict-uaf-allocators fails argument validation.
        r = invoke('--allow-uaf-escape-in', 'include/rut/runtime/legacy_escape.h')
        assert r.returncode != 0, r.stdout + r.stderr
        assert '--allow-uaf-escape-in requires --strict-uaf-allocators' in r.stderr, r.stderr

        # 2. --strict-uaf-allocators rejects unallowlisted escape hatch.
        r = invoke('--strict-uaf-allocators')
        assert r.returncode != 0, r.stdout + r.stderr
        assert ESCAPE_MESSAGE in r.stdout, r.stdout + '\nSTDERR:\n' + r.stderr

        # 3. Allowlisting legacy_escape.h passes and writes inventory.
        inv = root / 'alloc-inv.jsonl'
        r = invoke('--strict-uaf-allocators',
                   '--allow-uaf-escape-in', 'include/rut/runtime/legacy_escape.h',
                   '--uaf-allocator-inventory', str(inv))
        assert r.returncode == 0, r.stdout + r.stderr
        rows = [json.loads(line) for line in inv.read_text().splitlines() if line]
        assert len(rows) == 1 and rows[0]['kind'] == 'escape' and rows[0]['rejected'] is False, rows

        # 4. Stale allowlist entry for clean_linear.h is rejected.
        r = invoke('--strict-uaf-allocators',
                   '--allow-uaf-escape-in', 'include/rut/runtime/legacy_escape.h',
                   '--allow-uaf-escape-in', 'include/rut/runtime/clean_linear.h')
        assert r.returncode != 0, r.stdout + r.stderr
        assert 'unused --allow-uaf-escape-in entry' in r.stdout, r.stdout + '\nSTDERR:\n' + r.stderr

        # 5. Raw SlicePool::alloc inside even an allowlisted escape file is ALWAYS rejected.
        legacy_h.write_text(
            '#pragma once\n'
            '#include "rut/runtime/tcb_pool.h"\n'
            'namespace rut {\n'
            'inline u8* legacy_escape(SlicePool& pool) {\n'
            '    SliceLease lease = pool.alloc_lease();\n'
            '    (void)pool.alloc();\n'
            '    return lease.release_ownership();\n'
            '}\n'
            '}  // namespace rut\n'
        )
        r = invoke('--strict-uaf-allocators',
                   '--allow-uaf-escape-in', 'include/rut/runtime/legacy_escape.h')
        assert r.returncode != 0, r.stdout + r.stderr
        assert RAW_SLICE_MESSAGE in r.stdout, r.stdout + '\nSTDERR:\n' + r.stderr

        # 6. Raw SlabPool::alloc in clean_linear.h is rejected.
        legacy_h.write_text(
            '#pragma once\n'
            '#include "rut/runtime/tcb_pool.h"\n'
            'namespace rut {\n'
            'inline u8* legacy_escape(SlicePool& pool) {\n'
            '    SliceLease lease = pool.alloc_lease();\n'
            '    return lease.release_ownership();\n'
            '}\n'
            '}  // namespace rut\n'
        )
        clean_h.write_text(
            '#pragma once\n'
            '#include "rut/runtime/tcb_pool.h"\n'
            'namespace rut {\n'
            'struct Item { i64 v; };\n'
            'inline void clean_use(SlicePool& pool, SlabPool<Item, 4>& slab) {\n'
            '    (void)pool;\n'
            '    Item* p = slab.alloc();\n'
            '    slab.free(p);\n'
            '}\n'
            '}  // namespace rut\n'
        )
        r = invoke('--strict-uaf-allocators',
                   '--allow-uaf-escape-in', 'include/rut/runtime/legacy_escape.h')
        assert r.returncode != 0, r.stdout + r.stderr
        assert RAW_SLAB_MESSAGE in r.stdout, r.stdout + '\nSTDERR:\n' + r.stderr


def test_kqueue_allocator_gate(plugin, clang):
    with tempfile.TemporaryDirectory(prefix='rut-kqueue-alloc-gate-') as tmp:
        root = Path(tmp)
        setup_mini_repo(root, exclude_runtime=('kqueue_backend.h', 'kqueue_event_loop.h'))

        backend_h = root / 'include' / 'rut' / 'runtime' / 'kqueue_backend.h'
        loop_h = root / 'include' / 'rut' / 'runtime' / 'kqueue_event_loop.h'
        backend_cc = root / 'src' / 'runtime' / 'kqueue_backend.cc'
        callbacks_cc = root / 'src' / 'runtime' / 'callbacks.cc'

        backend_h.write_text('#pragma once\nnamespace rut { struct KqueueBackend {}; }\n')
        loop_h.write_text(
            '#pragma once\n'
            '#include "rut/runtime/tcb_pool.h"\n'
            '#include "rut/runtime/kqueue_backend.h"\n'
            'namespace rut {\n'
            'inline u8* kq_escape(SlicePool& pool) {\n'
            '    SliceLease l = pool.alloc_lease();\n'
            '    return l.release_ownership();\n'
            '}\n'
            '}  // namespace rut\n'
        )
        backend_cc.write_text('#include "rut/runtime/kqueue_backend.h"\n')
        callbacks_cc.write_text(
            '#include "rut/runtime/kqueue_event_loop.h"\n'
            'namespace rut { void kq_entry(SlicePool& p) { (void)kq_escape(p); } }\n'
        )
        (root / 'build' / 'compile_commands.json').write_text(json.dumps([
            {
                'directory': str(root / 'build'),
                'file': str(backend_cc),
                'command': f'{clang} -std=c++23 -I{root / "include"} -c {backend_cc} -o {root / "build" / "kqueue_backend.o"}',
            },
            {
                'directory': str(root / 'build'),
                'file': str(callbacks_cc),
                'command': f'{clang} -std=c++23 -I{root / "include"} -c {callbacks_cc} -o {root / "build" / "callbacks.o"}',
            },
        ]))
        base = init_git(root)

        def invoke(*extra):
            return run([
                'python3', str(root / 'scripts' / 'check_u64_to_i64.py'),
                '--skip-self-tests',
                str(root / 'build'), str(plugin), '--clang', clang,
                '--audit-kqueue-parameters', '--u32-parameter-base', base,
                '--uaf-pointer-base', base, *extra,
            ], cwd=root)

        r = invoke('--strict-uaf-allocators')
        assert r.returncode != 0, r.stdout + r.stderr
        assert ESCAPE_MESSAGE in r.stdout, r.stdout + '\nSTDERR:\n' + r.stderr

        r = invoke('--strict-uaf-allocators',
                   '--allow-uaf-escape-in', 'include/rut/runtime/kqueue_event_loop.h')
        assert r.returncode == 0, r.stdout + r.stderr

        loop_h.write_text(
            '#pragma once\n'
            '#include "rut/runtime/tcb_pool.h"\n'
            '#include "rut/runtime/kqueue_backend.h"\n'
            'namespace rut {\n'
            'inline u8* kq_escape(SlicePool& pool) {\n'
            '    return pool.alloc();\n'
            '}\n'
            '}  // namespace rut\n'
        )
        r = invoke('--strict-uaf-allocators',
                   '--allow-uaf-escape-in', 'include/rut/runtime/kqueue_event_loop.h')
        assert r.returncode != 0, r.stdout + r.stderr
        assert RAW_SLICE_MESSAGE in r.stdout, r.stdout + '\nSTDERR:\n' + r.stderr


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('plugin', type=Path)
    parser.add_argument('--clang', default='clang')
    args = parser.parse_args()
    plugin = args.plugin.resolve()
    test_strict_allocator_and_escape_allowlist(plugin, args.clang)
    test_kqueue_allocator_gate(plugin, args.clang)
    print('uaf allocator gate tests passed')


if __name__ == '__main__':
    main()
