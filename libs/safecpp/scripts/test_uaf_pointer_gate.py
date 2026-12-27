#!/usr/bin/env python3
"""Exercise --uaf-pointer-base, type-origin tracking, strict headers, and kqueue audit."""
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
POOLED_MESSAGE = (
    'persistent runtime field stores raw pooled-object pointer; use ConnHandle or PoolHandle'
)
RCU_MESSAGE = (
    'persistent runtime field stores raw RCU config pointer; use PinnedConfigSlot or EpochLease'
)
SLICE_MESSAGE = (
    'persistent runtime field stores raw byte-slice pointer; use SliceSlot, SliceLease, or BufSpan'
)
VOID_MESSAGE = (
    'persistent runtime field stores raw void* pointer; use typed handle or ownership slot'
)
ORIGIN_MESSAGE = 'type source introduces a raw UAF-prone pointer field'


def run(command, *, cwd):
    return subprocess.run(command, cwd=cwd, text=True, capture_output=True)


def symlink_children(src_dir, dst_dir):
    dst_dir.mkdir(parents=True, exist_ok=True)
    for entry in src_dir.iterdir():
        (dst_dir / entry.name).symlink_to(entry, target_is_directory=entry.is_dir())


def test_kqueue_uaf_gate(plugin, clang):
    with tempfile.TemporaryDirectory(prefix='rut-kqueue-uaf-gate-') as tmp:
        root = Path(tmp)
        (root / 'src' / 'runtime').mkdir(parents=True)
        (root / 'include' / 'rut' / 'runtime').mkdir(parents=True)
        (root / 'build').mkdir()
        (root / 'scripts').mkdir()
        (root / 'include' / 'core').symlink_to(
            ROOT / 'include' / 'core', target_is_directory=True
        )
        symlink_children(ROOT / 'include' / 'rut' / 'common', root / 'include' / 'rut' / 'common')
        if not (root / 'include' / 'safecpp').exists():
            (root / 'include' / 'safecpp').symlink_to(
                SAFECPP_ROOT / 'include' / 'safecpp', target_is_directory=True
            )
        shutil.copy2(SAFECPP_ROOT / 'scripts' / 'check_ast_gates.py', root / 'scripts' / 'check_u64_to_i64.py')

        backend_h = root / 'include' / 'rut' / 'runtime' / 'kqueue_backend.h'
        loop_h = root / 'include' / 'rut' / 'runtime' / 'kqueue_event_loop.h'
        backend_cc = root / 'src' / 'runtime' / 'kqueue_backend.cc'
        callbacks_cc = root / 'src' / 'runtime' / 'callbacks.cc'

        backend_h_baseline = (
            '#pragma once\n'
            '#include "rut/common/types.h"\n'
            'namespace rut {\n'
            'struct Connection {};\n'
            'using KqueueContext = i64;\n'
            'using KqueueTarget = i64;\n'
            'template <typename T> struct KqueueHolder { T* held; };\n'
            'struct KqueueBackend {\n'
            '    void* legacy_ctx = nullptr;\n'
            '};\n'
            '}  // namespace rut\n'
        )
        loop_h_baseline = (
            '#pragma once\n'
            '#include "rut/runtime/kqueue_backend.h"\n'
            'namespace rut {\n'
            'struct KqueueEventLoop {\n'
            '    KqueueContext ctx{};\n'
            '    KqueueHolder<KqueueTarget> holder{};\n'
            '};\n'
            '}  // namespace rut\n'
        )
        backend_h.write_text(backend_h_baseline)
        loop_h.write_text(loop_h_baseline)
        backend_cc.write_text('#include "rut/runtime/kqueue_backend.h"\n')
        callbacks_cc.write_text('#include "rut/runtime/kqueue_event_loop.h"\n')

        commands = [
            {
                'directory': str(root),
                'file': str(backend_cc),
                'arguments': [clang, '-std=c++23', '-I' + str(root / 'include'), '-I' + str(SAFECPP_ROOT / 'include'),
                              '-c', str(backend_cc), '-o', str(root / 'build' / 'kb.o')],
            },
            {
                'directory': str(root),
                'file': str(callbacks_cc),
                'arguments': [clang, '-std=c++23', '-I' + str(root / 'include'), '-I' + str(SAFECPP_ROOT / 'include'),
                              '-c', str(callbacks_cc), '-o', str(root / 'build' / 'cb.o')],
            },
        ]
        (root / 'build' / 'compile_commands.json').write_text(json.dumps(commands))
        for command in (
            ['git', 'init', '-q'],
            ['git', 'add', 'src', 'include', 'scripts'],
            ['git', '-c', 'user.name=Gate Probe', '-c', 'user.email=gate@invalid',
             'commit', '-qm', 'kqueue baseline'],
        ):
            result = run(command, cwd=root)
            if result.returncode:
                raise RuntimeError(result.stderr)

        inventory = root / 'kqueue-uaf.jsonl'
        driver = [
            sys.executable, str(root / 'scripts' / 'check_u64_to_i64.py'),
            str(root / 'build'), str(plugin), '--clang', clang, '--skip-self-tests',
            '--audit-kqueue-parameters',
            '--u32-parameter-base', 'HEAD',
            '--32bit-field-base', 'HEAD',
            '--uaf-pointer-base', 'HEAD',
            '--uaf-pointer-inventory', str(inventory),
        ]
        baseline = run(driver, cwd=root)
        baseline_rows = [json.loads(line) for line in inventory.read_text().splitlines()]
        if (baseline.returncode != 0 or
                '3/3 native kqueue sources covered' not in baseline.stdout or
                '0 changed sites rejected' not in baseline.stdout or
                len(baseline_rows) != 1 or
                baseline_rows[0]['kind'] != 'field' or
                baseline_rows[0]['rejected'] is not False):
            raise RuntimeError('kqueue UAF baseline failed:\n' +
                               baseline.stdout + baseline.stderr)

        # Native coverage must include a test translation unit, not merely the
        # headers reached by the runtime callbacks.
        coverage = root / 'coverage.json'
        strict = [*driver, '--strict-uaf-pointers', '--strict-uaf-allocators',
                  '--strict-uaf-heap', '--strict-uaf-cfg', '--uaf-coverage', str(coverage)]
        backend_h.write_text(backend_h_baseline.replace('    void* legacy_ctx = nullptr;', ''))
        missing = run(strict, cwd=root)
        if (missing.returncode != 1 or
                json.loads(coverage.read_text())['missing'] != ['tests/test_kqueue.cc']):
            raise RuntimeError('missing kqueue test was not reported\n' + missing.stdout + missing.stderr)
        test_cc = root / 'tests' / 'test_kqueue.cc'
        test_cc.parent.mkdir()
        test_cc.write_text('#include "rut/runtime/kqueue_event_loop.h"\n')
        test_command = dict(directory=str(root), file=str(test_cc),
                            arguments=[clang, '-std=c++23', '-Iinclude', '-c', str(test_cc),
                                       '-o', 'build/test.o'])
        database = root / 'build' / 'compile_commands.json'
        database.write_text(json.dumps([*commands, test_command]))
        complete = run(strict, cwd=root)
        data = json.loads(coverage.read_text())
        if (complete.returncode or data['missing'] or len(data['seen']) != 4 or
                data['other_files'] != ['tests/test_kqueue.cc']):
            raise RuntimeError('kqueue coverage mismatch\n' + complete.stdout + complete.stderr)
        # Multiple commands see the same field. Reconcile each warning before
        # merging duplicate sites into the single rejected inventory row.
        backend_h.write_text(backend_h_baseline)
        rejected = run(strict, cwd=root)
        rows = [json.loads(line) for line in inventory.read_text().splitlines()]
        if (rejected.returncode != 1 or 'warning count mismatch' in rejected.stderr or
                len(rows) != 1 or rows[0]['rejected'] is not True):
            raise RuntimeError('kqueue warning accounting failed\n' + rejected.stdout + rejected.stderr)
        backend_h.write_text(backend_h_baseline.replace('    void* legacy_ctx = nullptr;', ''))

        # The database label alone cannot establish which file Clang visited.
        wrong_input = dict(test_command, arguments=commands[0]['arguments'])
        database.write_text(json.dumps([*commands, wrong_input]))
        mismatch = run(strict, cwd=root)
        if not mismatch.returncode or 'unexpected UAF input' not in mismatch.stderr:
            raise RuntimeError('kqueue accepted a mismatched input\n' + mismatch.stdout + mismatch.stderr)
        database.write_text(json.dumps(commands))
        backend_h.write_text(backend_h_baseline)

        # Adding a new Connection* field in KqueueEventLoop must fail.
        loop_h.write_text(
            loop_h_baseline.replace('};\n}  // namespace rut',
                                    '    Connection* raw_conn = nullptr;\n};\n}  // namespace rut')
        )
        added = run(driver, cwd=root)
        if added.returncode != 1 or POOLED_MESSAGE not in added.stdout:
            raise RuntimeError('kqueue new Connection* field did not fail:\n' +
                               added.stdout + added.stderr)

        # Omitting --uaf-pointer-base in --audit-kqueue-parameters must fail closed.
        no_uaf_base_driver = [
            sys.executable, str(root / 'scripts' / 'check_u64_to_i64.py'),
            str(root / 'build'), str(plugin), '--clang', clang, '--skip-self-tests',
            '--audit-kqueue-parameters',
            '--u32-parameter-base', 'HEAD',
            '--32bit-field-base', 'HEAD',
        ]
        fail_closed = run(no_uaf_base_driver, cwd=root)
        if fail_closed.returncode != 1 or POOLED_MESSAGE not in fail_closed.stdout:
            raise RuntimeError('kqueue audit without --uaf-pointer-base did not fail closed:\n' +
                               fail_closed.stdout + fail_closed.stderr)

        # Adding a new void* field in kqueue_backend.cc must fail.
        loop_h.write_text(loop_h_baseline)
        backend_cc.write_text(
            '#include "rut/runtime/kqueue_backend.h"\n'
            'namespace rut { struct KqueueScratch { void* raw_ptr = nullptr; }; }\n'
        )
        backend_cc_fail = run(driver, cwd=root)
        if backend_cc_fail.returncode != 1 or VOID_MESSAGE not in backend_cc_fail.stdout:
            raise RuntimeError('kqueue_backend.cc new void* field did not fail:\n' +
                               backend_cc_fail.stdout + backend_cc_fail.stderr)
        backend_cc.write_text('#include "rut/runtime/kqueue_backend.h"\n')

        # Mutating ONLY the alias KqueueContext -> void* must fail with origin kind.
        backend_h.write_text(
            backend_h_baseline.replace('using KqueueContext = i64;', 'using KqueueContext = void*;')
        )
        alias_fail = run(driver, cwd=root)
        alias_rows = [json.loads(line) for line in inventory.read_text().splitlines()]
        if (alias_fail.returncode != 1 or ORIGIN_MESSAGE not in alias_fail.stdout or
                not any(row['kind'] == 'origin' and row['rejected'] for row in alias_rows)):
            raise RuntimeError('kqueue alias-only mutation did not fail:\n' +
                               alias_fail.stdout + alias_fail.stderr)

        # Mutating ONLY the template-argument alias KqueueTarget -> Connection must fail.
        backend_h.write_text(
            backend_h_baseline.replace('using KqueueTarget = i64;', 'using KqueueTarget = Connection;')
        )
        tpl_alias_fail = run(driver, cwd=root)
        if tpl_alias_fail.returncode != 1 or ORIGIN_MESSAGE not in tpl_alias_fail.stdout:
            raise RuntimeError('kqueue template-argument alias-only mutation did not fail:\n' +
                               tpl_alias_fail.stdout + tpl_alias_fail.stderr)

        # Global --strict-uaf-pointers must reject unchanged legacy fields in native kqueue audit.
        backend_h.write_text(backend_h_baseline)
        kqueue_global_fail = run([*driver, '--strict-uaf-pointers'], cwd=root)
        kqueue_global_rows = [json.loads(line) for line in inventory.read_text().splitlines()]
        if (kqueue_global_fail.returncode != 1 or
                '1 strict UAF pointer sites rejected' not in kqueue_global_fail.stdout or
                not any(line.startswith('include/rut/runtime/kqueue_backend.h:') and
                        line.endswith(VOID_MESSAGE)
                        for line in kqueue_global_fail.stdout.splitlines()) or
                len(kqueue_global_rows) != 1 or
                kqueue_global_rows[0]['rejected'] is not True):
            raise RuntimeError('kqueue audit with --strict-uaf-pointers did not reject unchanged '
                               'legacy field:\n' +
                               kqueue_global_fail.stdout + kqueue_global_fail.stderr)

        # --allow-uaf-pointer-in exempts unchanged legacy kqueue files under --strict-uaf-pointers.
        kqueue_allowed = run(
            [*driver, '--strict-uaf-pointers',
             '--allow-uaf-pointer-in', 'include/rut/runtime/kqueue_backend.h'],
            cwd=root,
        )
        kqueue_allowed_rows = [json.loads(line) for line in inventory.read_text().splitlines()]
        if (kqueue_allowed.returncode != 0 or
                '3/3 native kqueue sources covered' not in kqueue_allowed.stdout or
                '0 changed sites rejected' not in kqueue_allowed.stdout or
                len(kqueue_allowed_rows) != 1 or
                kqueue_allowed_rows[0]['rejected'] is not False):
            raise RuntimeError('allowlisted kqueue file failed under --strict-uaf-pointers:\n' +
                               kqueue_allowed.stdout + kqueue_allowed.stderr)

        # Allowlist must not exempt newly added fields in an allowlisted kqueue file.
        backend_h.write_text(
            backend_h_baseline.replace(
                '    void* legacy_ctx = nullptr;\n};\n',
                '    void* legacy_ctx = nullptr;\n    Connection* added_conn = nullptr;\n};\n',
            )
        )
        kqueue_allow_added = run(
            [*driver, '--strict-uaf-pointers',
             '--allow-uaf-pointer-in', 'include/rut/runtime/kqueue_backend.h'],
            cwd=root,
        )
        kqueue_allow_added_rows = [json.loads(line) for line in inventory.read_text().splitlines()]
        if (kqueue_allow_added.returncode != 1 or
                POOLED_MESSAGE not in kqueue_allow_added.stdout or
                not any(row['message'] == POOLED_MESSAGE and row['rejected']
                        for row in kqueue_allow_added_rows) or
                not any(row['message'] == VOID_MESSAGE and not row['rejected']
                        for row in kqueue_allow_added_rows)):
            raise RuntimeError('allowlisted kqueue file exempted a changed raw pointer field:\n' +
                               kqueue_allow_added.stdout + kqueue_allow_added.stderr)
        backend_h.write_text(backend_h_baseline)

        # Stale --allow-uaf-pointer-in on a covered kqueue file with no raw pointer fields must fail.
        kqueue_stale = run(
            [*driver, '--strict-uaf-pointers',
             '--allow-uaf-pointer-in', 'include/rut/runtime/kqueue_backend.h',
             '--allow-uaf-pointer-in', 'include/rut/runtime/kqueue_event_loop.h'],
            cwd=root,
        )
        if (kqueue_stale.returncode != 1 or
                'include/rut/runtime/kqueue_event_loop.h: unused --allow-uaf-pointer-in entry'
                not in kqueue_stale.stdout):
            raise RuntimeError('stale kqueue --allow-uaf-pointer-in entry was not rejected:\n' +
                               kqueue_stale.stdout + kqueue_stale.stderr)

        # --strict-uaf-pointers-in must reject unchanged fields in native kqueue audit too.
        kqueue_strict_file = run(
            [*driver, '--strict-uaf-pointers-in', 'include/rut/runtime/kqueue_backend.h'],
            cwd=root,
        )
        kqueue_strict_rows = [json.loads(line) for line in inventory.read_text().splitlines()]
        if (kqueue_strict_file.returncode != 1 or
                '1 strict UAF pointer sites rejected' not in kqueue_strict_file.stdout or
                VOID_MESSAGE not in kqueue_strict_file.stdout or
                len(kqueue_strict_rows) != 1 or
                kqueue_strict_rows[0]['rejected'] is not True):
            raise RuntimeError('--strict-uaf-pointers-in did not reject unchanged kqueue field:\n' +
                               kqueue_strict_file.stdout + kqueue_strict_file.stderr)

        # Passing an uncovered non-kqueue runtime header must fail coverage (both strict and allowlist).
        uncovered_kqueue_h = root / 'include' / 'rut' / 'runtime' / 'uncovered.h'
        uncovered_kqueue_h.write_text('#pragma once\nnamespace rut { struct Unused {}; }\n')
        for extra_flags in (
            ['--strict-uaf-pointers-in', 'include/rut/runtime/uncovered.h'],
            ['--strict-uaf-pointers',
             '--allow-uaf-pointer-in', 'include/rut/runtime/kqueue_backend.h',
             '--allow-uaf-pointer-in', 'include/rut/runtime/uncovered.h'],
        ):
            kqueue_uncovered = run([*driver, *extra_flags], cwd=root)
            if (kqueue_uncovered.returncode != 1 or
                    'include/rut/runtime/uncovered.h: missing native kqueue compile coverage '
                    'for strict UAF pointer checks' not in kqueue_uncovered.stdout or
                    'unused --allow-uaf-pointer-in entry' in kqueue_uncovered.stdout):
                raise RuntimeError('uncovered strict/allowlisted file was not rejected in kqueue audit:\n' +
                                   kqueue_uncovered.stdout + kqueue_uncovered.stderr)

        # CLI validation rules apply to --audit-kqueue-parameters as well.
        kqueue_allow_only = run(
            [*driver, '--allow-uaf-pointer-in', 'include/rut/runtime/kqueue_backend.h'],
            cwd=root,
        )
        if (kqueue_allow_only.returncode == 0 or
                '--allow-uaf-pointer-in requires --strict-uaf-pointers'
                not in kqueue_allow_only.stderr):
            raise RuntimeError('kqueue --allow-uaf-pointer-in without --strict-uaf-pointers '
                               'was not rejected:\n' +
                               kqueue_allow_only.stdout + kqueue_allow_only.stderr)

        kqueue_conflict = run(
            [*driver, '--strict-uaf-pointers',
             '--strict-uaf-pointers-in', 'include/rut/runtime/kqueue_backend.h',
             '--allow-uaf-pointer-in', 'include/rut/runtime/kqueue_backend.h'],
            cwd=root,
        )
        if (kqueue_conflict.returncode == 0 or
                'conflicting --strict-uaf-pointers-in' not in kqueue_conflict.stderr):
            raise RuntimeError('conflicting kqueue strict/allowlist flags were not rejected:\n' +
                               kqueue_conflict.stdout + kqueue_conflict.stderr)

        # Unchanged origin alias in kqueue_backend.h does not trigger global strict rejection when
        # the field-owning file kqueue_event_loop.h is allowlisted, while mutating it still fails.
        backend_h_origin_baseline = (
            backend_h_baseline
            .replace('using KqueueContext = i64;', 'using KqueueContext = void*;')
            .replace('struct KqueueBackend {\n    void* legacy_ctx = nullptr;\n};\n',
                     'struct KqueueBackend {};\n')
        )
        backend_h.write_text(backend_h_origin_baseline)
        result = run(
            ['git', '-c', 'user.name=Gate Probe', '-c', 'user.email=gate@invalid',
             'commit', '-qam', 'unchanged kqueue alias origin'],
            cwd=root,
        )
        if result.returncode:
            raise RuntimeError(result.stderr)
        origin_global_fail = run([*driver, '--strict-uaf-pointers'], cwd=root)
        if (origin_global_fail.returncode != 1 or
                not any(line.startswith('include/rut/runtime/kqueue_event_loop.h:') and
                        line.endswith(VOID_MESSAGE)
                        for line in origin_global_fail.stdout.splitlines())):
            raise RuntimeError('kqueue global strict mode missed alias-typed field:\n' +
                               origin_global_fail.stdout + origin_global_fail.stderr)
        origin_allowed = run(
            [*driver, '--strict-uaf-pointers',
             '--allow-uaf-pointer-in', 'include/rut/runtime/kqueue_event_loop.h'],
            cwd=root,
        )
        if origin_allowed.returncode != 0:
            raise RuntimeError('allowlisted kqueue field owner failed on unchanged origin alias:\n' +
                               origin_allowed.stdout + origin_allowed.stderr)
        backend_h.write_text(
            backend_h_origin_baseline.replace(
                'using KqueueTarget = i64;', 'using KqueueTarget = Connection;'
            )
        )
        origin_changed_fail = run(
            [*driver, '--strict-uaf-pointers',
             '--allow-uaf-pointer-in', 'include/rut/runtime/kqueue_event_loop.h'],
            cwd=root,
        )
        if (origin_changed_fail.returncode != 1 or
                ORIGIN_MESSAGE not in origin_changed_fail.stdout):
            raise RuntimeError('changed origin alias passed when field owner was allowlisted:\n' +
                               origin_changed_fail.stdout + origin_changed_fail.stderr)

        # Shared non-kqueue runtime headers transitively included by kqueue sources must be tracked
        # in UAF coverage and retain field diagnostics without altering 3/3 kqueue parameter count.
        shared_uaf_h = root / 'include' / 'rut' / 'runtime' / 'shared_uaf.h'
        shared_mid_h = root / 'include' / 'rut' / 'runtime' / 'shared_mid.h'
        shared_common_h = root / 'include' / 'rut' / 'common' / 'kqueue_common_probe.h'
        shared_uaf_clean = (
            '#pragma once\n'
            '#include "rut/common/types.h"\n'
            'namespace rut {\n'
            'struct Connection;\n'
            'struct SharedState {\n'
            '    i64 generation = 0;\n'
            '};\n'
            '}  // namespace rut\n'
        )
        shared_uaf_h.write_text(shared_uaf_clean)
        shared_common_h.write_text(
            '#pragma once\n'
            'namespace rut {\n'
            'struct CommonOpaque {\n'
            '    void* opaque = nullptr;\n'
            '};\n'
            '}  // namespace rut\n'
        )
        shared_mid_h.write_text(
            '#pragma once\n'
            '#include "rut/common/kqueue_common_probe.h"\n'
            '#include "rut/runtime/shared_uaf.h"\n'
        )
        backend_h_with_shared = (
            backend_h_baseline
            .replace('#include "rut/common/types.h"\n',
                     '#include "rut/common/types.h"\n#include "rut/runtime/shared_mid.h"\n')
            .replace('struct KqueueBackend {\n    void* legacy_ctx = nullptr;\n};\n',
                     'struct KqueueBackend {\n    SharedState shared{};\n};\n')
        )
        backend_h.write_text(backend_h_with_shared)
        for command in (
            ['git', 'add', 'include/rut/runtime/shared_uaf.h',
             'include/rut/runtime/shared_mid.h',
             'include/rut/common/kqueue_common_probe.h',
             'include/rut/runtime/kqueue_backend.h'],
            ['git', '-c', 'user.name=Gate Probe', '-c', 'user.email=gate@invalid',
             'commit', '-qm', 'clean transitively included shared runtime header'],
        ):
            result = run(command, cwd=root)
            if result.returncode:
                raise RuntimeError(result.stderr)

        shared_clean_strict = run(
            [*driver, '--strict-uaf-pointers-in', 'include/rut/runtime/shared_uaf.h'],
            cwd=root,
        )
        if (shared_clean_strict.returncode != 0 or
                '3/3 native kqueue sources covered' not in shared_clean_strict.stdout or
                '0 changed sites rejected' not in shared_clean_strict.stdout):
            raise RuntimeError('clean included shared UAF header failed strict kqueue audit:\n' +
                               shared_clean_strict.stdout + shared_clean_strict.stderr)

        shared_clean_stale = run(
            [*driver, '--strict-uaf-pointers',
             '--allow-uaf-pointer-in', 'include/rut/runtime/shared_uaf.h'],
            cwd=root,
        )
        if (shared_clean_stale.returncode != 1 or
                'include/rut/runtime/shared_uaf.h: unused --allow-uaf-pointer-in entry'
                not in shared_clean_stale.stdout):
            raise RuntimeError('stale allowlist entry on clean included shared header did not fail:\n' +
                               shared_clean_stale.stdout + shared_clean_stale.stderr)

        shared_uaf_legacy = shared_uaf_clean.replace(
            '    i64 generation = 0;\n',
            '    void* shared_ctx = nullptr;\n',
        )
        shared_uaf_h.write_text(shared_uaf_legacy)
        result = run(
            ['git', '-c', 'user.name=Gate Probe', '-c', 'user.email=gate@invalid',
             'commit', '-qam', 'unchanged legacy field in shared runtime header'],
            cwd=root,
        )
        if result.returncode:
            raise RuntimeError(result.stderr)

        shared_legacy_strict = run(
            [*driver, '--strict-uaf-pointers-in', 'include/rut/runtime/shared_uaf.h'],
            cwd=root,
        )
        shared_legacy_rows = [json.loads(line) for line in inventory.read_text().splitlines()]
        if (shared_legacy_strict.returncode != 1 or
                '1 strict UAF pointer sites rejected' not in shared_legacy_strict.stdout or
                not any(line.startswith('include/rut/runtime/shared_uaf.h:') and
                        line.endswith(VOID_MESSAGE)
                        for line in shared_legacy_strict.stdout.splitlines()) or
                len(shared_legacy_rows) != 1 or
                shared_legacy_rows[0]['path'] != 'include/rut/runtime/shared_uaf.h' or
                shared_legacy_rows[0]['rejected'] is not True):
            raise RuntimeError('unchanged unsafe field in included shared header was not rejected:\n' +
                               shared_legacy_strict.stdout + shared_legacy_strict.stderr)

        # Non-strict kqueue audit stays scoped to kqueue/requested files and succeeds here.
        shared_nonstrict = run(driver, cwd=root)
        shared_nonstrict_rows = [json.loads(line) for line in inventory.read_text().splitlines()]
        if (shared_nonstrict.returncode != 0 or
                '3/3 native kqueue sources covered' not in shared_nonstrict.stdout or
                '0 changed sites rejected' not in shared_nonstrict.stdout or
                shared_nonstrict_rows):
            raise RuntimeError('non-strict kqueue audit failed or leaked shared header inventory:\n' +
                               shared_nonstrict.stdout + shared_nonstrict.stderr)

        # Global --strict-uaf-pointers must retain and reject unchanged runtime-scoped fields
        # in transitively included headers even without per-file policy flags, while ignoring
        # non-runtime headers (include/rut/common/).
        shared_global_strict = run([*driver, '--strict-uaf-pointers'], cwd=root)
        shared_global_rows = [json.loads(line) for line in inventory.read_text().splitlines()]
        if (shared_global_strict.returncode != 1 or
                '1 strict UAF pointer sites rejected' not in shared_global_strict.stdout or
                not any(line.startswith('include/rut/runtime/shared_uaf.h:') and
                        line.endswith(VOID_MESSAGE)
                        for line in shared_global_strict.stdout.splitlines()) or
                'kqueue_common_probe.h' in shared_global_strict.stdout or
                len(shared_global_rows) != 1 or
                shared_global_rows[0]['path'] != 'include/rut/runtime/shared_uaf.h' or
                shared_global_rows[0]['rejected'] is not True):
            raise RuntimeError('global --strict-uaf-pointers missed transitively included shared '
                               'runtime header:\n' +
                               shared_global_strict.stdout + shared_global_strict.stderr)

        shared_legacy_allowed = run(
            [*driver, '--strict-uaf-pointers',
             '--allow-uaf-pointer-in', 'include/rut/runtime/shared_uaf.h'],
            cwd=root,
        )
        shared_allowed_rows = [json.loads(line) for line in inventory.read_text().splitlines()]
        if (shared_legacy_allowed.returncode != 0 or
                '3/3 native kqueue sources covered' not in shared_legacy_allowed.stdout or
                '0 changed sites rejected' not in shared_legacy_allowed.stdout or
                len(shared_allowed_rows) != 1 or
                shared_allowed_rows[0]['path'] != 'include/rut/runtime/shared_uaf.h' or
                shared_allowed_rows[0]['rejected'] is not False):
            raise RuntimeError('allowlisted included shared header failed under --strict-uaf-pointers:\n' +
                               shared_legacy_allowed.stdout + shared_legacy_allowed.stderr)

        shared_uaf_h.write_text(
            shared_uaf_legacy.replace(
                '    void* shared_ctx = nullptr;\n',
                '    void* shared_ctx = nullptr;\n    Connection* added_shared_conn = nullptr;\n',
            )
        )
        shared_allow_added = run(
            [*driver, '--strict-uaf-pointers',
             '--allow-uaf-pointer-in', 'include/rut/runtime/shared_uaf.h'],
            cwd=root,
        )
        shared_added_rows = [json.loads(line) for line in inventory.read_text().splitlines()]
        if (shared_allow_added.returncode != 1 or
                POOLED_MESSAGE not in shared_allow_added.stdout or
                not any(row['path'] == 'include/rut/runtime/shared_uaf.h' and
                        row['message'] == POOLED_MESSAGE and row['rejected']
                        for row in shared_added_rows) or
                not any(row['path'] == 'include/rut/runtime/shared_uaf.h' and
                        row['message'] == VOID_MESSAGE and not row['rejected']
                        for row in shared_added_rows)):
            raise RuntimeError('allowlisted included shared header exempted changed pointer field:\n' +
                               shared_allow_added.stdout + shared_allow_added.stderr)

        still_uncovered = run(
            [*driver, '--strict-uaf-pointers',
             '--allow-uaf-pointer-in', 'include/rut/runtime/shared_uaf.h',
             '--strict-uaf-pointers-in', 'include/rut/runtime/uncovered.h'],
            cwd=root,
        )
        if (still_uncovered.returncode != 1 or
                'include/rut/runtime/uncovered.h: missing native kqueue compile coverage '
                'for strict UAF pointer checks' not in still_uncovered.stdout):
            raise RuntimeError('truly uncovered header was not rejected alongside included shared header:\n' +
                               still_uncovered.stdout + still_uncovered.stderr)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('plugin', type=Path)
    parser.add_argument('--clang', default='clang-23')
    args = parser.parse_args()
    plugin = args.plugin.resolve()
    with tempfile.TemporaryDirectory(prefix='rut-uaf-pointer-gate-') as tmp:
        root = Path(tmp)
        (root / 'src' / 'runtime').mkdir(parents=True)
        (root / 'src' / 'compiler').mkdir(parents=True)
        (root / 'include' / 'rut' / 'runtime').mkdir(parents=True)
        (root / 'build').mkdir()
        (root / 'scripts' / 'clang').mkdir(parents=True)
        (root / 'include' / 'core').symlink_to(
            ROOT / 'include' / 'core', target_is_directory=True
        )
        for entry in (ROOT / 'include' / 'rut').iterdir():
            if entry.name in ('runtime', 'common'):
                continue
            (root / 'include' / 'rut' / entry.name).symlink_to(
                entry, target_is_directory=entry.is_dir()
            )
        symlink_children(ROOT / 'include' / 'rut' / 'common', root / 'include' / 'rut' / 'common')
        if not (root / 'include' / 'safecpp').exists():
            (root / 'include' / 'safecpp').symlink_to(
                SAFECPP_ROOT / 'include' / 'safecpp', target_is_directory=True
            )
        symlink_children(ROOT / 'include' / 'rut' / 'runtime', root / 'include' / 'rut' / 'runtime')
        shutil.copy2(SAFECPP_ROOT / 'scripts' / 'check_ast_gates.py', root / 'scripts' / 'check_u64_to_i64.py')
        for pattern in ('*_cases.cc', '*.h'):
            for fixture in (SAFECPP_ROOT / 'clang' / 'fixtures').glob(pattern):
                shutil.copy2(fixture, root / 'scripts' / 'clang')

        runtime_src = root / 'src' / 'runtime' / 'probe.cc'
        compiler_src = root / 'src' / 'compiler' / 'probe_compiler.cc'
        common_alias_hdr = root / 'include' / 'rut' / 'common' / 'probe_alias.h'
        strict_hdr = root / 'include' / 'rut' / 'runtime' / 'hardened.h'
        uncovered_hdr = root / 'include' / 'rut' / 'runtime' / 'uncovered.h'

        common_alias_baseline = (
            '#pragma once\n'
            '#include "rut/common/types.h"\n'
            'namespace rut {\n'
            'using CommonContext = i64;\n'
            '}  // namespace rut\n'
        )
        common_alias_hdr.write_text(common_alias_baseline)
        strict_hdr.write_text(
            '#pragma once\n'
            '#include "rut/common/types.h"\n'
            'namespace rut {\n'
            'struct HardenedSlot {\n'
            '    i64 handle_index = 0;\n'
            '    i64 handle_gen = 0;\n'
            '};\n'
            '}  // namespace rut\n'
        )
        uncovered_hdr.write_text('#pragma once\nnamespace rut { struct Unused {}; }\n')
        baseline_prefix = (
            '#include "rut/common/types.h"\n'
            '#include "rut/common/probe_alias.h"\n'
            '#include "rut/runtime/hardened.h"\n'
            '#include <atomic>\n'
            '#define SESSION_MACRO_CTX rut::i64\n'
            '#define QUAL_MACRO_CTX rut::i64\n'
            '#define MACRO_BOX_TARGET rut::i64\n'
            'namespace rut {\n'
            'struct Connection {};\n'
            'struct RouteConfig {};\n'
            'using SessionContext = i64;\n'
            'using WrapperTarget = i64;\n'
            'using HolderTarget = i64;\n'
            'using AtomicTarget = i64;\n'
            'using ChainedTarget = i64;\n'
            'using TraitTarget = i64;\n'
            'template <typename T> struct Wrapper { T value{}; };\n'
            'template <typename T> struct GenericHolder { T* held = nullptr; };\n'
            'template <typename T> using BoxAlias = GenericHolder<T>;\n'
            'template <typename T> using ChainedBoxAlias = BoxAlias<T>;\n'
            'template <typename T> struct Traits { using Ptr = T*; };\n'
            'struct LegacySession {\n'
            '    Connection* legacy_conn = nullptr;\n'
            '    SessionContext ctx = 0;\n'
            '    CommonContext common_ctx = 0;\n'
            '    SESSION_MACRO_CTX macro_ctx = 0;\n'
            '    const QUAL_MACRO_CTX qual_macro_ctx = 0;\n'
            '    Wrapper<WrapperTarget> wrapped{};\n'
            '    GenericHolder<HolderTarget> held_target{};\n'
            '    ChainedBoxAlias<ChainedTarget> chained_box{};\n'
            '    BoxAlias<MACRO_BOX_TARGET> macro_box{};\n'
            '    Traits<TraitTarget>::Ptr trait_ptr = nullptr;\n'
            '    std::atomic<AtomicTarget> atomic_ctx{0};\n'
            '};\n'
        )
        runtime_src.write_text(baseline_prefix + '}  // namespace rut\n')
        compiler_src.write_text(
            '#include "rut/common/types.h"\n'
            'namespace rut {\n'
            'struct CompilerNode {\n'
            '    void* opaque = nullptr;\n'
            '    u8* bytes = nullptr;\n'
            '};\n'
            '}  // namespace rut\n'
        )

        commands = [
            {
                'directory': str(root),
                'file': str(runtime_src),
                'arguments': [args.clang, '-std=c++23', '-I' + str(root / 'include'), '-I' + str(SAFECPP_ROOT / 'include'),
                              '-c', str(runtime_src), '-o', str(root / 'build' / 'probe.o')],
            },
            {
                'directory': str(root),
                'file': str(compiler_src),
                'arguments': [args.clang, '-std=c++23', '-I' + str(root / 'include'), '-I' + str(SAFECPP_ROOT / 'include'),
                              '-c', str(compiler_src), '-o', str(root / 'build' / 'compiler.o')],
            },
        ]
        (root / 'build' / 'compile_commands.json').write_text(json.dumps(commands))
        for command in (
            ['git', 'init', '-q'],
            ['git', 'add', 'src', 'include', 'scripts'],
            ['git', '-c', 'user.name=Gate Probe', '-c', 'user.email=gate@invalid',
             'commit', '-qm', 'legacy baseline'],
        ):
            result = run(command, cwd=root)
            if result.returncode:
                raise RuntimeError(result.stderr)

        inventory = root / 'uaf-inventory.jsonl'
        driver = [
            sys.executable, str(root / 'scripts' / 'check_u64_to_i64.py'),
            str(root / 'build'), str(plugin), '--clang', args.clang, '--skip-self-tests',
            '--jobs', '1',
            '--overflow-base', 'HEAD', '--cast-base', 'HEAD', '--nodiscard-base', 'HEAD',
            '--signed-buffer-base', 'HEAD', '--u32-parameter-base', 'HEAD',
            '--32bit-field-base', 'HEAD', '--mixed-sign-compare-base', 'HEAD',
            '--uaf-pointer-base', 'HEAD',
            '--uaf-pointer-inventory', str(inventory),
            '--strict-uaf-pointers-in', 'include/rut/runtime/hardened.h',
        ]
        baseline = run(driver, cwd=root)
        baseline_rows = [json.loads(line) for line in inventory.read_text().splitlines()]
        if (baseline.returncode != 0 or
                '0 rejected UAF-prone raw pointer fields and 0 changed type sources rejected '
                '(1 fields in runtime, 0 type sources)' not in baseline.stdout or
                len(baseline_rows) != 1 or
                baseline_rows[0]['kind'] != 'field' or
                baseline_rows[0]['rejected'] is not False):
            raise RuntimeError('legacy UAF pointer baseline did not pass as expected:\n' +
                               baseline.stdout + baseline.stderr)

        # A C descriptor may be retained by synchronous callers, but persistent
        # storage of the descriptor (or any byte pointer added to it) is unsafe.
        crypto_include = '#include "rut/runtime/hardened.h"\n#include "rut/runtime/crypto_c.h"\n'
        runtime_src.write_text(crypto_include + (
            'void consume(const rut_crypto_span_v1*);\n'
            'void sync_call(const unsigned char* bytes) {\n'
            '    const rut_crypto_span_v1 parts[] = {{bytes, 1}};\n'
            '    consume(parts);\n'
            '}\n'
        ))
        strict = [*driver, '--strict-uaf-pointers']
        local = run(strict, cwd=root)
        if local.returncode or inventory.read_text().strip():
            raise RuntimeError('synchronous crypto spans rejected:\n' + local.stdout + local.stderr)

        runtime_src.write_text(crypto_include + (
            'using Alias = rut_crypto_span_v1;\n'
            'struct Saved {\n'
            '    rut_crypto_span_v1 value;\n'
            '    const Alias* address;\n'
            '    Alias batch[2];\n'
            '    const Alias& reference;\n'
            '};\n'
            'struct Derived : Alias {} ;\n'
            'rut_crypto_span_v1 global;\n'
            'void retain() { static Alias cached; }\n'
            'template <class T> struct Wrapper { T item; };\n'
            'struct Wrapped { Wrapper<Alias> saved; };\n'
        ))
        saved = run(strict, cwd=root)
        rows = [json.loads(line) for line in inventory.read_text().splitlines()]
        rejected = {row['line'] for row in rows
                    if row['path'] == 'src/runtime/probe.cc' and row['rejected']
                    and row['message'].startswith('persistent runtime storage retains rut_crypto_span_v1')}
        if saved.returncode != 1 or not {5, 6, 7, 8, 10, 11, 12, 14}.issubset(rejected):
            raise RuntimeError('persistent crypto spans missed:\n' + saved.stdout + saved.stderr)

        crypto_header = root / 'include' / 'rut' / 'runtime' / 'crypto_c.h'
        original = crypto_header.read_text()
        crypto_header.unlink()
        crypto_header.write_text(original.replace('} rut_crypto_span_v1;',
                                                  '    const uint8_t* extra;\n} rut_crypto_span_v1;'))
        runtime_src.write_text(crypto_include)
        extra = run(strict, cwd=root)
        rows = [json.loads(line) for line in inventory.read_text().splitlines()]
        if extra.returncode != 1 or not any(
                row['path'] == 'include/rut/runtime/crypto_c.h' and row['rejected']
                and row['message'] == SLICE_MESSAGE for row in rows):
            raise RuntimeError('extra crypto pointer allowed:\n' + extra.stdout + extra.stderr)
        crypto_header.unlink()
        crypto_header.symlink_to(ROOT / 'include' / 'rut' / 'runtime' / 'crypto_c.h')

        # Changing ONLY the direct type alias used by an unchanged runtime field must fail.
        runtime_src.write_text(
            baseline_prefix.replace('using SessionContext = i64;', 'using SessionContext = void*;')
            + '}  // namespace rut\n'
        )
        alias_changed = run(driver, cwd=root)
        alias_rows = [json.loads(line) for line in inventory.read_text().splitlines()]
        if (alias_changed.returncode != 1 or
                '0 rejected UAF-prone raw pointer fields and 1 changed type sources rejected '
                '(2 fields in runtime, 1 type sources)' not in alias_changed.stdout or
                not any(line.startswith('src/runtime/probe.cc:') and line.endswith(ORIGIN_MESSAGE)
                        for line in alias_changed.stdout.splitlines()) or
                sum(r['kind'] == 'origin' and r['rejected'] for r in alias_rows) != 1 or
                sum(r['kind'] == 'field' and r['rejected'] for r in alias_rows) != 0):
            raise RuntimeError('alias-only UAF pointer mutation did not fail:\n' +
                               alias_changed.stdout + alias_changed.stderr)

        # Changing ONLY a non-runtime first-party header alias used by an unchanged runtime field must fail.
        runtime_src.write_text(baseline_prefix + '}  // namespace rut\n')
        common_alias_hdr.write_text(
            common_alias_baseline.replace('using CommonContext = i64;', 'using CommonContext = void*;')
        )
        common_alias_changed = run(driver, cwd=root)
        if (common_alias_changed.returncode != 1 or
                '0 rejected UAF-prone raw pointer fields and 1 changed type sources rejected '
                '(2 fields in runtime, 1 type sources)' not in common_alias_changed.stdout or
                not any(line.startswith('include/rut/common/probe_alias.h:') and
                        line.endswith(ORIGIN_MESSAGE)
                        for line in common_alias_changed.stdout.splitlines())):
            raise RuntimeError('cross-file first-party alias mutation did not fail:\n' +
                               common_alias_changed.stdout + common_alias_changed.stderr)
        common_alias_hdr.write_text(common_alias_baseline)

        # Changing ONLY an unqualified or qualified macro used by an unchanged runtime field must fail.
        for macro_old, macro_new in (
            ('#define SESSION_MACRO_CTX rut::i64', '#define SESSION_MACRO_CTX void*'),
            ('#define QUAL_MACRO_CTX rut::i64', '#define QUAL_MACRO_CTX void*'),
        ):
            runtime_src.write_text(
                baseline_prefix.replace(macro_old, macro_new) + '}  // namespace rut\n'
            )
            macro_changed = run(driver, cwd=root)
            if (macro_changed.returncode != 1 or
                    '0 rejected UAF-prone raw pointer fields and 1 changed type sources rejected '
                    '(2 fields in runtime, 1 type sources)' not in macro_changed.stdout or
                    not any(line.startswith('src/runtime/probe.cc:') and line.endswith(ORIGIN_MESSAGE)
                            for line in macro_changed.stdout.splitlines())):
                raise RuntimeError('macro-only UAF pointer mutation did not fail:\n' +
                                   macro_changed.stdout + macro_changed.stderr)

        # Changing ONLY a class-template, chained alias template, member alias, or std::atomic
        # argument alias/macro must fail.
        for alias_old, alias_new in (
            ('using WrapperTarget = i64;', 'using WrapperTarget = void*;'),
            ('using HolderTarget = i64;', 'using HolderTarget = Connection;'),
            ('using ChainedTarget = i64;', 'using ChainedTarget = Connection;'),
            ('#define MACRO_BOX_TARGET rut::i64', '#define MACRO_BOX_TARGET rut::Connection'),
            ('using TraitTarget = i64;', 'using TraitTarget = Connection;'),
            ('using AtomicTarget = i64;', 'using AtomicTarget = void*;'),
        ):
            runtime_src.write_text(
                baseline_prefix.replace(alias_old, alias_new) + '}  // namespace rut\n'
            )
            tpl_changed = run(driver, cwd=root)
            if (tpl_changed.returncode != 1 or
                    '1 changed type sources rejected' not in tpl_changed.stdout or
                    not any(line.startswith('src/runtime/probe.cc:') and line.endswith(ORIGIN_MESSAGE)
                            for line in tpl_changed.stdout.splitlines())):
                raise RuntimeError('template-argument alias mutation did not fail:\n' +
                                   tpl_changed.stdout + tpl_changed.stderr)

        # Adding all four forbidden raw pointer categories on changed lines must fail.
        runtime_src.write_text(
            baseline_prefix +
            'struct NewUnsafeState {\n'
            '    Connection* conn = nullptr;\n'
            '    const RouteConfig* cfg = nullptr;\n'
            '    u8* slice = nullptr;\n'
            '    void* ctx = nullptr;\n'
            '};\n'
            '}  // namespace rut\n'
        )
        added = run(driver, cwd=root)
        failure_lines = [line for line in added.stdout.splitlines()
                         if line.startswith('src/runtime/probe.cc:')]
        expected_messages = (POOLED_MESSAGE, RCU_MESSAGE, SLICE_MESSAGE, VOID_MESSAGE)
        if (added.returncode != 1 or
                '4 rejected UAF-prone raw pointer fields and 0 changed type sources rejected '
                '(5 fields in runtime, 0 type sources)' not in added.stdout or
                len(failure_lines) != 4 or
                not all(any(re.fullmatch(rf'src/runtime/probe\.cc:\d+:\d+: {re.escape(msg)}', line)
                            for line in failure_lines)
                        for msg in expected_messages)):
            raise RuntimeError('changed UAF-prone pointer fields did not fail as required:\n' +
                               added.stdout + added.stderr)

        # Replacing them with handles/slots, function pointers, or TCB storage must pass.
        runtime_src.write_text(
            baseline_prefix +
            'struct SafeState {\n'
            '    HardenedSlot conn_handle{};\n'
            '    void (*on_event)(void*, Connection&) = nullptr;\n'
            '    const char* name = nullptr;\n'
            '};\n'
            'struct SliceSlot {\n'
            '    u8* raw = nullptr;\n'
            '};\n'
            '}  // namespace rut\n'
        )
        safe = run(driver, cwd=root)
        if (safe.returncode != 0 or
                '0 rejected UAF-prone raw pointer fields and 0 changed type sources rejected '
                '(1 fields in runtime, 0 type sources)' not in safe.stdout):
            raise RuntimeError('safe handle/TCB replacement failed:\n' +
                               safe.stdout + safe.stderr)

        # Violating --strict-uaf-pointers-in must fail even if unchanged relative to base.
        strict_hdr.write_text(
            '#pragma once\n'
            '#include "rut/common/types.h"\n'
            'namespace rut {\n'
            'struct HardenedSlot {\n'
            '    void* bad_ctx = nullptr;\n'
            '};\n'
            '}  // namespace rut\n'
        )
        for command in (
            ['git', 'add', 'include/rut/runtime/hardened.h'],
            ['git', '-c', 'user.name=Gate Probe', '-c', 'user.email=gate@invalid',
             'commit', '-qm', 'strict violation'],
        ):
            result = run(command, cwd=root)
            if result.returncode:
                raise RuntimeError(result.stderr)
        strict_fail = run(driver, cwd=root)
        if (strict_fail.returncode != 1 or
                '1 rejected UAF-prone raw pointer fields and 0 changed type sources rejected '
                '(2 fields in runtime, 0 type sources)' not in strict_fail.stdout or
                not any(line.startswith('include/rut/runtime/hardened.h:') and
                        line.endswith(VOID_MESSAGE)
                        for line in strict_fail.stdout.splitlines())):
            raise RuntimeError('strict UAF pointer header violation did not fail:\n' +
                               strict_fail.stdout + strict_fail.stderr)

        # Requiring strict enforcement on an uncompiled header must fail coverage.
        missing_cov = run(
            [*driver, '--strict-uaf-pointers-in', 'include/rut/runtime/uncovered.h'],
            cwd=root,
        )
        if (missing_cov.returncode != 1 or
                'include/rut/runtime/uncovered.h: missing production compile coverage '
                'for strict UAF pointer checks' not in missing_cov.stdout):
            raise RuntimeError('uncovered strict UAF header was not rejected:\n' +
                               missing_cov.stdout + missing_cov.stderr)

        # Restore hardened.h so only legacy.h still holds a raw UAF-prone pointer field.
        strict_hdr.write_text(
            '#pragma once\n'
            '#include "rut/common/types.h"\n'
            'namespace rut {\n'
            'struct HardenedSlot {\n'
            '    i64 generation = 0;\n'
            '};\n'
            '}  // namespace rut\n'
        )
        for command in (
            ['git', 'add', 'include/rut/runtime/hardened.h'],
            ['git', '-c', 'user.name=Gate Probe', '-c', 'user.email=gate@invalid',
             'commit', '-qm', 'restore hardened header'],
        ):
            result = run(command, cwd=root)
            if result.returncode:
                raise RuntimeError(result.stderr)

        # Global --strict-uaf-pointers must reject src/runtime/probe.cc even when unchanged relative to base.
        global_fail = run([*driver, '--strict-uaf-pointers'], cwd=root)
        if (global_fail.returncode != 1 or
                '1 rejected UAF-prone raw pointer fields and 0 changed type sources rejected '
                '(1 fields in runtime, 0 type sources)' not in global_fail.stdout or
                not any(line.startswith('src/runtime/probe.cc:') and
                        line.endswith(POOLED_MESSAGE)
                        for line in global_fail.stdout.splitlines())):
            raise RuntimeError('global --strict-uaf-pointers did not reject legacy field:\n' +
                               global_fail.stdout + global_fail.stderr)

        # Explicit --allow-uaf-pointer-in exempts a compiled C-ABI/legacy runtime file.
        global_allowed = run(
            [*driver, '--strict-uaf-pointers',
             '--allow-uaf-pointer-in', 'src/runtime/probe.cc'],
            cwd=root,
        )
        if (global_allowed.returncode != 0 or
                '0 rejected UAF-prone raw pointer fields and 0 changed type sources rejected '
                '(1 fields in runtime, 0 type sources)' not in global_allowed.stdout):
            raise RuntimeError('allowlisted file failed under --strict-uaf-pointers:\n' +
                               global_allowed.stdout + global_allowed.stderr)

        # An allowlist entry with no UAF-prone fields must fail as stale.
        stale_driver = [arg for arg in driver[:-2]]
        stale_allow = run(
            [*stale_driver, '--strict-uaf-pointers',
             '--allow-uaf-pointer-in', 'src/runtime/probe.cc',
             '--allow-uaf-pointer-in', 'include/rut/runtime/hardened.h'],
            cwd=root,
        )
        if (stale_allow.returncode != 1 or
                'include/rut/runtime/hardened.h: unused --allow-uaf-pointer-in entry'
                not in stale_allow.stdout):
            raise RuntimeError('stale --allow-uaf-pointer-in entry was not rejected:\n' +
                               stale_allow.stdout + stale_allow.stderr)

        # Conflicting --strict-uaf-pointers-in and --allow-uaf-pointer-in must fail CLI validation.
        conflict = run(
            [*driver, '--strict-uaf-pointers',
             '--allow-uaf-pointer-in', 'include/rut/runtime/hardened.h'],
            cwd=root,
        )
        if conflict.returncode == 0 or 'conflicting --strict-uaf-pointers-in' not in conflict.stderr:
            raise RuntimeError('conflicting strict/allowlist flags were not rejected:\n' +
                               conflict.stdout + conflict.stderr)

        # --allow-uaf-pointer-in without --strict-uaf-pointers must fail CLI validation.
        allow_only = run(
            [*driver, '--allow-uaf-pointer-in', 'src/runtime/probe.cc'],
            cwd=root,
        )
        if allow_only.returncode == 0 or '--allow-uaf-pointer-in requires --strict-uaf-pointers' not in allow_only.stderr:
            raise RuntimeError('--allow-uaf-pointer-in without --strict-uaf-pointers was not rejected:\n' +
                               allow_only.stdout + allow_only.stderr)

    test_kqueue_uaf_gate(plugin, args.clang)
    print('Driver selftest passed: UAF raw pointer gate enforced on fields, origins, strict/global modes, and kqueue')


if __name__ == '__main__':
    main()
