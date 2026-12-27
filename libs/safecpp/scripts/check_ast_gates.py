#!/usr/bin/env python3
"""Enforce Clang integer range and API style policies in production code."""

import argparse
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from functools import cache
import hashlib
import json
from pathlib import Path
import re
import shlex
import subprocess
import sys

_SCRIPT_DIR = Path(__file__).resolve().parent
_PARENT = _SCRIPT_DIR.parent
if _PARENT.name == 'safecpp' and _PARENT.parent.name == 'libs':
    SAFECPP_ROOT = _PARENT
    ROOT = _PARENT.parents[1]
else:
    ROOT = _PARENT
    SAFECPP_ROOT = ROOT / 'libs/safecpp' if (ROOT / 'libs/safecpp/clang/fixtures').is_dir() else ROOT
FIXTURES_DIR = SAFECPP_ROOT / 'clang/fixtures' if (SAFECPP_ROOT / 'clang/fixtures').is_dir() else ROOT / 'scripts/clang'
SAFECPP_INCLUDE = SAFECPP_ROOT / 'include'
INCLUDE_FLAGS = (['-I', ROOT / 'include', '-I', SAFECPP_INCLUDE] if SAFECPP_INCLUDE != ROOT / 'include' and SAFECPP_INCLUDE.is_dir() else ['-I', ROOT / 'include'])
ISYSTEM_FLAGS = (['-isystem', ROOT / 'include', '-isystem', SAFECPP_INCLUDE] if SAFECPP_INCLUDE != ROOT / 'include' and SAFECPP_INCLUDE.is_dir() else ['-isystem', ROOT / 'include'])
MESSAGE = 'u64 to i64 conversion requires a range proof'
STR_BOUND_MESSAGE = 'Str length bounds must use signed or checked range integers'
STR_NARROW_MESSAGE = 'Str length narrowing requires checked conversion'
EXPLICIT_I64_MESSAGE = 'explicit non-i64 to i64 conversion requires a range proof'
OVERFLOW_MESSAGE = 'checked arithmetic requires an explicit return from a nodiscard function'
OVERFLOW_NODISCARD_MESSAGE = 'checked arithmetic status requires [[nodiscard]]'
ADDRESS_MESSAGE = 'use bounded offsets for address arithmetic or validate a raw span explicitly'
ARITHMETIC_MESSAGE = 'integer arithmetic needs a range proof'
CHECKED_OPERAND_MESSAGE = 'use a checked operation for shifts and divisors'
NARROWING_MESSAGE = 'integer arithmetic result may not fit the destination'
INDEX_MESSAGE = 'use range_int::index() or at() for array indexing'
RANGE_CAST_MESSAGE = 'narrow a range_int with a range-checked conversion'
BIT_CAST_MESSAGE = 'use a value conversion for integer or enum bit casts'
NODISCARD_MESSAGE = 'non-void functions require [[nodiscard]]'
MUTABLE_REFERENCE_MESSAGE = 'use a pointer for a mutable scalar parameter'
VOID_DISCARD_MESSAGE = 'void cast discards a [[nodiscard]] result'
FUNCTIONAL_CAST_MESSAGE = 'narrowing numeric functional casts are prohibited'
WIDENING_FUNCTIONAL_CAST_MESSAGE = 'widening runtime integer functional casts are prohibited'
UNSIGNED_PARAMETER_MESSAGE = '32-bit unsigned parameter requires a named ABI or protocol type'
PARAMETER_ORIGIN_MESSAGE = 'type source introduces an unmarked 32-bit unsigned parameter'
PARAMETER_MESSAGES = (UNSIGNED_PARAMETER_MESSAGE, PARAMETER_ORIGIN_MESSAGE)
FIELD_MESSAGE = '32-bit integer field requires a named ABI or protocol type'
FIELD_ORIGIN_MESSAGE = 'type source introduces an unmarked 32-bit integer field'
FIELD_MESSAGES = (FIELD_MESSAGE, FIELD_ORIGIN_MESSAGE)
FUNCTIONAL_CAST_MESSAGES = (FUNCTIONAL_CAST_MESSAGE, WIDENING_FUNCTIONAL_CAST_MESSAGE)
INTEGER_STATIC_CAST_MESSAGE = 'integer static_cast is prohibited'
CAST_MESSAGES = ('static_cast is prohibited', INTEGER_STATIC_CAST_MESSAGE,
                 'C-style casts are prohibited', *FUNCTIONAL_CAST_MESSAGES)
TU_EXTENSIONS = {'.cc', '.cpp', '.cxx', '.c++', '.c'}
SOURCE_EXTENSIONS = TU_EXTENSIONS | {'.h', '.hh', '.hpp', '.hxx', '.inc'}
CAST_FOLDERS = ('src', 'include', 'libs/safecpp/include', 'tests', 'testing', 'bench', 'helpers')
NUMERIC_ACCUMULATOR_MESSAGE = 'Narrow radix accumulator requires checked range storage'
SIGNED_BUFFER_MESSAGE = 'use i64 or range_int for buffer size and offset arithmetic'
MIXED_SIGN_COMPARE_MESSAGE = (
    'mixed signed and unsigned integer comparison; align operand types or widen via range_int'
)
UAF_POOLED_PTR_MESSAGE = (
    'persistent runtime field stores raw pooled-object pointer; use ConnHandle or PoolHandle'
)
UAF_RCU_PTR_MESSAGE = (
    'persistent runtime field stores raw RCU config pointer; use PinnedConfigSlot or EpochLease'
)
UAF_SLICE_PTR_MESSAGE = (
    'persistent runtime field stores raw byte-slice pointer; use SliceSlot, SliceLease, or BufSpan'
)
UAF_VOID_PTR_MESSAGE = (
    'persistent runtime field stores raw void* pointer; use typed handle or ownership slot'
)
UAF_ORIGIN_MESSAGE = 'type source introduces a raw UAF-prone pointer field'
UAF_FIELD_MESSAGES = (
    'persistent runtime storage retains rut_crypto_span_v1; keep borrowed spans local to the call',
    UAF_POOLED_PTR_MESSAGE,
    UAF_RCU_PTR_MESSAGE,
    UAF_SLICE_PTR_MESSAGE,
    UAF_VOID_PTR_MESSAGE,
)
UAF_POINTER_MESSAGES = (*UAF_FIELD_MESSAGES, UAF_ORIGIN_MESSAGE)
UAF_RAW_SLICE_ALLOC_MESSAGE = (
    'runtime calls raw SlicePool allocator/deallocator; use SliceLease or SliceSlot'
)
UAF_RAW_SLAB_ALLOC_MESSAGE = (
    'runtime calls raw SlabPool allocator/deallocator; use SlabLease or SlabSlot'
)
UAF_ESCAPE_HATCH_MESSAGE = (
    'runtime calls raw linear-lease escape hatch; '
    'keep ownership in SliceLease, SliceSlot, or SlabLease'
)
UAF_RAW_ALLOC_MESSAGES = (UAF_RAW_SLICE_ALLOC_MESSAGE, UAF_RAW_SLAB_ALLOC_MESSAGE)
UAF_ALLOCATOR_MESSAGES = (*UAF_RAW_ALLOC_MESSAGES, UAF_ESCAPE_HATCH_MESSAGE)
UAF_HEAP_ALLOC_MESSAGE = (
    'runtime calls raw heap allocator/deallocator; use Arena, SlicePool, or SlabPool'
)
UAF_HEAP_NEW_DELETE_MESSAGE = (
    'runtime uses raw heap new/delete; use Arena, SlicePool, or SlabPool'
)
UAF_HEAP_MESSAGES = (UAF_HEAP_ALLOC_MESSAGE, UAF_HEAP_NEW_DELETE_MESSAGE)
UAF_CFG_ALIAS_MESSAGE = (
    'use of pointer or reference alias after owning lease/slot was released or overwritten'
)
UAF_CFG_CONN_MESSAGE = (
    'use of connection or pooled object after close/free on this path'
)
UAF_CFG_MESSAGES = (UAF_CFG_ALIAS_MESSAGE, UAF_CFG_CONN_MESSAGE)
STRICT_SIGNED_BUFFER_MESSAGE = 'narrow buffer extent in strict signed function'
STRICT_SIGNED_BUFFER_OBSERVED = 'strict signed function definition observed'
ARITHMETIC_MESSAGES = (ARITHMETIC_MESSAGE, NARROWING_MESSAGE)
MESSAGES = (MESSAGE, NUMERIC_ACCUMULATOR_MESSAGE, SIGNED_BUFFER_MESSAGE, MIXED_SIGN_COMPARE_MESSAGE,
            *UAF_POINTER_MESSAGES, *UAF_ALLOCATOR_MESSAGES, *UAF_HEAP_MESSAGES, *UAF_CFG_MESSAGES,
            STRICT_SIGNED_BUFFER_MESSAGE, STRICT_SIGNED_BUFFER_OBSERVED, STR_BOUND_MESSAGE,
            STR_NARROW_MESSAGE, EXPLICIT_I64_MESSAGE, OVERFLOW_MESSAGE, OVERFLOW_NODISCARD_MESSAGE,
            INDEX_MESSAGE, RANGE_CAST_MESSAGE, NODISCARD_MESSAGE,
            ADDRESS_MESSAGE, BIT_CAST_MESSAGE, VOID_DISCARD_MESSAGE, MUTABLE_REFERENCE_MESSAGE,
            *PARAMETER_MESSAGES, *FIELD_MESSAGES,
            *CAST_MESSAGES, *ARITHMETIC_MESSAGES, CHECKED_OPERAND_MESSAGE)
DIAGNOSTIC = re.compile(
    r'^(.+?):(\d+):(\d+):(?:\{(\d+):(\d+)-(\d+):(\d+)\}:)?'
    rf' warning: ({"|".join(map(re.escape, MESSAGES))})(?: \[([a-f0-9]{{32}})\])?$', re.M
)
OVERFLOW_BUILTIN = re.compile(rb'\b__builtin_(?:[su])?(add|sub|mul)(?:ll?)?_overflow(?:_p)?\b')
TRAP_BUILTIN = re.compile(rb'\b__builtin_(?:debug|verbose_)?trap\b')
RANGE_COMMENT = re.compile(rb'//\s*(?:RUT|SAFECPP)_INTEGER_RANGE:\s*\S')


def changed_source_lines(base, *, check_deleted_attributes=False, path_filter=None):
    if path_filter is None:
        path_filter = first_party
    # Git supplies the migration boundary. No inventory of exceptions is kept.
    names = subprocess.check_output(
        ['git', 'diff', '--name-only', '-z', '--no-renames', '--diff-filter=AM', base, '--'], cwd=ROOT
    )
    changes = {}
    for name in names.decode().split('\0'):
        path = ROOT / name
        if not path_filter(path) or path.suffix not in SOURCE_EXTENSIONS:
            continue
        patch = subprocess.check_output(
            ['git', 'diff', '--unified=0', '--no-ext-diff', '--no-renames', base, '--', name],
            cwd=ROOT, text=True
        )
        changes[path] = [range(int(start), int(start) + int(count or 1))
                         for start, count in re.findall(
                             r'^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@', patch, re.M)]
        if check_deleted_attributes:
            for hunk in re.split(r'^@@ ', patch, flags=re.M)[1:]:
                match = re.match(r'-\d+(?:,\d+)? \+(\d+),0 @@', hunk)
                if match and re.search(r'^-.*\[\[.*\bnodiscard\b', hunk, re.M):
                    following = int(match[1]) + 1
                    changes[path].append(range(following, following + 1))
    return changes


def first_party(path):
    return any(path.is_relative_to(ROOT / folder) for folder in ('src', 'include', 'libs/safecpp/include'))


def in_cast_scope(path):
    return any(path.is_relative_to(ROOT / folder) for folder in CAST_FOLDERS)


def in_arithmetic_scope(path):
    return in_cast_scope(path) or path.is_relative_to(SAFECPP_ROOT / 'tests')


def in_runtime_scope(path):
    return any(path.is_relative_to(ROOT / folder) for folder in ('include/rut/runtime', 'src/runtime'))


# Match the diagnostics required by CMake even for standalone syntax checks.
BORROW_FLAGS = ('-Werror=consumed', '-Werror=thread-safety', '-Werror=return-stack-address')
GATE_EXTENSIONS = SOURCE_EXTENSIONS | {'.C', '.H', '.ipp', '.inl', '.tpp'}
KQUEUE_INPUTS = ('src/runtime/kqueue_backend.cc', 'include/rut/runtime/kqueue_backend.h',
                  'include/rut/runtime/kqueue_event_loop.h', 'tests/test_kqueue.cc')


UAF_GATES = {
    'pointer': UAF_POINTER_MESSAGES,
    'allocator': UAF_ALLOCATOR_MESSAGES,
    'heap': UAF_HEAP_MESSAGES,
    'cfg': UAF_CFG_MESSAGES,
}
UAF_MESSAGE_GATE = {message: gate for gate, messages in UAF_GATES.items() for message in messages}
UAF_COMPLETION = 'safecpp-uaf-complete: '


def uaf_plugin_args(report_completion):
    flags = []
    for gate in UAF_GATES:
        plugin = f'rut-uaf-{gate}-gate'
        flags.extend(['-Xclang', '-add-plugin', '-Xclang', plugin,
                      '-Xclang', f'-plugin-arg-{plugin}', '-Xclang', str(ROOT)])
        if report_completion:
            flags.extend(['-Xclang', f'-plugin-arg-{plugin}', '-Xclang', 'report-completion'])
    return flags


def verify_uaf_completion(cwd, source, stderr, accepted=()):
    # Check each invocation separately, including multiple targets for one file.
    # A clean diagnostic stream alone does not establish that Clang ran a visitor.
    observed = Counter()
    # Count warnings accepted by the inventory before deduplicating sites.
    # The separate RE2 audit permits no UAF warnings.
    counts = Counter(accepted)
    expected = source.resolve()
    for line in stderr.splitlines():
        if not line.startswith(UAF_COMPLETION):
            continue
        gate, _, details = line[len(UAF_COMPLETION):].partition(' ')
        emitted, _, filename = details.partition(' ')
        if not filename or (cwd / filename).resolve() != expected:
            raise RuntimeError(f'{source}: unexpected UAF input for {gate}: {filename!r}')
        if emitted != str(counts[gate]):
            raise RuntimeError(f'{source}: UAF {gate} warning count mismatch, '
                               f'plugin reported {emitted!r}, inventory accepted {counts[gate]}')
        observed[gate] += 1
    if observed != Counter(UAF_GATES.keys()):
        raise RuntimeError(f'{source}: expected one UAF completion per gate {tuple(UAF_GATES)}, '
                           f'got {dict(observed)}')


def tracked_gate_inputs():
    # A new source directory must not silently fall outside the build.
    names = subprocess.check_output(['git', 'ls-files', '-z'], cwd=ROOT)
    return {ROOT / name for name in names.decode().split('\0')
            if not name.startswith('third_party/') and
            not (name.startswith('libs/safecpp/tests/') and
                 name != 'libs/safecpp/tests/test_safecpp_headers.cc') and
            (Path(name).suffix in GATE_EXTENSIONS or
             (name.endswith('.in') and Path(name[:-3]).suffix in GATE_EXTENSIONS))}


def write_gate_coverage(output, expected, seen, command_count, platform):
    # Compile coverage is distinct from diagnostic eligibility. The plugins
    # retain their location and type filters even for a successfully parsed TU.
    def relative(paths):
        return sorted(str(p.relative_to(ROOT)) for p in paths)

    missing = expected - seen
    report = {
        'platform': platform,
        'compile_commands': command_count,
        'seen': relative(expected & seen),
        'missing': relative(missing),
        'runtime_files': relative(p for p in expected & seen if in_runtime_scope(p)),
        'other_files': relative(p for p in expected & seen if not in_runtime_scope(p)),
    }
    output.write_text(json.dumps(report, indent=2) + '\n')
    print(f'{platform}: {len(expected & seen)}/{len(expected)} tracked files compiled '
          f'with UAF plugins in {command_count} commands')
    for path in report['missing']:
        print(f'{path}: missing UAF plugin compile coverage')
    return bool(missing)


def check_builtin_locations():
    ls_paths = [p for p in ('src', 'include', 'libs/safecpp/include', 'tests') if (ROOT / p).exists()]
    tracked = subprocess.check_output(
        ['git', 'ls-files', '-z', '--', *ls_paths], cwd=ROOT
    ) if ls_paths else b''
    locations = []
    for name in tracked.decode().split('\0'):
        path = ROOT / name
        if path.suffix not in {'.cc', '.cpp', '.cxx', '.c', '.h', '.hpp'}:
            continue
        if not path.is_file():
            continue
        check_arithmetic = first_party(path) and name not in (
            'include/rut/common/checked_arithmetic.h',
            'libs/safecpp/include/safecpp/checked_arithmetic.h',
            'libs/safecpp/include/safecpp/checked_arithmetic_c.h',
            'include/safecpp/checked_arithmetic.h',
            'include/safecpp/checked_arithmetic_c.h',
        )
        check_trap = name not in (
            'include/rut/common/trap.h',
            'libs/safecpp/include/safecpp/trap.h',
            'include/safecpp/trap.h',
        )
        for line, source in enumerate(source_lines(path), 1):
            if check_arithmetic and OVERFLOW_BUILTIN.search(source):
                locations.append(f'{name}:{line}: use rut checked arithmetic helpers')
            if check_trap and TRAP_BUILTIN.search(source):
                locations.append(f'{name}:{line}: use RUT_TRAP to log before terminating')
    return locations


@cache
def base_source(base, path):
    previous = subprocess.run(
        ['git', 'show', f'{base}:{path.relative_to(ROOT)}'], cwd=ROOT, capture_output=True
    )
    return previous.stdout if previous.returncode == 0 else b''


@cache
def without_whitespace(source):
    return re.sub(rb'\s+', b'', source)


def inherited_overflow_call(base, path, span):
    if not span:
        return False
    call = without_whitespace(expression_text(source_lines(path), span))
    if not re.match(rb'(?:add|sub|mul)_overflow\(', call):
        return False
    # A rename of an existing builtin still has the same result semantics.
    # Account for duplicate calls so introducing a copy cannot bypass the gate.
    previous = without_whitespace(base_source(base, path))
    current = without_whitespace(b'\n'.join(source_lines(path)))
    return 0 < current.count(call) <= previous.count(b'__builtin_' + call)


@cache
def source_lines(path):
    return path.read_bytes().splitlines()


def expression_text(lines, span):
    first, start, last, end = span
    if first == last:
        return lines[first - 1][start - 1:end - 1]
    return b'\n'.join([lines[first - 1][start - 1:], *lines[first:last - 1],
                      lines[last - 1][:end - 1]])


def fingerprint(path, line, span):
    lines = source_lines(path)
    context = lines[line - 1].strip()
    expression = expression_text(lines, span) if span else context
    return json.dumps([str(path.relative_to(ROOT)), context.decode(), expression.decode()],
                      ensure_ascii=False)


def read_parameter_budget(raw):
    counts = json.loads(raw)
    if not isinstance(counts, dict) or any(type(count) is not int or count < 1
                                          for count in counts.values()):
        raise SystemExit('unsigned parameter baseline requires positive integer occurrence counts')
    return Counter(counts)


def command_flags(entry):
    command = entry.get('arguments') or shlex.split(entry['command'])
    start = 2 if Path(command[0]).name == 'ccache' else 1
    flags = command[start:]
    output = flags.index('-o')
    del flags[output:output + 2]
    flags.remove('-c')
    return tuple(flag for flag in flags if flag != '-w')


def header_command(entry, path):
    # Standalone headers need the same dependency headers, definitions, and
    # include search order as the production runtime. In particular, a fresh
    # machine must not fall back to a host OpenSSL installation.
    flags = list(command_flags(entry))
    source = (Path(entry['directory']) / entry['file']).resolve()
    inputs = [index for index, flag in enumerate(flags)
              if not flag.startswith('-') and (Path(entry['directory']) / flag).resolve() == source]
    if not inputs:
        raise RuntimeError(f'no compilation input for standalone header context: {source}')
    del flags[inputs[-1]]
    return (Path(entry['directory']), path,
            (*flags, '-x', 'c++-header', '-std=c++23', str(path)), True)


def included_parameter_files(cwd, source, stderr, paths, names):
    covered = {source} & paths
    for row in stderr.splitlines():
        depth, _, header = row.partition(' ')
        if depth and not depth.strip('.') and Path(header).name in names:
            path = (cwd / header).resolve()
            if path in paths:
                covered.add(path)
    return covered


def resolve_uaf_policy_files(args, parser=None):
    def fail(message):
        if parser is not None:
            parser.error(message)
        raise SystemExit(message)

    strict_uaf_files = {(ROOT / path).resolve()
                        for path in getattr(args, 'strict_uaf_pointers_in', ())}
    for path in strict_uaf_files:
        if not in_runtime_scope(path) or not path.is_file():
            fail(f'invalid strict uaf pointer file {path}')
    allow_paths = getattr(args, 'allow_uaf_pointer_in', ())
    if allow_paths and not getattr(args, 'strict_uaf_pointers', False):
        fail('--allow-uaf-pointer-in requires --strict-uaf-pointers')
    allowed_uaf_files = {(ROOT / path).resolve() for path in allow_paths}
    for path in allowed_uaf_files:
        if not in_runtime_scope(path) or not path.is_file():
            fail(f'invalid allowlisted uaf pointer file {path}')
    overlap_uaf = strict_uaf_files & allowed_uaf_files
    if overlap_uaf:
        fail(
            f'conflicting --strict-uaf-pointers-in and --allow-uaf-pointer-in for '
            f'{sorted(overlap_uaf)[0]}'
        )
    return strict_uaf_files, allowed_uaf_files


def uaf_strict_rejection(path, message, *, strict_uaf_pointers, strict_uaf_files,
                         allowed_uaf_files):
    global_strict = (
        strict_uaf_pointers and message in UAF_FIELD_MESSAGES and
        path not in allowed_uaf_files
    )
    return path in strict_uaf_files or global_strict


def stale_uaf_allowlist_entries(allowed_uaf_files, covered_files, uaf_field_files):
    stale = sorted((allowed_uaf_files & covered_files) - uaf_field_files)
    for path in stale:
        print(f'{path.relative_to(ROOT)}: unused --allow-uaf-pointer-in entry '
              '(file has no UAF-prone raw pointer fields)')
    return stale


def resolve_uaf_escape_allowlist(args, parser=None):
    def fail(message):
        if parser is not None:
            parser.error(message)
        raise SystemExit(message)

    allow_paths = getattr(args, 'allow_uaf_escape_in', ())
    if allow_paths and not getattr(args, 'strict_uaf_allocators', False):
        fail('--allow-uaf-escape-in requires --strict-uaf-allocators')
    allowed_escape_files = {(ROOT / path).resolve() for path in allow_paths}
    for path in allowed_escape_files:
        if not in_runtime_scope(path) or not path.is_file():
            fail(f'invalid allowlisted uaf escape file {path}')
    return allowed_escape_files


def uaf_allocator_strict_rejection(path, message, *, strict_uaf_allocators, allowed_escape_files):
    if not strict_uaf_allocators:
        return False
    if message in UAF_RAW_ALLOC_MESSAGES:
        return True
    if message == UAF_ESCAPE_HATCH_MESSAGE:
        return path not in allowed_escape_files
    return False


def stale_uaf_escape_entries(allowed_escape_files, covered_files, uaf_escape_files):
    stale = sorted((allowed_escape_files & covered_files) - uaf_escape_files)
    for path in stale:
        print(f'{path.relative_to(ROOT)}: unused --allow-uaf-escape-in entry '
              '(file has no linear-lease escape hatch calls)')
    return stale


def resolve_uaf_heap_allowlist(args, parser=None):
    def fail(message):
        if parser is not None:
            parser.error(message)
        raise SystemExit(message)

    allow_paths = getattr(args, 'allow_uaf_heap_in', ())
    if allow_paths and not getattr(args, 'strict_uaf_heap', False):
        fail('--allow-uaf-heap-in requires --strict-uaf-heap')
    allowed_heap_files = {(ROOT / path).resolve() for path in allow_paths}
    for path in allowed_heap_files:
        if not in_runtime_scope(path) or not path.is_file():
            fail(f'invalid allowlisted uaf heap file {path}')
    return allowed_heap_files


def stale_uaf_heap_entries(allowed_heap_files, covered_files, uaf_heap_files):
    stale = sorted((allowed_heap_files & covered_files) - uaf_heap_files)
    for path in stale:
        print(f'{path.relative_to(ROOT)}: unused --allow-uaf-heap-in entry '
              '(file has no raw heap malloc/free/new/delete calls)')
    return stale


def resolve_uaf_cfg_allowlist(args, parser=None):
    def fail(message):
        if parser is not None:
            parser.error(message)
        raise SystemExit(message)

    allow_paths = getattr(args, 'allow_uaf_cfg_in', ())
    if allow_paths and not getattr(args, 'strict_uaf_cfg', False):
        fail('--allow-uaf-cfg-in requires --strict-uaf-cfg')
    allowed_cfg_files = {(ROOT / path).resolve() for path in allow_paths}
    for path in allowed_cfg_files:
        if not in_runtime_scope(path) or not path.is_file():
            fail(f'invalid allowlisted uaf cfg file {path}')
    return allowed_cfg_files


def stale_uaf_cfg_entries(allowed_cfg_files, covered_files, uaf_cfg_files):
    stale = sorted((allowed_cfg_files & covered_files) - uaf_cfg_files)
    for path in stale:
        print(f'{path.relative_to(ROOT)}: unused --allow-uaf-cfg-in entry '
              '(file has no CFG use-after-release/close diagnostics)')
    return stale


def audit_kqueue_parameters(args, plugin_args, strict_uaf_files=None, allowed_uaf_files=None,
                            allowed_escape_files=None, allowed_heap_files=None,
                            allowed_cfg_files=None):
    if strict_uaf_files is None or allowed_uaf_files is None:
        strict_uaf_files, allowed_uaf_files = resolve_uaf_policy_files(args)
    if allowed_escape_files is None:
        allowed_escape_files = resolve_uaf_escape_allowlist(args)
    if allowed_heap_files is None:
        allowed_heap_files = resolve_uaf_heap_allowlist(args)
    if allowed_cfg_files is None:
        allowed_cfg_files = resolve_uaf_cfg_allowlist(args)
    coverage = getattr(args, 'uaf_coverage', None)
    paths = {ROOT / path for path in KQUEUE_INPUTS if in_runtime_scope(ROOT / path)}
    if coverage:
        paths.update(ROOT / path for path in KQUEUE_INPUTS)
    names = {path.name for path in paths}
    sources = {path for path in paths if path.suffix in TU_EXTENSIONS}
    sources.add(ROOT / 'src/runtime/callbacks.cc')
    uaf_tracked_files = (paths | sources | strict_uaf_files | allowed_uaf_files |
                         allowed_escape_files | allowed_heap_files | allowed_cfg_files)
    uaf_tracked_names = {path.name for path in uaf_tracked_files}
    changes = changed_source_lines(args.u32_parameter_base)
    field_changes = changed_source_lines(args.integer_field_base) if args.integer_field_base else {}
    uaf_changes = changed_source_lines(args.uaf_pointer_base or args.u32_parameter_base)
    commands = set()
    for entry in json.loads((args.build / 'compile_commands.json').read_text()):
        cwd = Path(entry['directory'])
        path = (cwd / entry['file']).resolve()
        if path in sources:
            commands.add((cwd, path, command_flags(entry)))
    missing_sources = sources - {path for _, path, _ in commands}
    for path in sorted(missing_sources):
        print(f'{path.relative_to(ROOT)}: missing native kqueue compile command')
    if missing_sources and not coverage:
        return True

    covered = set()
    uaf_covered = set()
    findings = set()
    strict_uaf_pointers = getattr(args, 'strict_uaf_pointers', False)
    strict_uaf_allocators = getattr(args, 'strict_uaf_allocators', False)
    strict_uaf_heap = getattr(args, 'strict_uaf_heap', False)
    strict_uaf_cfg = getattr(args, 'strict_uaf_cfg', False)
    kqueue_messages = (*PARAMETER_MESSAGES, *FIELD_MESSAGES, *UAF_POINTER_MESSAGES,
                       *UAF_ALLOCATOR_MESSAGES, *UAF_HEAP_MESSAGES, *UAF_CFG_MESSAGES)
    for cwd, path, flags in sorted(commands):
        borrow_flags = BORROW_FLAGS if coverage else ()
        run = subprocess.run([args.clang, *flags, *plugin_args, '-H', '-Wno-error', *borrow_flags,
                              '-fno-color-diagnostics', '-fno-caret-diagnostics',
                              '-fdiagnostics-print-source-range-info'],
                             cwd=cwd, text=True, capture_output=True)
        if run.returncode:
            raise RuntimeError(f'native kqueue parameter audit failed\n{run.stderr}')
        covered.update(included_parameter_files(cwd, path, run.stderr, paths, names))
        uaf_covered.update(included_parameter_files(
            cwd, path, run.stderr, uaf_tracked_files, uaf_tracked_names
        ))
        diagnostics = [item for item in DIAGNOSTIC.findall(run.stderr)
                       if item[-2] in kqueue_messages]
        if len(diagnostics) != sum(run.stderr.count(f'warning: {message}')
                                   for message in kqueue_messages):
            raise RuntimeError(f'could not read native kqueue parameter diagnostics\n{run.stderr}')
        accepted_uaf = Counter()
        for filename, line, column, first, start, last, end, message, identity in diagnostics:
            reported = (cwd / filename).resolve()
            if ((reported in paths and in_runtime_scope(reported)) or
                    (message in UAF_FIELD_MESSAGES and
                     (reported in uaf_tracked_files or
                      (strict_uaf_pointers and in_runtime_scope(reported)))) or
                    (message in UAF_ALLOCATOR_MESSAGES and
                     (reported in uaf_tracked_files or
                      (strict_uaf_allocators and in_runtime_scope(reported)))) or
                    (message in UAF_HEAP_MESSAGES and
                     (reported in uaf_tracked_files or
                      (strict_uaf_heap and in_runtime_scope(reported)))) or
                    (message in UAF_CFG_MESSAGES and
                     (reported in uaf_tracked_files or
                      (strict_uaf_cfg and in_runtime_scope(reported)))) or
                    (message == UAF_ORIGIN_MESSAGE and first_party(reported))):
                span = tuple(map(int, (first, start, last, end))) if first else ()
                if message in UAF_MESSAGE_GATE:
                    accepted_uaf[UAF_MESSAGE_GATE[message]] += 1
                findings.add((reported, int(line), int(column), span, message, identity))
        if coverage:
            verify_uaf_completion(cwd, path, run.stderr, accepted_uaf)

    if coverage:
        covered.difference_update(missing_sources)
        write_gate_coverage(coverage, paths, covered, len(commands), 'macOS')
    uncovered = paths - covered
    for path in sorted(uncovered):
        print(f'{path.relative_to(ROOT)}: missing native kqueue parameter coverage')
    uncovered_uaf = (strict_uaf_files | allowed_uaf_files) - uaf_covered
    for path in sorted(uncovered_uaf):
        print(f'{path.relative_to(ROOT)}: missing native kqueue compile coverage '
              'for strict UAF pointer checks')
    uncovered_escape = allowed_escape_files - uaf_covered
    for path in sorted(uncovered_escape):
        print(f'{path.relative_to(ROOT)}: missing native kqueue compile coverage '
              'for strict UAF allocator checks')
    uncovered_heap = allowed_heap_files - uaf_covered
    for path in sorted(uncovered_heap):
        print(f'{path.relative_to(ROOT)}: missing native kqueue compile coverage '
              'for strict UAF heap checks')
    uncovered_cfg = allowed_cfg_files - uaf_covered
    for path in sorted(uncovered_cfg):
        print(f'{path.relative_to(ROOT)}: missing native kqueue compile coverage '
              'for strict UAF CFG checks')
    uaf_field_files = {
        path for path, _, _, _, message, _ in findings if message in UAF_FIELD_MESSAGES
    }
    stale_uaf_allowlist = stale_uaf_allowlist_entries(
        allowed_uaf_files, uaf_covered, uaf_field_files
    )
    uaf_escape_files = {
        path for path, _, _, _, message, _ in findings if message == UAF_ESCAPE_HATCH_MESSAGE
    }
    stale_escape_allowlist = stale_uaf_escape_entries(
        allowed_escape_files, uaf_covered, uaf_escape_files
    )
    uaf_heap_files = {
        path for path, _, _, _, message, _ in findings if message in UAF_HEAP_MESSAGES
    }
    stale_heap_allowlist = stale_uaf_heap_entries(
        allowed_heap_files, uaf_covered, uaf_heap_files
    )
    uaf_cfg_files = {
        path for path, _, _, _, message, _ in findings if message in UAF_CFG_MESSAGES
    }
    stale_cfg_allowlist = stale_uaf_cfg_entries(allowed_cfg_files, uaf_covered, uaf_cfg_files)
    inventory = []
    field_inventory = []
    uaf_inventory = []
    uaf_allocator_inventory = []
    uaf_heap_inventory = []
    uaf_cfg_inventory = []
    rejected = 0
    strict_uaf_rejected = 0
    strict_alloc_rejected = 0
    strict_heap_rejected = 0
    strict_cfg_rejected = 0
    for path, line, column, span, message, identity in sorted(findings):
        first, last = (span[0], span[2]) if span else (line, line)
        if message in UAF_POINTER_MESSAGES:
            comparison = uaf_changes
        elif message in FIELD_MESSAGES:
            comparison = field_changes
        else:
            comparison = changes
        changed = (message not in UAF_ALLOCATOR_MESSAGES and
                   message not in UAF_HEAP_MESSAGES and
                   message not in UAF_CFG_MESSAGES) and any(
            interval and interval.start <= last and first < interval.stop
            for interval in comparison.get(path, ())
        )
        strict_rejected = (
            message in UAF_POINTER_MESSAGES and
            uaf_strict_rejection(
                path,
                message,
                strict_uaf_pointers=strict_uaf_pointers,
                strict_uaf_files=strict_uaf_files,
                allowed_uaf_files=allowed_uaf_files,
            )
        )
        alloc_rejected = (
            message in UAF_ALLOCATOR_MESSAGES and
            uaf_allocator_strict_rejection(
                path,
                message,
                strict_uaf_allocators=strict_uaf_allocators,
                allowed_escape_files=allowed_escape_files,
            )
        )
        heap_rejected = (
            message in UAF_HEAP_MESSAGES and strict_uaf_heap and path not in allowed_heap_files
        )
        cfg_rejected = (
            message in UAF_CFG_MESSAGES and strict_uaf_cfg and path not in allowed_cfg_files
        )
        site_rejected = changed or strict_rejected or alloc_rejected or heap_rejected or cfg_rejected
        if site_rejected:
            print(f'{path.relative_to(ROOT)}:{line}:{column}: {message}')
            if changed:
                rejected += 1
            elif strict_rejected:
                strict_uaf_rejected += 1
            elif alloc_rejected:
                strict_alloc_rejected += 1
            elif heap_rejected:
                strict_heap_rejected += 1
            else:
                strict_cfg_rejected += 1
        if message == UNSIGNED_PARAMETER_MESSAGE:
            if not identity:
                raise RuntimeError(f'missing native kqueue parameter identity at {path}:{line}')
            lines = source_lines(path)
            declaration = expression_text(lines, span) if span else lines[line - 1]
            inventory.append(dict(path=str(path.relative_to(ROOT)), line=line, column=column,
                                  identity=identity, declaration=declaration.decode(errors='replace'),
                                  rejected=changed))
        if message in FIELD_MESSAGES and args.integer_field_inventory:
            field_inventory.append(dict(path=str(path.relative_to(ROOT)), line=line, column=column,
                                        message=message, rejected=changed))
        if message in UAF_POINTER_MESSAGES and args.uaf_pointer_inventory:
            kind = 'origin' if message == UAF_ORIGIN_MESSAGE else 'field'
            uaf_inventory.append(dict(path=str(path.relative_to(ROOT)), line=line, column=column,
                                      kind=kind, message=message, rejected=site_rejected))
        if message in UAF_ALLOCATOR_MESSAGES and getattr(args, 'uaf_allocator_inventory', None):
            kind = 'escape' if message == UAF_ESCAPE_HATCH_MESSAGE else 'raw_alloc'
            uaf_allocator_inventory.append(dict(path=str(path.relative_to(ROOT)), line=line,
                                                column=column, kind=kind, message=message,
                                                rejected=site_rejected))
        if message in UAF_HEAP_MESSAGES and getattr(args, 'uaf_heap_inventory', None):
            uaf_heap_inventory.append(dict(path=str(path.relative_to(ROOT)), line=line,
                                           column=column, message=message,
                                           rejected=site_rejected))
        if message in UAF_CFG_MESSAGES and getattr(args, 'uaf_cfg_inventory', None):
            uaf_cfg_inventory.append(dict(path=str(path.relative_to(ROOT)), line=line,
                                          column=column, message=message, rejected=site_rejected))
    if args.u32_parameter_inventory:
        args.u32_parameter_inventory.write_text(
            ''.join(json.dumps(row) + '\n' for row in inventory))
    if args.integer_field_inventory:
        args.integer_field_inventory.write_text(
            ''.join(json.dumps(row) + '\n' for row in field_inventory))
    if args.uaf_pointer_inventory:
        args.uaf_pointer_inventory.write_text(
            ''.join(json.dumps(row) + '\n' for row in uaf_inventory))
    if getattr(args, 'uaf_allocator_inventory', None):
        args.uaf_allocator_inventory.write_text(
            ''.join(json.dumps(row) + '\n' for row in uaf_allocator_inventory))
    if getattr(args, 'uaf_heap_inventory', None):
        args.uaf_heap_inventory.write_text(
            ''.join(json.dumps(row) + '\n' for row in uaf_heap_inventory))
    if getattr(args, 'uaf_cfg_inventory', None):
        args.uaf_cfg_inventory.write_text(
            ''.join(json.dumps(row) + '\n' for row in uaf_cfg_inventory))
    summary = (f'{len(covered)}/{len(paths)} native kqueue sources covered, '
               f'{len(inventory)} unmarked parameters, {rejected} changed sites rejected')
    if strict_uaf_rejected:
        summary += f', {strict_uaf_rejected} strict UAF pointer sites rejected'
    if strict_alloc_rejected:
        summary += f', {strict_alloc_rejected} strict UAF allocator sites rejected'
    if strict_heap_rejected:
        summary += f', {strict_heap_rejected} strict UAF heap sites rejected'
    if strict_cfg_rejected:
        summary += f', {strict_cfg_rejected} strict UAF CFG sites rejected'
    print(summary)
    return bool(missing_sources or uncovered or uncovered_uaf or uncovered_escape or uncovered_heap or
                uncovered_cfg or stale_uaf_allowlist or stale_escape_allowlist or
                stale_heap_allowlist or stale_cfg_allowlist or
                rejected or strict_uaf_rejected or strict_alloc_rejected or
                strict_heap_rejected or strict_cfg_rejected)


def audit_re2(args, plugin_args):
    build = args.build.resolve()
    root, *sources = (build / 're2-sources.txt').read_text().splitlines()
    root = Path(root).resolve()
    expected = {Path(path).resolve() for path in sources}
    if not {root / 're2/re2.cc', root / 're2/runtime.cc'} <= expected:
        raise SystemExit('RE2 coverage requires both re2 and rut_re2_runtime targets')

    def label(path):
        if path.is_relative_to(root):
            return str(path.relative_to(root))
        return 'generated/' + str(path.relative_to(build))

    seen = set()
    headers = set()
    failed = set()
    commands = 0
    messages = (*UAF_POINTER_MESSAGES, *UAF_ALLOCATOR_MESSAGES, *UAF_HEAP_MESSAGES,
                *UAF_CFG_MESSAGES)
    for entry in json.loads((build / 'compile_commands.json').read_text()):
        cwd = Path(entry['directory'])
        source = (cwd / entry['file']).resolve()
        if source not in expected:
            continue
        flags = command_flags(entry)
        if not any((cwd / arg).resolve() == source for arg in flags if not arg.startswith('-')):
            raise SystemExit(f'RE2 compile command does not compile {source}')
        commands += 1
        run = subprocess.run([args.clang, *flags, *plugin_args, *BORROW_FLAGS,
                              '-Werror=dangling', '-H', '-fno-color-diagnostics'],
                             cwd=cwd, text=True, capture_output=True)
        if run.returncode or any(f'warning: {msg}' in run.stderr for msg in messages):
            failed.add(source)
            print(run.stderr)
            continue
        try:
            verify_uaf_completion(cwd, source, run.stderr)
        except RuntimeError as error:
            failed.add(source)
            print(error)
            continue
        seen.add(source)
        for line in run.stderr.splitlines():
            depth, _, header = line.partition(' ')
            if depth and not depth.strip('.'):
                path = (cwd / header).resolve()
                if path.is_relative_to(root):
                    headers.add(str(path.relative_to(root)))

    # The fork ships optional PCRE and test helpers under util/. Require
    # only the production utility headers alongside all core RE2 headers.
    required_headers = {str(p.relative_to(root)) for p in (root / 're2').glob('*.h')}
    required_headers.update(('util/strutil.h', 'util/utf.h'))
    missing_headers = required_headers - headers
    missing = expected - seen - failed
    report = {
        'compile_commands': commands,
        'seen': sorted(map(label, seen)),
        'missing': sorted(map(label, missing)),
        'failed': sorted(map(label, failed)),
        'included_headers': sorted(headers),
        'missing_headers': sorted(missing_headers),
    }
    args.audit_re2.write_text(json.dumps(report, indent=2) + '\n')
    print(f'RE2: {len(seen)}/{len(expected)} sources compiled, {len(headers)} included headers')
    for name in report['missing']:
        print(f'{name}: missing RE2 compile command')
    for name in report['missing_headers']:
        print(f'{name}: missing RE2 include trace')
    return bool(missing or failed or missing_headers)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('build', type=Path)
    parser.add_argument('plugin', type=Path)
    parser.add_argument('--clang', default='clang')
    parser.add_argument('--llvm-config', default='llvm-config')
    parser.add_argument('--jobs', type=int, default=2)
    parser.add_argument('--skip-self-tests', action='store_true',
                        help='reuse a separately validated plugin when testing the production driver')
    parser.add_argument('--inventory', type=Path)
    parser.add_argument('--scan-all-arithmetic', action='store_true',
                        help='include test, benchmark, and helper compile commands in the arithmetic audit')
    parser.add_argument('--strict-arithmetic-proofs-in', type=Path, action='append', default=[],
                        help='require arithmetic proofs in a reviewed source file or directory')
    parser.add_argument('--arithmetic-inventory', type=Path,
                        help='write native arithmetic sites that need a proof')
    parser.add_argument('--require-checked-operands', action='store_true',
                        help='reject native dynamic shifts and divisors in application code')
    parser.add_argument('--require-arithmetic-proofs', action='store_true',
                        help='fail on unannotated native arithmetic in the audit scope')
    parser.add_argument('--arithmetic-proof-base',
                        help='enforce native arithmetic proofs on lines changed since this snapshot')
    parser.add_argument('--arithmetic-narrowing-base',
                        help='reject arithmetic results narrowed on lines changed since this commit')
    parser.add_argument('--u32-parameter-base',
                        help='reject unmarked unsigned 32-bit parameters changed since this commit')
    parser.add_argument('--strict-u32-parameters', action='store_true',
                        help='reject all unmarked 32-bit unsigned parameters in compiled production code')
    parser.add_argument('--strict-u32-parameters-in', type=Path, action='append', default=[],
                        help='require a production compile to cover this file and reject every finding there')
    parser.add_argument('--u32-parameter-inventory', type=Path,
                        help='write all unmarked 32-bit unsigned parameter declarations as JSONL')
    parser.add_argument('--u32-parameter-coverage', type=Path,
                        help='report tracked production files seen and missed by this build')
    parser.add_argument('--scan-header', type=Path, action='append', default=[],
                        help='audit a self-contained first-party C++ header')
    parser.add_argument('--scan-http-simd-variants', action='store_true',
                        help='audit every HTTP scanner implementation, regardless of the build ISA')
    parser.add_argument('--scan-ebpf-plan', action='store_true',
                        help='audit the optional Linux eBPF compiler plan')
    parser.add_argument('--u32-parameter-baseline', type=Path,
                        help='reject parameter identities outside the recorded legacy counts')
    parser.add_argument('--u32-parameter-baseline-base', action='append', default=[],
                        help='require checked-in legacy counts to stay at or below this Git revision')
    parser.add_argument('--require-u32-parameter-baseline-coverage', action='store_true',
                        help='require production compilation of each remaining legacy source file')
    parser.add_argument('--require-u32-parameter-source-coverage', action='store_true',
                        help='require production compilation of all tracked src/include sources')
    parser.add_argument('--u32-parameter-other-platform', type=Path, action='append', default=[],
                        help='exclude a tracked source that cannot be compiled on this platform')
    parser.add_argument('--audit-kqueue-parameters', action='store_true',
                        help='audit unsigned parameter types in the native macOS kqueue sources')
    parser.add_argument('--write-u32-parameter-baseline', type=Path,
                        help='write the current unsigned parameter identity counts for review')
    parser.add_argument('--32bit-field-base', dest='integer_field_base',
                        help='reject unmarked 32-bit fields and type sources changed since this commit')
    parser.add_argument('--32bit-field-inventory', dest='integer_field_inventory', type=Path,
                        help='write 32-bit integer fields found by Clang as JSONL')
    parser.add_argument('--strict-32bit-fields-in', type=Path, action='append', default=[],
                        help='require production coverage and reject all unmarked 32-bit fields in this file')
    parser.add_argument('--overflow-base',
                        help='audit checked arithmetic and mutable scalar references since the merge base')
    parser.add_argument('--signed-buffer-base',
                        help='reject unsigned 32-bit buffer arithmetic changed since this commit')
    parser.add_argument('--signed-buffer-inventory', type=Path,
                        help='write existing unsigned 32-bit buffer arithmetic diagnostics as JSONL')
    parser.add_argument('--mixed-sign-compare-base',
                        help='reject mixed signed/unsigned integer comparisons changed since this commit')
    parser.add_argument('--mixed-sign-compare-inventory', type=Path,
                        help='write existing mixed signed/unsigned integer comparison diagnostics')
    parser.add_argument('--strict-mixed-sign-compare', action='store_true',
                        help='reject all mixed signed/unsigned integer comparisons in production code')
    parser.add_argument('--uaf-pointer-base',
                        help='reject UAF-prone raw pointer fields in runtime structs changed since this commit')
    parser.add_argument('--audit-re2', type=Path, metavar='REPORT',
                        help='check the pinned RE2 target separately and write its compile coverage')
    parser.add_argument('--uaf-coverage', type=Path,
                        help='require all tracked project C/C++ inputs in the platform audit')
    parser.add_argument('--uaf-pointer-inventory', type=Path,
                        help='write existing UAF-prone raw pointer fields in runtime structs as JSONL')
    parser.add_argument('--strict-uaf-pointers', action='store_true',
                        help='reject all UAF-prone raw pointer fields in runtime files outside --allow-uaf-pointer-in')
    parser.add_argument('--allow-uaf-pointer-in', type=Path, action='append', default=[],
                        help='allow legacy UAF-prone raw pointer fields in this runtime file under --strict-uaf-pointers')
    parser.add_argument('--strict-uaf-pointers-in', type=Path, action='append', default=[],
                        help='require production compile coverage and reject all UAF-prone raw pointer fields in this runtime file')
    parser.add_argument('--uaf-allocator-inventory', type=Path,
                        help='write runtime raw SlicePool/SlabPool and linear-lease escape-hatch diagnostics as JSONL')
    parser.add_argument('--strict-uaf-allocators', action='store_true',
                        help='reject all raw SlicePool/SlabPool allocator calls in runtime and reject linear-lease escape hatches outside --allow-uaf-escape-in')
    parser.add_argument('--allow-uaf-escape-in', type=Path, action='append', default=[],
                        help='allow legacy linear-lease escape-hatch calls in this runtime file under --strict-uaf-allocators')
    parser.add_argument('--uaf-heap-inventory', type=Path,
                        help='write runtime raw heap malloc/free/new/delete diagnostics as JSONL')
    parser.add_argument('--strict-uaf-heap', action='store_true',
                        help='reject all raw heap malloc/free/new/delete calls in runtime outside --allow-uaf-heap-in')
    parser.add_argument('--allow-uaf-heap-in', type=Path, action='append', default=[],
                        help='allow legacy raw heap calls in this runtime file under --strict-uaf-heap')
    parser.add_argument('--uaf-cfg-inventory', type=Path,
                        help='write runtime CFG use-after-release/close diagnostics as JSONL')
    parser.add_argument('--strict-uaf-cfg', action='store_true',
                        help='reject all runtime CFG use-after-release/close findings outside --allow-uaf-cfg-in')
    parser.add_argument('--allow-uaf-cfg-in', type=Path, action='append', default=[],
                        help='allow legacy CFG UAF findings in this runtime file under --strict-uaf-cfg')
    parser.add_argument('--strict-signed-buffer-function', action='append', default=[],
                        help='reject narrow buffer extents in this qualified function')
    parser.add_argument('--range-cast-inventory', type=Path,
                        help='write all explicit narrowing casts derived from range_int::value()')
    parser.add_argument('--nodiscard-inventory', type=Path,
                        help='report declarations that are missing [[nodiscard]]')
    parser.add_argument('--nodiscard-base', help='require [[nodiscard]] on declarations changed since this commit')
    parser.add_argument('--cast-base', help='fail on casts changed since this commit instead of all casts')
    parser.add_argument('--functional-cast-base',
                        help='separate migration boundary for numeric functional casts')
    parser.add_argument('--strict-bench-casts', action='store_true',
                        help='scan all tracked benchmark sources and reject every cast in bench/')
    parser.add_argument('--strict-prod-c-and-functional-casts', action='store_true',
                        help='reject all C-style casts and prohibited functional casts in include/ and src/')
    parser.add_argument('--strict-prod-integer-static-casts', action='store_true',
                        help='reject all integer-target static_cast expressions in include/ and src/')
    parser.add_argument('--cast-inventory', type=Path, help='write all static_cast and C-style cast sites')
    parser.add_argument('--diagnostic-inventory', type=Path,
                        help='write every diagnostic emitted by the audit')
    parser.add_argument('--explicit-i64-inventory', type=Path,
                        help='write unique explicit non-native-to-i64 diagnostics')
    args = parser.parse_args()
    if args.require_checked_operands:
        args.scan_all_arithmetic = True
    strict_arithmetic_paths = [(ROOT / item).resolve() for item in args.strict_arithmetic_proofs_in]
    for path in strict_arithmetic_paths:
        if not in_arithmetic_scope(path) or not path.exists():
            parser.error(f'invalid strict arithmetic scope: {path}')
    if any(not first_party(path) for path in strict_arithmetic_paths) and not args.scan_all_arithmetic:
        parser.error('strict test, benchmark, and helper scopes require --scan-all-arithmetic')

    load_plugin = ['-fsyntax-only', '-Xclang', '-load', '-Xclang', str(args.plugin.resolve())]
    parameter_width_check = ['-Xclang', '-add-plugin', '-Xclang', 'rut-u32-parameters',
                             '-Xclang', '-plugin-arg-rut-u32-parameters', '-Xclang', str(ROOT)]
    uaf_checks = uaf_plugin_args(args.uaf_coverage or args.audit_re2)
    strict_uaf_files, allowed_uaf_files = resolve_uaf_policy_files(args, parser)
    allowed_escape_files = resolve_uaf_escape_allowlist(args, parser)
    allowed_heap_files = resolve_uaf_heap_allowlist(args, parser)
    allowed_cfg_files = resolve_uaf_cfg_allowlist(args, parser)
    if args.uaf_coverage:
        if not (args.strict_uaf_pointers and args.strict_uaf_allocators and
                args.strict_uaf_heap and args.strict_uaf_cfg):
            parser.error('--uaf-coverage requires all four strict UAF gates')
        if allowed_uaf_files or allowed_escape_files or allowed_heap_files or allowed_cfg_files:
            parser.error('--uaf-coverage does not permit file exceptions')
    if args.audit_re2:
        if args.audit_kqueue_parameters or args.uaf_coverage:
            parser.error('--audit-re2 must run separately from the project audit')
        return audit_re2(args, [*load_plugin, *uaf_checks])
    if args.audit_kqueue_parameters:
        if not args.u32_parameter_base:
            parser.error('the native kqueue audit requires a parameter comparison base')
        return audit_kqueue_parameters(
            args,
            [*load_plugin, *parameter_width_check, *uaf_checks],
            strict_uaf_files=strict_uaf_files,
            allowed_uaf_files=allowed_uaf_files,
            allowed_escape_files=allowed_escape_files,
            allowed_heap_files=allowed_heap_files,
            allowed_cfg_files=allowed_cfg_files,
        )
    if (args.u32_parameter_baseline and args.write_u32_parameter_baseline and
            args.u32_parameter_baseline.resolve() == args.write_u32_parameter_baseline.resolve()):
        parser.error('write the updated unsigned parameter baseline to a separate file')
    parameter_budget = Counter()
    previous_counts = Counter()
    if args.u32_parameter_baseline:
        parameter_budget = read_parameter_budget(args.u32_parameter_baseline.read_bytes())
    elif args.require_u32_parameter_baseline_coverage:
        parser.error('baseline coverage requires a parameter baseline')
    if args.u32_parameter_baseline_base:
        if (not args.u32_parameter_baseline or
                not args.u32_parameter_baseline.resolve().is_relative_to(ROOT)):
            parser.error('the baseline revision requires a parameter baseline in this checkout')
        baseline_path = args.u32_parameter_baseline.resolve().relative_to(ROOT)
        for revision in args.u32_parameter_baseline_base:
            previous = subprocess.check_output(
                ['git', 'ls-tree', revision, '--', str(baseline_path)], cwd=ROOT
            )
            if not previous:
                continue
            revision_path = f'{revision}:{baseline_path}'
            revision_counts = read_parameter_budget(subprocess.check_output(
                ['git', 'show', revision_path], cwd=ROOT
            ))
            increased = parameter_budget - revision_counts
            if increased:
                raise SystemExit(f'unsigned parameter baseline grew by {sum(increased.values())} '
                                 f'compared with the base revision {revision}')
            previous_counts |= revision_counts
    strict_parameter_files = {(ROOT / path).resolve() for path in args.strict_u32_parameters_in}
    for path in strict_parameter_files:
        if not first_party(path) or not path.is_file():
            parser.error(f'invalid strict u32 parameter file {path}')
    strict_field_files = {(ROOT / path).resolve() for path in args.strict_32bit_fields_in}
    for path in strict_field_files:
        if not first_party(path) or not path.is_file():
            parser.error(f'invalid strict 32-bit field file {path}')
    tracked_parameter_files = set()
    if (args.u32_parameter_coverage or args.require_u32_parameter_baseline_coverage or
            args.require_u32_parameter_source_coverage):
        tracked = subprocess.check_output(['git', 'ls-files', '-z', '--', 'src', 'include'],
                                          cwd=ROOT)
        tracked_parameter_files = {
            ROOT / name for name in tracked.decode().split('\0')
            if Path(name).suffix in SOURCE_EXTENSIONS
        }
    if args.u32_parameter_other_platform and not args.require_u32_parameter_source_coverage:
        parser.error('other-platform paths require source coverage enforcement')
    other_platform_files = {(ROOT / path).resolve() for path in args.u32_parameter_other_platform}
    for path in sorted(other_platform_files - tracked_parameter_files):
        parser.error(f'invalid other-platform parameter source {path}')
    legacy_parameter_files = set()
    if args.require_u32_parameter_baseline_coverage:
        legacy_parameter_files = {
            ROOT / identity.rpartition(':')[0]
            for identity in parameter_budget.keys() | previous_counts.keys()
        } & tracked_parameter_files
    parameter_files = (strict_parameter_files | strict_field_files | strict_uaf_files |
                       allowed_uaf_files | allowed_escape_files | allowed_heap_files |
                       allowed_cfg_files | tracked_parameter_files)
    parameter_file_names = {path.name for path in parameter_files}
    def verify_fixture(command, **kwargs):
        if not args.skip_self_tests:
            subprocess.run(command, **kwargs)

    verify_fixture([args.clang, '--target=arm64-apple-darwin', '-ffreestanding',
                    '-std=c++23', '-fsyntax-only', *INCLUDE_FLAGS,
                    FIXTURES_DIR / 'native_size_range_cases.cc'], check=True)
    check = [*load_plugin, '-Xclang', '-add-plugin', '-Xclang', 'rut-u64-to-i64']
    for char_flags in ((), ('-funsigned-char',)):
        verify_fixture([args.clang, *char_flags, *check, '-Xclang', '-verify',
                        *INCLUDE_FLAGS, '-std=c++23',
                        FIXTURES_DIR / 'u64_to_i64_cases.cc'], check=True)

    str_bound_check = ['-Xclang', '-add-plugin', '-Xclang', 'rut-str-bound']
    verify_fixture([args.clang, '-fsyntax-only', '-Xclang', '-load', '-Xclang',
                    str(args.plugin.resolve()), *str_bound_check, '-Xclang', '-verify',
                    *INCLUDE_FLAGS, '-std=c++23',
                    FIXTURES_DIR / 'str_bound_cases.cc'], check=True)

    numeric_accumulator_check = ['-Xclang', '-add-plugin', '-Xclang', 'rut-numeric-accumulator']
    for char_flags in ((), ('-funsigned-char',)):
        verify_fixture([args.clang, '-fsyntax-only', '-Xclang', '-load', '-Xclang',
                        str(args.plugin.resolve()), *numeric_accumulator_check, *char_flags,
                        '-Xclang', '-verify', *INCLUDE_FLAGS, '-std=c++23',
                        FIXTURES_DIR / 'numeric_accumulator_cases.cc'], check=True)

    signed_buffer_check = ['-Xclang', '-add-plugin', '-Xclang', 'rut-signed-buffer-arithmetic']
    for char_flags in ((), ('-funsigned-char',)):
        verify_fixture([args.clang, *char_flags, *load_plugin, *signed_buffer_check,
                        '-Xclang', '-verify', *INCLUDE_FLAGS, '-std=c++23',
                        FIXTURES_DIR / 'signed_buffer_arithmetic_cases.cc'], check=True)
    verify_fixture([args.clang, *load_plugin, *signed_buffer_check,
                    '-Xclang', '-plugin-arg-rut-signed-buffer-arithmetic', '-Xclang',
                    'rut::strict_target_extent',
                    '-Xclang', '-plugin-arg-rut-signed-buffer-arithmetic', '-Xclang',
                    'rut::strict_redirect_extent', '-Xclang', '-verify', *INCLUDE_FLAGS,
                    '-std=c++23', FIXTURES_DIR / 'strict_signed_buffer_cases.cc'], check=True)
    for function in args.strict_signed_buffer_function:
        signed_buffer_check += ['-Xclang', '-plugin-arg-rut-signed-buffer-arithmetic',
                                '-Xclang', function]

    overflow_check = ['-Xclang', '-add-plugin', '-Xclang', 'rut-overflow-result']
    verify_fixture([args.clang, '-fsyntax-only', '-Xclang', '-load', '-Xclang',
                    str(args.plugin.resolve()), *overflow_check, '-Xclang', '-verify',
                    *INCLUDE_FLAGS, '-std=c++23',
                    FIXTURES_DIR / 'overflow_result_cases.cc'], check=True)
    address_check = ['-Xclang', '-add-plugin', '-Xclang', 'rut-address-addition']
    verify_fixture([args.clang, '-fsyntax-only', '-Xclang', '-load', '-Xclang',
                    str(args.plugin.resolve()), *address_check, '-Xclang', '-verify',
                    *INCLUDE_FLAGS, '-std=c++23',
                    FIXTURES_DIR / 'address_addition_cases.cc'], check=True)
    arithmetic_check = ['-Xclang', '-add-plugin', '-Xclang', 'rut-integer-arithmetic']
    verify_fixture([args.clang, '-fsyntax-only', '-Xclang', '-load', '-Xclang',
                    str(args.plugin.resolve()), *arithmetic_check, '-Xclang', '-verify',
                    *ISYSTEM_FLAGS, '-std=c++23',
                    FIXTURES_DIR / 'integer_arithmetic_cases.cc'], check=True)
    verify_fixture([args.clang, '-fsyntax-only', '-Xclang', '-load', '-Xclang',
                    str(args.plugin.resolve()), *arithmetic_check, '-Xclang', '-verify',
                    '-std=c11', FIXTURES_DIR / 'integer_arithmetic_c_cases.c'], check=True)
    for standard in ('c++17', 'c++20'):
        verify_fixture([args.clang, *load_plugin, *arithmetic_check, '-Xclang', '-verify',
                        f'-std={standard}', FIXTURES_DIR / 'signed_shift_cases.cc'], check=True)
    if args.require_checked_operands:
        arithmetic_check += ['-Xclang', '-plugin-arg-rut-integer-arithmetic',
                             '-Xclang', 'require-checked-operands']
        verify_fixture([args.clang, *load_plugin, *arithmetic_check, '-Xclang', '-verify',
                        '-std=c++23', FIXTURES_DIR / 'checked_operands.cc'], check=True)
    _step_test = SAFECPP_ROOT / 'scripts/test_integer_step_gate.py'
    if not _step_test.is_file():
        _step_test = ROOT / 'scripts/test_integer_step_gate.py'
    verify_fixture([sys.executable, str(_step_test),
                    str(args.plugin.resolve()), '--clang', args.clang], check=True)
    verify_fixture([args.clang, *load_plugin, *parameter_width_check, '-Xclang', '-verify',
                    *ISYSTEM_FLAGS, '-std=c++23',
                    FIXTURES_DIR / 'u32_parameter_cases.cc'], check=True)
    nodiscard_check = ['-Xclang', '-add-plugin', '-Xclang', 'rut-nodiscard']
    verify_fixture([args.clang, '-fsyntax-only', '-Xclang', '-load', '-Xclang',
                    str(args.plugin.resolve()), *nodiscard_check, '-Xclang', '-verify',
                    '-std=c++23', FIXTURES_DIR / 'nodiscard_cases.cc'], check=True)
    mixed_sign_compare_check = ['-Xclang', '-add-plugin', '-Xclang', 'rut-mixed-sign-compare']
    verify_fixture([args.clang, '-fsyntax-only', '-Xclang', '-load', '-Xclang',
                    str(args.plugin.resolve()), *mixed_sign_compare_check, '-Xclang', '-verify',
                    *INCLUDE_FLAGS, '-std=c++23',
                    FIXTURES_DIR / 'mixed_sign_compare_cases.cc'], check=True)
    uaf_verify_check = ['-Xclang', '-add-plugin', '-Xclang', 'rut-uaf-pointer-gate']
    for char_flags in ((), ('-funsigned-char',)):
        verify_fixture([args.clang, *char_flags, '-fsyntax-only', '-Xclang', '-load', '-Xclang',
                        str(args.plugin.resolve()), *uaf_verify_check, '-Xclang', '-verify',
                        *ISYSTEM_FLAGS, '-std=c++23',
                        FIXTURES_DIR / 'uaf_pointer_gate_cases.cc'], check=True)
    uaf_allocator_verify_check = ['-Xclang', '-add-plugin', '-Xclang', 'rut-uaf-allocator-gate']
    verify_fixture([args.clang, '-fsyntax-only', '-Xclang', '-load', '-Xclang',
                    str(args.plugin.resolve()), *uaf_allocator_verify_check, '-Xclang', '-verify',
                    *ISYSTEM_FLAGS, '-std=c++23',
                    FIXTURES_DIR / 'uaf_allocator_gate_cases.cc'], check=True)
    uaf_heap_verify_check = ['-Xclang', '-add-plugin', '-Xclang', 'rut-uaf-heap-gate']
    verify_fixture([args.clang, '-fsyntax-only', '-Xclang', '-load', '-Xclang',
                    str(args.plugin.resolve()), *uaf_heap_verify_check, '-Xclang', '-verify',
                    *ISYSTEM_FLAGS, '-std=c++23',
                    FIXTURES_DIR / 'uaf_heap_gate_cases.cc'], check=True)
    uaf_cfg_verify_check = ['-Xclang', '-add-plugin', '-Xclang', 'rut-uaf-cfg-gate']
    verify_fixture([args.clang, '-fsyntax-only', '-Xclang', '-load', '-Xclang',
                    str(args.plugin.resolve()), *uaf_cfg_verify_check, '-Xclang', '-verify',
                    *ISYSTEM_FLAGS, '-std=c++23',
                    FIXTURES_DIR / 'uaf_cfg_gate_cases.cc'], check=True)
    verify_fixture([args.clang, *load_plugin, '-Xclang', '-add-plugin', '-Xclang',
                    'safecpp-uaf-cfg-gate', '-Xclang', '-verify', '-ferror-limit=0', '-std=c++23',
                    '-I', SAFECPP_INCLUDE, FIXTURES_DIR / 'uaf_resource_cases.cc'], check=True)
    cast_check = ['-Xclang', '-add-plugin', '-Xclang', 'rut-explicit-cast-style']
    verify_fixture([args.clang, '-fsyntax-only', '-Xclang', '-load', '-Xclang',
                    str(args.plugin.resolve()), *cast_check, '-Xclang', '-verify',
                    '-std=c++23', FIXTURES_DIR / 'explicit_cast_style_cases.cc'], check=True)
    if args.strict_prod_integer_static_casts:
        cast_check = [*cast_check, '-Xclang', '-plugin-arg-rut-explicit-cast-style',
                      '-Xclang', 'integer-static-cast']
    cast_changed = changed_source_lines(args.cast_base, path_filter=in_cast_scope) if args.cast_base else {}
    functional_cast_changed = (changed_source_lines(args.functional_cast_base, path_filter=in_cast_scope)
                               if args.functional_cast_base else cast_changed)
    signed_buffer_changed = (changed_source_lines(args.signed_buffer_base)
                             if args.signed_buffer_base else {})
    mixed_sign_compare_changed = (changed_source_lines(args.mixed_sign_compare_base)
                                  if args.mixed_sign_compare_base else {})
    uaf_pointer_changed = (changed_source_lines(args.uaf_pointer_base, path_filter=in_runtime_scope)
                           if args.uaf_pointer_base else {})
    uaf_origin_changed = (changed_source_lines(args.uaf_pointer_base, path_filter=first_party)
                          if args.uaf_pointer_base else {})
    narrowing_changed = (changed_source_lines(args.arithmetic_narrowing_base)
                         if args.arithmetic_narrowing_base else {})
    parameter_changed = (changed_source_lines(args.u32_parameter_base)
                         if args.u32_parameter_base else {})
    field_changed = (changed_source_lines(args.integer_field_base) if args.integer_field_base else {})
    nodiscard_changed = (changed_source_lines(args.nodiscard_base, check_deleted_attributes=True)
                         if args.nodiscard_base else {})
    base = (subprocess.check_output(['git', 'merge-base', args.overflow_base, 'HEAD'],
                                    cwd=ROOT, text=True).strip() if args.overflow_base else None)
    changed = changed_source_lines(base) if base else {}

    proof_base = args.arithmetic_proof_base or base
    proof_changed = (changed_source_lines(args.arithmetic_proof_base)
                     if args.arithmetic_proof_base else changed)

    commands = set()
    benchmark_sources = set()
    has_integer_parser = False
    entries = json.loads((args.build / 'compile_commands.json').read_text())
    header_context = None
    header_is_runtime = False
    for entry in entries:
        cwd = Path(entry['directory'])
        path = (cwd / entry['file']).resolve()
        eligible = in_arithmetic_scope(path) if args.scan_all_arithmetic else in_cast_scope(path)
        if not eligible or path.suffix not in TU_EXTENSIONS:
            continue
        is_runtime = path.is_relative_to(ROOT / 'src/runtime')
        if path.is_relative_to(ROOT / 'src') and path.suffix != '.c':
            if header_context is None or (is_runtime and not header_is_runtime):
                header_context = entry
                header_is_runtime = is_runtime
        if path.is_relative_to(ROOT / 'bench'):
            benchmark_sources.add(path)
        commands.add((cwd, path, command_flags(entry), path.is_relative_to(ROOT / 'src')))
        if path == (ROOT / 'src/runtime/parse_integer.cc').resolve():
            has_integer_parser = True
    for candidate in args.scan_header:
        path = (ROOT / candidate).resolve()
        if (not first_party(path) or not path.is_file() or
                path.suffix not in SOURCE_EXTENSIONS - TU_EXTENSIONS):
            parser.error(f'invalid standalone C++ header {path}')
        if header_context is None:
            parser.error('standalone headers require a production C++ compilation command')
        commands.add(header_command(header_context, path))
    if has_integer_parser:
        # The ordinary database selects only one parser kernel. Compile every
        # ISA branch without executing target code or requiring a target sysroot.
        profiles = (("--target=x86_64-linux-gnu", "-DRUT_INTEGER_ARCH_SSE2=1", "-msse2"),
                    ("--target=x86_64-linux-gnu", "-DRUT_INTEGER_ARCH_AVX2=1", "-mavx2"),
                    ("--target=x86_64-linux-gnu", "-DRUT_INTEGER_ARCH_AVX512=1", "-mavx512f",
                     "-mavx512bw"),
                    ("--target=aarch64-linux-gnu", "-DRUT_INTEGER_ARCH_NEON=1"))
        common = ('-std=c++23', '-ffreestanding', f'-I{ROOT / "include"}', f'-I{SAFECPP_INCLUDE}')
        for profile in profiles:
            path = ROOT / 'src/runtime/parse_integer.cc'
            commands.add((ROOT, path, (*common, *profile, str(path)), True))
    if args.scan_http_simd_variants:
        # These scanners use only compiler-provided intrinsics and project
        # headers. Freestanding syntax checks need no target libc or CPU support.
        profiles = (
            ('scalar', '--target=x86_64-linux-gnu'),
            ('sse2', '--target=x86_64-linux-gnu', '-msse2'),
            ('avx2', '--target=x86_64-linux-gnu', '-mavx2'),
            ('avx512', '--target=x86_64-linux-gnu', '-mavx512f', '-mavx512bw'),
            ('neon', '--target=aarch64-linux-gnu', '-march=armv8-a+simd'),
            ('sve', '--target=aarch64-linux-gnu', '-march=armv8-a+sve'),
        )
        common = ('-std=c++23', '-ffreestanding', f'-I{ROOT / "include"}', f'-I{SAFECPP_INCLUDE}', f'-I{ROOT / "src"}')
        for variant, *profile in profiles:
            path = ROOT / 'src/runtime/simd' / f'{variant}.cc'
            commands.add((ROOT, path, (*common, *profile, str(path)), True))
        for header in ('include/rut/common/ebpf_bytecode.h', 'include/rut/runtime/parse_integer.h'):
            path = ROOT / header
            commands.add((ROOT, path, (*common, '--target=aarch64_be-linux-gnu', '-x', 'c++-header',
                                       str(path)), True))
    if args.scan_ebpf_plan and not any(
        path == ROOT / 'src/compiler/ebpf_plan.cc' for _, path, _, _ in commands
    ):
        # The default Linux build omits the planner. Its source depends
        # only on project headers and the host C ABI, not LLVM or libbpf.
        path = ROOT / 'src/compiler/ebpf_plan.cc'
        flags = ('-std=c++23', '-fno-exceptions', '-fno-rtti', '-DRUT_ENABLE_EBPF=1',
                 f'-I{ROOT / "include"}', f'-I{SAFECPP_INCLUDE}', f'-I{ROOT / "src"}', str(path))
        commands.add((ROOT, path, flags, True))
    if args.strict_bench_casts:
        tracked = subprocess.check_output(['git', 'ls-files', '-z', '--', 'bench'], cwd=ROOT)
        for name in tracked.decode().split('\0'):
            path = ROOT / name
            if path.suffix not in TU_EXTENSIONS or path in benchmark_sources:
                continue
            standard = '-std=c17' if path.suffix == '.c' else '-std=c++23'
            commands.add((ROOT, path, (standard, f'-I{ROOT / "include"}', f'-I{SAFECPP_INCLUDE}', '-Itesting', str(path)), False))

    gate_inputs = set()
    gate_only = set()
    if args.uaf_coverage:
        # Only the syscall implementation requires the native macOS SDK.
        gate_inputs = tracked_gate_inputs() - {ROOT / 'src/runtime/kqueue_backend.cc'}
        # Reuse the toolchain flags of the CI plugin build. Standalone
        # tools and examples have no compile commands in a normal build.
        tool_flags = shlex.split(subprocess.check_output(
            [args.llvm_config, '--cxxflags'], text=True))
        for path in gate_inputs:
            if path.suffix not in TU_EXTENSIONS:
                continue
            if path.is_relative_to(ROOT / 'examples'):
                flags = ('-std=c17' if path.suffix == '.c' else '-std=c++23', '-Iinclude')
            elif path == SAFECPP_ROOT / 'clang/safecpp_plugin.cc':
                flags = (*tool_flags, '-std=c++17', f'-I{ROOT / "include"}',
                         f'-I{SAFECPP_INCLUDE}')
            elif path.parent == FIXTURES_DIR or path.parent == ROOT / 'scripts/clang':
                flags = ('-std=c17' if path.suffix == '.c' else '-std=c++23',
                         f'-I{ROOT / "include"}', f'-I{SAFECPP_INCLUDE}')
                if path.name in ('check_ring_iterator.cc', 'check_u64_to_i64.cc'):
                    flags = (*tool_flags, '-std=c++17')
                elif path.name == 'native_size_range_cases.cc':
                    flags += ('--target=arm64-apple-darwin', '-ffreestanding')
                elif path.name == 'borrow_cases.cc':
                    flags += ('-ferror-limit=0', '-Xclang', '-verify=expected,escape')
                elif path.name == 'uaf_contract_cases.cc':
                    flags += ('-Xclang', '-verify')
                elif path.name in (
                    'uaf_resource_cases.cc', 'uaf_view_cases.cc', 'uaf_init_contract_cases.cc',
                    'uaf_span_cases.cc', 'uaf_loop_cases.cc', 'uaf_interval_cases.cc',
                    'uaf_input_cases.cc', 'uaf_callback_cases.cc',
                    'uaf_storage_invalidation_cases.cc', 'uaf_reentrant_cases.cc',
                ):
                    flags += ('-ferror-limit=0', '-DSAFECPP_ANALYZE_INIT')
                elif path.name == 'uaf_cfg_gate_cases.cc':
                    flags += ('-Xclang', '-verify=typestate')
            elif path.parent == ROOT / 'scripts/musl_derisk':
                generated = args.build.resolve() / 'src/third_party'
                flags = ('-std=gnu17', '-Ithird_party/vectorscan/src',
                         f'-I{generated / "vectorscan"}', '-isystem',
                         str(generated / 'openssl/install/include'))
            elif path == ROOT / 'tests/test_kqueue.cc':
                flags = ('-std=c++23', '-fno-exceptions', '-fno-rtti', '-Iinclude', '-Itesting')
            elif path == ROOT / 'tests/simdjson/allocator_probe.cc':
                simdjson_inc = args.build.resolve() / '_deps/rut_simdjson_source-src/include'
                flags = ('-std=c++23', '-fno-exceptions', '-fno-rtti', '-DSIMDJSON_EXCEPTIONS=0',
                         '-DSIMDJSON_RUT_ALLOCATOR=1', '-DSIMDJSON_USE_SAFECPP=1',
                         '-isystem', str(simdjson_inc), '-isystem', str(SAFECPP_INCLUDE))
            elif path == SAFECPP_ROOT / 'tests/test_safecpp_headers.cc':
                flags = ('-std=c++23', f'-I{SAFECPP_INCLUDE}')
            else:
                continue
            gate_only.add((ROOT, path, (*flags, str(path)), False))
        commands.update(gate_only)
    # A .cc included as text cannot stand in for its own compile command.
    gate_headers = {p for p in gate_inputs if p.suffix not in TU_EXTENSIONS | {'.C'}}
    # CMake renders include/rut/*.h.in into the build's generated/rut tree.
    # Require the rendered header to appear in an actual include trace.
    generated_headers = {
        args.build.resolve() / 'generated' / p.relative_to(ROOT / 'include').with_suffix(''): p
        for p in gate_headers if p.suffix == '.in' and p.is_relative_to(ROOT / 'include')
    }
    gate_headers.update(generated_headers)
    gate_names = {p.name for p in gate_headers}
    production_count = sum(production for _, _, _, production in commands)
    if not production_count:
        raise SystemExit('no production translation units for u64 to i64 conversion audit')

    def inspect(command):
        cwd, input_file, flags, production = command
        # Preserve the machine-readable spans without rendering diagnostic snippets.
        compiler = [args.clang, *flags, *INCLUDE_FLAGS, '-Wno-error', '-Werror=format',
                    '-Wno-error=format-security', '-fno-color-diagnostics', '-fno-caret-diagnostics',
                    '-fdiagnostics-print-source-range-info']
        if input_file.is_relative_to(ROOT / 'bench'):
            compiler += ['-I', str(ROOT / 'bench')]
        if production and '-ffreestanding' in flags:
            compiler += ['-Wconversion', '-Wsign-conversion', '-Wno-float-conversion',
                         '-Wno-implicit-int-float-conversion', '-Werror=shorten-64-to-32',
                         '-Werror=implicit-int-conversion', '-Werror=sign-conversion',
                         '-Werror=constant-conversion', '-Werror=bitfield-constant-conversion']
        if production:
            compiler += [*check, *str_bound_check, *numeric_accumulator_check, *signed_buffer_check,
                         *mixed_sign_compare_check, *overflow_check, *arithmetic_check,
                         *nodiscard_check, *address_check, *parameter_width_check]
        else:
            compiler += load_plugin
            if args.scan_all_arithmetic and (command not in gate_only or
                                             (args.require_checked_operands and
                                              in_cast_scope(input_file))):
                compiler += arithmetic_check
        is_upstream_uaf_fixture = (
            input_file.parent == FIXTURES_DIR and input_file.name in (
                'uaf_resource_cases.cc', 'uaf_view_cases.cc', 'uaf_init_contract_cases.cc',
                'uaf_span_cases.cc', 'uaf_loop_cases.cc', 'uaf_interval_cases.cc',
                'uaf_input_cases.cc', 'uaf_callback_cases.cc',
                'uaf_storage_invalidation_cases.cc', 'uaf_reentrant_cases.cc',
            )
        )
        if (production or args.uaf_coverage) and not is_upstream_uaf_fixture:
            compiler += uaf_checks
        if args.uaf_coverage and input_file.suffix != '.c' and not is_upstream_uaf_fixture:
            compiler += BORROW_FLAGS
        if (production and parameter_files) or args.uaf_coverage:
            compiler.append('-H')
        if command not in gate_only:
            compiler += cast_check
        run = subprocess.run(compiler, cwd=cwd,
                             text=True, capture_output=True)
        if run.returncode:
            raise RuntimeError(f'Clang conversion audit failed\n{run.stderr}')
        diagnostics = DIAGNOSTIC.findall(run.stderr)
        if len(diagnostics) != sum(run.stderr.count(f'warning: {message}')
                                   for message in MESSAGES):
            raise RuntimeError(f'Could not read Clang audit diagnostics\n{run.stderr}')
        sites = set()
        strict_observed = set()
        parameter_keys = defaultdict(Counter)
        accepted_uaf = Counter()
        for filename, line, column, first, start, last, end, message, identity in diagnostics:
            if message == STRICT_SIGNED_BUFFER_OBSERVED:
                if not identity:
                    raise RuntimeError('missing strict signed function identity')
                strict_observed.add(identity)
                continue
            path = (cwd / filename).resolve()
            line = int(line)
            if message == CHECKED_OPERAND_MESSAGE:
                # The checked primitives themselves still undergo the regular
                # range audit, including their native division and shift bodies.
                if not in_cast_scope(path) or path.is_relative_to(SAFECPP_INCLUDE / 'safecpp'):
                    continue
            elif message in CAST_MESSAGES:
                if not in_cast_scope(path):
                    continue
            elif (message in UAF_FIELD_MESSAGES or message in UAF_ALLOCATOR_MESSAGES or
                  message in UAF_HEAP_MESSAGES or message in UAF_CFG_MESSAGES):
                if not in_runtime_scope(path):
                    continue
            elif args.scan_all_arithmetic and message in ARITHMETIC_MESSAGES:
                if not in_arithmetic_scope(path):
                    continue
            elif not first_party(path):
                continue
            span = tuple(map(int, (first, start, last, end))) if first else ()
            if message == OVERFLOW_MESSAGE:
                if not any(line in lines for lines in changed.get(path, ())):
                    continue
                if inherited_overflow_call(base, path, span):
                    continue
            site = (path, line, int(column), span, message)
            if message in UAF_MESSAGE_GATE:
                accepted_uaf[UAF_MESSAGE_GATE[message]] += 1
            sites.add(site)
            if message == UNSIGNED_PARAMETER_MESSAGE:
                if not identity:
                    raise RuntimeError(f'Missing Clang identity for unsigned parameter at {path}:{line}')
                parameter_keys[site][f'{path.relative_to(ROOT)}:{identity}'] += 1
        covered = set()
        if production and parameter_files:
            covered = included_parameter_files(
                cwd, input_file, run.stderr, parameter_files, parameter_file_names)
        gate_seen = set()
        if args.uaf_coverage:
            if not is_upstream_uaf_fixture:
                verify_uaf_completion(cwd, input_file, run.stderr, accepted_uaf)
            gate_seen = included_parameter_files(cwd, input_file, run.stderr, gate_headers, gate_names)
            gate_seen.add(input_file)
        return sites, covered, parameter_keys, strict_observed, gate_seen

    gate_seen = set()
    sites = set()
    covered = set()
    parameter_keys = defaultdict(Counter)
    strict_observed = set()
    with ThreadPoolExecutor(max_workers=args.jobs) as workers:
        for result in workers.map(inspect, sorted(commands)):
            observed_sites, observed_files, observed_keys, observed_functions, files = result
            gate_seen.update(files)
            sites.update(observed_sites)
            covered.update(observed_files)
            strict_observed.update(observed_functions)
            for site, keys in observed_keys.items():
                parameter_keys[site] |= keys
    sites = sorted(sites)
    gate_seen.update(template for header, template in generated_headers.items() if header in gate_seen)
    missing_gate_inputs = args.uaf_coverage and write_gate_coverage(
        args.uaf_coverage, gate_inputs, gate_seen, len(commands), 'Linux')
    missing_strict_functions = [name for name in args.strict_signed_buffer_function
                                if hashlib.md5(name.encode()).hexdigest() not in strict_observed]
    for name in missing_strict_functions:
        print(f'{name}: missing compiled definition for strict signed buffer check')
    uncovered = (strict_parameter_files | strict_field_files) - covered
    for path in sorted(uncovered):
        print(f'{path.relative_to(ROOT)}: missing production compile coverage for strict width checks')
    uncovered_uaf = (strict_uaf_files | allowed_uaf_files) - covered
    for path in sorted(uncovered_uaf):
        print(f'{path.relative_to(ROOT)}: missing production compile coverage for strict UAF pointer checks')
    uncovered_uaf_escape = allowed_escape_files - covered
    for path in sorted(uncovered_uaf_escape):
        print(f'{path.relative_to(ROOT)}: missing production compile coverage for strict UAF allocator checks')
    uncovered_uaf_heap = allowed_heap_files - covered
    for path in sorted(uncovered_uaf_heap):
        print(f'{path.relative_to(ROOT)}: missing production compile coverage for strict UAF heap checks')
    uncovered_uaf_cfg = allowed_cfg_files - covered
    for path in sorted(uncovered_uaf_cfg):
        print(f'{path.relative_to(ROOT)}: missing production compile coverage for strict UAF CFG checks')
    uncovered_legacy = legacy_parameter_files - covered
    for path in sorted(uncovered_legacy):
        print(f'{path.relative_to(ROOT)}: missing production compile coverage for parameter baseline')
    uncovered_sources = set()
    if args.require_u32_parameter_source_coverage:
        uncovered_sources = tracked_parameter_files - covered - other_platform_files
        for path in sorted(uncovered_sources - uncovered - uncovered_legacy):
            print(f'{path.relative_to(ROOT)}: missing production compile coverage for parameter scan')
    if args.u32_parameter_coverage:
        args.u32_parameter_coverage.write_text(json.dumps({
            'production_compile_commands': production_count,
            'seen': [str(path.relative_to(ROOT)) for path in sorted(covered & tracked_parameter_files)],
            'unseen': [str(path.relative_to(ROOT)) for path in sorted(tracked_parameter_files - covered)],
        }, indent=2) + '\n')

    if args.diagnostic_inventory:
        args.diagnostic_inventory.write_text(''.join(
            f'{path.relative_to(ROOT)}:{line}:{column}: {message}\n'
            for path, line, column, _, message in sites
        ))
    if args.explicit_i64_inventory:
        explicit_sites = sorted({(path, line, column) for path, line, column, _, message in sites
                                 if message == EXPLICIT_I64_MESSAGE})
        args.explicit_i64_inventory.write_text(''.join(
            f'{path.relative_to(ROOT)}:{line}:{column}: {EXPLICIT_I64_MESSAGE}\n'
            for path, line, column in explicit_sites
        ))
    for message in MESSAGES:
        print(f'{sum(site[-1] == message for site in sites)} diagnostics: {message}')
    print('Numeric accumulator coverage excludes opaque calls, unstable aliases and deeper member paths')

    if args.inventory:
        rows = [fingerprint(path, line, span) for path, line, _, span, message in sites
                if message == MESSAGE]
        args.inventory.write_text(''.join(row + '\n' for row in sorted(rows)))
    arithmetic = [site for site in sites if site[-1] in ARITHMETIC_MESSAGES]
    range_casts = [site for site in sites if site[-1] == RANGE_CAST_MESSAGE]
    nodiscard = [site for site in sites if site[-1] == NODISCARD_MESSAGE]
    mutable_references = [site for site in sites if site[-1] == MUTABLE_REFERENCE_MESSAGE]
    failures = [site for site in sites if site[-1] not in
                (*ARITHMETIC_MESSAGES, *CAST_MESSAGES, NODISCARD_MESSAGE, MUTABLE_REFERENCE_MESSAGE,
                 SIGNED_BUFFER_MESSAGE, MIXED_SIGN_COMPARE_MESSAGE, *UAF_POINTER_MESSAGES,
                 *UAF_ALLOCATOR_MESSAGES, *UAF_HEAP_MESSAGES, *UAF_CFG_MESSAGES,
                 *PARAMETER_MESSAGES, *FIELD_MESSAGES)]
    parameters = [site for site in sites if site[-1] in PARAMETER_MESSAGES]
    current_parameter_counts = sum(parameter_keys.values(), Counter())
    if args.write_u32_parameter_baseline and not (uncovered or uncovered_legacy or uncovered_sources):
        args.write_u32_parameter_baseline.write_text(
            json.dumps(current_parameter_counts, sort_keys=True, indent=2) + '\n')
    parameter_rows = []
    rejected_parameters = 0
    rejected_origins = 0
    for site in parameters:
        path, line, column, span, message = site
        first, last = (span[0], span[2]) if span else (line, line)
        changed_or_strict = args.strict_u32_parameters or path in strict_parameter_files or any(
            interval and interval.start <= last and first < interval.stop
            for interval in parameter_changed.get(path, ())
        )
        if message == PARAMETER_ORIGIN_MESSAGE:
            if changed_or_strict:
                failures.append(site)
                rejected_origins += 1
            continue
        for identity, count in sorted(parameter_keys[site].items()):
            for _ in range(count):
                rejected = changed_or_strict
                if args.u32_parameter_baseline:
                    if parameter_budget[identity] > 0:
                        parameter_budget[identity] -= 1
                    else:
                        rejected = True
                if rejected:
                    failures.append(site)
                    rejected_parameters += 1
                if args.u32_parameter_inventory:
                    lines = source_lines(path)
                    declaration = expression_text(lines, span) if span else lines[line - 1]
                    parameter_rows.append(json.dumps(dict(path=str(path.relative_to(ROOT)), line=line,
                                                          column=column, identity=identity,
                                                          declaration=declaration.decode(
                                                              errors='replace'), rejected=rejected)))
    if args.u32_parameter_inventory:
        args.u32_parameter_inventory.write_text(''.join(row + '\n' for row in parameter_rows))
    print(f'{sum(current_parameter_counts.values())} '
          'unmarked unsigned 32-bit parameter declarations, '
          f'{rejected_parameters} rejected and {rejected_origins} changed type sources rejected')
    fields = [site for site in sites if site[-1] in FIELD_MESSAGES]
    field_rows = []
    for path, line, column, span, message in fields:
        first, last = (span[0], span[2]) if span else (line, line)
        rejected = path in strict_field_files or any(
            interval and interval.start <= last and first < interval.stop
            for interval in field_changed.get(path, ())
        )
        if rejected:
            failures.append((path, line, column, span, message))
        if args.integer_field_inventory:
            field_rows.append(json.dumps(dict(path=str(path.relative_to(ROOT)), line=line,
                                             column=column, message=message, rejected=rejected)))
    if args.integer_field_inventory:
        args.integer_field_inventory.write_text(''.join(row + '\n' for row in field_rows))
    print(f'{sum(site[-1] == FIELD_MESSAGE for site in fields)} unmarked 32-bit integer fields, '
          f'{sum(site[-1] in FIELD_MESSAGES for site in failures)} fields or sources rejected')
    unsigned_buffer_sites = [site for site in sites if site[-1] == SIGNED_BUFFER_MESSAGE]
    if args.signed_buffer_inventory:
        args.signed_buffer_inventory.write_text(''.join(
            row + '\n' for row in sorted(fingerprint(path, line, span)
                                          for path, line, _, span, _ in unsigned_buffer_sites)
        ))
    for site in unsigned_buffer_sites:
        path, line, _, span, _ = site
        first, last = (span[0], span[2]) if span else (line, line)
        if not args.signed_buffer_base or any(
            interval and interval.start <= last and first < interval.stop
            for interval in signed_buffer_changed.get(path, ())
        ):
            failures.append(site)
    enforced = sum(site[-1] == SIGNED_BUFFER_MESSAGE for site in failures)
    print(f'{enforced} changed unsigned buffer arithmetic sites '
          f'({len(unsigned_buffer_sites)} in production)')
    mixed_sign_compares = [site for site in sites if site[-1] == MIXED_SIGN_COMPARE_MESSAGE]
    if args.mixed_sign_compare_inventory:
        args.mixed_sign_compare_inventory.write_text(''.join(
            f'{path.relative_to(ROOT)}:{line}:{column}: {message}\n'
            for path, line, column, _, message in mixed_sign_compares
        ))
    for site in mixed_sign_compares:
        path, line, _, span, _ = site
        first, last = (span[0], span[2]) if span else (line, line)
        if args.strict_mixed_sign_compare or (
            args.mixed_sign_compare_base and any(
                interval and interval.start <= last and first < interval.stop
                for interval in mixed_sign_compare_changed.get(path, ())
            )
        ):
            failures.append(site)
    enforced = sum(site[-1] == MIXED_SIGN_COMPARE_MESSAGE for site in failures)
    label = 'rejected' if args.strict_mixed_sign_compare else 'changed'
    print(f'{enforced} {label} mixed signed/unsigned comparisons '
          f'({len(mixed_sign_compares)} in production)')
    uaf_pointers = [site for site in sites if site[-1] in UAF_POINTER_MESSAGES]
    uaf_field_files = {path for path, _, _, _, message in uaf_pointers if message in UAF_FIELD_MESSAGES}
    stale_uaf_allowlist = stale_uaf_allowlist_entries(
        allowed_uaf_files, covered, uaf_field_files
    )
    uaf_rows = []
    for path, line, column, span, message in uaf_pointers:
        first, last = (span[0], span[2]) if span else (line, line)
        changed_map = uaf_origin_changed if message == UAF_ORIGIN_MESSAGE else uaf_pointer_changed
        strict_rejected = uaf_strict_rejection(
            path,
            message,
            strict_uaf_pointers=args.strict_uaf_pointers,
            strict_uaf_files=strict_uaf_files,
            allowed_uaf_files=allowed_uaf_files,
        )
        rejected = strict_rejected or (
            bool(args.uaf_pointer_base) and any(
                interval and interval.start <= last and first < interval.stop
                for interval in changed_map.get(path, ())
            )
        )
        if rejected:
            failures.append((path, line, column, span, message))
        if args.uaf_pointer_inventory:
            kind = 'origin' if message == UAF_ORIGIN_MESSAGE else 'field'
            uaf_rows.append(json.dumps(dict(path=str(path.relative_to(ROOT)), line=line,
                                            column=column, kind=kind, message=message,
                                            rejected=rejected)))
    if args.uaf_pointer_inventory:
        args.uaf_pointer_inventory.write_text(''.join(row + '\n' for row in uaf_rows))
    rejected_uaf_fields = sum(site[-1] in UAF_FIELD_MESSAGES for site in failures)
    rejected_uaf_origins = sum(site[-1] == UAF_ORIGIN_MESSAGE for site in failures)
    uaf_field_count = sum(site[-1] in UAF_FIELD_MESSAGES for site in uaf_pointers)
    uaf_origin_count = sum(site[-1] == UAF_ORIGIN_MESSAGE for site in uaf_pointers)
    print(f'{rejected_uaf_fields} rejected UAF-prone raw pointer fields and '
          f'{rejected_uaf_origins} changed type sources rejected '
          f'({uaf_field_count} fields in runtime, {uaf_origin_count} type sources)')
    uaf_allocators = [site for site in sites if site[-1] in UAF_ALLOCATOR_MESSAGES]
    uaf_escape_files = {
        path for path, _, _, _, message in uaf_allocators if message == UAF_ESCAPE_HATCH_MESSAGE
    }
    stale_uaf_escape = stale_uaf_escape_entries(
        allowed_escape_files, covered, uaf_escape_files
    )
    uaf_alloc_rows = []
    for path, line, column, span, message in uaf_allocators:
        rejected = uaf_allocator_strict_rejection(
            path,
            message,
            strict_uaf_allocators=args.strict_uaf_allocators,
            allowed_escape_files=allowed_escape_files,
        )
        if rejected:
            failures.append((path, line, column, span, message))
        if args.uaf_allocator_inventory:
            kind = 'escape' if message == UAF_ESCAPE_HATCH_MESSAGE else 'raw_alloc'
            uaf_alloc_rows.append(json.dumps(dict(path=str(path.relative_to(ROOT)), line=line,
                                                  column=column, kind=kind, message=message,
                                                  rejected=rejected)))
    if args.uaf_allocator_inventory:
        args.uaf_allocator_inventory.write_text(''.join(row + '\n' for row in uaf_alloc_rows))
    rejected_uaf_raw_allocs = sum(site[-1] in UAF_RAW_ALLOC_MESSAGES for site in failures)
    rejected_uaf_escapes = sum(site[-1] == UAF_ESCAPE_HATCH_MESSAGE for site in failures)
    uaf_raw_alloc_count = sum(site[-1] in UAF_RAW_ALLOC_MESSAGES for site in uaf_allocators)
    uaf_escape_count = sum(site[-1] == UAF_ESCAPE_HATCH_MESSAGE for site in uaf_allocators)
    print(f'{rejected_uaf_raw_allocs} rejected raw pool allocator calls and '
          f'{rejected_uaf_escapes} rejected linear-lease escape hatches '
          f'({uaf_raw_alloc_count} raw allocator calls, {uaf_escape_count} escape hatches in runtime)')
    uaf_heaps = [site for site in sites if site[-1] in UAF_HEAP_MESSAGES]
    uaf_heap_files = {path for path, _, _, _, _ in uaf_heaps}
    stale_uaf_heap = stale_uaf_heap_entries(allowed_heap_files, covered, uaf_heap_files)
    uaf_heap_rows = []
    for path, line, column, span, message in uaf_heaps:
        rejected = bool(args.strict_uaf_heap) and path not in allowed_heap_files
        if rejected:
            failures.append((path, line, column, span, message))
        if args.uaf_heap_inventory:
            uaf_heap_rows.append(json.dumps(dict(path=str(path.relative_to(ROOT)), line=line,
                                                 column=column, message=message,
                                                 rejected=rejected)))
    if args.uaf_heap_inventory:
        args.uaf_heap_inventory.write_text(''.join(row + '\n' for row in uaf_heap_rows))
    rejected_uaf_heap = sum(site[-1] in UAF_HEAP_MESSAGES for site in failures)
    print(f'{rejected_uaf_heap} rejected raw heap calls ({len(uaf_heaps)} in runtime)')
    uaf_cfg_sites = [site for site in sites if site[-1] in UAF_CFG_MESSAGES]
    uaf_cfg_files = {path for path, _, _, _, _ in uaf_cfg_sites}
    stale_uaf_cfg = stale_uaf_cfg_entries(allowed_cfg_files, covered, uaf_cfg_files)
    uaf_cfg_rows = []
    for path, line, column, span, message in uaf_cfg_sites:
        rejected = bool(args.strict_uaf_cfg) and path not in allowed_cfg_files
        if rejected:
            failures.append((path, line, column, span, message))
        if args.uaf_cfg_inventory:
            uaf_cfg_rows.append(json.dumps(dict(path=str(path.relative_to(ROOT)), line=line,
                                                column=column, message=message, rejected=rejected)))
    if args.uaf_cfg_inventory:
        args.uaf_cfg_inventory.write_text(''.join(row + '\n' for row in uaf_cfg_rows))
    rejected_uaf_cfg = sum(site[-1] in UAF_CFG_MESSAGES for site in failures)
    print(f'{rejected_uaf_cfg} rejected CFG use-after-release/close sites '
          f'({len(uaf_cfg_sites)} in runtime)')
    casts = [site for site in sites if site[-1] in CAST_MESSAGES]
    if args.cast_inventory:
        args.cast_inventory.write_text(''.join(
            f'{path.relative_to(ROOT)}:{line}:{column}: {message}\n'
            for path, line, column, _, message in casts
        ))
    for site in casts:
        path, line, _, span, _ = site
        first, last = (span[0], span[2]) if span else (line, line)
        functional = site[-1] in FUNCTIONAL_CAST_MESSAGES
        base = args.functional_cast_base if functional and args.functional_cast_base else args.cast_base
        changed_lines = functional_cast_changed if functional else cast_changed
        prod = (path.is_relative_to(ROOT / 'include') or path.is_relative_to(ROOT / 'src')
                or path.is_relative_to(ROOT / 'libs/safecpp/include'))
        strict = (
            not base
            or (args.strict_bench_casts and path.is_relative_to(ROOT / 'bench'))
            or (
                args.strict_prod_c_and_functional_casts
                and prod
                and site[-1] not in ('static_cast is prohibited', INTEGER_STATIC_CAST_MESSAGE)
            )
            or (
                args.strict_prod_integer_static_casts
                and prod
                and site[-1] == INTEGER_STATIC_CAST_MESSAGE
            )
        )
        if strict or any(interval and interval.start <= last and first < interval.stop
                                     for interval in changed_lines.get(path, ())):
            failures.append(site)
    for message in CAST_MESSAGES:
        total = sum(site[-1] == message for site in casts)
        rejected = sum(site[-1] == message for site in failures)
        print(f'{rejected} prohibited casts ({total} found): {message}')
    for site in mutable_references:
        path, line, _, span, _ = site
        first, last = (span[0], span[2]) if span else (line, line)
        if any(interval and interval.start <= last and first < interval.stop
               for interval in changed.get(path, ())):
            failures.append(site)
    enforced = sum(site[-1] == MUTABLE_REFERENCE_MESSAGE for site in failures)
    print(f'{enforced} changed mutable scalar reference parameters '
          f'({len(mutable_references)} in production)')
    for site in nodiscard:
        path, line, _, span, _ = site
        first, last = (span[0], span[2]) if span else (line, line)
        if any(interval and interval.start <= last and first < interval.stop
               for interval in nodiscard_changed.get(path, ())):
            failures.append(site)
    if args.nodiscard_inventory:
        args.nodiscard_inventory.write_text(''.join(
            f'{path.relative_to(ROOT)}:{line}:{column}: {message}\n'
            for path, line, column, _, message in nodiscard
        ))
    enforced = sum(site[-1] == NODISCARD_MESSAGE for site in failures)
    print(f'{enforced} changed declarations missing [[nodiscard]] ({len(nodiscard)} in production)')
    missing_status = sum(site[-1] == OVERFLOW_NODISCARD_MESSAGE for site in failures)
    print(f'{missing_status} checked arithmetic status paths missing [[nodiscard]]')
    discards = sum(site[-1] == VOID_DISCARD_MESSAGE for site in failures)
    print(f'{discards} void casts discarding [[nodiscard]] results')

    if args.range_cast_inventory:
        args.range_cast_inventory.write_text(''.join(
            f'{path.relative_to(ROOT)}:{line}:{column}: {message}\n'
            for path, line, column, _, message in range_casts
        ))
    range_int_headers = {
        (ROOT / 'include/rut/common/range_int.h').resolve(),
        (SAFECPP_INCLUDE / 'safecpp/range_int.h').resolve(),
    }
    rows = []
    for path, line, col, span, message in arithmetic:
        lines = source_lines(path)
        note = None
        if path.resolve() in range_int_headers:
            note = next((entry.strip().decode() for entry in lines[max(0, line - 2):line]
                         if RANGE_COMMENT.search(entry)), None)
        rows.append(f'{path.relative_to(ROOT)}:{line}:{col}: {note or message}\n')
        first, last = (span[0], span[2]) if span else (line, line)
        strict_arithmetic = any(path == scope or path.is_relative_to(scope)
                                for scope in strict_arithmetic_paths)
        enforce_narrowing = message == NARROWING_MESSAGE and (
            (first_party(path) and not args.arithmetic_narrowing_base) or any(
                interval and interval.start <= last and first < interval.stop
                for interval in narrowing_changed.get(path, ())
            )
        )
        enforce_proof = args.require_arithmetic_proofs and (
            not proof_base or (first_party(path) and any(
                interval and interval.start <= last and first < interval.stop
                for interval in proof_changed.get(path, ())
            ))
        )
        if enforce_narrowing or (not note and (strict_arithmetic or enforce_proof)):
            failures.append((path, line, col, span, message))
    if args.arithmetic_inventory:
        args.arithmetic_inventory.write_text(''.join(rows))
        narrowing = sum(message == NARROWING_MESSAGE for *_, message in arithmetic)
        print(f'{len(arithmetic) - narrowing} native arithmetic sites, '
              f'{narrowing} arithmetic result conversions require review')
    for path, line, column, _, message in failures:
        print(f'{path.relative_to(ROOT)}:{line}:{column}: {message}')
    conversions = sum(message == MESSAGE for *_, message in sites)
    print(f'{production_count} production compile commands, {conversions} unproven conversions')
    print(f'{len(commands - gate_only)} compile commands checked for explicit casts')
    if args.overflow_base:
        unchecked = sum(message == OVERFLOW_MESSAGE for *_, message in failures)
        print(f'{unchecked} unchecked arithmetic result paths on changed lines')
    print(f'{len(range_casts)} explicit narrowing casts without a range_int conversion')
    indices = sum(message == INDEX_MESSAGE for *_, message in failures)
    print(f'{indices} array indices bypass range_int::index() or at()')
    addresses = sum(message == ADDRESS_MESSAGE for *_, message in failures)
    print(f'{addresses} address additions without bounded offsets or raw-span validation')
    bit_casts = sum(message == BIT_CAST_MESSAGE for *_, message in failures)
    print(f'{bit_casts} integer or enum bit casts')
    direct = check_builtin_locations()
    for location in direct:
        print(location)
    return bool(failures or direct or uncovered or uncovered_uaf or uncovered_uaf_escape or
                uncovered_uaf_heap or uncovered_uaf_cfg or stale_uaf_allowlist or
                stale_uaf_escape or stale_uaf_heap or stale_uaf_cfg or uncovered_legacy or
                uncovered_sources or missing_strict_functions or missing_gate_inputs)


if __name__ == '__main__':
    raise SystemExit(main())
