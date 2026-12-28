#!/usr/bin/env python3
"""Command line driver for the safecpp lifetime checks."""

import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import shlex
import subprocess
import sys

from safecpp_results import Result, SuccessCache, write_sarif

INCLUDE = Path(__file__).resolve().parents[1] / 'include'
GATES = ('cfg', 'pointer', 'heap', 'allocator', 'init', 'reset', 'lifetime', 'shard', 'sensitive',
         'cstring')
COMPLETION = 'safecpp-uaf-complete: '


def selected_gates(value):
    names = value.split(',')
    if value == 'all':
        return GATES
    for name in names:
        if name not in (*GATES, 'borrow'):
            raise argparse.ArgumentTypeError(
                f'unknown check {name!r}, use cfg, borrow, pointer, heap, allocator, init, reset, '
                'lifetime, shard, sensitive or cstring')
    if 'borrow' in names:
        names.append('cfg')
    return tuple(gate for gate in GATES if gate in names)


def gate_flags(gates, checkout):
    flags = []
    if 'cfg' in gates:
        flags.extend(['-Werror=consumed', '-Werror=thread-safety', '-Werror=return-stack-address'])
    for gate in gates:
        plugin = f'safecpp-uaf-{gate}-gate'
        flags.extend(['-Xclang', '-add-plugin', '-Xclang', plugin,
                      '-Xclang', f'-plugin-arg-{plugin}', '-Xclang', checkout,
                      '-Xclang', f'-plugin-arg-{plugin}', '-Xclang', 'report-completion'])
    return flags


def filter_check_flags(flags):
    """Drop warning suppression flags that would hide built-in checks."""
    filtered = []
    index = 0
    while index < len(flags):
        flag = flags[index]
        if flag == '-w':
            index += 1
            continue
        if flag == '-Xclang' and index + 1 < len(flags) and flags[index + 1] == '-w':
            index += 2
            continue
        filtered.append(flag)
        index += 1
    return filtered


def compile_flags(entry):
    """Keep the compilation context without rewriting objects or dependency files."""
    command = entry.get('arguments') or shlex.split(entry['command'])
    if not isinstance(command, list) or not command:
        raise ValueError('expected a nonempty compiler command')
    for flag in command[1:]:
        if str(flag).startswith('@'):
            raise ValueError(
                f'{flag}: response files in compilation databases are unsupported; expand arguments')
    args = iter(command)
    if Path(next(args)).name in ('ccache', 'sccache'):
        next(args, None)
    flags = []
    for flag in args:
        if flag == '-Xclang':
            operand = next(args, None)
            if operand is None:
                raise ValueError('missing argument for -Xclang')
            if operand in ('-serialize-diagnostic-file', '-dependency-file'):
                marker = next(args, None)
                if marker != '-Xclang' or next(args, None) is None:
                    raise ValueError(f'malformed {flag} {operand} output sequence')
                continue
            flags.extend((flag, operand))
        elif flag in ('-o', '-MF', '-MT', '-MQ', '-MJ', '--serialize-diagnostics',
                      '-serialize-diagnostics'):
            if next(args, None) is None:
                raise ValueError(f'missing argument for {flag}')
        elif flag in ('-c', '-w', '-MD', '-MMD', '-MP', '-MG'):
            continue
        elif (flag in ('-save-temps', '--save-temps') or
              flag.startswith(('-save-temps=', '--save-temps='))):
            continue
        elif flag.startswith('-Wp,'):
            parts = flag.split(',')[1:]
            kept = []
            skip_next = False
            for part in parts:
                if skip_next:
                    skip_next = False
                    continue
                if part in ('-MD', '-MMD', '-MP', '-MG'):
                    skip_next = part in ('-MD', '-MMD')
                    continue
                if part in ('-MF', '-MT', '-MQ', '-MJ'):
                    skip_next = True
                    continue
                kept.append(part)
            if kept:
                flags.append('-Wp,' + ','.join(kept))
        elif not flag.startswith(('-MF', '-MT', '-MQ', '-MJ')):
            flags.append(flag)
    return flags


def has_std_flag(flags):
    for flag in flags:
        if flag == '--std' or flag == '-std' or flag.startswith(('-std=', '--std=')):
            return True
    return False


def strip_std_flags(flags):
    stripped = []
    index = 0
    while index < len(flags):
        flag = flags[index]
        if flag in ('-std', '--std'):
            index += 2
            continue
        if flag.startswith(('-std=', '--std=')):
            index += 1
            continue
        stripped.append(flag)
        index += 1
    return stripped


def valid_std(value):
    if not value or value.startswith('-') or any(ch.isspace() for ch in value):
        raise argparse.ArgumentTypeError(
            f'invalid C++ standard {value!r}, e.g. c++14, c++17, c++20, c++23, c++26')
    return value


def commands(database, files, std=None, extra_has_std=False):
    requested = {Path(f).resolve() for f in files}
    if not database:
        for path in sorted(requested):
            flags = [str(path)]
            if std:
                flags.insert(0, f'-std={std}')
            elif not extra_has_std:
                flags.insert(0, '-std=c++23')
            yield Path.cwd(), path, flags
        return
    if database.is_dir():
        database = database / 'compile_commands.json'
    entries = json.loads(database.read_text())
    if not isinstance(entries, list):
        raise ValueError(f'{database} must contain a list of commands')
    seen = set()
    for entry in entries:
        cwd = (database.parent / entry['directory']).resolve()
        path = (cwd / entry['file']).resolve()
        if requested and path not in requested:
            continue
        if not requested and path.suffix != '.C' and path.suffix.lower() not in (
                '.cc', '.cpp', '.cxx', '.c++', '.cppm'):
            continue
        seen.add(path)
        flags = compile_flags(entry)
        if std:
            flags = [f'-std={std}', *strip_std_flags(flags)]
        yield cwd, path, flags
    if requested - seen:
        raise ValueError('missing compile commands for ' + ', '.join(map(str, sorted(requested - seen))))


def check(compiler, plugin, gates, checkout, cwd, source, flags, cache):
    flags = [*flags, '-I', str(INCLUDE)]
    if 'cfg' in gates:
        # Keep cache preprocessing and the actual syntax check identical.
        flags.append('-DSAFECPP_ANALYZE_INIT')
    if 'reset' in gates:
        flags.append('-DSAFECPP_ANALYZE_RESET')
    command = [compiler, *flags, '-fsyntax-only', '-fno-color-diagnostics',
               '-Xclang', '-load', '-Xclang', plugin, *gate_flags(gates, checkout)]
    receipt = None
    if cache:
        receipt, hit = cache.lookup(cwd, source, command, flags)
        if hit is not None:
            return Result(cwd, source, hit, {}, cached=True)
    result = subprocess.run(command, cwd=cwd, capture_output=True, text=True)
    lines = []
    counts = {}
    for line in result.stderr.splitlines():
        if not line.startswith(COMPLETION):
            lines.append(line)
            continue
        gate, _, details = line[len(COMPLETION):].partition(' ')
        count, _, filename = details.partition(' ')
        if (gate not in gates or gate in counts or not count.isdecimal() or
                not filename or (cwd / filename).resolve() != source):
            raise ValueError(f'unexpected {gate.upper()} completion for {source}: {line}')
        counts[gate] = int(count)
    if result.returncode:
        lines.append(f'{source}: Clang failed ({result.returncode})')
        return Result(cwd, source, lines, counts, result.returncode)
    for gate in gates:
        if gate not in counts:
            raise ValueError(f'{source}: expected one {gate.upper()} completion, got 0')
    # Clang may suppress warning text. The visitor counts are authoritative.
    findings = [f'{gate}={counts[gate]}' for gate in gates if counts[gate]]
    if findings:
        lines.append(f'{source}: ' + ', '.join(findings))
    elif receipt:
        cache.save(receipt, lines)
    return Result(cwd, source, lines, counts)


def main(argv, *, cfg_only=False):
    root = parser = argparse.ArgumentParser(description=__doc__)
    if cfg_only:
        parser.set_defaults(checks=('cfg',))
    else:
        commands_parser = parser.add_subparsers(required=True)
        parser = commands_parser.add_parser('check', help='check C++ lifetimes and initialization',
                                            description='Check C++ lifetimes and initialization with Clang.')
        parser.add_argument('--checks', type=selected_gates, default=GATES, metavar='LIST',
                            help='comma-separated cfg, borrow, pointer, heap, allocator, init, '
                                 'reset, lifetime, shard, sensitive, cstring (default: all). '
                                 'CFG and borrow always run together.')
    parser.usage = '%(prog)s [options] [FILE ...] [-- CLANG_FLAGS ...]'
    parser.add_argument('files', nargs='*', metavar='FILE', help='C++ source files')
    parser.add_argument('-p', '--build-path', type=Path,
                        help='compile_commands.json or its directory (default to all C++ entries)')
    parser.add_argument('--std', type=valid_std, metavar='STD',
                        help='C++ language standard (e.g. c++14, c++17, c++20, c++23, c++26; '
                             'default: c++23 for standalone files, database flag for -p)')
    parser.add_argument('-j', '--jobs', type=int, default=1, help='concurrent Clang jobs (default: 1)')
    parser.add_argument('--incremental', action='store_true',
                        help='reuse clean results after checking compiler inputs')
    parser.add_argument('--cache-dir', type=Path, default=Path('.cache/safecpp'),
                        help='local incremental cache directory (default: .cache/safecpp)')
    parser.add_argument('--sarif', type=Path, metavar='FILE', help='write a SARIF 2.1.0 report')
    parser.add_argument('--rut-root', type=Path, metavar='DIR',
                        help='use Rut CI path scopes and ABI rules for this checkout')
    parser.add_argument('--clang', default=os.environ.get('SAFECPP_CLANG', 'clang++'),
                        help='Clang driver matching the plugin')
    parser.add_argument('--plugin', type=Path,
                        default=Path(os.environ.get('SAFECPP_PLUGIN', 'build/safecpp_plugin.so')),
                        help='path to safecpp_plugin.so')
    split = argv.index('--') if '--' in argv else len(argv)
    args = root.parse_args(argv[:split])
    extra = argv[split + 1:]
    if args.jobs < 1:
        parser.error('--jobs must be positive')
    if not args.files and not args.build_path:
        parser.error('provide source files or -p BUILD_DIR')
    if not args.plugin.is_file():
        parser.error(f'plugin not found at {args.plugin}, build with -DSAFECPP_BUILD_CLANG_PLUGIN=ON')
    compiler = str(Path(args.clang).absolute()) if '/' in args.clang else args.clang
    failed = 0
    try:
        jobs = list(commands(args.build_path, args.files,
                             std=args.std, extra_has_std=has_std_flag(extra)))
        if not jobs:
            parser.error('no C++ compile commands selected')
        checkout = ''
        if args.rut_root:
            repo = args.rut_root.resolve()
            if not (repo / 'include/rut/runtime/crypto_c.h').is_file() or not (repo / 'src/runtime').is_dir():
                parser.error(f'expected a Rut checkout at {repo}')
            for _, source, _ in jobs:
                if repo not in source.parents:
                    parser.error(f'{source} is outside the Rut checkout {repo}')
            checkout = str(repo)
        plugin = args.plugin.resolve()
        if args.sarif:
            output = args.sarif.resolve()
            protected = {plugin, *(source for _, source, _ in jobs)}
            if args.build_path:
                database = args.build_path
                if database.is_dir():
                    database = database / 'compile_commands.json'
                protected.add(database.resolve())
            if output in protected:
                parser.error('SARIF output must differ from the plugin, database and input files')
        cache = SuccessCache(args.cache_dir, compiler, plugin) if args.incremental else None

        def run(job):
            cwd, source, flags = job
            if 'cfg' in args.checks:
                flags = filter_check_flags([*flags, *extra])
            else:
                flags = [*flags, *extra]
            return check(compiler, plugin, args.checks, checkout, cwd, source,
                         flags, cache)

        results = []
        report_root = Path(checkout or '.').resolve()
        try:
            with ThreadPoolExecutor(max_workers=args.jobs) as pool:
                for result in pool.map(run, jobs):
                    results.append(result)
                    for line in result.lines:
                        print(line, file=sys.stderr)
                    failed += result.failed
        except (ValueError, OSError) as error:
            if args.sarif:
                write_sarif(args.sarif, results, report_root, str(error))
            raise
        if args.sarif:
            write_sarif(args.sarif, results, report_root)
    except (ValueError, OSError, KeyError, TypeError) as error:
        parser.error(str(error))
    noun = 'command' if len(jobs) == 1 else 'commands'
    labels = ', '.join('cfg+borrow' if g == 'cfg' else g for g in args.checks)
    scope = f' (Rut checkout {checkout})' if checkout else ''
    reused = f', {sum(r.cached for r in results)} cached' if cache else ''
    print(f'{parser.prog}: {len(jobs)} {noun} checked, {failed} failed{reused} [{labels}]{scope}',
          file=sys.stderr)
    return int(failed != 0)
