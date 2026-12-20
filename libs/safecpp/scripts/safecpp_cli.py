#!/usr/bin/env python3
"""Command line driver for the safecpp lifetime checks."""

import argparse
import json
import os
from pathlib import Path
import shlex
import subprocess
import sys

INCLUDE = Path(__file__).resolve().parents[1] / 'include'
GATES = ('cfg', 'pointer', 'heap', 'allocator')
COMPLETION = 'safecpp-uaf-complete: '


def selected_gates(value):
    names = value.split(',')
    if value == 'all':
        return GATES
    for name in names:
        if name not in (*GATES, 'borrow'):
            raise argparse.ArgumentTypeError(f'unknown check {name!r}, use cfg, borrow, pointer, heap or allocator')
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


def compile_flags(entry):
    """Keep the compilation context without rewriting objects or dependency files."""
    command = entry.get('arguments') or shlex.split(entry['command'])
    if not isinstance(command, list) or not command:
        raise ValueError('expected a nonempty compiler command')
    args = iter(command)
    if Path(next(args)).name in ('ccache', 'sccache'):
        next(args, None)
    flags = []
    for flag in args:
        if flag in ('-o', '-MF', '-MT', '-MQ', '-MJ', '--serialize-diagnostics'):
            if next(args, None) is None:
                raise ValueError(f'missing argument for {flag}')
        elif flag in ('-c', '-w', '-MD', '-MMD', '-MP', '-MG'):
            continue
        elif not flag.startswith(('-MF', '-MT', '-MQ', '-MJ')):
            flags.append(flag)
    return flags


def commands(database, files):
    requested = {Path(f).resolve() for f in files}
    if not database:
        for path in sorted(requested):
            yield Path.cwd(), path, ['-std=c++23', str(path)]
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
        yield cwd, path, compile_flags(entry)
    if requested - seen:
        raise ValueError('missing compile commands for ' + ', '.join(map(str, sorted(requested - seen))))


def check(compiler, plugin, gates, checkout, cwd, source, flags):
    command = [compiler, *flags, '-I', INCLUDE, '-fsyntax-only', '-fno-color-diagnostics',
               '-Xclang', '-load', '-Xclang', plugin, *gate_flags(gates, checkout)]
    result = subprocess.run(command, cwd=cwd, stderr=subprocess.PIPE, text=True)
    counts = {}
    for line in result.stderr.splitlines():
        if not line.startswith(COMPLETION):
            print(line, file=sys.stderr)
            continue
        gate, _, details = line[len(COMPLETION):].partition(' ')
        count, _, filename = details.partition(' ')
        if (gate not in gates or gate in counts or not count.isdecimal() or
                not filename or (cwd / filename).resolve() != source):
            raise ValueError(f'unexpected {gate.upper()} completion for {source}: {line}')
        counts[gate] = int(count)
    if result.returncode:
        print(f'{source}: Clang failed ({result.returncode})', file=sys.stderr)
        return False
    for gate in gates:
        if gate not in counts:
            raise ValueError(f'{source}: expected one {gate.upper()} completion, got 0')
    # Clang may suppress warning text. The visitor counts are authoritative.
    findings = [f'{gate}={counts[gate]}' for gate in gates if counts[gate]]
    if findings:
        print(f'{source}: ' + ', '.join(findings), file=sys.stderr)
    return not findings


def main(argv, *, cfg_only=False):
    root = parser = argparse.ArgumentParser(description=__doc__)
    if cfg_only:
        parser.set_defaults(checks=('cfg',))
    else:
        commands_parser = parser.add_subparsers(required=True)
        parser = commands_parser.add_parser('check', help='check C++ lifetimes',
                                            description='Check C++ lifetimes with Clang.')
        parser.add_argument('--checks', type=selected_gates, default=GATES, metavar='LIST',
                            help='comma-separated cfg, borrow, pointer, heap, allocator '
                                 '(default: all). CFG and borrow always run together.')
    parser.usage = '%(prog)s [options] [FILE ...] [-- CLANG_FLAGS ...]'
    parser.add_argument('files', nargs='*', metavar='FILE', help='C++ source files')
    parser.add_argument('-p', '--build-path', type=Path,
                        help='compile_commands.json or its directory (default to all C++ entries)')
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
    if not args.files and not args.build_path:
        parser.error('provide source files or -p BUILD_DIR')
    if not args.plugin.is_file():
        parser.error(f'plugin not found at {args.plugin}, build with -DSAFECPP_BUILD_CLANG_PLUGIN=ON')
    compiler = str(Path(args.clang).absolute()) if '/' in args.clang else args.clang
    failed = 0
    try:
        jobs = list(commands(args.build_path, args.files))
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
        for cwd, source, flags in jobs:
            if not check(compiler, args.plugin.resolve(), args.checks, checkout,
                         cwd, source, [*flags, *extra]):
                failed += 1
    except (ValueError, OSError, KeyError, TypeError) as error:
        parser.error(str(error))
    noun = 'command' if len(jobs) == 1 else 'commands'
    labels = ', '.join('cfg+borrow' if g == 'cfg' else g for g in args.checks)
    scope = f' (Rut checkout {checkout})' if checkout else ''
    print(f'{parser.prog}: {len(jobs)} {noun} checked, {failed} failed [{labels}]{scope}',
          file=sys.stderr)
    return int(failed != 0)
