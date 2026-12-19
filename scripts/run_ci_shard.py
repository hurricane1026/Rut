#!/usr/bin/env python3
"""Run one disjoint part of the primary CI suite on an isolated runner."""

import argparse
from collections import Counter
import json
import re
from pathlib import Path
import subprocess
import sys


def records(command):
    result = subprocess.run(command + ['--show-only=json-v1'],
                            check=True, capture_output=True, text=True)
    return json.loads(result.stdout)['tests']


def inventory(command):
    return [test['name'] for test in records(command)]


def pr_selection(tests, changed):
    changed_names = {Path(path).name for path in changed}
    changed_stems = {Path(path).stem for path in changed if path.startswith('tests/')}
    selected = []
    for test in tests:
        properties = {p['name']: p['value'] for p in test.get('properties', [])}
        command_names = {Path(arg).name for arg in test.get('command', [])}
        if ('unit' in properties.get('LABELS', [])
                or test['name'].startswith('test_integration.shard_')
                or command_names & (changed_names | changed_stems)):
            selected.append(test['name'])
    return selected


HEAVY_TEST_WEIGHTS = {
    'test_integration.shard_0_of_2': 240,
    'test_jit': 215,
    'test_integration.shard_1_of_2': 210,
    'test_frontend.shard_0_of_4': 200,
    'test_frontend.shard_2_of_4': 200,
    'test_frontend.shard_3_of_4': 195,
    'test_parse_integer': 145,
    'test_frontend.shard_1_of_4': 145,
    'test_serve_loader': 100,
    'test_envoy_differential_selftest': 95,
    'test_http2_conn': 85,
    'test_native_program': 45,
    'test_network': 30,
    'test_yield_contract_build': 25,
    'test_shard_control': 20,
    'test_json_network': 15,
    'test_nginx_parser': 15,
    'test_routing_corpus': 12,
    'test_forked_control_tree': 11,
    'test_hash': 10,
}


def partition_tests(complete, shards):
    """Assign tests to shards via deterministic LPT bin-packing."""
    bins = [[] for _ in range(shards)]
    loads = [0] * shards
    ordered = sorted(
        enumerate(complete),
        key=lambda item: (-HEAVY_TEST_WEIGHTS.get(item[1], 2), item[0]),
    )
    for _, name in ordered:
        lightest = min(range(shards), key=lambda idx: (loads[idx], len(bins[idx]), idx))
        bins[lightest].append(name)
        loads[lightest] += HEAVY_TEST_WEIGHTS.get(name, 2)
    order_index = {name: idx for idx, name in enumerate(complete)}
    return [sorted(part, key=lambda name: order_index[name]) for part in bins]


_BRACKET_OPEN = re.compile(r'\[(=*)\[')


def _read_bracket_string(text, pos):
    match = _BRACKET_OPEN.match(text, pos)
    if not match:
        return None, pos
    close = f']{match.group(1)}]'
    start = match.end()
    end = text.find(close, start)
    if end == -1:
        raise ValueError(f'unterminated CMake bracket argument at offset {pos}')
    value = text[start:end]
    if value.startswith('\r\n'):
        value = value[2:]
    elif value.startswith('\n'):
        value = value[1:]
    return value, end + len(close)


def _read_quoted_string(text, pos):
    pos += 1
    chars = []
    escapes = {'n': '\n', 'r': '\r', 't': '\t'}
    length = len(text)
    while pos < length and text[pos] != '"':
        if text[pos] == '\\' and pos + 1 < length:
            pos += 1
            chars.append(escapes.get(text[pos], text[pos]))
        else:
            chars.append(text[pos])
        pos += 1
    if pos >= length:
        raise ValueError('unterminated CMake quoted argument')
    return ''.join(chars), pos + 1


def _tokenize_cmake_args(text):
    tokens = []
    pos = 0
    length = len(text)
    while pos < length:
        ch = text[pos]
        if ch.isspace():
            pos += 1
        elif ch == '#':
            newline = text.find('\n', pos)
            pos = length if newline == -1 else newline + 1
        elif ch == '"':
            value, pos = _read_quoted_string(text, pos)
            tokens.append(value)
        elif ch == '[' and _BRACKET_OPEN.match(text, pos):
            value, pos = _read_bracket_string(text, pos)
            tokens.append(value)
        else:
            chars = []
            while pos < length and not text[pos].isspace():
                if text[pos] == '#':
                    break
                if text[pos] == '\\' and pos + 1 < length:
                    pos += 1
                chars.append(text[pos])
                pos += 1
            tokens.append(''.join(chars))
    return tokens


def _iter_add_test_calls(text):
    pos = 0
    length = len(text)
    while pos < length:
        ch = text[pos]
        if ch == '#':
            newline = text.find('\n', pos)
            pos = length if newline == -1 else newline + 1
        elif ch == '"':
            _, pos = _read_quoted_string(text, pos)
        elif ch == '[' and _BRACKET_OPEN.match(text, pos):
            _, pos = _read_bracket_string(text, pos)
        elif ch.isalpha() or ch == '_':
            end = pos + 1
            while end < length and (text[end].isalnum() or text[end] == '_'):
                end += 1
            ident = text[pos:end]
            pos = end
            if ident != 'add_test':
                continue
            ws = pos
            while ws < length and text[ws].isspace():
                ws += 1
            if ws >= length or text[ws] != '(':
                continue
            body_start = ws + 1
            cursor = body_start
            depth = 1
            while cursor < length and depth > 0:
                cur = text[cursor]
                if cur == '#':
                    newline = text.find('\n', cursor)
                    cursor = length if newline == -1 else newline + 1
                elif cur == '"':
                    _, cursor = _read_quoted_string(text, cursor)
                elif cur == '[' and _BRACKET_OPEN.match(text, cursor):
                    _, cursor = _read_bracket_string(text, cursor)
                elif cur == '(':
                    depth += 1
                    cursor += 1
                elif cur == ')':
                    depth -= 1
                    if depth == 0:
                        yield text[body_start:cursor]
                    cursor += 1
                else:
                    cursor += 1
            if depth != 0:
                raise ValueError('unterminated add_test(...) call in CTestTestfile.cmake')
            pos = cursor
        else:
            pos += 1


def parse_ctest_add_tests(build_dir):
    build_path = Path(build_dir).resolve()
    entries = {}
    for ctest_file in sorted(build_path.rglob('CTestTestfile.cmake')):
        content = ctest_file.read_text(encoding='utf-8')
        for body in _iter_add_test_calls(content):
            tokens = _tokenize_cmake_args(body)
            if len(tokens) >= 2:
                entries.setdefault(tokens[0], []).append(tokens[1:])
    return entries


def _candidate_paths(arg):
    yield arg
    if '=' in arg:
        _, value = arg.split('=', 1)
        if value:
            yield value


def resolve_ninja_targets(build_dir, selected_tests, valid_targets, required_targets=()):
    """Derive Ninja targets from CTestTestfile.cmake without relying on CTest JSON command."""
    build_path = Path(build_dir).resolve()
    valid_set = set(valid_targets)
    missing_required = sorted(set(required_targets) - valid_set)
    if missing_required:
        raise ValueError('Required Ninja targets missing: ' + ', '.join(missing_required))
    selected_names = [test['name'] for test in selected_tests]
    if not selected_names:
        raise ValueError('CTest target discovery selected no tests')
    ctest_entries = parse_ctest_add_tests(build_path)
    missing_entries = sorted(name for name in selected_names if name not in ctest_entries)
    if missing_entries:
        raise ValueError(
            'Selected CTest tests missing from CTestTestfile.cmake: '
            + ', '.join(missing_entries)
        )
    candidates = set(required_targets)
    missing_targets = []
    for name in selected_names:
        candidates.add(name)
        candidates.add(name.split('.', 1)[0])
        for args in ctest_entries[name]:
            for idx, arg in enumerate(args):
                for raw_path in _candidate_paths(arg):
                    if not Path(raw_path).is_absolute():
                        continue
                    resolved = Path(raw_path).resolve(strict=False)
                    if resolved == build_path or not resolved.is_relative_to(build_path):
                        continue
                    target = resolved.name
                    if target in valid_set and not resolved.is_dir():
                        candidates.add(target)
                    elif idx == 0 or (not resolved.exists() and not resolved.suffix):
                        missing_targets.append((name, raw_path, target))
    if missing_targets:
        details = ', '.join(
            f'{name} -> {target} ({raw})' for name, raw, target in missing_targets
        )
        raise ValueError(
            'Selected tests reference build-dir executables missing from Ninja targets: '
            + details
        )
    resolved_targets = sorted(candidates & valid_set)
    if not resolved_targets:
        raise ValueError('No valid Ninja targets resolved for selected tests')
    return resolved_targets


def discover_ninja_targets(build_dir, label_regex=None, exclude_regex=None, required_targets=()):
    build_path = Path(build_dir).resolve()
    ninja_out = subprocess.check_output(
        ['ninja', '-C', str(build_path), '-t', 'targets', 'all'],
        text=True,
    )
    valid_targets = {
        line.split(':', 1)[0]
        for line in ninja_out.splitlines()
        if ':' in line
    }
    command = ['ctest', '--test-dir', str(build_path)]
    if label_regex:
        command += ['-L', label_regex]
    if exclude_regex:
        command += ['-E', exclude_regex]
    return resolve_ninja_targets(
        build_path,
        records(command),
        valid_targets,
        required_targets=required_targets,
    )


def exact_regex(names):
    return '^(' + '|'.join(re.escape(name) for name in names) + ')$'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build-dir', type=Path, default=Path('build'))
    parser.add_argument('--shard', type=int)
    parser.add_argument('--shards', type=int, default=4)
    parser.add_argument('--jobs', type=int, default=1)
    parser.add_argument('--plan-only', action='store_true')
    parser.add_argument('--pr', action='store_true', help='unit, integration smoke and directly changed test commands')
    parser.add_argument('--changed-files-json', default='[]')
    parser.add_argument('--list-targets', action='store_true',
                        help='print Ninja targets required for selected CTest tests before building')
    parser.add_argument('--label', help='CTest -L regex for --list-targets')
    parser.add_argument('--exclude', help='CTest -E regex for --list-targets')
    parser.add_argument('--required', nargs='*', default=[],
                        help='extra Ninja targets to include for --list-targets')
    args = parser.parse_args()
    if args.list_targets:
        for target in discover_ninja_targets(
                args.build_dir,
                label_regex=args.label,
                exclude_regex=args.exclude,
                required_targets=args.required):
            print(target)
        return 0
    if args.shard is None:
        parser.error('the following arguments are required: --shard')
    if not 1 <= args.shard <= args.shards:
        parser.error('require 1 <= shard <= shards')
    if args.jobs < 1:
        parser.error('require jobs >= 1')

    base_command = ['ctest', '--test-dir', str(args.build_dir), '-LE', 'docker']
    command = list(base_command)
    deferred = []
    if args.pr:
        changed = json.loads(args.changed_files_json)
        if not isinstance(changed, list) or any(not isinstance(path, str) for path in changed):
            raise ValueError('changed files must be a JSON array of paths')
        available = records(base_command)
        names = pr_selection(available, changed)
        deferred = [test['name'] for test in available if test['name'] not in names]
        if not names:
            raise ValueError('PR selection must be nonempty')
        command += ['-R', exact_regex(names)]
    complete = inventory(command)
    planned_parts = partition_tests(complete, args.shards)
    if not complete or any(not part for part in planned_parts):
        raise ValueError('CTest shards must be nonempty and cover every eligible test exactly once')
    parts = [inventory(base_command + ['-R', exact_regex(part)]) for part in planned_parts]
    # Verify CTest's actual selection after label filtering, including any
    # automatically selected fixture tests. Fail closed on omissions/overlap.
    selected = [name for part in parts for name in part]
    if (not complete or any(not part for part in parts)
            or Counter(selected) != Counter(complete)
            or len(selected) != len(set(selected))):
        raise ValueError('CTest shards must be nonempty and cover every eligible test exactly once')
    report = {'total': len(complete), 'shard': args.shard,
              'shards': parts, 'excluded_label': 'docker', 'scope': 'pr' if args.pr else 'full', 'deferred_tests': deferred}
    (args.build_dir / 'ci-shard-inventory.json').write_text(
        json.dumps(report, indent=2) + '\n', encoding='utf-8')
    print(f'CI shard {args.shard}/{args.shards}: '
          f'{len(parts[args.shard - 1])}/{len(complete)} tests (jobs={args.jobs}); '
          'complete disjoint partition verified', flush=True)
    if args.plan_only:
        return 0
    # Preserve test-specific timeouts, RUN_SERIAL, resource locks, and Docker exclusion.
    return subprocess.run(base_command + [
        '-R', exact_regex(planned_parts[args.shard - 1]), '--output-on-failure',
        '--no-tests=error', '-j', str(args.jobs), '--timeout', '120',
        '--output-junit', str((args.build_dir / 'ci-shard-results.xml').resolve()),
    ]).returncode


if __name__ == '__main__':
    try:
        sys.exit(main())
    except (ValueError, KeyError, OSError, subprocess.CalledProcessError) as error:
        print(f'CI shard failed: {error}', file=sys.stderr)
        sys.exit(1)
