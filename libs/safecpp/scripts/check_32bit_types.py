#!/usr/bin/env python3
"""Inventory explicit 32-bit integer types and reject new uses outside ABI/protocol aliases."""

import argparse
from bisect import bisect_right
import json
from pathlib import Path
import re
import subprocess

from check_ast_gates import ROOT, SOURCE_EXTENSIONS, changed_source_lines, first_party


TYPE = rb'(?:u32|i32|uint32_t|int32_t|__UINT32_TYPE__|__INT32_TYPE__)'
IDENTIFIER = rb'[a-zA-Z_][a-zA-Z_0-9]*'
QUALIFIED_TYPE = rb'(?:::)?(?:' + IDENTIFIER + rb'::)*' + TYPE
ALIAS = re.compile(
    rb'[ \t]*(?:using[ \t]+' + IDENTIFIER + rb'[ \t]*=[ \t]*' + QUALIFIED_TYPE
    + rb'|typedef[ \t]+' + QUALIFIED_TYPE + rb'[ \t]+' + IDENTIFIER + rb')[ \t]*;[ \t]*'
)
REASON = re.compile(rb'//[ \t]*(?:RUT|SAFECPP)_32BIT:[ \t]*(ABI|PROTOCOL)[ \t]+(\S.*)')
TOKEN = re.compile(
    rb'(?P<comment>//(?:\\\r?\n|[^\r\n])*)'
    rb'|/\*[\s\S]*?\*/'
    rb'|(?m:^[ \t]*#[ \t]*(?:include|include_next|import)[ \t]*<[^>\r\n]+>)'
    rb'|(?:u8|u|U|L)?R"(?P<tag>[^ ()\\\t\v\f\r\n]{0,16})\([\s\S]*?\)(?P=tag)"'
    rb'|"(?:\\[\s\S]|[^"\\\r\n])*"'
    rb"|'(?:\\[\s\S]|[^'\\\r\n])*'"
    rb"|(?:[0-9]|\.[0-9])(?:[a-zA-Z0-9_.]|'[a-zA-Z0-9_])*"
    rb'|(?P<identifier>' + IDENTIFIER + rb')'
)
TRIVIA = rb'(?:\s|/\*[\s\S]*?\*/|//[^\r\n]*[\r\n])'
DECLARATOR_PREFIX = rb'(?:' + TRIVIA + rb'|\b(?:const|volatile)\b|[*&])'
DECLARATOR_NAME = rb'(' + IDENTIFIER + rb')' + TRIVIA + rb'*(?=[(,;:=)\[{])'
FIRST_DECLARATOR = re.compile(TYPE + rb'\b' + DECLARATOR_PREFIX + rb'+' + DECLARATOR_NAME)
QUALIFIED_IDENTIFIER = rb'(?:::)?(?:' + IDENTIFIER + rb'::)*' + IDENTIFIER
SIMPLE_INITIALIZER = rb'[+-]?(?:[0-9][a-zA-Z0-9_\x27]*|' + QUALIFIED_IDENTIFIER + rb')'
NEXT_DECLARATOR = re.compile(
    rb'(?:=' + TRIVIA + rb'*' + SIMPLE_INITIALIZER + TRIVIA + rb'*)?,'
    + DECLARATOR_PREFIX + rb'*' + DECLARATOR_NAME
)
SIZE_NAME = re.compile(rb'(?:^|_)(?:cap|capacity|count|len|length|size)(?:_|$)')
CAMEL_BOUNDARY = re.compile(rb'(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])')

def in_scope(path):
    return not (
        path.is_relative_to(ROOT / 'third_party')
        or path.is_relative_to(ROOT / 'libs/safecpp/clang/fixtures')
        or path.is_relative_to(ROOT / 'libs/safecpp/tests')
        or path.is_relative_to(ROOT / 'clang/fixtures')
    )


def type_sites(source):
    line_starts = [0, *(m.end() for m in re.finditer(rb'\n', source))]
    uses = []
    reasons = {}
    for token in TOKEN.finditer(source):
        identifier = token.group('identifier')
        if identifier and re.fullmatch(TYPE, identifier):
            line = bisect_right(line_starts, token.start())
            uses.append((line, token.start() - line_starts[line - 1] + 1, identifier.decode()))
        elif comment := token.group('comment'):
            reason = REASON.fullmatch(comment)
            if reason:
                line = bisect_right(line_starts, token.start())
                if ALIAS.fullmatch(source[line_starts[line - 1]:token.start()]):
                    reasons[line] = reason[0].decode().removeprefix('//').strip()
    return [(line, column, spelling, reasons.get(line)) for line, column, spelling in uses]


def size_declarations(source, offset, line_starts, type_line):
    match = FIRST_DECLARATOR.match(source, offset)
    span_start = type_line
    while match:
        name = match[1]
        name_line = bisect_right(line_starts, match.start(1))
        if SIZE_NAME.search(CAMEL_BOUNDARY.sub(b'_', name).lower()):
            yield name.decode(), span_start or name_line, name_line
        # A comma after a simple initializer can continue the declaration.
        # Stop at expressions with nested commas and at separately typed parameters.
        match = NEXT_DECLARATOR.match(source, match.end())
        span_start = None


def changed_since_each_base(changed_lines, *spans):
    return all(
        any(interval and any(interval.start <= end and start < interval.stop
                             for start, end in spans)
            for interval in lines)
        for lines in changed_lines
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--base', action='append', required=True,
                        help='reject unannotated uses or size declarators changed since each supplied commit')
    parser.add_argument('--inventory', type=Path, help='write all current type references and their status as JSONL')
    parser.add_argument('--strict-size-declarations', action='store_true',
                        help='also reject raw 32-bit size, length, count and capacity declarations '
                             'throughout first-party src and include, including legacy lines')
    args = parser.parse_args()
    changes_since_bases = [changed_source_lines(base, path_filter=in_scope) for base in args.base]
    names = subprocess.check_output(['git', 'ls-files', '-z'], cwd=ROOT)
    inventory = []
    rejected = 0
    first_party_sizes = 0
    rejected_first_party_sizes = 0
    for name in names.decode().split('\0'):
        path = ROOT / name
        if path.suffix not in SOURCE_EXTENSIONS or not in_scope(path) or not path.is_file():
            continue
        is_first_party = first_party(path)
        changed_lines = [changes.get(path, ()) for changes in changes_since_bases]
        source = path.read_bytes()
        line_starts = [0, *(m.end() for m in re.finditer(rb'\n', source))]
        for line, column, spelling, reason in type_sites(source):
            changed_type = changed_since_each_base(changed_lines, (line, line))
            sizes = []
            if not reason:
                for size_name, start, end in size_declarations(
                    source, line_starts[line - 1] + column - 1, line_starts, line
                ):
                    size_rejected = ((args.strict_size_declarations and is_first_party)
                                     or changed_since_each_base(changed_lines, (line, line),
                                                                (start, end)))
                    sizes.append(dict(name=size_name, line=end,
                                      status='rejected' if size_rejected else 'legacy'))
            rejected_sizes = [size for size in sizes if size['status'] == 'rejected']
            if is_first_party:
                first_party_sizes += len(sizes)
                rejected_first_party_sizes += len(rejected_sizes)
            status = 'boundary' if reason else 'legacy'
            if not reason and (changed_type or rejected_sizes):
                status = 'rejected'
                rejected += 1
                if changed_type:
                    print(f'{name}:{line}:{column}: use i64 or range_int in place of {spelling}; '
                          'for a required width, use a named alias with RUT_32BIT: ABI or PROTOCOL '
                          'and identify the boundary')
                else:
                    for size in rejected_sizes:
                        print(f"{name}:{size['line']}: use i64 or range_int for "
                              f"{size['name']} declared as {spelling}")
            first_size = sizes[0] if sizes else {}
            inventory.append(dict(path=name, line=line, column=column, type=spelling,
                                  status=status, reason=reason,
                                  size_declaration=first_size.get('name'),
                                  size_declaration_line=first_size.get('line'),
                                  size_declarations=sizes))
    if args.inventory:
        args.inventory.write_text(''.join(json.dumps(site) + '\n' for site in inventory), encoding='utf-8')
    legacy = sum(site['status'] == 'legacy' for site in inventory)
    print(f'{len(inventory)} explicit 32-bit integer references, {legacy} legacy, {rejected} rejected')
    print(f'{first_party_sizes} raw 32-bit size declarations in src/include, '
          f'{first_party_sizes - rejected_first_party_sizes} legacy, '
          f'{rejected_first_party_sizes} rejected')
    return bool(rejected)


if __name__ == '__main__':
    raise SystemExit(main())
