#!/usr/bin/env python3
"""Inventory explicit 32-bit integer types and reject new uses outside ABI/protocol aliases."""

import argparse
from bisect import bisect_right
import json
from pathlib import Path
import re
import subprocess

from check_u64_to_i64 import ROOT, SOURCE_EXTENSIONS, changed_source_lines, first_party


TYPE = rb'(?:u32|i32|uint32_t|int32_t|__UINT32_TYPE__|__INT32_TYPE__)'
IDENTIFIER = rb'[a-zA-Z_][a-zA-Z_0-9]*'
QUALIFIED_TYPE = rb'(?:::)?(?:' + IDENTIFIER + rb'::)*' + TYPE
ALIAS = re.compile(
    rb'[ \t]*(?:using[ \t]+' + IDENTIFIER + rb'[ \t]*=[ \t]*' + QUALIFIED_TYPE
    + rb'|typedef[ \t]+' + QUALIFIED_TYPE + rb'[ \t]+' + IDENTIFIER + rb')[ \t]*;[ \t]*'
)
REASON = re.compile(rb'//[ \t]*RUT_32BIT:[ \t]*(ABI|PROTOCOL)[ \t]+(\S.*)')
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
SIZE_DECLARATION = re.compile(
    TYPE + rb'\b(?:\s|/\*[\s\S]*?\*/|//[^\r\n]*[\r\n]|\b(?:const|volatile)\b|[*&])+'
    + rb'(' + IDENTIFIER + rb')\s*(?=[(,;:=)\[{])'
)
SIZE_NAME = re.compile(rb'(?:^|_)(?:cap|capacity|count|len|length|size)(?:_|$)')
CAMEL_BOUNDARY = re.compile(rb'(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])')

def in_scope(path):
    return not path.is_relative_to(ROOT / 'third_party')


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


def size_declaration(source, offset):
    match = SIZE_DECLARATION.match(source, offset)
    if not match:
        return None, offset
    name = match[1]
    normalized_name = CAMEL_BOUNDARY.sub(b'_', name).lower()
    if SIZE_NAME.search(normalized_name):
        return name.decode(), match.start(1)
    return None, offset


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--base', action='append', required=True,
                        help='reject unannotated uses on lines changed since each supplied commit')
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
        changed_lines = [changes.get(path, ()) for changes in changes_since_bases]
        source = path.read_bytes()
        line_starts = [0, *(m.end() for m in re.finditer(rb'\n', source))]
        for line, column, spelling, reason in type_sites(source):
            size_name, name_offset = size_declaration(source, line_starts[line - 1] + column - 1)
            declaration_end_line = bisect_right(line_starts, name_offset)
            first_party_size = size_name and first_party(path)
            strict_size = args.strict_size_declarations and first_party_size
            if reason:
                status = 'boundary'
            elif strict_size or all(
                any(interval and interval.start <= declaration_end_line and line < interval.stop
                    for interval in lines)
                for lines in changed_lines
            ):
                status = 'rejected'
                rejected += 1
                print(f'{name}:{line}:{column}: use i64 or range_int in place of {spelling}; '
                      'for a required width, use a named alias with RUT_32BIT: ABI or PROTOCOL '
                      'and identify the boundary')
            else:
                status = 'legacy'
            if first_party_size and not reason:
                first_party_sizes += 1
                rejected_first_party_sizes += int(status == 'rejected')
            inventory.append(dict(path=name, line=line, column=column, type=spelling,
                                  status=status, reason=reason, size_declaration=size_name,
                                  size_declaration_line=declaration_end_line if size_name else None))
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
