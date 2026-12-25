#!/usr/bin/env python3
"""Compile a deliberately small OpenAPI 3.0.3 JSON subset to Rut source."""
import argparse
import json
import os
from pathlib import Path
import re
import sys
import tempfile

MAX_INPUT = 65536
MAX_DEPTH = 64
SAFE_PATH = re.compile(r'/(?:[A-Za-z0-9_~-]+(?:/[A-Za-z0-9_~-]+)*)?\Z', re.ASCII)
SAFE_KEY = re.compile(r'[A-Za-z_][A-Za-z0-9_]{0,31}\Z', re.ASCII)
SAFE_ENUM = re.compile(r'[A-Za-z0-9_.~-]{1,64}\Z', re.ASCII)
STATUS = re.compile(r'[1-5][0-9][0-9]\Z', re.ASCII)


class Invalid(ValueError):
    def __init__(self, pointer, message):
        super().__init__(message)
        self.pointer = pointer or '/'


class Pairs(list):
    pass


class NonstandardNumber:
    def __init__(self, token):
        self.token = token


def pointer(base, key):
    return base + '/' + str(key).replace('~', '~0').replace('/', '~1')


def materialize(value, where='', depth=0):
    if depth > MAX_DEPTH:
        raise Invalid(where, 'JSON nesting exceeds 64')
    if isinstance(value, NonstandardNumber):
        raise Invalid(where, 'non-standard JSON number ' + value.token)
    if isinstance(value, Pairs):
        out = {}
        for key, child in value:
            try:
                key.encode('utf-8')
            except UnicodeEncodeError as exc:
                raise Invalid(where, 'invalid Unicode object name') from exc
            child_path = pointer(where, key)
            if key in out:
                raise Invalid(child_path, 'duplicate object name')
            out[key] = materialize(child, child_path, depth + 1)
        return out
    if isinstance(value, list):
        return [materialize(child, pointer(where, index), depth + 1)
                for index, child in enumerate(value)]
    if isinstance(value, str):
        try:
            value.encode('utf-8')
        except UnicodeEncodeError as exc:
            raise Invalid(where, 'invalid Unicode string') from exc
    return value


def load(path):
    try:
        with open(path, 'rb') as stream:
            raw = stream.read(MAX_INPUT + 1)
    except OSError as exc:
        raise Invalid('/', 'cannot read input: ' + str(exc)) from exc
    if len(raw) > MAX_INPUT:
        raise Invalid('/', 'input exceeds 65536 bytes')
    try:
        text = raw.decode('utf-8')
        parsed = json.loads(text, object_pairs_hook=Pairs, parse_constant=NonstandardNumber)
        return materialize(parsed)
    except UnicodeDecodeError as exc:
        raise Invalid('/', 'input is not UTF-8') from exc
    except json.JSONDecodeError as exc:
        raise Invalid('/', f'invalid JSON at line {exc.lineno} column {exc.colno}') from exc
    except (RecursionError, ValueError) as exc:
        if isinstance(exc, Invalid):
            raise
        raise Invalid('/', 'invalid or excessively deep JSON') from exc


def obj(value, where, required, optional=()):
    if type(value) is not dict:
        raise Invalid(where, 'expected object')
    for key in value:
        if key not in required and key not in optional:
            raise Invalid(pointer(where, key), 'unsupported field')
    for key in required:
        if key not in value:
            raise Invalid(pointer(where, key), 'required field missing')
    return value


def nonempty_string(value, where):
    if type(value) is not str or not value:
        raise Invalid(where, 'expected nonempty string')
    return value


def integer(value, where, lo, hi):
    if type(value) is not int or not lo <= value <= hi:
        raise Invalid(where, f'expected integer in {lo}..{hi}')
    return value


def scalar(schema, where):
    obj(schema, where, ('type',), ('enum', 'minimum', 'maximum'))
    kind = schema.get('type')
    if kind == 'string':
        obj(schema, where, ('type',), ('enum',))
        values = schema.get('enum')
        if 'enum' in schema:
            if type(values) is not list or not 1 <= len(values) <= 8:
                raise Invalid(pointer(where, 'enum'), 'expected 1..8 enum strings')
            seen = set()
            for index, value in enumerate(values):
                location = pointer(pointer(where, 'enum'), index)
                if type(value) is not str or not SAFE_ENUM.fullmatch(value):
                    raise Invalid(location, 'enum must use safe ASCII characters')
                if value in seen:
                    raise Invalid(location, 'duplicate enum value')
                seen.add(value)
            values = sorted(seen)
        return ('string', values)
    if kind == 'boolean':
        obj(schema, where, ('type',))
        return ('boolean',)
    if kind == 'integer':
        obj(schema, where, ('type', 'minimum', 'maximum'))
        low = integer(schema['minimum'], pointer(where, 'minimum'), -2147483648, 2147483647)
        high = integer(schema['maximum'], pointer(where, 'maximum'), -2147483648, 2147483647)
        if low > high:
            raise Invalid(pointer(where, 'maximum'), 'maximum is below minimum')
        return ('integer', low, high)
    raise Invalid(pointer(where, 'type'), 'expected string, boolean or integer')


def object_schema(schema, where, allow_array, array_limit=16):
    obj(schema, where, ('type', 'properties', 'required', 'additionalProperties'))
    if schema['type'] != 'object':
        raise Invalid(pointer(where, 'type'), 'expected object')
    if schema['additionalProperties'] is not False:
        raise Invalid(pointer(where, 'additionalProperties'), 'must be false')
    properties = schema['properties']
    if type(properties) is not dict or not 1 <= len(properties) <= 4:
        raise Invalid(pointer(where, 'properties'), 'expected 1..4 properties')
    for key in properties:
        if not SAFE_KEY.fullmatch(key):
            raise Invalid(pointer(pointer(where, 'properties'), key), 'unsafe property name')
    required = schema['required']
    if type(required) is not list:
        raise Invalid(pointer(where, 'required'), 'expected required array')
    seen = set()
    for index, key in enumerate(required):
        location = pointer(pointer(where, 'required'), index)
        if type(key) is not str or key in seen:
            raise Invalid(location, 'required names must be distinct strings')
        seen.add(key)
    if seen != set(properties):
        raise Invalid(pointer(where, 'required'), 'all and only properties must be required')
    result = []
    array_count = 0
    for key in sorted(properties):
        child = properties[key]
        child_path = pointer(pointer(where, 'properties'), key)
        if type(child) is dict and child.get('type') == 'array':
            if not allow_array or array_count != 0:
                raise Invalid(child_path, 'only one object array is supported')
            obj(child, child_path, ('type', 'items', 'minItems', 'maxItems'))
            low = integer(child['minItems'], pointer(child_path, 'minItems'), 0, array_limit)
            high = integer(child['maxItems'], pointer(child_path, 'maxItems'), 0, array_limit)
            if low > high:
                raise Invalid(pointer(child_path, 'maxItems'), 'maxItems is below minItems')
            items = object_schema(child['items'], pointer(child_path, 'items'), False, array_limit)
            result.append((key, ('array', low, high, items)))
            array_count += 1
        else:
            result.append((key, scalar(child, child_path)))
    return result


def validate(document, validate_response=False):
    obj(document, '', ('openapi', 'info', 'paths'))
    if document['openapi'] != '3.0.3':
        raise Invalid('/openapi', 'expected 3.0.3')
    info = obj(document['info'], '/info', ('title', 'version'))
    nonempty_string(info['title'], '/info/title')
    nonempty_string(info['version'], '/info/version')
    paths = document['paths']
    if type(paths) is not dict or not 1 <= len(paths) <= 2:
        raise Invalid('/paths', 'expected 1..2 static paths')
    if validate_response and len(paths) != 1:
        raise Invalid('/paths', 'response validation requires exactly one path')
    routes = []
    for path in sorted(paths):
        at = pointer('/paths', path)
        if not SAFE_PATH.fullmatch(path):
            raise Invalid(at, 'unsafe or non-static path')
        segments = path[1:].split('/') if path != '/' else []
        if len(path) > 63 or len(segments) > 31 or any(len(part) > 62 for part in segments):
            raise Invalid(at, 'path exceeds 63 bytes, 31 segments or 62 bytes per segment')
        path_item = obj(paths[path], at, ('post',))
        operation_path = pointer(at, 'post')
        operation = obj(path_item['post'], operation_path, ('requestBody', 'responses'))
        request_at = pointer(operation_path, 'requestBody')
        request = obj(operation['requestBody'], request_at, ('required', 'content'))
        if request['required'] is not True:
            raise Invalid(pointer(request_at, 'required'), 'must be true')
        content_at = pointer(request_at, 'content')
        content = obj(request['content'], content_at, ('application/json',))
        media_at = pointer(content_at, 'application/json')
        media = obj(content['application/json'], media_at, ('schema',))
        schema = object_schema(media['schema'], pointer(media_at, 'schema'), True,
                               4 if validate_response else 16)
        responses_at = pointer(operation_path, 'responses')
        responses = operation['responses']
        if type(responses) is not dict or not responses:
            raise Invalid(responses_at, 'expected status descriptions')
        if validate_response and set(responses) != {'200'}:
            raise Invalid(responses_at, 'response validation requires only status 200')
        for code, response in responses.items():
            response_at = pointer(responses_at, code)
            if not STATUS.fullmatch(code):
                raise Invalid(response_at, 'expected three-digit HTTP status')
            entry = obj(response, response_at,
                        ('description', 'content') if validate_response else ('description',))
            nonempty_string(entry['description'], pointer(response_at, 'description'))
        if validate_response:
            response_at = pointer(responses_at, '200')
            content_at = pointer(response_at, 'content')
            content = obj(responses['200']['content'], content_at, ('application/json',))
            media_at = pointer(content_at, 'application/json')
            media = obj(content['application/json'], media_at, ('schema',))
            result_schema = object_schema(media['schema'], pointer(media_at, 'schema'), True, 4)
            routes.append((path, schema, result_schema))
        else:
            routes.append((path, schema))
    return routes


def emit_object(name, fields):
    output = []
    for index, (key, spec) in enumerate(fields):
        if spec[0] == 'array':
            continue
        function = f'{name}Field{index}'
        output += [f'func {function}(_ doc: Json) -> bool {{',
                   f'    guard let field = json.get(doc, "/{key}") else {{ false }}']
        if spec[0] == 'string':
            if spec[1] is None:
                output.append('    json.kind(field).or("") == "string"')
            else:
                output.append('    guard let value = json.string(field) else { false }')
                output.append('    ' + ' || '.join(f'value == "{value}"' for value in spec[1]))
        elif spec[0] == 'boolean':
            output.append('    json.kind(field).or("") == "boolean"')
        else:
            output.append('    guard let value = json.int(field) else { false }')
            output.append(f'    value >= {spec[1]} && value <= {spec[2]}')
        output += ['}', '']
    output += [f'func {name}(_ doc: Json) -> bool {{',
               '    guard json.kind(doc).or("") == "object" else { false }']
    for index, (key, spec) in enumerate(fields):
        if spec[0] == 'array':
            output += [f'    guard let array = json.get(doc, "/{key}") else {{ false }}',
                       '    guard json.kind(array).or("") == "array" else { false }',
                       '    guard let count = json.count(array) else { false }',
                       f'    guard count >= {spec[1]} && count <= {spec[2]} else {{ false }}']
        else:
            output.append(f'    guard {name}Field{index}(doc) else {{ false }}')
    output += [f'    json.count(doc).or(-1) == {len(fields)}', '}', '']
    return output


def generate(routes, port):
    lines = ['// Generated from a validated OpenAPI 3.0.3 subset. Do not edit.',
             f'upstream backend at "127.0.0.1:{port}"', '']
    for index, (path, fields) in enumerate(routes):
        name = f'check{index}'
        lines += emit_object(name, fields)
        array = next(((key, spec) for key, spec in fields if spec[0] == 'array'), None)
        if array:
            lines += emit_object(f'{name}Item', array[1][3])
            lines += [f'func {name}ItemAt(_ items: Json, _ index: i32) -> bool {{',
                      '    guard let item = json.at(items, index) else { false }',
                      f'    {name}Item(item)', '}', '']
        lines += ['@requestBodyLimit(max: 4kb)', f'route POST "{path}" {{',
                  f'    guard req.pathOnly == "{path}" else {{ return 404 }}',
                  '    guard req.headerCount("Content-Type") == 1 && req.headerCount("Content-Encoding") == 0 &&',
                  '        req.header("Content-Type").or("").matches(re"(?i)^application/json$") else { return 415 }',
                  '    guard let doc = json.parse(req.body) else { return 400 }',
                  f'    guard {name}(doc) else {{ return 422 }}']
        if array:
            key, spec = array
            lines += [f'    guard let items = json.get(doc, "/{key}") else {{ return 422 }}',
                      '    guard let count = json.count(items) else { return 422 }',
                      '    for i in 0..<16 {',
                      '        guard i < int(count) else { break }',
                      f'        guard {name}ItemAt(items, i32(i)) else {{ return 422 }}',
                      '    }']
        lines += ['    return forward(backend, load_balance: .roundRobin,',
                  '        target_transform: { strip_prefix: "/", replace_prefix: "/", mode: .rawPrefix })',
                  '}', '']
    return '\n'.join(lines)


def emit_response_object(name, fields):
    lines = emit_object(name, fields)
    array = next(((key, spec) for key, spec in fields if spec[0] == 'array'), None)
    if array is None:
        lines += [f'func {name}Items(_ doc: Json) -> bool {{ true }}', '']
        return lines
    key, spec = array
    lines += emit_object(f'{name}Item', spec[3])
    lines += [f'func {name}ItemAt(_ items: Json, _ index: i32) -> bool {{',
              '    guard let item = json.at(items, index) else { false }',
              f'    {name}Item(item)', '}', '',
              f'func {name}Items(_ doc: Json) -> bool {{',
              f'    guard let items = json.get(doc, "/{key}") else {{ false }}',
              '    guard let count = json.count(items) else { false }']
    for index in range(4):
        lines.append(f'    guard count <= {index} || {name}ItemAt(items, {index}) else {{ false }}')
    lines += ['    true', '}', '']
    return lines


def generate_response(routes):
    path, request_schema, response_schema = routes[0]
    lines = ['// Generated from a validated OpenAPI request/response subset. Do not edit.', '']
    lines += emit_response_object('checkRequest', request_schema)
    lines += emit_response_object('checkResponse', response_schema)
    lines += [
        'func makeMessage(_ body: str) -> Json {',
        '    guard let headers = json.parse("{\\"Content-Type\\":\\"application/json\\"}") else { nil }',
        '    json.value({method: "POST", headers: headers, body: body})',
        '}', '',
        'func validConnection(_ reply: Json) -> bool {',
        '    guard json.get(reply, "/headers/proxy-connection/0") == nil &&',
        '        json.get(reply, "/headers/connection/1") == nil else { false }',
        '    guard let first = json.get(reply, "/headers/connection/0") else { true }',
        '    guard let value = json.string(first) else { false }',
        '    value.matches(re"(?i)^(close|keep-alive)$")',
        '}', '',
        'func validResponseHeaders(_ reply: Json) -> bool {',
        '    guard json.bool(json.get(reply, "/ok").or(reply)).or(false) &&',
        '        json.int(json.get(reply, "/status").or(reply)).or(0) == 200 else { false }',
        '    guard validConnection(reply) else { false }',
        '    guard let first = json.get(reply, "/headers/content-type/0") else { false }',
        '    guard json.get(reply, "/headers/content-type/1") == nil else { false }',
        '    guard json.get(reply, "/headers/content-encoding/0") == nil else { false }',
        '    guard let contentType = json.string(first) else { false }',
        '    contentType.matches(re"(?i)^application/json$")',
        '}', '',
        'func payload(_ reply: Json) -> str {',
        '    guard validResponseHeaders(reply) else { nil }',
        '    guard let body = json.string(json.get(reply, "/body").or(reply)) else { nil }',
        '    guard Bytes(body).count <= 4096 else { nil }',
        '    guard let doc = json.parse(body) else { nil }',
        '    guard checkResponse(doc) && checkResponseItems(doc) else { nil }',
        '    body',
        '}', '',
        '@requestBodyLimit(max: 2kb)',
        f'route POST "{path}" {{',
        f'    guard req.pathOnly == "{path}" else {{ return 404 }}',
        f'    guard req.path == "{path}" else {{ return 400 }}',
        '    guard req.headerCount("Content-Type") == 1 && req.headerCount("Content-Encoding") == 0 &&',
        '        req.header("Content-Type").or("").matches(re"(?i)^application/json$") else { return 415 }',
        '    let body = req.body',
        '    guard let doc = json.parse(body) else { return 400 }',
        '    guard checkRequest(doc) && checkRequestItems(doc) else { return 422 }',
        '    guard let message = makeMessage(body) else { return 502 }',
        '    let pending = httpCall(env("OPENAPI_ENDPOINT"), message, 1000)',
        '    guard let reply = pending else { return 502 }',
        '    guard let result = payload(reply) else { return 502 }',
        '    return response(200, body: result, headers: {"Content-Type": "application/json", "Cache-Control": "no-store"})',
        '}', '']
    return '\n'.join(lines)


def publish(path, source):
    if path is None:
        sys.stdout.write(source)
        return
    destination = Path(path)
    temp_name = None
    try:
        with tempfile.NamedTemporaryFile(mode='w', encoding='utf-8', newline='\n',
                                         dir=destination.parent, prefix='.rut-openapi-',
                                         delete=False) as stream:
            temp_name = stream.name
            stream.write(source)
        os.replace(temp_name, destination)
        temp_name = None
    finally:
        if temp_name is not None:
            os.unlink(temp_name)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('input', help='OpenAPI JSON file (at most 64 KiB)')
    parser.add_argument('-o', '--output', help='atomically replace this file after validation')
    destination = parser.add_mutually_exclusive_group()
    destination.add_argument('--upstream-port', type=int)
    destination.add_argument('--validate-response', action='store_true')
    args = parser.parse_args()
    if args.upstream_port is not None and not 1 <= args.upstream_port <= 65535:
        parser.error('--upstream-port must be 1..65535')
    try:
        routes = validate(load(args.input), args.validate_response)
        source = (generate_response(routes) if args.validate_response else
                  generate(routes, args.upstream_port if args.upstream_port is not None else 9000))
        publish(args.output, source)
    except Invalid as exc:
        print(f'{args.input}:{exc.pointer}: {exc}', file=sys.stderr)
        return 1
    except OSError as exc:
        print(f'{args.input}:/: output error: {exc}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
