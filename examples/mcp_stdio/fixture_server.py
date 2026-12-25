#!/usr/bin/env python3
"""Fixed, offline MCP 2024-11-05 stdio fixture. Not a general MCP server."""
import json
import re
import sys


def send(request_id, result):
    message = {'jsonrpc': '2.0', 'id': request_id, 'result': result}
    sys.stdout.write(json.dumps(message, separators=(',', ':'), ensure_ascii=True) + '\n')
    sys.stdout.flush()


def main():
    initialized = False
    for line in sys.stdin:
        if len(line) > 8192:
            return 1
        try:
            request = json.loads(line)
            method = request['method']
            if method == 'initialize':
                send(request['id'], {'protocolVersion': '2024-11-05', 'capabilities': {'tools': {}},
                                     'serverInfo': {'name': 'rut-offline-fixture', 'version': '1'}})
            elif method == 'notifications/initialized':
                initialized = True
            elif method == 'tools/list' and initialized:
                send(request['id'], {'tools': [{'name': 'echo_label',
                    'description': 'Return a public label',
                    'inputSchema': {'type': 'object', 'properties': {'label': {'type': 'string'}},
                                    'required': ['label'], 'additionalProperties': False}}]})
            elif method == 'tools/call' and initialized:
                label = request['params']['arguments']['label']
                if not isinstance(label, str) or not re.fullmatch(r'[A-Za-z0-9_-]{1,64}', label):
                    return 1
                send(request['id'], {'content': [{'type': 'text', 'text': label}], 'isError': False})
            else:
                return 1
        except (ValueError, KeyError, TypeError):
            return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
