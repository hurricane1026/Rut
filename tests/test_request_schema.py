#!/usr/bin/env python3
"""Bounded JSON schema helpers and original-body forwarding over HTTP/1 and HTTP/2."""
import argparse
import contextlib
import http.client
import http.server
import json
from pathlib import Path
import re
import subprocess
import tempfile
import threading
import time

from auth_h2_fixture import request as h2_request
from test_cli_access_log_host import known_io_uring_environment_failure


class Origin(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    lock = threading.Lock()
    received = []

    def log_message(self, *args):
        pass

    def do_POST(self):
        data = self.rfile.read(int(self.headers['Content-Length']))
        with self.lock:
            self.received.append((self.path, data))
        self.send_response(200)
        self.send_header('Content-Length', '2')
        self.end_headers()
        self.wfile.write(b'ok')


@contextlib.contextmanager
def gateway(args, origin):
    examples = Path(__file__).resolve().parent.parent / 'examples'
    with tempfile.TemporaryDirectory(prefix='rut-json-schema-') as directory:
        root = Path(directory)
        source = (examples / 'request-schema.rut').read_text()
        source = source.replace('import "middleware/request_schema.rut"',
                                'import "' + str(examples / 'middleware/request_schema.rut') + '"')
        source = source.replace('listen :8080\n', '')
        source = source.replace('127.0.0.1:9000', '127.0.0.1:' + str(origin.server_port))
        source += '''
route POST "/profile" {
    guard let doc = json.parse(req.body) else { return 400 }
    guard json.kind(doc).or("") == "object" else { return 422 }
    guard request_schema.requiredString(doc, "/name", 1, 8) &&
        request_schema.requiredBool(doc, "/enabled") &&
        request_schema.requiredInteger(doc, "/quota", -2, 2) else { return 422 }
    guard let labels = json.get(doc, "/labels") else { return 422 }
    guard request_schema.arraySize(labels, 0, 2) && request_schema.objectSize(doc, 4) else { return 422 }
    return 204
}
'''
        program = root / 'main.rut'
        program.write_text(source)
        log = root / 'server.log'
        command = [args.server, '0', str(program), '--backend', args.backend, '--opt', str(args.opt),
                   '--shards', '1', '--no-pin', '--drain', '0']
        with log.open('wb') as output:
            process = subprocess.Popen(command, stdout=output, stderr=subprocess.STDOUT)
        try:
            deadline = time.monotonic() + 60
            while time.monotonic() < deadline:
                text = log.read_text(errors='replace')
                found = re.search(r'Listening on port (\d+) with', text)
                if found:
                    yield int(found[1])
                    return
                if process.poll() is not None:
                    if args.backend == 'io_uring' and known_io_uring_environment_failure(text):
                        raise SystemExit(77)
                    raise AssertionError(text)
                time.sleep(.025)
            raise AssertionError(log.read_text(errors='replace'))
        finally:
            if process.poll() is None:
                process.terminate()
                process.wait(timeout=10)


def request(port, protocol, path, body, fields):
    if protocol == 'h2':
        return h2_request(port, path, fields, body, 'POST')
    conn = http.client.HTTPConnection('127.0.0.1', port, timeout=8)
    try:
        conn.putrequest('POST', path)
        conn.putheader('Content-Length', str(len(body)))
        for name, value in fields:
            conn.putheader(name, value)
        conn.endheaders(body)
        response = conn.getresponse()
        return response.status, response.read()
    finally:
        conn.close()


def exercise(port, protocol):
    content = [('Content-Type', 'application/json')]

    def check(body, expected, fields=content, path='/orders'):
        with Origin.lock:
            before = len(Origin.received)
        status, reply = request(port, protocol, path, body, fields)
        assert status == expected, (protocol, path, body[:100], status, expected)
        with Origin.lock:
            assert len(Origin.received) == before + int(expected == 200), (protocol, status, Origin.received)
            if expected == 200:
                assert reply == b'ok' and Origin.received[-1] == (path, body)

    item = b'{"sku":"x","qty":1}'
    valid = b'{"id":"a","items":[' + item + b']}'
    check(valid, 200)
    check(valid, 200, [('content-type', 'Application/JSON')])
    check(b'{"id":"a","items":[{"sku":"x","qty":100}]}', 200)
    check(b'{"id":"a","items":[' + b','.join([item] * 16) + b']}', 200)
    check(b'{"id":"a","items":[]}', 422)
    check(b'{"id":"a","items":[' + b','.join([item] * 17) + b']}', 422)
    check(b'{"id":"a","items":[' + b','.join([item] * 15 + [b'{"sku":"x","qty":0}']) + b']}', 422)
    check(b'{"id":"a","items":[' + item + b'],"extra":true}', 422)
    check(b'{"id":"a","items":[{"sku":"x","qty":1,"other":0}]}', 422)
    check(b'{"id":"a"}', 422)
    check(b'{"items":[' + item + b']}', 422)
    check(b'[1,2]', 422)
    check(b'{"id":"a","items":null}', 422)
    check(b'{"id":null,"items":[' + item + b']}', 422)
    check(b'{"id":"","items":[' + item + b']}', 422)
    check(b'{"id":"a","items":[null]}', 422)
    check(b'{"id":"a","items":[{"sku":"x"}]}', 422)
    for number in (b'1.0', b'1e0', b'"1"', b'true', b'-1', b'0', b'101', b'9223372036854775808'):
        check(b'{"id":"a","items":[{"sku":"x","qty":' + number + b'}]}', 422)
    check(b'{"id":"a","id":"b","items":[' + item + b']}', 400)
    check(b'{"id":"a","\\u0069d":"b","items":[' + item + b']}', 400)
    check(b'{"id":"a","items":[{"sku":"x","\\u0073ku":"y","qty":1}]}', 400)
    check(b'{"id":"' + ('é' * 16).encode() + b'","items":[' + item + b']}', 200)
    check(b'{"id":"' + ('é' * 17).encode() + b'","items":[' + item + b']}', 422)
    check(b'{"id":"a","items":[{"sku":"' + ('é' * 16).encode() + b'","qty":1}]}', 200)
    check(b'{"id":"a","items":[{"sku":"' + ('é' * 17).encode() + b'","qty":1}]}', 422)
    check(b'{"id":' + b'[' * 65 + b'0' + b']' * 65 + b',"items":[' + item + b']}', 400)
    check(b'{invalid', 400)
    check(b'{"id":"\xff","items":[' + item + b']}', 400)
    check(valid + b' ' * (4096 - len(valid)), 200)
    check(valid + b' ' * (4097 - len(valid)), 413)
    check(valid, 415, [])
    check(valid, 415, [('Content-Type', 'application/xml')])
    check(valid, 415, [('Content-Type', 'application/json; charset=utf-8')])
    check(valid, 415, content + [('content-type', 'application/json')])
    check(valid, 415, content + [('Content-Encoding', 'identity')])
    check(valid, 415, content + [('Content-Encoding', '')])
    check(valid, 200)

    def profile(payload, expected):
        check(payload, expected, path='/profile')
    profile(b'{"name":"ok","enabled":false,"quota":-2,"labels":[]}', 204)
    profile(b'{"name":"ok","enabled":true,"quota":2,"labels":[1,2]}', 204)
    profile(b'{"name":"ok","enabled":0,"quota":2,"labels":[]}', 422)
    profile(b'{"name":"ok","enabled":null,"quota":2,"labels":[]}', 422)
    profile(b'{"name":"ok","quota":2,"labels":[]}', 422)
    profile(b'{"name":"ok","enabled":false,"quota":3,"labels":[]}', 422)
    profile(b'{"name":"ok","enabled":false,"quota":0,"labels":{}}', 422)
    profile(b'{"name":"ok","enabled":false,"quota":0,"labels":[1,2,3]}', 422)
    profile(b'{"name":"ok","enabled":false,"quota":0,"labels":[],"extra":0}', 422)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--server', required=True)
    parser.add_argument('--backend', choices=('epoll', 'io_uring'), required=True)
    parser.add_argument('--opt', type=int, choices=(0, 2), required=True)
    args = parser.parse_args()
    origin = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Origin)
    threading.Thread(target=origin.serve_forever, daemon=True).start()
    try:
        with gateway(args, origin) as port:
            exercise(port, 'h1')
            exercise(port, 'h2')
    finally:
        origin.shutdown()
        origin.server_close()


if __name__ == '__main__':
    main()
