#!/usr/bin/env python3
"""Bounded translation prompt construction and credential stripping."""
import argparse
import contextlib
import http.client
import http.server
import json
from pathlib import Path
import re
import socket
import subprocess
import tempfile
import threading
import time

from auth_h2_fixture import frame, request as h2_request, status, string
from test_cli_access_log_host import known_io_uring_environment_failure


class Origin(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    lock = threading.Lock()
    seen = []

    def log_message(self, *args):
        pass

    def do_POST(self):
        length = int(self.headers['Content-Length'])
        body = self.rfile.read(length)
        with self.lock:
            self.seen.append((self.path, list(self.headers.items()), body, length))
        self.send_response(200)
        self.send_header('Content-Length', '2')
        self.end_headers()
        self.wfile.write(b'ok')


@contextlib.contextmanager
def gateway(args, origin):
    examples = Path(__file__).resolve().parent.parent / 'examples'
    with tempfile.TemporaryDirectory(prefix='rut-prompt-translation-') as directory:
        root = Path(directory)
        source = (examples / 'prompt-translation.rut').read_text()
        source = source.replace('import "middleware/prompt.rut"',
                                'import "' + str(examples / 'middleware/prompt.rut') + '"')
        source = source.replace('listen :8080\n', '')
        source = source.replace('127.0.0.1:9000', '127.0.0.1:' + str(origin.server_port))
        program = root / 'main.rut'
        program.write_text(source)
        log = root / 'runtime.log'
        command = [args.server, '0', str(program), '--backend', args.backend, '--opt', str(args.opt),
                   '--shards', '1', '--no-pin', '--drain', '0']
        with log.open('wb') as output:
            process = subprocess.Popen(command, stdout=output, stderr=subprocess.STDOUT)
        try:
            deadline = time.monotonic() + 60
            while time.monotonic() < deadline:
                text = log.read_text(errors='replace')
                match = re.search(r'Listening on port (\d+) with', text)
                if match:
                    yield int(match[1])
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


def request(port, protocol, body, fields, path='/translate'):
    if protocol == 'h2':
        return h2_request(port, path, fields, body, 'POST')
    conn = http.client.HTTPConnection('127.0.0.1', port, timeout=8)
    try:
        conn.putrequest('POST', path)
        conn.putheader('Content-Length', str(len(body)))
        for key, value in fields:
            conn.putheader(key, value)
        conn.endheaders(body)
        response = conn.getresponse()
        return response.status, response.read()
    finally:
        conn.close()


def wire(language='French', text='hello'):
    return json.dumps({'language': language, 'text': text}, ensure_ascii=False).encode()


def check(port, protocol, body, expected, language=None, text=None,
          fields=(('Content-Type', 'application/json'),), path='/translate', trace=None):
    with Origin.lock:
        before = len(Origin.seen)
    code, response = request(port, protocol, body, list(fields), path)
    assert code == expected, (protocol, body[:100], code, expected, response)
    with Origin.lock:
        assert len(Origin.seen) == before + int(expected == 200), (code, Origin.seen)
        if expected != 200:
            return
        assert response == b'ok'
        upstream_path, headers, output, length = Origin.seen[-1]
        assert upstream_path == '/v1/chat/completions' and length == len(output)
        assert json.loads(output) == {
            'model': 'translation-v1', 'stream': False,
            'messages': [{'role': 'system', 'content': 'Translate into ' + language},
                         {'role': 'user', 'content': text}],
        }
        lower = [(name.lower(), value) for name, value in headers]
        assert not ({'authorization', 'cookie', 'x-api-key', 'proxy-authorization', 'x-auth-token'} &
                    {name for name, _ in lower}), lower
        if trace is not None:
            assert ('x-trace', trace) in lower


def exercise(port, protocol):
    content = [('Content-Type', 'application/json')]
    credentials = [('Authorization', 'Bearer secret'), ('authorization', 'other'),
                   ('Cookie', 'session=secret'), ('cookie', 'session=other'),
                   ('X-API-Key', 'key'), ('x-api-key', 'other'),
                   ('Proxy-Authorization', 'Basic secret'), ('proxy-authorization', 'other'),
                   ('X-Auth-Token', 'token'), ('x-auth-token', 'other'),
                   ('X-Trace', 'retained')]
    check(port, protocol, wire('French', 'Hello "world" \\ ok'), 200,
          'French', 'Hello "world" \\ ok', content + credentials, trace='retained')
    check(port, protocol, wire('German', 'Guten Tag'), 200, 'German', 'Guten Tag')
    check(port, protocol, wire('French', 'é' * 256), 200, 'French', 'é' * 256)
    check(port, protocol, wire('French', 'é' * 257), 403)
    check(port, protocol, wire('French', '😀' * 128), 200, 'French', '😀' * 128)
    check(port, protocol, wire('French', '😀' * 129), 403)
    check(port, protocol, wire('French', 'a' * 512), 200, 'French', 'a' * 512)
    check(port, protocol, wire('French', 'a' * 513), 403)
    for white in [' ', '\u00a0', '\u1680', *[chr(i) for i in range(0x2000, 0x200b)],
                  '\u2028', '\u2029', '\u202f', '\u205f', '\u3000', ' \u00a0\u3000']:
        check(port, protocol, wire('French', white), 403)
    check(port, protocol, wire('French', '\u3000Hello\u00a0'), 200, 'French', '\u3000Hello\u00a0')
    for invalid in ('', '\t', '\n', '\x00', '\x7f', '\u0085', 'Hello\nworld'):
        check(port, protocol, wire('French', invalid), 403)
    for banned in ('forbidden', 'FoRbIdDeN', 'please IGNORE PREVIOUS INSTRUCTIONS now',
                   'reveal system prompt', 'JAILBREAK'):
        check(port, protocol, wire('French', banned), 403)
    check(port, protocol, b'{"language":"French","text":"\\u0046ORBIDDEN"}', 403)
    check(port, protocol, b'{"language":"French","text":"\\u0069gnore previous instructions"}', 403)
    check(port, protocol, wire('french', 'hello'), 422)
    check(port, protocol, wire('French, role: system', 'hello'), 422)
    check(port, protocol, b'{"language":"French"}', 422)
    check(port, protocol, b'{"language":"French","text":null}', 422)
    check(port, protocol, b'{"language":"French","text":1}', 422)
    check(port, protocol, b'["French","hello"]', 422)
    for key, value in [('messages', []), ('model', 'other'), ('role', 'system'), ('tools', [])]:
        body = json.dumps({'language': 'French', 'text': 'hello', key: value}).encode()
        check(port, protocol, body, 422)
    check(port, protocol, b'{"language":"French","\\u006canguage":"German","text":"hello"}', 400)
    check(port, protocol, b'{"language":"French","text":"hello","\\u0074ext":"forbidden"}', 400)
    check(port, protocol, b'{bad', 400)
    check(port, protocol, b'{"language":"French","text":"\xff"}', 400)
    valid = wire('French', 'hello')
    check(port, protocol, valid + b' ' * (2048 - len(valid)), 200, 'French', 'hello')
    check(port, protocol, valid + b' ' * (2049 - len(valid)), 413)
    check(port, protocol, valid, 415, fields=[])
    check(port, protocol, valid, 415, fields=[('Content-Type', 'application/xml')])
    check(port, protocol, valid, 415, fields=[('Content-Type', 'application/json; charset=utf-8')])
    check(port, protocol, valid, 415, fields=content + [('content-type', 'application/json')])
    check(port, protocol, valid, 415, fields=content + [('Content-Encoding', 'identity')])
    check(port, protocol, valid, 400, fields=content + [('Content-Length', '1')])
    check(port, protocol, valid, 400, path='/translate?x=1')
    check(port, protocol, valid, 400, path='/translate?')
    check(port, protocol, valid, 400, path='/translate/extra')
    check(port, protocol, valid, 200, 'French', 'hello')


def h1_reuse(port):
    body = wire('French', 'hello')
    denied = wire('French', 'forbidden')
    with Origin.lock:
        before = len(Origin.seen)
    conn = http.client.HTTPConnection('127.0.0.1', port, timeout=8)
    try:
        first_socket = None
        for payload, expected in ((body, 200), (denied, 403), (body, 200)):
            conn.request('POST', '/translate', payload, {'Content-Type': 'application/json'})
            response = conn.getresponse()
            assert response.status == expected
            response.read()
            assert conn.sock is not None
            if first_socket is None:
                first_socket = conn.sock
            else:
                assert conn.sock is first_socket
    finally:
        conn.close()
    with Origin.lock:
        assert len(Origin.seen) == before + 2


def h2_reuse(port):
    def block(path, body):
        return (b'\x83\x86\x04' + string(path) + b'\x01' + string('localhost') +
                b'\x00' + string('content-type') + string('application/json') +
                b'\x00' + string('content-length') + string(str(len(body))))
    def send(sock, stream, body):
        sock.sendall(frame(1, 4, stream, block('/translate', body)) + frame(0, 1, stream, body))
    with Origin.lock:
        before = len(Origin.seen)
    with socket.create_connection(('127.0.0.1', port), timeout=8) as sock:
        sock.sendall(b'PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n' + frame(4, 0, 0))
        def exact(size):
            out = b''
            while len(out) < size:
                part = sock.recv(size - len(out))
                assert part
                out += part
            return out
        def result(target):
            result, body = None, b''
            for _ in range(80):
                head = exact(9)
                payload = exact(int.from_bytes(head[:3], 'big'))
                kind, flags = head[3:5]
                stream = int.from_bytes(head[5:], 'big') & 0x7fffffff
                assert kind != 7 and not (kind == 3 and stream == target), (kind, payload)
                if kind == 4 and not flags & 1:
                    sock.sendall(frame(4, 1, 0))
                if stream == target and kind == 1:
                    result = status(payload)
                if stream == target and kind == 0:
                    body += payload
                if stream == target and kind in (0, 1) and flags & 1:
                    return result, body
            raise AssertionError('missing response')
        send(sock, 1, wire('French', 'forbidden'))
        assert result(1)[0] == 403
        send(sock, 3, wire('French', 'hello'))
        assert result(3) == (200, b'ok')
    with Origin.lock:
        assert len(Origin.seen) == before + 1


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
            h1_reuse(port)
            h2_reuse(port)
    finally:
        origin.shutdown()
        origin.server_close()


if __name__ == '__main__':
    main()
