#!/usr/bin/env python3
"""Bounded raw query edits through HTTP/1 and HTTP/2, with real forwarding."""
import argparse
import contextlib
import http.client
import http.server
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
    paths = []

    def log_message(self, *args):
        pass

    def do_GET(self):
        with self.lock:
            self.paths.append(self.path)
        self.send_response(200)
        self.send_header('Content-Length', '2')
        self.end_headers()
        self.wfile.write(b'ok')


@contextlib.contextmanager
def gateway(args, origin):
    examples = Path(__file__).resolve().parent.parent / 'examples'
    with tempfile.TemporaryDirectory(prefix='rut-query-edit-') as directory:
        root = Path(directory)
        source = (examples / 'query-edit.rut').read_text()
        source = source.replace('import "middleware/query_edit.rut"',
                                'import "' + str(examples / 'middleware/query_edit.rut') + '"')
        source = source.replace('listen :8080\n', '')
        source = source.replace('127.0.0.1:9000', '127.0.0.1:' + str(origin.server_port))
        source += '''
route GET "/dynamic" {
    guard req.headerCount("X-Key") == 1 && req.headerCount("X-Value") == 1 else { return 400 }
    let key = req.header("X-Key").or("")
    let value = req.header("X-Value").or("")
    guard Bytes(key).count <= 128 && Bytes(value).count <= 128 &&
        query_edit.validAdded(key, value) else { return 400 }
    let query = query_edit.append("", key + "=" + value)
    let target = query_edit.target(req.pathOnly, query)
    return forward(backend, load_balance: .roundRobin, set_path: target)
}
'''
        program = root / 'main.rut'
        program.write_text(source)
        log = root / 'runtime.log'
        command = [args.server, '0', str(program), '--backend', args.backend, '--opt', str(args.opt),
                   '--shards', '1', '--no-pin', '--drain', '0']
        with log.open('wb') as output:
            process = subprocess.Popen(command, stdout=output, stderr=subprocess.STDOUT)
        try:
            deadline = time.monotonic() + 90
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


def request(port, protocol, path, fields=()):
    if protocol == 'h2':
        return h2_request(port, path, list(fields), method='GET')
    conn = http.client.HTTPConnection('127.0.0.1', port, timeout=6)
    try:
        conn.putrequest('GET', path)
        for name, value in fields:
            conn.putheader(name, value)
        conn.endheaders()
        reply = conn.getresponse()
        return reply.status, reply.read()
    finally:
        conn.close()


def check(port, protocol, path, expected, destination=None, fields=()):
    with Origin.lock:
        before = len(Origin.paths)
    code, body = request(port, protocol, path, fields)
    assert code == expected, (protocol, path[:120], code, expected)
    with Origin.lock:
        assert len(Origin.paths) == before + int(destination is not None), (code, Origin.paths)
        if destination is not None:
            assert body == b'ok' and Origin.paths[-1] == destination, (body, Origin.paths[-1], destination)


def exercise(port, protocol):
    check(port, protocol, '/edit', 200, '/edit?limit=20&tag=gateway')
    check(port, protocol, '/edit?', 200, '/edit?limit=20&tag=gateway')
    check(port, protocol, '/edit?debug=1&x=1&limit=9&tag=A&debug&limit=1&tag=B&x=2', 200,
          '/edit?x=1&tag=A&tag=B&x=2&limit=20&tag=gateway')
    check(port, protocol, '/edit?debugging=1&limitless=2&Debug=3&bare&empty=&equal=a=b', 200,
          '/edit?debugging=1&limitless=2&Debug=3&bare&empty=&equal=a=b&limit=20&tag=gateway')
    check(port, protocol, '/edit?v=a+b%26c%3Dd%2f/?=z', 200,
          '/edit?v=a+b%26c%3Dd%2f/?=z&limit=20&tag=gateway')
    check(port, protocol, '/remove?debug&debug=1', 200, '/remove')
    check(port, protocol, '/remove?', 200, '/remove')
    check(port, protocol, '/remove?debug=1&tag=a&debug=2&tag=b', 200, '/remove?tag=a&tag=b')
    fields = ['k%d=v' % i for i in range(16)]
    sixteen = '&'.join(fields)
    check(port, protocol, '/edit?' + sixteen, 200, '/edit?' + sixteen + '&limit=20&tag=gateway')
    check(port, protocol, '/edit?' + sixteen + '&more=1', 400)
    check(port, protocol, '/edit?' + '&'.join(['x'] * 65), 400)
    first = 'a=' + 'x' * (1024 - 2 - len('&' + '&'.join(['z'] * 15)))
    widest = first + '&' + '&'.join(['z'] * 15)
    assert len(widest) == 1024
    check(port, protocol, '/edit?' + widest, 200, '/edit?' + widest + '&limit=20&tag=gateway')
    check(port, protocol, '/edit?' + widest + 'x', 414)
    for bad in ('&a=1', 'a=1&', 'a=1&&b=2', '=v', 'a;b=1', 'a=%', 'a=%2',
                'a=%GG', 'a=%2z', 'key%31=value', 'bad@=x'):
        check(port, protocol, '/edit?' + bad, 400)
    check(port, protocol, '/dynamic', 200, '/dynamic?x=one%26two%3Dthree+/?',
          [('X-Key', 'x'), ('X-Value', 'one%26two%3Dthree+/?')])
    check(port, protocol, '/dynamic', 200, '/dynamic?x=', [('X-Key', 'x'), ('X-Value', '')])
    for key, value in [('x&debug', '1'), ('x=y', '1'), ('x', 'v&debug=1'),
                       ('x', 'bad%2'), ('', 'value')]:
        check(port, protocol, '/dynamic', 400, fields=[('X-Key', key), ('X-Value', value)])
    check(port, protocol, '/dynamic', 400, fields=[('X-Key', 'x'), ('X-Key', 'y'), ('X-Value', 'v')])


def h1_reuse(port):
    with Origin.lock:
        before = len(Origin.paths)
    conn = http.client.HTTPConnection('127.0.0.1', port, timeout=6)
    try:
        conn.request('GET', '/edit?a=1&&b=2')
        first = conn.getresponse()
        assert first.status == 400
        first.read()
        assert not first.will_close
        conn.request('GET', '/edit?ok=1')
        second = conn.getresponse()
        assert (second.status, second.read()) == (200, b'ok')
    finally:
        conn.close()
    with Origin.lock:
        assert Origin.paths[before:] == ['/edit?ok=1&limit=20&tag=gateway']


def h2_reuse(port):
    def header(path):
        return b'\x82\x86\x04' + string(path) + b'\x01' + string('localhost')
    with Origin.lock:
        before = len(Origin.paths)
    with socket.create_connection(('127.0.0.1', port), timeout=6) as sock:
        sock.sendall(b'PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n' + frame(4, 0, 0) +
                     frame(1, 5, 1, header('/edit?a=1&&b=2')))
        def exact(n):
            data = b''
            while len(data) < n:
                chunk = sock.recv(n - len(data))
                assert chunk
                data += chunk
            return data
        def result(stream):
            code, body = None, b''
            for _ in range(64):
                head = exact(9)
                payload = exact(int.from_bytes(head[:3], 'big'))
                kind, flags = head[3:5]
                found = int.from_bytes(head[5:], 'big') & 0x7fffffff
                assert kind != 7 and not (kind == 3 and found == stream), (kind, found, payload)
                if kind == 4 and not flags & 1:
                    sock.sendall(frame(4, 1, 0))
                if found == stream and kind == 1:
                    code = status(payload)
                if found == stream and kind == 0:
                    body += payload
                if found == stream and kind in (0, 1) and flags & 1:
                    return code, body
            raise AssertionError('missing response')
        assert result(1)[0] == 400
        sock.sendall(frame(1, 5, 3, header('/edit?ok=1')))
        assert result(3) == (200, b'ok')
    with Origin.lock:
        assert Origin.paths[before:] == ['/edit?ok=1&limit=20&tag=gateway']


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--server', required=True)
    parser.add_argument('--backend', choices=('epoll', 'io_uring'), required=True)
    parser.add_argument('--opt', choices=(0, 2), type=int, required=True)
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
