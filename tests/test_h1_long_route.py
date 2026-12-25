#!/usr/bin/env python3
"""HTTP/1 full canonical routing across deferred reads, waits and reuse."""
import argparse
import contextlib
import http.client
import http.server
from pathlib import Path
import re
import select
import socket
import subprocess
import tempfile
import threading
import time

from test_cli_access_log_host import known_io_uring_environment_failure


class Origin(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    lock = threading.Lock()
    seen = []

    def log_message(self, *args):
        pass

    def do_POST(self):
        body = self.rfile.read(int(self.headers['Content-Length']))
        with self.lock:
            self.seen.append((self.path, body))
        self.send_response(200)
        self.send_header('Content-Length', '2')
        self.end_headers()
        self.wfile.write(b'ok')


@contextlib.contextmanager
def gateway(args, origin):
    paths = ('/' + 'a' * 62, '/' + 'a' * 63, '/' + 'a' * 126)
    with tempfile.TemporaryDirectory(prefix='rut-h1-long-route-') as directory:
        root = Path(directory)
        source = root / 'main.rut'
        source.write_text(f'''upstream api at "127.0.0.1:{origin.server_port}"
route GET "{paths[0]}" {{ return 211 }}
route GET "{paths[1]}" {{ return 212 }}
route GET "{paths[2]}" {{ return 213 }}
route GET "/short" {{ return 204 }}
route GET "/param/:id" {{ let id = req.param("id").or("missing")
 return response(200, body: id) }}
route GET "/wait/:id" {{ wait(15)
 return 214 }}
route POST "/body/:id/end" {{ let body = req.body
 if body == "pass" {{ return forward(api, load_balance: .roundRobin) }} else {{ return 400 }} }}
''')
        log = root / 'runtime.log'
        command = [args.server, '0', str(source), '--backend', args.backend, '--shards', '1',
                   '--no-pin', '--drain', '0']
        with log.open('wb') as output:
            process = subprocess.Popen(command, stdout=output, stderr=subprocess.STDOUT)
        try:
            deadline = time.monotonic() + 60
            while time.monotonic() < deadline:
                text = log.read_text(errors='replace')
                found = re.search(r'Listening on port (\d+) with', text)
                if found:
                    yield int(found[1]), paths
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


def exercise(port, paths):
    conn = http.client.HTTPConnection('127.0.0.1', port, timeout=8)
    try:
        for path, expected in zip(paths, (211, 212, 213)):
            conn.request('GET', path)
            reply = conn.getresponse()
            assert reply.status == expected, (len(path), reply.status)
            reply.read()
        conn.request('GET', '/short?' + 'q' * 5000)
        reply = conn.getresponse()
        assert reply.status == 204
        reply.read()
        identity = 'z' * 300
        conn.request('GET', '/param/' + identity + '?x=1')
        reply = conn.getresponse()
        assert (reply.status, reply.read()) == (200, identity.encode())
        conn.request('GET', '/wait/' + identity)
        reply = conn.getresponse()
        assert reply.status == 214
        reply.read()
        conn.request('GET', '/short')
        reply = conn.getresponse()
        assert reply.status == 204
        reply.read()
        conn.request('GET', paths[1] + '///?q=1')
        reply = conn.getresponse()
        assert reply.status == 212
        reply.read()
        conn.request('GET', '/unlisted')
        reply = conn.getresponse()
        assert reply.status == 200
        reply.read()
    finally:
        conn.close()

    request_path = '/body/' + 'x' * 300 + '/end'
    with Origin.lock:
        before = len(Origin.seen)
    with socket.create_connection(('127.0.0.1', port), timeout=8) as sock:
        sock.sendall(('POST ' + request_path + ' HTTP/1.1\r\nHost: example\r\n'
                      'Content-Length: 4\r\n\r\npa').encode())
        time.sleep(.1)
        assert not select.select([sock], [], [], 0)[0]
        with Origin.lock:
            assert len(Origin.seen) == before
        sock.sendall(b'ss')
        response = http.client.HTTPResponse(sock)
        response.begin()
        assert (response.status, response.read()) == (200, b'ok')
    with Origin.lock:
        assert Origin.seen[before:] == [(request_path, b'pass')]

    for target in ('http://example/absolute', '/bad#fragment'):
        with socket.create_connection(('127.0.0.1', port), timeout=8) as sock:
            sock.sendall(('GET ' + target + ' HTTP/1.1\r\nHost: example\r\n\r\n').encode())
            response = http.client.HTTPResponse(sock)
            response.begin()
            assert response.status == 400, (target, response.status)
            response.read()

    # Pipeline long, short and long requests on one connection. Every response
    # is read in order, proving the old path is not retained for its successor.
    with socket.create_connection(('127.0.0.1', port), timeout=8) as sock:
        combined = ''.join('GET ' + path + ' HTTP/1.1\r\nHost: example\r\n\r\n'
                           for path in (paths[2], '/short', paths[1]))
        sock.sendall(combined.encode())
        reader = sock.makefile('rb')
        for expected in (213, 204, 212):
            line = reader.readline()
            assert line and int(line.split()[1]) == expected, (line, expected)
            length = 0
            while True:
                header = reader.readline()
                assert header
                if header == b'\r\n':
                    break
                if header.lower().startswith(b'content-length:'):
                    length = int(header.split(b':', 1)[1])
            assert len(reader.read(length)) == length
        reader.close()

    # Early close during an asynchronously suspended long-path handler must
    # leave later accepted connections usable.
    for _ in range(8):
        with socket.create_connection(('127.0.0.1', port), timeout=8) as sock:
            sock.sendall(('GET /wait/' + 'v' * 300 + ' HTTP/1.1\r\nHost: example\r\n\r\n').encode())
    time.sleep(.1)
    conn = http.client.HTTPConnection('127.0.0.1', port, timeout=8)
    try:
        conn.request('GET', paths[2])
        response = conn.getresponse()
        assert response.status == 213
        response.read()
    finally:
        conn.close()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--server', required=True)
    parser.add_argument('--backend', choices=('epoll', 'io_uring'), required=True)
    args = parser.parse_args()
    origin = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Origin)
    threading.Thread(target=origin.serve_forever, daemon=True).start()
    try:
        with gateway(args, origin) as (port, paths):
            exercise(port, paths)
    finally:
        origin.shutdown()
        origin.server_close()


if __name__ == '__main__':
    main()
