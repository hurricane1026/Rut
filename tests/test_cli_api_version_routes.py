#!/usr/bin/env python3
"""Compile and serve 128 distinct version/resource routes plus 16 timers."""
from contextlib import closing
import http.client
import http.server
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import threading
import time


class Origin(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

    def do_GET(self):
        with self.server.lock:
            self.server.paths.append(self.path)
        body = ('origin:' + self.path).encode()
        self.send_response(200)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def program(origin_port):
    lines = ['listen 127.0.0.1:0', 'let marks = Hash<i64, i64>(capacity: 32)',
             f'upstream api at "127.0.0.1:{origin_port}"']
    # Early timers force later route function ordinals beyond the HTTP route count.
    for index in range(8):
        lines.append(f'timer mark{index}, every: 20ms {{ guard marks.set({index}, {index + 1}) else {{ return 503 }} return 204 }}')
    for version in range(1, 17):
        if version > 8:
            index = version - 1
            lines.append(f'timer mark{index}, every: 20ms {{ guard marks.set({index}, {index + 1}) else {{ return 503 }} return 204 }}')
        for resource in range(8):
            path = f'/v{version}/items{resource}'
            guard = f'guard marks.get({version - 1}).or(0) == {version} else {{ return 503 }}'
            if version == 16:
                action = 'return forward(api, load_balance: .roundRobin)'
            else:
                action = f'return response(200, body: "v{version}-items{resource}")'
            lines.append(f'route GET "{path}" {{ {guard} {action} }}')
    return '\n'.join(lines) + '\n'


def launch(binary, source, backend, log):
    return subprocess.Popen([binary, str(source), '--backend', backend, '--shards', '1',
                             '--no-pin', '--drain', '0'], stdout=log, stderr=log)


def wait_ready(proc, log_path, backend, expect_reject=False):
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        text = log_path.read_text(errors='replace')
        match = re.search(r'Listening on port (\d+) with \d+ shard\(s\)\n', text)
        if match:
            if expect_reject:
                raise AssertionError('invalid configuration started: ' + text)
            return int(match[1])
        if proc.poll() is not None:
            if backend == 'io_uring' and 'io_uring is unavailable' in text:
                return None
            if expect_reject:
                assert proc.returncode != 0, text
                return None
            raise AssertionError(text)
        time.sleep(.025)
    raise AssertionError('startup timeout: ' + log_path.read_text(errors='replace'))


def reject(binary, backend, directory, name, text, line):
    source = directory / (name + '.rut')
    source.write_text('listen 127.0.0.1:0\n' + text)
    log_path = directory / (name + '.log')
    with log_path.open('wb') as log:
        proc = launch(binary, source, backend, log)
        try:
            wait_ready(proc, log_path, backend, expect_reject=True)
            diagnostic = log_path.read_text(errors='replace')
            assert f'type check failed: too many items at line {line} col 1' in diagnostic, diagnostic
        finally:
            if proc.poll() is None:
                proc.terminate()
                proc.wait(timeout=10)


def main():
    binary, backend = sys.argv[1:]
    origin = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Origin)
    origin.daemon_threads = True
    origin.paths = []
    origin.lock = threading.Lock()
    worker = threading.Thread(target=origin.serve_forever, daemon=True)
    worker.start()
    process = None
    try:
        with tempfile.TemporaryDirectory(prefix='rut-versions-') as tmp:
            directory = Path(tmp)
            source = directory / 'gateway.rut'
            source.write_text(program(origin.server_port))
            log_path = directory / 'gateway.log'
            with log_path.open('wb') as log:
                process = launch(binary, source, backend, log)
            port = wait_ready(process, log_path, backend)
            if port is None:
                return 77
            # Timers must all have fired before their respective versions can serve.
            deadline = time.monotonic() + 10
            with closing(http.client.HTTPConnection('127.0.0.1', port, timeout=10)) as conn:
                while True:
                    conn.request('GET', '/v16/items7?check=ready')
                    response = conn.getresponse()
                    body = response.read()
                    if response.status == 200:
                        assert body == b'origin:/v16/items7?check=ready'
                        break
                    assert response.status == 503 and time.monotonic() < deadline, (response.status, body)
                    time.sleep(.02)
                for version in range(1, 17):
                    for resource in range(8):
                        path = f'/v{version}/items{resource}'
                        if version == 16:
                            path += '?q=a%2Fb'
                        while True:
                            conn.request('GET', path)
                            response = conn.getresponse()
                            body = response.read()
                            if response.status != 503:
                                break
                            assert time.monotonic() < deadline, (path, body)
                            time.sleep(.02)
                        expected = (f'origin:{path}' if version == 16 else f'v{version}-items{resource}').encode()
                        assert response.status == 200 and body == expected, (path, response.status, body)
                conn.request('GET', '/v1/items0/child')
                response = conn.getresponse()
                assert response.status == 200 and response.read() == b'v1-items0'
                with origin.lock:
                    before = list(origin.paths)
                for path in ('/v17/items0', '/v10x/items0', '/v10/items8', '/v1/items0extra'):
                    conn.request('GET', path)
                    response = conn.getresponse()
                    body = response.read()
                    assert (response.status, body) == (200, b'OK'), (path, response.status, body)
                with origin.lock:
                    assert origin.paths == before
            with origin.lock:
                assert origin.paths == ['/v16/items7?check=ready'] + [f'/v16/items{i}?q=a%2Fb' for i in range(8)], origin.paths
            process.terminate()
            process.wait(timeout=10)
            assert process.returncode == 0, log_path.read_text(errors='replace')
            process = None
            reject(binary, backend, directory, 'too-many-routes', '\n'.join(
                f'route GET "/r{i}" {{ return 204 }}' for i in range(129)), 130)
            reject(binary, backend, directory, 'too-many-timers', '\n'.join(
                f'timer t{i}, every: 1s {{ }}' for i in range(17)), 18)
            return 0
    finally:
        if process is not None and process.poll() is None:
            process.terminate()
            process.wait(timeout=10)
        origin.shutdown()
        origin.server_close()
        worker.join(timeout=5)


if __name__ == '__main__':
    raise SystemExit(main())
