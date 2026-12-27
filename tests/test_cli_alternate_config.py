#!/usr/bin/env python3
"""Exercise alternate configuration selection and HTTP/2 old-stream pinning."""
import argparse
import http.client
import os
from pathlib import Path
import re
import select
import signal
import socket
import subprocess
import tempfile
import time

from auth_h2_fixture import frame, status, string
from test_cli_access_log_host import known_io_uring_environment_failure


def exact(sock, length):
    data = b''
    while len(data) < length:
        chunk = sock.recv(length - len(data))
        assert chunk, 'connection closed'
        data += chunk
    return data


def read_frame(sock):
    header = exact(sock, 9)
    return header[3], header[4], int.from_bytes(header[5:], 'big') & 0x7fffffff, exact(
        sock, int.from_bytes(header[:3], 'big'))


def response(sock, stream_id):
    code = None
    body = b''
    for _ in range(100):
        kind, flags, stream, payload = read_frame(sock)
        assert kind not in (3, 7), (kind, payload)
        if kind == 4 and not flags & 1:
            sock.sendall(frame(4, 1, 0))
        if stream == stream_id and kind == 1:
            assert flags & 4 and not flags & (8 | 32)
            code = status(payload)
        if stream == stream_id and kind == 0:
            body += payload
        if stream == stream_id and kind in (0, 1) and flags & 1:
            assert code is not None
            return code, body
    raise AssertionError('response did not complete')


def headers(path, method='GET', length=0):
    return ((b'\x83' if method == 'POST' else b'\x82') + b'\x86\x04' + string(path) +
            b'\x01' + string('localhost') + b'\x00' + string('content-length') + string(str(length)))


class Output:
    def __init__(self, process):
        self.process = process
        self.data = b''
        self.cursor = 0

    def wait(self, pattern, timeout=60):
        deadline = time.monotonic() + timeout
        regex = re.compile(pattern)
        while time.monotonic() < deadline:
            found = regex.search(self.data, self.cursor)
            if found:
                self.cursor = found.end()
                return found
            if self.process.poll() is not None:
                raise AssertionError(('server exited', self.data))
            if select.select([self.process.stdout], [], [], .25)[0]:
                self.data += os.read(self.process.stdout.fileno(), 4096)
        raise AssertionError(('server log timeout', pattern, self.data))

    def wait_for_listening(self, backend, timeout=60):
        deadline = time.monotonic() + timeout
        pattern = re.compile(rb'Listening on port (\d+) with')
        while time.monotonic() < deadline:
            found = pattern.search(self.data, self.cursor)
            if found:
                self.cursor = found.end()
                return int(found[1])
            if self.process.poll() is not None:
                # The process may have exited after writing diagnostics still buffered
                # in the merged stdout/stderr pipe. Include that tail in classification.
                self.data += self.process.stdout.read()
                found = pattern.search(self.data, self.cursor)
                if found:
                    self.cursor = found.end()
                    return int(found[1])
                if (backend == 'io_uring' and self.process.returncode == 1 and
                        known_io_uring_environment_failure(self.data.decode(errors='replace'))):
                    return None
                raise AssertionError(('server exited before listening', self.process.returncode,
                                      self.data.decode(errors='replace')))
            if select.select([self.process.stdout], [], [], .25)[0]:
                chunk = os.read(self.process.stdout.fileno(), 4096)
                if chunk:
                    self.data += chunk
                elif self.process.poll() is not None:
                    continue
        raise AssertionError(('server log timeout', 'Listening on port',
                              self.data.decode(errors='replace')))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--server', required=True)
    parser.add_argument('--backend', required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        primary, alternate = root / 'a.rut', root / 'b.rut'
        primary.write_text('route GET "/only-a" { return 204 }\n'
                           'route "/version" { return response(200, body:"blue") }\n'
                           'route "/" { return 404 }\n')
        alternate.write_text('route "/version" { return response(200, body:"green") }\n'
                             'route GET "/only-b" { return 204 }\n'
                             'route "/" { return 404 }\n')
        process = subprocess.Popen([args.server, '0', str(primary), '--alternate-config', str(alternate),
                                    '--backend', args.backend, '--opt', '0', '--shards', '2',
                                    '--no-pin', '--drain', '0', '--h2'], stdout=subprocess.PIPE,
                                   stderr=subprocess.STDOUT)
        try:
            output = Output(process)
            port = output.wait_for_listening(args.backend)
            if port is None:
                print('io_uring alternate-config CLI skipped: unavailable in this environment')
                return 77
            primary.unlink()
            alternate.unlink()
            h1 = http.client.HTTPConnection('127.0.0.1', port, timeout=10)
            h2 = socket.create_connection(('127.0.0.1', port), timeout=10)
            h2.settimeout(10)
            try:
                def get(path):
                    h1.request('GET', path)
                    reply = h1.getresponse()
                    return reply.status, reply.read()

                assert get('/version') == (200, b'blue')
                assert get('/only-a')[0] == 204 and get('/only-b')[0] == 404
                h2.sendall(b'PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n' + frame(4, 0, 0) +
                           frame(1, 4, 1, headers('/version', 'POST', 1)) +
                           frame(6, 0, 0, b'pincheck'))
                while True:
                    kind, flags, stream, payload = read_frame(h2)
                    assert kind not in (3, 7), (kind, payload)
                    if kind == 4 and not flags & 1:
                        h2.sendall(frame(4, 1, 0))
                    if kind == 6 and flags & 1 and payload == b'pincheck':
                        break
                    assert not (stream == 1 and kind in (0, 1) and flags & 1), (kind, flags)
                os.kill(process.pid, signal.SIGUSR1)
                first = int(output.wait(rb'Config installed: alternate ticket=(\d+)')[1])
                h2.sendall(frame(0, 1, 1, b'x'))
                assert response(h2, 1) == (200, b'blue')
                h2.sendall(frame(1, 5, 3, headers('/version')))
                assert response(h2, 3) == (200, b'green')
                assert get('/version') == (200, b'green')
                assert get('/only-a')[0] == 404 and get('/only-b')[0] == 204
                os.kill(process.pid, signal.SIGUSR1)
                output.wait(rb'Config already active: alternate')
                os.kill(process.pid, signal.SIGUSR2)
                second = int(output.wait(rb'Config installed: primary ticket=(\d+)')[1])
                assert second > first
                assert get('/version') == (200, b'blue')
                h2.sendall(frame(1, 5, 5, headers('/version')))
                assert response(h2, 5) == (200, b'blue')
                assert get('/only-a')[0] == 204 and get('/only-b')[0] == 404
            finally:
                h1.close()
                h2.close()
            process.send_signal(signal.SIGTERM)
            assert process.wait(timeout=20) == 0
        finally:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=5)
        # Both source programs must pass the restricted profile before listening.
        primary.write_text('route GET "/" { return 204 }\n')
        for invalid in ('import "missing.rut"\n', 'listen :8080\n',
                        'route GET "/" { let x = 1 return 204 }\n'):
            alternate.write_text(invalid)
            result = subprocess.run([args.server, '0', str(primary), '--alternate-config', str(alternate),
                                     '--backend', args.backend, '--shards', '2', '--no-pin'],
                                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=60)
            assert result.returncode != 0 and b'Listening on port' not in result.stdout, result.stdout
        print('alternate configuration and pinned HTTP/2 stream passed')


if __name__ == '__main__':
    raise SystemExit(main())
