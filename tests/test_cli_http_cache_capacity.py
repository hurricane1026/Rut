#!/usr/bin/env python3
"""Exercise configured cache capacity over HTTP/1 and HTTP/2."""
import http.client
import http.server
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import time

from test_cli_http_cache import Origin


def request(port, path, cached, h2):
    if not h2:
        conn = http.client.HTTPConnection('127.0.0.1', port, timeout=3)
        try:
            conn.request('GET', path, headers={'Cache-Control': 'only-if-cached'} if cached else {})
            response = conn.getresponse()
            response.read()
            return response.status == 200
        finally:
            conn.close()

    def frame(kind, flags, stream, body=b''):
        return len(body).to_bytes(3, 'big') + bytes([kind, flags]) + stream.to_bytes(4, 'big') + body

    target = path.encode()
    headers = bytes([0x82, 0x86, 0x04, len(target)]) + target + bytes([0x01, 9]) + b'localhost'
    if cached:
        name, value = b'cache-control', b'only-if-cached'
        headers += bytes([0, len(name)]) + name + bytes([len(value)]) + value
    with socket.create_connection(('127.0.0.1', port), timeout=3) as sock:
        sock.sendall(b'PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n' + frame(4, 0, 0) + frame(1, 5, 1, headers))

        def read_exact(n):
            data = b''
            while len(data) < n:
                part = sock.recv(n - len(data))
                assert part
                data += part
            return data

        status = None
        for _ in range(40):
            header = read_exact(9)
            size = int.from_bytes(header[:3], 'big')
            kind, flags = header[3:5]
            stream = int.from_bytes(header[5:], 'big') & 0x7fffffff
            payload = read_exact(size)
            assert kind not in (3, 7)
            if kind == 4 and not flags & 1:
                sock.sendall(frame(4, 1, 0))
            if stream == 1 and kind == 1:
                status = payload[0] == 0x88
            if stream == 1 and kind in (0, 1) and flags & 1:
                assert status is not None
                return status
        raise AssertionError('HTTP/2 response did not finish')


def main():
    binary, backend = sys.argv[1:]
    for value in ('0', '3', '5', '1025', '-1', 'abc', '999999999999999999999'):
        result = subprocess.run([binary, '--http-cache-entries-per-shard', value], capture_output=True)
        assert result.returncode != 0 and b'--http-cache-entries-per-shard' in result.stdout + result.stderr
    result = subprocess.run([binary, '--http-cache-entries-per-shard'], capture_output=True)
    assert result.returncode != 0 and b'--http-cache-entries-per-shard' in result.stdout + result.stderr
    result = subprocess.run([binary, '--http-cache-entries-per-shard', '4',
                             '--http-cache-entries-per-shard', '8'], capture_output=True)
    assert result.returncode != 0 and b'--http-cache-entries-per-shard' in result.stdout + result.stderr
    origin = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Origin)
    threading.Thread(target=origin.serve_forever, daemon=True).start()
    try:
        with tempfile.TemporaryDirectory(prefix='rut-cache-capacity-') as directory:
            path = Path(directory)
            for h2 in (False, True):
                for capacity in (4, None):
                    with socket.socket() as sock:
                        sock.bind(('127.0.0.1', 0))
                        port = sock.getsockname()[1]
                    program = path / 'main.rut'
                    program.write_text(f'upstream origin at "127.0.0.1:{origin.server_port}"\n'
                                       f'listen 127.0.0.1:{port}\n'
                                       '@cache(ttl: 60s)\n'
                                       'route GET "/" { return forward(origin, load_balance: .roundRobin) }\n')
                    cmd = [binary, str(program), '--backend', backend, '--shards', '1', '--no-pin',
                           '--max-connections-per-shard', '128']
                    if capacity:
                        cmd += ['--http-cache-entries-per-shard', str(capacity)]
                    with (path / 'runtime.log').open('w+') as log:
                        process = subprocess.Popen(cmd, stdout=log, stderr=log)
                        try:
                            for _ in range(200):
                                if process.poll() is not None:
                                    log.seek(0)
                                    output = log.read()
                                    if backend == 'io_uring' and '--backend io_uring requested, but io_uring is unavailable' in output:
                                        print(output)
                                        return 77
                                    raise RuntimeError(output)
                                try:
                                    with socket.create_connection(('127.0.0.1', port), timeout=0.1):
                                        break
                                except OSError:
                                    time.sleep(0.05)
                            else:
                                raise RuntimeError('gateway startup timed out')
                            paths = [f'/plain?q={i}' for i in range(5)]
                            for target in paths:
                                assert request(port, target, False, h2)
                            hits = sum(request(port, target, True, h2) for target in paths)
                            assert hits == (4 if capacity == 4 else 5), (h2, capacity, hits)
                        finally:
                            process.terminate()
                            try:
                                process.wait(timeout=5)
                            except subprocess.TimeoutExpired:
                                process.kill()
                                process.wait()
    finally:
        origin.shutdown()
        origin.server_close()
    return 0


if __name__ == '__main__':
    sys.exit(main())
