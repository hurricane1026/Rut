#!/usr/bin/env python3
"""Exercise explicit POST-to-PUT forwarding with a real streaming origin."""
import argparse
import http.client
import queue
import re
import select
import socket
import subprocess
import tempfile
import threading
import time
from auth_h2_fixture import frame, string, status
from pathlib import Path


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--server', required=True)
    parser.add_argument('--backend', required=True)
    args = parser.parse_args()
    results = queue.Queue()
    first = threading.Event()
    proceed = threading.Event()
    origin = socket.socket()
    origin.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    origin.bind(('127.0.0.1', 0))
    origin.listen()
    origin.settimeout(10)
    payload = bytes(range(256)) * 1024

    def serve():
        try:
            for number in range(5):
                peer, _ = origin.accept()
                with peer:
                    peer.settimeout(10)
                    data = b''
                    while b'\r\n\r\n' not in data:
                        chunk = peer.recv(4096)
                        assert chunk, 'origin EOF before headers'
                        data += chunk
                    headers, body = data.split(b'\r\n\r\n', 1)
                    length = int(re.search(rb'(?im)^content-length:\s*(\d+)', headers)[1])
                    if number == 4:
                        while len(body) < 1024:
                            chunk = peer.recv(4096)
                            assert chunk
                            body += chunk
                        results.put((headers, body))
                        try:
                            while peer.recv(4096):
                                pass
                        except ConnectionResetError:
                            pass
                        results.put('cancelled')
                        continue
                    if number == 3:
                        while len(body) < 1024:
                            chunk = peer.recv(4096)
                            assert chunk, 'origin EOF before first body segment'
                            body += chunk
                        results.put((headers, body))
                        continue
                    if number == 0:
                        while len(body) < 1024:
                            chunk = peer.recv(4096)
                            assert chunk, 'origin EOF before first body segment'
                            body += chunk
                        results.put((headers, body[:1024]))
                        first.set()
                        assert proceed.wait(8), 'client did not release remaining body'
                    if number == 0:
                        while len(body) < length:
                            goal = min(len(body) + 4096, length)
                            while len(body) < goal:
                                chunk = peer.recv(goal - len(body))
                                assert chunk, 'truncated body'
                                body += chunk
                            results.put(len(body))
                    while len(body) < length:
                        chunk = peer.recv(min(65536, length - len(body)))
                        assert chunk, 'truncated body'
                        body += chunk
                    results.put((headers, body))
                    peer.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK')
        except BaseException as exc:
            results.put(exc)
            first.set()

    def next_result():
        item = results.get(timeout=15)
        if isinstance(item, BaseException):
            raise item
        return item

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    with tempfile.TemporaryDirectory(prefix='rut-method-') as directory:
        root = Path(directory)
        source = root / 'gateway.rut'
        source.write_text(f'''upstream storage at "127.0.0.1:{origin.getsockname()[1]}"
route POST "/objects/:id" {{
    return forward(storage, load_balance: .roundRobin, set_method: "PUT")
}}
route POST "/ordinary" {{ return forward(storage, load_balance: .roundRobin) }}
route GET "/health" {{ return response(200, body: "healthy") }}
''')
        log = root / 'server.log'
        with log.open('wb') as output:
            process = subprocess.Popen([args.server, '0', str(source), '--backend', args.backend,
                                        '--shards', '1', '--no-pin', '--drain', '0', '--h2',
                                        '--access-log', str(root / 'access.log')],
                                       stdout=output, stderr=subprocess.STDOUT)
        try:
            deadline = time.monotonic() + 30
            while time.monotonic() < deadline:
                text = log.read_text(errors='replace')
                match = re.search(r'Listening on port (\d+) with', text)
                if match:
                    break
                if process.poll() is not None:
                    if args.backend == 'io_uring' and 'io_uring is unavailable' in text:
                        return 77
                    raise AssertionError(text)
                time.sleep(.02)
            else:
                raise AssertionError(log.read_text(errors='replace'))
            port = int(match[1])
            # All unsupported framing must be rejected before opening an origin
            # connection. The subsequent valid request is the accept barrier.
            for headers, body in [
                (b'', b''),
                (b'Content-Length: 0\r\nContent-Length: 0\r\n', b''),
                (b'Transfer-Encoding: chunked\r\n', b'0\r\n\r\n'),
                (b'Content-Length: 0\r\nExpect: 100-continue\r\n', b''),
                (b'Content-Length: 0\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n', b''),
            ]:
                with socket.create_connection(('127.0.0.1', port), timeout=5) as peer:
                    peer.settimeout(5)
                    peer.sendall(b'POST /objects/invalid HTTP/1.1\r\nHost: localhost\r\n' + headers + b'\r\n' + body)
                    response = peer.recv(4096)
                    assert response.startswith(b'HTTP/1.1 4'), (headers, response)
                assert results.empty(), (headers, list(results.queue))
            # A rejected H2 stream must not affect a healthy sibling stream.
            with socket.create_connection(('127.0.0.1', port), timeout=5) as peer:
                peer.settimeout(5)
                def h2_headers(method, path):
                    return (bytes([0x83 if method == 'POST' else 0x82, 0x86, 4]) + string(path)
                            + b'\x01' + string('localhost') + b'\x0f\x0d' + string('0'))
                peer.sendall(b'PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n' + frame(4, 0, 0) +
                             frame(1, 5, 1, h2_headers('POST', '/objects/h2')) +
                             frame(1, 5, 3, h2_headers('GET', '/health')))
                codes, ended = {}, set()
                def exact(n):
                    data = b''
                    while len(data) < n:
                        chunk = peer.recv(n - len(data))
                        assert chunk
                        data += chunk
                    return data
                while len(ended) < 2:
                    head = exact(9)
                    data = exact(int.from_bytes(head[:3], 'big'))
                    kind, flags = head[3:5]
                    stream = int.from_bytes(head[5:], 'big') & 0x7fffffff
                    assert kind not in (3, 7), (kind, data)
                    if kind == 4 and not flags & 1:
                        peer.sendall(frame(4, 1, 0))
                    if kind == 1 and stream in (1, 3):
                        codes[stream] = status(data)
                    if kind in (0, 1) and flags & 1 and stream in (1, 3):
                        ended.add(stream)
                assert codes == {1: 400, 3: 200}, codes
            assert results.empty()
            client = socket.create_connection(('127.0.0.1', port), timeout=10)
            client.settimeout(10)
            with client:
                client.sendall(b'POST /objects/42?a=1&a=2 HTTP/1.1\r\nHost: localhost\r\nContent-Length: 262144\r\n\r\n' + payload[:1024])
                assert first.wait(8), 'origin did not receive first body segment before remainder'
                item = results.get(timeout=1)
                if isinstance(item, BaseException):
                    raise item
                headers, prefix = item
                assert headers.startswith(b'PUT /objects/42?a=1&a=2 HTTP/1.1\r\n'), headers
                assert prefix == payload[:1024]
                proceed.set()
                offset = 1024
                while offset < len(payload):
                    end = min(offset + 4096, len(payload))
                    client.sendall(payload[offset:end])
                    assert next_result() == end
                    offset = end
                headers, body = next_result()
                assert body == payload
                reply = http.client.HTTPResponse(client)
                reply.begin()
                assert (reply.status, reply.read()) == (200, b'OK')
                client.sendall(b'POST /objects/zero HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n'
                               b'POST /ordinary HTTP/1.1\r\nHost: localhost\r\nContent-Length: 3\r\nConnection: close\r\n\r\nabc')
                for expected, body in [(b'PUT /objects/zero ', b''), (b'POST /ordinary ', b'abc')]:
                    headers, received = next_result()
                    assert headers.startswith(expected) and received == body, (headers, received)
                    reply = http.client.HTTPResponse(client)
                    reply.begin()
                    assert (reply.status, reply.read()) == (200, b'OK')
            # The origin drops the fourth transfer after receiving a prefix.
            # POST is not replayed to a second upstream connection.
            with socket.create_connection(('127.0.0.1', port), timeout=5) as peer:
                peer.settimeout(5)
                peer.sendall(b'POST /objects/drop HTTP/1.1\r\nHost: localhost\r\n'
                             b'Content-Length: 262144\r\n\r\n' + payload[:1024])
                headers, body = next_result()
                assert headers.startswith(b'PUT /objects/drop '), headers
                assert body[:1024] == payload[:1024]
                try:
                    peer.sendall(payload[1024:])
                    peer.recv(4096)
                except (BrokenPipeError, ConnectionResetError):
                    pass
            # Cancel a separate upload after the origin receives a prefix.
            peer = socket.create_connection(('127.0.0.1', port), timeout=5)
            peer.sendall(b'POST /objects/cancel HTTP/1.1\r\nHost: localhost\r\n'
                         b'Content-Length: 262144\r\n\r\n' + payload[:1024])
            headers, body = next_result()
            assert headers.startswith(b'PUT /objects/cancel ') and body[:1024] == payload[:1024]
            peer.close()
            assert next_result() == 'cancelled'
            assert not select.select([origin], [], [], 0.5)[0], 'POST was retried'
            health = http.client.HTTPConnection('127.0.0.1', port, timeout=5)
            try:
                health.request('GET', '/health')
                response = health.getresponse()
                assert (response.status, response.read()) == (200, b'healthy')
            finally:
                health.close()
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                access = (root / 'access.log').read_text(errors='replace')
                if ' POST /objects/42?a=1&a=2 ' in access:
                    break
                time.sleep(.02)
            else:
                raise AssertionError(('missing original POST access log', access))
        finally:
            proceed.set()
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)
            origin.close()
            thread.join(timeout=10)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
