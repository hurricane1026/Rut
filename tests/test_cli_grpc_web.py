#!/usr/bin/env python3
"""Exercise the binary unary bridge with stdlib-only HTTP/2 peers."""
from pathlib import Path
import socket
import re
import ssl
import subprocess
import sys
import tempfile
import threading
import time

from auth_h2_fixture import frame, status, string

PREFACE = b'PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n'
PATH = '/example.Echo/Unary'


def exact(sock, n):
    data = b''
    while len(data) < n:
        part = sock.recv(n - len(data))
        if not part:
            raise EOFError('HTTP/2 connection closed')
        data += part
    return data


def read_frame(sock):
    header = exact(sock, 9)
    return header[3], header[4], int.from_bytes(header[5:], 'big') & 0x7fffffff, exact(sock, int.from_bytes(header[:3], 'big'))


def field(name, value):
    return b'\x00' + string(name) + string(value)


def grpc(data):
    return b'\x00' + len(data).to_bytes(4, 'big') + data


class Upstream:
    def __init__(self):
        self.listener = socket.socket()
        self.listener.bind(('127.0.0.1', 0))
        self.listener.listen(16)
        self.listener.settimeout(.2)
        self.port = self.listener.getsockname()[1]
        self.stop = threading.Event()
        self.requests = []
        self.errors = []
        self.thread = threading.Thread(target=self.accept, daemon=True)
        self.thread.start()

    def accept(self):
        while not self.stop.is_set():
            try:
                conn, _ = self.listener.accept()
                threading.Thread(target=self.serve, args=(conn,), daemon=True).start()
            except socket.timeout:
                continue
            except OSError:
                return

    def serve(self, conn):
        try:
            with conn:
                conn.settimeout(10)
                assert exact(conn, len(PREFACE)) == PREFACE
                conn.sendall(frame(4, 0, 0))
                bodies = {}
                while not self.stop.is_set():
                    kind, flags, stream, payload = read_frame(conn)
                    if kind == 4 and not flags & 1:
                        conn.sendall(frame(4, 1, 0))
                    if kind == 1:
                        bodies[stream] = b''
                    if kind == 0 and stream in bodies:
                        bodies[stream] += payload
                        if payload:
                            conn.sendall(frame(8, 0, 0, len(payload).to_bytes(4, 'big')) +
                                         frame(8, 0, stream, len(payload).to_bytes(4, 'big')))
                    if kind in (0, 1) and flags & 1 and stream in bodies:
                        body = bodies.pop(stream)
                        self.requests.append(body)
                        headers = b'\x88' + field('content-type', 'application/grpc+proto')
                        if body == grpc(b'encoding'):
                            conn.sendall(frame(1, 4, stream, headers + field('grpc-encoding', 'identity') + field('grpc-encoding', 'identity')) + frame(0, 0, stream, grpc(b'x')) + frame(1, 5, stream, field('grpc-status', '0')))
                        elif body == grpc(b'goaway'):
                            conn.sendall(frame(1, 4, stream, headers) + frame(0, 0, stream, body) + frame(1, 5, stream, field('grpc-status', '0')) + frame(7, 0, 0, stream.to_bytes(4, 'big') + b'\x00\x00\x00\x00'))
                            return
                        elif body == grpc(b'error'):
                            conn.sendall(frame(1, 5, stream, headers + field('grpc-status', '7') + field('grpc-message', 'denied')))
                        elif body == grpc(b'bad'):
                            conn.sendall(frame(1, 4, stream, headers) + frame(0, 0, stream, b'\x00\x00') +
                                         frame(1, 5, stream, field('grpc-status', '0')))
                        elif body == grpc(b'cancel'):
                            pass
                        else:
                            conn.sendall(frame(1, 4, stream, headers) + frame(0, 0, stream, body) +
                                         frame(1, 5, stream, field('grpc-status', '0')))
        except (EOFError, OSError):
            pass
        except BaseException as exc:
            self.errors.append(exc)

    def close(self):
        self.stop.set()
        self.listener.close()
        self.thread.join(2)
        assert not self.errors, self.errors


class Client:
    def __init__(self, port, context):
        self.sock = context.wrap_socket(socket.create_connection(('127.0.0.1', port), timeout=8), server_hostname='localhost')
        assert self.sock.selected_alpn_protocol() == 'h2'
        self.sock.sendall(PREFACE + frame(4, 0, 0, b'\x00\x01\x00\x00\x00\x00'))
        self.stream = 1

    def request(self, body, content_type='application/grpc-web+proto', path=PATH, cancel=False, extra=(), length=True, trailers=False, split=False):
        stream = self.stream
        self.stream += 2
        headers = b'\x83\x87\x04' + string(path) + b'\x01' + string('localhost')
        headers += field('content-type', content_type)
        if length:
            headers += field('content-length', str(len(body)))
        for name, value in extra:
            headers += field(name, value)
        data = frame(0, 0, stream, body[:2]) + frame(0, 0 if trailers else 1, stream, body[2:]) if split else frame(0, 0 if trailers else 1, stream, body)
        if trailers:
            data += frame(1, 5, stream, field('x-trailer', 'value'))
        self.sock.sendall(frame(1, 4, stream, headers) + data)
        if cancel:
            self.sock.sendall(frame(3, 0, stream, (8).to_bytes(4, 'big')))
            return None
        code, output = None, b''
        while True:
            kind, flags, sid, payload = read_frame(self.sock)
            assert kind != 7, ('GOAWAY', payload)
            if kind == 4 and not flags & 1:
                self.sock.sendall(frame(4, 1, 0))
            if kind == 0 and payload:
                self.sock.sendall(frame(8, 0, 0, len(payload).to_bytes(4, 'big')) +
                                  frame(8, 0, sid, len(payload).to_bytes(4, 'big')))
            if sid != stream:
                continue
            assert kind != 3, ('RST_STREAM', payload)
            if kind == 1:
                code = status(payload[1:] if payload.startswith(b"\x20") else payload)
            if kind == 0:
                output += payload
            if kind in (0, 1) and flags & 1:
                return code, output

    def cancel_partial_upload(self):
        stream = self.stream
        self.stream += 2
        body = grpc(b'x')
        headers = b'\x83\x87\x04' + string(PATH) + b'\x01' + string('localhost')
        headers += field('content-type', 'application/grpc-web+proto')
        headers += field('content-length', str(len(body)))
        self.sock.sendall(frame(1, 4, stream, headers) + frame(0, 0, stream, body[:3]))
        self.sock.sendall(frame(3, 0, stream, (8).to_bytes(4, 'big')))

    def close(self):
        self.sock.close()


def main():
    binary, backend = sys.argv[1:]
    root = Path(__file__).resolve().parent.parent
    certs = root / 'tests/fixtures'
    upstream = Upstream()
    with tempfile.TemporaryDirectory(prefix='rut-grpc-web-') as tmp:
        source = Path(tmp) / 'main.rut'
        source.write_text(f'upstream echo {{\n host: "127.0.0.1"\n port: {upstream.port}\n protocol: .http2\n}}\nroute POST "{PATH}" {{ return forward(echo, load_balance: .roundRobin) }}\nroute POST "/large" {{ return 200 }}\n')
        context = ssl.create_default_context(cafile=str(certs / 'localhost_cert.pem'))
        context.set_alpn_protocols(['h2'])
        command = [binary, '0', str(source), '--max-connections-per-shard', '128', '--backend', backend, '--shards', '1', '--no-pin', '--drain', '0', '--h2', '--tls-cert', str(certs / 'localhost_cert.pem'), '--tls-key', str(certs / 'localhost_key.pem')]
        # Reject malformed paths and repeated switches before opening a listener.
        for extra in ([PATH, '--grpc-web-unary', PATH], ['/bad?query'], ['/missingmethod']):
            result = subprocess.run(command + ['--grpc-web-unary'] + extra,
                                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=10)
            assert result.returncode != 0, (extra, result.stdout)
        log_path = Path(tmp) / 'log'
        try:
            with log_path.open('w+') as log:
                process = subprocess.Popen(command + ['--grpc-web-unary', PATH], stdout=log, stderr=log)
                try:
                    deadline = time.monotonic() + 30
                    while time.monotonic() < deadline:
                        if process.poll() is not None:
                            log.seek(0)
                            output = log.read()
                            if backend == 'io_uring' and 'io_uring is unavailable' in output:
                                return 77
                            raise RuntimeError(output)
                        match = re.search(rb'Listening on port ([0-9]+) with', log_path.read_bytes())
                        if match:
                            client = Client(int(match[1]), context)
                            break
                        time.sleep(.05)
                    else:
                        raise RuntimeError('gateway startup timeout')
                    try:
                        body = grpc(b'\x00\xffbinary')
                        assert client.request(body) == (200, body + b'\x80\x00\x00\x00\x0egrpc-status: 0')
                        assert client.request(grpc(b'error')) == (200, b'\x80\x00\x00\x00\x24grpc-status: 7\r\ngrpc-message: denied')
                        code, result = client.request(grpc(b'bad'))
                        assert code == 200 and result.endswith(b'grpc-status: 13'), (code, result)
                        code, result = client.request(grpc(b'encoding'))
                        assert code == 200 and result.endswith(b'grpc-status: 13'), (code, result)
                        count = len(upstream.requests)
                        assert client.request(b'bad')[0] == 400
                        assert client.request(grpc(b'x'), 'application/grpc-web-text')[0] == 415
                        assert client.request(grpc(b'x'), path='/unknown')[0] == 415
                        assert client.request(grpc(b'x'), path=PATH + '?x=1')[0] == 415
                        assert client.request(grpc(b'x'), extra=[('content-type', 'application/grpc+proto')])[0] >= 400
                        assert client.request(grpc(b'x'), extra=[('grpc-timeout', '1S')])[0] >= 400
                        assert client.request(grpc(b'x'), trailers=True)[0] >= 400
                        assert client.request(grpc(b'x' * 4097))[0] == 413
                        assert len(upstream.requests) == count
                        assert client.request(grpc(b'fragment'), length=False, split=True) == (200, grpc(b'fragment') + b'\x80\x00\x00\x00\x0egrpc-status: 0')
                        assert client.request(grpc(b'x' * 4096))[0] == 200
                        client.request(grpc(b'cancel'), cancel=True)
                        client.cancel_partial_upload()
                        assert client.request(b'x' * 5000,
                                              content_type='application/octet-stream',
                                              path='/large')[0] == 200
                        # Both directions exceed the initial connection window on one TLS connection.
                        large = grpc(b'x' * 1024)
                        for _ in range(70):
                            code, result = client.request(large)
                            assert code == 200 and result == large + b'\x80\x00\x00\x00\x0egrpc-status: 0', (code, result[:32])
                        code, result = client.request(grpc(b'goaway'))
                        assert code == 200 and result == grpc(b'goaway') + b'\x80\x00\x00\x00\x0egrpc-status: 0', (code, result)
                    finally:
                        client.close()
                finally:
                    process.terminate()
                    try:
                        process.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait()
            with log_path.open('w+') as log:
                process = subprocess.Popen(command, stdout=log, stderr=log)
                try:
                    deadline = time.monotonic() + 30
                    while time.monotonic() < deadline:
                        if process.poll() is not None:
                            raise RuntimeError(log_path.read_text())
                        match = re.search(rb'Listening on port ([0-9]+) with', log_path.read_bytes())
                        if match:
                            client = Client(int(match[1]), context)
                            break
                        time.sleep(.05)
                    else:
                        raise RuntimeError('gateway startup timeout')
                    try:
                        count = len(upstream.requests)
                        assert client.request(grpc(b'disabled'))[0] >= 400
                        assert len(upstream.requests) == count
                    finally:
                        client.close()
                finally:
                    process.terminate()
                    process.wait(timeout=5)
        finally:
            upstream.close()
    return 0


if __name__ == '__main__':
    sys.exit(main())
