#!/usr/bin/env python3
"""TLS H2 JSON unary to an independently encoded h2c gRPC fixture."""
import json
from pathlib import Path
import re
import ssl
import subprocess
import sys
import tempfile
import time

from auth_h2_fixture import frame, status, string
from test_cli_grpc_web import Client, Upstream, PATH, PREFACE, exact, field, grpc, read_frame


def proto(text):
    data = text.encode('utf-8')
    if not data:
        return b''
    n = len(data)
    length = bytes([n]) if n < 128 else bytes([(n & 127) | 128, n >> 7])
    return b'\x0a' + length + data


class JsonOrigin(Upstream):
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
                    if kind == 1 and stream not in bodies:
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
                        if body == grpc(proto('cancel')):
                            continue
                        if body == grpc(proto('denied')):
                            conn.sendall(frame(1, 5, stream, headers + field('grpc-status', '7')))
                        elif body == grpc(proto('malformed')):
                            conn.sendall(frame(1, 4, stream, headers) + frame(0, 0, stream, b'\x00\x00') +
                                         frame(1, 5, stream, field('grpc-status', '0')))
                        else:
                            answer = grpc(proto('y' * 1024 if body == grpc(proto('x' * 1024)) else 'server-response'))
                            conn.sendall(frame(1, 4, stream, headers) +
                                         frame(0, 0, stream, answer[:3]) +
                                         frame(0, 0, stream, answer[3:]) +
                                         frame(1, 5, stream, field('grpc-status', '0')))
        except (EOFError, OSError):
            pass
        except BaseException as exc:
            self.errors.append(exc)


def native_request(client, path):
    stream = client.stream
    client.stream += 2
    payload = grpc(proto('native'))
    headers = b'\x83\x87\x04' + string(path) + b'\x01' + string('localhost')
    headers += field('content-type', 'application/grpc') + field('te', 'trailers')
    headers += field('content-length', str(len(payload)))
    client.sock.sendall(frame(1, 4, stream, headers) + frame(0, 1, stream, payload))
    code, body, trailers = None, b'', False
    while True:
        kind, flags, sid, data = read_frame(client.sock)
        assert kind != 7
        if kind == 4 and not flags & 1:
            client.sock.sendall(frame(4, 1, 0))
        if kind == 0 and data:
            client.sock.sendall(frame(8, 0, 0, len(data).to_bytes(4, 'big')) +
                                frame(8, 0, sid, len(data).to_bytes(4, 'big')))
        if sid != stream:
            continue
        assert kind != 3
        if kind == 1:
            if code is None:
                code = status(data[1:] if data.startswith(b"\x20") else data)
            else:
                trailers = True
        elif kind == 0:
            body += data
        if kind in (0, 1) and flags & 1:
            return code, body, trailers


def main():
    binary, backend = sys.argv[1:]
    root = Path(__file__).resolve().parent.parent
    certs = root / 'tests/fixtures'
    upstream = JsonOrigin()
    try:
        with tempfile.TemporaryDirectory(prefix='rut-grpc-json-') as tmp:
            source = Path(tmp) / 'gateway.rut'
            source.write_text(f'upstream echo {{ host: "127.0.0.1"\n port: {upstream.port}\n protocol: .http2 }}\n'
                              f'route POST "{PATH}" {{ return forward(echo, load_balance: .roundRobin) }}\n'
                              f'route POST "{PATH}Extra" {{ return 204 }}\n'
                              f'route POST "{PATH}/health" {{ return 204 }}\n'
                              'route POST "/native.Echo/Unary" { return forward(echo, load_balance: .roundRobin) }\n')
            context = ssl.create_default_context(cafile=str(certs / 'localhost_cert.pem'))
            context.set_alpn_protocols(['h2'])
            command = [binary, '0', str(source), '--max-connections-per-shard', '128', '--backend', backend,
                       '--shards', '1', '--no-pin', '--drain', '0', '--h2', '--tls-cert',
                       str(certs / 'localhost_cert.pem'), '--tls-key', str(certs / 'localhost_key.pem')]
            for flags in (['--grpc-json-unary', '/bad?x=1'],
                          ['--grpc-json-unary', PATH, '--grpc-json-unary', PATH],
                          ['--grpc-json-unary', PATH, '--grpc-web-unary', PATH]):
                result = subprocess.run(command + flags, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=10)
                assert result.returncode != 0, (flags, result.stdout)
            log = Path(tmp) / 'log'
            with log.open('w+') as output:
                process = subprocess.Popen(command + ['--grpc-json-unary', PATH], stdout=output, stderr=output)
                try:
                    deadline = time.monotonic() + 30
                    while time.monotonic() < deadline:
                        if process.poll() is not None:
                            text = log.read_text()
                            if backend == 'io_uring' and 'io_uring is unavailable' in text:
                                return 77
                            raise RuntimeError(text)
                        match = re.search(r'Listening on port (\d+) with', log.read_text())
                        if match:
                            client = Client(int(match[1]), context)
                            break
                        time.sleep(.05)
                    else:
                        raise RuntimeError('gateway startup timeout')
                    try:
                        for text in ('hi', '', 'emoji \U0001f642', 'x' * 128):
                            body = json.dumps({'text': text}, ensure_ascii=False).encode()
                            code, data = client.request(body, 'application/json', split=True)
                            assert code == 200 and json.loads(data) == {'text': 'server-response'}, (code, data)
                            assert upstream.requests[-1] == grpc(proto(text)), upstream.requests[-1]
                        code, data = client.request(b'{"text":"denied"}', 'application/json')
                        assert code == 403 and json.loads(data), (code, data)
                        code, data = client.request(b'{"text":"malformed"}', 'application/json')
                        assert code == 502 and json.loads(data), (code, data)
                        count = len(upstream.requests)
                        for body in (b'{}', b'{"text":null}', b'{"text":"a","text":"b"}', b'{"text":"a","extra":1}', b'[]', b'{"text":"a"}x'):
                            assert client.request(body, 'application/json')[0] == 400, body
                        assert client.request(b'{"text":"ok"}', 'text/plain')[0] == 415
                        assert client.request(b'{"text":"ok"}', 'application/json', path=PATH+'?x=1')[0] >= 400
                        assert client.request(b'{"text":"ok"}', 'application/json', path=PATH+'/')[0] >= 400
                        assert client.request(b'{"text":"ok"}', 'application/json', path=PATH+'Extra')[0] == 204
                        assert client.request(b'{"text":"ok"}', 'application/json', path=PATH+'/health')[0] == 204
                        assert client.request(b'{"text":"ok"}', 'application/json', extra=[('grpc-timeout','1S')])[0] >= 400
                        assert client.request(b'x' * 4097, 'application/json')[0] == 413
                        assert len(upstream.requests) == count
                        code, body, trailers = native_request(client, '/native.Echo/Unary')
                        assert code == 200 and body == grpc(proto('server-response')) and trailers
                        assert upstream.requests[-1] == grpc(proto('native'))
                        client.request(b'{"text":"cancel"}', 'application/json', cancel=True)
                        # Cross the initial H2 connection window in both directions.
                        for _ in range(70):
                            value = 'x' * 1024
                            body = json.dumps({'text': value}).encode()
                            code, data = client.request(body, 'application/json')
                            assert code == 200 and json.loads(data) == {'text': 'y' * 1024}, (code, data)
                            assert upstream.requests[-1] == grpc(proto(value))
                    finally:
                        client.close()
                finally:
                    process.terminate()
                    try: process.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait()
            # Without the JSON option, JSON is rejected while native gRPC remains available.
            with log.open('w+') as output:
                process = subprocess.Popen(command, stdout=output, stderr=output)
                try:
                    deadline = time.monotonic() + 30
                    while time.monotonic() < deadline:
                        if process.poll() is not None:
                            raise RuntimeError(log.read_text())
                        match = re.search(r'Listening on port (\d+) with', log.read_text())
                        if match:
                            client = Client(int(match[1]), context)
                            break
                        time.sleep(.05)
                    else:
                        raise RuntimeError('gateway startup timeout')
                    try:
                        count = len(upstream.requests)
                        assert client.request(b'{"text":"ok"}', 'application/json')[0] >= 400
                        assert len(upstream.requests) == count
                        code, body, trailers = native_request(client, PATH)
                        assert code == 200 and body == grpc(proto('server-response')) and trailers
                        assert upstream.requests[-1] == grpc(proto('native'))
                    finally:
                        client.close()
                finally:
                    process.terminate()
                    try: process.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait()
    finally:
        upstream.close()
    return 0


if __name__ == '__main__':
    sys.exit(main())
