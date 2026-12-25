#!/usr/bin/env python3
"""Fixed TCP proxy passes end-to-end TLS without terminating it."""
from pathlib import Path
import re
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time

FIXTURES = Path(__file__).resolve().parent / 'fixtures'
CERT = FIXTURES / 'localhost_cert.pem'
KEY = FIXTURES / 'localhost_key.pem'
DER = ssl.PEM_cert_to_DER_cert(CERT.read_text())
REQUEST_BODY = bytes(range(256)) * 100
RESPONSE_BODY = bytes(reversed(range(256))) * 100
REQUEST = (b'POST /echo HTTP/1.1\r\nHost: localhost\r\nContent-Length: ' +
           str(len(REQUEST_BODY)).encode() + b'\r\n\r\n' + REQUEST_BODY)
RESPONSE = (b'HTTP/1.1 200 OK\r\nContent-Length: ' + str(len(RESPONSE_BODY)).encode() +
            b'\r\n\r\n' + RESPONSE_BODY)


def exact(sock, length):
    data = bytearray()
    while len(data) < length:
        part = sock.recv(length - len(data))
        assert part, f'EOF at {len(data)} of {length}'
        data.extend(part)
    return bytes(data)


def run_case(binary, backend, version, mtls, alpn, negative):
    origin = socket.socket()
    origin.bind(('127.0.0.1', 0))
    origin.listen(4)
    origin.settimeout(10)
    names, errors, observations = [], [], []
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.minimum_version = server.maximum_version = version
    server.load_cert_chain(CERT, KEY)
    server.set_alpn_protocols([alpn])
    server.set_servername_callback(lambda _sock, name, _ctx: names.append(name))
    if mtls:
        server.load_verify_locations(cafile=str(CERT))
        server.verify_mode = ssl.CERT_REQUIRED

    def serve():
        try:
            for index in range(2 if negative else 1):
                raw, _ = origin.accept()
                raw.settimeout(8)
                bad = bool(negative and index == 0)
                try:
                    with server.wrap_socket(raw, server_side=True) as stream:
                        if bad:
                            try:
                                got = stream.recv(1)
                            except (ssl.SSLError, ConnectionError):
                                got = b''
                            assert not got, ('negative sent application data', got)
                            observations.append('rejected')
                            continue
                        assert stream.version() == ('TLSv1.2' if version == ssl.TLSVersion.TLSv1_2 else 'TLSv1.3')
                        assert stream.selected_alpn_protocol() == alpn
                        if mtls:
                            assert stream.getpeercert(binary_form=True) == DER
                        if alpn == 'http/1.1':
                            assert exact(stream, len(REQUEST)) == REQUEST
                            stream.sendall(RESPONSE)
                        raw_after = stream.unwrap()
                        raw_after.close()
                        observations.append('ok')
                except (ssl.SSLError, ConnectionError) as exc:
                    if bad:
                        observations.append('rejected')
                    else:
                        raise exc
        except BaseException as exc:
            errors.append(exc)

    worker = threading.Thread(target=serve, daemon=True)
    worker.start()
    try:
        with tempfile.TemporaryDirectory(prefix='rut-tls-pass-') as tmp:
            log_path = Path(tmp) / 'proxy.log'
            with log_path.open('w+') as log:
                proc = subprocess.Popen([binary, '--tcp-proxy', '127.0.0.1:0',
                                         f'127.0.0.1:{origin.getsockname()[1]}',
                                         '--backend', backend], stdout=log, stderr=log)
                unavailable = False
                try:
                    deadline = time.monotonic() + 20
                    while time.monotonic() < deadline:
                        text = log_path.read_text()
                        if proc.poll() is not None:
                            if backend == 'io_uring' and 'io_uring is unavailable' in text:
                                unavailable = True
                                return 77
                            raise AssertionError(text)
                        match = re.search(r'TCP proxy listening on 127\.0\.0\.1:(\d+)', text)
                        if match and f'Backend: {backend}' in text:
                            port = int(match[1])
                            break
                        time.sleep(.025)
                    else:
                        raise AssertionError('proxy startup timeout: ' + log_path.read_text())

                    def client(bad):
                        ctx = ssl.create_default_context(cafile=str(CERT))
                        ctx.minimum_version = ctx.maximum_version = version
                        ctx.set_alpn_protocols([alpn])
                        if mtls and not (bad and negative == 'missing-client'):
                            ctx.load_cert_chain(CERT, KEY)
                        name = 'wrong.example' if bad and negative == 'wrong-name' else 'localhost'
                        raw = socket.create_connection(('127.0.0.1', port), timeout=8)
                        try:
                            with ctx.wrap_socket(raw, server_hostname=name) as stream:
                                if bad:
                                    # TLS 1.3 can report missing client cert only on read.
                                    stream.recv(1)
                                    raise AssertionError('negative TLS handshake accepted')
                                assert stream.selected_alpn_protocol() == alpn
                                assert stream.getpeercert(binary_form=True) == DER
                                if alpn == 'http/1.1':
                                    stream.sendall(REQUEST)
                                    assert exact(stream, len(RESPONSE)) == RESPONSE
                                raw_after = stream.unwrap()
                                raw_after.close()
                        except ssl.SSLCertVerificationError:
                            if not (bad and negative == 'wrong-name'):
                                raise
                        except (ssl.SSLError, ConnectionResetError):
                            if not (bad and negative == 'missing-client'):
                                raise
                        finally:
                            raw.close()

                    if negative:
                        client(True)
                    client(False)
                    worker.join(timeout=10)
                    assert not worker.is_alive(), 'origin did not finish'
                    assert not errors, errors
                    assert observations == (['rejected', 'ok'] if negative else ['ok']), observations
                    assert names[-1] == 'localhost', names
                    if negative == 'wrong-name':
                        assert names[0] == 'wrong.example', names
                finally:
                    proc.terminate()
                    try:
                        proc.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait(timeout=5)
                        raise AssertionError('proxy failed to stop')
                    if not unavailable:
                        assert proc.returncode == 0, log_path.read_text()
    finally:
        origin.close()
        worker.join(timeout=10)


def main():
    binary, backend = sys.argv[1:]
    for version in (ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3):
        for mtls in (False, True):
            result = run_case(binary, backend, version, mtls, 'http/1.1', None)
            if result == 77:
                return 77
        run_case(binary, backend, version, False, 'http/1.1', 'wrong-name')
        run_case(binary, backend, version, True, 'http/1.1', 'missing-client')
    run_case(binary, backend, ssl.TLSVersion.TLSv1_3, False, 'h2', None)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
