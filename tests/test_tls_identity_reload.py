#!/usr/bin/env python3
"""Exercise TLS identity reload over live connections."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import http.client
import os
from pathlib import Path
import signal
import socket
import ssl
import subprocess
import tempfile
import time

from auth_h2_fixture import frame, status, string
from test_consumer_registry import consumer, credential
from test_tls_identity_file import check_log, context, free_port, verify
from test_cli_access_log_host import known_io_uring_environment_failure


def replace(root, data, mode=0o600):
    temporary = root / 'next.pem'
    temporary.write_bytes(data)
    temporary.chmod(mode)
    temporary.replace(root / 'identity.pem')


def wait_log(proc, log, token, count):
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        data = log.read_bytes()
        check_log(data)
        if data.count(token) >= count:
            return
        if proc.poll() is not None:
            if token == b'Listening on port' and proc.returncode == 1 and known_io_uring_environment_failure(data.decode(errors='replace')):
                raise SystemExit(77)
            raise AssertionError('gateway exited')
        time.sleep(.025)
    raise AssertionError('reload confirmation timed out')


def h1(sock):
    sock.sendall(b'GET / HTTP/1.1\r\nHost: localhost\r\n\r\n')
    response = http.client.HTTPResponse(sock)
    response.begin()
    assert response.status == 200
    response.read()


def h2_stream(sock, stream):
    headers = b'\x82\x86\x04' + string('/') + b'\x01' + string('localhost')
    sock.sendall(frame(1, 5, stream, headers))
    def exact(length):
        data = b''
        while len(data) < length:
            part = sock.recv(length - len(data))
            assert part, 'HTTP/2 connection closed early'
            data += part
        return data
    code = None
    for _ in range(40):
        header = exact(9)
        payload = exact(int.from_bytes(header[:3], 'big'))
        kind, flags = header[3:5]
        incoming = int.from_bytes(header[5:], 'big') & 0x7fffffff
        assert kind not in (3, 7), (kind, payload)
        if kind == 4 and not flags & 1:
            sock.sendall(frame(4, 1, 0))
        if incoming == stream and kind == 1:
            assert flags & 4 and not flags & (8 | 32)
            code = status(payload)
        if incoming == stream and kind in (0, 1) and flags & 1:
            assert code == 200
            return
    raise AssertionError('HTTP/2 response did not finish')


def open_h2(root, port):
    raw = socket.create_connection(('127.0.0.1', port), timeout=5)
    try:
        sock = context(root, 'h2').wrap_socket(raw, server_hostname='localhost')
    except BaseException:
        raw.close()
        raise
    assert sock.selected_alpn_protocol() == 'h2'
    sock.sendall(b'PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n' + frame(4, 0, 0))
    return sock


def session_context(root, version):
    ctx = context(root, 'http/1.1')
    ctx.minimum_version = ctx.maximum_version = version
    return ctx


def session_connect(ctx, port, session=None):
    raw = socket.create_connection(('127.0.0.1', port), timeout=5)
    try:
        return ctx.wrap_socket(raw, server_hostname='localhost', session=session)
    except BaseException:
        raw.close()
        raise


def registry_replace(root, config):
    candidate = root / 'next-registry.json'
    candidate.write_text(json.dumps(config))
    candidate.chmod(0o600)
    candidate.replace(root / 'registry.json')


def tls_status(root, port, token):
    ctx = context(root, 'http/1.1')
    with session_connect(ctx, port) as sock:
        sock.sendall(('GET /private HTTP/1.1\r\nHost: localhost\r\n'
                      'Authorization: Bearer ' + token + '\r\nConnection: close\r\n\r\n').encode())
        response = http.client.HTTPResponse(sock)
        response.begin()
        result = response.status, response.read()
        return result


def verify_certificate(root, port, name):
    expected = ssl.PEM_cert_to_DER_cert((root / name).read_text())
    with session_connect(context(root, 'http/1.1'), port) as sock:
        assert sock.getpeercert(binary_form=True) == expected
        assert sock.selected_alpn_protocol() == 'http/1.1'


def consumer_coexistence(args, root, first, second):
    initial = dict(version=1, consumers=[consumer('alice', groups=['staff'])],
                   credentials=[credential('current', 'alice', 'bearer', 'reload-secret')])
    disabled = dict(initial, consumers=[consumer('alice', enabled=False)])
    registry_replace(root, initial)
    replace(root, first)
    port = free_port()
    source = Path(__file__).resolve().parent.parent / 'examples/consumer-registry-auth.rut'
    program = root / 'consumer.rut'
    program.write_text(source.read_text().replace('listen :8080', ''))
    log = root / 'consumer.log'
    with log.open('wb') as output:
        proc = subprocess.Popen([args.server, str(port), str(program), '--backend', args.backend, '--no-pin',
                                 '--shards', '2', '--drain', '0', '--tls-identity-file',
                                 str(root / 'identity.pem'), '--consumer-registry-file',
                                 str(root / 'registry.json')], env=dict(os.environ, AUTH_REGISTRY='@live'),
                                stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.STDOUT)
    active, rejected = b'Consumer registry active on all shards', b'Consumer registry reload rejected'
    complete, failed = b'TLS identity reload: complete', b'TLS identity reload: failed'
    try:
        wait_log(proc, log, b'Listening on port', 1)
        wait_log(proc, log, active, 1)
        assert tls_status(root, port, 'reload-secret') == (200, b'alice')
        # An invalid Consumer must not block a valid identity update.
        registry_replace(root, dict(initial, credentials=initial['credentials'] * 2))
        replace(root, second)
        proc.send_signal(signal.SIGHUP)
        wait_log(proc, log, rejected, 1)
        wait_log(proc, log, complete, 1)
        verify_certificate(root, port, 'second.pem')
        assert tls_status(root, port, 'reload-secret') == (200, b'alice')
        # An invalid identity must not block a valid Consumer update.
        registry_replace(root, disabled)
        replace(root, b'K136_SECRET_MARKER')
        proc.send_signal(signal.SIGHUP)
        wait_log(proc, log, failed, 1)
        wait_log(proc, log, active, 2)
        verify_certificate(root, port, 'second.pem')
        assert tls_status(root, port, 'reload-secret')[0] == 401
        registry_replace(root, initial)
        replace(root, first)
        proc.send_signal(signal.SIGHUP)
        wait_log(proc, log, complete, 2)
        wait_log(proc, log, active, 3)
        verify_certificate(root, port, 'first.pem')
        assert tls_status(root, port, 'reload-secret') == (200, b'alice')
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)
            raise AssertionError('Consumer/TLS gateway failed to stop')
        assert proc.returncode == 0, proc.returncode
        data = log.read_bytes()
        check_log(data)
        assert b'reload-secret' not in data


def exercise(args):
    with tempfile.TemporaryDirectory(prefix='rut-tls-reload-') as tmp:
        root = Path(tmp)
        subprocess.run([args.helper, str(root)], check=True, timeout=15)
        (root / 'routes.rut').write_text('route "/" { return 200 }\n')
        first = (root / 'first.pem').read_bytes() + (root / 'first-key.pem').read_bytes()
        second = (root / 'second.pem').read_bytes() + (root / 'second-key.pem').read_bytes()
        replace(root, first)
        port = free_port()
        log = root / 'server.log'
        with log.open('wb') as output:
            proc = subprocess.Popen([args.server, str(port), str(root / 'routes.rut'), '--backend',
                                     args.backend, '--no-pin', '--shards', '2', '--drain', '0',
                                     '--h2', '--tls-identity-file', str(root / 'identity.pem')],
                                    stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.STDOUT)
        try:
            wait_log(proc, log, b'Listening on port', 1)
            verify(args, root, port, 'first.pem')
            sessions = []
            for version in (ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3):
                ctx = session_context(root, version)
                with session_connect(ctx, port) as sock:
                    assert sock.version() == ('TLSv1.2' if version == ssl.TLSVersion.TLSv1_2 else 'TLSv1.3')
                    h1(sock)
                    session = sock.session
                    assert not session.has_ticket
                    sessions.append((ctx, session))
            old_h2 = open_h2(root, port)
            h2_stream(old_h2, 1)
            raw = socket.create_connection(('127.0.0.1', port), timeout=5)
            with context(root, 'http/1.1').wrap_socket(raw, server_hostname='localhost') as old:
                h1(old)
                completed = 0
                failed = 0
                for contents, cert in ((second, 'second.pem'), (first, 'first.pem')):
                    replace(root, contents)
                    proc.send_signal(signal.SIGHUP)
                    completed += 1
                    wait_log(proc, log, b'TLS identity reload: complete', completed)
                    verify(args, root, port, cert)
                    h1(old)
                    h2_stream(old_h2, 2 * completed + 1)
                for contents, mode in ((b'K136_SECRET_MARKER', 0o600), (second, 0o644),
                                       ((root / 'expired.pem').read_bytes() + (root / 'first-key.pem').read_bytes(), 0o600),
                                       ((root / 'first.pem').read_bytes() + (root / 'second-key.pem').read_bytes(), 0o600)):
                    replace(root, contents, mode)
                    proc.send_signal(signal.SIGHUP)
                    failed += 1
                    wait_log(proc, log, b'TLS identity reload: failed', failed)
                    verify(args, root, port, 'first.pem')
                replace(root, second)
                proc.send_signal(signal.SIGHUP)
                wait_log(proc, log, b'TLS identity reload: complete', completed + 1)
                verify(args, root, port, 'second.pem')
                h1(old)
                h2_stream(old_h2, 7)
                old_h2.close()
                for ctx, session in sessions:
                    with session_connect(ctx, port, session) as sock:
                        assert not sock.session_reused
                        h1(sock)
                        assert not sock.session.has_ticket

                # Handshakes race several completed publications; each must serve a valid identity.
                certificates = {ssl.PEM_cert_to_DER_cert((root / name).read_text())
                                for name in ('first.pem', 'second.pem')}
                def handshakes():
                    for _ in range(15):
                        with session_connect(context(root, 'http/1.1'), port) as sock:
                            assert sock.getpeercert(binary_form=True) in certificates
                            h1(sock)
                with ThreadPoolExecutor(max_workers=4) as pool:
                    readers = [pool.submit(handshakes) for _ in range(4)]
                    for index, contents in enumerate((first, second, first, second), start=4):
                        replace(root, contents)
                        proc.send_signal(signal.SIGHUP)
                        wait_log(proc, log, b'TLS identity reload: complete', index)
                    for reader in readers:
                        reader.result()
                verify(args, root, port, 'second.pem')
                # Coalesced HUPs must still read the final replacement and stop cleanly.
                replace(root, first)
                for _ in range(8):
                    proc.send_signal(signal.SIGHUP)
                wait_log(proc, log, b'TLS identity reload: complete', 8)
                verify(args, root, port, 'first.pem')
                replace(root, second)
                proc.send_signal(signal.SIGHUP)
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
                raise AssertionError('gateway failed to stop during reload')
            assert proc.returncode == 0, proc.returncode
            check_log(log.read_bytes())
        consumer_coexistence(args, root, first, second)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--server', required=True)
    parser.add_argument('--helper', required=True)
    parser.add_argument('--backend', required=True, choices=('epoll', 'io_uring'))
    exercise(parser.parse_args())
