#!/usr/bin/env python3
"""Pinned-OpenSSL CRLs, native mTLS identity and TLS1.2/1.3 H1/H2 boundaries."""
import argparse
from contextlib import contextmanager
import hashlib
import http.client
import http.server
import json
import os
from pathlib import Path
import shutil
import signal
import socket
import ssl
import subprocess
import tempfile
import threading
import time

from auth_h2_fixture import request as h2_request
from auth_h2_fixture import frame, status, string


class HeldH2:
    def __init__(self, port, ctx):
        raw = socket.create_connection(('127.0.0.1', port), timeout=5)
        self.conn = ctx.wrap_socket(raw, server_hostname='localhost')
        assert self.conn.selected_alpn_protocol() == 'h2'
        self.conn.sendall(b'PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n' + frame(4, 0, 0))
        self.stream = 1

    def start(self, path="/private"):
        stream = self.stream
        self.stream += 2
        headers = b'\x82\x86\x04' + string(path) + b'\x01' + string('localhost')
        self.conn.sendall(frame(1, 5, stream, headers))
        return stream

    def request(self, path='/private'):
        return self.finish(self.start(path))

    def finish(self, stream):
        code, body = None, b''

        def exact(n):
            result = b''
            while len(result) < n:
                chunk = self.conn.recv(n - len(result))
                assert chunk, 'HTTP/2 response closed early'
                result += chunk
            return result

        for _ in range(40):
            header = exact(9)
            payload = exact(int.from_bytes(header[:3], 'big'))
            kind, flags = header[3:5]
            current = int.from_bytes(header[5:], 'big') & 0x7fffffff
            assert kind not in (3, 7), (kind, payload)
            if kind == 4 and not flags & 1:
                self.conn.sendall(frame(4, 1, 0))
            if current == stream and kind == 1:
                code = status(payload)
            if current == stream and kind == 0:
                body += payload
            if current == stream and kind in (0, 1) and flags & 1:
                return code, body
        raise AssertionError('HTTP/2 response did not finish')

    def close(self):
        self.conn.close()


def context(args, root, name, version, h2=False):
    ctx = ssl.create_default_context(cafile=str(Path(args.testdata) / 'localhost_cert.pem'))
    ctx.minimum_version = ctx.maximum_version = version
    ctx.set_alpn_protocols(['h2' if h2 else 'http/1.1'])
    if name is not None:
        ctx.load_cert_chain(str(root / name), str(Path(args.testdata) / 'localhost_key.pem'))
    return ctx


def base_command(args, source, port):
    certs = Path(args.testdata)
    return [args.server, str(port), str(source), '--backend', args.backend,
            '--no-pin', '--shards', '2', '--drain', '0', '--h2',
            '--tls-cert', str(certs / 'localhost_cert.pem'), '--tls-key', str(certs / 'localhost_key.pem'),
            '--tls-client-ca', str(certs / 'localhost_cert.pem')]


@contextmanager
def gateway(args, root, crl, keep_file=False, strict_issuer=False, reload=False, barrier_port=None):
    folder = root / str(time.monotonic_ns())
    folder.mkdir()
    original = Path(args.source).resolve()
    (folder / 'middleware').mkdir()
    for name in ('auth.rut', 'mtls.rut'):
        shutil.copyfile(original.parent / 'middleware' / name, folder / 'middleware' / name)
    source = folder / 'auth.rut'
    live_route = """
route GET "/live" {
    guard let identity = consumerAuthenticateMtls("@live") else { return 401 }
    guard let id = json.string(json.get(identity, "/consumerId").or(identity)) else { return 503 }
    return response(200, body: id)
}
"""
    hold_route = """
route GET "/held" {
    guard let identity = consumerAuthenticateMtls("@live") else { return 401 }
    guard let id = json.string(json.get(identity, "/consumerId").or(identity)) else { return 503 }
    guard let request = json.parse("{\\"method\\":\\"GET\\"}") else { return 503 }
    let pending = httpCall(env("HOLD_ENDPOINT"), request, 10000)
    guard let reply = pending else { return 503 }
    return response(200, body: id)
}
"""
    source.write_text(original.read_text() + (live_route if reload else '') +
                      (hold_route if barrier_port is not None else ''))
    snapshot = folder / 'clients.crl'
    shutil.copyfile(root / crl, snapshot)
    registry = folder / 'consumers.json'
    if reload:
        registry.write_text('{"version":1,"consumers":[],"credentials":[]}')
        registry.chmod(0o600)
    with socket.socket() as probe:
        probe.bind(('127.0.0.1', 0))
        port = probe.getsockname()[1]
    def pin(name):
        return hashlib.sha256(ssl.PEM_cert_to_DER_cert((root / name).read_text())).hexdigest()
    env = dict(os.environ, MTLS_FIRST_CONSUMER='alice', MTLS_SECOND_CONSUMER='bob',
               MTLS_FIRST_PIN=pin('first.pem'), MTLS_SECOND_PIN=pin('second.pem'),
               MTLS_FIRST_ID='alice-cert', MTLS_SECOND_ID='bob-cert')
    if barrier_port is not None:
        env['HOLD_ENDPOINT'] = json.dumps(dict(address='127.0.0.1', port=barrier_port,
            serverName='localhost', caFile=str(Path(args.testdata).resolve() / 'localhost_cert.pem'),
            path='/held'))
    log = folder / 'gateway.log'
    command = base_command(args, source, port)
    if reload:
        for option in ('--tls-cert', '--tls-key', '--tls-client-ca'):
            index = command.index(option) + 1
            copy = folder / (option[2:] + '.pem')
            shutil.copyfile(command[index], copy)
            command[index] = str(copy)
    with log.open('w') as out:
        process = subprocess.Popen(command + ['--tls-client-crl', str(snapshot)] +
                                   (['--tls-client-crl-verify-issuer'] if strict_issuer else []) +
                                   (['--tls-client-crl-reload', '--consumer-registry-file', str(registry)]
                                    if reload else []),
                                   env=env, stdout=out, stderr=subprocess.STDOUT)
    try:
        deadline = time.monotonic() + 60
        while True:
            if process.poll() is not None:
                if args.backend == 'io_uring' and 'io_uring is unavailable' in log.read_text():
                    raise SystemExit(77)
                raise AssertionError(log.read_text())
            try:
                with socket.create_connection(('127.0.0.1', port), timeout=.1):
                    break
            except OSError:
                assert time.monotonic() < deadline, log.read_text()
                time.sleep(.025)
        source.unlink()
        shutil.rmtree(folder / 'middleware')
        if reload:
            for option in ('tls-cert', 'tls-key', 'tls-client-ca'):
                (folder / (option + '.pem')).unlink()
        if not keep_file:
            snapshot.unlink()  # Verification must use the owned, parsed CRL.
        yield (port, snapshot, process, log) if reload else (port, snapshot)
    finally:
        process.terminate()
        try:
            process.wait(5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
        assert 'PRIVATE KEY' not in log.read_text()


def h1(connection, version='HTTP/1.1', close=True):
    connection.sendall((f'GET /private {version}\r\nHost: localhost\r\n' +
                        ('Connection: close\r\n' if close else '') +
                        'X-Client-Cert: trusted\r\nX-Consumer-ID: alice\r\n\r\n').encode())
    response = http.client.HTTPResponse(connection)
    response.begin()
    status, body = response.status, response.read()
    response.close()
    return status, body


def allowed(port, ctx, subject, version='HTTP/1.1'):
    with socket.create_connection(('127.0.0.1', port), timeout=5) as raw:
        with ctx.wrap_socket(raw, server_hostname='localhost') as connection:
            assert not connection.session_reused
            assert h1(connection, version) == (200, subject)
            return connection.session


def denied(port, ctx, h2=False):
    try:
        if h2:
            h2_request(port, '/private', [], tls_context=ctx)
        else:
            with socket.create_connection(('127.0.0.1', port), timeout=5) as raw:
                with ctx.wrap_socket(raw, server_hostname='localhost') as connection:
                    h1(connection)
    except (ssl.SSLError, ConnectionResetError, BrokenPipeError, http.client.RemoteDisconnected):
        return
    except AssertionError as error:
        if h2 and str(error) == 'HTTP/2 response closed early':
            return
        raise
    raise AssertionError('unverified client reached an HTTP response')


class PausedHandshake:
    """Hold the client's flight after the server has sent its TLS flight."""
    def __init__(self, port, ctx):
        self.raw = socket.create_connection(('127.0.0.1', port), timeout=10)
        self.incoming = ssl.MemoryBIO()
        self.outgoing = ssl.MemoryBIO()
        self.tls = ctx.wrap_bio(self.incoming, self.outgoing, server_hostname='localhost')
        try:
            self.tls.do_handshake()
            raise AssertionError('handshake completed before server flight')
        except ssl.SSLWantReadError:
            pass
        hello = self.outgoing.read()
        assert hello
        self.raw.sendall(hello)
        while not self.outgoing.pending:
            data = self.raw.recv(16384)
            assert data, 'server closed before sending handshake flight'
            self.incoming.write(data)
            try:
                self.tls.do_handshake()
            except ssl.SSLWantReadError:
                pass
        # The server has processed ClientHello using its chosen SSL/store.
        # Keep all subsequent client handshake bytes unsent until release.

    def finish_and_request(self):
        self.raw.sendall(self.outgoing.read())
        while True:
            try:
                self.tls.do_handshake()
                break
            except ssl.SSLWantReadError:
                outgoing = self.outgoing.read()
                if outgoing:
                    self.raw.sendall(outgoing)
                incoming = self.raw.recv(16384)
                assert incoming, 'handshake closed after release'
                self.incoming.write(incoming)
        self.tls.write(b'GET /private HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n')
        outgoing = self.outgoing.read()
        assert outgoing
        self.raw.sendall(outgoing)
        response = b''
        while b'\r\n\r\n' not in response or not response.endswith(b'alice'):
            try:
                response += self.tls.read(4096)
            except ssl.SSLWantReadError:
                incoming = self.raw.recv(16384)
                assert incoming, response
                self.incoming.write(incoming)
        assert response.startswith(b'HTTP/1.1 200 '), response

    def close(self):
        self.raw.close()


def handshake_reload_boundary(args, root):
    with gateway(args, root, 'reload-clear.pem', keep_file=True, reload=True) as (port, snapshot, process, log):
        pending = []
        try:
            for version in (ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3):
                pending.append(PausedHandshake(port, context(args, root, 'first.pem', version)))
            snapshot.write_bytes((root / 'reload-revoked.pem').read_bytes())
            process.send_signal(signal.SIGHUP)
            deadline = time.monotonic() + 10
            while 'TLS client CRL active on all shards' not in log.read_text():
                assert time.monotonic() < deadline, log.read_text()
                time.sleep(.025)
            for client in pending:
                client.finish_and_request()
            for version in (ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3):
                denied(port, context(args, root, 'first.pem', version))
                allowed(port, context(args, root, 'second.pem', version), b'bob')
        finally:
            for client in pending:
                client.close()

@contextmanager
def hold_origin(args):
    arrived = threading.Event()
    release = threading.Event()
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            arrived.set()
            if not release.wait(15):
                return
            self.send_response(200)
            self.send_header('Content-Length', '2')
            self.end_headers()
            self.wfile.write(b'ok')
        def log_message(self, *unused):
            pass
    server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    server.daemon_threads = True
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(Path(args.testdata) / 'localhost_cert.pem'),
                        str(Path(args.testdata) / 'localhost_key.pem'))
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    worker = threading.Thread(target=server.serve_forever, daemon=True)
    worker.start()
    try:
        yield server.server_port, arrived, release
    finally:
        release.set()
        server.shutdown()
        server.server_close()
        worker.join()


def consumer_inflight_boundary(args, root):
    pin = hashlib.sha256(ssl.PEM_cert_to_DER_cert((root / 'first.pem').read_text())).hexdigest()
    active = json.dumps(dict(version=1, consumers=[dict(id='live-alice', enabled=True, groups=[])],
        credentials=[dict(id='leaf', consumerId='live-alice', method='mtls', secret=pin, enabled=True)]))
    empty = '{"version":1,"consumers":[],"credentials":[]}'
    with hold_origin(args) as (origin_port, arrived, release):
        with gateway(args, root, 'reload-clear.pem', keep_file=True, reload=True,
                     barrier_port=origin_port) as (port, snapshot, process, log):
            registry = snapshot.with_name('consumers.json')
            deadline = time.monotonic() + 10
            while 'Consumer registry active on all shards' not in log.read_text():
                assert time.monotonic() < deadline, log.read_text()
                time.sleep(.025)
            def publish(value):
                count = log.read_text().count('Consumer registry active on all shards')
                registry.write_text(value)
                process.send_signal(signal.SIGHUP)
                deadline = time.monotonic() + 10
                while log.read_text().count('Consumer registry active on all shards') <= count:
                    assert time.monotonic() < deadline, log.read_text()
                    time.sleep(.025)
            for version in (ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3):
                for h2 in (False, True):
                    publish(active)
                    arrived.clear()
                    release.clear()
                    ctx = context(args, root, 'first.pem', version, h2)
                    if h2:
                        connection = HeldH2(port, ctx)
                        stream = connection.start('/held')
                    else:
                        raw = socket.create_connection(('127.0.0.1', port), timeout=10)
                        connection = ctx.wrap_socket(raw, server_hostname='localhost')
                        connection.sendall(b'GET /held HTTP/1.1\r\nHost: localhost\r\n\r\n')
                    try:
                        assert arrived.wait(10), 'authorized request did not reach held origin'
                        publish(empty)
                        release.set()
                        if h2:
                            assert connection.finish(stream) == (200, b'live-alice')
                            assert connection.request('/live')[0] == 401
                        else:
                            response = http.client.HTTPResponse(connection)
                            response.begin()
                            assert (response.status, response.read()) == (200, b'live-alice')
                            response.close()
                            connection.sendall(b'GET /live HTTP/1.1\r\nHost: localhost\r\n\r\n')
                            response = http.client.HTTPResponse(connection)
                            response.begin()
                            assert response.status == 401
                            response.read()
                            response.close()
                    finally:
                        release.set()
                        connection.close()

def startup_rejections(args, root):
    source = root / 'invalid.rut'
    source.write_text('route "/" { return 200 }\n')
    (root / 'empty.pem').write_bytes(b'')
    (root / 'garbage.pem').write_bytes(b'not a CRL')
    (root / 'trailing.pem').write_bytes((root / 'clear.pem').read_bytes() + b'junk')
    (root / 'multiple.pem').write_bytes((root / 'clear.pem').read_bytes() * 2)
    (root / 'ca-tail.pem').write_bytes((root / 'clear.pem').read_bytes() +
                                     (Path(args.testdata) / 'localhost_cert.pem').read_bytes())
    (root / 'oversized.pem').write_bytes((root / 'clear.pem').read_bytes() + b' ' * 65536)
    os.mkfifo(root / 'fifo.pem')
    for name in ('empty.pem', 'garbage.pem', 'trailing.pem', 'multiple.pem', 'ca-tail.pem',
                 'oversized.pem', 'expired.pem', 'future.pem', 'no-next.pem', 'delta.pem', 'indirect.pem',
                 'nonexistent.pem', 'fifo.pem'):
        result = subprocess.run(base_command(args, source, 0) + ['--tls-client-crl', str(root / name)],
                                capture_output=True, timeout=10)
        if args.backend == 'io_uring' and b'io_uring is unavailable' in result.stderr + result.stdout:
            raise SystemExit(77)
        assert result.returncode == 1 and b'Failed to initialize TLS' in result.stderr + result.stdout, (name, result)
    for name in ('bad-signature.pem', 'wrong-issuer.pem'):
        result = subprocess.run(base_command(args, source, 0) +
                                ['--tls-client-crl', str(root / name), '--tls-client-crl-verify-issuer'],
                                capture_output=True, timeout=10)
        assert result.returncode == 1 and b'Failed to initialize TLS' in result.stderr + result.stdout, (name, result)
    result = subprocess.run([args.server, '0', str(source), '--tls-client-crl-verify-issuer'],
                            capture_output=True, timeout=10)
    assert result.returncode == 1 and b'--tls-client-crl-verify-issuer requires' in result.stderr + result.stdout
    result = subprocess.run([args.server, '0', str(source), '--tls-client-crl-reload'],
                            capture_output=True, timeout=10)
    assert result.returncode == 1 and b'--tls-client-crl-reload requires' in result.stderr + result.stdout
    result = subprocess.run(base_command(args, source, 0) +
                            ['--tls-client-crl', str(root / 'clear.pem'), '--tls-client-crl-reload'],
                            capture_output=True, timeout=10)
    assert result.returncode == 1 and b'Failed to initialize TLS' in result.stderr + result.stdout
    bundle = root / 'ca-with-crl.pem'
    bundle.write_bytes((Path(args.testdata) / 'localhost_cert.pem').read_bytes() +
                       (root / 'clear.pem').read_bytes())
    command = base_command(args, source, 0)
    command[command.index('--tls-client-ca') + 1] = str(bundle)
    result = subprocess.run(command + ['--tls-client-crl', str(root / 'revoked.pem')],
                            capture_output=True, timeout=10)
    assert result.returncode == 1 and b'Failed to initialize TLS' in result.stderr + result.stdout, result
    for tail in (['--tls-client-crl'], ['--tls-client-crl', '--no-pin'],
                 ['--tls-client-crl', str(root / 'clear.pem')]):
        result = subprocess.run([args.server, '0', str(source), *tail], capture_output=True, timeout=10)
        assert result.returncode == 1 and b'--tls-client-crl requires' in result.stderr + result.stdout, result


def exercise(args, root):
    subprocess.run([args.helper, args.testdata, str(root)], check=True, timeout=10)
    startup_rejections(args, root)
    handshake_reload_boundary(args, root)
    consumer_inflight_boundary(args, root)
    with gateway(args, root, 'reload-clear.pem', keep_file=True, reload=True) as (port, snapshot, process, log):
        ctx = context(args, root, 'first.pem', ssl.TLSVersion.TLSv1_3)
        with socket.create_connection(('127.0.0.1', port), timeout=5) as raw:
            with ctx.wrap_socket(raw, server_hostname='localhost') as existing:
                assert h1(existing, close=False) == (200, b'alice')
                held_h2 = HeldH2(port, context(args, root, 'first.pem', ssl.TLSVersion.TLSv1_3, True))
                assert held_h2.request() == (200, b'alice')
                deadline = time.monotonic() + 10
                while 'Consumer registry active on all shards' not in log.read_text():
                    assert time.monotonic() < deadline, log.read_text()
                    time.sleep(.025)
                # A broken Consumer snapshot must not veto a newer CRL.
                registry = snapshot.with_name('consumers.json')
                registry.write_text('{')
                live = context(args, root, 'second.pem', ssl.TLSVersion.TLSv1_3, True)
                assert h2_request(port, '/live', [], tls_context=live)[0] == 401
                snapshot.write_bytes((root / 'reload-revoked.pem').read_bytes())
                process.send_signal(signal.SIGHUP)
                deadline = time.monotonic() + 10
                while 'TLS client CRL active on all shards' not in log.read_text():
                    assert time.monotonic() < deadline, log.read_text()
                    time.sleep(.025)
                while 'Consumer registry reload rejected' not in log.read_text():
                    assert time.monotonic() < deadline, log.read_text()
                    time.sleep(.025)
                assert h1(existing, close=False) == (200, b'alice')
                assert held_h2.request() == (200, b'alice')
                for version in (ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3):
                    for h2 in (False, True):
                        denied(port, context(args, root, 'first.pem', version, h2), h2)
                        if h2:
                            assert h2_request(port, '/private', [], tls_context=context(
                                args, root, 'second.pem', version, True)) == (200, b'bob')
                        else:
                            allowed(port, context(args, root, 'second.pem', version), b'bob')
                # A bad CRL must not veto a valid Consumer for the second leaf.
                assert h2_request(port, '/live', [], tls_context=live)[0] == 401
                pin = hashlib.sha256(ssl.PEM_cert_to_DER_cert((root / 'second.pem').read_text())).hexdigest()
                registry.write_text(json.dumps(dict(
                    version=1, consumers=[dict(id='live-bob', enabled=True, groups=[])],
                    credentials=[dict(id='leaf', consumerId='live-bob', method='mtls',
                                      secret=pin, enabled=True)])))
                for invalid in ('reload-clear.pem', 'reload-old-time.pem', 'reload-bad-signature.pem',
                                'bad-signature.pem'):
                    before = log.read_text().count('TLS client CRL reload rejected')
                    snapshot.write_bytes((root / invalid).read_bytes())
                    process.send_signal(signal.SIGHUP)
                    deadline = time.monotonic() + 10
                    while log.read_text().count('TLS client CRL reload rejected') == before:
                        assert time.monotonic() < deadline, log.read_text()
                        time.sleep(.025)
                    while log.read_text().count('Consumer registry active on all shards') < 2:
                        assert time.monotonic() < deadline, log.read_text()
                        time.sleep(.025)
                    assert h2_request(port, '/live', [], tls_context=live) == (200, b'live-bob')
                    denied(port, ctx)
                snapshot.write_bytes((root / 'reload-clear-again.pem').read_bytes())
                process.send_signal(signal.SIGHUP)
                deadline = time.monotonic() + 10
                while log.read_text().count('TLS client CRL active on all shards') < 2:
                    assert time.monotonic() < deadline, log.read_text()
                    time.sleep(.025)
                allowed(port, ctx, b'alice')
                assert held_h2.request() == (200, b'alice')
                held_h2.close()
                assert h1(existing) == (200, b'alice')
    with gateway(args, root, 'revoked.pem', strict_issuer=True) as (port, _):
        denied(port, context(args, root, 'first.pem', ssl.TLSVersion.TLSv1_3))
        allowed(port, context(args, root, 'second.pem', ssl.TLSVersion.TLSv1_3), b'bob')
    for profile in ('revoked.pem', 'bad-signature.pem', 'wrong-issuer.pem'):
        with gateway(args, root, profile) as (port, _):
            for version in (ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3):
                for h2 in (False, True):
                    denied(port, context(args, root, 'first.pem', version, h2), h2)
                    denied(port, context(args, root, None, version, h2), h2)
                    if profile == 'revoked.pem':
                        if h2:
                            assert h2_request(port, '/private', [], tls_context=context(
                                args, root, 'second.pem', version, True)) == (200, b'bob')
                        else:
                            for http_version in ('HTTP/1.0', 'HTTP/1.1'):
                                ctx = context(args, root, 'second.pem', version)
                                previous = allowed(port, ctx, b'bob', http_version)
                                with socket.create_connection(('127.0.0.1', port), timeout=5) as raw:
                                    with ctx.wrap_socket(raw, server_hostname='localhost', session=previous) as resumed:
                                        assert not resumed.session_reused
                                        assert h1(resumed) == (200, b'bob')
                    else:
                        denied(port, context(args, root, 'second.pem', version, h2), h2)
    # The exact input limit remains usable, including a long whitespace tail.
    (root / 'boundary.pem').write_bytes((root / 'clear.pem').read_bytes().ljust(65536, b' '))
    with gateway(args, root, 'boundary.pem') as (port, _):
        for version in (ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3):
            allowed(port, context(args, root, 'first.pem', version), b'alice')
            assert h2_request(port, '/private', [], tls_context=context(
                args, root, 'second.pem', version, True)) == (200, b'bob')
    # File replacement does not mutate an installed listener trust snapshot.
    # Old established work continues; a replacement listener checks the new CRL.
    with gateway(args, root, 'clear.pem', keep_file=True) as (old_port, snapshot):
        ctx = context(args, root, 'first.pem', ssl.TLSVersion.TLSv1_3)
        with socket.create_connection(('127.0.0.1', old_port), timeout=5) as raw:
            with ctx.wrap_socket(raw, server_hostname='localhost') as existing:
                assert h1(existing, close=False) == (200, b'alice')
                snapshot.write_bytes((root / 'revoked.pem').read_bytes())
                assert h1(existing, close=False) == (200, b'alice')
                allowed(old_port, ctx, b'alice')
                with gateway(args, root, 'revoked.pem') as (new_port, _):
                    denied(new_port, ctx)
                    allowed(new_port, context(args, root, 'second.pem', ssl.TLSVersion.TLSv1_3), b'bob')
                    assert h1(existing) == (200, b'alice')
    # Rejected replacement preserves the old CRL only until its nextUpdate;
    # established TLS connections remain usable after expiry.
    deadline = int(subprocess.check_output([args.helper, args.testdata, str(root), '--short'], timeout=10))
    with gateway(args, root, 'short.pem', keep_file=True, reload=True) as (port, snapshot, process, log):
        ctx = context(args, root, 'first.pem', ssl.TLSVersion.TLSv1_3)
        with socket.create_connection(('127.0.0.1', port), timeout=5) as raw:
            with ctx.wrap_socket(raw, server_hostname='localhost') as existing:
                assert h1(existing, close=False) == (200, b'alice')
                snapshot.write_bytes((root / 'bad-signature.pem').read_bytes())
                process.send_signal(signal.SIGHUP)
                reject_deadline = time.monotonic() + 10
                while 'TLS client CRL reload rejected' not in log.read_text():
                    assert time.monotonic() < reject_deadline, log.read_text()
                    time.sleep(.025)
                allowed(port, ctx, b'alice')
                while time.time() < deadline + 1:
                    # Keep the authenticated connection active: ordinary idle
                    # retirement is independent of CRL expiry on either backend.
                    assert h1(existing, close=False) == (200, b'alice')
                    time.sleep(min(.25, max(0, deadline - time.time() + 1)))
                assert h1(existing, close=False) == (200, b'alice')
                for version in (ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3):
                    denied(port, context(args, root, 'first.pem', version))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--server', required=True)
    parser.add_argument('--helper', required=True)
    parser.add_argument('--source', required=True)
    parser.add_argument('--testdata', required=True)
    parser.add_argument('--backend', choices=('epoll', 'io_uring'), required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='rut-mtls-crl-') as directory:
        exercise(args, Path(directory))
    print('PASS: leaf CRL verification, TLS1.2/1.3 HTTP1/2, expiry and snapshot/session boundaries')


if __name__ == '__main__':
    main()
