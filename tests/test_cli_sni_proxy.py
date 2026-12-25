#!/usr/bin/env python3
"""Visible SNI selects one fixed TCP destination without terminating TLS."""
from contextlib import closing
from pathlib import Path
import re
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time

CERT = Path(__file__).resolve().parent / 'fixtures/localhost_cert.pem'
KEY = CERT.with_name('localhost_key.pem')


def listener():
    sock = socket.socket()
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(('127.0.0.1', 0))
    sock.listen(32)
    sock.settimeout(.2)
    return sock


def hello(name):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    tls = ctx.wrap_bio(incoming, outgoing, server_side=False, server_hostname=name)
    try:
        tls.do_handshake()
    except ssl.SSLWantReadError:
        pass
    return outgoing.read()


class Origin:
    def __init__(self, tls):
        self.sock = listener()
        self.port = self.sock.getsockname()[1]
        self.tls = tls
        self.stop = threading.Event()
        self.names = []
        self.accepted = 0
        self.records = []
        self.errors = []
        self.lock = threading.Lock()
        if tls:
            self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            self.context.load_cert_chain(CERT, KEY)
            self.context.set_alpn_protocols(['http/1.1'])
            self.context.set_servername_callback(lambda _sock, name, _ctx: self.names.append(name))
        self.thread = threading.Thread(target=self.serve, daemon=True)
        self.thread.start()

    def serve(self):
        while not self.stop.is_set():
            try:
                raw, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            with self.lock:
                self.accepted += 1
            try:
                raw.settimeout(5)
                if self.tls:
                    try:
                        with self.context.wrap_socket(raw, server_side=True) as stream:
                            assert stream.selected_alpn_protocol() == 'http/1.1'
                            assert stream.recv(4) == b'ping'
                            stream.sendall(b'pong')
                            stream.unwrap().close()
                    except (ssl.SSLError, ConnectionError):
                        pass  # The second name intentionally fails hostname validation.
                else:
                    with raw:
                        received = bytearray()
                        while True:
                            part = raw.recv(4096)
                            if not part:
                                break
                            received.extend(part)
                        with self.lock:
                            self.records.append(bytes(received))
            except BaseException as exc:
                self.errors.append(exc)

    def count(self):
        with self.lock:
            return self.accepted

    def close(self):
        self.stop.set()
        self.sock.close()
        self.thread.join(timeout=8)
        assert not self.thread.is_alive()
        assert not self.errors, self.errors


def start(binary, backend, first, second, log):
    command = [binary, '--tls-passthrough', '127.0.0.1:0',
               '--sni-target', 'LOCALHOST', f'127.0.0.1:{first.port}',
               '--sni-target', 'other.example', f'127.0.0.1:{second.port}',
               '--backend', backend]
    proc = subprocess.Popen(command, stdout=log, stderr=log)
    return proc


def run(binary, backend, tls):
    first, second = Origin(tls), Origin(tls)
    try:
        with tempfile.TemporaryDirectory(prefix='rut-sni-') as tmp:
            path = Path(tmp) / 'log'
            with path.open('w+') as log:
                proc = start(binary, backend, first, second, log)
                unavailable = False
                try:
                    deadline = time.monotonic() + 20
                    while time.monotonic() < deadline:
                        text = path.read_text()
                        if proc.poll() is not None:
                            if backend == 'io_uring' and 'io_uring is unavailable' in text:
                                unavailable = True
                                return 77
                            raise AssertionError(text)
                        match = re.search(r'TLS passthrough listening on 127\.0\.0\.1:(\d+)', text, re.I)
                        if match:
                            port = int(match[1])
                            break
                        time.sleep(.025)
                    else:
                        raise AssertionError(path.read_text())

                    def connect():
                        return socket.create_connection(('127.0.0.1', port), timeout=5)

                    if tls:
                        for version in (ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3):
                            ctx = ssl.create_default_context(cafile=str(CERT))
                            ctx.minimum_version = ctx.maximum_version = version
                            ctx.set_alpn_protocols(['http/1.1'])
                            with ctx.wrap_socket(connect(), server_hostname='localhost') as stream:
                                assert stream.selected_alpn_protocol() == 'http/1.1'
                                assert stream.getpeercert(binary_form=True) == ssl.PEM_cert_to_DER_cert(CERT.read_text())
                                stream.sendall(b'ping')
                                assert stream.recv(4) == b'pong'
                                stream.unwrap().close()
                        ctx = ssl.create_default_context(cafile=str(CERT))
                        ctx.set_alpn_protocols(['http/1.1'])
                        try:
                            with ctx.wrap_socket(connect(), server_hostname='other.example'):
                                raise AssertionError('wrong hostname accepted')
                        except ssl.SSLCertVerificationError:
                            pass
                        deadline = time.monotonic() + 3
                        while not second.names and time.monotonic() < deadline:
                            time.sleep(.02)
                        assert second.names == ['other.example'], second.names
                        assert first.count() == 2 and second.count() == 1
                    else:
                        record = hello('localhost')
                        assert record[0] == 22 and len(record) == int.from_bytes(record[3:5], 'big') + 5
                        payload = record[5:]
                        split = 2
                        part1, part2 = payload[:split], payload[split:]
                        wire = (record[:3] + len(part1).to_bytes(2, 'big') + part1 +
                                record[:3] + len(part2).to_bytes(2, 'big') + part2 +
                                b'\x17\x03\x03\x00\x02xy')
                        with closing(connect()) as client:
                            for byte in wire[:12]:
                                client.sendall(bytes([byte]))
                            client.sendall(wire[12:])
                            client.shutdown(socket.SHUT_WR)
                            while client.recv(4096):
                                pass
                        deadline = time.monotonic() + 5
                        while not first.records and time.monotonic() < deadline:
                            time.sleep(.02)
                        assert first.records == [wire], first.records
                        assert second.count() == 0
                        for bad in (hello(None), hello('unknown.example'), b'\x16\x03\x03\x00\x20abc'):
                            before = (first.count(), second.count())
                            with closing(connect()) as client:
                                client.settimeout(6)
                                client.sendall(bad)
                                client.shutdown(socket.SHUT_WR)
                                try:
                                    assert client.recv(1) == b''
                                except ConnectionResetError:
                                    pass
                            time.sleep(.15)
                            assert (first.count(), second.count()) == before
                        before = (first.count(), second.count())
                        with closing(connect()) as client:
                            client.settimeout(6)
                            prefix = hello('localhost')
                            started = time.monotonic()
                            for byte in prefix[:8]:
                                try:
                                    client.sendall(bytes([byte]))
                                except (BrokenPipeError, ConnectionResetError):
                                    break
                                time.sleep(.45)
                            try:
                                assert client.recv(1) == b''
                            except ConnectionResetError:
                                pass
                            assert time.monotonic() - started < 5.5
                        assert (first.count(), second.count()) == before
                        # Retired preread slots remain reusable after rejected and timed-out peers.
                        for _ in range(8):
                            with closing(connect()) as client:
                                client.sendall(wire)
                                client.shutdown(socket.SHUT_WR)
                                while client.recv(4096):
                                    pass
                        deadline = time.monotonic() + 5
                        while len(first.records) < 9 and time.monotonic() < deadline:
                            time.sleep(.02)
                        assert first.records == [wire] * 9, first.records
                        # Target failure does not prevent a later healthy route.
                        second.close()
                        with closing(connect()) as client:
                            client.settimeout(6)
                            client.sendall(hello('other.example'))
                            try:
                                assert client.recv(1) == b''
                            except ConnectionResetError:
                                pass
                        with closing(connect()) as client:
                            client.sendall(wire)
                            client.shutdown(socket.SHUT_WR)
                            while client.recv(4096):
                                pass
                        deadline = time.monotonic() + 5
                        while len(first.records) < 10 and time.monotonic() < deadline:
                            time.sleep(.02)
                        assert first.records == [wire] * 10, first.records
                        before = first.count()
                        with closing(connect()) as pending:
                            pending.settimeout(6)
                            pending.sendall(wire[:2])
                            proc.terminate()
                            try:
                                assert pending.recv(1) == b''
                            except ConnectionResetError:
                                pass
                            proc.wait(timeout=10)
                        assert first.count() == before
                finally:
                    proc.terminate()
                    try:
                        proc.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait()
                        raise AssertionError('proxy failed to stop')
                    if not unavailable:
                        assert proc.returncode == 0, path.read_text()
    finally:
        first.close()
        second.close()
    return 0


def main():
    binary, backend = sys.argv[1:]
    invalid = [
        ['--tls-passthrough', '127.0.0.1:0'],
        ['--tls-passthrough', '127.0.0.1:0', '--sni-target', 'bad.', '127.0.0.1:9'],
        ['--tls-passthrough', '127.0.0.1:0', '--sni-target', 'foo.example', '127.0.0.1:9',
         '--sni-target', 'FOO.EXAMPLE', '127.0.0.1:10'],
        ['--tls-passthrough', '127.0.0.1:1', '--sni-target', 'foo.example', '127.0.0.1:1'],
        ['--tls-passthrough', '127.0.0.1:0', '--sni-target', 'foo.example', '127.0.0.1:9', '--tcp-proxy'],
    ]
    invalid.append(['--tls-passthrough', '127.0.0.1:0'] +
                   sum((['--sni-target', f'host{i}.example', '127.0.0.1:9'] for i in range(17)), []))
    for args in invalid:
        result = subprocess.run([binary, *args], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=10)
        assert result.returncode != 0, (args, result.stdout)
    for tls in (True, False):
        result = run(binary, backend, tls)
        if result == 77:
            return 77
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
