#!/usr/bin/env python3
"""Independent LDAPv3 TLS Bind peer and native gateway regression."""
import argparse
from contextlib import closing, contextmanager
from concurrent.futures import ThreadPoolExecutor
import http.client
import json
import os
from pathlib import Path
import shutil
import re
import select
import subprocess
import socket
import socketserver
import ssl
import tempfile
import threading
import time

from auth_h2_fixture import frame, status, string

BASE = 'ou=people,dc=example,dc=test'


def length(n):
    if n < 128:
        return bytes([n])
    if n < 256:
        return bytes([129, n])
    return bytes([130, n // 256, n % 256])


def tlv(tag, data):
    return bytes([tag]) + length(len(data)) + data


def take(data, tag):
    assert len(data) >= 2 and data[0] == tag
    n, offset = data[1], 2
    if n & 128:
        width = n & 127
        assert width in (1, 2) and len(data) >= 2 + width
        n, offset = int.from_bytes(data[2:2 + width], 'big'), 2 + width
    assert len(data) >= offset + n
    return data[offset:offset + n], data[offset + n:]


def read_frame(sock):
    def read(n):
        result = bytearray()
        while len(result) < n:
            chunk = sock.recv(n - len(result))
            if not chunk:
                raise EOFError()
            result.extend(chunk)
        return bytes(result)
    tag, first = read(2)
    assert tag == 0x30
    size = first if first < 128 else int.from_bytes(read(first & 127), 'big')
    assert size <= 2048
    return read(size)


class Directory(socketserver.BaseRequestHandler):
    def bound(self, peer, dn):
        pass

    def handle(self):
        try:
            with self.server.tls.wrap_socket(self.request, server_side=True) as peer:
                peer.settimeout(3)
                raw = read_frame(peer)
                ident, rest = take(raw, 2)
                assert ident == b'\x01'
                bind, rest = take(rest, 0x60)
                assert rest == b''
                version, bind = take(bind, 2)
                dn, bind = take(bind, 4)
                password, bind = take(bind, 0x80)
                assert version == b'\x03' and bind == b''
                self.server.calls.append((dn, password))
                if self.server.mode == 'cancel' or self.server.mode == 'timeout':
                    self.server.started.set()
                    time.sleep(1.4)
                if self.server.mode == 'disconnect':
                    return
                code = 0 if dn == b'uid=alice,' + BASE.encode() and password == b'correct' else 49
                if self.server.mode == 'long-error':
                    code = 49
                diagnostic = b'x' * 300 if self.server.mode in ('long-error', 'long-success') else b''
                response = tlv(0x30, tlv(2, b'\x01') + tlv(0x61, tlv(10, bytes([code])) + tlv(4, b'') + tlv(4, diagnostic)))
                if self.server.mode == 'unknown-result':
                    response = tlv(0x30, tlv(2, b'\x01') + tlv(0x61, tlv(10, b'\x02') + tlv(4, b'') + tlv(4, b'')))
                if self.server.mode == 'oversized':
                    response = b'\x30\x82\x08\x01'
                if self.server.mode == 'wrong-id':
                    response = response[:4] + b'\x02' + response[5:]
                if self.server.mode == 'wrong-tag':
                    response = b'\x31' + response[1:]
                if self.server.mode == 'truncated':
                    response = response[:-1]
                if self.server.mode == 'trailing':
                    response = tlv(0x30, response[2:] + b'\x00')
                if self.server.mode == 'nonminimal':
                    response = b'\x30\x81' + response[1:]
                for octet in response:
                    peer.sendall(bytes([octet]))
                if code == 0:
                    self.bound(peer, dn)
        except (ssl.SSLError, OSError, EOFError):
            pass


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


@contextmanager
def directory(certdir, handler=Directory):
    with Server(('127.0.0.1', 0), handler) as server:
        server.tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server.tls.load_cert_chain(certdir / 'localhost_cert.pem', certdir / 'localhost_key.pem')
        server.calls, server.mode, server.started = [], '', threading.Event()
        thread = threading.Thread(target=server.serve_forever)
        thread.start()
        try:
            yield server
        finally:
            server.shutdown()
            thread.join()


@contextmanager
def checked_gateway(args, source, environment, secret):
    certdir = Path(args.testdata)
    command = [args.server, '0', str(source), '--backend', args.backend, '--shards', '2',
               '--no-pin', '--drain', '0', '--h2', '--opt', str(getattr(args, 'opt', 2)),
               '--tls-cert', str(certdir / 'localhost_cert.pem'),
               '--tls-key', str(certdir / 'localhost_key.pem')]
    process = subprocess.Popen(command, env=environment, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    startup = b''
    try:
        deadline = time.monotonic() + 90
        port = None
        while time.monotonic() < deadline:
            if select.select([process.stdout], [], [], 0.05)[0]:
                startup += os.read(process.stdout.fileno(), 4096)
                match = re.search(rb'Listening on port ([0-9]+) with', startup)
                if match:
                    port = int(match.group(1))
                    break
            if process.poll() is not None:
                break
        if port is None:
            if args.backend == 'io_uring' and b'io_uring is unavailable' in startup:
                raise SystemExit(77)
            raise AssertionError(('gateway startup', startup))
        source.unlink()
        yield port
    finally:
        if process.poll() is None:
            process.terminate()
        try:
            rest = process.communicate(timeout=15)[0]
        except subprocess.TimeoutExpired:
            process.kill()
            rest = process.communicate()[0]
            raise AssertionError('gateway did not stop')
        output = startup + rest
        assert secret.encode() not in output
        if args.backend == 'io_uring' and b'io_uring is unavailable' in output:
            raise SystemExit(77)
        assert process.returncode == 0, (process.returncode, output)


def cancel_h2(port, context, server):
    context.set_alpn_protocols(['h2'])
    body = json.dumps(dict(username='alice', password='correct')).encode()
    headers = b'\x83\x87\x04' + string('/ldap/login') + b'\x01' + string('localhost')
    headers += b'\x00' + string('content-length') + string(str(len(body)))
    with socket.create_connection(('127.0.0.1', port), timeout=5) as sock:
        with context.wrap_socket(sock, server_hostname='localhost') as stream:
            assert stream.selected_alpn_protocol() == 'h2'
            stream.sendall(b'PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n' + frame(4, 0, 0) +
                           frame(1, 4, 1, headers) + frame(0, 1, 1, body))
            assert server.started.wait(5)
            stream.sendall(frame(3, 0, 1, (8).to_bytes(4, 'big')))
            server.mode = ''
            stream.sendall(frame(1, 4, 3, headers) + frame(0, 1, 3, body))

            def read_exact(size):
                data = b''
                while len(data) < size:
                    chunk = stream.recv(size - len(data))
                    assert chunk
                    data += chunk
                return data

            code, output = None, b''
            for _ in range(40):
                header = read_exact(9)
                data = read_exact(int.from_bytes(header[:3], 'big'))
                kind, flags = header[3:5]
                stream_id = int.from_bytes(header[5:], 'big') & 0x7fffffff
                if kind == 4 and not flags & 1:
                    stream.sendall(frame(4, 1, 0))
                assert kind != 7
                if stream_id != 3:
                    continue
                assert kind != 3
                if kind == 1:
                    code = status(data)
                if kind == 0:
                    output += data
                if kind in (0, 1) and flags & 1:
                    break
            assert code == 200 and output == b'alice'
    context.set_alpn_protocols([])


def exercise(args, server, certdir):
    context = ssl.create_default_context(cafile=str(certdir / 'localhost_cert.pem'))
    endpoint = dict(address='127.0.0.1', port=server.server_address[1], tls=True,
                    caFile=str(certdir / 'localhost_cert.pem'), serverName='localhost')
    environment = dict(os.environ, LDAPS_ENDPOINT=json.dumps(endpoint), LDAPS_BASE_DN=BASE)
    with tempfile.TemporaryDirectory(prefix='rut-ldaps-') as tmp:
        root = Path(tmp)
        source = root / args.source.name
        shutil.copy(args.source, source)
        shutil.copytree(args.source.parent / 'clients', root / 'clients')
        with checked_gateway(args, source, environment, 'correct') as port:
            shutil.rmtree(root / 'clients')

            def request(username, password, status, timeout=5):
                body = json.dumps(dict(username=username, password=password))
                with closing(http.client.HTTPSConnection('localhost', port, context=context, timeout=timeout)) as conn:
                    conn.request('POST', '/ldap/login', body, {'Content-Type': 'application/json'})
                    response = conn.getresponse()
                    data = response.read()
                    assert response.status == status, (response.status, status)
                    assert password.encode() not in data if password else True
                    if status == 200:
                        assert data == username.encode()

            request('alice', 'correct', 200)
            request('alice', 'incorrect', 401)
            request('a' * 64, 'x' * 512, 401)
            for mode, expected in (('long-error', 401), ('long-success', 200)):
                server.mode = mode
                request('alice', 'correct', expected)
            server.mode = ''
            before = len(server.calls)
            for name, password in [('', 'correct'), ('alice', ''), ('a,uid=admin', 'correct'),
                                   ('alice', 'x' * 513), ('a' * 65, 'correct')]:
                request(name, password, 401)
            assert len(server.calls) == before
            for mode in ('wrong-id', 'wrong-tag', 'truncated', 'trailing', 'nonminimal', 'unknown-result', 'oversized', 'disconnect', 'timeout'):
                server.mode = mode
                request('alice', 'correct', 503)
            server.mode = ''
            request('alice', 'correct', 200)
            server.mode = 'cancel'
            server.started.clear()
            payload = json.dumps(dict(username='alice', password='correct')).encode()
            with socket.create_connection(('127.0.0.1', port), timeout=5) as sock:
                with context.wrap_socket(sock, server_hostname='localhost') as stream:
                    stream.sendall(b'POST /ldap/login HTTP/1.1\r\nHost: localhost\r\nContent-Length: ' +
                                   str(len(payload)).encode() + b'\r\n\r\n' + payload)
                    assert server.started.wait(5)
            server.mode = ''
            request('alice', 'correct', 200)
            server.mode = 'cancel'
            server.started.clear()
            cancel_h2(port, context, server)
            server.mode = ''
            request('alice', 'correct', 200)
            server.mode = 'timeout'
            with ThreadPoolExecutor(max_workers=40) as workers:
                list(workers.map(lambda _: request('alice', 'correct', 503), range(40)))
            server.mode = ''
            request('alice', 'correct', 200)



def tls_failures(args, server, certdir):
    context = ssl.create_default_context(cafile=str(certdir / 'localhost_cert.pem'))
    base = dict(address='127.0.0.1', port=server.server_address[1], tls=True,
                caFile=str(certdir / 'localhost_cert.pem'), serverName='localhost')
    cases = [dict(base, serverName='wrong.invalid'),
             dict(base, caFile=str(certdir / 'mtls_second_cert.pem')),
             dict(address='127.0.0.1', port=server.server_address[1])]
    for endpoint in cases:
        env = dict(os.environ, LDAPS_ENDPOINT=json.dumps(endpoint), LDAPS_BASE_DN=BASE)
        with tempfile.TemporaryDirectory(prefix='rut-ldaps-tls-') as tmp:
            root = Path(tmp)
            source = root / args.source.name
            shutil.copy(args.source, source)
            shutil.copytree(args.source.parent / 'clients', root / 'clients')
            before = len(server.calls)
            with checked_gateway(args, source, env, 'correct') as port:
                shutil.rmtree(root / 'clients')
                body = json.dumps(dict(username='alice', password='correct'))
                with closing(http.client.HTTPSConnection('localhost', port, context=context, timeout=5)) as conn:
                    conn.request('POST', '/ldap/login', body)
                    response = conn.getresponse()
                    assert response.status == 503
                    assert b'correct' not in response.read()
            assert len(server.calls) == before

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--server', required=True)
    parser.add_argument('--source', required=True, type=Path)
    parser.add_argument('--testdata', required=True)
    parser.add_argument('--backend', required=True, choices=('epoll', 'io_uring'))
    args = parser.parse_args()
    certdir = Path(args.testdata)
    with directory(certdir) as server:
        exercise(args, server, certdir)
        tls_failures(args, server, certdir)


if __name__ == '__main__':
    main()
