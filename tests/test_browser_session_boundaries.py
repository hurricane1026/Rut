#!/usr/bin/env python3
"""Ordered browser-session decisions and disconnects on persistent TLS connections."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import http.client
from pathlib import Path
import socket
import ssl
import threading
import time

from auth_h2_fixture import frame, status, string
from test_browser_session_login import (CUTOFF, GUARDS, NAMESPACE, PASSWORD, REFRESH,
                                        browser, claims, cookie, digest)
from test_jwt_sessions import Peer


class SessionStore:
    """Deterministic RESP fixture for ordering; this does not execute Redis Lua."""
    def __init__(self):
        self.lock = threading.Lock()
        self.records = {}
        self.cutoff = 0
        self.hold_read = False
        self.read_decided = threading.Event()
        self.release_read = threading.Event()
        self.aof_reached = threading.Event()
        self.release_aof = threading.Event()

    def evaluate(self, args, mode):
        assert len(args) == 7 and args[2] == b'2' and args[4] == CUTOFF
        key, first, second = args[3], args[5], args[6]
        hold = False
        with self.lock:
            if b"'NX','EXAT'" in args[1]:
                expiry, issued = (int(item) for item in second.split(b':'))
                if key in self.records or issued <= self.cutoff:
                    result = b'$-1\r\n'
                else:
                    self.records[key] = (first, expiry)
                    result = b'+OK\r\n'
            else:
                record, expiry = self.records.get(key, (None, 0))
                active = record is not None and record != b'revoked' and expiry - 3600 > self.cutoff
                if second == b'':
                    result = b'+OK\r\n' if active and record[:64] == first else b'$-1\r\n'
                    if self.hold_read and result == b'+OK\r\n':
                        self.hold_read = False
                        hold = True
                elif second == b'all':
                    if active and record[64:] == first:
                        self.cutoff = int(time.time())
                        result = b'+OK\r\n'
                    else:
                        result = b'$-1\r\n'
                else:
                    assert len(second) == 128
                    if not active:
                        result = b'$-1\r\n'
                    elif record[64:] != first:
                        self.records[key] = (b'revoked', expiry)
                        result = b'$-1\r\n'
                    else:
                        self.records[key] = (second, expiry)
                        result = b'+OK\r\n'
        if hold:
            self.read_decided.set()
            assert self.release_read.wait(4), 'read gate timed out'
        return result

    def aof(self, mode):
        if mode == 'hold-aof':
            self.aof_reached.set()
            assert self.release_aof.wait(4), 'AOF gate timed out'


class Connection:
    def __init__(self, port, cert, h2):
        ctx = ssl.create_default_context(cafile=str(cert))
        ctx.set_alpn_protocols(['h2' if h2 else 'http/1.1'])
        self.sock = ctx.wrap_socket(socket.create_connection(('127.0.0.1', port), timeout=5),
                                    server_hostname='localhost')
        self.h2 = h2
        self.stream = 1
        if h2:
            assert self.sock.selected_alpn_protocol() == 'h2'
            self.sock.sendall(b'PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n' + frame(4, 0, 0))

    def send(self, method, path, fields):
        if not self.h2:
            headers = ''.join(f'{name}: {value}\r\n' for name, value in fields)
            self.sock.sendall((f'{method} {path} HTTP/1.1\r\nHost: localhost\r\n'
                               f'{headers}Content-Length: 0\r\n\r\n').encode())
            return
        headers = (b'\x82' if method == 'GET' else b'\x83') + b'\x86\x04' + string(path)
        headers += b'\x01' + string('localhost')
        for name, value in fields:
            headers += b'\x00' + string(name.lower()) + string(value)
        self.sock.sendall(frame(1, 5, self.stream, headers))

    def receive(self):
        if not self.h2:
            response = http.client.HTTPResponse(self.sock)
            response.begin()
            result = response.status, response.read()
            response.close()
            return result
        target = self.stream
        self.stream += 2
        result, body = None, b''

        def exact(count):
            data = b''
            while len(data) < count:
                part = self.sock.recv(count - len(data))
                assert part
                data += part
            return data

        for _ in range(40):
            header = exact(9)
            payload = exact(int.from_bytes(header[:3], 'big'))
            kind, flags = header[3:5]
            stream = int.from_bytes(header[5:], 'big') & 0x7fffffff
            assert kind not in (3, 7)
            if kind == 4 and not flags & 1:
                self.sock.sendall(frame(4, 1, 0))
            if stream == target and kind == 1:
                result = status(payload)
            if stream == target and kind == 0:
                body += payload
            if stream == target and kind in (0, 1) and flags & 1:
                return result, body
        raise AssertionError('HTTP/2 response did not finish')

    def close(self):
        self.sock.close()


def family_key(pair):
    family = claims(pair[REFRESH], 'refresh')['jti'].split('.')[0]
    return (NAMESPACE + ':').encode() + digest(family)


def test_logout(request, store, cert, h2, pair):
    conn = Connection(request.port, cert, h2)
    try:
        with store.lock:
            store.hold_read = True
        store.read_decided.clear()
        store.release_read.clear()
        conn.send('GET', '/private', cookie(pair))
        with ThreadPoolExecutor(max_workers=1) as pool:
            pending = pool.submit(conn.receive)
            try:
                assert store.read_decided.wait(3), 'access decision not reached'
                request('/logout-all', pair)
            finally:
                store.release_read.set()
            assert pending.result(timeout=4) == (200, b'alice')
        conn.send('GET', '/private', cookie(pair))
        assert conn.receive()[0] == 401
        request('/refresh', pair, expected=401)
    finally:
        store.release_read.set()
        conn.close()


def test_lost_refresh(request, store, peer, cert, h2):
    time.sleep(1.1)
    pair = request('/session', request('/login', headers=PASSWORD))
    key = family_key(pair)
    with store.lock:
        original, expiry = store.records[key]
    store.aof_reached.clear()
    store.release_aof.clear()
    with peer.lock:
        peer.mode = 'hold-aof'
    conn = Connection(request.port, cert, h2)
    try:
        conn.send('POST', '/refresh', GUARDS + cookie(pair))
        assert store.aof_reached.wait(3), 'refresh AOF gate not reached'
        with store.lock:
            rotated, unchanged_expiry = store.records[key]
        assert len(rotated) == 128 and rotated != original and unchanged_expiry == expiry
        assert rotated[:64] != original[:64] and rotated[64:] != original[64:]
        conn.close()
    finally:
        with peer.lock:
            peer.mode = 'normal'
        store.release_aof.set()
        conn.close()
    request('/private', pair, expected=401)
    request('/refresh', pair, expected=401)
    with store.lock:
        assert store.records[key][0] == b'revoked'
    fresh = request('/session', request('/login', headers=PASSWORD))
    request('/private', fresh, expected=200)
    return fresh


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--server', required=True)
    parser.add_argument('--source', type=Path, required=True)
    parser.add_argument('--testdata', required=True)
    parser.add_argument('--backend', choices=('epoll', 'io_uring'), required=True)
    args = parser.parse_args()
    args.tls = True
    args.replicated = False
    store = SessionStore()
    peer = Peer(Path(args.testdata), True, eval_reply=store.evaluate, aof_gate=store.aof)
    try:
        with browser(args, peer) as request:
            cert = Path(args.testdata) / 'localhost_cert.pem'
            pair = request('/session', request('/login', headers=PASSWORD))
            for h2 in (False, True):
                test_logout(request, store, cert, h2, pair)
                pair = test_lost_refresh(request, store, peer, cert, h2)
    finally:
        store.release_read.set()
        store.release_aof.set()
        peer.close()
    print('PASS: persistent TLS logout and committed refresh disconnect (H1/H2)')


if __name__ == '__main__':
    main()
