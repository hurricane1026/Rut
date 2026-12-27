#!/usr/bin/env python3
"""Real TCP relay smoke and lifecycle tests, using only Python's stdlib."""
from pathlib import Path
import re
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time


def receive_all(sock):
    parts = []
    while True:
        data = sock.recv(16384)
        if not data:
            return b''.join(parts)
        parts.append(data)


def receive_exact(sock, length):
    parts = []
    received = 0
    while received < length:
        part = sock.recv(length - received)
        assert part, f'EOF after {received} of {length} bytes'
        parts.append(part)
        received += len(part)
    return b''.join(parts)


def main():
    binary, backend = sys.argv[1:]
    for args in [('--tcp-proxy',), ('--tcp-proxy', 'localhost:0', '127.0.0.1:1234'),
                 ('--tcp-proxy', '127.0.0.1:0', '127.0.0.1:0'),
                 ('--tcp-proxy', '127.0.0.1:1234', '127.0.0.1:1234'),
                 ('--tcp-proxy', '127.0.0.1:0', '127.0.0.1:1234', '--h2'),
                 ('--tcp-proxy', '127.0.0.1:0', '127.0.0.1:1234', '--backend', 'epoll', '--shards', '1')]:
        result = subprocess.run([binary, *args], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=10)
        assert result.returncode != 0, (args, result.stdout)

    # A wildcard bind must reject a target that resolves to any local IPv4
    # address on the same port, including a loopback alias. A documentation
    # address on that same port is allowed; this test never connects to it.
    with socket.socket() as probe:
        probe.bind(('127.0.0.1', 0))
        same_port = probe.getsockname()[1]
    local = subprocess.run([binary, '--tcp-proxy', f'0.0.0.0:{same_port}',
                            f'127.0.0.2:{same_port}'], stdout=subprocess.PIPE,
                           stderr=subprocess.STDOUT, timeout=10)
    assert local.returncode != 0, local.stdout

    with tempfile.TemporaryDirectory(prefix='rut-tcp-wildcard-') as tmp:
        log_path = Path(tmp) / 'log'
        with log_path.open('w+') as log:
            proc = subprocess.Popen([binary, '--tcp-proxy', f'0.0.0.0:{same_port}',
                                     f'192.0.2.1:{same_port}', '--backend', backend],
                                    stdout=log, stderr=log)
            try:
                deadline = time.monotonic() + 20
                while time.monotonic() < deadline:
                    text = log_path.read_text()
                    if proc.poll() is not None:
                        if backend == 'io_uring' and 'io_uring is unavailable' in text:
                            return 77
                        raise RuntimeError(text)
                    if 'TCP proxy listening on 0.0.0.0:' in text:
                        break
                    time.sleep(.05)
                else:
                    raise RuntimeError('wildcard startup timeout: ' + log_path.read_text())
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
                    raise AssertionError('wildcard proxy failed to stop')
            assert proc.returncode == 0, log_path.read_text()
    # Distinct loopback addresses may safely use the same port. Exercise both
    # relay directions so this proves the listener and target really coexist.
    alias_listener = socket.socket()
    alias_listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    alias_listener.bind(('127.0.0.2', 0))
    alias_listener.listen(1)
    alias_listener.settimeout(10)
    alias_port = alias_listener.getsockname()[1]
    alias_errors = []

    def alias_server():
        try:
            conn, _ = alias_listener.accept()
            with conn:
                conn.settimeout(10)
                assert receive_exact(conn, 5) == b'hello'
                conn.sendall(b'reply')
                assert receive_exact(conn, 6) == b'second'
                conn.sendall(b'done')
        except BaseException as exc:
            alias_errors.append(exc)

    alias_thread = threading.Thread(target=alias_server, daemon=True)
    alias_thread.start()
    with tempfile.TemporaryDirectory(prefix='rut-tcp-alias-') as tmp:
        log_path = Path(tmp) / 'log'
        with log_path.open('w+') as log:
            proc = subprocess.Popen([binary, '--tcp-proxy', f'127.0.0.1:{alias_port}',
                                     f'127.0.0.2:{alias_port}', '--backend', backend],
                                    stdout=log, stderr=log)
            try:
                deadline = time.monotonic() + 20
                while time.monotonic() < deadline:
                    text = log_path.read_text()
                    if proc.poll() is not None:
                        if backend == 'io_uring' and 'io_uring is unavailable' in text:
                            return 77
                        raise RuntimeError(text)
                    if (f'TCP proxy listening on 127.0.0.1:{alias_port}' in text and
                            f'Backend: {backend}' in text):
                        break
                    time.sleep(.05)
                else:
                    raise RuntimeError('loopback alias startup timeout: ' + log_path.read_text())
                with socket.create_connection(('127.0.0.1', alias_port), timeout=10) as conn:
                    conn.settimeout(10)
                    conn.sendall(b'hello')
                    assert receive_exact(conn, 5) == b'reply'
                    conn.sendall(b'second')
                    assert receive_exact(conn, 4) == b'done'
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
                    raise AssertionError('loopback alias proxy failed to stop')
                alias_listener.close()
                alias_thread.join(10)
            assert proc.returncode == 0, log_path.read_text()
            assert not alias_thread.is_alive() and not alias_errors, alias_errors
    listener = socket.socket()
    listener.bind(('127.0.0.1', 0))
    listener.listen(8)
    listener.settimeout(10)
    errors = []
    payload = bytes(range(256)) * 2048

    def server():
        try:
            for index in range(6):
                conn, _ = listener.accept()
                with conn:
                    conn.settimeout(15)
                    conn.sendall(b'hello\x00\xff')
                    if index == 3:
                        conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack('ii', 1, 0))
                    elif index == 5:
                        receive_all(conn)
                    elif index == 1:
                        conn.shutdown(socket.SHUT_WR)
                        assert receive_all(conn) == payload
                    else:
                        time.sleep(.1)
                        assert receive_all(conn) == payload
                        conn.sendall(payload)
                        conn.shutdown(socket.SHUT_WR)
        except BaseException as exc:
            errors.append(exc)

    thread = threading.Thread(target=server, daemon=True)
    thread.start()
    with tempfile.TemporaryDirectory(prefix='rut-tcp-proxy-') as tmp:
        log_path = Path(tmp) / 'log'
        with log_path.open('w+') as log:
            proc = subprocess.Popen([binary, '--tcp-proxy', '127.0.0.1:0',
                                     f'127.0.0.1:{listener.getsockname()[1]}', '--backend', backend],
                                    stdout=log, stderr=log)
            try:
                deadline = time.monotonic() + 20
                while time.monotonic() < deadline:
                    text = log_path.read_text()
                    if proc.poll() is not None:
                        if backend == 'io_uring' and 'io_uring is unavailable' in text:
                            return 77
                        raise RuntimeError(text)
                    match = re.search(r'TCP proxy listening on 127\.0\.0\.1:(\d+)', text)
                    if match and f'Backend: {backend}' in text:
                        break
                    time.sleep(.05)
                else:
                    raise RuntimeError('startup timeout: ' + log_path.read_text())
                port = int(match[1])
                for index in range(3):
                    with socket.create_connection(('127.0.0.1', port), timeout=15) as conn:
                        conn.settimeout(15)
                        greeting = b''
                        while len(greeting) < 7:
                            part = conn.recv(7 - len(greeting))
                            assert part, 'EOF before complete server greeting'
                            greeting += part
                        assert greeting == b'hello\x00\xff'
                        if index == 1:
                            assert conn.recv(1) == b''
                        conn.sendall(payload)
                        conn.shutdown(socket.SHUT_WR)
                        assert receive_all(conn) == (b'' if index == 1 else payload)
                with socket.create_connection(('127.0.0.1', port), timeout=10) as conn:
                    conn.settimeout(10)
                    try:
                        receive_all(conn)
                    except ConnectionResetError:
                        pass
                with socket.create_connection(('127.0.0.1', port), timeout=15) as conn:
                    conn.settimeout(15)
                    greeting = b''
                    while len(greeting) < 7:
                        part = conn.recv(7 - len(greeting))
                        assert part, 'EOF before reused connection greeting'
                        greeting += part
                    assert greeting == b'hello\x00\xff'
                    conn.sendall(payload)
                    conn.shutdown(socket.SHUT_WR)
                    assert receive_all(conn) == payload
                active = socket.create_connection(('127.0.0.1', port), timeout=10)
                active.settimeout(10)
                greeting = b''
                while len(greeting) < 7:
                    part = active.recv(7 - len(greeting))
                    assert part, 'EOF before active session greeting'
                    greeting += part
                assert greeting == b'hello\x00\xff'
                listener.close()
                with socket.create_connection(('127.0.0.1', port), timeout=10) as rejected:
                    rejected.settimeout(10)
                    try:
                        data = receive_all(rejected)
                    except ConnectionResetError:
                        data = b''
                    assert data == b'', data
                proc.terminate()
                active.close()
                thread.join(15)
                assert not thread.is_alive() and not errors, errors
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
                    raise AssertionError('proxy failed to stop')
                listener.close()
            assert proc.returncode == 0, log_path.read_text()
    return 0


if __name__ == '__main__':
    sys.exit(main())
