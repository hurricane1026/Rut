#!/usr/bin/env python3
"""Exercise fixed UDP relay datagram boundaries and peer isolation."""
from pathlib import Path
import re
import socket
import subprocess
import sys
import tempfile
import time


def udp():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(('127.0.0.1', 0))
    sock.settimeout(5)
    return sock


def absent(sock):
    sock.settimeout(.3)
    try:
        data = sock.recvfrom(65535)
        raise AssertionError(('unexpected datagram', data))
    except socket.timeout:
        pass
    finally:
        sock.settimeout(5)


def main():
    binary, backend = sys.argv[1:]
    invalid = [
        ('--udp-proxy', '0.0.0.0:0', '127.0.0.1:1234'),
        ('--udp-proxy', '127.0.0.1:0', '127.0.0.1:0'),
        ('--udp-proxy', '127.0.0.1:1234', '127.0.0.1:1234'),
        ('--udp-proxy', '127.0.0.1:0', '127.0.0.1:1234', '--h2'),
        ('--udp-proxy', '127.0.0.1:0', '127.0.0.1:1234',
         '--tcp-proxy', '127.0.0.1:0', '127.0.0.1:1234'),
    ]
    for args in invalid:
        result = subprocess.run([binary, *args], stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, timeout=5)
        assert result.returncode != 0, (args, result.stdout)
    with udp() as upstream, udp() as a, udp() as b, tempfile.TemporaryDirectory(prefix='rut-udp-') as tmp:
        log_path = Path(tmp) / 'log'
        with log_path.open('w+') as log:
            proc = subprocess.Popen([binary, '--udp-proxy', '127.0.0.1:0',
                                     f'127.0.0.1:{upstream.getsockname()[1]}', '--backend', backend],
                                    stdout=log, stderr=log)
            try:
                deadline = time.monotonic() + 20
                while time.monotonic() < deadline:
                    text = log_path.read_text()
                    if proc.poll() is not None:
                        if backend == 'io_uring' and 'io_uring is unavailable' in text:
                            return 77
                        raise RuntimeError(text)
                    match = re.search(r'UDP proxy listening on 127\.0\.0\.1:(\d+)', text)
                    if match and f'Backend: {backend}' in text:
                        break
                    time.sleep(.05)
                else:
                    raise RuntimeError('startup timeout: ' + log_path.read_text())
                target = ('127.0.0.1', int(match[1]))
                a.sendto(b'', target)
                data, peer_a = upstream.recvfrom(65535)
                assert data == b''
                b.sendto(b'B', target)
                data, peer_b = upstream.recvfrom(65535)
                assert data == b'B' and peer_a != peer_b
                # Deliberately reverse replies and send more than one to the same peer.
                upstream.sendto(b'reply-b', peer_b)
                upstream.sendto(b'reply-a', peer_a)
                assert b.recvfrom(65535) == (b'reply-b', target)
                assert a.recvfrom(65535) == (b'reply-a', target)
                upstream.sendto(b'next-a', peer_a)
                assert a.recvfrom(65535) == (b'next-a', target)
                large = bytes(range(256)) * 64
                a.sendto(large, target)
                assert upstream.recvfrom(65535) == (large, peer_a)
                upstream.sendto(large, peer_a)
                assert a.recvfrom(65535) == (large, target)
                a.sendto(large + b'x', target)
                absent(upstream)
                upstream.sendto(large + b'x', peer_a)
                absent(a)
                upstream.sendto(b'', peer_a)
                assert a.recvfrom(65535) == (b'', target)
                b.sendto(b'again', target)
                assert upstream.recvfrom(65535) == (b'again', peer_b)
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
                    raise AssertionError('proxy failed to stop')
            assert proc.returncode == 0, log_path.read_text()
    return 0


if __name__ == '__main__':
    sys.exit(main())
