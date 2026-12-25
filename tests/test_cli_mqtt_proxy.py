#!/usr/bin/env python3
"""Exercise the bounded MQTT CONNECT selector against two local brokers."""
from pathlib import Path
import re
import socket
import subprocess
import sys
import tempfile
import time


def connect_packet(client_id, flags=2, level=4, name=b'MQTT'):
    client_id = client_id.encode('ascii')
    body = len(name).to_bytes(2, 'big') + name + bytes((level, flags, 0, 30))
    body += len(client_id).to_bytes(2, 'big') + client_id
    return bytes((0x10, len(body))) + body


def exact(sock, count):
    out = b''
    while len(out) < count:
        part = sock.recv(count - len(out))
        assert part, 'unexpected EOF'
        out += part
    return out


def listener():
    sock = socket.socket()
    sock.bind(('127.0.0.1', 0))
    sock.listen(8)
    sock.settimeout(5)
    return sock


def no_accept(sock):
    sock.settimeout(.15)
    try:
        conn, _ = sock.accept()
        conn.close()
        raise AssertionError('rejected request reached broker')
    except socket.timeout:
        pass
    finally:
        sock.settimeout(5)


def main():
    binary, backend = sys.argv[1:]
    with listener() as first, listener() as second, tempfile.TemporaryDirectory(prefix='rut-mqtt-') as tmp:
        target1 = f'127.0.0.1:{first.getsockname()[1]}'
        target2 = f'127.0.0.1:{second.getsockname()[1]}'
        for ids in [('alpha', 'alpha'), ('bad-id', 'beta'), ('', 'beta'), ('a' * 24, 'beta')]:
            result = subprocess.run([binary, '--mqtt-proxy', '127.0.0.1:0', ids[0], target1,
                                     ids[1], target2, '--backend', backend],
                                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=5)
            assert result.returncode != 0, (ids, result.stdout)
        log_path = Path(tmp) / 'log'
        with log_path.open('w+') as log:
            proc = subprocess.Popen([binary, '--mqtt-proxy', '127.0.0.1:0', 'alpha', target1,
                                     'beta', target2, '--backend', backend], stdout=log, stderr=log)
            try:
                deadline = time.monotonic() + 20
                while time.monotonic() < deadline:
                    output = log_path.read_text()
                    if proc.poll() is not None:
                        if backend == 'io_uring' and 'io_uring is unavailable' in output:
                            return 77
                        raise RuntimeError(output)
                    match = re.search(r'MQTT proxy listening on 127\.0\.0\.1:(\d+)', output)
                    if match and f'Backend: {backend}' in output:
                        break
                    time.sleep(.05)
                else:
                    raise RuntimeError('startup timeout: ' + log_path.read_text())
                port = int(match[1])
                ping = b'\xc0\x00'
                for client_id, broker, other in [('alpha', first, second), ('beta', second, first)]:
                    packet = connect_packet(client_id)
                    with socket.create_connection(('127.0.0.1', port), timeout=5) as client:
                        client.settimeout(5)
                        client.sendall(packet[:3])
                        no_accept(broker)
                        client.sendall(packet[3:] + ping)
                        peer, _ = broker.accept()
                        with peer:
                            peer.settimeout(5)
                            assert exact(peer, len(packet) + len(ping)) == packet + ping
                            peer.sendall(b'\x20\x02\x00\x00\xd0\x00')
                            assert exact(client, 6) == b'\x20\x02\x00\x00\xd0\x00'
                        no_accept(other)
                invalid = [connect_packet('unknown'), connect_packet('alpha', flags=0),
                           connect_packet('alpha', flags=0x82), connect_packet('alpha', level=5),
                           connect_packet('alpha', name=b'MQIsdp')]
                for packet in invalid:
                    with socket.create_connection(('127.0.0.1', port), timeout=5) as client:
                        client.settimeout(5)
                        client.sendall(packet)
                        try:
                            assert client.recv(1) == b''
                        except ConnectionResetError:
                            pass
                    no_accept(first)
                    no_accept(second)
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
