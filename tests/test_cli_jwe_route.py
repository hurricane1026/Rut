#!/usr/bin/env python3
"""Exercise the fixed JWE route with the public test key and fixtures."""
from pathlib import Path
import re
import socket
import subprocess
import sys
import tempfile
import time

COMPACT = ("eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIn0..AAECAwQFBgcICQoL."
           "PCClbqfH-DnrKO__xJsdT_4.XtZlqpvG3GR9Dwn-LOm-vA")
EMPTY = ("eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIn0..DA0ODxAREhMUFRYX.."
         "NrSete004ormCLko4Mh23Q")
SOURCE = '''
route GET "/fixture" {
    let pending = jweDecryptDirA256Gcm(req.header("X-Compact").or(""))
    guard let plain = pending else { return 401 }
    if plain == b"{\\"sub\\":\\"fixture\\"}" { return 204 } else { return 403 }
}
route GET "/empty" {
    let pending = jweDecryptDirA256Gcm(req.header("X-Compact").or(""))
    guard let plain = pending else { return 401 }
    if plain.isEmpty { return 204 } else { return 403 }
}
'''


def request(port, path, token):
    with socket.create_connection(('127.0.0.1', port), timeout=5) as sock:
        message = (f'GET {path} HTTP/1.1\r\nHost: localhost\r\n'
                   f'X-Compact: {token}\r\nConnection: close\r\n\r\n')
        sock.sendall(message.encode('ascii'))
        data = bytearray()
        while True:
            part = sock.recv(4096)
            if not part:
                break
            data.extend(part)
        return int(bytes(data).split(b' ', 2)[1])


def main():
    binary, backend = sys.argv[1:]
    with tempfile.TemporaryDirectory(prefix='rut-jwe-route-') as tmp:
        root = Path(tmp)
        source = root / 'main.rut'
        source.write_text(SOURCE)
        key = root / 'key'
        key.write_bytes(bytes(range(32)))
        key.chmod(0o600)
        args = [binary, '0', str(source), '--backend', backend, '--shards', '1',
                '--no-pin', '--drain', '0']
        missing = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=20)
        if backend == 'io_uring' and b'io_uring is unavailable' in missing.stdout:
            return 77
        assert missing.returncode != 0 and b'Listening on port' not in missing.stdout, missing.stdout
        log_path = root / 'log'
        with log_path.open('w+') as log:
            proc = subprocess.Popen(args + ['--jwe-key-file', str(key)], stdout=log, stderr=log)
            try:
                until = time.monotonic() + 30
                port = None
                while time.monotonic() < until:
                    text = log_path.read_text()
                    if proc.poll() is not None:
                        if backend == 'io_uring' and 'io_uring is unavailable' in text:
                            return 77
                        raise AssertionError(text)
                    match = re.search(r'Listening on port (\d+) with', text)
                    if match:
                        port = int(match.group(1))
                        break
                    time.sleep(.05)
                assert port is not None, log_path.read_text()
                assert request(port, '/fixture', COMPACT) == 204
                assert request(port, '/fixture', EMPTY) == 403
                assert request(port, '/empty', EMPTY) == 204
                assert request(port, '/fixture', 'invalid') == 401
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
                    raise AssertionError('shutdown timeout')
            assert proc.returncode == 0, log_path.read_text()
    return 0


if __name__ == '__main__':
    sys.exit(main())
