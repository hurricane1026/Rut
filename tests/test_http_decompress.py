#!/usr/bin/env python3
"""Dual-backend E2E test for decompress(encoding, data[, maxBytes]) builtin (gzip, deflate, identity, bombs, malformed)."""
import argparse
import gzip
import http.client
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import time
import zlib


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--server', required=True)
    parser.add_argument('--backend', choices=('epoll', 'io_uring'), required=True)
    args = parser.parse_args()

    source = '''
route GET "/ready" { return 204 }

route POST "/decompress" {
    let enc = req.header("Content-Encoding").or("identity")
    let decoded = decompress(enc, req.body, 1024)
    guard let plain = decoded else { return 400 }
    return response(200, body: plain)
}

route POST "/decompress-16k" {
    let enc = req.header("Content-Encoding").or("identity")
    let decoded = decompress(enc, req.body, 16000)
    guard let plain = decoded else { return 400 }
    return response(200, body: plain)
}

route POST "/decompress-max" {
    let enc = req.header("Content-Encoding").or("identity")
    let decoded = decompress(enc, req.body)
    guard let plain = decoded else { return 400 }
    if plain.count == 65536 { return 200 } else { return 500 }
}
'''

    with tempfile.TemporaryDirectory(prefix='rut_decompress_') as tmp:
        script = Path(tmp) / 'decomp.rut'
        script.write_text(source, encoding='utf-8')
        log = Path(tmp) / 'rut.log'
        probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        probe.bind(('127.0.0.1', 0))
        port = probe.getsockname()[1]
        probe.close()
        cmd = [args.server, '--port', str(port), '--shards', '1',
               '--backend', args.backend, str(script)]
        with open(log, 'wb') as log_file:
            process = subprocess.Popen(cmd, stdout=log_file, stderr=subprocess.STDOUT)
            try:
                deadline = time.monotonic() + 20
                ready = False
                while time.monotonic() < deadline:
                    if process.poll() is not None:
                        text = log.read_text(errors='replace')
                        if process.returncode == 77 or ('io_uring' in text and 'ENOSYS' in text):
                            return 77
                        raise AssertionError((process.returncode, text))
                    try:
                        conn = http.client.HTTPConnection('127.0.0.1', port, timeout=1)
                        conn.request('GET', '/ready')
                        if conn.getresponse().status == 204:
                            ready = True
                            conn.close()
                            break
                        conn.close()
                    except OSError:
                        time.sleep(0.05)
                assert ready, log.read_text(errors='replace')

                def post(enc, body, path='/decompress'):
                    conn = http.client.HTTPConnection('127.0.0.1', port, timeout=5)
                    hdrs = {'Content-Encoding': enc} if enc is not None else {}
                    conn.request('POST', path, body=body, headers=hdrs)
                    resp = conn.getresponse()
                    data = resp.read()
                    conn.close()
                    return resp.status, data

                sample = b'{"msg":"hello decompress","seq":42}' * 10
                assert len(sample) < 1024

                # 1. gzip round-trip
                gz = gzip.compress(sample)
                st, data = post('gzip', gz)
                assert st == 200 and data == sample, (st, data)

                # 2. deflate (zlib) round-trip
                df = zlib.compress(sample)
                st, data = post('deflate', df)
                assert st == 200 and data == sample, (st, data)

                # 3. identity round-trip
                st, data = post('identity', sample)
                assert st == 200 and data == sample, (st, data)

                # 4. Compression bomb (4096 bytes > 1024 maxBytes) rejected fail-closed
                bomb = gzip.compress(b'A' * 4096)
                assert len(bomb) < 100
                st, _ = post('gzip', bomb)
                assert st == 400, st

                # 5. Truncated & trailing garbage rejected
                st, _ = post('gzip', gz[:-4])
                assert st == 400, st
                st, _ = post('gzip', gz + b'X')
                assert st == 400, st

                # 6. Unknown encoding rejected
                st, _ = post('lz4', sample)
                assert st == 400, st

                # 7. Incompressible 16000-byte gzip input (> 16000 compressed bytes) succeeds
                # end-to-end within H1's 16 KiB single-slice recv/send buffers (full 65536-byte
                # incompressible gzip > 65536 is covered in test_http_compress.cc).
                incompressible = os.urandom(16000)
                incomp_gz = gzip.compress(incompressible)
                assert len(incomp_gz) > 16000, len(incomp_gz)
                st, data = post('gzip', incomp_gz, path='/decompress-16k')
                assert st == 200 and data == incompressible, (st, len(data))

                # 8. Default maxBytes (65536) accepts exactly 65536 bytes and rejects 65537 bytes
                exact_max = gzip.compress(b'B' * 65536)
                st, _ = post('gzip', exact_max, path='/decompress-max')
                assert st == 200, st
                over_max = gzip.compress(b'B' * 65537)
                st, _ = post('gzip', over_max, path='/decompress-max')
                assert st == 400, st

                print(f'PASS: {args.backend} decompress (gzip, deflate, identity, bomb, malformed, incompressible-16k, max-64k)')
            finally:
                if process.poll() is None:
                    process.terminate()
                try:
                    process.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    process.kill(); process.wait()
                    raise AssertionError('gateway shutdown timeout')
                if process.returncode not in (0, 77):
                    raise AssertionError((process.returncode, log.read_text(errors='replace')))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
