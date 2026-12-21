#!/usr/bin/env python3
"""Dual-backend E2E test for aesGcmEncrypt / aesGcmDecrypt with NIST SP 800-38D / RFC 5116 vectors and tamper checks."""
import argparse
import binascii
import gzip
import http.client
from pathlib import Path
import socket
import subprocess
import tempfile
import time


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--server', required=True)
    parser.add_argument('--backend', choices=('epoll', 'io_uring'), required=True)
    args = parser.parse_args()

    source = '''
route GET "/ready" { return 204 }

route POST "/seal" {
    guard let keyEnd = parseInt(req.header("X-Key-End").or("")) else { return 400 }
    guard let nonceEnd = parseInt(req.header("X-Nonce-End").or("")) else { return 400 }
    guard let aadEnd = parseInt(req.header("X-AAD-End").or("")) else { return 400 }
    let body = req.bodyBytes
    guard let keyBytes = body.slice(0, keyEnd) else { return 400 }
    guard let nonceBytes = body.slice(keyEnd, nonceEnd) else { return 400 }
    guard let aadBytes = body.slice(nonceEnd, aadEnd) else { return 400 }
    guard let plainBytes = body.slice(aadEnd, body.count) else { return 400 }
    let sealed = aesGcmEncrypt(keyBytes, nonceBytes, plainBytes, aadBytes)
    guard let out = sealed else { return 422 }
    return response(200, body: out)
}

route POST "/open" {
    guard let keyEnd = parseInt(req.header("X-Key-End").or("")) else { return 400 }
    guard let nonceEnd = parseInt(req.header("X-Nonce-End").or("")) else { return 400 }
    guard let aadEnd = parseInt(req.header("X-AAD-End").or("")) else { return 400 }
    let body = req.bodyBytes
    guard let keyBytes = body.slice(0, keyEnd) else { return 400 }
    guard let nonceBytes = body.slice(keyEnd, nonceEnd) else { return 400 }
    guard let aadBytes = body.slice(nonceEnd, aadEnd) else { return 400 }
    guard let ctBytes = body.slice(aadEnd, body.count) else { return 400 }
    let opened = aesGcmDecrypt(keyBytes, nonceBytes, ctBytes, aadBytes)
    guard let plain = opened else { return 403 }
    return response(200, body: plain)
}

route POST "/roundtrip-compressed" {
    guard let expectedLen = parseInt(req.header("X-Expected-Len").or("")) else { return 400 }
    guard let plain = decompress("gzip", req.bodyBytes, 65536) else { return 400 }
    guard let sealed = aesGcmEncrypt("0123456789abcdef0123456789abcdef", "0123456789ab", plain, "aad") else { return 422 }
    guard let opened = aesGcmDecrypt("0123456789abcdef0123456789abcdef", "0123456789ab", sealed, "aad") else { return 403 }
    guard sealed.count == expectedLen else { return 500 }
    guard opened == plain else { return 501 }
    guard let bad = aesGcmDecrypt("0123456789abcdef0123456789abcdef", "0123456789ab", sealed, "bad") else { return 200 }
    return 409
}
'''

    with tempfile.TemporaryDirectory(prefix='rut_aes_gcm_') as tmp:
        script = Path(tmp) / 'gcm.rut'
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

                def post(path, key_hex, nonce_hex, aad_hex, body, extra_headers=None):
                    key_b = binascii.unhexlify(key_hex)
                    nonce_b = binascii.unhexlify(nonce_hex)
                    aad_b = binascii.unhexlify(aad_hex)
                    packed = key_b + nonce_b + aad_b + body
                    k_end = len(key_b)
                    n_end = k_end + len(nonce_b)
                    a_end = n_end + len(aad_b)
                    headers = {
                        'X-Key-End': str(k_end),
                        'X-Nonce-End': str(n_end),
                        'X-AAD-End': str(a_end),
                    }
                    if extra_headers:
                        headers.update(extra_headers)
                    conn = http.client.HTTPConnection('127.0.0.1', port, timeout=5)
                    conn.request('POST', path, body=packed, headers=headers)
                    resp = conn.getresponse()
                    data = resp.read()
                    conn.close()
                    return resp.status, data

                # NIST SP 800-38D Test Case 4 (AES-128-GCM with AAD)
                k128 = 'feffe9928665731c6d6a8f9467308308'
                iv12 = 'cafebabefacedbaddecaf888'
                aad = 'feedfacedeadbeeffeedfacedeadbeefabaddad2'
                pt = binascii.unhexlify(
                    'd9313225f88406e5a55909c5aff5269a'
                    '86a7a9531534f7da2e4c303d8a318a72'
                    '1c3c0c95956809532fcf0e2449a6b525'
                    'b16aedf5aa0de657ba637b39'
                )
                expected_ct_tag = binascii.unhexlify(
                    '42831ec2217774244b7221b784d0d49c'
                    'e3aa212f2c02a4e035c17e2329aca12e'
                    '21d514b25466931c7d8f6a5aac84aa05'
                    '1ba30b396a0aac973d58e091'
                    '5bc94fbc3221a5db94fae95ae7121a47'
                )
                st, sealed = post('/seal', k128, iv12, aad, pt)
                assert st == 200 and sealed == expected_ct_tag, (st, sealed.hex())

                st, opened = post('/open', k128, iv12, aad, sealed)
                assert st == 200 and opened == pt, (st, opened.hex())

                # NIST SP 800-38D Test Case 16 (AES-256-GCM with AAD)
                k256 = 'feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308'
                expected_ct256_tag = binascii.unhexlify(
                    '522dc1f099567d07f47f37a32a84427d'
                    '643a8cdcbfe5c0c97598a2bd2555d1aa'
                    '8cb08e48590dbb3da7b08b1056828838'
                    'c5f61e6393ba7a0abcc9f662'
                    '76fc6ece0f4e1768cddf8853bb2d551b'
                )
                st, sealed256 = post('/seal', k256, iv12, aad, pt)
                assert st == 200 and sealed256 == expected_ct256_tag, (st, sealed256.hex())

                st, opened256 = post('/open', k256, iv12, aad, sealed256)
                assert st == 200 and opened256 == pt, (st, opened256.hex())

                # Empty plaintext with AAD round-trip
                st, empty_sealed = post('/seal', k256, iv12, aad, b'')
                assert st == 200 and len(empty_sealed) == 16, (st, len(empty_sealed))
                st, empty_opened = post('/open', k256, iv12, aad, empty_sealed)
                assert st == 200 and empty_opened == b'', (st, empty_opened)

                # Negative tamper tests (all must fail closed with 403)
                bad_ct = bytearray(sealed256)
                bad_ct[0] ^= 0x01
                assert post('/open', k256, iv12, aad, bytes(bad_ct))[0] == 403

                bad_tag = bytearray(sealed256)
                bad_tag[-1] ^= 0x80
                assert post('/open', k256, iv12, aad, bytes(bad_tag))[0] == 403

                assert post('/open', k256, iv12, 'deadbeef', sealed256)[0] == 403
                assert post('/open', k256, '00' * 12, aad, sealed256)[0] == 403
                assert post('/open', '00' * 32, iv12, aad, sealed256)[0] == 403
                assert post('/open', k256, iv12, aad, sealed256[:15])[0] == 403

                # Invalid key/nonce lengths fail closed on seal (422)
                assert post('/seal', '00' * 24, iv12, aad, pt)[0] == 422
                assert post('/seal', k256, '00' * 16, aad, pt)[0] == 422

                # Large payloads above the 16,352-byte ordinary slice boundary
                # (16337 -> 16353B ciphertext+tag, plus 16384/20000/32768B plaintext;
                # must allocate request-owned output via SliceArena::alloc_bulk).
                # Sent gzip-compressed so the request fits within H1's 16 KiB single-slice recv buffer.
                # Note: 32768B stays under the 256 KiB per-request arena budget even with the
                # existing guard-let double evaluation of JsonOp results; full 65536B crypto
                # coverage lives in test_crypto_c.c.
                for large_len in (16337, 16384, 20000, 32768):
                    large_pt = (b'0123456789abcdef' * ((large_len + 15) // 16))[:large_len]
                    large_gz = gzip.compress(large_pt)
                    assert len(large_gz) < 1024, len(large_gz)
                    conn = http.client.HTTPConnection('127.0.0.1', port, timeout=5)
                    conn.request('POST', '/roundtrip-compressed', body=large_gz,
                                 headers={'X-Expected-Len': str(large_len + 16)})
                    resp = conn.getresponse()
                    resp.read()
                    st = resp.status
                    conn.close()
                    assert st == 200, (large_len, st)

                # Also verify raw wire round-trip right around 16 KiB single-slice H1 capacity.
                wire_pt = bytes((i * 37 + 11) & 0xFF for i in range(16000))
                st, wire_sealed = post('/seal', k256, iv12, aad, wire_pt)
                assert st == 200 and len(wire_sealed) == 16016, (st, len(wire_sealed))
                st, wire_opened = post('/open', k256, iv12, aad, wire_sealed)
                assert st == 200 and wire_opened == wire_pt, (st, len(wire_opened))

                print(f'PASS: {args.backend} AES-128/256-GCM NIST SP 800-38D vectors, tamper & bulk-payload tests')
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
