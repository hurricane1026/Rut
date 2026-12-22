#!/usr/bin/env python3
"""Dual-backend E2E test for rsaOaepEncrypt/Decrypt (RSA-OAEP-256) and jweEncrypt/Decrypt (RFC 7516 A256GCM)."""
import argparse
import base64
import http.client
import json
from pathlib import Path
import socket
import subprocess
import tempfile
import time

PUB_2048 = """-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAp1uH+Q7ZuOE2je8aN9CE
RRR4WVtkBuCeuEcV21TFjxEsAAcjo6s4vr3c23EtH3OrHRMX5RLkQloqPy48a6h0
rpeBWOsF8FJtcouQw8eL4YnHUlQ9S3Isp1wIvROPW7jQ3qtwv45DvrsFxy8Rjsqw
PBn0qZNs+NpXa0nlHjAx2BjofNwC3jilft3j2ukdmGIZLk6uHPwu5cqgw6IKclb5
hNuk93Ii4Sf1/hEfExClFYm3H05iEdEsWlO0uBY+2pIEFGSL2CGvnKlU9vNmXBBN
Ipz/dotBtlu7wEoupLgnJNuvK4j0qJQr9dxfOmafR+B9CZj5s3h+1+ctqnCaMDdh
YQIDAQAB
-----END PUBLIC KEY-----
"""
PRIV_2048 = """-----BEGIN PRIVATE KEY-----
MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQCnW4f5Dtm44TaN
7xo30IRFFHhZW2QG4J64RxXbVMWPESwAByOjqzi+vdzbcS0fc6sdExflEuRCWio/
LjxrqHSul4FY6wXwUm1yi5DDx4vhicdSVD1LciynXAi9E49buNDeq3C/jkO+uwXH
LxGOyrA8GfSpk2z42ldrSeUeMDHYGOh83ALeOKV+3ePa6R2YYhkuTq4c/C7lyqDD
ogpyVvmE26T3ciLhJ/X+ER8TEKUVibcfTmIR0SxaU7S4Fj7akgQUZIvYIa+cqVT2
82ZcEE0inP92i0G2W7vASi6kuCck268riPSolCv13F86Zp9H4H0JmPmzeH7X5y2q
cJowN2FhAgMBAAECggEAGrB2rUnof9ruu9DjUf5fcbLThJCWEaC1vzaa7jkFLo0z
Aqggz2Opb4XQ2HAinY7xPXhDicUrAMfnT98cRKD/Rq6jsp38evhyOt+2DPrgPG4g
CumjQsppA6GiRSD+7kY5jSEzIGFcPWkPAVZoyuhZFaSgB4Ea0k7jvRjyQI+4Czmf
ZkLK5DxAPEi633Ubyrp/VM8/2RfmomOfHDQ8/4h03AjFdx508YxkvEKYOm8UkF0D
lRZ8jjpytCn5vvZ9wOySwV2PyxgCfEL3JS8Nm1y/oIGiIlOeuUeaiMUUvjKaoQ72
1jxEXQIuKt7xzvJg3JIegRkve79JJMILgOr+h+kkhwKBgQDiN7xC7GIZB93PcK2l
0j4vMXsKqkwoKYtRpYcbMN12EeZiaaWdtISQjVqoKYB9Rlz8E6WRJRidc+gvuw8k
0z7B1PMDoYK6f0rWLvAlOyYebf4VoUBIBMamj4O8gTxisb5RcrDi40r9Q5qgaity
Nz3GtUXmR1Wk5hp9RjaVHiWjUwKBgQC9ZATEC/hD+UXiUej9ep4v4t+NDVANiZ++
B/ddPWXC+YZ/aYNIBlVgKHWXmVmCXYUuHcVo0c1FBe1giu2vCl3ig6CU0vJxkyZx
WtmVNOSr6cEajYsfyNG48umbV9TCN3tHbXLbf0r9m+Dz26cv+yR65sH+z/Fmg9ps
fqsGSQ3l+wKBgAbCL4e4VD33NDNMZIO9wknaqpho+hmBFD5+OYkgbp1mb4GlMmOB
zywabQj1JHeZsJF/bMTnXNLncZprdkpdXVShLhl/q84ym2PGxzn1iHAETUEMLkV4
jw7O3tq06b7xHISGbq54p/blHCuKwH2LFPdo1wvIOdDRZx0zCdJusiUtAoGBAIb3
cC4GGbbXPeY7WT7K01Bs7cMnaZU8LorOQoo/5vU7vY2vM89wNAeCzcprjk5JN0/W
B4jbet1li/TxDNFhIeb6xsVIT16A7zR4+fZK62tX+jViCXNtOYgEFFaQER8XStNs
PB4QaPCy1WzzbAHVh/nN2RIuPmpALLiEzHx+M1lhAoGBAMap3IdeAINN9WzX2xZW
bc1KPydcSpfTdU4HYZf7NuEe/tMsDiLzXVzj67NL7PoCXJTmeY9Y8oCZnfRfBa+K
PzdGQy2T60Hu5te973st+zmBiE9BDyBWtp8WXbJvK7zU7XKcCPuZJBOTHcs3Acu1
jfkttxR9hWo7T/Kx5tVM9qYY
-----END PRIVATE KEY-----
"""
PUB_OTHER = """-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEArzTBJKB0lP6StHr6Ehu5
vZRevFGCOuBLjWvr6d/qIIrWuJcHuhln5/ADqwTFZVpKKis0Y+77LaG3HuYpX31X
YPJ0sQ2ekZqvJ3RkowjtqrJt8Bfi5Hp5doRWAw9I31z0HlZXYiW4WbWLa7zJhpPt
VvNLCxou9XbXT4CAeEan66BDpvKWoZYLme577W5Lbpql2kwZWxdd52c30JBrOAY4
665fyKKv0Md1tyErbSLszhEmwfhYZuNhtjB8TDKc55dIpra+O8Xl28zK+by1xtjm
8NGutFGoynlcz42Okkq/IAvT4f5bVhbjoEQevlN+8r+Ob01/CIVg5+9wVIuskd1G
rQIDAQAB
-----END PUBLIC KEY-----
"""
PRIV_OTHER = """-----BEGIN PRIVATE KEY-----
MIIEvAIBADANBgkqhkiG9w0BAQEFAASCBKYwggSiAgEAAoIBAQCvNMEkoHSU/pK0
evoSG7m9lF68UYI64EuNa+vp3+ogita4lwe6GWfn8AOrBMVlWkoqKzRj7vstobce
5ilffVdg8nSxDZ6Rmq8ndGSjCO2qsm3wF+Lkenl2hFYDD0jfXPQeVldiJbhZtYtr
vMmGk+1W80sLGi71dtdPgIB4RqfroEOm8pahlguZ7nvtbktumqXaTBlbF13nZzfQ
kGs4Bjjrrl/Ioq/Qx3W3ISttIuzOESbB+Fhm42G2MHxMMpznl0imtr47xeXbzMr5
vLXG2Obw0a60UajKeVzPjY6SSr8gC9Ph/ltWFuOgRB6+U37yv45vTX8IhWDn73BU
i6yR3UatAgMBAAECggEABHEccm7E9eAMXRn/DAV67IT9791LJW35TGEPjpLYLzIF
5pEhp4SsXzN1DFlnHb4vwijtP5lX8dy3NUfVha+6TuFmtvRm8D8RMLlhMcbwq5Kx
edRJMsyuFqSdP5+cE9mZ8Mj0ly7ooRGassULAOfwLPOnE+V6ikuUgtX5q9Lyv+T5
/ixvo2r/1qiiKxBvP+Sky9uK4CLDrwhxYB9jnQnwGBgUK1M05hDAWoZ3fHHbNqam
p8LfWrXlAkiqNiThQ/lc6E2QHmuXawnPqzYHM3jNTaSK0z7xQGLBlYI4OEvdD38C
giC9WKbqC8MjhwLuwSUEHhnh3DKcPOjBG2YlWjxWAQKBgQDjSdDDTt5aVPYyOR2n
/t9BnZvGA9c9bIfrAGL+mSgS3KyEXDG0xDdi0PsbJY8VOcnqhA9PSyPSWlRShFzV
3ecjoG9hhbvTyvOuDT0PLZ/pZoJ2Q4rIOBosVnURX1E9xUmibcmzGUKuwNVEdwJ+
SvKauPcKGuzNDMxztgT870rzAQKBgQDFVqv8LRn0WIrD7zvd28HBr1jtd9D815uF
HlTBOGXyl35PsKPKtC0XZtTJL7hB0Isi6Nrrb4c191/memWfdl67nB+y/0VWnEDG
e5s+hOJHgY0CszhbFwgQJygXvI2YkJkNw4R5Lv+z9as02mPCUbTgIFfZc5IxeXPg
A6OdKfoPrQKBgDjc4sm6FY7r6pwuBeldrmUwFSS5GURYvrhgZGPl1UzCwLZsilL7
NBAY0Hm+L8nTp1xwpZPk7JVX2/i4/LDUz1rubG8tkgwunkBRN5FwjK1L5B/KThJB
Vur4xlkOS7j0frOQXAHes/wcaj6yt4D5JzDmTYfNrKiwJwZb52uQQmQBAoGAA8Xd
cevW1DIhLQ/U4DAEa1ST6a5hw4PHyGrFChCu+k1lL9bbutNpDUp9BP+xkSiQkHFN
RjUSq7h4D+sFKGBV/VZF0OFKjRZdsq3IURCvVtimPof4qt0s3UoyXQnQ1zrkgjvb
u4lngCRRSqhmQd/YCnTz2Qd5oxKEYaMQLMARtN0CgYA6UMVuR8fsNCpk6KqIzBoe
MwsPaddOPezyx9DJv2TufP4hW9sZ5cUvq1rfDb7fe361x74UF34+GolhIl8En6DZ
u0CyK2/GQ2IsiVcYI17gcoccTLWMD1vnjAN2C0ZYHxFKsy07iJ8XAIUPU687R92s
9zCz+BdaGUMAW1h1rLSxmQ==
-----END PRIVATE KEY-----
"""
PUB_1024 = """-----BEGIN PUBLIC KEY-----
MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDdK0blrJcS9aKW1fPsVrshz4VG
koc5RNXNvD8oKKSkRhe+0nXO3m3rAoNHhueDh2QYZdLdbj5RDfVG+Xs/elL5KwWi
W+966AcE2ZfS9RbkPAFQW863tye7WutzifE+3MYSTKcqaKawxj4ECoR31TeoYrJe
0h7QcWdx0jbVK43CpQIDAQAB
-----END PUBLIC KEY-----
"""
PRIV_1024 = """-----BEGIN PRIVATE KEY-----
MIICdgIBADANBgkqhkiG9w0BAQEFAASCAmAwggJcAgEAAoGBAN0rRuWslxL1opbV
8+xWuyHPhUaShzlE1c28PygopKRGF77Sdc7ebesCg0eG54OHZBhl0t1uPlEN9Ub5
ez96UvkrBaJb73roBwTZl9L1FuQ8AVBbzre3J7ta63OJ8T7cxhJMpypoprDGPgQK
hHfVN6hisl7SHtBxZ3HSNtUrjcKlAgMBAAECgYAEvPSb3wKtiU2eZZ8AJSuFIej9
Bg6Xj331Fl9UAOrmCgpgMCoN8H3yVu9xDNbQ3omqbCQEUmRLYD0s9BNL3NcCLU9C
PICpRcT1jnwF/woJnb8f+qP5+VjnIx8YzezYGXPVjqdEVbgwC3119ZnSJdKXMalu
UPTfhq18DFd6UAt+UQJBAPxe4fHpxiFI8UOIGJvGrg2qifPTU/Q4B+6SoBmYBmqN
Mspqk9qEg/7FBgKONyzxHGYYFiquQ+OTljeM1ysIoNcCQQDgWYYcLvSD9xaa4PZT
eO95U4sB4cAlmkd5zBNvUY7Rx0afQpt7E0QtTm0QBlgPtTjLn2SpxoYSYk/3YJLg
GXzjAkEA4rpjhzCc/b5IcoFMina+XCzAbzuGizvjdGRqTVQVP5jG7q89Ue4Hn9Vm
Btm5nDipaNdu4r1Y5JXtOM7haBoCVQJAStQxUgcrUTTB2mi8YD0PCtWdoMQOVbxu
qKYzuUZnr3qbCJWrzFIxxDbLU7P5/UtBpVEFv0bTAyC9cVJJyutVZwJAQslEbpcx
uSaolBc3E0spUx/RR1e9xuKlt4APefqcA2uub6CPBg2ApwHIuvLUoIhbxiz+Jdju
hVG+Unt+UTJrxA==
-----END PRIVATE KEY-----
"""


def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode('ascii')


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--server', required=True)
    parser.add_argument('--backend', choices=('epoll', 'io_uring'), required=True)
    args = parser.parse_args()

    source = '''
route GET "/ready" { return 204 }

route POST "/oaep/enc" {
    guard let pemEnd = parseInt(req.header("X-Pem-End").or("")) else { return 400 }
    let body = req.bodyBytes
    guard let pem = body.slice(0, pemEnd) else { return 400 }
    guard let data = body.slice(pemEnd, body.count) else { return 400 }
    let enc = rsaOaepEncrypt(pem, data)
    guard let out = enc else { return 422 }
    return response(200, body: out)
}

route POST "/oaep/dec" {
    guard let pemEnd = parseInt(req.header("X-Pem-End").or("")) else { return 400 }
    let body = req.bodyBytes
    guard let pem = body.slice(0, pemEnd) else { return 400 }
    guard let data = body.slice(pemEnd, body.count) else { return 400 }
    let dec = rsaOaepDecrypt(pem, data)
    guard let out = dec else { return 403 }
    return response(200, body: out)
}

route POST "/jwe/enc" {
    guard let pemEnd = parseInt(req.header("X-Pem-End").or("")) else { return 400 }
    let body = req.bodyBytes
    guard let pem = body.slice(0, pemEnd) else { return 400 }
    guard let data = body.slice(pemEnd, body.count) else { return 400 }
    let enc = jweEncrypt(pem, data)
    guard let out = enc else { return 422 }
    return response(200, body: out)
}

route POST "/jwe/dec" {
    guard let pemEnd = parseInt(req.header("X-Pem-End").or("")) else { return 400 }
    let body = req.bodyBytes
    guard let pem = body.slice(0, pemEnd) else { return 400 }
    guard let data = body.slice(pemEnd, body.count) else { return 400 }
    let dec = jweDecrypt(pem, data)
    guard let out = dec else { return 403 }
    return response(200, body: out)
}
'''

    with tempfile.TemporaryDirectory(prefix='rut_rsa_jwe_') as tmp:
        script = Path(tmp) / 'jwe.rut'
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

                def post(path, pem_str, payload: bytes):
                    pem_b = pem_str.encode('ascii')
                    conn = http.client.HTTPConnection('127.0.0.1', port, timeout=5)
                    conn.request('POST', path, body=pem_b + payload, headers={
                        'X-Pem-End': str(len(pem_b)),
                    })
                    resp = conn.getresponse()
                    data = resp.read()
                    conn.close()
                    return resp.status, data

                # 1. RSA-OAEP-256 round-trip (non-empty + empty)
                for pt in (b'secret-cek-32-bytes-0123456789ab', b''):
                    st, ct = post('/oaep/enc', PUB_2048, pt)
                    assert st == 200 and len(ct) == 256, (st, len(ct))
                    st, dec = post('/oaep/dec', PRIV_2048, ct)
                    assert st == 200 and dec == pt, (st, dec)

                # 2. RSA-OAEP tamper, wrong key, weak 1024-bit key rejection
                st, ct = post('/oaep/enc', PUB_2048, b'hello-oaep')
                assert st == 200
                bad_ct = bytearray(ct); bad_ct[0] ^= 0x01
                assert post('/oaep/dec', PRIV_2048, bytes(bad_ct))[0] == 403
                assert post('/oaep/dec', PRIV_OTHER, ct)[0] == 403
                assert post('/oaep/enc', PUB_1024, b'weak')[0] == 422
                assert post('/oaep/enc', PUB_2048, b'x' * 200)[0] == 422  # exceeds 2048-bit OAEP-SHA256 max (190B)

                # 3. JWE Compact Serialization round-trip (non-empty + empty + >8 KiB payload)
                for pt in (b'{"sub":"alice","scope":"admin"}', b'', b'L' * 9000):
                    st, tok = post('/jwe/enc', PUB_2048, pt)
                    assert st == 200, (st, tok)
                    parts = tok.decode('ascii').split('.')
                    assert len(parts) == 5, parts
                    hdr = json.loads(base64.urlsafe_b64decode(parts[0] + '==='))
                    assert hdr == {'alg': 'RSA-OAEP-256', 'enc': 'A256GCM'}, hdr
                    st, dec = post('/jwe/dec', PRIV_2048, tok)
                    assert st == 200 and dec == pt, (st, dec)

                # 4. JWE security & tamper tests (all must fail closed with 403)
                st, tok = post('/jwe/enc', PUB_2048, b'jwe-payload')
                assert st == 200
                parts = tok.decode('ascii').split('.')

                # 4a. Wrong private key
                assert post('/jwe/dec', PRIV_OTHER, tok)[0] == 403
                # 4b. Algorithm confusion header (alg=dir / alg=RSA1_5 / crit / trailing comma)
                for bad_hdr in (
                    b'{"alg":"dir","enc":"A256GCM"}',
                    b'{"alg":"RSA1_5","enc":"A256GCM"}',
                    b'{"alg":"RSA-OAEP-256","enc":"A128GCM"}',
                    b'{"alg":"RSA-OAEP-256","enc":"A256GCM","crit":"exp"}',
                    b'{"alg":"RSA-OAEP-256","enc":"A256GCM",}',
                    b'{"alg":"RSA-OAEP-256","enc":"A256GCM","kid":"1"}',  # AAD mismatch!
                ):
                    forged = '.'.join([b64u(bad_hdr)] + parts[1:]).encode('ascii')
                    assert post('/jwe/dec', PRIV_2048, forged)[0] == 403, bad_hdr
                # 4c. Tamper each of encrypted_key, iv, ciphertext, tag
                for idx in (1, 2, 3, 4):
                    p = list(parts)
                    raw = bytearray(base64.urlsafe_b64decode(p[idx] + '==='))
                    raw[0] ^= 0x01
                    p[idx] = b64u(bytes(raw))
                    assert post('/jwe/dec', PRIV_2048, '.'.join(p).encode('ascii'))[0] == 403, idx
                # 4d. Malformed segment counts & padded base64url
                assert post('/jwe/dec', PRIV_2048, '.'.join(parts[:4]).encode('ascii'))[0] == 403
                assert post('/jwe/dec', PRIV_2048, (tok.decode('ascii') + '.x').encode('ascii'))[0] == 403
                assert post('/jwe/dec', PRIV_2048, (parts[0] + '==.' + '.'.join(parts[1:])).encode('ascii'))[0] == 403
                # 4e. Weak 1024-bit key rejected on JWE encrypt
                assert post('/jwe/enc', PUB_1024, b'weak')[0] == 422

                print(f'PASS: {args.backend} RSA-OAEP-256 & JWE (RFC 7516 A256GCM) round-trip & tamper tests')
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
