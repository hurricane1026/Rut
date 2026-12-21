#!/usr/bin/env python3
"""Dual-backend E2E test for req.tlsServerName, req.tlsClientSubject, req.tlsClientIssuer, req.tlsClientSan."""
import argparse
import http.client
from pathlib import Path
import re
import ssl
import subprocess
import tempfile
import time

from test_cli_access_log_host import known_io_uring_environment_failure



SAN_CLIENT_CERT = """-----BEGIN CERTIFICATE-----
MIIDSTCCAjGgAwIBAgIUATb4JCu7Wwys9wsVmmw2kTCYlOYwDQYJKoZIhvcNAQEL
BQAwJzEQMA4GA1UECgwHUnV0VGVzdDETMBEGA1UEAwwKYXBpLWNsaWVudDAeFw0y
NjEyMjAxNzI5MjlaFw0zNjEyMTgxNzI5MjlaMCcxEDAOBgNVBAoMB1J1dFRlc3Qx
EzARBgNVBAMMCmFwaS1jbGllbnQwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEK
AoIBAQDmPOmuYumG4Qho3JmzSHIicPzrZJILflLSgeM3dRSOgKXJOl2t3/OCJV0+
sESl9GrFbsx6R2Z1/UQV+Qg/WsZ+KTc50300rMo5zCTJBQzRCBRbpM9CoV+gDjRZ
8ugjav5aNQiiFDFVw7yh++eFkfJuifSMeypRQxGmSB0YU4OyhH8OFgDKuLo0bmQE
6XsRM/n4gTafSwScQleEKnNaDelIDEzHhfE0usmNCVzjemrumnFEqEl7/L4wcGkX
Lop0fHVDGGneFZpVqW5zEd/IMTWk761NuztCxYj/X7Pp1jWof3WYmCMa0+mlsVYU
OmGom4H3P7S1n0nJpPKof6WdkradAgMBAAGjbTBrMA8GA1UdEwEB/wQFMAMBAf8w
WAYDVR0RBFEwT4IPc3ZjLmV4YW1wbGUuY29thiVzcGlmZmU6Ly9jbHVzdGVyLmxv
Y2FsL25zL3Byb2Qvc2EvYXBpgQ9vcHNAZXhhbXBsZS5jb22HBH8AAAEwDQYJKoZI
hvcNAQELBQADggEBABJEeOGEmPOPq4Wwq8TOStGYfIj1XlEuCsx1odnbCRktlpjc
KhGQa+zhR/xlJStAkHBCDa12VK3Lpl6gGSSgx00HnSaDyDniDMUwqPAnUO4wqdd0
J5Kmpe78Y2wHUDUxxzqCLoX116uIPazbZA1H1dF6lucQU8gEzQIApmZDe7iw0GRq
13MsL1nrVfU+xttiX5nwF6aQdJNwDpfmhuS497sa+iCj/M4mfjmZZ27dYOL+2rHf
6PJf3uV+H8HB0azo7bXGhyvqkDbqeMTEymyfW6SuOuFLDJiFDlvFtwGV/mSx/15K
XmGZ5vYeQO+0/x3W5YOiycS0njN0kOGvvxH9sCc=
-----END CERTIFICATE-----
"""
SAN_CLIENT_KEY = """-----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQDmPOmuYumG4Qho
3JmzSHIicPzrZJILflLSgeM3dRSOgKXJOl2t3/OCJV0+sESl9GrFbsx6R2Z1/UQV
+Qg/WsZ+KTc50300rMo5zCTJBQzRCBRbpM9CoV+gDjRZ8ugjav5aNQiiFDFVw7yh
++eFkfJuifSMeypRQxGmSB0YU4OyhH8OFgDKuLo0bmQE6XsRM/n4gTafSwScQleE
KnNaDelIDEzHhfE0usmNCVzjemrumnFEqEl7/L4wcGkXLop0fHVDGGneFZpVqW5z
Ed/IMTWk761NuztCxYj/X7Pp1jWof3WYmCMa0+mlsVYUOmGom4H3P7S1n0nJpPKo
f6WdkradAgMBAAECggEAB/yt+Jw60LCGy6h3doY5W2ODCqFzBY4MznuuB7L6kxT4
a1oofMsrleS47t9LilxHxfCZjFZkwgwWrBJ3DEeYYjEI1us0yTqDS2z/C7AuqSO4
HRPDEuMpP5Kukz4/elcQWs3DLmg36+s95HqqJfKRr+7+Ok9dgPMsLhILXFgtVeh8
67YLzislyUyKFY/3TIs4TDSseC65PBleBouNhgzVEfJfR2ZVK3D44O6nKocj9nZv
34Fpt3SBTcw4E4wEvsy8vu2apbtbpmQ1krS6MHjJ0sr5h4GZnrGCq30eolJNjBn9
u9WTAqvYm9gpiaEElH5b4gvqTrCN1ETvre+ihLKoWwKBgQD6T2D6qRQj7uPPp1/q
HXSFPbt5sh0EHvJHnzBNfRd+n7HWHBB2EJAjjwZ01vhLC9tTGhArBGbNNUCkktIs
WVce34UK+JbKS7toEozNzMoUlyFaLPfAXFpO8eON+lpHDGgx8NFAmO0pLc25anY5
edHFfzPguOiLVAczuESdR7bn/wKBgQDreLqYi7gSejPG2xUm0uwe0qWu3hG/iczP
jWukh0n0HOcT4y8nR0hIblP39i27Cg5Lm47N6luydAFyO0WIaI+9rrKqW6uVy61I
bW9n/MGvF4Mu31PSPvcmWPOpPFeFK0J3MLjiJFhysgRy2ukfgtoiNxkE2DCwhEfk
j87iPREBYwKBgFOCsj9Os7p9VCIOnHB2XU6q1uZ2JzodvQVqNepUZsdHLkTZ3iAV
zJEgga3vnq0jCoyCMIy5jja+oo+FsHs9X1ScjD2pzF03wRGqxrFOtskB1w3H3Oyf
oz2ddCcFNKNpn0WyK44at106u901iLYKT5NNqhg6eNMrOK/ntXSn3X0vAoGBALxc
Wh+2/KtDN/HlxPjGlv1dEg5dNCNdDwoknawCUSVGjY66GDk6a1cNcnwTYKeTNrZC
nKyZwXpyE8oWIdwpkHpyqhdet1ZflKEwcYLkjOcMTvMK0RmJJtl1JI0HaRds8IE5
51t3KY2uW6Ko/P0pBmeCXbAjZGd/mab7ZspRgS3zAoGAfqCYkkmJB5YTbR9kcXWZ
Zi0Z4vm4UyhnXWMd5ZFj4yOBbSW1YmurFnkdpXod+VSiRNrzFLWsnpbzfM0uTtpm
os17txpH4f70DkYm0daowyryZ6+jQcpXjyohuoSiD8aW+zQq97atZZNnqvGzXOlj
jxGyO36bBV8kbyrRuLt8hrE=
-----END PRIVATE KEY-----
"""

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--server', required=True)
    parser.add_argument('--testdata', required=True)
    parser.add_argument('--backend', choices=('epoll', 'io_uring'), required=True)
    args = parser.parse_args()

    certs = Path(args.testdata)
    cert = certs / 'localhost_cert.pem'
    key = certs / 'localhost_key.pem'

    source_text = '''
route GET "/sni" {
    guard let sni = req.tlsServerName else { return 401 }
    return response(200, body: sni)
}
route GET "/subject" {
    guard let sub = req.tlsClientSubject else { return 401 }
    return response(200, body: sub)
}
route GET "/issuer" {
    guard let iss = req.tlsClientIssuer else { return 401 }
    return response(200, body: iss)
}
route GET "/san" {
    guard let san = req.tlsClientSan else { return 401 }
    return response(200, body: san)
}
'''

    with tempfile.TemporaryDirectory(prefix='rut-mtls-id-') as tmp:
        root = Path(tmp)
        source = root / 'app.rut'
        source.write_text(source_text, encoding='utf-8')
        san_cert = root / 'san_client_cert.pem'
        san_key = root / 'san_client_key.pem'
        san_cert.write_text(SAN_CLIENT_CERT, encoding='utf-8')
        san_key.write_text(SAN_CLIENT_KEY, encoding='utf-8')
        ca_bundle = root / 'ca_bundle.pem'
        ca_bundle.write_text(cert.read_text() + SAN_CLIENT_CERT, encoding='utf-8')

        # 1. mTLS mode: verify SNI, Subject, Issuer, SAN
        log = root / 'mtls.log'
        proc = None
        try:
            with log.open('wb') as stream:
                proc = subprocess.Popen(
                    [args.server, '0', str(source), '--shards', '1', '--no-pin', '--drain', '0',
                     '--backend', args.backend,
                     '--tls-cert', str(cert), '--tls-key', str(key), '--tls-client-ca', str(ca_bundle)],
                    stdout=stream, stderr=subprocess.STDOUT)
            deadline = time.monotonic() + 30
            while time.monotonic() < deadline:
                text = log.read_text(errors='replace')
                m = re.search(r'Listening on port (\d+) with', text)
                if m:
                    port = int(m[1])
                    break
                if proc.poll() is not None:
                    if args.backend == 'io_uring' and known_io_uring_environment_failure(text):
                        return 77
                    raise AssertionError(text)
                time.sleep(0.025)
            else:
                raise AssertionError(log.read_text(errors='replace'))

            ctx = ssl.create_default_context(cafile=str(cert))
            ctx.load_cert_chain(str(cert), str(key))
            conn = http.client.HTTPSConnection('localhost', port, context=ctx, timeout=5)
            try:
                conn.request('GET', '/sni')
                r = conn.getresponse()
                sni = r.read().decode()
                assert r.status == 200 and sni == 'localhost', (r.status, sni)

                conn.request('GET', '/subject')
                r = conn.getresponse()
                sub = r.read().decode()
                assert r.status == 200 and 'CN=localhost' in sub, (r.status, sub)

                conn.request('GET', '/issuer')
                r = conn.getresponse()
                iss = r.read().decode()
                assert r.status == 200 and 'CN=localhost' in iss, (r.status, iss)

                # localhost_cert.pem has no SAN extension -> nil -> 401
                conn.request('GET', '/san')
                r = conn.getresponse()
                r.read()
                assert r.status == 401, r.status
            finally:
                conn.close()

            # Second mTLS client with full DNS + SPIFFE URI + email + IP SANs
            ctx_san = ssl.create_default_context(cafile=str(cert))
            ctx_san.load_cert_chain(str(san_cert), str(san_key))
            conn_san = http.client.HTTPSConnection('localhost', port, context=ctx_san, timeout=5)
            try:
                conn_san.request('GET', '/subject')
                r = conn_san.getresponse()
                sub = r.read().decode()
                assert r.status == 200 and 'CN=api-client' in sub and 'O=RutTest' in sub, (r.status, sub)

                conn_san.request('GET', '/san')
                r = conn_san.getresponse()
                san = r.read().decode()
                expected_san = 'DNS:svc.example.com,URI:spiffe://cluster.local/ns/prod/sa/api,email:ops@example.com,IP:127.0.0.1'
                assert r.status == 200 and san == expected_san, (r.status, san)
            finally:
                conn_san.close()
            try:
                pass
            finally:
                conn.close()
        finally:
            if proc is not None and proc.poll() is None:
                proc.terminate()
                proc.wait(timeout=10)

        # 2. Cleartext mode: all 4 TLS/mTLS fields must fail closed (nil -> 401)
        log2 = root / 'clear.log'
        proc2 = None
        try:
            with log2.open('wb') as stream:
                proc2 = subprocess.Popen(
                    [args.server, '0', str(source), '--shards', '1', '--no-pin', '--drain', '0',
                     '--backend', args.backend],
                    stdout=stream, stderr=subprocess.STDOUT)
            deadline = time.monotonic() + 30
            while time.monotonic() < deadline:
                text = log2.read_text(errors='replace')
                m = re.search(r'Listening on port (\d+) with', text)
                if m:
                    port2 = int(m[1])
                    break
                if proc2.poll() is not None:
                    raise AssertionError(text)
                time.sleep(0.025)
            else:
                raise AssertionError(log2.read_text(errors='replace'))

            conn2 = http.client.HTTPConnection('127.0.0.1', port2, timeout=5)
            try:
                for path in ('/sni', '/subject', '/issuer', '/san'):
                    conn2.request('GET', path)
                    r = conn2.getresponse()
                    r.read()
                    assert r.status == 401, (path, r.status)
            finally:
                conn2.close()
        finally:
            if proc2 is not None and proc2.poll() is None:
                proc2.terminate()
                proc2.wait(timeout=10)

        print(f'PASS: {args.backend} req.tlsServerName / tlsClientSubject / tlsClientIssuer / tlsClientSan')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
