#!/usr/bin/env python3
"""Dual-backend E2E test for downstream SNI multi-certificate selection (--tls-sni-cert)."""
import argparse
from pathlib import Path
import re
import socket
import ssl
import subprocess
import tempfile
import time

from test_cli_access_log_host import known_io_uring_environment_failure

DEF_CERT = """-----BEGIN CERTIFICATE-----
MIIC6zCCAdOgAwIBAgIUUmrpMRXxQfBQyAgab/eOZshQsC0wDQYJKoZIhvcNAQEL
BQAwGDEWMBQGA1UEAwwNZGVmYXVsdC5sb2NhbDAeFw0yNjEyMjAyMDAxMjhaFw0z
NjEyMTgyMDAxMjhaMBgxFjAUBgNVBAMMDWRlZmF1bHQubG9jYWwwggEiMA0GCSqG
SIb3DQEBAQUAA4IBDwAwggEKAoIBAQDBIlN6RvDoTYI0nsjIjVLRuNnrLByj4Q7a
CRfZalIjXfgu8jMB5gdgiLQQYf0ysmZcSuBCheQRNBaPY0PGxedZ5LQqky4Llrs0
CTbHYKYdQ5V1J7SZGu2nu1Z8D9zTwP/1yVNpC43V4BRRy/NbFeaTlZxxunKgbYyi
5DzfHZeyczb4kRiot2Kvf/EmEvcCZHNHrYp67auIUEbasvRXzbr4spSoHxrApaZk
uHwmcMYBEmlapzwYziZSDbA45W6AKL3v9XgqRpUJjNctP1KbSbQKj8kUsq2lF8rB
wEeAWZsptDPjlePbX5BEbx4eDqDYKdxaKbWLWh0JJ36GSphBAZqjAgMBAAGjLTAr
MA8GA1UdEwEB/wQFMAMBAf8wGAYDVR0RBBEwD4INZGVmYXVsdC5sb2NhbDANBgkq
hkiG9w0BAQsFAAOCAQEAQZyBIMEaj7R5mnzCO9RaOfv5YLwNlMG5iOLSiWjw++at
0TQdseeiH5lw56z6pGB2MQdP2tGfFBq6HkLLqJY8KUPTI/hCl0eYWR9mDJ+bmWFL
YdCzG3Gz9LyIqJevFlIca97vB+FXb5SRii/8MHfyavvbmePw0I4n4pj0TCYWnFCM
q1B6bLGcnVaqJ82oisvP7u8ftDpYbvh0FFOllizwZQ92b/J1rb4glm9Y/g6HLMhw
Jo7wRqTETxY7H8AFtfrjQIyBO/yORYEw8TBmYDHif36iQiraDsipsVSB5dsj7VAN
YLbCnbhOwG5ZvGynhxZJJAe8qu2boSCOG4wO4SiZEw==
-----END CERTIFICATE-----
"""
DEF_KEY = """-----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQDBIlN6RvDoTYI0
nsjIjVLRuNnrLByj4Q7aCRfZalIjXfgu8jMB5gdgiLQQYf0ysmZcSuBCheQRNBaP
Y0PGxedZ5LQqky4Llrs0CTbHYKYdQ5V1J7SZGu2nu1Z8D9zTwP/1yVNpC43V4BRR
y/NbFeaTlZxxunKgbYyi5DzfHZeyczb4kRiot2Kvf/EmEvcCZHNHrYp67auIUEba
svRXzbr4spSoHxrApaZkuHwmcMYBEmlapzwYziZSDbA45W6AKL3v9XgqRpUJjNct
P1KbSbQKj8kUsq2lF8rBwEeAWZsptDPjlePbX5BEbx4eDqDYKdxaKbWLWh0JJ36G
SphBAZqjAgMBAAECggEACGkcRYjtWNB3SR9ZExLEdomcQ9eJ78EPSoN23Gr65Ltk
4XZ+rih8TcHmRYhe5GRMfNxt47e89NrV2Kyz+OYJayrAhdIfATYxNNTp48jbsw6M
Zauy+6/mhZVs8L4oGbif7O41ia+NH7FAcUd2c5MClY7AX1uFPmNG6pkR5Y1+W7EB
Uh8eBv1ByFsm1i31rnFp66x/PL8qCwPOvjAIOIa0aRrBX+vIM5kKpSQePr7SFlUs
HPZ8MSFOJwdkdVIiqbJ+Jd68aTBIv85Tz1SMR6QqYzxiGRt+eIl5/Wm7/MorgnX6
LRxMNA0EBbfpmMDKFNvw/2sooAwrm++ZnaOFqHXzsQKBgQD0PekLu9aVdHrAifUI
cucsU3rXEiCwOjV9x/ZWKDlnNHWIFsBFPUIusBpqE3KLOGicGuGZQ1YoAgDYnLal
1piRo4NFWztmS5SVTp1nRjjW+j3lzb5z6i+Jo7O6A5PkIVN6JEevHGo7ng/Erac7
bsy/8PI6j6kpz3gYqz3hxtIcPwKBgQDKbo18gDpAcDesRksnCNfXF4B6P9yyohNz
rjRrL9rs/S6ngai8GC1Ej5fYxNwRxx15GYG4ZWP3G1kh0Q087UWOwVV4Pgc9zaj/
hfplqg9s/n2KhWu98XLhmSPtmOxwHTvkWKXQQI2h53/huKqYZFaqXygMXcAM3p9K
1b687+e4nQKBgAgPnwhvG6b1IDQImZi8yhpxauV8SK3oTemn1t6DF1nrplFmhtQC
MJP/5e9IUwh7RSCZ1oZLbaWGY2bCzVht2706y1NXrn8y0WWYIaPN8oRN4AscnkOP
ICCH0Z+7DH+EBhBK8D68TllHXzfbj2BryMAxAJ2kLi4eFdWimTlBaZ/bAoGBAL2z
IiXE6FHQl2t6qByZXeM0I/Lr+77uwXnLi1XTD768eEcC64PwyCMSyUKbIHwMcyMz
8utBII/F8h4NkPFCjMd9h8HZpuGU48Uo4YD5/+CtECqKY3ApXvXok9GpWBCsZJ7V
L/XbOJ67mYyGiF+sz8Zyy83i4QFucion6cmWrDjFAoGAUVRZj4JTVIx4ZLMUG7VD
vw4EuUnlBCL11OMl6zzMKEvVtBoxE/YnvdX8AtWk9eTKFuEIplMjGl5Nss4LFoIY
3RMpm4wiFkNHqjVgMaaz3IYVvyj0hf8igl5RayzgomAD/BIALdcxwQwQAS1hahlw
RwvUu2KRNZNCjTn2cCKYv98=
-----END PRIVATE KEY-----
"""
ALPHA_CERT = """-----BEGIN CERTIFICATE-----
MIIC9zCCAd+gAwIBAgIUDhMraSjAXZBlcxJUTtuJcfzDjI8wDQYJKoZIhvcNAQEL
BQAwHDEaMBgGA1UEAwwRYWxwaGEuZXhhbXBsZS5jb20wHhcNMjYxMjIwMjAwMTI4
WhcNMzYxMjE4MjAwMTI4WjAcMRowGAYDVQQDDBFhbHBoYS5leGFtcGxlLmNvbTCC
ASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBALer+tDskjvNql3UGj+30C+y
gyg0TFRIVsppLESyTWmgt0XP6BI/hC+dcPLZz747RVgk6Z/9Hm59nUX2x09Iel08
SzJLkWuzlz7Dzp6ERcvR0Dy3bx39+2Gtte5RRZrE5h6gYRnIk54I79+SB7RtoLzb
JkYMAVvBBcDOgUD3TtDmIm/UQwr1XlqyEOaRy/H/tCM6/RkddsTFcOq+hIUslFZI
Bzr2NepFqY7ZH86XCz89yGMU/H6IsSkix19Td4lkfyyxu3vLVXnnKxvBjHjROUQk
VgN2n3YIYM1ZsZHNeaZSA8ut6JarQAriI9/qHfLM+S4Azj4nIW8xmgsHm9NRLEUC
AwEAAaMxMC8wDwYDVR0TAQH/BAUwAwEB/zAcBgNVHREEFTATghFhbHBoYS5leGFt
cGxlLmNvbTANBgkqhkiG9w0BAQsFAAOCAQEAtqO3VEQRub4RZuBEdGAB3hdj3s06
wAnlCz7xjDzFAVS1jXlsPmEc6UepD+Mhii9QjXzf49TEMGMyPtfatClKbDW1uMia
nt5NnPZwyA3uhH+L+7ouMt1N12k6RQ8PSWKwQT5S0ywFr72l1raGy2dnW+HRNU37
V9ojwIg9SqjKnFn3Ph26wfI408vpfp6ZL+F0jtknbWh8JDMNuw+RUNmk7qU6L1OE
HC20MnfdsbgeOWImzGSqCWMG3B28BsnRUuTKK84nyK3e44QYf00GRZ7V2F2Vw9ph
KRdt6fBqQJTEe7r3RuScE0xyZJ48FKIA38SQTT5Umt60I9bTc5e5g57zEQ==
-----END CERTIFICATE-----
"""
ALPHA_KEY = """-----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC3q/rQ7JI7zapd
1Bo/t9AvsoMoNExUSFbKaSxEsk1poLdFz+gSP4QvnXDy2c++O0VYJOmf/R5ufZ1F
9sdPSHpdPEsyS5Frs5c+w86ehEXL0dA8t28d/fthrbXuUUWaxOYeoGEZyJOeCO/f
kge0baC82yZGDAFbwQXAzoFA907Q5iJv1EMK9V5ashDmkcvx/7QjOv0ZHXbExXDq
voSFLJRWSAc69jXqRamO2R/Olws/PchjFPx+iLEpIsdfU3eJZH8ssbt7y1V55ysb
wYx40TlEJFYDdp92CGDNWbGRzXmmUgPLreiWq0AK4iPf6h3yzPkuAM4+JyFvMZoL
B5vTUSxFAgMBAAECggEACa2O84PHp82MONH0iR95IY5FMXDiBb3jDtrQWZVQlWyB
w7SzDIUaxLyFx1IZS3OJkZ2uTr8SY62MRDO+6EtQIUoMR0vqj3OA2G6OXFVpbRYy
5AQhX4HyxUCXOcXABmnyGzKFs0tZleXwJ8Zk0AnHwrPEdkPrLWfEExb+ggsV9NVY
acCrJM2Dof7INs+zwKVysotW/aynbhMBb8cRDpoDXwI/Af8+6eLQJE0JrvHMBoGN
jKYJ4V38KixKJ4pYgH8DW3vgYCv/oF/dIH+bO6jKWDsdEt8hXaaMwSdlsx4hzHUu
I/u8dfS1eUREv841vru1m0vZJ1LJRdgn29RJi2hrmQKBgQD7DRQYeRmI3CsxKl1t
SLapoSEHfRIACq51EKbGi/jno+ECcryU4wSBsuMVt5PWKU8YXvw4+Sd829XEEli6
b610p5Fiaz5ZItZ+TNncBLD41nzF1Cd/Q+hCLK6hot4GKL4Ca3dgWwYcFL/Spwqw
t5yI4DiH7VpUNW6Ikhas84pRiQKBgQC7St+uNrNOdc3Sg5d2YGXMN+2zCXkUjs0E
SDeYMK9sWQa8tO6FMzxVwfbRqEvXaiRIGoP1QLSVRlqvSJGKbHcE/1E/w152sAaJ
h/X/kiqqxUhtjBcLh2c9IwUbkjUWOXhPNBNvLiioYio/krAgRErcRzmSfj9/NZ2n
L21pcE1B3QKBgQC0zOByF5S6KcW5bMdIExvp4i8FU5+JBChMCqfxSZECUdWUi8kg
eLYgKhK86y6/B5T8+jsvVNCJbVDwGj5oVlFXN+7OMGoAi8RpxTMI7x/8tYu6dWXU
k7VLIx7JLaA0U1c0Ku0YKbWmt5LGRKLAThufv8s2qUtqZeiq1nsaJ3Kv8QKBgAFG
SytmV+YKyzHJj3hQw6CWKNn1EIvhROfojehNPIRiPrd+C7mAVcLHpSRcHtgCcujC
tW8v14rEhc13kvX8MvsnuafTboskO4coE7Z/iibLXOjR8T4017EE0f4UCqRyE62G
TzOMft5WfK8eEnDFxjSlj3C9xzTYapA+tGHpT71JAoGAcb5pUTJtqroXsGzF9Qtu
wtSqRaidzDaf2fdN2OQh5+cfcjZGVkrtYPyL3ve7/IY5BWLkzt8YtiS3EZV3Je+c
k6ODNZZ4BUZPUeHcfrBmN3sNmO+npw9ESMO5lNNDErIzrC6bFW6hZHCGxJd+Xhyz
ow5LWK8BpaMlgAFqOLZ2I2A=
-----END PRIVATE KEY-----
"""
BETA_CERT = """-----BEGIN CERTIFICATE-----
MIIC+jCCAeKgAwIBAgIUbqJztj+dAnKIHNJC04/yMs5VUm8wDQYJKoZIhvcNAQEL
BQAwHTEbMBkGA1UEAwwSKi5iZXRhLmV4YW1wbGUuY29tMB4XDTI2MTIyMDIwMDEy
OFoXDTM2MTIxODIwMDEyOFowHTEbMBkGA1UEAwwSKi5iZXRhLmV4YW1wbGUuY29t
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAs6Cx0AZdsxLp0WMCzB99
QHgX1xVqlxhonfg6+HbFJl6Eg2PVz2ewnkAk5QaVPfC07DTFj2gue3VeOcqKahYD
ml+okccaKdtGu8uAFgPIE9VBqUn5/eUWGGGPiX8QAHCQiJeneTv2cqEL7soKgA2a
bjzm80YHXZKIJwpCo42Sgc69iUHHIxYio34KgWR74M6fUoETxQ4B/Z708QxPsFww
ZTuj3EXm1aKDvVM1Qq4HK9YQcs4nHOvFEgGGuGlPc44ymsX2rLOozVoZ55fPse3s
GgK0PD+vpBmUyk7QOu2Hh4eFBHT6XdFB5OG7M82viBmMQ4iO0qhZXkH+v2IdMEL+
lwIDAQABozIwMDAPBgNVHRMBAf8EBTADAQH/MB0GA1UdEQQWMBSCEiouYmV0YS5l
eGFtcGxlLmNvbTANBgkqhkiG9w0BAQsFAAOCAQEAFuYJESph8YgFGx+GQ3z1akwn
+JCOcGLADnjjwUmqHi5kRm54EedBI5k0xmZEL7aApSeawGw/p49ScKbNSUVwTgA1
CIzoDXpcFyrEcgmUtMYQIDOOIPRNpSQmPBW1Mb5H/nld3Ej7AKXubluc1l99kbOj
InXyWluhRFRzwc/kTBAQtUBMe0BH3B6QT74pI/n0YXMqaj2gB/7EfnUH2M5iBujf
gw1A3OCEama1HZCJfYVfaXRDbWrwvB8peuQwM1M8idoXFccQQY6MhAJ9n2DMFo5V
6nOoEJqlpQsKfW1WCPYr1VU2UaSRDxuSyIliNehSQS5eVPdbJquyM0ON2nRc1w==
-----END CERTIFICATE-----
"""
BETA_KEY = """-----BEGIN PRIVATE KEY-----
MIIEvAIBADANBgkqhkiG9w0BAQEFAASCBKYwggSiAgEAAoIBAQCzoLHQBl2zEunR
YwLMH31AeBfXFWqXGGid+Dr4dsUmXoSDY9XPZ7CeQCTlBpU98LTsNMWPaC57dV45
yopqFgOaX6iRxxop20a7y4AWA8gT1UGpSfn95RYYYY+JfxAAcJCIl6d5O/ZyoQvu
ygqADZpuPObzRgddkognCkKjjZKBzr2JQccjFiKjfgqBZHvgzp9SgRPFDgH9nvTx
DE+wXDBlO6PcRebVooO9UzVCrgcr1hByzicc68USAYa4aU9zjjKaxfass6jNWhnn
l8+x7ewaArQ8P6+kGZTKTtA67YeHh4UEdPpd0UHk4bszza+IGYxDiI7SqFleQf6/
Yh0wQv6XAgMBAAECggEAMc3dX1tUgYE9+UNllCkq9kQWABm9CxXGc/5Og3OS6DeO
sEtvDemnC8mnMSUpHhpuX4umN0Pgl3SMYqOoyw89goEBYSH+PBrDOvCKnBACWpVn
dkO/n8jz3mC2hp4HVsffGzBJTBD3HQNQJq44SRb8eZJDSrJg+m3VeFWc8nIfbAPp
5RdaMdF6UNezZRpUXahS3/Ty41J60fAFaUeoXSkqJQOhQ3xApJ0vKsJXX4hVDBa0
aplK3K/MOM/t2plNqlaBwHGzWUDBk1Qx8geLsskDU8CuF7JYVFuzUKkhYwQYZHDj
cmx6VDvdOl9hkelO93ONSoe2p4fHQ1aOxOEaL6KXWQKBgQDvE5uH4ECo4HL3SEZP
7TqmDe3Xnnwuig7zOFChgj7V/YpN9CX9GPBC/rN8b4ilkh/hoF6B0SG/KkrwTjnl
/4OVZPBlSiljkGzgEIFpG5LAwsfvkqJs8+WjVVFNL4SbVXFJYDhch+WcM8UQapF+
/kBxq3lLLfa2G9PCcNrR92MelQKBgQDAV8rqRw0Jz6NWx5j5OCol+v52vYy1u67l
y1CSSaZmj5Dmc7DlD8cmKR/7EfTIQa1FnNyyhnx0JvfLFXSYo+zqHpUA9y9nHo4q
8hLsu3R01DxVjmdJnCBko3YqBJzKUdLyzNrKURQTCuN/TiHuOlNv2xBcS2jjY18s
b+Q/gRvZewKBgD5cp/pGdbdXbMWyFZ0trVm5UmwnDA97tbCd5PJsLgXVr+jroakm
gy2GkL0JvuQpfKV3Fo/YRGxAFPIgBZxIDUO/47EYKjmtZ6j+xTLsnVgotsx4PGQd
Lq5vR9jRZ065d+aC8dC5JhybqHDCy5cLrTW5W9dPcwZHtfIHTBzu4e0NAoGAZLsV
p9ACAgteDYqGkK5bVHy4W1M1p89c7zelQJeVr8ysJCSelbfHojKTbxeeTGoo5nYa
FtzbvLDTwOXBpFblMk9F1bWee7DC37bbNmONv8mOt3fWm/RJ+qqoraSwwDxN755d
TutbSgW/0uIGXw7ot4HQdaWAjuVx6IHI1YE2JpUCgYA0CuOfnVX46VSdrHCcqu5b
aGYfJU0wYA9ZZG5/nTuzSfoUR2K3oD1wmRWYkr8c2ms9faZBuq1ssXjMRrRjtfDV
sVUQyycWH+Z21hm+3VpX75os4VEzS9BPai084YDIbNvuYG/YCaHIHMpgnW7Cm3p5
wdHZmCQQ+iMa1FLIDTg4hg==
-----END PRIVATE KEY-----
"""


def fetch_with_sni(port: int, sni: str, ca_path: Path):
    ctx = ssl.create_default_context(cafile=str(ca_path))
    ctx.check_hostname = False
    with socket.create_connection(('127.0.0.1', port), timeout=5) as raw:
        with ctx.wrap_socket(raw, server_hostname=sni) as tls:
            peer = tls.getpeercert()
            cn = dict(x[0] for x in peer['subject'])['commonName']
            tls.sendall(f'GET /sni HTTP/1.1\r\nHost: {sni}\r\nConnection: close\r\n\r\n'.encode())
            resp = b''
            while True:
                chunk = tls.recv(4096)
                if not chunk:
                    break
                resp += chunk
            body = resp.split(b'\r\n\r\n', 1)[1].decode('utf-8')
            return cn, body


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--server', required=True)
    parser.add_argument('--backend', choices=('epoll', 'io_uring'), required=True)
    args = parser.parse_args()

    rut_src = '''
route GET "/sni" {
    guard let sni = req.tlsServerName else { return 401 }
    return response(200, body: sni)
}
'''

    with tempfile.TemporaryDirectory(prefix='rut-sni-multi-') as tmp:
        root = Path(tmp)
        source, log = root / 'app.rut', root / 'server.log'
        source.write_text(rut_src, encoding='utf-8')
        dc, dk = root / 'def.crt', root / 'def.key'
        ac, ak = root / 'alpha.crt', root / 'alpha.key'
        bc, bk = root / 'beta.crt', root / 'beta.key'
        dc.write_text(DEF_CERT); dk.write_text(DEF_KEY)
        ac.write_text(ALPHA_CERT); ak.write_text(ALPHA_KEY)
        bc.write_text(BETA_CERT); bk.write_text(BETA_KEY)
        ca_all = root / 'all_ca.pem'
        ca_all.write_text(DEF_CERT + ALPHA_CERT + BETA_CERT)

        proc = None
        try:
            with log.open('wb') as stream:
                proc = subprocess.Popen(
                    [args.server, '0', str(source), '--shards', '1', '--no-pin', '--drain', '0',
                     '--backend', args.backend,
                     '--tls-cert', str(dc), '--tls-key', str(dk),
                     '--tls-sni-cert', f'alpha.example.com={ac}:{ak}',
                     '--tls-sni-cert', f'*.beta.example.com={bc}:{bk}'],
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

            # 1. Exact SNI match (case-insensitive)
            assert fetch_with_sni(port, 'alpha.example.com', ca_all) == ('alpha.example.com', 'alpha.example.com')
            assert fetch_with_sni(port, 'ALPHA.EXAMPLE.COM', ca_all) == ('alpha.example.com', 'ALPHA.EXAMPLE.COM')

            # 2. Single-label wildcard SNI match
            assert fetch_with_sni(port, 'api.beta.example.com', ca_all) == ('*.beta.example.com', 'api.beta.example.com')

            # 3. Multi-label subdomain must NOT match single-label wildcard -> default cert
            assert fetch_with_sni(port, 'deep.sub.beta.example.com', ca_all) == ('default.local', 'deep.sub.beta.example.com')

            # 4. Unknown SNI -> fallback to default cert
            assert fetch_with_sni(port, 'unknown.local', ca_all) == ('default.local', 'unknown.local')

            print(f'PASS: {args.backend} downstream SNI multi-cert (exact + wildcard + default fallback)')
        finally:
            if proc is not None and proc.poll() is None:
                proc.terminate()
                proc.wait(timeout=10)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
