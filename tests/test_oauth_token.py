#!/usr/bin/env python3
"""TLS client credentials and opaque token round trip using stdlib clients."""
import argparse
import base64
from contextlib import closing
import http.client
import json
import os
from pathlib import Path
import re
import socket
import ssl
import subprocess
import tempfile
import time
from urllib.parse import quote_plus
from auth_h2_fixture import request as h2_request


def main():
    parser = argparse.ArgumentParser()
    for name in ('server', 'source', 'testdata', 'backend', 'opt'):
        parser.add_argument('--' + name, required=True)
    args = parser.parse_args()
    certs = Path(args.testdata)
    client_id = 'test:client +1'
    secret = 'long secret+with:punctuation-0123456789abcdef'
    encoded = (quote_plus(client_id) + ':' + quote_plus(secret)).encode()
    basic = 'Basic ' + base64.b64encode(encoded).decode()
    env = dict(os.environ, CLIENT_ID=client_id, CLIENT_SECRET=secret)
    with tempfile.TemporaryDirectory(prefix='rut-oauth-token-') as tmp:
        log_path = Path(tmp) / 'log'
        source = Path(tmp) / 'oauth-token.rut'
        original = Path(args.source).read_text()
        rate = '@rateLimit(limit: 5, window: 1m, burst: 5, by: ip, scope: global)'
        assert rate in original
        source.write_text(original.replace(rate, '@rateLimit(limit: 1000, window: 1m, burst: 1000, by: ip, scope: global)'))
        with log_path.open('w+') as log:
            cmd = [args.server, '0', str(source), '--backend', args.backend, '--opt', args.opt,
                   '--shards', '1', '--no-pin', '--drain', '0', '--h2', '--tls-cert',
                   str(certs / 'localhost_cert.pem'), '--tls-key', str(certs / 'localhost_key.pem')]
            proc = subprocess.Popen(cmd, env=env, stdout=log, stderr=log)
            try:
                deadline = time.monotonic() + 60
                while time.monotonic() < deadline:
                    output = log_path.read_text()
                    if proc.poll() is not None:
                        if args.backend == 'io_uring' and 'io_uring is unavailable' in output:
                            return 77
                        raise RuntimeError(output)
                    match = re.search(r'Listening on port (\d+) with', output)
                    if match: break
                    time.sleep(.05)
                else: raise RuntimeError('startup timeout')
                port = int(match[1])
                context = ssl.create_default_context(cafile=str(certs / 'localhost_cert.pem'))
                h2 = ssl.create_default_context(cafile=str(certs / 'localhost_cert.pem'))
                h2.set_alpn_protocols(['h2'])
                def call(path, method, body=b'', headers=(), use_h2=False):
                    if use_h2:
                        code, data = h2_request(port, path, list(headers), body, method, h2)
                        return code, data, {}
                    with closing(http.client.HTTPSConnection('localhost', port, context=context, timeout=8)) as conn:
                        conn.request(method, path, body, dict(headers))
                        response = conn.getresponse()
                        return response.status, response.read(), dict(response.getheaders())
                headers = [('authorization', basic), ('content-type', 'application/x-www-form-urlencoded')]
                tokens = []
                for use_h2 in (False, True):
                    for form in (b'grant_type=client_credentials', b'scope=read&grant_type=client_credentials'):
                        code, body, response_headers = call('/oauth/token', 'POST', form, headers, use_h2)
                        assert code == 200, (code, body)
                        document = json.loads(body)
                        token = document['access_token']
                        assert re.fullmatch('[0-9a-f]{64}', token)
                        assert document['token_type'] == 'Bearer' and document['expires_in'] == 60
                        assert document['scope'] == 'read' and 'refresh_token' not in document
                        if not use_h2:
                            lower = {k.lower(): v.lower() for k, v in response_headers.items()}
                            assert 'no-store' in lower['cache-control'] and 'no-cache' in lower['pragma']
                        tokens.append(token)
                        for _ in range(2):
                            assert call('/protected', 'GET', headers=[('authorization', 'Bearer ' + token)], use_h2=use_h2)[0] == 204
                    for form in (b'', b'grant_type=password', b'grant_type=client_credentials&scope=write',
                                 b'grant_type=client_credentials&grant_type=client_credentials'):
                        code, body, _ = call('/oauth/token', 'POST', form, headers, use_h2)
                        assert code == 400 and json.loads(body)['error'] in ('invalid_request', 'invalid_scope', 'unsupported_grant_type')
                        assert secret.encode() not in body and basic.encode() not in body
                    assert call('/oauth/token', 'POST', b'grant_type=client_credentials',
                                [('authorization', 'Basic eDpieQ=='), headers[1]], use_h2)[0] == 401
                    assert call('/protected', 'GET', headers=[('authorization', 'Bearer ' + '0' * 64)], use_h2=use_h2)[0] == 401
                assert len(set(tokens)) == len(tokens)
                assert call('/oauth/token?x=1', 'POST', b'grant_type=client_credentials', headers, True)[0] != 200
                assert call('/protected?access_token=' + tokens[0], 'GET', use_h2=True)[0] != 204
                for duplicate in ([('authorization', basic), ('authorization', basic), headers[1]],
                                  [headers[0], headers[1], headers[1]]):
                    assert call('/oauth/token', 'POST', b'grant_type=client_credentials', duplicate, True)[0] != 200
                assert call('/protected', 'GET', headers=[('authorization', 'Bearer ' + tokens[0]),
                                                          ('authorization', 'Bearer ' + tokens[0])], use_h2=True)[0] == 400
            finally:
                proc.terminate()
                try: proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
                output = log_path.read_text()
                assert client_id not in output and secret not in output and basic not in output
                assert all(token not in output for token in locals().get('tokens', []))
    # Separate cleartext listener must reject even a forged forwarding header.
    with tempfile.TemporaryDirectory(prefix='rut-oauth-clear-') as tmp:
        log_path = Path(tmp) / 'log'
        with log_path.open('w+') as log:
            proc = subprocess.Popen([args.server, '0', args.source, '--backend', args.backend, '--opt', args.opt,
                                     '--shards', '1', '--no-pin', '--drain', '0'], env=env, stdout=log, stderr=log)
            try:
                deadline = time.monotonic() + 60
                while time.monotonic() < deadline:
                    if proc.poll() is not None: raise RuntimeError(log_path.read_text())
                    match = re.search(r'Listening on port (\d+) with', log_path.read_text())
                    if match: break
                    time.sleep(.05)
                else: raise RuntimeError('cleartext startup timeout')
                with closing(http.client.HTTPConnection('127.0.0.1', int(match[1]), timeout=8)) as conn:
                    conn.request('POST', '/oauth/token', b'grant_type=client_credentials',
                                 dict(headers + [('x-forwarded-proto', 'https')]))
                    assert conn.getresponse().status != 200
            finally:
                proc.terminate()
                try: proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
    with tempfile.TemporaryDirectory(prefix='rut-oauth-rate-') as tmp:
        log_path = Path(tmp) / 'log'
        with log_path.open('w+') as log:
            proc = subprocess.Popen([args.server, '0', args.source, '--backend', args.backend, '--opt', args.opt,
                                     '--shards', '1', '--no-pin', '--drain', '0', '--tls-cert',
                                     str(certs / 'localhost_cert.pem'), '--tls-key', str(certs / 'localhost_key.pem')],
                                    env=env, stdout=log, stderr=log)
            try:
                deadline = time.monotonic() + 60
                while time.monotonic() < deadline:
                    if proc.poll() is not None: raise RuntimeError(log_path.read_text())
                    match = re.search(r'Listening on port (\d+) with', log_path.read_text())
                    if match: break
                    time.sleep(.05)
                else: raise RuntimeError('rate startup timeout')
                codes = []
                for _ in range(8):
                    with closing(http.client.HTTPSConnection('localhost', int(match[1]), context=context, timeout=8)) as conn:
                        conn.request('POST', '/oauth/token', b'grant_type=client_credentials',
                                     {'authorization': 'Basic eDpieQ==', 'content-type': 'application/x-www-form-urlencoded'})
                        response = conn.getresponse()
                        codes.append(response.status)
                        response.read()
                assert codes[0] == 401 and 429 in codes, codes
            finally:
                proc.terminate()
                try: proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
