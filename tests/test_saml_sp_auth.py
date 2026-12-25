#!/usr/bin/env python3
"""Verify the trusted SP proxy contract, not SAML assertion validation."""
import argparse
from contextlib import closing
import hashlib
import http.client
import os
from pathlib import Path
import re
import shutil
import ssl
import subprocess
import tempfile
import time
from auth_h2_fixture import request as h2_request


def main():
    parser = argparse.ArgumentParser()
    for arg in ('server', 'source', 'testdata', 'backend', 'opt'):
        parser.add_argument('--' + arg, required=True)
    args = parser.parse_args()
    certs = Path(args.testdata)
    cert, key = certs / 'localhost_cert.pem', certs / 'localhost_key.pem'
    second = certs / 'mtls_second_cert.pem'
    pin = hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert.read_text())).hexdigest()
    env = dict(os.environ, SAML_SP_PIN=pin, SAML_SP_APPLICATION='example-sp',
               SAML_IDP_ENTITY_ID='https://idp.example/entity')
    with tempfile.TemporaryDirectory(prefix='rut-saml-sp-') as tmp:
        root = Path(tmp)
        source = root / 'saml-sp-auth.rut'
        shutil.copy(args.source, source)
        shutil.copytree(Path(args.source).parent / 'middleware', root / 'middleware')
        ca = root / 'clients.pem'
        ca.write_text(cert.read_text() + second.read_text())
        log_path = root / 'log'
        with log_path.open('w+') as log:
            proc = subprocess.Popen([args.server, '0', str(source), '--backend', args.backend,
                                     '--opt', args.opt, '--shards', '1', '--no-pin', '--drain', '0',
                                     '--h2', '--tls-cert', str(cert), '--tls-key', str(key),
                                     '--tls-client-ca', str(ca)], env=env, stdout=log, stderr=log)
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
                def context(client_cert, h2=False):
                    ctx = ssl.create_default_context(cafile=str(cert))
                    if client_cert: ctx.load_cert_chain(str(client_cert), str(key))
                    if h2: ctx.set_alpn_protocols(['h2'])
                    return ctx
                def call(fields, use_h2, client_cert=cert, path='/saml/me', method='GET', body=b''):
                    ctx = context(client_cert, use_h2)
                    if use_h2:
                        return h2_request(port, path, fields, body=body, method=method, tls_context=ctx)
                    with closing(http.client.HTTPSConnection('localhost', port, context=ctx, timeout=8)) as conn:
                        conn.request(method, path, body=body, headers=dict(fields))
                        response = conn.getresponse()
                        data = response.read()
                        if response.status == 200:
                            assert 'no-store' in response.getheader('Cache-Control', '').lower()
                        return response.status, data
                valid = [('x-rut-sp-app', 'example-sp'), ('x-rut-sp-idp', 'https://idp.example/entity'),
                         ('x-rut-sp-subject', 'alice')]
                for h2 in (False, True):
                    assert call(valid, h2) == (200, b'alice')
                    assert call(valid, h2, second)[0] == 403
                    for fields in (valid[:2], valid[:2] + [('x-rut-sp-subject', '')],
                                   valid[:2] + [('x-rut-sp-subject', 'alice;bob')],
                                   [('x-rut-sp-app', 'other')] + valid[1:],
                                   [valid[0], ('x-rut-sp-idp', 'https://other'), valid[2]],
                                   valid + [('cookie', 'session=secret')],
                                   valid + [('authorization', 'Bearer secret')],
                                   valid + [('samlresponse', 'assertion')],
                                   valid + [('relaystate', 'state')],
                                   valid[:2] + [('x-rut-sp-subject', 'x' * 129)],
                                   valid + [('x-rut-sp-subject', 'bob')]):
                        if not h2 and len({name for name, _ in fields}) != len(fields): continue
                        assert call(fields, h2)[0] != 200
                    assert call(valid, h2, path='/saml/me?x=1')[0] != 200
                    assert call(valid, h2, method='POST')[0] != 200
                    assert call(valid, h2, body=b'x')[0] != 200
                    assert call(valid[:2] + [('x-rut-sp-subject', 'x' * 128)], h2) == (200, b'x' * 128)
                    assert call(valid[:2] + [('x-rut-sp-subject', 'bob')], h2) == (200, b'bob')
                    assert call(valid, h2) == (200, b'alice')
                try:
                    call(valid, False, None)
                    raise AssertionError('missing client certificate accepted')
                except (ssl.SSLError, ConnectionError, OSError):
                    pass
            finally:
                proc.terminate()
                try: proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
                assert 'session=secret' not in log_path.read_text()
    # Test alternate trust configurations in separate processes.
    for mode in ('bad-config', 'plain-tls', 'cleartext'):
        with tempfile.TemporaryDirectory(prefix='rut-saml-config-') as tmp:
            root = Path(tmp)
            source = root / 'saml-sp-auth.rut'
            shutil.copy(args.source, source)
            shutil.copytree(Path(args.source).parent / 'middleware', root / 'middleware')
            log_path = root / 'log'
            test_env = dict(env)
            if mode == 'bad-config': test_env['SAML_SP_APPLICATION'] = ''
            command = [args.server, '0', str(source), '--backend', args.backend, '--opt', args.opt,
                       '--shards', '1', '--no-pin', '--drain', '0']
            if mode != 'cleartext':
                command += ['--tls-cert', str(cert), '--tls-key', str(key)]
            if mode == 'bad-config': command += ['--tls-client-ca', str(cert)]
            with log_path.open('w+') as log:
                proc = subprocess.Popen(command, env=test_env, stdout=log, stderr=log)
                try:
                    deadline = time.monotonic() + 60
                    while time.monotonic() < deadline:
                        if proc.poll() is not None: raise RuntimeError(log_path.read_text())
                        match = re.search(r'Listening on port (\d+) with', log_path.read_text())
                        if match: break
                        time.sleep(.05)
                    else: raise RuntimeError('startup timeout')
                    headers = {'x-rut-sp-app': 'example-sp', 'x-rut-sp-idp': 'https://idp.example/entity',
                               'x-rut-sp-subject': 'alice', 'x-forwarded-proto': 'https'}
                    if mode == 'cleartext':
                        conn = http.client.HTTPConnection('localhost', int(match[1]), timeout=8)
                    else:
                        ctx = ssl.create_default_context(cafile=str(cert))
                        if mode == 'bad-config': ctx.load_cert_chain(str(cert), str(key))
                        conn = http.client.HTTPSConnection('localhost', int(match[1]), context=ctx, timeout=8)
                    with closing(conn):
                        conn.request('GET', '/saml/me', headers=headers)
                        response = conn.getresponse()
                        assert response.status == (503 if mode == 'bad-config' else 403)
                        response.read()
                finally:
                    proc.terminate()
                    try: proc.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait()
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
