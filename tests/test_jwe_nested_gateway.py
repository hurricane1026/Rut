#!/usr/bin/env python3
"""Nested JWE through the native gateway using independent precomputed fixtures."""
import argparse
import base64
from contextlib import closing, contextmanager
import http.client
import json
import os
from pathlib import Path
import re
import select
import time
import ssl
import subprocess
import tempfile

from auth_h2_fixture import request as h2_request

KEY = bytes.fromhex('0db9a67ef2d38c051478a22a93f905d1c2eea01b77770b49d6ecf635ca280f17')


@contextmanager
def gateway(args, source, env, token):
    process = subprocess.Popen([args.server, '0', str(source), '--backend', args.backend,
                                '--shards', '2', '--no-pin', '--drain', '0', '--h2',
                                '--tls-cert', str(args.testdata / 'localhost_cert.pem'),
                                '--tls-key', str(args.testdata / 'localhost_key.pem')],
                               env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    output = b''
    try:
        deadline = time.monotonic() + 90
        port = None
        while time.monotonic() < deadline:
            if select.select([process.stdout], [], [], 0.05)[0]:
                output += os.read(process.stdout.fileno(), 4096)
                match = re.search(rb'Listening on port ([0-9]+) with', output)
                if match:
                    port = int(match.group(1))
                    break
            if process.poll() is not None:
                break
        if port is None:
            if args.backend == 'io_uring' and b'io_uring is unavailable' in output:
                raise SystemExit(77)
            raise AssertionError(('gateway startup', output))
        source.unlink()
        yield port
    finally:
        if process.poll() is None:
            process.terminate()
        try:
            output += process.communicate(timeout=15)[0]
        except subprocess.TimeoutExpired:
            process.kill()
            process.communicate()
            raise AssertionError('gateway did not stop')
        assert KEY not in output and token.encode() not in output
        if args.backend == 'io_uring' and b'io_uring is unavailable' in output:
            raise SystemExit(77)
        assert process.returncode == 0, (process.returncode, output)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--server', required=True)
    parser.add_argument('--source', required=True, type=Path)
    parser.add_argument('--testdata', required=True, type=Path)
    parser.add_argument('--backend', choices=('epoll', 'io_uring'), required=True)
    args = parser.parse_args()
    h1 = ssl.create_default_context(cafile=str(args.testdata / 'localhost_cert.pem'))
    h2 = ssl.create_default_context(cafile=str(args.testdata / 'localhost_cert.pem'))
    h2.set_alpn_protocols(['h2'])
    fixtures = (Path(__file__).parent / 'jwe_nested_fixtures.h').read_text()
    literal = fixtures.split('kJwe_e2e[] =', 1)[1].split(';', 1)[0]
    token = ''.join(re.findall(r'"([A-Za-z0-9_.-]+)"', literal))
    assert token.count('.') == 4
    jwks = json.loads(re.search(r'kJweJwks\[\] =\s*R"json\((.*?)\)json";', fixtures).group(1))
    with tempfile.TemporaryDirectory(prefix='rut-jwe-') as tmp:
        root = Path(tmp)
        key = root / 'cek'
        source = root / 'gateway.rut'
        source.write_text(args.source.read_text())
        policy = dict(keyFile=str(key), signing=dict(issuer='issuer', audience='gateway',
                      requiredType='JWT', kids=['current'], jwks=jwks))
        env = dict(os.environ, JWE_NESTED_POLICY=json.dumps(policy))
        compiler = str(Path(args.server).with_name('rut-compile'))
        # The compiler emits an artifact while the CEK file does not exist.
        compiled = subprocess.run([compiler, str(source), '2'], env=env, capture_output=True, timeout=60)
        assert compiled.returncode == 0, compiled.stderr
        assert KEY not in compiled.stdout
        # eBPF diagnostics, when enabled, require no CEK while serving does.
        diagnostic_source = root / 'diagnostic.rut'
        diagnostic_source.write_text('upstream b at "127.0.0.1:9000"\n'
                                     'route GET "/forward" { return forward(b, load_balance: .roundRobin) }\n'
                                     + source.read_text())
        plan = subprocess.run([args.server, str(diagnostic_source), '--ebpf-plan'], env=env,
                              capture_output=True, timeout=60)
        if plan.returncode == 0:
            parsed = json.loads(plan.stdout)
            assert parsed['runtime_handoff'] == 'unavailable' and parsed['candidate_count'] == 1
            exported = subprocess.run([args.server, str(diagnostic_source), '--emit-ebpf', str(root / 'plan')],
                                      env=env, capture_output=True, timeout=60)
            assert exported.returncode == 0, exported.stderr
        else:
            assert b'RUT_ENABLE_EBPF=ON' in plan.stdout + plan.stderr
        no_key = subprocess.run([args.server, '0', str(source), '--backend', args.backend,
                                 '--shards', '1', '--no-pin', '--drain', '0'], env=env,
                                capture_output=True, timeout=60)
        assert no_key.returncode != 0 and b'JWE' in no_key.stdout + no_key.stderr
        # Request-selected policy is rejected at compile time.
        unsafe = root / 'unsafe.rut'
        unsafe.write_text('route GET "/" { let value = jweNestedIdentity(req.path, req.path) return 204 }')
        bad = subprocess.run([compiler, str(unsafe), '2'], env=env, capture_output=True, timeout=60)
        assert bad.returncode != 0
        # Unimplemented revocation controls cannot be silently accepted.
        denied = dict(policy, signing=dict(policy['signing'], revokedJtis=[]))
        bad_env = dict(env, JWE_NESTED_POLICY=json.dumps(denied))
        bad = subprocess.run([compiler, str(source), '2'], env=bad_env, capture_output=True, timeout=60)
        assert bad.returncode != 0
        key.write_bytes(KEY)
        key.chmod(0o600)
        with gateway(args, source, env, token) as port:
            # The running native generation must retain its own activated keys.
            key.unlink()
            def request(value, expected, version='h1'):
                headers = [('Authorization', 'Bearer ' + value)]
                if version == 'h2':
                    status, body = h2_request(port, '/private', headers, tls_context=h2)
                else:
                    with closing(http.client.HTTPSConnection('localhost', port, timeout=5, context=h1)) as conn:
                        conn.request('GET', '/private', headers=dict(headers))
                        response = conn.getresponse()
                        status, body = response.status, response.read()
                assert status == expected, (status, expected)
                if expected == 200:
                    assert body == b'alice'
                else:
                    assert b'alice' not in body and KEY not in body
            request(token, 200)
            request(token, 200, 'h2')
            request(token[:-22] + ('A' if token[-22] != 'A' else 'B') + token[-21:], 401)
            # Same accepted fields in a different serialization must not reuse the old tag.
            alternative = base64.urlsafe_b64encode(b'{"enc":"A256GCM","alg":"dir","cty":"JWT"}').rstrip(b'=').decode()
            request(alternative + token[token.index('.'):], 401)
            request(token.replace('..', '.x.', 1), 401)
            request(token + '.', 401)
            request('bad', 401)
            request(token, 200)
        # Wrong key authenticates no token, even though startup succeeds.
        source.write_text(args.source.read_text())
        wrong = bytearray(KEY)
        wrong[0] ^= 1
        key.write_bytes(wrong)
        key.chmod(0o600)
        with gateway(args, source, env, token) as port:
            with closing(http.client.HTTPSConnection('localhost', port, timeout=5, context=h1)) as conn:
                conn.request('GET', '/private', headers={'Authorization': 'Bearer ' + token})
                response = conn.getresponse()
                assert response.status == 401 and b'alice' not in response.read()
        # An overly permissive private file prevents deployment from starting.
        source.write_text(args.source.read_text())
        key.write_bytes(KEY)
        key.chmod(0o644)
        failed = subprocess.run([args.server, '0', str(source), '--backend', args.backend,
                                 '--shards', '1', '--no-pin', '--drain', '0'],
                                env=env, capture_output=True, timeout=60)
        assert failed.returncode != 0
        assert KEY not in failed.stdout + failed.stderr
        assert token.encode() not in failed.stdout + failed.stderr


if __name__ == '__main__':
    main()
