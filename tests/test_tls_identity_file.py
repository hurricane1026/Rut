#!/usr/bin/env python3
"""Exercise startup-only, single-file TLS identities using synthetic credentials."""
import argparse
import base64
from contextlib import contextmanager
import http.client
import os
from pathlib import Path
import socket
import ssl
import subprocess
import tempfile
import time

from auth_h2_fixture import request as h2_request
from test_cli_access_log_host import known_io_uring_environment_failure


def free_port():
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]


def command(args, root, port):
    return [args.server, str(port), str(root / 'routes.rut'), '--backend', args.backend,
            '--no-pin', '--shards', '1', '--drain', '0']


def check_log(data):
    assert b'PRIVATE KEY' not in data and b'K136_SECRET_MARKER' not in data, 'sensitive data in log'


def reject(args, root, extra, name):
    port = free_port()
    result = subprocess.run(command(args, root, port) + extra, stdin=subprocess.DEVNULL,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=10)
    check_log(result.stdout)
    assert result.returncode == 1, (name, result.returncode)
    assert b'Listening on port' not in result.stdout, name
    with socket.socket() as sock:
        sock.settimeout(.2)
        assert sock.connect_ex(('127.0.0.1', port)) != 0, name


@contextmanager
def gateway(args, root, identity, h2=True):
    port = free_port()
    log = root / 'server.log'
    with log.open('wb') as output:
        proc = subprocess.Popen(command(args, root, port) + ['--tls-identity-file', str(identity)] +
                                (['--h2'] if h2 else []), stdin=subprocess.DEVNULL,
                                stdout=output, stderr=subprocess.STDOUT)
    try:
        deadline = time.monotonic() + 30
        while True:
            if proc.poll() is not None:
                data = log.read_bytes()
                check_log(data)
                if (args.backend == 'io_uring' and proc.returncode == 1 and
                        known_io_uring_environment_failure(data.decode(errors='replace'))):
                    raise SystemExit(77)
                raise AssertionError('gateway exited before listening')
            try:
                with socket.create_connection(('127.0.0.1', port), timeout=.1):
                    break
            except OSError:
                assert time.monotonic() < deadline, 'gateway startup timed out'
                time.sleep(.025)
        yield port
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)
        check_log(log.read_bytes())


def context(root, protocol):
    ctx = ssl.create_default_context(cafile=str(root / 'ca.pem'))
    ctx.set_alpn_protocols([protocol])
    return ctx


def verify(args, root, port, cert, h2=True):
    expected = ssl.PEM_cert_to_DER_cert((root / cert).read_text())
    for protocol in (('http/1.1', 'h2') if h2 else ('http/1.1',)):
        ctx = context(root, protocol)
        with socket.create_connection(('127.0.0.1', port), timeout=5) as raw:
            with ctx.wrap_socket(raw, server_hostname='localhost') as sock:
                assert sock.getpeercert(binary_form=True) == expected
                assert sock.selected_alpn_protocol() == protocol
                if protocol == 'http/1.1':
                    sock.sendall(b'GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n')
                    response = http.client.HTTPResponse(sock)
                    response.begin()
                    assert response.status == 200
                    response.read()
        if protocol == 'h2':
            assert h2_request(port, '/', [], tls_context=ctx)[0] == 200
    wrong = context(root, 'http/1.1')
    try:
        with socket.create_connection(('127.0.0.1', port), timeout=5) as raw:
            with wrong.wrap_socket(raw, server_hostname='wrong.example'):
                pass
    except ssl.SSLCertVerificationError:
        pass
    else:
        raise AssertionError('wrong hostname accepted')


def append_der(pem):
    lines = pem.splitlines()
    der = base64.b64decode(b''.join(lines[1:-1])) + b'\x00'
    return lines[0] + b'\n' + base64.encodebytes(der) + lines[-1] + b'\n'


def exercise(args):
    with tempfile.TemporaryDirectory(prefix='rut-identity-') as directory:
        root = Path(directory)
        subprocess.run([args.helper, str(root)], check=True, timeout=15,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        (root / 'routes.rut').write_text('route "/" { return 200 }\n')
        cert = (root / 'first.pem').read_bytes()
        second = (root / 'second.pem').read_bytes()
        key = (root / 'first-key.pem').read_bytes()
        other_key = (root / 'second-key.pem').read_bytes()
        identity = root / 'identity.pem'
        identity.write_bytes(cert + key)
        identity.chmod(0o600)
        with gateway(args, root, identity) as port:
            verify(args, root, port, 'first.pem')
            replacement = root / 'replacement.pem'
            replacement.write_bytes(second + other_key)
            replacement.chmod(0o600)
            replacement.replace(identity)
            verify(args, root, port, 'first.pem')
        with gateway(args, root, identity) as port:
            verify(args, root, port, 'second.pem')
        identity.write_bytes(b' \t\r\n' + cert.replace(b'\n', b'\r\n') + b'\t\r\n' + key + b' \n')
        identity.chmod(0o400)
        with gateway(args, root, identity) as port:
            verify(args, root, port, 'first.pem')

        cases = {
            'empty': b'', 'oversize': b' ' * 65537, 'reverse': key + cert,
            'mismatch': cert + other_key, 'broken': b'garbage',
            'expired': (root / 'expired.pem').read_bytes() + key,
            'future': (root / 'future.pem').read_bytes() + key,
            'ca': (root / 'ca-leaf.pem').read_bytes() + key,
            'client-only': (root / 'client.pem').read_bytes() + key,
            'extra-cert': cert + key + cert, 'extra-key': cert + key + key,
            'prefix': b'K136_SECRET_MARKER\n' + cert + key,
            'middle': cert + b'K136_SECRET_MARKER\n' + key,
            'tail': cert + key + b'K136_SECRET_MARKER',
            'nul': cert + b'\x00' + key,
            'cert-der-tail': append_der(cert) + key,
            'key-der-tail': cert + append_der(key),
            'encrypted': cert + b'-----BEGIN ENCRYPTED PRIVATE KEY-----\nS0da\n-----END ENCRYPTED PRIVATE KEY-----\n',
            'legacy-key': cert + key.replace(b'PRIVATE KEY', b'EC PRIVATE KEY'),
            'pem-header': cert + key.replace(b'-----BEGIN PRIVATE KEY-----\n',
                                             b'-----BEGIN PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\n'),
        }
        for name, contents in cases.items():
            path = root / (name + '.pem')
            path.write_bytes(contents)
            path.chmod(0o600)
            reject(args, root, ['--tls-identity-file', str(path)], name)
        for mode in (0o000, 0o200, 0o440, 0o644, 0o700):
            identity.chmod(mode)
            reject(args, root, ['--tls-identity-file', str(identity)], oct(mode))
        identity.chmod(0o600)
        os.symlink(identity, root / 'symlink')
        reject(args, root, ['--tls-identity-file', str(root / 'symlink')], 'symlink')
        os.link(identity, root / 'hardlink')
        os.mkfifo(root / 'fifo')
        for name in ('hardlink', 'fifo', 'missing'):
            reject(args, root, ['--tls-identity-file', str(root / name)], name)
        reject(args, root, ['--tls-identity-file', str(root)], 'directory')
        os.unlink(root / 'hardlink')
        value = ['--tls-identity-file', str(identity)]
        reject(args, root, value + value, 'duplicate')
        reject(args, root, ['--tls-identity-file', ''], 'empty path')
        reject(args, root, ['--tls-identity-file'], 'missing path')
        reject(args, root, ['--tls-identity-file', '--h2'], 'missing path before option')
        for flag in ('--tls-cert', '--tls-key', '--tls-client-ca', '--tls-client-crl'):
            reject(args, root, value + [flag, str(root / 'ca.pem')], flag)
            reject(args, root, [flag, str(root / 'ca.pem')] + value, flag + ' reversed')
        reject(args, root, value + ['--tls-client-crl-verify-issuer'], 'issuer conflict')


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--server', required=True)
    parser.add_argument('--helper', required=True)
    parser.add_argument('--backend', choices=('epoll', 'io_uring'), required=True)
    exercise(parser.parse_args())
