#!/usr/bin/env python3
"""Pinned offline OCSP snapshots across TLS versions and I/O backends."""
import argparse
from contextlib import contextmanager
import hashlib
import os
from pathlib import Path
import shutil
import signal
import socket
import ssl
import subprocess
import tempfile
import time

from auth_h2_fixture import request as h2_request
from test_mtls_client_crl import HeldH2, PausedHandshake, allowed, base_command, context, denied


@contextmanager
def gateway(args, root, initial):
    folder = root / str(time.monotonic_ns())
    folder.mkdir()
    original = Path(args.source).resolve()
    shutil.copytree(original.parent / 'middleware', folder / 'middleware')
    source = folder / original.name
    shutil.copyfile(original, source)
    snapshot = folder / 'client.ocsp'
    shutil.copyfile(root / initial, snapshot)
    with socket.socket() as probe:
        probe.bind(('127.0.0.1', 0))
        port = probe.getsockname()[1]

    def pin(name):
        return hashlib.sha256(ssl.PEM_cert_to_DER_cert((root / name).read_text())).hexdigest()

    env = dict(os.environ, MTLS_FIRST_CONSUMER='alice', MTLS_SECOND_CONSUMER='bob',
               MTLS_FIRST_PIN=pin('first.pem'), MTLS_SECOND_PIN=pin('second.pem'),
               MTLS_FIRST_ID='alice-cert', MTLS_SECOND_ID='bob-cert')
    log = folder / 'gateway.log'
    with log.open('w') as out:
        process = subprocess.Popen(base_command(args, source, port) + ['--tls-client-ocsp', str(snapshot)],
                                   env=env, stdout=out, stderr=subprocess.STDOUT)
    try:
        deadline = time.monotonic() + 60
        while True:
            if process.poll() is not None:
                if args.backend == 'io_uring' and 'io_uring is unavailable' in log.read_text():
                    raise SystemExit(77)
                raise AssertionError(log.read_text())
            try:
                with socket.create_connection(('127.0.0.1', port), timeout=.1):
                    break
            except OSError:
                assert time.monotonic() < deadline, log.read_text()
                time.sleep(.025)
        source.unlink()
        shutil.rmtree(folder / 'middleware')
        yield port, snapshot, process, log
    finally:
        process.terminate()
        try:
            process.wait(5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
        assert 'PRIVATE KEY' not in log.read_text()


def wait_message(log, message, old):
    deadline = time.monotonic() + 10
    while log.read_text().count(message) <= old:
        assert time.monotonic() < deadline, log.read_text()
        time.sleep(.025)


def publish(root, snapshot, process, log, name, success):
    message = 'TLS client OCSP active on all shards' if success else 'TLS client OCSP reload rejected'
    old = log.read_text().count(message)
    if name is None:
        snapshot.unlink()
    else:
        staged = snapshot.with_suffix('.new')
        shutil.copyfile(root / name, staged)
        os.replace(staged, snapshot)
    process.send_signal(signal.SIGHUP)
    wait_message(log, message, old)


def matrix(args, root, port, first_good):
    for version in (ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3):
        for h2 in (False, True):
            first = context(args, root, 'first.pem', version, h2)
            if first_good:
                if h2:
                    assert h2_request(port, '/private', [], tls_context=first) == (200, b'alice')
                else:
                    allowed(port, first, b'alice')
            else:
                denied(port, first, h2)
            denied(port, context(args, root, 'second.pem', version, h2), h2)
            denied(port, context(args, root, None, version, h2), h2)


def startup_rejections(args, root):
    source = root / 'invalid.rut'
    source.write_text('route "/" { return 200 }\n')
    (root / 'empty.der').write_bytes(b'')
    (root / 'garbage.der').write_bytes(b'not an OCSP response')
    (root / 'trailing.der').write_bytes((root / 'good.der').read_bytes() + b'junk')
    (root / 'oversized.der').write_bytes(bytes(65537))
    (root / 'link.der').symlink_to(root / 'good.der')
    os.mkfifo(root / 'fifo.der')
    for name in ('empty.der', 'garbage.der', 'trailing.der', 'fifo.der', 'missing.der',
                 'oversized.der', 'link.der',
                 'bad-signature.der', 'wrong-issuer.der', 'duplicate.der', 'expired.der',
                 'future.der', 'long.der'):
        result = subprocess.run(base_command(args, source, 0) + ['--tls-client-ocsp', str(root / name)],
                                capture_output=True, timeout=10)
        output = result.stdout + result.stderr
        if args.backend == 'io_uring' and b'io_uring is unavailable' in output:
            raise SystemExit(77)
        assert result.returncode == 1 and b'Failed to initialize TLS' in output, (name, output)
    certs = Path(args.testdata)
    bundle = root / 'multiple.pem'
    bundle.write_bytes((certs / 'localhost_cert.pem').read_bytes() + (root / 'second.pem').read_bytes())
    command = base_command(args, source, 0)
    command[command.index('--tls-client-ca') + 1] = str(bundle)
    result = subprocess.run(command + ['--tls-client-ocsp', str(root / 'good.der')],
                            capture_output=True, timeout=10)
    assert result.returncode == 1 and b'Failed to initialize TLS' in result.stdout + result.stderr
    for tail in (['--tls-client-ocsp'], ['--tls-client-ocsp', str(root / 'good.der')]):
        result = subprocess.run([args.server, '0', str(source), *tail], capture_output=True, timeout=10)
        assert result.returncode == 1 and b'--tls-client-ocsp requires' in result.stdout + result.stderr
    result = subprocess.run(base_command(args, source, 0) +
                            ['--tls-client-ocsp', str(root / 'good.der'),
                             '--tls-client-crl', str(root / 'clear.pem')],
                            capture_output=True, timeout=10)
    assert result.returncode == 1 and b'--tls-client-ocsp requires' in result.stdout + result.stderr


def exercise(args, root):
    subprocess.run([args.crl_helper, args.testdata, str(root)], check=True, timeout=10)
    subprocess.run([args.helper, args.testdata, str(root)], check=True, timeout=10)
    startup_rejections(args, root)
    with gateway(args, root, 'initial.der') as (port, snapshot, process, log):
        matrix(args, root, port, True)
        # The startup store lives as long as the SSL_CTX. Pin a replacement so
        # retirement drops the publisher's final reference during this test.
        publish(root, snapshot, process, log, 'good.der', True)
        pending = []
        established = []
        try:
            for version in (ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3):
                pending.append(PausedHandshake(port, context(args, root, 'first.pem', version)))
                established.append(HeldH2(port, context(args, root, 'first.pem', version, True)))
                assert established[-1].request() == (200, b'alice')
            # A same-time definitive denial can narrow GOOD.
            publish(root, snapshot, process, log, 'tie-revoked.der', True)
            for client in pending:
                client.finish_and_request()
            for client in established:
                assert client.request() == (200, b'alice')
        finally:
            for client in pending + established:
                client.close()
        matrix(args, root, port, False)
        publish(root, snapshot, process, log, 'good.der', False)
        publish(root, snapshot, process, log, 'revoked.der', True)
        matrix(args, root, port, False)
        publish(root, snapshot, process, log, 'unknown.der', True)
        matrix(args, root, port, False)
        publish(root, snapshot, process, log, 'recovered.der', True)
        matrix(args, root, port, True)
        for invalid in ('bad-signature.der', 'wrong-issuer.der', 'wrong-serial.der',
                        'duplicate.der', 'expired.der', 'future.der', 'long.der',
                        'recovered.der', None):
            publish(root, snapshot, process, log, invalid, False)
            allowed(port, context(args, root, 'first.pem', ssl.TLSVersion.TLSv1_3), b'alice')
        # When supply is interrupted, the old response remains active only until expiry.
        subprocess.run([args.helper, args.testdata, str(root), '--short'], check=True, timeout=10)
        deadline = time.time() + 21
        publish(root, snapshot, process, log, 'short.der', True)
        allowed(port, context(args, root, 'first.pem', ssl.TLSVersion.TLSv1_3), b'alice')
        publish(root, snapshot, process, log, None, False)
        while time.time() < deadline:
            time.sleep(.1)
        matrix(args, root, port, False)
        subprocess.run([args.helper, args.testdata, str(root), '--fresh'], check=True, timeout=10)
        publish(root, snapshot, process, log, 'fresh.der', True)
        matrix(args, root, port, True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--server', required=True)
    parser.add_argument('--helper', required=True)
    parser.add_argument('--crl-helper', required=True)
    parser.add_argument('--source', required=True)
    parser.add_argument('--testdata', required=True)
    parser.add_argument('--backend', choices=('epoll', 'io_uring'), required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='rut-mtls-ocsp-') as directory:
        exercise(args, Path(directory))
    print('PASS: OCSP startup, reload, expiry and TLS1.2/1.3 HTTP1/2')


if __name__ == '__main__':
    main()
