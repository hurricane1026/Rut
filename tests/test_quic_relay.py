#!/usr/bin/env python3
"""Verify HTTP/3 remains end-to-end through a fixed UDP relay."""
import concurrent.futures
import re
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path


def main():
    binary, testdata, backend = sys.argv[1:]
    docker, curl = shutil.which('docker'), shutil.which('curl')
    if not docker or not curl:
        print('SKIP: Docker or curl unavailable')
        return 77
    curl_version = subprocess.run([curl, '-V'], capture_output=True, text=True, timeout=10)
    print(curl_version.stdout, flush=True)
    if curl_version.returncode or not re.search(r'^Features:.*\bHTTP3\b', curl_version.stdout, re.M):
        print('SKIP: curl has no HTTP/3 support')
        return 77
    inspect = subprocess.run([docker, 'image', 'inspect', 'nginx:latest', '--format', '{{.Id}}'],
                             capture_output=True, text=True, timeout=20)
    if inspect.returncode:
        print('SKIP: local nginx:latest image unavailable')
        return 77
    image = inspect.stdout.strip()
    print('nginx image:', image, flush=True)
    version = subprocess.run([docker, 'run', '--rm', '--pull=never', '--entrypoint', 'nginx',
                              image, '-V'], capture_output=True, text=True, timeout=30)
    print(version.stdout + version.stderr, flush=True)
    if version.returncode:
        raise AssertionError('could not inspect nginx capabilities')
    if '--with-http_v3_module' not in version.stdout + version.stderr:
        print('SKIP: nginx image lacks HTTP/3 module')
        return 77
    with tempfile.TemporaryDirectory(prefix='rut-quic-') as tmp:
        root = Path(tmp)
        root.chmod(0o755)
        cert = root / 'localhost_cert.pem'
        key = root / 'localhost_key.pem'
        shutil.copyfile(Path(testdata) / cert.name, cert)
        shutil.copyfile(Path(testdata) / key.name, key)
        cert.chmod(0o644)
        key.chmod(0o600)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as reserve:
            reserve.bind(('127.0.0.1', 0))
            origin = reserve.getsockname()[1]
        config = root / 'nginx.conf'
        config.write_text(f'''worker_processes 1;
pid /tmp/nginx.pid;
events {{}}
http {{
  access_log off;
  server {{
    listen 127.0.0.1:{origin} quic reuseport;
    server_name localhost;
    ssl_certificate /fixture/localhost_cert.pem;
    ssl_certificate_key /fixture/localhost_key.pem;
    ssl_protocols TLSv1.3;
    http3 on;
    location / {{ return 200 "$http3 $request_uri"; }}
  }}
}}
''')
        config.chmod(0o644)
        name = 'rut-quic-' + secrets.token_hex(8)
        proc = None
        skipped_uring = False
        started = False
        def call(port, path, filename):
            output = root / filename
            args = [curl, '-q', '--noproxy', '*', '--http3-only', '--resolve',
                    f'localhost:{port}:127.0.0.1', '--cacert', str(cert), '--connect-timeout', '3',
                    '--max-time', '10', '--silent', '--show-error', '--output', str(output),
                    '--write-out', '%{http_version} %{response_code} %{remote_port}',
                    f'https://localhost:{port}/{path}']
            result = subprocess.run(args, capture_output=True, text=True, timeout=15)
            assert result.returncode == 0, (result.stderr, result.stdout)
            assert result.stdout == f'3 200 {port}', result.stdout
            assert output.read_bytes() == f'h3 /{path}'.encode(), output.read_bytes()
        try:
            command = [docker, 'run', '-d', '--pull=never', '--network', 'host', '--name', name,
                       '--label', f'rut.quic.fixture={name}', '-v', f'{root}:/fixture:ro,Z',
                       '--entrypoint', 'nginx', image, '-c', '/fixture/nginx.conf', '-g', 'daemon off;']
            start = subprocess.run(command, capture_output=True, text=True, timeout=30)
            assert start.returncode == 0, start.stderr
            started = True
            until = time.monotonic() + 25
            error = None
            while time.monotonic() < until:
                try:
                    call(origin, 'ready', 'ready.txt')
                    error = None
                    break
                except (AssertionError, subprocess.TimeoutExpired) as exc:
                    error = exc
                    time.sleep(.25)
            if error:
                logs = subprocess.run([docker, 'logs', name], capture_output=True, text=True, timeout=10)
                raise AssertionError(f'nginx readiness failed: {error}\n{logs.stderr}\n{logs.stdout}')
            log_path = root / 'rut.log'
            with log_path.open('w+') as log:
                proc = subprocess.Popen([binary, '--udp-proxy', '127.0.0.1:0',
                                         f'127.0.0.1:{origin}', '--backend', backend],
                                        stdout=log, stderr=log)
                until = time.monotonic() + 20
                port = None
                while time.monotonic() < until:
                    text = log_path.read_text()
                    if proc.poll() is not None:
                        if backend == 'io_uring' and 'io_uring is unavailable' in text:
                            skipped_uring = True
                            return 77
                        raise AssertionError(text)
                    match = re.search(r'UDP proxy listening on 127\.0\.0\.1:(\d+)', text)
                    if match and f'Backend: {backend}' in text:
                        port = int(match.group(1))
                        break
                    time.sleep(.05)
                assert port is not None and port != origin, log_path.read_text()
                paths = ['one-' + secrets.token_hex(8), 'two-' + secrets.token_hex(8)]
                with concurrent.futures.ThreadPoolExecutor(max_workers=2) as executor:
                    futures = [executor.submit(call, port, path, f'reply-{i}')
                               for i, path in enumerate(paths)]
                    for future in futures:
                        future.result(timeout=20)
                print(f'HTTP/3 responses verified through {backend} port {port}', flush=True)
        finally:
            shutdown_error = None
            if proc is not None and proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
                    shutdown_error = 'UDP proxy did not stop'
            if proc is not None and proc.returncode != 0 and not skipped_uring and shutdown_error is None:
                shutdown_error = f'UDP proxy exited {proc.returncode}: {log_path.read_text()}'
            if not started:
                check = subprocess.run([docker, 'inspect', '--format',
                                        '{{index .Config.Labels "rut.quic.fixture"}}', name],
                                       capture_output=True, text=True, timeout=10)
                started = check.returncode == 0 and check.stdout.strip() == name
            if started:
                removed = subprocess.run([docker, 'rm', '-f', name], capture_output=True,
                                         text=True, timeout=20)
                if removed.returncode != 0:
                    raise AssertionError('container cleanup failed: ' + removed.stderr)
            if shutdown_error:
                raise AssertionError(shutdown_error)
    return 0


if __name__ == '__main__':
    sys.exit(main())
