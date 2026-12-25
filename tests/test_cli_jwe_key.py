#!/usr/bin/env python3
"""CLI key-file validation on both I/O backends."""
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time


def main():
    binary, backend = sys.argv[1:]
    with tempfile.TemporaryDirectory(prefix='rut-jwe-cli-') as tmp:
        root = Path(tmp)
        source = root / 'main.rut'
        source.write_text('route GET "/" { return 204 }\n')
        valid = root / 'key'
        valid.write_bytes(bytes(range(32)))
        valid.chmod(0o600)
        short = root / 'short'
        short.write_bytes(bytes(31))
        short.chmod(0o600)
        long = root / 'long'
        long.write_bytes(bytes(33))
        long.chmod(0o600)
        public = root / 'public'
        public.write_bytes(bytes(32))
        public.chmod(0o644)
        link = root / 'link'
        link.symlink_to(valid)
        fifo = root / 'fifo'
        os.mkfifo(fifo, 0o600)
        base = [binary, '0', str(source), '--backend', backend, '--shards', '2', '--no-pin', '--drain', '0']
        for path in (short, long, public, link, fifo, root / 'missing'):
            result = subprocess.run(base + ['--jwe-key-file', str(path)], stdout=subprocess.PIPE,
                                    stderr=subprocess.STDOUT, timeout=10)
            assert result.returncode != 0, (path, result.stdout)
            assert b'Failed to load JWE key file' in result.stdout, result.stdout
            assert b'Listening on port' not in result.stdout
        for extra, diagnostic in ((['--jwe-key-file'], b'--jwe-key-file requires an argument'),
                                  (['--jwe-key-file', str(valid), '--jwe-key-file', str(valid)],
                                   b'--jwe-key-file requires one path')):
            result = subprocess.run(base + extra, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=10)
            assert result.returncode != 0 and diagnostic in result.stdout
            assert b'Listening on port' not in result.stdout
        log_path = root / 'log'
        with log_path.open('w+') as log:
            proc = subprocess.Popen(base + ['--jwe-key-file', str(valid)], stdout=log, stderr=log)
            try:
                deadline = time.monotonic() + 30
                while time.monotonic() < deadline:
                    text = log_path.read_text()
                    if proc.poll() is not None:
                        if backend == 'io_uring' and 'io_uring is unavailable' in text:
                            return 77
                        raise RuntimeError(text)
                    if re.search(r'Listening on port \d+ with', text): break
                    time.sleep(.05)
                else: raise RuntimeError('startup timeout')
            finally:
                proc.terminate()
                try: proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
                    raise AssertionError('shutdown timeout')
            assert proc.returncode == 0, log_path.read_text()
    return 0


if __name__ == '__main__':
    sys.exit(main())
