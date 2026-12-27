#!/usr/bin/env python3
"""Check alternate-config startup handling with small fake server processes."""
import subprocess
import sys

from test_cli_alternate_config import Output


def process_with(output, returncode):
    code = ('import sys; sys.stdout.buffer.write(' + repr(output) +
            '); sys.stdout.flush(); sys.exit(' + str(returncode) + ')')
    return subprocess.Popen([sys.executable, '-c', code], stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT)


def must_fail(backend, output, returncode):
    process = process_with(output, returncode)
    try:
        Output(process).wait_for_listening(backend, timeout=2)
    except AssertionError:
        return
    raise AssertionError((backend, output, returncode, 'unexpected startup success/skip'))


def main():
    unavailable = b'--backend io_uring requested, but io_uring is unavailable\n'
    process = process_with(unavailable, 1)
    assert Output(process).wait_for_listening('io_uring', timeout=2) is None

    detail = (b'Failed to init shard 0 (errno=1, source=2)\n'
              b'io_uring startup initialization failed (detail=QueueSetup)\n')
    process = process_with(detail, 1)
    assert Output(process).wait_for_listening('io_uring', timeout=2) is None

    # Diagnostics written at process shutdown must be read from the pipe tail.
    process = process_with(b'prefix\n' + unavailable, 1)
    assert Output(process).wait_for_listening('io_uring', timeout=2) is None

    must_fail('epoll', unavailable, 1)
    must_fail('io_uring', b'unknown startup error\n', 1)
    must_fail('io_uring', unavailable, 0)

    # Once Listening has appeared, startup classification has ended. A later
    # process failure must proceed through the regular test path.
    process = process_with(b'Listening on port 32123 with 2 shards\nlate error\n', 1)
    output = Output(process)
    assert output.wait_for_listening('io_uring', timeout=2) == 32123
    assert process.wait(timeout=2) == 1
    print('alternate-config startup classification stubs passed')


if __name__ == '__main__':
    main()
