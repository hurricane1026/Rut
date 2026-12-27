#!/usr/bin/env python3
"""Run O2-compiled SAFECPP_TRAP death tests in isolated child processes."""

import subprocess
import sys


CASES = [
    ('shard_wrong', 'shard_local accessed from shard'),
    ('shard_invalid_const', 'shard_local accessed from shard'),
    ('slot_unconstructed', 'typed_slot accessed before construction'),
    ('slot_after_destroy_const', 'typed_slot accessed before construction'),
    ('range_inc_oob', 'range_int increment exceeds upper bound'),
    ('range_dec_oob', 'range_int decrement exceeds lower bound'),
]


def main(binary: str) -> None:
    ok = subprocess.run([binary, 'ok'], capture_output=True, text=True)
    if ok.returncode != 0:
        sys.exit(f'expected ok mode to exit 0, got {ok.returncode}:\n{ok.stderr}')

    for mode, expected_msg in CASES:
        res = subprocess.run([binary, mode], capture_output=True, text=True)
        # __builtin_trap() terminates the child with a fatal signal (negative rc on POSIX).
        if res.returncode == 0:
            sys.exit(f'death test {mode!r} unexpectedly exited 0 (trap may have been optimized away)')
        if expected_msg not in res.stderr:
            sys.exit(f'death test {mode!r} missing expected diagnostic {expected_msg!r}:\n{res.stderr}')

    print(f'1 ok + {len(CASES)} O2 trap death tests passed')


if __name__ == '__main__':
    main(sys.argv[1])
