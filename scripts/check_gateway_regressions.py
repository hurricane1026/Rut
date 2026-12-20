#!/usr/bin/env python3
"""Require the gateway regressions in docs/nginx-security-regressions.md."""

import argparse
from pathlib import Path
import re
import subprocess
import sys


# Each filter is run separately so that a passing neighbour cannot hide a
# missing, skipped or assertion-free case. Keep kernel-dependent tests outside
# this list so the required checks work on runners without io_uring.
REQUIRED = {
    'test_network': (
        'state_invariant.response_read_timer_cancel_owners_drain_in_either_order',
        'request_body_overflow.lossy_successor_late_recv_during_response_body_is_discarded',
        'http2.json_owned_body_survives_flow_control_stall_after_arena_release',
        'http2.flow_controlled_route_body_boundaries_and_window_resume',
        'request_admission.unsupported_transfer_framing_rejected_before_route_or_upstream',
        'response_headers.forwarded_mutations_reject_framing_headers',
        'response_header_ranges.unsigned_parser_preserves_outputs_at_overflow_and_terminal_digit',
    ),
    'test_http2_conn': (
        'http2_conn.window_update_overflow_rsts_stream',
        'http2_conn.connection_window_update_overflow_goaway',
        'http2_conn.continued_header_block_at_capacity_and_one_over',
        'h2_proxy_forwardable.rejects_ambiguous_host_without_authority',
    ),
    'test_dns': (
        'dns.parser_binds_id_question_and_owner_and_rejects_bad_compression',
        'dns.compression_pointer_depth_preserves_sixteen_jump_limit',
        'dns.alias_limit_rejects_ninth_followup_and_invalid_counter_without_wrap',
    ),
    'test_integration': (
        'tls_iouring.abandoned_late_recv_discards_ciphertext_and_clears_want_read',
        'shard.mtls_pinned_identity_uses_verified_connection_certificate_on_keepalive',
    ),
}


SUMMARY = re.compile(r'1 passed, 0 failed, [1-9][0-9]* checks, 0 failed checks(?:, [0-9]+ skipped)?')


def passed(case, result):
    if result.returncode != 0:
        return False
    # testing/test.h counts every unselected case as skipped in the summary.
    # Only an explicit SKIP line represents a selected case that did not run.
    lines = result.stdout.splitlines()
    events = [line for line in lines if line.startswith(('RUN:', '  PASS:', '  SKIP:', '  FAIL:'))]
    if events != [f'RUN: {case}', f'  PASS: {case.partition(".")[2]}']:
        return False
    return SUMMARY.fullmatch(lines[-1]) is not None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build-dir', type=Path, default=Path('build'))
    args = parser.parse_args()
    for binary, cases in REQUIRED.items():
        for case in cases:
            command = [args.build_dir / 'tests' / binary, f'--filter={case}']
            print(f'Checking {binary} {case}', flush=True)
            try:
                result = subprocess.run(command, stdout=subprocess.PIPE, text=True, timeout=30)
            except (OSError, subprocess.TimeoutExpired) as error:
                sys.exit(str(error))
            if not passed(case, result):
                sys.exit(f'Expected exactly one checked pass for {case} (exit {result.returncode})\n'
                         f'{result.stdout}')
    print(f'{sum(map(len, REQUIRED.values()))} required gateway regressions passed')


if __name__ == '__main__':
    main()
