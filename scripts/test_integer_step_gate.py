#!/usr/bin/env python3
"""Verify guarded ++/-- and +=/-= across signed/unsigned byte domains."""

import argparse
import operator
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('plugin', type=Path)
    parser.add_argument('--clang', default='clang-22')
    args = parser.parse_args()
    comparisons = {'<': operator.lt, '<=': operator.le, '>': operator.gt,
                   '>=': operator.ge, '==': operator.eq, '!=': operator.ne}
    lines = ['#include "rut/common/integer_types.h"', 'using namespace rut;']
    total = unsafe_count = 0
    for storage, minimum, maximum in (('i8', -128, 127), ('u8', 0, 255)):
        for bound in range(minimum, maximum + 1):
            for symbol, compare in comparisons.items():
                for step, endpoint in (('++', maximum), ('--', minimum)):
                    for reversed_operands in (False, True):
                        condition = (f'{bound} {symbol} n' if reversed_operands
                                     else f'n {symbol} {bound}')
                        # A single step overflows iff the dangerous storage
                        # endpoint can satisfy the guard. This oracle does not
                        # reproduce the detector's interval propagation.
                        unsafe = (compare(bound, endpoint) if reversed_operands
                                  else compare(endpoint, bound))
                        expected = (' // expected-warning {{integer arithmetic needs a range proof}}'
                                    if unsafe else '')
                        bodies = (
                            f'if ({condition}) {step}n;',
                            f'while (true) {{ if (!({condition})) break; {step}n; }}',
                            f'for (;;) {{ if (!({condition})) continue; {step}n; }}',
                        )
                        for body in bodies:
                            lines.append(f'void probe_{total}({storage} n) {{ '
                                         f'{body} }}{expected}')
                            total += 1
                            unsafe_count += unsafe
    # Independent finite-domain oracle for multi-unit updates: inspect every
    # reachable byte value rather than copying interval inference from the gate.
    for storage, minimum, maximum in (('i8', -128, 127), ('u8', 0, 255)):
        for bound in range(minimum, maximum + 1):
            for symbol, compare in comparisons.items():
                reachable = [n for n in range(minimum, maximum + 1) if compare(n, bound)]
                for amount in (-4, -1, 1, 4):
                    for assignment in ('+=', '-='):
                        delta = amount if assignment == '+=' else -amount
                        unsafe = any(not minimum <= n + delta <= maximum for n in reachable)
                        condition = f'n {symbol} {bound}'
                        expected = (' // expected-warning {{integer arithmetic needs a range proof}}'
                                    if unsafe else '')
                        bodies = (
                            f'if ({condition}) n {assignment} {amount};',
                            f'while (true) {{ if (!({condition})) break; '
                            f'n {assignment} {amount}; }}',
                        )
                        for body in bodies:
                            lines.append(f'void probe_{total}({storage} n) {{ {body} }}{expected}')
                            total += 1
                            unsafe_count += unsafe
    with tempfile.TemporaryDirectory(prefix='rut-integer-step-gate-') as directory:
        source = Path(directory) / 'byte-guards.cc'
        source.write_text('\n'.join(lines) + '\n')
        subprocess.run([args.clang, '-std=c++23', '-fsyntax-only', '-isystem', str(ROOT / 'include'),
                        '-Xclang', '-load', '-Xclang', str(args.plugin.resolve()),
                        '-Xclang', '-add-plugin', '-Xclang', 'rut-integer-arithmetic',
                        '-Xclang', '-verify', str(source)], check=True)
    print(f'{total} byte update guard cases passed: {unsafe_count} unsafe endpoint cases diagnosed; '
          f'{total - unsafe_count} safe cases accepted')


if __name__ == '__main__':
    main()
