#!/usr/bin/env python3
"""Verify guarded updates and negation with independent finite-domain oracles."""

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
    # Signed negation has exactly one dangerous input (MIN). Unsigned
    # mathematical negation is representable only for zero, independently of
    # the native language's defined modular behavior for nonzero values.
    for storage, minimum, maximum in (('i64', -(1 << 63), (1 << 63) - 1),
                                       ('u64', 0, (1 << 64) - 1)):
        for offset in range(256):
            bound = minimum + offset
            literal = (f'(-9223372036854775807LL - 1 + {offset})'
                       if storage == 'i64' else f'{bound}ULL')
            for symbol, compare in comparisons.items():
                for reversed_operands in (False, True):
                    condition = (f'{literal} {symbol} n' if reversed_operands
                                 else f'n {symbol} {literal}')
                    candidates = [minimum] if storage == 'i64' else [1, maximum, max(1, bound)]
                    unsafe = any(compare(bound, n) if reversed_operands else compare(n, bound)
                                 for n in candidates)
                    expected = (' // expected-warning {{integer arithmetic needs a range proof}}'
                                if unsafe else '')
                    bodies = (f'if ({condition}) return -n;',
                              f'while ({condition}) {{ return -n; }}')
                    for body in bodies:
                        lines.append(f'{storage} probe_{total}({storage} n) {{ '
                                     f'{body} return 0; }}{expected}')
                        total += 1
                        unsafe_count += unsafe
    # For an ordered pair, hi can equal MIN only when lo also equals MIN.
    # Decide this independently at that dangerous endpoint, then exercise
    # both comparison orders and thresholds near both storage limits.
    lines.append('struct OrderedPair { i64 lo; i64 hi; };')
    minimum, maximum = -(1 << 63), (1 << 63) - 1
    for bound in [minimum + n for n in range(1, 17)] + [maximum - n for n in range(1, 17)]:
        literal = f'({bound}LL)' if bound >= 0 else f'(-{abs(bound)}LL)'
        for symbol, compare in comparisons.items():
            for reverse in (False, True):
                condition = (f'{literal} {symbol} pair.lo' if reverse
                             else f'pair.lo {symbol} {literal}')
                unsafe = compare(bound, minimum) if reverse else compare(minimum, bound)
                expected = (' // expected-warning {{integer arithmetic needs a range proof}}'
                            if unsafe else '')
                lines.append(f'i64 probe_{total}(OrderedPair pair) {{ '
                             f'if (pair.lo > pair.hi) return 0; '
                             f'if (!({condition})) return 0; return -pair.hi; }}{expected}')
                total += 1
                unsafe_count += unsafe
    with tempfile.TemporaryDirectory(prefix='rut-integer-step-gate-') as directory:
        source = Path(directory) / 'byte-guards.cc'
        source.write_text('\n'.join(lines) + '\n')
        subprocess.run([args.clang, '-std=c++23', '-fsyntax-only', '-isystem', str(ROOT / 'include'),
                        '-Xclang', '-load', '-Xclang', str(args.plugin.resolve()),
                        '-Xclang', '-add-plugin', '-Xclang', 'rut-integer-arithmetic',
                        '-Xclang', '-verify', str(source)], check=True)
    print(f'{total} integer guard cases passed: {unsafe_count} unsafe endpoint cases diagnosed; '
          f'{total - unsafe_count} safe cases accepted')


if __name__ == '__main__':
    main()
