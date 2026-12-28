#!/usr/bin/env python3
"""Verify guarded arithmetic with independent finite-domain and endpoint oracles."""

import argparse
import operator
from pathlib import Path
import subprocess
import tempfile

SAFECPP_ROOT = Path(__file__).resolve().parents[1]
ROOT = (SAFECPP_ROOT.parents[1] if SAFECPP_ROOT.name == 'safecpp' and SAFECPP_ROOT.parent.name == 'libs'
        else SAFECPP_ROOT / 'tests' / 'compat')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('plugin', type=Path)
    parser.add_argument('--clang', default='clang-23')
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
    # A full-width binary operation can fail only in a small endpoint band
    # for these fixed deltas. Enumerate that band independently; this does not
    # mirror the gate's interval propagation or its guard implementation.
    for storage, minimum, maximum, amounts in (
            ('i64', -(1 << 63), (1 << 63) - 1, (-4, -1, 1, 4)),
            ('u64', 0, (1 << 64) - 1, (1, 4))):
        def literal(value):
            if storage == 'u64':
                return f'{value}ULL'
            if value == minimum:
                return '(-9223372036854775807LL - 1)'
            return f'({value}LL)'
        for bound in [minimum + n for n in range(8)] + [maximum - n for n in range(8)]:
            for symbol, compare in comparisons.items():
                for reverse in (False, True):
                    predicate = (lambda n: compare(bound, n)) if reverse else (lambda n: compare(n, bound))
                    samples = [minimum, maximum, bound - 1, bound, bound + 1]
                    if not any(minimum <= n <= maximum and predicate(n) for n in samples):
                        continue  # Unreachable paths may conservatively remain diagnostics.
                    condition = (f'{literal(bound)} {symbol} n' if reverse
                                 else f'n {symbol} {literal(bound)}')
                    for amount in amounts:
                        for operation in ('+', '-'):
                            delta = amount if operation == '+' else -amount
                            danger = (range(maximum - delta + 1, maximum + 1) if delta > 0
                                      else range(minimum, minimum - delta))
                            unsafe = any(predicate(n) for n in danger)
                            expected = (' // expected-warning {{integer arithmetic needs a range proof}}'
                                        if unsafe else '')
                            expression = f'n {operation} {literal(amount)}'
                            for body in (f'if ({condition}) return {expression}; return 0;',
                                         f'if (!({condition})) return 0; return {expression};'):
                                lines.append(f'{storage} probe_{total}({storage} n) {{ {body} }}{expected}')
                                total += 1
                                unsafe_count += unsafe
    # Relation cases use exhaustive small representative sets containing both
    # endpoints. They distinguish <, =, > and actual overflowing sums/diffs.
    for storage, minimum, maximum, mode in (
            ('u64', 0, (1 << 64) - 1, 'difference'),
            ('u64', 0, (1 << 64) - 1, 'sum'),
            ('i64', -(1 << 63), (1 << 63) - 1, 'sum'),
            ('i64', -(1 << 63), (1 << 63) - 1, 'negative_sum'),
            ('i64', -(1 << 63), (1 << 63) - 1, 'subtract_positive'),
            ('i64', -(1 << 63), (1 << 63) - 1, 'subtract_negative')):
        upper = 'UINT64_MAX' if storage == 'u64' else 'INT64_MAX'
        if mode == 'difference':
            rhs, prefix, op = 'b', '', '-'
            guard_bound = lambda b: b
        elif mode == 'sum':
            rhs, prefix, op = f'{upper} - b', ('if (b < 0) return 0;' if storage == 'i64' else ''), '+'
            guard_bound = lambda b: maximum - b
        elif mode == 'negative_sum':
            rhs, prefix, op = 'INT64_MIN - b', 'if (b > 0) return 0;', '+'
            guard_bound = lambda b: minimum - b
        elif mode == 'subtract_positive':
            rhs, prefix, op = 'INT64_MIN + b', 'if (b < 0) return 0;', '-'
            guard_bound = lambda b: minimum + b
        else:
            rhs, prefix, op = 'INT64_MAX + b', 'if (b > 0) return 0;', '-'
            guard_bound = lambda b: maximum + b
        values = sorted({minimum, minimum + 1, -1, 0, 1, maximum - 1, maximum})
        values = [n for n in values if minimum <= n <= maximum]
        pairs = [(a, b) for a in values for b in values
                 if ((mode not in ('sum', 'subtract_positive') or b >= 0)
                     and (mode not in ('negative_sum', 'subtract_negative') or b <= 0))]
        for symbol, compare in comparisons.items():
            unsafe = any(compare(a, guard_bound(b)) and
                         not minimum <= (a + b if op == '+' else a - b) <= maximum
                         for a, b in pairs)
            expected = (' // expected-warning {{integer arithmetic needs a range proof}}'
                        if unsafe else '')
            for reverse in (False, True):
                # Reverse the syntax, preserving the logical predicate.
                reversed_symbol = {'<': '>', '<=': '>=', '>': '<', '>=': '<=', '==': '==', '!=': '!='}[symbol]
                condition = f'({rhs}) {reversed_symbol} a' if reverse else f'a {symbol} ({rhs})'
                for commuted in ((False, True) if op == '+' else (False,)):
                    expression = f'b + a' if commuted else f'a {op} b'
                    lines.append(f'{storage} probe_{total}({storage} a, {storage} b) {{ '
                                 f'{prefix} if (!({condition})) return 0; return {expression}; }}{expected}')
                    total += 1
                    unsafe_count += unsafe
    with tempfile.TemporaryDirectory(prefix='rut-integer-step-gate-') as directory:
        source = Path(directory) / 'byte-guards.cc'
        source.write_text('\n'.join(lines) + '\n')
        subprocess.run([args.clang, '-std=c++23', '-fsyntax-only', '-isystem', str(ROOT / 'include'), '-isystem', str(SAFECPP_ROOT / 'include'),
                        '-Xclang', '-load', '-Xclang', str(args.plugin.resolve()),
                        '-Xclang', '-add-plugin', '-Xclang', 'rut-integer-arithmetic',
                        '-Xclang', '-verify', str(source)], check=True)
    print(f'{total} integer guard cases passed: {unsafe_count} unsafe endpoint cases diagnosed; '
          f'{total - unsafe_count} safe cases accepted')


if __name__ == '__main__':
    main()
