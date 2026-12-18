"""Require empty Linux Clang Debug UAF inventories without file exceptions."""

import argparse
from collections import Counter
import json
from pathlib import Path
import sys

BASELINE = Path('scripts/clang/uaf-baseline.json')
REPORTS = {
    'pointer': 'uaf-pointer-fields.jsonl',
    'escape': 'uaf-allocator-calls.jsonl',
    'heap': 'uaf-heap-calls.jsonl',
    'cfg': 'uaf-cfg-findings.jsonl',
}


def inventory(directory):
    result = {}
    for gate, filename in REPORTS.items():
        counts = Counter()
        for line in (directory / filename).read_text().splitlines():
            row = json.loads(line)
            if row['rejected'] is not False:
                raise ValueError(f'{filename} contains a rejected finding')
            counts[row['path']] += 1
        result[gate] = dict(counts)
    return result


def validate(current):
    if current.keys() != REPORTS.keys():
        raise ValueError('expected one section per UAF gate')
    for gate, counts in current.items():
        if counts != {}:
            raise ValueError(f'{gate} permits no file exceptions')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--reports', type=Path)
    args = parser.parse_args()
    current = json.loads(BASELINE.read_text())
    validate(current)
    if args.reports:
        actual = inventory(args.reports)
        for gate, counts in actual.items():
            print(f'UAF {gate}: {sum(counts.values())} findings across {len(counts)} files')
        if actual != current:
            print('Expected empty UAF inventories. Review the observed inventory:', file=sys.stderr)
            print(json.dumps(actual, sort_keys=True, indent=2), file=sys.stderr)
            return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
