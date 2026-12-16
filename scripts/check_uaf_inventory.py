#!/usr/bin/env python3
"""Compatibility wrapper forwarding to libs/safecpp/scripts/check_uaf_inventory.py."""

from pathlib import Path
import sys

_TARGET = Path(__file__).resolve().parents[1] / 'libs/safecpp/scripts/check_uaf_inventory.py'
_TARGET_DIR = str(_TARGET.parent)
if _TARGET_DIR not in sys.path:
    sys.path.insert(0, _TARGET_DIR)
__file__ = str(_TARGET)
exec(compile(_TARGET.read_bytes(), str(_TARGET), "exec"), globals())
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


def validate(current, previous):
    if current.keys() != REPORTS.keys():
        raise ValueError('expected one section per UAF gate')
    for gate in ('pointer', 'escape'):
        if current[gate] != {}:
            raise ValueError(f'{gate} permits no file exceptions')
    for gate, counts in current.items():
        for path, count in counts.items():
            if type(count) is not int or count <= 0:
                raise ValueError(f'{gate} {path}: remove empty or invalid entries')
            if count > previous[gate].get(path, 0):
                raise ValueError(f'{gate} {path}: UAF exception count increased')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--base')
    parser.add_argument('--reports', type=Path)
    parser.add_argument('--print-args', action='store_true')
    args = parser.parse_args()
    current = json.loads(BASELINE.read_text())
    previous = current
    if args.base:
        # The initial rollout has no baseline on the target branch.
        if subprocess.check_output(['git', 'ls-tree', args.base, '--', str(BASELINE)]):
            previous = json.loads(subprocess.check_output(['git', 'show', f'{args.base}:{BASELINE}']))
    validate(current, previous)
    if args.print_args:
        for gate, counts in current.items():
            for path in counts:
                print(f'--allow-uaf-{gate}-in={path}')
    if args.reports:
        actual = inventory(args.reports)
        for gate, counts in actual.items():
            print(f'UAF {gate}: {sum(counts.values())} findings across {len(counts)} files')
        if actual != current:
            print('Expected exact UAF counts. Review the observed inventory:', file=sys.stderr)
            print(json.dumps(actual, sort_keys=True, indent=2), file=sys.stderr)
            return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
