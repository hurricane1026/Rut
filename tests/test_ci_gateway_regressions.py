"""Exercise the required-case gate against Rut test runner transcripts."""

import importlib.util
from pathlib import Path
from subprocess import CompletedProcess
import unittest


ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('gateway', ROOT / 'scripts/check_gateway_regressions.py')
gateway = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gateway)

PASS = 'RUN: suite.case\n  PASS: case\n\n1 passed, 0 failed, 4 checks, 0 failed checks'


class GatewayRegressionTests(unittest.TestCase):
    def test_required_cases_are_nonempty_and_unique(self):
        self.assertTrue(gateway.REQUIRED)
        for binary, cases in gateway.REQUIRED.items():
            self.assertTrue(cases, binary)
            self.assertEqual(len(cases), len(set(cases)), binary)

    def test_accepts_unselected_tests_in_summary(self):
        for suffix in ('', ', 42 skipped'):
            result = CompletedProcess([], 0, f'=== suite ===\n{PASS}{suffix}\n')
            self.assertTrue(gateway.passed('suite.case', result))

    def test_requires_exactly_one_successful_case_with_checks(self):
        for output in (
            '',
            '0 passed, 0 failed, 0 checks, 0 failed checks, 42 skipped',
            'RUN: suite.case\n  SKIP: case (unavailable)\n0 passed, 0 failed, 0 checks, 0 failed checks',
            PASS.replace('case', 'case_extra'),
            PASS.replace('suite', 'another_suite'),
            PASS.replace('4 checks', '0 checks'),
            PASS.replace('0 failed checks', '1 failed checks'),
            PASS + '\n' + PASS,
            '  SKIP: case_extra (disabled)\n' + PASS,
            PASS.splitlines()[0],
        ):
            with self.subTest(output=output):
                self.assertFalse(gateway.passed('suite.case', CompletedProcess([], 0, output)))
        self.assertFalse(gateway.passed('suite.case', CompletedProcess([], 1, PASS)))
