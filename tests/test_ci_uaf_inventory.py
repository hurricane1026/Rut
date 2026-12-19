"""Regression tests for the CI inventory and merge policy."""

import importlib.util
import json
from pathlib import Path
import subprocess
import tempfile
import textwrap
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('inventory', ROOT / 'scripts/check_uaf_inventory.py')
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)


class InventoryTests(unittest.TestCase):
    def setUp(self):
        self.base = {name: {} for name in gate.REPORTS}
        self.base['pointer'] = {'a.h': 2, 'b.h': 1}

    def test_removal_and_reduction(self):
        gate.validate(self.base, self.base)
        gate.validate(dict(self.base, pointer={'a.h': 1}), self.base)

    def test_no_transfers_or_unused_exceptions(self):
        for counts in ({'b.h': 2}, {'c.h': 1}, {'a.h': 0}, {'a.h': True}):
            with self.assertRaises(ValueError):
                gate.validate(dict(self.base, pointer=counts), self.base)

    def test_reports_required_even_when_empty(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            with self.assertRaises(FileNotFoundError):
                gate.inventory(directory)
            for name in gate.REPORTS.values():
                (directory / name).touch()
            report = directory / gate.REPORTS['pointer']
            report.write_text((json.dumps(dict(path='a.h', rejected=False)) + '\n') * 2)
            self.assertEqual(gate.inventory(directory)['pointer'], {'a.h': 2})
            report.write_text(json.dumps(dict(path='a.h', rejected=True)))
            with self.assertRaises(ValueError):
                gate.inventory(directory)


class AcceptanceTests(unittest.TestCase):
    def check_result(self, expected, **overrides):
        workflow = (ROOT / '.github/workflows/ci.yml').read_text()
        job = workflow.split('  acceptance:\n', 1)[1].split('\n  format:', 1)[0]
        script = textwrap.dedent(job.split('        run: |\n', 1)[1])
        env = dict(PLAN='success', NATIVE='true', MODELS='true', SANITIZER='true',
                   TEST_RESULT='success', STATIC_AUDIT_RESULT='success',
                   MODEL_RESULT='success', SANITIZER_RESULT='success',
                   MACOS_RESULT='success')
        result = subprocess.run(['bash', '-euc', script], env=dict(env, **overrides),
                                capture_output=True)
        self.assertEqual(result.returncode == 0, expected, result)

    def test_native_and_docs(self):
        self.check_result(True)
        self.check_result(True, NATIVE='false', MODELS='false', SANITIZER='false',
                          TEST_RESULT='skipped', STATIC_AUDIT_RESULT='skipped',
                          MODEL_RESULT='skipped', SANITIZER_RESULT='skipped',
                          MACOS_RESULT='skipped')

    def test_missing_plan_or_selected_job_blocks_merge(self):
        self.check_result(False, NATIVE='')
        for job in ('PLAN', 'TEST_RESULT', 'STATIC_AUDIT_RESULT', 'MODEL_RESULT',
                    'SANITIZER_RESULT', 'MACOS_RESULT'):
            for status in ('skipped', 'failure', 'cancelled'):
                self.check_result(False, **{job: status})
