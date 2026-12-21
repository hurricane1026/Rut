"""Regression tests for the CI inventory and merge policy."""

import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import textwrap
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('inventory', ROOT / 'scripts/check_uaf_inventory.py')
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)


class InventoryTests(unittest.TestCase):
    def test_only_empty_sections_allowed(self):
        empty = {name: {} for name in gate.REPORTS}
        gate.validate(empty)
        for name in gate.REPORTS:
            for counts in ({'a.h': 1}, {'a.h': 0}, {'a.h': True}, [], None):
                with self.subTest(gate=name, counts=counts), self.assertRaises(ValueError):
                    gate.validate({**empty, name: counts})

    def test_missing_and_unknown_sections_rejected(self):
        empty = {name: {} for name in gate.REPORTS}
        for invalid in ({}, dict(empty, unknown={})):
            with self.assertRaises(ValueError):
                gate.validate(invalid)

    def test_cli_rejects_findings_even_when_marked_allowed(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            for name in gate.REPORTS.values():
                (directory / name).touch()
            cmd = [sys.executable, gate.__file__, '--reports', tmp]
            subprocess.run(cmd, cwd=ROOT, capture_output=True, check=True)
            for category, name in gate.REPORTS.items():
                with self.subTest(gate=category):
                    report = directory / name
                    report.write_text(json.dumps(dict(path='a.h', rejected=False)) + '\n')
                    result = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True)
                    self.assertEqual(result.returncode, 1)
                    self.assertIn('a.h', result.stderr)
                    report.write_text('')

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
                   TEST_RESULT='success', AUDIT_RESULT='success', MODEL_RESULT='success',
                   SANITIZER_RESULT='success', MACOS_RESULT='success')
        result = subprocess.run(['bash', '-euc', script], env=dict(env, **overrides),
                                capture_output=True)
        self.assertEqual(result.returncode == 0, expected, result)

    def test_native_and_docs(self):
        self.check_result(True)
        self.check_result(True, NATIVE='false', MODELS='false', SANITIZER='false',
                          TEST_RESULT='skipped', AUDIT_RESULT='skipped', MODEL_RESULT='skipped',
                          SANITIZER_RESULT='skipped', MACOS_RESULT='skipped')

    def test_missing_plan_or_selected_job_blocks_merge(self):
        self.check_result(False, NATIVE='')
        for job in ('PLAN', 'TEST_RESULT', 'AUDIT_RESULT', 'MODEL_RESULT', 'SANITIZER_RESULT', 'MACOS_RESULT'):
            for status in ('skipped', 'failure', 'cancelled'):
                self.check_result(False, **{job: status})
