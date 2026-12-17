"""Verify that a clean inventory cannot hide missing compile inputs."""

import contextlib
import importlib.util
import io
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('audit', ROOT / 'scripts/check_u64_to_i64.py')
audit = importlib.util.module_from_spec(spec)
spec.loader.exec_module(audit)


class CoverageTests(unittest.TestCase):
    def test_new_directories_and_headers_require_coverage(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            inputs = {'src/runtime/foo.cc', 'new/module.cc', 'tests/a.h', 'testing/a.h',
                      'tests/shared.inc', 'bench/test.c', 'helpers/main.cc', 'examples/test.cc',
                      'scripts/clang/check.cc', 'scripts/musl_derisk/probe.c',
                      'include/rut/build.h.in'}
            for name in inputs | {'third_party/other.cc', 'docs/info.md'}:
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.touch()
            subprocess.run(['git', 'init', '-q'], cwd=root, check=True)
            subprocess.run(['git', 'add', '.'], cwd=root, check=True)
            with patch.object(audit, 'ROOT', root):
                expected = audit.tracked_gate_inputs()
                self.assertEqual(expected, {root / name for name in inputs})
                seen = audit.included_parameter_files(
                    root, root / 'src/runtime/foo.cc', '. tests/a.h\n.. tests/shared.inc\n',
                    expected, {p.name for p in expected})
                report = root / 'coverage.json'
                with contextlib.redirect_stdout(io.StringIO()):
                    self.assertTrue(audit.write_gate_coverage(report, expected, seen, 1, 'Linux'))
                    data = json.loads(report.read_text())
                    self.assertIn('testing/a.h', data['missing'])
                    self.assertIn('new/module.cc', data['missing'])
                    self.assertEqual(data['runtime_files'], ['src/runtime/foo.cc'])
                    self.assertEqual(data['other_files'], ['tests/a.h', 'tests/shared.inc'])
                    self.assertFalse(audit.write_gate_coverage(report, expected, expected, 7, 'Linux'))
                    self.assertEqual(json.loads(report.read_text())['missing'], [])

    def test_coverage_requires_strict_modes_and_no_file_exceptions(self):
        cmd = ['python3', str(Path(audit.__file__)), 'unused', 'unused.so',
               '--uaf-coverage', 'unused.json']
        strict = ['--strict-uaf-' + name for name in ('pointers', 'allocators', 'heap', 'cfg')]
        for omit in strict:
            result = subprocess.run(cmd + [flag for flag in strict if flag != omit],
                                    text=True, capture_output=True)
            self.assertIn('requires all four strict UAF gates', result.stderr)
        for category in ('pointer', 'escape', 'heap', 'cfg'):
            result = subprocess.run(cmd + strict + ['--allow-uaf-' + category + '-in',
                                                     'src/runtime/callbacks.cc'],
                                    text=True, capture_output=True)
            self.assertIn('does not permit file exceptions', result.stderr)

    def test_workflows_require_coverage_and_publish_reports(self):
        for workflow, report in [('ci.yml', 'uaf-coverage.json'),
                                 ('macos.yml', 'kqueue-uaf-coverage.json')]:
            source = (ROOT / '.github/workflows' / workflow).read_text()
            self.assertRegex(source, r'(?m)^  pull_request:\n(?!    )')
            self.assertIn('--uaf-coverage ' + report, source)
            self.assertIn('            ' + report + '\n', source)
            self.assertNotIn('--allow-uaf-', source)
            for category in ('pointers', 'allocators', 'heap', 'cfg'):
                self.assertIn('--strict-uaf-' + category, source)
