"""Verify that a clean inventory cannot hide missing compile inputs."""

import contextlib
import importlib.util
import io
import json
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('audit', ROOT / 'scripts/check_u64_to_i64.py')
audit = importlib.util.module_from_spec(spec)
spec.loader.exec_module(audit)


GATES = ('pointer', 'allocator', 'heap', 'cfg')


def completions(path, gates=GATES, **counts):
    return ''.join(f'safecpp-uaf-complete: {name} {counts.get(name, 0)} {path}\n' for name in gates)


class CoverageTests(unittest.TestCase):
    def test_each_command_requires_all_visitors_on_the_actual_input(self):
        source = ROOT / 'src/example file.cc'
        verify = audit.verify_uaf_completion
        verify(ROOT, source, completions('src/example file.cc', reversed(GATES)))
        verify(ROOT, source, '. include/example.h\n' + completions(source))
        for gate in GATES:
            missing = completions(source, [name for name in GATES if name != gate])
            for trace in (missing, missing + 'note: ' + completions(source, [gate]),
                          completions(source) + completions(source, [gate]),
                          missing + completions(ROOT / 'other.cc', [gate])):
                with self.subTest(trace=trace), self.assertRaises(RuntimeError):
                    verify(ROOT, source, trace)
        for trace in ('', completions(source, [*GATES, 'unknown']), completions('')):
            with self.subTest(trace=trace), self.assertRaises(RuntimeError):
                verify(ROOT, source, trace)

    def test_warning_counts_match_per_visitor_before_deduplication(self):
        source = ROOT / 'src/runtime/example.cc'
        for gate in GATES:
            with self.subTest(gate=gate):
                trace = completions(source, **{gate: 2})
                audit.verify_uaf_completion(ROOT, source, trace, {gate: 2})
                for count in (0, 1, 3):
                    with self.assertRaisesRegex(RuntimeError, 'warning count mismatch'):
                        audit.verify_uaf_completion(ROOT, source, trace, {gate: count})
        # Equal totals cannot compensate for one misclassified diagnostic.
        with self.assertRaisesRegex(RuntimeError, 'warning count mismatch'):
            audit.verify_uaf_completion(ROOT, source, completions(source, pointer=1), {'cfg': 1})
        for invalid in ('-1', '00', 'unknown', ''):
            with self.subTest(invalid=invalid), self.assertRaises(RuntimeError):
                audit.verify_uaf_completion(ROOT, source, completions(source, heap=invalid))

    def test_completion_reporting_is_opt_in_for_all_four_plugins(self):
        self.assertNotIn('report-completion', audit.uaf_plugin_args(False))
        flags = audit.uaf_plugin_args(True)
        for gate in GATES:
            plugin = f'rut-uaf-{gate}-gate'
            self.assertEqual(flags.count(plugin), 1)
            self.assertEqual(flags.count(f'-plugin-arg-{plugin}'), 2)
        self.assertEqual(flags.count('report-completion'), 4)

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
            self.assertIn('--audit-re2 re2-uaf-coverage.json', source)
            self.assertIn('            re2-uaf-coverage.json\n', source)
            self.assertNotIn('--allow-uaf-', source)
            for category in ('pointers', 'allocators', 'heap', 'cfg'):
                self.assertIn('--strict-uaf-' + category, source)

    def test_re2_target_sources_and_native_copies(self):
        with tempfile.TemporaryDirectory() as tmp:
            build = Path(tmp).resolve()
            root = build / 'fork'
            (root / 're2').mkdir(parents=True)
            (root / 're2/re2.h').touch()
            sources = [root / 're2/re2.cc', root / 're2/runtime.cc',
                       build / 'src/rut_re2_libcxx/prog.cc']
            args = SimpleNamespace(build=build, clang='clang', audit_re2=build / 'report.json')
            manifest = build / 're2-sources.txt'
            manifest.write_text('\n'.join(map(str, [root, *sources])))
            entries = [{'file': str(path), 'directory': str(build),
                        'arguments': ['clang++', '-c', str(path), '-o', 'file.o']}
                       for path in sources]
            database = build / 'compile_commands.json'
            database.write_text(json.dumps(entries[:-1]))
            headers = ['re2/re2.h', 'util/strutil.h', 'util/utf.h']
            trace = ''.join(f'. {root}/{name}\n' for name in headers)
            result = subprocess.CompletedProcess([], 0, stderr=trace)
            omitted = None
            counts = {}

            def compile_source(command, **kwargs):
                source = Path(command[1])
                markers = '' if source == omitted else completions(source, **counts)
                return subprocess.CompletedProcess(command, result.returncode,
                                                   stderr=result.stderr + markers)

            with patch.object(audit.subprocess, 'run', side_effect=compile_source) as clang, \
                    contextlib.redirect_stdout(io.StringIO()):
                self.assertTrue(audit.audit_re2(args, ['-fsyntax-only']))
                self.assertEqual(json.loads(args.audit_re2.read_text())['missing'],
                                 ['generated/src/rut_re2_libcxx/prog.cc'])
                database.write_text(json.dumps(entries))
                self.assertFalse(audit.audit_re2(args, ['-fsyntax-only']))
                report = json.loads(args.audit_re2.read_text())
                self.assertEqual(report['compile_commands'], 3)
                self.assertEqual(report['included_headers'], headers)
                (root / 're2/new.h').touch()
                self.assertTrue(audit.audit_re2(args, []))
                self.assertEqual(json.loads(args.audit_re2.read_text())['missing_headers'],
                                 ['re2/new.h'])
                (root / 're2/new.h').unlink()
                for flag in (*audit.BORROW_FLAGS, '-Werror=dangling'):
                    self.assertIn(flag, clang.call_args.args[0])
                omitted = sources[1]
                self.assertTrue(audit.audit_re2(args, []))
                self.assertEqual(json.loads(args.audit_re2.read_text())['failed'], ['re2/runtime.cc'])
                omitted = None
                counts['cfg'] = 1
                result.stderr = trace + 'warning: unrecognized diagnostic text\n'
                self.assertTrue(audit.audit_re2(args, []))
                self.assertEqual(len(json.loads(args.audit_re2.read_text())['failed']), 3)
                counts.clear()
                result.stderr = trace
                result.returncode = 1
                self.assertTrue(audit.audit_re2(args, []))
                self.assertEqual(len(json.loads(args.audit_re2.read_text())['failed']), 3)
                result.returncode = 0
                result.stderr = trace + 'warning: ' + audit.UAF_CFG_MESSAGES[0] + '\n'
                self.assertTrue(audit.audit_re2(args, []))
                manifest.write_text(f'{root}\n{sources[0]}\n')
                with self.assertRaisesRegex(SystemExit, 'rut_re2_runtime'):
                    audit.audit_re2(args, [])
