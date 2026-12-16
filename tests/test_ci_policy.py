"""Verify the PR/full policy and conservative handling of changed paths."""

import importlib.util
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest


def module(name):
    path = Path(__file__).resolve().parents[1] / 'scripts' / (name + '.py')
    spec = importlib.util.spec_from_file_location(name, path)
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


plan = module('plan_ci')
runner = module('run_ci_shard')


class CIPolicyTests(unittest.TestCase):
    def test_documentation_and_ci_tooling_skip_native(self):
        for paths in (['docs/testing.md'], ['.github/workflows/ci.yml', 'scripts/plan_ci.py']):
            self.assertFalse(plan.classify(paths)['native'])

    def test_shared_native_inputs_and_unknown_paths_require_native(self):
        for path in ('src/runtime/timer.cc', 'include/rut/a.h', 'cmake/A.cmake',
                     'bench/CMakeLists.txt', 'tests/test_redis_resp3.py', 'unknown.cfg'):
            self.assertTrue(plan.classify([path])['native'], path)
        self.assertTrue(plan.classify(['src/runtime/timer.cc'])['models'])
        self.assertTrue(plan.classify(['src/runtime/timer.cc'])['format'])

    def test_full_matrix_preserves_all_configurations(self):
        full = plan.matrix(True)['include']
        self.assertEqual(len(full), 16)
        self.assertEqual({(x['compiler'], x['build_type']) for x in full},
                         {('clang', 'Debug'), ('clang', 'Release'), ('gcc', 'Debug'), ('gcc', 'Release')})
        self.assertEqual(len(plan.matrix(False)['include']), 4)

    def test_llvm_setup_changes_select_both_compiler_jobs(self):
        flags = plan.classify(['scripts/setup_llvm_apt.sh'])
        self.assertTrue(flags['native'])
        self.assertTrue(flags['format'])
        self.assertFalse(flags['sanitizer'])

    def test_runtime_and_memory_changes_require_sanitizer_gate(self):
        for path in (
            'include/rut/runtime/callbacks_impl.h',
            'src/runtime/ws_h2.cc',
            'include/rut/common/linear_type.h',
            'CMakeLists.txt',
            'tests/test_linear_lease.cc',
            'scripts/check_uaf_inventory.py',
            'scripts/clang/uaf-baseline.json',
            'tests/test_ws_shutdown_deadline.cc',
        ):
            self.assertTrue(plan.classify([path])['sanitizer'], path)
            self.assertTrue(plan.classify([path])['models'], path)
        for path in (
            'docs/testing.md',
            '.github/workflows/ci.yml',
            'scripts/plan_ci.py',
            'src/compiler/analyze.cc',
            'tests/test_frontend.cc',
        ):
            self.assertFalse(plan.classify([path])['sanitizer'], path)

    def test_pr_selection_retains_units_smoke_and_changed_integration(self):
        def test(name, command, labels=()):
            return dict(name=name, command=command,
                        properties=[dict(name='LABELS', value=list(labels))])
        tests = [test('unit', ['/build/unit'], ['unit']),
                 test('test_integration.shard_0_of_2', ['/build/integration']),
                 test('redis', ['python3', '/source/tests/test_redis_resp3.py']),
                 test('changed_cpp', ['/build/test_foo']),
                 test('unrelated', ['python3', '/source/tests/test_other.py'])]
        self.assertEqual(runner.pr_selection(tests, ['tests/test_redis_resp3.py', 'tests/test_foo.cc']),
                         ['unit', 'test_integration.shard_0_of_2', 'redis', 'changed_cpp'])


@unittest.skipUnless(shutil.which('cc'), 'requires a C compiler')
class CISourcePathTests(unittest.TestCase):
    def test_absolute_fixture_paths_survive_different_working_directory(self):
        module('check_ci_source_paths').check('cc')

    def test_relative_source_rewriting_is_rejected(self):
        with tempfile.TemporaryDirectory(prefix='rut-path-launcher-') as directory:
            launcher = Path(directory) / 'rewrite-paths'
            launcher.write_text(f'#!{sys.executable}\n' +
                                'import os, subprocess, sys\n' +
                                'prefix = os.path.dirname(os.getcwd())\n' +
                                'sys.exit(subprocess.run(sys.argv[1:] + ' +
                                '["-ffile-prefix-map=" + prefix + "=relative"]).returncode)\n')
            launcher.chmod(0o700)
            with self.assertRaises(subprocess.CalledProcessError) as failure:
                module('check_ci_source_paths').check('cc', str(launcher))
            self.assertEqual(failure.exception.returncode, 2)


if __name__ == '__main__':
    unittest.main()
