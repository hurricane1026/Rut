"""Exercise the CI runner against real CTest discovery and execution."""

from collections import Counter
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


RUNNER = Path(__file__).resolve().parents[1] / 'scripts' / 'run_ci_shard.py'


def _load_runner():
    spec = importlib.util.spec_from_file_location('run_ci_shard', RUNNER)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


runner_module = _load_runner()


class CIShardingTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory(prefix='rut-ci-sharding-')
        self.addCleanup(self.directory.cleanup)
        self.build = Path(self.directory.name)

    def suite(self, count=11, failure=None):
        lines = []
        for index in range(count):
            name = f'case_{index}'
            marker = self.build / f'{name}.ran'
            code = f"open({str(marker)!r}, 'w').close(); raise SystemExit({int(index == failure)})"
            lines.append(f'add_test({name} "{sys.executable}" "-c" "{code}")')
            if index in (1, 6):
                lines.append(f'set_tests_properties({name} PROPERTIES LABELS "docker")')
            elif index % 2:
                lines.append(f'set_tests_properties({name} PROPERTIES RUN_SERIAL TRUE)')
            else:
                lines.append(f'set_tests_properties({name} PROPERTIES RESOURCE_LOCK "shared")')
        (self.build / 'CTestTestfile.cmake').write_text('\n'.join(lines) + '\n')

    def run_shard(self, shard, *extra):
        return subprocess.run([sys.executable, str(RUNNER), '--build-dir', str(self.build),
                               '--shard', str(shard), '--shards', '4', *extra],
                              capture_output=True, text=True)

    def test_partition_and_execution_exclude_docker_without_losing_tests(self):
        self.suite()
        expected = {f'case_{index}' for index in range(11) if index not in (1, 6)}
        executed = []
        for shard in range(1, 5):
            result = self.run_shard(shard)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            report = json.loads((self.build / 'ci-shard-inventory.json').read_text())
            names = report['shards'][shard - 1]
            markers = {p.stem for p in self.build.glob('*.ran')}
            self.assertEqual(markers, set(names))
            executed.extend(markers)
            for marker in self.build.glob('*.ran'):
                marker.unlink()
            self.assertTrue((self.build / 'ci-shard-results.xml').is_file())
        self.assertEqual(Counter(executed), Counter(expected))

    def test_failure_is_propagated(self):
        self.suite(failure=0)
        result = self.run_shard(1)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('case_0', result.stdout)
        self.assertTrue((self.build / 'ci-shard-results.xml').is_file())

    def test_empty_partition_fails(self):
        self.suite(count=1)
        result = self.run_shard(1)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('nonempty', result.stderr)
        self.assertFalse(list(self.build.glob('*.ran')))

    def test_invalid_shard_fails_before_running(self):
        self.suite()
        for shard in (0, 5):
            result = self.run_shard(shard)
            self.assertNotEqual(result.returncode, 0)
        self.assertFalse(list(self.build.glob('*.ran')))

    def test_automatic_fixture_overlap_fails_before_execution(self):
        self.suite()
        with (self.build / 'CTestTestfile.cmake').open('a') as stream:
            stream.write('set_tests_properties(case_0 PROPERTIES FIXTURES_SETUP shared)\n')
            stream.write('set_tests_properties(case_2 case_3 PROPERTIES FIXTURES_REQUIRED shared)\n')
        result = self.run_shard(1)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('exactly once', result.stderr)
        self.assertFalse(list(self.build.glob('*.ran')))

    def test_discovery_error_fails_before_execution(self):
        (self.build / 'CTestTestfile.cmake').write_text('invalid_cmake_command()\n')
        result = self.run_shard(1)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('CI shard failed', result.stderr)
        self.assertFalse(list(self.build.glob('*.ran')))

    def test_pr_scope_executes_only_selected_units(self):
        self.suite()
        with (self.build / 'CTestTestfile.cmake').open('a') as stream:
            stream.write('set_tests_properties(case_0 case_2 case_3 case_4 case_5 case_7 PROPERTIES LABELS unit)\n')
        selected = []
        for shard in range(1, 5):
            result = self.run_shard(shard, '--pr')
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            report = json.loads((self.build / 'ci-shard-inventory.json').read_text())
            self.assertEqual(report['scope'], 'pr')
            self.assertIn('case_10', report['deferred_tests'])
            selected.extend(p.stem for p in self.build.glob('*.ran'))
            for marker in self.build.glob('*.ran'):
                marker.unlink()
        self.assertEqual(set(selected), {'case_0', 'case_2', 'case_3', 'case_4', 'case_5', 'case_7'})
        self.assertEqual(len(selected), len(set(selected)))

    def test_plan_only_does_not_execute_tests(self):
        self.suite()
        result = self.run_shard(1, '--plan-only')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertFalse(list(self.build.glob('*.ran')))

    def test_heavy_tests_are_spread_across_shards_and_jobs_flag_runs(self):
        heavy = [
            'test_integration.shard_0_of_2',
            'test_jit',
            'test_integration.shard_1_of_2',
            'test_frontend.shard_0_of_4',
        ]
        names = heavy + [f'light_{i}' for i in range(8)]
        lines = []
        for name in names:
            marker = self.build / f'{name}.ran'
            code = f"open({str(marker)!r}, 'w').close()"
            lines.append(f'add_test({name} "{sys.executable}" "-c" "{code}")')
        (self.build / 'CTestTestfile.cmake').write_text('\n'.join(lines) + '\n')
        result = self.run_shard(1, '--jobs', '2')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        report = json.loads((self.build / 'ci-shard-inventory.json').read_text())
        for part in report['shards']:
            self.assertEqual(sum(1 for name in part if name in heavy), 1, report['shards'])

    def test_prebuild_target_discovery_without_ctest_json_command(self):
        tests_dir = self.build / 'tests'
        src_dir = self.build / 'src'
        testdata_dir = tests_dir / 'testdata'
        tests_dir.mkdir()
        src_dir.mkdir()
        testdata_dir.mkdir()
        (self.build / 'CTestTestfile.cmake').write_text('subdirs("tests")\n')
        (tests_dir / 'CTestTestfile.cmake').write_text('\n'.join([
            f'add_test([=[test_network]=] "{tests_dir / "test_network"}")',
            'set_tests_properties([=[test_network]=] PROPERTIES LABELS "unit;network" _BACKTRACE_TRIPLES "tests/CMakeLists.txt;1;add_test;tests/CMakeLists.txt;0;")',
            f'add_test([=[test_integration.shard_0_of_2]=] "{tests_dir / "test_integration"}" "--shard-index=0" "--shard-count=2")',
            'set_tests_properties([=[test_integration.shard_0_of_2]=] PROPERTIES LABELS "network")',
            f'add_test([=[test_alias_network]=] "{tests_dir / "test_network"}" "--filter=alias")',
            'set_tests_properties([=[test_alias_network]=] PROPERTIES LABELS "network")',
            f'add_test([=[test_script_helper]=] "{sys.executable}" "-c" "pass" "--helper" "{tests_dir / "helper_bin"}" "--testdata" "{testdata_dir}")',
            'set_tests_properties([=[test_script_helper]=] PROPERTIES LABELS "tls")',
            f'add_test([=[test_cli_deps]=] "{sys.executable}" "-DRUT_BINARY={src_dir / "rut-consumers"}" "-c" "pass")',
            'set_tests_properties([=[test_cli_deps]=] PROPERTIES LABELS "unit")',
            f'add_test([=[test_frontend.shard_0_of_4]=] "{tests_dir / "test_frontend"}" "--shard-index=0")',
            'set_tests_properties([=[test_frontend.shard_0_of_4]=] PROPERTIES LABELS "unit")',
        ]) + '\n')

        selected = runner_module.records([
            'ctest', '--test-dir', str(self.build),
            '-L', '^(unit|runtime|network|io_uring|tls)$',
            '-E', r'^test_frontend\.',
        ])
        by_name = {test['name']: test for test in selected}
        self.assertNotIn('command', by_name['test_network'])
        self.assertNotIn('command', by_name['test_integration.shard_0_of_2'])
        self.assertNotIn('command', by_name['test_alias_network'])
        self.assertNotIn('test_frontend.shard_0_of_4', by_name)

        valid_targets = {
            'test_network',
            'test_integration',
            'helper_bin',
            'rut',
            'rut-password',
            'rut-consumers',
            'test_tls_fixtures',
            'test_frontend',
        }
        resolved = runner_module.resolve_ninja_targets(
            self.build,
            selected,
            valid_targets,
            required_targets=('rut', 'rut-password', 'rut-consumers', 'test_tls_fixtures'),
        )
        self.assertEqual(resolved, [
            'helper_bin',
            'rut',
            'rut-consumers',
            'rut-password',
            'test_integration',
            'test_network',
            'test_tls_fixtures',
        ])

        bin_dir = self.build / 'fake-bin'
        bin_dir.mkdir()
        fake_ninja = bin_dir / 'ninja'
        fake_ninja.write_text(
            f'#!{sys.executable}\n'
            + '\n'.join(f'print({target!r} + ": phony")' for target in sorted(valid_targets))
            + '\n'
        )
        fake_ninja.chmod(0o755)
        env = dict(os.environ, PATH=f'{bin_dir}{os.pathsep}{os.environ.get("PATH", "")}')
        cli = subprocess.run(
            [
                sys.executable, str(RUNNER), '--build-dir', str(self.build), '--list-targets',
                '--label', '^(unit|runtime|network|io_uring|tls)$',
                '--exclude', r'^test_frontend\.',
                '--required', 'rut', 'rut-password', 'rut-consumers', 'test_tls_fixtures',
            ],
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertEqual(cli.returncode, 0, cli.stdout + cli.stderr)
        self.assertEqual(cli.stdout.splitlines(), resolved)

    def test_prebuild_target_discovery_fails_closed_on_missing_targets(self):
        tests_dir = self.build / 'tests'
        tests_dir.mkdir()
        (self.build / 'CTestTestfile.cmake').write_text('subdirs("tests")\n')
        (tests_dir / 'CTestTestfile.cmake').write_text('\n'.join([
            f'add_test([=[test_missing_exe]=] "{tests_dir / "missing_exe"}")',
            'set_tests_properties([=[test_missing_exe]=] PROPERTIES LABELS "unit")',
            f'add_test([=[test_missing_helper]=] "{sys.executable}" "-c" "pass" "--helper" "{tests_dir / "missing_helper"}")',
            'set_tests_properties([=[test_missing_helper]=] PROPERTIES LABELS "unit")',
        ]) + '\n')

        with self.assertRaisesRegex(ValueError, 'missing_exe'):
            runner_module.resolve_ninja_targets(
                self.build, [{'name': 'test_missing_exe'}], {'rut'},
            )
        with self.assertRaisesRegex(ValueError, 'missing_helper'):
            runner_module.resolve_ninja_targets(
                self.build, [{'name': 'test_missing_helper'}], {'rut'},
            )
        with self.assertRaisesRegex(ValueError, 'unknown_test'):
            runner_module.resolve_ninja_targets(
                self.build, [{'name': 'unknown_test'}], {'rut'},
            )
        with self.assertRaisesRegex(ValueError, 'Required Ninja targets missing: test_tls_fixtures'):
            runner_module.resolve_ninja_targets(
                self.build,
                [{'name': 'test_missing_exe'}],
                {'rut', 'missing_exe'},
                required_targets=('rut', 'test_tls_fixtures'),
            )


if __name__ == '__main__':
    unittest.main()
