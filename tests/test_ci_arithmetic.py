"""Keep batched arithmetic checks fail-closed and preserve runtime header flags."""

import importlib.util
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch


def module(name):
    path = Path(__file__).resolve().parents[1] / 'scripts' / (name + '.py')
    spec = importlib.util.spec_from_file_location(name, path)
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


audit = module('check_runtime_arithmetic')
policy = module('check_u64_to_i64')


def result(output='', status=0):
    return SimpleNamespace(stdout=output, stderr='', returncode=status)


class ArithmeticBatchTests(unittest.TestCase):
    def setUp(self):
        audit.VALIDATED.clear()
        audit.SYNTAX_CHECK = 'clang-check-test'
        self.source = Path('/source/unit.cc')
        self.flags = ['-p', '/build']

    def check(self, queries):
        return audit.match_queries('clang-query-test', self.source, queries, self.flags)

    def test_multiple_queries_use_one_ast_and_preserve_empty_results(self):
        output = ('/source/unit.cc:2:3: note: "root" binds here\n'
                  '/source/unit.cc:2:7: note: "v" binds here\n'
                  '1 match.\n0 matches.\n')
        with patch.object(audit.subprocess, 'run', side_effect=[result(), result(output)]) as run:
            self.assertEqual(self.check(['expr()', 'integerLiteral()']),
                             [['/source/unit.cc:2:3'], []])
        self.assertEqual(run.call_count, 2)  # one syntax check and one shared AST
        command = run.call_args_list[1].args[0]
        self.assertEqual(command.count('-c'), 3)  # traversal plus two matchers
        self.assertEqual(command[-3:], [str(self.source), *self.flags])

    def test_missing_extra_and_inconsistent_query_results_are_rejected(self):
        for output in ('0 matches.\n', '0 matches.\n0 matches.\n0 matches.\n',
                       '1 match.\n0 matches.\n', '0 matches.\ninvalid matcher\n'):
            with self.subTest(output=output):
                audit.VALIDATED.clear()
                with patch.object(audit.subprocess, 'run', side_effect=[result(), result(output)]):
                    with self.assertRaises(RuntimeError):
                        self.check(['expr()', 'expr()'])

    def test_tool_failure_rejects_otherwise_valid_counts(self):
        with patch.object(audit.subprocess, 'run',
                          side_effect=[result(), result('0 matches.\n', 1)]):
            with self.assertRaises(RuntimeError):
                self.check(['expr()'])

    def test_invalid_source_never_reaches_matchers(self):
        with patch.object(audit.subprocess, 'run', return_value=result(status=1)) as run:
            with self.assertRaises(RuntimeError):
                self.check(['expr()'])
        self.assertEqual(run.call_count, 1)
        self.assertFalse(audit.VALIDATED)

    def test_same_source_and_flags_reuse_only_syntax_validation(self):
        with patch.object(audit.subprocess, 'run',
                          side_effect=[result(), result('0 matches.\n'), result('0 matches.\n')]) as run:
            self.check(['expr()'])
            self.check(['integerLiteral()'])
        self.assertEqual(run.call_count, 3)


class StandaloneHeaderTests(unittest.TestCase):
    def test_runtime_definitions_and_pinned_dependency_headers_are_preserved(self):
        entry = dict(directory='/build', file='/source/runtime.cc', arguments=[
            'ccache', 'clang++', '-DDEBUG', '-I/source/include', '-isystem',
            '/build/pinned-openssl/include', '-std=c++23', '-w', '-o', 'runtime.o',
            '-c', '/source/runtime.cc',
        ])
        directory, source, flags, production = policy.header_command(entry, Path('/source/debug.h'))
        self.assertEqual(directory, Path('/build'))
        self.assertEqual(source, Path('/source/debug.h'))
        self.assertTrue(production)
        self.assertEqual(flags, ('-DDEBUG', '-I/source/include', '-isystem',
                                 '/build/pinned-openssl/include', '-std=c++23',
                                 '-x', 'c++-header', '-std=c++23', '/source/debug.h'))

    def test_relative_compiler_input_is_removed_using_the_database_directory(self):
        entry = dict(directory='/build', file='/source/runtime.cc', arguments=[
            'clang++', '-I/source/include', '-o', 'runtime.o', '-c', '../source/runtime.cc',
        ])
        _, _, flags, _ = policy.header_command(entry, Path('/source/debug.h'))
        self.assertNotIn('../source/runtime.cc', flags)
        self.assertIn('-I/source/include', flags)
        self.assertEqual(flags[-1], '/source/debug.h')


class ImplicitConversionGateTests(unittest.TestCase):
    def test_conversion_warning_pragmas_are_restricted_to_range_int(self):
        root = Path(__file__).resolve().parents[1]
        allowed = root / 'include/rut/common/range_int.h'
        forbidden_tokens = (
            '-Wconversion',
            '-Wsign-conversion',
            '-Wshorten-64-to-32',
            '-Wimplicit-int-conversion',
            '-Wconstant-conversion',
            '-Wbitfield-constant-conversion',
        )
        violations = []
        for directory in ('include', 'src'):
            for path in sorted((root / directory).rglob('*')):
                if path == allowed or path.suffix not in ('.h', '.cc', '.c', '.hpp', '.cpp'):
                    continue
                for lineno, line in enumerate(path.read_text(errors='replace').splitlines(), 1):
                    if 'diagnostic' in line and 'ignored' in line and any(
                        token in line for token in forbidden_tokens
                    ):
                        violations.append(f'{path.relative_to(root)}:{lineno}: {line.strip()}')
        self.assertEqual(violations, [], 'conversion warning suppression outside range_int.h')

    def test_production_cmake_enforces_implicit_integer_conversion_errors(self):
        root = Path(__file__).resolve().parents[1]
        cmake = (root / 'src/CMakeLists.txt').read_text()
        for flag in (
            '-Werror=shorten-64-to-32',
            '-Werror=implicit-int-conversion',
            '-Werror=sign-conversion',
            '-Werror=constant-conversion',
            '-Werror=bitfield-constant-conversion',
        ):
            self.assertIn(flag, cmake)


if __name__ == '__main__':
    unittest.main()
