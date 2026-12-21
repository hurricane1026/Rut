#!/usr/bin/env python3
"""Exercise the actual CFG launcher, its compiler and its completion check."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

CLI = sys.argv[1:] if __name__ == "__main__" else []


@unittest.skipUnless(CLI, 'requires the built plugin and launcher supplied by CTest')
class CfgCli(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.source = self.root / 'source file.cc'
        self.source.write_text('''#include "safecpp/linear_type.h"
struct SAFECPP_SLOT Cell { SAFECPP_VIEW const char* read() const; };
void replace(Cell& source SAFECPP_INVALIDATES);
char use(Cell& source) {
    const auto* value = source.read();
#ifdef REPLACE
    replace(source);
#endif
    return *value;
}
''')

    def run_cli(self, status, *args):
        run = subprocess.run([*CLI, *args], cwd=self.root, capture_output=True, text=True)
        self.assertEqual(run.returncode, status, run.stderr)
        return run.stderr

    def test_single_and_extra_flags(self):
        self.run_cli(0, self.source)
        self.assertIn('after owning lease/slot', self.run_cli(1, self.source, '--', '-DREPLACE'))
        self.source.write_text('void broken(')
        self.assertIn('Clang failed', self.run_cli(1, self.source))

    def test_warning_suppression_cannot_hide_builtin_lifetime_check(self):
        self.assertNotIn('warning:', self.run_cli(0, self.source, '--', '-w'))
        self.assertNotIn('warning:', self.run_cli(0, self.source, '--', '-Xclang', '-w'))
        self.source.write_text('int* escaped() { int local; return &local; }\n')
        diagnostic = 'address of stack memory associated with local variable'
        self.assertIn(diagnostic, self.run_cli(1, self.source, '--', '-w'))
        self.assertIn(diagnostic, self.run_cli(1, self.source, '--', '-Xclang', '-w'))
        database = self.root / 'compile_commands.json'
        database.write_text(json.dumps([dict(
            directory=str(self.root), file=self.source.name,
            arguments=['clang++', '-std=c++23', '-Xclang', '-w', self.source.name],
        )]))
        self.assertIn(diagnostic, self.run_cli(1, '-p', database))

    def test_warning_suppression_cannot_hide_consumed_state(self):
        self.source.write_text('''
struct [[clang::consumable(unconsumed)]] Token {
    [[clang::return_typestate(unconsumed)]] Token();
    [[clang::set_typestate(consumed)]] void consume();
    [[clang::callable_when(unconsumed)]] void use();
};
void safe() { Token token; token.use(); token.consume(); }
''')
        safe_source = self.source.read_text()
        for flags in (('-w',), ('-Xclang', '-w')):
            with self.subTest(flags=flags):
                self.source.write_text(safe_source)
                self.run_cli(0, self.source, '--', *flags)
                self.source.write_text(self.source.read_text() +
                                       'void bad() { Token token; token.consume(); token.use(); }\n')
                diagnostic = self.run_cli(1, self.source, '--', *flags, '-Werror=consumed')
                self.assertIn('consumed', diagnostic)

    def test_forwarded_dependency_flags_preserve_preprocessor_and_depfile(self):
        source = self.root / 'forwarded.cc'
        source.write_text('#ifndef FORWARDED\n#error forwarded preprocessor flag was lost\n#endif\n')
        dep = self.root / 'forwarded.d'
        database = self.root / 'forwarded-compile_commands.json'
        for option in ('-MD', '-MMD'):
            dep.write_text('preserve')
            database.write_text(json.dumps([dict(
                directory=str(self.root), file=source.name,
                command=(f'clang++ -std=c++23 -Wp,{option},forwarded.d '
                         '-Wp,-DFORWARDED ' + source.name),
            )]))
            self.run_cli(0, '-p', database)
            self.assertEqual(dep.read_text(), 'preserve')

    def test_xclang_artifacts_are_preserved(self):
        dep = self.root / 'xclang.d'
        dia = self.root / 'xclang.dia'
        dep.write_text('preserve')
        dia.write_text('preserve')
        database = self.root / 'xclang-compile_commands.json'
        database.write_text(json.dumps([dict(
            directory=str(self.root), file=self.source.name,
            arguments=['clang++', '-std=c++23', '-Xclang', '-serialize-diagnostic-file',
                       '-Xclang', str(dia), '-Xclang', '-dependency-file',
                       '-Xclang', str(dep), self.source.name],
        )]))
        self.run_cli(0, '-p', database)
        self.assertEqual(dep.read_text(), 'preserve')
        self.assertEqual(dia.read_text(), 'preserve')

    def test_xclang_artifact_sequence_rejects_unrelated_operand(self):
        database = self.root / 'malformed-xclang-compile_commands.json'
        database.write_text(json.dumps([dict(
            directory=str(self.root), file=self.source.name,
            arguments=['clang++', '-Xclang', '-dependency-file', '-DKEEP', self.source.name],
        )]))
        self.assertIn('malformed -Xclang -dependency-file output sequence',
                      self.run_cli(2, '-p', database))

    def test_database_variants(self):
        build = self.root / 'build'
        build.mkdir()
        obj, dep = build / 'test.o', build / 'test.d'
        for path in obj, dep:
            path.write_text('preserve')
        diagnostics = build / 'existing.dia'
        diagnostics.write_text('preserve diagnostics')
        entry = {'file': '../source file.cc', 'directory': str(build)}
        database = build / 'compile_commands.json'
        database.write_text(json.dumps([
            dict(entry, command='ccache c++ -std=c++23 -c "../source file.cc" -o test.o -MD -MFtest.d'),
            dict(entry, arguments=['clang++', '-std=c++23', '-DREPLACE', '-serialize-diagnostics',
                                  str(diagnostics), '../source file.cc']),
        ]))
        self.assertIn('2 commands checked, 1 failed', self.run_cli(1, '-p', build))
        self.run_cli(1, '-p', database, self.source)
        self.run_cli(2, '-p', build, 'absent.cc')
        for path in obj, dep:
            self.assertEqual(path.read_text(), 'preserve')
        self.assertEqual(diagnostics.read_text(), 'preserve diagnostics')
        database.write_text('[]')
        self.run_cli(2, '-p', build)

    def test_require_completion_for_requested_input(self):
        self.assertIn('expected one CFG completion', self.run_cli(2, '--clang', '/usr/bin/true', self.source))
        database = self.root / 'compile_commands.json'
        (self.root / 'other.cc').write_text('int other;')
        database.write_text(json.dumps([dict(directory=str(self.root), file=self.source.name,
                                             arguments=['clang++', '-c', 'other.cc'])]))
        self.assertIn('unexpected CFG completion', self.run_cli(2, '-p', database))

    def test_save_temps_flags_are_filtered(self):
        build = self.root / 'save-temps-build'
        build.mkdir()
        intermediate = build / 'source file.ii'
        intermediate.write_text('preserve intermediate')
        entry = {'file': '../source file.cc', 'directory': str(build)}
        for flag in ('-save-temps', '-save-temps=obj', '--save-temps', '--save-temps=obj',
                     '-save-temps=cwd', '--save-temps=cwd'):
            with self.subTest(flag=flag):
                database = build / 'compile_commands.json'
                database.write_text(json.dumps([
                    dict(entry, arguments=['clang++', '-std=c++23', flag, '../source file.cc'])
                ]))
                self.run_cli(0, '-p', database)
                self.assertEqual(intermediate.read_text(), 'preserve intermediate')

    def test_database_response_file_is_rejected(self):
        for path in (self.root / 'test.o', self.root / 'test.d', self.root / 'existing.dia'):
            path.write_text('preserve')
        (self.root / 'args.rsp').write_text(
            '-o "test.o" -MD -MF "test.d" -serialize-diagnostics "existing.dia" '
            '"source file.cc"\n')
        database = self.root / 'response-compile_commands.json'
        database.write_text(json.dumps([dict(
            directory=str(self.root), file=self.source.name,
            arguments=['clang++', '@args.rsp'],
        )]))
        self.assertIn('@args.rsp: response files in compilation databases are unsupported',
                      self.run_cli(2, '-p', database))
        for path in (self.root / 'test.o', self.root / 'test.d', self.root / 'existing.dia'):
            self.assertEqual(path.read_text(), 'preserve')


if __name__ == '__main__':
    unittest.main(argv=sys.argv[:1])
