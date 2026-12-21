#!/usr/bin/env python3
"""Verify the unified lifetime checker with the same plugin used by CI."""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

CLI = sys.argv[1:] if __name__ == '__main__' else []


@unittest.skipUnless(CLI, 'requires the built plugin and launcher supplied by CTest')
class CheckCli(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.source = self.root / 'check me.cc'
        self.source.write_text('''#include "safecpp/linear_type.h"
struct SAFECPP_SLOT Cell { SAFECPP_VIEW const char* read() const; };
void replace(Cell& source SAFECPP_INVALIDATES);
#ifdef TEST_CFG
char read(Cell& cell) {
    const char* value = cell.read();
    replace(cell);
    return *value;
}
#endif
#ifdef TEST_BORROW
void defer(const char* data SAFECPP_ASYNC_RETAINED);
void submit() { char data[2]{}; defer(data); }
#endif
#ifdef TEST_POINTER
struct Storage { void* context; };
#endif
#ifdef TEST_HEAP
void dispose(int* p) { delete p; }
#endif
#ifdef TEST_ALLOCATOR
namespace rut {
struct SlicePool { void alloc(); };
void acquire(SlicePool& pool) { pool.alloc(); }
}
#endif
''')

    def run_cli(self, status, *args):
        result = subprocess.run([*CLI, *args], cwd=self.root, capture_output=True, text=True)
        self.assertEqual(result.returncode, status, result.stderr)
        return result.stderr

    def test_default_and_individual_checks(self):
        self.assertIn('[cfg+borrow, pointer, heap, allocator]', self.run_cli(0, self.source))
        for name in ('cfg', 'pointer', 'heap', 'allocator', 'borrow'):
            with self.subTest(name=name):
                flags = [self.source, '--', '-DTEST_' + name.upper()]
                diagnostic = 'asynchronous operation retains stack storage' if name == 'borrow' else name + '=1'
                self.assertIn(diagnostic, self.run_cli(1, *flags))
                self.assertIn(diagnostic, self.run_cli(1, '--checks', name, *flags))
                other = 'cfg' if name == 'heap' else 'heap'
                self.run_cli(0, '--checks', other, *flags)

    def test_combined_checks(self):
        result = self.run_cli(1, '--checks', 'heap,cfg,borrow,heap', self.source, '--',
                              '-DTEST_CFG', '-DTEST_HEAP', '-DTEST_POINTER')
        self.assertIn('cfg=1, heap=1', result)
        self.assertNotIn('pointer=', result)
        self.assertIn('[cfg+borrow, heap]', result)
        self.run_cli(2, '--checks', 'heap,unknown', self.source)
        self.run_cli(2, '--checks', '', self.source)

    def test_database_checks_each_variant_even_with_warning_text_disabled(self):
        self.source.write_text(self.source.read_text() + '#warning SAFECPP_WARNING_PROBE\n')
        database = self.root / 'compile_commands.json'
        database.write_text(json.dumps([
            dict(directory=str(self.root), file=self.source.name,
                 arguments=['clang++', '-std=c++23', flag, '-c', self.source.name])
            for flag in ('-DTEST_POINTER', '-DTEST_ALLOCATOR')
        ]))
        result = self.run_cli(1, '--checks', 'pointer,allocator', '-p', self.root, '--', '-w')
        self.assertNotIn('SAFECPP_WARNING_PROBE', result)
        self.assertIn('pointer=1', result)
        self.assertIn('allocator=1', result)
        self.assertIn('2 commands checked, 2 failed', result)
        unsuppressed = self.run_cli(1, '--checks', 'pointer,allocator', '-p', self.root)
        self.assertIn('SAFECPP_WARNING_PROBE', unsuppressed)

    def test_database_config_files_are_rejected_but_direct_flags_are_allowed(self):
        config = self.root / 'checker.cfg'
        config.write_text('-DTEST_POINTER\n-MD\n-MF\nexisting.d\n')
        depfile = self.root / 'existing.d'
        depfile.write_text('preserve\n')
        database = self.root / 'compile_commands.json'
        for spelling in (f'--config={config}', '--config'):
            arguments = ['clang++', '-std=c++23', spelling]
            if spelling == '--config':
                arguments.append(str(config))
            arguments.extend(['-c', self.source.name])
            database.write_text(json.dumps([dict(directory=str(self.root), file=self.source.name,
                                                 arguments=arguments)]))
            result = self.run_cli(2, '-p', database)
            self.assertIn('compilation database config files are unsupported', result)
            self.assertEqual(depfile.read_text(), 'preserve\n')
        safe_config = self.root / 'safe.cfg'
        safe_config.write_text('-DTEST_POINTER\n')
        self.assertIn('pointer=1', self.run_cli(1, self.source, '--', '--config', safe_config))

    def test_incremental_invalidation(self):
        cache = self.root / 'shared cache'
        header = self.root / 'actual.h'
        header.write_text('#define ENABLED 0\n')
        (self.root / 'outer.h').write_text('#include "actual.h"\n')
        self.source.write_text('#include "outer.h"\n#if ENABLED\nstruct Storage {void* p;};\n#endif\n')
        options = ['--incremental', '--cache-dir', cache, self.source]
        self.assertIn('0 cached', self.run_cli(0, *options))
        self.assertIn('1 cached', self.run_cli(0, *options))
        self.assertIn('0 cached', self.run_cli(0, *options, '--', '-DVARIANT'))
        self.assertIn('0 cached', self.run_cli(0, '--checks', 'heap', *options))
        header.write_text('#define ENABLED 1\n')
        for _ in range(2):
            self.assertIn('pointer=1', self.run_cli(1, *options))
        header.unlink()
        self.assertIn('Clang failed', self.run_cli(1, *options))

    def test_incremental_imacros_rebuild(self):
        cache = self.root / 'imacros-cache'
        macros = self.root / 'macros.h'
        self.source.write_text('static_assert(VALUE == 1);\n')
        for macro_flags in (['-imacros', str(macros)], [f'-imacros{macros}']):
            with self.subTest(macro_flags=macro_flags):
                macros.write_text('#define VALUE 1\n')
                options = ['--incremental', '--cache-dir', cache / macro_flags[0].replace('-', ''),
                           self.source, '--', *macro_flags]
                self.assertIn('0 cached', self.run_cli(0, *options))
                self.assertIn('0 cached', self.run_cli(0, *options))
                macros.write_text('#define VALUE 2\n')
                self.assertIn('static assertion failed', self.run_cli(1, *options))

    def test_incremental_clang_config_rebuild(self):
        config = self.root / 'checker.cfg'
        self.source.write_text('static_assert(VALUE == 1);\n')
        ordinary = self.root / 'ordinary.cc'
        ordinary.write_text('static_assert(true);\n')
        ordinary_options = ['--incremental', '--cache-dir', self.root / 'ordinary-cache', ordinary]
        self.assertIn('0 cached', self.run_cli(0, *ordinary_options))
        self.assertIn('1 cached', self.run_cli(0, *ordinary_options))
        for config_flags in ([f'--config={config}'], ['--config', str(config)]):
            with self.subTest(config_flags=config_flags):
                config.write_text('-DVALUE=1\n')
                options = ['--incremental', '--cache-dir',
                           self.root / config_flags[0].replace('-', ''), self.source, '--',
                           *config_flags]
                self.assertIn('0 cached', self.run_cli(0, *options))
                self.assertIn('0 cached', self.run_cli(0, *options))
                config.write_text('-DVALUE=2\n')
                self.assertIn('static assertion failed', self.run_cli(1, *options))

    def test_incremental_implicit_pch_rebuild(self):
        header = self.root / 'config.h'
        pch = self.root / 'config.h.pch'
        cache = self.root / 'pch cache'
        header.write_text('#ifndef ENABLED\n#define ENABLED 0\n#endif\n')
        self.source.write_text('static_assert(ENABLED == 0);\n')
        compiler = (CLI[CLI.index('--clang') + 1] if '--clang' in CLI else
                    os.environ.get('SAFECPP_CLANG', 'clang++'))
        for include_flags in (['-include', str(header)], [f'-include{header}']):
            with self.subTest(include_flags=include_flags):
                subprocess.run([compiler, '-std=c++23', '-DENABLED=0', '-x', 'c++-header',
                                header, '-o', pch], check=True, cwd=self.root)
                options = ['--incremental', '--cache-dir', cache / include_flags[0].replace('-', ''),
                           self.source, '--', *include_flags]
                self.assertIn('0 cached', self.run_cli(0, *options))
                self.assertIn('0 cached', self.run_cli(0, *options))
                # Keep the textual header unchanged while replacing its PCH with
                # one compiled from a changed definition.
                subprocess.run([compiler, '-std=c++23', '-DENABLED=1', '-x', 'c++-header',
                                header, '-o', pch], check=True, cwd=self.root)
                self.assertIn('static assertion failed', self.run_cli(1, *options))

    def test_incremental_prebuilt_module_rebuild(self):
        compiler = (CLI[CLI.index('--clang') + 1] if '--clang' in CLI else
                    os.environ.get('SAFECPP_CLANG', 'clang++'))
        module = self.root / 'value.cppm'
        pcm = self.root / 'value.pcm'
        module.write_text('export module value;\nexport constexpr int answer = 1;\n')
        subprocess.run([compiler, '-std=c++23', '--precompile', module, '-o', pcm],
                       check=True, cwd=self.root)
        self.source.write_text('import value;\nstatic_assert(answer == 1);\n')
        options = ['--incremental', '--cache-dir', self.root / 'module-cache', self.source,
                   '--', '-fprebuilt-module-path=' + str(self.root)]
        self.assertIn('0 cached', self.run_cli(0, *options))
        self.assertIn('0 cached', self.run_cli(0, *options))
        module.write_text('export module value;\nexport constexpr int answer = 2;\n')
        subprocess.run([compiler, '-std=c++23', '--precompile', module, '-o', pcm],
                       check=True, cwd=self.root)
        self.assertIn('static assertion failed', self.run_cli(1, *options))

    def test_incremental_volatile_definitions(self):
        self.source.write_text('''
#ifndef STAMP
#error STAMP missing
#endif
static_assert(sizeof(STAMP) > 0);
''')
        definitions = (('-DSTAMP=__TIME__',), ('-D', 'STAMP=__TIME__'),
                       ('-DSTAMP=__DATE__',), ('-D', 'STAMP=__DATE__'),
                       ('-DSTAMP=__TIMESTAMP__',), ('-D', 'STAMP=__TIMESTAMP__'))
        for index, flags in enumerate(definitions):
            with self.subTest(flags=flags):
                stamp = 1_700_000_000 + index * 86_400
                os.utime(self.source, (stamp, stamp))
                options = ['--incremental', '--cache-dir',
                           self.root / f'volatile-cache-{index}', self.source, '--', *flags]
                self.assertIn('0 cached', self.run_cli(0, *options))
                os.utime(self.source, (stamp + 86_400, stamp + 86_400))
                self.assertIn('0 cached', self.run_cli(0, *options))
        self.source.write_text('static_assert(STABLE == 1);\n')
        options = ['--incremental', '--cache-dir', self.root / 'stable-cache', self.source,
                   '--', '-DSTABLE=1']
        self.assertIn('0 cached', self.run_cli(0, *options))
        self.assertIn('1 cached', self.run_cli(0, *options))

    def test_incremental_embed_is_not_cached(self):
        cache = self.root / 'embed-cache'
        embedded = self.root / 'embedded.bin'
        embedded.write_bytes(b'\x01')
        (self.root / 'data.h').write_text('#embed "embedded.bin"\n')
        self.source.write_text(
            '#ifndef __has_embed\n#warning EMBED_UNSUPPORTED\n#endif\n')
        if 'EMBED_UNSUPPORTED' in self.run_cli(0, self.source):
            self.skipTest('Compiler lacks #embed')
        self.source.write_text(
            'constexpr unsigned char data[] = {\n'
            '#include "data.h"\n'
            '};\nstatic_assert(data[0] == 1);\n')
        options = ['--incremental', '--cache-dir', cache, self.source]
        self.assertIn('0 cached', self.run_cli(0, *options))
        self.assertIn('0 cached', self.run_cli(0, *options))
        embedded.write_bytes(b'\x02')
        self.assertIn('static assertion failed', self.run_cli(1, *options))

    def test_cached_compiler_warnings_and_invalid_cache(self):
        self.source.write_text('#warning ordinary compiler warning\n')
        cache = self.root / 'cache'
        args = ['--cache-dir', cache, '--incremental', self.source]
        for expected in (0, 1):
            result = self.run_cli(0, *args)
            self.assertIn('ordinary compiler warning', result)
            self.assertIn(f'{expected} cached', result)
        next(cache.iterdir()).write_bytes(b'{')
        self.assertIn('0 cached', self.run_cli(0, *args))

    def test_sarif_parallel_and_serial_agree(self):
        report = self.root / 'artifacts' / 'results.sarif'
        other = self.root / 'other.cc'
        other.write_text('struct Storage {void* p;};\n')
        args = ['--sarif', report, other, self.source, '--', '-DTEST_HEAP']
        self.run_cli(1, '-j', '2', *args)
        parallel = report.read_bytes()
        self.run_cli(1, '-j1', *args)
        self.assertEqual(parallel, report.read_bytes())
        data = json.loads(parallel)
        self.assertEqual(data['version'], '2.1.0')
        run = data['runs'][0]
        self.assertEqual([r['ruleId'] for r in run['results']], ['safecpp/heap', 'safecpp/pointer'])
        where = run['results'][0]['locations'][0]['physicalLocation']
        self.assertEqual(where['artifactLocation']['uri'], 'check%20me.cc')
        self.assertGreater(where['region']['startLine'], 1)
        self.run_cli(0, '--sarif', report, self.source)
        self.assertEqual(json.loads(report.read_text())['runs'][0]['results'], [])
        self.run_cli(2, '-j0', self.source)
        self.run_cli(2, '--sarif', self.source, self.source)

    def test_sarif_preserves_suppressed_findings_and_errors(self):
        report = self.root / 'results.sarif'
        def run(*flags):
            self.run_cli(1, '--sarif', report, self.source, '--', *flags)
            return json.loads(report.read_text())['runs'][0]

        hidden = run('-w', '-DTEST_ALLOCATOR')
        self.assertEqual(hidden['results'][0]['ruleId'], 'safecpp/allocator')
        borrow = run('-DTEST_BORROW')['results'][0]
        self.assertEqual(borrow['ruleId'], 'safecpp/borrow')
        self.assertIn('retains stack storage', borrow['message']['text'])
        self.source.write_text('void broken(')
        failed = run()
        self.assertFalse(failed['invocations'][0]['executionSuccessful'])
        self.assertEqual(failed['results'][0]['ruleId'], 'safecpp/clang')

    def test_rut_scope_is_explicit_and_field_specific(self):
        repo = self.root / 'rut'
        self.run_cli(2, '--rut-root', repo, self.source)
        header = repo / 'include/rut/runtime/crypto_c.h'
        source = repo / 'src/runtime/call.cc'
        header.parent.mkdir(parents=True)
        source.parent.mkdir(parents=True)
        source.write_text('#include "../../include/rut/runtime/crypto_c.h"\n')
        header.write_text('struct rut_crypto_span_v1 { const unsigned char* data; };\n')
        self.run_cli(2, '--rut-root', repo, self.source)
        self.run_cli(1, source)
        self.assertIn('Rut checkout', self.run_cli(0, '--rut-root', repo, source))
        header.write_text('struct rut_crypto_span_v1 { const unsigned char* data; void* extra; };\n')
        self.assertIn('pointer=1', self.run_cli(1, '--rut-root', repo, source))

    def test_incomplete_or_duplicate_visitors(self):
        compiler = self.root / 'driver'
        for gates, diagnostic in [
            (['cfg', 'heap', 'pointer'], 'expected one ALLOCATOR completion'),
            (['cfg', 'pointer', 'heap', 'allocator', 'cfg'], 'unexpected CFG completion'),
        ]:
            with self.subTest(gates=gates):
                compiler.write_text('#!/bin/sh\n' + ''.join(
                    f'echo "safecpp-uaf-complete: {gate} 0 check me.cc" >&2\n' for gate in gates))
                compiler.chmod(0o755)
                report = self.root / 'incomplete.sarif'
                args = ['--clang', compiler, '--sarif', report, self.source]
                self.assertIn(diagnostic, self.run_cli(2, *args))
                invocation = json.loads(report.read_text())['runs'][0]['invocations'][0]
                self.assertFalse(invocation['executionSuccessful'])
                self.assertIn(diagnostic, invocation['toolExecutionNotifications'][0]['message']['text'])


if __name__ == '__main__':
    unittest.main(argv=sys.argv[:1])
