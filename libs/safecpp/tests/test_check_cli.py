#!/usr/bin/env python3
"""Verify the unified lifetime checker with the same plugin used by CI."""

import json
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
        database = self.root / 'compile_commands.json'
        database.write_text(json.dumps([
            dict(directory=str(self.root), file=self.source.name,
                 arguments=['clang++', '-std=c++23', flag, '-c', self.source.name])
            for flag in ('-DTEST_POINTER', '-DTEST_ALLOCATOR')
        ]))
        result = self.run_cli(1, '-p', self.root, '--', '-w')
        self.assertIn('pointer=1', result)
        self.assertIn('allocator=1', result)
        self.assertIn('2 commands checked, 2 failed', result)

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
                self.assertIn(diagnostic, self.run_cli(2, '--clang', compiler, self.source))


if __name__ == '__main__':
    unittest.main(argv=sys.argv[:1])
