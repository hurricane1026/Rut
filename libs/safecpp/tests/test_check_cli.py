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
#ifdef TEST_INIT
int select(bool valid) {
    int result;
    if (valid) result = 1;
    return result;
}
#endif
#ifdef TEST_RESET
#include "safecpp/complete_reset.h"
struct SAFECPP_REUSABLE ResetEntry {
    SAFECPP_RESET_FIELD int size;
    SAFECPP_ACQUIRE bool acquire() { return true; }
};
#endif
#ifdef TEST_LIFETIME
extern "C" void* memcpy(void*, const void*, unsigned long);
struct NonTrivial { int x; ~NonTrivial() {} };
void copy_bad(NonTrivial& a, NonTrivial& b) { memcpy(&a, &b, sizeof(NonTrivial)); }
#endif
#ifdef TEST_SHARD
#include "safecpp/shard_affinity.h"
struct SAFECPP_SHARD_LOCAL LocalState { int x; };
LocalState bad_global_local;
#endif
#ifdef TEST_SENSITIVE
#include "safecpp/sensitive_context.h"
SAFECPP_LOG_SINK void write_log(const char*);
void leak_secret(const char* token SAFECPP_SENSITIVE) { write_log(token); }
#endif
#ifdef TEST_CSTRING
#include "safecpp/cstring_view.h"
extern "C" __SIZE_TYPE__ strlen(const char*);
__SIZE_TYPE__ bad_cstr(const char* raw SAFECPP_NON_NUL_BYTES) { return strlen(raw); }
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

    def test_bounded_io_pointer_policy(self):
        self.source.write_text('''#include "safecpp/bounded_io_span.h"
bool transfer(const safecpp::u8 (&input)[8], std::span<safecpp::u8> output) {
    safecpp::bounded_reader reader(input);
    safecpp::bounded_writer writer(output);
    safecpp::u8 bytes[4];
    return reader.try_read(bytes) && writer.try_write(bytes);
}
''')
        self.run_cli(0, self.source)
        self.source.write_text('''namespace safecpp::detail {
class byte_cursor { unsigned char* next_; };
}
''')
        result = self.run_cli(1, self.source)
        self.assertIn('persistent runtime field stores raw byte-slice pointer', result)

    def test_tracked_pointer_gate(self):
        self.source.write_text('''#include "safecpp/initialized_memory.h"
#include <span>
void consume(const char* p SAFECPP_READS, int len);
void encode() {
    SAFECPP_TRACK_INIT char bytes[4]{};
    consume(bytes + 1, 3);
}
''')
        result = self.run_cli(1, self.source)
        self.assertIn('pointer arithmetic on tracked storage', result)
        self.source.write_text(self.source.read_text().replace(
            'bytes + 1', 'std::span{bytes}.subspan<1>().data()'))
        self.run_cli(0, self.source)

    def test_callback_contracts(self):
        self.source.write_text('''#include "safecpp/initialized_memory.h"
#include <span>
using Read = int (*)(void*, unsigned);
void consume(const char* p SAFECPP_READS, unsigned count);
void forward(Read read SAFECPP_WRITER(0)) {
    SAFECPP_TRACK_INIT char data[16];
    auto n = read(data, sizeof data);
    if (n < 0) return;
    consume(data, n);
}
void done(const char* p SAFECPP_INITIALIZED, int n) {
    if (n < 0) return;
    std::span<const char> bytes(p, n);
    if (bytes.size() < 4) return;
    auto header = bytes.first<4>();
    consume(header.data(), header.size());
}
''')
        self.run_cli(0, self.source)
        self.source.write_text(self.source.read_text().replace(
            'consume(data, n)', 'consume(data, sizeof data)').replace('bytes.size() < 4',
                                                                      'bytes.size() < 3'))
        result = self.run_cli(1, self.source)
        self.assertGreaterEqual(result.count('not initialized on every path'), 2)

    def test_initialized_memory(self):
        self.source.write_text('''#include "safecpp/initialized_memory.h"
void consume(const char* p SAFECPP_READS, int len);
void encode(bool flag) {
    SAFECPP_TRACK_INIT char bytes[2];
    bytes[0] = 1;
    if (flag) bytes[1] = 2;
    consume(bytes, 2);
}
''')
        result = self.run_cli(1, '--checks', 'cfg', self.source)
        self.assertIn('not initialized on every path', result)
        self.assertIn('cfg=1', self.run_cli(1, self.source, '--', '-w'))
        self.source.write_text(self.source.read_text().replace('if (flag) ', ''))
        self.run_cli(0, '--checks', 'cfg', self.source)

    def test_default_and_individual_checks(self):
        self.assertIn('[cfg+borrow, pointer, heap, allocator, init, reset, lifetime, shard, sensitive, cstring]',
                      self.run_cli(0, self.source))
        for name in ('cfg', 'pointer', 'heap', 'allocator', 'borrow', 'init',
                     'reset', 'lifetime', 'shard', 'sensitive', 'cstring'):
            with self.subTest(name=name):
                flags = [self.source, '--', '-DTEST_' + name.upper()]
                diagnostic = 'asynchronous operation retains stack storage' if name == 'borrow' else name + '=1'
                self.assertIn(diagnostic, self.run_cli(1, *flags))
                self.assertIn(diagnostic, self.run_cli(1, '--checks', name, *flags))
                other = 'cfg' if name == 'heap' else 'heap'
                self.run_cli(0, '--checks', other, *flags)

    def test_init_report(self):
        self.source.write_text('struct Pair { int x, y; };\n'
                               'int f() { Pair p; p.x = 1; return p.y; }\n')
        report = self.root / 'init.sarif'
        args = ['--checks', 'init', '--sarif', report, self.source]
        self.assertIn("read before definite initialization of 'p.y'", self.run_cli(1, *args))
        results = json.loads(report.read_text())['runs'][0]['results']
        self.assertEqual([r['ruleId'] for r in results], ['safecpp/init'])
        self.assertEqual(results[0]['locations'][0]['physicalLocation']['region']['startLine'], 2)
        self.assertIn('init=1', self.run_cli(1, *args, '--', '-w'))

    def test_reset_sarif(self):
        report = self.root / 'reset.sarif'
        args = ['--checks', 'reset', '--sarif', report, self.source, '--', '-DTEST_RESET']
        self.assertIn("publication may not reset field 'size'", self.run_cli(1, *args))
        results = json.loads(report.read_text())['runs'][0]['results']
        self.assertEqual([r['ruleId'] for r in results], ['safecpp/reset'])
        self.assertIn('startLine', results[0]['locations'][0]['physicalLocation']['region'])
        self.assertIn('reset=1', self.run_cli(1, *args, '-w'))

    def test_roadmap_gates_sarif(self):
        for gate, define, expected in [
            ('lifetime', '-DTEST_LIFETIME', 'bytewise copy of non-trivially-copyable'),
            ('shard', '-DTEST_SHARD', 'cannot have shared global or static storage'),
            ('sensitive', '-DTEST_SENSITIVE', 'unredacted sensitive value passed to log sink'),
            ('cstring', '-DTEST_CSTRING', 'non-NUL-terminated SAFECPP_NON_NUL_BYTES'),
        ]:
            with self.subTest(gate=gate):
                report = self.root / f'{gate}.sarif'
                args = ['--checks', gate, '--sarif', report, self.source, '--', define]
                self.assertIn(expected, self.run_cli(1, *args))
                results = json.loads(report.read_text())['runs'][0]['results']
                self.assertEqual([r['ruleId'] for r in results], [f'safecpp/{gate}'])
                self.assertIn('startLine', results[0]['locations'][0]['physicalLocation']['region'])
                self.assertIn(f'{gate}=1', self.run_cli(1, *args, '-w'))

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

    def test_incremental_embed_is_not_cached(self):
        cache = self.root / 'embed-cache'
        embedded = self.root / 'embedded.bin'
        embedded.write_bytes(b'\x01')
        (self.root / 'data.h').write_text('#  embed "embedded.bin"\n')
        self.source.write_text(
            '#ifndef __has_embed\n#warning EMBED_UNSUPPORTED\n#endif\n')
        if 'EMBED_UNSUPPORTED' in self.run_cli(0, self.source):
            self.skipTest('Compiler lacks #embed')
        self.source.write_text(
            'constexpr unsigned char data[] = {\n'
            '#include "data.h"\n'
            '};\nstatic_assert(data[0] == 1);\n')
        embed_options = ['--incremental', '--cache-dir', cache, self.source]
        self.assertIn('0 cached', self.run_cli(0, *embed_options))
        self.assertIn('0 cached', self.run_cli(0, *embed_options))
        embedded.write_bytes(b'\x02')
        self.assertIn('static assertion failed', self.run_cli(1, *embed_options))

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
        def run(*flags, checks='allocator'):
            self.run_cli(1, '--checks', checks, '--sarif', report, self.source, '--', *flags)
            return json.loads(report.read_text())['runs'][0]

        hidden = run('-w', '-DTEST_ALLOCATOR')
        self.assertEqual(hidden['results'][0]['ruleId'], 'safecpp/allocator')
        borrow = run('-DTEST_BORROW', checks='borrow')['results'][0]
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

    def test_rut_scope_applies_to_all_roadmap_gates(self):
        repo = self.root / 'rut_all'
        (repo / 'include/rut/runtime').mkdir(parents=True)
        (repo / 'include/rut/runtime/crypto_c.h').write_text('struct rut_crypto_span_v1 {};\n')
        (repo / 'src/runtime').mkdir(parents=True)
        (repo / 'src/compiler').mkdir(parents=True)
        violation = '''#include "safecpp/complete_reset.h"
#include "safecpp/cstring_view.h"
#include "safecpp/shard_affinity.h"
#include "safecpp/sensitive_context.h"
extern "C" void* memcpy(void*, const void*, unsigned long);
extern "C" unsigned long strlen(const char*);
struct SAFECPP_REUSABLE Slot {
    SAFECPP_RESET_FIELD int size;
    SAFECPP_ACQUIRE bool acquire() { return true; }
};
struct NonTrivial { int x; ~NonTrivial() {} };
void copy_bad(NonTrivial& a, NonTrivial& b) { memcpy(&a, &b, sizeof(NonTrivial)); }
struct SAFECPP_SHARD_LOCAL LocalOnly { int x; };
LocalOnly bad_global;
SAFECPP_LOG_SINK void write_log(const char*);
void leak(const char* secret SAFECPP_SENSITIVE) {
    const char* alias = secret;
    write_log(alias);
}
unsigned long bad_len(const char* raw SAFECPP_NON_NUL_BYTES) { return strlen(raw); }
'''
        compiler_src = repo / 'src/compiler/outside.cc'
        runtime_src = repo / 'src/runtime/inside.cc'
        compiler_src.write_text(violation)
        runtime_src.write_text(violation)

        # Outside src/runtime/ is skipped under --rut-root for all five new gates.
        self.run_cli(0, '--rut-root', repo, '--checks', 'reset,lifetime,shard,sensitive,cstring',
                     compiler_src)
        # Inside src/runtime/ fires all five new gates cleanly.
        inside_out = self.run_cli(1, '--rut-root', repo, '--checks',
                                  'reset,lifetime,shard,sensitive,cstring', runtime_src)
        for expected in ('reset=1', 'lifetime=1', 'shard=1', 'sensitive=1', 'cstring=1'):
            self.assertIn(expected, inside_out)

    def test_incremental_cache_invalidates_on_roadmap_contract_changes(self):
        cache = self.root / 'contract-cache'
        contract = self.root / 'contract.h'
        contract.write_text('#define MAYBE_SENSITIVE\n')
        self.source.write_text('''#include "safecpp/sensitive_context.h"
#include "contract.h"
SAFECPP_LOG_SINK void emit_log(const char*);
void handle(const char* value MAYBE_SENSITIVE) {
    const char* copy = value;
    emit_log(copy);
}
''')
        opts = ['--incremental', '--cache-dir', cache, '--checks', 'sensitive', self.source]
        self.assertIn('0 cached', self.run_cli(0, *opts))
        self.assertIn('1 cached', self.run_cli(0, *opts))
        # Strengthening the contract in an included header must invalidate the cache.
        contract.write_text('#define MAYBE_SENSITIVE SAFECPP_SENSITIVE\n')
        self.assertIn('sensitive=1', self.run_cli(1, *opts))
        # Switching to another gate subset does not reuse the failed or unrelated entry.
        self.assertIn('0 cached', self.run_cli(0, '--incremental', '--cache-dir', cache,
                                               '--checks', 'shard', self.source))

    def test_incomplete_or_duplicate_visitors(self):
        compiler = self.root / 'driver'
        all_gates = ['cfg', 'pointer', 'heap', 'allocator', 'init',
                     'reset', 'lifetime', 'shard', 'sensitive', 'cstring']
        for gates, diagnostic in [
            (['cfg', 'heap', 'pointer'], 'expected one ALLOCATOR completion'),
            ([g for g in all_gates if g != 'reset'], 'expected one RESET completion'),
            ([g for g in all_gates if g != 'lifetime'], 'expected one LIFETIME completion'),
            ([g for g in all_gates if g != 'shard'], 'expected one SHARD completion'),
            ([g for g in all_gates if g != 'sensitive'], 'expected one SENSITIVE completion'),
            ([g for g in all_gates if g != 'cstring'], 'expected one CSTRING completion'),
            ([*all_gates, 'cfg'], 'unexpected CFG completion'),
            ([*all_gates, 'sensitive'], 'unexpected SENSITIVE completion'),
            ([*all_gates, 'cstring'], 'unexpected CSTRING completion'),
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

    def test_incremental_cache_invalidates_on_language_and_exception_flags(self):
        cache = self.root / 'flag-cache'
        self.source.write_text('''#include "safecpp/sensitive_context.h"
SAFECPP_LOG_SINK void write_log(const char*);
void f(const char* tok SAFECPP_SENSITIVE, const char* pub) {
#if defined(__cpp_exceptions)
    write_log(tok);
#else
    write_log(pub);
#endif
}
''')
        opts = ['--incremental', '--cache-dir', cache, '--checks', 'sensitive', self.source]
        self.assertIn('0 cached', self.run_cli(0, *opts, '--', '-fno-exceptions'))
        self.assertIn('1 cached', self.run_cli(0, *opts, '--', '-fno-exceptions'))
        # Switching to -fexceptions must miss the cache and report the violation.
        out = self.run_cli(1, *opts, '--', '-fexceptions')
        self.assertIn('0 cached', out)
        self.assertIn('sensitive=1', out)


if __name__ == '__main__':
    unittest.main(argv=sys.argv[:1])
