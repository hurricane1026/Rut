#!/usr/bin/env python3
"""LLVM-upgrade compatibility and cross-flag regression matrix for safecpp.

This suite exercises the built Clang plugin and `safecpp check` CLI across
compiler flag combinations (C++20/C++23, exceptions/no-exceptions, signed/
unsigned char, -O0/-O2/-g/-w) and across C++ AST/CFG shapes that frequently
shift across major LLVM upgrades.
"""

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

CLI = sys.argv[1:] if __name__ == '__main__' else []


MULTI_GATE_TU = r'''
#include "safecpp/linear_type.h"
#include "safecpp/complete_reset.h"
#include "safecpp/cstring_view.h"
#include "safecpp/shard_affinity.h"
#include "safecpp/sensitive_context.h"

extern "C" void* memcpy(void*, const void*, unsigned long);
extern "C" unsigned long strlen(const char*);
namespace rut {
struct SlicePool { void alloc(); void safe_op(); };
}

struct SAFECPP_SLOT SAFECPP_OWNER_KIND(Conn) SplitBuf {
    SAFECPP_VIEW_REGION(head) const char* head() const;
    SAFECPP_VIEW_REGION(tail) const char* tail() const;
    SAFECPP_INVALIDATES_REGION(head) void consume_head();
    SAFECPP_INVALIDATES_REGION(head) SAFECPP_INVALIDATES_REGION(tail) void reset_both();
};

void wrap_head(SplitBuf& b) { b.consume_head(); }
void wrap_head_l2(SplitBuf& b) { wrap_head(b); }

void async_sink(const char* p SAFECPP_ASYNC_RETAINED);
void sync_sink(const char* p SAFECPP_NOESCAPE);

struct SAFECPP_REUSABLE ReusableSlot {
    SAFECPP_RESET_FIELD int count;
    SAFECPP_PRESERVE int id;

    SAFECPP_ACQUIRE bool acquire() {
        int saved = count;
        count = 0;
#ifdef VIOLATE_RESET
        auto* const self = this;
        self->count = saved;
#else
        (void)saved;
#endif
        return true;
    }
};

struct NonTrivialObj {
    int v = 0;
    ~NonTrivialObj() {}
};

struct TrivialObj {
    int v = 0;
};

struct SAFECPP_SHARD_LOCAL ShardState {
    int hits = 0;
};

#ifdef VIOLATE_SHARD
static ShardState bad_shared_state;
#else
thread_local ShardState ok_tls_state;
#endif

#ifdef VIOLATE_POINTER
struct BadRawPtrField {
    void* opaque;
};
#endif

SAFECPP_LOG_SINK void emit_log(const char* msg);
SAFECPP_REDACTED const char* redact_msg(const char*);

char test_cfg_and_regions(SplitBuf& buf) {
    const char* h = buf.head();
    const char* t = buf.tail();
    wrap_head_l2(buf);
#ifdef VIOLATE_CFG
    return *h + *t;
#else
    (void)h;
    return *t;
#endif
}

void test_borrow() {
    char local_buf[4]{};
    static char static_buf[4]{};
    sync_sink(local_buf);
#ifdef VIOLATE_BORROW
    async_sink(local_buf);
#else
    async_sink(static_buf);
#endif
}

int test_init(bool flag) {
    int x;
    if (flag) {
        x = 1;
    }
#ifndef VIOLATE_INIT
    else {
        x = 2;
    }
#endif
    return x;
}

void test_heap(int* p) {
#ifdef VIOLATE_HEAP
    delete p;
#else
    (void)p;
#endif
}

void test_allocator(rut::SlicePool& pool) {
#ifdef VIOLATE_ALLOCATOR
    pool.alloc();
#else
    pool.safe_op();
#endif
}

void test_lifetime(NonTrivialObj& nt_a, NonTrivialObj& nt_b, TrivialObj& tr_a, TrivialObj& tr_b) {
    // Unevaluated operand must never trigger lifetime diagnostics.
    using UnevalT = decltype(__builtin_memcpy(&nt_a, &nt_b, sizeof(NonTrivialObj)));
    (void)sizeof(UnevalT);
    memcpy(&tr_a, &tr_b, sizeof(TrivialObj));
#ifdef VIOLATE_LIFETIME
    memcpy(&nt_a, &nt_b, sizeof(NonTrivialObj));
#endif
}

void test_sensitive(const char* token SAFECPP_SENSITIVE, const char* pub) {
    auto get = [token] { return token; };
#ifdef VIOLATE_SENSITIVE
    emit_log(get());
#else
    emit_log(redact_msg(get()));
    emit_log(pub);
#endif
}

unsigned long test_cstring(const unsigned char* raw_bytes, const char* nul SAFECPP_NUL_TERMINATED) {
#ifdef VIOLATE_CSTRING
    return strlen(reinterpret_cast<const char*>(raw_bytes));
#else
    (void)raw_bytes;
    return strlen(nul);
#endif
}
'''


AST_UPGRADE_TORTURE_TU = r'''
#include "safecpp/linear_type.h"
#include "safecpp/complete_reset.h"
#include "safecpp/sensitive_context.h"
#include "safecpp/shard_affinity.h"

#include <initializer_list>
#include <typeinfo>

namespace upgrade_torture {

// 1. Overloaded operator& must not defeat address/lifetime tracking.
struct EvilAddrOf {
    int value = 0;
    EvilAddrOf* operator&() = delete;
    const EvilAddrOf* operator&() const = delete;
};

struct SAFECPP_SLOT SAFECPP_OWNER_KIND(Io) IoBuf {
    SAFECPP_VIEW_REGION(head) const char* head() const;
    SAFECPP_VIEW_REGION(tail) const char* tail() const;
    SAFECPP_VIEW_REGION(meta) const char* meta() const;
    SAFECPP_INVALIDATES_REGION(head) SAFECPP_INVALIDATES_REGION(tail) void reset_ht();
};

SAFECPP_MAY_REENTER(Io) void reenter_io();

constexpr int constexpr_helper_with_runtime_reenter() {
    if (!__builtin_is_constant_evaluated()) {
        reenter_io();
    }
    return 42;
}

struct ConstexprGuard {
    constexpr ConstexprGuard() noexcept = default;
    constexpr ~ConstexprGuard() noexcept {
        if (!__builtin_is_constant_evaluated()) {
            reenter_io();
        }
    }
};

struct NonThrowGuard {
    NonThrowGuard() noexcept = default;
    ~NonThrowGuard() noexcept { reenter_io(); }
};

int may_throw_int();

struct CtorIfConstexprClean {
    NonThrowGuard g;
    CtorIfConstexprClean() : g() {
        if constexpr (false) {
            (void)may_throw_int();
        }
        (void)typeid(may_throw_int());
    }
};

#if defined(__cpp_exceptions)
struct CtorFuncTryThrow {
    NonThrowGuard g;
    CtorFuncTryThrow() try : g() {
        throw 1;
    } catch (...) {
    }
};

void trigger_func_try_reenter(IoBuf& buf) {
    const char* m = buf.meta();
    auto* p = new CtorFuncTryThrow();
    (void)p;
#ifdef BAD_FUNC_TRY
    (void)*m;
#else
    (void)m;
#endif
}
#endif

// 2. Constexpr init exclusion vs local constexpr runtime destructor retention.
SAFECPP_NO_REENTER int clean_constexpr_init() {
    constexpr int n = constexpr_helper_with_runtime_reenter();
    return n;
}

SAFECPP_NO_REENTER int clean_ctor_discarded_and_typeid() {
    auto* p = new CtorIfConstexprClean();
    (void)p;
    return 0;
}

#ifdef BAD_CONSTEXPR_DTOR
SAFECPP_NO_REENTER int bad_constexpr_local_dtor() {
    constexpr ConstexprGuard g{};
    (void)g;
    return 0;
}
#endif

// 3. Multi-region invalidation preserving disjoint region.
char test_multi_region(IoBuf& buf) {
    const char* h = buf.head();
    const char* t = buf.tail();
    const char* m = buf.meta();
    buf.reset_ht();
#ifdef BAD_MULTI_REGION_TAIL
    (void)h;
    return *t + *m;
#else
    (void)h;
    (void)t;
    return *m;
#endif
}

// 4. Structured bindings, paren-list init, array filler, lambda closures, swap.
struct Pair {
    const char* a;
    const char* b;
};

struct PtrBox {
    char* p;
};

SAFECPP_LOG_SINK void sink_log(const char*);
SAFECPP_REDACTED const char* redact_val(const char*);

void test_modern_cpp_taint(const char* secret SAFECPP_SENSITIVE, const char* pub) {
    // Paren-list init (C++20) + structured bindings.
    Pair clean_pr(pub, pub);
    auto [cfirst, csecond] = clean_pr;
    sink_log(cfirst);
    sink_log(csecond);
    Pair pr(pub, secret);
    auto [first, second] = pr;
    (void)first;
#ifdef BAD_BINDING_LEAK
    sink_log(second);
#else
    sink_log(redact_val(second));
#endif

    // Array filler + initializer_list.
    const char* arr[4] = {pub, pub};
    (void)arr;
    std::initializer_list<const char*> il = {pub, pub};
    sink_log(*il.begin());

    // Late-tainted lambda stored in struct member.
    const char* dyn = pub;
    auto lam = [&dyn] { return dyn; };
    struct FnBox { decltype(lam) fn; };
    FnBox box{lam};
    sink_log(box.fn());
    dyn = secret;
#ifdef BAD_LATE_LAMBDA_MEMBER
    sink_log(box.fn());
#else
    sink_log(redact_val(box.fn()));
#endif

    // Pointer-field struct captured by lambda.
    char buf[2]{};
    PtrBox pb{buf};
    auto read_pb = [pb] { return pb.p; };
    sink_log(read_pb());
    buf[0] = secret[0];
#ifdef BAD_LAMBDA_PTR_FIELD
    auto read_pb2 = [pb] { return pb.p; };
    sink_log(read_pb2());
#endif
}

// 5. Complete reset with byte-copy pointer alias and receiver self pointer.
struct SAFECPP_REUSABLE TortureReset {
    SAFECPP_RESET_FIELD int val;
    SAFECPP_PRESERVE int keep;

    SAFECPP_ACQUIRE bool acquire() {
        int saved = val;
        val = 0;
        int other = 0;
        int* p = &other;
        int* q = &val;
        __builtin_memcpy(&p, &q, sizeof(p));
#ifdef BAD_RESET_MEMCPY_PTR
        *p = saved;
#else
        (void)saved;
        (void)p;
#endif
        return true;
    }
};

// 6. Template instantiation under shard affinity + unevaluated contexts.
template <typename T>
struct SAFECPP_SHARD_MESSAGE MsgWrap {
    T data;
};

void test_templates_and_uneval() {
    MsgWrap<int> ok{1};
    (void)ok;
    static_assert(sizeof(EvilAddrOf) >= sizeof(int));
    constexpr bool ok_req = requires(NonThrowGuard& g) { (void)g; };
    static_assert(ok_req);
#ifdef BAD_TEMPLATE_SHARD
    MsgWrap<int*> bad{nullptr};
    (void)bad;
#endif
}

}  // namespace upgrade_torture
'''


@unittest.skipUnless(CLI, 'requires the built plugin and launcher supplied by CTest')
class LlvmUpgradeMatrix(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)

    def run_cli(self, expected_status, *args):
        res = subprocess.run([*CLI, *args], cwd=self.root, capture_output=True, text=True)
        self.assertEqual(res.returncode, expected_status,
                         f'expected rc={expected_status}, got {res.returncode}\nSTDERR:\n{res.stderr}')
        return res.stderr

    def test_compiler_flag_matrix_clean_and_all_violations(self):
        src = self.root / 'multi_gate.cc'
        src.write_text(MULTI_GATE_TU)
        all_violate_defs = [
            '-DVIOLATE_CFG', '-DVIOLATE_BORROW', '-DVIOLATE_POINTER',
            '-DVIOLATE_HEAP', '-DVIOLATE_ALLOCATOR', '-DVIOLATE_INIT',
            '-DVIOLATE_RESET', '-DVIOLATE_LIFETIME', '-DVIOLATE_SHARD',
            '-DVIOLATE_SENSITIVE', '-DVIOLATE_CSTRING',
        ]
        expected_rules = {
            'safecpp/cfg', 'safecpp/borrow', 'safecpp/pointer',
            'safecpp/heap', 'safecpp/allocator', 'safecpp/init',
            'safecpp/reset', 'safecpp/lifetime', 'safecpp/shard',
            'safecpp/sensitive', 'safecpp/cstring',
        }
        flag_matrix = [
            ('cxx14', ['-std=c++14']),
            ('cxx17', ['-std=c++17']),
            ('cxx20', ['-std=c++20']),
            ('cxx23_default', ['-std=c++23']),
            ('cxx26', ['-std=c++26']),
            ('no_exceptions', ['-std=c++23', '-fno-exceptions', '-fno-rtti']),
            ('unsigned_char', ['-std=c++23', '-funsigned-char']),
            ('signed_char', ['-std=c++23', '-fsigned-char']),
            ('O2_debug', ['-std=c++23', '-O2', '-g']),
            ('warnings_suppressed', ['-std=c++23', '-w']),
        ]
        for label, extra in flag_matrix:
            with self.subTest(mode=label):
                clean_sarif = self.root / f'clean_{label}.sarif'
                self.run_cli(0, '--sarif', clean_sarif, src, '--', *extra)
                clean_results = json.loads(clean_sarif.read_text())['runs'][0]['results']
                self.assertEqual(clean_results, [], f'unexpected findings in clean {label}: {clean_results}')

                bad_sarif = self.root / f'bad_{label}.sarif'
                self.run_cli(1, '--sarif', bad_sarif, src, '--', *extra, *all_violate_defs)
                bad_results = json.loads(bad_sarif.read_text())['runs'][0]['results']
                seen_rules = {r['ruleId'] for r in bad_results}
                self.assertEqual(seen_rules, expected_rules,
                                 f'rule mismatch under {label}: missing={expected_rules - seen_rules}, extra={seen_rules - expected_rules}')
                for r in bad_results:
                    loc = r['locations'][0]['physicalLocation']
                    self.assertGreater(loc['region']['startLine'], 0)

    def test_ast_upgrade_torture_positive_and_negative(self):
        src = self.root / 'torture.cc'
        src.write_text(AST_UPGRADE_TORTURE_TU)

        # Clean under both -fexceptions and -fno-exceptions, C++20 and C++23.
        for extra in (
            ['-std=c++23', '-fexceptions'],
            ['-std=c++23', '-fno-exceptions'],
            ['-std=c++20', '-fexceptions'],
        ):
            with self.subTest(clean=extra):
                self.run_cli(0, '--checks', 'cfg,reset,lifetime,shard,sensitive', src, '--', *extra)

        # Each negative macro must fire its exact gate.
        negatives = [
            ('BAD_FUNC_TRY', 'cfg', ['-std=c++23', '-fexceptions'], 'after owning lease/slot'),
            ('BAD_CONSTEXPR_DTOR', 'cfg', ['-std=c++23'], 'SAFECPP_NO_REENTER function invokes reentrant call'),
            ('BAD_MULTI_REGION_TAIL', 'cfg', ['-std=c++23'], 'after owning lease/slot'),
            ('BAD_BINDING_LEAK', 'sensitive', ['-std=c++23'], 'unredacted sensitive value'),
            ('BAD_LATE_LAMBDA_MEMBER', 'sensitive', ['-std=c++23'], 'unredacted sensitive value'),
            ('BAD_LAMBDA_PTR_FIELD', 'sensitive', ['-std=c++23'], 'unredacted sensitive value'),
            ('BAD_RESET_MEMCPY_PTR', 'reset', ['-std=c++23'], "publication may not reset field 'val'"),
            ('BAD_TEMPLATE_SHARD', 'shard', ['-std=c++23'], 'transferable message embeds raw pointer'),
        ]
        for macro, check_name, extra, expected_msg in negatives:
            with self.subTest(macro=macro):
                report = self.root / f'{macro}.sarif'
                out = self.run_cli(1, '--checks', check_name, '--sarif', report,
                                   src, '--', *extra, f'-D{macro}')
                self.assertIn(expected_msg, out)
                results = json.loads(report.read_text())['runs'][0]['results']
                self.assertTrue(any(r['ruleId'] == f'safecpp/{check_name}' for r in results),
                                f'expected safecpp/{check_name} in {results}')

    def test_parallel_determinism_across_compile_commands(self):
        tu_a = self.root / 'a.cc'
        tu_b = self.root / 'b.cc'
        tu_c = self.root / 'c.cc'
        tu_a.write_text(MULTI_GATE_TU)
        tu_b.write_text(MULTI_GATE_TU)
        tu_c.write_text(AST_UPGRADE_TORTURE_TU)
        db = self.root / 'compile_commands.json'
        db.write_text(json.dumps([
            dict(directory=str(self.root), file=tu_a.name,
                 arguments=['clang++', '-std=c++23', '-DVIOLATE_CFG', '-DVIOLATE_SENSITIVE', '-c', tu_a.name]),
            dict(directory=str(self.root), file=tu_b.name,
                 arguments=['clang++', '-std=c++20', '-fno-exceptions', '-DVIOLATE_RESET', '-DVIOLATE_SHARD', '-c', tu_b.name]),
            dict(directory=str(self.root), file=tu_c.name,
                 arguments=['clang++', '-std=c++23', '-DBAD_LATE_LAMBDA_MEMBER', '-c', tu_c.name]),
        ]))
        sarif_s = self.root / 'serial.sarif'
        sarif_p = self.root / 'parallel.sarif'
        self.run_cli(1, '-j1', '-p', db, '--sarif', sarif_s)
        self.run_cli(1, '-j4', '-p', db, '--sarif', sarif_p)
        self.assertEqual(sarif_s.read_bytes(), sarif_p.read_bytes())
        rules = sorted(r['ruleId'] for r in json.loads(sarif_p.read_text())['runs'][0]['results'])
        self.assertIn('safecpp/cfg', rules)
        self.assertIn('safecpp/reset', rules)
        self.assertIn('safecpp/shard', rules)
        self.assertEqual(rules.count('safecpp/sensitive'), 2)


if __name__ == '__main__':
    unittest.main(argv=sys.argv[:1])
