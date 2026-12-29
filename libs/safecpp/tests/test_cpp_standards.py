#!/usr/bin/env python3
"""Multi-standard (C++14, C++17, C++20, C++23, C++26) compatibility test suite.

Verifies:
  1. All 12 C++14+ freestanding headers compile cleanly standalone with
     `-ffreestanding -fno-exceptions -fno-rtti -Wall -Wextra -Wpedantic -Werror`
     across C++14, C++17, C++20, C++23, and C++26 (on both Clang and GCC).
  2. All 8 C++20+ headers compile cleanly standalone across C++20, C++23, and
     C++26 (on both Clang and GCC).
  3. End-to-end runtime instantiation, linking, and execution of C++14+
     primitives across C++14..C++26 and C++20+ primitives across C++20..C++26.
  4. Compile-time SFINAE / concept rejections still hold in C++14 and C++17.
  5. When the Clang plugin CLI is available, `safecpp check` runs all 10 gates
     accurately across `--std c++14/17/20/23/26` and `-- -std=c++14/17/20/23/26`,
     overrides compilation databases when `--std` is given, and invalidates
     incremental caches when the language standard changes.
"""

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

COMPILER = sys.argv[1] if len(sys.argv) > 1 else ''
INCLUDE_DIR = sys.argv[2] if len(sys.argv) > 2 else ''
CLI = sys.argv[3:] if len(sys.argv) > 3 else []

ALL_STDS = ('c++14', 'c++17', 'c++20', 'c++23', 'c++26')
CXX20_STDS = ('c++20', 'c++23', 'c++26')

CXX14_HEADERS = (
    'safecpp/integer_types.h',
    'safecpp/trap.h',
    'safecpp/linear_type.h',
    'safecpp/complete_reset.h',
    'safecpp/initialized_memory.h',
    'safecpp/checked_arithmetic.h',
    'safecpp/integer_conversion_base.h',
    'safecpp/async_ownership.h',
    'safecpp/validated_view.h',
    'safecpp/shard_affinity.h',
    'safecpp/object_lifetime.h',
    'safecpp/sensitive_context.h',
    'safecpp/cstring_view.h',
    'safecpp/non_null.h',
)

CXX20_FREESTANDING_HEADERS = (
    'safecpp/range_int.h',
    'safecpp/modular_int.h',
    'safecpp/integer_conversion.h',
    'safecpp/checked_index_range.h',
    'safecpp/byte_span.h',
    'safecpp/semantic_int.h',
    'safecpp/bounded_io.h',
)

CXX20_HOSTED_HEADERS = (
    'safecpp/bounded_io_span.h',
)

CXX14_RUNTIME_TEST = r'''
#include "safecpp/async_ownership.h"
#include "safecpp/checked_arithmetic.h"
#include "safecpp/complete_reset.h"
#include "safecpp/cstring_view.h"
#include "safecpp/initialized_memory.h"
#include "safecpp/integer_conversion_base.h"
#include "safecpp/integer_types.h"
#include "safecpp/linear_type.h"
#include "safecpp/object_lifetime.h"
#include "safecpp/sensitive_context.h"
#include "safecpp/shard_affinity.h"
#include "safecpp/trap.h"
#include "safecpp/validated_view.h"

struct PathTag {};
struct AuthPolicy {};
struct TokenTag {};

struct WireHdr {
    safecpp::u32 magic;
    safecpp::u32 len;
};

struct NonTrivialSlotVal {
    int x;
    int* dtor_hits;
    NonTrivialSlotVal(int v, int* hits) noexcept : x(v), dtor_hits(hits) {}
    ~NonTrivialSlotVal() noexcept { ++(*dtor_hits); }
};

int main() {
    using namespace safecpp;

    // 1. Checked arithmetic & integer_conversion_base
    i64 sum = 0;
    if (add_overflow(i64{10}, i64{20}, &sum) || sum != 30) return 1;
    if (!add_overflow(INT64_MAX, i64{1}, &sum)) return 2;
    i64 conv = 0;
    if (!try_u64_to_i64<100>(u64{99}, &conv) || conv != 99) return 3;
    if (try_u64_to_i64<100>(u64{101}, &conv)) return 4;

    // 2. Object lifetime primitives
    u8 raw_bytes[sizeof(WireHdr)]{};
    WireHdr in_hdr{0x12345678u, 64u};
    store_exact_bytes(raw_bytes, in_hdr);
    WireHdr out_hdr = load_exact_bytes<WireHdr>(raw_bytes);
    if (out_hdr.magic != 0x12345678u || out_hdr.len != 64u) return 5;
    WireHdr loaded{};
    if (!try_load_bytes(raw_bytes, &loaded) || loaded.len != 64u) return 6;
    alignas(WireHdr) u8 aligned_buf[sizeof(WireHdr)]{};
    WireHdr* started = try_start_lifetime_as<WireHdr>(aligned_buf, sizeof(aligned_buf));
    if (started == nullptr) return 7;
    started->magic = 7u;

    int dtor_hits = 0;
    {
        typed_slot<NonTrivialSlotVal> slot;
        if (slot.is_constructed()) return 8;
        if (!slot.try_emplace(42, &dtor_hits)) return 9;
        if (slot.get_or_trap().x != 42) return 10;
        if (!slot.try_destroy()) return 11;
    }
    if (dtor_hits != 1) return 12;

    // 3. Shard affinity
    const shard_id s0 = shard_id::constant<0>();
    const shard_id s1 = shard_id::constant<1>();
    shard_local<int> state(s0, 99);
    if (state.try_access(s1) != nullptr) return 13;
    if (state.access_or_trap(s0) != 99) return 14;
    shard_message<WireHdr> msg;
    if (!shard_message<WireHdr>::try_make(s0, s1, in_hdr, &msg)) return 15;
    if (msg.try_open(s0) != nullptr) return 16;
    const WireHdr* opened = msg.try_open(s1);
    if (opened == nullptr || opened->magic != 0x12345678u) return 17;

    // 4. Async ownership (exercises return-by-value & linear typestate in C++14+)
    async_slot aslot(7);
    auto lease = aslot.try_acquire_user();
    if (!lease.is_valid()) return 18;
    bool submit_ok = false;
    {
        auto ticket = aslot.try_begin_submit();
        if (ticket.is_valid()) {
            submit_ok = aslot.on_submit_ok(static_cast<submission_ticket&&>(ticket));
        }
    }
    bool cancel_ok = submit_ok && aslot.request_cancel();
    bool comp_ok = cancel_ok && aslot.on_terminal_completion(completion_evidence(7, 1, 0, true));
    bool rel_ok = aslot.release_user(static_cast<async_user_lease&&>(lease));
    if (!submit_ok || !cancel_ok || !comp_ok || !rel_ok) return 19;
    auto proof = aslot.try_prove_quiescent();
    if (!proof.is_valid()) return 24;
    if (!aslot.try_recycle(static_cast<quiescent_proof&&>(proof))) return 25;
    if (aslot.generation() != 2) return 26;

    // 5. Validated view & continuation_state
    input_version v = input_version::initial();
    policy_epoch e = policy_epoch::initial();
    const u8 path_bytes[4] = {'/', 'a', 'p', 'i'};
    raw_view<PathTag> rv(path_bytes, v);
    parsed_view<PathTag> pv;
    normalized_view<PathTag> nv;
    authorized_view<PathTag, AuthPolicy> av;
    auto id_step = [](const u8* p, size_t n, const u8** op, size_t* on) noexcept {
        *op = p;
        *on = n;
        return true;
    };
    auto allow = [](const u8*, size_t) noexcept { return true; };
    if (!try_parse_view(rv, id_step, &pv)) return 27;
    if (!try_normalize_view(pv, v, id_step, &nv)) return 28;
    if (!try_authorize_view<PathTag, AuthPolicy>(nv, v, e, allow, &av)) return 29;
    auto cont = suspend_decision(av, v, e);
    authorized_view<PathTag, AuthPolicy> resumed;
    if (!cont.try_resume(v, e, &resumed)) return 30;
    const u8* out_p = nullptr;
    size_t out_n = 0;
    if (!resumed.try_bytes(v, e, &out_p, &out_n) || out_n != 4) return 31;

    // 6. Sensitive context
    origin_authority o1{2, 111, 443};
    origin_authority o2{2, 222, 443};
    identity_digest id = identity_digest::anonymous();
    policy_digest pol;
    if (!policy_digest::try_from(77, &pol)) return 32;
    reuse_key rk;
    if (!reuse_key::try_make(o1, id, pol, true, &rk)) return 33;
    if (!try_reuse_connection(rk, rk)) return 34;
    secret_buffer<8> sec;
    const u8 tok[4] = {'k', 'e', 'y', '!'};
    if (!sec.try_assign(tok, 4)) return 35;
    auto sv = sec.as_sensitive<TokenTag>();
    const u8* fwd_p = nullptr;
    size_t fwd_n = 0;
    if (sv.try_forward(o1, o2, forward_policy::SameOriginOnly, &fwd_p, &fwd_n) !=
        forward_outcome::Denied)
        return 36;
    if (sv.redact().original_size != 4) return 37;
    sec.wipe();

    // 7. C-string views & off-by-one-safe bounded_cstring_writer
    char cbuf[6]{};
    bounded_cstring_writer cw(cbuf);
    if (!cw.try_append_chars("ab", 2) || !cw.try_push_char('.') || !cw.try_append_chars("cd", 2))
        return 38;
    if (cw.try_push_char('!')) return 39;
    c_string_view parsed_cstr;
    if (!c_string_view::try_from_array(cbuf, &parsed_cstr) || parsed_cstr.size() != 5) return 40;

    return 0;
}
'''

CXX20_RUNTIME_TEST = r'''
#include "safecpp/bounded_io_span.h"
#include "safecpp/byte_span.h"
#include "safecpp/checked_index_range.h"
#include "safecpp/integer_conversion.h"
#include "safecpp/modular_int.h"
#include "safecpp/range_int.h"
#include "safecpp/semantic_int.h"

struct ConnTag {};
struct FlagsTag {};

int main() {
    using namespace safecpp;

    range_int<0, 16> r = range_constant<3>();
    auto r2 = r + range_constant<4>();
    if (r2.value() != 7) return 1;

    ModularBits<u32> m{0xFFFFFFFFu};
    if ((m + ModularBits<u32>{1u}).bits() != 0u) return 2;

    i64 mag = 0;
    if (!try_signed_magnitude(u64{42}, true, &mag) || mag != -42) return 3;

    checked_index_range<8> ir;
    if (!checked_index_range<8>::try_make(4, &ir)) return 4;
    i64 count = 0;
    for (auto idx : ir) count += idx.value();
    if (count != 6) return 5;

    char buf[16]{};
    if (!byte_span_within(buf, i64{16}, buf + 4, i64{8})) return 6;

    byte_count bc;
    if (!byte_count::try_from(16, &bc)) return 7;
    element_count<u32> ec;
    if (!try_bytes_to_elements(bc, &ec) || ec.raw() != 4) return 8;
    opaque_token<ConnTag> tok{99};
    flag_bits<FlagsTag> fb = flag_bits<FlagsTag>{1u} | flag_bits<FlagsTag>{4u};
    if (!tok.is_valid() || fb.raw() != 5u) return 9;

    const u8 src[4] = {1, 2, 3, 4};
    u8 dst[4]{};
    bounded_reader reader(src);
    bounded_writer writer(std::span<u8>{dst});
    u8 tmp[4]{};
    if (!reader.try_read(tmp) || !writer.try_write(std::span<const u8>{tmp})) return 10;
    if (dst[3] != 4) return 11;

    bounded_reader tlv(src);
    u16 be16 = 0;
    bounded_reader sub;
    if (!tlv.try_read_be16(&be16) || be16 != 0x0102u) return 12;
    if (!tlv.try_sub_reader(2, &sub) || sub.remaining() != 2) return 13;

    return 0;
}
'''

SFINAE_REJECT_SNIPPETS = {
    'shard_message_ptr': '''
#include "safecpp/shard_affinity.h"
safecpp::shard_message<int*> bad_msg;
''',
    'shard_message_local': '''
#include "safecpp/shard_affinity.h"
safecpp::shard_message<safecpp::shard_local<int>> bad_msg;
''',
    'try_load_nontrivial': '''
#include "safecpp/object_lifetime.h"
struct NT { int x; ~NT() {} };
bool f(const safecpp::u8* p, NT* out) { return safecpp::try_load_bytes<NT>(p, sizeof(NT), out); }
''',
    'try_start_lifetime_const': '''
#include "safecpp/object_lifetime.h"
const int* f(const void* p) { return safecpp::try_start_lifetime_as<int>(p, sizeof(int)); }
''',
    'try_u64_to_i64_negative_max': '''
#include "safecpp/integer_conversion_base.h"
bool f(safecpp::u64 v, safecpp::i64* out) { return safecpp::try_u64_to_i64<-1>(v, out); }
''',
}

CLI_MULTI_STD_TU = r'''
#include "safecpp/linear_type.h"
#include "safecpp/complete_reset.h"
#include "safecpp/cstring_view.h"
#include "safecpp/shard_affinity.h"
#include "safecpp/sensitive_context.h"

#if defined(EXPECT_CXX14)
static_assert(__cplusplus == 201402L, "expected C++14");
#elif defined(EXPECT_CXX17)
static_assert(__cplusplus == 201703L, "expected C++17");
#elif defined(EXPECT_CXX20)
static_assert(__cplusplus == 202002L, "expected C++20");
#elif defined(EXPECT_CXX23)
static_assert(__cplusplus == 202302L, "expected C++23");
#elif defined(EXPECT_CXX26)
static_assert(__cplusplus > 202302L, "expected C++26");
#endif

extern "C" void* memcpy(void*, const void*, unsigned long);
extern "C" unsigned long strlen(const char*);
namespace rut {
struct SlicePool { void alloc(); void ok(); };
}

struct SAFECPP_SLOT SplitBuf {
    SAFECPP_VIEW_REGION(head) const char* head() const;
    SAFECPP_VIEW_REGION(tail) const char* tail() const;
    SAFECPP_INVALIDATES_REGION(head) void consume_head();
};

void async_sink(const char* p SAFECPP_ASYNC_RETAINED);
void sync_sink(const char* p SAFECPP_NOESCAPE);

struct SAFECPP_REUSABLE ReusableSlot {
    SAFECPP_RESET_FIELD int count;
    SAFECPP_PRESERVE int id;

    SAFECPP_ACQUIRE bool acquire() {
#ifndef VIOLATE_RESET
        count = 0;
#endif
        return true;
    }
};

struct NonTrivialObj {
    int v = 0;
    ~NonTrivialObj() {}
};

struct SAFECPP_SHARD_LOCAL ShardState { int hits = 0; };
#ifdef VIOLATE_SHARD
static ShardState bad_shared;
#else
thread_local ShardState ok_tls;
#endif

#ifdef VIOLATE_POINTER
struct BadPtr { void* opaque; };
#endif

SAFECPP_LOG_SINK void emit_log(const char* msg);
SAFECPP_REDACTED const char* redact_msg(const char*);

char test_cfg(SplitBuf& b) {
    const char* h = b.head();
    const char* t = b.tail();
    b.consume_head();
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
    if (flag) x = 1;
#ifndef VIOLATE_INIT
    else x = 2;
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
    pool.ok();
#endif
}

void test_lifetime(NonTrivialObj& a, NonTrivialObj& b) {
#ifdef VIOLATE_LIFETIME
    memcpy(&a, &b, sizeof(NonTrivialObj));
#else
    (void)a;
    (void)b;
#endif
}

void test_sensitive(const char* tok SAFECPP_SENSITIVE, const char* pub) {
#ifdef VIOLATE_SENSITIVE
    emit_log(tok);
#else
    emit_log(redact_msg(tok));
    emit_log(pub);
#endif
}

unsigned long test_cstring(const unsigned char* raw, const char* ok SAFECPP_NUL_TERMINATED) {
#ifdef VIOLATE_CSTRING
    return strlen(reinterpret_cast<const char*>(raw));
#else
    (void)raw;
    return strlen(ok);
#endif
}
'''


@unittest.skipUnless(COMPILER and INCLUDE_DIR, 'requires COMPILER and INCLUDE_DIR')
class CppStandardsMatrix(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        ver = subprocess.run([COMPILER, '--version'], capture_output=True, text=True, check=True)
        self.is_clang = 'clang' in ver.stdout.lower()

    def test_cxx14_headers_standalone_across_all_five_standards(self):
        for std in ALL_STDS:
            for hdr in CXX14_HEADERS:
                with self.subTest(std=std, header=hdr):
                    src = self.root / f'hdr_{std}_{Path(hdr).stem}.cc'
                    src.write_text(f'#include "{hdr}"\nint ok_{Path(hdr).stem}() {{ return 0; }}\n')
                    cmd = [
                        COMPILER, f'-std={std}', '-ffreestanding', '-fno-exceptions', '-fno-rtti',
                        '-Wall', '-Wextra', '-Wpedantic', '-Werror',
                        '-DSAFECPP_ANALYZE_INIT', '-DSAFECPP_ANALYZE_RESET',
                        f'-I{INCLUDE_DIR}', '-fsyntax-only', str(src),
                    ]
                    res = subprocess.run(cmd, capture_output=True, text=True)
                    self.assertEqual(res.returncode, 0,
                                     f'{hdr} failed under -std={std}:\n{res.stderr}')

    def test_cxx20_headers_standalone_across_cxx20_23_26(self):
        for std in CXX20_STDS:
            for hdr in (*CXX20_FREESTANDING_HEADERS, *CXX20_HOSTED_HEADERS):
                with self.subTest(std=std, header=hdr):
                    src = self.root / f'hdr20_{std}_{Path(hdr).stem}.cc'
                    src.write_text(f'#include "{hdr}"\nint ok_{Path(hdr).stem}() {{ return 0; }}\n')
                    cmd = [
                        COMPILER, f'-std={std}', '-fno-exceptions', '-fno-rtti',
                        '-Wall', '-Wextra', '-Werror',
                        f'-I{INCLUDE_DIR}', '-fsyntax-only', str(src),
                    ]
                    if hdr in CXX20_FREESTANDING_HEADERS:
                        cmd.append('-ffreestanding')
                    res = subprocess.run(cmd, capture_output=True, text=True)
                    self.assertEqual(res.returncode, 0,
                                     f'{hdr} failed under -std={std}:\n{res.stderr}')

    def test_runtime_execution_across_all_five_standards(self):
        src14 = self.root / 'runtime_cxx14.cc'
        src14.write_text(CXX14_RUNTIME_TEST)
        for std in ALL_STDS:
            with self.subTest(suite='cxx14_core', std=std):
                exe = self.root / f'run14_{std}'
                cmd = [
                    COMPILER, f'-std={std}', '-O2', '-fno-exceptions', '-fno-rtti',
                    '-Wall', '-Wextra', '-Wpedantic', '-Werror',
                    f'-I{INCLUDE_DIR}', str(src14), '-o', str(exe),
                ]
                if self.is_clang:
                    cmd.extend(['-Wconsumed', '-Werror=consumed'])
                build = subprocess.run(cmd, capture_output=True, text=True)
                self.assertEqual(build.returncode, 0, f'build failed under {std}:\n{build.stderr}')
                run = subprocess.run([str(exe)], capture_output=True, text=True)
                self.assertEqual(run.returncode, 0, f'runtime failed under {std}: rc={run.returncode}')

        src20 = self.root / 'runtime_cxx20.cc'
        src20.write_text(CXX20_RUNTIME_TEST)
        for std in CXX20_STDS:
            with self.subTest(suite='cxx20_extended', std=std):
                exe = self.root / f'run20_{std}'
                cmd = [
                    COMPILER, f'-std={std}', '-O2', '-fno-exceptions', '-fno-rtti',
                    '-Wall', '-Wextra', '-Werror',
                    f'-I{INCLUDE_DIR}', str(src20), '-o', str(exe),
                ]
                build = subprocess.run(cmd, capture_output=True, text=True)
                self.assertEqual(build.returncode, 0, f'build failed under {std}:\n{build.stderr}')
                run = subprocess.run([str(exe)], capture_output=True, text=True)
                self.assertEqual(run.returncode, 0, f'runtime failed under {std}: rc={run.returncode}')

    def test_cxx14_and_cxx17_sfinae_rejections(self):
        for std in ('c++14', 'c++17'):
            for name, code in SFINAE_REJECT_SNIPPETS.items():
                with self.subTest(std=std, case=name):
                    src = self.root / f'reject_{std}_{name}.cc'
                    src.write_text(code)
                    res = subprocess.run(
                        [COMPILER, f'-std={std}', '-fno-exceptions', '-fno-rtti',
                         f'-I{INCLUDE_DIR}', '-fsyntax-only', str(src)],
                        capture_output=True, text=True)
                    self.assertNotEqual(res.returncode, 0,
                                        f'{name} unexpectedly compiled under -std={std}')

    @unittest.skipUnless(CLI, 'requires built Clang plugin CLI')
    def test_cli_and_all_ten_gates_across_all_five_standards(self):
        src = self.root / 'cli_std.cc'
        src.write_text(CLI_MULTI_STD_TU)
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
        std_macros = {
            'c++14': '-DEXPECT_CXX14',
            'c++17': '-DEXPECT_CXX17',
            'c++20': '-DEXPECT_CXX20',
            'c++23': '-DEXPECT_CXX23',
            'c++26': '-DEXPECT_CXX26',
        }

        for std, expect_macro in std_macros.items():
            # 1) First-class --std flag
            with self.subTest(mode='option', std=std):
                clean_sarif = self.root / f'clean_opt_{std}.sarif'
                res = subprocess.run(
                    [*CLI, '--std', std, '--sarif', str(clean_sarif), str(src), '--', expect_macro],
                    cwd=self.root, capture_output=True, text=True)
                self.assertEqual(res.returncode, 0, res.stderr)
                self.assertEqual(json.loads(clean_sarif.read_text())['runs'][0]['results'], [])

                bad_sarif = self.root / f'bad_opt_{std}.sarif'
                res = subprocess.run(
                    [*CLI, '--std', std, '--sarif', str(bad_sarif), str(src),
                     '--', expect_macro, *all_violate_defs],
                    cwd=self.root, capture_output=True, text=True)
                self.assertEqual(res.returncode, 1, res.stderr)
                results = json.loads(bad_sarif.read_text())['runs'][0]['results']
                self.assertEqual({r['ruleId'] for r in results}, expected_rules)

            # 2) Passthrough `-- -std=...` without duplicating -std=c++23
            with self.subTest(mode='passthrough', std=std):
                res = subprocess.run(
                    [*CLI, str(src), '--', f'-std={std}', expect_macro],
                    cwd=self.root, capture_output=True, text=True)
                self.assertEqual(res.returncode, 0, res.stderr)

        # 3) --std overrides compile_commands.json standard
        db = self.root / 'compile_commands.json'
        db.write_text(json.dumps([dict(
            directory=str(self.root),
            file=src.name,
            arguments=['clang++', '-std=c++23', '-DEXPECT_CXX14', '-c', src.name],
        )]))
        res = subprocess.run([*CLI, '-p', str(db), '--std', 'c++14'],
                             cwd=self.root, capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, res.stderr)

        # 4) --incremental cache distinguishes --std changes
        cache = self.root / 'std-cache'
        cache_src = self.root / 'std_cache.cc'
        cache_src.write_text(
            '#include "safecpp/sensitive_context.h"\n'
            'SAFECPP_LOG_SINK void write_log(const char*);\n'
            'void f(const char* tok SAFECPP_SENSITIVE, const char* pub) {\n'
            '#if __cplusplus >= 202002L\n'
            '    write_log(tok);\n'
            '#else\n'
            '    write_log(pub);\n'
            '#endif\n'
            '}\n')
        r1 = subprocess.run(
            [*CLI, '--std', 'c++14', '--incremental', '--cache-dir', str(cache),
             '--checks', 'sensitive', str(cache_src)],
            cwd=self.root, capture_output=True, text=True)
        self.assertEqual(r1.returncode, 0, r1.stderr)
        self.assertIn('0 cached', r1.stderr)
        r2 = subprocess.run(
            [*CLI, '--std', 'c++14', '--incremental', '--cache-dir', str(cache),
             '--checks', 'sensitive', str(cache_src)],
            cwd=self.root, capture_output=True, text=True)
        self.assertEqual(r2.returncode, 0, r2.stderr)
        self.assertIn('1 cached', r2.stderr)
        r3 = subprocess.run(
            [*CLI, '--std', 'c++20', '--incremental', '--cache-dir', str(cache),
             '--checks', 'sensitive', str(cache_src)],
            cwd=self.root, capture_output=True, text=True)
        self.assertEqual(r3.returncode, 1, r3.stderr)
        self.assertIn('sensitive=1', r3.stderr)

        # 5) Invalid --std exits with code 2
        bad_std = subprocess.run([*CLI, '--std', '-bad', str(src)],
                                 cwd=self.root, capture_output=True, text=True)
        self.assertEqual(bad_std.returncode, 2, bad_std.stderr)


if __name__ == '__main__':
    unittest.main(argv=sys.argv[:1])
