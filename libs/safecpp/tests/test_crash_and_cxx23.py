#!/usr/bin/env python3
"""Crash-safety (RecoveryExpr, malformed ASTs, incomplete types, deep nesting)
and C++23 syntax regression tests for safecpp across LLVM upgrades."""

from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

CLI = sys.argv[1:] if __name__ == '__main__' else []

CRASH_MARKERS = (
    'PLEASE submit a bug report',
    'Stack dump:',
    'Assertion `',
    'Segmentation fault',
    'AddressSanitizer',
    'UndefinedBehaviorSanitizer',
)


@unittest.skipUnless(CLI, 'requires the built plugin and launcher supplied by CTest')
class CrashSafetyAndCxx23(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)

    def run_cli_raw(self, *args):
        res = subprocess.run([*CLI, *args], cwd=self.root, capture_output=True, text=True)
        self.assertGreaterEqual(res.returncode, 0, f'process killed by signal {-res.returncode}:\n{res.stderr}')
        self.assertLess(res.returncode, 128, f'process terminated abnormally ({res.returncode}):\n{res.stderr}')
        for marker in CRASH_MARKERS:
            self.assertNotIn(marker, res.stderr, f'crash marker {marker!r} found:\n{res.stderr}')
        return res

    def test_recovery_and_malformed_inputs_never_crash(self):
        cases = {
            'recovery_calls.cc': '''
#include "safecpp/linear_type.h"
#include "safecpp/complete_reset.h"
#include "safecpp/sensitive_context.h"
struct SAFECPP_SLOT S { SAFECPP_VIEW const char* v() const; SAFECPP_INVALIDATES void r(); };
SAFECPP_LOG_SINK void log_fn(const char*);
void broken_calls(S& s, const char* tok SAFECPP_SENSITIVE) {
    auto p = s.v();
    unknown_func(p, tok, 1 + );
    s.r();
    log_fn(unknown_var + tok);
    auto lam = [tok, unknown_cap] { return missing_call(tok); };
    lam(1, 2, 3);
}
''',
            'incomplete_types.cc': '''
#include "safecpp/linear_type.h"
#include "safecpp/complete_reset.h"
#include "safecpp/shard_affinity.h"
#include "safecpp/sensitive_context.h"
struct Fwd;
struct SAFECPP_SHARD_MESSAGE BadFwdMsg { Fwd missing; };
struct SAFECPP_SHARD_LOCAL FwdLocal;
static FwdLocal bad_global_fwd;
struct SAFECPP_REUSABLE BadResetFwd {
    SAFECPP_RESET_FIELD Fwd field;
    SAFECPP_ACQUIRE bool acquire() { field = unknown_val; return true; }
};
void broken_memcpy(Fwd* a, Fwd* b) { __builtin_memcpy(a, b, sizeof(Fwd)); }
''',
            'broken_templates.cc': '''
#include "safecpp/linear_type.h"
#include "safecpp/sensitive_context.h"
template <typename T>
struct SAFECPP_SLOT Box {
    SAFECPP_VIEW const T* data() const;
    SAFECPP_INVALIDATES void reset();
    void broken_method() {
        auto x = T::nonexistent_member(
    }
};
template <typename T>
int dependent_fn(T a) {
    int uninit;
    if constexpr (sizeof(T) > 0) { uninit = a.missing(); }
    return uninit;
}
''',
            'broken_try_and_init.cc': '''
struct BadGuard {
    BadGuard() noexcept = default;
    ~BadGuard() { missing_cleanup(); }
};
struct BrokenFuncTry {
    BadGuard g;
    BrokenFuncTry() try : g(), missing_base(1) {
        throw unknown_exc;
    } catch (...) {
        missing_handler();
    }
};
''',
            'deep_nesting_and_low_level.cc': (
                '#include "safecpp/sensitive_context.h"\n'
                'SAFECPP_LOG_SINK void sink(int);\n'
                'int deep(int x, bool f) {\n'
                '    int y = ' + '(' * 80 + 'x' + ')' * 80 + ';\n'
                '    if (f) goto lbl;\n'
                '    __asm__ volatile("" : "+r"(y) : : "memory");\n'
                'lbl:\n'
                '    void* targets[] = {&&lbl};\n'
                '    if (!f && y == 999999) goto *targets[0];\n'
                '    sink(y);\n'
                '    return y;\n'
                '}\n'
            ),
            'uninstantiated_dependent_clean.cc': '''
#include "safecpp/linear_type.h"
#include "safecpp/complete_reset.h"
#include "safecpp/shard_affinity.h"
#include "safecpp/sensitive_context.h"
template <typename T>
struct SAFECPP_SHARD_MESSAGE DepMsg { T value; };
template <typename T>
void dep_helper(T& x) {
    if constexpr (sizeof(T) > 4) {
        auto y = x;
        (void)y;
    }
}
''',
        }
        for filename, content in cases.items():
            with self.subTest(case=filename):
                path = self.root / filename
                path.write_text(content)
                res = self.run_cli_raw(path)
                if filename in ('deep_nesting_and_low_level.cc', 'uninstantiated_dependent_clean.cc'):
                    self.assertEqual(res.returncode, 0, res.stderr)
                else:
                    # Must report clang compile failure cleanly without crashing.
                    self.assertEqual(res.returncode, 1, res.stderr)

    def test_cxx23_new_syntax_matrix(self):
        src = self.root / 'cxx23_syntax.cc'
        src.write_text('''
#include "safecpp/linear_type.h"
#include "safecpp/sensitive_context.h"
#include "safecpp/object_lifetime.h"

extern "C" void* memcpy(void*, const void*, unsigned long);

SAFECPP_LOG_SINK void sink_log(const char*);
SAFECPP_REDACTED const char* redact_str(const char*);

struct StaticCallable {
    static const char* operator()(const char* s) noexcept { return s; }
};

struct MultiDimGrid {
    int cells[4]{1, 2, 3, 4};
    int operator[](int r, int c) const noexcept { return cells[r * 2 + c]; }
};

struct DeducingThisHolder {
    const char* value = nullptr;
    const char* get(this const DeducingThisHolder& self) noexcept { return self.value; }
};

struct NonTrivial {
    int x = 0;
    ~NonTrivial() {}
};

constexpr int consteval_branch_helper(int v) {
    if consteval {
        return v + 1;
    } else {
        return v + 2;
    }
}

int test_cxx23_clean(const char* token SAFECPP_SENSITIVE, const char* pub) {
    // 1. static operator()
    StaticCallable fn;
    sink_log(fn(pub));
    sink_log(redact_str(fn(token)));

    // 2. auto(x) decay-copy (C++23)
    auto pub_copy = auto(pub);
    sink_log(pub_copy);
    auto tok_copy = auto(token);
    sink_log(redact_str(tok_copy));

    // 3. explicit-object parameter (deducing this) + recursive lambda
    DeducingThisHolder holder{pub};
    sink_log(holder.get());
    auto fact = [](this auto&& self, int n) -> int {
        return n <= 1 ? 1 : n * self(n - 1);
    };
    int f4 = fact(4);

    // 4. multidimensional subscript operator
    MultiDimGrid grid;
    int cell = grid[1, 1];

    // 5. if consteval / if !consteval + __builtin_bit_cast
    constexpr int ce = consteval_branch_helper(5);
    int rt = consteval_branch_helper(cell);
    float flt = 1.0f;
    safecpp::u32 bits = __builtin_bit_cast(safecpp::u32, flt);

    // 6. if consteval discards runtime lifetime check on compile-time-only branch
    NonTrivial nt_a, nt_b;
    if consteval {
        memcpy(&nt_a, &nt_b, sizeof(NonTrivial));
    }

#ifdef BAD_AUTO_DECAY_LEAK
    auto leaked = auto(token);
    sink_log(leaked);
#endif
#ifdef BAD_STATIC_CALL_LEAK
    sink_log(fn(token));
#endif
#ifdef BAD_DEDUCING_THIS_LEAK
    DeducingThisHolder secret_holder{token};
    sink_log(secret_holder.get());
#endif
#ifdef BAD_NOT_CONSTEVAL_LIFETIME
    if !consteval {
        memcpy(&nt_a, &nt_b, sizeof(NonTrivial));
    }
#endif
    return f4 + cell + ce + rt + static_cast<int>(bits & 1u);
}
''')
        # Clean run must pass all default gates under C++23.
        clean = self.run_cli_raw(src, '--', '-std=c++23')
        self.assertEqual(clean.returncode, 0, clean.stderr)

        for macro, expected in [
            ('BAD_AUTO_DECAY_LEAK', 'unredacted sensitive value'),
            ('BAD_STATIC_CALL_LEAK', 'unredacted sensitive value'),
            ('BAD_DEDUCING_THIS_LEAK', 'unredacted sensitive value'),
            ('BAD_NOT_CONSTEVAL_LIFETIME', 'bytewise copy of non-trivially-copyable'),
        ]:
            with self.subTest(macro=macro):
                bad = self.run_cli_raw(src, '--', '-std=c++23', f'-D{macro}')
                self.assertEqual(bad.returncode, 1, bad.stderr)
                self.assertIn(expected, bad.stderr)


if __name__ == '__main__':
    unittest.main(argv=sys.argv[:1])
