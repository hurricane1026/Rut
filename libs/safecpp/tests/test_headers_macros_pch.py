#!/usr/bin/env python3
"""Verify cross-header diagnostics, -isystem isolation, macro expansion
locations, cross-file contracts, and Precompiled Header (-include-pch) support."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

CLI = sys.argv[1:] if __name__ == '__main__' else []
COMPILER = sys.argv[1] if len(sys.argv) > 1 else ''


HEADER_VIOLATIONS = r'''#pragma once
#include "safecpp/linear_type.h"
#include "safecpp/complete_reset.h"
#include "safecpp/cstring_view.h"
#include "safecpp/shard_affinity.h"
#include "safecpp/sensitive_context.h"

extern "C" void* memcpy(void*, const void*, unsigned long);
extern "C" unsigned long strlen(const char*);
namespace rut { struct SlicePool { void alloc(); }; }

struct SAFECPP_SLOT HdrCell {
    SAFECPP_VIEW const char* read() const;
    SAFECPP_INVALIDATES void reset();
};

inline char hdr_cfg_bad(HdrCell& c) {
    const char* p = c.read();
    c.reset();
    return *p;
}

#ifdef INCLUDE_BORROW_CONTRACT
inline void hdr_borrow_bad(const char* p SAFECPP_ASYNC_RETAINED);
inline void hdr_borrow_call() {
    char stack_buf[4]{};
    hdr_borrow_bad(stack_buf);
}
#endif

struct HdrRawPtr { void* raw; };

inline void hdr_heap_bad(int* p) { delete p; }

inline void hdr_alloc_bad(rut::SlicePool& pool) { pool.alloc(); }

inline int hdr_init_bad(bool f) {
    int v;
    if (f) v = 1;
    return v;
}

struct SAFECPP_REUSABLE HdrResetBad {
    SAFECPP_RESET_FIELD int size;
    SAFECPP_ACQUIRE bool acquire() { return true; }
};

struct HdrNonTrivial { int x; ~HdrNonTrivial() {} };
inline void hdr_lifetime_bad(HdrNonTrivial& a, HdrNonTrivial& b) {
    memcpy(&a, &b, sizeof(HdrNonTrivial));
}

struct SAFECPP_SHARD_LOCAL HdrLocal { int x; };
static HdrLocal hdr_bad_static_local;

SAFECPP_LOG_SINK void hdr_log_sink(const char*);
inline void hdr_sensitive_bad(const char* tok SAFECPP_SENSITIVE) {
    hdr_log_sink(tok);
}

inline unsigned long hdr_cstring_bad(const char* raw SAFECPP_NON_NUL_BYTES) {
    return strlen(raw);
}
'''


@unittest.skipUnless(len(sys.argv) >= 4, 'requires <clang++> <safecpp> check')
class HeadersMacrosAndPch(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.clang = sys.argv[1]
        cls.cli = sys.argv[2:]

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)

    def run_cli(self, expected_status, *args):
        res = subprocess.run([*self.cli, *args], cwd=self.root, capture_output=True, text=True)
        self.assertEqual(res.returncode, expected_status,
                         f'expected rc={expected_status}, got {res.returncode}\nSTDERR:\n{res.stderr}')
        return res.stderr

    def test_system_header_vs_user_header_isolation(self):
        sys_dir = self.root / 'sysinc'
        usr_dir = self.root / 'usrinc'
        sys_dir.mkdir()
        usr_dir.mkdir()
        (sys_dir / 'viol.h').write_text(HEADER_VIOLATIONS)
        (usr_dir / 'viol.h').write_text(HEADER_VIOLATIONS)

        tu = self.root / 'main.cc'
        tu.write_text('#include "viol.h"\nint ok() { return 0; }\n')

        # 1. Under -isystem: system header violations must be completely suppressed.
        sys_sarif = self.root / 'sys.sarif'
        self.run_cli(0, '--sarif', sys_sarif, tu, '--', '-isystem', str(sys_dir))
        self.assertEqual(json.loads(sys_sarif.read_text())['runs'][0]['results'], [])

        # 2. Under -I: user header violations must fire every gate and point SARIF URI to viol.h.
        usr_sarif = self.root / 'usr.sarif'
        self.run_cli(1, '--sarif', usr_sarif, tu, '--', '-I', str(usr_dir), '-DINCLUDE_BORROW_CONTRACT')
        results = json.loads(usr_sarif.read_text())['runs'][0]['results']
        expected_rules = {
            'safecpp/cfg', 'safecpp/borrow', 'safecpp/pointer',
            'safecpp/heap', 'safecpp/allocator', 'safecpp/init',
            'safecpp/reset', 'safecpp/lifetime', 'safecpp/shard',
            'safecpp/sensitive', 'safecpp/cstring',
        }
        seen_rules = {r['ruleId'] for r in results}
        self.assertEqual(seen_rules, expected_rules, f'missing={expected_rules - seen_rules}')
        for r in results:
            uri = r['locations'][0]['physicalLocation']['artifactLocation']['uri']
            self.assertTrue(uri.endswith('viol.h'), f'expected viol.h URI for {r["ruleId"]}, got {uri}')

    def test_macro_expansion_and_cross_file_contracts(self):
        inc = self.root / 'inc'
        inc.mkdir()
        (inc / 'contracts.h').write_text(r'''#pragma once
#include "safecpp/linear_type.h"
#include "safecpp/sensitive_context.h"

struct SAFECPP_SLOT SAFECPP_OWNER_KIND(Session) SessionBuf {
    SAFECPP_VIEW_REGION(head) const char* head() const;
    SAFECPP_VIEW_REGION(tail) const char* tail() const;
    SAFECPP_INVALIDATES_REGION(head) void drop_head();
};

void retain_async(const char* data SAFECPP_ASYNC_RETAINED);
void borrow_sync(const char* data SAFECPP_NOESCAPE);
SAFECPP_MAY_REENTER(Session) void pump_session();
SAFECPP_LOG_SINK void emit_audit(const char*);
SAFECPP_REDACTED const char* redact_audit(const char*);

#define LOG_THROUGH_MACRO(val) emit_audit(val)
#define READ_AFTER_DROP(buf) ([&]() { const char* h = (buf).head(); (buf).drop_head(); return *h; }())
''')
        src = self.root / 'impl.cc'
        src.write_text(r'''#include "contracts.h"

void retain_async(const char*) {}
void borrow_sync(const char* data SAFECPP_NOESCAPE) { (void)data; }

char use_clean(SessionBuf& s, const char* tok SAFECPP_SENSITIVE, const char* pub) {
    char local[4]{};
    borrow_sync(local);
    const char* t = s.tail();
    s.drop_head();
    LOG_THROUGH_MACRO(pub);
    LOG_THROUGH_MACRO(redact_audit(tok));
    return *t;
}

#ifdef BAD_MACRO_SENSITIVE
void bad_macro_log(const char* tok SAFECPP_SENSITIVE) {
    LOG_THROUGH_MACRO(tok);
}
#endif

#ifdef BAD_MACRO_CFG
char bad_macro_uaf(SessionBuf& s) {
    return READ_AFTER_DROP(s);
}
#endif

#ifdef BAD_CROSS_FILE_RETAIN
void bad_retain() {
    char local[4]{};
    retain_async(local);
}
#endif
''')
        self.run_cli(0, src, '--', '-I', str(inc))

        for macro, rule in [
            ('BAD_MACRO_SENSITIVE', 'safecpp/sensitive'),
            ('BAD_MACRO_CFG', 'safecpp/cfg'),
            ('BAD_CROSS_FILE_RETAIN', 'safecpp/borrow'),
        ]:
            with self.subTest(macro=macro):
                report = self.root / f'{macro}.sarif'
                self.run_cli(1, '--sarif', report, src, '--', '-I', str(inc), f'-D{macro}')
                results = json.loads(report.read_text())['runs'][0]['results']
                self.assertTrue(any(r['ruleId'] == rule for r in results), results)
                for r in results:
                    uri = r['locations'][0]['physicalLocation']['artifactLocation']['uri']
                    self.assertTrue(uri.endswith('impl.cc'), f'expected expansion loc in impl.cc, got {uri}')

    def test_precompiled_header_pch(self):
        repo_include = Path(__file__).resolve().parents[1] / 'include'
        hdr = self.root / 'prefix.h'
        pch = self.root / 'prefix.h.pch'
        hdr.write_text(r'''#pragma once
#include "safecpp/linear_type.h"
#include "safecpp/sensitive_context.h"
#include "safecpp/shard_affinity.h"

struct SAFECPP_SLOT PchSlot {
    SAFECPP_VIEW const char* view() const;
    SAFECPP_INVALIDATES void clear();
};
SAFECPP_LOG_SINK void pch_log(const char*);
SAFECPP_REDACTED const char* pch_redact(const char*);
''')
        # Precompile header with the exact same Clang binary used by the plugin.
        build_pch = subprocess.run(
            [self.clang, '-std=c++23', '-x', 'c++-header', f'-I{repo_include}',
             str(hdr), '-o', str(pch)],
            cwd=self.root, capture_output=True, text=True,
        )
        self.assertEqual(build_pch.returncode, 0, build_pch.stderr)

        src = self.root / 'pch_user.cc'
        src.write_text(r'''
char run(PchSlot& s, const char* tok SAFECPP_SENSITIVE) {
    const char* p = s.view();
#ifdef BAD_PCH_CFG
    s.clear();
#endif
#ifdef BAD_PCH_SENSITIVE
    pch_log(tok);
#else
    pch_log(pch_redact(tok));
#endif
    return *p;
}
''')
        self.run_cli(0, src, '--', '-include-pch', str(pch))
        out_cfg = self.run_cli(1, src, '--', '-include-pch', str(pch), '-DBAD_PCH_CFG')
        self.assertIn('after owning lease/slot', out_cfg)
        out_sens = self.run_cli(1, src, '--', '-include-pch', str(pch), '-DBAD_PCH_SENSITIVE')
        self.assertIn('unredacted sensitive value', out_sens)


if __name__ == '__main__':
    unittest.main(argv=sys.argv[:1])
