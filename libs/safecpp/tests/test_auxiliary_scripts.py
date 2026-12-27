#!/usr/bin/env python3
"""Unit tests for auxiliary safecpp verification scripts and result helpers."""

import json
from pathlib import Path
import sys
import tempfile
import unittest

SCRIPTS_DIR = Path(__file__).resolve().parents[1] / 'scripts'
sys.path.insert(0, str(SCRIPTS_DIR))

import check_32bit_types
import check_ast_gates
import check_runtime_arithmetic
import check_uaf_inventory
import safecpp_results


class TestAuxiliaryScripts(unittest.TestCase):
    def test_check_32bit_types_sites_and_size_declarations(self):
        src = (
            b'using ProtoLen = uint32_t; // SAFECPP_32BIT: PROTOCOL wire length\n'
            b'using AbiId = u32; // RUT_32BIT: ABI handle\n'
            b'void bad(uint32_t byte_len, u32 maxCapacity, int32_t ok_val);\n'
            b'const char* s = "uint32_t in string";\n'
            b'// u32 in comment\n'
        )
        sites = check_32bit_types.type_sites(src)
        # String literals and comments must be ignored; only real code tokens remain.
        self.assertEqual([(l, sp, r is not None) for l, _, sp, r in sites], [
            (1, 'uint32_t', True),
            (2, 'u32', True),
            (3, 'uint32_t', False),
            (3, 'u32', False),
            (3, 'int32_t', False),
        ])
        line_starts = [0, *(m.end() for m in check_32bit_types.re.finditer(rb'\n', src))]
        l3_start = line_starts[2]
        # Verify size declarator recognition on both snake_case and camelCase.
        off_len = src.index(b'uint32_t byte_len', l3_start)
        sizes_1 = list(check_32bit_types.size_declarations(src, off_len, line_starts, 3))
        self.assertEqual([n for n, _, _ in sizes_1], ['byte_len'])

        off_cap = src.index(b'u32 maxCapacity', l3_start)
        sizes_2 = list(check_32bit_types.size_declarations(src, off_cap, line_starts, 3))
        self.assertEqual([n for n, _, _ in sizes_2], ['maxCapacity'])

        off_ok = src.index(b'int32_t ok_val', l3_start)
        sizes_3 = list(check_32bit_types.size_declarations(src, off_ok, line_starts, 3))
        self.assertEqual(sizes_3, [])

    def test_check_32bit_types_changed_spans_and_scope(self):
        ranges = [[range(10, 15)]]
        self.assertTrue(check_32bit_types.changed_since_each_base(ranges, (12, 12)))
        self.assertFalse(check_32bit_types.changed_since_each_base(ranges, (15, 16)))
        self.assertFalse(check_32bit_types.changed_since_each_base(ranges, (1, 9)))
        self.assertFalse(check_32bit_types.in_scope(check_ast_gates.ROOT / 'third_party/foo.cc'))
        self.assertFalse(check_32bit_types.in_scope(check_ast_gates.ROOT / 'clang/fixtures/foo.cc'))
        self.assertTrue(check_32bit_types.in_scope(check_ast_gates.ROOT / 'include/safecpp/foo.h'))

    def test_check_uaf_inventory_accepts_empty_and_rejects_violations(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for filename in check_uaf_inventory.REPORTS.values():
                (root / filename).write_text('')
            inv = check_uaf_inventory.inventory(root)
            check_uaf_inventory.validate(inv)
            self.assertEqual(inv, {k: {} for k in check_uaf_inventory.REPORTS})

            # Non-empty baseline exception must fail validation.
            bad_inv = dict(inv)
            bad_inv['cfg'] = {'src/runtime/foo.cc': 1}
            with self.assertRaises(ValueError):
                check_uaf_inventory.validate(bad_inv)

            # Rejected finding inside report JSONL must fail inventory parsing.
            (root / 'uaf-cfg-findings.jsonl').write_text(
                json.dumps({'path': 'a.cc', 'rejected': True}) + '\n')
            with self.assertRaises(ValueError):
                check_uaf_inventory.inventory(root)

            # Missing section must fail validation.
            with self.assertRaises(ValueError):
                check_uaf_inventory.validate({'pointer': {}})

    def test_check_runtime_arithmetic_query_builders(self):
        scope = 'isExpansionInMainFile()'
        ineffective, late_bound, signed, inventory = check_runtime_arithmetic.queries(scope)
        for q in (ineffective, late_bound, signed, inventory):
            self.assertIn(scope, q)
        self.assertIn('isUnsignedInteger()', ineffective)
        self.assertIn('isSignedInteger()', signed)
        ua = check_runtime_arithmetic.unsigned_add_sub(scope)
        self.assertIn(scope, ua)
        self.assertIn('cxxOperatorCallExpr', ua)
        self.assertIsNone(check_runtime_arithmetic.paired_checker('nonexistent-tool-xyz'))

    def test_safecpp_results_findings_and_atomic_write(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / 'nested' / 'out.json'
            safecpp_results.write_atomic(target, b'{"ok":true}')
            self.assertEqual(target.read_bytes(), b'{"ok":true}')

            res = safecpp_results.Result(
                cwd=root,
                source=root / 'sample.cc',
                lines=[
                    "sample.cc:10:5: warning: read before definite initialization of 'x'",
                    "sample.cc:12:3: warning: [reset] publication may not reset field 'a'",
                    "sample.cc:15:3: warning: [lifetime] bytewise copy of non-trivially-copyable",
                    "sample.cc:20:3: warning: [shard] shard-local object 's' cannot have shared global or static storage",
                    "sample.cc:25:3: warning: [sensitive] unredacted sensitive value passed to log sink",
                    "sample.cc:30:1: warning: unrelated clang warning [-Wunused-variable]",
                ],
                counts={'init': 1, 'reset': 1, 'lifetime': 1, 'shard': 1, 'sensitive': 1},
                returncode=0,
            )
            parsed = safecpp_results.findings(res)
            rules = [item[0] for item in parsed]
            self.assertEqual(rules, ['init', 'reset', 'lifetime', 'shard', 'sensitive'])
            self.assertTrue(res.failed)

    def test_check_ast_gates_message_registry(self):
        self.assertGreater(len(check_ast_gates.MESSAGES), 20)
        for gate_msg in (
            check_ast_gates.UAF_HEAP_NEW_DELETE_MESSAGE,
            check_ast_gates.UAF_CFG_ALIAS_MESSAGE,
            check_ast_gates.UAF_VOID_PTR_MESSAGE,
            check_ast_gates.UAF_RAW_SLICE_ALLOC_MESSAGE,
        ):
            self.assertIn(gate_msg, check_ast_gates.UAF_MESSAGE_GATE)


if __name__ == '__main__':
    unittest.main()
