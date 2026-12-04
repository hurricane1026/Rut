import contextlib
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import check_32bit_types as gate
import check_u64_to_i64 as policy


class FixedWidthIntegerGateTest(unittest.TestCase):
    def test_scans_members_aliases_and_disabled_code_but_ignores_literals(self):
        source = b'''struct Example { u32 count; int32_t result; };
#if 0
rut::i32 disabled;
#endif
// u32 in a comment.
/* i32 on
   another line */
auto s = "uint32_t // RUT_32BIT: ABI not a comment";
auto raw = u8R"tag(first
u32 inside a raw string)tag";
auto digit_separator = 1'000; u32 actual;
int u32_count;
#include <some/u32.h>
'''
        self.assertEqual(
            [(line, spelling) for line, _, spelling, _ in gate.type_sites(source)],
            [(1, 'u32'), (1, 'int32_t'), (3, 'i32'), (11, 'u32')],
        )

    def test_only_a_named_alias_with_a_boundary_reason_is_exempt(self):
        source = b'''using WireWord = rut::u32; // RUT_32BIT: PROTOCOL RFC field width.
typedef int32_t KernelResult; // RUT_32BIT: ABI Kernel event layout.
u32 field; // RUT_32BIT: ABI comment does not exempt a field.
using MissingReason = i32; // RUT_32BIT: ABI
using Other = u32; // RUT_32BIT: STYLE existing count.
'''
        self.assertEqual(
            [reason for _, _, _, reason in gate.type_sites(source)],
            ['RUT_32BIT: PROTOCOL RFC field width.', 'RUT_32BIT: ABI Kernel event layout.',
             None, None, None],
        )

    def test_inventory_and_failure_distinguish_legacy_from_changed_uses(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / 'include/example.h'
            path.parent.mkdir()
            path.write_text('u32 legacy_count;\nu32\n    oldName;\n', encoding='utf-8')
            subprocess.run(['git', 'init', '-q', str(root)], check=True)
            subprocess.run(['git', '-C', directory, 'add', '.'], check=True)
            commit = ['git', '-C', directory, '-c', 'user.name=Test',
                      '-c', 'user.email=test@example.com', '-c', 'commit.gpgsign=false',
                      'commit', '-qam']
            subprocess.run([*commit, 'Baseline'], check=True)
            path.write_text(
                'u32 legacy_count;\nu32\n    oldName;\nu32 pre_gate_pr_count;\n',
                encoding='utf-8',
            )
            subprocess.run([*commit, 'Migration snapshot'], check=True)
            path.write_text(
                'u32 legacy_count;\n'
                'u32\n'
                '    responseLength;\n'
                'u32 pre_gate_pr_count;\n'
                'using WireWord = uint32_t; // RUT_32BIT: PROTOCOL Wire field width.\n'
                'struct Entry { i32 new_count; };\n',
                encoding='utf-8',
            )
            inventory = root / 'inventory.jsonl'
            output = io.StringIO()
            args = ['check_32bit_types.py', '--base', 'HEAD^', '--base', 'HEAD',
                    '--inventory', str(inventory)]
            with patch.object(gate, 'ROOT', root), patch.object(policy, 'ROOT', root), \
                 patch.object(sys, 'argv', args), contextlib.redirect_stdout(output):
                self.assertTrue(gate.main())
            self.assertIn('include/example.h:3: use i64 or range_int for responseLength',
                          output.getvalue())
            self.assertIn('include/example.h:6:16', output.getvalue())
            self.assertIn('4 raw 32-bit size declarations in src/include, 2 legacy, 2 rejected',
                          output.getvalue())
            rows = [json.loads(row) for row in inventory.read_text().splitlines()]
            self.assertEqual(
                [row['status'] for row in rows],
                ['legacy', 'rejected', 'legacy', 'boundary', 'rejected'],
            )
            self.assertEqual((rows[1]['size_declaration'], rows[1]['size_declaration_line']),
                             ('responseLength', 3))

    def test_scans_lengths_in_shared_declarations_without_crossing_nested_expressions(self):
        source = b'''u32 flags = 0, /* payload */ payload_len = 2,
    capacity = ns::kInitial, bodyCount;
u32 legacy_len = 0, legacy_only;
void split(u32 flags = 0, i64 length = 1);
u32 result = make_value(0, length), unparsed_size;
auto value = make_value(u32{0}, length);
'''
        line_starts = [0, *(n + 1 for n, ch in enumerate(source) if ch == ord('\n'))]
        found = []
        for line, column, _, _ in gate.type_sites(source):
            found.extend(gate.size_declarations(source, line_starts[line - 1] + column - 1,
                                                line_starts, line))
        self.assertEqual(found, [
            ('payload_len', 1, 1),
            ('capacity', 2, 2),
            ('bodyCount', 2, 2),
            ('legacy_len', 3, 3),
        ])

    def test_differential_gate_rejects_changed_continuation_of_legacy_declaration(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / 'src/example.cc'
            path.parent.mkdir()
            path.write_text('u32 legacy_count = 0,\n    oldName = 0;\n', encoding='utf-8')
            subprocess.run(['git', 'init', '-q', directory], check=True)
            subprocess.run(['git', '-C', directory, 'add', '.'], check=True)
            subprocess.run(
                ['git', '-C', directory, '-c', 'user.name=Test',
                 '-c', 'user.email=test@example.com', '-c', 'commit.gpgsign=false',
                 'commit', '-qm', 'Baseline'], check=True,
            )
            path.write_text('u32 legacy_count = 0,\n    payload_len = 0;\n', encoding='utf-8')
            inventory = root / 'inventory.jsonl'
            output = io.StringIO()
            args = ['check_32bit_types.py', '--base', 'HEAD', '--inventory', str(inventory)]
            with patch.object(gate, 'ROOT', root), patch.object(policy, 'ROOT', root), \
                 patch.object(sys, 'argv', args), contextlib.redirect_stdout(output):
                self.assertTrue(gate.main())
            self.assertIn('src/example.cc:2: use i64 or range_int for payload_len',
                          output.getvalue())
            self.assertEqual(json.loads(inventory.read_text())['size_declarations'], [
                {'name': 'legacy_count', 'line': 1, 'status': 'legacy'},
                {'name': 'payload_len', 'line': 2, 'status': 'rejected'},
            ])

    def test_change_can_touch_type_and_declarator_against_different_bases(self):
        bases = [[range(1, 2)], [range(3, 4)]]
        self.assertTrue(gate.changed_since_each_base(bases, (1, 1), (3, 3)))
        self.assertFalse(gate.changed_since_each_base(bases, (1, 1), (5, 5)))

    def test_strict_size_audit_rejects_legacy_fields_parameters_and_locals(self):
        source = b'''using WireLength = uint32_t; // RUT_32BIT: PROTOCOL 32-bit wire size.
struct Relay { u32 segment_len = 0; };
void consume(rut::i32 /* byte count */ length, u32 cap, u32 HTTPHeaderLen, WireLength wire_len) {
    uint32_t
        value_len = 0;
    u32 count = 0;
    auto wide = i64{0};
    auto raw = u32{0};
    auto description = "u32 string_len;";
}
'''
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / 'include/example.h'
            path.parent.mkdir()
            path.write_bytes(source)
            subprocess.run(['git', 'init', '-q', str(root)], check=True)
            subprocess.run(['git', '-C', directory, 'add', '.'], check=True)
            subprocess.run(
                ['git', '-C', directory, '-c', 'user.name=Test',
                 '-c', 'user.email=test@example.com', '-c', 'commit.gpgsign=false',
                 'commit', '-qm', 'Baseline'],
                check=True,
            )
            inventory = root / 'inventory.jsonl'
            args = ['check_32bit_types.py', '--base', 'HEAD', '--strict-size-declarations',
                    '--inventory', str(inventory)]
            with patch.object(gate, 'ROOT', root), patch.object(policy, 'ROOT', root), \
                 patch.object(sys, 'argv', args), contextlib.redirect_stdout(io.StringIO()):
                self.assertTrue(gate.main())
            rows = [json.loads(row) for row in inventory.read_text().splitlines()]
            self.assertEqual(
                [row['size_declaration'] for row in rows if row['status'] == 'rejected'],
                ['segment_len', 'length', 'cap', 'HTTPHeaderLen', 'value_len', 'count'],
            )
            self.assertEqual([row['status'] for row in rows if row['reason']], ['boundary'])
