"""Exercise ordinary C++ idioms through the installed safecpp check launcher.

Each pair changes a valid example into one with an unwritten byte. A rejection
for unsupported syntax is recorded separately from a missing-write diagnostic.
"""
from pathlib import Path
import subprocess
import sys
import tempfile

HEADER = """#include "safecpp/initialized_memory.h"
using Byte = unsigned char;
void emit(const Byte* data SAFECPP_READS, unsigned count);
void text(const char* data SAFECPP_READS, unsigned count);
"""

# Name, declarations, working function body, original fragment, replacement.
CASES = [
    ('pixel_rgba', '', '''
    SAFECPP_TRACK_INIT Byte pixel[4];
    pixel[0] = x;
    pixel[1] = y;
    pixel[2] = 0;
    pixel[3] = 255;
    emit(pixel, sizeof pixel);
    ''', 'pixel[2] = 0;', ''),
    ('sensor_sample', '', '''
    SAFECPP_TRACK_INIT Byte sample[2];
    sample[0] = x;
    if (flag) sample[1] = y;
    else sample[1] = 0;
    emit(sample, 2);
    ''', 'else sample[1] = 0;', ''),
    ('file_magic', '', '''
    SAFECPP_TRACK_INIT char magic[8];
    magic[0] = 'P';
    magic[1] = '6';
    text(magic, 2);
    ''', 'magic, 2', 'magic, 3'),
    ('audio_channels', '', '''
    SAFECPP_TRACK_INIT Byte frame[2];
    frame[0] = x;
    if (!flag) return;
    frame[1] = y;
    emit(frame, 2);
    ''', 'if (!flag) return;', 'if (!flag) emit(frame, 2);'),
    ('sparse_registers', '', '''
    SAFECPP_TRACK_INIT Byte registers[16];
    registers[15] = x;
    registers[0] = registers[15];
    emit(registers, 1);
    ''', '= registers[15]', '= registers[14]'),
    ('binary_tag', '', '''
    SAFECPP_TRACK_INIT Byte record[8];
    switch (x) {
        case 0: record[0] = 1; break;
        case 1: record[0] = 2; break;
        default: return;
    }
    emit(record, 1);
    ''', 'default: return;', 'default: break;'),
    ('sample_loop', '', '''
    SAFECPP_TRACK_INIT Byte sample[1];
    do { sample[0] = x; } while (false);
    emit(sample, 1);
    ''', 'do { sample[0] = x; } while (false);', 'while (flag) { sample[0] = x; break; }'),
    ('template_codec', '''
    template<unsigned N> void pack(Byte value) {
        SAFECPP_TRACK_INIT Byte tag[N];
        tag[0] = value;
        emit(tag, 1);
    }
    ''', 'pack<2>(x);', 'tag, 1', 'tag, 2'),
    ('macro_encoder', '#define PUT(dst, i, v) ((dst)[i] = (v))', '''
    SAFECPP_TRACK_INIT Byte color[2];
    PUT(color, 0, x);
    PUT(color, 1, y);
    emit(color, 2);
    ''', 'PUT(color, 1, y);', ''),
    ('fixed_loop', '', '''
    SAFECPP_TRACK_INIT Byte row[8];
    for (int i = 0; i < 8; ++i) row[i] = x;
    emit(row, 8);
    ''', 'i < 8', 'i < 7'),
    ('variable_length', '', '''
    SAFECPP_TRACK_INIT Byte row[256];
    for (unsigned i = 0; i < x; ++i) row[i] = y;
    emit(row, x);
    ''', 'row, x', 'row, x + 1'),
    ('memcpy', '#include <cstring>', '''
    SAFECPP_TRACK_INIT char name[16];
    std::memcpy(name, "data", 4);
    text(name, 4);
    ''', '"data", 4', '"data", 3'),
    ('memset', '#include <cstring>', '''
    SAFECPP_TRACK_INIT Byte block[32];
    std::memset(block, 0, sizeof block);
    emit(block, 32);
    ''', '0, sizeof block', '0, 31'),
    ('std_copy', '#include <algorithm>', '''
    SAFECPP_TRACK_INIT Byte dst[4];
    const Byte src[4] = {1, 2, 3, 4};
    std::copy_n(src, 4, dst);
    emit(dst, 4);
    ''', 'src, 4', 'src, 3'),
    ('std_array', '#include <array>', '''
    SAFECPP_TRACK_INIT std::array<Byte, 2> key;
    key[0] = x;
    key[1] = y;
    emit(key.data(), 2);
    ''', 'key[1] = y;', ''),
    ('std_span', '#include <span>', '''
    SAFECPP_TRACK_INIT Byte payload[2];
    payload[0] = x;
    payload[1] = y;
    std::span<const Byte> view(payload);
    emit(view.data(), view.size());
    ''', 'payload[1] = y;', ''),
    ('file_read', '#include <cstdio>', '''
    SAFECPP_TRACK_INIT Byte header[8];
    auto n = std::fread(header, 1, sizeof header, stdin);
    if (n == 0) return;
    emit(header, n);
    ''', 'header, n', 'header, sizeof header'),
    ('format_text', '#include <cstdio>', '''
    SAFECPP_TRACK_INIT char buf[16];
    int n = std::snprintf(buf, sizeof buf, "%d", int(x));
    if (n < 0 || n >= 16) return;
    text(buf, n);
    ''', 'buf, n', 'buf, sizeof buf'),
    ('offset_slice', '#include <span>', '''
    SAFECPP_TRACK_INIT Byte record[8];
    record[4] = x;
    record[5] = y;
    auto field = std::span{record}.subspan<4, 2>();
    emit(field.data(), field.size());
    ''', 'subspan<4, 2>', 'subspan<3, 2>'),
    ('output_helper', 'void fill(Byte* dst) { dst[0] = 1; dst[1] = 2; }', '''
    SAFECPP_TRACK_INIT Byte msg[2];
    fill(msg);
    emit(msg, 2);
    ''', 'dst[1] = 2;', ''),
    ('correlated_branches', '', '''
    SAFECPP_TRACK_INIT Byte value[2];
    value[0] = x;
    if (flag) value[1] = y;
    if (flag) emit(value, 2);
    ''', 'if (flag) emit', 'if (!flag) emit'),
    ('aggregate', '', '''
    SAFECPP_TRACK_INIT Byte value[2] = {x, y};
    emit(value, 2);
    ''', '= {x, y}', ''),
    ('two_buffers', '', '''
    SAFECPP_TRACK_INIT Byte src[2];
    SAFECPP_TRACK_INIT Byte dst[2];
    src[0] = x;
    src[1] = y;
    dst[0] = src[1];
    dst[1] = src[0];
    emit(dst, 2);
    ''', 'src[1] = y;', ''),
    ('loop_local', '', '''
    for (int i = 0; i < 2; ++i) {
        SAFECPP_TRACK_INIT Byte item[2];
        item[0] = x;
        item[1] = y;
        emit(item, 2);
    }
    ''', 'item[1] = y;', 'if (i == 0) item[1] = y;'),
]

# Separate questions beyond definite assignment in a single array lifetime.
# Reuse preserves previous writes until the caller explicitly starts a new record.
BOUNDARIES = [
    ('reuse', '', '''
    SAFECPP_TRACK_INIT Byte scratch[2];
    scratch[0] = x;
    scratch[1] = y;
    emit(scratch, 2);
    scratch[0] = y;
    scratch[1] = x;
    emit(scratch, 2);
    ''', 'scratch[1] = x;', ''),
    ('marked_reuse', '', '''
    SAFECPP_TRACK_INIT Byte scratch[2];
    scratch[0] = x;
    scratch[1] = y;
    emit(scratch, 2);
    SAFECPP_RESET_INIT(scratch);
    scratch[0] = y;
    scratch[1] = x;
    emit(scratch, 2);
    ''', 'scratch[1] = x;', ''),
    ('scalar_source', '', '''
    Byte value;
    value = x;
    SAFECPP_TRACK_INIT Byte dst[1];
    dst[0] = value;
    emit(dst, 1);
    ''', 'value = x;', ''),
    ('member_storage', '''
    struct Message {
        SAFECPP_TRACK_INIT Byte payload[2];
    };
    ''', '''
    Message message;
    message.payload[0] = x;
    message.payload[1] = y;
    emit(message.payload, 2);
    ''', 'message.payload[1] = y;', ''),
]

def check(cli, source):
    result = subprocess.run([*cli, '--checks', 'cfg', source], capture_output=True, text=True)
    log = result.stderr
    if result.returncode == 0:
        return 'pass'
    if result.returncode != 1 or 'error:' in log or 'cfg=' not in log:
        raise RuntimeError(log)
    if any(reason in log for reason in ('cannot prove access', 'requires a local byte',
                                        'requires a constant initializer', 'cannot locate tracked')):
        return 'unsupported'
    if 'read of byte range not initialized on every path' in log:
        return 'unwritten'
    raise RuntimeError(log)


def exercise(cli, root, case):
    name, extra, body, old, new = case
    source = root / (name + '.cc')
    valid = HEADER + extra + '\nvoid example(Byte x, Byte y, bool flag) {\n' + body + '\n}\n'
    if valid.count(old) != 1:
        raise ValueError(f'{name}: expected exactly one edit location')
    source.write_text(valid)
    good = check(cli, source)
    source.write_text(valid.replace(old, new))
    bad = check(cli, source)
    print(name, good, bad, flush=True)
    return good, bad


def main(cli):
    failures = []
    distinguished = 0
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        print('case valid missing-write')
        for case in CASES:
            good, bad = exercise(cli, root, case)
            if (good, bad) == ('pass', 'unwritten'):
                distinguished += 1
            else:
                failures.append(case[0])
        print(f'{distinguished}/{len(CASES)} pairs distinguished')
        print('boundary cases')
        for case in BOUNDARIES:
            expected = 'pass' if case[0] == 'reuse' else 'unwritten'
            if exercise(cli, root, case) != ('pass', expected):
                failures.append(case[0])
    if failures:
        raise SystemExit('Unexpected results for ' + ', '.join(failures))


if __name__ == '__main__':
    main(sys.argv[1:])
