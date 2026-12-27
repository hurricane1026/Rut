"""Check CFG interval joins against an independent four-byte bitmap oracle."""

from pathlib import Path
import subprocess
import sys
import tempfile


def generate():
    yield '#include "safecpp/initialized_memory.h"'
    yield '#include <span>'
    yield 'void emit(const char* data SAFECPP_READS, int count);'
    for left in range(16):
        for right in range(16):
            yield f'void test_{left}_{right}(bool flag) {{'
            yield '    SAFECPP_TRACK_INIT char buf[4];'
            for branch, mask in [('if (flag)', left), ('else', right)]:
                yield f'    {branch} {{'
                for i in range(4):
                    if mask & (1 << i):
                        yield f'        buf[{i}] = 1;'
                yield '    }'
            yield '    std::span view{buf};'
            for start in range(5):
                for end in range(start, 5):
                    needed = ((1 << (end - start)) - 1) << start
                    if left & right & needed != needed:
                        yield '    // expected-warning@+1 {{read of byte range not initialized}}'
                    yield f'    emit(view.subspan({start}).data(), {end - start});'
            yield '}'


def main(compiler, plugin, include):
    with tempfile.TemporaryDirectory() as tmp:
        source = Path(tmp) / 'intervals.cc'
        source.write_text('\n'.join(generate()) + '\n')
        subprocess.run([
            compiler, '-std=c++23', '-fsyntax-only', '-ferror-limit=0',
            '-I', include, '-DSAFECPP_ANALYZE_INIT', '-Xclang', '-load', '-Xclang', plugin,
            '-Xclang', '-add-plugin', '-Xclang', 'safecpp-uaf-cfg-gate',
            '-Xclang', '-verify', source,
        ], check=True)


if __name__ == '__main__':
    main(*sys.argv[1:])
