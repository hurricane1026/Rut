"""Exhaust four independent field obligations across a two-way branch."""
from pathlib import Path
import subprocess
import sys
import tempfile


def cases():
    yield '#include "safecpp/complete_reset.h"'
    yield 'using Callback = void (*)(void*);'
    yield 'struct SAFECPP_REUSABLE Entry {'
    yield '    SAFECPP_RESET_CALLBACK(ctx) Callback callback;'
    yield '    SAFECPP_RESET_FIELD void* ctx;'
    yield '    SAFECPP_GENERATION unsigned generation;'
    yield '    SAFECPP_RETIRE_FIELD int resource;'
    yield '    SAFECPP_RETIRES(resource) void release();'
    fields = [('callback = nullptr;', 'reset', 'callback'),
              ('ctx = nullptr;', 'reset', 'ctx'),
              ('++generation;', 'advance', 'generation'),
              ('release();', 'retire', 'resource')]
    for left in range(16):
        for right in range(16):
            yield f'    SAFECPP_ACQUIRE bool acquire_{left}_{right}(bool flag) {{'
            for branch, mask in [('if (flag)', left), ('else', right)]:
                yield f'        {branch} {{'
                for bit, (statement, _, _) in enumerate(fields):
                    if mask & (1 << bit):
                        yield '            ' + statement
                yield '        }'
            checks = []
            for bit, (_, action, name) in enumerate(fields):
                if not (left & right & (1 << bit)):
                    message = f"publication may not {action} field '{name}'"
                    checks.append('expected-warning {{' + message + '}}')
            yield '        return true; // ' + ' '.join(checks)
            yield '    }'
    yield '};'


def main(compiler, plugin, include):
    with tempfile.TemporaryDirectory() as tmp:
        source = Path(tmp) / 'branches.cc'
        source.write_text('\n'.join(cases()) + '\n')
        subprocess.run([
            compiler, '-std=c++23', '-fsyntax-only', '-ferror-limit=0',
            '-DSAFECPP_ANALYZE_RESET', '-I', include,
            '-Xclang', '-load', '-Xclang', plugin,
            '-Xclang', '-add-plugin', '-Xclang', 'safecpp-uaf-reset-gate',
            '-Xclang', '-verify', source,
        ], check=True)


if __name__ == '__main__':
    main(*sys.argv[1:])
