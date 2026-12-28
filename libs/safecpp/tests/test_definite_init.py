"""Check all pairs of branch write masks on four independent scalar locations."""

from pathlib import Path
import subprocess
import sys
import tempfile


def cases():
    yield 'struct Inner { int a, b; };'
    yield 'struct Outer { Inner child; };'
    names = ('local', 'x.child.a', 'x.child.b', 'y.child.a')
    for left in range(16):
        for right in range(16):
            yield f'void test_{left}_{right}(bool flag) {{'
            yield '    int local; Outer x, y;'
            for branch, mask in [('if (flag)', left), ('else', right)]:
                yield f'    {branch} {{'
                for bit, name in enumerate(names):
                    if mask & (1 << bit):
                        yield f'        {name} = 1;'
                yield '    }'
            for bit, name in enumerate(names):
                if not (left & right & (1 << bit)):
                    message = f"read before definite initialization of '{name}'"
                    yield '    // expected-warning@+1 {{' + message + '}}'
                yield f'    int value_{bit} = {name};'
            yield '}'


def main(compiler, plugin):
    with tempfile.TemporaryDirectory() as tmp:
        source = Path(tmp) / 'branches.cc'
        source.write_text('\n'.join(cases()) + '\n')
        subprocess.run([
            compiler, '-std=c++23', '-fsyntax-only', '-ferror-limit=0', '-Wno-uninitialized',
            '-Xclang', '-load', '-Xclang', plugin,
            '-Xclang', '-add-plugin', '-Xclang', 'safecpp-uaf-init-gate',
            '-Xclang', '-verify', source,
        ], check=True)


if __name__ == '__main__':
    main(*sys.argv[1:])
