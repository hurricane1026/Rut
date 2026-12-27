#!/usr/bin/env python3
"""Verify all freestanding safecpp headers compile with -ffreestanding and emit
zero C++ stdlib, heap allocation, exception, or RTTI undefined symbols."""

from pathlib import Path
import shutil
import subprocess
import sys
import tempfile


FORBIDDEN_PREFIXES = (
    '_Znw', '_Zna', '_Zdl', '_Zda',  # operator new / delete
    '__cxa_', '_Unwind_', '_ZTI', '_ZTS', '_ZTVN10__cxxabiv1',  # EH / RTTI
    '_ZSt', '_ZNSt',  # libstdc++ / std::
)
FORBIDDEN_EXACT = {
    'malloc', 'calloc', 'realloc', 'free', 'aligned_alloc',
}


def main(compiler: str, include_dir: str, source_file: str) -> None:
    with tempfile.TemporaryDirectory() as tmp:
        obj = Path(tmp) / 'freestanding.o'
        cmd = [
            compiler,
            '-std=c++23',
            '-O2',
            '-ffreestanding',
            '-fno-exceptions',
            '-fno-rtti',
            '-Wall',
            '-Wextra',
            '-Werror',
            f'-I{include_dir}',
            '-c',
            source_file,
            '-o',
            str(obj),
        ]
        res = subprocess.run(cmd, capture_output=True, text=True)
        if res.returncode != 0:
            sys.exit(f'Freestanding compilation failed:\nCMD: {" ".join(cmd)}\n{res.stderr}')

        nm = shutil.which('nm') or shutil.which('llvm-nm')
        if not nm:
            print('freestanding compile OK (nm unavailable, symbol check skipped)')
            return
        sym_res = subprocess.run([nm, '-u', str(obj)], capture_output=True, text=True)
        if sym_res.returncode != 0:
            sys.exit(f'nm failed: {sym_res.stderr}')
        bad = []
        for line in sym_res.stdout.splitlines():
            parts = line.split()
            if not parts:
                continue
            sym = parts[-1].split('@', 1)[0]
            if sym in FORBIDDEN_EXACT or sym.startswith(FORBIDDEN_PREFIXES):
                bad.append(sym)
        if bad:
            sys.exit(f'Forbidden runtime/stdlib symbols in freestanding object: {", ".join(bad)}')
        print('freestanding headers compile & zero-stdlib symbol check passed')


if __name__ == '__main__':
    main(*sys.argv[1:])
