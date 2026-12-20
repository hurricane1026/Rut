#!/usr/bin/env python3
"""Compatibility wrapper forwarding to libs/safecpp/scripts/check_ast_gates.py."""

from pathlib import Path
import sys

_TARGET = Path(__file__).resolve().parents[1] / 'libs/safecpp/scripts/check_ast_gates.py'
_TARGET_DIR = str(_TARGET.parent)
if _TARGET_DIR not in sys.path:
    sys.path.insert(0, _TARGET_DIR)

if (__name__ != '__main__' and __name__ in sys.modules and
        'check_ast_gates' in sys.modules):
    _existing = sys.modules['check_ast_gates']
    sys.modules[__name__] = _existing
    globals().update(_existing.__dict__)
else:
    __file__ = str(_TARGET)
    exec(compile(_TARGET.read_bytes(), str(_TARGET), 'exec'), globals())
    if __name__ != '__main__' and __name__ in sys.modules:
        sys.modules.setdefault('check_ast_gates', sys.modules[__name__])
