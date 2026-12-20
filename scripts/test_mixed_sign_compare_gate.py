#!/usr/bin/env python3
"""Compatibility wrapper forwarding to libs/safecpp/scripts/test_mixed_sign_compare_gate.py."""

from pathlib import Path
import sys

_TARGET = Path(__file__).resolve().parents[1] / 'libs/safecpp/scripts/test_mixed_sign_compare_gate.py'
_TARGET_DIR = str(_TARGET.parent)
if _TARGET_DIR not in sys.path:
    sys.path.insert(0, _TARGET_DIR)
__file__ = str(_TARGET)
exec(compile(_TARGET.read_bytes(), str(_TARGET), "exec"), globals())
