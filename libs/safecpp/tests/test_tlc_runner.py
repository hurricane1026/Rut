"""Unit tests for safecpp/tla/tlc_runner.py."""

from __future__ import annotations

from pathlib import Path
import sys
import tempfile
import unittest

TLA_DIR = Path(__file__).resolve().parents[1] / "tla"
sys.path.insert(0, str(TLA_DIR))

import tlc_runner  # noqa: E402


class TlcRunnerTests(unittest.TestCase):
    def test_classify_success(self) -> None:
        out = "Model checking completed. No error has been found.\n"
        self.assertEqual(tlc_runner.classify_tlc_output(0, out), "success")

    def test_classify_safety_violation(self) -> None:
        out = "Error: Invariant Safety is violated.\nState 1: <Initial predicate>\n"
        self.assertEqual(tlc_runner.classify_tlc_output(12, out), "safety")

    def test_classify_custom_invariant_violation(self) -> None:
        out = "Error: Invariant TypeOK is violated.\nState 1: <Initial predicate>\n"
        self.assertEqual(
            tlc_runner.classify_tlc_output(12, out, invariant="TypeOK"), "safety"
        )

    def test_classify_initial_state_safety_violation(self) -> None:
        out = "Error: Invariant Safety is violated by the initial state:\n/\\ x = 0\n"
        self.assertEqual(tlc_runner.classify_tlc_output(12, out), "safety")

    def test_classify_initial_state_custom_invariant_violation(self) -> None:
        out = "Error: Invariant TypeOK is violated by the initial state:\n/\\ x = 0\n"
        self.assertEqual(
            tlc_runner.classify_tlc_output(12, out, invariant="TypeOK"), "safety"
        )
        self.assertEqual(
            tlc_runner.classify_tlc_output(12, out, invariant="Safety"), "error"
        )
        self.assertEqual(
            tlc_runner.classify_tlc_output(1, out, invariant="TypeOK"), "error"
        )

    def test_classify_liveness_violation(self) -> None:
        out = "Error: Temporal properties were violated.\nState 1: <Initial predicate>\n"
        self.assertEqual(tlc_runner.classify_tlc_output(13, out), "liveness")

    def test_classify_error_fallback(self) -> None:
        self.assertEqual(tlc_runner.classify_tlc_output(1, "parse error"), "error")

    def test_check_tla_spec_symbols(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            spec = Path(tmp) / "demo.tla"
            spec.write_text(
                "---- MODULE demo ----\nInit == TRUE\nNext == TRUE\nSafety == TRUE\nSpec == Init\n====\n",
                encoding="utf-8",
            )
            tlc_runner.check_tla_spec_symbols(spec)
            with self.assertRaises(RuntimeError):
                tlc_runner.check_tla_spec_symbols(spec, ("Init", "MissingOp"))


if __name__ == "__main__":
    unittest.main()
