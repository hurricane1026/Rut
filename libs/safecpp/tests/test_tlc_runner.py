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

    def test_classify_deadlock(self) -> None:
        out = (
            "Error: Deadlock reached.\n"
            "Error: The behavior up to this point is:\n"
            "State 1: <Initial predicate>\n"
            '/\\ state = "Idle"\n'
            "1 states generated, 1 distinct states found, 0 states left on queue.\n"
        )
        self.assertEqual(tlc_runner.classify_tlc_output(11, out), "deadlock")

    def test_classify_deadlock_requires_exit_code_and_trace(self) -> None:
        trace = "State 1: <Initial predicate>\n"
        self.assertEqual(
            tlc_runner.classify_tlc_output(11, "Error: Deadlock reached.\n"), "error"
        )
        self.assertEqual(tlc_runner.classify_tlc_output(11, trace), "error")
        self.assertEqual(
            tlc_runner.classify_tlc_output(11, f"Deadlock reached.\n{trace}"), "error"
        )
        for code in (1, 12, 13, 75, 150, 255):
            with self.subTest(returncode=code):
                self.assertEqual(
                    tlc_runner.classify_tlc_output(
                        code, f"Error: Deadlock reached.\n{trace}"
                    ),
                    "error",
                )

    def test_classify_tool_and_spec_errors(self) -> None:
        cases = [
            (
                "parse_error",
                150,
                "***Parse Error***\n"
                "tla2sany.semantic.AbortException\n"
                "Error: Parsing or semantic analysis failed.\n",
            ),
            (
                "semantic_error",
                150,
                "Semantic errors:\n"
                "Unknown operator: `SlotId'.\n"
                "Error: Parsing or semantic analysis failed.\n",
            ),
            (
                "runtime_eval_error",
                75,
                "Error: TLC threw an unexpected exception.\n"
                "The exception was a java.lang.RuntimeException\n"
                "Error: The behavior up to this point is:\n"
                "State 1: <Initial predicate>\n",
            ),
            (
                "missing_file",
                255,
                "Error: TLC threw an unexpected exception.\n"
                "The exception was a tlc2.tool.ConfigFileException\n"
                "File not found.\n",
            ),
            (
                "java_cli_error",
                1,
                "Error: Could not find or load main class tlc2.TLC\n",
            ),
        ]
        for name, code, out in cases:
            with self.subTest(case=name):
                self.assertEqual(tlc_runner.classify_tlc_output(code, out), "error")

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
