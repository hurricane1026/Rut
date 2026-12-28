#!/usr/bin/env python3
"""Verify unbounded Lean 4 proofs and kernel-proved C++ trace validation for AsyncOwnership."""

from __future__ import annotations

import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
LEAN_DIR = ROOT / "proofs" / "lean"

TRACE_BINARY: Path | None = None
LAKE_BINARY: Path | None = None

REQUIRED_THEOREMS = (
    "init_safety",
    "step_preserves_safety",
    "reachable_safety",
    "reachable_no_unsafe_recycle",
    "reachable_in_flight_matches_state",
    "reachable_completion_flag_refines_completed_gen",
    "step_gen_monotone",
    "recycle_strictly_bumps_gen",
    "no_recycle_while_in_flight",
    "no_recycle_while_active_users",
    "cancel_never_recycles",
    "double_completion_impossible",
    "stale_completion_rejected",
    "cross_slot_completion_rejected",
    "cross_slot_recycle_rejected",
    "stale_recycle_rejected",
    "close_blocks_submit",
    "close_blocks_acquire",
    "reachable_can_reach_quiescent",
    "fault_premature_recycle_breaks_safety",
    "fault_cancel_immediate_recycle_breaks_safety",
    "validateTrace_sound",
    "fair_behavior_settles",
    "fair_closing_eventually_quiescent",
)

ALLOWED_AXIOMS = {"propext", "Classical.choice", "Quot.sound"}


def find_lake() -> Path | None:
    if LAKE_BINARY and LAKE_BINARY.is_file():
        return LAKE_BINARY
    if env := os.environ.get("SAFECPP_LAKE"):
        p = Path(env)
        if p.is_file():
            return p
    if which := shutil.which("lake"):
        return Path(which)
    elan_lake = Path.home() / ".elan" / "bin" / "lake"
    if elan_lake.is_file():
        return elan_lake
    return None


def find_trace_binary() -> Path | None:
    if TRACE_BINARY and TRACE_BINARY.is_file():
        return TRACE_BINARY
    if env := os.environ.get("SAFECPP_ASYNC_OWNERSHIP_BIN"):
        p = Path(env)
        if p.is_file():
            return p
    return None


def write_tsv(path: Path, rows: list[tuple[object, ...]]) -> None:
    lines = [
        "# action\targ0\targ1\tslot_id\tstate\tgen\tin_flight\tactive_users\tclosing\tcompletion_observed"
    ]
    for row in rows:
        lines.append("\t".join(str(x) for x in row))
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


class AsyncOwnershipLeanTests(unittest.TestCase):
    def test_lean_proof_structure_and_no_sorry(self) -> None:
        proof_file = LEAN_DIR / "AsyncOwnership.lean"
        checker_file = LEAN_DIR / "AsyncOwnershipTraceCheck.lean"
        lakefile = LEAN_DIR / "lakefile.toml"
        toolchain = LEAN_DIR / "lean-toolchain"

        for required in (proof_file, checker_file, lakefile, toolchain):
            self.assertTrue(required.is_file(), f"Missing Lean verification file: {required}")

        proof_src = proof_file.read_text(encoding="utf-8")
        checker_src = checker_file.read_text(encoding="utf-8")

        for thm in REQUIRED_THEOREMS:
            self.assertRegex(
                proof_src,
                rf"(?m)^theorem\s+{re.escape(thm)}\b",
                f"Missing required Lean theorem {thm}",
            )

        for name, src in (("AsyncOwnership.lean", proof_src), ("AsyncOwnershipTraceCheck.lean", checker_src)):
            self.assertNotRegex(src, r"\bsorry\b", f"{name} must not contain 'sorry'")
            self.assertNotRegex(src, r"(?m)^\s*axiom\b", f"{name} must not declare custom axioms")

    def test_lean_build_axioms_and_cpp_trace_validation(self) -> None:
        lake = find_lake()
        if not lake:
            if os.environ.get("SAFECPP_REQUIRE_LEAN") == "1":
                self.fail("SAFECPP_REQUIRE_LEAN=1 but 'lake' was not found")
            self.skipTest("Lean 4 / lake not available")

        env = os.environ.copy()
        env["PATH"] = f"{lake.parent}:{env.get('PATH', '')}"

        with tempfile.TemporaryDirectory(prefix="safecpp-async-lean-") as tmp:
            tmp_path = Path(tmp)
            work_lean = tmp_path / "lean"
            work_lean.mkdir()
            for fname in ("lean-toolchain", "lakefile.toml", "AsyncOwnership.lean", "AsyncOwnershipTraceCheck.lean"):
                shutil.copy2(LEAN_DIR / fname, work_lean / fname)

            build = subprocess.run(
                [str(lake), "build"],
                cwd=work_lean,
                env=env,
                capture_output=True,
                text=True,
                timeout=180,
            )
            self.assertEqual(
                build.returncode,
                0,
                f"lake build failed:\nSTDOUT:\n{build.stdout}\nSTDERR:\n{build.stderr}",
            )

            # Verify no sorryAx or unexpected axioms via Lean kernel `#print axioms`.
            axiom_check_src = "\n".join([
                "import AsyncOwnership",
                "#print axioms SafeCpp.AsyncOwnership.reachable_safety",
                "#print axioms SafeCpp.AsyncOwnership.reachable_can_reach_quiescent",
                "#print axioms SafeCpp.AsyncOwnership.fault_premature_recycle_breaks_safety",
                "#print axioms SafeCpp.AsyncOwnership.fault_cancel_immediate_recycle_breaks_safety",
                "#print axioms SafeCpp.AsyncOwnership.validateTrace_sound",
                "#print axioms SafeCpp.AsyncOwnership.fair_behavior_settles",
                "#print axioms SafeCpp.AsyncOwnership.fair_closing_eventually_quiescent",
            ]) + "\n"
            ax_res = subprocess.run(
                [str(lake), "env", "lean", "--stdin"],
                cwd=work_lean,
                env=env,
                input=axiom_check_src,
                capture_output=True,
                text=True,
                timeout=60,
            )
            self.assertEqual(ax_res.returncode, 0, f"#print axioms failed:\n{ax_res.stdout}\n{ax_res.stderr}")
            self.assertNotIn("sorryAx", ax_res.stdout + ax_res.stderr)
            for match in re.finditer(r"depends on axioms:\s*\[([^\]]*)\]", ax_res.stdout):
                axioms = {tok.strip() for tok in match.group(1).split(",") if tok.strip()}
                unexpected = axioms - ALLOWED_AXIOMS
                self.assertFalse(unexpected, f"Unexpected axioms in Lean proof: {unexpected}")

            checker_exe = work_lean / ".lake" / "build" / "bin" / "async_ownership_trace_check"
            self.assertTrue(checker_exe.is_file(), f"Expected Lean trace checker executable at {checker_exe}")

            # Run native Lean 4 bounded BFS counterexample self-check (zero JVM).
            bfs_res = subprocess.run(
                [str(checker_exe), "--self-check-bfs"],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(
                bfs_res.returncode,
                0,
                f"Lean BFS self-check failed:\n{bfs_res.stdout}\n{bfs_res.stderr}",
            )
            self.assertIn("PASS bfs(safe):", bfs_res.stdout)
            self.assertIn("PASS bfs(fault_premature_recycle):", bfs_res.stdout)
            self.assertIn("PASS bfs(fault_cancel_immediate_recycle):", bfs_res.stdout)

            # Validate real C++ traces if test_safecpp_async_ownership binary is provided.
            trace_bin = find_trace_binary()
            if trace_bin:
                trace_dir = tmp_path / "cpp_traces"
                trace_dir.mkdir()
                subprocess.run(
                    [str(trace_bin), "--emit-trace-dir", str(trace_dir)],
                    check=True,
                    capture_output=True,
                    text=True,
                )
                for name in ("proactor.tsv", "reactor.tsv", "cross_slot.tsv"):
                    with self.subTest(cpp_trace=name):
                        res = subprocess.run(
                            [str(checker_exe), str(trace_dir / name)],
                            capture_output=True,
                            text=True,
                            timeout=30,
                        )
                        self.assertEqual(
                            res.returncode,
                            0,
                            f"Lean trace validator rejected real C++ trace {name}:\n{res.stdout}\n{res.stderr}",
                        )
                        self.assertIn("PASS ", res.stdout)
            elif os.environ.get("SAFECPP_REQUIRE_LEAN") == "1":
                self.fail("SAFECPP_REQUIRE_LEAN=1 but test_safecpp_async_ownership binary was not provided")

            # Negative fault-injection traces must all be rejected by Lean's kernel-proved validator.
            fault_dir = tmp_path / "fault_traces"
            fault_dir.mkdir()
            fault_cases: dict[str, list[tuple[object, ...]]] = {
                "premature_recycle_in_flight.tsv": [
                    ("Init", 0, 0, 1, "Idle", 1, "false", 0, "false", "false"),
                    ("SubmitStart", 0, 0, 1, "Submitting", 1, "true", 0, "false", "false"),
                    ("SubmitSucceed", 0, 0, 1, "Submitted", 1, "true", 0, "false", "false"),
                    ("ProveQuiescentAndRecycle", 1, 1, 1, "Idle", 2, "false", 0, "false", "false"),
                ],
                "premature_recycle_active_user.tsv": [
                    ("Init", 0, 0, 1, "Idle", 1, "false", 0, "false", "false"),
                    ("AcquireUser", 0, 0, 1, "Idle", 1, "false", 1, "false", "false"),
                    ("ProveQuiescentAndRecycle", 1, 1, 1, "Idle", 2, "false", 1, "false", "false"),
                ],
                "cancel_immediate_recycle.tsv": [
                    ("Init", 0, 0, 1, "Idle", 1, "false", 0, "false", "false"),
                    ("SubmitStart", 0, 0, 1, "Submitting", 1, "true", 0, "false", "false"),
                    ("SubmitSucceed", 0, 0, 1, "Submitted", 1, "true", 0, "false", "false"),
                    ("RequestCancel", 0, 0, 1, "Idle", 2, "true", 0, "false", "false"),
                ],
                "skip_submitting.tsv": [
                    ("Init", 0, 0, 1, "Idle", 1, "false", 0, "false", "false"),
                    ("SubmitSucceed", 0, 0, 1, "Submitted", 1, "true", 0, "false", "false"),
                ],
                "post_state_mismatch.tsv": [
                    ("Init", 0, 0, 1, "Idle", 1, "false", 0, "false", "false"),
                    ("SubmitStart", 0, 0, 1, "Submitting", 1, "false", 0, "false", "false"),
                ],
            }
            for fname, rows in fault_cases.items():
                with self.subTest(fault_trace=fname):
                    fpath = fault_dir / fname
                    write_tsv(fpath, rows)
                    res = subprocess.run(
                        [str(checker_exe), str(fpath)],
                        capture_output=True,
                        text=True,
                        timeout=30,
                    )
                    self.assertNotEqual(
                        res.returncode,
                        0,
                        f"Lean trace validator unexpectedly accepted faulty trace {fname}:\n{res.stdout}",
                    )


if __name__ == "__main__":
    argv = [sys.argv[0]]
    i = 1
    while i < len(sys.argv):
        if sys.argv[i] == "--trace-binary" and i + 1 < len(sys.argv):
            TRACE_BINARY = Path(sys.argv[i + 1])
            i += 2
        elif sys.argv[i] == "--lake" and i + 1 < len(sys.argv):
            LAKE_BINARY = Path(sys.argv[i + 1])
            i += 2
        else:
            argv.append(sys.argv[i])
            i += 1
    sys.argv = argv
    unittest.main()
