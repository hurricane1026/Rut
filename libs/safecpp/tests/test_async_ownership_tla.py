#!/usr/bin/env python3
"""Verify the AsyncOwnership TLA+ specification (symbols, TLC proofs, and C++ trace validation)."""

from __future__ import annotations

import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tla"))

from tlc_runner import TlcCase, check_tla_spec_symbols, run_tlc_case  # noqa: E402

TRACE_BINARY: Path | None = None


def find_tla2tools_jar() -> Path | None:
    candidates = []
    if env := os.environ.get("TLA2TOOLS_JAR"):
        candidates.append(Path(env))
    candidates.extend([
        ROOT / ".builds" / "tla2tools.jar",
        ROOT.parent / ".builds" / "tla2tools.jar",
    ])
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    return None


def find_trace_binary() -> Path | None:
    if TRACE_BINARY and TRACE_BINARY.is_file():
        return TRACE_BINARY
    if env := os.environ.get("SAFECPP_ASYNC_OWNERSHIP_BIN"):
        p = Path(env)
        if p.is_file():
            return p
    return None


def parse_tsv_trace(path: Path) -> list[dict[str, object]]:
    records: list[dict[str, object]] = []
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        cols = line.split("\t")
        if len(cols) != 10:
            raise ValueError(f"{path.name}: expected 10 TSV columns, got {len(cols)}: {line!r}")
        records.append({
            "action": cols[0],
            "arg0": int(cols[1]),
            "arg1": int(cols[2]),
            "slot_id": int(cols[3]),
            "state": cols[4],
            "gen": int(cols[5]),
            "in_flight": cols[6] == "true",
            "active_users": int(cols[7]),
            "closing": cols[8] == "true",
            "completion_observed": cols[9] == "true",
        })
    if not records:
        raise ValueError(f"{path.name}: empty trace")
    return records


def format_tla_bool(value: bool) -> str:
    return "TRUE" if value else "FALSE"


def write_tla_trace_data_module(records: list[dict[str, object]], out_path: Path) -> tuple[int, int]:
    slot_id = int(records[0]["slot_id"])
    max_gen = max(int(r["gen"]) for r in records)
    max_users = max(max(int(r["active_users"]) for r in records), 1)
    entries = []
    for r in records:
        entries.append(
            "  [action |-> \"{action}\", arg0 |-> {arg0}, arg1 |-> {arg1}, "
            "slot_id |-> {slot_id}, state |-> \"{state}\", gen |-> {gen}, "
            "in_flight |-> {in_flight}, active_users |-> {active_users}, "
            "closing |-> {closing}, completion_observed |-> {comp}]".format(
                action=r["action"],
                arg0=r["arg0"],
                arg1=r["arg1"],
                slot_id=r["slot_id"],
                state=r["state"],
                gen=r["gen"],
                in_flight=format_tla_bool(bool(r["in_flight"])),
                active_users=r["active_users"],
                closing=format_tla_bool(bool(r["closing"])),
                comp=format_tla_bool(bool(r["completion_observed"])),
            )
        )
    content = (
        "---- MODULE AsyncOwnershipTraceData ----\n"
        "EXTENDS Naturals, Sequences\n\n"
        f"SlotId == {slot_id}\n\n"
        "Trace == <<\n"
        + ",\n".join(entries)
        + "\n>>\n\n====\n"
    )
    out_path.write_text(content, encoding="utf-8")
    return max_gen, max_users


def run_trace_validation_tlc(
    jar: Path,
    spec_dir: Path,
    work_dir: Path,
    records: list[dict[str, object]],
    *,
    expected: str,
) -> str:
    work_dir.mkdir(parents=True, exist_ok=True)
    max_gen, max_users = write_tla_trace_data_module(
        records, work_dir / "AsyncOwnershipTraceData.tla"
    )
    case = TlcCase(
        name=work_dir.name,
        module="AsyncOwnershipTrace",
        constants=(
            f"MaxGen = {max_gen}\n"
            f"MaxUsers = {max_users}\n"
            "AllowPrematureRecycle = FALSE\n"
            "AllowCancelImmediateRecycle = FALSE"
        ),
        expected=expected,
        invariant="TraceSafety",
        property_name="TraceCompletes",
        spec_name="TraceSpec",
    )
    return run_tlc_case(
        jar,
        spec_dir,
        work_dir,
        case,
        extra_modules=("AsyncOwnership",),
    )


def make_fault_traces(slot_id: int = 1) -> dict[str, list[dict[str, object]]]:
    base_init = {
        "action": "Init",
        "arg0": 0,
        "arg1": 0,
        "slot_id": slot_id,
        "state": "Idle",
        "gen": 1,
        "in_flight": False,
        "active_users": 0,
        "closing": False,
        "completion_observed": False,
    }
    submitting = {
        **base_init,
        "action": "SubmitStart",
        "state": "Submitting",
        "in_flight": True,
    }
    submitted = {
        **submitting,
        "action": "SubmitSucceed",
        "state": "Submitted",
    }
    return {
        "fault_premature_recycle_in_flight": [
            base_init,
            submitting,
            submitted,
            {
                **submitted,
                "action": "ProveQuiescentAndRecycle",
                "arg0": slot_id,
                "arg1": 1,
                "state": "Idle",
                "gen": 2,
                "in_flight": False,
            },
        ],
        "fault_premature_recycle_active_user": [
            base_init,
            {**base_init, "action": "AcquireUser", "active_users": 1},
            {
                **base_init,
                "action": "ProveQuiescentAndRecycle",
                "arg0": slot_id,
                "arg1": 1,
                "gen": 2,
                "active_users": 1,
            },
        ],
        "fault_cancel_immediate_recycle": [
            base_init,
            submitting,
            submitted,
            {
                **submitted,
                "action": "RequestCancel",
                "state": "Idle",
                "gen": 2,
                "in_flight": True,
            },
        ],
        "fault_skip_submitting": [
            base_init,
            {
                **base_init,
                "action": "SubmitSucceed",
                "state": "Submitted",
                "in_flight": True,
            },
        ],
    }


class AsyncOwnershipTlaTests(unittest.TestCase):
    def test_spec_defines_required_operators(self) -> None:
        check_tla_spec_symbols(
            ROOT / "tla" / "AsyncOwnership.tla",
            ("Init", "Next", "Safety", "Spec", "Settles"),
        )
        check_tla_spec_symbols(
            ROOT / "tla" / "AsyncOwnershipTrace.tla",
            ("TraceInit", "TraceStep", "TraceSpec", "TraceSafety", "TraceCompletes"),
        )

    def test_tlc_positive_and_injected_fault_proofs(self) -> None:
        jar = find_tla2tools_jar()
        if not jar or not shutil.which("java"):
            if os.environ.get("SAFECPP_REQUIRE_TLA") == "1":
                self.fail("SAFECPP_REQUIRE_TLA=1 but java or tla2tools.jar is unavailable")
            self.skipTest("java or tla2tools.jar not available")

        spec_dir = ROOT / "tla"
        cases = [
            TlcCase(
                name="async_ownership_safe",
                module="AsyncOwnership",
                constants=(
                    "MaxGen = 3\n"
                    "MaxUsers = 2\n"
                    "AllowPrematureRecycle = FALSE\n"
                    "AllowCancelImmediateRecycle = FALSE"
                ),
                expected="success",
                invariant="Safety",
                property_name="Settles",
            ),
            TlcCase(
                name="async_ownership_fault_premature_recycle",
                module="AsyncOwnership",
                constants=(
                    "MaxGen = 2\n"
                    "MaxUsers = 1\n"
                    "AllowPrematureRecycle = TRUE\n"
                    "AllowCancelImmediateRecycle = FALSE"
                ),
                expected="safety",
                invariant="Safety",
                property_name=None,
            ),
            TlcCase(
                name="async_ownership_fault_cancel_immediate_recycle",
                module="AsyncOwnership",
                constants=(
                    "MaxGen = 2\n"
                    "MaxUsers = 1\n"
                    "AllowPrematureRecycle = FALSE\n"
                    "AllowCancelImmediateRecycle = TRUE"
                ),
                expected="safety",
                invariant="Safety",
                property_name=None,
            ),
        ]

        with tempfile.TemporaryDirectory(prefix="safecpp-async-tla-") as tmp:
            for case in cases:
                with self.subTest(case=case.name):
                    verdict = run_tlc_case(jar, spec_dir, Path(tmp) / case.name, case)
                    self.assertEqual(verdict, case.expected)

    def test_cpp_trace_validation_via_tlc(self) -> None:
        jar = find_tla2tools_jar()
        if not jar or not shutil.which("java"):
            if os.environ.get("SAFECPP_REQUIRE_TLA") == "1":
                self.fail("SAFECPP_REQUIRE_TLA=1 but java or tla2tools.jar is unavailable")
            self.skipTest("java or tla2tools.jar not available")

        trace_bin = find_trace_binary()
        if not trace_bin:
            if os.environ.get("SAFECPP_REQUIRE_TLA") == "1":
                self.fail("SAFECPP_REQUIRE_TLA=1 but test_safecpp_async_ownership binary was not provided")
            self.skipTest("test_safecpp_async_ownership binary not provided")

        spec_dir = ROOT / "tla"
        with tempfile.TemporaryDirectory(prefix="safecpp-async-trace-tla-") as tmp:
            tmp_path = Path(tmp)
            trace_dir = tmp_path / "traces"
            trace_dir.mkdir()
            subprocess.run(
                [str(trace_bin), "--emit-trace-dir", str(trace_dir)],
                check=True,
                capture_output=True,
                text=True,
            )

            for name in ("proactor.tsv", "reactor.tsv", "cross_slot.tsv"):
                with self.subTest(trace=name):
                    records = parse_tsv_trace(trace_dir / name)
                    self.assertGreaterEqual(len(records), 3)
                    verdict = run_trace_validation_tlc(
                        jar, spec_dir, tmp_path / f"valid_{name}", records, expected="success"
                    )
                    self.assertEqual(verdict, "success")

            for fault_name, records in make_fault_traces().items():
                with self.subTest(fault=fault_name):
                    verdict = run_trace_validation_tlc(
                        jar, spec_dir, tmp_path / fault_name, records, expected="deadlock"
                    )
                    self.assertEqual(verdict, "deadlock")


if __name__ == "__main__":
    if len(sys.argv) >= 2 and sys.argv[1] == "--trace-binary":
        if len(sys.argv) < 3:
            raise SystemExit("--trace-binary requires a path")
        TRACE_BINARY = Path(sys.argv[2])
        sys.argv = [sys.argv[0], *sys.argv[3:]]
    unittest.main()
