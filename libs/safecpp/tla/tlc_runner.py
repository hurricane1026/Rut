#!/usr/bin/env python3
"""Reusable TLA+ TLC model-checking runner and verdict classifier."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
from typing import Iterable, Sequence


@dataclass(frozen=True)
class TlcCase:
    """One TLA+ model-checking case (positive proof or injected-fault negative proof)."""

    name: str
    module: str
    constants: str
    expected: str = "success"  # "success", "safety", "liveness", or "deadlock"
    invariant: str = "Safety"
    property_name: str | None = "Settles"
    spec_name: str = "Spec"
    timeout_seconds: int = 120


def classify_tlc_output(
    returncode: int,
    output: str,
    *,
    invariant: str = "Safety",
) -> str:
    """Classify TLC exit status and output into success / safety / liveness / deadlock / error."""
    if (
        returncode == 0
        and "Model checking completed" in output
        and "No error has been found" in output
    ):
        return "success"
    if (
        returncode == 12
        and f"Invariant {invariant} is violated by the initial state:" in output
    ):
        return "safety"
    if "State 1:" in output:
        if returncode == 11 and "Error: Deadlock reached." in output:
            return "deadlock"
        if returncode == 12 and f"Invariant {invariant} is violated" in output:
            return "safety"
        if returncode == 13 and "Temporal properties were violated" in output:
            return "liveness"
    return "error"


def check_tla_spec_symbols(
    spec_path: Path,
    required_symbols: Iterable[str] = ("Init", "Next", "Safety", "Spec"),
) -> None:
    """Verify that a .tla specification defines all required top-level operators."""
    content = spec_path.read_text(encoding="utf-8")
    for symbol in required_symbols:
        if not re.search(rf"^{re.escape(symbol)}\s*==", content, re.MULTILINE):
            raise RuntimeError(f"{spec_path.name}: missing required TLA+ operator {symbol}")


def run_tlc_case(
    jar: Path,
    spec_dir: Path,
    work_dir: Path,
    case: TlcCase,
    *,
    extra_modules: Sequence[str] = (),
    java: str = "java",
    max_heap: str = "768m",
    workers: int = 1,
) -> str:
    """Execute one TlcCase via TLC and verify that the verdict matches case.expected."""
    work_dir.mkdir(parents=True, exist_ok=True)
    shutil.copy(spec_dir / f"{case.module}.tla", work_dir)
    for mod in extra_modules:
        shutil.copy(spec_dir / f"{mod}.tla", work_dir)

    cfg_lines = [f"SPECIFICATION {case.spec_name}"]
    if case.invariant:
        cfg_lines.append(f"INVARIANT {case.invariant}")
    if case.property_name:
        cfg_lines.append(f"PROPERTY {case.property_name}")
    if case.constants.strip():
        cfg_lines.append("CONSTANTS")
        cfg_lines.append(case.constants.strip())
    config = work_dir / "instance.cfg"
    config.write_text("\n".join(cfg_lines) + "\n", encoding="utf-8")

    command = [
        java,
        f"-Xmx{max_heap}",
        "-XX:+UseParallelGC",
        "-XX:ActiveProcessorCount=2",
        "-cp",
        str(jar),
        "tlc2.TLC",
        "-workers",
        str(workers),
        "-lncheck",
        "final",
        "-cleanup",
        "-metadir",
        str(work_dir / "states"),
        "-config",
        config.name,
        case.module,
    ]
    try:
        result = subprocess.run(
            command,
            cwd=work_dir,
            capture_output=True,
            text=True,
            timeout=case.timeout_seconds,
        )
    except subprocess.TimeoutExpired as exc:
        partial = "".join(
            part.decode(errors="replace") if isinstance(part, bytes) else part or ""
            for part in (exc.stdout, exc.stderr)
        )
        (work_dir / "tlc.log").write_text(partial, encoding="utf-8")
        raise RuntimeError(f"{case.name}: TLC timed out after {case.timeout_seconds}s") from exc

    output = result.stdout + result.stderr
    (work_dir / "tlc.log").write_text(output, encoding="utf-8")
    actual = classify_tlc_output(result.returncode, output, invariant=case.invariant)
    if actual != case.expected:
        raise RuntimeError(
            f"{case.name}: expected={case.expected}, actual={actual}\n{output}"
        )
    return actual


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("spec", type=Path, help="Path to the .tla module to model-check")
    parser.add_argument("--config", type=Path, help="Optional existing .cfg file")
    parser.add_argument("--jar", type=Path, default=os.environ.get("TLA2TOOLS_JAR"))
    parser.add_argument("--invariant", default="Safety")
    parser.add_argument("--property", dest="property_name", default=None)
    parser.add_argument("--constants", default="")
    parser.add_argument(
        "--expected",
        default="success",
        choices=("success", "safety", "liveness", "deadlock"),
    )
    parser.add_argument("--timeout", type=int, default=120)
    args = parser.parse_args()

    if not args.jar or not args.jar.is_file() or not shutil.which("java"):
        parser.error("Java and --jar/TLA2TOOLS_JAR are required")

    spec_path = args.spec.resolve()
    with tempfile.TemporaryDirectory(prefix="safecpp-tlc-") as directory:
        work = Path(directory)
        if args.config:
            shutil.copy(spec_path, work)
            shutil.copy(args.config.resolve(), work / "instance.cfg")
            command = [
                "java",
                "-Xmx768m",
                "-XX:+UseParallelGC",
                "-XX:ActiveProcessorCount=2",
                "-cp",
                str(args.jar.resolve()),
                "tlc2.TLC",
                "-workers",
                "1",
                "-lncheck",
                "final",
                "-cleanup",
                "-metadir",
                str(work / "states"),
                "-config",
                "instance.cfg",
                spec_path.stem,
            ]
            res = subprocess.run(command, cwd=work, capture_output=True, text=True, timeout=args.timeout)
            output = res.stdout + res.stderr
            verdict = classify_tlc_output(res.returncode, output, invariant=args.invariant)
            if verdict != args.expected:
                raise SystemExit(f"{spec_path.stem}: expected={args.expected}, actual={verdict}\n{output}")
            print(f"PASS {spec_path.stem}: {verdict}")
        else:
            case = TlcCase(
                name=spec_path.stem,
                module=spec_path.stem,
                constants=args.constants,
                expected=args.expected,
                invariant=args.invariant,
                property_name=args.property_name,
                timeout_seconds=args.timeout,
            )
            verdict = run_tlc_case(args.jar.resolve(), spec_path.parent, work, case)
            print(f"PASS {case.name}: {verdict}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
