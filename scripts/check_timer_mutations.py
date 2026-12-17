#!/usr/bin/env python3
"""Require concrete timer tests to reject isolated production header mutations.

Uses an existing Ninja build's compile/link commands and pinned libraries.
Never edits the source tree, build objects, or original test executable.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
MUTATIONS = {
    "wheel_off_by_one": ("rut/runtime/timer_wheel.h",
                         "&slots[slot_after(0)]",
                         "&slots[slot_after(1)]"),
    "heap_scan_sifts_before_compacting": (
        "rut/runtime/yield_heap.h",
        """    const auto limit = checked_count(*size);
    if (limit == 0) return 0;
    const auto* end = entries + limit.index();
    // The destination advances only when the source keeps an entry, so it
    // cannot overtake the source or reach end before a write.
    auto* destination = entries;
    for (const auto* source = entries; source != end; ++source) {
        if (range_int{source->conn_id} == conn_id) continue;
        *destination = *source;
        ++destination;
    }
    const auto kept = checked_count(destination - entries);
    const auto removed = checked_count((limit - kept).value());
    *size = kept.value();
    if (removed > 0) {
        Count remaining = kept.divided_by<2>();
        while (remaining > 0) {
            const auto index = remaining.max(range_constant<1>()) - range_constant<1>();
            sift_down(entries, kept.value(), index.value());
            remaining = index;
        }
    }
    return removed.value();""",
        """    i64 kRemoved = 0;
    i64 i = 0;
    while (i < *size) {
        if (entries[i].conn_id != conn_id) {
            ++i;
            continue;
        }
        entries[i] = entries[--*size];
        ++kRemoved;
        if (i < *size) {
            i64 sift = i;
            while (sift > 0) {
                const i64 parent = (sift - 1) / 2;
                if (entries[parent].deadline_ns <= entries[sift].deadline_ns) break;
                const Entry saved = entries[parent];
                entries[parent] = entries[sift];
                entries[sift] = saved;
                sift = parent;
            }
            sift_down(entries, *size, i);
        }
    }
    return kRemoved;"""),
    "stale_uring_disarms_successor": ("rut/runtime/iouring_event_loop.h",
                                      "if (matching_generation) {", "if (true) {"),
}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build-dir", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    build = args.build_dir.resolve()
    ninja = shutil.which("ninja") or shutil.which("ninja-build")
    if not ninja:
        parser.error("the configured Ninja build is required")
    baseline = subprocess.run([str(build / "tests/test_timer_model")], capture_output=True, text=True, timeout=60)
    if baseline.returncode or not re.search(r"\b[1-9][0-9]* passed, 0 failed", baseline.stdout):
        raise RuntimeError(f"baseline timer tests failed\n{baseline.stdout}{baseline.stderr}")
    entries = json.loads((build / "compile_commands.json").read_text())
    entry = next(e for e in entries if Path(e["file"]).resolve() == ROOT / "tests/test_timer_model.cc")
    compile_base = entry.get("arguments") or shlex.split(entry["command"])
    commands = subprocess.check_output([ninja, "-C", str(build), "-t", "commands", "test_timer_model"], text=True)
    link_line = next(line for line in commands.splitlines() if " -o tests/test_timer_model " in line)
    link_base = shlex.split(link_line)
    # CMake's Ninja link rule wraps one compiler invocation with ': && ... && :'.
    if link_base[:2] != [":", "&&"] or link_base[-2:] != ["&&", ":"]:
        raise RuntimeError("unrecognized CMake/Ninja link wrapper")
    link_base = link_base[2:-2]
    if args.output_dir:
        args.output_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="rut-timer-mutations-") as directory:
        work = Path(directory)
        for name, (relative, old, new) in MUTATIONS.items():
            original = (ROOT / "include" / relative).read_text()
            if original.count(old) != 1:
                raise RuntimeError(f"mutation drift: {name}: expected exactly one source match")
            overlay = work / name
            header = overlay / relative
            header.parent.mkdir(parents=True)
            header.write_text(original.replace(old, new))
            obj = overlay / "probe.o"
            executable = overlay / "probe"
            command = list(compile_base)
            command.insert(1, f"-I{overlay}")
            command[command.index("-o") + 1] = str(obj)
            if "-MF" in command:
                command[command.index("-MF") + 1] = str(overlay / "probe.d")
            command.append("-O0")
            compiled = subprocess.run(command, cwd=entry["directory"], capture_output=True, text=True, timeout=180)
            if compiled.returncode:
                raise RuntimeError(f"{name}: mutant did not compile\n{compiled.stdout}{compiled.stderr}")
            link = list(link_base)
            object_index = next(i for i, x in enumerate(link) if x.endswith("test_timer_model.cc.o"))
            link[object_index] = str(obj)
            link[link.index("-o") + 1] = str(executable)
            link = [f"--dependency-file={overlay / 'link.d'}" if x.startswith("--dependency-file=") else x for x in link]
            linked = subprocess.run(link, cwd=build, capture_output=True, text=True, timeout=60)
            if linked.returncode:
                raise RuntimeError(f"{name}: mutant did not link\n{linked.stdout}{linked.stderr}")
            filters = ["--filter=wheel_deadline_boundary_smoke"] if name == "wheel_off_by_one" else []
            result = subprocess.run([str(executable), *filters], capture_output=True, text=True, timeout=60)
            output = result.stdout + result.stderr
            if args.output_dir:
                (args.output_dir / f"{name}.log").write_text(output)
            if result.returncode <= 0 or not re.search(r"\b[1-9][0-9]* failed", output):
                raise RuntimeError(f"{name}: expected test assertions, not success/crash\n{output}")
            print(f"PASS {name}: concrete C++ tests rejected the mutant", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
