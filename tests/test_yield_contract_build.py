"""Check that the production compiler gate rejects deliberate contract faults."""

from pathlib import Path
import os
import re
import subprocess
import sys
import tempfile


def check_downstream_send(compiler, root, overlay):
    # The backend contract uses the Linux completion flag definitions.
    if not sys.platform.startswith("linux"):
        return
    source = "src/runtime/io_uring_send_target.h"
    check(compiler, root, overlay, source=source)
    for before, after in [
        ("owner == incoming &&", "(owner & 0xffff) == (incoming & 0xffff) &&"),
        ("(incoming & kNonUpstreamSendCancelBit) == 0 &&", ""),
        ("(flags & IORING_CQE_F_MORE) == 0;", "true;"),
        ("(flags & IORING_CQE_F_MORE) == 0;", "flags != IORING_CQE_F_MORE;"),
    ]:
        probe = mutate(root, overlay, source, before, after)
        check(compiler, root, overlay, "Downstream send completion violates target identity",
              source=probe)
        probe.unlink()


def mutate(include, overlay, header, before, after):
    source = (include / header).read_text()
    # Match code tokens across formatting changes while still requiring exactly
    # one mutation site. The negative controls must continue to kill each fault.
    chars = list(re.finditer(r"\S", source))
    compact = "".join(match[0] for match in chars)
    needle = "".join(before.split())
    if compact.count(needle) != 1:
        raise RuntimeError(f"Update the mutation for {header}: {before!r}")
    begin = compact.index(needle)
    start = chars[begin].start()
    end = chars[begin + len(needle) - 1].end()
    path = overlay / header
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(source[:start] + after + source[end:])
    return path


def check(compiler, root, overlay, diagnostic=None, source="src/compiler/handler_verifier.cc"):
    command = [*compiler, "-std=c++23", "-fsyntax-only", "-I", str(overlay),
               "-I", str(root / "include"), "-I", str(root / "libs/safecpp/include"),
               str(root / source)]
    # A new shadow header must invalidate the positive control on every run.
    result = subprocess.run(command, capture_output=True, text=True,
                            env={**os.environ, "LC_ALL": "C", "CCACHE_DISABLE": "1"})
    if diagnostic is None:
        if result.returncode:
            raise RuntimeError(result.stderr)
    elif result.returncode == 0 or diagnostic not in result.stderr:
        raise RuntimeError(f"Expected compilation to fail with {diagnostic!r}\n{result.stderr}")


def check_timer_transport(compiler, root, overlay):
    source = "src/runtime/response_read_timer_transport.cc"
    header = "rut/runtime/io_event.h"
    check(compiler, root, overlay, source=source)
    for before, after, diagnostic in [
        ("event.result == -ENOENT", "event.result == -ETIME", "Response timer result domain mismatch"),
        ("event.copy_end == 0 && ", "", "Response timer accepts unrelated event metadata"),
        ("u8 provided_ring_empty = 0;", "u8 provided_ring_empty = 0;\n    u8 new_field = 0;",
         "names"),  # Both compilers report the mismatch in the number of binding names.
    ]:
        probe = mutate(root / "include", overlay, header, before, after)
        check(compiler, root, overlay, diagnostic, source=source)
        probe.unlink()


def main():
    root = Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory() as directory:
        overlay = Path(directory)
        compiler = sys.argv[1:]
        source = "src/runtime/response_body_chain.cc"
        check(compiler, root, overlay, source=source)
        for before, after in [
            ("(node == chain.tail && tail_pinned)", "false"),
            ("chain.size = next_size;",
             "chain.size = {};"),
            ("chain.head = retired->next.transfer();", "chain.head = {};"),
        ]:
            probe = mutate(root, overlay, source, before, after)
            check(compiler, root, overlay, "Response body consumption violates prefix or tail ownership",
                  source=probe)
            probe.unlink()
        for before, after in [
            ("completed > received ||", ""),
            ("buffered > (range_constant<INT64_MAX>() - prior).value()",
             "buffered >= (range_constant<INT64_MAX>() - prior).value()"),
            ("buffered < header", "buffered <= header"),
            ("range_int{received}.max(zero) - prior", "range_int{received}.max(zero) - zero"),
            ("(present - retained).value() == newly_copied",
             "(present - retained).value() != newly_copied"),
        ]:
            probe = mutate(root / "include", overlay, "rut/runtime/response_body_chain.h", before, after)
            check(compiler, root, overlay, "Buffered response violates retained byte accounting", source=source)
            probe.unlink()
        for before, after in [
            ("tail->len = tail_size.to<detail::PhysicalExtent>();",
             "tail->len = received.to<detail::PhysicalExtent>();"),
            ("size = next;",
             "(void)size.try_set((range_int{tail->len} - range_int{tail->offset}).value());"),
            ("if (tail->dirty_end < tail->len) tail->dirty_end = tail->len;",
             "tail->dirty_end = tail->len;"),
            ("tail->len = tail_size.to<detail::PhysicalExtent>();",
             "tail->offset = 0; tail->len = tail_size.to<detail::PhysicalExtent>();"),
        ]:
            probe = mutate(root / "include", overlay, "rut/runtime/response_body_chain.h",
                           before, after)
            check(compiler, root, overlay, "Pinned receive commit violates buffered response suffix contract",
                  source=source)
            probe.unlink()
        for before, after in [
            ("offset.try_set(raw_offset)", "offset.try_set(static_cast<u32>(raw_offset))"),
            ("const auto end = offset + bounded_count;",
             "const auto end = range_int{static_cast<u32>(offset.value() + bounded_count.value())};"),
            ("accepted_end.try_set_at_most(end, bounded_capacity)",
             "accepted_end.try_set(end.value())"),
            ("accepted_end.try_set_at_most(end, bounded_capacity)",
             "(accepted_end.try_set_at_most(end, bounded_capacity) &&"
             " end.value() != bounded_capacity.value())"),
            ("if (physical_end > *node_dirty) *node_dirty = physical_end;",
             "*node_dirty = physical_end;"),
            ("if (physical_end > *tail_dirty) *tail_dirty = physical_end;",
             "*tail_dirty = physical_end;"),
        ]:
            probe = mutate(root / "include", overlay, "rut/runtime/response_body_chain.h", before, after)
            check(compiler, root, overlay, "Direct receive violates physical write extent contract",
                  source=source)
            probe.unlink()
        for before, after in [
            ("if (bounded_received.value() > limit.value()) return false;",
             "if (bounded_received.value() > limit.value() || bounded_received.value() == 0) return false;"),
            ("using PositiveResult = range_int<1, __int128_t{INT32_MAX} + 1>;",
             "using PositiveResult = range_int<0, __int128_t{INT32_MAX} + 1>;"),
            ("const auto limit = bounded_declared.min(range_constant<kMaxBody>());",
             "const auto limit = bounded_declared;"),
            ("const auto limit = bounded_declared.min(range_constant<kMaxBody>());",
             "const auto limit = range_constant<kMaxBody>();"),
            ("if (bounded_received.value() > limit.value()) return false;",
             "if (bounded_received.value() > limit.value() || bounded_declared.value() > limit.value()) return false;"),
            ("return bounded_result.value() <= remaining.value();",
             "return bounded_result.value() < remaining.value();"),
        ]:
            probe = mutate(root / "include", overlay, "rut/runtime/response_body_chain.h", before, after)
            check(compiler, root, overlay, "Direct receive violates logical body bounds", source=source)
            probe.unlink()
        for before, after in [
            ("if (!bounded_received.try_set(received)) return 0;",
             "if (!bounded_received.try_set(received) || received <= 0) return 0;"),
            ("if (!bounded_received.try_set(received)) return 0;",
             "if (!bounded_received.try_set(received) || received == kMaxBody) return 0;"),
            ("if (!bounded_received.try_set(received)) return 0;",
             "if (bounded_received.try_set(received)) return 0;"),
            ("remaining + range_constant<1>()", "remaining + range_constant<2>()"),
            ("return (remaining + range_constant<1>()).template to<decltype(Node::len)>();",
             "return remaining.template to<decltype(Node::len)>();"),
        ]:
            probe = mutate(root / "include", overlay, "rut/runtime/response_body_chain.h", before, after)
            check(compiler, root, overlay, "Direct receive reservation violates body limit", source=source)
            probe.unlink()
        check_timer_transport(compiler, root, overlay)
        source = "src/runtime/send_progress.cc"
        check(compiler, root, overlay, source=source)
        for before, after in [
            ("range_int{completed}.value() > kRemaining.value()",
             "range_int{completed}.value() >= kRemaining.value()"),
            ("total <= INT32_MAX", "total <= UINT32_MAX"),
            ("remaining = (kRemaining - kDelta).max(range_int<0, 1>{}).to<u32>();",
             "remaining = 0;"),
        ]:
            probe = mutate(root / "include", overlay, "rut/runtime/send_progress.h", before, after)
            check(compiler, root, overlay, "Partial send violates byte accounting contract",
                  source=source)
            probe.unlink()
        check(compiler, root, overlay)
        source = "src/runtime/direct_body_recv_phase.cc"
        check(compiler, root, overlay, source=source)
        for before, after in [
            ("return mode == ForwardResponseBufferingMode::Bounded;", "return true;"),
            ("return mode == ForwardResponseBufferingMode::Bounded;",
             "return mode == ForwardResponseBufferingMode::Bounded && phase != Phase::WaitingBody;"),
            (" && !terminal_pending", ""),
            (" && !close_after_drain", ""),
            ("phase == ResponseReadDeadlinePostCommitPhase::Buffering ||", ""),
        ]:
            probe = mutate(root / "include", overlay, "rut/runtime/direct_body_recv_phase.h", before, after)
            check(compiler, root, overlay, "Direct body receive violates phase contract", source=source)
            probe.unlink()
        probe = mutate(root / "include", overlay, "rut/runtime/direct_body_recv_phase.h",
                       "    CombinedSend,", "    CombinedSend,\n    UnclassifiedBodyPhase,")
        check(compiler, root, overlay, "UnclassifiedBodyPhase", source=source)
        probe.unlink()
        check_downstream_send(compiler, root, overlay)
        source = "src/runtime/io_event.cc"
        check(compiler, root, overlay, source=source)
        for before, after in [
            ("event.copy_begin == expected_begin &&", ""),
            ("event.result > 0 &&", "event.result >= 0 &&"),
            ("event.copy_witness == IoEventCopyWitness::Full &&", ""),
            ("nonnegative_interval_has_size(event.copy_begin, event.copy_end, event.result)",
             "!nonnegative_interval_has_size(event.copy_begin, event.copy_end, event.result)"),
        ]:
            probe = mutate(root / "include", overlay, "rut/runtime/io_event.h", before, after)
            check(compiler, root, overlay, "Response copy violates positive span contract", source=source)
            probe.unlink()
        for before, after in [
            ("shift_left_bits<56>(range_int{token.aux}.to_u64())",
             "shift_left_bits<55>(range_int{token.aux}.to_u64())"),
            ("token.episode = kInvalidUpstreamEventEpisode;", "token.episode = 0;"),
            ("case IoEventType::RelayWrite:\n            return true;",
             "case IoEventType::RelayWrite:\n            return type != IoEventType::RelayWrite;"),
        ]:
            probe = mutate(root / "include", overlay, "rut/runtime/io_event.h", before, after)
            check(compiler, root, overlay, "Upstream completion token violates wire or episode contract",
                  source=source)
            probe.unlink()
        probe = mutate(root / "include", overlay, "rut/jit/handler_abi.h",
                       "enum class YieldKind : u8 {",
                       "enum class YieldKind : u8 {\n    UndeclaredContractProbe = 255,")
        check(compiler, root, overlay, "UndeclaredContractProbe")
        probe.unlink()
        source = "src/runtime/buffered_send_vector.cc"
        check(compiler, root, overlay, source=source)
        for before, after in [
            ("next.iov_base = const_cast<u8*>(part_pointer(source, position));",
             "next.iov_base = const_cast<u8*>(part_pointer(source, kStep));"),
            ("if (after == 0) next_index = cursor + range_constant<1>();",
             "/* leave the previous span selected */"),
            ("unsent = (unsent - kStep).max(range_constant<0>());",
             "unsent = range_constant<0>();"),
        ]:
            probe = mutate(root / "include", overlay, "rut/runtime/buffered_send_vector.h",
                           before, after)
            check(compiler, root, overlay, "Buffered send cursor violates suffix contract", source=source)
            probe.unlink()
        for before, after in [
            ("i64 first_size = 0;", "u32 first_size = 0;"),
            ("i64 first_size = 0;", "i32 first_size = 0;"),
            ("i64 total_size = 0;", "u32 total_size = 0;"),
            ("i64 total_size = 0;", "i32 total_size = 0;"),
            ("total_size = total;", "total_size = u32(total);"),
            ("i64 first_len,", "u32 first_len,"),
            ("i64 second_len)", "u32 second_len)"),
            ("matches(const u8* first, i64 total)", "matches(const u8* first, u32 total)"),
            ("advance(i64 n)", "advance(u32 n)"),
        ]:
            probe = mutate(root / "include", overlay, "rut/runtime/buffered_send_vector.h",
                           before, after)
            check(compiler, root, overlay, "Buffered send violates wide byte domain", source=source)
            probe.unlink()
        probe = mutate(root / "include", overlay, "rut/runtime/buffered_send_vector.h",
                       "second_source == parts[1].iov_base &&", "true &&")
        check(compiler, root, overlay, "Buffered send spans disagree with pinned sources", source=source)
        probe.unlink()
        probe = mutate(root / "include", overlay, "rut/jit/yield_contract.h",
                       "return {DownstreamSend, None};", "return {DownstreamRecv, None};")
        check(compiler, root, overlay, "Yield contract disagrees with RIR wait arms")
        probe.unlink()

        source = "src/runtime/io_generation.cc"
        check(compiler, root, overlay, source=source)
        for before, after in [
            ("counter >= maximum", "counter == maximum"),
            ("counter >= maximum", "counter > maximum"),
            ("owner = counter;", "owner = counter - 1;"),
        ]:
            probe = mutate(root / "include", overlay, "rut/runtime/io_event.h", before, after)
            check(compiler, root, overlay, "I/O generation allocation violates the non-wrapping contract",
                  source=source)
            probe.unlink()

        probe = mutate(root / "include", overlay, "rut/runtime/io_event.h",
                       "kResponseReadTimerGenerationMask = 0x7FFFFFFFu",
                       "kResponseReadTimerGenerationMask = 0xFFFFFFFFu")
        check(compiler, root, overlay, "Cancellation marker must remain outside the generation range",
              source=source)
        probe.unlink()

        runtime = "src/runtime/jit_dispatch.cc"
        check(compiler, root, overlay, source=runtime)
        header = "rut/runtime/jit_dispatch.h"
        mutate(root / "include", overlay, header,
               "return jit::YieldKind::Recv;", "return jit::YieldKind::Send;")
        check(compiler, root, overlay, "Event eligibility disagrees with handler completion contract",
              source=runtime)
        # Replacing the overlay starts each mutation from the original header.
        mutate(root / "include", overlay, header,
               "return contract.secondary == jit::YieldArm::Timer;", "return false;")
        check(compiler, root, overlay, "Event eligibility disagrees with handler completion contract",
              source=runtime)
        (overlay / header).unlink()
        mutate(root / "include", overlay, "rut/runtime/io_event.h",
               "    Count,\n};", "    Count,\n    UnclassifiedEvent = 254,\n};")
        check(compiler, root, overlay, "UnclassifiedEvent", source=runtime)
        (overlay / "rut/runtime/io_event.h").unlink()

        source = "src/runtime/response_read_timer.cc"
        for before, after in [
            ("divided_by<1000>()", "divided_by<1001>()"),
            ("bounded_remainder<1000>(bounded.to_u64()).scaled_by<1'000'000>()",
             "bounded_remainder<1000>(bounded.to_u64() * 1'000'000u).scaled_by<1'000'000>()"),
            ("ts.tv_nsec < 1'000'000'000", "ts.tv_nsec <= 1'000'000'000"),
            ("(ts.tv_sec != 0 || ts.tv_nsec != 0)", "true"),
        ]:
            probe = mutate(root / "include", overlay, "rut/runtime/io_timespec.h", before, after)
            check(compiler, root, overlay, "Timer timespec violates duration contract", source=source)
            probe.unlink()

        runtime = "src/runtime/response_read_timer.cc"
        header = "rut/runtime/response_read_timer.h"
        check(compiler, root, overlay, source=runtime)
        for before, after in [
            ("bounded_quotient<1'000'000>(rounded) + range_int<1, 2>{}",
             "bounded_quotient<1'000'000>(rounded + 1'000'000)"),
            ("bounded_quotient<1'000'000>(rounded) + range_int<1, 2>{}",
             "bounded_quotient<1'000'000>(rounded + 1)"),
            ('kMillis.min(range_int<UINT32_MAX, __int128_t{UINT32_MAX} + 1>{}).to<u32>()',
             "static_cast<u32>(kMillis.value())"),
            ("sub_overflow(remaining_ns, u64{1}, &rounded)",
             "remaining_ns != 0 && sub_overflow(remaining_ns, u64{1}, &rounded)"),
            ("last_progress_ns == 0 || ", ""),
        ]:
            probe = mutate(root / "include", overlay, header, before, after)
            check(compiler, root, overlay, "Response timer violates rearm interval contract", source=runtime)
            probe.unlink()
        for before, after in [
            ("(kTag & kResponseReadTimerCancelBit) ? cancel_seen : target_seen",
             "(kTag & kResponseReadTimerCancelBit) ? target_seen : cancel_seen"),
            ("kFirst && owner_valid &&", "owner_valid &&"),
            ("kFirst && owner_valid &&", "kFirst &&"),
            ("(kTag & kResponseReadTimerGenerationMask) == generation", "(kTag & 0xffffu) == generation"),
            ("valid_response_read_timer_transport_event(event);", "true;"),
        ]:
            probe = mutate(root / "include", overlay, header, before, after)
            check(compiler, root, overlay, "Response timer violates batch observation contract", source=runtime)
            probe.unlink()
        for before, after in [
            ("generation == 0 || generation != owner_generation", "generation == 0"),
            ("cancel ? cancel_owned : target_owned", "cancel ? target_owned : cancel_owned"),
            ("*target_owned || *cancel_owned ?", "*target_owned && *cancel_owned ?"),
        ]:
            mutate(root / "include", overlay, header, before, after)
            check(compiler, root, overlay, "Response-read timer completion violates ownership contract",
                  source=runtime)


if __name__ == "__main__":
    main()
