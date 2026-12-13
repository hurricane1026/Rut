#pragma once

#include "rut/harness/core.h"
#include "rut/runtime/traffic_replay.h"

namespace rut::harness {

struct ReplayItemResult {
    HarnessResult harness{};
    ReplayResult replay{};
};

struct ReplayDriverResult {
    HarnessResult harness{};
    ReplaySummary replay{};
};

namespace detail {

inline void set_detail(HarnessResult& result, const char* detail) {
    copy_harness_detail(result.detail, detail);
}

[[nodiscard]] inline bool publish_replay_result(const HarnessSpec& spec,
                                                HarnessResult& result,
                                                const ReplayResult& replay) {
    const auto sequence = result.semantic_events;
    if (sequence >= spec.limits.max_semantic_events ||
        !add_harness_count(&result.semantic_events, range_constant<1>())) {
        result.outcome = Outcome::Failed;
        result.has_reached_limit = true;
        result.reached_limit = LimitKind::SemanticEvents;
        set_detail(result, "semantic-events limit reached");
        return false;
    }

    Observation event{};
    event.kind = ObservationKind::ResponseProduced;
    event.phase = Phase::Observe;
    event.sequence = sequence;
    event.value0 = replay.expected_status;
    event.value1 = replay.actual_status;
    event.label = replay.replayed ? Str{"replayed", 8}
                                  : (replay.skipped ? Str{"unsupported", 11} : Str{"failed", 6});
    if (spec.observations.publish(event)) return true;

    if (result.outcome == Outcome::Passed) {
        result.outcome = Outcome::Mismatched;
        set_detail(result, "observation rejected by oracle");
    }
    return false;
}

// Charge representable partial totals even when the current budget is exceeded.
// A native overflow leaves that counter unchanged and is necessarily over budget.
[[nodiscard]] inline bool charge_replay_resources(const HarnessSpec& spec,
                                                  HarnessResult& result,
                                                  const ReplayResult& replay) {
    const bool output_fits = try_add_to(&result.output_bytes, replay.output_bytes);
    const bool backend_fits =
        add_harness_count(&result.backend_completions, range_int{replay.backend_completions});
    if (!output_fits || result.output_bytes > spec.limits.max_output_bytes) {
        result.outcome = Outcome::Failed;
        result.has_reached_limit = true;
        result.reached_limit = LimitKind::OutputBytes;
        set_detail(result, "output-bytes limit reached");
        return false;
    }
    if (!backend_fits || result.backend_completions > spec.limits.max_backend_completions) {
        result.outcome = Outcome::Failed;
        result.has_reached_limit = true;
        result.reached_limit = LimitKind::BackendCompletions;
        set_detail(result, "backend-completions limit reached");
        return false;
    }
    return true;
}

inline Outcome replay_outcome(const ReplayResult& replay) {
    if (replay.replayed) return replay.status_match ? Outcome::Passed : Outcome::Mismatched;
    return replay.skipped ? Outcome::Unsupported : Outcome::Failed;
}

inline void merge_outcome(Outcome item, Outcome& aggregate) {
    if (item == Outcome::Failed || item == Outcome::Invalid || item == Outcome::Stalled) {
        aggregate = item;
    } else if (item == Outcome::Mismatched &&
               (aggregate == Outcome::Passed || aggregate == Outcome::Unsupported)) {
        aggregate = item;
    } else if (item == Outcome::Unsupported && aggregate == Outcome::Passed) {
        aggregate = item;
    }
}

}  // namespace detail

// Compatibility adapter over the current synthetic SmallLoop replay path. It
// preserves ReplayResult while making unsupported, mismatch, failure, limits,
// observations, and cleanup visible through the common harness envelope.
template <typename Loop>
ReplayItemResult drive_replay_one(Loop& loop,
                                  const CaptureEntry& entry,
                                  i32 fake_fd,
                                  const HarnessSpec& spec) {
    ReplayItemResult out{};
    out.harness = validate_spec(spec);
    if (out.harness.outcome != Outcome::Passed) return out;
    out.harness.phase = Phase::Drive;
    out.harness.cleanup = CleanupOutcome::NotRun;

    if (spec.layer != ExecutionLayer::Connection && spec.layer != ExecutionLayer::EventLoop) {
        out.harness.outcome = Outcome::Invalid;
        out.harness.cleanup = CleanupOutcome::Clean;
        detail::set_detail(out.harness, "replay requires connection or event-loop layer");
        return out;
    }
    if (!spec.required_capabilities.has(Capability::SyntheticIo)) {
        out.harness.outcome = Outcome::Invalid;
        out.harness.cleanup = CleanupOutcome::Clean;
        detail::set_detail(out.harness, "mock replay must declare synthetic-io");
        return out;
    }
    if (entry.raw_header_len > spec.limits.max_input_bytes) {
        out.harness.outcome = Outcome::Failed;
        out.harness.cleanup = CleanupOutcome::Clean;
        out.harness.has_reached_limit = true;
        out.harness.reached_limit = LimitKind::InputBytes;
        detail::set_detail(out.harness, "input-bytes limit reached");
        return out;
    }
    out.harness.input_bytes = entry.raw_header_len;

    out.replay = replay_one(loop, entry, fake_fd);
    out.harness.output_bytes = out.replay.output_bytes;
    out.harness.backend_completions = out.replay.backend_completions;
    if (out.harness.output_bytes > spec.limits.max_output_bytes) {
        out.harness.outcome = Outcome::Failed;
        out.harness.has_reached_limit = true;
        out.harness.reached_limit = LimitKind::OutputBytes;
        detail::set_detail(out.harness, "output-bytes limit reached");
        out.harness.cleanup = CleanupOutcome::Clean;
        return out;
    }
    if (out.harness.backend_completions > spec.limits.max_backend_completions) {
        out.harness.outcome = Outcome::Failed;
        out.harness.has_reached_limit = true;
        out.harness.reached_limit = LimitKind::BackendCompletions;
        detail::set_detail(out.harness, "backend-completions limit reached");
        out.harness.cleanup = CleanupOutcome::Clean;
        return out;
    }
    out.harness.outcome = detail::replay_outcome(out.replay);
    out.harness.phase = Phase::Observe;
    if (!detail::publish_replay_result(spec, out.harness, out.replay)) {
        out.harness.cleanup = CleanupOutcome::Clean;
        return out;
    }
    out.harness.cleanup = CleanupOutcome::Clean;
    return out;
}

template <typename Loop>
ReplayDriverResult drive_replay_file(Loop& loop, ReplayReader& reader, const HarnessSpec& spec) {
    ReplayDriverResult out{};
    out.harness = validate_spec(spec);
    if (out.harness.outcome != Outcome::Passed) return out;
    out.harness.outcome = Outcome::Passed;
    out.harness.phase = Phase::Drive;
    out.harness.cleanup = CleanupOutcome::NotRun;

    if (spec.layer != ExecutionLayer::Connection && spec.layer != ExecutionLayer::EventLoop) {
        out.harness.outcome = Outcome::Invalid;
        out.harness.cleanup = CleanupOutcome::Clean;
        detail::set_detail(out.harness, "replay requires connection or event-loop layer");
        return out;
    }
    if (!spec.required_capabilities.has(Capability::SyntheticIo)) {
        out.harness.outcome = Outcome::Invalid;
        out.harness.cleanup = CleanupOutcome::Clean;
        detail::set_detail(out.harness, "mock replay must declare synthetic-io");
        return out;
    }
    if (reader.fd < 0) {
        out.harness.outcome = Outcome::Invalid;
        out.harness.cleanup = CleanupOutcome::Clean;
        detail::set_detail(out.harness, "replay reader is not open");
        return out;
    }

    CaptureEntry entry{};
    replay_detail::Descriptor descriptor;
    // Publishing at most UINT32_MAX semantic events permits one final attempted
    // entry. Each entry carries at most UINT16_MAX header bytes in its ABI.
    constexpr __int128_t kInputEnd = (__int128_t{UINT32_MAX} + 1) * UINT16_MAX + 1;
    range_int<0, kInputEnd> input_bytes;
    bool stopped_by_observer = false;
    while (reader.next(entry) == 0) {
        const auto next_input = input_bytes + range_int{entry.raw_header_len};
        if (next_input.to_u64() > spec.limits.max_input_bytes ||
            !input_bytes.try_set(next_input.value())) {
            out.harness.outcome = Outcome::Failed;
            out.harness.has_reached_limit = true;
            out.harness.reached_limit = LimitKind::InputBytes;
            detail::set_detail(out.harness, "input-bytes limit reached");
            break;
        }
        if (!try_add_to(&out.replay.total, u64{1}))
            RUT_TRAP("harness replay count exceeds capture-file count domain");
        out.harness.input_bytes = input_bytes.to_u64();

        const auto replay = replay_one(loop, entry, replay_detail::take_descriptor(descriptor));
        const Outcome item_outcome = detail::replay_outcome(replay);
        detail::merge_outcome(item_outcome, out.harness.outcome);
        if (!replay_detail::record_result(out.replay, replay))
            RUT_TRAP("harness replay classification exceeds total count domain");
        if (!detail::charge_replay_resources(spec, out.harness, replay)) break;

        if (!detail::publish_replay_result(spec, out.harness, replay)) {
            stopped_by_observer = !out.harness.has_reached_limit;
            break;
        }
    }

    const bool truncated = !out.harness.has_reached_limit && !stopped_by_observer &&
                           reader.entries_read < reader.entry_count();
    if (truncated) {
        out.harness.outcome = Outcome::Failed;
        detail::set_detail(out.harness, "capture ended before declared entry count");
    }
    if (!out.harness.has_reached_limit && !truncated) out.harness.phase = Phase::Observe;
    out.harness.cleanup = CleanupOutcome::Clean;
    return out;
}

}  // namespace rut::harness
