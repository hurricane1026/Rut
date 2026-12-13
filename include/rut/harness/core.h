#pragma once

#include "rut/common/types.h"

namespace rut::harness {

enum class ExecutionLayer : u8 {
    Compile = 0,
    Handler,
    Connection,
    EventLoop,
    Loopback,
    Process,
};

enum class Phase : u8 {
    Created = 0,
    Prepare,
    Start,
    Drive,
    Quiesce,
    Observe,
    Destroy,
    Complete,
};

enum class Outcome : u8 {
    Passed = 0,
    Mismatched,
    Failed,
    Unsupported,
    Stalled,
    Invalid,
};

enum class CleanupOutcome : u8 {
    NotRun = 0,
    Clean,
    Failed,
};

enum class Capability : u8 {
    VirtualTime = 0,
    RealTime,
    SyntheticIo,
    Epoll,
    IoUring,
    Http1,
    Http2,
    WebSocket,
    Tls,
    SingleShard,
    MultiShard,
    ScriptedUpstream,
    LoopbackUpstream,
    ExternalUpstream,
    ScriptedFaults,
    SyscallFaults,
    Count,
};

struct CapabilitySet {
    u64 bits = 0;

    static constexpr CapabilitySet one(Capability capability) {
        // Keep at least one unknown bit so the invalid marker fails validate_spec.
        static_assert(u8(Capability::Count) < 64);
        range_int<0, 64> bit;
        if (!bit.try_set(u8(capability))) return CapabilitySet{~u64{0}};
        return CapabilitySet{u64{1} << bit.to_u64()};
    }

    [[nodiscard]] constexpr bool has(Capability capability) const {
        if (u8(capability) >= 64) return false;
        return (bits & one(capability).bits) != 0;
    }

    constexpr bool contains(CapabilitySet required) const {
        return (bits & required.bits) == required.bits;
    }

    constexpr void add(Capability capability) { bits |= one(capability).bits; }
};

constexpr CapabilitySet operator|(Capability lhs, Capability rhs) {
    return CapabilitySet{CapabilitySet::one(lhs).bits | CapabilitySet::one(rhs).bits};
}

constexpr CapabilitySet operator|(CapabilitySet lhs, Capability rhs) {
    lhs.add(rhs);
    return lhs;
}

enum class LimitKind : u8 {
    SourceBytes = 0,
    InputBytes,
    OutputBytes,
    ArtifactBytes,
    HandlerResumes,
    BackendCompletions,
    SemanticEvents,
    VirtualDuration,
    QuiesceWork,
};

struct RunLimits {
    u64 max_source_bytes = u64{4} * 1024u * 1024u;
    u64 max_input_bytes = u64{16} * 1024u * 1024u;
    u64 max_output_bytes = u64{16} * 1024u * 1024u;
    u64 max_artifact_bytes = u64{64} * 1024u * 1024u;
    u64 max_virtual_time_us = u64{60} * 1000u * 1000u;
    u32 max_handler_resumes = 32;
    u32 max_backend_completions = 4096;
    u32 max_semantic_events = 4096;
    u32 max_quiesce_work = 4096;
};

enum class ObservationKind : u8 {
    PhaseChanged = 0,
    CompileFailed,
    RouteSelected,
    HandlerEntered,
    HandlerYielded,
    HandlerResumed,
    HandlerTerminated,
    WaitArmed,
    WaitCompleted,
    UpstreamSelected,
    ResponseProduced,
    ConnectionTransition,
    FaultReached,
    FaultInjected,
    LimitReached,
    InvariantViolation,
    CleanupFinished,
};

struct Observation {
    ObservationKind kind = ObservationKind::PhaseChanged;
    Phase phase = Phase::Created;
    i64 sequence = 0;
    u64 timestamp_us = 0;
    u64 value0 = 0;
    u64 value1 = 0;
    Str label{};
};

using ObserveFn = bool (*)(void* context, const Observation& event);

struct ObservationSink {
    void* context = nullptr;
    ObserveFn observe = nullptr;

    bool publish(const Observation& event) const {
        return observe == nullptr || observe(context, event);
    }
};

struct HarnessSpec {
    ExecutionLayer layer = ExecutionLayer::Compile;
    CapabilitySet required_capabilities{};
    CapabilitySet environment_capabilities{};
    RunLimits limits{};
    ObservationSink observations{};
};

struct HarnessResult {
    Outcome outcome = Outcome::Invalid;
    Phase phase = Phase::Created;
    CleanupOutcome cleanup = CleanupOutcome::NotRun;
    LimitKind reached_limit = LimitKind::SemanticEvents;
    bool has_reached_limit = false;
    CapabilitySet missing_capabilities{};
    u32 semantic_events = 0;
    u32 handler_resumes = 0;
    u32 backend_completions = 0;
    u32 fault_points_reached = 0;
    u32 faults_injected = 0;
    u32 state_resets = 0;
    u64 input_bytes = 0;
    u64 output_bytes = 0;
    u64 virtual_time_us = 0;
    char detail[256]{};
};

// Copy the diagnostic prefix that fits, keeping its terminator within the array.
template <size_t Capacity>
void copy_harness_detail(char (&destination)[Capacity], const char* source) {
    static_assert(Capacity > 0 && Capacity <= INT64_MAX);
    const auto last = range_constant<Capacity>() - range_constant<1>();
    range_int<0, Capacity> position;
    while (source[position.index()] != '\0' && position < last.value()) {
        position.at(destination) = source[position.index()];
        if (!position.try_set((position + range_constant<1>()).value())) break;
    }
    position.at(destination) = '\0';
}

// Compact harness counts publish only representable results. Full-width clocks
// and byte budgets use their separate typed or checked arithmetic boundaries.
template <detail::RangeSetSource Native, i64 Begin, __int128_t End>
    requires(sizeof(Native) < sizeof(i64))
[[nodiscard]] bool add_harness_count(Native* count, range_int<Begin, End> amount) {
    if (!count) return false;
    return (range_int{*count} + amount).to(count);
}

// Checks only the common harness contract. Target-, driver-, and
// environment-specific validation stays in their adapters.
HarnessResult validate_spec(const HarnessSpec& spec);

// Stable names are shared by human and machine reporters.
const char* layer_name(ExecutionLayer layer);
const char* phase_name(Phase phase);
const char* outcome_name(Outcome outcome);
const char* capability_name(Capability capability);
const char* limit_name(LimitKind limit);

}  // namespace rut::harness
