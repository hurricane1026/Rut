#include "rut/harness/handler_execution.h"

#include "rut/common/checked_arithmetic.h"
#include "rut/common/range_int.h"
#include "rut/jit/runtime_helpers.h"
#include <utility>

namespace rut::harness {
namespace {

struct EventPublisher {
    const HarnessSpec& spec;
    HarnessResult& result;

    bool emit(ObservationKind kind, u64 value0 = 0, u64 value1 = 0, Str label = {}) {
        const auto sequence = range_int{result.semantic_events};
        if (sequence >= spec.limits.max_semantic_events ||
            !add_harness_count(&result.semantic_events, range_constant<1>())) {
            result.outcome = Outcome::Failed;
            result.has_reached_limit = true;
            result.reached_limit = LimitKind::SemanticEvents;
            copy_harness_detail(result.detail, "semantic-events limit reached");
            return false;
        }
        Observation event{};
        event.kind = kind;
        event.phase = Phase::Drive;
        event.sequence = sequence.value();
        event.timestamp_us = result.virtual_time_us;
        event.value0 = value0;
        event.value1 = value1;
        event.label = label;
        if (!spec.observations.publish(event)) {
            result.outcome = Outcome::Mismatched;
            copy_harness_detail(result.detail, "observation rejected by oracle");
            return false;
        }
        return true;
    }
};

}  // namespace

void HandlerExecution::init(
    jit::HandlerFn fn, void* conn, const u8* req_data, u32 req_len, void* scratch_arena) {
    frame = HandlerFrame{};
    frame.context.state = 0;
    frame.context.handler_idx = 0;
    frame.context.slot_count = ConnectionBase::kMaxJitHandlerSlots;
    handler = fn;
    connection = conn;
    request_data = req_data;
    request_len = req_len;
    arena = scratch_arena;
}

jit::HandlerResult HandlerExecution::invoke() {
    if (handler == nullptr) return jit::HandlerResult::make_yield(0, jit::YieldKind::Any);
    return jit::HandlerResult::unpack(
        handler(connection, &frame.context, request_data, request_len, arena));
}

void HandlerExecution::apply_resume(const jit::HandlerResult& yielded,
                                    jit::YieldKind kind,
                                    i32 result) {
    frame.context.resume_event_kind = std::to_underlying(kind);
    frame.context.resume_event_result = result;
    frame.context.state = yielded.next_state;
}

jit::HandlerResult HandlerExecution::resume(const jit::HandlerResult& yielded,
                                            jit::YieldKind kind,
                                            i32 result) {
    apply_resume(yielded, kind, result);
    return invoke();
}

HandlerExecutionResult drive_handler_deterministically(const DeterministicHandlerSpec& driver,
                                                       const HarnessSpec& harness) {
    HandlerExecutionResult out{};
    out.harness = validate_spec(harness);
    if (out.harness.outcome != Outcome::Passed) return out;
    out.harness.phase = Phase::Drive;
    out.harness.cleanup = CleanupOutcome::NotRun;
    out.harness.semantic_events = driver.initial_semantic_events;
    out.harness.virtual_time_us = driver.initial_virtual_time_us;
    struct CleanupMarker {
        HarnessResult& result;
        ~CleanupMarker() { result.cleanup = CleanupOutcome::Clean; }
    } cleanup{out.harness};

    if (harness.layer != ExecutionLayer::Handler) {
        out.harness.outcome = Outcome::Invalid;
        copy_harness_detail(out.harness.detail, "handler driver requires handler layer");
        return out;
    }
    if (driver.execution.handler == nullptr) {
        out.harness.outcome = Outcome::Invalid;
        copy_harness_detail(out.harness.detail, "handler is null");
        return out;
    }
    if (driver.execution.request_len > harness.limits.max_input_bytes) {
        out.harness.outcome = Outcome::Failed;
        out.harness.has_reached_limit = true;
        out.harness.reached_limit = LimitKind::InputBytes;
        copy_harness_detail(out.harness.detail, "input-bytes limit reached");
        return out;
    }
    // Initial u32 request plus at most UINT32_MAX resumes, each carrying an
    // exact nonnegative i32 recv result: the total remains below INT64_MAX.
    constexpr __int128_t kInputByteEnd = __int128_t{UINT32_MAX} * (__int128_t{INT32_MAX} + 1) + 1;
    range_int<0, kInputByteEnd> input_bytes = range_int{driver.execution.request_len};
    out.harness.input_bytes = input_bytes.to_u64();
    HandlerExecution execution = driver.execution;
    DeterministicEnvironment environment{};
    if (driver.environment != nullptr) {
        environment.reset(driver.environment->completions, driver.environment->completion_count);
        if (!environment.schedule_valid) {
            out.harness.outcome = Outcome::Invalid;
            copy_harness_detail(out.harness.detail, "deterministic completion schedule is invalid");
            return out;
        }
    }
    constexpr u64 kMaxHandlerTimeUs = u64{INT64_MAX};
    range_int<0> initial_time;
    if (!initial_time.try_set(driver.initial_virtual_time_us)) {
        out.harness.outcome = Outcome::Invalid;
        copy_harness_detail(out.harness.detail,
                            "initial virtual time exceeds the signed handler clock");
        return out;
    }
    environment.now_us = initial_time.to_u64();
    u64 requested_deadline;
    if (add_overflow(environment.now_us, harness.limits.max_virtual_time_us, &requested_deadline)) {
        out.harness.outcome = Outcome::Invalid;
        copy_harness_detail(out.harness.detail, "virtual deadline overflows the handler clock");
        return out;
    }
    const u64 virtual_deadline_us =
        requested_deadline > kMaxHandlerTimeUs ? kMaxHandlerTimeUs : requested_deadline;
    const u64* previous_virtual_clock = rut_helper_time_set_virtual_clock(&environment.now_us);
    struct VirtualClockRestore {
        const u64* previous;
        ~VirtualClockRestore() { rut_helper_time_set_virtual_clock(previous); }
    } virtual_clock_restore{previous_virtual_clock};
    const auto counter_exhausted = [&](LimitKind limit, const char* message) {
        out.harness.outcome = Outcome::Failed;
        out.harness.has_reached_limit = true;
        out.harness.reached_limit = limit;
        copy_harness_detail(out.harness.detail, message);
    };
    EventPublisher publisher{harness, out.harness};
    if (!publisher.emit(ObservationKind::HandlerEntered)) return out;
    jit::HandlerResult result = execution.invoke();

    while (result.action == jit::HandlerAction::Yield) {
        if (!publisher.emit(ObservationKind::HandlerYielded,
                            std::to_underlying(result.yield_kind),
                            result.yield_payload_u32()))
            return out;

        if (out.harness.handler_resumes >= harness.limits.max_handler_resumes) {
            out.harness.outcome = Outcome::Failed;
            out.harness.has_reached_limit = true;
            out.harness.reached_limit = LimitKind::HandlerResumes;
            copy_harness_detail(out.harness.detail, "handler-resumes limit reached");
            publisher.emit(ObservationKind::LimitReached,
                           out.harness.handler_resumes,
                           harness.limits.max_handler_resumes,
                           {"handler-resumes", 15});
            return out;
        }

        DeterministicCompletion event{};
        u64 earliest_timer_at_us = environment.now_us;
        CompletionStatus completion = CompletionStatus::Ready;
        if (result.yield_kind == jit::YieldKind::Timer ||
            (result.yield_kind == jit::YieldKind::Any && result.yield_payload_u32() != 0)) {
            const auto delay_us = range_int{result.yield_payload_u32()}.scaled_by<1000>();
            u64 next_time = environment.now_us;
            if (environment.now_us > virtual_deadline_us ||
                !try_add_to(&next_time, delay_us.to_u64()) || next_time > virtual_deadline_us)
                completion = CompletionStatus::TimeLimit;
            else
                earliest_timer_at_us = next_time;
        }
        if (completion == CompletionStatus::Ready) {
            const u32 yielded_target = result.yield_kind == jit::YieldKind::Any ||
                                               result.yield_kind == jit::YieldKind::Timer
                                           ? DeterministicCompletion::kAnyTarget
                                           : result.yield_payload_u32();
            completion = environment.next(result.yield_kind,
                                          yielded_target,
                                          earliest_timer_at_us,
                                          virtual_deadline_us,
                                          event);
        }
        const bool has_intrinsic_timer =
            result.yield_kind == jit::YieldKind::Timer ||
            (result.yield_kind == jit::YieldKind::Any && result.yield_payload_u32() != 0);
        if ((completion == CompletionStatus::Empty ||
             completion == CompletionStatus::KindMismatch) &&
            driver.auto_complete_timers && has_intrinsic_timer) {
            completion =
                environment.complete_timer(result.yield_payload_u32(), virtual_deadline_us, event);
        }

        if (completion == CompletionStatus::Empty || completion == CompletionStatus::KindMismatch ||
            completion == CompletionStatus::TargetMismatch) {
            out.harness.outcome = Outcome::Stalled;
            copy_harness_detail(out.harness.detail,
                                completion == CompletionStatus::Empty
                                    ? "handler yielded without a matching completion"
                                : completion == CompletionStatus::TargetMismatch
                                    ? "next completion targets a different resource"
                                    : "next completion does not satisfy yielded operation");
            return out;
        }
        if (completion == CompletionStatus::InvalidSchedule) {
            out.harness.outcome = Outcome::Invalid;
            copy_harness_detail(out.harness.detail, "deterministic completion schedule is invalid");
            return out;
        }
        if (completion == CompletionStatus::TooEarly) {
            out.harness.outcome = Outcome::Invalid;
            copy_harness_detail(out.harness.detail,
                                "completion is scheduled before the operation can finish");
            return out;
        }
        if (completion == CompletionStatus::TimeLimit) {
            out.harness.outcome = Outcome::Failed;
            out.harness.has_reached_limit = true;
            out.harness.reached_limit = LimitKind::VirtualDuration;
            copy_harness_detail(out.harness.detail, "virtual-duration limit reached");
            return out;
        }

        out.harness.virtual_time_us = environment.now_us;
        out.consumed_events = environment.cursor;
        if (event.data_len != 0 && event.kind != jit::YieldKind::Recv &&
            event.kind != jit::YieldKind::UpstreamRecv) {
            out.harness.outcome = Outcome::Invalid;
            copy_harness_detail(out.harness.detail, "scripted data requires a recv completion");
            return out;
        }
        range_int<0, __int128_t{INT32_MAX} + 1> received_bytes;
        if (!received_bytes.try_set(event.data_len) ||
            (received_bytes != 0 && received_bytes != event.result)) {
            out.harness.outcome = Outcome::Invalid;
            copy_harness_detail(out.harness.detail,
                                "recv result does not match scripted data length");
            return out;
        }
        range_int<0, kInputByteEnd> next_input;
        if (!next_input.try_set((input_bytes + received_bytes).value()) ||
            next_input > harness.limits.max_input_bytes) {
            out.harness.outcome = Outcome::Failed;
            out.harness.has_reached_limit = true;
            out.harness.reached_limit = LimitKind::InputBytes;
            copy_harness_detail(out.harness.detail, "input-bytes limit reached");
            return out;
        }
        input_bytes = next_input;
        out.harness.input_bytes = input_bytes.to_u64();
        if (range_int{out.harness.backend_completions} >= harness.limits.max_backend_completions ||
            !add_harness_count(&out.harness.backend_completions, range_constant<1>())) {
            out.harness.outcome = Outcome::Failed;
            out.harness.has_reached_limit = true;
            out.harness.reached_limit = LimitKind::BackendCompletions;
            copy_harness_detail(out.harness.detail, "backend-completions limit reached");
            return out;
        }
        if (event.logical_fault_point) {
            if (!add_harness_count(&out.harness.fault_points_reached, range_constant<1>())) {
                counter_exhausted(LimitKind::BackendCompletions, "fault-point counter exhausted");
                return out;
            }
            if (!publisher.emit(ObservationKind::FaultReached, u64(event.kind), event.target_id))
                return out;
        }
        if (event.injected_fault &&
            !add_harness_count(&out.harness.faults_injected, range_constant<1>())) {
            counter_exhausted(LimitKind::BackendCompletions, "injected-fault counter exhausted");
            return out;
        }
        const auto result_range = range_int{event.result};
        const u64 kResultBits =
            result_range.value() >= 0
                ? result_range.max(range_constant<0>()).to_u64()
                : (ModularBits<u64>{0} -
                   ModularBits<u64>{
                       (range_constant<0>() - result_range).max(range_constant<0>()).to_u64()})
                      .bits();
        if (event.injected_fault &&
            !publisher.emit(ObservationKind::FaultInjected, u64(event.kind), kResultBits))
            return out;
        if (!publisher.emit(ObservationKind::WaitCompleted, u64(event.kind), kResultBits))
            return out;
        if (!add_harness_count(&out.harness.handler_resumes, range_constant<1>())) {
            counter_exhausted(LimitKind::HandlerResumes, "handler-resume counter exhausted");
            return out;
        }
        result = execution.resume(result, event.kind, event.result);
        if (!publisher.emit(
                ObservationKind::HandlerResumed, u64(event.kind), out.harness.handler_resumes))
            return out;
    }

    out.terminal = result;
    out.has_terminal = true;
    if (!publisher.emit(ObservationKind::HandlerTerminated,
                        std::to_underlying(result.action),
                        result.action == jit::HandlerAction::ReturnStatus ? result.status_code
                                                                          : result.upstream_id))
        return out;
    out.harness.outcome = Outcome::Passed;
    out.harness.phase = Phase::Observe;
    return out;
}

}  // namespace rut::harness
