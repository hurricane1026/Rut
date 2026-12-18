#include "rut/harness/scripted_environment.h"

namespace rut::harness {

namespace {

bool is_upstream_kind(jit::YieldKind kind) {
    return kind == jit::YieldKind::UpstreamConnect || kind == jit::YieldKind::UpstreamRecv ||
           kind == jit::YieldKind::UpstreamSend || kind == jit::YieldKind::HttpGet ||
           kind == jit::YieldKind::HttpPost;
}

bool target_matches(u32 expected, u32 actual) {
    return expected == DeterministicCompletion::kAnyTarget || expected == actual;
}

}  // namespace

bool ScriptedEnvironment::add_completion(jit::YieldKind kind,
                                         i32 result,
                                         u64 at_us,
                                         u32 target_id) {
    range_int<0, kMaxCompletions> slot;
    range_int<0, __int128_t{UINT32_MAX} + 1> order;
    if (!slot.try_set(completion_count.value()) || !order.try_set(next_order.value())) return false;
    if (completion_count != 0) {
        range_int<1, kMaxCompletions + 1> nonempty;
        if (!nonempty.try_set(completion_count.value())) return false;
        const auto previous = nonempty - range_constant<1>();
        if (at_us < previous.at(base_completions).at_us) return false;
    }
    auto& completion = slot.at(base_completions);
    completion_count = slot + range_constant<1>();
    completion = {};
    completion.kind = kind;
    completion.result = result;
    completion.at_us = at_us;
    completion.order = order.to<decltype(DeterministicCompletion::order)>();
    next_order = order + range_constant<1>();
    completion.target_id = target_id;
    completion.logical_fault_point = true;
    return true;
}

bool ScriptedEnvironment::add_upstream_recv(u32 upstream_id, const u8* bytes, u32 len, u64 at_us) {
    range_int<0, kMaxDataBytes + 1> length;
    range_int<0, kMaxDataBytes + 1> next_length;
    if ((len != 0 && bytes == nullptr) || !length.try_set(len) ||
        !next_length.try_set((data_len + length).value()))
        return false;
    const auto offset = data_len;
    bool more_bytes = true;
    for (range_int<0, kMaxDataBytes> i; more_bytes && i < length.value();
         more_bytes = i.try_set((i + range_constant<1>()).value())) {
        range_int<0, kMaxDataBytes> slot;
        if (!slot.try_set((offset + i).value())) return false;
        slot.at(data) = bytes[i.index()];
    }
    if (!add_upstream(jit::YieldKind::UpstreamRecv,
                      upstream_id,
                      length.to<decltype(DeterministicCompletion::result)>(),
                      at_us)) {
        return false;
    }
    data_len = next_length;
    range_int<1, kMaxCompletions + 1> nonempty;
    if (!nonempty.try_set(completion_count.value())) return false;
    const auto last = nonempty - range_constant<1>();
    auto& completion = last.at(base_completions);
    range_int<0, kMaxDataBytes> slot;
    completion.data = slot.try_set(offset.value()) ? data + slot.index() : data + offset.index();
    completion.data_len = length.to<decltype(DeterministicCompletion::data_len)>();
    return true;
}

bool ScriptedEnvironment::add_upstream(jit::YieldKind operation,
                                       u32 upstream_id,
                                       i32 result,
                                       u64 at_us) {
    if (!is_upstream_kind(operation)) return false;
    return add_completion(operation, result, at_us, upstream_id);
}

bool ScriptedEnvironment::inject_fault(jit::YieldKind kind,
                                       u32 occurrence,
                                       i32 result,
                                       u32 target_id) {
    range_int<0, kMaxFaults> slot;
    if (!slot.try_set(fault_count.value()) || occurrence == 0) return false;
    slot.at(faults) = {kind, occurrence, result, target_id};
    fault_count = slot + range_constant<1>();
    return true;
}

bool ScriptedEnvironment::prepare_run() {
    bool more_completions = true;
    for (range_int<0, kMaxCompletions> i; more_completions && i < completion_count.value();
         more_completions = i.try_set((i + range_constant<1>()).value())) {
        i.at(run_completions) = i.at(base_completions);
    }

    bool more_faults = true;
    for (range_int<0, kMaxFaults> f; more_faults && f < fault_count.value();
         more_faults = f.try_set((f + range_constant<1>()).value())) {
        range_int<0, kMaxCompletions + 1> occurrence;
        more_completions = true;
        for (range_int<0, kMaxCompletions> i; more_completions && i < completion_count.value();
             more_completions = i.try_set((i + range_constant<1>()).value())) {
            auto& completion = i.at(run_completions);
            const auto& fault = f.at(faults);
            if (completion.kind != fault.kind ||
                !target_matches(fault.target_id, completion.target_id))
                continue;
            if (!occurrence.try_set((occurrence + range_constant<1>()).value())) return false;
            if (occurrence != fault.occurrence) continue;
            completion.result = fault.result;
            if (fault.result < 0) {
                completion.data = nullptr;
                completion.data_len = 0;
            }
            completion.injected_fault = true;
            break;
        }
    }

    runtime.reset(run_completions, completion_count.to<decltype(runtime.completion_count)>());
    return runtime.schedule_valid;
}

void ScriptedEnvironment::clear() {
    completion_count = range_constant<0>();
    fault_count = range_constant<0>();
    data_len = range_constant<0>();
    next_order = range_constant<1>();
    runtime.reset();
}

bool ScriptedEnvironment::has_upstream_steps() const {
    bool more_completions = true;
    for (range_int<0, kMaxCompletions> i; more_completions && i < completion_count.value();
         more_completions = i.try_set((i + range_constant<1>()).value())) {
        if (is_upstream_kind(i.at(base_completions).kind)) return true;
    }
    return false;
}

}  // namespace rut::harness
