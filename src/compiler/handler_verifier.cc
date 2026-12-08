#include "rut/common/range_int.h"
#include "rut/common/types.h"
#include "rut/compiler/concurrency_verifier.h"
#include "rut/compiler/verifier.h"
#include "rut/runtime/arena.h"

namespace rut::rir {
namespace {

// Cross-check the packed ABI contract against the RIR wait-arm encoding,
// including reserved bytes and both payload classes (zero/nonzero).
static_assert(
    [] {
        for (u32 byte = 0; byte < 256; ++byte) {
            for (u32 payload = 0; payload <= 1; ++payload) {
                const auto kind = static_cast<u8>(byte);
                const auto contract =
                    jit::yield_contract(static_cast<jit::YieldKind>(kind), payload);
                const auto primary = verify_runtime_pending_op_arm_mask(contract.primary);
                const auto secondary = verify_runtime_pending_op_arm_mask(contract.secondary);
                if ((contract.primary == jit::YieldArm::None) != (primary == 0) ||
                    (contract.secondary == jit::YieldArm::None) != (secondary == 0))
                    return false;
                if (contract.secondary != jit::YieldArm::None &&
                    (contract.secondary != jit::YieldArm::Timer || primary == 0))
                    return false;
                if ((contract.primary == jit::YieldArm::None) !=
                    (verify_callback_for_arm(contract.primary) == VerifyRuntimeCallbackSlot::None))
                    return false;
                if ((primary & secondary) != 0 ||
                    (primary | secondary) != verify_yield_default_arm_mask(kind, payload))
                    return false;
            }
        }
        return true;
    }(),
    "Yield contract disagrees with RIR wait arms");

VerifyIssueCode issue_code(verify::Issue issue) {
    switch (issue) {
        case verify::Issue::Livelock:
            return VerifyIssueCode::HandlerLivelock;
        case verify::Issue::Deadlock:
            return VerifyIssueCode::HandlerDeadlock;
        case verify::Issue::OutOfMemory:
        case verify::Issue::StateLimit:
        case verify::Issue::EdgeLimit:
        case verify::Issue::WorkLimit:
            return VerifyIssueCode::ConcurrentVerificationLimit;
        case verify::Issue::None:
        case verify::Issue::InvalidModel:
        case verify::Issue::UnsafeAction:
        case verify::Issue::InvariantViolation:
        case verify::Issue::ResourceLeak:
            return VerifyIssueCode::ConcurrentProtocolFailure;
    }
    return VerifyIssueCode::ConcurrentProtocolFailure;
}

VerifyResult failure(const verify::Result& checked,
                     const verify::Model& model,
                     u32 function_index,
                     VerifySummary summary) {
    auto result = verify_fail(summary,
                              issue_code(checked.issue),
                              function_index,
                              checked.witness.locations[0],
                              0,
                              checked.action,
                              static_cast<u32>(checked.issue));
    result.issue.trace_truncated = checked.trace_truncated;
    result.issue.trace_has_actors = model.actor_count > 1;
    const i64 trace_count = range_int{checked.trace_count}.value();
    constexpr i64 kMaxTrace = range_constant<VerifyIssue::kMaxTrace>().value();
    const i64 cycle_start = range_int{checked.cycle_start}.value();
    for (i64 i = 0; i < trace_count; ++i) {
        if (i == kMaxTrace) {
            result.issue.trace_truncated = true;
            break;
        }
        const u32 kAction = checked.trace[i].action;
        const u8 kActor = kAction == verify::kNoIndex ? 0 : model.actions[kAction].actor;
        result.issue.trace_actors[i] = kActor;
        result.issue.trace[result.issue.trace_count++] = checked.trace[i].state.locations[kActor];
        if (i == cycle_start && !range_int{i}.to(&result.issue.cycle_start))
            result.issue.cycle_start = 255;
    }
    return result;
}

}  // namespace

VerifyResult build_handler_protocol_model(const VerifyHandlerAutomaton& automaton,
                                          u32 root,
                                          const VerifyPeerEnvironment* environment,
                                          VerifyHandlerProtocolModel& out,
                                          u32 function_index,
                                          VerifySummary summary) {
    out.model = {};
    out.arena.destroy();
    if (!automaton.node_count || automaton.node_count > VerifyHandlerAutomaton::kMaxNodes ||
        root >= automaton.node_count)
        return verify_fail(summary, VerifyIssueCode::InvalidHandlerAutomaton, function_index);
    for (u32 i = 0; i < automaton.node_count; ++i) {
        const auto& node = automaton.nodes[i];
        const u32 kExpected = node.kind == VerifyHandlerNodeKind::Terminal ? 0u
                              : node.kind == VerifyHandlerNodeKind::Branch ? 2u
                                                                           : 1u;
        if (node.kind > VerifyHandlerNodeKind::Yield || node.target_count != kExpected)
            return verify_fail(
                summary, VerifyIssueCode::InvalidHandlerAutomaton, function_index, i);
        if (node.kind == VerifyHandlerNodeKind::Yield &&
            (!node.wait_arm_mask || node.wait_arm_mask >= 64))
            return verify_fail(summary,
                               VerifyIssueCode::ConcurrentProtocolFailure,
                               function_index,
                               i,
                               node.inst_index,
                               node.wait_arm_mask);
        for (u32 j = 0; j < node.target_count; ++j)
            if (node.targets[j] >= automaton.node_count)
                return verify_fail(summary,
                                   VerifyIssueCode::InvalidHandlerAutomaton,
                                   function_index,
                                   i,
                                   node.inst_index,
                                   node.targets[j]);
    }
    if (!out.arena.init(4096))
        return verify_fail(summary, VerifyIssueCode::ConcurrentVerificationLimit, function_index);
    const verify::Model* peers = environment ? environment->model : nullptr;
    const u32 kBindingCount = environment ? environment->binding_count : 0;
    if (environment &&
        (!peers || !peers->actor_count || peers->actor_count >= verify::kMaxActors ||
         (peers->action_count && !peers->actions) || (kBindingCount && !environment->bindings) ||
         kBindingCount > automaton.node_count))
        return verify_fail(summary, VerifyIssueCode::ConcurrentProtocolFailure, function_index);
    // Validate contracts before allocation. OR arms are separate transitions,
    // never a conjunction of completion prerequisites.
    for (u32 i = 0; i < kBindingCount; ++i) {
        const auto& binding = environment->bindings[i];
        if (binding.block_index >= automaton.node_count)
            return verify_fail(summary, VerifyIssueCode::ConcurrentProtocolFailure, function_index);
        const auto& node = automaton.nodes[binding.block_index];
        if (node.kind != VerifyHandlerNodeKind::Yield || !node.wait_arm_mask ||
            binding.arm_count > 2 || (binding.submit_require_set & binding.submit_require_clear))
            return verify_fail(summary,
                               VerifyIssueCode::ConcurrentProtocolFailure,
                               function_index,
                               binding.block_index);
        u8 covered = 0;
        if (binding.arm_count) {
            if (binding.completion_set || binding.completion_clear)
                return verify_fail(summary,
                                   VerifyIssueCode::ConcurrentProtocolFailure,
                                   function_index,
                                   binding.block_index);
            for (u32 arm = 0; arm < binding.arm_count; ++arm) {
                const u8 kMask = binding.arms[arm].arm_mask;
                if (!kMask || (kMask & (kMask - 1)) || (covered & kMask))
                    return verify_fail(summary,
                                       VerifyIssueCode::ConcurrentProtocolFailure,
                                       function_index,
                                       binding.block_index);
                covered |= kMask;
            }
        } else {
            if (node.wait_arm_mask & (node.wait_arm_mask - 1))
                return verify_fail(summary,
                                   VerifyIssueCode::ConcurrentProtocolFailure,
                                   function_index,
                                   binding.block_index);
            covered = node.wait_arm_mask;
        }
        if (covered != node.wait_arm_mask)
            return verify_fail(summary,
                               VerifyIssueCode::ConcurrentProtocolFailure,
                               function_index,
                               binding.block_index);
        for (u32 previous = 0; previous < i; ++previous)
            if (environment->bindings[previous].block_index == binding.block_index)
                return verify_fail(summary,
                                   VerifyIssueCode::ConcurrentProtocolFailure,
                                   function_index,
                                   binding.block_index);
    }
    const u32 kPeerActions = peers ? peers->action_count : 0;
    if (kPeerActions > (1u << 20))
        return verify_fail(summary, VerifyIssueCode::ConcurrentVerificationLimit, function_index);
    auto* actions = out.arena.alloc_array<verify::Action>(automaton.node_count * 2 +
                                                          kBindingCount * 2 + kPeerActions);
    if (!actions)
        return verify_fail(summary, VerifyIssueCode::ConcurrentVerificationLimit, function_index);
    verify::Model model{};
    const u32 kDone = automaton.node_count + kBindingCount;
    if (peers) {
        range_int<0, verify::kMaxActors> peer_actors;
        if (!peer_actors.try_set(peers->actor_count))
            return verify_fail(summary, VerifyIssueCode::ConcurrentProtocolFailure, function_index);
        model.actor_count = (peer_actors + range_constant<1>()).to<u8>();
    } else {
        model.actor_count = 1;
    }
    range_int<0, UINT16_MAX> done;
    range_int<0, UINT16_MAX + 1> root_loc;
    if (!done.try_set(kDone) || !root_loc.try_set(root))
        return verify_fail(summary, VerifyIssueCode::ConcurrentVerificationLimit, function_index);
    model.actors[0] = {(done + range_constant<1>()).to<u16>(), root_loc.to<u16>(), done.to<u16>()};
    model.actions = actions;
    if (peers) {
        model.initial_bits = peers->initial_bits;
        model.terminal_clear = peers->terminal_clear;
        model.weak_fairness = peers->weak_fairness;
        model.invariants = peers->invariants;
        model.invariant_count = peers->invariant_count;
        for (u32 a = 0; a < peers->actor_count; ++a) model.actors[a + 1] = peers->actors[a];
        for (u32 i = 0; i < kPeerActions; ++i) {
            if (peers->actions[i].actor >= peers->actor_count)
                return verify_fail(
                    summary, VerifyIssueCode::ConcurrentProtocolFailure, function_index);
            auto action = peers->actions[i];
            ++action.actor;
            actions[model.action_count++] = action;
        }
    }
    for (u32 i = 0; i < automaton.node_count; ++i) {
        const auto& node = automaton.nodes[i];
        const VerifyPeerBinding* binding = nullptr;
        u32 binding_index = 0;
        for (u32 j = 0; j < kBindingCount; ++j)
            if (environment->bindings[j].block_index == i) {
                binding = &environment->bindings[j];
                binding_index = j;
                break;
            }
        if (binding) {
            auto& submit = actions[model.action_count++];
            submit.from = static_cast<u16>(i);
            range_int<0, UINT16_MAX + 1> wait_loc;
            if (!wait_loc.try_set(
                    (range_int{automaton.node_count} + range_int{binding_index}).value()))
                return verify_fail(
                    summary, VerifyIssueCode::ConcurrentVerificationLimit, function_index);
            submit.to = wait_loc.to<u16>();
            submit.set = binding->submit_set;
            submit.assert_set = binding->submit_require_set;
            submit.assert_clear = binding->submit_require_clear;
            const u32 kArms = binding->arm_count ? binding->arm_count : 1;
            for (u32 arm = 0; arm < kArms; ++arm) {
                auto& complete = actions[model.action_count++];
                complete.from = submit.to;
                complete.to = static_cast<u16>(node.targets[0]);
                complete.guard_set = binding->arm_count ? binding->arms[arm].completion_set
                                                        : binding->completion_set;
                complete.clear = binding->arm_count ? binding->arms[arm].completion_clear
                                                    : binding->completion_clear;
            }
            continue;
        }
        if (environment && environment->require_all_yields_bound &&
            node.kind == VerifyHandlerNodeKind::Yield)
            return verify_fail(
                summary, VerifyIssueCode::ConcurrentProtocolFailure, function_index, i);
        const u32 kCount = node.kind == VerifyHandlerNodeKind::Terminal ? 1 : node.target_count;
        for (u32 target = 0; target < kCount; ++target) {
            auto& action = actions[model.action_count++];
            action.from = static_cast<u16>(i);
            action.to = static_cast<u16>(
                node.kind == VerifyHandlerNodeKind::Terminal ? kDone : node.targets[target]);
        }
    }
    out.model = model;
    VerifyResult result{};
    result.summary = summary;
    return result;
}

VerifyResult verify_handler_concurrency(const VerifyHandlerAutomaton& automaton,
                                        u32 root,
                                        u32 function_index,
                                        VerifySummary summary,
                                        verify::Limits limits,
                                        const VerifyPeerEnvironment* environment) {
    VerifyHandlerProtocolModel protocol_model;
    const auto kBuilt = build_handler_protocol_model(
        automaton, root, environment, protocol_model, function_index, summary);
    if (!kBuilt.ok) return kBuilt;
    const auto& model = protocol_model.model;
    const auto* peers = environment ? environment->model : nullptr;
    const u32 kDone = model.actors[0].terminal;
    // A yield edge abstracts eventual completion (or failure) of the submitted
    // operation. It does not assume that errors, a close, or a particular
    // branch will eventually be chosen. A successful-yield cycle is livelock
    // even when it has an optional terminal/error exit.
    verify::Limits route_limits = limits;
    if (!peers) {
        route_limits.states =
            limits.states < automaton.node_count + 1 ? limits.states : automaton.node_count + 1;
        route_limits.edges = limits.edges < model.action_count ? limits.edges : model.action_count;
    }
    const auto kProgress = verify::check(model, route_limits);
    if (!kProgress.ok) {
        auto result = failure(kProgress, model, function_index, summary);
        if (peers) {
            result.issue.trace_is_protocol = true;
            const u32 kLocation = kProgress.witness.locations[0];
            if (kLocation >= automaton.node_count && kLocation < kDone)
                result.issue.block_index =
                    environment->bindings[kLocation - automaton.node_count].block_index;
            else if (kLocation == kDone)
                for (u32 i = 0; i < automaton.node_count; ++i)
                    if (automaton.nodes[i].kind == VerifyHandlerNodeKind::Terminal) {
                        result.issue.block_index = i;
                        break;
                    }
        }
        return result;
    }

    bool checked_masks[64]{};
    for (u32 i = 0; i < automaton.node_count; ++i) {
        const auto& node = automaton.nodes[i];
        if (node.kind != VerifyHandlerNodeKind::Yield) continue;
        const u8 kMask = node.wait_arm_mask;
        if (kMask >= 64)
            return verify_fail(summary,
                               VerifyIssueCode::ConcurrentProtocolFailure,
                               function_index,
                               i,
                               node.inst_index,
                               kMask);
        if (checked_masks[kMask]) continue;
        // Check ordered capability pairs across event kinds and arm counts.
        bool checked_second[64]{};
        for (u32 j = 0; j < automaton.node_count; ++j) {
            const auto& second = automaton.nodes[j];
            if (second.kind != VerifyHandlerNodeKind::Yield) continue;
            const u8 kSecondMask = second.wait_arm_mask;
            if (kSecondMask >= 64)
                return verify_fail(summary,
                                   VerifyIssueCode::ConcurrentProtocolFailure,
                                   function_index,
                                   j,
                                   second.inst_index,
                                   kSecondMask);
            if (checked_second[kSecondMask]) continue;
            verify::WaitProtocolModel protocol{};
            if (!verify::build_wait_protocol_model(kMask, kSecondMask, protocol))
                return verify_fail(summary,
                                   VerifyIssueCode::ConcurrentProtocolFailure,
                                   function_index,
                                   i,
                                   node.inst_index,
                                   kMask);
            verify::Limits protocol_limits = limits;
            protocol_limits.states = limits.states < 32768 ? limits.states : 32768;
            protocol_limits.edges = limits.edges < 262144 ? limits.edges : 262144;
            const auto kRaces = verify::check(protocol.model, protocol_limits);
            if (!kRaces.ok) {
                auto result = failure(kRaces, protocol.model, function_index, summary);
                result.issue.block_index = i;
                result.issue.trace_is_protocol = true;
                return result;
            }
            checked_second[kSecondMask] = true;
        }
        checked_masks[kMask] = true;
    }
    VerifyResult result{};
    result.summary = summary;
    return result;
}

}  // namespace rut::rir
