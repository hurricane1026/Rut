#include "rut/common/range_int.h"
#include "rut/common/types.h"
#include "rut/compiler/concurrency_verifier.h"
#include "rut/compiler/verifier.h"
#include "rut/runtime/arena.h"
#include "safecpp/checked_index_range.h"
#include <utility>

namespace rut::rir {
namespace {

constexpr i64 kMaxNodes = VerifyHandlerAutomaton::kMaxNodes;
constexpr i64 kMaxPeerActions = 1u << 20u;
constexpr i64 kMaxActions = kMaxPeerActions + kMaxNodes * 4;
using NodeCount = range_int<0, kMaxNodes + 1>;
using NodeIndex = range_int<0, kMaxNodes>;
using ActionCount = range_int<0, kMaxActions + 1>;

struct ActionAppender {
    verify::Action* actions;
    ActionCount capacity;

    [[nodiscard]] verify::Action* next(verify::Model* model) const {
        range_int<0, kMaxActions> slot;
        if (!slot.try_set(model->action_count) || slot >= capacity.value()) return nullptr;
        auto* result = &actions[slot.index()];
        model->action_count = (slot + range_constant<1>()).to<decltype(model->action_count)>();
        return result;
    }
};

// Cross-check the packed ABI contract against the RIR wait-arm encoding,
// including reserved bytes and both payload classes (zero/nonzero).
static_assert(
    [] {
        for (const auto byte : ::safecpp::checked_index_range<256>::constant<256>()) {
            for (::safecpp::range_int<0, 3> payload; payload <= 1; ++payload) {
                const auto kind = bounded_remainder<256>(byte.to<unsigned>()).to<u8>();
                const auto contract =
                    jit::yield_contract(jit::YieldKind{kind}, payload.to<unsigned>());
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
                    (primary | secondary) !=
                        range_int{verify_yield_default_arm_mask(kind, payload.to<unsigned>())}
                            .value())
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
                              std::to_underlying(checked.issue));
    result.issue.trace_truncated = checked.trace_truncated;
    result.issue.trace_has_actors = model.actor_count > 1;
    const auto requested = range_int{checked.trace_count};
    const auto copied = requested.min(range_constant<VerifyIssue::kMaxTrace>());
    if (requested > VerifyIssue::kMaxTrace) result.issue.trace_truncated = true;
    for (range_int<0, VerifyIssue::kMaxTrace> i; i < copied.value();) {
        const auto& entry = i.at(checked.trace);
        const auto action = entry.action;
        const auto actor_code = action == verify::kNoIndex ? 0 : model.actions[action].actor;
        range_int<0, verify::kMaxActors> actor;
        if (!actor.try_set(actor_code)) {
            result.issue.trace_truncated = true;
            break;
        }
        i.at(result.issue.trace_actors) = actor.to<decltype(verify::Action::actor)>();
        i.at(result.issue.trace) = actor.at(entry.state.locations);
        result.issue.trace_count =
            (i + range_constant<1>()).to<decltype(result.issue.trace_count)>();
        if (i == checked.cycle_start)
            result.issue.cycle_start = i.to<decltype(result.issue.cycle_start)>();
        if (!i.try_set((i + range_constant<1>()).value())) break;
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
    range_int<1, kMaxNodes + 1> nodes;
    NodeIndex root_loc;
    if (!nodes.try_set(automaton.node_count) || !root_loc.try_set(root) ||
        root_loc >= nodes.value())
        return verify_fail(summary, VerifyIssueCode::InvalidHandlerAutomaton, function_index);
    bool validate_nodes = true;
    for (NodeIndex i; validate_nodes && i < nodes.value();
         validate_nodes = i.try_set((i + range_constant<1>()).value())) {
        const auto& node = i.at(automaton.nodes);
        const auto kExpected = node.kind == VerifyHandlerNodeKind::Terminal ? 0u
                               : node.kind == VerifyHandlerNodeKind::Branch ? 2u
                                                                            : 1u;
        if (node.kind > VerifyHandlerNodeKind::Yield || node.target_count != kExpected)
            return verify_fail(summary,
                               VerifyIssueCode::InvalidHandlerAutomaton,
                               function_index,
                               i.to<decltype(VerifyIssue::block_index)>());
        if (node.kind == VerifyHandlerNodeKind::Yield &&
            (!node.wait_arm_mask || node.wait_arm_mask >= 64))
            return verify_fail(summary,
                               VerifyIssueCode::ConcurrentProtocolFailure,
                               function_index,
                               i.to<decltype(VerifyIssue::block_index)>(),
                               node.inst_index,
                               node.wait_arm_mask);
        bool validate_targets = true;
        for (range_int<0, 2> j; validate_targets && j < node.target_count;
             validate_targets = j.try_set((j + range_constant<1>()).value()))
            if (nodes <= j.at(node.targets))
                return verify_fail(summary,
                                   VerifyIssueCode::InvalidHandlerAutomaton,
                                   function_index,
                                   i.to<decltype(VerifyIssue::block_index)>(),
                                   node.inst_index,
                                   j.at(node.targets));
    }
    if (!out.arena.init(4096))
        return verify_fail(summary, VerifyIssueCode::ConcurrentVerificationLimit, function_index);
    const verify::Model* peers = environment ? environment->model : nullptr;
    NodeCount bindings;
    range_int<1, verify::kMaxActors> peer_actors;
    if (environment && (!peers || !peer_actors.try_set(peers->actor_count) ||
                        (peers->action_count && !peers->actions) ||
                        (environment->binding_count && !environment->bindings) ||
                        !bindings.try_set(environment->binding_count) || bindings > nodes.value()))
        return verify_fail(summary, VerifyIssueCode::ConcurrentProtocolFailure, function_index);
    // Validate contracts before allocation. OR arms are separate transitions,
    // never a conjunction of completion prerequisites.
    bool validate_bindings = true;
    for (NodeIndex i; validate_bindings && i < bindings.value();
         validate_bindings = i.try_set((i + range_constant<1>()).value())) {
        const auto& binding = environment->bindings[i.index()];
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
            bool validate_arms = true;
            for (range_int<0, 2> arm; validate_arms && arm < binding.arm_count;
                 validate_arms = arm.try_set((arm + range_constant<1>()).value())) {
                const auto kMask = arm.at(binding.arms).arm_mask;
                const u64 mask_bits = kMask;
                range_int<1, 256> positive_mask;
                if (!positive_mask.try_set(mask_bits) ||
                    (mask_bits & (positive_mask - range_constant<1>()).to_u64()) ||
                    (covered & kMask))
                    return verify_fail(summary,
                                       VerifyIssueCode::ConcurrentProtocolFailure,
                                       function_index,
                                       binding.block_index);
                covered |= kMask;
            }
        } else {
            const u64 wait_mask_bits = node.wait_arm_mask;
            if (__builtin_popcountll(wait_mask_bits) > 1)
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
        bool previous_bindings = true;
        for (NodeIndex previous; previous_bindings && previous < i.value();
             previous_bindings = previous.try_set((previous + range_constant<1>()).value()))
            if (environment->bindings[previous.index()].block_index == binding.block_index)
                return verify_fail(summary,
                                   VerifyIssueCode::ConcurrentProtocolFailure,
                                   function_index,
                                   binding.block_index);
    }
    range_int<0, kMaxPeerActions + 1> peer_actions;
    if (!peer_actions.try_set(peers ? peers->action_count : 0))
        return verify_fail(summary, VerifyIssueCode::ConcurrentVerificationLimit, function_index);
    const auto capacity = nodes.scaled_by<2>() + bindings.scaled_by<2>() + peer_actions;
    auto* actions = out.arena.alloc_array<verify::Action>(capacity);
    if (!actions)
        return verify_fail(summary, VerifyIssueCode::ConcurrentVerificationLimit, function_index);
    const ActionAppender append{actions, capacity};
    verify::Model model{};
    const auto done = nodes + bindings;
    model.actor_count =
        peers ? (peer_actors + range_constant<1>()).to<decltype(model.actor_count)>() : 1;
    model.actors[0] = {(done + range_constant<1>()).to<decltype(verify::Actor::location_count)>(),
                       root_loc.to<decltype(verify::Actor::initial)>(),
                       done.to<decltype(verify::Actor::terminal)>()};
    model.actions = actions;
    if (peers) {
        model.initial_bits = peers->initial_bits;
        model.terminal_clear = peers->terminal_clear;
        model.weak_fairness = peers->weak_fairness;
        model.invariants = peers->invariants;
        model.invariant_count = peers->invariant_count;
        bool copy_actors = true;
        for (range_int<0, verify::kMaxActors - 1> a; copy_actors && a < peer_actors.value();
             copy_actors = a.try_set((a + range_constant<1>()).value()))
            (a + range_constant<1>()).at(model.actors) = a.at(peers->actors);
        bool copy_actions = true;
        for (range_int<0, kMaxPeerActions> i; copy_actions && i < peer_actions.value();
             copy_actions = i.try_set((i + range_constant<1>()).value())) {
            auto action = peers->actions[i.index()];
            range_int<0, verify::kMaxActors - 1> actor;
            if (!actor.try_set(action.actor) || actor >= peer_actors.value())
                return verify_fail(
                    summary, VerifyIssueCode::ConcurrentProtocolFailure, function_index);
            action.actor = (actor + range_constant<1>()).to<decltype(action.actor)>();
            auto* destination = append.next(&model);
            if (!destination)
                return verify_fail(
                    summary, VerifyIssueCode::ConcurrentVerificationLimit, function_index);
            *destination = action;
        }
    }
    bool generate_nodes = true;
    for (NodeIndex i; generate_nodes && i < nodes.value();
         generate_nodes = i.try_set((i + range_constant<1>()).value())) {
        const auto& node = i.at(automaton.nodes);
        const VerifyPeerBinding* binding = nullptr;
        NodeIndex binding_index;
        bool find_binding = true;
        for (NodeIndex j; find_binding && j < bindings.value();
             find_binding = j.try_set((j + range_constant<1>()).value()))
            if (i == environment->bindings[j.index()].block_index) {
                binding = &environment->bindings[j.index()];
                binding_index = j;
                break;
            }

        if (binding) {
            auto* submitted = append.next(&model);
            if (!submitted)
                return verify_fail(
                    summary, VerifyIssueCode::ConcurrentVerificationLimit, function_index);
            auto& submit = *submitted;
            submit.from = i.to<decltype(submit.from)>();
            const auto wait_loc = nodes + binding_index;
            submit.to = wait_loc.to<decltype(submit.to)>();
            submit.set = binding->submit_set;
            submit.assert_set = binding->submit_require_set;
            submit.assert_clear = binding->submit_require_clear;
            range_int<1, 3> arms;
            if (!arms.try_set(binding->arm_count ? binding->arm_count : 1))
                return verify_fail(
                    summary, VerifyIssueCode::ConcurrentProtocolFailure, function_index);
            NodeIndex target;
            if (!target.try_set(node.targets[0]))
                return verify_fail(
                    summary, VerifyIssueCode::InvalidHandlerAutomaton, function_index);
            bool complete_arms = true;
            for (range_int<0, 2> arm; complete_arms && arm < arms.value();
                 complete_arms = arm.try_set((arm + range_constant<1>()).value())) {
                auto* completed = append.next(&model);
                if (!completed)
                    return verify_fail(
                        summary, VerifyIssueCode::ConcurrentVerificationLimit, function_index);
                auto& complete = *completed;
                complete.from = submit.to;
                complete.to = target.to<decltype(complete.to)>();
                complete.guard_set = binding->arm_count ? arm.at(binding->arms).completion_set
                                                        : binding->completion_set;
                complete.clear = binding->arm_count ? arm.at(binding->arms).completion_clear
                                                    : binding->completion_clear;
            }
            continue;
        }
        if (environment && environment->require_all_yields_bound &&
            node.kind == VerifyHandlerNodeKind::Yield)
            return verify_fail(summary,
                               VerifyIssueCode::ConcurrentProtocolFailure,
                               function_index,
                               i.to<decltype(VerifyIssue::block_index)>());
        const auto count = node.kind == VerifyHandlerNodeKind::Terminal ? 1 : node.target_count;
        bool generate_targets = true;
        for (range_int<0, 2> target; generate_targets && target < count;
             generate_targets = target.try_set((target + range_constant<1>()).value())) {
            auto* generated = append.next(&model);
            if (!generated)
                return verify_fail(
                    summary, VerifyIssueCode::ConcurrentVerificationLimit, function_index);
            auto& action = *generated;
            action.from = i.to<decltype(action.from)>();
            if (node.kind == VerifyHandlerNodeKind::Terminal) {
                action.to = done.to<decltype(action.to)>();
            } else {
                NodeIndex destination;
                if (!destination.try_set(target.at(node.targets)))
                    return verify_fail(
                        summary, VerifyIssueCode::InvalidHandlerAutomaton, function_index);
                action.to = destination.to<decltype(action.to)>();
            }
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
    const auto done = range_int{model.actors[0].terminal};
    range_int<1, kMaxNodes + 1> nodes;
    if (!nodes.try_set(automaton.node_count))
        return verify_fail(summary, VerifyIssueCode::InvalidHandlerAutomaton, function_index);
    // A yield edge abstracts eventual completion (or failure) of the submitted
    // operation. It does not assume that errors, a close, or a particular
    // branch will eventually be chosen. A successful-yield cycle is livelock
    // even when it has an optional terminal/error exit.
    verify::Limits route_limits = limits;
    if (!peers) {
        route_limits.states = range_int{limits.states}
                                  .min(nodes + range_constant<1>())
                                  .to<decltype(route_limits.states)>();
        route_limits.edges = limits.edges < model.action_count ? limits.edges : model.action_count;
    }
    const auto kProgress = verify::check(model, route_limits);
    if (!kProgress.ok) {
        auto result = failure(kProgress, model, function_index, summary);
        if (peers) {
            result.issue.trace_is_protocol = true;
            const auto location = range_int{kProgress.witness.locations[0]};
            if (location >= nodes.value() && location < done.value()) {
                NodeIndex binding;
                if (binding.try_set((location - nodes).value()))
                    result.issue.block_index = environment->bindings[binding.index()].block_index;
                else
                    result.issue.trace_truncated = true;
            } else if (location == done.value()) {
                bool find_terminal = true;
                for (NodeIndex i; find_terminal && i < nodes.value();
                     find_terminal = i.try_set((i + range_constant<1>()).value()))
                    if (i.at(automaton.nodes).kind == VerifyHandlerNodeKind::Terminal) {
                        result.issue.block_index = i.to<decltype(result.issue.block_index)>();
                        break;
                    }
            }
        }
        return result;
    }

    bool checked_masks[64]{};
    bool check_nodes = true;
    for (NodeIndex i; check_nodes && i < nodes.value();
         check_nodes = i.try_set((i + range_constant<1>()).value())) {
        const auto& node = i.at(automaton.nodes);
        if (node.kind != VerifyHandlerNodeKind::Yield) continue;
        const u8 kMask = node.wait_arm_mask;
        if (kMask >= 64)
            return verify_fail(summary,
                               VerifyIssueCode::ConcurrentProtocolFailure,
                               function_index,
                               i.to<decltype(VerifyIssue::block_index)>(),
                               node.inst_index,
                               kMask);
        if (checked_masks[kMask]) continue;
        // Check ordered capability pairs across event kinds and arm counts.
        bool checked_second[64]{};
        bool check_second = true;
        for (NodeIndex j; check_second && j < nodes.value();
             check_second = j.try_set((j + range_constant<1>()).value())) {
            const auto& second = j.at(automaton.nodes);
            if (second.kind != VerifyHandlerNodeKind::Yield) continue;
            const u8 kSecondMask = second.wait_arm_mask;
            if (kSecondMask >= 64)
                return verify_fail(summary,
                                   VerifyIssueCode::ConcurrentProtocolFailure,
                                   function_index,
                                   j.to<decltype(VerifyIssue::block_index)>(),
                                   second.inst_index,
                                   kSecondMask);
            if (checked_second[kSecondMask]) continue;
            verify::WaitProtocolModel protocol{};
            if (!verify::build_wait_protocol_model(kMask, kSecondMask, protocol))
                return verify_fail(summary,
                                   VerifyIssueCode::ConcurrentProtocolFailure,
                                   function_index,
                                   i.to<decltype(VerifyIssue::block_index)>(),
                                   node.inst_index,
                                   kMask);
            verify::Limits protocol_limits = limits;
            protocol_limits.states = limits.states < 32768 ? limits.states : 32768;
            protocol_limits.edges = limits.edges < 262144 ? limits.edges : 262144;
            const auto kRaces = verify::check(protocol.model, protocol_limits);
            if (!kRaces.ok) {
                auto result = failure(kRaces, protocol.model, function_index, summary);
                result.issue.block_index = i.to<decltype(result.issue.block_index)>();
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
