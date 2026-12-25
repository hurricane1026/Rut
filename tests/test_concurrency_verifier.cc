#include "concurrency_reference.h"
#include "rut/common/range_int.h"
#include "rut/compiler/concurrency_verifier.h"
#include "safecpp/checked_index_range.h"
#include "test_buffer.h"

#include <stdio.h>
#include <string.h>

using namespace rut;
using namespace rut::verify;

namespace {

Action step(u8 actor, u16 from, u16 to, u64 need = 0, u64 publish = 0) {
    Action action{};
    action.actor = actor;
    action.from = from;
    action.to = to;
    action.guard_set = need;
    action.set = publish;
    return action;
}

// Replay every returned edge; counterexamples must be executable, not just
// lists of SCC members. UnsafeAction's attempted edge is separate in result.
void replay(rut::test::TestCase* _tc, const Model& model, const Result& result) {
    REQUIRE(result.trace_count > 0);
    State state{};
    state.bits = model.initial_bits;
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> a; a < model.actor_count; ++a)
        state.locations[a.index()] = model.actors[a.index()].initial;
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < result.trace_count; ++i) {
        const auto& trace = result.trace[i.index()];
        if (i.to<unsigned>()) {
            REQUIRE(trace.action < model.action_count);
            const auto& action = model.actions[trace.action];
            CHECK_EQ(state.locations[action.actor], action.from);
            CHECK_EQ(state.bits & action.guard_set, action.guard_set);
            CHECK_EQ(state.bits & action.guard_clear, 0u);
            state.bits = (state.bits & ~action.clear) | action.set;
            state.locations[action.actor] = action.to;
        } else {
            CHECK_EQ(trace.action, kNoIndex);
        }
        CHECK_EQ(state.bits, trace.state.bits);
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> a; a < model.actor_count; ++a)
            CHECK_EQ(state.locations[a.index()], trace.state.locations[a.index()]);
    }
    if (result.cycle_start != kNoIndex && !result.trace_truncated) {
        const auto& begin = result.trace[result.cycle_start].state;
        CHECK_EQ(state.bits, begin.bits);
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> a; a < model.actor_count; ++a)
            CHECK_EQ(state.locations[a.index()], begin.locations[a.index()]);
        CHECK(result.trace_count > test::checked_test_sum(result.cycle_start, 1));
    }
}

}  // namespace

TEST(ConcurrencyVerifier, DetectsMutualWaitAfterReachablePrefix) {
    Action actions[] = {step(0, 0, 1), step(1, 0, 1), step(0, 1, 2, 2, 1), step(1, 1, 2, 1, 2)};
    Model model{};
    model.actor_count = 2;
    model.actors[0] = {3, 0, 2};
    model.actors[1] = {3, 0, 2};
    model.actions = actions;
    model.action_count = 4;
    const auto result = check(model);
    CHECK_EQ(result.issue, Issue::Deadlock);
    CHECK_EQ(result.witness.locations[0], 1u);
    CHECK_EQ(result.witness.locations[1], 1u);
    replay(_tc, model, result);
}

TEST(ConcurrencyVerifier, TimeoutBreaksMutualWait) {
    Action actions[] = {step(0, 0, 1, 2, 1), step(1, 0, 1, 1, 2), step(2, 0, 1, 0, 3)};
    actions[2].fairness = 0;
    Model model{};
    model.actor_count = 3;
    for (const auto a : ::safecpp::checked_index_range<3>::constant<3>())
        model.actors[a.index()] = {2, 0, 1};
    model.actions = actions;
    model.action_count = 3;
    model.weak_fairness = 1;
    CHECK(check(model).ok);
}

TEST(ConcurrencyVerifier, OrWaitDoesNotMistakeOneBlockedArmForDeadlock) {
    Action actions[] = {step(0, 0, 1, 1), step(0, 0, 1, 2), step(1, 0, 1, 0, 2)};
    Model model{};
    model.actor_count = 2;
    model.actors[0] = {2, 0, 1};
    model.actors[1] = {2, 0, 1};
    model.actions = actions;
    model.action_count = 3;
    CHECK(check(model).ok);
}

TEST(ConcurrencyVerifier, DetectsLivelockEvenWithOptionalTerminalExit) {
    Action actions[] = {step(0, 0, 1), step(0, 1, 0), step(0, 1, 2)};
    actions[0].fairness = actions[1].fairness = actions[2].fairness = 0;
    Model model{};
    model.actor_count = 1;
    model.actors[0] = {3, 0, 2};
    model.actions = actions;
    model.action_count = 3;
    model.weak_fairness = 1;
    const auto result = check(model);
    CHECK_EQ(result.issue, Issue::Livelock);
    CHECK(result.cycle_start != kNoIndex);
    replay(_tc, model, result);
}

TEST(ConcurrencyVerifier, WeakFairnessExcludesSchedulerStarvation) {
    Action actions[] = {step(0, 0, 0), step(0, 0, 1, 1), step(1, 0, 1, 0, 1)};
    actions[0].guard_clear = 1;
    actions[2].fairness = 0;
    Model model{};
    model.actor_count = 2;
    model.actors[0] = {2, 0, 1};
    model.actors[1] = {2, 0, 1};
    model.actions = actions;
    model.action_count = 3;
    CHECK_EQ(check(model).issue, Issue::Livelock);
    model.weak_fairness = 1;
    CHECK(check(model).ok);
}

TEST(ConcurrencyVerifier, IntermittentlyEnabledActionIsNotWeaklyFairExit) {
    Action actions[] = {step(0, 0, 1), step(0, 1, 0), step(0, 0, 2)};
    actions[2].fairness = 0;
    Model model{};
    model.actor_count = 1;
    model.actors[0] = {3, 0, 2};
    model.actions = actions;
    model.action_count = 3;
    model.weak_fairness = 1;
    const auto result = check(model);
    CHECK_EQ(result.issue, Issue::Livelock);
    replay(_tc, model, result);
}

TEST(ConcurrencyVerifier, DetectsOwnershipRaceAcrossActorInterleavings) {
    // Both actors observe "free", suspend, then claim the same resource.
    Action actions[] = {step(0, 0, 1),
                        step(1, 0, 1),
                        step(0, 1, 2, 0, 1),
                        step(1, 1, 2, 0, 2),
                        step(0, 0, 2, 2),
                        step(1, 0, 2, 1)};
    actions[0].guard_clear = actions[1].guard_clear = 3;
    Invariant invariant{1, 0, 0, 2};
    Model model{};
    model.actor_count = 2;
    model.actors[0] = {3, 0, 2};
    model.actors[1] = {3, 0, 2};
    model.actions = actions;
    model.action_count = 6;
    model.invariants = &invariant;
    model.invariant_count = 1;
    const auto result = check(model);
    CHECK_EQ(result.issue, Issue::InvariantViolation);
    CHECK_EQ(result.witness.bits, 3u);
    replay(_tc, model, result);
}

TEST(ConcurrencyVerifier, TerminalDoesNotHideOutstandingResources) {
    Action action = step(0, 0, 1, 0, 1);
    Model model{};
    model.actor_count = 1;
    model.actors[0] = {2, 0, 1};
    model.actions = &action;
    model.action_count = 1;
    model.terminal_clear = 1;
    const auto result = check(model);
    CHECK_EQ(result.issue, Issue::ResourceLeak);
    replay(_tc, model, result);
}

TEST(ConcurrencyVerifier, LimitsAreFailuresNotProofs) {
    Action actions[] = {step(0, 0, 1), step(0, 1, 2)};
    Model model{};
    model.actor_count = 1;
    model.actors[0] = {3, 0, 2};
    model.actions = actions;
    model.action_count = 2;
    CHECK_EQ(check(model, {1, 8}).issue, Issue::StateLimit);
    CHECK_EQ(check(model, {8, 1}).issue, Issue::EdgeLimit);
    CHECK_EQ(check(model, {8, 8, 1}).issue, Issue::WorkLimit);
    CHECK(check(model, {3, 2}).ok);
    CHECK_EQ(check(model, {0, 1}).issue, Issue::InvalidModel);
}

TEST(ConcurrencyVerifier, RejectsInvalidModelsAndChecksInitialInvariants) {
    Model model{};
    CHECK_EQ(check(model).issue, Issue::InvalidModel);
    model.actor_count = 1;
    model.actors[0] = {1, 0, 0};
    Invariant invariant{0, 0, 1, 0};
    model.invariants = &invariant;
    model.invariant_count = 1;
    CHECK_EQ(check(model).issue, Issue::InvariantViolation);
    Action bad{};
    bad.actor = 1;
    model.actions = &bad;
    model.action_count = 1;
    CHECK_EQ(check(model).issue, Issue::InvalidModel);
}

TEST(ConcurrencyVerifier, IndependentActorOrdersMergeWithoutLosingStates) {
    Model model{};
    Action actions[kMaxActors]{};
    model.actor_count = kMaxActors;
    model.actions = actions;
    model.action_count = kMaxActors;
    for (::safecpp::range_int<0, __int128_t{kMaxActors} + 1> actor; actor < kMaxActors; ++actor) {
        model.actors[actor.index()] = {2, 0, 1};
        actions[actor.index()] = step(
            actor.to<::safecpp::u8>(), 0, 1, 0, test::test_bit<u64>(actor.to<::safecpp::u8>()));
    }
    const auto result = check(model, {256, 1024});
    CHECK(result.ok);
    CHECK_EQ(result.state_count, 256u);
    CHECK_EQ(result.edge_count, 1024u);
}

TEST(ConcurrencyVerifier, LongCounterexampleTruncationDoesNotTurnFailureIntoSuccess) {
    Action actions[150]{};
    Model model{};
    model.actor_count = 1;
    model.actors[0] = {152, 0, 151};
    model.actions = actions;
    model.action_count = 150;
    for (const auto i : ::safecpp::checked_index_range<149>::constant<149>())
        actions[i.index()] =
            step(0, i.to<::safecpp::u16>(), test::checked_test_sum<u16>(i.to<::safecpp::u16>(), 1));
    actions[149] = step(0, 149, 149);
    const auto result = check(model, {152, 152});
    CHECK_EQ(result.issue, Issue::Livelock);
    CHECK(result.trace_truncated);
    CHECK_EQ(result.trace_count, Result::kMaxTrace);
    replay(_tc, model, result);
}

TEST(ConcurrencyVerifier, AllSupportedWaitMasksHandleCloseCancelAndNextGeneration) {
    for (::safecpp::range_int<1, 65> mask; mask < 64; ++mask) {
        WaitProtocolModel protocol{};
        const bool built = build_wait_protocol_model(mask.to<unsigned char>(), protocol);
        const unsigned count = ::rut::test::checked_test_integer<unsigned>(
            __builtin_popcount(mask.to<unsigned char>()));
        CHECK_EQ(built, count <= 2);
        if (!built) continue;
        const auto result = check(protocol.model, {32768, 262144});
        CHECK(result.ok);
        CHECK(result.state_count > 10);
        for (::safecpp::range_int<1, 65> next; next < 64; ++next) {
            if (__builtin_popcount(next.to<unsigned char>()) > 2) continue;
            REQUIRE(build_wait_protocol_model(
                mask.to<unsigned char>(), next.to<unsigned char>(), protocol));
            CHECK(check(protocol.model, {32768, 262144}).ok);
        }
    }
    WaitProtocolModel protocol{};
    CHECK_FALSE(build_wait_protocol_model(0, protocol));
    CHECK_FALSE(build_wait_protocol_model(64, protocol));
}

TEST(ConcurrencyVerifier, MissingLoserDisarmIsRejected) {
    WaitProtocolModel protocol{};
    REQUIRE(build_wait_protocol_model(3, protocol));
    auto& winner = protocol.actions[protocol.win_actions[0]];
    winner.clear &= ~(u64{1} << 5);  // leave the other arm's callback installed
    const auto result = check(protocol.model, {32768, 262144});
    CHECK_EQ(result.issue, Issue::UnsafeAction);
    replay(_tc, protocol.model, result);
}

TEST(ConcurrencyVerifier, MissingGenerationFenceAllowsDuplicateResume) {
    WaitProtocolModel protocol{};
    REQUIRE(build_wait_protocol_model(3, protocol));
    auto& old_completion = protocol.actions[protocol.win_actions[0]];
    old_completion.guard_set = 1 | (u64{1} << 9);  // old IO delivered during the second wait
    const auto result = check(protocol.model, {32768, 262144});
    CHECK_EQ(result.issue, Issue::UnsafeAction);
    CHECK_EQ(result.witness.locations[0], 7u);
    replay(_tc, protocol.model, result);
}

TEST(ConcurrencyVerifier, MissingCancelDrainLeavesAnOperationStuck) {
    WaitProtocolModel protocol{};
    REQUIRE(build_wait_protocol_model(3, protocol));
    auto& drain = protocol.actions[protocol.drain_actions[0]];
    drain.guard_set |= u64{1} << 63;  // no cancellation target can ever drain
    const auto result = check(protocol.model, {32768, 262144});
    CHECK_EQ(result.issue, Issue::Deadlock);
    replay(_tc, protocol.model, result);
}

TEST(ConcurrencyVerifier, PrematureReclaimIsRejectedBeforeSlotReuse) {
    WaitProtocolModel protocol{};
    REQUIRE(build_wait_protocol_model(3, protocol));
    protocol.actions[protocol.reclaim_action].guard_clear = 0;
    const auto result = check(protocol.model, {32768, 262144});
    CHECK_EQ(result.issue, Issue::UnsafeAction);
    replay(_tc, protocol.model, result);
}

TEST(ConcurrencyVerifier, CancelTargetAndAcknowledgementCanArriveInEitherOrder) {
    for (const auto target_first : ::safecpp::checked_index_range<2>::constant<2>()) {
        WaitProtocolModel protocol{};
        REQUIRE(build_wait_protocol_model(3, protocol));
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> op; op < protocol.operation_count; ++op) {
            if (target_first.to<unsigned>())
                protocol.actions[protocol.cancel_ack_actions[op.index()]].guard_clear |=
                    test::test_bit<u64>(op.to<unsigned>());
            else
                protocol.actions[protocol.drain_actions[op.index()]].guard_clear |=
                    test::test_bit<u64>(test::checked_test_sum(20u, op.to<unsigned>()));
        }
        CHECK(check(protocol.model).ok);
    }
}

TEST(ConcurrencyVerifier, CancelAcknowledgementMustDrainIndependentlyOfTarget) {
    WaitProtocolModel protocol{};
    REQUIRE(build_wait_protocol_model(3, protocol));
    protocol.actions[protocol.cancel_ack_actions[0]].guard_set |= u64{1} << 63;
    const auto result = check(protocol.model);
    CHECK_EQ(result.issue, Issue::Deadlock);
    replay(_tc, protocol.model, result);
}

TEST(ConcurrencyVerifier, TargetCompletionDoesNotPermitReclaimBeforeCancelAcknowledgement) {
    WaitProtocolModel protocol{};
    REQUIRE(build_wait_protocol_model(3, protocol));
    protocol.actions[protocol.reclaim_action].guard_clear = 15;
    const auto result = check(protocol.model);
    CHECK_EQ(result.issue, Issue::UnsafeAction);
    replay(_tc, protocol.model, result);
}

namespace {

struct ReferenceCase {
    Model model{};
    Action actions[16]{};
    Invariant invariant{};
    WaitProtocolModel protocol{};
};

bool reference_case(const char* name, ReferenceCase& out) {
    auto& model = out.model;
    auto* actions = out.actions;
    model.actor_count = 1;
    model.actors[0] = {3, 0, 2};
    model.actions = actions;
    if (!strcmp(name, "submit_all") || !strcmp(name, "submit_after_wait") ||
        !strcmp(name, "submit_reuse") || !strcmp(name, "all_early_resume")) {
        model.actor_count = 3;
        model.actors[0] = {4, 0, 3};
        model.actors[1] = model.actors[2] = {2, 0, 1};
        actions[0] = step(0, 0, 1, 0, 1);
        actions[1] = step(0, 1, 2, 0, 2);
        actions[2] = step(0, 2, 3, 12);
        actions[2].clear = 12;
        actions[3] = step(1, 0, 1, 1, 4);
        actions[3].clear = 1;
        actions[4] = step(2, 0, 1, 2, 8);
        actions[4].clear = 2;
        model.action_count = 5;
        model.terminal_clear = 15;
        if (!strcmp(name, "submit_after_wait")) actions[0].guard_set = 4;
        if (!strcmp(name, "submit_reuse")) {
            actions[1].set = 1;
            actions[1].assert_clear = 1;
        }
        if (!strcmp(name, "all_early_resume")) {
            actions[2].guard_set = 4;
            actions[2].assert_set = 12;
        }
    } else if (!strcmp(name, "consistent_ack") || !strcmp(name, "consistent_early_ack") ||
               !strcmp(name, "consistent_self_wait") || !strcmp(name, "consistent_self_inline") ||
               !strcmp(name, "consistent_cycle") || !strcmp(name, "consistent_timeout") ||
               !strcmp(name, "consistent_full")) {
        // Bounded owner delivery contract: publication, application, then ack.
        // These are design cases, not implemented consistent:true source syntax.
        model.actor_count = 2;
        model.actors[0] = model.actors[1] = {3, 0, 2};
        actions[0] = step(0, 0, 1, 0, 1);
        actions[1] = step(0, 1, 2, 4);
        actions[1].assert_set = 2;
        actions[1].clear = 4;
        actions[2] = step(1, 0, 1, 1, 2);
        actions[2].clear = 1;
        actions[3] = step(1, 1, 2, 2, 4);
        model.action_count = 4;
        model.terminal_clear = 5;
        if (!strcmp(name, "consistent_early_ack")) {
            actions[2].set = 4;
            actions[3].guard_set = 0;
            actions[3].set = 2;
        }
        if (!strcmp(name, "consistent_self_wait")) {
            model.actor_count = 1;
            model.action_count = 2;  // queued owner work cannot run on a parked actor
        }
        if (!strcmp(name, "consistent_self_inline")) {
            model.actor_count = 1;
            model.action_count = 1;
            actions[0] = step(0, 0, 2, 0, 2);
        }
        if (!strcmp(name, "consistent_cycle") || !strcmp(name, "consistent_timeout")) {
            actions[0] = step(0, 0, 1, 0, 1);
            actions[1] = step(0, 1, 2, 2);
            actions[2] = step(1, 0, 1, 0, 4);
            actions[3] = step(1, 1, 2, 8);
            model.terminal_clear = 0;
            if (!strcmp(name, "consistent_timeout")) {
                actions[4] = step(0, 1, 2);
                actions[5] = step(1, 1, 2);
                model.action_count = 6;
            }
        }
        if (!strcmp(name, "consistent_full")) {
            model.actor_count = 1;
            model.action_count = 1;
            model.initial_bits = 8;  // queue full: explicit failure, no publication
            actions[0] = step(0, 0, 2, 8);
        }
    } else if (!strcmp(name, "mutual")) {
        model.actor_count = 2;
        model.actors[1] = {3, 0, 2};
        actions[0] = step(0, 0, 1);
        actions[1] = step(1, 0, 1);
        actions[2] = step(0, 1, 2, 2, 1);
        actions[3] = step(1, 1, 2, 1, 2);
        model.action_count = 4;
    } else if (!strcmp(name, "timeout") || !strcmp(name, "or_wait")) {
        model.actor_count = 2;
        model.actors[0] = model.actors[1] = {2, 0, 1};
        actions[0] = step(0, 0, 1, 1);
        actions[1] = step(0, 0, 1, 2);
        actions[2] = step(1, 0, 1, 0, 2);
        actions[2].fairness = 0;
        model.action_count = 3;
        model.weak_fairness = 1;
        if (!strcmp(name, "timeout")) {
            model.actor_count = 3;
            model.actors[2] = {2, 0, 1};
            actions[0] = step(0, 0, 1, 2, 1);
            actions[1] = step(1, 0, 1, 1, 2);
            actions[2] = step(2, 0, 1, 0, 3);
            actions[2].fairness = 0;
        }
    } else if (!strcmp(name, "starvation_fair") || !strcmp(name, "starvation_unfair")) {
        model.actor_count = 2;
        model.actors[0] = model.actors[1] = {2, 0, 1};
        actions[0] = step(0, 0, 0);
        actions[0].guard_clear = 1;
        actions[1] = step(0, 0, 1, 1);
        actions[2] = step(1, 0, 1, 0, 1);
        actions[2].fairness = 0;
        model.action_count = 3;
        model.weak_fairness = !strcmp(name, "starvation_fair") ? 1 : 0;
    } else if (!strcmp(name, "livelock") || !strcmp(name, "intermittent")) {
        actions[0] = step(0, 0, 1);
        actions[1] = step(0, 1, 0);
        actions[2] = step(0, !strcmp(name, "intermittent") ? 0 : 1, 2);
        actions[2].fairness = 0;
        if (!strcmp(name, "livelock")) actions[0].fairness = actions[1].fairness = 0;
        model.action_count = 3;
        model.weak_fairness = 1;
    } else if (!strcmp(name, "ownership")) {
        model.actor_count = 2;
        model.actors[1] = {3, 0, 2};
        actions[0] = step(0, 0, 1);
        actions[1] = step(1, 0, 1);
        actions[0].guard_clear = actions[1].guard_clear = 3;
        actions[2] = step(0, 1, 2, 0, 1);
        actions[3] = step(1, 1, 2, 0, 2);
        actions[4] = step(0, 0, 2, 2);
        actions[5] = step(1, 0, 2, 1);
        out.invariant = {1, 0, 0, 2};
        model.invariants = &out.invariant;
        model.invariant_count = 1;
        model.action_count = 6;
    } else {
        if (strcmp(name, "wait_single") && strcmp(name, "wait_any") && strcmp(name, "wait_mixed") &&
            strcmp(name, "wait_mixed_reverse") && strcmp(name, "stale_completion") &&
            strcmp(name, "reclaim") && strcmp(name, "missing_cancel") &&
            strcmp(name, "missing_disarm") && strcmp(name, "missing_cancel_ack") &&
            strcmp(name, "reclaim_before_cancel_ack"))
            return false;
        if (!build_wait_protocol_model(!strcmp(name, "wait_single") ? 1 : 3, out.protocol))
            return false;
        if (!strcmp(name, "wait_mixed"))
            if (!build_wait_protocol_model(1, 3, out.protocol)) return false;
        if (!strcmp(name, "wait_mixed_reverse"))
            if (!build_wait_protocol_model(3, 1, out.protocol)) return false;
        if (!strcmp(name, "stale_completion"))
            out.protocol.actions[out.protocol.win_actions[0]].guard_set = 1 | (u64{1} << 9);
        if (!strcmp(name, "reclaim"))
            out.protocol.actions[out.protocol.reclaim_action].guard_clear = 0;
        if (!strcmp(name, "missing_cancel"))
            out.protocol.actions[out.protocol.drain_actions[0]].guard_set |= u64{1} << 63;
        if (!strcmp(name, "missing_cancel_ack"))
            out.protocol.actions[out.protocol.cancel_ack_actions[0]].guard_set |= u64{1} << 63;
        if (!strcmp(name, "reclaim_before_cancel_ack"))
            out.protocol.actions[out.protocol.reclaim_action].guard_clear = 15;
        if (!strcmp(name, "missing_disarm"))
            out.protocol.actions[out.protocol.win_actions[0]].clear &= ~(u64{1} << 5);
        model = out.protocol.model;
    }
    return true;
}

TEST(ConcurrencyVerifier, SynchronizationReferenceCasesHaveExpectedVerdicts) {
    const char* names[] = {"submit_all",
                           "submit_after_wait",
                           "submit_reuse",
                           "all_early_resume",
                           "consistent_ack",
                           "consistent_early_ack",
                           "consistent_self_wait",
                           "consistent_self_inline",
                           "consistent_cycle",
                           "consistent_timeout",
                           "consistent_full",
                           "missing_cancel_ack",
                           "reclaim_before_cancel_ack"};
    const Issue expected[] = {Issue::None,
                              Issue::Deadlock,
                              Issue::UnsafeAction,
                              Issue::UnsafeAction,
                              Issue::None,
                              Issue::UnsafeAction,
                              Issue::Deadlock,
                              Issue::None,
                              Issue::Deadlock,
                              Issue::None,
                              Issue::None,
                              Issue::Deadlock,
                              Issue::UnsafeAction};
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < sizeof(names) / sizeof(names[0]); ++i) {
        ReferenceCase fixture{};
        REQUIRE(reference_case(names[i.index()], fixture));
        const auto result = check(fixture.model);
        CHECK_EQ(result.issue, expected[i.index()]);
        if (!result.ok) replay(_tc, fixture.model, result);
    }
}

TEST(ConcurrencyVerifier, WorkBudgetIncludesFailedCheckAndAcceptsFullUnsignedDomain) {
    Action actions[] = {step(0, 0, 1), step(0, 1, 2)};
    Invariant invariant{};
    Model model{};
    model.actor_count = 1;
    model.actors[0] = {3, 0, 2};
    model.actions = actions;
    model.action_count = 2;
    model.invariants = &invariant;
    model.invariant_count = 1;
    for (::safecpp::range_int<0, 7> budget; budget <= 5; ++budget) {
        Limits limits{3, 2};
        range_int<0, 6> admitted;
        REQUIRE(admitted.try_set(budget.value()));
        limits.action_checks = admitted.to_u64();
        const auto result = check(model, limits);
        CHECK_EQ(result.ok, budget == 5);
        CHECK_EQ(result.issue, budget == 5 ? Issue::None : Issue::WorkLimit);
        CHECK_EQ(
            result.work_count,
            budget == 5 ? 5u : ::rut::test::checked_test_sum<unsigned long>(admitted.to_u64(), 1));
        if (!result.ok) replay(_tc, model, result);
    }
    const decltype(Limits::action_checks) large[] = {INT64_MAX, u64{1} << 63, UINT64_MAX};
    for (auto budget : large) {
        Limits limits{3, 2};
        limits.action_checks = budget;
        const auto result = check(model, limits);
        CHECK(result.ok);
        CHECK_EQ(result.work_count, 5u);
        CHECK_EQ(result.state_count, 3u);
        CHECK_EQ(result.edge_count, 2u);
    }
}

TEST(ConcurrencyVerifier, FullStateTableStillDeduplicatesExistingTargets) {
    Action actions[1024]{};
    for (auto& action : actions) action = step(0, 0, 1);
    Model model{};
    model.actor_count = 1;
    model.actors[0] = {2, 0, 1};
    model.actions = actions;
    model.action_count = 1024;
    auto result = check(model, {2, 1024, UINT64_MAX});
    CHECK(result.ok);
    CHECK_EQ(result.state_count, 2u);
    CHECK_EQ(result.edge_count, 1024u);
    CHECK_EQ(result.work_count, 1024u);
    result = check(model, {2, 1023, UINT64_MAX});
    CHECK_EQ(result.issue, Issue::EdgeLimit);
    CHECK_EQ(result.state_count, 2u);
    CHECK_EQ(result.edge_count, 1023u);
    CHECK_EQ(result.work_count, 1024u);
    replay(_tc, model, result);
}

TEST(ConcurrencyVerifier, MaximumActorLocationSumKeepsLastBucketReachable) {
    Model model{};
    model.actor_count = kMaxActors;
    for (auto& actor : model.actors) actor = {UINT16_MAX, UINT16_MAX - 1, UINT16_MAX - 1};
    model.actors[kMaxActors - 1].initial = UINT16_MAX - 2;
    Action action = step(kMaxActors - 1, UINT16_MAX - 2, UINT16_MAX - 1);
    action.fairness = 63;
    model.actions = &action;
    model.action_count = 1;
    model.weak_fairness = u64{1} << 63;
    const auto result = check(model, {2, 1, UINT64_MAX});
    CHECK(result.ok);
    CHECK_EQ(result.state_count, 2u);
    CHECK_EQ(result.edge_count, 1u);
    CHECK_EQ(result.work_count, 1u);
}

TEST(ConcurrencyVerifier, HighestFairnessBitRetainsExecutableLasso) {
    Action actions[] = {step(0, 0, 1), step(0, 1, 0), step(0, 1, 2)};
    for (auto& action : actions) action.fairness = 63;
    Model model{};
    model.actor_count = 1;
    model.actors[0] = {3, 0, 2};
    model.actions = actions;
    model.action_count = 3;
    model.weak_fairness = u64{1} << 63;
    const auto result = check(model, {3, 3, UINT64_MAX});
    CHECK_EQ(result.issue, Issue::Livelock);
    CHECK_FALSE(result.trace_truncated);
    CHECK(result.cycle_start != kNoIndex);
    replay(_tc, model, result);
}

TEST(ConcurrencyVerifier, CounterexampleBoundaryKeepsTerminalCountAndTruncation) {
    Action actions[128]{};
    range_int<0, 128> i;
    for (;;) {
        actions[i.index()] = step(0,
                                  i.to<decltype(Action::from)>(),
                                  (i + range_constant<1>()).to<decltype(Action::to)>());
        if (!i.try_set((i + range_constant<1>()).value())) break;
    }
    for (::safecpp::range_int<127, 130> length; length <= 128; ++length) {
        Model model{};
        model.actor_count = 1;
        model.actors[0] = {130, 0, 129};
        model.actions = actions;
        range_int<127, 129> count;
        REQUIRE(count.try_set(length.value()));
        model.action_count = count.to<decltype(model.action_count)>();
        const auto result = check(model, {130, 128, UINT64_MAX});
        CHECK_EQ(result.issue, Issue::Deadlock);
        CHECK_EQ(result.trace_count, Result::kMaxTrace);
        CHECK_EQ(result.trace_truncated, length == 128);
        CHECK_EQ(result.cycle_start, kNoIndex);
        replay(_tc, model, result);
    }
}

TEST(ConcurrencyVerifier, OversizedModelAndLimitsRefuseBeforeArrayTraversal) {
    Action action = step(0, 0, 1);
    Invariant invariant{};
    Model model{};
    model.actor_count = 1;
    model.actors[0] = {2, 0, 1};
    model.actions = &action;
    model.action_count = 1;
    model.invariants = &invariant;
    model.invariant_count = 1;
    CHECK_EQ(check(model, {(1u << 20) + 1, 1}).issue, Issue::InvalidModel);
    CHECK_EQ(check(model, {1, (1u << 24) + 1}).issue, Issue::InvalidModel);
    model.action_count = (1u << 20) + 1;
    CHECK_EQ(check(model, {2, 1}).issue, Issue::InvalidModel);
    model.action_count = 1;
    model.invariant_count = 1025;
    CHECK_EQ(check(model, {2, 1}).issue, Issue::InvalidModel);
}

TEST(ConcurrencyVerifier, WaitBuilderKeepsDerivedBoundsAndOperationIds) {
    const u8 masks[] = {1, 3};
    for (auto first : masks) {
        for (auto second : masks) {
            WaitProtocolModel protocol{};
            REQUIRE(build_wait_protocol_model(first, second, protocol));
            range_int<2, 5> operations;
            REQUIRE(operations.try_set(protocol.operation_count));
            CHECK_EQ(protocol.model.action_count,
                     (operations.scaled_by<9>() + range_constant<9>())
                         .to<decltype(Model::action_count)>());
            CHECK_EQ(protocol.model.invariant_count,
                     (operations + range_constant<1>()).to<decltype(Model::invariant_count)>());
            CHECK_EQ(protocol.model.actor_count,
                     (operations + range_constant<1>()).to<decltype(Model::actor_count)>());
            CHECK_EQ(protocol.model.actors[0].location_count,
                     (operations + range_constant<6>()).to<decltype(Actor::location_count)>());
            CHECK_EQ(protocol.model.actors[0].terminal,
                     (operations + range_constant<5>()).to<decltype(Actor::terminal)>());
            CHECK_EQ(test::checked_test_sum(protocol.reclaim_action, 1),
                     protocol.model.action_count);
            for (range_int<0, 4> operation;;) {
                if (operation < operations.value()) {
                    CHECK(protocol.win_actions[operation.index()] < protocol.model.action_count);
                    CHECK(protocol.drain_actions[operation.index()] < protocol.model.action_count);
                    CHECK(protocol.cancel_ack_actions[operation.index()] <
                          protocol.model.action_count);
                    CHECK_EQ(protocol.actions[protocol.win_actions[operation.index()]].actor,
                             (operation + range_constant<1>()).to<decltype(Action::actor)>());
                    CHECK_EQ(protocol.actions[protocol.win_actions[operation.index()]].fairness,
                             operation.to<decltype(Action::fairness)>());
                } else {
                    CHECK_EQ(protocol.win_actions[operation.index()], kNoIndex);
                    CHECK_EQ(protocol.drain_actions[operation.index()], kNoIndex);
                    CHECK_EQ(protocol.cancel_ack_actions[operation.index()], kNoIndex);
                }
                if (!operation.try_set((operation + range_constant<1>()).value())) break;
            }
        }
    }
}

TEST(ConcurrencyVerifier, WaitBuilderInvalidReuseResetsPublishedStateAndKeepsBacking) {
    WaitProtocolModel protocol{};
    REQUIRE(build_wait_protocol_model(3, 3, protocol));
    const auto saved = protocol.actions[0];
    CHECK_FALSE(build_wait_protocol_model(7, 1, protocol));
    CHECK_EQ(protocol.model.actor_count, 0u);
    CHECK_EQ(protocol.model.action_count, 0u);
    CHECK_EQ(protocol.model.invariant_count, 0u);
    CHECK(protocol.model.actions == nullptr);
    CHECK_EQ(protocol.operation_count, 0u);
    CHECK_EQ(protocol.reclaim_action, kNoIndex);
    for (auto id : protocol.win_actions) CHECK_EQ(id, kNoIndex);
    for (auto id : protocol.drain_actions) CHECK_EQ(id, kNoIndex);
    for (auto id : protocol.cancel_ack_actions) CHECK_EQ(id, kNoIndex);
    CHECK_EQ(protocol.actions[0].from, saved.from);
    CHECK_EQ(protocol.actions[0].to, saved.to);
    CHECK_EQ(protocol.actions[0].set, saved.set);
    CHECK_EQ(protocol.actions[0].assert_clear, saved.assert_clear);
}

int export_reference(const char* name) {
    ReferenceCase fixture{};
    if (!reference_case(name, fixture)) return 2;
    return rut::test::export_concurrency_reference(fixture.model);
}

}  // namespace

int main(int argc, char** argv) {
    constexpr char kExport[] = "--export-reference=";
    if (argc == 2 && !strncmp(argv[1], kExport, sizeof(kExport) - 1))
        return export_reference(argv[1] + sizeof(kExport) - 1);
    return rut::test::run_all(argc, argv);
}
