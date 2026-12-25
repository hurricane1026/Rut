#include "rut/common/range_int.h"
#include "rut/common/types.h"
#include "rut/compiler/concurrency_verifier.h"

namespace rut::verify {
namespace {

[[nodiscard]] bool append_action(WaitProtocolModel& out, const Action& action) {
    range_int<0, WaitProtocolModel::kMaxActions> slot;
    if (!slot.try_set(out.model.action_count)) return false;
    slot.at(out.actions) = action;
    out.model.action_count = (slot + range_constant<1>()).to<decltype(out.model.action_count)>();
    return true;
}

[[nodiscard]] bool append_invariant(WaitProtocolModel& out, Invariant invariant) {
    constexpr i64 kCapacity = sizeof(out.invariants) / sizeof(out.invariants[0]);
    range_int<0, kCapacity> slot;
    if (!slot.try_set(out.model.invariant_count)) return false;
    slot.at(out.invariants) = invariant;
    out.model.invariant_count =
        (slot + range_constant<1>()).to<decltype(out.model.invariant_count)>();
    return true;
}

}  // namespace

bool build_wait_protocol_model(u8 first_arms, u8 second_arms, WaitProtocolModel& out) {
    out.model = {};
    out.operation_count = 0;
    out.reclaim_action = kNoIndex;
    for (range_int<0, 4> i;;) {
        i.at(out.win_actions) = kNoIndex;
        i.at(out.drain_actions) = kNoIndex;
        i.at(out.cancel_ack_actions) = kNoIndex;
        if (!i.try_set((i + range_constant<1>()).value())) break;
    }
    const u64 first_mask = first_arms;
    const u64 second_mask = second_arms;
    if (!first_mask || !second_mask || ((first_mask | second_mask) & ~u64{63})) return false;
    range_int<0, 7> counts[2];
    for (range_int<0, 6> bit;;) {
        if ((first_mask & bit_mask_at<unsigned>(bit)) &&
            !counts[0].try_set((counts[0] + range_constant<1>()).value()))
            return false;
        if ((second_mask & bit_mask_at<unsigned>(bit)) &&
            !counts[1].try_set((counts[1] + range_constant<1>()).value()))
            return false;
        if (!bit.try_set((bit + range_constant<1>()).value())) break;
    }
    range_int<1, 3> first_count;
    range_int<1, 3> second_count;
    if (!first_count.try_set(counts[0].value()) || !second_count.try_set(counts[1].value()))
        return false;
    constexpr range_int<0, 16> kLowBits[] = {range_constant<0>(),
                                             range_constant<1>(),
                                             range_constant<3>(),
                                             range_constant<7>(),
                                             range_constant<15>()};
    constexpr range_int<1, 9> kOperationBits[] = {
        range_constant<1>(), range_constant<2>(), range_constant<4>(), range_constant<8>()};

    constexpr u64 kClosed = u64{1} << 12u;
    constexpr u64 kFinished = u64{1} << 13u;
    const auto op_count = first_count + second_count;
    const auto pending = op_count.at(kLowBits);
    const u64 kPending = pending.to_u64();
    const u64 kSlots = pending.scaled_by<0x10LL>().to_u64();
    const u64 kCancels = pending.scaled_by<0x100000LL>().to_u64();
    const u64 kWaiting = (u64{1} << 8u) | (u64{1} << 9u);
    const u64 kResumed = (u64{1} << 10u) | (u64{1} << 11u);
    const auto draining = op_count + range_constant<4>();
    Model& model = out.model;
    model.actor_count = (op_count + range_constant<1>()).to<u8>();
    model.actors[0] = {
        (draining + range_constant<2>()).to<u16>(), 0, (draining + range_constant<1>()).to<u16>()};
    model.actions = out.actions;
    model.invariants = out.invariants;
    model.terminal_clear = kPending | kSlots | kWaiting | kCancels;
    model.weak_fairness = kPending;
    out.operation_count = op_count.to<decltype(out.operation_count)>();

    for (range_int<0, 2> generation;;) {
        const auto arm_count = generation == 0 ? first_count : second_count;
        const auto op_base = generation == 0 ? range_int<0, 3>{} : range_int<0, 3>{first_count};
        const auto base = generation == 0 ? range_int<0, 5>{}
                                          : range_int<0, 5>{first_count + range_constant<2>()};
        const u64 kWaitingBit = bit_mask_at<u64>(range_constant<8>() + generation);
        const u64 kResumedBit = bit_mask_at<u64>(range_constant<10>() + generation);
        const u64 kSeenBit = bit_mask_at<u64>(range_constant<14>() + generation);
        const u64 kGenerationSlots = ModularBits<u64>{arm_count.at(kLowBits).to_u64()}
                                         .shift_left(range_constant<4>() + op_base)
                                         .bits();
        for (range_int<0, 2> arm; arm < arm_count.value();) {
            const auto operation = op_base + arm;
            const auto pending_bit = operation.at(kOperationBits);
            const u64 kPendingBit = pending_bit.to_u64();
            const u64 kSlotBit = pending_bit.scaled_by<0x10LL>().to_u64();
            const u64 kStartedBit = pending_bit.scaled_by<0x10000LL>().to_u64();
            const u64 kCancelBit = pending_bit.scaled_by<0x100000LL>().to_u64();
            const u64 kCancelIssuedBit = pending_bit.scaled_by<0x1000000LL>().to_u64();
            const auto actor = operation + range_constant<1>();
            const auto kActor = actor.to<decltype(Action::actor)>();
            actor.at(model.actors) = {2, 0, 1};
            if (!append_invariant(out, {kSlotBit, 0, kPendingBit, 0})) return false;

            Action submit{};
            const auto submit_from = base + arm;
            submit.from = submit_from.to<u16>();
            submit.to = (submit_from + range_constant<1>()).to<u16>();
            submit.set = kPendingBit | kSlotBit | kStartedBit;
            submit.assert_clear = kPendingBit | kSlotBit | kWaiting | kClosed;
            if (!append_action(out, submit)) return false;

            Action win{};
            win.actor = kActor;
            win.fairness = operation.to<decltype(Action::fairness)>();
            win.to = 0;
            win.guard_set = kPendingBit | kSlotBit | kWaitingBit;
            win.assert_set = kWaitingBit | kSlotBit;
            win.assert_clear = kSeenBit | kClosed;
            win.clear = kPendingBit | kGenerationSlots | kWaitingBit;
            win.set = kResumedBit | kSeenBit;
            operation.at(out.win_actions) = model.action_count;
            if (!append_action(out, win)) return false;

            // This is also the target CQE after cancellation. No callback
            // ownership remains, so it may release IO but cannot resume.
            Action drain{};
            drain.actor = kActor;
            drain.fairness = operation.to<decltype(Action::fairness)>();
            drain.to = 0;
            drain.guard_set = kPendingBit;
            drain.guard_clear = kSlotBit;
            drain.clear = kPendingBit;
            drain.assert_clear = kSlotBit;
            operation.at(out.drain_actions) = model.action_count;
            if (!append_action(out, drain)) return false;

            // A cancel owns a separate completion. Its acknowledgement can
            // arrive before or after the target final completion; neither one
            // permits reclaim while the other is outstanding. If the target
            // already finished, no cancellation needs to be submitted.
            Action cancel{};
            cancel.actor = kActor;
            cancel.guard_set = kPendingBit;
            cancel.guard_clear = kSlotBit | kCancelIssuedBit;
            cancel.set = kCancelBit | kCancelIssuedBit;
            if (!append_action(out, cancel)) return false;

            Action acknowledge{};
            acknowledge.actor = kActor;
            acknowledge.fairness = operation.to<decltype(Action::fairness)>();
            acknowledge.guard_set = kCancelBit;
            acknowledge.clear = kCancelBit;
            operation.at(out.cancel_ack_actions) = model.action_count;
            if (!append_action(out, acknowledge)) return false;

            Action retire{};
            retire.actor = kActor;
            retire.to = 1;
            retire.guard_set = kStartedBit;
            retire.guard_clear = kPendingBit | kCancelBit;
            if (!append_action(out, retire)) return false;

            // Close/submit failure may occur before this operation is armed.
            for (range_int<0, 2> choice;;) {
                Action unused{};
                unused.actor = kActor;
                unused.to = 1;
                unused.guard_set = choice == 0 ? kClosed : kFinished;
                unused.guard_clear = kStartedBit;
                if (!append_action(out, unused)) return false;
                if (!choice.try_set((choice + range_constant<1>()).value())) break;
            }
            if (!arm.try_set((arm + range_constant<1>()).value())) break;
        }
        Action publish{};
        const auto publish_from = base + arm_count;
        const auto publish_to = publish_from + range_constant<1>();
        publish.from = publish_from.to<u16>();
        publish.to = publish_to.to<u16>();
        publish.set = kWaitingBit;
        publish.assert_clear = kWaiting | kResumed | kClosed;
        if (!append_action(out, publish)) return false;

        Action resume{};
        resume.from = publish.to;
        resume.to = (publish_to + range_constant<1>()).to<u16>();
        resume.guard_set = kResumedBit;
        resume.assert_clear = kGenerationSlots | kWaitingBit;
        resume.clear = kResumedBit;
        if (generation == 1) resume.set = kFinished;
        if (!append_action(out, resume)) return false;
        if (!generation.try_set((generation + range_constant<1>()).value())) break;
    }
    // Close, operation failure and submit failure are all fail-closed exits;
    // they can happen before arming, after partial arming, or while waiting.
    for (range_int<0, 9> location; location < draining.value();) {
        Action close{};
        close.from = location.to<decltype(close.from)>();
        close.to = draining.to<decltype(close.to)>();
        close.set = kClosed | kFinished;
        close.clear = kSlots | kWaiting | kResumed;
        if (!append_action(out, close)) return false;
        if (!location.try_set((location + range_constant<1>()).value())) return false;
    }
    Action reclaim{};
    reclaim.from = draining.to<decltype(reclaim.from)>();
    reclaim.to = (draining + range_constant<1>()).to<u16>();
    reclaim.guard_clear = kPending | kCancels;
    reclaim.assert_clear = kPending | kSlots | kWaiting | kCancels;
    out.reclaim_action = model.action_count;
    if (!append_action(out, reclaim)) return false;
    if (!append_invariant(out, {kClosed, 0, 0, kSlots | kWaiting})) return false;
    return true;
}

bool build_wait_protocol_model(u8 arms, WaitProtocolModel& out) {
    return build_wait_protocol_model(arms, arms, out);
}

}  // namespace rut::verify
