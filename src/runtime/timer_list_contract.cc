#include "rut/common/checked_index_range.h"
#include "rut/common/range_int.h"
#include "rut/common/types.h"

namespace rut {
namespace {

enum class Action : u8 { ArmFirst, ArmSecond, Detach, Rotate };

// A slot with three nodes can lose its first, middle, last or only member.
// Node labels are interchangeable, so contiguous ranges represent all orders.
[[nodiscard]] consteval bool timer_list_transition(u16 first_size,
                                                   u16 second_size,
                                                   i64 selected,
                                                   Action action) {
    ListNode slots[2]{};
    ListNode nodes[3]{};
    range_int<0, 3> selected_index;
    if (!selected_index.try_set(selected)) return false;
    const i64 kFirst = range_int{first_size}.value();
    const i64 kLinked = (range_int(first_size) + range_int(second_size)).value();
    for (auto& head : slots) head.init();
    for (const auto i : ::safecpp::checked_index_range<3>::constant<3>()) {
        nodes[i.index()].init();
        if (i.value() < kLinked)
            slots[i.value() < kFirst ? 0 : 1].prev->insert_after(&nodes[i.index()]);
    }

    ListNode& node = nodes[selected_index.index()];
    const bool kRotate = action == Action::Rotate;
    if (kRotate && selected >= kLinked) return true;  // Only linked nodes are scanned.
    if (kRotate) {
        // idle_trim_walk_list moves the examined node straight to the old slot's tail.
        node.move_to_tail(slots[selected < kFirst ? 0 : 1]);
    } else {
        // TimerWheel::remove detaches, refresh then inserts at the new slot's front.
        node.detach();
        if (action == Action::ArmFirst) slots[0].insert_after(&node);
        if (action == Action::ArmSecond) slots[1].insert_after(&node);
    }

    for (const auto slot : ::safecpp::checked_index_range<2>::constant<2>()) {
        ListNode* previous = &slots[slot.index()];
        auto expect_next = [&](ListNode* expected) {
            const bool kMatches = previous->next == expected && expected->prev == previous;
            previous = expected;
            return kMatches;
        };
        const Action kArm = slot.value() == 0 ? Action::ArmFirst : Action::ArmSecond;
        if (action == kArm && !expect_next(&node)) return false;
        const i64 kStart = slot.value() == 0 ? 0 : kFirst;
        const i64 kEnd = slot.value() == 0 ? kFirst : kLinked;
        for (auto i = ::rut::checked_loop_start(kStart); i < kEnd; ++i)
            if (i != selected && !expect_next(&nodes[i.index()])) return false;
        if (kRotate && selected >= kStart && selected < kEnd && !expect_next(&node)) return false;
        const bool kEmpty = previous == &slots[slot.index()];
        if (slots[slot.index()].empty() != kEmpty || !expect_next(&slots[slot.index()]))
            return false;
    }
    for (const auto i : ::safecpp::checked_index_range<3>::constant<3>()) {
        const bool kDetached =
            i.value() == selected ? action == Action::Detach : i.value() >= kLinked;
        if (nodes[i.index()].empty() != kDetached ||
            (kDetached && nodes[i.index()].prev != &nodes[i.index()]))
            return false;
    }
    return true;
}

[[nodiscard]] consteval bool timer_list_contract() {
    constexpr Action kActions[] = {
        Action::ArmFirst, Action::ArmSecond, Action::Detach, Action::Rotate};
    range_int<0, 121> cases;
    for (range_int<0, 5> first; first <= 3; ++first)
        for (range_int<0, 5> second; (first + second).value() <= 3; ++second)
            for (const auto selected : ::safecpp::checked_index_range<3>::constant<3>())
                for (const Action kAction : kActions) {
                    ++cases;
                    if (!timer_list_transition(
                            first.to<u16>(), second.to<u16>(), selected.value(), kAction))
                        return false;
                }
    return cases == 120;
}

static_assert(timer_list_contract(), "Timer list transition broke slot membership or link order");

}  // namespace
}  // namespace rut
