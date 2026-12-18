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
    for (i64 i = 0; i < 3; ++i) {
        nodes[i].init();
        if (i < kLinked) slots[i < kFirst ? 0 : 1].prev->insert_after(&nodes[i]);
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

    for (i64 slot = 0; slot < 2; ++slot) {
        ListNode* previous = &slots[slot];
        auto expect_next = [&](ListNode* expected) {
            const bool kMatches = previous->next == expected && expected->prev == previous;
            previous = expected;
            return kMatches;
        };
        const Action kArm = slot == 0 ? Action::ArmFirst : Action::ArmSecond;
        if (action == kArm && !expect_next(&node)) return false;
        const i64 kStart = slot == 0 ? 0 : kFirst;
        const i64 kEnd = slot == 0 ? kFirst : kLinked;
        for (i64 i = kStart; i < kEnd; ++i)
            if (i != selected && !expect_next(&nodes[i])) return false;
        if (kRotate && selected >= kStart && selected < kEnd && !expect_next(&node)) return false;
        const bool kEmpty = previous == &slots[slot];
        if (slots[slot].empty() != kEmpty || !expect_next(&slots[slot])) return false;
    }
    for (i64 i = 0; i < 3; ++i) {
        const bool kDetached = i == selected ? action == Action::Detach : i >= kLinked;
        if (nodes[i].empty() != kDetached || (kDetached && nodes[i].prev != &nodes[i]))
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
            for (i64 selected = 0; selected < 3; ++selected)
                for (const Action kAction : kActions) {
                    ++cases;
                    if (!timer_list_transition(
                            first.to<u16>(), second.to<u16>(), selected, kAction))
                        return false;
                }
    return cases == 120;
}

static_assert(timer_list_contract(), "Timer list transition broke slot membership or link order");

}  // namespace
}  // namespace rut
