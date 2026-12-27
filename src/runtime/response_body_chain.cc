#include "rut/runtime/response_body_chain.h"

#include "rut/common/checked_arithmetic.h"
#include "rut/common/checked_index_range.h"
#include "rut/common/range_int.h"
#include "rut/common/types.h"
#include "safecpp/checked_index_range.h"

#include <stdint.h>

namespace rut {
namespace {

// Advance through one node and transfer it to the caller only when reclaimable.
// Keep tail intact until reclamation so its physical dirty extent remains available.
[[nodiscard]] constexpr ResponseBodyChain::Link consume_head(ResponseBodyChain& chain,
                                                             i64* pending,
                                                             bool tail_pinned) {
    auto* node = chain.head.get();
    if (!node) return {};
    using BodySize = range_int<0, __int128_t{ResponseBodyChain::kMaxBody} + 1>;
    range_int<0, kI64ExclusiveEnd> request;
    BodySize offset, end;
    const auto size = chain.size;
    if (!request.try_set(*pending) || !offset.try_set(node->offset) || !end.try_set(node->len) ||
        offset > end.value())
        return {};
    const auto available = (end - offset).max(range_constant<0>());
    if (available > size.value()) return {};

    const auto used = request.min(available);
    const auto next_offset = offset + used;
    const auto next_size = (size - used).max(range_constant<0>());
    const auto next_request = request - used;
    node->offset = next_offset.to<decltype(node->offset)>();
    chain.size = next_size;
    *pending = next_request.value();
    if (node->offset != node->len || (node == chain.tail && tail_pinned)) return {};
    auto retired = chain.head.transfer();
    chain.head = retired->next.transfer();
    return retired;
}

// Compare the real detach sequence with positions in a flat five-byte suffix.
// The head already has a consumed prefix; the last node may still belong to recv.
[[nodiscard]] consteval bool consume_contract(i64 requested, bool pinned) {
    range_int<0, 7> request;
    if (!request.try_set(requested)) return false;
    ResponseBodyChain::Node nodes[3]{};
    nodes[0].offset = 1;
    nodes[0].len = 3;
    nodes[1].len = 1;
    nodes[2].len = 2;
    nodes[0].next = ResponseBodyChain::Link::for_contract(&nodes[1]);
    nodes[1].next = ResponseBodyChain::Link::for_contract(&nodes[2]);
    ResponseBodyChain chain{};
    chain.head = ResponseBodyChain::Link::for_contract(nodes);
    chain.tail = &nodes[2];
    chain.size = range_constant<5>();
    i64 pending = requested;
    const auto used = request.min(range_constant<5>());
    const i64 kUsed = used.value();
    // Nodes end at positions 2, 3 and 5 in the unsent suffix.
    const auto retired = range_int{u8{kUsed >= 2}} + range_int{u8{kUsed >= 3}} +
                         range_int{u8{kUsed == 5 && !pinned}};
    checked_index_range<3> retired_slots;
    if (!decltype(retired_slots)::try_make(retired.value(), &retired_slots)) return false;
    for (const auto slot : retired_slots) {
        if (consume_head(chain, &pending, pinned) != &slot.at(nodes)) return false;
    }
    if (consume_head(chain, &pending, pinned) != nullptr ||
        chain.size != (range_constant<5>() - used).value() || pending != (request - used).value() ||
        chain.tail != &nodes[2])
        return false;
    range_int<0, 3> head_slot;
    const auto* expected_head = head_slot.try_set(retired.value()) ? &head_slot.at(nodes) : nullptr;
    if (chain.head != expected_head) return false;
    if (range_int{nodes[0].offset}.value() !=
            (range_constant<1>() + used.min(range_constant<2>())).value() ||
        nodes[1].offset != (kUsed >= 3 ? 1u : 0u) ||
        range_int{nodes[2].offset}.value() !=
            (used - range_constant<3>()).max(range_constant<0>()).value())
        return false;
    if (pinned && kUsed == 5) {
        i64 zero = 0;
        return !consume_head(chain, &zero, true) &&
               consume_head(chain, &zero, false) == &nodes[2] &&
               !consume_head(chain, &zero, false) && chain.size == 0;
    }
    return true;
}

static_assert(
    [] {
        for (const auto request : ::safecpp::checked_index_range<7>::constant<7>())
            if (!consume_contract(request.value(), true) ||
                !consume_contract(request.value(), false))
                return false;
        return true;
    }(),
    "Response body consumption violates prefix or tail ownership");

// A send covers only the bytes visible when it was armed. Receiving into its
// pinned tail before or after that send completes must leave the same suffix.
[[nodiscard]] consteval bool pinned_commit_contract(bool receive_first,
                                                    i64 send_count,
                                                    i64 receive_count,
                                                    i64 dirty_count) {
    range_int<0, 5> sent;
    range_int<0, 3> received;
    range_int<2, 6> dirty;
    if (!sent.try_set(send_count) || !received.try_set(receive_count) ||
        !dirty.try_set(dirty_count))
        return false;
    ResponseBodyChain::Node prefix{};
    ResponseBodyChain::Node tail{};
    prefix.next = ResponseBodyChain::Link::for_contract(&tail);
    prefix.len = prefix.dirty_end = 3;
    prefix.offset = 1;
    tail.len = 2;
    tail.dirty_end = dirty.to<detail::PhysicalExtent>();
    ResponseBodyChain chain{};
    chain.head = ResponseBodyChain::Link::for_contract(&prefix);
    chain.tail = &tail;
    chain.size = range_constant<4>();

    if (receive_first && !chain.commit(received.value())) return false;
    i64 pending = sent.value();
    if (sent >= 2 && consume_head(chain, &pending, true) != &prefix) return false;
    if (consume_head(chain, &pending, true) || pending != 0) return false;
    if (!receive_first && !chain.commit(received.value())) return false;

    const i64 kExpectedLen = (range_constant<2>() + received).value();
    return chain.head == (sent < 2 ? &prefix : &tail) && chain.tail == &tail &&
           (sent >= 2 || prefix.next == &tail) && prefix.len == 3 &&
           range_int{prefix.offset}.value() ==
               (range_constant<1>() + sent.min(range_constant<2>())).value() &&
           tail.next == nullptr && range_int{tail.len}.value() == kExpectedLen &&
           range_int{tail.offset}.value() ==
               (sent - range_constant<2>()).max(range_constant<0>()).value() &&
           chain.size == (range_constant<4>() - sent + received).value() &&
           range_int{tail.dirty_end}.value() ==
               (dirty > kExpectedLen ? dirty.value() : kExpectedLen);
}

static_assert(
    [] {
        for (const auto sent : ::safecpp::checked_index_range<5>::constant<5>())
            for (const auto received : ::safecpp::checked_index_range<3>::constant<3>())
                for (::safecpp::range_int<2, 7> dirty; dirty < 6; ++dirty)
                    if (!pinned_commit_contract(
                            false, sent.value(), received.value(), dirty.value()) ||
                        !pinned_commit_contract(
                            true, sent.value(), received.value(), dirty.value()))
                        return false;
        return true;
    }(),
    "Pinned receive commit violates buffered response suffix contract");

[[nodiscard]] consteval bool checked_add_u64(u64 a, u64 b, u64* out) {
    return !add_overflow(a, b, out);
}

[[nodiscard]] consteval bool direct_write_extent_contract() {
    constexpr u64 kBegin = 32;
    constexpr u32 kCapacity = 8;
    // Compare to an end-position oracle in a wider integer domain. Include
    // offsets that alias a valid position if narrowed before validation.
    const u64 kAddresses[] = {31, 32, 35, 39, 40, 41, 4294967328ULL, UINT64_MAX};
    const u32 kCounts[] = {0, 1, 5, 6, 8, 9, UINT32_MAX};
    for (const u64 kAddress : kAddresses) {
        for (const u32 kCount : kCounts) {
            u32 tail_dirty = 2;
            u32 node_dirty = 6;
            u64 kOffset = 0;
            range_int<0, __int128_t{kCapacity} + 1> bounded_offset;
            const bool kValid =
                kAddress >= kBegin && !sub_overflow(kAddress, kBegin, &kOffset) &&
                bounded_offset.try_set(kOffset) &&
                range_int{kCount}.value() <= (range_constant<kCapacity>() - bounded_offset).value();
            if (detail::record_direct_write_extent(
                    kBegin, kAddress, kCapacity, kCount, &tail_dirty, &node_dirty) != kValid)
                return false;
            u64 kEnd = 0;
            if (kValid && !checked_add_u64(kOffset, range_int{kCount}.to_u64(), &kEnd))
                return false;
            if (tail_dirty != (kEnd > 2 ? kEnd : 2) || node_dirty != (kEnd > 6 ? kEnd : 6))
                return false;
        }
    }
    return true;
}

static_assert(direct_write_extent_contract(),
              "Direct receive violates physical write extent contract");

// Independently compare buffered plus completed bytes with the header and all received bytes.
consteval bool buffered_length_contract() {
    constexpr i64 kSizes[] = {0, 1, 2, 3, INT64_MAX - 1, INT64_MAX};
    for (const i64 kBuffered : kSizes)
        for (const i64 kHeader : kSizes)
            for (const i64 kNew : kSizes)
                for (const i64 kReceived : kSizes)
                    for (const i64 kCompleted : kSizes) {
                        const __int128_t wideBuffered = kBuffered;
                        const __int128_t wideHeader = kHeader;
                        const __int128_t wideNew = kNew;
                        const __int128_t wideReceived = kReceived;
                        const __int128_t wideCompleted = kCompleted;
                        const bool kNonnegative = wideBuffered >= 0 && wideHeader >= 0 &&
                                                  wideNew >= 0 && wideReceived >= 0 &&
                                                  wideCompleted >= 0;
                        __int128_t buffered_total = 0, received_total = 0, with_header = 0;
                        if (!try_sum(wideBuffered, wideCompleted, &buffered_total) ||
                            !try_sum(wideReceived, wideNew, &received_total) ||
                            !try_sum(wideHeader, received_total, &with_header))
                            return false;
                        const bool kMatches =
                            kNonnegative && wideCompleted <= wideReceived &&
                            buffered_total <= INT64_MAX && with_header <= INT64_MAX &&
                            wideBuffered >= wideHeader && buffered_total == with_header;
                        if (ResponseBodyChain::matches_buffered_length(
                                kBuffered, kHeader, kReceived, kCompleted, kNew) != kMatches)
                            return false;
                    }
    return true;
}

static_assert(buffered_length_contract(), "Buffered response violates retained byte accounting");

// Use a widened total as the reference for the production remaining-room check.
consteval bool direct_receive_body_bounds_contract() {
    constexpr i64 kCap = range_int{ResponseBodyChain::kMaxBody}.template to<i64>();
    constexpr i64 kLengths[] = {INT64_MIN, -1, 0, 1, 2, kCap - 1, kCap, kCap + 1, INT64_MAX};
    constexpr i32 kResults[] = {INT32_MIN, -1, 0, 1, 2, INT32_MAX};
    for (const i64 kReceived : kLengths)
        for (const i64 kDeclared : kLengths)
            for (const i32 kResult : kResults) {
                const i64 kPositiveResult = kResult;
                __int128_t total = 0;
                const bool kFits = kReceived >= 0 && kDeclared >= 0 && kResult > 0 &&
                                   kReceived <= kDeclared && kReceived <= kCap &&
                                   try_sum(kReceived, kPositiveResult, &total) &&
                                   total <= kDeclared && total <= kCap;
                if (ResponseBodyChain::direct_receive_fits_body(kReceived, kDeclared, kResult) !=
                    kFits)
                    return false;
            }
    return true;
}

static_assert(direct_receive_body_bounds_contract(), "Direct receive violates logical body bounds");

// The maximum request must end exactly one byte beyond the logical limit.
// That last byte can expose an overrun but must never enter the response.
consteval bool direct_receive_room_contract() {
    constexpr i64 kCap = range_int{ResponseBodyChain::kMaxBody}.template to<i64>();
    constexpr i64 kCounts[] = {INT64_MIN, -1, 0, 1, kCap - 1, kCap, kCap + 1, INT64_MAX};
    for (const i64 kReceived : kCounts) {
        const u32 kRoom = ResponseBodyChain::direct_receive_room(kReceived);
        if (kReceived < 0 || kReceived > kCap) {
            if (kRoom != 0) return false;
            continue;
        }
        const i64 room = kRoom;
        i64 end = 0;
        if (!try_sum(kReceived, room, &end) || end != kCap + 1 || kRoom > INT32_MAX) return false;
        range_int<0, __int128_t{INT32_MAX} + 1> probe_range;
        if (!probe_range.try_set(room)) return false;
        const i32 kProbe = probe_range.template to<i32>();
        if (ResponseBodyChain::direct_receive_fits_body(kReceived, INT64_MAX, kProbe)) return false;
        if (kProbe > 1) {
            range_int<0, __int128_t{INT32_MAX} + 1> smaller;
            if (!smaller.try_set((probe_range - range_constant<1>()).value()) ||
                !ResponseBodyChain::direct_receive_fits_body(
                    kReceived, kCap, smaller.template to<int>()))
                return false;
        }
    }
    return true;
}

static_assert(direct_receive_room_contract(), "Direct receive reservation violates body limit");
}  // namespace

void ResponseBodyChain::consume(i64 len, bool tail_pinned, bool recycle_bulk) {
    if (len < 0) return;
    while (Link old = consume_head(*this, &len, tail_pinned)) {
        if (recycle_bulk && recycled == nullptr &&
            owner->is_bulk(reinterpret_cast<const u8*>(old.get()))) {
            if (old == tail && old->dirty_end < tail_dirty_end) old->dirty_end = tail_dirty_end;
            recycled = old.transfer();
        } else {
            release_node(old);
        }
    }
    if (!head) {
        tail = nullptr;
        if (!recycled) owner = nullptr;
        tail_dirty_end = 0;
    }
}
}  // namespace rut
