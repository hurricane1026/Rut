#include "rut/runtime/response_body_chain.h"

#include "rut/common/checked_arithmetic.h"
#include "rut/common/range_int.h"
#include "rut/common/types.h"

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
    const i64 kAvailable = chain.front_size();
    const i64 kUsed = *pending < kAvailable ? *pending : kAvailable;
    const auto end = range_int{node->len};
    const i64 kOffset = node->offset;
    node->offset = range_int{kOffset + kUsed}.max(range_constant<0>()).min(end).to<u32>();
    chain.size -= kUsed;
    *pending -= kUsed;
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
    chain.size = 5;
    i64 pending = requested;
    const auto used = request.min(range_constant<5>());
    const i64 kUsed = used.value();
    // Nodes end at positions 2, 3 and 5 in the unsent suffix.
    const auto retired = range_int{u8{kUsed >= 2}} + range_int{u8{kUsed >= 3}} +
                         range_int{u8{kUsed == 5 && !pinned}};
    for (i64 i = 0; i < retired.value(); ++i) {
        if (consume_head(chain, &pending, pinned) != &nodes[i]) return false;
    }
    if (consume_head(chain, &pending, pinned) != nullptr ||
        chain.size != (range_constant<5>() - used).value() || pending != (request - used).value() ||
        chain.tail != &nodes[2])
        return false;
    if (chain.head != (retired == 3 ? nullptr : &nodes[retired.index()])) return false;
    if (nodes[0].offset != (range_constant<1>() + used.min(range_constant<2>())).value() ||
        nodes[1].offset != (kUsed >= 3 ? 1u : 0u) ||
        nodes[2].offset != (used - range_constant<3>()).max(range_constant<0>()).value())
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
        for (i64 request = 0; request < 7; ++request)
            if (!consume_contract(request, true) || !consume_contract(request, false)) return false;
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
    chain.size = 4;

    if (receive_first && !chain.commit(received.value())) return false;
    i64 pending = sent.value();
    if (sent >= 2 && consume_head(chain, &pending, true) != &prefix) return false;
    if (consume_head(chain, &pending, true) || pending != 0) return false;
    if (!receive_first && !chain.commit(received.value())) return false;

    const i64 kExpectedLen = (range_constant<2>() + received).value();
    return chain.head == (sent < 2 ? &prefix : &tail) && chain.tail == &tail &&
           (sent >= 2 || prefix.next == &tail) && prefix.len == 3 &&
           prefix.offset == (range_constant<1>() + sent.min(range_constant<2>())).value() &&
           tail.next == nullptr && tail.len == kExpectedLen &&
           tail.offset == (sent - range_constant<2>()).max(range_constant<0>()).value() &&
           chain.size == (range_constant<4>() - sent + received).value() &&
           tail.dirty_end == (dirty > kExpectedLen ? dirty.value() : kExpectedLen);
}

static_assert(
    [] {
        for (i64 sent = 0; sent < 5; ++sent)
            for (i64 received = 0; received < 3; ++received)
                for (i64 dirty = 2; dirty < 6; ++dirty)
                    if (!pinned_commit_contract(false, sent, received, dirty) ||
                        !pinned_commit_contract(true, sent, received, dirty))
                        return false;
        return true;
    }(),
    "Pinned receive commit violates buffered response suffix contract");

consteval bool direct_write_extent_contract() {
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
            const bool kValid =
                kAddress >= kBegin && !sub_overflow(kAddress, kBegin, &kOffset) &&
                kOffset <= kCapacity &&
                kCount <= (range_int(kCapacity) - range_int(static_cast<u32>(kOffset))).value();
            if (detail::record_direct_write_extent(
                    kBegin, kAddress, kCapacity, kCount, &tail_dirty, &node_dirty) != kValid)
                return false;
            u64 kEnd = 0;
            if (kValid && add_overflow(kOffset, static_cast<u64>(kCount), &kEnd)) return false;
            if (tail_dirty != (kEnd > 2 ? kEnd : 2) || node_dirty != (kEnd > 6 ? kEnd : 6))
                return false;
        }
    }
    return true;
}

static_assert(direct_write_extent_contract(),
              "Direct receive violates physical write extent contract");

// Independently peel the header and the new copy off the observed buffer. The
// remaining suffix must account for every old origin byte not yet sent.
consteval bool buffered_length_contract() {
    constexpr i64 kSizes[] = {0, 1, 2, 3, INT64_MAX - 1, INT64_MAX};
    for (const i64 kBuffered : kSizes)
        for (const i64 kHeader : kSizes)
            for (const i64 kNew : kSizes)
                for (const i64 kReceived : kSizes)
                    for (const i64 kCompleted : kSizes) {
                        const bool kNonnegative = kBuffered >= 0 && kHeader >= 0 && kNew >= 0 &&
                                                  kReceived >= 0 && kCompleted >= 0;
                        const bool kBounds = kNonnegative && kCompleted <= kReceived &&
                                             kBuffered <= INT64_MAX - kCompleted &&
                                             kReceived <= INT64_MAX - kNew &&
                                             kHeader <= INT64_MAX - kReceived - kNew;
                        const bool kMatches = kBounds && kBuffered >= kHeader &&
                                              kBuffered - kHeader == kReceived + kNew - kCompleted;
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
                const bool kFits = kReceived >= 0 && kDeclared >= 0 && kResult > 0 &&
                                   kReceived <= kDeclared && kReceived <= kCap &&
                                   kPositiveResult <= kDeclared - kReceived &&
                                   kPositiveResult <= kCap - kReceived;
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
        if (kReceived > INT64_MAX - room || kReceived + room != kCap + 1 || kRoom > INT32_MAX)
            return false;
        range_int<0, __int128_t{INT32_MAX} + 1> probe_range;
        if (!probe_range.try_set(room)) return false;
        const i32 kProbe = probe_range.template to<i32>();
        if (ResponseBodyChain::direct_receive_fits_body(kReceived, INT64_MAX, kProbe)) return false;
        if (kProbe > 1) {
            range_int<0, __int128_t{INT32_MAX} + 1> smaller;
            if (!smaller.try_set(kProbe - 1) || !ResponseBodyChain::direct_receive_fits_body(
                                                    kReceived, kCap, smaller.template to<i32>()))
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
