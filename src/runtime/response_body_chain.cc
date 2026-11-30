#include "rut/runtime/response_body_chain.h"

#include "rut/common/checked_arithmetic.h"
#include "rut/common/range_int.h"
#include "rut/common/types.h"

#include <stdint.h>

namespace rut {
namespace {

// Advance through one node and transfer it to the caller only when reclaimable.
// Keep tail intact until reclamation so its physical dirty extent remains available.
constexpr ResponseBodyChain::Node* consume_head(ResponseBodyChain& chain,
                                                u32& pending,
                                                bool tail_pinned) {
    auto* node = chain.head;
    if (!node) return nullptr;
    const u32 kAvailable = chain.front_size();
    const u32 kUsed = pending < kAvailable ? pending : kAvailable;
    node->offset =
        u32(range_int{node->offset}.template to<i64>() + range_int{kUsed}.template to<i64>());
    chain.size =
        u32(range_int{chain.size}.template to<i64>() - range_int{kUsed}.template to<i64>());
    pending = u32(range_int{pending}.template to<i64>() - range_int{kUsed}.template to<i64>());
    if (node->offset != node->len || (node == chain.tail && tail_pinned)) return nullptr;
    chain.head = node->next;
    return node;
}

// Compare the real detach sequence with positions in a flat five-byte suffix.
// The head already has a consumed prefix; the last node may still belong to recv.
consteval bool consume_contract(u32 requested, bool pinned) {
    ResponseBodyChain::Node nodes[3]{};
    nodes[0].offset = 1;
    nodes[0].len = 3;
    nodes[1].len = 1;
    nodes[2].len = 2;
    nodes[0].next = &nodes[1];
    nodes[1].next = &nodes[2];
    ResponseBodyChain chain{};
    chain.head = nodes;
    chain.tail = &nodes[2];
    chain.size = 5;
    u32 pending = requested;
    const u32 kUsed = requested < 5 ? requested : 5;
    // Nodes end at positions 2, 3 and 5 in the unsent suffix.
    const u32 kRetired = u32(range_int{u32(kUsed >= 2)}.template to<i64>() +
                             range_int{u32(kUsed >= 3)}.template to<i64>() +
                             range_int{u32(kUsed == 5 && !pinned)}.template to<i64>());
    for (u32 i = 0; i < kRetired; ++i) {
        if (consume_head(chain, pending, pinned) != &nodes[i]) return false;
    }
    if (consume_head(chain, pending, pinned) != nullptr ||
        chain.size != u32(5LL - range_int{kUsed}.template to<i64>()) ||
        pending !=
            u32(range_int{requested}.template to<i64>() - range_int{kUsed}.template to<i64>()) ||
        chain.tail != &nodes[2])
        return false;
    if (chain.head != (kRetired == 3 ? nullptr : &nodes[kRetired])) return false;
    if (nodes[0].offset != u32(1LL + range_int{kUsed < 2 ? kUsed : 2}.template to<i64>()) ||
        nodes[1].offset != (kUsed >= 3 ? 1u : 0u) ||
        nodes[2].offset != (kUsed > 3 ? u32(range_int{kUsed}.template to<i64>() - 3LL) : 0))
        return false;
    if (pinned && kUsed == 5) {
        u32 zero = 0;
        return !consume_head(chain, zero, true) && consume_head(chain, zero, false) == &nodes[2] &&
               !consume_head(chain, zero, false) && chain.size == 0;
    }
    return true;
}

static_assert(
    [] {
        for (u32 request = 0; request <= 6; ++request)
            if (!consume_contract(request, true) || !consume_contract(request, false)) return false;
        return true;
    }(),
    "Response body consumption violates prefix or tail ownership");

// A send covers only the bytes visible when it was armed. Receiving into its
// pinned tail before or after that send completes must leave the same suffix.
consteval bool pinned_commit_contract(bool receive_first, u32 sent, u32 received, u32 dirty) {
    ResponseBodyChain::Node prefix{};
    ResponseBodyChain::Node tail{};
    prefix.next = &tail;
    prefix.len = prefix.dirty_end = 3;
    prefix.offset = 1;
    tail.len = 2;
    tail.dirty_end = dirty;
    ResponseBodyChain chain{};
    chain.head = &prefix;
    chain.tail = &tail;
    chain.size = 4;

    if (receive_first) chain.commit(received);
    u32 pending = sent;
    if (sent >= 2 && consume_head(chain, pending, true) != &prefix) return false;
    if (consume_head(chain, pending, true) || pending != 0) return false;
    if (!receive_first) chain.commit(received);

    const u32 kExpectedLen = u32(2LL + range_int{received}.template to<i64>());
    return chain.head == (sent < 2 ? &prefix : &tail) && chain.tail == &tail &&
           (sent >= 2 || prefix.next == &tail) && prefix.len == 3 &&
           prefix.offset == u32(1LL + range_int{sent < 2 ? sent : 2}.template to<i64>()) &&
           tail.next == nullptr && tail.len == kExpectedLen &&
           tail.offset == (sent > 2 ? u32(range_int{sent}.template to<i64>() - 2) : 0) &&
           chain.size == u32(4 - range_int{sent}.template to<i64>() +
                             range_int{received}.template to<i64>()) &&
           tail.dirty_end == (dirty > kExpectedLen ? dirty : kExpectedLen);
}

static_assert(
    [] {
        for (u32 sent = 0; sent <= 4; ++sent)
            for (u32 received = 0; received <= 2; ++received)
                for (u32 dirty = 2; dirty <= 5; ++dirty)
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
                    kBegin, kAddress, kCapacity, kCount, tail_dirty, node_dirty) != kValid)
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

void ResponseBodyChain::consume(u32 len, bool tail_pinned, bool recycle_bulk) {
    while (Node* old = consume_head(*this, len, tail_pinned)) {
        if (recycle_bulk && recycled == nullptr &&
            owner->is_bulk(reinterpret_cast<const u8*>(old))) {
            if (old == tail && old->dirty_end < tail_dirty_end) old->dirty_end = tail_dirty_end;
            old->next = nullptr;
            recycled = old;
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
