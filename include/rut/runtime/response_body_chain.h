#pragma once

#include "rut/common/checked_arithmetic.h"
#include "rut/common/range_int.h"
#include "rut/runtime/slice_pool.h"

namespace rut {
namespace detail {

// Only physical extents may change before a receive completion is accepted.
// The physical marks are packed in a slice node; their width follows the
// fixed-size slice-node layout, while calculations use signed bounds.
using PhysicalExtent = u32;  // RUT_32BIT: ABI packed response-body slice node.
[[nodiscard]] constexpr bool record_direct_write_extent(u64 begin,
                                                        u64 address,
                                                        i64 capacity,
                                                        i64 count,
                                                        PhysicalExtent* tail_dirty,
                                                        PhysicalExtent* node_dirty) {
    if (address < begin) return false;
    u64 raw_offset = 0;
    if (sub_overflow(address, begin, &raw_offset)) return false;
    range_int<0, __int128_t{UINT32_MAX} + 1> bounded_capacity, bounded_count, offset;
    if (!bounded_capacity.try_set(capacity) || !bounded_count.try_set(count) ||
        !offset.try_set(raw_offset))
        return false;
    const auto end = offset + bounded_count;
    range_int<0, __int128_t{UINT32_MAX} + 1> accepted_end;
    if (!accepted_end.try_set_at_most(end, bounded_capacity)) return false;
    const auto physical_end = accepted_end.to<PhysicalExtent>();
    if (physical_end > *tail_dirty) *tail_dirty = physical_end;
    if (physical_end > *node_dirty) *node_dirty = physical_end;
    return true;
}

}  // namespace detail

// Overflow storage for complete-buffered responses. The ordinary receive slice
// remains the header/prefix owner; only bytes beyond it allocate these slices.
// Nodes are sent in place and reclaimed after their send completion, one node
// per send. A node is an ordinary slice or, once the body has proven larger
// than one slice and the pool has one, a bulk relay buffer: a large body then
// leaves in 256 KiB sends instead of 16 KiB ones.
struct ResponseBodyChain {
    static constexpr u32 kMaxBody = SlicePool::kMaxBufferedResponseBody;
    struct Node;
    using Link = SliceSlot::Link<Node>;
    static_assert(sizeof(Link) == sizeof(Node*));
    struct Node {
        Link next;
        u32 len;
        u32 offset;
        // Physical high-water mark survives private reuse within one response.
        u32 dirty_end;
        u8 bytes[range_int<SlicePool::kSliceSize, __int128_t{SlicePool::kSliceSize} + 1>{}
                     .template to<i64>() -
                 range_int<(sizeof(Node*)), __int128_t{(sizeof(Node*))} + 1>{}.template to<i64>() -
                 3 * range_int<(sizeof(u32)), __int128_t{(sizeof(u32))} + 1>{}.template to<i64>()];
    };
    static_assert(sizeof(Node) == SlicePool::kSliceSize);
    static constexpr u32 kPayload = sizeof(Node::bytes);
    static_assert(kPayload == SlicePool::kResponseBodyPayload);
    static constexpr u32 kHeader =
        (range_constant<SlicePool::kSliceSize>() - range_constant<kPayload>())
            .to<decltype(Node::len)>();
    static constexpr u32 header_size() { return kHeader; }

    // Payload of a node, which may extend past Node::bytes for a bulk node.
    static u8* payload(Node* node) {
        return reinterpret_cast<u8*>(node) + range_int{header_size()}.template to<i64>();
    }
    static const u8* payload(const Node* node) {
        return reinterpret_cast<const u8*>(node) + range_int{header_size()}.template to<i64>();
    }
    static u32 payload_capacity(const SlicePool& pool, const Node* node) {
        // capacity_of always returns one of the pool's slice sizes, both at least kHeader.
        const auto capacity = range_int{pool.capacity_of(reinterpret_cast<const u8*>(node))};
        return (capacity - range_constant<kHeader>())
            .max(range_constant<0>())
            .to<decltype(Node::len)>();
    }

    Link head;
    Node* tail = nullptr;
    // One consumed bulk node may remain response-owned for another direct recv.
    // It is not returned to the zero-filled pool until release_recycled().
    Link recycled;
    SlicePool* owner = nullptr;
    i64 size = 0;
    // Bytes a direct recv has physically written into the current tail beyond
    // its committed logical length. Kept separately so a late/stale CQE can be
    // zeroed on release without publishing those bytes to the response.
    u32 tail_dirty_end = 0;

    constexpr ResponseBodyChain() = default;
    constexpr ResponseBodyChain(ResponseBodyChain&& other) noexcept { other.move_into(*this); }
    constexpr void operator=(ResponseBodyChain&& other) noexcept { other.move_into(*this); }

    [[nodiscard]] ResponseBodyChain transfer() {
        ResponseBodyChain result;
        move_into(result);
        return result;
    }

    const u8* data() const {
        return head ? payload(head.get()) + range_int{head->offset}.template to<i64>() : nullptr;
    }
    [[nodiscard]] constexpr i64 front_size() const {
        return head ? (range_int{head->len} - range_int{head->offset}).value() : 0;
    }

    // Stored bytes after which new nodes prefer bulk buffers. Plaintext
    // switches as soon as the body outgrew one slice. TLS waits until four:
    // the per-send win is smaller there (each record is encrypted anyway)
    // and a ~48 KiB bulk node for a 64 KiB TLS body measured slower than
    // slices at high concurrency.
    static constexpr u32 kBulkAfterPlaintext = kPayload;
    static constexpr auto kBulkAfterTls =
        range_constant<kPayload>().scaled_by<4>().to<decltype(Node::len)>();

    // Reserve before publishing: allocation failure leaves the existing bytes
    // and length unchanged, as required by the receive copy witness.
    [[nodiscard]] bool append(SlicePool& pool,
                              const u8* src,
                              i64 len,
                              i64 bulk_after = kBulkAfterPlaintext) {
        if (len < 0 || size < 0 || len > range_int{kMaxBody}.value() - size ||
            (owner && owner != &pool))
            return false;
        if (len == 0) return true;
        const i64 spare = write_avail(pool);
        if (spare < 0) return false;
        i64 missing = len > spare ? len - spare : 0;
        Link first;
        Node* last = nullptr;
        while (missing != 0) {
            // Appends arrive one receive at a time, so judge by what the body
            // has proven: once it outgrew `bulk_after` (or this append alone
            // needs more than one slice), prefer one bulk node over slices.
            SlicePool::BulkDirtyLength previous_dirty;
            auto alloc_node = [&]() -> SliceLease {
                if (missing > range_int{kPayload}.value() || size >= bulk_after) {
                    SliceLease bulk = pool.alloc_response_body_bulk_lease(&previous_dirty);
                    if (bulk) return bulk.transfer();
                }
                return pool.alloc_lease();
            };
            SliceLease node_lease = alloc_node();
            if (!node_lease) {
                while (first) {
                    Link next = first->next.transfer();
                    const i64 extent =
                        (range_int{header_size()} + range_int{first->dirty_end}).value();
                    release_link(pool, first, extent);
                    first = next.transfer();
                }
                return false;
            }
            auto& link = last ? last->next : first;
            ::new (node_lease.data()) Node;
            link.store_into_empty(node_lease.transfer());
            auto* node = link.get();
            node->len = node->offset = 0;
            node->dirty_end = (previous_dirty - range_constant<kHeader>())
                                  .max(range_constant<0>())
                                  .to<decltype(node->dirty_end)>();
            last = node;
            const i64 cap = payload_capacity(pool, node);
            missing = missing > cap ? missing - cap : 0;
        }
        if (first) tail_dirty_end = 0;
        auto& destination = tail ? tail->next : head;
        destination = first.transfer();
        Node* write = tail ? tail : head.get();
        owner = &pool;
        size += len;
        while (len != 0) {
            const auto capacity = range_int{payload_capacity(pool, write)};
            const i64 kUsed = write->len;
            const i64 room = capacity.value() - kUsed;
            const i64 n = len < room ? len : room;
            const auto count = range_int{n}.max(range_constant<0>()).min(capacity);
            __builtin_memcpy(payload(write) + kUsed, src, count.to_u64());
            // n fits the reserved part of this node. Publish its packed length.
            write->len = range_int{kUsed + n}.max(range_constant<0>()).min(capacity).to<u32>();
            if (write->dirty_end < write->len) write->dirty_end = write->len;
            src += n;
            len -= n;
            // The final write reaches the last reserved node. Obtain the tail
            // from the published chain after transferring the temporary list.
            if (len == 0) tail = write;
            write = write->next.get();
        }
        return true;
    }

    // Completed sends may consume the committed prefix while a direct recv
    // still owns the tail's reserved capacity. Retain that node until the
    // receive target settles; consume(0) then removes any empty retained head.
    void consume(i64 len, bool tail_pinned = false, bool recycle_bulk = false);

    void release_recycled() {
        if (recycled) release_node(recycled);
        if (!head) owner = nullptr;
    }

    void release() {
        while (head) {
            Link next = head->next.transfer();
            release_node(head);
            head = next.transfer();
        }
        tail = nullptr;
        release_recycled();
        owner = nullptr;
        size = 0;
        tail_dirty_end = 0;
    }

    // --- Direct-recv tail API ---
    // A direct (buffer-select-free) recv must know its destination and exact
    // length before arming, unlike append() which learns `len` only once the
    // kernel copy has already happened. reserve_tail() guarantees the tail
    // has room for at least one byte — allocating a new node (bulk once the
    // body has proven larger than `bulk_after`, else a slice) if the current
    // tail is full or absent — after which write_ptr()/write_avail() name the
    // destination and commit() records what the kernel wrote there directly.
    // The reserved node is otherwise ordinary: sent and reclaimed exactly
    // like one built by append().
    [[nodiscard]] bool reserve_tail(SlicePool& pool, i64 bulk_after = kBulkAfterPlaintext) {
        if (owner && owner != &pool) return false;
        if (tail) {
            const i64 available = write_avail(pool);
            if (available < 0) return false;
            if (available > 0) return true;
        }
        const bool reuse = size >= bulk_after && recycled != nullptr;
        SlicePool::BulkDirtyLength previous_dirty;
        auto& link = tail ? tail->next : head;
        if (reuse) {
            link = recycled.transfer();
        } else {
            auto alloc_node = [&]() -> SliceLease {
                if (size >= bulk_after) {
                    SliceLease bulk = pool.alloc_response_body_bulk_lease(&previous_dirty);
                    if (bulk) return bulk.transfer();
                }
                return pool.alloc_lease();
            };
            SliceLease node_lease = alloc_node();
            if (!node_lease) return false;
            ::new (node_lease.data()) Node;
            link.store_into_empty(node_lease.transfer());
            auto* node = link.get();
            node->dirty_end = (previous_dirty - range_constant<kHeader>())
                                  .max(range_constant<0>())
                                  .to<decltype(node->dirty_end)>();
        }
        auto* node = link.get();
        node->len = node->offset = 0;
        tail = node;
        tail_dirty_end = 0;
        owner = &pool;
        return true;
    }

    // Valid only after a successful reserve_tail() with no intervening
    // append()/reserve_tail() failure or consume() of the tail.
    [[nodiscard]] u8* write_ptr(const SlicePool&) const {
        return tail ? payload(tail) + range_int{tail->len}.template to<i64>() : nullptr;
    }
    [[nodiscard]] i64 write_avail(const SlicePool& pool) const {
        if (!tail) return 0;
        return (range_int{payload_capacity(pool, tail)} - range_int{tail->len}).value();
    }

    // Allow one extra byte so a completion can report a body overrun. Once
    // already over the limit, there is no valid receive to arm.
    [[nodiscard]] static constexpr u32 direct_receive_room(i64 received) {
        constexpr i64 kMaxBodyI64 = range_int{kMaxBody}.template to<i64>();
        if (received < 0 || received > kMaxBodyI64) return 0;
        range_int<0, __int128_t{kMaxBodyI64} + 2> kRoom;
        if (!kRoom.try_set(kMaxBodyI64 - received + 1)) return 0;
        return kRoom.template to<u32>();
    }

    // Origin byte counts include bytes already sent. The live chain size alone
    // cannot tell whether another completion fits the declared response.
    [[nodiscard]] static constexpr bool direct_receive_fits_body(i64 received,
                                                                 i64 declared,
                                                                 i32 result) {
        if (received < 0 || declared < 0 || result <= 0) return false;
        constexpr i64 kMaxBodyI64 = range_int{kMaxBody}.template to<i64>();
        const i64 kLimit = declared < kMaxBodyI64 ? declared : kMaxBodyI64;
        const i64 kPositiveResult = result;
        return received <= kLimit && kPositiveResult <= kLimit - received;
    }

    // The retained header and this batch's newly copied bytes are both in the
    // observed buffer. Only previously accounted origin bytes can have been sent.
    [[nodiscard]] static constexpr bool matches_buffered_length(
        i64 buffered, i64 header, i64 received, i64 completed, i64 newly_copied) {
        if (buffered < 0 || header < 0 || received < 0 || completed < 0 || newly_copied < 0 ||
            completed > received || buffered > INT64_MAX - completed ||
            header > INT64_MAX - received || header + received > INT64_MAX - newly_copied)
            return false;
        return buffered + completed == header + received + newly_copied;
    }

    // Record bytes a direct recv wrote straight into write_ptr()'s
    // destination (n <= the write_avail() observed when it was armed).
    [[nodiscard]] constexpr bool commit(i64 n) {
        using BodySize = range_int<0, __int128_t{kMaxBody} + 1>;
        BodySize received;
        BodySize current;
        BodySize tail_size;
        if (!tail || !received.try_set(n) || !current.try_set(size) ||
            (owner && n > write_avail(*owner)))
            return false;
        const auto next = current + received;
        if (next > kMaxBody || !tail_size.try_set((range_int{tail->len} + received).value()))
            return false;
        tail->len = tail_size.to<detail::PhysicalExtent>();
        if (tail->dirty_end < tail->len) tail->dirty_end = tail->len;
        size = next.value();
        return true;
    }

    // Record physical writes before deciding whether their CQE still owns a
    // logical response. Only the current tail can have a direct recv in flight:
    // complete-buffered responses do not consume or send body nodes while the
    // origin recv is active, and close defers chain release until its CQE drains.
    [[nodiscard]] bool record_direct_write(const u8* ptr, i64 n, const SlicePool& pool) {
        if (!tail || !ptr) return false;
        auto* node = tail;
        return detail::record_direct_write_extent(reinterpret_cast<u64>(payload(node)),
                                                  reinterpret_cast<u64>(ptr),
                                                  payload_capacity(pool, node),
                                                  n,
                                                  &tail_dirty_end,
                                                  &node->dirty_end);
    }

private:
    constexpr void move_into(ResponseBodyChain& dest) {
        dest.head = head.transfer();
        dest.recycled = recycled.transfer();
        dest.tail = tail;
        dest.owner = owner;
        dest.size = size;
        dest.tail_dirty_end = tail_dirty_end;
        tail = nullptr;
        owner = nullptr;
        size = 0;
        tail_dirty_end = 0;
    }

    // Ordinary writes publish [0, len); a direct recv can dirty a longer
    // prefix before its CQE is accepted, tracked by tail_dirty_end.
    void release_node(Link& link) {
        auto* node = link.get();
        auto dirty = range_int{node->dirty_end}.max(range_int{node->len});
        if (node == tail) dirty = dirty.max(range_int{tail_dirty_end});
        const i64 extent = (range_int{header_size()} + dirty).value();
        if (node == tail) tail_dirty_end = 0;
        release_link(*owner, link, extent);
    }

    static void release_link(SlicePool& pool, Link& link, i64 extent) {
        SliceLease lease = link.take(pool);
        if (!lease) RUT_TRAP("missing response body slice");
        pool.free_response_body_written(lease.transfer(), extent);
    }
};

}  // namespace rut
