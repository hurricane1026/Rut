#pragma once

#include "rut/common/checked_arithmetic.h"
#include "rut/common/range_int.h"
#include "rut/common/trap.h"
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
        u8 bytes[(range_constant<SlicePool::kSliceSize>() - range_constant<sizeof(Node*)>() -
                  range_constant<sizeof(len) + sizeof(offset) + sizeof(dirty_end)>())
                     .template to<i64>()];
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
        return reinterpret_cast<u8*>(node) + range_constant<kHeader>().index();
    }
    static const u8* payload(const Node* node) {
        return reinterpret_cast<const u8*>(node) + range_constant<kHeader>().index();
    }

    template <typename NodeType>
    [[nodiscard]] static auto payload_at(NodeType* node, detail::PhysicalExtent offset) {
        constexpr auto max_payload =
            range_constant<SlicePool::kBulkSliceSize>() - range_constant<kHeader>();
        range_int<0, max_payload.value()> slot;
        if (slot.try_set(offset)) return payload(node) + slot.index();
        // Only an empty span can reach the largest payload's endpoint.
        return payload(node) + max_payload.index();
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
    using BodySize = range_int<0, __int128_t{kMaxBody} + 1>;
    using FrontExtent =
        range_int<-range_constant<UINT32_MAX>().value(), __int128_t{UINT32_MAX} + 1>;
    static_assert(sizeof(BodySize) == sizeof(i64) && alignof(BodySize) == alignof(i64));
    BodySize size;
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

    [[nodiscard]] const u8* data() const {
        return head ? payload_at(head.get(), head->offset) : nullptr;
    }
    [[nodiscard]] constexpr FrontExtent front_extent() const {
        return head ? range_int{head->len} - range_int{head->offset} : FrontExtent::constant<0>();
    }
    [[nodiscard]] constexpr i64 front_size() const { return head ? front_extent().value() : 0; }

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
        BodySize incoming;
        if (!incoming.try_set(len) || (owner && owner != &pool) || (incoming.value() != 0 && !src))
            return false;
        BodySize total;
        if (!total.try_set((size + incoming).value())) return false;
        if (incoming.value() == 0) return true;
        const i64 spare = write_avail(pool);
        if (spare < 0) return false;
        BodySize available;
        if (!available.try_set(spare)) return false;
        BodySize missing;
        if (!missing.try_set((incoming - available).max(range_constant<0>()).value())) return false;
        Link first;
        Node* last = nullptr;
        auto rollback = [&] {
            while (first) {
                Link next = first->next.transfer();
                const i64 extent = (range_int{header_size()} + range_int{first->dirty_end}).value();
                release_link(pool, first, extent);
                first = next.transfer();
            }
        };
        auto alloc_and_init = [&](SlicePool::BulkDirtyLength* previous_dirty) -> SliceLease {
            if (missing > range_int{kPayload}.value() || size >= bulk_after) {
                SliceLease bulk = pool.alloc_response_body_bulk_lease(previous_dirty);
                if (bulk) return bulk.transfer();
            }
            return pool.alloc_lease();
        };
        auto init_node = [](Node* node, SlicePool::BulkDirtyLength previous_dirty) {
            node->len = node->offset = 0;
            node->dirty_end = (previous_dirty - range_constant<kHeader>())
                                  .max(range_constant<0>())
                                  .to<decltype(node->dirty_end)>();
        };
        if (missing != 0) {
            SlicePool::BulkDirtyLength previous_dirty;
            SliceLease node_lease = alloc_and_init(&previous_dirty);
            if (!node_lease) {
                rollback();
                return false;
            }
            ::new (node_lease.data()) Node;
            first.store_into_empty(node_lease.transfer());
            Node* node = first.get();
            init_node(node, previous_dirty);
            last = node;
            BodySize capacity;
            if (!capacity.try_set(payload_capacity(pool, node)) || capacity.value() == 0) {
                rollback();
                return false;
            }
            missing = (missing - capacity).max(range_constant<0>());
        }
        auto attach_next = [](Node* current,
                              SliceLease lease RUT_PARAM_TYPESTATE(unconsumed)) -> Node* {
            current->next.store_into_empty(lease.transfer());
            return current->next.get();
        };
        while (missing != 0) {
            // Appends arrive one receive at a time, so judge by what the body
            // has proven: once it outgrew `bulk_after` (or this append alone
            // needs more than one slice), prefer one bulk node over slices.
            SlicePool::BulkDirtyLength previous_dirty;
            SliceLease node_lease = alloc_and_init(&previous_dirty);
            if (!node_lease) {
                rollback();
                return false;
            }
            ::new (node_lease.data()) Node;
            Node* node = attach_next(last, node_lease.transfer());
            init_node(node, previous_dirty);
            last = node;
            BodySize capacity;
            if (!capacity.try_set(payload_capacity(pool, node)) || capacity.value() == 0) {
                rollback();
                return false;
            }
            missing = (missing - capacity).max(range_constant<0>());
        }
        if (first) tail_dirty_end = 0;
        auto& destination = tail ? tail->next : head;
        destination = first.transfer();
        Node* write = tail ? tail : head.get();
        owner = &pool;
        BodySize remaining = incoming;
        while (remaining != 0) {
            const auto capacity = range_int{payload_capacity(pool, write)};
            const auto used = range_int{write->len};
            const auto room = capacity - used;
            const auto count = remaining.min(room).max(range_constant<0>());
            const auto new_len = (used + count).min(capacity);
            if (count != 0) {
                constexpr auto kMaxPayload =
                    range_constant<SlicePool::kBulkSliceSize>() - range_constant<kHeader>();
                range_int<0, kMaxPayload.value()> start;
                if (!start.try_set(used.value()))
                    RUT_TRAP("response body append starts outside the payload");
                __builtin_memcpy(payload(write) + start.index(), src, count.to_u64());
            }
            // n fits the reserved part of this node. Publish its packed length.
            write->len = new_len.to<decltype(write->len)>();
            if (write->dirty_end < write->len) write->dirty_end = write->len;
            src += count.value();
            remaining = (remaining - count).max(range_constant<0>());
            if (remaining == 0) tail = write;
            write = write->next.get();
        }
        size = total;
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
        size = {};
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
        return tail ? payload_at(tail, tail->len) : nullptr;
    }
    [[nodiscard]] i64 write_avail(const SlicePool& pool) const {
        if (!tail) return 0;
        const auto capacity = range_int{payload_capacity(pool, tail)};
        const auto used = range_int{tail->len};
        if (used.value() > capacity.value()) return -1;
        return (capacity - used).value();
    }

    // Allow one extra byte so a completion can report a body overrun. Once
    // already over the limit, there is no valid receive to arm.
    [[nodiscard]] static constexpr u32 direct_receive_room(i64 received) {
        BodySize bounded_received;
        if (!bounded_received.try_set(received)) return 0;
        const auto remaining =
            (range_constant<kMaxBody>() - bounded_received).max(range_constant<0>());
        return (remaining + range_constant<1>()).template to<decltype(Node::len)>();
    }

    // Origin byte counts include bytes already sent. The live chain size alone
    // cannot tell whether another completion fits the declared response.
    [[nodiscard]] static constexpr bool direct_receive_fits_body(i64 received,
                                                                 i64 declared,
                                                                 i32 result) {
        using FullSize = range_int<0, kI64ExclusiveEnd>;
        using PositiveResult = range_int<1, __int128_t{INT32_MAX} + 1>;
        BodySize bounded_received;
        FullSize bounded_declared;
        PositiveResult bounded_result;
        if (!bounded_received.try_set(received) || !bounded_declared.try_set(declared) ||
            !bounded_result.try_set(result))
            return false;
        const auto limit = bounded_declared.min(range_constant<kMaxBody>());
        if (bounded_received.value() > limit.value()) return false;
        const auto remaining = (limit - bounded_received).max(range_constant<0>());
        return bounded_result.value() <= remaining.value();
    }

    // The retained header and this batch's newly copied bytes are both in the
    // observed buffer. Only previously accounted origin bytes can have been sent.
    [[nodiscard]] static constexpr bool matches_buffered_length(
        i64 buffered, i64 header, i64 received, i64 completed, i64 newly_copied) {
        if (buffered < 0 || header < 0 || received < 0 || completed < 0 || newly_copied < 0 ||
            completed > received || buffered < header)
            return false;
        constexpr auto zero = range_constant<0>();
        const auto prior = range_int{completed}.max(zero);
        if (buffered > (range_constant<INT64_MAX>() - prior).value()) return false;
        const auto present =
            (range_int{buffered}.max(zero) - range_int{header}.max(zero)).max(zero);
        const auto retained = (range_int{received}.max(zero) - prior).max(zero);
        return (present - retained).value() == newly_copied;
    }

    // Record bytes a direct recv wrote straight into write_ptr()'s
    // destination (n <= the write_avail() observed when it was armed).
    [[nodiscard]] constexpr bool commit(i64 n) {
        BodySize received;
        BodySize next, tail_size;
        if (!tail || !received.try_set(n) || (owner && n > write_avail(*owner)) ||
            !next.try_set((size + received).value()) ||
            !tail_size.try_set((range_int{tail->len} + received).value()))
            return false;
        tail->len = tail_size.to<detail::PhysicalExtent>();
        if (tail->dirty_end < tail->len) tail->dirty_end = tail->len;
        size = next;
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
        size = {};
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
