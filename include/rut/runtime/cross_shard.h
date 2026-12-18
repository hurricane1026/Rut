#pragma once

#include "rut/common/types.h"
#include <atomic>

namespace rut {

enum class ShardWorkPriority : u8 { Low, Normal, High };
enum class ShardDeadlinePolicy : u8 { Soft, Hard };

struct ShardWorkSchedule {
    u64 deadline_ns = 0;  // Zero means no deadline.
    ShardWorkPriority priority = ShardWorkPriority::Normal;

    bool expires_before_start(u64 now, ShardDeadlinePolicy policy) const {
        return policy == ShardDeadlinePolicy::Hard && deadline_ns != 0 && now >= deadline_ns;
    }
};

// Fixed-capacity, single producer and single consumer. A spare slot
// distinguishes a full ring from an empty ring after cursor wraparound.
template <typename Message, i32 Capacity>
class ShardSpscRing {
    static_assert(Capacity > 0 && Capacity < INT32_MAX);
    static constexpr i32 kSlots = Capacity + 1;

    struct alignas(64) Cursor {
        std::atomic<i32> published{0};
        i32 local = 0;
        i32 cached_peer = 0;
    };

    Cursor producer_;
    Cursor consumer_;
    Message slots_[kSlots]{};

    [[nodiscard]] static decltype(Cursor::local) next(decltype(Cursor::local) cursor) {
        range_int<0, kSlots> before;
        if (!before.try_set(cursor)) RUT_TRAP("invalid SPSC cursor");
        const auto after = before + range_constant<1>();
        return after == kSlots ? 0 : after.template to<decltype(cursor)>();
    }

public:
    bool stage(const Message& message) {
        const i32 after = next(producer_.local);
        if (after == producer_.cached_peer) {
            producer_.cached_peer = consumer_.published.load(std::memory_order_acquire);
            if (after == producer_.cached_peer) return false;
        }
        slots_[producer_.local] = message;
        producer_.local = after;
        return true;
    }

    bool publish() {
        if (producer_.local == producer_.published.load(std::memory_order_relaxed)) return false;
        producer_.published.store(producer_.local, std::memory_order_release);
        return true;
    }

    bool has_incoming() const {
        return consumer_.local != producer_.published.load(std::memory_order_acquire);
    }

    // Inspect the oldest published message without returning its slot to the
    // producer.  Consumers can acknowledge it only after applying it, which
    // is required for retryable cross-shard operations.
    bool peek(Message& out) const {
        const i32 published = producer_.published.load(std::memory_order_acquire);
        if (consumer_.local == published) return false;
        out = slots_[consumer_.local];
        return true;
    }

    void consume_one() {
        const i32 published = producer_.published.load(std::memory_order_acquire);
        if (consumer_.local == published) return;
        consumer_.local = next(consumer_.local);
        consumer_.published.store(consumer_.local, std::memory_order_release);
    }

    // The receiver copies out before giving this batch's slots back.
    i32 drain(Message* out, i32 limit) {
        consumer_.cached_peer = producer_.published.load(std::memory_order_acquire);
        range_int<0, __int128_t{Capacity} + 1> count;
        range_int<0, Capacity> slot;
        while (count < limit && consumer_.local != consumer_.cached_peer &&
               slot.try_set(count.value())) {
            out[slot.index()] = slots_[consumer_.local];
            count = slot + range_constant<1>();
            consumer_.local = next(consumer_.local);
        }
        if (count != 0) consumer_.published.store(consumer_.local, std::memory_order_release);
        return count.template to<decltype(limit)>();
    }

    bool has_stage_capacity() {
        const i32 after = next(producer_.local);
        if (after == producer_.cached_peer)
            producer_.cached_peer = consumer_.published.load(std::memory_order_acquire);
        return after != producer_.cached_peer;
    }
};

struct ShardWakeContext {};

class alignas(64) ShardWakeChannel {
    std::atomic<bool> armed_{false};

public:
    ShardWakeContext* context = nullptr;
    void (*signal)(ShardWakeContext*) = nullptr;

    template <typename Target>
    [[nodiscard]] static ShardWakeContext* encode(Target* ptr) {
        return reinterpret_cast<ShardWakeContext*>(ptr);
    }

    template <typename Target>
    [[nodiscard]] static Target& target(ShardWakeContext* ctx) {
        return *reinterpret_cast<Target*>(ctx);
    }

    void notify_published() {
        // Paired with the receiver's fence to rule out both sides observing
        // the old value in the publish-versus-sleep race.
        std::atomic_thread_fence(std::memory_order_seq_cst);
        bool expected = true;
        if (armed_.load(std::memory_order_relaxed) &&
            armed_.compare_exchange_strong(expected, false, std::memory_order_relaxed))
            signal(context);
    }

    template <typename HasIncoming>
    bool prepare_wait(HasIncoming has_incoming) {
        if (has_incoming()) return false;
        armed_.store(true, std::memory_order_relaxed);
        std::atomic_thread_fence(std::memory_order_seq_cst);
        if (!has_incoming()) return true;
        finish_wait();
        return false;
    }

    void finish_wait() { armed_.store(false, std::memory_order_relaxed); }
};

template <typename Message, i32 Capacity>
    requires(Capacity > 0)
class ShardReadyHeap {
    struct Item {
        Message message;
        i64 order;
    };
    Item items_[Capacity]{};
    range_int<0, __int128_t{Capacity} + 1> size_;
    range_int<0> next_order_;

    static bool before(const Item& a, const Item& b) {
        const auto& x = a.message.schedule;
        const auto& y = b.message.schedule;
        if (x.deadline_ns != y.deadline_ns)
            return y.deadline_ns == 0 || (x.deadline_ns != 0 && x.deadline_ns < y.deadline_ns);
        if (x.priority != y.priority) return x.priority > y.priority;
        return a.order < b.order;
    }

public:
    bool empty() const { return size_ == 0; }
    [[nodiscard]] decltype(Capacity) available() const {
        return (range_constant<Capacity>() - size_).template to<decltype(Capacity)>();
    }

    bool push(const Message& message) {
        if (size_ == Capacity || next_order_ == INT64_MAX) return false;
        Item incoming{message, next_order_.value()};
        next_order_ = next_order_.min(range_constant<INT64_MAX - 1>()) + range_constant<1>();
        const auto next = size_.min(range_constant<Capacity - 1>()) + range_constant<1>();
        auto index = next - range_constant<1>();
        size_ = next;
        while (index > 0) {
            const auto parent =
                (index.max(range_constant<1>()) - range_constant<1>()).template divided_by<2>();
            if (!before(incoming, parent.at(items_))) break;
            index.at(items_) = parent.at(items_);
            index = parent;
        }
        index.at(items_) = incoming;
        return true;
    }

    bool pop(Message& message) {
        if (empty()) return false;
        message = items_[0].message;
        const auto last_index = size_.max(range_constant<1>()) - range_constant<1>();
        const Item last = last_index.at(items_);
        size_ = last_index;
        if (empty()) {
            next_order_ = range_constant<0>();
            return true;
        }
        range_int<0, Capacity> index;
        while (index < size_.template divided_by<2>().value()) {
            auto child = (index.template scaled_by<2>() + range_constant<1>())
                             .min(range_constant<Capacity - 1>());
            const auto next_child = child + range_constant<1>();
            const auto right = next_child.min(range_constant<Capacity - 1>());
            if (next_child < size_.value() && before(right.at(items_), child.at(items_)))
                child = right;
            if (!before(child.at(items_), last)) break;
            index.at(items_) = child.at(items_);
            index = child;
        }
        index.at(items_) = last;
        return true;
    }
};

}  // namespace rut
