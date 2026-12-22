#pragma once

#include "rut/common/range_int.h"
#include "rut/common/types.h"

#include <errno.h>
#include <pthread.h>
#include <unistd.h>

namespace rut {

// Bounded asynchronous structured-log queue and background writer thread.
// Shard threads enqueue formatted NDJSON lines via enqueue() without ever
// invoking blocking write() on the event loop; when the queue is full (e.g.
// stderr is a stalled blocking pipe), enqueue() drops immediately and returns
// false so the caller can account logs_dropped_total without stalling the shard.
struct StructuredLogQueue {
    static constexpr i64 kCapacity = 64;
    static constexpr i64 kMaxRecordBytes = 4096;
    using SlotIndex = range_int<0, kCapacity>;
    using SlotCount = range_int<0, kCapacity + 1>;
    using RecordLen = range_int<0, kMaxRecordBytes + 1>;

    struct Record {
        char data[kMaxRecordBytes]{};
        RecordLen len{};
    };

    Record slots[kCapacity]{};
    SlotIndex head{};
    SlotIndex tail{};
    SlotCount count{};
    int out_fd = STDERR_FILENO;
    bool started = false;
    bool stopping = false;
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t cv = PTHREAD_COND_INITIALIZER;
    pthread_t worker{};

    StructuredLogQueue() = default;
    StructuredLogQueue(const StructuredLogQueue&) = delete;
    [[nodiscard]] StructuredLogQueue& operator=(const StructuredLogQueue&) = delete;
    ~StructuredLogQueue() { stop(); }

    [[nodiscard]] bool enqueue(const char* data, i64 len) {
        RecordLen bounded_len;
        if (!data || len <= 0 || !bounded_len.try_set(len)) return false;

        pthread_mutex_lock(&mu);
        if (stopping) {
            pthread_mutex_unlock(&mu);
            return false;
        }
        if (!started) {
            if (pthread_create(&worker, nullptr, &thread_entry, this) != 0) {
                pthread_mutex_unlock(&mu);
                return false;
            }
            started = true;
        }
        if (count.value() >= kCapacity) {
            pthread_mutex_unlock(&mu);
            return false;
        }

        auto& slot = tail.at(slots);
        __builtin_memcpy(slot.data, data, bounded_len.to_u64());
        slot.len = bounded_len;

        const auto next_tail = tail + range_constant<1>();
        if (!tail.try_set(next_tail.value() == kCapacity ? 0 : next_tail.value())) tail = {};
        SlotCount next_count;
        if (next_count.try_set((count + range_constant<1>()).value())) count = next_count;

        pthread_cond_signal(&cv);
        pthread_mutex_unlock(&mu);
        return true;
    }

    void stop() {
        pthread_mutex_lock(&mu);
        if (!started) {
            pthread_mutex_unlock(&mu);
            return;
        }
        stopping = true;
        pthread_cond_broadcast(&cv);
        pthread_mutex_unlock(&mu);

        if (pthread_join(worker, nullptr) != 0) {
        }

        pthread_mutex_lock(&mu);
        started = false;
        stopping = false;
        head = {};
        tail = {};
        count = {};
        pthread_mutex_unlock(&mu);
    }

private:
    [[nodiscard]] static void* thread_entry(void* arg) {
        reinterpret_cast<StructuredLogQueue*>(arg)->run();
        return nullptr;
    }

    void run() {
        char local_buf[kMaxRecordBytes];
        for (;;) {
            pthread_mutex_lock(&mu);
            while (count.value() == 0 && !stopping) {
                pthread_cond_wait(&cv, &mu);
            }
            if (count.value() == 0 && stopping) {
                pthread_mutex_unlock(&mu);
                break;
            }

            const auto& slot = head.at(slots);
            const RecordLen local_len = slot.len;
            if (local_len.value() > 0) __builtin_memcpy(local_buf, slot.data, local_len.to_u64());

            const auto next_head = head + range_constant<1>();
            if (!head.try_set(next_head.value() == kCapacity ? 0 : next_head.value())) head = {};
            SlotCount next_count;
            if (next_count.try_set((count - range_constant<1>()).value())) count = next_count;

            const int fd = out_fd;
            pthread_mutex_unlock(&mu);

            RecordLen off{};
            while (off.value() < local_len.value()) {
                const auto rem = (local_len - off).max(range_constant<0>());
                const ssize_t n = ::write(fd, local_buf + off.index(), rem.to_u64());
                if (n < 0) {
                    if (errno == EINTR) continue;
                    break;
                }
                if (n == 0) break;
                RecordLen step;
                if (!step.try_set(n) || !off.try_set((off + step).value())) break;
            }
        }
    }
};

[[nodiscard]] inline StructuredLogQueue& default_structured_log_queue() {
    static StructuredLogQueue queue;
    return queue;
}

}  // namespace rut
