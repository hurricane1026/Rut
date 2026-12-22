#pragma once

#include "rut/common/range_int.h"
#include "rut/common/types.h"
#include "rut/platform/write.h"

#include <errno.h>
#include <limits.h>
#include <poll.h>
#include <pthread.h>
#include <unistd.h>

namespace rut {

// Bounded asynchronous structured-log queue and background writer thread.
// Shard threads enqueue formatted NDJSON lines via enqueue() without ever
// invoking blocking write() on the event loop; when the queue is full (e.g.
// stderr is a stalled blocking pipe), enqueue() drops immediately and returns
// false so the caller can account logs_dropped_total without stalling the shard.
// On shutdown, the writer polls in short slices and bounds total drain wait so
// a stalled pipe cannot hang process exit.
struct StructuredLogQueue {
    static constexpr i64 kCapacity = 64;
    static constexpr i64 kMaxRecordBytes = 4096;
    static constexpr i64 kMaxPollChunkBytes = 512;  // <= POSIX PIPE_BUF on Linux & macOS
    static constexpr i64 kPollSliceMs = 50;
    static constexpr i64 kMaxStopWaitSlices = 4;  // 4 * 50ms = 200ms bounded shutdown drain
    using SlotIndex = range_int<0, kCapacity>;
    using SlotCount = range_int<0, kCapacity + 1>;
    using RecordLen = range_int<0, kMaxRecordBytes + 1>;
    using StopWaitCount = range_int<0, kMaxStopWaitSlices + 1>;

    struct Record {
        char data[kMaxRecordBytes]{};
        RecordLen len{};
    };

    Record slots[kCapacity]{};
    SlotIndex head{};
    SlotIndex tail{};
    SlotCount count{};
    i64 out_fd = STDERR_FILENO;
    bool started = false;
    u8 stopping = 0;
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
        if (__atomic_load_n(&stopping, __ATOMIC_ACQUIRE) != 0) {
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
        __atomic_store_n(&stopping, u8{1}, __ATOMIC_RELEASE);
        pthread_cond_broadcast(&cv);
        pthread_mutex_unlock(&mu);

        if (pthread_join(worker, nullptr) != 0) {
        }

        pthread_mutex_lock(&mu);
        started = false;
        __atomic_store_n(&stopping, u8{0}, __ATOMIC_RELEASE);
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

    [[nodiscard]] bool write_record_interruptible(int fd,
                                                  const char* buf,
                                                  RecordLen len,
                                                  StopWaitCount* stop_waits) {
        // Serialize multi-chunk structured records with platform::write_diagnostic()
        // when writing to shared STDERR_FILENO so diagnostics cannot interleave
        // inside a >512-byte JSON line.
        platform::ScopedStderrLock stderr_lock(fd == STDERR_FILENO);
        RecordLen off{};
        while (off.value() < len.value()) {
            pollfd pfd{fd, POLLOUT, 0};
            const int prc = ::poll(&pfd, 1, range_constant<kPollSliceMs>().to<int>());
            if (prc < 0) {
                if (errno == EINTR) continue;
                return false;
            }
            if (prc == 0) {
                if (__atomic_load_n(&stopping, __ATOMIC_ACQUIRE) != 0) {
                    StopWaitCount next_waits;
                    if (!next_waits.try_set((*stop_waits + range_constant<1>()).value()) ||
                        next_waits.value() >= kMaxStopWaitSlices) {
                        *stop_waits = range_constant<kMaxStopWaitSlices>();
                        return false;
                    }
                    *stop_waits = next_waits;
                }
                continue;
            }
            constexpr u64 kPollErrorMask = range_constant<POLLERR>().to_u64() |
                                           range_constant<POLLHUP>().to_u64() |
                                           range_constant<POLLNVAL>().to_u64();
            range_int<0, 0x10000> revents;
            if (!revents.try_set(pfd.revents) || (revents.to_u64() & kPollErrorMask) != 0u)
                return false;
            if ((revents.to_u64() & range_constant<POLLOUT>().to_u64()) == 0u) continue;

            const auto rem = (len - off).max(range_constant<0>());
            const auto chunk = rem.min(range_constant<kMaxPollChunkBytes>());
            const ssize_t n = ::write(fd, buf + off.index(), chunk.to_u64());
            if (n < 0) {
                if (errno == EINTR) continue;
                if (errno == EAGAIN || errno == EWOULDBLOCK) {
                    if (__atomic_load_n(&stopping, __ATOMIC_ACQUIRE) != 0) {
                        StopWaitCount next_waits;
                        if (!next_waits.try_set((*stop_waits + range_constant<1>()).value()) ||
                            next_waits.value() >= kMaxStopWaitSlices) {
                            *stop_waits = range_constant<kMaxStopWaitSlices>();
                            return false;
                        }
                        *stop_waits = next_waits;
                    }
                    continue;
                }
                return false;
            }
            if (n == 0) return false;
            RecordLen step;
            if (!step.try_set(n) || !off.try_set((off + step).value())) return false;
        }
        return true;
    }

    void run() {
        char local_buf[kMaxRecordBytes];
        StopWaitCount stop_waits{};
        for (;;) {
            pthread_mutex_lock(&mu);
            while (count.value() == 0 && __atomic_load_n(&stopping, __ATOMIC_ACQUIRE) == 0) {
                pthread_cond_wait(&cv, &mu);
            }
            if (count.value() == 0 && __atomic_load_n(&stopping, __ATOMIC_ACQUIRE) != 0) {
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

            range_int<0, __int128_t{INT_MAX} + 1> bounded_fd;
            const bool fd_ok = bounded_fd.try_set(out_fd);
            pthread_mutex_unlock(&mu);

            if (!fd_ok || !write_record_interruptible(
                              bounded_fd.to<int>(), local_buf, local_len, &stop_waits)) {
                if (__atomic_load_n(&stopping, __ATOMIC_ACQUIRE) != 0) break;
            }
        }
    }
};

[[nodiscard]] inline StructuredLogQueue& default_structured_log_queue() {
    static StructuredLogQueue queue;
    return queue;
}

}  // namespace rut
