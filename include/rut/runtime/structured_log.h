#pragma once

#include "rut/common/modular_int.h"
#include "rut/common/range_int.h"
#include "rut/common/shard_limits.h"
#include "rut/common/types.h"
#include "rut/platform/write.h"

#include <errno.h>
#include <limits.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <time.h>
#include <unistd.h>

namespace rut {

// Bounded asynchronous structured-log queue with shard-local lock-free SPSC
// producer rings and a single background writer thread.
//
// Each shard owns its own SPSC ring (single producer: owning shard thread;
// single consumer: background writer thread), so enqueue() never acquires a
// blocking mutex or stalls another shard. When a shard's ring is full (e.g.
// stderr is a stalled blocking pipe), enqueue() drops immediately and returns
// false so the caller can account logs_dropped_total without stalling the shard.
// On shutdown, the writer polls in short slices and bounds total drain wait so
// a stalled pipe cannot hang process exit.
struct StructuredLogQueue {
    static constexpr i64 kShardCount = range_constant<kMaxShards>().value();
    static constexpr i64 kRingSlots = 16;
    static constexpr i64 kMaxRecordBytes = 4096;
    static constexpr i64 kMaxPollChunkBytes = 512;  // <= POSIX PIPE_BUF on Linux & macOS
    static constexpr i64 kPollSliceMs = 50;
    static constexpr i64 kIdleWakeMs = 10;
    static constexpr i64 kShutdownDrainMs = 200;  // bounded monotonic shutdown drain deadline
    static constexpr i64 kMaxMonotonicSec = 1'000'000'000'000LL;

    static constexpr u8 kStateStopped = 0;
    static constexpr u8 kStateStarting = 1;
    static constexpr u8 kStateRunning = 2;
    static constexpr u8 kStateStopping = 3;

    using ShardIndex = range_int<0, kMaxShards>;
    using RecordLen = range_int<0, kMaxRecordBytes + 1>;
    using MonotonicMs = range_int<0, kMaxMonotonicSec * 1000LL + 1'000LL>;

    struct Record {
        char data[kMaxRecordBytes]{};
        RecordLen len{};
    };

    struct alignas(64) SpscRing {
        alignas(64) u64 write_idx = 0;  // written only by owning shard (RELEASE)
        alignas(64) u64 read_idx = 0;   // written only by background writer (RELEASE)
        Record slots[kRingSlots]{};
    };

    SpscRing rings[kMaxShards]{};
    i64 out_fd = STDERR_FILENO;
    u8 worker_state = kStateStopped;
    pthread_mutex_t wake_mu = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t wake_cv = PTHREAD_COND_INITIALIZER;
    pthread_t worker{};

    StructuredLogQueue() = default;
    StructuredLogQueue(const StructuredLogQueue&) = delete;
    [[nodiscard]] StructuredLogQueue& operator=(const StructuredLogQueue&) = delete;
    ~StructuredLogQueue() { stop(); }

    // Lock-free shard-local producer enqueue. Never blocks on a mutex or I/O.
    [[nodiscard]] bool enqueue(const char* data, i64 len, i64 shard_id = 0) {
        RecordLen bounded_len;
        if (!data || len <= 0 || !bounded_len.try_set(len)) return false;

        const u8 state = __atomic_load_n(&worker_state, __ATOMIC_ACQUIRE);
        if (state == kStateStopping) return false;
        if (state == kStateStopped && !try_start_worker()) return false;

        ShardIndex shard_idx{};
        if (!shard_idx.try_set(shard_id)) return false;
        auto& ring = shard_idx.at(rings);

        const u64 w = __atomic_load_n(&ring.write_idx, __ATOMIC_RELAXED);
        const u64 r = __atomic_load_n(&ring.read_idx, __ATOMIC_ACQUIRE);
        const u64 in_flight = wrap_seq<RingSeqTag>(w).distance_since(wrap_seq<RingSeqTag>(r));
        if (in_flight >= range_constant<kRingSlots>().to_u64()) return false;

        const auto slot_idx = bounded_remainder<kRingSlots>(w);
        auto& slot = slot_idx.at(ring.slots);
        __builtin_memcpy(slot.data, data, bounded_len.to_u64());
        slot.len = bounded_len;

        __atomic_store_n(
            &ring.write_idx, wrap_seq<RingSeqTag>(w).next(u64{1}).raw(), __ATOMIC_RELEASE);

        // Non-blocking wake: if the background writer is currently holding wake_mu,
        // it is either actively draining or will re-check within kIdleWakeMs.
        if (pthread_mutex_trylock(&wake_mu) == 0) {
            pthread_cond_signal(&wake_cv);
            pthread_mutex_unlock(&wake_mu);
        }
        return true;
    }

    void stop() {
        for (;;) {
            u8 state = __atomic_load_n(&worker_state, __ATOMIC_ACQUIRE);
            if (state == kStateStopped || state == kStateStopping) return;
            if (state == kStateStarting) {
                if (::sched_yield() != 0) {
                }
                continue;
            }
            if (__atomic_compare_exchange_n(&worker_state,
                                            &state,
                                            kStateStopping,
                                            false,
                                            __ATOMIC_ACQ_REL,
                                            __ATOMIC_ACQUIRE))
                break;
        }

        pthread_mutex_lock(&wake_mu);
        pthread_cond_broadcast(&wake_cv);
        pthread_mutex_unlock(&wake_mu);

        if (pthread_join(worker, nullptr) != 0) {
        }

        for (range_int<0, kShardCount + 1> i{}; i.value() < kShardCount;) {
            ShardIndex idx;
            if (idx.try_set(i.value())) {
                auto& ring = idx.at(rings);
                __atomic_store_n(&ring.write_idx, u64{0}, __ATOMIC_RELAXED);
                __atomic_store_n(&ring.read_idx, u64{0}, __ATOMIC_RELAXED);
            }
            if (!i.try_set((i + range_constant<1>()).value())) break;
        }
        __atomic_store_n(&worker_state, kStateStopped, __ATOMIC_RELEASE);
    }

private:
    [[nodiscard]] bool try_start_worker() {
        u8 expected = kStateStopped;
        if (!__atomic_compare_exchange_n(&worker_state,
                                         &expected,
                                         kStateStarting,
                                         false,
                                         __ATOMIC_ACQ_REL,
                                         __ATOMIC_ACQUIRE)) {
            return expected == kStateStarting || expected == kStateRunning;
        }
        if (pthread_create(&worker, nullptr, &thread_entry, this) != 0) {
            __atomic_store_n(&worker_state, kStateStopped, __ATOMIC_RELEASE);
            return false;
        }
        __atomic_store_n(&worker_state, kStateRunning, __ATOMIC_RELEASE);
        return true;
    }

    [[nodiscard]] bool has_pending_records() const {
        for (range_int<0, kShardCount + 1> i{}; i.value() < kShardCount;) {
            ShardIndex idx;
            if (idx.try_set(i.value())) {
                const auto& ring = idx.at(rings);
                const u64 w = __atomic_load_n(&ring.write_idx, __ATOMIC_ACQUIRE);
                const u64 r = __atomic_load_n(&ring.read_idx, __ATOMIC_RELAXED);
                if (w != r) return true;
            }
            if (!i.try_set((i + range_constant<1>()).value())) break;
        }
        return false;
    }

    [[nodiscard]] bool is_stopping() const {
        return __atomic_load_n(&worker_state, __ATOMIC_ACQUIRE) == kStateStopping;
    }

    [[nodiscard]] static void* thread_entry(void* arg) {
        reinterpret_cast<StructuredLogQueue*>(arg)->run();
        return nullptr;
    }

    [[nodiscard]] static MonotonicMs monotonic_now_ms() {
        timespec ts{};
        if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return {};
        range_int<0, kMaxMonotonicSec> sec;
        range_int<0, 1'000'000'000> nsec;
        if (!sec.try_set(ts.tv_sec) || !nsec.try_set(ts.tv_nsec)) return {};
        MonotonicMs out;
        if (!out.try_set((sec.scaled_by<1000>() + nsec.divided_by<1'000'000>()).value())) return {};
        return out;
    }

    struct ShutdownDeadline {
        bool armed = false;
        MonotonicMs deadline_ms{};

        // Returns the poll timeout in [0, kPollSliceMs]; 0 means the monotonic
        // shutdown drain deadline has expired and draining must stop immediately.
        [[nodiscard]] range_int<0, kPollSliceMs + 1> poll_timeout_ms(bool stopping) {
            if (!stopping) return range_constant<kPollSliceMs>();
            const MonotonicMs now = monotonic_now_ms();
            if (!armed) {
                armed = true;
                if (!deadline_ms.try_set((now + range_constant<kShutdownDrainMs>()).value()))
                    deadline_ms = now;
            }
            if (now.value() >= deadline_ms.value()) return range_constant<0>();
            const auto rem =
                (deadline_ms - now).max(range_constant<1>()).min(range_constant<kPollSliceMs>());
            range_int<0, kPollSliceMs + 1> out;
            if (!out.try_set(rem.value())) return range_constant<0>();
            return out;
        }

        [[nodiscard]] bool expired(bool stopping) {
            return stopping && poll_timeout_ms(true).value() == 0;
        }
    };

    struct StderrRecordLock {
        pthread_mutex_t* mu = nullptr;
        bool locked = false;

        explicit StderrRecordLock(bool active)
            : mu(active ? platform::stderr_write_mutex() : nullptr) {}
        ~StderrRecordLock() { unlock(); }
        StderrRecordLock(const StderrRecordLock&) = delete;
        [[nodiscard]] StderrRecordLock& operator=(const StderrRecordLock&) = delete;

        void lock() {
            if (mu && !locked) {
                pthread_mutex_lock(mu);
                locked = true;
            }
        }
        void unlock() {
            if (mu && locked) {
                pthread_mutex_unlock(mu);
                locked = false;
            }
        }
    };

    [[nodiscard]] bool write_record_interruptible(int fd,
                                                  const char* buf,
                                                  RecordLen len,
                                                  ShutdownDeadline* deadline) {
        // Serialize multi-chunk structured records with platform::write_diagnostic()
        // when writing to shared STDERR_FILENO so diagnostics cannot interleave
        // inside a >512-byte JSON line, while NEVER holding the mutex while
        // waiting for initial POLLOUT readiness before byte 0 is written.
        StderrRecordLock stderr_lock(fd == STDERR_FILENO);
        ShutdownDeadline locked_deadline{};
        RecordLen off{};
        while (off.value() < len.value()) {
            auto timeout_ms = deadline->poll_timeout_ms(is_stopping());
            if (off.value() > 0) timeout_ms = timeout_ms.min(locked_deadline.poll_timeout_ms(true));
            if (timeout_ms.value() <= 0) return false;
            pollfd pfd{fd, POLLOUT, 0};
            const int prc = ::poll(&pfd, 1, timeout_ms.to<int>());
            if (prc < 0) {
                if (errno == EINTR) continue;
                return false;
            }
            if (prc == 0) {
                if (deadline->expired(is_stopping()) ||
                    (off.value() > 0 && locked_deadline.expired(true)))
                    return false;
                continue;
            }
            constexpr u64 kPollErrorMask = range_constant<POLLERR>().to_u64() |
                                           range_constant<POLLHUP>().to_u64() |
                                           range_constant<POLLNVAL>().to_u64();
            range_int<0, 0x10000> revents;
            if (!revents.try_set(pfd.revents) || (revents.to_u64() & kPollErrorMask) != 0u)
                return false;
            if ((revents.to_u64() & range_constant<POLLOUT>().to_u64()) == 0u) continue;
            if (deadline->expired(is_stopping()) ||
                (off.value() > 0 && locked_deadline.expired(true)))
                return false;

            stderr_lock.lock();
            const auto rem = (len - off).max(range_constant<0>());
            const auto chunk = rem.min(range_constant<kMaxPollChunkBytes>());
            const ssize_t n = ::write(fd, buf + off.index(), chunk.to_u64());
            if (n < 0) {
                if (off.value() == 0) stderr_lock.unlock();
                if (errno == EINTR) continue;
                if (errno == EAGAIN || errno == EWOULDBLOCK) {
                    if (deadline->expired(is_stopping()) ||
                        (off.value() > 0 && locked_deadline.expired(true)))
                        return false;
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
        ShutdownDeadline shutdown_deadline{};
        for (;;) {
            bool drained_any = false;
            for (range_int<0, kShardCount + 1> i{}; i.value() < kShardCount;) {
                if (shutdown_deadline.expired(is_stopping())) return;
                ShardIndex idx;
                if (idx.try_set(i.value())) {
                    auto& ring = idx.at(rings);
                    const u64 w = __atomic_load_n(&ring.write_idx, __ATOMIC_ACQUIRE);
                    const u64 r = __atomic_load_n(&ring.read_idx, __ATOMIC_RELAXED);
                    if (w != r) {
                        drained_any = true;
                        const auto slot_idx = bounded_remainder<kRingSlots>(r);
                        const auto& slot = slot_idx.at(ring.slots);
                        const RecordLen local_len = slot.len;
                        if (local_len.value() > 0)
                            __builtin_memcpy(local_buf, slot.data, local_len.to_u64());
                        __atomic_store_n(&ring.read_idx,
                                         wrap_seq<RingSeqTag>(r).next(u64{1}).raw(),
                                         __ATOMIC_RELEASE);

                        range_int<0, __int128_t{INT_MAX} + 1> bounded_fd;
                        const bool fd_ok =
                            bounded_fd.try_set(__atomic_load_n(&out_fd, __ATOMIC_ACQUIRE));
                        if (!fd_ok ||
                            !write_record_interruptible(
                                bounded_fd.to<int>(), local_buf, local_len, &shutdown_deadline)) {
                            if (is_stopping()) return;
                        }
                    }
                }
                if (!i.try_set((i + range_constant<1>()).value())) break;
            }

            if (drained_any) continue;
            if (is_stopping()) break;

            pthread_mutex_lock(&wake_mu);
            if (!has_pending_records() && !is_stopping()) {
                timespec ts{};
                if (clock_gettime(CLOCK_REALTIME, &ts) == 0) {
                    range_int<0, 1'000'000'000'000LL> sec;
                    range_int<0, 1'000'000'000> nsec;
                    if (sec.try_set(ts.tv_sec) && nsec.try_set(ts.tv_nsec)) {
                        constexpr i64 kWakeNs = kIdleWakeMs * 1'000'000LL;
                        const auto next_ns = nsec + range_constant<kWakeNs>();
                        if (next_ns.value() >= 1'000'000'000LL) {
                            ts.tv_sec = (sec + range_constant<1>()).to<time_t>();
                            ts.tv_nsec = (next_ns - range_constant<1'000'000'000LL>()).to<long>();
                        } else {
                            ts.tv_sec = sec.to<time_t>();
                            ts.tv_nsec = next_ns.to<long>();
                        }
                        pthread_cond_timedwait(&wake_cv, &wake_mu, &ts);
                    }
                }
            }
            pthread_mutex_unlock(&wake_mu);
        }
    }
};

[[nodiscard]] inline StructuredLogQueue& default_structured_log_queue() {
    static StructuredLogQueue queue;
    return queue;
}

}  // namespace rut
