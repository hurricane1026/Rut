#pragma once

#include "core/expected.h"
#include "rut/common/range_int.h"
#include "rut/common/types.h"
#include "rut/runtime/access_log.h"
#include "rut/runtime/access_log_live_producer.h"
#include "rut/runtime/arena.h"
#include "rut/runtime/connection_capacity.h"
#include "rut/runtime/endpoint_table.h"
#include "rut/runtime/error.h"
#include "rut/runtime/event_loop.h"
#include "rut/runtime/io_uring_init_failure.h"
#include "rut/runtime/jwe_startup.h"
#include "rut/runtime/metrics.h"
#include "rut/runtime/route_table.h"
#include "rut/runtime/shard_control.h"
#include "rut/runtime/traffic_capture.h"
#include "rut/runtime/upstream_pool.h"

#include <pthread.h>
#include <sched.h>
#include <sys/mman.h>
#include <unistd.h>

namespace rut {

#ifdef __linux__
using CpuSetIndex = range_int<0, CPU_SETSIZE>;
#endif

// Forward declaration (defined below Shard).
inline u32 detect_cpu_count();

enum class ShardLiveAccessLogError : u8 {
    InvalidLifecycle,
    DualMode,
    AlreadyAllocated,
    NotAllocated,
    SessionBinding,
    LeaseHeld,
    Mmap,
};

// Shard — per-core share-nothing runtime unit.
//
// Each Shard owns:
//   - One EventLoop (mmap'd, ~130MB) with backend, connections, timer wheel
//   - One listen socket (SO_REUSEPORT, kernel distributes across shards)
//   - One Arena (per-request scratch memory, reset between requests)
//   - One OS thread, optionally pinned to a CPU core
//
// Lifecycle: init() → spawn() → [running] → stop() → join() → shutdown()
//
// Thread safety: each Shard is single-threaded. Cross-shard communication
// is lock-free (atomics, per-shard counters). Only stop() is called from
// outside the shard's thread.
//
// Template parameter: EventLoopType — a concrete event loop type such as
// EpollEventLoop, IoUringEventLoop, or the legacy EventLoop<Backend>.

template <typename EventLoopType>
struct Shard {
    static constexpr u32 kScratchArenaSize = 65536;
    u32 id = 0;
    i32 listen_fd = -1;
    bool owns_listen_fd = false;  // if true, close on shutdown

    // EventLoop — mmap'd due to size (~130MB from Connection[16384])
    EventLoopType* loop = nullptr;
    IoUringInitFailureDetail last_init_failure_detail = IoUringInitFailureDetail::None;

    IoUringInitFailureDetail init_failure_detail() const { return last_init_failure_detail; }

    // Per-request scratch arena (reset after each request cycle)
    MmapArena scratch;
    MappedArray<HttpCache> http_cache;

    // Upstream connection pool (per-shard, mmap'd due to size)
    UpstreamPool* upstream = nullptr;

    // Per-shard access log ring (mmap'd, read by background flusher thread).
    AccessLogRing* log_ring = nullptr;
    LiveAccessLogRing* live_log_ring = nullptr;
    SourceLiveAccessLogHostRing* live_log_host_ring = nullptr;
    SourceLiveAccessLogLeaseSlot live_log_lease{nullptr};
    SourceLiveAccessLogProducer live_log_producer{};
    CaptureRing* capture_ring = nullptr;

    // Per-shard metrics (stack-allocated, ~200 bytes).
    ShardMetrics shard_metrics{};

    // Route config — set before spawning threads, read-only during runtime.
    // Phase 3 hot reload will use std::atomic store/load for
    // cross-thread swap + epoch-based reclamation. Currently immutable.
    PinnedConfigSlot route_config{};

    // Per-shard control block (control plane → shard thread).
    ShardControlBlock control{};

    // Per-shard RCU epoch (shard thread → control plane reads).
    ShardEpoch epoch{};

    // Active config slot — updated atomically by poll_command().
    PinnedConfigSlot active_config{};

    // Active JIT code pointer — updated atomically by poll_command().
    OpaqueJitCode* jit_code = nullptr;

    // Read-only dynamic endpoint table store owned by the control plane for the
    // lifetime of run_shards() (outlives all shard threads).
    const EndpointTableStore* endpoint_table_store = nullptr;

    [[nodiscard]] const EndpointTableSnapshot* active_endpoint_table() const noexcept {
        return endpoint_table_store != nullptr ? endpoint_table_store->acquire() : nullptr;
    }

    // Thread
    pthread_t thread = 0;
    PasswordGateway automatic_password_gateway;
    bool password_gateway_started = false;
    // Borrowed gate remains alive until this shard has joined.
    JweStartupGate* jwe_gate = nullptr;
    bool thread_spawned = false;  // true between spawn() and join()

    // Initialize shard: mmap EventLoop, init backend + arena.
    // listen_fd must already be created with SO_REUSEPORT.
    [[nodiscard]] core::Expected<void, Error> init(
        decltype(id) shard_id,
        decltype(listen_fd) lfd,
        decltype(kDefaultConnectionCapacity) pool_prealloc = 0,
        decltype(kDefaultConnectionCapacity) capacity = kDefaultConnectionCapacity,
        decltype(UpstreamPool::kMaxConns) upstream_pool_capacity = UpstreamPool::kMaxConns,
        i64 http_cache_capacity = MemoryHttpCacheStore::kCapacity) {
        last_init_failure_detail = IoUringInitFailureDetail::None;
        if (http_cache.initialized())
            return core::make_unexpected(Error::make(EBUSY, Error::Source::Mmap));
        if (!validate_connection_capacity(capacity))
            return core::make_unexpected(Error::make(EINVAL, Error::Source::Mmap));
        if constexpr (!(requires { loop->init(shard_id, listen_fd, pool_prealloc, capacity); })) {
            if (capacity != kDefaultConnectionCapacity)
                return core::make_unexpected(Error::make(EINVAL, Error::Source::Mmap));
        }
        if (!MemoryHttpCacheStore::valid_capacity(http_cache_capacity))
            return core::make_unexpected(Error::make(EINVAL, Error::Source::Mmap));
        auto cache_result = http_cache.init(1);
        if (!cache_result) return cache_result;
        if (!http_cache[0].init(http_cache_capacity)) {
            http_cache.destroy();
            return core::make_unexpected(Error::make(ENOMEM, Error::Source::Mmap));
        }
        struct CacheRollback {
            MappedArray<HttpCache>& cache;
            bool committed = false;
            ~CacheRollback() {
                if (!committed) cache.destroy();
            }
        } rollback{http_cache};
        id = shard_id;
        listen_fd = lfd;

        // mmap the EventLoop (too large for stack)
        void* mem = mmap(nullptr,
                         sizeof(EventLoopType),
                         PROT_READ | PROT_WRITE,
                         MAP_PRIVATE | MAP_ANONYMOUS,
                         -1,
                         0);
        if (mem == MAP_FAILED) return core::make_unexpected(Error::from_errno(Error::Source::Mmap));
        loop = new (mem) EventLoopType();

        auto loop_result = [&]() {
            if constexpr (requires { loop->init(shard_id, listen_fd, pool_prealloc, capacity); })
                return loop->init(shard_id, listen_fd, pool_prealloc, capacity);
            else
                return loop->init(shard_id, listen_fd, pool_prealloc);
        }();
        if (!loop_result) {
            if constexpr (requires { loop->init_failure_detail(); }) {
                last_init_failure_detail = loop->init_failure_detail();
            } else if constexpr (requires { loop->backend.init_failure_detail(); }) {
                last_init_failure_detail = loop->backend.init_failure_detail();
            }
            loop->~EventLoopType();
            munmap(loop, sizeof(EventLoopType));
            loop = nullptr;
            return loop_result;
        }

        // Init scratch arena (64KB initial block, grows on demand)
        auto arena_result = scratch.init(kScratchArenaSize);
        if (!arena_result) {
            loop->shutdown();
            loop->~EventLoopType();
            munmap(loop, sizeof(EventLoopType));
            loop = nullptr;
            return arena_result;
        }

        // mmap upstream pool (UpstreamConn[4096] is ~50KB)
        void* up_mem = mmap(nullptr,
                            sizeof(UpstreamPool),
                            PROT_READ | PROT_WRITE,
                            MAP_PRIVATE | MAP_ANONYMOUS,
                            -1,
                            0);
        if (up_mem == MAP_FAILED) {
            scratch.destroy();
            loop->shutdown();
            loop->~EventLoopType();
            munmap(loop, sizeof(EventLoopType));
            loop = nullptr;
            return core::make_unexpected(Error::from_errno(Error::Source::Mmap));
        }
        upstream = new (up_mem) UpstreamPool();
        upstream->init(upstream_pool_capacity);
        loop->upstream = upstream;  // wire idle-reuse pool into the proxy data path

        // Access log ring is allocated lazily via init_access_log(),
        // only when --access-log is specified. No ring = no per-request overhead.

        // Init and wire per-shard metrics.
        shard_metrics.init();
        loop->metrics = &shard_metrics;

        // Init per-shard control block and epoch.
        control.pending_consumers.store(nullptr, std::memory_order_relaxed);
        control.pending_config.store(nullptr, std::memory_order_relaxed);
        control.pending_jit.store(nullptr, std::memory_order_relaxed);
        control.pending_capture.store(nullptr, std::memory_order_relaxed);
        epoch.epoch.store(0, std::memory_order_relaxed);

        // Wire control pointers into EventLoop for poll_command/epoch.
        loop->config_ptr = &active_config;
        loop->control = &control;
        loop->epoch = &epoch;
        loop->jit_code_ptr = &jit_code;

        rollback.committed = true;
        return {};
    }

    // Allocate and wire the per-shard access log ring.
    // Call before spawn(), only when access logging is enabled.
    core::Expected<void, Error> init_access_log(bool path_only = false) {
        if (!loop || thread_spawned)
            return core::make_unexpected(Error::make(EBUSY, Error::Source::Thread));
        if (live_log_ring) return core::make_unexpected(Error::make(EINVAL, Error::Source::Thread));
        if (log_ring) return core::make_unexpected(Error::make(EEXIST, Error::Source::Thread));
        void* ring_mem = mmap(nullptr,
                              sizeof(AccessLogRing),
                              PROT_READ | PROT_WRITE,
                              MAP_PRIVATE | MAP_ANONYMOUS,
                              -1,
                              0);
        if (ring_mem == MAP_FAILED)
            return core::make_unexpected(Error::from_errno(Error::Source::Mmap));
        log_ring = new (ring_mem) AccessLogRing();
        log_ring->init(path_only);
        if (loop) loop->access_log = log_ring;
        return {};
    }

    // Stage one of SourceLive shard setup. The process owner collects these
    // ring pointers and starts exactly one SourceLiveAccessLogSession before
    // attaching producers. This does not enable callbacks by itself.
    core::Expected<LiveAccessLogRing*, ShardLiveAccessLogError> init_live_access_log_ring() {
        if (!loop || thread_spawned)
            return core::make_unexpected(ShardLiveAccessLogError::InvalidLifecycle);
        if (log_ring) return core::make_unexpected(ShardLiveAccessLogError::DualMode);
        if (live_log_ring) return core::make_unexpected(ShardLiveAccessLogError::AlreadyAllocated);
        if (live_log_lease.load(std::memory_order_acquire) != nullptr)
            return core::make_unexpected(ShardLiveAccessLogError::LeaseHeld);
        void* ring_mem = mmap(nullptr,
                              sizeof(LiveAccessLogRing),
                              PROT_READ | PROT_WRITE,
                              MAP_PRIVATE | MAP_ANONYMOUS,
                              -1,
                              0);
        if (ring_mem == MAP_FAILED) return core::make_unexpected(ShardLiveAccessLogError::Mmap);
        live_log_ring = new (ring_mem) LiveAccessLogRing();
        live_log_ring->init();
        loop->live_access_log = nullptr;
        return live_log_ring;
    }

    core::Expected<SourceLiveAccessLogHostRing*, ShardLiveAccessLogError>
    init_live_access_log_host_ring() {
        if (!loop || thread_spawned)
            return core::make_unexpected(ShardLiveAccessLogError::InvalidLifecycle);
        if (log_ring) return core::make_unexpected(ShardLiveAccessLogError::DualMode);
        if (!live_log_ring) return core::make_unexpected(ShardLiveAccessLogError::NotAllocated);
        if (live_log_host_ring)
            return core::make_unexpected(ShardLiveAccessLogError::AlreadyAllocated);
        if (live_log_lease.load(std::memory_order_acquire) != nullptr)
            return core::make_unexpected(ShardLiveAccessLogError::LeaseHeld);
        void* host_mem = mmap(nullptr,
                              sizeof(SourceLiveAccessLogHostRing),
                              PROT_READ | PROT_WRITE,
                              MAP_PRIVATE | MAP_ANONYMOUS,
                              -1,
                              0);
        if (host_mem == MAP_FAILED) return core::make_unexpected(ShardLiveAccessLogError::Mmap);
        live_log_host_ring = new (host_mem) SourceLiveAccessLogHostRing();
        live_log_host_ring->init(live_log_ring, &live_log_lease);
        return live_log_host_ring;
    }

    SourceLiveAccessLogRingBinding live_access_log_binding() {
        return {live_log_ring, &live_log_lease};
    }

    SourceLiveAccessLogHostRingBinding live_access_log_host_binding() {
        return {live_log_ring, live_log_host_ring, &live_log_lease};
    }

    // Stage two. The caller owns and has already started session with this
    // exact ring at ring_index. Duplicate, late, or cross-session attachment
    // fails closed and never wires callbacks.
    core::Expected<void, ShardLiveAccessLogError> attach_live_access_log(
        SourceLiveAccessLogSession* session, u32 ring_index) {
        if (!loop || thread_spawned)
            return core::make_unexpected(ShardLiveAccessLogError::InvalidLifecycle);
        if (log_ring) return core::make_unexpected(ShardLiveAccessLogError::DualMode);
        if (!live_log_ring) return core::make_unexpected(ShardLiveAccessLogError::NotAllocated);
        if (live_log_producer.initialized())
            return core::make_unexpected(ShardLiveAccessLogError::AlreadyAllocated);
        if (!live_log_producer.init(live_log_ring, session, ring_index, &live_log_lease))
            return core::make_unexpected(ShardLiveAccessLogError::SessionBinding);
        loop->live_access_log = &live_log_producer;
        return {};
    }

    core::Expected<void, ShardLiveAccessLogError> attach_live_access_log_host(
        SourceLiveAccessLogSession* session, u32 ring_index) {
        if (!loop || thread_spawned)
            return core::make_unexpected(ShardLiveAccessLogError::InvalidLifecycle);
        if (log_ring) return core::make_unexpected(ShardLiveAccessLogError::DualMode);
        if (!live_log_ring || !live_log_host_ring)
            return core::make_unexpected(ShardLiveAccessLogError::NotAllocated);
        if (live_log_producer.initialized())
            return core::make_unexpected(ShardLiveAccessLogError::AlreadyAllocated);
        if (!live_log_producer.init_host(
                live_log_ring, live_log_host_ring, session, ring_index, &live_log_lease))
            return core::make_unexpected(ShardLiveAccessLogError::SessionBinding);
        loop->live_access_log = &live_log_producer;
        return {};
    }

    // Producers and shard thread must be quiescent. If attached, the process
    // owner must finish/join the writer first; this check prevents unmapping a
    // ring still borrowed by the writer.
    core::Expected<void, ShardLiveAccessLogError> release_live_access_log() {
        if (thread_spawned) return core::make_unexpected(ShardLiveAccessLogError::InvalidLifecycle);
        if (!live_log_ring) return core::make_unexpected(ShardLiveAccessLogError::NotAllocated);
        if (live_log_lease.load(std::memory_order_acquire) != nullptr)
            return core::make_unexpected(ShardLiveAccessLogError::LeaseHeld);
        if (loop) loop->live_access_log = nullptr;
        live_log_producer.reset();
        if (live_log_host_ring) {
            live_log_host_ring->~SourceLiveAccessLogHostRing();
            munmap(live_log_host_ring, sizeof(SourceLiveAccessLogHostRing));
            live_log_host_ring = nullptr;
        }
        live_log_ring->~LiveAccessLogRing();
        munmap(live_log_ring, sizeof(LiveAccessLogRing));
        live_log_ring = nullptr;
        return {};
    }

    CaptureRing* enable_capture() {
        if (capture_ring) {
            // Ring exists (possibly disabled on loop). Re-apply it.
            if (!thread_spawned) {
                if (loop && !loop->set_capture(capture_ring)) return nullptr;
            } else {
                control.pending_capture.store(capture_ring, std::memory_order_release);
            }
            return capture_ring;
        }
        void* ring_mem = mmap(nullptr,
                              sizeof(CaptureRing),
                              PROT_READ | PROT_WRITE,
                              MAP_PRIVATE | MAP_ANONYMOUS,
                              -1,
                              0);
        if (ring_mem == MAP_FAILED) return nullptr;
        capture_ring = new (ring_mem) CaptureRing();
        capture_ring->init();
        if (!thread_spawned) {
            if (loop && !loop->set_capture(capture_ring)) {
                capture_ring->~CaptureRing();
                munmap(ring_mem, sizeof(CaptureRing));
                capture_ring = nullptr;
                return nullptr;
            }
            return capture_ring;
        }
        control.pending_capture.store(capture_ring, std::memory_order_release);
        return capture_ring;
    }

    void disable_capture() {
        if (!thread_spawned) {
            if (loop) {
                // Detaching never allocates and keeps the existing mapping.
                [[maybe_unused]] const bool detached = loop->set_capture(nullptr);
            }
            return;
        }
        control.pending_capture.store(kCaptureDisable, std::memory_order_release);
    }

    void free_capture_ring() {
        if (capture_ring) {
            capture_ring->~CaptureRing();
            munmap(capture_ring, sizeof(CaptureRing));
            capture_ring = nullptr;
        }
    }

    // Spawn the shard's thread. Optionally pin to CPU core.
    // pin_cpu: -1 = no pinning, >=0 = pin to that core.
    core::Expected<void, Error> spawn(i32 pin_cpu = -1) {
        // Preserve the existing entry point for shards without a startup gate.
        return spawn(pin_cpu, nullptr);
    }

    [[nodiscard]] core::Expected<void, Error> spawn(i64 pin_cpu, JweStartupGate* gate) {
        if (!loop) return core::make_unexpected(Error::make(EINVAL, Error::Source::Thread));
        if (live_log_ring && !live_log_producer.initialized())
            return core::make_unexpected(Error::make(EINVAL, Error::Source::Thread));
        // Seed from route_config only if active_config wasn't already set
        // by a reload_config() call before spawn.
        if (thread_spawned)
            return core::make_unexpected(Error::make(EEXIST, Error::Source::Thread));
        // Validate before seeding so a rejected config is never left installed.
        const RouteConfig* seed =
            active_config.pinned() ? active_config.config_ptr() : route_config.config_ptr();
        if (seed != nullptr &&
            (!seed->rate_limit_ids_valid() || !seed->forward_policy_tables_valid() ||
             !seed->password_gateway_metadata_valid() || !seed->jwe_metadata_valid()))
            return core::make_unexpected(Error::make(EINVAL, Error::Source::Thread));
        if (seed && seed->requires_jwe() && !gate)
            return core::make_unexpected(Error::make(EINVAL, Error::Source::Thread));
        if (seed && seed->requires_password_gateway()) {
            if constexpr (!requires(EventLoopType& event_loop, PasswordGateway* gateway) {
                              event_loop.password_gateway = gateway;
                          }) {
                return core::make_unexpected(Error::make(EINVAL, Error::Source::Thread));
            }
        }
        if (!active_config.pinned()) active_config.set_borrowed(seed);

        pthread_attr_t attr;
        i32 attr_rc = pthread_attr_init(&attr);
        if (attr_rc != 0) return core::make_unexpected(Error::make(attr_rc, Error::Source::Thread));

        // Pin to CPU if requested. Use sched_getaffinity to check allowed CPUs
        // (respects cpuset/cgroup restrictions). Fall back to unpinned on failure.
#ifdef __linux__
#ifndef __GLIBC__
        start_cpu = -1;
#endif
        CpuSetIndex cpu;
        if (cpu.try_set(pin_cpu)) {
            cpu_set_t allowed;
            CPU_ZERO(&allowed);
            if (sched_getaffinity(0, sizeof(allowed), &allowed) == 0 &&
                CPU_ISSET(cpu.to<int>(), &allowed)) {
#ifdef __GLIBC__
                cpu_set_t cpuset;
                CPU_ZERO(&cpuset);
                CPU_SET(cpu.to<int>(), &cpuset);
                // Best-effort: if setaffinity fails, continue unpinned
                pthread_attr_setaffinity_np(&attr, sizeof(cpuset), &cpuset);
#else
                // musl has no affinity attribute; pin inside the new thread
                // before it enters the event loop instead.
                start_cpu = cpu.to<int>();
#endif
            }
            // If CPU not in allowed set or getaffinity failed, spawn unpinned
        }
#else
        [[maybe_unused]] const auto kUnusedPinCpu =
            pin_cpu;  // macOS development shards run without CPU affinity.
#endif

        const RouteConfig* const active = active_config.config_ptr();
        const bool kStartedPasswordNow =
            !password_gateway_started && active && active->requires_password_gateway();
        if (active && active->requires_password_gateway()) {
            auto ready = prepare_password_gateway();
            if (!ready) {
                pthread_attr_destroy(&attr);
                return ready;
            }
            if constexpr (requires(EventLoopType& event_loop, PasswordGateway* gateway) {
                              event_loop.password_gateway = gateway;
                          })
                loop->password_gateway = &automatic_password_gateway;
        }
        jwe_gate = gate;
        i32 rc = pthread_create(&thread, &attr, thread_entry, this);
        pthread_attr_destroy(&attr);
        if (rc != 0) {
            jwe_gate = nullptr;
            if (kStartedPasswordNow) {
                automatic_password_gateway.stop();
                password_gateway_started = false;
                if constexpr (requires(EventLoopType& event_loop, PasswordGateway* gateway) {
                                  event_loop.password_gateway = gateway;
                              })
                    loop->password_gateway = nullptr;
            }
            return core::make_unexpected(Error::make(rc, Error::Source::Thread));
        }
        thread_spawned = true;
        return {};
    }

    // Signal the shard to stop (safe to call from any thread).
    void stop() {
        if (loop) loop->stop();
    }

    // Generic control-plane hook for backends that can fail independently of
    // the shard's stop flag. Event loops without such a backend return zero.
    i32 backend_failure_code() const {
        if (!loop) return 0;
        if constexpr (requires { loop->backend.failure_code(); }) {
            return loop->backend.failure_code();
        }
        return 0;
    }

    // Begin graceful drain (safe to call from any thread).
    // Shard will close idle connections probabilistically over period_secs,
    // respond with Connection: close on new requests, and exit the run loop
    // when all connections are closed or the deadline is reached.
    void drain(i64 period_secs) {
        if (loop) loop->drain(period_secs);
    }

    // Send a config reload to the shard (fire-and-forget).
    // If the shard is running, writes to control block.
    // If stopped/not spawned, applies directly (no thread to race with).
    // shard_count gates shard-pinned timers: a config carrying a `shard: N`
    // selector that no shard in this process can match is REFUSED (returns
    // false, nothing installed) — the same fail-fast main.cc applies to the
    // startup config, enforced here so hot-reload callers cannot skip it.
    [[nodiscard]] bool reload_config(const RouteConfig* cfg, u32 shard_count) {
        if (cfg != nullptr && cfg->first_out_of_range_timer_shard(shard_count) >= 0) return false;
        return reload_config_unchecked(cfg);
    }

    // Skips only the timer-shard check. A config whose forward policy tables
    // or rate-limit namespaces fail full validation is still refused (returns
    // false, nothing installed).
    bool reload_config_unchecked(const RouteConfig* cfg) {
        if ((control.tracked_state.load(std::memory_order_acquire) &
             ShardControlBlock::kTrackedPhaseMask) != 0)
            return false;
        if (cfg != nullptr &&
            (!cfg->rate_limit_ids_valid() || !cfg->forward_policy_tables_valid() ||
             !cfg->password_gateway_metadata_valid() || !cfg->jwe_metadata_valid()))
            return false;
        if (cfg && cfg->requires_jwe() && (!thread_spawned || !jwe_gate || !jwe_gate->running()))
            return false;
        if (cfg && cfg->requires_password_gateway()) {
            if constexpr (!requires(EventLoopType& event_loop, PasswordGateway* gateway) {
                              event_loop.password_gateway = gateway;
                          }) {
                return false;
            }
        }
        if (!thread_spawned) {
            // No thread — direct apply. The running path's poll_command() drains
            // the idle pool on every config adopt; this not-running path must do
            // the same, or idle fds parked under the OLD config (pointing at old
            // endpoints) would survive into the new config and be handed out for a
            // now-different (upstream_id, backend_idx). drain() is a no-op on an
            // empty pool, so an apply-before-spawn is harmless.
            if constexpr (requires { loop->clear_h1_tls_idle(); }) {
                if (loop) loop->clear_h1_tls_idle();
            }
            active_config.set_borrowed(cfg);
            if (upstream) upstream->drain();
            return true;
        }
        // Thread may be running or exiting. Queue atomically.
        // If thread consumes it — good. If not, join() applies it.
        if (cfg && cfg->requires_password_gateway() && !password_gateway_started) {
            if (!prepare_password_gateway()) return false;
            control.pending_password_gateway.store(&automatic_password_gateway,
                                                   std::memory_order_release);
        }
        control.pending_config.store(cfg, std::memory_order_release);
        return true;
    }

    // Borrowed configuration must remain alive through result consumption and
    // any later request pins. This API does not grant reclamation rights.
    using NativeShardCount = u32;  // RUT_32BIT: ABI Existing timer validation API parameter.
    [[nodiscard]] static bool candidate_valid(const RouteConfig* cfg, i64 shard_count) {
        range_int<0, __int128_t{UINT32_MAX} + 1> checked_shard_count;
        return cfg && checked_shard_count.try_set(shard_count) &&
               cfg->first_out_of_range_timer_shard(checked_shard_count.to<NativeShardCount>()) <
                   0 &&
               cfg->rate_limit_ids_valid() && cfg->forward_policy_tables_valid() &&
               cfg->password_gateway_metadata_valid() && !cfg->requires_password_gateway() &&
               cfg->jwe_metadata_valid() && !cfg->requires_jwe();
    }

    [[nodiscard]] bool queue_tracked_config(const RouteConfig* cfg, i64 shard_count, u64 ticket) {
        if (!thread_spawned || !candidate_valid(cfg, shard_count)) return false;
        if (control.pending_config.load(std::memory_order_acquire) != nullptr) return false;
        return control.queue_tracked(cfg, ticket);
    }

    // Send a JIT swap to the shard (fire-and-forget).
    void swap_jit(OpaqueJitCode* code) {
        if (!thread_spawned) {
            if constexpr (requires { loop->clear_h1_tls_idle(); }) {
                if (loop) loop->clear_h1_tls_idle();
            }
            jit_code = code;
            return;
        }
        control.pending_jit.store(code, std::memory_order_release);
    }

    // Wait for the shard's thread to finish.
    void join() {
        if (thread_spawned) {
            pthread_join(thread, nullptr);
            thread_spawned = false;
            control.stop_queued_tracked();
            jwe_gate = nullptr;
            // Apply any pending updates the thread didn't consume.
            // Thread is guaranteed gone — no race.
            auto* cfg = control.pending_config.exchange(nullptr, std::memory_order_acq_rel);
            if (auto* passwords =
                    control.pending_password_gateway.exchange(nullptr, std::memory_order_acq_rel))
                if constexpr (requires(EventLoopType& event_loop, PasswordGateway* gateway) {
                                  event_loop.password_gateway = gateway;
                              }) {
                    if (loop) loop->password_gateway = passwords;
                }
            if (cfg && !cfg->requires_jwe()) {
                // Mirror poll_command(): adopting a config on the not-running join
                // path must also drop idle sockets parked under the old config, or
                // a stop/join → reload → spawn sequence could hand a stale backend
                // fd to a now-different (upstream_id, backend_idx).
                if constexpr (requires { loop->clear_h1_tls_idle(); }) {
                    if (loop) loop->clear_h1_tls_idle();
                }
                active_config.set_borrowed(cfg);
                if (upstream) upstream->drain();
            }
            auto* jit = control.pending_jit.exchange(nullptr, std::memory_order_acq_rel);
            if (jit) {
                if constexpr (requires { loop->clear_h1_tls_idle(); }) {
                    if (loop) loop->clear_h1_tls_idle();
                }
                jit_code = jit;
            }
            auto* cap = control.pending_capture.exchange(nullptr, std::memory_order_acq_rel);
            if (cap == kCaptureDisable) {
                disable_capture();
            } else if (loop && cap) {
                // No running loop can retry on allocation failure. Capture remains
                // disabled and the shard retains its ring for the next enable.
                [[maybe_unused]] const bool applied = loop->set_capture(cap);
            }
        }
    }

    // Release all resources. Stops and joins thread if still running.
    void shutdown() {
        stop();
        join();
        automatic_password_gateway.stop();
        password_gateway_started = false;
        control.pending_password_gateway.store(nullptr, std::memory_order_relaxed);
        if constexpr (requires(EventLoopType& event_loop, PasswordGateway* gateway) {
                          event_loop.password_gateway = gateway;
                      }) {
            if (loop) loop->password_gateway = nullptr;
        }
        if (loop) loop->live_access_log = nullptr;
        if (live_log_host_ring && live_log_lease.load(std::memory_order_acquire) == nullptr) {
            live_log_host_ring->~SourceLiveAccessLogHostRing();
            munmap(live_log_host_ring, sizeof(SourceLiveAccessLogHostRing));
            live_log_host_ring = nullptr;
        }
        if (live_log_ring && live_log_lease.load(std::memory_order_acquire) == nullptr) {
            live_log_producer.reset();
            live_log_ring->~LiveAccessLogRing();
            munmap(live_log_ring, sizeof(LiveAccessLogRing));
            live_log_ring = nullptr;
        }
        if (log_ring) {
            log_ring->~AccessLogRing();
            munmap(log_ring, sizeof(AccessLogRing));
            log_ring = nullptr;
        }
        free_capture_ring();
        if (upstream) {
            upstream->shutdown();
            upstream->~UpstreamPool();
            munmap(upstream, sizeof(UpstreamPool));
            upstream = nullptr;
        }
        if (loop) {
            // Sync listen_fd: EventLoop may have closed it during drain.
            if (loop->listen_fd < 0) listen_fd = -1;
            loop->access_log = nullptr;
            loop->live_access_log = nullptr;
            loop->capture_ring = nullptr;
            loop->shutdown();
            loop->~EventLoopType();
            munmap(loop, sizeof(EventLoopType));
            loop = nullptr;
        }
        scratch.destroy();
        http_cache.destroy();
        if (owns_listen_fd && listen_fd >= 0) {
            close(listen_fd);
            listen_fd = -1;
        }
    }

private:
    core::Expected<void, Error> prepare_password_gateway() {
        if (password_gateway_started) return {};
        auto ready = automatic_password_gateway.start();
        if (ready) password_gateway_started = true;
        return ready;
    }
#if defined(__linux__) && !defined(__GLIBC__)
    i32 start_cpu = -1;
#endif
    static void run_loop(Shard* self) {
        bind_local_http_cache(self->http_cache.data());
        self->control.adopt_consumers();
        self->loop->run();
        set_shard_consumers(nullptr);
        bind_local_http_cache(nullptr);
    }

    [[gnu::noinline]] static void run_with_jwe(Shard* self) {
        JweThreadBinding binding;
        if (self->jwe_gate->enter(binding)) run_loop(self);
    }

    static void* thread_entry(void* arg) {
        auto* self = static_cast<Shard*>(arg);
#if defined(__linux__) && !defined(__GLIBC__)
        CpuSetIndex cpu;
        if (cpu.try_set(self->start_cpu)) {
            cpu_set_t cpuset;
            CPU_ZERO(&cpuset);
            CPU_SET(cpu.to<int>(), &cpuset);
            // Like the glibc attribute path, affinity is best-effort.
            (void)sched_setaffinity(0, sizeof(cpuset), &cpuset);
        }
#endif
        if (self->jwe_gate)
            run_with_jwe(self);
        else
            run_loop(self);
        return nullptr;
    }

    // No explicit wake — poll_command runs every event loop iteration,
    // and the timerfd fires every 1 second. Perturbing the timerfd to
    // wake the shard immediately would push out the next periodic tick
    // and stall keepalive/drain processing. For admin operations (config
    // reload, JIT swap), up to 1 second latency is acceptable.
};

// Detect CPU count (online cores).
inline u32 detect_cpu_count() {
    long n = sysconf(_SC_NPROCESSORS_ONLN);
    range_int<1, __int128_t{UINT32_MAX} + 1> cpus;
    return cpus.try_set(n) ? cpus.to<unsigned>() : 1;
}

}  // namespace rut
