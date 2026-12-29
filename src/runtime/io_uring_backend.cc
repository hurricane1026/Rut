#include "rut/runtime/io_uring_backend.h"

#include "background_timer_eventfd.h"
#include "core/expected.h"
#include "io_uring_send_target.h"
#include "rut/common/checked_arithmetic.h"
#include "rut/common/checked_index_range.h"
#include "rut/common/range_int.h"
#include "rut/runtime/access_log.h"
#include "rut/runtime/callbacks.h"
#include "rut/runtime/connection.h"
#include "rut/runtime/error.h"
#include "rut/runtime/flight_ledger.h"
#include "rut/runtime/io_event.h"
#include "rut/runtime/io_timespec.h"
#include "rut/runtime/io_uring_memlock.h"
#include "rut/runtime/response_read_deadline.h"
#include "rut/runtime/send_progress.h"
#include "safecpp/checked_index_range.h"
#include <utility>

#include <errno.h>
#include <linux/io_uring.h>
#include <poll.h>
#include <string.h>  // memset
#include <sys/eventfd.h>
#include <sys/mman.h>
#include <sys/sendfile.h>
#include <sys/socket.h>  // SOCK_NONBLOCK, SOCK_CLOEXEC
#include <sys/syscall.h>
#include <sys/timerfd.h>
#include <time.h>
#include <unistd.h>

// IORING_OP_CANCEL may not be defined on older kernel headers
#ifndef IORING_OP_ASYNC_CANCEL
#define IORING_OP_ASYNC_CANCEL 14
#endif

#ifndef IORING_ASYNC_CANCEL_ALL
#define IORING_ASYNC_CANCEL_ALL (1U << 0U)
#endif

namespace rut {

static constexpr u64 provided_buffer_ring_size(u32 count) {
    constexpr i64 kHeaderSize = sizeof(io_uring_buf_ring);
    constexpr auto kHeader = range_int<kHeaderSize, kHeaderSize + 1>{};
    return (kHeader + range_int(count).scaled_by<sizeof(io_uring_buf)>()).to_u64();
}

using IoUringRingWord =
    decltype(io_sqring_offsets::head);  // RUT_32BIT: ABI Linux io_uring ring word and offset.
template <typename T, i64 Begin, __int128_t End>
[[nodiscard]] static T* checked_ring_field(u8* base,
                                           IoUringRingWord offset,
                                           range_int<Begin, End> extent) {
    constexpr auto kFieldWidth = range_constant<sizeof(T)>().value();
    static_assert(End > kFieldWidth);
    using FieldStart = range_int<0, End - kFieldWidth>;
    const auto position = range_int{offset};
    FieldStart start;
    if (bounded_remainder<alignof(T)>(position.to_u64()) != 0 ||
        !start.try_set_at_most(position, extent - range_constant<kFieldWidth>()))
        return nullptr;
    return reinterpret_cast<T*>(base + start.index());
}

[[nodiscard]] static constexpr IoEvent::Result signed_completion_word(
    range_int<0, UINT32_MAX + 1LL> bits) {
    using RingWord = decltype(IoUringPosition::value);
    constexpr auto kSign = range_constant<1ULL << 31u>();
    const auto biased = wrap_seq<RingSeqTag>(bits.to<RingWord>())
                            .distance_since(wrap_seq<RingSeqTag>(kSign.to<RingWord>()));
    return (range_int{biased} - kSign).to<IoEvent::Result>();
}

static_assert([] {
    IoUringPosition head{UINT32_MAX};
    if (head.distance_to(0) != 1 || head.advanced_by(2).slot(7) != 1) return false;
    head = head.advanced_by(1);
    return head.value == 0 && head.distance_to(0) == 0 &&
           head.distance_to(UINT32_MAX) == UINT32_MAX;
}());

static bool response_deadline_copy_owner(const Connection& conn, u32 upstream_episode, u32 aux) {
    const bool post_commit =
        conn.response_read_deadline_post_commit_phase != ResponseReadDeadlinePostCommitPhase::None;
    return aux == 0 && conn.fd >= 0 && conn.upstream_fd >= 0 &&
           (conn.state == ConnState::Proxying ||
            (post_commit && conn.state == ConnState::Sending)) &&
           conn.protocol == ConnProtocol::Http11 &&
           (!conn.tls_active || response_read_deadline_tls_complete_get_profile_is_stable(conn)) &&
           conn.h2.empty() &&
           (conn.response_read_deadline_state == ResponseReadDeadlineState::Armed ||
            (post_commit &&
             conn.response_read_deadline_state == ResponseReadDeadlineState::BodyComplete)) &&
           conn.response_read_deadline_owner_generation != 0 &&
           conn.response_read_deadline_owner_generation == conn.response_read_deadline_generation &&
           response_read_deadline_owner_is_stable(conn,
                                                  &on_upstream_response<IoUringEventLoop>,
                                                  ResponseReadDeadlineOwnerPhase::ArmedForCopy) &&
           conn.response_read_deadline_upstream_episode == upstream_episode &&
           conn.upstream_episode == upstream_episode && valid_upstream_episode(upstream_episode) &&
           conn.upstream_recv_armed &&
           (conn.on_upstream_recv == &on_upstream_response<IoUringEventLoop> ||
            (post_commit && conn.on_upstream_recv == nullptr)) &&
           !conn.upstream_recv_paused_for_send && !conn.upstream_recv_pause_cancel_pending &&
           !conn.upstream_recv_pause_rearm_pending && !conn.upstream_recv_cancel_inflight &&
           !conn.upstream_retirement_active && conn.upstream_retirement_target_owned == 0 &&
           conn.upstream_retirement_cancel_owned == 0 &&
           conn.upstream_retirement_cancel_retry == 0 && conn.upstream_close_episode == 0 &&
           conn.upstream_close_target_owned == 0 && conn.upstream_close_cancel_owned == 0 &&
           !conn.upstream_close_pause_cancel_owned && conn.idle_return_fd < 0 &&
           !conn.idle_return_config.pinned() && !conn.close_after_idle_return &&
           !conn.h2_proxy_recv_draining && !conn.h2_proxy_synth_quarantined;
}

// IORING_OP_NOP result injection (Linux 6.10). Older UAPI headers lack the
// name and the nop_flags alias of the shared per-op flags word (rw_flags); the
// ABI is fixed, and support is probed at runtime.
#ifndef IORING_NOP_INJECT_RESULT
#define IORING_NOP_INJECT_RESULT (1U << 0U)
#endif

// Sentinel conn_id for timer events (same value as epoll backend)
static constexpr u32 kTimerConnId = 0xFFFFFE;
// Sentinel conn_id for cancel completions (must not collide with real conn_ids or timer)
static constexpr u32 kCancelConnId = 0xFFFFFD;
static constexpr u32 kBackgroundTimerWakeId = 0xFFFFFC;
// kPauseCancelAux (the pause-cancel completion tag) is defined in io_event.h so the
// event loop can recognize it on IoEvent::aux.

// --- Syscall wrappers (no liburing) ---

using IoUringEnterFd = i32;  // RUT_32BIT: ABI POSIX file descriptor passed to io_uring_enter.
using IoUringEnterResult = core::Expected<decltype(io_uring_sqe::fd), Error>;
using IoUringEnterCount = u32;  // RUT_32BIT: ABI Linux io_uring_enter submission/completion counts.
using IoUringEnterFlags = u32;  // RUT_32BIT: ABI Linux io_uring_enter flags.

[[nodiscard]] static IoUringEnterResult io_uring_setup(IoUringEnterCount entries,
                                                       struct io_uring_params* p) {
    const long result = syscall(__NR_io_uring_setup, range_int{entries}.template to<long>(), p);
    if (result < 0) return core::make_unexpected(Error::from_errno(Error::Source::IoUring));
    i32 fd = 0;
    if (!range_int{result}.to(&fd))
        return core::make_unexpected(Error::make(EOVERFLOW, Error::Source::IoUring));
    return fd;
}

// The syscall result counts accepted SQEs, including short submissions.
[[nodiscard]] IoUringBackend::EnterResult IoUringBackend::account_enter_result(
    EnterResult submitted) {
    if (!submitted) return submitted;
    range_int<0, __int128_t{INT32_MAX} + 1> completed;
    if (!completed.try_set(submitted.value()) || !(range_int{pending} - completed).to(&pending))
        return core::make_unexpected(Error::make(EPROTO, Error::Source::IoUring));
    return submitted;
}

// One entry point for runtime work, the initialization NOP and shutdown.
// Mark potential kernel ownership before entering, even on an error path.
[[nodiscard]] IoUringBackend::EnterResult IoUringBackend::enter_pending(EventCount minimum,
                                                                        EnterFlags flags,
                                                                        u64 deadline_ns) {
    if (pending && ring_fd >= 0) needs_drain = true;
    IoTimespec timeout{};
    io_uring_getevents_arg args{};
    if (deadline_ns) {
        const auto now = monotonic_ns();
        u64 ns = 0;
        if (deadline_ns > now) {
            if (sub_overflow(deadline_ns, now, &ns))
                return core::make_unexpected(Error::make(EOVERFLOW, Error::Source::IoUring));
            timeout.tv_sec = bounded_quotient<1'000'000'000>(ns).value();
            timeout.tv_nsec = bounded_remainder<1'000'000'000>(ns).value();
            args.ts = reinterpret_cast<uintptr_t>(&timeout);
            flags |= IORING_ENTER_EXT_ARG;
            minimum = 1;
        } else {
            minimum = 0;
        }
    }
    const bool timed = (flags & IORING_ENTER_EXT_ARG) != 0;
    const auto rc = syscall(__NR_io_uring_enter,
                            ring_fd,
                            pending,
                            minimum,
                            flags,
                            timed ? &args : nullptr,
                            timed ? sizeof(args) : 0);
    if (rc < 0) return core::make_unexpected(Error::from_errno(Error::Source::IoUring));
    decltype(io_uring_cqe::res) submitted = 0;
    if (!range_int{rc}.to(&submitted))
        return core::make_unexpected(Error::make(EPROTO, Error::Source::IoUring));
    return account_enter_result(submitted);
}

[[nodiscard]] static IoUringEnterResult io_uring_register(IoUringEnterFd fd,
                                                          IoUringEnterFlags opcode,
                                                          const void* arg,
                                                          IoUringEnterCount nr_args) {
    int ret = -1;
    if (!range_int{syscall(__NR_io_uring_register, fd, opcode, arg, nr_args)}.to(&ret))
        return core::make_unexpected(Error::make(EOVERFLOW, Error::Source::IoUring));
    if (ret < 0) return core::make_unexpected(Error::from_errno(Error::Source::IoUring));
    return ret;
}

// --- user_data encoding ---
// Layout: [63:32] = auxiliary generation, [31:8] = 24-bit conn_id/sentinel,
// [7:0] = IoEventType. conn_id is still decoded as u32; 24 bits covers every
// live connection id and the io_uring sentinel ids while preserving the full
// u32 HandlerTimer generation used to reject stale timeout CQEs.

u64 IoUringBackend::encode_user_data(u32 conn_id, IoEventType type) {
    return encode_user_data(conn_id, type, 0);
}

u64 IoUringBackend::encode_user_data(u32 conn_id, IoEventType type, u32 aux) {
    return shift_left_bits<32u>(range_int{aux}.to_u64()) |
           shift_left_bits<8u>(range_int{conn_id}.to_u64() & 0xFFFFFFu) |
           range_int{std::to_underlying(type)}.to_u64();
}

u64 IoUringBackend::encode_upstream_user_data(u32 conn_id,
                                              IoEventType type,
                                              u32 upstream_episode,
                                              u8 aux) {
    return encode_upstream_event_token({conn_id, type, upstream_episode, aux});
}

void IoUringBackend::decode_user_data(u64 data, u32& conn_id, IoEventType& type) {
    u32 aux = 0;
    decode_user_data(data, conn_id, type, aux);
}

void IoUringBackend::decode_user_data(u64 data, u32& conn_id, IoEventType& type, u32& aux) {
    type = IoEventType{bounded_remainder<256>(data).to<u8>()};
    conn_id = bounded_remainder<0x1000000>(shift_right_bits<8u>(data)).to<unsigned>();
    aux = bounded_remainder<1ULL << 32u>(shift_right_bits<32u>(data)).to<unsigned>();
}

void IoUringBackend::decode_user_data(
    u64 data, u32& conn_id, IoEventType& type, u32& aux, u32& upstream_episode) {
    type = IoEventType{bounded_remainder<256>(data).to<u8>()};
    if (io_event_uses_upstream_episode(type)) {
        const auto token = decode_upstream_completion_token(data);
        conn_id = token.conn_id;
        aux = token.aux;
        upstream_episode = token.episode;
        return;
    }
    decode_user_data(data, conn_id, type, aux);
    upstream_episode = 0;
}

// --- SQE helpers ---

io_uring_sqe* IoUringBackend::get_sqe() {
    const IoUringPosition tail{__atomic_load_n(sq_tail, __ATOMIC_RELAXED)};
    const IoUringPosition head{__atomic_load_n(sq_head, __ATOMIC_ACQUIRE)};
    u32 mask = *sq_ring_mask;

    if (head.distance_to(tail.value) >= sq_ring_entries) {
        return nullptr;  // SQ is full
    }

    const u32 slot = tail.slot(mask);
    sq_array[slot] = slot;
    return &sq_entries[slot];
}

// get_sqe() for submitters that cannot park the request: when the SQ is full,
// hand the queued SQEs to the kernel (which frees every slot it consumes) and
// retry once, retrying the enter on EINTR. Used by every arm a caller may
// ignore or cannot defer (recvs, sends, connect, accept and its cancel, timers,
// cancels, wait()'s resubmits); callers drop a false return in many places, so a
// miss would leave the connection with nothing armed until a timeout. nullptr
// only when the enter failed (the error is recorded and stops the loop) or the
// kernel consumed nothing.
io_uring_sqe* IoUringBackend::get_sqe_flushing() {
    io_uring_sqe* sqe = get_sqe();
    if (sqe) return sqe;
    if (disable_full_sq_flush) return nullptr;
    if (ring_fd >= 0 && pending > 0) {
        for (;;) {
            const auto flushed = enter_pending(0, IORING_ENTER_SQ_WAKEUP);
            if (flushed) break;
            if (flushed.error().code == EINTR) continue;
            record_enter_error(flushed.error());
            break;
        }
    }
    return get_sqe();
}

// Every SQE, including internal retries, is counted at publication.
void IoUringBackend::publish_sqe() {
    if (pending >= sq_ring_entries) RUT_TRAP("io_uring pending count exceeds SQ capacity");
    pending = (range_int{pending} + range_constant<1>())
                  .min(range_int{sq_ring_entries})
                  .to<decltype(pending)>();
    const IoUringPosition tail{__atomic_load_n(sq_tail, __ATOMIC_RELAXED)};
    __atomic_store_n(sq_tail, tail.advanced_by(1).value, __ATOMIC_RELEASE);
}

// --- Init ---

[[nodiscard]] core::Expected<void, Error> IoUringBackend::init_send_state_storage(
    TokenSlot capacity) {
    require_detached_storage();
    if (!validate_connection_capacity(capacity))
        return core::make_unexpected(Error::make(EINVAL, Error::Source::Mmap));
    auto downstream = send_state.entries.init(capacity);
    if (!downstream) return core::make_unexpected(downstream.error());
    auto upstream = upstream_send_state.entries.init(capacity);
    if (!upstream) {
        send_state.entries.destroy();
        return core::make_unexpected(upstream.error());
    }
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < capacity; ++i) {
        send_state.initialize(i.to<unsigned>(), IoEventType::Send);
        upstream_send_state.initialize(i.to<unsigned>(), IoEventType::UpstreamSend);
    }
    connection_capacity = capacity;
    return {};
}

void IoUringBackend::destroy_send_state_storage() {
    require_detached_storage();
    connection_capacity = 0;
    upstream_send_state.entries.destroy();
    send_state.entries.destroy();
}

[[nodiscard]] core::Expected<void, Error> IoUringBackend::init(ShardId /*shard_id*/,
                                                               ListenerFd lfd,
                                                               TokenSlot capacity) {
    require_no_reader();
    last_init_failure_detail = IoUringInitFailureDetail::None;
    if ((connection_capacity != 0 && connection_capacity != capacity) || ring_fd >= 0 ||
        timer_fd >= 0) {
        last_init_failure_detail = IoUringInitFailureDetail::InvalidLifecycle;
        return core::make_unexpected(Error::make(EINVAL, Error::Source::IoUring));
    }
    auto storage = init_send_state_storage(capacity);
    if (!storage) {
        last_init_failure_detail = IoUringInitFailureDetail::SendStateStorage;
        return core::make_unexpected(storage.error());
    }
    pending = 0;
    l4_mode = false;
    listen_fd = lfd;
    // Explicitly init fds to -1: mmap-zeroed memory skips default member initializers,
    // so timer_fd/ring_fd could be 0. If init fails early and calls shutdown(), closing
    // fd 0 (stdin) would be catastrophic.
    ring_fd = -1;
    timer_fd = -1;
    timer_read_armed = false;
    background_timer_wake_fd = -1;
    background_timer_poll_armed = false;
    fatal_error.store(0, std::memory_order_relaxed);
    // mmap-zeroed storage skips member initializers; the window array and side
    // table are not allocated yet, so there is nothing to clear.
    downstream_recv_terminal_windows = nullptr;
    downstream_recv_terminal_slots = nullptr;
    downstream_recv_terminal_window_capacity = 0;
    downstream_recv_terminal_window_start = 0;
    downstream_recv_terminal_window_count = 0;
    downstream_recv_terminal_slot_capacity = 0;
    downstream_recv_terminal_out_of_range_windows = 0;
    reset_downstream_recv_wait_state();
    // Setup io_uring with desired flags
    struct io_uring_params params;
    memset(&params, 0, sizeof(params));
    // wait() consults IORING_SQ_TASKRUN before bypassing enter. Request the
    // notification so a busy visible CQ cannot hide cooperative task work.
    // SINGLE_ISSUER / DEFER_TASKRUN were evaluated and not adopted; see the
    // comment above IoUringBackend in io_uring_backend.h.
    params.flags = IORING_SETUP_COOP_TASKRUN | IORING_SETUP_TASKRUN_FLAG | IORING_SETUP_CQSIZE;
    // Rings scale with the connection capacity (see io_uring_memlock.h) instead
    // of a fixed 16384 / 32768 pair that cost 1.6 MiB of RLIMIT_MEMLOCK per shard.
    const IoUringRingSizes sizes = io_uring_ring_sizes(capacity);
    params.cq_entries = sizes.cq_entries;
    // Note: SQPOLL requires CAP_SYS_NICE or io_uring_register credentials.
    // Omit for now, add as optimization later.

    const auto setup = io_uring_setup(sizes.sq_entries, &params);
    if (!setup) {
        const auto error = setup.error();
        last_init_failure_detail = IoUringInitFailureDetail::QueueSetup;
        if (error.code == EINVAL) {
            struct io_uring_params baseline_params;
            memset(&baseline_params, 0, sizeof(baseline_params));
            baseline_params.cq_entries = sizes.cq_entries;
            baseline_params.flags =
                params.flags & ~(IORING_SETUP_COOP_TASKRUN | IORING_SETUP_TASKRUN_FLAG);
            const auto baseline_fd = io_uring_setup(sizes.sq_entries, &baseline_params);
            if (baseline_fd && close(baseline_fd.value()) == 0)
                last_init_failure_detail =
                    IoUringInitFailureDetail::QueueSetupFeatureFlagsUnsupported;
        }
        shutdown();
        return core::make_unexpected(error);
    }
    ring_fd = setup.value();

    ring_attached = true;
    sq_ring_entries = params.sq_entries;
    cq_ring_entries = params.cq_entries;

    // Map SQ ring
    const auto sq_extent = range_int(params.sq_off.array) +
                           range_int(params.sq_entries).scaled_by<sizeof(IoUringRingWord)>();
    sq_ring_sz = sq_extent.to_u64();
    if (sq_ring_sz > SIZE_MAX) {
        shutdown();
        return core::make_unexpected(Error::make(EOVERFLOW, Error::Source::IoUring));
    }
    void* sq_mem = mmap(nullptr,
                        sq_ring_sz,
                        PROT_READ | PROT_WRITE,
                        MAP_SHARED | MAP_POPULATE,
                        ring_fd,
                        IORING_OFF_SQ_RING);
    if (sq_mem == MAP_FAILED) {
        const auto err = errno;
        last_init_failure_detail = IoUringInitFailureDetail::SqRingMapping;
        shutdown();
        return core::make_unexpected(Error::make(err, Error::Source::Mmap));
    }
    sq_ring_ptr = reinterpret_cast<char*>(sq_mem);

    auto* sq_base = reinterpret_cast<u8*>(sq_ring_ptr);
    sq_head = checked_ring_field<IoUringRingWord>(sq_base, params.sq_off.head, sq_extent);
    sq_tail = checked_ring_field<IoUringRingWord>(sq_base, params.sq_off.tail, sq_extent);
    sq_flags = checked_ring_field<IoUringRingWord>(sq_base, params.sq_off.flags, sq_extent);
    sq_ring_mask = checked_ring_field<IoUringRingWord>(sq_base, params.sq_off.ring_mask, sq_extent);
    sq_array = checked_ring_field<IoUringRingWord>(sq_base, params.sq_off.array, sq_extent);
    if (!sq_head || !sq_tail || !sq_flags || !sq_ring_mask || !sq_array) {
        last_init_failure_detail = IoUringInitFailureDetail::RingSizeInvariant;
        shutdown();
        return core::make_unexpected(Error::make(EOVERFLOW, Error::Source::IoUring));
    }

    // Map SQEs
    sqes_sz = range_int{params.sq_entries}.scaled_by<sizeof(io_uring_sqe)>().to_u64();
    if (sqes_sz > SIZE_MAX) {
        shutdown();
        return core::make_unexpected(Error::make(EOVERFLOW, Error::Source::IoUring));
    }
    void* sqes_mem = mmap(nullptr,
                          sqes_sz,
                          PROT_READ | PROT_WRITE,
                          MAP_SHARED | MAP_POPULATE,
                          ring_fd,
                          IORING_OFF_SQES);
    if (sqes_mem == MAP_FAILED) {
        const auto err = errno;
        last_init_failure_detail = IoUringInitFailureDetail::SqeMapping;
        shutdown();
        return core::make_unexpected(Error::make(err, Error::Source::Mmap));
    }
    sqes_ptr = reinterpret_cast<io_uring_sqe*>(sqes_mem);
    sq_entries = sqes_ptr;

    // Map CQ ring
    const auto cq_extent = range_int(params.cq_off.cqes) +
                           range_int(params.cq_entries).scaled_by<sizeof(io_uring_cqe)>();
    cq_ring_sz = cq_extent.to_u64();
    if (cq_ring_sz > SIZE_MAX) {
        shutdown();
        return core::make_unexpected(Error::make(EOVERFLOW, Error::Source::IoUring));
    }
    void* cq_mem = mmap(nullptr,
                        cq_ring_sz,
                        PROT_READ | PROT_WRITE,
                        MAP_SHARED | MAP_POPULATE,
                        ring_fd,
                        IORING_OFF_CQ_RING);
    if (cq_mem == MAP_FAILED) {
        const auto err = errno;
        last_init_failure_detail = IoUringInitFailureDetail::CqRingMapping;
        shutdown();
        return core::make_unexpected(Error::make(err, Error::Source::Mmap));
    }
    cq_ring_ptr = reinterpret_cast<char*>(cq_mem);

    auto* cq_base = reinterpret_cast<u8*>(cq_ring_ptr);
    cq_head = checked_ring_field<IoUringRingWord>(cq_base, params.cq_off.head, cq_extent);
    cq_tail = checked_ring_field<IoUringRingWord>(cq_base, params.cq_off.tail, cq_extent);
    cq_ring_mask = checked_ring_field<IoUringRingWord>(cq_base, params.cq_off.ring_mask, cq_extent);
    cq_entries = checked_ring_field<io_uring_cqe>(cq_base, params.cq_off.cqes, cq_extent);
    if (!cq_head || !cq_tail || !cq_ring_mask || !cq_entries) {
        last_init_failure_detail = IoUringInitFailureDetail::RingSizeInvariant;
        shutdown();
        return core::make_unexpected(Error::make(EOVERFLOW, Error::Source::IoUring));
    }

    // Terminal-recv quarantine inventory (see the header): a FIFO ring sized for
    // the worst case of one window per CQ slot, plus an 8-byte-per-connection
    // side table.  Both are demand-paged so an idle shard pays nothing.
    range_int<1, __int128_t{UINT32_MAX} + 1> cq_entries_range;
    if (!cq_entries_range.try_set(cq_ring_entries) ||
        (cq_ring_entries &
         (cq_entries_range - range_constant<1>()).to<decltype(cq_ring_entries)>()) != 0) {
        last_init_failure_detail = IoUringInitFailureDetail::RingSizeInvariant;
        shutdown();
        return core::make_unexpected(Error::make(EINVAL, Error::Source::IoUring));
    }
    const u64 windows_sz =
        range_int{cq_ring_entries}.scaled_by<sizeof(DownstreamRecvTerminalWindow)>().to_u64();
    void* windows_mem =
        mmap(nullptr, windows_sz, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (windows_mem == MAP_FAILED) {
        i32 err = errno;
        last_init_failure_detail = IoUringInitFailureDetail::TerminalWindowMapping;
        shutdown();
        return core::make_unexpected(Error::make(err, Error::Source::Mmap));
    }
    downstream_recv_terminal_windows = static_cast<DownstreamRecvTerminalWindow*>(windows_mem);
    downstream_recv_terminal_window_capacity = cq_ring_entries;
    const u64 slots_sz =
        range_int{connection_capacity}.scaled_by<sizeof(DownstreamRecvTerminalSlot)>().to_u64();
    void* slots_mem =
        mmap(nullptr, slots_sz, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (slots_mem == MAP_FAILED) {
        i32 err = errno;
        last_init_failure_detail = IoUringInitFailureDetail::TerminalSlotMapping;
        shutdown();
        return core::make_unexpected(Error::make(err, Error::Source::Mmap));
    }
    downstream_recv_terminal_slots = static_cast<DownstreamRecvTerminalSlot*>(slots_mem);
    downstream_recv_terminal_slot_capacity = connection_capacity;

    // Setup provided buffer ring for zero-copy recv
    TRY_VOID(setup_buf_ring());
    probe_nop_inject_result();
    // This first and only probe is a NOP with no references to user storage.
    needs_drain = false;

    // Create timerfd for 1-second ticks (drives timer wheel)
    timer_fd = timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK | TFD_CLOEXEC);
    if (timer_fd < 0) {
        i32 err = errno;
        last_init_failure_detail = IoUringInitFailureDetail::TimerfdCreate;
        shutdown();
        return core::make_unexpected(Error::make(err, Error::Source::Timerfd));
    }
    struct itimerspec ts;
    memset(&ts, 0, sizeof(ts));
    ts.it_interval.tv_sec = 1;
    ts.it_value.tv_sec = 1;
    if (timerfd_settime(timer_fd, 0, &ts, nullptr) < 0) {
        i32 err = errno;
        last_init_failure_detail = IoUringInitFailureDetail::TimerfdSettime;
        shutdown();
        return core::make_unexpected(Error::make(err, Error::Source::Timerfd));
    }

    // Submit initial read on timerfd
    submit_timer_read();

    return {};
}

// --- Provided buffer ring ---

core::Expected<void, Error> IoUringBackend::setup_buf_ring() {
    checked_index_range<kProvidedBufCount> slots;
    if (!checked_index_range<kProvidedBufCount>::try_make(kProvidedBufCount, &slots)) {
        last_init_failure_detail = IoUringInitFailureDetail::RingSizeInvariant;
        shutdown();
        return core::make_unexpected(Error::make(EINVAL, Error::Source::IoUring));
    }
    constexpr auto kTotalBufBytes =
        range_constant<kProvidedBufCount>().scaled_by<kProvidedBufSize>();
    auto mapped_bufs = buf_base.init_populated(kTotalBufBytes.value());
    if (!mapped_bufs) {
        last_init_failure_detail = IoUringInitFailureDetail::ProvidedBufferMapping;
        shutdown();
        return core::make_unexpected(mapped_bufs.error());
    }

    // Allocate the buf_ring structure itself
    const u64 kRingSize = provided_buffer_ring_size(kProvidedBufCount);
    void* ring_mem = mmap(nullptr,
                          kRingSize,
                          PROT_READ | PROT_WRITE,
                          MAP_PRIVATE | MAP_ANONYMOUS | MAP_POPULATE,
                          -1,
                          0);
    if (ring_mem == MAP_FAILED) {
        i32 err = errno;
        last_init_failure_detail = IoUringInitFailureDetail::ProvidedBufferRingMapping;
        shutdown();
        return core::make_unexpected(Error::make(err, Error::Source::Mmap));
    }
    buf_ring = static_cast<io_uring_buf_ring*>(ring_mem);

    // Register the buffer ring with io_uring
    struct io_uring_buf_reg reg;
    memset(&reg, 0, sizeof(reg));
    reg.ring_addr = reinterpret_cast<u64>(buf_ring);
    reg.ring_entries = kProvidedBufCount;
    reg.bgid = kBufGroupId;

    const auto registration = io_uring_register(ring_fd, IORING_REGISTER_PBUF_RING, &reg, 1);
    if (!registration) {
        last_init_failure_detail = IoUringInitFailureDetail::ProvidedBufferRingRegistration;
        const long page_size = sysconf(_SC_PAGESIZE);
        range_int<1, 0x7fffffffffffffffLL> page_bytes;
        bool registration_is_valid =
            page_bytes.try_set(page_size) && reg.ring_addr != 0 &&
            bounded_remainder(reg.ring_addr, page_bytes) == 0 &&
            reg.ring_entries == kProvidedBufCount && reg.ring_entries != 0 &&
            (reg.ring_entries & (range_constant<kProvidedBufCount>() - range_constant<1>())
                                    .to<decltype(reg.ring_entries)>()) == 0 &&
            reg.ring_entries < 65536u && reg.bgid == kBufGroupId && reg.flags == 0;
        if (registration.error().code == EINVAL && registration_is_valid)
            last_init_failure_detail = IoUringInitFailureDetail::ProvidedBufferRingUnsupported;
        shutdown();
        return core::make_unexpected(registration.error());
    }

    // Fill the ring with buffer entries
    for (const auto slot : slots) {
        io_uring_buf* buf = &buf_ring->bufs[slot.index()];
        buf->addr =
            reinterpret_cast<u64>(buf_base.data() + slot.scaled_by<kProvidedBufSize>().value());
        buf->len = kProvidedBufSize;
        buf->bid = slot.to<u16>();
    }
    // Advance the ring tail to make all buffers available
    __atomic_store_n(
        &buf_ring->tail, range_constant<kProvidedBufCount>().to<u16>(), __ATOMIC_RELEASE);

    setup_extra_buf_ring(kLargeProvidedBufCount,
                         kLargeProvidedBufSize,
                         kLargeBufGroupId,
                         kLargeProvidedBufIdBase,
                         &large_buf_ring,
                         large_buf_base);
    // Bulk-sized recvs use a direct one-shot IORING_OP_RECV straight into the
    // caller's bulk buffer (add_recv_upstream_direct) instead of a third
    // provided-buffer ring: there is no ring-to-buffer copy to save a ring for.
    return {};
}

void IoUringBackend::setup_extra_buf_ring(i64 count,
                                          i64 size,
                                          u16 group,
                                          i64 id_base,
                                          io_uring_buf_ring** ring_out,
                                          MappedArray<u8>& base_out) {
    if (ring_out == nullptr) return;
    range_int<1, 65536> bounded_count;
    range_int<1, __int128_t{INT32_MAX} + 1> bounded_size;
    range_int<0, 65536> bounded_id_base;
    if (!bounded_count.try_set(count) || !bounded_size.try_set(size) ||
        !bounded_id_base.try_set(id_base) || (bounded_id_base + bounded_count).value() > 65536)
        return;
    checked_index_range<65536> slots;
    if (!decltype(slots)::try_make(bounded_count.value(), &slots)) return;
    const auto total_buf_sz = bounded_count * bounded_size;
    decltype(SendState::remaining) total_bytes = 0;
    if (!total_buf_sz.to(&total_bytes)) return;
    // Buffer memory is faulted in on first use: idle shards keep it unresident.
    if (!base_out.init_lazy(total_bytes)) return;
    const auto ring_entries = bounded_count.to<decltype(io_uring_buf_reg::ring_entries)>();
    const u64 kRingSize = provided_buffer_ring_size(ring_entries);
    void* ring_mem = mmap(nullptr,
                          kRingSize,
                          PROT_READ | PROT_WRITE,
                          MAP_PRIVATE | MAP_ANONYMOUS | MAP_POPULATE,
                          -1,
                          0);
    if (ring_mem == MAP_FAILED) {
        base_out.destroy();
        return;
    }
    auto* ring = reinterpret_cast<io_uring_buf_ring*>(ring_mem);

    struct io_uring_buf_reg reg;
    memset(&reg, 0, sizeof(reg));
    reg.ring_addr = reinterpret_cast<u64>(ring);
    reg.ring_entries = ring_entries;
    reg.bgid = group;
    u8* const data = base_out.data();
    const auto buf_len = bounded_size.to<decltype(io_uring_buf::len)>();
    for (const auto slot : slots) {
        io_uring_buf* buf = &ring->bufs[slot.index()];
        if (!(bounded_id_base + slot).to(&buf->bid)) {
            munmap(ring_mem, kRingSize);
            base_out.destroy();
            return;
        }
        buf->addr = reinterpret_cast<u64>(data + (slot * bounded_size).index());
        buf->len = buf_len;
    }
    if (!io_uring_register(ring_fd, IORING_REGISTER_PBUF_RING, &reg, 1)) {
        munmap(ring_mem, kRingSize);
        base_out.destroy();
        return;
    }
    __atomic_store_n(
        &ring->tail, bounded_count.to<decltype(io_uring_buf_ring::tail)>(), __ATOMIC_RELEASE);
    *ring_out = ring;
}

// Own one selected CQE buffer only once the CQE will be consumed. A
// deferred CQE retains its selection until the next harvest. No source
// pointer escapes through the copy operations.
class IoUringBackend::SelectedBuffer {
    IoUringBackend& ring;
    const decltype(IoEvent::buf_id) id;
    const bool registered;

public:
    SelectedBuffer(IoUringBackend& backend, decltype(IoEvent::buf_id) buffer_id)
        : ring(backend), id(buffer_id), registered(backend.provided_buffer_id_valid(id)) {}
    SelectedBuffer(const SelectedBuffer&) = delete;
    [[nodiscard]] SelectedBuffer& operator=(const SelectedBuffer&) = delete;
    SelectedBuffer(SelectedBuffer&&) = delete;
    [[nodiscard]] SelectedBuffer& operator=(SelectedBuffer&&) = delete;
    ~SelectedBuffer() {
        if (registered) ring.return_buffer(id);
    }

    [[nodiscard]] bool contains(i64 bytes) const {
        return registered && bytes >= 0 &&
               bytes <= range_int{ring.provided_buffer_size(id)}.value();
    }

    void copy_prefix(u8* destination, i64 bytes) const {
        if (!contains(bytes)) RUT_TRAP("invalid provided buffer copy");
        __builtin_memcpy(destination,
                         ring.provided_buffer_data(id),
                         range_int{bytes}.max(range_constant<0>()).to_u64());
    }

    [[nodiscard]] bool append_overflow(Connection& conn, i64 prefix, i64 total) const {
        i64 remaining;
        if (!contains(total) || prefix < 0 || prefix > total ||
            sub_overflow(total, prefix, &remaining))
            return false;
        return conn.response_body_tail.append(*ring.response_pool,
                                              ring.provided_buffer_data(id) + prefix,
                                              remaining,
                                              conn.buffered_response_bulk_after());
    }
};

void IoUringBackend::return_buffer(u16 buf_id) {
    if (buf_id >= kLargeProvidedBufIdBase) {
        if (!provided_buffer_id_valid(buf_id)) return;
        const u16 tail = __atomic_load_n(&large_buf_ring->tail, __ATOMIC_RELAXED);
        static_assert(kLargeProvidedBufCount == 1024);
        range_int<0, kLargeProvidedBufCount> slot;
        constexpr auto kSlotMask = range_constant<__int128_t{kLargeProvidedBufCount} - 1>();
        if (!slot.try_set(tail & kSlotMask.to<decltype(io_uring_buf_ring::tail)>()))
            RUT_TRAP("large provided buffer ring slot invariant violated");
        io_uring_buf* buf = &large_buf_ring->bufs[slot.index()];
        buf->addr = reinterpret_cast<u64>(provided_buffer_data(buf_id));
        buf->len = kLargeProvidedBufSize;
        buf->bid = buf_id;
        __atomic_store_n(
            &large_buf_ring->tail, wrap_seq<RingSeqTag>(tail).next().raw(), __ATOMIC_RELEASE);
        return;
    }
    // Add buffer back to the provided ring
    if (buf_id >= kProvidedBufCount) return;
    u16 tail = __atomic_load_n(&buf_ring->tail, __ATOMIC_RELAXED);
    constexpr u16 mask =
        (range_int<kProvidedBufCount, __int128_t{kProvidedBufCount} + 1>{} - range_int<1, 2>{})
            .template to<u16>();  // power of 2

    range_int<0, kProvidedBufCount> slot;
    if (!slot.try_set(tail & mask)) RUT_TRAP("provided buffer ring slot invariant violated");
    io_uring_buf* buf = &buf_ring->bufs[slot.index()];
    buf->addr = reinterpret_cast<u64>(provided_buffer_data(buf_id));
    buf->len = kProvidedBufSize;
    buf->bid = buf_id;

    __atomic_store_n(&buf_ring->tail, wrap_seq<RingSeqTag>(tail).next().raw(), __ATOMIC_RELEASE);
}

void IoUringBackend::submit_timer_read() {
    if (timer_read_armed) return;  // already in-flight
    io_uring_sqe* sqe = get_sqe();
    if (!sqe) return;  // SQ full — will retry on next wait()

    memset(sqe, 0, sizeof(*sqe));
    sqe->opcode = IORING_OP_READ;
    sqe->fd = timer_fd;
    sqe->addr = reinterpret_cast<u64>(&timer_ticks_buf);
    sqe->len = sizeof(timer_ticks_buf);
    sqe->user_data = encode_user_data(kTimerConnId, IoEventType::Timeout);

    publish_sqe();
    timer_read_armed = true;
}

bool IoUringBackend::enable_background_timer_wakeup() {
    if (background_timer_wake_fd >= 0) return true;
    background_timer_wake_fd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    return background_timer_wake_fd >= 0;
}

void IoUringBackend::wake_background_timers() {
    signal_background_timer_eventfd(background_timer_wake_fd);
}

void IoUringBackend::submit_background_timer_poll() {
    io_uring_sqe* sqe = get_sqe();
    if (!sqe) return;

    memset(sqe, 0, sizeof(*sqe));
    sqe->opcode = IORING_OP_POLL_ADD;
    sqe->fd = background_timer_wake_fd;
    sqe->poll32_events = POLLIN;
    sqe->user_data = encode_user_data(kBackgroundTimerWakeId, IoEventType::Timeout);
    publish_sqe();
    background_timer_poll_armed = true;
}

// --- Operations ---

bool IoUringBackend::add_accept() {
    // listen_fd < 0 means the listener was closed (close_listen()); never arm on
    // -1 or a recycled fd number.
    if (ring_fd < 0 || listen_fd < 0) return false;
    io_uring_sqe* sqe = get_sqe_flushing();
    if (!sqe) return false;

    memset(sqe, 0, sizeof(*sqe));
    sqe->opcode = IORING_OP_ACCEPT;
    sqe->fd = listen_fd;
    sqe->accept_flags = SOCK_NONBLOCK | SOCK_CLOEXEC;
    sqe->ioprio = IORING_ACCEPT_MULTISHOT;  // multishot: one SQE, continuous accept
    sqe->user_data = encode_user_data(0, IoEventType::Accept);

    publish_sqe();
    return true;
}

IoUringBackend::RecvSubmission IoUringBackend::submit_recv(Connection& conn,
                                                           bool bounded,
                                                           SqeLength available) {
    IoRecvGeneration generation = 0;
    if (conn.id >= connection_capacity || conn.recv_armed || conn.recv_close_cancel_owned ||
        conn.recv_pause_cancel_pending || conn.recv_pause_target_inflight ||
        conn.pending_ops == UINT32_MAX ||
        !allocate_io_generation(conn.recv_generation, generation, kRecvGenerationMax) ||
        !queue_recv(conn.fd, conn.id, bounded, available, generation))
        return RecvSubmission{-1};
    return RecvSubmission{range_int{conn.id}.value(), generation};
}

void IoUringBackend::RecvSubmission::record(Connection& conn) {
    if (slot < 0 || slot != range_int{conn.id}.value() || generation != conn.recv_generation ||
        conn.recv_armed)
        RUT_TRAP("invalid downstream receive accounting");
    FlightLedger::record_submission(conn);
    conn.recv_armed = true;
    conn.recv_pause_rearm_pending = false;
    slot = -1;
}

bool IoUringBackend::add_recv(decltype(io_uring_sqe::fd) fd, TokenSlot conn_id) {
    return queue_recv(fd, conn_id, false, kProvidedBufSize, 0);
}

bool IoUringBackend::add_recv_once(decltype(io_uring_sqe::fd) fd,
                                   TokenSlot conn_id,
                                   SqeLength max_len) {
    return queue_recv(fd, conn_id, true, max_len, 0);
}

bool IoUringBackend::queue_recv(decltype(io_uring_sqe::fd) fd,
                                TokenSlot conn_id,
                                bool bounded,
                                SqeLength available,
                                IoRecvGeneration generation) {
    if (conn_id >= connection_capacity || (bounded && (fd < 0 || available == 0))) return false;
    io_uring_sqe* sqe = get_sqe_flushing();
    if (!sqe) return false;
    memset(sqe, 0, sizeof(*sqe));
    sqe->opcode = IORING_OP_RECV;
    sqe->fd = fd;
    sqe->len = bounded && available < kProvidedBufSize ? available : kProvidedBufSize;
    sqe->buf_group = kBufGroupId;
    sqe->flags = IOSQE_BUFFER_SELECT;
    if (!bounded) sqe->ioprio = IORING_RECV_MULTISHOT;
    sqe->user_data = encode_user_data(conn_id, IoEventType::Recv, recv_target_tag(generation));
    publish_sqe();
    return true;
}

IoUringBackend::UpstreamSubmission::UpstreamSubmission(const Connection& conn,
                                                       IoEventType operation,
                                                       bool direct_recv,
                                                       UpstreamGeneration sequence)
    : slot(range_int{conn.id}.value()),
      episode(conn.upstream_episode),
      fd(conn.upstream_fd),
      type(operation),
      direct(direct_recv),
      operation_generation(sequence) {}

void IoUringBackend::UpstreamSubmission::record(Connection& conn) {
    const bool recv = type == IoEventType::UpstreamRecv;
    bool& armed = recv                                   ? conn.upstream_recv_armed
                  : type == IoEventType::UpstreamConnect ? conn.upstream_connect_armed
                                                         : conn.upstream_send_armed;
    if (slot < 0 || slot != range_int{conn.id}.value() || episode != conn.upstream_episode ||
        fd != conn.upstream_fd || armed)
        RUT_TRAP("invalid upstream submission accounting");
    FlightLedger::record_submission(conn);
    if (type == IoEventType::UpstreamConnect) {
        if (!conn.connect_flight.record(operation_generation, 0))
            RUT_TRAP("invalid connect generation");
        conn.connect_flight_episode = episode;
    } else if (type == IoEventType::UpstreamSend) {
        if (!conn.send_flight.record(operation_generation, 0))
            RUT_TRAP("invalid upstream send generation");
        conn.send_flight_episode = episode;
    }
    armed = true;
    if (recv) {
        if (!conn.recv_flight.record(operation_generation, 0))
            RUT_TRAP("invalid upstream receive generation");
        conn.recv_flight_episode = episode;
        conn.recv_terminal_harvested = false;
        conn.upstream_recv_direct_armed = direct;
        conn.upstream_recv_pause_rearm_pending = false;
    }
    slot = -1;
}

IoUringBackend::UpstreamSubmission IoUringBackend::submit_upstream_connect(Connection& conn,
                                                                           const void* addr,
                                                                           i64 addr_len) {
    const auto sequence = conn.connect_flight.next();
    if (!sequence || conn.upstream_connect_armed || conn.pending_ops == UINT32_MAX ||
        !add_connect(conn.upstream_fd, conn.id, addr, addr_len, conn.upstream_episode, sequence))
        return UpstreamSubmission{};
    return UpstreamSubmission{conn, IoEventType::UpstreamConnect, false, sequence};
}

IoUringBackend::UpstreamSubmission IoUringBackend::submit_upstream_recv(Connection& conn,
                                                                        UpstreamRecvMode mode,
                                                                        SqeLength len,
                                                                        u8* dst) {
    const auto sequence = conn.recv_flight.next();
    if (!sequence || conn.upstream_recv_armed || conn.upstream_recv_pause_cancel_pending ||
        conn.upstream_recv_cancel_inflight || conn.pending_ops == UINT32_MAX)
        return UpstreamSubmission{};
    const auto fd = conn.upstream_fd;
    const auto id = conn.id;
    const auto episode = conn.upstream_episode;
    bool queued = false;
    switch (mode) {
        case UpstreamRecvMode::Multishot:
            queued = add_recv_upstream(fd, id, episode, sequence);
            break;
        case UpstreamRecvMode::Bounded:
            queued = add_recv_upstream_once(fd, id, episode, len, sequence);
            break;
        case UpstreamRecvMode::Direct:
            queued = add_recv_upstream_direct(fd, id, episode, dst, len, sequence);
            break;
        case UpstreamRecvMode::FirstResponse:
        case UpstreamRecvMode::BufferedResponse: {
            const bool buffered = mode == UpstreamRecvMode::BufferedResponse;
            queued = add_first_response_recv(fd, id, episode, buffered, buffered, sequence);
            break;
        }
    }
    if (!queued) return UpstreamSubmission{};
    return UpstreamSubmission{
        conn, IoEventType::UpstreamRecv, mode == UpstreamRecvMode::Direct, sequence};
}

IoUringBackend::UpstreamSubmission IoUringBackend::submit_upstream_send(Connection& conn,
                                                                        const u8* buf,
                                                                        i64 len) {
    const auto sequence = conn.send_flight.next();
    if (!sequence || conn.upstream_send_armed || conn.slice_sends.upstream.pending() ||
        conn.pending_ops == UINT32_MAX ||
        !add_send_upstream(conn.upstream_fd, conn.id, buf, len, conn.upstream_episode, sequence))
        return UpstreamSubmission{};
    conn.slice_sends.upstream = conn.send_sources(buf);
    return UpstreamSubmission{conn, IoEventType::UpstreamSend, false, sequence};
}

[[nodiscard]] bool IoUringBackend::add_recv_upstream(decltype(io_uring_sqe::fd) fd,
                                                     TokenSlot conn_id,
                                                     IoUpstreamEpisode upstream_episode,
                                                     UpstreamGeneration sequence) {
    if (conn_id >= connection_capacity || !valid_upstream_episode(upstream_episode)) return false;
    io_uring_sqe* sqe = get_sqe_flushing();
    if (!sqe) return false;

    memset(sqe, 0, sizeof(*sqe));
    sqe->opcode = IORING_OP_RECV;
    sqe->fd = fd;
    sqe->len = kProvidedBufSize;
    sqe->buf_group = kBufGroupId;
    sqe->flags = IOSQE_BUFFER_SELECT;
    sqe->ioprio = IORING_RECV_MULTISHOT;
    sqe->user_data = recv_user_data(conn_id, upstream_episode, sequence);

    publish_sqe();
    return true;
}

[[nodiscard]] bool IoUringBackend::add_recv_upstream_once(decltype(io_uring_sqe::fd) fd,
                                                          TokenSlot conn_id,
                                                          IoUpstreamEpisode upstream_episode,
                                                          SqeLength max_len,
                                                          UpstreamGeneration sequence) {
    if (conn_id >= connection_capacity || !valid_upstream_episode(upstream_episode) ||
        max_len == 0 || max_len > upstream_once_max_len())
        return false;
    io_uring_sqe* sqe = get_sqe_flushing();
    if (!sqe) return false;

    memset(sqe, 0, sizeof(*sqe));
    sqe->opcode = IORING_OP_RECV;
    sqe->fd = fd;
    sqe->len = max_len;
    sqe->buf_group = large_buf_ring != nullptr ? kLargeBufGroupId : kBufGroupId;
    sqe->flags = IOSQE_BUFFER_SELECT;
    sqe->user_data = recv_user_data(conn_id, upstream_episode, sequence);

    publish_sqe();
    return true;
}

bool IoUringBackend::add_recv_upstream_direct(decltype(io_uring_sqe::fd) fd,
                                              TokenSlot conn_id,
                                              IoUpstreamEpisode upstream_episode,
                                              u8* dst,
                                              SqeLength len,
                                              UpstreamGeneration sequence) {
    if (conn_id >= connection_capacity || !valid_upstream_episode(upstream_episode) ||
        dst == nullptr || len == 0)
        return false;
    io_uring_sqe* sqe = get_sqe_flushing();
    if (!sqe) return false;

    memset(sqe, 0, sizeof(*sqe));
    sqe->opcode = IORING_OP_RECV;
    sqe->fd = fd;
    sqe->addr = reinterpret_cast<u64>(dst);
    sqe->len = len;
    // msg_flags stays 0 (memset above): no MSG_WAITALL, see the declaration.
    // No IOSQE_BUFFER_SELECT / buf_group: the kernel writes straight into
    // dst, so this CQE never carries IORING_CQE_F_BUFFER. wait() recognizes
    // it by Connection::upstream_recv_direct_armed rather than by opcode.
    sqe->user_data = recv_user_data(conn_id, upstream_episode, sequence);

    publish_sqe();
    return true;
}

void IoUringBackend::WaitSubmission::record(Connection& conn) {
    if (slot != conn.id || type == IoEventType::Count) RUT_TRAP("invalid io_uring wait receipt");
    if (type == IoEventType::HandlerTimer) {
        if (token != conn.yield_timer_gen || fd != conn.fd || conn.yield_timeout_armed ||
            !conn.yield_timer_owners.record_target())
            RUT_TRAP("invalid handler timeout owner");
        FlightLedger::record_submission(conn);
        conn.yield_armed = true;
        conn.yield_timeout_armed = true;
    } else {
        const bool read = type == IoEventType::RelayRead;
        auto& relay = conn.relay_owner;
        if (token != relay.upstream_episode || fd != (read ? conn.upstream_fd : conn.fd) ||
            !relay.active() || relay.close_pending || relay.read_armed || relay.write_armed)
            RUT_TRAP("invalid relay poll owner");
        FlightLedger::record_submission(conn);
        relay.read_armed = read;
        relay.write_armed = !read;
        relay.phase = read ? RelayPhase::Reading : RelayPhase::Writing;
    }
    type = IoEventType::Count;
}

bool IoUringBackend::enable_l4() {
    require_no_reader();
    // init leaves exactly one unpublished timer read. L4 uses deadline-based
    // waits instead, so discard it before the ring can see its user pointer.
    if (l4_mode || !ring_attached || failure_code() || needs_drain || !timer_read_armed ||
        pending != 1 || !sq_head || !sq_tail)
        return false;
    const auto submitted = __atomic_load_n(sq_head, __ATOMIC_ACQUIRE);
    __atomic_store_n(sq_tail, submitted, __ATOMIC_RELEASE);
    pending = 0;
    timer_read_armed = false;
    if (timer_fd >= 0) close(timer_fd);
    timer_fd = -1;
    l4_mode = true;
    return true;
}

void IoUringBackend::shutdown_l4_force() {
    require_no_reader();
    if (!l4_mode) RUT_TRAP("forced shutdown requires L4 mode");
    // L4 has no kernel-owned user pointers. Release every ring reference
    // before the owner closes or reuses any watched descriptor.
    if (ring_fd >= 0) close(ring_fd);
    ring_fd = -1;
    if (sqes_ptr) munmap(sqes_ptr, sqes_sz);
    if (cq_ring_ptr) munmap(cq_ring_ptr, cq_ring_sz);
    if (sq_ring_ptr) munmap(sq_ring_ptr, sq_ring_sz);
    sqes_ptr = nullptr;
    cq_ring_ptr = nullptr;
    sq_ring_ptr = nullptr;
    ring_attached = false;
    needs_drain = false;
    pending = 0;
    shutdown();
}

bool IoUringBackend::l4_arm(int fd,
                            IoWatchId watch_id,
                            IoWatchGeneration generation,
                            IoL4Mask mask) {
    if (!l4_mode || failure_code() || fd < 0 || generation == 0 ||
        watch_id > kIoUserDataMaxConnId || (mask != kL4Read && mask != kL4Write))
        return false;
    const auto token = encode_non_upstream_user_data({watch_id, IoEventType::L4Ready, generation});
    if (token == kInvalidIoUserData) return false;
    io_uring_sqe* sqe = get_sqe_flushing();
    if (!sqe) return false;
    memset(sqe, 0, sizeof(*sqe));
    sqe->opcode = IORING_OP_POLL_ADD;
    sqe->fd = fd;
    const auto poll_events = mask == kL4Read ? (POLLIN | POLLRDHUP) : POLLOUT;
    range_int<0, (POLLIN | POLLRDHUP | POLLOUT) + 1> checked_poll_events;
    if (!checked_poll_events.try_set(poll_events)) RUT_TRAP("invalid L4 poll mask");
    sqe->poll32_events = checked_poll_events.to<decltype(io_uring_sqe::poll32_events)>();
    sqe->user_data = token;
    publish_sqe();
    return true;
}

bool IoUringBackend::l4_cancel(int fd, IoWatchId watch_id, IoWatchGeneration generation) {
    if (!l4_mode || failure_code() || fd < 0 || generation == 0 || watch_id > kIoUserDataMaxConnId)
        return false;
    // A queued poll must reach the kernel before cancellation can match it.
    if (pending && (!flush_pending_nonblocking() || pending != 0)) return false;
    const auto target = encode_non_upstream_user_data({watch_id, IoEventType::L4Ready, generation});
    const auto token = encode_non_upstream_user_data({watch_id, IoEventType::L4Cancel, generation});
    if (target == kInvalidIoUserData || token == kInvalidIoUserData) return false;
    io_uring_sqe* sqe = get_sqe_flushing();
    if (!sqe) return false;
    memset(sqe, 0, sizeof(*sqe));
    sqe->opcode = IORING_OP_ASYNC_CANCEL;
    sqe->addr = target;
    sqe->user_data = token;
    publish_sqe();
    return true;
}

IoUringBackend::WaitSubmission IoUringBackend::submit_relay_poll(Connection& conn,
                                                                 IoEventType type) {
    const auto& relay = conn.relay_owner;
    const auto upstream_episode = relay.upstream_episode;
    const auto conn_id = conn.id;
    const auto fd = type == IoEventType::RelayRead ? conn.upstream_fd : conn.fd;
    if (fd < 0 || conn_id >= connection_capacity || conn.pending_ops == UINT32_MAX ||
        (type != IoEventType::RelayRead && type != IoEventType::RelayWrite) || !relay.active() ||
        relay.close_pending || relay.read_armed || relay.write_armed ||
        !valid_upstream_episode(upstream_episode))
        return WaitSubmission{};
    io_uring_sqe* sqe = get_sqe_flushing();
    if (!sqe) return WaitSubmission{};
    memset(sqe, 0, sizeof(*sqe));
    sqe->opcode = IORING_OP_POLL_ADD;
    sqe->fd = fd;
    sqe->poll32_events = type == IoEventType::RelayRead ? POLLIN : POLLOUT;
    sqe->user_data = encode_upstream_user_data(conn_id, type, upstream_episode);
    publish_sqe();
    return WaitSubmission{conn_id, upstream_episode, fd, type};
}

[[nodiscard]] bool IoUringBackend::add_first_response_recv(decltype(io_uring_sqe::fd) fd,
                                                           TokenSlot conn_id,
                                                           IoUpstreamEpisode upstream_episode,
                                                           bool separate_body_ring,
                                                           bool one_shot,
                                                           UpstreamGeneration sequence) {
    if (fd < 0 || conn_id >= connection_capacity || !valid_upstream_episode(upstream_episode))
        return false;
    io_uring_sqe* sqe = get_sqe_flushing();
    if (!sqe) return false;

    memset(sqe, 0, sizeof(*sqe));
    sqe->opcode = IORING_OP_RECV;
    sqe->fd = fd;
    const bool large = separate_body_ring && large_buf_ring != nullptr;
    sqe->len = large ? kLargeProvidedBufSize : kProvidedBufSize;
    sqe->buf_group = large ? kLargeBufGroupId : kBufGroupId;
    sqe->flags = IOSQE_BUFFER_SELECT;
    if (!one_shot) sqe->ioprio = IORING_RECV_MULTISHOT;
    sqe->user_data = recv_user_data(conn_id, upstream_episode, sequence);

    publish_sqe();
    return true;
}

IoUringBackend::RecvPauseSubmission IoUringBackend::submit_recv_pause(Connection& conn) {
    IoPauseGeneration generation = 0;
    if (conn.fd < 0 || conn.id >= connection_capacity || conn.recv_pause_cancel_pending ||
        conn.pending_ops == UINT32_MAX ||
        !allocate_io_generation(conn.recv_pause_generation, generation, kRecvPauseMask) ||
        !cancel_by_user_data(
            encode_user_data(conn.id, IoEventType::Recv, recv_target_tag(conn.recv_generation)),
            conn.id,
            IoEventType::Recv,
            kRecvPauseBit | generation))
        return RecvPauseSubmission{-1};
    return RecvPauseSubmission{range_int{conn.id}.value(), generation};
}

void IoUringBackend::RecvPauseSubmission::record(Connection& conn) {
    const bool upstream = episode != 0;
    bool& pending =
        upstream ? conn.upstream_recv_pause_cancel_pending : conn.recv_pause_cancel_pending;
    if (slot < 0 || slot != range_int{conn.id}.value() || pending ||
        generation !=
            (upstream ? conn.upstream_recv_pause_generation : conn.recv_pause_generation) ||
        (upstream && episode != conn.upstream_episode))
        RUT_TRAP("invalid receive pause cancellation accounting");
    FlightLedger::record_submission(conn);
    pending = true;
    if (upstream)
        conn.upstream_recv_cancel_inflight = true;
    else
        conn.recv_pause_target_inflight = true;
    slot = -1;
}

// Pause the multishot upstream recv by cancelling it by user_data (recv-only — it
// never touches a concurrent upstream send, unlike a cancel-by-fd). The cancel's OWN
// completion is tagged with the real conn_id + a per-slot generation, so it routes to the
// connection rather than being silently dropped: the loop counts it in pending_ops
// (pinning the slot until it drains) and re-arms the recv only once it arrives — so
// the in-flight cancel can never match a freshly-armed recv on the reused conn_id.
IoUringBackend::RecvPauseSubmission IoUringBackend::submit_upstream_recv_pause(Connection& conn) {
    IoPauseGeneration generation = 0;
    const auto episode = conn.upstream_episode;
    if (conn.upstream_fd < 0 || conn.id >= connection_capacity ||
        !valid_upstream_episode(episode) || conn.upstream_recv_pause_cancel_pending ||
        conn.pending_ops == UINT32_MAX ||
        !allocate_io_generation(conn.upstream_recv_pause_generation, generation, kRecvPauseMask) ||
        !cancel_by_user_data(recv_user_data(conn.id, episode, conn.recv_flight.generation()),
                             conn.id,
                             IoEventType::UpstreamRecv,
                             kRecvPauseBit | generation,
                             episode))
        return RecvPauseSubmission{-1};
    return RecvPauseSubmission{range_int{conn.id}.value(), generation, episode};
}

void IoUringBackend::CancelSubmission::record(Connection& conn) {
    if (slot < 0 || slot != range_int{conn.id}.value() || count == 0)
        RUT_TRAP("invalid cancellation receipt");
    switch (kind) {
        case Kind::Close:
            if (episode != conn.upstream_episode) RUT_TRAP("close cancellation episode changed");
            if (recv) {
                if (conn.recv_close_cancel_owned || !conn.recv_armed ||
                    recv_generation != conn.recv_generation)
                    RUT_TRAP("invalid receive close cancellation owner");
                conn.recv_close_cancel_owned = true;
            }
            if (timer_cancel != 0 &&
                (timer_cancel != conn.yield_timer_gen || !conn.yield_timeout_armed ||
                 !conn.yield_timer_owners.record_close()))
                RUT_TRAP("invalid handler timeout close owner");
            conn.upstream_close_cancel_owned |= mask;
            conn.response_read_deadline_send_close_cancel_owned |= send;
            break;
        case Kind::Retirement:
            if (!conn.upstream_retirement_active || episode != conn.upstream_retiring_episode ||
                !(conn.upstream_retirement_target_owned & mask) ||
                (conn.upstream_retirement_cancel_owned & mask))
                RUT_TRAP("invalid retirement cancellation owner");
            conn.upstream_retirement_cancel_owned |= mask;
            break;
        case Kind::RelayRead:
        case Kind::RelayWrite: {
            auto& relay = conn.relay_owner;
            const bool read = kind == Kind::RelayRead;
            bool& owned = read ? relay.read_cancel_owned : relay.write_cancel_owned;
            if (episode != relay.upstream_episode || !relay.close_pending || owned ||
                !(read ? relay.read_armed : relay.write_armed))
                RUT_TRAP("invalid relay cancellation owner");
            owned = true;
            break;
        }
    }
    if ((mask & kUpstreamOpRecv) && upstream_recv_generation != 0 &&
        (episode != conn.recv_flight_episode ||
         !conn.recv_flight.record(
             upstream_recv_generation,
             kind == Kind::Close ? kUpstreamCloseCancelAux : kUpstreamRetirementCancelAux)))
        RUT_TRAP("invalid upstream receive cancellation owner");
    if ((mask & kUpstreamOpSend) && send_generation != 0 &&
        (episode != conn.send_flight_episode ||
         !conn.send_flight.record(
             send_generation,
             kind == Kind::Close ? kUpstreamCloseCancelAux : kUpstreamRetirementCancelAux)))
        RUT_TRAP("invalid upstream send cancellation owner");
    if ((mask & kUpstreamOpConnect) && connect_generation != 0 &&
        (episode != conn.connect_flight_episode ||
         !conn.connect_flight.record(
             connect_generation,
             kind == Kind::Close ? kUpstreamCloseCancelAux : kUpstreamRetirementCancelAux)))
        RUT_TRAP("invalid connect cancellation owner");
    FlightLedger::record_submission(conn, count);
    slot = -1;
}

IoUringBackend::CancelSubmission IoUringBackend::submit_retirement_cancel(Connection& conn, u8 op) {
    IoEventType type;
    if (op == kUpstreamOpConnect)
        type = IoEventType::UpstreamConnect;
    else if (op == kUpstreamOpRecv)
        type = IoEventType::UpstreamRecv;
    else if (op == kUpstreamOpSend)
        type = IoEventType::UpstreamSend;
    else
        return CancelSubmission{};
    const auto episode = conn.upstream_retiring_episode;
    const auto sequence = op == kUpstreamOpConnect ? conn.connect_flight.generation()
                          : op == kUpstreamOpSend  ? conn.send_flight.generation()
                                                   : conn.recv_flight.generation();
    if (!conn.upstream_retirement_active || !(conn.upstream_retirement_target_owned & op) ||
        (conn.upstream_retirement_cancel_owned & op) || conn.pending_ops == UINT32_MAX ||
        !cancel_retiring_upstream(conn.id, type, episode, sequence))
        return CancelSubmission{};
    return CancelSubmission{range_int{conn.id}.value(),
                            episode,
                            CancelSubmission::Kind::Retirement,
                            op,
                            1,
                            false,
                            false,
                            0,
                            0,
                            op == kUpstreamOpConnect ? sequence : 0,
                            op == kUpstreamOpSend ? sequence : 0,
                            op == kUpstreamOpRecv ? sequence : 0};
}

IoUringBackend::CancelSubmission IoUringBackend::submit_relay_cancel(Connection& conn,
                                                                     IoEventType type) {
    const auto& relay = conn.relay_owner;
    const bool read = type == IoEventType::RelayRead;
    if ((!read && type != IoEventType::RelayWrite) || !relay.close_pending ||
        !(read ? relay.read_armed : relay.write_armed) ||
        (read ? relay.read_cancel_owned : relay.write_cancel_owned) ||
        conn.pending_ops == UINT32_MAX ||
        !cancel_retiring_upstream(conn.id, type, relay.upstream_episode))
        return CancelSubmission{};
    return CancelSubmission{
        range_int{conn.id}.value(),
        relay.upstream_episode,
        read ? CancelSubmission::Kind::RelayRead : CancelSubmission::Kind::RelayWrite};
}

IoUringBackend::CancelSubmission IoUringBackend::submit_close_cancels(
    Connection& conn, bool idle_return_recv_draining) {
    // A parked idle socket's receive already has a cancellation owner.
    const bool recv = conn.upstream_recv_armed && !conn.upstream_recv_pause_cancel_pending &&
                      !idle_return_recv_draining;
    u8 mask = 0;
    bool send = false;
    bool downstream = false;
    YieldTimerGeneration timer_cancel = 0;
    const bool timer =
        conn.yield_timeout_armed &&
        !conn.yield_timer_owners.owns(conn.yield_timer_gen, conn.yield_timer_gen, true);
    const auto count = cancel(conn.fd,
                              conn.id,
                              conn.recv_armed && !conn.recv_close_cancel_owned,
                              conn.send_armed,
                              conn.upstream_connect_armed,
                              recv,
                              conn.upstream_send_armed,
                              conn.upstream_fd >= 0,
                              conn.upstream_episode,
                              timer,
                              conn.yield_timer_gen,
                              &mask,
                              &send,
                              conn.recv_generation,
                              &downstream,
                              &timer_cancel,
                              conn.connect_flight.generation(),
                              conn.send_flight.generation(),
                              conn.recv_flight.generation());
    if (count == 0) return CancelSubmission{};
    return CancelSubmission{range_int{conn.id}.value(),
                            conn.upstream_episode,
                            CancelSubmission::Kind::Close,
                            mask,
                            count,
                            send,
                            downstream,
                            conn.recv_generation,
                            timer_cancel,
                            conn.connect_flight.generation(),
                            conn.send_flight.generation(),
                            conn.recv_flight.generation()};
}

[[nodiscard]] bool IoUringBackend::cancel_retiring_upstream(TokenSlot conn_id,
                                                            IoEventType type,
                                                            IoUpstreamEpisode upstream_episode,
                                                            UpstreamGeneration sequence) {
    if (conn_id >= connection_capacity || !io_event_uses_upstream_episode(type) ||
        !valid_upstream_episode(upstream_episode))
        return false;
    if (type == IoEventType::UpstreamRecv && sequence)
        return cancel_by_user_data(recv_user_data(conn_id, upstream_episode, sequence),
                                   conn_id,
                                   type,
                                   UpstreamFlight::recv_tag(sequence, kUpstreamRetirementCancelAux),
                                   upstream_episode);
    if ((type == IoEventType::UpstreamConnect || type == IoEventType::UpstreamSend) &&
        sequence != 0)
        return cancel_by_user_data(
            encode_user_data(conn_id, type, UpstreamFlight::tag(sequence, 0)),
            conn_id,
            type,
            UpstreamFlight::tag(sequence, kUpstreamRetirementCancelAux),
            upstream_episode);
    return cancel_by_user_data(encode_upstream_user_data(conn_id, type, upstream_episode),
                               conn_id,
                               type,
                               kUpstreamRetirementCancelAux,
                               upstream_episode);
}

IoUringBackend::SendSubmission IoUringBackend::submit_send(Connection& conn,
                                                           const u8* buf,
                                                           SqeLength len,
                                                           SendGeneration generation,
                                                           bool more_follows,
                                                           BufferedSendVector* vector,
                                                           i64 written) {
    if (conn.id >= connection_capacity || conn.send_armed ||
        conn.slice_sends.downstream_pending() || conn.pending_ops == UINT32_MAX ||
        generation == 0 || generation != conn.response_read_deadline_send_generation)
        return SendSubmission{-1};
    const bool queued =
        written != 0 ? add_send_after_direct_write(conn.fd,
                                                   conn.id,
                                                   buf,
                                                   len,
                                                   written,
                                                   generation,
                                                   vector,
                                                   more_follows ? MSG_MORE : 0)
                     : add_send(conn.fd, conn.id, buf, len, generation, more_follows, vector);
    if (!queued) return SendSubmission{-1};
    // The SQE now owns its source, even before the caller records the receipt.
    // Keep both original spans pinned across partial sendmsg retries.
    conn.slice_sends.downstream = conn.send_sources(buf, vector ? vector->second_source : nullptr);
    return SendSubmission{range_int{conn.id}.value(), generation};
}

IoUringBackend::SendSubmission IoUringBackend::submit_file(Connection& conn,
                                                           decltype(io_uring_sqe::fd) file_fd,
                                                           i64 file_off,
                                                           i64 len,
                                                           bool final,
                                                           bool allow_sync,
                                                           bool* completed_sync) {
    *completed_sync = false;
    SendGeneration generation = 0;
    bool wrote_all = false;
    if (conn.id >= connection_capacity || conn.send_armed ||
        conn.slice_sends.downstream_pending() || conn.pending_ops == UINT32_MAX ||
        !conn.next_non_upstream_send_generation(generation) ||
        !add_send_file(
            conn.fd, conn.id, file_fd, file_off, len, generation, final, &wrote_all, allow_sync))
        return SendSubmission{-1};
    if (!final && wrote_all && allow_sync) {
        *completed_sync = true;
        return SendSubmission{-1};
    }
    if (final && wrote_all) conn.direct_write_completion_pending = true;
    return SendSubmission{range_int{conn.id}.value(), generation};
}

void IoUringBackend::SendSubmission::record(Connection& conn) {
    if (slot < 0 || slot != range_int{conn.id}.value() ||
        generation != conn.response_read_deadline_send_generation || conn.send_armed)
        RUT_TRAP("invalid downstream send accounting");
    FlightLedger::record_submission(conn);
    conn.send_armed = true;
    slot = -1;
}

[[nodiscard]] bool IoUringBackend::add_send(decltype(io_uring_sqe::fd) fd,
                                            i64 connection,
                                            const u8* buf,
                                            i64 length,
                                            i64 generation_value,
                                            bool more_follows,
                                            BufferedSendVector* vector) {
    range_int<0, __int128_t{UINT32_MAX} + 1> bounded_conn, bounded_generation;
    range_int<0, __int128_t{INT32_MAX} + 1> bounded_length;
    if (!bounded_conn.try_set(connection) ||
        bounded_conn.value() >= range_int{connection_capacity}.value() ||
        !bounded_length.try_set(length) || !bounded_generation.try_set(generation_value))
        return false;
    const auto conn_id = bounded_conn.to<decltype(UpstreamEventToken::conn_id)>();
    const auto len = bounded_length.to<decltype(SendState::remaining)>();
    const auto generation = bounded_generation.to<decltype(SendState::generation)>();
    io_uring_sqe* sqe = get_sqe_flushing();
    if (!sqe) return false;  // no SQE even after a flush: don't record send_state for it
    if (vector && !vector->matches(buf, len)) return false;
    const auto extra_flags =
        more_follows ? range_constant<MSG_MORE>().to<decltype(SendState::msg_flags)>() : 0u;

    // Record send state only after acquiring SQE — if kernel returns partial,
    // wait() re-submits the remainder.
    if (conn_id < connection_capacity) {
        send_state.entries[conn_id] = {View::Borrowed::from(buf, len),
                                       fd,
                                       0,
                                       len,
                                       IoEventType::Send,
                                       0,
                                       generation,
                                       extra_flags};
        send_state.entries[conn_id].vector = vector;
    }

    memset(sqe, 0, sizeof(*sqe));
    sqe->opcode = vector ? IORING_OP_SENDMSG : IORING_OP_SEND;
    // MSG_NOSIGNAL explicit; current kernels also force it for io_uring.
    sqe->msg_flags = MSG_NOSIGNAL | extra_flags;
    sqe->fd = fd;
    sqe->addr = vector ? reinterpret_cast<u64>(&vector->message) : reinterpret_cast<u64>(buf);
    sqe->len = vector ? 1u : len;
    sqe->user_data = encode_user_data(conn_id, IoEventType::Send, generation);

    publish_sqe();
    return true;
}

[[nodiscard]] bool IoUringBackend::add_send_file(decltype(io_uring_sqe::fd) fd,
                                                 i64 connection,
                                                 decltype(io_uring_sqe::fd) file_fd,
                                                 i64 file_offset,
                                                 i64 length,
                                                 i64 generation_value,
                                                 bool shutdown_when_done,
                                                 bool* wrote_all,
                                                 bool allow_sync_completion) {
    if (wrote_all) *wrote_all = false;
    range_int<0, __int128_t{UINT32_MAX} + 1> bounded_conn, bounded_offset, bounded_generation;
    range_int<1, __int128_t{INT32_MAX} + 1> bounded_length;
    if (!bounded_conn.try_set(connection) ||
        bounded_conn.value() >= range_int{connection_capacity}.value() || fd < 0 || file_fd < 0 ||
        !bounded_offset.try_set(file_offset) || !bounded_length.try_set(length) ||
        !bounded_generation.try_set(generation_value))
        return false;
    const auto conn_id = bounded_conn.to<decltype(UpstreamEventToken::conn_id)>();
    const auto file_off = bounded_offset.to<decltype(SendState::file_base)>();
    const auto len = bounded_length.to<decltype(SendState::remaining)>();
    const auto generation = bounded_generation.to<decltype(SendState::generation)>();
    off_t pos;
    if (!bounded_offset.try_to_signed(&pos)) return false;
    io_uring_sqe* sqe = get_sqe_flushing();
    if (!sqe) return false;  // the completion must stay accountable
    const ssize_t n = ::sendfile(fd, file_fd, &pos, len);
    // get_sqe() only reserves the slot; leaving it unsubmitted needs no undo.
    if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK) return false;
    range_int<0, __int128_t{INT32_MAX} + 1> bounded_written;
    if (!bounded_written.try_set_at_most(range_int{n}.max(range_constant<0>()), bounded_length))
        return false;
    const auto written = bounded_written.to<decltype(SendState::offset)>();
    if (written == len) {
        if (shutdown_when_done) ::shutdown(fd, SHUT_WR);
        if (wrote_all) *wrote_all = true;
        if (!shutdown_when_done && allow_sync_completion) {
            // A keep-alive continuation that finished in this one call needs
            // no completion round trip through the ring: every byte is
            // already on the wire (n == len) and the caller can account the
            // response synchronously — the caller decided this is safe to
            // offer (not already inside another synchronous completion), so
            // this no longer depends on nop_inject_result at all. The
            // reserved SQE is left untouched — get_sqe() only peeked at the
            // tail, so the next real submission reuses the same slot.
            return true;
        }
    }
    memset(sqe, 0, sizeof(*sqe));
    if (written == len && nop_inject_result) {
        // Complete through the ordinary proactor path, like a direct write.
        send_state.entries[conn_id] = {{}, fd, 0, len, IoEventType::Send, 0, generation};
        sqe->opcode = IORING_OP_NOP;
        sqe->rw_flags = range_constant<IORING_NOP_INJECT_RESULT>().to<decltype(sqe->rw_flags)>();
        sqe->len = len;
    } else {
        const auto remaining = (bounded_length - bounded_written).max(range_constant<0>());
        send_state.entries[conn_id] = {{},
                                       fd,
                                       written,
                                       remaining.to<decltype(SendState::remaining)>(),
                                       IoEventType::Send,
                                       0,
                                       generation,
                                       0,
                                       file_fd,
                                       file_off,
                                       shutdown_when_done && written != len};
        sqe->opcode = IORING_OP_POLL_ADD;
        sqe->fd = fd;
        sqe->poll32_events = POLLOUT;
    }
    sqe->user_data = encode_user_data(conn_id, IoEventType::Send, generation);
    publish_sqe();
    return true;
}

void IoUringBackend::probe_nop_inject_result() {
    // Runs before any other submission, so the only CQE is this probe's.
    // Kernels without IORING_NOP_INJECT_RESULT fail the NOP with -EINVAL.
    static constexpr u32 kProbeResult = 7;
    nop_inject_result = false;
    const u32 tail_before = __atomic_load_n(sq_tail, __ATOMIC_RELAXED);
    io_uring_sqe* sqe = get_sqe();
    if (!sqe) return;
    memset(sqe, 0, sizeof(*sqe));
    sqe->opcode = IORING_OP_NOP;
    sqe->rw_flags = range_constant<IORING_NOP_INJECT_RESULT>().to<decltype(sqe->rw_flags)>();
    sqe->len = kProbeResult;
    sqe->user_data = encode_user_data(kCancelConnId, IoEventType::Send);
    publish_sqe();
    // -EINTR means nothing was submitted. A probe the kernel did not accept
    // is withdrawn, so the next submission starts with the runtime's own SQEs.
    IoUringEnterResult rc;
    do {
        rc = enter_pending(1, IORING_ENTER_GETEVENTS);
    } while (!rc && rc.error().code == EINTR);
    if (!rc || rc.value() < 1) {
        pending = 0;
        __atomic_store_n(sq_tail, tail_before, __ATOMIC_RELEASE);
        return;
    }
    // Accepted: consume its completion here rather than in the first wait().
    const IoUringPosition head{__atomic_load_n(cq_head, __ATOMIC_RELAXED)};
    while (head.value == __atomic_load_n(cq_tail, __ATOMIC_ACQUIRE)) {
        rc = enter_pending(1, IORING_ENTER_GETEVENTS);
        if (!rc && rc.error().code != EINTR) return;  // wait() drops the sentinel completion
    }
    nop_inject_result =
        cq_entries[head.slot(*cq_ring_mask)].res == range_constant<kProbeResult>().value();
    publish_cq_head(head.advanced_by(1));
}

[[nodiscard]] bool IoUringBackend::add_send_after_direct_write(decltype(io_uring_sqe::fd) fd,
                                                               i64 connection,
                                                               const u8* buf,
                                                               i64 length,
                                                               i64 already_written,
                                                               i64 generation_value,
                                                               BufferedSendVector* vector,
                                                               i64 flags_value) {
    range_int<0, __int128_t{UINT32_MAX} + 1> bounded_conn, bounded_generation, bounded_flags;
    range_int<0, __int128_t{INT32_MAX} + 1> bounded_length, bounded_written;
    if (!bounded_conn.try_set(connection) ||
        bounded_conn.value() >= range_int{connection_capacity}.value() ||
        !bounded_length.try_set(length) || !bounded_written.try_set(already_written) ||
        already_written > length || !bounded_generation.try_set(generation_value) ||
        !bounded_flags.try_set(flags_value) || (already_written == length && !nop_inject_result) ||
        (vector && !vector->matches(buf, length)))
        return false;
    const auto conn_id = bounded_conn.to<decltype(UpstreamEventToken::conn_id)>();
    const auto len = bounded_length.to<decltype(SendState::remaining)>();
    const auto written = bounded_written.to<decltype(SendState::offset)>();
    const auto remaining = (bounded_length - bounded_written).max(range_constant<0>());
    const auto generation = bounded_generation.to<decltype(SendState::generation)>();
    const auto extra_flags = bounded_flags.to<decltype(SendState::msg_flags)>();
    io_uring_sqe* sqe = get_sqe();
    if (!sqe) return false;
    if (vector && written != len && !vector->advance(written)) return false;
    // Same send state as add_send, advanced past the bytes the caller already
    // wrote directly; the Send completion still reports the whole length.
    send_state.entries[conn_id] = {View::Borrowed::from(buf, len),
                                   fd,
                                   written,
                                   remaining.to<decltype(SendState::remaining)>(),
                                   IoEventType::Send,
                                   0,
                                   generation,
                                   extra_flags};
    send_state.entries[conn_id].vector = vector;
    memset(sqe, 0, sizeof(*sqe));
    if (written == len) {
        sqe->opcode = IORING_OP_NOP;
        sqe->rw_flags = range_constant<IORING_NOP_INJECT_RESULT>().to<decltype(sqe->rw_flags)>();
        sqe->len = len;
        send_state.entries[conn_id].offset = 0;
        send_state.entries[conn_id].remaining = len;
    } else {
        sqe->opcode = vector ? IORING_OP_SENDMSG : IORING_OP_SEND;
        sqe->msg_flags = MSG_NOSIGNAL | extra_flags;
        sqe->fd = fd;
        const auto origin = bounded_written.min(range_constant<INT32_MAX - 1>());
        sqe->addr = vector ? reinterpret_cast<u64>(&vector->message)
                           : reinterpret_cast<u64>(buf + origin.index());
        sqe->len = vector ? 1u : remaining.to<decltype(sqe->len)>();
    }
    sqe->user_data = encode_user_data(conn_id, IoEventType::Send, generation);
    publish_sqe();
    return true;
}

bool IoUringBackend::flush_pending_nonblocking() {
    return flush_pending_nonblocking_impl(
        [this] { return enter_pending(0, IORING_ENTER_SQ_WAKEUP); });
}

[[nodiscard]] bool IoUringBackend::add_send_upstream(decltype(io_uring_sqe::fd) fd,
                                                     i64 connection,
                                                     const u8* buf,
                                                     i64 length,
                                                     i64 episode,
                                                     UpstreamGeneration sequence) {
    range_int<0, __int128_t{UINT32_MAX} + 1> bounded_conn;
    range_int<0, __int128_t{INT32_MAX} + 1> bounded_length;
    range_int<1, __int128_t{kIoUserDataMaxUpstreamEpisode} + 1> bounded_episode;
    if (!bounded_conn.try_set(connection) ||
        bounded_conn.value() >= range_int{connection_capacity}.value() ||
        !bounded_length.try_set(length) || !bounded_episode.try_set(episode))
        return false;
    const auto conn_id = bounded_conn.to<decltype(UpstreamEventToken::conn_id)>();
    const auto len = bounded_length.to<decltype(SendState::remaining)>();
    const auto upstream_episode = bounded_episode.to<decltype(UpstreamEventToken::episode)>();
    io_uring_sqe* sqe = get_sqe_flushing();
    if (!sqe) return false;

    if (conn_id < connection_capacity) {
        upstream_send_state.entries[conn_id] = {View::Borrowed::from(buf, len),
                                                fd,
                                                0,
                                                len,
                                                IoEventType::UpstreamSend,
                                                upstream_episode,
                                                sequence};
    }

    memset(sqe, 0, sizeof(*sqe));
    sqe->opcode = IORING_OP_SEND;
    sqe->msg_flags = MSG_NOSIGNAL;  // explicit; current kernels also force it for io_uring
    sqe->fd = fd;
    sqe->addr = reinterpret_cast<u64>(buf);
    sqe->len = len;
    sqe->user_data =
        sequence
            ? encode_user_data(conn_id, IoEventType::UpstreamSend, UpstreamFlight::tag(sequence, 0))
            : encode_upstream_user_data(conn_id, IoEventType::UpstreamSend, upstream_episode);

    publish_sqe();
    return true;
}

[[nodiscard]] bool IoUringBackend::add_connect(decltype(io_uring_sqe::fd) fd,
                                               i64 conn_id,
                                               const void* addr,
                                               i64 addr_len,
                                               i64 upstream_episode,
                                               UpstreamGeneration sequence) {
    range_int<0, __int128_t{UINT32_MAX} + 1> bounded_conn, bounded_address;
    range_int<1, __int128_t{kIoUserDataMaxUpstreamEpisode} + 1> bounded_episode;
    if (!bounded_conn.try_set(conn_id) ||
        bounded_conn.value() >= range_int{connection_capacity}.value() ||
        !bounded_address.try_set(addr_len) || !bounded_episode.try_set(upstream_episode))
        return false;
    io_uring_sqe* sqe = get_sqe_flushing();
    if (!sqe) return false;

    memset(sqe, 0, sizeof(*sqe));
    sqe->opcode = IORING_OP_CONNECT;
    sqe->fd = fd;
    sqe->addr = reinterpret_cast<u64>(addr);
    sqe->off = bounded_address.to_u64();  // connect uses off field for addrlen
    const auto id = bounded_conn.to<decltype(UpstreamEventToken::conn_id)>();
    sqe->user_data =
        sequence != 0
            ? encode_user_data(id, IoEventType::UpstreamConnect, UpstreamFlight::tag(sequence, 0))
            : encode_upstream_user_data(
                  id,
                  IoEventType::UpstreamConnect,
                  bounded_episode.to<decltype(UpstreamEventToken::episode)>());

    publish_sqe();
    return true;
}

IoUringBackend::WaitSubmission IoUringBackend::submit_yield_timeout(Connection& conn, i64 ms) {
    const auto conn_id = conn.id;
    range_int<0, __int128_t{UINT32_MAX} + 1> milliseconds;
    if (conn_id >= connection_capacity || !milliseconds.try_set(ms) || conn.yield_timeout_armed ||
        conn.pending_ops == UINT32_MAX || !conn.yield_timer_owners.can_submit() ||
        conn.yield_timer_gen >= kHandlerTimerMax)
        return WaitSubmission{};
    // A disarmed target may still be queued. Submit it before reusing its
    // timespec, or leave the successor to the caller's fallback.
    if (!conn.yield_timer_owners.empty() && pending != 0 &&
        (!flush_pending_nonblocking() || pending != 0))
        return WaitSubmission{};
    io_uring_sqe* sqe = get_sqe_flushing();
    if (!sqe) return WaitSubmission{};

    // Relative timeout; kernel reads &conn.yield_timespec asynchronously
    // so the storage must live on the Connection (not on the stack).
    conn.yield_timespec = io_timespec_from_ms(milliseconds.value());

    memset(sqe, 0, sizeof(*sqe));
    sqe->opcode = IORING_OP_TIMEOUT;
    sqe->fd = -1;  // unused for IORING_OP_TIMEOUT
    sqe->addr = reinterpret_cast<u64>(&conn.yield_timespec);
    sqe->len = 1;  // one timespec
    sqe->off = 0;  // count=0 → plain relative timeout (no "wait for N events" semantics)
    YieldTimerGeneration generation = 0;
    if (!allocate_io_generation(conn.yield_timer_gen, generation, kHandlerTimerMax))
        return WaitSubmission{};
    sqe->user_data = encode_user_data(conn_id, IoEventType::HandlerTimer, generation);

    publish_sqe();
    return WaitSubmission{conn_id, conn.yield_timer_gen, conn.fd, IoEventType::HandlerTimer};
}

bool IoUringBackend::add_response_read_timer(u32 conn_id,
                                             Connection& conn,
                                             u32 milliseconds,
                                             u32 deadline_generation,
                                             u32 upstream_episode) {
    if (conn_id >= connection_capacity || conn_id > kIoUserDataMaxConnId || conn.id != conn_id ||
        milliseconds == 0 || deadline_generation == 0 ||
        !valid_upstream_episode(upstream_episode) || !conn.response_read_timer_owner_is_neutral() ||
        conn.response_read_timer_generation >= kResponseReadTimerGenerationMask)
        return false;

    io_uring_sqe* sqe = get_sqe_flushing();
    if (!sqe) return false;

    // Publish no owner until an SQE slot is secured. From this point onward
    // every operation is infallible and the kernel-stable timespec remains
    // immutable until the target CQE is harvested.
    if (!conn.next_response_read_timer_generation()) return false;
    conn.response_read_timer_timespec = io_timespec_from_ms(milliseconds);
    conn.response_read_timer_deadline_generation = deadline_generation;
    conn.response_read_timer_upstream_episode = upstream_episode;
    conn.response_read_timer_phase = ResponseReadTimerPhase::Armed;
    conn.response_read_timer_target_owned = true;
    conn.response_read_timer_cancel_owned = false;

    memset(sqe, 0, sizeof(*sqe));
    sqe->opcode = IORING_OP_TIMEOUT;
    sqe->fd = -1;
    sqe->addr = reinterpret_cast<u64>(&conn.response_read_timer_timespec);
    sqe->len = 1;
    sqe->off = 0;
    sqe->user_data = encode_user_data(
        conn_id, IoEventType::ResponseReadTimer, conn.response_read_timer_owner_generation);
    publish_sqe();
    return true;
}

bool IoUringBackend::cancel_response_read_timer(u32 conn_id, Connection& conn) {
    if (conn_id >= connection_capacity || conn_id > kIoUserDataMaxConnId || conn.id != conn_id ||
        conn.response_read_timer_phase != ResponseReadTimerPhase::Armed ||
        !conn.response_read_timer_owner_is_valid())
        return false;

    io_uring_sqe* sqe = get_sqe_flushing();
    if (!sqe) return false;

    const u32 generation = conn.response_read_timer_owner_generation;
    memset(sqe, 0, sizeof(*sqe));
    sqe->opcode = IORING_OP_ASYNC_CANCEL;
    sqe->fd = -1;
    sqe->addr = encode_user_data(conn_id, IoEventType::ResponseReadTimer, generation);
    // The generation is unique within this connection/event domain, so an
    // exact single-target cancel is sufficient and yields one cancel CQE.
    sqe->cancel_flags = 0;
    sqe->user_data = encode_user_data(
        conn_id, IoEventType::ResponseReadTimer, generation | kResponseReadTimerCancelBit);

    // Publish CancelPending only after its SQE is fully initialized. Neither
    // immutable identity key changes while the two owners drain independently.
    conn.response_read_timer_phase = ResponseReadTimerPhase::CancelPending;
    conn.response_read_timer_cancel_owned = true;
    publish_sqe();
    return true;
}

void IoUringBackend::cancel_accept() {
    if (ring_fd < 0) return;
    io_uring_sqe* sqe = get_sqe_flushing();
    if (!sqe) return;

    memset(sqe, 0, sizeof(*sqe));
    sqe->opcode = IORING_OP_ASYNC_CANCEL;
    sqe->fd = listen_fd;
    // Cancel by user_data — matches the multishot accept SQE.
    sqe->addr = encode_user_data(0, IoEventType::Accept);
    sqe->cancel_flags = IORING_ASYNC_CANCEL_ALL;
    sqe->user_data = encode_user_data(kCancelConnId, IoEventType::Accept);

    publish_sqe();

    // Submit immediately so the cancel takes effect before close_listen()
    // closes the fd. Without this, the cancel SQE sits in the SQ until
    // the next wait(), by which time the fd may already be closed/reused.
    if (pending > 0) {
        const auto ret = enter_pending(0, IORING_ENTER_SQ_WAKEUP);
        if (!ret) record_enter_error(ret.error());
    }
}

// Submit a cancel SQE matching a specific user_data value.
// Returns true if the SQE was queued, false if SQ is full.
bool IoUringBackend::cancel_by_user_data(
    u64 target, u32 conn_id, IoEventType type, u32 aux, u32 upstream_episode) {
    if (conn_id != kCancelConnId && (connection_capacity == 0 || conn_id >= connection_capacity))
        return false;
    if (io_event_uses_upstream_episode(type) &&
        (conn_id >= connection_capacity || !valid_upstream_episode(upstream_episode)))
        return false;
    io_uring_sqe* sqe = get_sqe_flushing();
    if (!sqe) return false;

    memset(sqe, 0, sizeof(*sqe));
    sqe->opcode = IORING_OP_ASYNC_CANCEL;
    // Cancel by user_data match (not fd) — safe across fd reuse after close().
    sqe->addr = target;
    sqe->cancel_flags = IORING_ASYNC_CANCEL_ALL;
    // Encode the caller-provided conn_id/type/aux in the cancel CQE. Close-path
    // cancels use the real conn_id so dispatch can account pending_ops; mid-wait
    // timeout disarms use kCancelConnId so the cancel CQE is consumed silently.
    // Tagged targets and pause cancellations use the full high word.
    // Other upstream records carry an episode and a one-byte control tag.
    sqe->user_data =
        io_event_uses_upstream_episode(type) && aux <= 0xffu
            ? encode_upstream_user_data(
                  conn_id, type, upstream_episode, bounded_remainder<256>(aux).to<u8>())
            : encode_user_data(conn_id, type, aux);

    publish_sqe();
    return true;
}

bool IoUringBackend::cancel_yield_timeout(u32 conn_id, u32 yield_timer_gen) {
    if (connection_capacity == 0 || conn_id >= connection_capacity) return false;
    return cancel_by_user_data(
        encode_user_data(conn_id, IoEventType::HandlerTimer, yield_timer_gen),
        kCancelConnId,
        IoEventType::HandlerTimer,
        yield_timer_gen);
}

[[nodiscard]] IoUringBackend::CancelCount IoUringBackend::cancel(
    decltype(io_uring_sqe::fd) /*fd*/,
    TokenSlot conn_id,
    bool recv_armed,
    bool send_armed,
    bool upstream_connect_armed,
    bool upstream_recv_armed,
    bool upstream_send_armed,
    bool has_upstream,
    IoUpstreamEpisode upstream_episode,
    bool yield_armed,
    YieldTimerGeneration yield_timer_gen,
    u8* upstream_cancel_mask,
    bool* send_cancel_owned,
    IoRecvGeneration recv_generation,
    bool* recv_cancel_owned,
    YieldTimerGeneration* timer_cancel,
    UpstreamGeneration connect_generation,
    UpstreamGeneration send_generation,
    UpstreamGeneration upstream_recv_generation) {
    if (timer_cancel) *timer_cancel = 0;
    if (recv_cancel_owned) *recv_cancel_owned = false;
    if (upstream_cancel_mask) *upstream_cancel_mask = 0;
    if (send_cancel_owned) *send_cancel_owned = false;
    if (connection_capacity == 0 || conn_id >= connection_capacity) return 0;
    if ((has_upstream || upstream_connect_armed || upstream_recv_armed || upstream_send_armed) &&
        !valid_upstream_episode(upstream_episode))
        return 0;
    // Only cancel op types that are actually in flight to avoid wasting
    // SQ/CQ capacity with no-op cancels that produce -ENOENT completions.
    range_int<0, 7> submitted;
    const auto record_submission = [&]() {
        const auto next = submitted + range_constant<1>();
        if (!submitted.try_set(next.value()))
            RUT_TRAP("cancel submission count exceeded its fixed bound");
    };
    if (recv_armed) {
        IoRecvGeneration tag = kDownstreamCloseCancelAux;
        if (recv_generation != 0) {
            tag = recv_generation;
            if (tag > kRecvGenerationMax || !try_add_to(&tag, kRecvCloseBias))
                RUT_TRAP("invalid close cancellation generation");
        }
        if (cancel_by_user_data(
                encode_user_data(conn_id, IoEventType::Recv, recv_target_tag(recv_generation)),
                conn_id,
                IoEventType::Recv,
                tag)) {
            record_submission();
            if (recv_cancel_owned) *recv_cancel_owned = true;
        }
    }
    if (send_armed) {
        const auto generation =
            conn_id < connection_capacity ? send_state.entries[conn_id].generation : 0;
        if (cancel_by_user_data(encode_user_data(conn_id, IoEventType::Send, generation),
                                conn_id,
                                IoEventType::Send,
                                generation == 0 ? 0 : generation | kNonUpstreamSendCancelBit)) {
            record_submission();
            if (send_cancel_owned) *send_cancel_owned = generation != 0;
        }
    }
    // Upstream ops only if the connection was proxying.
    if (has_upstream) {
        if (upstream_recv_armed) {
            if (cancel_by_user_data(
                    recv_user_data(conn_id, upstream_episode, upstream_recv_generation),
                    conn_id,
                    IoEventType::UpstreamRecv,
                    upstream_recv_generation ? UpstreamFlight::recv_tag(upstream_recv_generation,
                                                                        kUpstreamCloseCancelAux)
                                             : kUpstreamCloseCancelAux,
                    upstream_episode)) {
                record_submission();
                if (upstream_cancel_mask) *upstream_cancel_mask |= kUpstreamOpRecv;
            }
        }
        if (upstream_send_armed) {
            if (cancel_by_user_data(
                    send_generation ? encode_user_data(conn_id,
                                                       IoEventType::UpstreamSend,
                                                       UpstreamFlight::tag(send_generation, 0))
                                    : encode_upstream_user_data(
                                          conn_id, IoEventType::UpstreamSend, upstream_episode),
                    conn_id,
                    IoEventType::UpstreamSend,
                    send_generation ? UpstreamFlight::tag(send_generation, kUpstreamCloseCancelAux)
                                    : kUpstreamCloseCancelAux,
                    upstream_episode)) {
                record_submission();
                if (upstream_cancel_mask) *upstream_cancel_mask |= kUpstreamOpSend;
            }
        }
        if (upstream_connect_armed &&
            cancel_by_user_data(
                connect_generation ? encode_user_data(conn_id,
                                                      IoEventType::UpstreamConnect,
                                                      UpstreamFlight::tag(connect_generation, 0))
                                   : encode_upstream_user_data(
                                         conn_id, IoEventType::UpstreamConnect, upstream_episode),
                conn_id,
                IoEventType::UpstreamConnect,
                connect_generation
                    ? UpstreamFlight::tag(connect_generation, kUpstreamCloseCancelAux)
                    : kUpstreamCloseCancelAux,
                upstream_episode)) {
            record_submission();
            if (upstream_cancel_mask) *upstream_cancel_mask |= kUpstreamOpConnect;
        }
    }
    // JIT handler yield timer (IORING_OP_TIMEOUT) — cancel pins the slot
    // until the target CQE arrives, preventing stale HandlerTimer events
    // from resuming a handler on a reused slot.
    if (yield_armed) {
        if (cancel_by_user_data(
                encode_user_data(conn_id, IoEventType::HandlerTimer, yield_timer_gen),
                conn_id,
                IoEventType::HandlerTimer,
                yield_timer_gen | kHandlerTimerCancelBit)) {
            record_submission();
            if (timer_cancel) *timer_cancel = yield_timer_gen;
        }
    }

    // Submit immediately so cancels take effect before close_conn_impl()
    // closes the fd. Retry on EINTR; subtract actually submitted count.
    for (;;) {
        const auto ret = enter_pending(0, IORING_ENTER_SQ_WAKEUP);
        if (ret) break;
        if (ret.error().code == EINTR) continue;
        record_enter_error(ret.error());
        break;  // other error — event loop will stop instead of retrying forever
    }
    return submitted.to<decltype(pending)>();
}

// --- Wait (submit + harvest) ---

IoUringBackend::EventCount IoUringBackend::harvest(IoEvent* events,
                                                   EventCount max_events,
                                                   Connection* conns,
                                                   TokenSlot max_conns,
                                                   bool wait_for_event,
                                                   u64 deadline_ns,
                                                   HarvestMode mode) {
    if (failure_code() != 0) return 0;
    // Retry timer read if previous submit_timer_read() failed (SQ was full)
    if (timer_fd >= 0 && !timer_read_armed) submit_timer_read();
    if (background_timer_wake_fd >= 0 && !background_timer_poll_armed) {
        submit_background_timer_poll();
        // Flush a full SQ before sleeping so the mailbox always has a wake source.
        if (!background_timer_poll_armed) wait_for_event = false;
    }

    // A previous submission (including close-path cancellation) may already
    // have produced CQEs. Harvest them without another enter when there is no
    // SQ work to flush. Never defer pending submissions behind a busy CQ.
    const bool ready =
        __atomic_load_n(cq_head, __ATOMIC_ACQUIRE) != __atomic_load_n(cq_tail, __ATOMIC_ACQUIRE);
    const u32 kernel_flags = sq_flags ? __atomic_load_n(sq_flags, __ATOMIC_ACQUIRE) : 0;
    const bool kernel_work = (kernel_flags & (IORING_SQ_CQ_OVERFLOW | IORING_SQ_TASKRUN)) != 0;
    constexpr u32 flags = IORING_ENTER_GETEVENTS;
    const bool timed_wait = wait_for_event && !ready && deadline_ns != 0;
    while (pending != 0 || (wait_for_event && !ready) || kernel_work) {
        const auto ret =
            enter_pending(wait_for_event ? 1u : 0u, flags, timed_wait ? deadline_ns : 0);
        if (ret) break;
        if (ret.error().code == ETIME && timed_wait) break;
        if (ret.error().code == EINTR) continue;
        record_enter_error(ret.error());
        return 0;
    }

    // Harvest CQEs
    IoUringPosition head{__atomic_load_n(cq_head, __ATOMIC_ACQUIRE)};
    const IoUringPosition end{__atomic_load_n(cq_tail, __ATOMIC_ACQUIRE)};
    u32 mask = *cq_ring_mask;
    range_int<0, __int128_t{UINT32_MAX} + 1> count;
    u64 last_read_owner_token = 0;
    IoUringPosition last_read_owner_head{};
    bool last_read_owner_valid = false;

    auto protocol_failure = [&]() { fatal_error.store(EPROTO, std::memory_order_release); };
    if (head.distance_to(end.value) > cq_ring_entries ||
        (downstream_recv_progress_valid && downstream_recv_progress_head != head.value) ||
        (!downstream_recv_progress_valid &&
         (deferred_downstream_recv.active || downstream_recv_terminal_window_count != 0))) {
        protocol_failure();
        return 0;
    }

    // Quarantine lookup, O(1).  Returns 0 and the frozen tail when `user_data`
    // is inside a live window, -1 when it is not, -2 on a corrupt front window.
    // Only an aux-0 downstream Recv token can own a window, so every other CQE
    // skips the table.  A window whose tail equals head has reached its
    // boundary and no longer quarantines anything.
    range_int<0, __int128_t{UINT32_MAX} + 1> window_capacity;
    if (!window_capacity.try_set(downstream_recv_terminal_window_capacity)) {
        protocol_failure();
        return 0;
    }
    using WindowIndex = decltype(downstream_recv_terminal_window_start);
    range_int<1, __int128_t{UINT32_MAX} + 1> positive_capacity;
    const auto ring_mask = positive_capacity.try_set(window_capacity.value())
                               ? (positive_capacity - range_constant<1>()).to<WindowIndex>()
                               : WindowIndex{0};
    using CqTail = decltype(IoUringPosition::value);  // RUT_32BIT: ABI io_uring CQ tail.
    auto terminal_window_lookup = [&](CompletionUserData user_data, CqTail* window_tail) {
        // Steady state: no live window, so never touch the side table.
        if (downstream_recv_terminal_window_count == 0) return -1;
        range_int<0, __int128_t{UINT32_MAX} + 1> window_count;
        range_int<0, UINT32_MAX> window_start;
        range_int<0, __int128_t{UINT32_MAX} + 1> out_count;
        if (!window_count.try_set(downstream_recv_terminal_window_count) ||
            !window_start.try_set(downstream_recv_terminal_window_start) ||
            !out_count.try_set(downstream_recv_terminal_out_of_range_windows) ||
            window_count.value() > window_capacity.value() ||
            window_start.value() >= window_capacity.value() ||
            out_count.value() > window_count.value())
            return -2;
        if (head.distance_to(
                downstream_recv_terminal_windows[window_start.index()].tail_exclusive) >
            cq_ring_entries)
            return -2;
        u32 token_conn = 0;
        IoEventType token_type = IoEventType::Count;
        u32 token_aux = 0;
        decode_user_data(user_data, token_conn, token_type, token_aux);
        if (token_type != IoEventType::Recv ||
            (token_aux != 0 && (token_aux & ~kRecvTargetMask) != kRecvTargetBit))
            return -1;
        if (token_conn < downstream_recv_terminal_slot_capacity) {
            const auto& slot = downstream_recv_terminal_slots[token_conn];
            if (slot.live == 0 || slot.tail_exclusive == head.value) return -1;
            *window_tail = slot.tail_exclusive;
            return 0;
        }
        if (out_count.value() == 0) return -1;
        range_int<0, UINT32_MAX> offset;
        while (offset.value() < window_count.value()) {
            const auto masked_slot = wrap_seq<RingSeqTag>(window_start.to<WindowIndex>())
                                         .next(offset.to<WindowIndex>())
                                         .raw() &
                                     ring_mask;
            range_int<0, UINT32_MAX> slot;
            if (!slot.try_set(masked_slot) || slot.value() >= window_capacity.value()) return -2;
            const auto& window = downstream_recv_terminal_windows[slot.index()];
            if (window.user_data == user_data && window.tail_exclusive != head.value) {
                *window_tail = window.tail_exclusive;
                return 0;
            }
            const auto next_offset = offset + range_constant<1>();
            if (next_offset.value() == window_count.value()) break;
            if (!offset.try_set(next_offset.value())) return -2;
        }
        return -1;
    };
    auto expire_terminal_windows = [&]() {
        bool expired = false;
        if (downstream_recv_terminal_window_count == 0) return true;
        range_int<0, __int128_t{UINT32_MAX} + 1> window_count;
        range_int<0, UINT32_MAX> window_start;
        range_int<0, __int128_t{UINT32_MAX} + 1> out_count;
        if (!window_count.try_set(downstream_recv_terminal_window_count) ||
            !window_start.try_set(downstream_recv_terminal_window_start) ||
            !out_count.try_set(downstream_recv_terminal_out_of_range_windows) ||
            window_capacity.value() == 0 || window_count.value() > window_capacity.value() ||
            window_start.value() >= window_capacity.value() ||
            out_count.value() > window_count.value()) {
            protocol_failure();
            return false;
        }
        while (window_count.value() != 0) {
            auto& window = downstream_recv_terminal_windows[window_start.index()];
            if (head.distance_to(window.tail_exclusive) > cq_ring_entries) {
                protocol_failure();
                return false;
            }
            if (window.tail_exclusive != head.value) break;
            const u32 conn_id = terminal_window_conn_id(window.user_data);
            range_int<0, __int128_t{UINT32_MAX} + 1> next_window_count;
            range_int<1, __int128_t{UINT32_MAX} + 1> live_count;
            if (!live_count.try_set(window_count.value())) {
                protocol_failure();
                return false;
            }
            next_window_count = live_count - range_constant<1>();
            range_int<0, UINT32_MAX> next_start;
            const auto next_start_value =
                wrap_seq<RingSeqTag>(window_start.to<WindowIndex>()).next().raw() & ring_mask;
            if (!next_start.try_set(next_start_value) ||
                next_start.value() >= window_capacity.value()) {
                protocol_failure();
                return false;
            }
            range_int<0, __int128_t{UINT32_MAX} + 1> next_out_count = out_count;
            if (conn_id < downstream_recv_terminal_slot_capacity)
                downstream_recv_terminal_slots[conn_id] = {};
            else if (out_count.value() != 0) {
                range_int<1, __int128_t{UINT32_MAX} + 1> live_out_count;
                if (!live_out_count.try_set(out_count.value())) {
                    protocol_failure();
                    return false;
                }
                next_out_count = live_out_count - range_constant<1>();
            }
            window = {};
            window_start = next_start;
            window_count = next_window_count;
            out_count = next_out_count;
            downstream_recv_terminal_window_start =
                window_start.to<decltype(downstream_recv_terminal_window_start)>();
            downstream_recv_terminal_window_count =
                window_count.to<decltype(downstream_recv_terminal_window_count)>();
            downstream_recv_terminal_out_of_range_windows =
                out_count.to<decltype(downstream_recv_terminal_out_of_range_windows)>();
            expired = true;
        }
        // Reaching a frozen tail is an event-loop boundary.  Never classify a
        // CQE appended after it in the same wait invocation.
        return !expired;
    };
    auto valid_positive_downstream_buffer = [&](const io_uring_cqe& cqe) {
        if ((cqe.flags & IORING_CQE_F_BUFFER) == 0 || cqe.res < 0 ||
            range_int{cqe.res}.value() > range_constant<kProvidedBufSize>().value())
            return false;
        const u16 buf_id =
            bounded_remainder<65536>(shift_right_bits<IORING_CQE_BUFFER_SHIFT>(cqe.flags))
                .to<u16>();
        return buf_id < kProvidedBufCount;
    };
    auto add_terminal_window = [&](CompletionUserData user_data, CqTail tail_exclusive) {
        range_int<0, __int128_t{UINT32_MAX} + 1> window_count;
        range_int<0, UINT32_MAX> window_start;
        range_int<0, __int128_t{UINT32_MAX} + 1> out_count;
        if (!window_count.try_set(downstream_recv_terminal_window_count) ||
            !window_start.try_set(downstream_recv_terminal_window_start) ||
            !out_count.try_set(downstream_recv_terminal_out_of_range_windows) ||
            window_capacity.value() == 0 || window_count.value() >= window_capacity.value() ||
            window_start.value() >= window_capacity.value() ||
            out_count.value() > window_count.value() ||
            head.distance_to(tail_exclusive) > cq_ring_entries) {
            protocol_failure();
            return false;
        }
        range_int<0, UINT32_MAX> current_count;
        if (!current_count.try_set(window_count.value())) {
            protocol_failure();
            return false;
        }
        const auto raw_window_index = wrap_seq<RingSeqTag>(window_start.to<WindowIndex>())
                                          .next(current_count.to<WindowIndex>())
                                          .raw() &
                                      ring_mask;
        range_int<0, UINT32_MAX> window_slot;
        if (!window_slot.try_set(raw_window_index) ||
            window_slot.value() >= window_capacity.value()) {
            protocol_failure();
            return false;
        }
        const auto next_count = current_count + range_constant<1>();
        range_int<0, __int128_t{UINT32_MAX} + 1> next_out_count = out_count;
        const u32 conn_id = terminal_window_conn_id(user_data);
        if (conn_id < downstream_recv_terminal_slot_capacity) {
            auto& slot = downstream_recv_terminal_slots[conn_id];
            // One live window per token: a duplicate inside the window is
            // quarantined, and one after it only arrives once it has expired.
            if (slot.live != 0) {
                protocol_failure();
                return false;
            }
            slot = {tail_exclusive, 1};
        } else {
            range_int<0, UINT32_MAX> current_out_count;
            if (!current_out_count.try_set(out_count.value())) {
                protocol_failure();
                return false;
            }
            next_out_count = current_out_count + range_constant<1>();
        }
        downstream_recv_terminal_windows[window_slot.index()] = {user_data, tail_exclusive};
        downstream_recv_terminal_window_count =
            next_count.to<decltype(downstream_recv_terminal_window_count)>();
        downstream_recv_terminal_out_of_range_windows =
            next_out_count.to<decltype(downstream_recv_terminal_out_of_range_windows)>();
        return true;
    };

    // Only entries below the count are read, and each is written first, so the
    // array is left uninitialized: zeroing 2 KiB on every wait() call showed up
    // as ~8% of userspace CPU in body-streaming proxy profiles.
    u64 positive_downstream_tokens[kMaxEventsPerWait];
    range_int<0, __int128_t{kMaxEventsPerWait} + 1> positive_downstream_token_count;

    if (deferred_downstream_recv.active) {
        if (head == end || deferred_downstream_recv.head != head.value ||
            head.distance_to(deferred_downstream_recv.frozen_tail) > cq_ring_entries) {
            protocol_failure();
        } else {
            const io_uring_cqe& deferred = cq_entries[head.slot(mask)];
            u32 deferred_conn = 0;
            u32 deferred_aux = 0;
            u32 deferred_episode = 0;
            IoEventType deferred_type = IoEventType::Count;
            decode_user_data(
                deferred.user_data, deferred_conn, deferred_type, deferred_aux, deferred_episode);
            u32 window_tail = 0;
            const auto window = terminal_window_lookup(deferred.user_data, &window_tail);
            if (deferred.user_data != deferred_downstream_recv.user_data ||
                deferred_type != IoEventType::Recv ||
                (deferred_aux != 0 && (deferred_aux & ~kRecvTargetMask) != kRecvTargetBit) ||
                deferred.res <= 0 || !valid_positive_downstream_buffer(deferred) || window == -2 ||
                (deferred_downstream_recv.prior_terminal &&
                 (window < 0 || window_tail != deferred_downstream_recv.frozen_tail)) ||
                (!deferred_downstream_recv.prior_terminal && window >= 0))
                protocol_failure();
        }
    }

    while (failure_code() == 0 && head != end && count < max_events) {
        if (!expire_terminal_windows()) break;
        const auto* cqe = &cq_entries[head.slot(mask)];

        range_int<0, UINT32_MAX> event_slot;
        if (!event_slot.try_set(count.value())) {
            protocol_failure();
            break;
        }
        auto& event = events[event_slot.index()];
        const auto next_count = event_slot + range_constant<1>();

        // The destination array is reused across waits.  Clear the complete
        // slot before decoding so metadata from a prior CQE can never become
        // evidence for the current one.
        event = {};

        u32 conn_id;
        conn_id = 0;
        IoEventType type{};
        u32 aux = 0;
        u32 upstream_episode = 0;
        decode_user_data(cqe->user_data, conn_id, type, aux);
        if (type == IoEventType::L4Ready || type == IoEventType::L4Cancel) {
            NonUpstreamUserData token{};
            if (mode != HarvestMode::L4 || !l4_mode ||
                !decode_non_upstream_user_data(cqe->user_data, &token) || token.generation == 0 ||
                (cqe->flags & (IORING_CQE_F_BUFFER | IORING_CQE_F_MORE)) != 0) {
                protocol_failure();
                break;
            }
            event.conn_id = token.conn_id;
            event.type = type;
            event.non_upstream_generation = token.generation;
            event.result = cqe->res;
            if (type == IoEventType::L4Ready && cqe->res >= 0) {
                const auto bits = range_int{cqe->res}.max(range_constant<0>()).to_u64();
                const IoL4Mask mask =
                    ((bits & POLLIN) ? kL4Read : IoL4Mask::None) |
                    ((bits & POLLOUT) ? kL4Write : IoL4Mask::None) |
                    ((bits & (u64{POLLHUP} | u64{POLLRDHUP})) ? kL4Hangup : IoL4Mask::None) |
                    ((bits & (u64{POLLERR} | u64{POLLNVAL})) ? kL4Error : IoL4Mask::None);
                range_int<0, 16> result;
                if (!result.try_set(mask.bits())) RUT_TRAP("invalid L4 readiness mask");
                event.result = result.to<IoEvent::Result>();
            }
            ++head;
            count = next_count;
            continue;
        }
        if ((type == IoEventType::Recv || type == IoEventType::UpstreamRecv) &&
            (aux & kRecvPauseBit) != 0) {
            // Validate before exposing a stale cancel to batch arbitration.
            const auto generation = aux & kRecvPauseMask;
            if (generation == 0 || (cqe->flags & (IORING_CQE_F_BUFFER | IORING_CQE_F_MORE)) != 0 ||
                !conns || conn_id >= max_conns) {
                protocol_failure();
                break;
            }
            const auto& conn = conns[conn_id];
            const bool upstream = type == IoEventType::UpstreamRecv;
            const bool owned = upstream ? conn.upstream_recv_pause_cancel_pending ||
                                              conn.upstream_close_pause_cancel_owned
                                        : conn.recv_pause_cancel_pending;
            if (!owned || generation != (upstream ? conn.upstream_recv_pause_generation
                                                  : conn.recv_pause_generation)) {
                ++head;
                continue;
            }
            if (upstream)
                upstream_episode = conn.upstream_close_pause_cancel_owned
                                       ? conn.upstream_close_episode
                                       : conn.upstream_episode;
            event.pause_generation = generation;
            aux = kPauseCancelAux;
        } else if (type == IoEventType::Recv && (aux & kRecvTargetBit) != 0) {
            event.non_upstream_generation = aux & kRecvTargetMask;
            if (event.non_upstream_generation == 0) {
                protocol_failure();
                break;
            }
            aux = 0;
        } else if (type == IoEventType::Recv && aux > kRecvCloseBias) {
            // Both high bits are clear. Keep the generation through dispatch
            // so an already harvested CQE cannot debit a reused slot.
            if (!(range_int{aux} - range_int{kRecvCloseBias}).to(&event.non_upstream_generation)) {
                protocol_failure();
                break;
            }
            aux = kDownstreamCloseCancelAux;
        } else if ((type == IoEventType::UpstreamConnect || type == IoEventType::UpstreamSend) &&
                   UpstreamFlight::tagged(aux)) {
            u8 role = 0;
            if (!conns || conn_id >= max_conns || !UpstreamFlight::decode(aux, &role) ||
                (cqe->flags & (IORING_CQE_F_MORE | IORING_CQE_F_BUFFER)) != 0) {
                protocol_failure();
                break;
            }
            const auto sequence = aux & UpstreamFlight::kMax;
            const bool send = type == IoEventType::UpstreamSend;
            const auto& conn = conns[conn_id];
            const auto& flight = send ? conn.send_flight : conn.connect_flight;
            if (!flight.owns(sequence, role)) {
                ++head;
                continue;
            }
            event.upstream_send_ticket = send;
            event.upstream_generation = sequence;
            upstream_episode = send ? conn.send_flight_episode : conn.connect_flight_episode;
            aux = role;
        } else if (type == IoEventType::UpstreamRecv && UpstreamFlight::recv_tagged(aux)) {
            if (!conns || conn_id >= max_conns) {
                protocol_failure();
                break;
            }
            const auto sequence = aux & UpstreamFlight::kMax;
            const auto role = UpstreamFlight::recv_role(aux);
            auto& conn = conns[conn_id];
            if (!sequence) {
                protocol_failure();
                break;
            }
            event.upstream_recv_ticket = true;
            event.upstream_generation = sequence;
            upstream_episode = conn.recv_flight_episode;
            event.aux = role;
            aux = role;
        } else if (io_event_uses_upstream_episode(type)) {
            decode_user_data(cqe->user_data, conn_id, type, aux, upstream_episode);
        }

        // A raw legacy CQE cannot authenticate a connection operation, even
        // on a fresh slot whose sequence counter has never advanced. Filter
        // before any copy, terminal-window update or partial-send continuation.
        if (mode == HarvestMode::Owned && conn_id != kCancelConnId) {
            const bool missing =
                (type == IoEventType::Recv && !event.non_upstream_generation &&
                 !event.pause_generation) ||
                (type == IoEventType::Send && !(aux & kNonUpstreamSendGenerationMask)) ||
                ((type == IoEventType::UpstreamConnect || type == IoEventType::UpstreamSend ||
                  type == IoEventType::UpstreamRecv) &&
                 !event.upstream_generation && !event.pause_generation);
            if (missing) {
                if (cqe->flags & IORING_CQE_F_BUFFER) {
                    decltype(IoEvent::buf_id) id = 0;
                    if ((type != IoEventType::Recv && type != IoEventType::UpstreamRecv) ||
                        !range_int{shift_right_bits<IORING_CQE_BUFFER_SHIFT>(cqe->flags)}.to(&id) ||
                        !provided_buffer_id_valid(id)) {
                        protocol_failure();
                        break;
                    }
                    const SelectedBuffer discarded(*this, id);
                }
                ++head;
                continue;
            }
        }

        // Fence the copy itself, including direct receives. Terminal harvest
        // closes the copy window even before the batch reaches dispatch.
        if (type == IoEventType::UpstreamRecv && !event.pause_generation && conns &&
            conn_id < max_conns &&
            (event.upstream_recv_ticket || conns[conn_id].recv_flight.generation())) {
            auto& conn = conns[conn_id];
            if (!event.upstream_recv_ticket ||
                !conn.recv_flight.owns(event.upstream_generation, event.aux) ||
                (aux == 0 && conn.recv_terminal_harvested)) {
                if (cqe->flags & IORING_CQE_F_BUFFER) {
                    decltype(IoEvent::buf_id) id = 0;
                    if (!range_int{shift_right_bits<IORING_CQE_BUFFER_SHIFT>(cqe->flags)}.to(&id))
                        RUT_TRAP("invalid buffer id");
                    const SelectedBuffer discarded(*this, id);
                }
                ++head;
                continue;
            }
            if (aux && (cqe->flags & (IORING_CQE_F_MORE | IORING_CQE_F_BUFFER))) {
                protocol_failure();
                break;
            }
            if (!aux && !(cqe->flags & IORING_CQE_F_MORE)) {
                // A retry must not invalidate earlier fragments in this batch.
                if (cqe->res == -ENOBUFS && !(cqe->flags & IORING_CQE_F_BUFFER)) {
                    bool prior_fragment = false;
                    for (::safecpp::range_int<0> i; i < range_int{count}.value(); ++i)
                        prior_fragment |=
                            events[i.index()].conn_id == conn_id &&
                            events[i.index()].upstream_recv_ticket && events[i.index()].more &&
                            events[i.index()].upstream_generation == event.upstream_generation;
                    if (prior_fragment) break;
                }
                conn.recv_terminal_harvested = true;
            }
        }

        // Dispatch an already completed downstream send before copying
        // or publishing a later receive for that same connection. A sequential
        // client can receive the response and submit its next request before
        // userspace dispatches the send CQE; eager copying must not turn that
        // request into a pipelined successor of the still-live old request.
        // The same boundary keeps a following FIN out of the old completed-body
        // deadline batch. Tagged sends with an active deadline retain whole-batch
        // arbitration; only BodyComplete no longer has an expiry to arbitrate.
        // Prebuilt header/retirement rendezvous already owns late receive
        // bytes explicitly and must retain its existing whole-batch settlement.
        if (type == IoEventType::Recv && aux == 0 &&
            (conns == nullptr || conn_id >= max_conns ||
             conns[conn_id].http1_prebuilt_disposition == Http1RequestBufferDisposition::None)) {
            bool prior_send = false;
            checked_index_range<UINT32_MAX> prior_slots;
            if (!checked_index_range<UINT32_MAX>::try_make(count.value(), &prior_slots))
                RUT_TRAP("io_uring event count invariant violated");
            for (const auto slot : prior_slots) {
                const auto& prior = events[slot.index()];
                prior_send |= prior.conn_id == conn_id && prior.type == IoEventType::Send &&
                              (prior.non_upstream_generation == 0 ||
                               (conns != nullptr && conn_id < max_conns &&
                                (conns[conn_id].response_read_deadline_state ==
                                     ResponseReadDeadlineState::None ||
                                 conns[conn_id].response_read_deadline_state ==
                                     ResponseReadDeadlineState::BodyComplete)));
            }
            if (prior_send) break;
        }

        if (conn_id == kBackgroundTimerWakeId) {
            background_timer_poll_armed = false;
            range_int<0, INT32_MAX + 1LL> res;
            if (res.try_set(cqe->res) && (res.to_u64() & range_constant<POLLIN>().to_u64()) != 0) {
                drain_background_timer_eventfd(background_timer_wake_fd);
            } else {
                protocol_failure();
            }
            ++head;
            continue;
        }

        // Cancel CQEs — silently consume, don't emit event
        if (conn_id == kCancelConnId) {
            ++head;
            continue;
        }

        // A timeout/cancel completion never owns a provided buffer and is
        // never multishot. Reject malformed flags before any generic recv
        // handling can inspect, copy, or return a selected buffer.
        if ((type == IoEventType::ResponseReadTimer || type == IoEventType::HandlerTimer) &&
            (cqe->flags & (IORING_CQE_F_BUFFER | IORING_CQE_F_MORE)) != 0) {
            protocol_failure();
            break;
        }

        const bool downstream_recv_target = type == IoEventType::Recv && aux == 0;
        const bool downstream_recv_close_cancel =
            type == IoEventType::Recv && aux == kDownstreamCloseCancelAux;
        const bool downstream_recv_pause_cancel =
            type == IoEventType::Recv && aux == kPauseCancelAux;
        if (type == IoEventType::Recv && !downstream_recv_target && !downstream_recv_close_cancel &&
            !downstream_recv_pause_cancel) {
            protocol_failure();
            break;
        }
        // The close cancel's own CQE can report a positive cancellation count,
        // but it never owns a selected buffer or F_MORE.  Only the aux-0 recv
        // target can expose future payload and participate in the barrier.
        if (downstream_recv_close_cancel &&
            (cqe->flags & (IORING_CQE_F_BUFFER | IORING_CQE_F_MORE)) != 0) {
            protocol_failure();
            break;
        }
        if (downstream_recv_pause_cancel &&
            (cqe->flags & (IORING_CQE_F_BUFFER | IORING_CQE_F_MORE)) != 0) {
            protocol_failure();
            break;
        }
        const bool positive_downstream_recv = downstream_recv_target && cqe->res > 0;
        if (downstream_recv_target && cqe->res <= 0 && (cqe->flags & IORING_CQE_F_BUFFER) != 0) {
            protocol_failure();
            break;
        }
        u32 quarantined_tail = 0;
        const i32 quarantined_window =
            downstream_recv_target ? terminal_window_lookup(cqe->user_data, &quarantined_tail) : -1;
        if (quarantined_window == -2) {
            protocol_failure();
            break;
        }
        if (positive_downstream_recv && !valid_positive_downstream_buffer(*cqe)) {
            protocol_failure();
            break;
        }
        bool positive_downstream_already_seen = false;
        if (positive_downstream_recv) {
            checked_index_range<kMaxEventsPerWait> token_slots;
            if (!checked_index_range<kMaxEventsPerWait>::try_make(
                    positive_downstream_token_count.value(), &token_slots))
                RUT_TRAP("io_uring positive downstream token count invariant violated");
            for (const auto slot : token_slots)
                positive_downstream_already_seen |=
                    slot.at(positive_downstream_tokens) == cqe->user_data;
            if (positive_downstream_already_seen) {
                deferred_downstream_recv = {cqe->user_data,
                                            head.value,
                                            quarantined_window >= 0 ? quarantined_tail : end.value,
                                            true,
                                            quarantined_window >= 0};
                break;
            }
        }
        // A retired target can arrive inside the frozen tail or after re-arm.
        // Return its selected buffer exactly once without copying into the new owner.
        if (downstream_recv_target &&
            (quarantined_window >= 0 ||
             (conns && conn_id < max_conns &&
              (event.non_upstream_generation != conns[conn_id].recv_generation ||
               (conns[conn_id].recv_generation != 0 && !conns[conn_id].recv_armed))))) {
            if (positive_downstream_recv) {
                const u16 buf_id =
                    bounded_remainder<65536>(shift_right_bits<IORING_CQE_BUFFER_SHIFT>(cqe->flags))
                        .to<u16>();
                const SelectedBuffer discarded(*this, buf_id);
            }
            if (deferred_downstream_recv.active) deferred_downstream_recv = {};
            ++head;
            continue;
        }

        if (positive_downstream_recv) {
            range_int<0, kMaxEventsPerWait> token_slot;
            if (!token_slot.try_set(positive_downstream_token_count.value())) {
                protocol_failure();
                break;
            }
            token_slot.at(positive_downstream_tokens) = cqe->user_data;
            positive_downstream_token_count = token_slot + range_constant<1>();
        }
        if (deferred_downstream_recv.active) deferred_downstream_recv = {};

        // --- #3: Timer tick handling ---
        if (conn_id == kTimerConnId && type == IoEventType::Timeout) {
            timer_read_armed = false;
            if (cqe->res == range_constant<sizeof(timer_ticks_buf)>().value()) {
                // Clamp tick count to avoid i32 overflow after long stalls
                decltype(event.result) ticks =
                    (timer_ticks_buf > 0x7FFFFFFF)
                        ? 0x7FFFFFFF
                        : bounded_remainder<0x80000000ULL>(timer_ticks_buf).to<int>();
                event.conn_id = 0;
                event.type = IoEventType::Timeout;
                event.result = ticks;
                event.buf_id = 0;
                event.has_buf = 0;
                event.more = 0;
                event.aux = 0;
                event.upstream_episode = 0;
                count = next_count;
            }
            // Re-submit read on timerfd for next tick
            submit_timer_read();
            ++head;
            continue;
        }

        // --- #4: Provided buffer handling ---
        // MUST return the buffer to the ring regardless of result or conn_id validity,
        // otherwise the provided buffer ring drains and recv stalls.
        if (cqe->flags & IORING_CQE_F_BUFFER) {
            decltype(IoEvent::buf_id) id = 0;
            if (!range_int{shift_right_bits<IORING_CQE_BUFFER_SHIFT>(cqe->flags)}.to(&id))
                RUT_TRAP("invalid buffer id");
            const SelectedBuffer selected(*this, id);

            // Append data into the appropriate recv buffer only on success + valid conn.
            // UpstreamRecv → upstream_recv_buf; Recv → recv_buf.
            // Buffer is NOT reset here — callback resets when it consumes data.
            i32 buf_result = cqe->res;
            bool lossy_selected_payload = false;
            bool stale_upstream = false;
            bool deadline_active = false;
            bool deadline_owner = false;
            if (type == IoEventType::UpstreamRecv && conns != nullptr && conn_id < max_conns) {
                const auto& conn = conns[conn_id];
                deadline_active =
                    (conn.response_read_deadline_state == ResponseReadDeadlineState::Armed ||
                     conn.response_read_deadline_state ==
                         ResponseReadDeadlineState::BodyComplete) &&
                    conn.response_read_deadline_owner_generation != 0 &&
                    conn.response_read_deadline_owner_generation ==
                        conn.response_read_deadline_generation;
            }
            if (io_event_is_upstream(type)) {
                stale_upstream = conns == nullptr || conn_id >= max_conns ||
                                 upstream_episode == 0 ||
                                 upstream_episode != conns[conn_id].upstream_episode;
                if (!stale_upstream && type == IoEventType::UpstreamRecv) {
                    const auto& conn = conns[conn_id];
                    deadline_owner =
                        (conn.response_read_deadline_state == ResponseReadDeadlineState::Armed ||
                         conn.response_read_deadline_state ==
                             ResponseReadDeadlineState::BodyComplete) &&
                        conn.response_read_deadline_upstream_episode == upstream_episode &&
                        conn.response_read_deadline_owner_generation != 0 &&
                        conn.response_read_deadline_owner_generation ==
                            conn.response_read_deadline_generation;
                    // Episode equality alone is not ownership: a forged or
                    // duplicate aux-0 CQE must not mutate the live recv buffer,
                    // and a closed successor's target must drain accounting
                    // without copying bytes into reset storage.
                    stale_upstream =
                        aux != 0 || conn.fd < 0 ||
                        (!conn.upstream_recv_armed && !conn.upstream_recv_cancel_inflight);
                }
            }
            const bool valid_payload = selected.contains(cqe->res);
            const bool stale_downstream =
                type == IoEventType::Recv &&
                (conns == nullptr || conn_id >= max_conns || conns[conn_id].fd < 0);
            if (cqe->res > 0 && conn_id < max_conns && !stale_upstream && !stale_downstream &&
                valid_payload) {
                const i64 nbytes = cqe->res;
                // TLS client connections receive ciphertext: land it in
                // tls_in_buf so the event-loop TLS layer can decrypt into
                // recv_buf (plaintext). Upstream + plaintext use their buffers.
                auto& target_buf = (type == IoEventType::UpstreamRecv)
                                       ? conns[conn_id].upstream_recv_buf
                                   : conns[conn_id].tls_active ? conns[conn_id].tls_in_buf
                                                               : conns[conn_id].recv_buf;
                const i64 avail = target_buf.write_avail();
                auto& conn = conns[conn_id];
                const bool buffered_overflow =
                    deadline_owner && response_pool != nullptr &&
                    forward_response_buffering_uses_content_length_machinery(
                        conn.response_read_deadline_buffering) &&
                    (conn.response_body_tail.size != 0 || nbytes > avail);
                bool deadline_copy_eligible =
                    type == IoEventType::UpstreamRecv && deadline_owner &&
                    (nbytes <= avail || buffered_overflow) &&
                    ((last_read_owner_valid && last_read_owner_head.distance_to(head.value) == 1 &&
                      cqe->user_data == last_read_owner_token) ||
                     response_deadline_copy_owner(conn, upstream_episode, aux));
                const i64 copy_begin =
                    deadline_owner ? conn.buffered_response_len() : target_buf.len();
                i64 prefix_copy = 0;
                if (deadline_copy_eligible && buffered_overflow) {
                    // Keep the receive buffer's contiguous prefix visible to the
                    // header parser. Reserve the overflow first so a failed
                    // allocation leaves both buffers and the witness unchanged.
                    prefix_copy =
                        conn.response_body_tail.size == 0 ? (nbytes < avail ? nbytes : avail) : 0;
                    deadline_copy_eligible = prefix_copy == nbytes ||
                                             selected.append_overflow(conn, prefix_copy, nbytes);
                    if (deadline_copy_eligible && prefix_copy != 0) {
                        selected.copy_prefix(target_buf.write_ptr(), prefix_copy);
                        target_buf.commit(prefix_copy);
                    }
                }
                // A matching explicit-deadline owner never enters the legacy
                // partial-copy path.  Its provided-buffer payload is one
                // indivisible witness: exact and fully eligible, or zero bytes.
                const i64 to_copy = deadline_owner ? (deadline_copy_eligible ? nbytes : 0)
                                                   : (nbytes < avail ? nbytes : avail);
                if (to_copy > 0 && !buffered_overflow) {
                    selected.copy_prefix(target_buf.write_ptr(), to_copy);
                    target_buf.commit(to_copy);
                }
                // Adjacent fragments only append bytes: dispatch has not run,
                // so their previously checked logical owner cannot change.
                // Do not reuse this proof across another CQE or a send phase.
                if (deadline_copy_eligible &&
                    conn.response_read_deadline_state == ResponseReadDeadlineState::Armed &&
                    (conn.response_read_deadline_post_commit_phase ==
                         ResponseReadDeadlinePostCommitPhase::None ||
                     conn.response_read_deadline_post_commit_phase ==
                         ResponseReadDeadlinePostCommitPhase::Buffering)) {
                    last_read_owner_valid = true;
                    last_read_owner_token = cqe->user_data;
                    last_read_owner_head = head;
                }
                // Report actual bytes copied, not kernel bytes (may differ if buf full)
                buf_result = (to_copy < nbytes) ? -ENOBUFS : cqe->res;
                lossy_selected_payload = to_copy < nbytes;
                if (deadline_owner) {
                    event.copy_witness = deadline_copy_eligible && to_copy == nbytes
                                             ? IoEventCopyWitness::Full
                                             : IoEventCopyWitness::Invalid;
                    event.copy_deadline_generation =
                        conns[conn_id].response_read_deadline_generation;
                    event.copy_deadline_profile =
                        std::to_underlying(conns[conn_id].response_read_deadline_profile);
                    event.copy_deadline_method = conns[conn_id].response_read_deadline_method;
                    if (event.copy_witness == IoEventCopyWitness::Full) {
                        event.copy_begin = copy_begin;
                        event.copy_end = conn.buffered_response_len();
                    }
                }
            } else if (cqe->res > 0 && deadline_active) {
                event.copy_witness = IoEventCopyWitness::Invalid;
                event.copy_deadline_generation = conns[conn_id].response_read_deadline_generation;
                event.copy_deadline_profile =
                    std::to_underlying(conns[conn_id].response_read_deadline_profile);
                event.copy_deadline_method = conns[conn_id].response_read_deadline_method;
                if (!stale_upstream) buf_result = -ENOBUFS;
            } else if (cqe->res > 0 && !valid_payload) {
                buf_result = -ENOBUFS;
            }
            if (deadline_active && (stale_upstream || cqe->res == -ECANCELED || aux != 0)) {
                event.copy_witness = IoEventCopyWitness::Invalid;
                event.copy_deadline_generation = conns[conn_id].response_read_deadline_generation;
                event.copy_deadline_profile =
                    std::to_underlying(conns[conn_id].response_read_deadline_profile);
                event.copy_deadline_method = conns[conn_id].response_read_deadline_method;
            }

            // The selection returns to its ring on scope exit, before dispatch.
            event.conn_id = conn_id;
            event.type = type;
            event.result = buf_result;
            // Selected-buffer payloads are copied before dispatch.  If a
            // bounded chunked request loses this CQE's tail, an earlier
            // positive CQE in the same wait batch must not parse/forward the
            // now-incomplete cumulative buffer.
            if (type == IoEventType::Recv && aux == 0 && lossy_selected_payload &&
                conns != nullptr && conn_id < max_conns)
                conns[conn_id].req_body_lossy_batch = true;
            event.buf_id = 0;
            event.has_buf = 0;
            event.more = (cqe->flags & IORING_CQE_F_MORE) ? 1 : 0;
            event.aux = bounded_remainder<256>(aux).to<decltype(event.aux)>();  // 0 for recv data
            event.upstream_episode = upstream_episode;
            ++head;
            count = next_count;
            if (downstream_recv_target && (cqe->flags & IORING_CQE_F_MORE) == 0 &&
                !add_terminal_window(cqe->user_data, end.value))
                break;
            continue;
        }

        // --- #4b: Direct recv handling (bulk-buffer one-shot upstream recv) ---
        // Complete-buffered body recvs have a separate immutable target owner:
        // Connection::reset() may already have cleared the logical Buffering
        // phase when close deferred this slot for the outstanding kernel write.
        if (type == IoEventType::UpstreamRecv && aux == 0 && conns != nullptr &&
            conn_id < max_conns && conns[conn_id].chain_direct_recv_owner.active &&
            upstream_episode == conns[conn_id].chain_direct_recv_owner.episode) {
            Connection& conn = conns[conn_id];
            const ChainDirectRecvOwner target = conn.chain_direct_recv_owner;
            const bool more = (cqe->flags & IORING_CQE_F_MORE) != 0;
            if (more || (cqe->flags & IORING_CQE_F_BUFFER) != 0) {
                protocol_failure();
                break;
            }
            if (cqe->res > 0) {
                const i64 nbytes = cqe->res;
                if (nbytes > target.dst.len() || response_pool == nullptr ||
                    !conn.response_body_tail.record_direct_write(
                        target.dst.data(), nbytes, *response_pool)) {
                    protocol_failure();
                    break;
                }
            }

            const bool stale_target =
                conn.fd < 0 || conn.upstream_fd < 0 || !conn.upstream_recv_armed ||
                target.episode != conn.upstream_episode ||
                !direct_body_recv_commit_phase(
                    conn.response_read_deadline_buffering,
                    conn.response_read_deadline_post_commit_phase,
                    conn.response_read_deadline_post_commit_terminal_pending,
                    conn.response_read_deadline_post_commit_close_after_drain) ||
                conn.response_read_deadline_post_commit_episode != target.episode;
            const i64 declared = conn.response_read_deadline_post_commit_declared_body;
            const i64 received = conn.response_read_deadline_post_commit_origin_received;
            const bool logical_commit =
                !stale_target &&
                ResponseBodyChain::direct_receive_fits_body(received, declared, cqe->res) &&
                conn.response_body_tail.tail && response_pool != nullptr &&
                target.dst.data() == conn.response_body_tail.write_ptr(*response_pool);
            const bool deadline_active =
                (conn.response_read_deadline_state == ResponseReadDeadlineState::Armed ||
                 conn.response_read_deadline_state == ResponseReadDeadlineState::BodyComplete) &&
                conn.response_read_deadline_owner_generation != 0 &&
                conn.response_read_deadline_owner_generation ==
                    conn.response_read_deadline_generation;
            const bool deadline_owner =
                deadline_active && conn.response_read_deadline_upstream_episode == target.episode;
            const bool deadline_copy_eligible =
                deadline_owner &&
                ((last_read_owner_valid && last_read_owner_head.distance_to(head.value) == 1 &&
                  cqe->user_data == last_read_owner_token) ||
                 response_deadline_copy_owner(conn, target.episode, aux));
            const i64 copy_begin = logical_commit ? conn.buffered_response_len() : 0;
            const bool committed = logical_commit && conn.response_body_tail.commit(cqe->res);
            auto direct_result = range_int{cqe->res};
            if (logical_commit && !committed) direct_result = range_constant<-EOVERFLOW>();
            if (committed) {
                event.copy_witness =
                    deadline_copy_eligible ? IoEventCopyWitness::Full : IoEventCopyWitness::Invalid;
                event.copy_deadline_generation = conn.response_read_deadline_generation;
                event.copy_deadline_profile = u8(conn.response_read_deadline_profile);
                event.copy_deadline_method = conn.response_read_deadline_method;
                if (event.copy_witness == IoEventCopyWitness::Full) {
                    event.copy_begin = copy_begin;
                    event.copy_end = conn.buffered_response_len();
                }
            } else if (cqe->res > 0 && deadline_active) {
                event.copy_witness = IoEventCopyWitness::Invalid;
                event.copy_deadline_generation = conn.response_read_deadline_generation;
                event.copy_deadline_profile = u8(conn.response_read_deadline_profile);
                event.copy_deadline_method = conn.response_read_deadline_method;
            }

            // A canceled bounded target can complete with bytes already written
            // into reserved capacity. They are custody-only after the terminal
            // release was frozen, just like a natural canceled receive target.
            if (cqe->res > 0 && conn.response_read_deadline_post_commit_terminal_pending &&
                conn.upstream_recv_cancel_inflight && conn.upstream_recv_terminal_stale) {
                direct_result = range_constant<-ECANCELED>();
                event.copy_witness = IoEventCopyWitness::None;
            }
            conn.chain_direct_recv_owner = {};
            conn.upstream_recv_direct_armed = false;
            event.conn_id = conn_id;
            event.type = type;
            event.result = direct_result.to<decltype(event.result)>();
            event.buf_id = 0;
            event.has_buf = 0;
            event.more = 0;
            event.aux = bounded_remainder<256>(aux).to<decltype(event.aux)>();
            event.upstream_episode = upstream_episode;
            ++head;
            count = next_count;
            continue;
        }

        // A direct recv (add_recv_upstream_direct) owns no provided buffer, so
        // its CQE never carries IORING_CQE_F_BUFFER — the kernel already wrote
        // the bytes straight into the destination captured at arm time. Only a
        // connection that actually armed one is treated as owning this CQE
        // (upstream_recv_direct_armed); every other UpstreamRecv without a
        // selected buffer (cancels, errors, stale episodes) falls through to
        // the default handling below unchanged.
        //
        // Ownership: the destination is pinned until this exact terminal CQE
        // is consumed (see add_recv_upstream_direct's contract) — clearing
        // upstream_recv_direct_armed here, unconditionally, is what lets the
        // event loop's rebinding sites (upgrade_upstream_recv_to_bulk,
        // release_upstream_relay_slice, take_relay_recv_buffer) safely reuse
        // that buffer once dispatch observes this event.
        if (type == IoEventType::UpstreamRecv && aux == 0 && conns != nullptr &&
            conn_id < max_conns && conns[conn_id].upstream_recv_direct_armed &&
            !conns[conn_id].chain_direct_recv_owner.active) {
            Connection& conn = conns[conn_id];
            conn.upstream_recv_direct_armed = false;

            // Mirrors the #4 provided-buffer branch's staleness/deadline
            // accounting exactly (same fields, same formulas) minus the copy:
            // the bytes are already resident, and a direct recv's SQE length
            // is always write_avail() at arm time, so a non-stale positive
            // completion is always a full, exact commit — no partial-copy or
            // buffered-overflow case is possible.
            const bool deadline_active =
                (conn.response_read_deadline_state == ResponseReadDeadlineState::Armed ||
                 conn.response_read_deadline_state == ResponseReadDeadlineState::BodyComplete) &&
                conn.response_read_deadline_owner_generation != 0 &&
                conn.response_read_deadline_owner_generation ==
                    conn.response_read_deadline_generation;
            bool stale_direct = upstream_episode == 0 || upstream_episode != conn.upstream_episode;
            bool deadline_owner = false;
            if (!stale_direct) {
                deadline_owner =
                    (conn.response_read_deadline_state == ResponseReadDeadlineState::Armed ||
                     conn.response_read_deadline_state ==
                         ResponseReadDeadlineState::BodyComplete) &&
                    conn.response_read_deadline_upstream_episode == upstream_episode &&
                    conn.response_read_deadline_owner_generation != 0 &&
                    conn.response_read_deadline_owner_generation ==
                        conn.response_read_deadline_generation;
                stale_direct = aux != 0 ||
                               (conn.fd < 0 && !(conn.is_health_probe && conn.upstream_fd >= 0)) ||
                               (!conn.upstream_recv_armed && !conn.upstream_recv_cancel_inflight);
            }

            // Same eligibility formula as #4's deadline_copy_eligible, minus the
            // buffer-size/overflow terms that never apply to a direct recv (its
            // SQE length is always <= write_avail() at arm time, enforced below).
            const bool deadline_copy_eligible =
                deadline_owner &&
                ((last_read_owner_valid && last_read_owner_head.distance_to(head.value) == 1 &&
                  cqe->user_data == last_read_owner_token) ||
                 response_deadline_copy_owner(conn, upstream_episode, aux));

            i32 direct_result = cqe->res;
            if (cqe->res > 0 && !stale_direct) {
                const auto nbytes = range_int{cqe->res}.max(range_constant<0>()).to<unsigned>();
                const i64 target_avail = conn.upstream_recv_buf.write_avail();
                if (range_int{nbytes}.value() > target_avail) {
                    // A direct recv's destination length was set from write_avail()
                    // at arm time and is pinned until this CQE; the kernel can never
                    // legitimately report more bytes than it was asked to read.
                    protocol_failure();
                    break;
                }
                const i64 copy_begin =
                    deadline_owner ? conn.buffered_response_len() : conn.upstream_recv_buf.len();
                conn.upstream_recv_buf.commit(nbytes);
                direct_result = cqe->res;
                if (deadline_owner) {
                    event.copy_witness = deadline_copy_eligible ? IoEventCopyWitness::Full
                                                                : IoEventCopyWitness::Invalid;
                    event.copy_deadline_generation = conn.response_read_deadline_generation;
                    event.copy_deadline_profile =
                        std::to_underlying(conn.response_read_deadline_profile);
                    event.copy_deadline_method = conn.response_read_deadline_method;
                    if (event.copy_witness == IoEventCopyWitness::Full) {
                        event.copy_begin = copy_begin;
                        event.copy_end = conn.buffered_response_len();
                    }
                }
                // Adjacent fragments only append bytes: dispatch has not run, so
                // their previously checked logical owner cannot change. Do not
                // reuse this proof across another CQE or a send phase.
                if (deadline_copy_eligible &&
                    conn.response_read_deadline_state == ResponseReadDeadlineState::Armed &&
                    (conn.response_read_deadline_post_commit_phase ==
                         ResponseReadDeadlinePostCommitPhase::None ||
                     conn.response_read_deadline_post_commit_phase ==
                         ResponseReadDeadlinePostCommitPhase::Buffering)) {
                    last_read_owner_valid = true;
                    last_read_owner_token = cqe->user_data;
                    last_read_owner_head = head;
                }
            } else if (cqe->res > 0 && deadline_active) {
                event.copy_witness = IoEventCopyWitness::Invalid;
                event.copy_deadline_generation = conn.response_read_deadline_generation;
                event.copy_deadline_profile = u8(conn.response_read_deadline_profile);
                event.copy_deadline_method = conn.response_read_deadline_method;
            }
            if (deadline_active && (stale_direct || cqe->res == -ECANCELED || aux != 0)) {
                event.copy_witness = IoEventCopyWitness::Invalid;
                event.copy_deadline_generation = conn.response_read_deadline_generation;
                event.copy_deadline_profile = u8(conn.response_read_deadline_profile);
                event.copy_deadline_method = conn.response_read_deadline_method;
            }

            event.conn_id = conn_id;
            event.type = type;
            event.result = direct_result;
            event.buf_id = 0;
            event.has_buf = 0;
            event.more = 0;  // direct recv is always one-shot
            event.aux = bounded_remainder<256>(aux).to<decltype(event.aux)>();
            event.upstream_episode = upstream_episode;
            ++head;
            count = next_count;
            continue;
        }

        // Kernel ring exhaustion has consumed no response bytes. Replace the
        // completed multishot recv under its existing logical owner, just as
        // partial sends below retain their owner until completion. Selected-
        // buffer copy failures already took the branch above and never retry.
        if (type == IoEventType::UpstreamRecv && cqe->res == -ENOBUFS &&
            (cqe->flags & IORING_CQE_F_MORE) == 0 && conns != nullptr && conn_id < max_conns &&
            forward_response_buffering_uses_content_length_machinery(
                conns[conn_id].response_read_deadline_buffering) &&
            response_deadline_copy_owner(conns[conn_id], upstream_episode, aux) &&
            (!event.upstream_generation || conns[conn_id].recv_flight.replacement()) &&
            add_first_response_recv(conns[conn_id].upstream_fd,
                                    conn_id,
                                    upstream_episode,
                                    /*separate_body_ring=*/true,
                                    /*one_shot=*/true,
                                    conns[conn_id].recv_flight.replacement())) {
            if (event.upstream_generation) {
                auto& conn = conns[conn_id];
                if (!conn.recv_flight.advance_target(event.upstream_generation))
                    RUT_TRAP("invalid receive replacement");
                conn.recv_terminal_harvested = false;
            }
            ++head;
            continue;
        }

        // --- Send completion: enforce full-send proactor semantics ---
        // If IORING_OP_SEND returned partial, re-submit the remainder.
        // Only emit completion when all bytes sent (or error).
        // A downstream token authenticates the SendState whose byte counters
        // the proactor is about to mutate. Stale/cancel tokens and multishot
        // records reach the default emitter unchanged for dispatch to handle.
        const bool downstream_send_proactor =
            type == IoEventType::Send && conn_id < connection_capacity &&
            matches_downstream_send_target(send_state.entries[conn_id].generation, aux, cqe->flags);
        if (downstream_send_proactor ||
            (type == IoEventType::UpstreamSend && aux == 0 && conn_id < connection_capacity)) {
            auto& ss = (type == IoEventType::UpstreamSend) ? upstream_send_state.entries[conn_id]
                                                           : send_state.entries[conn_id];
            if (type == IoEventType::UpstreamSend) {
                // Consume each SQE once, before applying its byte count. Only a
                // successful continuation installs another ticket.
                if (ss.generation != event.upstream_generation ||
                    (conns && conn_id < max_conns &&
                     conns[conn_id].send_flight.generation() != ss.generation)) {
                    ++head;
                    continue;
                }
                ss.generation = 0;
            }
            const bool live_upstream_send_owned =
                type != IoEventType::UpstreamSend ||
                (valid_upstream_episode(upstream_episode) &&
                 ss.upstream_episode == upstream_episode &&
                 (conns == nullptr ||
                  (conn_id < max_conns &&
                   (conns[conn_id].fd >= 0 ||
                    (conns[conn_id].is_health_probe && conns[conn_id].upstream_fd >= 0)) &&
                   conns[conn_id].upstream_episode == upstream_episode &&
                   conns[conn_id].upstream_send_armed &&
                   (!event.upstream_generation ||
                    (conns[conn_id].upstream_fd == ss.fd &&
                     !conns[conn_id].upstream_retirement_active &&
                     !(conns[conn_id].upstream_close_target_owned & kUpstreamOpSend))))));
            if (!live_upstream_send_owned) {
                // This CQE belongs to a previous upstream episode (or is
                // malformed). Never apply its byte count to the state now
                // installed for this connection ID and never resubmit it.
                // Emit a tagged terminal event so the common async pending-op
                // accounting can retire the old operation.
                if (cqe->res > 0 && ss.remaining > 0) {
                    event.conn_id = conn_id;
                    event.type = type;
                    event.result = -ESTALE;
                    event.buf_id = 0;
                    event.has_buf = 0;
                    event.more = 0;
                    event.aux = bounded_remainder<256>(aux).to<decltype(event.aux)>();
                    event.upstream_episode = upstream_episode;
                    event.non_upstream_generation = type == IoEventType::Send ? ss.generation : 0;
                    ++head;
                    count = next_count;
                    continue;
                }
            }
            if (type == IoEventType::Send && ss.file_fd >= 0) {
                // File-backed send: this CQE is POLLOUT readiness (a mask) or
                // a poll error, never a byte count. ss.remaining can already
                // be 0 here — add_send_file's sendfile(2) call wrote the
                // whole length synchronously (a closing chunk, or a
                // keep-alive one with a synchronous completion the caller
                // declined) and still queued this POLL_ADD (e.g. no
                // IORING_NOP_INJECT_RESULT to complete a closing chunk
                // through instead). This CQE is then just cleanup for an SQE
                // that was never really waiting on more bytes: own it here
                // rather than falling through to the generic byte-count path
                // below, which would misreport the poll mask as the send
                // result.
                i32 result = cqe->res < 0 ? cqe->res : 0;
                // Unlike IORING_OP_SEND, sendfile(2) below names the socket by
                // number, and no kernel reference keeps that number ours: a
                // POLLOUT that became ready before close_conn's cancel still
                // lands here after the fd was closed, and the number may by
                // now belong to another connection. Continue only while this
                // connection still owns the exact descriptor; its slot cannot
                // be reused before this terminal CQE (pending_ops holds it).
                if (result == 0 && ss.remaining > 0 &&
                    (conns == nullptr || conn_id >= max_conns || conns[conn_id].fd < 0 ||
                     conns[conn_id].fd != ss.fd))
                    result = -ECANCELED;
                if (result == 0 && ss.remaining > 0) {
                    off_t pos;
                    const auto file_position = range_int(ss.file_base) + range_int(ss.offset);
                    if (!file_position.try_to_signed(&pos)) {
                        result = -EOVERFLOW;
                    } else {
                        const ssize_t n = ::sendfile(ss.fd, ss.file_fd, &pos, ss.remaining);
                        if (n > 0) {
                            range_int<1, __int128_t{UINT32_MAX} + 1> completed;
                            if (!completed.try_set(n) ||
                                !advance_send_bytes(&ss.offset, &ss.remaining, completed.to<u32>()))
                                result = -EOVERFLOW;
                        } else if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK) {
                            result = Error::from_errno(Error::Source::Socket).negative_result();
                        }
                    }
                }
                if (result == 0 && ss.remaining > 0) {
                    io_uring_sqe* sqe = get_sqe_flushing();
                    if (sqe) {
                        memset(sqe, 0, sizeof(*sqe));
                        sqe->opcode = IORING_OP_POLL_ADD;
                        sqe->fd = ss.fd;
                        sqe->poll32_events = POLLOUT;
                        sqe->user_data = encode_user_data(conn_id, type, ss.generation);
                        publish_sqe();
                        ++head;
                        continue;  // don't emit event yet
                    }
                    result = -ENOSPC;  // SQ full: fail rather than stall
                }
                if (result == 0 && ss.shutdown_when_done) ::shutdown(ss.fd, SHUT_WR);
                ss.remaining = 0;
                ss.file_fd = -1;
                ss.shutdown_when_done = false;
                event.conn_id = conn_id;
                event.type = type;
                event.result = result < 0 ? result : signed_completion_word(range_int{ss.offset});
                event.buf_id = 0;
                event.has_buf = 0;
                event.more = 0;
                event.aux = 0;
                event.upstream_episode = upstream_episode;
                event.non_upstream_generation = ss.generation;
                ++head;
                count = next_count;
                continue;
            }
            // A partial completion can arrive after close. Never issue a
            // continuation on a descriptor that no longer belongs to this slot.
            if (downstream_send_proactor && ss.generation != 0 && conns && conn_id < max_conns &&
                conns[conn_id].response_read_deadline_send_close_generation == ss.generation)
                ss.remaining = 0;
            if (cqe->res > 0 && ss.remaining > 0) {
                auto nw = range_int{cqe->res}.max(range_constant<0>()).to<decltype(ss.remaining)>();
                u32 next_offset = ss.offset;
                u32 next_remaining = ss.remaining;
                if (!advance_send_bytes(&next_offset, &next_remaining, nw) ||
                    (ss.vector && !ss.vector->advance(nw))) {
                    // A completion may never claim bytes outside the submitted
                    // range.  Clear the state and emit one terminal failure;
                    // wrapping remaining would otherwise manufacture a complete
                    // fixed request upload (and can also address past src).
                    ss.remaining = 0;
                    event.conn_id = conn_id;
                    event.type = type;
                    event.result = -EOVERFLOW;
                    event.buf_id = 0;
                    event.has_buf = 0;
                    event.more = 0;
                    event.aux = 0;
                    event.upstream_episode = upstream_episode;
                    event.non_upstream_generation = type == IoEventType::Send ? ss.generation : 0;
                    ++head;
                    count = next_count;
                    continue;
                }
                ss.offset = next_offset;
                ss.remaining = next_remaining;
                if (type == IoEventType::UpstreamSend && conns && conn_id < max_conns) {
                    Connection& c = conns[conn_id];
                    if ((c.upstream_write_idle_armed || c.upstream_write_idle_expiry_pending) &&
                        c.upstream_write_idle_episode == upstream_episode &&
                        c.upstream_episode == upstream_episode && c.upstream_fd == ss.fd &&
                        c.recv_buf.data() == ss.src.data())
                        c.upstream_write_idle_progress_us = monotonic_us_i64();
                }
                if (ss.remaining > 0) {
                    // Partial — re-submit remaining bytes
                    io_uring_sqe* sqe = get_sqe_flushing();
                    if (sqe && event.upstream_generation != 0) {
                        auto& flight = conns[conn_id].send_flight;
                        if (flight.advance_target(event.upstream_generation))
                            ss.generation = flight.generation();
                        else
                            sqe = nullptr;
                    }
                    if (sqe) {
                        memset(sqe, 0, sizeof(*sqe));
                        sqe->opcode = ss.vector ? IORING_OP_SENDMSG : IORING_OP_SEND;
                        sqe->msg_flags = MSG_NOSIGNAL | ss.msg_flags;
                        sqe->fd = ss.fd;
                        const auto origin =
                            range_int{ss.offset}.min(range_constant<INT32_MAX - 1>());
                        sqe->addr = ss.vector
                                        ? reinterpret_cast<u64>(&ss.vector->message)
                                        : reinterpret_cast<u64>(ss.src.data() + origin.index());
                        sqe->len = ss.vector ? 1u : ss.remaining;
                        sqe->user_data =
                            type == IoEventType::UpstreamSend
                                ? (ss.generation
                                       ? encode_user_data(
                                             conn_id, type, UpstreamFlight::tag(ss.generation, 0))
                                       : encode_upstream_user_data(
                                             conn_id, type, ss.upstream_episode))
                                : encode_user_data(conn_id, type, ss.generation);
                        publish_sqe();
                        ++head;
                        continue;  // don't emit event yet
                    }
                    // SQ full — can't re-submit. Emit error to prevent deadlock.
                    ss.remaining = 0;
                    event.conn_id = conn_id;
                    event.type = type;
                    event.result = -ENOSPC;
                    event.buf_id = 0;
                    event.has_buf = 0;
                    event.more = 0;
                    event.aux = 0;
                    event.upstream_episode = upstream_episode;
                    event.non_upstream_generation = type == IoEventType::Send ? ss.generation : 0;
                    ++head;
                    count = next_count;
                    continue;
                }
                // All bytes sent — emit completion with total
                event.conn_id = conn_id;
                event.type = type;
                if (!range_int{ss.offset}.to(&event.result)) event.result = -EOVERFLOW;
                event.buf_id = 0;
                event.has_buf = 0;
                event.more = 0;
                event.aux = 0;
                event.upstream_episode = upstream_episode;
                event.non_upstream_generation = type == IoEventType::Send ? ss.generation : 0;
                ++head;
                count = next_count;
                continue;
            }
            // Error or no send_state — fall through to default emit
        }

        // --- Default: non-buffer events (Accept, Connect, error Send/Recv) ---
        event.conn_id = conn_id;
        event.type = type;
        event.result = cqe->res;
        if (type == IoEventType::HandlerTimer) {
            const auto generation = aux & kHandlerTimerMax;
            if (generation == 0 || !range_int{generation}.to(&event.result)) {
                protocol_failure();
                break;
            }
            aux = (aux & kHandlerTimerCancelBit) != 0 ? kHandlerTimerCancelAux : 0;
        }
        event.buf_id = 0;
        event.has_buf = 0;
        event.more = (cqe->flags & IORING_CQE_F_MORE) ? 1 : 0;
        // Forward the decoded aux so dispatch can recognize a pause cancel's own
        // completion (UpstreamRecv + kPauseCancelAux); 0 for every normal op.
        event.aux = (type == IoEventType::Send || type == IoEventType::ResponseReadTimer)
                        ? 0
                        : bounded_remainder<256>(aux).to<decltype(event.aux)>();
        event.upstream_episode = upstream_episode;
        if (type == IoEventType::Send || type == IoEventType::ResponseReadTimer)
            event.non_upstream_generation = aux;
        // Selected-buffer completions were handled above, so a recv -ENOBUFS
        // here is the kernel reporting an empty provided ring. The downstream
        // target (aux 0) is flagged too when the multishot ended (no F_MORE):
        // its request bytes are still in the socket, so the loop must re-arm it
        // rather than treat it as fatal.
        event.provided_ring_empty =
            cqe->res == -ENOBUFS &&
                    (type == IoEventType::UpstreamRecv || (type == IoEventType::Recv && aux == 0))
                ? 1
                : 0;
        if (type == IoEventType::UpstreamRecv && conns != nullptr && conn_id < max_conns &&
            conns[conn_id].response_read_deadline_state == ResponseReadDeadlineState::Armed &&
            conns[conn_id].response_read_deadline_owner_generation != 0 &&
            conns[conn_id].response_read_deadline_owner_generation ==
                conns[conn_id].response_read_deadline_generation &&
            (cqe->res > 0 || cqe->res == -ECANCELED || aux != 0)) {
            event.copy_witness = IoEventCopyWitness::Invalid;
            event.copy_deadline_generation = conns[conn_id].response_read_deadline_generation;
            event.copy_deadline_profile =
                std::to_underlying(conns[conn_id].response_read_deadline_profile);
            event.copy_deadline_method = conns[conn_id].response_read_deadline_method;
            if (cqe->res > 0 && upstream_episode == conns[conn_id].upstream_episode)
                event.result = -ENOBUFS;
        }

        ++head;
        count = next_count;
        if (downstream_recv_target && (cqe->flags & IORING_CQE_F_MORE) == 0 &&
            !add_terminal_window(cqe->user_data, end.value))
            break;
    }

    publish_cq_head(head);
    if (deferred_downstream_recv.active || downstream_recv_terminal_window_count != 0) {
        downstream_recv_progress_head = head.value;
        downstream_recv_progress_valid = true;
    } else {
        downstream_recv_progress_head = 0;
        downstream_recv_progress_valid = false;
    }
    return count.to<decltype(max_events)>();
}

// --- Shutdown ---

[[nodiscard]] bool IoUringBackend::drain_for_shutdown() {
    require_no_reader();
    // No SQPOLL and no other issuer. Discard the unpublished suffix instead
    // of submitting queued operations against already closed descriptors.
    pending = 0;
    if (!ring_attached || !needs_drain) return true;
    if (ring_fd < 0) RUT_TRAP("lost io_uring descriptor before shutdown drain");
    const auto submitted = __atomic_load_n(sq_head, __ATOMIC_ACQUIRE);
    __atomic_store_n(sq_tail, submitted, __ATOMIC_RELEASE);

    // Normal tokens always have an IoEventType in the low byte.
    constexpr CompletionUserData cancel_tag = UINT64_MAX;
    constexpr CompletionUserData drain_tag = UINT64_MAX - 1;
    auto* cancel = get_sqe();
    if (!cancel) RUT_TRAP("no SQ entry for shutdown cancellation");
    *cancel = {};
    cancel->opcode = IORING_OP_ASYNC_CANCEL;
    cancel->fd = -1;
    cancel->cancel_flags = IORING_ASYNC_CANCEL_ANY;
    cancel->user_data = cancel_tag;
    publish_sqe();
    auto* drain = get_sqe();
    if (!drain) RUT_TRAP("no SQ entry for shutdown drain");
    *drain = {};
    drain->opcode = IORING_OP_NOP;
    drain->flags = IOSQE_IO_DRAIN;
    drain->user_data = drain_tag;
    publish_sqe();

    // Cancellation alone does not establish completion. Wait for the drain
    // CQE, making room for overflow and running cooperative kernel task work.
    u64 deadline = 0;
    constexpr u64 timeout_ns = 10'000'000'000ULL;
    if (add_overflow(monotonic_ns(), timeout_ns, &deadline)) return false;
    for (;;) {
        if (monotonic_ns() >= deadline) RUT_TRAP("io_uring shutdown drain timed out");
        const auto rc = enter_pending(0, IORING_ENTER_GETEVENTS, pending ? 0 : deadline);
        if (!rc && rc.error().code != EINTR && rc.error().code != EBUSY &&
            rc.error().code != ETIME) {
            RUT_TRAP("io_uring shutdown enter failed: %d", rc.error().code);
        }
        IoUringPosition head{__atomic_load_n(cq_head, __ATOMIC_RELAXED)};
        const IoUringPosition end{__atomic_load_n(cq_tail, __ATOMIC_ACQUIRE)};
        if (head.distance_to(end.value) > cq_ring_entries) RUT_TRAP("invalid shutdown CQ span");
        bool drained = false;
        while (head != end) {
            const auto& cqe = cq_entries[head.slot(*cq_ring_mask)];
            if (cqe.user_data == drain_tag) {
                if (pending || cqe.res != 0 || cqe.flags != 0)
                    RUT_TRAP("invalid io_uring shutdown drain completion");
                drained = true;
            } else if (cqe.user_data == encode_user_data(0, IoEventType::Accept) && cqe.res >= 0) {
                close(cqe.res);
            }
            ++head;
        }
        publish_cq_head(head);
        if (drained) {
            needs_drain = false;
            return true;
        }
    }
}

void IoUringBackend::shutdown() {
    release_drained_storage(ShutdownDrain{*this});
}

void IoUringBackend::release_drained_storage(RUT_CONSUME_PARAM ShutdownDrain&& proof) {
    proof.consume(*this);
    if (background_timer_wake_fd >= 0) close(background_timer_wake_fd);
    background_timer_wake_fd = -1;
    background_timer_poll_armed = false;
    reset_downstream_recv_wait_state();
    if (timer_fd >= 0) {
        close(timer_fd);
        timer_fd = -1;
    }
    buf_base.destroy();
    if (buf_ring != nullptr) {
        const u64 kRingSize = provided_buffer_ring_size(kProvidedBufCount);
        munmap(buf_ring, kRingSize);
        buf_ring = nullptr;
    }
    large_buf_base.destroy();
    if (large_buf_ring != nullptr) {
        const u64 kRingSize = provided_buffer_ring_size(kLargeProvidedBufCount);
        munmap(large_buf_ring, kRingSize);
        large_buf_ring = nullptr;
    }
    if (downstream_recv_terminal_windows != nullptr) {
        const u64 windows_sz = range_int{downstream_recv_terminal_window_capacity}
                                   .scaled_by<sizeof(DownstreamRecvTerminalWindow)>()
                                   .to_u64();
        munmap(downstream_recv_terminal_windows, windows_sz);
        downstream_recv_terminal_windows = nullptr;
        downstream_recv_terminal_window_capacity = 0;
    }
    if (downstream_recv_terminal_slots != nullptr) {
        const u64 slots_sz = range_int{downstream_recv_terminal_slot_capacity}
                                 .scaled_by<sizeof(DownstreamRecvTerminalSlot)>()
                                 .to_u64();
        munmap(downstream_recv_terminal_slots, slots_sz);
        downstream_recv_terminal_slots = nullptr;
        downstream_recv_terminal_slot_capacity = 0;
    }
    // Invalidate derived views before unmapping, including partial init.
    cq_head = cq_tail = cq_ring_mask = nullptr;
    cq_entries = nullptr;
    cq_ring_entries = 0;
    sq_head = sq_tail = sq_flags = sq_ring_mask = sq_array = nullptr;
    sq_entries = nullptr;
    sq_ring_entries = 0;
    if (sqes_ptr != nullptr) {
        munmap(sqes_ptr, sqes_sz);
        sqes_ptr = nullptr;
    }
    if (cq_ring_ptr != nullptr) {
        munmap(cq_ring_ptr, cq_ring_sz);
        cq_ring_ptr = nullptr;
    }
    if (sq_ring_ptr != nullptr) {
        munmap(sq_ring_ptr, sq_ring_sz);
        sq_ring_ptr = nullptr;
    }
    if (ring_fd >= 0) {
        close(ring_fd);
        ring_fd = -1;
    }
    ring_attached = false;
    destroy_send_state_storage();
}

}  // namespace rut
