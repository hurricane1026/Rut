#pragma once

#include "core/expected.h"
#include "rut/common/buffer.h"
#include "rut/common/checked_arithmetic.h"
#include "rut/common/checked_index_range.h"
#include "rut/common/linear_type.h"
#include "rut/common/modular_int.h"
#include "rut/common/types.h"
#include "rut/runtime/buffered_send_vector.h"
#include "rut/runtime/connection_capacity.h"
#include "rut/runtime/error.h"
#include "rut/runtime/io_backend.h"
#include "rut/runtime/io_uring_init_failure.h"
#include "rut/runtime/mapped_array.h"
#include <atomic>

#include <errno.h>
#include <linux/io_uring.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

namespace rut {

// A snapshot of an SQ/CQ sequence number, distinct from a bounded entry count.
// The kernel ABI advances these positions modulo 2^32. Shared loads and stores
// remain at the call sites so their memory ordering is visible.
struct IoUringPosition {
    using RingWord = u32;  // RUT_32BIT: ABI Linux io_uring SQ/CQ ring head/tail sequence.
    u32 value;

    [[nodiscard]] constexpr IoUringPosition advanced_by(RingWord count) const {
        return {wrap_seq<RingSeqTag>(value).next(count).raw()};
    }

    constexpr bool operator==(const IoUringPosition&) const = default;

    constexpr IoUringPosition& operator++() {
        *this = advanced_by(1);
        return *this;
    }

    [[nodiscard]] constexpr RingWord distance_to(RingWord end) const {
        return wrap_seq<RingSeqTag>(end).distance_since(wrap_seq<RingSeqTag>(value));
    }

    constexpr u32 slot(u32 mask) const { return value & mask; }
};

struct SlicePool;
struct ConnectionBase;              // forward declaration for wait() signature
using Connection = ConnectionBase;  // alias (matches connection.h)

// Direct io_uring backend — no liburing dependency.
// Uses raw syscalls for full control (~300 lines per DESIGN.md).
//
// io_uring features (Linux 6.0+). Currently enabled marked with [*]:
//   [*] IORING_ACCEPT_MULTISHOT   — one SQE continuously accepts
//   [*] IORING_RECV_MULTISHOT     — one SQE continuously receives per connection
//   [*] IOSQE_BUFFER_SELECT       — kernel picks buffer from provided ring
//   [ ] IORING_SETUP_SQPOLL       — kernel-side SQ polling (needs CAP_SYS_NICE)
//   [ ] IORING_OP_SEND_ZC         — zero-copy send (future optimization)
//   [*] IORING_SETUP_COOP_TASKRUN — cooperative task running (+ TASKRUN_FLAG)
//   [ ] IORING_SETUP_SINGLE_ISSUER — evaluated, not adopted (see below)
//   [ ] IORING_SETUP_DEFER_TASKRUN — evaluated, ~5% slower on accept-heavy
//                                    Connection: close (see below)
//
// wait() relies on IORING_SQ_TASKRUN (from TASKRUN_FLAG) so it never skips an
// enter while task work is pending.
//
// SINGLE_ISSUER / DEFER_TASKRUN evaluation (Linux 7.2.7, x86-64, 1 shard; see
// DESIGN.md §6.2). The ring is created before the shard thread exists, and
// SINGLE_ISSUER fixes the owning task before that thread exists, so adopting it
// needs IORING_SETUP_R_DISABLED plus IORING_REGISTER_ENABLE_RINGS from the shard
// thread (prototyped, works), with a fallback for kernels that reject the flags.
// Without DEFER_TASKRUN it enforces a single submitter, not exclusive access:
// submitting or registering from another thread fails with -EEXIST, so a loop
// can no longer be driven from a second thread (e.g. test helpers that settle a
// stopped shard). Throughput: SINGLE_ISSUER + COOP_TASKRUN was neutral;
// DEFER_TASKRUN was about 5% slower on accept-heavy `Connection: close` (128
// conns) and neutral on keep-alive workloads. Not adopted; revisit only with a
// workload where DEFER_TASKRUN is measured to win, and re-measure first. One
// shard = one ring = one submitting thread already holds by construction.
//
struct RUT_EXCLUSIVE_OWNER IoUringBackend {
private:
    // The loop and the ring share one shard-local lifetime boundary.
    bool reader_active = false;
    bool l4_mode = false;
    // A synthetic queue can have a fake fd, and a failed syscall can invalidate
    // a live ring's fd. Track ownership from successful setup through shutdown.
    bool ring_attached = false;
    bool needs_drain = false;
    friend struct IoUringStorageFixture;

public:
    void require_detached_storage() const {
        require_no_reader();
        if (ring_attached) RUT_TRAP("io_uring storage still belongs to a live ring");
    }

    void require_no_reader() const {
        if (reader_active) RUT_TRAP("io_uring resources still have a completion reader");
    }
    ~IoUringBackend() RUT_UNBORROWED(this) { require_detached_storage(); }

    using CompletionUserData = decltype(io_uring_cqe::user_data);
    using SqeLength = decltype(io_uring_sqe::len);  // RUT_32BIT: ABI SQE length.
    using SubmissionCount =
        decltype(io_uring_params::sq_entries);  // RUT_32BIT: ABI SQ entry count.
    using CancelCount = SubmissionCount;
    using YieldTimerGeneration =
        decltype(IoEvent::non_upstream_generation);  // RUT_32BIT: PROTOCOL timer token.
    using ShardId = u32;  // RUT_32BIT: PROTOCOL runtime shard routing identifier.
    using ListenerFd = decltype(io_uring_sqe::fd);  // RUT_32BIT: ABI accept SQE descriptor.
    using TokenSlot = decltype(IoEvent::conn_id);  // RUT_32BIT: PROTOCOL user_data slot bits 8..31.

    IoUringInitFailureDetail last_init_failure_detail = IoUringInitFailureDetail::None;
    SlicePool* response_pool = nullptr;
    // io_uring is async: the kernel may still access user buffers between
    // SQE submission and CQE completion. EventLoop uses this trait to
    // enable CQE-driven deferred slice reclamation (pending_ops tracking).
    static constexpr bool kAsyncIo = true;

#if !defined(RUT_TESTING) && !defined(RUT_TEST_RAW_URING) && !defined(RUT_TEST_URING_DISPATCH)
private:
#endif
    // Ring file descriptor
    i32 ring_fd = -1;

    // SQ ring mapped memory
    u32* sq_head = nullptr;
    u32* sq_tail = nullptr;
    u32* sq_flags = nullptr;
    u32* sq_ring_mask = nullptr;
    u32* sq_array = nullptr;
    io_uring_sqe* sq_entries = nullptr;
    u32 sq_ring_entries = 0;

    // Provided buffer ring
    io_uring_buf_ring* buf_ring = nullptr;
    MappedArray<u8> buf_base;  // kProvidedBufCount * kProvidedBufSize bytes

    // Dedicated ring for bounded one-shot upstream recvs (kLargeBufGroupId).
    // Optional: when registration fails those recvs use the ordinary ring.
    io_uring_buf_ring* large_buf_ring = nullptr;
    MappedArray<u8> large_buf_base;  // kLargeProvidedBufCount * kLargeProvidedBufSize bytes

    // CQ ring mapped memory
    u32* cq_head = nullptr;
    u32* cq_tail = nullptr;
    u32* cq_ring_mask = nullptr;
    io_uring_cqe* cq_entries = nullptr;
    u32 cq_ring_entries = 0;

    // Test seam (zero = flush, as the storage is mmap-zeroed): fixtures that fake a
    // full SQ by moving sq_tail and pending past what the kernel was given model a
    // flush that frees nothing; this keeps get_sqe_flushing() out of the kernel.
    bool disable_full_sq_flush = false;

    // Mapped regions (for cleanup)
    char* sq_ring_ptr = nullptr;
    u64 sq_ring_sz = 0;
    char* cq_ring_ptr = nullptr;
    u64 cq_ring_sz = 0;
    io_uring_sqe* sqes_ptr = nullptr;
    u64 sqes_sz = 0;

public:
    // Kernel supports IORING_NOP_INJECT_RESULT (probed at init); required to
    // complete a send that was written directly in full.
    bool nop_inject_result = false;

    // Listen socket
    i32 listen_fd = -1;

    // Timer fd for 1-second ticks (drives timer wheel, same as epoll backend)
    i32 timer_fd = -1;
    i32 background_timer_wake_fd = -1;
    bool enable_background_timer_wakeup();
    void wake_background_timers();
    u64 timer_ticks_buf = 0;        // read target for IORING_OP_READ on timer_fd
    bool timer_read_armed = false;  // true if a timer read SQE is in-flight

    // Outstanding partial-send state per connection.
    // When IORING_OP_SEND completes partially, wait() re-submits the remainder.
    // Only emits Send completion when all bytes are sent (or error).
    static constexpr u32 kMaxSendState = kDefaultConnectionCapacity;
    struct SendState {
        View::Borrowed src;
        i32 fd;
        u32 offset;
        u32 remaining;
        IoEventType type;
        u32 upstream_episode;
        u32 generation = 0;
        u32 msg_flags = 0;  // extra flags kept for partial-send resubmission
        // File-backed send (add_send_file): bytes come from file_fd at
        // file_base + offset via sendfile(2); src is unused. A pending
        // continuation is a POLLOUT poll whose CQE carries a poll mask, not
        // a byte count.
        i32 file_fd = -1;
        u32 file_base = 0;
        bool shutdown_when_done = false;  // end the stream once every byte is out
        BufferedSendVector* vector = nullptr;
    };
    // A snapshot can prove source identity but cannot dereference a source
    // after a completion, or retain the vector used for a partial send.
    class SendSource {
        uintptr_t address;

    public:
        explicit SendSource(const u8* source) : address(reinterpret_cast<uintptr_t>(source)) {}
        [[nodiscard]] bool valid() const { return address != 0; }
        [[nodiscard]] bool matches(const u8* source) const { return *this == SendSource(source); }
        [[nodiscard]] bool operator==(const SendSource&) const = default;
    };

    using SendGeneration =
        decltype(SendState::generation);  // RUT_32BIT: PROTOCOL io_uring send target.
    struct SendProgress {
        using SqeFd = decltype(io_uring_sqe::fd);  // RUT_32BIT: ABI SQE file descriptor.
        SendSource src;
        SqeFd fd;
        SqeLength offset;
        SqeLength remaining;
        IoEventType type;
        IoUpstreamEpisode upstream_episode;
        SendGeneration generation;
        SqeFd file_fd;
        i64 file_base;
    };

    class SendTable {
        friend struct IoUringBackend;
        MappedArray<SendState> entries;

        SendTable() = default;
        ~SendTable() = default;
        void initialize(TokenSlot slot, IoEventType type) {
            entries[slot] = {{}, -1, 0, 0, type, 0, 0};
        }

    public:
        [[nodiscard]] SendProgress progress(TokenSlot slot) const {
            if (slot >= entries.size()) RUT_TRAP("send slot out of bounds");
            const auto& state = entries[slot];
            return {SendSource(state.src.data()),
                    state.fd,
                    state.offset,
                    state.remaining,
                    state.type,
                    state.upstream_episode,
                    state.generation,
                    state.file_fd,
                    state.file_base};
        }
        [[nodiscard]] const SendProgress operator[](TokenSlot slot) const { return progress(slot); }
#if defined(RUT_TESTING) || defined(RUT_TEST_RAW_URING) || defined(RUT_TEST_URING_DISPATCH)
        [[nodiscard]] SendState& operator[](TokenSlot slot) { return entries[slot]; }
        [[nodiscard]] auto size() const { return entries.size(); }
        [[nodiscard]] auto data() const { return entries.data(); }
#endif
    };
    SendTable send_state;
    SendTable upstream_send_state;

    // Terminal dispatch may retire a slot, but cannot read its borrowed
    // pointers or write an arbitrary continuation into the table.
    class SendAccess {
        friend struct IoUringEventLoop;
        template <class Self>
        friend void tls_on_out_drain(void*, Connection&, IoEvent);
        static void clear_send(SendTable& table, TokenSlot slot) { table.entries[slot] = {}; }
        static void initialize_sends(IoUringBackend& ring, TokenSlot slot) {
            ring.send_state.initialize(slot, IoEventType::Send);
            ring.upstream_send_state.initialize(slot, IoEventType::UpstreamSend);
        }
    };

    u32 connection_capacity = 0;

private:
    [[nodiscard]] core::Expected<void, Error> init_send_state_storage(TokenSlot capacity)
        RUT_UNBORROWED(this);
    void destroy_send_state_storage() RUT_UNBORROWED(this);

public:
    // Limit loop access to the storage operations. Friendship with the entire
    // backend would also expose raw submission and completion methods.
    class StorageAccess {
        friend struct IoUringEventLoop;
        [[nodiscard]] static auto init(IoUringBackend& backend, TokenSlot capacity) {
            return backend.init_send_state_storage(capacity);
        }
        static void destroy(IoUringBackend& backend) { backend.destroy_send_state_storage(); }
    };

#if !defined(RUT_TESTING) && !defined(RUT_TEST_RAW_URING) && !defined(RUT_TEST_URING_DISPATCH)
private:
#endif
    // Pending SQE count (for submission)
    u32 pending = 0;

public:
    // Sticky fatal error from io_uring_enter. A zero-event wait is otherwise a
    // legitimate result, so the event loop/control plane must inspect this
    // separately. The worker writes it; the control thread polls it.
    std::atomic<i32> fatal_error{0};

    // A downstream multishot recv can publish more than one positive CQE before
    // the event loop gets to dispatch the first one.  The backend must not copy
    // the later payload into the connection buffer early: doing so would let the
    // first callback observe bytes that are ordered after it.  Keep the exact
    // unadvanced CQ head here so the next wait can validate and resume it.
    struct DeferredDownstreamRecv {
        CompletionUserData user_data = 0;
        u32 head = 0;
        u32 frozen_tail = 0;
        bool active = false;
        bool prior_terminal = false;
    } deferred_downstream_recv;

    // A terminal CQE may be followed in the already-observed CQ interval by
    // stale positive selected-buffer records carrying the same
    // downstream recv target token.  Tagged cancel bookkeeping remains visible
    // to the event loop and owns an independent pending-op count.
    // Dispatching the terminal can rearm or reuse the numeric connection slot,
    // so only records strictly before the frozen tail are known to belong to
    // the old owner.
    //
    // A window stays live until head reaches its frozen tail, which can take
    // several wait() calls (each returns at most kMaxEventsPerWait events), so
    // the inventory is NOT bounded by one batch.  Expiry runs at the loop top
    // before every add, so head never steps past a live window's frozen tail.
    // cq_ring_entries is a safe bound on the live windows: every one was
    // recorded for a CQE consumed less than that far behind head.
    //
    // Structure (lookup and expiry are O(1)):
    //  - Windows are a FIFO ring over an mmap'd array of cq_ring_entries slots
    //    (a power of two): `start` is the oldest live window, `count` the live
    //    number.  Every window is appended with its wait() call's constant tail
    //    snapshot and snapshots never decrease across calls, so the ring is
    //    sorted by tail_exclusive and the expired windows are always a prefix.
    //    Expiry pops the front while front.tail_exclusive == head; only the
    //    front is distance-checked because head can never pass a later window
    //    without first passing the front.
    //  - Only a downstream target can match a window. A successor cannot
    //    complete inside a tail frozen before re-arm, so a table indexed by conn_id
    //    (8 bytes per connection slot, mmap'd, demand-paged) records whether
    //    that token has a live window and its frozen tail.  At most one window
    //    is live per token: a duplicate terminal inside [head, frozen tail) is
    //    quarantined without adding one, and one at or after the frozen tail
    //    arrives only after the old window expired.  Adding a window for a
    //    token whose entry is already live is therefore a protocol failure.
    //  - A token whose conn_id is >= the side table size has no table entry;
    //    `out_of_range_windows` counts such live windows and lookups for those
    //    tokens scan the ring only while that counter is nonzero.
    struct DownstreamRecvTerminalWindow {
        CompletionUserData user_data = 0;
        u32 tail_exclusive = 0;
    }* downstream_recv_terminal_windows = nullptr;
    struct DownstreamRecvTerminalSlot {
        u32 tail_exclusive = 0;
        u32 live = 0;
    }* downstream_recv_terminal_slots = nullptr;
    u32 downstream_recv_terminal_window_capacity = 0;  // power of two
    u32 downstream_recv_terminal_window_start = 0;
    u32 downstream_recv_terminal_window_count = 0;
    u32 downstream_recv_terminal_slot_capacity = 0;
    u32 downstream_recv_terminal_out_of_range_windows = 0;
    u32 downstream_recv_progress_head = 0;
    bool downstream_recv_progress_valid = false;

    // --- Interface methods ---

    // Initialize the io_uring instance for this shard.
    [[nodiscard]] core::Expected<void, Error> init(ShardId shard_id,
                                                   ListenerFd listen_fd,
                                                   TokenSlot capacity = kDefaultConnectionCapacity)
        RUT_UNBORROWED(this);
    IoUringInitFailureDetail init_failure_detail() const { return last_init_failure_detail; }

    // Submit a multishot accept on the listen socket. Returns false if it could
    // not be armed (no SQE, no ring, or listener closed); the caller retries.
    // The kernel ends a multishot accept with a CQE lacking F_MORE, after which
    // the caller must re-arm.
    bool add_accept();

    class RUT_CONSUMABLE(unknown) RecvSubmission {
        friend struct IoUringBackend;
        i64 slot;
        IoRecvGeneration generation;
        explicit RecvSubmission(i64 id, IoRecvGeneration sequence = 0)
            : slot(id), generation(sequence) {}

    public:
        RecvSubmission(const RecvSubmission&) = delete;
        [[nodiscard]] RecvSubmission& operator=(const RecvSubmission&) = delete;

        RUT_CALLABLE_WHEN(consumed)
        ~RecvSubmission() {
            if (slot >= 0) RUT_TRAP("unrecorded downstream receive");
        }

        RUT_TEST_TYPESTATE(unconsumed)
        [[nodiscard]] explicit operator bool() const { return slot >= 0; }

        RUT_CALLABLE_WHEN(unconsumed)
        RUT_SET_TYPESTATE(consumed)
        void record(Connection& conn);
    };

    [[nodiscard]] RecvSubmission submit_recv(Connection& conn, bool bounded, SqeLength available);

    enum class UpstreamRecvMode : u8 {
        Multishot,
        Bounded,
        Direct,
        FirstResponse,
        BufferedResponse
    };

    class RUT_CONSUMABLE(unknown) UpstreamSubmission {
        friend struct IoUringBackend;
        i64 slot;
        IoUpstreamEpisode episode;
        using SqeFd = decltype(io_uring_sqe::fd);  // RUT_32BIT: ABI SQE file descriptor.
        SqeFd fd;
        IoEventType type;
        bool direct;
        UpstreamGeneration operation_generation = 0;

        explicit UpstreamSubmission()
            : slot(-1), episode(0), fd(-1), type(IoEventType::Count), direct(false) {}
        UpstreamSubmission(const Connection& conn,
                           IoEventType operation,
                           bool direct_recv,
                           UpstreamGeneration sequence = 0);

    public:
        UpstreamSubmission(const UpstreamSubmission&) = delete;
        [[nodiscard]] UpstreamSubmission& operator=(const UpstreamSubmission&) = delete;

        RUT_CALLABLE_WHEN(consumed)
        ~UpstreamSubmission() {
            if (slot >= 0) RUT_TRAP("unrecorded upstream operation");
        }

        RUT_TEST_TYPESTATE(unconsumed)
        [[nodiscard]] explicit operator bool() const { return slot >= 0; }

        RUT_CALLABLE_WHEN(unconsumed)
        RUT_SET_TYPESTATE(consumed)
        void record(Connection& conn);
    };

    [[nodiscard]] UpstreamSubmission submit_upstream_connect(Connection& conn,
                                                             const void* addr RUT_ASYNC_RETAINED,
                                                             i64 addr_len);
    [[nodiscard]] UpstreamSubmission submit_upstream_recv(Connection& conn,
                                                          UpstreamRecvMode mode,
                                                          SqeLength len = 0,
                                                          u8* dst RUT_ASYNC_RETAINED = nullptr);
    [[nodiscard]] UpstreamSubmission submit_upstream_send(Connection& conn,
                                                          const u8* buf RUT_ASYNC_RETAINED,
                                                          i64 len);

    // A one-shot relay poll or handler timeout owns exactly one completion.
    class RUT_CONSUMABLE(unknown) WaitSubmission {
        friend struct IoUringBackend;
        using SqeFd = decltype(io_uring_sqe::fd);  // RUT_32BIT: ABI SQE file descriptor.
        using WaitToken =
            decltype(IoEvent::non_upstream_generation);  // RUT_32BIT: PROTOCOL episode or timer
                                                         // generation.
        TokenSlot slot;
        WaitToken token;
        SqeFd fd;
        IoEventType type;

        explicit WaitSubmission() : slot(0), token(0), fd(-1), type(IoEventType::Count) {}
        WaitSubmission(TokenSlot id, WaitToken sequence, SqeFd descriptor, IoEventType operation)
            : slot(id), token(sequence), fd(descriptor), type(operation) {}

    public:
        WaitSubmission(const WaitSubmission&) = delete;
        [[nodiscard]] WaitSubmission& operator=(const WaitSubmission&) = delete;
        RUT_CALLABLE_WHEN(consumed)
        ~WaitSubmission() {
            if (type != IoEventType::Count) RUT_TRAP("unrecorded io_uring wait");
        }
        RUT_TEST_TYPESTATE(unconsumed)
        [[nodiscard]] explicit operator bool() const { return type != IoEventType::Count; }
        RUT_CALLABLE_WHEN(unconsumed)
        RUT_SET_TYPESTATE(consumed)
        void record(Connection& conn);
    };

    [[nodiscard]] WaitSubmission submit_relay_poll(Connection& conn, IoEventType type);

    // A neutral episode identifies downstream pauses. Upstream pauses carry
    // the same nonzero episode as the receive target.
    // The cancel completion is tagged so ownership is retained until it drains.
    class RUT_CONSUMABLE(unknown) RecvPauseSubmission {
        friend struct IoUringBackend;
        i64 slot;
        IoUpstreamEpisode episode;
        IoPauseGeneration generation;
        explicit RecvPauseSubmission(i64 id,
                                     IoPauseGeneration sequence = 0,
                                     IoUpstreamEpisode upstream = 0)
            : slot(id), episode(upstream), generation(sequence) {}

    public:
        RecvPauseSubmission(const RecvPauseSubmission&) = delete;
        [[nodiscard]] RecvPauseSubmission& operator=(const RecvPauseSubmission&) = delete;

        RUT_CALLABLE_WHEN(consumed)
        ~RecvPauseSubmission() {
            if (slot >= 0) RUT_TRAP("unrecorded receive pause cancellation");
        }

        RUT_TEST_TYPESTATE(unconsumed)
        [[nodiscard]] explicit operator bool() const { return slot >= 0; }

        RUT_CALLABLE_WHEN(unconsumed)
        RUT_SET_TYPESTATE(consumed)
        void record(Connection& conn);
    };

    [[nodiscard]] RecvPauseSubmission submit_recv_pause(Connection& conn);
    // Cancel the multishot upstream recv by user_data (recv-only). The cancel's own
    // completion is tagged kPauseCancelAux so dispatch re-arms only once it drains.
    [[nodiscard]] RecvPauseSubmission submit_upstream_recv_pause(Connection& conn);

    // A close batch may queue only a subset of the requested cancels.
    // Carry the actual count and owner bits together until they are recorded.
    class RUT_CONSUMABLE(unknown) CancelSubmission {
        friend struct IoUringBackend;
        enum class Kind : u8 { Close, Retirement, RelayRead, RelayWrite };
        i64 slot;
        IoUpstreamEpisode episode;
        CancelCount count;
        Kind kind;
        u8 mask;
        bool send;
        bool recv = false;
        IoRecvGeneration recv_generation = 0;
        YieldTimerGeneration timer_cancel = 0;
        UpstreamGeneration connect_generation = 0;
        UpstreamGeneration send_generation = 0;
        UpstreamGeneration upstream_recv_generation = 0;

        explicit CancelSubmission()
            : slot(-1), episode(0), count(0), kind(Kind::Close), mask(0), send(false) {}
        CancelSubmission(i64 id,
                         IoUpstreamEpisode sequence,
                         Kind owner,
                         u8 ops = 0,
                         CancelCount queued = 1,
                         bool send_cancel = false,
                         bool recv_cancel = false,
                         IoRecvGeneration target = 0,
                         YieldTimerGeneration timer = 0,
                         UpstreamGeneration sequence_id = 0,
                         UpstreamGeneration send_id = 0,
                         UpstreamGeneration recv_id = 0)
            : slot(id),
              episode(sequence),
              count(queued),
              kind(owner),
              mask(ops),
              send(send_cancel),
              recv(recv_cancel),
              recv_generation(target),
              timer_cancel(timer),
              connect_generation(sequence_id),
              send_generation(send_id),
              upstream_recv_generation(recv_id) {}

    public:
        CancelSubmission(const CancelSubmission&) = delete;
        [[nodiscard]] CancelSubmission& operator=(const CancelSubmission&) = delete;
        RUT_CALLABLE_WHEN(consumed)
        ~CancelSubmission() {
            if (slot >= 0) RUT_TRAP("unrecorded cancellation");
        }
        RUT_TEST_TYPESTATE(unconsumed)
        [[nodiscard]] explicit operator bool() const { return slot >= 0; }
        RUT_CALLABLE_WHEN(unconsumed)
        RUT_SET_TYPESTATE(consumed)
        void record(Connection& conn);
    };

    [[nodiscard]] CancelSubmission submit_retirement_cancel(Connection& conn, u8 op);
    [[nodiscard]] CancelSubmission submit_relay_cancel(Connection& conn, IoEventType type);
    [[nodiscard]] CancelSubmission submit_close_cancels(Connection& conn,
                                                        bool idle_return_recv_draining);

    class RUT_CONSUMABLE(unknown) SendSubmission {
        friend struct IoUringBackend;
        i64 slot;
        SendGeneration generation;
        explicit SendSubmission(i64 id, SendGeneration sequence = 0)
            : slot(id), generation(sequence) {}

    public:
        SendSubmission(const SendSubmission&) = delete;
        [[nodiscard]] SendSubmission& operator=(const SendSubmission&) = delete;

        RUT_CALLABLE_WHEN(consumed)
        ~SendSubmission() {
            if (slot >= 0) RUT_TRAP("unrecorded downstream send");
        }

        RUT_TEST_TYPESTATE(unconsumed)
        [[nodiscard]] explicit operator bool() const { return slot >= 0; }

        RUT_CALLABLE_WHEN(unconsumed)
        RUT_SET_TYPESTATE(consumed)
        void record(Connection& conn);
    };

    [[nodiscard]] SendSubmission submit_send(
        Connection& conn,
        const u8* buf RUT_ASYNC_RETAINED,
        SqeLength len,
        SendGeneration generation,
        bool more_follows,
        BufferedSendVector* vector RUT_ASYNC_RETAINED = nullptr,
        i64 written = 0);

    // Only an asynchronous file send produces a receipt. A synchronous
    // write leaves the SQ untouched and reports completion separately.
    [[nodiscard]] SendSubmission submit_file(Connection& conn,
                                             decltype(io_uring_sqe::fd) file_fd,
                                             i64 file_off,
                                             i64 len,
                                             bool final,
                                             bool allow_sync,
                                             bool* completed_sync);

    // Submit the currently staged SQ entries without waiting for a completion.
    // This is a bounded pressure-relief primitive: callers decide whether to
    // retry their failed operation, and must not loop here.  A sticky backend
    // error or an io_uring_enter failure is reported as false.
    [[nodiscard]] bool flush_pending_nonblocking();

#ifdef RUT_TESTING
    // Deterministic syscall seam for flush_pending_nonblocking().  The caller
    // supplies only the simulated io_uring_enter result; positive, in-range
    // results also advance the synthetic kernel SQ head by the consumed count.
    // All pending/error decisions remain in the production implementation.
    template <typename EnterCallback>
    [[nodiscard]] bool test_flush_pending_nonblocking(EnterCallback&& enter_result) {
        return flush_pending_nonblocking_impl(
            [&]() -> core::Expected<decltype(io_uring_sqe::fd), Error> {
                const auto to_submit = pending;
                const decltype(io_uring_sqe::fd) result = enter_result();
                range_int<1, __int128_t{INT32_MAX} + 1> submitted;
                if (submitted.try_set(result) && submitted <= to_submit) {
                    const IoUringPosition head{__atomic_load_n(sq_head, __ATOMIC_RELAXED)};
                    __atomic_store_n(sq_head,
                                     head.advanced_by(submitted.to<decltype(pending)>()).value,
                                     __ATOMIC_RELEASE);
                }
                if (result < 0)
                    return core::make_unexpected(
                        Error::from_negative_result(result, Error::Source::IoUring));
                return account_enter_result(result);
            });
    }
#endif

    [[nodiscard]] SubmissionCount sq_available() const {
        if (!sq_head || !sq_tail) return 0;
        const auto tail = __atomic_load_n(sq_tail, __ATOMIC_RELAXED);
        const IoUringPosition head{__atomic_load_n(sq_head, __ATOMIC_ACQUIRE)};
        const auto used = head.distance_to(tail);
        return used < sq_ring_entries ? (range_int{sq_ring_entries} - range_int{used})
                                            .max(range_constant<0>())
                                            .to<SubmissionCount>()
                                      : 0;
    }

    [[nodiscard]] bool sq_has_room() const { return sq_available() != 0; }

    // Submit IORING_OP_TIMEOUT for a JIT handler yield. ms granularity —
    // the timespec storage lives on the Connection because the kernel
    // reads it asynchronously. CQE completes with res == -ETIME under
    // normal expiry; the wait() path emits IoEvent{HandlerTimer, conn_id}
    // with IoEvent::result set to the connection's yield_timer_gen so
    // the dispatcher can reject stale timeout CQEs.
    [[nodiscard]] WaitSubmission submit_yield_timeout(Connection& conn, i64 ms);

    // Submit/cancel the generic precise response-read timer. Ownership lives
    // entirely on Connection and is intentionally not pending_ops accounting.
    bool add_response_read_timer(u32 conn_id,
                                 Connection& conn,
                                 u32 milliseconds,
                                 u32 deadline_generation,
                                 u32 upstream_episode);
    bool cancel_response_read_timer(u32 conn_id, Connection& conn);

    bool cancel_yield_timeout(u32 conn_id, u32 yield_timer_gen);

    // Cancel the multishot accept request. Must be called before closing
    // listen_fd during drain to stop io_uring from accepting new connections.
    void cancel_accept();

    // Wait for completions. Returns number of events filled.
    // Submit pending SQEs and harvest CQEs. With wait_for_event=false,
    // service kernel work without blocking while the shard has runnable work.
    // A nonzero monotonic deadline bounds an otherwise blocking wait.
    // conns: connection table — recv completions using provided buffers are
    // copied into conns[conn_id].recv_buf. max_conns: table size for bounds checking.
    using EventCount = decltype(io_uring_params::cq_entries);  // RUT_32BIT: ABI CQ entry count.
    // Only the loop and the synthetic CQ fixture may start an owned harvest.
    class BatchAccess {
        friend struct IoUringEventLoop;
        friend struct FlightLedgerFixture;
        friend struct IoUringBackend;
        IoUringBackend& backend;

        explicit BatchAccess(IoUringBackend& owner RUT_LIFETIMEBOUND) : backend(owner) {
            backend.require_no_reader();
            backend.reader_active = true;
        }

    public:
        BatchAccess(const BatchAccess&) = delete;
        [[nodiscard]] BatchAccess& operator=(const BatchAccess&) = delete;
        ~BatchAccess() { backend.reader_active = false; }
    };

    [[nodiscard]] EventCount wait_owned(const BatchAccess& access,
                                        IoEvent* events,
                                        EventCount max_events,
                                        Connection* conns,
                                        TokenSlot max_conns,
                                        bool wait_for_event = true,
                                        u64 deadline_ns = 0) {
        if (&access.backend != this) RUT_TRAP("completion reader belongs to another backend");
        return harvest(
            events, max_events, conns, max_conns, wait_for_event, deadline_ns, HarvestMode::Owned);
    }

    [[nodiscard]] EventCount wait_l4_owned(const BatchAccess& access,
                                           IoEvent* events,
                                           EventCount max_events,
                                           bool wait_for_event = true,
                                           u64 deadline_ns = 0) {
        if (&access.backend != this || !l4_mode) RUT_TRAP("invalid L4 completion reader");
        return harvest(
            events, max_events, nullptr, 0, wait_for_event, deadline_ns, HarvestMode::L4);
    }

    // Select before arming any L4 watch. The caller owns all pending watches
    // until both the poll and any submitted cancellation have completed.
    [[nodiscard]] bool enable_l4();
    // L4 submits only pointer-free polls and cancels. Tear down the ring
    // without another drain when the owner's bounded retirement expires.
    void shutdown_l4_force() RUT_UNBORROWED(this);
    [[nodiscard]] bool l4_arm(int fd,
                              IoWatchId watch_id,
                              IoWatchGeneration generation,
                              IoL4Mask mask);
    [[nodiscard]] bool l4_cancel(int fd, IoWatchId watch_id, IoWatchGeneration generation);
    [[nodiscard]] EventCount wait_l4(IoEvent* events,
                                     EventCount max_events,
                                     bool wait_for_event = true,
                                     u64 deadline_ns = 0) {
        if (!l4_mode) return 0;
        BatchAccess access(*this);
        return harvest(
            events, max_events, nullptr, 0, wait_for_event, deadline_ns, HarvestMode::L4);
    }

    i32 failure_code() const { return fatal_error.load(std::memory_order_acquire); }

    // The scheduler may inspect a bounded prefix. Only copied values leave
    // the backend, never mapped CQEs or a cursor that can advance the queue.
    class SchedulerAccess {
        friend struct IoUringEventLoop;

        template <typename IsOrdinary>
        [[nodiscard]] static bool has_ordinary_work(const IoUringBackend& ring,
                                                    IsOrdinary&& is_ordinary) {
            if (!ring.cq_head || !ring.cq_tail) return false;
            IoUringPosition head{__atomic_load_n(ring.cq_head, __ATOMIC_ACQUIRE)};
            const auto tail = __atomic_load_n(ring.cq_tail, __ATOMIC_ACQUIRE);
            const auto available = head.distance_to(tail);
            if (!available) return false;
            if (!ring.cq_entries || !ring.cq_ring_mask || available > ring.cq_ring_entries)
                return true;
            constexpr EventCount limit = 32;
            const auto count = available < limit ? available : limit;
            checked_index_range<limit> positions;
            if (!decltype(positions)::try_make(count, &positions)) return true;
            for (const auto position : positions) {
                const auto& cqe = ring.cq_entries[head.advanced_by(position.to<EventCount>())
                                                      .slot(*ring.cq_ring_mask)];
                if (is_ordinary(CompletionUserData{cqe.user_data}, cqe.res < 0)) return true;
            }
            return available > count;
        }
    };

    // Completions the kernel has posted that wait() has not harvested yet. Each
    // positive recv among them still holds its provided buffer, so this bounds
    // how many buffers are missing from the ring right now. CQEs parked on the
    // kernel overflow list also hold buffers and are not counted (only reachable
    // with more than cq_ring_entries outstanding CQEs).
    [[nodiscard]] EventCount cq_unharvested() const {
        if (cq_head == nullptr || cq_tail == nullptr) return 0;
        const u32 tail = __atomic_load_n(cq_tail, __ATOMIC_ACQUIRE);
        const IoUringPosition head{__atomic_load_n(cq_head, __ATOMIC_ACQUIRE)};
        return head.distance_to(tail);
    }

    // Shutdown and unmap all resources.
    void shutdown() RUT_UNBORROWED(this);

private:
    class SelectedBuffer;

#if defined(RUT_TESTING) || defined(RUT_TEST_RAW_URING) || defined(RUT_TEST_URING_DISPATCH)
public:
#endif
    // Return a provided buffer back to the ring after processing.
    void return_buffer(u16 buf_id);

    // Provided buffer ids span the ordinary ring, then the dedicated large
    // ring — each only when it is registered. Bulk-buffer recvs never select
    // from a ring (see add_recv_upstream_direct), so there is no bulk id space.
    using LargeProvidedBufferId =
        range_int<kLargeProvidedBufIdBase,
                  __int128_t{kLargeProvidedBufIdBase} + __int128_t{kLargeProvidedBufCount}>;
    bool provided_buffer_id_valid(u16 buf_id) const {
        if (buf_id < kProvidedBufCount) return buf_ring != nullptr;
        if (large_buf_ring == nullptr) return false;
        LargeProvidedBufferId id;
        return id.try_set(buf_id);
    }
    u32 provided_buffer_size(u16 buf_id) const {
        return buf_id < kProvidedBufCount ? kProvidedBufSize : kLargeProvidedBufSize;
    }
    const u8* provided_buffer_data(u16 buf_id) const {
        range_int<0, kProvidedBufCount> slot;
        if (slot.try_set(buf_id)) {
            return buf_base.data() + slot.scaled_by<kProvidedBufSize>().value();
        }
        LargeProvidedBufferId id;
        if (!id.try_set(buf_id)) RUT_TRAP("large provided buffer id invariant violated");
        const auto large_slot = id - range_constant<kLargeProvidedBufIdBase>();
        return large_buf_base.data() + large_slot.scaled_by<kLargeProvidedBufSize>().value();
    }

public:
    // Largest length a bounded one-shot *provided-buffer* upstream recv may
    // request. A bulk-sized target instead uses add_recv_upstream_direct,
    // which has no ring-size ceiling beyond the destination's own capacity.
    u32 upstream_once_max_len() const {
        return large_buf_ring != nullptr ? kLargeProvidedBufSize : kProvidedBufSize;
    }

    // These primitives queue connection operations without recording ownership.
    // Production callers must consume the corresponding submit_* receipt.
#if !defined(RUT_TESTING) && !defined(RUT_TEST_RAW_URING)
private:
#endif
    // Standalone ring fixtures can submit untagged operations without a ledger.
    [[nodiscard]] EventCount wait(IoEvent* events,
                                  EventCount max_events,
                                  Connection* conns,
                                  TokenSlot max_conns,
                                  bool wait_for_event = true,
                                  u64 deadline_ns = 0) {
        return harvest(events,
                       max_events,
                       conns,
                       max_conns,
                       wait_for_event,
                       deadline_ns,
                       HarvestMode::Standalone);
    }

    // Submit a multishot recv with provided buffer selection.
    // No user buffer needed — kernel picks from provided ring.
    // Returns false if SQ is full (no SQE submitted).
    [[nodiscard]] bool add_recv(decltype(io_uring_sqe::fd) fd, TokenSlot conn_id);
    // Bounded downstream one-shot receive. A selected buffer is returned before
    // rearming; max_len limits the copy to current plaintext/ciphertext space.
    // Uses the ordinary ring, retaining downstream terminal/cancel validation.
    [[nodiscard]] bool add_recv_once(decltype(io_uring_sqe::fd) fd,
                                     TokenSlot conn_id,
                                     SqeLength max_len);

    // Same as add_recv but encodes UpstreamRecv in user_data so dispatch
    // can distinguish upstream vs client recv CQEs.
    [[nodiscard]] bool add_recv_upstream(decltype(io_uring_sqe::fd) fd,
                                         TokenSlot conn_id,
                                         IoUpstreamEpisode upstream_episode = 1,
                                         UpstreamGeneration sequence = 0);
    // One-shot counterpart used by bounded HTTP/1 proxy profiles. It retains
    // provided-buffer selection and episode fencing but deliberately omits
    // IORING_RECV_MULTISHOT so each CQE is consumed before another upstream
    // buffer can be selected. max_len bounds the selected-buffer copy to the
    // current destination space; zero and values above upstream_once_max_len()
    // are rejected. Selects from the dedicated large ring when registered.
    [[nodiscard]] bool add_recv_upstream_once(decltype(io_uring_sqe::fd) fd,
                                              TokenSlot conn_id,
                                              IoUpstreamEpisode upstream_episode = 1,
                                              SqeLength max_len = kProvidedBufSize,
                                              UpstreamGeneration sequence = 0);
    // Direct one-shot recv: IORING_OP_RECV straight into a caller-owned
    // buffer region (sqe->addr/len), with no IOSQE_BUFFER_SELECT and no
    // provided-buffer ring involved — the kernel writes the bytes exactly
    // where dst points, so wait() commits them with no copy. Used only when
    // the destination is a bulk relay buffer (SlicePool::kBulkSliceSize);
    // ordinary slice-sized targets keep using the provided-buffer rings.
    //
    // Ownership contract: once this returns true, [dst, dst+len) is pinned —
    // the caller must not free or rebind that memory (e.g. trade the bulk
    // buffer back for a slice, or hand it to a different recv) until the
    // CQE for this exact recv has been consumed by wait(). wait() tracks
    // this per connection (Connection::upstream_recv_direct_armed) and
    // clears it only when that terminal CQE is processed — see the
    // rebinding guards in IoUringEventLoop (upgrade_upstream_recv_to_bulk,
    // release_upstream_relay_slice, take_relay_recv_buffer).
    //
    // Never MSG_WAITALL: the recv completes as soon as any bytes are
    // readable. Every caller needs each partial arrival as its own CQE —
    // the streaming relay/pump paths forward it, and the response-read
    // deadline refreshes its inactivity timer on it. A WAITALL recv hides
    // every intermediate arrival, so an origin that trickles steadily (each
    // gap under the timeout) but fills `len` more slowly than the timeout
    // would be expired as idle.
    [[nodiscard]] bool add_recv_upstream_direct(decltype(io_uring_sqe::fd) fd,
                                                TokenSlot conn_id,
                                                IoUpstreamEpisode upstream_episode,
                                                u8* dst RUT_ASYNC_RETAINED,
                                                SqeLength len,
                                                UpstreamGeneration sequence = 0);

    // Dedicated single submission point for the bounded explicit
    // first-response deadline.  It intentionally does not inherit the ordinary
    // recv path's idempotent/deferred-rearm semantics.
    [[nodiscard]] bool add_first_response_recv(decltype(io_uring_sqe::fd) fd,
                                               TokenSlot conn_id,
                                               IoUpstreamEpisode upstream_episode,
                                               bool separate_body_ring = false,
                                               bool one_shot = false,
                                               UpstreamGeneration sequence = 0);

    // Exact-token cancel used by bounded upstream-episode retirement. The
    // cancel's own CQE retains the selected operation type and is tagged
    // separately from pause/rearm cancellation. Returns true only after the
    // cancel SQE has actually been queued.
    [[nodiscard]] bool cancel_retiring_upstream(TokenSlot conn_id,
                                                IoEventType type,
                                                IoUpstreamEpisode upstream_episode,
                                                UpstreamGeneration sequence = 0);
    [[nodiscard]] bool cancel_retiring_upstream_recv(TokenSlot conn_id,
                                                     IoUpstreamEpisode upstream_episode) {
        return cancel_retiring_upstream(conn_id, IoEventType::UpstreamRecv, upstream_episode);
    }

    // Submit a send (or zero-copy send). more_follows adds MSG_MORE (also on
    // any partial-send resubmission): the caller submits more of the same
    // stream from this send's completion.
    // Returns false if SQ is full (no SQE submitted).
    [[nodiscard]] bool add_send(decltype(io_uring_sqe::fd) fd,
                                i64 conn_id,
                                const u8* buf RUT_ASYNC_RETAINED,
                                i64 len,
                                i64 generation = 0,
                                bool more_follows = false,
                                BufferedSendVector* vector RUT_ASYNC_RETAINED = nullptr);

    // Send `len` bytes of `file_fd` starting at `file_off` with sendfile(2):
    // page-cache pages go to the socket without a user-space copy. Writes
    // what the socket takes right away, then continues on POLLOUT inside
    // wait(); the Send completion reports the whole length, as add_send's
    // does. Returns false when no SQE is available or sendfile fails outright.
    // shutdown_when_done ends the write side as soon as the last byte is out
    // (a closing connection's final chunk: the FIN follows the data at once,
    // as nginx does); *wrote_all reports that sendfile took everything now.
    // When it did, shutdown_when_done is false (a keep-alive body that
    // finished in this one call), and the caller allows it
    // (allow_sync_completion — see IoUringEventLoop::submit_send_file, which
    // is the only decider: this is never inferred from nop_inject_result or
    // any other backend state), no SQE is queued at all — there is nothing to
    // complete through the ring, and the caller must account the send
    // synchronously. Otherwise (shutdown_when_done, or allow_sync_completion
    // is false because the caller is already inside a synchronous
    // completion) this always queues an SQE: an injected NOP when
    // nop_inject_result, otherwise the existing POLL_ADD path.
    [[nodiscard]] bool add_send_file(decltype(io_uring_sqe::fd) fd,
                                     i64 conn_id,
                                     decltype(io_uring_sqe::fd) file_fd,
                                     i64 file_off,
                                     i64 len,
                                     i64 generation = 0,
                                     bool shutdown_when_done = false,
                                     bool* wrote_all = nullptr,
                                     bool allow_sync_completion = true);

    // Complete a downstream send the caller already started with a direct
    // write of `written` bytes: a NOP injecting `len` when all bytes were
    // written, else a Send of the remainder whose completion reports `len`.
    [[nodiscard]] bool add_send_after_direct_write(
        decltype(io_uring_sqe::fd) fd,
        i64 conn_id,
        const u8* buf RUT_ASYNC_RETAINED,
        i64 len,
        i64 written,
        i64 generation,
        BufferedSendVector* vector RUT_ASYNC_RETAINED = nullptr,
        i64 extra_flags = 0);
    // Same as add_send but encodes UpstreamSend in user_data.
    [[nodiscard]] bool add_send_upstream(decltype(io_uring_sqe::fd) fd,
                                         i64 conn_id,
                                         const u8* buf RUT_ASYNC_RETAINED,
                                         i64 len,
                                         i64 upstream_episode = 1,
                                         UpstreamGeneration sequence = 0);

    // Submit a connect to upstream.
    // Returns false if SQ is full (no SQE submitted).
    [[nodiscard]] bool add_connect(decltype(io_uring_sqe::fd) fd,
                                   i64 conn_id,
                                   const void* addr,
                                   i64 addr_len,
                                   i64 upstream_episode = 1,
                                   UpstreamGeneration sequence = 0);

    // Cancel outstanding operations for a connection (by user_data match).
    // Only submits cancel SQEs for op types actually in flight.
    // Returns the number of cancel SQEs submitted (for pending_ops tracking).
    [[nodiscard]] CancelCount cancel(decltype(io_uring_sqe::fd) fd,
                                     TokenSlot conn_id,
                                     bool recv_armed,
                                     bool send_armed,
                                     bool upstream_connect_armed,
                                     bool upstream_recv_armed,
                                     bool upstream_send_armed,
                                     bool has_upstream,
                                     IoUpstreamEpisode upstream_episode = 1,
                                     bool yield_armed = false,
                                     YieldTimerGeneration yield_timer_gen = 0,
                                     u8* upstream_cancel_mask = nullptr,
                                     bool* send_cancel_owned = nullptr,
                                     IoRecvGeneration recv_generation = 0,
                                     bool* recv_cancel_owned = nullptr,
                                     YieldTimerGeneration* timer_cancel = nullptr,
                                     UpstreamGeneration connect_generation = 0,
                                     UpstreamGeneration send_generation = 0,
                                     UpstreamGeneration upstream_recv_generation = 0);

#ifdef RUT_TESTING
public:
#else
private:
#endif
    // Encode/decode SQE user_data. Production callers should continue using the
    // typed submit/cancel helpers.
    [[nodiscard]] static u64 recv_user_data(TokenSlot id,
                                            IoUpstreamEpisode episode,
                                            UpstreamGeneration sequence) {
        return sequence ? encode_user_data(
                              id, IoEventType::UpstreamRecv, UpstreamFlight::recv_tag(sequence, 0))
                        : encode_upstream_user_data(id, IoEventType::UpstreamRecv, episode);
    }
    static u64 encode_user_data(u32 conn_id, IoEventType type);
    static u64 encode_user_data(u32 conn_id, IoEventType type, u32 aux);
    static u64 encode_upstream_user_data(u32 conn_id,
                                         IoEventType type,
                                         u32 upstream_episode,
                                         u8 aux = 0);
    static void decode_user_data(u64 data, u32& conn_id, IoEventType& type);
    static void decode_user_data(u64 data, u32& conn_id, IoEventType& type, u32& aux);
    static void decode_user_data(
        u64 data, u32& conn_id, IoEventType& type, u32& aux, u32& upstream_episode);

private:
    using EnterFlags = decltype(io_uring_params::flags);  // RUT_32BIT: ABI io_uring_enter flags.
    using EnterResult = core::Expected<decltype(io_uring_cqe::res), Error>;
    void publish_sqe();
    void publish_cq_head(IoUringPosition head) {
        __atomic_store_n(cq_head, head.value, __ATOMIC_RELEASE);
    }
    [[nodiscard]] EnterResult account_enter_result(EnterResult submitted);
    [[nodiscard]] EnterResult enter_pending(EventCount minimum,
                                            EnterFlags flags,
                                            u64 deadline_ns = 0);
    [[nodiscard]] bool drain_for_shutdown() RUT_UNBORROWED(this);

    class RUT_CONSUMABLE(unconsumed) ShutdownDrain {
        IoUringBackend& owner;
        bool consumed = false;

    public:
        explicit ShutdownDrain(IoUringBackend& backend RUT_LIFETIMEBOUND) RUT_UNBORROWED(backend)
            : owner(backend) {
            if (!owner.drain_for_shutdown()) RUT_TRAP("io_uring shutdown drain failed");
        }
        ShutdownDrain(const ShutdownDrain&) = delete;
        [[nodiscard]] ShutdownDrain& operator=(const ShutdownDrain&) = delete;
        RUT_CALLABLE_WHEN(consumed)
        ~ShutdownDrain() {
            if (!consumed) RUT_TRAP("unused io_uring shutdown drain");
        }
        RUT_CALLABLE_WHEN(unconsumed)
        RUT_SET_TYPESTATE(consumed)
        void consume(IoUringBackend& backend) {
            if (consumed || &owner != &backend || backend.needs_drain)
                RUT_TRAP("invalid io_uring shutdown drain");
            consumed = true;
        }
    };
    void release_drained_storage(RUT_CONSUME_PARAM ShutdownDrain&& proof) RUT_UNBORROWED(this);

    enum class HarvestMode : u8 { Owned, Standalone, L4 };
    [[nodiscard]] EventCount harvest(IoEvent* events,
                                     EventCount max_events,
                                     Connection* conns,
                                     TokenSlot max_conns,
                                     bool wait_for_event,
                                     u64 deadline_ns,
                                     HarvestMode mode);

    template <typename Enter>
    [[nodiscard]] bool flush_pending_nonblocking_impl(Enter&& enter) {
        if (failure_code() != 0) return false;
        if (pending == 0) return true;

        const auto flushed = enter();
        if (!flushed) {
            record_enter_error(flushed.error());
            return false;
        }
        return true;
    }

    [[nodiscard]] bool queue_recv(decltype(io_uring_sqe::fd) fd,
                                  TokenSlot conn_id,
                                  bool bounded,
                                  SqeLength available,
                                  IoRecvGeneration generation);

    // Submit a cancel SQE matching a specific user_data value.
    // conn_id/type/aux are encoded in the cancel CQE's user_data. Pass the real
    // conn_id for tracked close-path cancels, or kCancelConnId for fire-and-
    // forget cancels that should be consumed silently.
    bool cancel_by_user_data(
        u64 target, u32 conn_id, IoEventType type, u32 aux = 0, u32 upstream_episode = 0);

    // Get next available SQE. Returns nullptr if SQ is full.
    io_uring_sqe* get_sqe();
    // Publish one fully initialized SQE and account it in the local pending
    // suffix. get_sqe() proves the SQ occupancy is below the runtime entry
    // count, and with SQPOLL disabled the pending suffix is no larger than
    // that occupancy. If SQPOLL is enabled later, this invariant needs review.
    // get_sqe(), flushing the queued SQEs and retrying once when the SQ is full.
    io_uring_sqe* get_sqe_flushing();

    // Setup provided buffer ring via io_uring_register.
    core::Expected<void, Error> setup_buf_ring();
    // Setup the optional dedicated large ring; failure leaves it unset.
    // Register an optional extra provided-buffer ring; on any failure the ring
    // stays absent (ring/base untouched) and callers fall back.
    void setup_extra_buf_ring(i64 count,
                              i64 size,
                              u16 group,
                              i64 id_base,
                              io_uring_buf_ring** ring_out,
                              MappedArray<u8>& base_out);
    // Detect IORING_NOP_INJECT_RESULT support (Linux 6.10+).
    void probe_nop_inject_result();

    // Submit IORING_OP_READ on timer_fd to receive next tick.
    void submit_timer_read();
    void submit_background_timer_poll();
    bool background_timer_poll_armed = false;

    void record_enter_error(Error error) {
        if (error.code != EINTR) fatal_error.store(error.code, std::memory_order_release);
    }

    // conn_id of a window's token, via the same decode the CQE path uses.
    static u32 terminal_window_conn_id(CompletionUserData user_data) {
        u32 conn_id = 0;
        IoEventType type = IoEventType::Count;
        decode_user_data(user_data, conn_id, type);
        return conn_id;
    }

    void reset_downstream_recv_wait_state() {
        deferred_downstream_recv = {};
        // Defensive: both current callers make the table clearing a no-op
        // (init() runs it with the table not yet allocated, shutdown() unmaps the
        // table right after).  It exists so a future caller that resets without
        // unmapping stays correct.  Walks only the live windows, never the table.
        if (downstream_recv_terminal_windows != nullptr) {
            range_int<1, __int128_t{UINT32_MAX} + 1> capacity;
            range_int<0, UINT32_MAX> start;
            range_int<0, __int128_t{UINT32_MAX} + 1> count;
            range_int<0, __int128_t{UINT32_MAX} + 1> out_count;
            const bool valid = capacity.try_set(downstream_recv_terminal_window_capacity) &&
                               start.try_set(downstream_recv_terminal_window_start) &&
                               count.try_set(downstream_recv_terminal_window_count) &&
                               out_count.try_set(downstream_recv_terminal_out_of_range_windows) &&
                               start.value() < capacity.value() &&
                               count.value() <= capacity.value() &&
                               out_count.value() <= count.value();
            if (valid) {
                using WindowIndex = decltype(downstream_recv_terminal_window_start);
                const auto ring_mask = (capacity - range_constant<1>()).to<WindowIndex>();
                range_int<0, UINT32_MAX> offset;
                while (offset.value() < count.value()) {
                    const auto masked_slot = wrap_seq<RingSeqTag>(start.to<WindowIndex>())
                                                 .next(offset.to<WindowIndex>())
                                                 .raw() &
                                             ring_mask;
                    range_int<0, UINT32_MAX> slot;
                    if (!slot.try_set(masked_slot) || slot.value() >= capacity.value()) break;
                    auto& window = downstream_recv_terminal_windows[slot.index()];
                    const auto conn_id = terminal_window_conn_id(window.user_data);
                    if (downstream_recv_terminal_slots != nullptr &&
                        conn_id < downstream_recv_terminal_slot_capacity)
                        downstream_recv_terminal_slots[conn_id] = {};
                    window = {};
                    const auto next_offset = offset + range_constant<1>();
                    if (next_offset.value() == count.value()) break;
                    if (!offset.try_set(next_offset.value())) break;
                }
            }
        }
        downstream_recv_terminal_window_start = 0;
        downstream_recv_terminal_window_count = 0;
        downstream_recv_terminal_out_of_range_windows = 0;
        downstream_recv_progress_head = 0;
        downstream_recv_progress_valid = false;
    }
};

}  // namespace rut
