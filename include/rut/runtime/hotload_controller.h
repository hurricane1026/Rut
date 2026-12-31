#pragma once

#include "rut/common/checked_arithmetic.h"
#include "rut/common/checked_index_range.h"
#include "rut/common/range_int.h"
#include "rut/common/types.h"
#include "rut/runtime/config_reload_batch.h"
#include "rut/runtime/epoch_pin.h"

namespace rut {

// Opaque typed base tag for loaded program artifact handles so retirement
// queues and coordinators never store raw void* pointers.
struct HotloadArtifactHandle {};

using HotloadRetireFn = void (*)(HotloadArtifactHandle*);

enum class HotloadStatus : u8 {
    Ok = 0,
    InvalidArgument = 1,
    NonMonotonicGeneration = 2,
    TransactionInFlight = 3,
    BusyRetiredFull = 4,
    BatchBusy = 5,
    BatchInvalid = 6,
    BatchUnavailable = 7,
    NoPreparedCandidate = 8,
    TicketExhausted = 9,
};

using HotloadNackReason = HotloadStatus;

enum class HotloadPhase : u8 {
    Idle = 0,
    Prepared = 1,
    Committing = 2,
    ReconcilingRollbackQueued = 3,
    ReconcilingRollbackActive = 4,
    Degraded = 5,
};

enum class HotloadCommitState : u8 {
    Idle = 0,
    Pending = 1,
    Ack = 2,
    Nack = 3,
    ReconcilingRollback = 4,
    NackRolledBack = 5,
    Degraded = 6,
};

// Bounded safe retirement queue for superseded program artifacts.
// Artifacts are only destroyed once epoch/reference reclamation confirms no
// shard still references them. When full, callers fail closed with
// HotloadStatus::BusyRetiredFull instead of leaking or calling dlclose early.
class HotloadEpochRing {
public:
    static constexpr i64 kMaxRetiredArtifacts = 8;

    struct Entry {
        bool occupied = false;
        u64 retired_generation = 0;
        PinnedConfigSlot config_slot{};
        HotloadArtifactHandle* handle = nullptr;
        HotloadRetireFn retire_fn = nullptr;
    };

    HotloadEpochRing() = default;
    HotloadEpochRing(const HotloadEpochRing&) = delete;
    [[nodiscard]] HotloadEpochRing& operator=(const HotloadEpochRing&) = delete;

    ~HotloadEpochRing() { [[maybe_unused]] const i64 reclaimed = reclaim_all_for_shutdown(); }

    [[nodiscard]] bool has_room() const { return count_.value() < kMaxRetiredArtifacts; }
    [[nodiscard]] bool empty() const { return count_.value() == 0; }
    [[nodiscard]] bool full() const { return count_.value() == kMaxRetiredArtifacts; }
    [[nodiscard]] i64 size() const { return count_.value(); }

    [[nodiscard]] HotloadStatus enqueue(u64 retired_generation,
                                        const RouteConfig* config_ptr,
                                        HotloadArtifactHandle* handle,
                                        HotloadRetireFn retire_fn);

    // Reclaims every entry whose retired_generation < min_pinned_generation.
    [[nodiscard]] i64 reclaim_quiescent(u64 min_pinned_generation);

    // Reclaims every entry whose non-null config_ptr is absent from BOTH
    // active_configs (per-shard active_config) AND inflight_request_configs
    // (all active per-connection request_config pins). Inspecting shard
    // active_config alone is NOT a safe RCU grace-period check because
    // in-flight requests may still pin an older config.
    [[nodiscard]] i64 reclaim_unreferenced(const RouteConfig* const* active_configs,
                                           i64 active_count,
                                           const RouteConfig* const* inflight_request_configs,
                                           i64 inflight_request_count);

    // Reclaims all entries only when no shard reports still referencing old
    // state. Fails closed (reclaims 0) on null mask with positive shard_count.
    [[nodiscard]] i64 reclaim_by_mask(const bool* shard_still_referencing_old, i64 shard_count);

    // Unconditionally destroys remaining entries during process shutdown.
    [[nodiscard]] i64 reclaim_all_for_shutdown();

private:
    static void invoke_and_clear(Entry& entry);

    Entry entries_[kMaxRetiredArtifacts]{};
    range_int<0, kMaxRetiredArtifacts + 1> count_{};
};

// Wraps ConfigReloadBatch<Loop, N> with explicit prepare -> commit -> poll
// lifecycle, automatic rollback reconciliation on ConfigBatchOutcome::Partial,
// and deferred artifact retirement via HotloadEpochRing.
template <typename Loop, i64 N>
class HotloadCoordinator {
    static_assert(N > 0 && N <= kMaxShards);

public:
    HotloadCoordinator(Shard<Loop> (&shards)[N],
                       i64 raw_shard_count,
                       u64 initial_generation = 0,
                       const RouteConfig* initial_cfg = nullptr,
                       HotloadArtifactHandle* initial_handle = nullptr,
                       HotloadRetireFn initial_retire_fn = nullptr)
        : batch_(shards, raw_shard_count),
          active_generation_(initial_generation),
          active_config_(PinnedConfigSlot::borrowed(initial_cfg)),
          active_handle_(initial_handle),
          active_retire_fn_(initial_retire_fn) {
        valid_count_ = shard_count_.try_set(raw_shard_count) && raw_shard_count > 0 &&
                       checked_index_range<N>::try_make(shard_count_.value(), &indices_);
        if (valid_count_) {
            u64 max_existing_ticket = 0;
            for (const auto index : indices_) {
                const u64 shard_ticket = index.at(shards).control.tracked_ticket();
                if (shard_ticket > max_existing_ticket) max_existing_ticket = shard_ticket;
            }
            next_ticket_ = advance_ticket(max_existing_ticket);
        }
    }

    HotloadCoordinator(const HotloadCoordinator&) = delete;
    [[nodiscard]] HotloadCoordinator& operator=(const HotloadCoordinator&) = delete;

    ~HotloadCoordinator() { shutdown(); }

    // Deterministically retires candidate, active, and all epoch-ring handles
    // after all shard threads have joined. Idempotent.
    void shutdown() {
        if (candidate_retire_fn_ != nullptr) {
            HotloadRetireFn fn = candidate_retire_fn_;
            HotloadArtifactHandle* handle = candidate_handle_;
            clear_candidate();
            fn(handle);
        }
        if (active_retire_fn_ != nullptr) {
            HotloadRetireFn fn = active_retire_fn_;
            HotloadArtifactHandle* handle = active_handle_;
            active_handle_ = nullptr;
            active_retire_fn_ = nullptr;
            active_config_.set_borrowed(nullptr);
            fn(handle);
        }
        [[maybe_unused]] const i64 reclaimed = retired_ring_.reclaim_all_for_shutdown();
    }

    [[nodiscard]] u64 active_generation() const { return active_generation_; }
    [[nodiscard]] u64 candidate_generation() const { return candidate_generation_; }
    [[nodiscard]] const RouteConfig* active_config() const { return active_config_.config_ptr(); }
    [[nodiscard]] HotloadArtifactHandle* active_handle() const { return active_handle_; }
    [[nodiscard]] HotloadPhase phase() const { return phase_; }
    [[nodiscard]] i64 retired_count() const { return retired_ring_.size(); }
    [[nodiscard]] bool retired_full() const { return retired_ring_.full(); }

    [[nodiscard]] HotloadNackReason prepare(u64 generation,
                                            const RouteConfig* candidate_cfg,
                                            HotloadArtifactHandle* candidate_handle,
                                            HotloadRetireFn retire_fn) {
        if (!valid_count_ || candidate_cfg == nullptr) return HotloadStatus::InvalidArgument;
        if (phase_ != HotloadPhase::Idle) return HotloadStatus::TransactionInFlight;
        if (generation == 0 || generation <= active_generation_)
            return HotloadStatus::NonMonotonicGeneration;
        if (!retired_ring_.has_room()) return HotloadStatus::BusyRetiredFull;
        if (!Shard<Loop>::candidate_valid(candidate_cfg, shard_count_.value()))
            return HotloadStatus::BatchInvalid;
        if (!ShardControlBlock::valid_tracked_ticket(next_ticket_) ||
            next_ticket_ >= ShardControlBlock::kTrackedMaxTicket)
            return HotloadStatus::TicketExhausted;

        candidate_generation_ = generation;
        candidate_config_.set_borrowed(candidate_cfg);
        candidate_handle_ = candidate_handle;
        candidate_retire_fn_ = retire_fn;
        phase_ = HotloadPhase::Prepared;
        return HotloadStatus::Ok;
    }

    void abort_prepared() {
        if (phase_ != HotloadPhase::Prepared) return;
        retire_candidate_immediately();
        phase_ = HotloadPhase::Idle;
    }

    [[nodiscard]] HotloadStatus begin_commit() {
        if (phase_ != HotloadPhase::Prepared) return HotloadStatus::NoPreparedCandidate;
        if (!ShardControlBlock::valid_tracked_ticket(next_ticket_))
            return HotloadStatus::TicketExhausted;
        const u64 ticket = next_ticket_;
        const auto start = batch_.begin(candidate_config_.config_ptr(), ticket);
        switch (start) {
            case ConfigBatchStart::Started:
                commit_ticket_ = ticket;
                next_ticket_ = advance_ticket(ticket);
                phase_ = HotloadPhase::Committing;
                return HotloadStatus::Ok;
            case ConfigBatchStart::Busy:
                return HotloadStatus::BatchBusy;
            case ConfigBatchStart::Invalid:
                return HotloadStatus::BatchInvalid;
            case ConfigBatchStart::Unavailable:
                return HotloadStatus::BatchUnavailable;
        }
        return HotloadStatus::BatchInvalid;
    }

    [[nodiscard]] HotloadCommitState cancel_commit() {
        if (phase_ != HotloadPhase::Committing) return poll_commit();
        [[maybe_unused]] const auto snap = batch_.cancel_queued(commit_ticket_);
        return poll_commit();
    }

    [[nodiscard]] HotloadCommitState poll_commit() {
        if (phase_ == HotloadPhase::Idle || phase_ == HotloadPhase::Prepared)
            return HotloadCommitState::Idle;
        if (phase_ == HotloadPhase::Degraded) return HotloadCommitState::Degraded;
        if (phase_ == HotloadPhase::ReconcilingRollbackQueued ||
            phase_ == HotloadPhase::ReconcilingRollbackActive)
            return reconcile_step();

        const auto snap = batch_.poll(commit_ticket_);
        switch (snap.outcome) {
            case ConfigBatchOutcome::Pending:
                return HotloadCommitState::Pending;
            case ConfigBatchOutcome::Installed: {
                if (!batch_.consume(commit_ticket_)) {
                    phase_ = HotloadPhase::Degraded;
                    return HotloadCommitState::Degraded;
                }
                if (active_config_.config_ptr() != nullptr || active_handle_ != nullptr ||
                    active_retire_fn_ != nullptr) {
                    const auto enq = retired_ring_.enqueue(active_generation_,
                                                           active_config_.config_ptr(),
                                                           active_handle_,
                                                           active_retire_fn_);
                    if (enq != HotloadStatus::Ok) {
                        phase_ = HotloadPhase::Degraded;
                        return HotloadCommitState::Degraded;
                    }
                }
                active_generation_ = candidate_generation_;
                active_config_.set_borrowed(candidate_config_.config_ptr());
                active_handle_ = candidate_handle_;
                active_retire_fn_ = candidate_retire_fn_;
                clear_candidate();
                phase_ = HotloadPhase::Idle;
                return HotloadCommitState::Ack;
            }
            case ConfigBatchOutcome::Rejected:
            case ConfigBatchOutcome::Cancelled: {
                if (!batch_.consume(commit_ticket_)) {
                    phase_ = HotloadPhase::Degraded;
                    return HotloadCommitState::Degraded;
                }
                retire_candidate_immediately();
                phase_ = HotloadPhase::Idle;
                return HotloadCommitState::Nack;
            }
            case ConfigBatchOutcome::Partial: {
                if (!batch_.consume(commit_ticket_)) {
                    phase_ = HotloadPhase::Degraded;
                    return HotloadCommitState::Degraded;
                }
                if (active_config_.config_ptr() == nullptr) {
                    // No known-good active config to roll back to; retain candidate to avoid UAF.
                    phase_ = HotloadPhase::Degraded;
                    return HotloadCommitState::Degraded;
                }
                phase_ = HotloadPhase::ReconcilingRollbackQueued;
                return HotloadCommitState::ReconcilingRollback;
            }
            case ConfigBatchOutcome::Stale:
                phase_ = HotloadPhase::Degraded;
                return HotloadCommitState::Degraded;
        }
        phase_ = HotloadPhase::Degraded;
        return HotloadCommitState::Degraded;
    }

    [[nodiscard]] HotloadCommitState reconcile_step() {
        if (phase_ == HotloadPhase::ReconcilingRollbackQueued) {
            if (!ShardControlBlock::valid_tracked_ticket(next_ticket_)) {
                phase_ = HotloadPhase::Degraded;
                return HotloadCommitState::Degraded;
            }
            const u64 ticket = next_ticket_;
            const auto start = batch_.begin(active_config_.config_ptr(), ticket);
            if (start == ConfigBatchStart::Started) {
                rollback_ticket_ = ticket;
                next_ticket_ = advance_ticket(ticket);
                phase_ = HotloadPhase::ReconcilingRollbackActive;
                return HotloadCommitState::ReconcilingRollback;
            }
            if (start == ConfigBatchStart::Busy) return HotloadCommitState::ReconcilingRollback;
            phase_ = HotloadPhase::Degraded;
            return HotloadCommitState::Degraded;
        }
        if (phase_ == HotloadPhase::ReconcilingRollbackActive) {
            const auto snap = batch_.poll(rollback_ticket_);
            if (snap.outcome == ConfigBatchOutcome::Pending)
                return HotloadCommitState::ReconcilingRollback;
            if (snap.outcome == ConfigBatchOutcome::Installed) {
                if (!batch_.consume(rollback_ticket_)) {
                    phase_ = HotloadPhase::Degraded;
                    return HotloadCommitState::Degraded;
                }
                // Candidate was installed on at least one shard before rollback, so retire
                // it through the epoch ring under its own candidate_generation_ rather than
                // active_generation_ or freeing synchronously — requests admitted during the
                // partial install may still pin candidate_generation_.
                if (candidate_config_.config_ptr() != nullptr || candidate_handle_ != nullptr ||
                    candidate_retire_fn_ != nullptr) {
                    const auto enq = retired_ring_.enqueue(candidate_generation_,
                                                           candidate_config_.config_ptr(),
                                                           candidate_handle_,
                                                           candidate_retire_fn_);
                    if (enq != HotloadStatus::Ok) {
                        phase_ = HotloadPhase::Degraded;
                        return HotloadCommitState::Degraded;
                    }
                }
                clear_candidate();
                phase_ = HotloadPhase::Idle;
                return HotloadCommitState::NackRolledBack;
            }
            [[maybe_unused]] const bool consumed = batch_.consume(rollback_ticket_);
            phase_ = HotloadPhase::Degraded;
            return HotloadCommitState::Degraded;
        }
        return poll_commit();
    }

    [[nodiscard]] i64 reclaim_quiescent(u64 min_pinned_generation) {
        return retired_ring_.reclaim_quiescent(min_pinned_generation);
    }

    [[nodiscard]] i64 reclaim_retired(const bool* shard_still_referencing_old) {
        if (!valid_count_) return 0;
        return retired_ring_.reclaim_by_mask(shard_still_referencing_old, shard_count_.value());
    }

    // Reclaims retired artifacts only when the coordinator is Idle (so all shards
    // have synchronized on active_config_ through ConfigReloadBatch completion)
    // AND neither active_config_ nor any in-flight request's pinned config (e.g.
    // conn.request_config) still references them. Avoids any cross-thread read of
    // worker-owned non-atomic Shard::active_config and fails closed (returns 0)
    // whenever a commit, rollback, or degraded state is active.
    [[nodiscard]] i64 reclaim_after_pin_scan(const RouteConfig* const* inflight_request_configs,
                                             i64 inflight_request_count) {
        if (!valid_count_ || phase_ != HotloadPhase::Idle) return 0;
        const RouteConfig* active_ptrs[1] = {active_config_.config_ptr()};
        const i64 active_count = active_config_.config_ptr() != nullptr ? 1 : 0;
        return retired_ring_.reclaim_unreferenced(
            active_ptrs, active_count, inflight_request_configs, inflight_request_count);
    }

private:
    [[nodiscard]] static constexpr u64 advance_ticket(u64 current) {
        u64 next = 0;
        if (current >= ShardControlBlock::kTrackedMaxTicket || add_overflow(current, u64{1}, &next))
            return 0;
        return next;
    }

    void clear_candidate() {
        candidate_generation_ = 0;
        candidate_config_.set_borrowed(nullptr);
        candidate_handle_ = nullptr;
        candidate_retire_fn_ = nullptr;
    }

    void retire_candidate_immediately() {
        HotloadRetireFn fn = candidate_retire_fn_;
        HotloadArtifactHandle* handle = candidate_handle_;
        clear_candidate();
        if (fn != nullptr) fn(handle);
    }

    ConfigReloadBatch<Loop, N> batch_;
    checked_index_range<N> indices_{};
    range_int<0, __int128_t{N} + 1> shard_count_{};
    bool valid_count_ = false;

    u64 active_generation_ = 0;
    PinnedConfigSlot active_config_{};
    HotloadArtifactHandle* active_handle_ = nullptr;
    HotloadRetireFn active_retire_fn_ = nullptr;

    u64 candidate_generation_ = 0;
    PinnedConfigSlot candidate_config_{};
    HotloadArtifactHandle* candidate_handle_ = nullptr;
    HotloadRetireFn candidate_retire_fn_ = nullptr;

    u64 next_ticket_ = 1;
    u64 commit_ticket_ = 0;
    u64 rollback_ticket_ = 0;
    HotloadPhase phase_ = HotloadPhase::Idle;
    HotloadEpochRing retired_ring_{};
};

// Compact control-plane binary frame codec (prepare / commit / rollback / ACK / NACK).
enum class HotloadControlOp : u8 {
    PrepareProgram = 1,
    Commit = 2,
    ApplyEndpointSnapshot = 3,
    ApplySniSnapshot = 4,
    Ack = 5,
    Nack = 6,
    Rollback = 7,
};

enum class HotloadFrameError : u8 {
    Ok = 0,
    NullBuffer = 1,
    TruncatedHeader = 2,
    InvalidMagic = 3,
    UnsupportedVersion = 4,
    InvalidOp = 5,
    NonZeroReserved = 6,
    OversizedPayload = 7,
    TruncatedPayload = 8,
    ChecksumMismatch = 9,
    BufferTooSmall = 10,
    DigestFailed = 11,
};

struct HotloadControlHeader {
    static constexpr u64 kMagic = 0x52555448u;  // "RUTH"
    static constexpr u16 kVersion = 1u;
    static constexpr i64 kHeaderSize = 56;
    static constexpr i64 kMaxPayloadLen = 16LL * 1024LL * 1024LL;
    static constexpr i64 kSha256Size = 32;

    u64 magic = kMagic;
    u16 version = kVersion;
    HotloadControlOp op = HotloadControlOp::PrepareProgram;
    u16 status_code = 0;
    u64 generation = 0;
    i64 payload_len = 0;
    u8 sha256[kSha256Size]{};
};

[[nodiscard]] bool compute_hotload_sha256(const u8* data,
                                          i64 len,
                                          u8 out_digest[HotloadControlHeader::kSha256Size]);

[[nodiscard]] HotloadFrameError encode_hotload_frame(
    const HotloadControlHeader& header, const u8* payload, u8* out_buf, i64 out_cap, i64* out_len);

[[nodiscard]] HotloadFrameError decode_hotload_frame(const u8* in_buf,
                                                     i64 in_len,
                                                     HotloadControlHeader* out_header,
                                                     const u8** out_payload = nullptr);

}  // namespace rut
