#include "rut/runtime/access_log_live_writer.h"

#include "rut/common/checked_arithmetic.h"
#include "rut/common/checked_index_range.h"
#include "rut/common/modular_int.h"
#include "rut/common/range_int.h"
#include "rut/platform/write.h"
#include "safecpp/checked_index_range.h"
#include <utility>

#include <errno.h>
#include <poll.h>
#ifdef __APPLE__
#include <fcntl.h>
#else
#include <sys/eventfd.h>
#endif
#include <unistd.h>

namespace rut {
namespace {

void close_notification(i32 fd) {
    if (fd >= 0 && ::close(fd) != 0)
        platform::write_diagnostic(
            "Failed to close SourceLive access log notification descriptor\n");
}

// Linux uses a counter fd; macOS uses an atomic, nonblocking pipe wakeup.
// The ring owns the data; notifications may safely coalesce on saturation.
i32 create_notification(i32& write_fd) {
#ifdef __APPLE__
    int fds[2];
    if (pipe(fds) < 0) return -1;
    for (int fd : fds) {
        if (fcntl(fd, F_SETFL, O_NONBLOCK) < 0 || fcntl(fd, F_SETFD, FD_CLOEXEC) < 0) {
            const int error = errno;
            close_notification(fds[0]);
            close_notification(fds[1]);
            errno = error;
            return -1;
        }
    }
    write_fd = fds[1];
    return fds[0];
#else
    write_fd = eventfd(0u, EFD_NONBLOCK | EFD_CLOEXEC);
    return write_fd;
#endif
}

constexpr u64 encode_fatal(SourceLiveAccessLogFatalKind kind, u8 ring_index, i32 system_error) {
    const auto kErrorBits = bounded_remainder<u64{1} << 32u>(
        (range_int{system_error} + range_constant<0x100000000LL>()).to_u64());
    return range_int{std::to_underlying(kind)}.to_u64() | (range_int{ring_index}.to_u64() << 8u) |
           kErrorBits.scaled_by<u64{1} << 16u>().to_u64();
}

SourceLiveAccessLogFatal decode_fatal(u64 encoded) {
    if (encoded == 0u) return {};
    SourceLiveAccessLogFatal fatal{};
    fatal.kind = static_cast<SourceLiveAccessLogFatalKind>(encoded & 0xffu);
    fatal.ring_index = bounded_remainder<256>(encoded >> 8u).to<u8>();
    const auto kErrorBits = bounded_remainder<u64{1} << 32u>(encoded >> 16u);
    fatal.system_error =
        kErrorBits.value() <= INT32_MAX
            ? kErrorBits.min(range_constant<INT32_MAX>()).to<int>()
            : (kErrorBits.max(range_constant<0x80000000LL>()) - range_constant<0x100000000LL>())
                  .to<int>();
    return fatal;
}

[[nodiscard]] constexpr u64 poll_revents_bits(short revents) {
    return bounded_remainder<0x10000u>((range_int{revents} + range_constant<0x10000>()).to_u64())
        .to_u64();
}

constexpr u64 kPollErrorMask = range_constant<POLLERR>().to_u64() |
                               range_constant<POLLHUP>().to_u64() |
                               range_constant<POLLNVAL>().to_u64();

}  // namespace

SourceLiveAccessLogSession::~SourceLiveAccessLogSession() {
    if (state_.load(std::memory_order_acquire) == State::Running) {
        if (finish().status != SourceLiveAccessLogFinishStatus::Success)
            platform::write_diagnostic("Failed to finish SourceLive access log session\n");
    } else {
        close_owned();
    }
}

core::Expected<void, SourceLiveAccessLogStartError> SourceLiveAccessLogSession::start(
    SourceAccessLogFd&& output, LiveAccessLogRing* const* rings, u32 ring_count) {
    SourceLiveAccessLogRingBinding bindings[kMaxRings]{};
    if (rings != nullptr && ring_count <= kMaxRings)
        for (::safecpp::range_int<0, __int128_t{kMaxRings} + 1> i; i < ring_count; ++i)
            bindings[i.index()].ring = rings[i.index()];
    return start_impl(static_cast<SourceAccessLogFd&&>(output),
                      rings != nullptr ? bindings : nullptr,
                      ring_count,
                      true);
}

core::Expected<void, SourceLiveAccessLogStartError> SourceLiveAccessLogSession::start(
    SourceAccessLogFd&& output, const SourceLiveAccessLogRingBinding* bindings, u32 ring_count) {
    return start_impl(static_cast<SourceAccessLogFd&&>(output), bindings, ring_count, false);
}

core::Expected<void, SourceLiveAccessLogStartError> SourceLiveAccessLogSession::start_host(
    SourceAccessLogFd&& output,
    const SourceLiveAccessLogHostRingBinding* bindings,
    u32 ring_count) {
    SourceLiveAccessLogRingBinding base_bindings[kMaxRings]{};
    SourceLiveAccessLogHostRing* host_rings[kMaxRings]{};
    if (bindings != nullptr && ring_count <= kMaxRings) {
        for (::safecpp::range_int<0, __int128_t{kMaxRings} + 1> i; i < ring_count; ++i) {
            base_bindings[i.index()] = {bindings[i.index()].ring, bindings[i.index()].lease};
            host_rings[i.index()] = bindings[i.index()].host_ring;
        }
    }
    return start_impl(static_cast<SourceAccessLogFd&&>(output),
                      bindings != nullptr ? base_bindings : nullptr,
                      ring_count,
                      false,
                      bindings != nullptr ? host_rings : nullptr);
}

core::Expected<void, SourceLiveAccessLogStartError> SourceLiveAccessLogSession::start_impl(
    SourceAccessLogFd&& output,
    const SourceLiveAccessLogRingBinding* bindings,
    u32 ring_count,
    bool allow_unleased,
    SourceLiveAccessLogHostRing* const* host_rings) {
    if (state_.load(std::memory_order_acquire) != State::New)
        return core::make_unexpected(SourceLiveAccessLogStartError{
            SourceLiveAccessLogStartErrorKind::InvalidLifecycle, kSourceLiveAccessLogNoRing, 0});
    if (!output)
        return core::make_unexpected(SourceLiveAccessLogStartError{
            SourceLiveAccessLogStartErrorKind::InvalidOutput, kSourceLiveAccessLogNoRing, 0});
    if (bindings == nullptr || ring_count == 0u || ring_count > kMaxRings)
        return core::make_unexpected(SourceLiveAccessLogStartError{
            SourceLiveAccessLogStartErrorKind::InvalidRingCount, kSourceLiveAccessLogNoRing, 0});

    for (::safecpp::range_int<0, __int128_t{kMaxRings} + 1> i; i < ring_count; ++i) {
        if (bindings[i.index()].ring == nullptr)
            return core::make_unexpected(
                SourceLiveAccessLogStartError{SourceLiveAccessLogStartErrorKind::NullRing,
                                              bounded_remainder<256>(i.to<unsigned>()).to<u8>(),
                                              0});
        for (::safecpp::range_int<0, __int128_t{kMaxRings} + 1> j; j < i.to<unsigned>(); ++j) {
            if (bindings[i.index()].ring == bindings[j.index()].ring)
                return core::make_unexpected(
                    SourceLiveAccessLogStartError{SourceLiveAccessLogStartErrorKind::DuplicateRing,
                                                  bounded_remainder<256>(i.to<unsigned>()).to<u8>(),
                                                  0});
        }
        if (!allow_unleased && bindings[i.index()].lease == nullptr)
            return core::make_unexpected(
                SourceLiveAccessLogStartError{SourceLiveAccessLogStartErrorKind::NullLease,
                                              bounded_remainder<256>(i.to<unsigned>()).to<u8>(),
                                              0});
        if (bindings[i.index()].lease != nullptr) {
            for (::safecpp::range_int<0, __int128_t{kMaxRings} + 1> j; j < i.to<unsigned>(); ++j) {
                if (bindings[i.index()].lease == bindings[j.index()].lease)
                    return core::make_unexpected(SourceLiveAccessLogStartError{
                        SourceLiveAccessLogStartErrorKind::DuplicateLease,
                        bounded_remainder<256>(i.to<unsigned>()).to<u8>(),
                        0});
            }
        }
        if (host_rings != nullptr) {
            if (host_rings[i.index()] == nullptr ||
                !host_rings[i.index()]->binding_valid(bindings[i.index()].ring,
                                                      bindings[i.index()].lease))
                return core::make_unexpected(SourceLiveAccessLogStartError{
                    SourceLiveAccessLogStartErrorKind::InvalidRingState,
                    bounded_remainder<256>(i.to<unsigned>()).to<u8>(),
                    0});
            for (::safecpp::range_int<0, __int128_t{kMaxRings} + 1> j; j < i.to<unsigned>(); ++j) {
                if (host_rings[i.index()] == host_rings[j.index()])
                    return core::make_unexpected(SourceLiveAccessLogStartError{
                        SourceLiveAccessLogStartErrorKind::InvalidRingState,
                        bounded_remainder<256>(i.to<unsigned>()).to<u8>(),
                        0});
            }
        }
        const u64 published =
            bindings[i.index()].ring->published_pos.load(std::memory_order_acquire);
        const u64 committed =
            bindings[i.index()].ring->committed_pos.load(std::memory_order_acquire);
        const u64 pending =
            wrap_seq<RingSeqTag>(published).distance_since(wrap_seq<RingSeqTag>(committed));
        if (pending > LiveAccessLogRing::kCapacity)
            return core::make_unexpected(
                SourceLiveAccessLogStartError{SourceLiveAccessLogStartErrorKind::InvalidRingState,
                                              bounded_remainder<256>(i.to<unsigned>()).to<u8>(),
                                              0});
    }

    ring_count_ = ring_count;
    for (::safecpp::range_int<0, __int128_t{kMaxRings} + 1> i; i < ring_count_; ++i) {
        rings_[i.index()] = bindings[i.index()].ring;
        host_rings_[i.index()] = host_rings != nullptr ? host_rings[i.index()] : nullptr;
        if (bindings[i.index()].lease == nullptr) continue;
        SourceLiveAccessLogSession* expected = nullptr;
        if (!bindings[i.index()].lease->compare_exchange_strong(
                expected, this, std::memory_order_acq_rel, std::memory_order_acquire)) {
            const SourceLiveAccessLogStartError error{
                SourceLiveAccessLogStartErrorKind::LeaseConflict,
                bounded_remainder<256>(i.to<unsigned>()).to<u8>(),
                0};
            release_ring_borrows();
            return core::make_unexpected(error);
        }
        leases_[i.index()] = bindings[i.index()].lease;
    }

    const i32 data_fd = create_notification(data_signal_fd_);
    if (data_fd < 0) {
        release_ring_borrows();
        return core::make_unexpected(SourceLiveAccessLogStartError{
            SourceLiveAccessLogStartErrorKind::DataEventCreate, kSourceLiveAccessLogNoRing, errno});
    }
    const i32 stop_fd = create_notification(stop_signal_fd_);
    if (stop_fd < 0) {
        const i32 saved_errno = errno;
        if (data_signal_fd_ != data_fd) close_notification(data_signal_fd_);
        data_signal_fd_ = -1;
        close_notification(data_fd);
        release_ring_borrows();
        return core::make_unexpected(
            SourceLiveAccessLogStartError{SourceLiveAccessLogStartErrorKind::StopEventCreate,
                                          kSourceLiveAccessLogNoRing,
                                          saved_errno});
    }

    next_ring_ = 0u;
    data_event_fd_ = data_fd;
    stop_event_fd_ = stop_fd;
    output_ = static_cast<SourceAccessLogFd&&>(output);
    fatal_state_.store(0u, std::memory_order_relaxed);
    writer_terminal_.store(false, std::memory_order_relaxed);
    stop_requested_.store(false, std::memory_order_relaxed);

    const i32 create_result = ::pthread_create(&writer_, nullptr, writer_entry, this);
    if (create_result != 0) {
        close_owned();
        return core::make_unexpected(
            SourceLiveAccessLogStartError{SourceLiveAccessLogStartErrorKind::ThreadCreate,
                                          kSourceLiveAccessLogNoRing,
                                          create_result});
    }
    writer_started_ = true;
    state_.store(State::Running, std::memory_order_release);
    return {};
}

SourceLiveAccessLogNotifyStatus SourceLiveAccessLogSession::notify(u32 ring_index) {
    if (state_.load(std::memory_order_acquire) != State::Running)
        return SourceLiveAccessLogNotifyStatus::InvalidLifecycle;
    if (ring_index >= ring_count_) return SourceLiveAccessLogNotifyStatus::InvalidRingIndex;
    if (fatal().kind != SourceLiveAccessLogFatalKind::None)
        return SourceLiveAccessLogNotifyStatus::Fatal;

    const u64 one = 1u;
    for (;;) {
        const ssize_t written = ::write(data_signal_fd_, &one, sizeof(one));
        if (written == range_int<sizeof(one), __int128_t{sizeof(one)} + 1>{}.to<i64>())
            return SourceLiveAccessLogNotifyStatus::Notified;
        if (written < 0 && errno == EINTR) continue;
        if (written < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
            return SourceLiveAccessLogNotifyStatus::Coalesced;
        const i32 system_error = written < 0 ? errno : 0;
        publish_fatal(SourceLiveAccessLogFatalKind::Notify,
                      bounded_remainder<256>(ring_index).to<u8>(),
                      system_error);
        return SourceLiveAccessLogNotifyStatus::Fatal;
    }
}

SourceLiveAccessLogFinishResult SourceLiveAccessLogSession::finish() {
    State expected = State::Running;
    if (!state_.compare_exchange_strong(
            expected, State::Finishing, std::memory_order_acq_rel, std::memory_order_acquire))
        return {};

    stop_requested_.store(true, std::memory_order_release);
    if (!signal_event(stop_signal_fd_)) {
        // The data event can wake the writer independently of the stop event.
        if (!signal_event(data_signal_fd_))
            platform::write_diagnostic(
                "Failed to wake SourceLive access log writer for shutdown\n");
    }

    if (writer_started_) {
        const i32 join_result = ::pthread_join(writer_, nullptr);
        writer_started_ = false;
        if (join_result != 0)
            publish_fatal(
                SourceLiveAccessLogFatalKind::Protocol, kSourceLiveAccessLogNoRing, join_result);
    }
    close_owned();
    state_.store(State::Finished, std::memory_order_release);
    const SourceLiveAccessLogFatal observed = fatal();
    if (observed.kind != SourceLiveAccessLogFatalKind::None)
        return {SourceLiveAccessLogFinishStatus::Fatal, observed};
    return {SourceLiveAccessLogFinishStatus::Success, {}};
}

SourceLiveAccessLogFatal SourceLiveAccessLogSession::fatal() const {
    return decode_fatal(fatal_state_.load(std::memory_order_acquire));
}

bool SourceLiveAccessLogSession::producer_binding_valid(
    const LiveAccessLogRing* ring,
    u32 ring_index,
    const SourceLiveAccessLogLeaseSlot* lease) const {
    return state_.load(std::memory_order_acquire) == State::Running && ring != nullptr &&
           ring_index < ring_count_ && rings_[ring_index] == ring && leases_[ring_index] == lease &&
           host_rings_[ring_index] == nullptr &&
           (lease == nullptr || lease->load(std::memory_order_acquire) == this);
}

bool SourceLiveAccessLogSession::producer_host_binding_valid(
    const LiveAccessLogRing* ring,
    const SourceLiveAccessLogHostRing* host_ring,
    u32 ring_index,
    const SourceLiveAccessLogLeaseSlot* lease) const {
    return state_.load(std::memory_order_acquire) == State::Running && ring != nullptr &&
           host_ring != nullptr && ring_index < ring_count_ && rings_[ring_index] == ring &&
           host_rings_[ring_index] == host_ring && leases_[ring_index] == lease &&
           host_ring->binding_valid(ring, lease) &&
           (lease == nullptr || lease->load(std::memory_order_acquire) == this);
}

bool SourceLiveAccessLogSession::running() const {
    return state_.load(std::memory_order_acquire) == State::Running;
}

void SourceLiveAccessLogSession::report_producer_fatal(SourceLiveAccessLogFatalKind kind,
                                                       u32 ring_index,
                                                       i32 system_error) {
    if (kind != SourceLiveAccessLogFatalKind::RingFull &&
        kind != SourceLiveAccessLogFatalKind::Protocol)
        kind = SourceLiveAccessLogFatalKind::Protocol;
    range_int<0, kSourceLiveAccessLogNoRing> bounded_ring;
    const u8 bounded_index =
        bounded_ring.try_set(ring_index) ? bounded_ring.to<u8>() : kSourceLiveAccessLogNoRing;
    publish_fatal(kind, bounded_index, system_error);
}

void* SourceLiveAccessLogSession::writer_entry(void* opaque) {
    static_cast<SourceLiveAccessLogSession*>(opaque)->writer_run();
    return nullptr;
}

void SourceLiveAccessLogSession::writer_run() {
    for (;;) {
        if (writer_terminal_.load(std::memory_order_acquire)) return;

        struct pollfd events[2] = {
            {data_event_fd_, POLLIN, 0},
            {stop_event_fd_, POLLIN, 0},
        };
        i32 poll_result;
        do {
            poll_result = ::poll(events, 2u, -1);
        } while (poll_result < 0 && errno == EINTR);
        if (poll_result < 0) {
            publish_writer_fatal(
                SourceLiveAccessLogFatalKind::Poll, kSourceLiveAccessLogNoRing, errno);
            return;
        }
        if (poll_result == 0) continue;
        for (const struct pollfd& event : events) {
            if ((poll_revents_bits(event.revents) & kPollErrorMask) != 0u) {
                publish_writer_fatal(
                    SourceLiveAccessLogFatalKind::Poll, kSourceLiveAccessLogNoRing, 0);
                return;
            }
        }
        if ((poll_revents_bits(events[0].revents) & range_constant<POLLIN>().to_u64()) != 0u &&
            !drain_event_counter(data_event_fd_))
            return;
        if ((poll_revents_bits(events[1].revents) & range_constant<POLLIN>().to_u64()) != 0u &&
            !drain_event_counter(stop_event_fd_))
            return;
        if (writer_terminal_.load(std::memory_order_acquire)) return;

        for (;;) {
            const bool progressed = service_round();
            if (writer_terminal_.load(std::memory_order_acquire)) return;
            if (!progressed) break;
        }
        if (stop_requested_.load(std::memory_order_acquire)) return;
    }
}

bool SourceLiveAccessLogSession::service_round() {
    range_int<1, __int128_t{kMaxRings} + 1> ring_count;
    if (!ring_count.try_set(ring_count_)) return false;
    bool progressed = false;
    range_int<0, kMaxRings> start;
    if (!start.try_set(next_ring_)) start = {};
    checked_index_range<kMaxRings> ring_offsets;
    if (!checked_index_range<kMaxRings>::try_make(ring_count.value(), &ring_offsets)) return false;
    for (const auto offset : ring_offsets) {
        const u64 ring_slot = (start + offset).to_u64() % ring_count.to_u64();
        range_int<0, kMaxRings> ring;
        if (!ring.try_set(ring_slot)) {
            publish_writer_fatal(
                SourceLiveAccessLogFatalKind::Protocol, kSourceLiveAccessLogNoRing, 0);
            return progressed;
        }
        const auto ring_index = ring.to<decltype(ring_count_)>();
        LiveAccessLogPeek peek = rings_[ring_index]->peek();
        if (!peek.valid) continue;
        if (peek.entry == nullptr) {
            publish_writer_fatal(SourceLiveAccessLogFatalKind::Protocol,
                                 bounded_remainder<256>(ring_index).to<u8>(),
                                 0);
            return progressed;
        }
        const u64 position = peek.position;
        const AccessLogEntry entry = *peek.entry;
        char host_line[kAccessLogDownstreamHostLineCapacity];
        char request_bytes_line[kAccessLogDownstreamRequestBytesLineCapacity];
        u32 line_length = 0u;
        const char* line = nullptr;
        if (host_rings_[ring_index] != nullptr) {
            const SourceLiveAccessLogHostSlot& slot =
                host_rings_[ring_index]->slots[position & SourceLiveAccessLogHostRing::kMask];
            if (slot.start_position != position ||
                slot.record.record_schema != kAccessLogDownstreamHostRecordSchema) {
                publish_writer_fatal(SourceLiveAccessLogFatalKind::Protocol,
                                     bounded_remainder<256>(ring_index).to<u8>(),
                                     0);
                return progressed;
            }
            const AccessLogDownstreamHostRecord host_record = slot.record;
            line_length = format_access_log_downstream_host_line(
                entry, host_record, host_line, sizeof(host_line));
            line = host_line;
        } else {
            line_length = format_access_log_downstream_request_bytes_line(
                entry, request_bytes_line, sizeof(request_bytes_line));
            line = request_bytes_line;
        }
        // Drop the only borrowed slot pointer before any commit can make the
        // slot reusable by its producer.
        peek = {};
        if (line_length == 0u) {
            publish_writer_fatal(SourceLiveAccessLogFatalKind::Protocol,
                                 bounded_remainder<256>(ring_index).to<u8>(),
                                 0);
            return progressed;
        }
        if (!write_record(ring_index, position, line, line_length)) return progressed;
        progressed = true;
    }
    const u64 next_slot = (start + range_constant<1>()).to_u64() % ring_count.to_u64();
    range_int<0, kMaxRings> next_ring;
    next_ring_ = next_ring.try_set(next_slot) ? next_ring.to<decltype(next_ring_)>() : 0u;
    return progressed;
}

bool SourceLiveAccessLogSession::write_record(u32 ring_index,
                                              u64 position,
                                              const char* line,
                                              u32 line_length) {
    range_int<0, kMaxRings> ring;
    if (!ring.try_set(ring_index)) {
        publish_writer_fatal(SourceLiveAccessLogFatalKind::Protocol, kSourceLiveAccessLogNoRing, 0);
        return false;
    }
    const u32 line_capacity = host_rings_[ring.index()] != nullptr
                                  ? kAccessLogDownstreamHostLineCapacity
                                  : kAccessLogDownstreamRequestBytesLineCapacity;
    if (line == nullptr || line_length == 0u || line_length > line_capacity) {
        publish_writer_fatal(SourceLiveAccessLogFatalKind::Protocol, ring.to<u8>(), 0);
        return false;
    }

    u32 written = 0u;
    while (written < line_length) {
        const auto offset = range_int{written};
        auto remaining = offset;
        if (!remaining.try_set((range_int{line_length} - offset).value())) {
            publish_writer_fatal(SourceLiveAccessLogFatalKind::Write, ring.to<u8>(), EIO);
            return false;
        }
        const ssize_t result = ::write(output_.get(), line + offset.index(), remaining.to_u64());
        if (result > 0) {
            range_int<0, __int128_t{UINT32_MAX} + 1> count;
            if (result < 0 || result > remaining || !count.try_set(result) ||
                !(offset + count).to(&written)) {
                publish_writer_fatal(SourceLiveAccessLogFatalKind::Write, ring.to<u8>(), EIO);
                return false;
            }
            continue;
        }
        if (result < 0 && errno == EINTR) continue;
        if (result < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            if (!wait_output_writable(ring_index)) return false;
            continue;
        }
        publish_writer_fatal(
            SourceLiveAccessLogFatalKind::Write, ring.to<u8>(), result < 0 ? errno : 0);
        return false;
    }

    if (!rings_[ring.index()]->commit(position)) {
        publish_writer_fatal(SourceLiveAccessLogFatalKind::Protocol, ring.to<u8>(), 0);
        return false;
    }
    return true;
}

bool SourceLiveAccessLogSession::wait_output_writable(u32 ring_index) {
    struct pollfd output_event{output_.get(), POLLOUT, 0};
    for (;;) {
        const i32 result = ::poll(&output_event, 1u, -1);
        if (result < 0 && errno == EINTR) continue;
        if (result < 0) {
            publish_writer_fatal(SourceLiveAccessLogFatalKind::Poll,
                                 bounded_remainder<256>(ring_index).to<u8>(),
                                 errno);
            return false;
        }
        if (result == 0) continue;
        if ((poll_revents_bits(output_event.revents) & kPollErrorMask) != 0u) {
            publish_writer_fatal(
                SourceLiveAccessLogFatalKind::Poll, bounded_remainder<256>(ring_index).to<u8>(), 0);
            return false;
        }
        if ((poll_revents_bits(output_event.revents) & range_constant<POLLOUT>().to_u64()) != 0u)
            return true;
    }
}

bool SourceLiveAccessLogSession::drain_event_counter(i32 fd) {
    u64 counter = 0u;
    for (;;) {
        const ssize_t result = ::read(fd, &counter, sizeof(counter));
        if (result == range_int<sizeof(counter), __int128_t{sizeof(counter)} + 1>{}.to<i64>())
            continue;
        if (result < 0 && errno == EINTR) continue;
        if (result < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return true;
        publish_writer_fatal(
            SourceLiveAccessLogFatalKind::Poll, kSourceLiveAccessLogNoRing, result < 0 ? errno : 0);
        return false;
    }
}

void SourceLiveAccessLogSession::publish_fatal(SourceLiveAccessLogFatalKind kind,
                                               u8 ring_index,
                                               i32 system_error) {
    const u64 encoded = encode_fatal(kind, ring_index, system_error);
    u64 expected = 0u;
    // Retry a spurious failure while the slot is empty. The first fatal wins.
    while (!fatal_state_.compare_exchange_weak(
               expected, encoded, std::memory_order_release, std::memory_order_relaxed) &&
           expected == 0u) {
    }
}

void SourceLiveAccessLogSession::publish_writer_fatal(SourceLiveAccessLogFatalKind kind,
                                                      u8 ring_index,
                                                      i32 system_error) {
    writer_terminal_.store(true, std::memory_order_release);
    publish_fatal(kind, ring_index, system_error);
}

bool SourceLiveAccessLogSession::signal_event(i32 fd) {
    const u64 one = 1u;
    for (;;) {
        const ssize_t result = ::write(fd, &one, sizeof(one));
        if (result == range_int<sizeof(one), __int128_t{sizeof(one)} + 1>{}.to<i64>()) return true;
        if (result < 0 && errno == EINTR) continue;
        if (result < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return true;
        publish_fatal(SourceLiveAccessLogFatalKind::Notify,
                      kSourceLiveAccessLogNoRing,
                      result < 0 ? errno : 0);
        return false;
    }
}

void SourceLiveAccessLogSession::close_owned() {
    if (data_signal_fd_ != data_event_fd_) close_notification(data_signal_fd_);
    if (stop_signal_fd_ != stop_event_fd_) close_notification(stop_signal_fd_);
    data_signal_fd_ = stop_signal_fd_ = -1;
    if (data_event_fd_ >= 0) {
        const i32 fd = data_event_fd_;
        data_event_fd_ = -1;
        close_notification(fd);
    }
    if (stop_event_fd_ >= 0) {
        const i32 fd = stop_event_fd_;
        stop_event_fd_ = -1;
        close_notification(fd);
    }
    output_.reset();
    release_ring_borrows();
    next_ring_ = 0u;
}

void SourceLiveAccessLogSession::release_ring_borrows() {
    for (::safecpp::range_int<0, __int128_t{kMaxRings} + 1> i; i < ring_count_; ++i) {
        if (leases_[i.index()] != nullptr) {
            SourceLiveAccessLogSession* expected = this;
            if (!leases_[i.index()]->compare_exchange_strong(
                    expected, nullptr, std::memory_order_release, std::memory_order_relaxed))
                publish_fatal(SourceLiveAccessLogFatalKind::Protocol,
                              bounded_remainder<256>(i.to<unsigned>()).to<u8>(),
                              EPROTO);
        }
        leases_[i.index()] = nullptr;
        rings_[i.index()] = nullptr;
        host_rings_[i.index()] = nullptr;
    }
    ring_count_ = 0u;
}

}  // namespace rut
