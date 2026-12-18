#pragma once

#include "rut/common/types.h"
#include "rut/runtime/connection.h"
#include "rut/runtime/connection_capacity.h"
#include "rut/runtime/io_event.h"
#include "rut/runtime/traffic_capture.h"

#include <errno.h>
#include <fcntl.h>
#include <unistd.h>

namespace rut {

// Result of replaying one captured request against a live event loop.
struct ReplayResult {
    u16 expected_status;      // from capture file
    u16 actual_status;        // from replay
    bool status_match;        // expected == actual
    bool replayed;            // true if a static response was replayed; false
                              // means either skipped or replay/injection failed
    bool skipped;             // meaningful when replayed == false: true if
                              // intentionally unsupported, false if failed
    u32 output_bytes;         // response bytes submitted for a replayed entry
    u32 backend_completions;  // synthetic completions dispatched by this replay
};

// Summary of a full replay session.
struct ReplaySummary {
    using Count = decltype(CaptureFileHeader::entry_count);
    Count total;       // entries in capture file
    Count replayed;    // successfully injected
    Count matched;     // status matched
    Count mismatched;  // status didn't match
    Count skipped;     // intentionally unsupported entries
    Count failed;      // injection failures
};

namespace replay_detail {

// Synthetic descriptors belong to one replay at a time. replay_one releases its
// connection before returning, so cycling this namespace does not cap file size.
using Descriptor = range_int<10000, __int128_t{INT32_MAX} + 1>;

[[nodiscard]] inline auto take_descriptor(Descriptor& next) {
    const auto descriptor = next.to<decltype(Connection::fd)>();
    if (!next.try_set((next + range_constant<1>()).value())) next = Descriptor{};
    return descriptor;
}

// Keep the full capture-file count domain; publish classification atomically.
[[nodiscard]] inline bool record_result(ReplaySummary& summary, const ReplayResult& result) {
    auto next = summary;
    auto* count = result.skipped ? &next.skipped : &next.failed;
    if (result.replayed) {
        if (!try_add_to(&next.replayed, u64{1})) return false;
        count = result.status_match ? &next.matched : &next.mismatched;
    }
    if (!try_add_to(count, u64{1})) return false;
    summary = next;
    return true;
}

}  // namespace replay_detail

// Read a capture file sequentially. Manages fd and header validation.
//
// Usage:
//   ReplayReader reader;
//   if (reader.open("/path/to/capture.bin") < 0) { error }
//   CaptureEntry entry;
//   while (reader.next(entry) == 0) { ... }
//   reader.close();
struct ReplayReader {
    i32 fd = -1;
    CaptureFileHeader header{};
    u64 entries_read = 0;
    u32 capture_file_version = kCaptureFileVersion;

    // Open a capture file. Returns 0 on success, -1 on error.
    // Closes any previously open fd to prevent leaks on re-open.
    i32 open(const char* path) {
        if (fd >= 0) {
            ::close(fd);
            fd = -1;
        }
        fd = ::open(path, O_RDONLY);
        if (fd < 0) return -1;

        auto* bytes = reinterpret_cast<u8*>(&header);
        range_int<0, sizeof(header) + 1> remaining = range_constant<sizeof(header)>();
        while (remaining > 0) {
            const auto offset =
                range_constant<sizeof(header)>() - remaining.max(range_constant<1>());
            const ssize_t n = ::read(fd, &bytes[offset.index()], remaining.to_u64());
            if (n < 0 && errno == EINTR) continue;
            range_int<1, sizeof(header) + 1> received;
            if (!received.try_set(n) || received > remaining.value() ||
                !remaining.try_set((remaining - received).value())) {
                ::close(fd);
                fd = -1;
                return -1;
            }
        }

        if (!capture_file_header_valid(&header)) {
            ::close(fd);
            fd = -1;
            return -1;
        }
        capture_file_version = header.version;
        entries_read = 0;
        return 0;
    }

    // Read the next entry. Returns 0 on success, -1 on EOF/error/past entry_count.
    i32 next(CaptureEntry& entry) {
        if (fd < 0) return -1;
        if (entries_read >= header.entry_count) return -1;
        const i32 rc = (capture_file_version == 1) ? capture_read_entry_v1(fd, entry)
                                                   : capture_read_entry(fd, entry);
        if (rc == 0 && !try_add_to(&entries_read, u64{1}))
            RUT_TRAP("capture entry count exceeds declared domain");
        return rc;
    }

    // Total entries declared in the file header.
    u64 entry_count() const { return header.entry_count; }

    void close() {
        if (fd >= 0) {
            ::close(fd);
            fd = -1;
        }
    }
};

// Replay one captured entry through a mock/injectable event loop.
//
// Designed for SmallLoop and other test loops that expose:
//   - loop.backend.inject(ev): inject synthetic I/O events
//   - loop.backend.wait(events, max): drain pending events
//   - loop.conns[]: indexable connection array with fd, recv_buf, resp_status
//   - loop.dispatch(ev): route events to callback slots
//
// NOT suitable for production event loops (EpollEventLoop, IoUringEventLoop)
// which drive I/O from real kernel events. Use sim_one() for production-path
// replay via loopback TCP.
//
// Steps:
//   1. Inject Accept → allocate connection
//   2. Write raw_headers into recv_buf
//   3. Dispatch Recv → triggers on_header_received → route decision → response
//   4. Dispatch Send → triggers on_request_complete (skipped for proxy routes)
//   5. Read resp_status from connection
//   6. Close connection (inject EOF)
//
// Returns ReplayResult with comparison.
template <typename Loop>
ReplayResult replay_one(Loop& loop, const CaptureEntry& entry, i32 fake_fd) {
    ReplayResult result{};
    result.expected_status = entry.resp_status;
    result.replayed = false;
    range_int<0, __int128_t{CaptureEntry::kMaxHeaderLen} + 1> header_length;
    if (!header_length.try_set(entry.raw_header_len)) return result;

    // Step 1: Accept
    IoEvent accept_ev = {0, fake_fd, 0, 0, IoEventType::Accept, 0};
    loop.backend.inject(accept_ev);
    IoEvent events[8];
    const auto drain = [&]() {
        range_int<0, 9> count;
        if (!count.try_set(loop.backend.wait(events, 8)))
            RUT_TRAP("replay backend exceeded event array capacity");
        range_int<0, 8> position;
        while (position < count.value()) {
            loop.dispatch(position.at(events));
            if (!position.try_set((position + range_constant<1>()).value())) break;
        }
        return count;
    };
    const auto accepted = drain();
    result.backend_completions = accepted.template to<decltype(result.backend_completions)>();

    Connection* conn = nullptr;
    ConnectionSlotCount capacity;
    if (!capacity.try_set(connection_capacity_of(loop))) return result;
    ConnectionSlotCount position;
    while (position < capacity.value()) {
        const ConnectionSlotIndex slot =
            checked_connection_slot(position.value(), capacity.value());
        if (loop.conns[slot.index()].fd == fake_fd) {
            conn = &loop.conns[slot.index()];
            break;
        }
        position = advance_connection_count(position, capacity);
    }
    if (!conn) return result;

    conn->peer_port = entry.peer_port;

    // Step 2: Write raw headers into recv_buf
    conn->reset_request_receive_buffer();
    const auto hdr_len = header_length.min(range_int{conn->recv_buf.write_avail()});
    conn->recv_buf.append_up_to_capacity(entry.raw_headers, hdr_len.value());

    // Step 3: Dispatch Recv (don't use inject_and_dispatch — it overwrites recv_buf)
    IoEvent recv_ev = {
        conn->id, hdr_len.template to<decltype(IoEvent::result)>(), 0, 0, IoEventType::Recv, 0};
    loop.backend.inject(recv_ev);
    const auto dispatched = accepted + drain();
    result.backend_completions = dispatched.template to<decltype(result.backend_completions)>();

    // Step 4: Proxy/forward routes are not replayable here. The replay
    // harness validates static response decisions only; proxy routes
    // either submit an upstream connect or synthesize a local 502 if
    // socket creation fails. In both cases upstream_name has been
    // populated before the route leaves on_header_received.
    if (conn->upstream_name[0] != '\0' || conn->state == ConnState::Proxying) {
        const i32 saved_upstream_fd = conn->upstream_fd;
        if (saved_upstream_fd >= 0) conn->upstream_fd = -1;
        loop.close_conn(*conn);
        if (saved_upstream_fd >= 0) ::close(saved_upstream_fd);
        result.skipped = true;
        return result;
    }

    // Step 5: Complete send (non-static routes that didn't generate a response are not replayable)
    const auto send_len = conn->send_buf.len();
    range_int<0, __int128_t{INT32_MAX} + 1> send_length;
    if (send_len == 0 || !send_length.try_set(send_len)) {
        const i32 saved_upstream_fd = conn->upstream_fd;
        if (saved_upstream_fd >= 0) conn->upstream_fd = -1;
        // Admission may already have closed and reclaimed the connection
        // while handling the receive event. Avoid reclaiming its slot twice.
        if (conn->fd >= 0) loop.close_conn(*conn);
        if (saved_upstream_fd >= 0) ::close(saved_upstream_fd);
        result.skipped = (send_len == 0);
        return result;
    }
    const u16 actual_status = conn->resp_status;
    result.output_bytes = send_len;
    const auto conn_id = conn->id;
    IoEvent send_ev = {
        conn_id, send_length.template to<decltype(IoEvent::result)>(), 0, 0, IoEventType::Send, 0};
    loop.inject_and_dispatch(send_ev);
    result.backend_completions =
        (dispatched + range_constant<1>()).template to<decltype(result.backend_completions)>();

    result.actual_status = actual_status;
    result.status_match = (result.expected_status == result.actual_status);
    result.replayed = true;

    // Step 6: Close connection (inject EOF to free slot)
    IoEvent eof_ev = {conn_id, 0, 0, 0, IoEventType::Recv, 0};
    loop.inject_and_dispatch(eof_ev);
    result.backend_completions =
        (dispatched + range_constant<2>()).template to<decltype(result.backend_completions)>();

    return result;
}

// Replay an entire capture file through a loop.
// Returns summary with match/mismatch counts.
template <typename Loop>
ReplaySummary replay_file(Loop& loop, ReplayReader& reader) {
    ReplaySummary summary{};
    CaptureEntry entry{};
    replay_detail::Descriptor descriptor;
    while (reader.next(entry) == 0) {
        if (!try_add_to(&summary.total, u64{1}))
            RUT_TRAP("replay count exceeds capture-file count domain");
        const auto result = replay_one(loop, entry, replay_detail::take_descriptor(descriptor));
        if (!replay_detail::record_result(summary, result))
            RUT_TRAP("replay classification exceeds total count domain");
    }
    return summary;
}

}  // namespace rut
