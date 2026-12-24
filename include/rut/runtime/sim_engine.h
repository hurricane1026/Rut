#pragma once

#include "rut/common/range_int.h"
#include "rut/common/types.h"
#include "rut/jit/handler_abi.h"
#include "rut/runtime/access_log.h"
#include "rut/runtime/connection.h"
#include "rut/runtime/format_integer.h"
#include "rut/runtime/http_parser.h"
#include "rut/runtime/metrics.h"
#include "rut/runtime/route_table.h"
#include "rut/runtime/traffic_capture.h"
#include "safecpp/checked_index_range.h"

#include <errno.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

namespace rut {

// Result of simulating one captured request through a real Shard.
struct SimResult {
    // Identity
    u8 method;          // LogHttpMethod enum from capture
    char path[64];      // from capture entry raw headers
    char upstream[32];  // expected upstream (from capture)

    // Expected (from capture file)
    u16 expected_status;

    // Actual (from simulation)
    u16 actual_status;
    bool status_match;

    // Performance
    u32 latency_us;  // round-trip: send headers → recv response

    // Flags
    bool success;  // false if connection/send/recv failed
};

// Summary of a simulation session.
struct SimSummary {
    u32 total;
    u32 succeeded;
    u32 matched;
    u32 mismatched;
    u32 failed;  // connection/IO errors

    // Latency (microseconds)
    u32 latency_min;
    u32 latency_max;
    u64 latency_sum;

    // Resource snapshot (from ShardMetrics at end)
    u64 connections_total;
    u64 requests_total;

    u32 latency_avg() const {
        range_int<1, 0x100000000LL> count;
        if (!count.try_set(succeeded)) return 0;
        const u64 avg = latency_sum / count.to_u64();
        range_int<0, 0x100000000LL> bounded;
        return bounded.try_set(avg) ? bounded.to<decltype(total)>() : UINT32_MAX;
    }
};

// Extract method and path from raw HTTP headers for display.
// Writes into result.method and result.path.
inline void sim_extract_request_info(const CaptureEntry& entry, SimResult& result) {
    result.method = entry.method;

    // Copy upstream from capture (ensure null termination)
    constexpr i64 kUpstreamCap = sizeof(result.upstream);
    constexpr i64 kEntryUpstreamCap = sizeof(entry.upstream_name);
    constexpr i64 kUpCopy = kUpstreamCap < kEntryUpstreamCap ? kUpstreamCap : kEntryUpstreamCap;
    i64 up_len = 0;
    for (::safecpp::range_int<0, __int128_t{kUpCopy} + 1> i; i < kUpCopy; ++i) {
        range_int<0, kUpCopy> idx;
        if (!idx.try_set(i.value()) || entry.upstream_name[idx.index()] == '\0') break;
        result.upstream[idx.index()] = entry.upstream_name[idx.index()];
        up_len = (idx + range_constant<1>()).value();
    }
    if (up_len < kUpstreamCap)
        result.upstream[up_len] = '\0';
    else
        result.upstream[kUpstreamCap - 1] = '\0';

    // Extract path from raw headers: skip "METHOD " → read until ' ' or '\r'
    result.path[0] = '\0';
    const char* h = reinterpret_cast<const char*>(entry.raw_headers);
    using HeaderCursor = range_int<0, __int128_t{CaptureEntry::kMaxHeaderLen} + 1>;
    using HeaderIndex = range_int<0, CaptureEntry::kMaxHeaderLen>;
    HeaderCursor len;
    if (!len.try_set(entry.raw_header_len)) return;
    const auto header_last = len - range_constant<1>();
    HeaderCursor pos;
    HeaderIndex byte_idx;

    // Skip method
    while (byte_idx.try_set_at_most(pos, header_last) && h[byte_idx.index()] != ' ')
        pos = byte_idx + range_constant<1>();
    if (!byte_idx.try_set_at_most(pos, header_last)) return;
    pos = byte_idx + range_constant<1>();

    // Read path
    const auto path_start = pos;
    while (byte_idx.try_set_at_most(pos, header_last)) {
        const char ch = h[byte_idx.index()];
        if (ch == ' ' || ch == '\r' || ch == '?') break;
        pos = byte_idx + range_constant<1>();
    }
    constexpr i64 kPathCap = sizeof(result.path);
    constexpr i64 kMaxPathLen = kPathCap - 1;
    range_int<0, kPathCap> path_len;
    const i64 raw_path_len = (pos - path_start).value();
    if (!path_len.try_set(raw_path_len < 0             ? 0
                          : raw_path_len > kMaxPathLen ? kMaxPathLen
                                                       : raw_path_len))
        path_len = {};
    for (::safecpp::range_int<0> i; i < path_len.value(); ++i) {
        range_int<0, kPathCap> idx;
        HeaderIndex src_idx;
        if (!idx.try_set(i.value()) || !src_idx.try_set_at_most(path_start + idx, header_last)) {
            path_len = idx;
            break;
        }
        idx.at(result.path) = h[src_idx.index()];
    }
    path_len.at(result.path) = '\0';
}

// Elapsed microseconds between two CLOCK_MONOTONIC timespecs.
inline u32 elapsed_us(const struct timespec& t0, const struct timespec& t1) {
    constexpr i64 kNanosPerSecond = 1'000'000'000;
    using Nanos = range_int<0, kNanosPerSecond>;
    range_int<0> start_seconds, end_seconds;
    Nanos start_nanos, end_nanos;
    if (!start_seconds.try_set(t0.tv_sec) || !end_seconds.try_set(t1.tv_sec) ||
        !start_nanos.try_set(t0.tv_nsec) || !end_nanos.try_set(t1.tv_nsec))
        return 0;

    range_int<0> seconds;
    if (!seconds.try_set((end_seconds - start_seconds).value())) return 0;
    const auto nano_delta = end_nanos - start_nanos;
    Nanos nanos;
    if (nano_delta < 0) {
        if (!seconds.try_set((seconds - range_constant<1>()).value()) ||
            !nanos.try_set((nano_delta + range_constant<kNanosPerSecond>()).value()))
            return 0;
    } else if (!nanos.try_set(nano_delta.value())) {
        return 0;
    }

    // Preserve the u32 latency field's wrap even for a very large second count.
    constexpr u64 kLatencyModulus = u64{UINT32_MAX} + 1;
    const auto micros =
        bounded_remainder<kLatencyModulus>(seconds.to_u64()).scaled_by<1'000'000>() +
        nanos.divided_by<1'000>();
    return bounded_remainder<kLatencyModulus>(micros.to_u64())
        .to<decltype(SimResult::latency_us)>();
}

// Synthetic resume values used when replaying JIT waits in the simulator.
// Keep these aligned with runtime semantics for downstream send waits.
inline i32 sim_synthetic_resume_result(jit::YieldKind kind) {
    switch (kind) {
        case jit::YieldKind::Timer:
        case jit::YieldKind::UpstreamConnect:
            return 0;
        case jit::YieldKind::Recv:
        case jit::YieldKind::UpstreamRecv:
        case jit::YieldKind::UpstreamSend:
        case jit::YieldKind::HttpGet:
        case jit::YieldKind::HttpPost:
        case jit::YieldKind::Forward:
        case jit::YieldKind::Any:
            return 1;
        case jit::YieldKind::Send:
            return 0;
    }
    return 1;
}

// Simulate one captured request via loopback TCP.
// server_port: port where the real Shard is listening.
// Returns SimResult with status comparison + latency.
inline SimResult sim_one(u16 server_port, const CaptureEntry& entry) {
    SimResult result{};
    result.expected_status = entry.resp_status;
    result.success = false;
    sim_extract_request_info(entry, result);

    // Connect to server
    i32 fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return result;

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = __builtin_bswap16(server_port);
    addr.sin_addr.s_addr = __builtin_bswap32(0x7F000001);

    if (connect(fd, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) < 0) {
        close(fd);
        return result;
    }

    // Measure latency: start
    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);

    // Send raw headers (retry on EINTR)
    const u8* p = entry.raw_headers;
    range_int<0, kI64ExclusiveEnd> remaining{entry.raw_header_len};
    while (remaining.value() > 0) {
        const ssize_t n = send(fd, p, remaining.to_u64(), MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR) continue;
            close(fd);
            return result;
        }
        if (n == 0) {
            close(fd);
            return result;
        }
        range_int<1, kI64ExclusiveEnd> sent;
        if (!sent.try_set(n) || !remaining.try_set((remaining - sent).value())) {
            close(fd);
            return result;
        }
        p += sent.index();
    }

    // Recv response (retry on EINTR)
    char resp[4096];
    struct timeval tv;
    tv.tv_sec = 2;
    tv.tv_usec = 0;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    ssize_t resp_len;
    do {
        resp_len = recv(fd, resp, sizeof(resp), 0);
    } while (resp_len < 0 && errno == EINTR);

    // Measure latency: end
    clock_gettime(CLOCK_MONOTONIC, &t1);
    result.latency_us = elapsed_us(t0, t1);

    close(fd);

    if (resp_len < 12) return result;  // too short for "HTTP/1.1 NNN"

    // Parse status code from "HTTP/1.1 NNN ..."
    if (resp[0] != 'H' || resp[8] != ' ') return result;
    // Validate digits
    range_int<0, 10> d0, d1, d2;
    if (!d0.try_set((range_int{resp[9]} - range_constant<'0'>()).value()) ||
        !d1.try_set((range_int{resp[10]} - range_constant<'0'>()).value()) ||
        !d2.try_set((range_int{resp[11]} - range_constant<'0'>()).value()))
        return result;
    const u16 code = (d0.scaled_by<100>() + d1.scaled_by<10>() + d2).to<u16>();

    result.actual_status = code;
    result.status_match = (code == entry.resp_status);
    result.success = true;
    return result;
}

// Format one SimResult as a text line.
// Format: "MATCH  GET  /path          200 → 200  0.12ms"
//    or:  "MISS   POST /api/users     200 → 404  0.15ms  upstream: api-v1"
inline u32 sim_format_result(const SimResult& r, char* buf, u32 buf_size) {
    constexpr auto kOne = range_constant<1>();
    const auto cap = range_int{buf_size};
    const auto limit = (cap - kOne).max(range_constant<0>());
    range_int<0, __int128_t{UINT32_MAX} + 1> pos;
    const auto append = [&](char byte, auto bound) {
        range_int<1, __int128_t{UINT32_MAX} + 1> next;
        if (!next.try_set_at_most(pos + kOne, bound)) return false;
        buf[(next - kOne).index()] = byte;
        pos = next;
        return true;
    };
    const auto put = [&](const char* text) {
        while (*text) {
            if (!append(*text++, limit)) break;
        }
    };
    const auto put_unsigned = [&](u64 value) {
        char scratch[kWideFormatIntegerBufferSize];
        const auto digits = format_integer_wide(value, scratch);
        for (range_int<0, kWideFormatIntegerBufferSize + 1> i; i < digits.len.value();) {
            range_int<0, kWideFormatIntegerBufferSize> slot;
            if (!slot.try_set(i.value()) || !append(digits.ptr[slot.index()], limit)) break;
            i = slot + kOne;
        }
    };

    // Verdict
    if (!r.success)
        put("FAIL   ");
    else if (r.status_match)
        put("MATCH  ");
    else
        put("MISS   ");

    // Method
    static const char* kMethods[] = {"GET    ",
                                     "POST   ",
                                     "PUT    ",
                                     "DELETE ",
                                     "PATCH  ",
                                     "HEAD   ",
                                     "OPTIONS",
                                     "CONNECT",
                                     "TRACE  ",
                                     "OTHER  "};
    u8 m = r.method < 10 ? r.method : 9;
    put(kMethods[m]);
    put(" ");

    // Path (padded to 20 chars for alignment)
    put(r.path);
    range_int<0, 21> plen;
    while (plen < 20 && r.path[plen.index()]) plen = plen.min(range_constant<19>()) + kOne;
    for (range_int<0, 21> i = plen; i < 20; i = i.min(range_constant<19>()) + kOne)
        if (!append(' ', limit)) break;

    // Status: expected → actual
    put_unsigned(r.expected_status);
    put(" -> ");
    put_unsigned(r.actual_status);

    // Latency
    put("  ");
    put_unsigned(r.latency_us);
    put("us");

    // Upstream (if set)
    if (r.upstream[0]) {
        put("  upstream: ");
        put(r.upstream);
    }

    if (!append('\n', cap)) return pos.to<decltype(buf_size)>();
    range_int<0, UINT32_MAX> terminator;
    if (pos < cap.value() && terminator.try_set(pos.value())) buf[terminator.index()] = '\0';
    return pos.to<decltype(buf_size)>();
}

// Format a SimSummary as a text block.
inline u32 sim_format_summary(const SimSummary& s, char* buf, u32 buf_size) {
    constexpr auto kOne = range_constant<1>();
    const auto cap = range_int{buf_size};
    const auto limit = (cap - kOne).max(range_constant<0>());
    range_int<0, __int128_t{UINT32_MAX} + 1> pos;
    const auto append = [&](char byte, auto bound) {
        range_int<1, __int128_t{UINT32_MAX} + 1> next;
        if (!next.try_set_at_most(pos + kOne, bound)) return false;
        buf[(next - kOne).index()] = byte;
        pos = next;
        return true;
    };
    const auto put = [&](const char* text) {
        while (*text) {
            if (!append(*text++, limit)) break;
        }
    };
    const auto put_unsigned = [&](u64 value) {
        char scratch[kWideFormatIntegerBufferSize];
        const auto digits = format_integer_wide(value, scratch);
        for (range_int<0, kWideFormatIntegerBufferSize + 1> i; i < digits.len.value();) {
            range_int<0, kWideFormatIntegerBufferSize> slot;
            if (!slot.try_set(i.value()) || !append(digits.ptr[slot.index()], limit)) break;
            i = slot + kOne;
        }
    };

    put("--- Simulation Summary ---\n");
    put("Total:      ");
    put_unsigned(s.total);
    put("\n");
    put("Succeeded:  ");
    put_unsigned(s.succeeded);
    put("\n");
    put("Matched:    ");
    put_unsigned(s.matched);
    put("\n");
    put("Mismatched: ");
    put_unsigned(s.mismatched);
    put("\n");
    put("Failed:     ");
    put_unsigned(s.failed);
    put("\n");
    put("Latency avg: ");
    put_unsigned(s.latency_avg());
    put("us\n");
    put("Latency min: ");
    put_unsigned(s.latency_min);
    put("us\n");
    put("Latency max: ");
    put_unsigned(s.latency_max);
    put("us\n");
    put("Connections: ");
    put_unsigned(s.connections_total);
    put("\n");
    put("Requests:   ");
    put_unsigned(s.requests_total);
    put("\n");

    range_int<0, UINT32_MAX> terminator;
    if (pos < cap.value() && terminator.try_set(pos.value())) buf[terminator.index()] = '\0';
    return pos.to<decltype(buf_size)>();
}

}  // namespace rut
