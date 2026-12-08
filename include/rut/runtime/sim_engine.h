#pragma once

#include "rut/common/range_int.h"
#include "rut/common/types.h"
#include "rut/jit/handler_abi.h"
#include "rut/runtime/access_log.h"
#include "rut/runtime/connection.h"
#include "rut/runtime/http_parser.h"
#include "rut/runtime/metrics.h"
#include "rut/runtime/route_table.h"
#include "rut/runtime/traffic_capture.h"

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
        return succeeded > 0 ? static_cast<u32>(latency_sum / succeeded) : 0;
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
    for (i64 i = 0; i < kUpCopy; i++) {
        if (entry.upstream_name[i] == '\0') break;
        result.upstream[i] = entry.upstream_name[i];
        up_len = i + 1;
    }
    if (up_len < kUpstreamCap)
        result.upstream[up_len] = '\0';
    else
        result.upstream[kUpstreamCap - 1] = '\0';

    // Extract path from raw headers: skip "METHOD " → read until ' ' or '\r'
    const char* h = reinterpret_cast<const char*>(entry.raw_headers);
    const i64 len = entry.raw_header_len;
    i64 pos = 0;

    // Skip method
    while (pos < len && h[pos] != ' ') pos++;
    if (pos < len) pos++;  // skip space

    // Read path
    const i64 path_start = pos;
    while (pos < len && h[pos] != ' ' && h[pos] != '\r' && h[pos] != '?') pos++;
    constexpr i64 kPathCap = sizeof(result.path);
    constexpr i64 kMaxPathLen = kPathCap - 1;
    i64 path_len = pos - path_start;
    if (path_len > kMaxPathLen) path_len = kMaxPathLen;
    for (i64 i = 0; i < path_len; i++) result.path[i] = h[path_start + i];
    result.path[path_len] = '\0';
}

// Elapsed microseconds between two CLOCK_MONOTONIC timespecs.
inline u32 elapsed_us(const struct timespec& t0, const struct timespec& t1) {
    i64 sec_diff = static_cast<i64>(t1.tv_sec) - static_cast<i64>(t0.tv_sec);
    i64 nsec_diff = static_cast<i64>(t1.tv_nsec) - static_cast<i64>(t0.tv_nsec);
    if (nsec_diff < 0) {
        sec_diff -= 1;
        nsec_diff += 1000000000LL;
    }
    if (sec_diff < 0) return 0;
    u64 total_us = static_cast<u64>(sec_diff) * 1000000ULL + static_cast<u64>(nsec_diff) / 1000ULL;
    return static_cast<u32>(total_us);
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
        p += n;
        if (!remaining.try_set(remaining.value() - n)) {
            close(fd);
            return result;
        }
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
    const i64 cap = buf_size;
    const i64 limit = cap > 0 ? cap - 1 : 0;
    i64 pos = 0;
    auto put = [&](const char* s) {
        while (*s && pos < limit) buf[pos++] = *s++;
    };
    auto put_u16 = [&](u16 v) {
        char tmp[6];
        i64 n = 0;
        if (v == 0) {
            tmp[n++] = '0';
        } else {
            u16 d = 10000;
            bool started = false;
            while (d > 0) {
                char c = (range_constant<'0'>() + bounded_remainder<10>(v / d)).to<char>();
                if (c != '0' || started) {
                    tmp[n++] = c;
                    started = true;
                }
                d /= 10;
            }
        }
        for (i64 i = 0; i < n && pos < limit; i++) buf[pos++] = tmp[i];
    };
    auto put_u32 = [&](u32 v) {
        char tmp[11];
        i64 n = 0;
        if (v == 0) {
            tmp[n++] = '0';
        } else {
            u32 d = 1000000000;
            bool started = false;
            while (d > 0) {
                char c = (range_constant<'0'>() + bounded_remainder<10>(v / d)).to<char>();
                if (c != '0' || started) {
                    tmp[n++] = c;
                    started = true;
                }
                d /= 10;
            }
        }
        for (i64 i = 0; i < n && pos < limit; i++) buf[pos++] = tmp[i];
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
    i64 plen = 0;
    while (r.path[plen]) plen++;
    for (i64 i = plen; i < 20 && pos < limit; i++) buf[pos++] = ' ';

    // Status: expected → actual
    put_u16(r.expected_status);
    put(" -> ");
    put_u16(r.actual_status);

    // Latency
    put("  ");
    put_u32(r.latency_us);
    put("us");

    // Upstream (if set)
    if (r.upstream[0]) {
        put("  upstream: ");
        put(r.upstream);
    }

    if (pos < cap) buf[pos++] = '\n';
    if (pos < cap) buf[pos] = '\0';
    decltype(buf_size) out_pos = 0;
    if (!range_int{pos}.to(&out_pos)) return 0;
    return out_pos;
}

// Format a SimSummary as a text block.
inline u32 sim_format_summary(const SimSummary& s, char* buf, u32 buf_size) {
    const i64 cap = buf_size;
    const i64 limit = cap > 0 ? cap - 1 : 0;
    i64 pos = 0;
    auto put = [&](const char* str) {
        while (*str && pos < limit) buf[pos++] = *str++;
    };
    auto put_u32 = [&](u32 v) {
        char tmp[11];
        i64 n = 0;
        if (v == 0) {
            tmp[n++] = '0';
        } else {
            u32 d = 1000000000;
            bool started = false;
            while (d > 0) {
                char c = (range_constant<'0'>() + bounded_remainder<10>(v / d)).to<char>();
                if (c != '0' || started) {
                    tmp[n++] = c;
                    started = true;
                }
                d /= 10;
            }
        }
        for (i64 i = 0; i < n && pos < limit; i++) buf[pos++] = tmp[i];
    };
    auto put_u64 = [&](u64 v) {
        char tmp[21];
        i64 n = 0;
        if (v == 0) {
            tmp[n++] = '0';
        } else {
            u64 d = 10000000000000000000ULL;
            bool started = false;
            while (d > 0) {
                char c = (range_constant<'0'>() + bounded_remainder<10>(v / d)).to<char>();
                if (c != '0' || started) {
                    tmp[n++] = c;
                    started = true;
                }
                d /= 10;
            }
        }
        for (i64 i = 0; i < n && pos < limit; i++) buf[pos++] = tmp[i];
    };

    put("--- Simulation Summary ---\n");
    put("Total:      ");
    put_u32(s.total);
    put("\n");
    put("Succeeded:  ");
    put_u32(s.succeeded);
    put("\n");
    put("Matched:    ");
    put_u32(s.matched);
    put("\n");
    put("Mismatched: ");
    put_u32(s.mismatched);
    put("\n");
    put("Failed:     ");
    put_u32(s.failed);
    put("\n");
    put("Latency avg: ");
    put_u32(s.latency_avg());
    put("us\n");
    put("Latency min: ");
    put_u32(s.latency_min);
    put("us\n");
    put("Latency max: ");
    put_u32(s.latency_max);
    put("us\n");
    put("Connections: ");
    put_u64(s.connections_total);
    put("\n");
    put("Requests:   ");
    put_u64(s.requests_total);
    put("\n");

    if (pos < cap) buf[pos] = '\0';
    decltype(buf_size) out_pos = 0;
    if (!range_int{pos}.to(&out_pos)) return 0;
    return out_pos;
}

}  // namespace rut
