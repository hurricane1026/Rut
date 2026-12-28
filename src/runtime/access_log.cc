#include "rut/runtime/access_log.h"

#include "rut/common/checked_arithmetic.h"
#include "rut/common/modular_int.h"
#include "rut/common/range_int.h"
#include "rut/runtime/access_log_host.h"
#include "rut/runtime/format_integer.h"
#include "safecpp/cstring_view.h"
#include <atomic>

#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <sys/un.h>
#ifdef __linux__
#include <sys/syscall.h>
#endif
#include <time.h>
#include <unistd.h>
#include <zstd.h>

namespace rut {

// --- Text formatting helpers (no stdlib) ---

static u64 saturating_mul_u64(u64 value, u64 scale) {
    u64 result = 0;
    return mul_overflow(value, scale, &result) ? UINT64_MAX : result;
}

[[nodiscard]] static u64 timespec_to_units(const timespec& ts, u64 scale) {
    if (ts.tv_sec < 0 || ts.tv_nsec < 0) return 0;
    const u64 seconds = range_int{ts.tv_sec}.max(range_constant<0>()).to_u64();
    const u64 nanoseconds = range_int{ts.tv_nsec}.max(range_constant<0>()).to_u64();
    const u64 fraction = scale == 1'000'000'000ULL ? nanoseconds : divide_const<1000>(nanoseconds);
    const u64 whole = saturating_mul_u64(seconds, scale);
    if (whole == UINT64_MAX) return UINT64_MAX;
    u64 result = 0;
    if (add_overflow(whole, fraction, &result)) return UINT64_MAX;
    return result;
}

static u64 raw_monotonic_us() {
    struct timespec ts;
#ifdef __APPLE__
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 1;
#else
    if (syscall(SYS_clock_gettime, CLOCK_MONOTONIC, &ts) != 0) return 1;
#endif
    u64 now = timespec_to_units(ts, 1000000);
    return now == 0 ? 1 : now;
}

static thread_local u64 g_last_monotonic_us = raw_monotonic_us();

u64 realtime_us() {
    struct timespec ts;
    if (clock_gettime(CLOCK_REALTIME, &ts) != 0) return 0;
    return timespec_to_units(ts, 1000000);
}

u64 monotonic_us() {
    struct timespec ts;
    // Preserve the nonzero in-flight sentinel even when the monotonic clock fails.
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return g_last_monotonic_us;
    }
    u64 now = timespec_to_units(ts, 1000000);
    if (now == 0) now = 1;
    const u64 result = now < g_last_monotonic_us ? g_last_monotonic_us : now;
    g_last_monotonic_us = result;
    return result;
}

u64 monotonic_ns() {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return saturating_mul_u64(g_last_monotonic_us, 1000ULL);  // best-effort fallback
    }
    return timespec_to_units(ts, 1'000'000'000ULL);
}

// Build privately and publish only a complete bounded line. A refused append
// sticks until finish(), so no caller can receive a partially formatted record.
template <size_t Capacity>
struct AccessLogText {
    char bytes[Capacity];
    range_int<0, Capacity + 1> length;
    bool valid = true;

    void put(char byte) {
        if (!valid) return;
        range_int<0, Capacity> slot;
        if (!slot.try_set(length.value())) {
            valid = false;
            return;
        }
        slot.at(bytes) = byte;
        length = slot + range_constant<1>();
    }

    void append(const char* source, i64 size) {
        if (!valid) return;
        range_int<0, Capacity + 1> amount;
        const auto previous = length;
        if (!amount.try_set(size) || (!source && size != 0) ||
            !length.try_set((previous + amount).value())) {
            valid = false;
            return;
        }
        if (amount == 0) return;
        range_int<0, Capacity> slot;
        if (!slot.try_set_at_most(previous, length - range_constant<1>()))
            RUT_TRAP("access log text append destination invariant violated");
        __builtin_memcpy(bytes + slot.index(), source, amount.to_u64());
    }

    template <size_t Size>
    void append(const char (&literal)[Size]) {
        append(literal, (range_constant<Size>() - range_constant<1>()).value());
    }

    void decimal(u64 value) {
        char digits[20];
        const Str formatted = format_unsigned_integer(value, digits);
        append(formatted.ptr, formatted.len.value());
    }

    [[nodiscard]] i64 finish(char* output, i64 capacity) const {
        if (!valid || !output || capacity < length.value()) return 0;
        if (length > 0) __builtin_memcpy(output, bytes, length.to_u64());
        return length.value();
    }
};

[[nodiscard]] static Str method_str(u8 m) {
    switch (static_cast<LogHttpMethod>(m)) {
        case LogHttpMethod::Get:
            return {"GET", 3};
        case LogHttpMethod::Post:
            return {"POST", 4};
        case LogHttpMethod::Put:
            return {"PUT", 3};
        case LogHttpMethod::Delete:
            return {"DELETE", 6};
        case LogHttpMethod::Patch:
            return {"PATCH", 5};
        case LogHttpMethod::Head:
            return {"HEAD", 4};
        case LogHttpMethod::Options:
            return {"OPTIONS", 7};
        case LogHttpMethod::Connect:
            return {"CONNECT", 7};
        case LogHttpMethod::Trace:
            return {"TRACE", 5};
        default:
            return {"OTHER", 5};
    }
}

// Format ISO8601 timestamp: "YYYY-MM-DDTHH:MM:SS.mmmZ" (24 chars)
[[nodiscard]] static bool format_timestamp(char (&buf)[24], u64 timestamp_us) {
    const auto millis = bounded_remainder<1'000'000>(timestamp_us).divided_by<1000>().to_u64();
    struct tm tm;
    time_t t;
    if (!bounded_quotient<1'000'000>(timestamp_us).try_to_signed(&t) || !gmtime_r(&t, &tm))
        return false;
    range_int<0, __int128_t{UINT32_MAX} + 1> year;
    range_int<0, __int128_t{UINT32_MAX} + 1> mon;
    range_int<1, 32> day;
    range_int<0, 24> hour;
    range_int<0, 60> minute;
    range_int<0, 61> second;
    if (!year.try_set((range_int{tm.tm_year} + range_constant<1900>()).value()) ||
        !mon.try_set((range_int{tm.tm_mon} + range_constant<1>()).value()) ||
        !day.try_set(tm.tm_mday) || !hour.try_set(tm.tm_hour) || !minute.try_set(tm.tm_min) ||
        !second.try_set(tm.tm_sec))
        return false;
    buf[0] = last_decimal_digit(divide_const<1000>(year.to_u64()));
    buf[1] = last_decimal_digit(divide_const<100>(year.to_u64()));
    buf[2] = last_decimal_digit(divide_const<10>(year.to_u64()));
    buf[3] = last_decimal_digit(year.to_u64());
    buf[4] = '-';
    buf[5] = last_decimal_digit(divide_const<10>(mon.to_u64()));
    buf[6] = last_decimal_digit(mon.to_u64());
    buf[7] = '-';
    buf[8] = last_decimal_digit(divide_const<10>(day.to_u64()));
    buf[9] = last_decimal_digit(day.to_u64());
    buf[10] = 'T';
    buf[11] = last_decimal_digit(divide_const<10>(hour.to_u64()));
    buf[12] = last_decimal_digit(hour.to_u64());
    buf[13] = ':';
    buf[14] = last_decimal_digit(divide_const<10>(minute.to_u64()));
    buf[15] = last_decimal_digit(minute.to_u64());
    buf[16] = ':';
    buf[17] = last_decimal_digit(divide_const<10>(second.to_u64()));
    buf[18] = last_decimal_digit(second.to_u64());
    buf[19] = '.';
    buf[20] = last_decimal_digit(divide_const<100>(millis));
    buf[21] = last_decimal_digit(divide_const<10>(millis));
    buf[22] = last_decimal_digit(millis);
    buf[23] = 'Z';
    return true;
}

// Access raw bytes so IPv4 formatting works on either byte order.
template <size_t Capacity>
static void append_ipv4(AccessLogText<Capacity>& output, const AccessLogEntry& entry) {
    const auto* bytes = reinterpret_cast<const u8*>(&entry.addr);
    range_int<0, sizeof(entry.addr)> index;
    do {
        if (index > 0) output.put('.');
        const auto octet = bytes[index.index()];
        if (octet >= 100) output.put(last_decimal_digit(divide_const<100>(octet)));
        if (octet >= 10) output.put(last_decimal_digit(divide_const<10>(octet)));
        output.put(last_decimal_digit(octet));
    } while (index.try_set((index + range_constant<1>()).value()));
}

// Format: "2026-03-23T15:30:00.123Z GET /path 200 1234us 256 1024 10.0.0.5 s=3\n"
// Compact, greppable, no quoting needed for simple strict targets. Build the whole line in
// private bounded storage so an invalid/undersized caller cannot observe a partial record.
[[nodiscard]] i64 format_access_log_text(const AccessLogEntry& entry, char* buf, i64 buf_size) {
    static constexpr char kOverLimitPrefix[] = "<request-target-over-limit:";
    static constexpr char kUnavailable[] = "<request-target-unavailable>";
    static constexpr char kInvalid[] = "<request-target-invalid>";
    static constexpr i64 kWorstCaseLine =
        24 + 1 + 7 + 1 + range_int{kAccessLogCompleteTargetMax}.template to<i64>() + 1 + 5u + 1u +
        10u + 3u + 10u + 1u + 10u + 1u + 15u + 1u + 24u + 1u + 10u + 2u + 3u + 3u + 16u + 1u;
    static_assert(kWorstCaseLine <= kAccessLogTextLineCapacity);

    AccessLogText<kAccessLogTextLineCapacity> line;
    char timestamp[24];
    if (format_timestamp(timestamp, entry.timestamp_us)) line.append(timestamp, sizeof(timestamp));
    line.put(' ');
    const auto method = method_str(entry.method);
    line.append(method.ptr, method.len.value());
    line.put(' ');

    const auto invalid_target = [&] { line.append(kInvalid); };
    switch (entry.target_state) {
        case AccessLogTargetState::LegacyNullTerminated: {
            if (entry.target_length != 0u) {
                invalid_target();
                break;
            }
            range_int<0, __int128_t{kAccessLogLegacyTargetWidth} + 1> length;
            if (!length.try_set(strnlen(entry.path, kAccessLogLegacyTargetWidth))) return 0;
            line.append(entry.path, length.value());
            break;
        }
        case AccessLogTargetState::Complete: {
            range_int<1, __int128_t{kAccessLogCompleteTargetMax} + 1> length;
            if (!length.try_set(entry.target_length)) {
                invalid_target();
                break;
            }
            line.append(entry.path, length.value());
            break;
        }
        case AccessLogTargetState::OverLimit: {
            range_int<__int128_t{kAccessLogCompleteTargetMax} + 1,
                      __int128_t{kAccessLogObservedStrictH1TargetMax} + 1>
                length;
            if (!length.try_set(entry.target_length)) {
                invalid_target();
                break;
            }
            line.append(kOverLimitPrefix);
            line.decimal(length.to_u64());
            line.put('>');
            break;
        }
        case AccessLogTargetState::Unavailable:
            if (entry.target_length != 0u)
                invalid_target();
            else
                line.append(kUnavailable);
            break;
        case AccessLogTargetState::Invalid:
        default:
            invalid_target();
            break;
    }
    line.put(' ');
    line.decimal(entry.status);
    line.put(' ');
    line.decimal(entry.duration_us);
    line.append("us ");
    line.decimal(entry.req_size);
    line.put(' ');
    line.decimal(entry.resp_size);
    line.put(' ');
    append_ipv4(line, entry);
    if (entry.upstream[0] != '\0') {
        line.put(' ');
        range_int<0, sizeof(entry.upstream) + 1> length;
        if (!length.try_set(strnlen(entry.upstream, sizeof(entry.upstream)))) return 0;
        line.append(entry.upstream, length.value());
        line.put(' ');
        line.decimal(entry.upstream_us);
        line.append("us");
    }
    line.append(" s=");
    line.decimal(entry.shard_id);
    range_int<1, 18> grpc_status_plus_one;
    if (grpc_status_plus_one.try_set(entry.grpc_status_plus_one)) {
        line.append(" grpc_status=");
        line.decimal((grpc_status_plus_one - range_constant<1>()).to_u64());
    }
    line.put('\n');
    return line.finish(buf, buf_size);
}

u32 format_access_log_downstream_request_bytes_line(const AccessLogEntry& entry,
                                                    char* buf,
                                                    u32 buf_size) {
    AccessLogText<kAccessLogDownstreamRequestBytesLineCapacity> line;
    line.decimal(entry.req_size);
    line.put('\n');
    range_int<0, __int128_t{kAccessLogDownstreamRequestBytesLineCapacity} + 1> size;
    if (!size.try_set(line.finish(buf, range_int{buf_size}.value()))) return 0;
    return size.to<decltype(AccessLogEntry::req_size)>();
}

u32 format_access_log_downstream_host_line(const AccessLogEntry& entry,
                                           const AccessLogDownstreamHostRecord& host,
                                           char* buf,
                                           u32 buf_size) {
    if (buf == nullptr || host.record_schema != kAccessLogDownstreamHostRecordSchema ||
        host.reserved[0] != 0u || host.reserved[1] != 0u)
        return 0u;

    Str state_name{};
    switch (host.state) {
        case AccessLogDownstreamHostState::Unavailable:
            if (host.observed_length != 0u) return 0u;
            state_name = {"unavailable", 11};
            break;
        case AccessLogDownstreamHostState::Complete:
            if (host.observed_length == 0u || host.observed_length > kAccessLogDownstreamHostMax)
                return 0u;
            state_name = {"complete", 8};
            break;
        case AccessLogDownstreamHostState::Empty:
            if (host.observed_length != 0u) return 0u;
            state_name = {"empty", 5};
            break;
        case AccessLogDownstreamHostState::Absent:
            if (host.observed_length != 0u) return 0u;
            state_name = {"absent", 6};
            break;
        case AccessLogDownstreamHostState::Duplicate:
            if (host.observed_length != 0u) return 0u;
            state_name = {"duplicate", 9};
            break;
        case AccessLogDownstreamHostState::OverLimit:
            if (host.observed_length <= kAccessLogDownstreamHostMax) return 0u;
            state_name = {"over_limit", 10};
            break;
        case AccessLogDownstreamHostState::Invalid:
            if (host.observed_length != 0u) return 0u;
            state_name = {"invalid", 7};
            break;
        default:
            return 0u;
    }
    if (host.state != AccessLogDownstreamHostState::Complete) {
        for (char byte : host.value)
            if (byte != '\0') return 0u;
    } else {
        range_int<0, kAccessLogDownstreamHostMax> tail;
        if (tail.try_set(host.observed_length)) {
            do {
                if (tail.at(host.value) != '\0') return 0u;
            } while (tail.try_set((tail + range_constant<1>()).value()));
        }
    }

    static constexpr char kHex[] = "0123456789abcdef";
    static_assert(
        range_int<(sizeof("host1 request_bytes=")),
                  __int128_t{(sizeof("host1 request_bytes="))} + 1>{}
                .template to<i64>() -
            1 + 10 +
            range_int<(sizeof(" status=")), __int128_t{(sizeof(" status="))} + 1>{}
                .template to<i64>() -
            1 + 5 +
            range_int<(sizeof(" host_state=")), __int128_t{(sizeof(" host_state="))} + 1>{}
                .template to<i64>() -
            1 +
            range_int<(sizeof("unavailable")), __int128_t{(sizeof("unavailable"))} + 1>{}
                .template to<i64>() -
            1 +
            range_int<(sizeof(" host_length=")), __int128_t{(sizeof(" host_length="))} + 1>{}
                .template to<i64>() -
            1 + 10 +
            range_int<(sizeof(" host_hex=")), __int128_t{(sizeof(" host_hex="))} + 1>{}
                .template to<i64>() -
            1 + 2 * range_int{kAccessLogDownstreamHostMax}.template to<i64>() +
            range_int<(sizeof(" upstream_history=unavailable\n")),
                      __int128_t{(sizeof(" upstream_history=unavailable\n"))} + 1>{}
                .template to<i64>() -
            1 <=
        range_int{kAccessLogDownstreamHostLineCapacity}.template to<i64>());
    AccessLogText<kAccessLogDownstreamHostLineCapacity> line;
    line.append("host1 request_bytes=");
    line.decimal(entry.req_size);
    line.append(" status=");
    line.decimal(entry.status);
    line.append(" host_state=");
    line.append(state_name.ptr, state_name.len.value());
    line.append(" host_length=");
    line.decimal(host.observed_length);
    line.append(" host_hex=");
    if (host.state == AccessLogDownstreamHostState::Complete) {
        range_int<0, kAccessLogDownstreamHostMax> index;
        do {
            const auto byte = byte_value(index.at(host.value));
            line.put(bounded_remainder<16>(shift_right_bits<4u>(byte)).at(kHex));
            line.put(bounded_remainder<16>(byte).at(kHex));
            if (!index.try_set((index + range_constant<1>()).value())) break;
        } while (index < host.observed_length);
    } else {
        line.put('-');
    }
    line.append(" upstream_history=unavailable\n");
    range_int<0, __int128_t{kAccessLogDownstreamHostLineCapacity} + 1> size;
    if (!size.try_set(line.finish(buf, range_int{buf_size}.value()))) return 0;
    return size.to<decltype(AccessLogEntry::req_size)>();
}

// --- write_with_poll ---

// Write all bytes to fd, using poll() to wait for writability.
// While *running_flag is true: retries indefinitely (no data loss).
// While *running_flag is false (shutdown): gives up after 5s stall.
// Write with non-blocking I/O + poll. Never blocks in write() — if the pipe/socket
// buffer is full, write returns EAGAIN and we re-poll. Small chunks (4KB) ensure
// write completes quickly even on pipes.
[[nodiscard]] static bool write_with_poll(
    int fd, const u8* buf, i64 len, const std::atomic<bool>* running_flag, i64 max_stall = 50) {
    // All callers write either a 64 KiB batch or a bounded Zstd output buffer.
    constexpr i64 kMaxOutput = 65536 + 512;
    range_int<0, kMaxOutput + 1> length;
    if (!length.try_set(len) || (!buf && len != 0)) return false;
    range_int<0, kMaxOutput + 1> written;
    range_int<0, INT64_MAX> stall_polls;
    while (written < len) {
        struct pollfd pfd;
        pfd.fd = fd;
        pfd.events = POLLOUT;
        pfd.revents = 0;
        i32 rc = poll(&pfd, 1, 100);

        if (rc == 0) {
            if (!running_flag->load(std::memory_order_relaxed)) {
                const auto next = stall_polls + range_constant<1>();
                if (next >= max_stall || !stall_polls.try_set(next.value())) return false;
            }
            continue;
        }
        if (rc < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        range_int<0, 0x8000> revents;
        if (!revents.try_set(pfd.revents) ||
            (revents.to_u64() &
             (range_constant<POLLERR>().to_u64() | range_constant<POLLHUP>().to_u64())) != 0u)
            return false;

        range_int<0, kMaxOutput> source;
        if (!source.try_set(written.value())) return false;
        const auto remaining = length - source;
        range_int<1, 4097> chunk;
        if (!chunk.try_set(remaining.min(range_int<4096, 4097>{}).value())) return false;
        size_t native_chunk = 0;
        if (!chunk.try_to_unsigned(&native_chunk)) return false;
        const ssize_t n = ::write(fd, buf + source.index(), native_chunk);
        if (n > 0) {
            range_int<1, 4097> completed;
            if (!completed.try_set(n) || completed.value() > chunk.value()) return false;
            if (!written.try_set_at_most(source + completed, length)) return false;
            stall_polls = {};
        } else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
            continue;
        } else {
            return false;
        }
    }
    return true;
}

// --- AccessLogFlusher ---

void AccessLogRing::init(bool capture_path_only) {
    path_only = capture_path_only;
    write_pos = 0;
    read_pos = 0;
}

bool AccessLogRing::push(const AccessLogEntry& entry) {
    u32 wp = write_pos.load(std::memory_order_relaxed);
    u32 rp = read_pos.load(std::memory_order_acquire);

    const i64 distance =
        range_int{wrap_seq<RingSeqTag>(wp).distance_since(wrap_seq<RingSeqTag>(rp))}.value();
    if (distance >= range_int{kCapacity}.template to<i64>()) {
        return false;  // full — drop this entry
    }

    entries[wp & kMask] = entry;
    write_pos.store(wrap_seq<RingSeqTag>(wp).next().raw(), std::memory_order_release);
    return true;
}

bool AccessLogRing::pop(AccessLogEntry& out) {
    u32 rp = read_pos.load(std::memory_order_relaxed);
    u32 wp = write_pos.load(std::memory_order_acquire);

    if (rp == wp) return false;  // empty

    out = entries[rp & kMask];
    read_pos.store(wrap_seq<RingSeqTag>(rp).next().raw(), std::memory_order_release);
    return true;
}

u32 AccessLogRing::available() const {
    u32 wp = write_pos.load(std::memory_order_acquire);
    u32 rp = read_pos.load(std::memory_order_relaxed);
    return wrap_seq<RingSeqTag>(wp).distance_since(wrap_seq<RingSeqTag>(rp));
}

// Local receivers expect the traditional libc syslog envelope. Network
// listeners default to RFC 5424 and can opt in to the BSD envelope.
[[nodiscard]] static bool resolve_syslog_address(const char* endpoint,
                                                 AccessLogSyslogDestination& out) {
    if (strncmp(endpoint, "unix:", 5) == 0) {
        const char* path = endpoint + 5;
        sockaddr_un local{};
        const size_t length = strnlen(path, sizeof(local.sun_path));
        if (path[0] != '/' || length == sizeof(local.sun_path)) return false;
        local.sun_family = AF_UNIX;
        range_int<0, sizeof(local.sun_path)> path_length;
        if (!path_length.try_set(length)) return false;
        constexpr i64 kOffset = offsetof(sockaddr_un, sun_path);
        const auto path_bytes = path_length + range_int<1, 2>{};
        const auto address_length = range_int<kOffset, kOffset + 1>{} + path_bytes;
        out.address_length = address_length.to<socklen_t>();
#ifdef __APPLE__
        local.sun_len = address_length.to<decltype(local.sun_len)>();
#endif
        memcpy(local.sun_path, path, path_bytes.to<u16>());
        memcpy(&out.address, &local, sizeof(local));
        return true;
    }

    if (strncmp(endpoint, "udp://", 6) != 0) return false;
    size_t raw_endpoint_len = 0;
    range_int<0, 1024> endpoint_len;
    range_int<0, 1024> host_avail;
    if (!::safecpp::bounded_strlen(endpoint, 1024, &raw_endpoint_len) ||
        !endpoint_len.try_set(raw_endpoint_len) ||
        !host_avail.try_set((endpoint_len - range_constant<6>()).value()))
        return false;
    const char* host = endpoint + 6;
    const char* end = nullptr;
    const char* port = "514";
    if (*host == '[') {
        if (!host_avail.try_set((host_avail - range_constant<1>()).value())) return false;
        ++host;
        end = reinterpret_cast<const char*>(memchr(host, ']', host_avail.to_u64()));
        if (!end || (end[1] != '\0' && end[1] != ':')) return false;
        if (end[1] == ':') port = end + 2;
    } else {
        end = reinterpret_cast<const char*>(memchr(host, ':', host_avail.to_u64()));
        if (end)
            port = end + 1;
        else
            end = host + host_avail.value();
    }
    char name[256];
    const auto start = reinterpret_cast<uintptr_t>(host);
    const auto finish = reinterpret_cast<uintptr_t>(end);
    uintptr_t distance = 0;
    range_int<1, sizeof(name)> host_length;
    if (sub_overflow(finish, start, &distance) || !host_length.try_set(distance)) return false;
    range_int<0, 65536> number;
    for (const char* digit = port; *digit != '\0'; ++digit) {
        range_int<'0', '9' + 1> decimal;
        if (!decimal.try_set(byte_value(*digit)) ||
            !number.try_set(
                (number * range_constant<10>() + (decimal - range_constant<'0'>())).value()))
            return false;
    }
    if (number == 0) return false;
    memcpy(name, host, host_length.to_u64());
    host_length.at(name) = '\0';
    addrinfo hints{};
    hints.ai_socktype = SOCK_DGRAM;
    hints.ai_protocol = IPPROTO_UDP;
    hints.ai_flags = AI_NUMERICSERV;
    addrinfo* addresses = nullptr;
    if (getaddrinfo(name, port, &hints, &addresses) != 0) return false;
    for (const addrinfo* address = addresses; address; address = address->ai_next) {
        if ((address->ai_family == AF_INET || address->ai_family == AF_INET6) &&
            address->ai_addrlen <= sizeof(out.address)) {
            memcpy(&out.address, address->ai_addr, address->ai_addrlen);
            out.address_length = address->ai_addrlen;
            break;
        }
    }
    freeaddrinfo(addresses);
    return out.address_length != 0;
}

core::Expected<i32, Error> open_access_log_syslog(const char* endpoint,
                                                  AccessLogSyslogFormat format,
                                                  AccessLogSyslogDestination& destination) {
    AccessLogSyslogDestination resolved{};
    if (!endpoint || !resolve_syslog_address(endpoint, resolved))
        return core::make_unexpected(Error::make(EINVAL, Error::Source::Socket));

    if (format == AccessLogSyslogFormat::Auto)
        format = resolved.address.ss_family == AF_UNIX ? AccessLogSyslogFormat::Rfc3164
                                                       : AccessLogSyslogFormat::Rfc5424;
    resolved.format = format;
    if (gethostname(resolved.hostname, sizeof(resolved.hostname) - 1) != 0 ||
        resolved.hostname[0] == '\0') {
        resolved.hostname[0] = '-';
        resolved.hostname[1] = '\0';
    }
    for (char* byte = resolved.hostname; *byte != '\0'; ++byte)
        if (*byte <= ' ' || *byte > '~') *byte = '_';
    resolved.process_id = i32{getpid()};

    const i32 fd = socket(resolved.address.ss_family, SOCK_DGRAM, 0);
    if (fd < 0) return core::make_unexpected(Error::from_errno(Error::Source::Socket));
    if (fcntl(fd, F_SETFL, O_NONBLOCK) < 0 || fcntl(fd, F_SETFD, FD_CLOEXEC) < 0) {
        const auto error = Error::from_errno(Error::Source::Socket);
        close(fd);
        return core::make_unexpected(error);
    }
    destination = resolved;
    return fd;
}

void AccessLogFlusher::record_syslog_failure() {
    range_int<0, INT64_MAX> previous;
    if (previous.try_set(syslog_send_failures_))
        syslog_send_failures_ = (previous + range_constant<1>()).value();
}

void AccessLogFlusher::send_syslog(const AccessLogEntry& entry, const char* line, i64 length) {
    range_int<1, kAccessLogTextLineCapacity + 1> line_length;
    if (!line_length.try_set(length)) {
        record_syslog_failure();
        return;
    }
    char header[128];
    int header_length = 0;
    ::safecpp::c_string_view hostname_view = ::safecpp::c_string_view::from_literal("-");
    if (!::safecpp::c_string_view::try_from_array(syslog_.hostname, &hostname_view))
        hostname_view = ::safecpp::c_string_view::from_literal("-");
    // Facility local0, severity informational.
    if (syslog_.format == AccessLogSyslogFormat::Rfc5424) {
        header_length = snprintf(header,
                                 sizeof(header),
                                 "<134>1 %.24s %s rut-access %d - - ",
                                 line,
                                 hostname_view.c_str(),
                                 syslog_.process_id);
    } else {
        time_t seconds = 0;
        if (!bounded_quotient<1'000'000>(entry.timestamp_us).try_to_signed(&seconds)) {
            record_syslog_failure();
            return;
        }
        tm local{};
        if (!localtime_r(&seconds, &local) || local.tm_mon < 0 || local.tm_mon >= 12) {
            record_syslog_failure();
            return;
        }
        static constexpr ::safecpp::c_string_view months[] = {
            ::safecpp::c_string_view::from_literal("Jan"),
            ::safecpp::c_string_view::from_literal("Feb"),
            ::safecpp::c_string_view::from_literal("Mar"),
            ::safecpp::c_string_view::from_literal("Apr"),
            ::safecpp::c_string_view::from_literal("May"),
            ::safecpp::c_string_view::from_literal("Jun"),
            ::safecpp::c_string_view::from_literal("Jul"),
            ::safecpp::c_string_view::from_literal("Aug"),
            ::safecpp::c_string_view::from_literal("Sep"),
            ::safecpp::c_string_view::from_literal("Oct"),
            ::safecpp::c_string_view::from_literal("Nov"),
            ::safecpp::c_string_view::from_literal("Dec")};
        const ::safecpp::c_string_view host = syslog_.address.ss_family == AF_UNIX
                                                  ? ::safecpp::c_string_view::empty_view()
                                                  : hostname_view;
        header_length = snprintf(header,
                                 sizeof(header),
                                 "<134>%s %2d %02d:%02d:%02d %s%s"
                                 "rut-access[%d]: ",
                                 months[local.tm_mon].c_str(),
                                 local.tm_mday,
                                 local.tm_hour,
                                 local.tm_min,
                                 local.tm_sec,
                                 host.c_str(),
                                 host.empty() ? "" : " ",
                                 syslog_.process_id);
    }
    range_int<1, sizeof(header)> header_size;
    if (!header_size.try_set(header_length)) {
        record_syslog_failure();
        return;
    }
    static constexpr i64 kMessageCapacity =
        (range_constant<sizeof(header)>() + range_constant<kAccessLogTextLineCapacity>()).value();
    char message[kMessageCapacity];
    memcpy(message, header, header_size.to_u64());
    const auto kPayloadLength = line_length - range_constant<1>();  // strip file record delimiter
    char* payload = message + header_size.index();
    range_int<0, kAccessLogTextLineCapacity> position;
    while (position < kPayloadLength.value()) {
        const auto byte = byte_value(line[position.index()]);
        payload[position.index()] = byte < 32 || byte == 127 ? '?' : line[position.index()];
        if (!position.try_set((position + range_constant<1>()).value())) break;
    }
    const auto kSize = header_size + kPayloadLength;
    ssize_t sent;
    do {
        sent = sendto(output_fd,
                      message,
                      kSize.to_u64(),
                      0,
                      reinterpret_cast<const sockaddr*>(&syslog_.address),
                      syslog_.address_length);
    } while (sent < 0 && errno == EINTR);
    if (sent != kSize.value()) record_syslog_failure();
}

void AccessLogFlusher::init(i32 fd, bool compress_enabled, i32 level, u32 interval_ms) {
    ring_count = 0;
    syslog_ = {};
    syslog_send_failures_ = 0;
    output_fd = fd;
    flush_interval_ms = interval_ms;
    compress = compress_enabled;
    // Clamp level to supported range (fast + doubleFast only).
    if (level < kMinLevel) level = kMinLevel;
    if (level > kMaxLevel) level = kMaxLevel;
    compress_level = level;
    thread = 0;
    running = false;
    zstd_ctx = nullptr;
    range_int<0, kMaxRings> slot;
    do {
        slot.at(rings) = nullptr;
    } while (slot.try_set((slot + range_constant<1>()).value()));
}

void AccessLogFlusher::init_syslog(i32 fd, const AccessLogSyslogDestination& destination) {
    init(fd);
    syslog_ = destination;
}

void AccessLogFlusher::add_ring(AccessLogRing* ring) {
    range_int<0, kMaxRings> slot;
    if (!slot.try_set(ring_count)) return;
    slot.at(rings) = ring;
    ring_count = (slot + range_constant<1>()).to<decltype(ring_count)>();
}

core::Expected<void, Error> AccessLogFlusher::start() {
    if (running.load(std::memory_order_relaxed)) return {};

    // Set output fd non-blocking so write() never blocks the flusher thread.
    // Combined with poll(POLLOUT) + bounded 4KB chunks, this guarantees the
    // flusher can always check the running flag between writes.
    range_int<0, INT_MAX + 1LL> flags;
    if (flags.try_set(fcntl(output_fd, F_GETFL, 0))) {
        range_int<0, INT_MAX + 1LL> nonblock_flags;
        if (nonblock_flags.try_set(flags.to_u64() | range_constant<O_NONBLOCK>().to_u64())) {
            fcntl(output_fd, F_SETFL, nonblock_flags.to<int>());
        }
    }

    // Initialize zstd streaming context if compression enabled.
    if (compress) {
        auto* cstream = ZSTD_createCStream();
        if (!cstream) {
            return core::make_unexpected(Error::make(ENOMEM, Error::Source::Mmap));
        }
        size_t zrc = ZSTD_initCStream(cstream, compress_level);
        if (ZSTD_isError(zrc)) {
            ZSTD_freeCStream(cstream);
            return core::make_unexpected(Error::make(EINVAL, Error::Source::Mmap));
        }
        zstd_ctx = cstream;
    }

    running.store(true, std::memory_order_relaxed);
    i32 rc = pthread_create(&thread, nullptr, thread_entry, this);
    if (rc != 0) {
        running.store(false, std::memory_order_relaxed);
        if (zstd_ctx) {
            ZSTD_freeCStream(zstd_ctx);
            zstd_ctx = nullptr;
        }
        return core::make_unexpected(Error::make(rc, Error::Source::Thread));
    }
    return {};
}

void AccessLogFlusher::stop() {
    if (!running.load(std::memory_order_relaxed)) return;
    running.store(false, std::memory_order_release);
    pthread_join(thread, nullptr);

    // Flush remaining zstd data and free context.
    if (zstd_ctx) {
        ZSTD_CStream* cstream = zstd_ctx;
        // End the zstd frame to produce a valid .zst file.
        // ZSTD_endStream must be called repeatedly until it returns 0,
        // indicating all compressed data (including the end marker) has
        // been flushed to the output buffer.
        //
        // running is already false (set above to stop the flusher thread).
        // Use a longer stall limit (300 × 100ms = 30s) so the zstd
        // end-frame survives transient backpressure, but stop() still
        // returns if the sink is permanently wedged.
        static constexpr u32 kFinishMaxStall = 300;  // 30 seconds
        static constexpr u32 kOutBufSize = 4096;
        u8 out_buf[kOutBufSize];
        for (;;) {
            ZSTD_outBuffer output = {out_buf, sizeof(out_buf), 0};
            size_t remaining = ZSTD_endStream(cstream, &output);
            if (output.pos > 0) {
                range_int<0, sizeof(out_buf) + 1> output_size;
                if (output_size.try_set(output.pos)) {
                    [[maybe_unused]] const bool kWritten = write_with_poll(
                        output_fd, out_buf, output_size.value(), &running, kFinishMaxStall);
                }
            }
            if (ZSTD_isError(remaining) || remaining == 0) break;
        }
        ZSTD_freeCStream(cstream);
        zstd_ctx = nullptr;
    }
}

[[nodiscard]] bool AccessLogFlusher::flush_batch(const u8* data, i64 len) {
    range_int<0, 65536 + 1> input_size;
    if (!input_size.try_set(len) || (!data && len != 0)) return false;
    if (!compress || !zstd_ctx) {
        // Plain text: write directly.
        return write_with_poll(output_fd, data, len, &running);
    }

    // Compress with zstd streaming and write compressed output.
    ZSTD_CStream* cstream = zstd_ctx;
    size_t native_size = 0;
    if (!input_size.try_to_unsigned(&native_size)) return false;
    ZSTD_inBuffer input = {data, native_size, 0};
    static constexpr u32 kOutBufSize = 65536 + 512;  // >= ZSTD_CStreamOutSize()
    u8 out_buf[kOutBufSize];

    while (input.pos < input.size) {
        ZSTD_outBuffer output = {out_buf, sizeof(out_buf), 0};
        size_t rc = ZSTD_compressStream(cstream, &output, &input);
        if (ZSTD_isError(rc)) return false;
        if (output.pos > 0) {
            range_int<0, sizeof(out_buf) + 1> output_size;
            if (!output_size.try_set(output.pos) ||
                !write_with_poll(output_fd, out_buf, output_size.value(), &running)) {
                return false;
            }
        }
    }

    // Flush until zstd reports that no buffered data remains.
    for (;;) {
        ZSTD_outBuffer output = {out_buf, sizeof(out_buf), 0};
        size_t remaining = ZSTD_flushStream(cstream, &output);
        if (ZSTD_isError(remaining)) return false;
        if (output.pos > 0) {
            range_int<0, sizeof(out_buf) + 1> output_size;
            if (!output_size.try_set(output.pos) ||
                !write_with_poll(output_fd, out_buf, output_size.value(), &running)) {
                return false;
            }
        }
        if (remaining == 0) break;
    }
    return true;
}

u32 AccessLogFlusher::flush_once() {
    // Batch buffer: accumulate text lines, then write (or compress+write).
    static constexpr u32 kBatchSize = 65536;  // 64KB text batch
    char batch[kBatchSize];
    range_int<0, __int128_t{kBatchSize} + 1> batch_len;
    range_int<0, __int128_t{UINT32_MAX} + 1> total;
    range_int<0, __int128_t{kMaxRings} + 1> count;
    if (!count.try_set(ring_count)) return 0;
    AccessLogEntry entry;
    char line[kAccessLogTextLineCapacity];
    range_int<0, kMaxRings> slot;
    while (slot < count.value()) {
        // Producers can replenish a ring while it drains. Preserve streaming
        // draining up to the native result limit; the next call resumes there.
        while (total < UINT32_MAX && slot.at(rings)->pop(entry)) {
            range_int<0, sizeof(line) + 1> formatted_size;
            if (!formatted_size.try_set(format_access_log_text(entry, line, sizeof(line))))
                return 0;
            if (formatted_size > 0 && syslog_.address_length != 0) {
                send_syslog(entry, line, formatted_size.value());
            } else if (formatted_size > 0) {
                const auto next = batch_len + formatted_size;
                if (next > range_constant<kBatchSize>().value()) {
                    if (!flush_batch(reinterpret_cast<const u8*>(batch), batch_len.value()))
                        return total.to<decltype(ring_count)>();
                    batch_len = {};
                }
                range_int<0, kBatchSize> offset;
                if (!offset.try_set(batch_len.value()) ||
                    !batch_len.try_set((offset + formatted_size).value()))
                    RUT_TRAP("access log line exceeds batch capacity");
                __builtin_memcpy(batch + offset.index(), line, formatted_size.to_u64());
            }
            if (!total.try_set((total + range_constant<1>()).value()))
                RUT_TRAP("access log drain exceeds native result limit");
        }
        if (!slot.try_set((slot + range_constant<1>()).value())) break;
    }
    if (batch_len > 0 && !flush_batch(reinterpret_cast<const u8*>(batch), batch_len.value()))
        return total.to<decltype(ring_count)>();
    return total.to<decltype(ring_count)>();
}

void* AccessLogFlusher::thread_entry(void* arg) {
    auto* self = static_cast<AccessLogFlusher*>(arg);

    struct timespec sleep_ts;
    const auto interval = range_int{self->flush_interval_ms};
    sleep_ts.tv_sec = interval.divided_by<1000>().to<decltype(sleep_ts.tv_sec)>();
    sleep_ts.tv_nsec = bounded_remainder<1000>(interval.to_u64())
                           .scaled_by<1'000'000>()
                           .to<decltype(sleep_ts.tv_nsec)>();

    while (self->running.load(std::memory_order_acquire)) {
        self->flush_once();
        nanosleep(&sleep_ts, nullptr);
    }

    // Final flush — drain all remaining entries.
    self->flush_once();
    return nullptr;
}

}  // namespace rut
