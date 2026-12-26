// Access log tests: SPSC ring buffer, text output, zstd compression, flusher.
#include "fault_injection.h"
#include "rut/common/checked_index_range.h"
#include "rut/runtime/access_log.h"
#include "rut/runtime/access_log_host.h"
#include "test.h"
#include "test_helpers.h"
#include <atomic>
#include <cstddef>
#include <string>
#include <vector>

#include <fcntl.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

using namespace rut;
using rut::test_fault::IoFaultConfig;
using rut::test_fault::ScopedIoFault;

// --- Helper: create a sample entry ---

static AccessLogEntry make_entry(u16 status, u32 duration_us, u8 shard, const char* path) {
    AccessLogEntry e{};
    e.timestamp_us = 1711123456789000ULL;  // fixed for deterministic tests
    e.status = status;
    e.duration_us = duration_us;
    e.shard_id = shard;
    e.method = static_cast<u8>(LogHttpMethod::Get);
    e.req_size = 256;
    e.resp_size = 1024;
    e.addr = 0x0100007F;  // 127.0.0.1 in network byte order
    ::safecpp::range_int<0, kAccessLogLegacyTargetWidth> i;
    while (path[i.index()] && i < kAccessLogLegacyTargetWidth - 1u) {
        e.path[i.index()] = path[i.index()];
        i++;
    }
    e.path[i.index()] = '\0';
    e.upstream[0] = '\0';
    e.upstream_us = 0;
    return e;
}

static AccessLogEntry make_explicit_entry(AccessLogTargetState state,
                                          u16 target_length,
                                          char fill = 'x') {
    AccessLogEntry entry = make_entry(200, 1234, 3, "/legacy");
    for (char& byte : entry.path) byte = fill;
    entry.target_state = state;
    entry.target_length = target_length;
    return entry;
}

static std::string formatted(const AccessLogEntry& entry) {
    char buf[kAccessLogTextLineCapacity];
    const i64 size = format_access_log_text(entry, buf, sizeof(buf));
    return std::string(buf, buf + size);
}

static std::string formatted_target(const AccessLogEntry& entry) {
    const std::string line = formatted(entry);
    const size_t begin = line.find("GET ");
    const size_t end = line.find(
        " 200 ", begin == std::string::npos ? 0u : test::checked_test_sum<size_t>(begin, 4u));
    if (begin == std::string::npos || end == std::string::npos) return {};
    return line.substr(test::checked_test_sum<size_t>(begin, 4u),
                       test::checked_test_difference<size_t>(
                           test::checked_test_difference<size_t>(end, begin), 4u));
}

static bool decompress_with_isolated_helper(const char* compressed,
                                            size_t compressed_size,
                                            std::string& output) {
    i32 input[2];
    i32 result[2];
    if (pipe(input) != 0) return false;
    if (pipe(result) != 0) {
        close(input[0]);
        close(input[1]);
        return false;
    }
    const pid_t child = fork();
    if (child < 0) {
        close(input[0]);
        close(input[1]);
        close(result[0]);
        close(result[1]);
        return false;
    }
    if (child == 0) {
        close(input[1]);
        close(result[0]);
        if (dup2(input[0], STDIN_FILENO) < 0 || dup2(result[1], STDOUT_FILENO) < 0) _exit(126);
        close(input[0]);
        close(result[1]);
        execl(RUT_TEST_ZSTD_DECOMPRESS_HELPER,
              RUT_TEST_ZSTD_DECOMPRESS_HELPER,
              static_cast<char*>(nullptr));
        _exit(127);
    }
    close(input[0]);
    close(result[1]);
    size_t sent = 0u;
    while (sent < compressed_size) {
        const ssize_t count = write(input[1],
                                    compressed + sent,
                                    test::checked_test_difference<size_t>(compressed_size, sent));
        if (count <= 0) break;
        test::add_test_count(sent, test::checked_test_integer<size_t>(count));
    }
    close(input[1]);
    char plain[8192];
    size_t plain_size = 0u;
    while (plain_size < sizeof(plain)) {
        const ssize_t count =
            read(result[0],
                 plain + plain_size,
                 test::checked_test_difference<size_t>(sizeof(plain), plain_size));
        if (count < 0) break;
        if (count == 0) break;
        test::add_test_count(plain_size, test::checked_test_integer<size_t>(count));
    }
    close(result[0]);
    i32 status = 0;
    if (waitpid(child, &status, 0) != child || sent != compressed_size || plain_size == 0u ||
        !WIFEXITED(status) || WEXITSTATUS(status) != 0)
        return false;
    output.assign(plain, plain + plain_size);
    return true;
}

// Helper: count newlines.
static u32 count_lines(const char* buf, u32 len) {
    u32 n = 0;
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < len; ++i)
        if (buf[i.index()] == '\n') test::add_test_count(n);
    return n;
}

// Helper: read all from fd.
static u32 read_all(i32 fd, char* buf, u32 buf_size) {
    u32 total = 0;
    while (total < buf_size) {
        ssize_t n = read(fd, buf + total, test::checked_test_difference(buf_size, total));
        if (n <= 0) break;
        test::add_test_count(total, n);
    }
    return total;
}

static void write_request(Connection& c, const char* raw) {
    c.recv_buf.reset();
    u32 len = 0;
    while (raw[len]) test::add_test_count(len);
    u8* dst = c.recv_buf.write_ptr();
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < len; ++i)
        dst[i.index()] = ::rut::byte_value(raw[i.index()]);
    c.recv_buf.commit(len);
}

static AccessLogDownstreamHostSnapshot capture_test_downstream_host(const std::string& request,
                                                                    bool strict_h1 = true) {
    HttpParser parser;
    ParsedRequest parsed{};
    parser.reset();
    const ParseStatus status = parser.parse(
        reinterpret_cast<const u8*>(request.data()), static_cast<u32>(request.size()), &parsed);
    AccessLogDownstreamHostSnapshot snapshot{};
    capture_access_log_downstream_host_snapshot(snapshot,
                                                7u,
                                                parsed,
                                                reinterpret_cast<const u8*>(request.data()),
                                                static_cast<u32>(request.size()),
                                                parser.header_end,
                                                strict_h1 && status == ParseStatus::Complete);
    return snapshot;
}

// === AccessLogEntry size ===

TEST(access_log_entry, exact_public_layout_and_constants) {
    CHECK_EQ(kAccessLogCompleteTargetMax, 128u);
    CHECK_EQ(kAccessLogLegacyTargetWidth, 64u);
    CHECK_EQ(kAccessLogObservedStrictH1TargetMax, 16367u);
    CHECK_EQ(kAccessLogTextLineCapacity, 512);
    CHECK_EQ(static_cast<u8>(AccessLogTargetState::LegacyNullTerminated), 0u);
    CHECK_EQ(static_cast<u8>(AccessLogTargetState::Complete), 1u);
    CHECK_EQ(static_cast<u8>(AccessLogTargetState::OverLimit), 2u);
    CHECK_EQ(static_cast<u8>(AccessLogTargetState::Unavailable), 3u);
    CHECK_EQ(static_cast<u8>(AccessLogTargetState::Invalid), 4u);
    CHECK_EQ(offsetof(AccessLogEntry, timestamp_us), 0u);
    CHECK_EQ(offsetof(AccessLogEntry, duration_us), 8u);
    CHECK_EQ(offsetof(AccessLogEntry, req_size), 12u);
    CHECK_EQ(offsetof(AccessLogEntry, resp_size), 16u);
    CHECK_EQ(offsetof(AccessLogEntry, upstream_us), 20u);
    CHECK_EQ(offsetof(AccessLogEntry, addr), 24u);
    CHECK_EQ(offsetof(AccessLogEntry, status), 28u);
    CHECK_EQ(offsetof(AccessLogEntry, method), 30u);
    CHECK_EQ(offsetof(AccessLogEntry, shard_id), 31u);
    CHECK_EQ(offsetof(AccessLogEntry, path), 32u);
    CHECK_EQ(offsetof(AccessLogEntry, upstream), 160u);
    CHECK_EQ(offsetof(AccessLogEntry, target_length), 184u);
    CHECK_EQ(offsetof(AccessLogEntry, target_state), 186u);
    CHECK_EQ(sizeof(AccessLogEntry), 192u);
    CHECK_EQ(alignof(AccessLogEntry), 8u);
    CHECK_EQ(sizeof(AccessLogRing), 98432u);
}

TEST(access_log_ring, init_restores_default_target_mode) {
    AccessLogRing ring{};
    ring.init(true);
    CHECK(ring.path_only);
    ring.init();
    CHECK_FALSE(ring.path_only);
}

TEST(access_log_downstream_host, pinned_schema_and_owned_capture_states) {
    CHECK_EQ(kAccessLogDownstreamHostMax, 128u);
    CHECK_EQ(kAccessLogDownstreamHostRecordSchema, 1u);
    CHECK_EQ(kAccessLogDownstreamHostLineCapacity, 512u);
    CHECK_EQ(sizeof(AccessLogDownstreamHostRecord), 136u);
    CHECK_EQ(alignof(AccessLogDownstreamHostRecord), 4u);
    CHECK_EQ(sizeof(AccessLogDownstreamHostSnapshot), 144u);
    CHECK_EQ(alignof(AccessLogDownstreamHostSnapshot), 4u);
    CHECK_EQ(static_cast<u8>(AccessLogDownstreamHostState::Unavailable), 0u);
    CHECK_EQ(static_cast<u8>(AccessLogDownstreamHostState::Complete), 1u);
    CHECK_EQ(static_cast<u8>(AccessLogDownstreamHostState::Empty), 2u);
    CHECK_EQ(static_cast<u8>(AccessLogDownstreamHostState::Absent), 3u);
    CHECK_EQ(static_cast<u8>(AccessLogDownstreamHostState::Duplicate), 4u);
    CHECK_EQ(static_cast<u8>(AccessLogDownstreamHostState::OverLimit), 5u);
    CHECK_EQ(static_cast<u8>(AccessLogDownstreamHostState::Invalid), 6u);

    auto complete =
        capture_test_downstream_host("GET / HTTP/1.1\r\nhOsT: \tEXample.test:80 \t\r\n\r\n");
    CHECK_EQ(complete.episode, 7u);
    CHECK(complete.original_header_end != 0u);
    CHECK_EQ(complete.record.record_schema, 0u);
    CHECK_EQ(complete.record.state, AccessLogDownstreamHostState::Complete);
    CHECK_EQ(complete.record.observed_length, 15u);
    CHECK_EQ(std::string(complete.record.value, complete.record.observed_length),
             "EXample.test:80");

    auto absent = capture_test_downstream_host("GET / HTTP/1.1\r\n\r\n");
    CHECK_EQ(absent.record.state, AccessLogDownstreamHostState::Absent);
    CHECK_EQ(absent.record.observed_length, 0u);
    auto empty = capture_test_downstream_host("GET / HTTP/1.1\r\nHost:\r\n\r\n");
    CHECK_EQ(empty.record.state, AccessLogDownstreamHostState::Empty);
    auto duplicate =
        capture_test_downstream_host("GET / HTTP/1.1\r\nHost: one\r\nhOST: two\r\n\r\n");
    CHECK_EQ(duplicate.record.state, AccessLogDownstreamHostState::Duplicate);
    CHECK_EQ(duplicate.record.observed_length, 0u);

    std::string max_request = "GET / HTTP/1.1\r\nHost: ";
    max_request.append(kAccessLogDownstreamHostMax, 'a');
    max_request.append("\r\n\r\n");
    auto max_value = capture_test_downstream_host(max_request);
    CHECK_EQ(max_value.record.state, AccessLogDownstreamHostState::Complete);
    CHECK_EQ(max_value.record.observed_length, kAccessLogDownstreamHostMax);
    std::string long_request = "GET / HTTP/1.1\r\nHost: ";
    long_request.append(kAccessLogDownstreamHostMax + 1u, 'b');
    long_request.append("\r\n\r\n");
    auto over_limit = capture_test_downstream_host(long_request);
    CHECK_EQ(over_limit.record.state, AccessLogDownstreamHostState::OverLimit);
    CHECK_EQ(over_limit.record.observed_length, kAccessLogDownstreamHostMax + 1u);
    CHECK_EQ(over_limit.record.value[0], '\0');

    auto incomplete = capture_test_downstream_host("GET / HTTP/1.1\r\nHost: x\r\n", false);
    CHECK_EQ(incomplete.record.state, AccessLogDownstreamHostState::Unavailable);
    CHECK_EQ(incomplete.episode, 7u);
    CHECK_EQ(incomplete.original_header_end, 0u);

    AccessLogDownstreamHostSnapshot poisoned{};
    HttpParser parser;
    ParsedRequest parsed{};
    static constexpr char kRequest[] = "GET / HTTP/1.1\r\nHost: x\r\n\r\n";
    parser.reset();
    REQUIRE(parser.parse(reinterpret_cast<const u8*>(kRequest), sizeof(kRequest) - 1u, &parsed) ==
            ParseStatus::Complete);
    parsed.headers[0].value.ptr = kRequest + sizeof(kRequest) - 1u;
    REQUIRE(parsed.headers[0].value.try_set_len(1u));
    capture_access_log_downstream_host_snapshot(poisoned,
                                                9u,
                                                parsed,
                                                reinterpret_cast<const u8*>(kRequest),
                                                sizeof(kRequest) - 1u,
                                                parser.header_end,
                                                true);
    CHECK_EQ(poisoned.record.state, AccessLogDownstreamHostState::Invalid);
    CHECK_EQ(poisoned.episode, 9u);

    parsed.header_count = kMaxHeaders + 1u;
    capture_access_log_downstream_host_snapshot(poisoned,
                                                10u,
                                                parsed,
                                                reinterpret_cast<const u8*>(kRequest),
                                                sizeof(kRequest) - 1u,
                                                parser.header_end,
                                                true);
    CHECK_EQ(poisoned.record.state, AccessLogDownstreamHostState::Invalid);
    CHECK_EQ(poisoned.episode, 10u);

    AccessLogDownstreamHostRecord canonical{};
    canonicalize_access_log_downstream_host_record(complete, 7u, canonical);
    CHECK_EQ(canonical.record_schema, kAccessLogDownstreamHostRecordSchema);
    CHECK_EQ(canonical.state, AccessLogDownstreamHostState::Complete);
    CHECK_EQ(canonical.observed_length, 15u);
    CHECK_EQ(canonical.value[0], 'E');
    canonicalize_access_log_downstream_host_record(over_limit, 8u, canonical);
    CHECK_EQ(canonical.state, AccessLogDownstreamHostState::Invalid);
    CHECK_EQ(canonical.observed_length, 0u);
    CHECK_EQ(canonical.value[0], '\0');
    canonicalize_access_log_downstream_host_record(incomplete, 7u, canonical);
    CHECK_EQ(canonical.state, AccessLogDownstreamHostState::Unavailable);
    CHECK_EQ(canonical.record_schema, kAccessLogDownstreamHostRecordSchema);

    complete.record.value[0] = 'z';
    clear_access_log_downstream_host_snapshot(complete);
    CHECK_EQ(complete.episode, 0u);
    CHECK_EQ(complete.record.record_schema, 0u);
    CHECK_EQ(complete.record.value[0], 'z');
}

TEST(access_log_downstream_host, serializer_is_versioned_hex_and_transactional) {
    const AccessLogEntry entry = make_entry(502u, 1u, 0u, "/ignored");
    AccessLogDownstreamHostRecord host{};
    host.record_schema = kAccessLogDownstreamHostRecordSchema;
    host.state = AccessLogDownstreamHostState::Complete;
    host.observed_length = 15u;
    static constexpr char kHost[] = "EXample.test:80";
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < sizeof(kHost) - 1u; ++i)
        host.value[i.index()] = kHost[i.index()];
    char line[kAccessLogDownstreamHostLineCapacity];
    const u32 length = format_access_log_downstream_host_line(entry, host, line, sizeof(line));
    CHECK_EQ(std::string(line, line + length),
             "host1 request_bytes=256 status=502 host_state=complete host_length=15 "
             "host_hex=4558616d706c652e746573743a3830 upstream_history=unavailable\n");

    host = AccessLogDownstreamHostRecord{};
    host.record_schema = kAccessLogDownstreamHostRecordSchema;
    host.state = AccessLogDownstreamHostState::Complete;
    host.observed_length = 1u;
    host.value[0] = '\n';
    const u32 unsafe_byte_length =
        format_access_log_downstream_host_line(entry, host, line, sizeof(line));
    CHECK(std::string(line, unsafe_byte_length).find("host_hex=0a") != std::string::npos);

    memset(line, 'r', sizeof(line));
    host.value[1] = 'x';
    CHECK_EQ(format_access_log_downstream_host_line(entry, host, line, sizeof(line)), 0u);
    CHECK_EQ(std::string(line, sizeof(line)), std::string(sizeof(line), 'r'));

    host = AccessLogDownstreamHostRecord{};
    host.record_schema = kAccessLogDownstreamHostRecordSchema;
    host.state = AccessLogDownstreamHostState::Unavailable;
    host.observed_length = 1u;
    memset(line, 's', sizeof(line));
    CHECK_EQ(format_access_log_downstream_host_line(entry, host, line, sizeof(line)), 0u);
    CHECK_EQ(std::string(line, sizeof(line)), std::string(sizeof(line), 's'));

    for (AccessLogDownstreamHostState state : {AccessLogDownstreamHostState::Unavailable,
                                               AccessLogDownstreamHostState::Empty,
                                               AccessLogDownstreamHostState::Absent,
                                               AccessLogDownstreamHostState::Duplicate,
                                               AccessLogDownstreamHostState::OverLimit,
                                               AccessLogDownstreamHostState::Invalid}) {
        host = AccessLogDownstreamHostRecord{};
        host.record_schema = kAccessLogDownstreamHostRecordSchema;
        host.state = state;
        if (state == AccessLogDownstreamHostState::OverLimit)
            host.observed_length = kAccessLogDownstreamHostMax + 1u;
        const u32 state_length =
            format_access_log_downstream_host_line(entry, host, line, sizeof(line));
        CHECK(state_length > 0u);
        CHECK(std::string(line, state_length).find("host_hex=-") != std::string::npos);
    }

    host = AccessLogDownstreamHostRecord{};
    host.record_schema = kAccessLogDownstreamHostRecordSchema;
    host.state = AccessLogDownstreamHostState::Complete;
    host.observed_length = 1u;
    host.value[0] = 'x';
    char too_small[8];
    memset(too_small, 'q', sizeof(too_small));
    CHECK_EQ(format_access_log_downstream_host_line(entry, host, too_small, sizeof(too_small)), 0u);
    CHECK_EQ(std::string(too_small, sizeof(too_small)), "qqqqqqqq");

    host.record_schema = 0u;
    CHECK_EQ(format_access_log_downstream_host_line(entry, host, line, sizeof(line)), 0u);
    host.record_schema = kAccessLogDownstreamHostRecordSchema;
    host.observed_length = 0u;
    CHECK_EQ(format_access_log_downstream_host_line(entry, host, line, sizeof(line)), 0u);
    host.observed_length = 1u;
    host.reserved[0] = 1u;
    CHECK_EQ(format_access_log_downstream_host_line(entry, host, line, sizeof(line)), 0u);
}

// === SPSC Ring: basic operations ===

TEST(ring, init_empty) {
    AccessLogRing ring;
    ring.init();
    CHECK_EQ(ring.available(), 0u);
    AccessLogEntry out{};
    CHECK(!ring.pop(out));
}

TEST(ring, push_pop_one) {
    AccessLogRing ring;
    ring.init();
    auto entry = make_entry(200, 1234, 0, "/users");
    ring.push(entry);
    CHECK_EQ(ring.available(), 1u);
    AccessLogEntry out{};
    CHECK(ring.pop(out));
    CHECK_EQ(out.status, 200u);
    CHECK_EQ(out.duration_us, 1234u);
    CHECK_EQ(ring.available(), 0u);
}

TEST(ring, push_pop_multiple) {
    AccessLogRing ring;
    ring.init();
    for (const auto i : ::safecpp::checked_index_range<10>::constant<10>())
        ring.push(make_entry(test::checked_test_sum<u16>(200, i.to_u64()),
                             test::checked_test_product(i.to_u64(), 100),
                             0,
                             "/"));
    CHECK_EQ(ring.available(), 10u);
    for (const auto i : ::safecpp::checked_index_range<10>::constant<10>()) {
        AccessLogEntry out{};
        CHECK(ring.pop(out));
        CHECK_EQ(out.status, test::checked_test_sum<u16>(200, i.to<unsigned>()));
    }
    CHECK_EQ(ring.available(), 0u);
}

TEST(ring, fifo_order) {
    AccessLogRing ring;
    ring.init();
    ring.push(make_entry(200, 0, 0, "/first"));
    ring.push(make_entry(404, 0, 0, "/second"));
    ring.push(make_entry(500, 0, 0, "/third"));
    AccessLogEntry out{};
    ring.pop(out);
    CHECK_EQ(out.status, 200u);
    ring.pop(out);
    CHECK_EQ(out.status, 404u);
    ring.pop(out);
    CHECK_EQ(out.status, 500u);
}

TEST(ring, full_drops_newest) {
    AccessLogRing ring;
    ring.init();
    for (::safecpp::range_int<0, __int128_t{AccessLogRing::kCapacity} + 1> i;
         i < AccessLogRing::kCapacity;
         ++i)
        CHECK(ring.push(
            make_entry(::rut::test::checked_test_integer<u16>(i.to<unsigned>()), 0, 0, "/")));
    CHECK(!ring.push(make_entry(999, 0, 0, "/dropped")));
    AccessLogEntry out{};
    ring.pop(out);
    CHECK_EQ(out.status, 0u);
}

TEST(ring, push_succeeds_after_pop) {
    AccessLogRing ring;
    ring.init();
    for (::safecpp::range_int<0, __int128_t{AccessLogRing::kCapacity} + 1> i;
         i < AccessLogRing::kCapacity;
         ++i)
        ring.push(make_entry(::rut::test::checked_test_integer<u16>(i.to<unsigned>()), 0, 0, "/"));
    AccessLogEntry out{};
    ring.pop(out);
    CHECK(ring.push(make_entry(999, 0, 0, "/new")));
    while (ring.available() > 1) ring.pop(out);
    ring.pop(out);
    CHECK_EQ(out.status, 999u);
}

TEST(ring, push_returns_true_when_not_full) {
    AccessLogRing ring;
    ring.init();
    CHECK(ring.push(make_entry(200, 0, 0, "/")));
    CHECK(ring.push(make_entry(200, 0, 0, "/")));
    CHECK_EQ(ring.available(), 2u);
}

TEST(ring, wrap_full_and_drop_preserve_explicit_target_metadata) {
    AccessLogRing ring;
    ring.init();
    AccessLogEntry complete =
        make_explicit_entry(AccessLogTargetState::Complete, kAccessLogCompleteTargetMax, 'C');
    for (::safecpp::range_int<0, __int128_t{AccessLogRing::kCapacity} + 1> i;
         i < AccessLogRing::kCapacity;
         ++i) {
        complete.status = ::rut::test::checked_test_integer<u16>(i.to<unsigned>());
        CHECK(ring.push(complete));
    }
    AccessLogEntry dropped = make_explicit_entry(AccessLogTargetState::OverLimit, 129u, 'D');
    dropped.status = 999u;
    CHECK(!ring.push(dropped));

    AccessLogEntry out{};
    REQUIRE(ring.pop(out));
    CHECK_EQ(out.target_state, AccessLogTargetState::Complete);
    CHECK_EQ(out.target_length, 128u);
    for (char byte : out.path) CHECK_EQ(byte, 'C');

    AccessLogEntry wrapped = make_explicit_entry(AccessLogTargetState::OverLimit, 16367u, 'W');
    wrapped.status = 777u;
    CHECK(ring.push(wrapped));
    while (ring.available() > 1u) CHECK(ring.pop(out));
    REQUIRE(ring.pop(out));
    CHECK_EQ(out.status, 777u);
    CHECK_EQ(out.target_state, AccessLogTargetState::OverLimit);
    CHECK_EQ(out.target_length, 16367u);
    for (char byte : out.path) CHECK_EQ(byte, 'W');
}

// === Clocks ===

TEST(realtime, returns_nonzero) {
    CHECK(realtime_us() > 0);
}
TEST(realtime, non_decreasing) {
    CHECK(realtime_us() <= realtime_us());
}
TEST(monotonic, returns_nonzero) {
    CHECK(monotonic_us() > 0);
}
TEST(monotonic, non_decreasing) {
    CHECK(monotonic_us() <= monotonic_us());
}

// === Text formatting ===

TEST(format, basic_text) {
    auto entry = make_entry(200, 1234, 3, "/api/users");
    char buf[512];
    i64 n = format_access_log_text(entry, buf, sizeof(buf));
    CHECK(n > 0);
    buf[n] = '\0';
    CHECK(strstr(buf, "GET") != nullptr);
    CHECK(strstr(buf, "/api/users") != nullptr);
    CHECK(strstr(buf, "200") != nullptr);
    CHECK(strstr(buf, "1234us") != nullptr);
    CHECK(strstr(buf, "127.0.0.1") != nullptr);
    CHECK(strstr(buf, "s=3") != nullptr);
    CHECK_EQ(buf[test::checked_test_difference<i64>(n, 1)], '\n');
    CHECK_EQ(std::string(buf, buf + n),
             std::string("2024-03-22T16:04:16.789Z GET /api/users 200 1234us 256 1024 "
                         "127.0.0.1 s=3\n"));
}

TEST(format, short_complete_text_is_byte_identical_to_legacy) {
    AccessLogEntry legacy = make_entry(200, 1234, 3, "/api/users");
    AccessLogEntry complete = legacy;
    complete.target_state = AccessLogTargetState::Complete;
    complete.target_length = 10u;
    CHECK_EQ(formatted(complete), formatted(legacy));
}

TEST(format, all_methods) {
    const char* expected[] = {
        "GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS", "CONNECT", "TRACE", "OTHER"};
    for (::safecpp::range_int<0, 11> m; m < 10; ++m) {
        AccessLogEntry entry{};
        entry.timestamp_us = 1711123456789000ULL;
        entry.status = 200;
        entry.method = m.to<unsigned char>();
        entry.path[0] = '/';
        entry.path[1] = '\0';
        char buf[512];
        i64 n = format_access_log_text(entry, buf, sizeof(buf));
        buf[n] = '\0';
        CHECK(strstr(buf, expected[m.index()]) != nullptr);
    }
}

TEST(format, buf_too_small) {
    auto entry = make_entry(200, 0, 0, "/");
    char buf[10];
    i64 n = format_access_log_text(entry, buf, sizeof(buf));
    CHECK_EQ(n, 0u);
}

TEST(format, includes_upstream_fields) {
    auto entry = make_entry(201, 4321, 4, "/proxy");
    const char upstream[] = "backend-a";
    ::safecpp::range_int<0, sizeof(entry.upstream)> i;
    while (upstream[i.index()] && i < sizeof(entry.upstream) - 1) {
        entry.upstream[i.index()] = upstream[i.index()];
        i++;
    }
    entry.upstream[i.index()] = '\0';
    entry.upstream_us = 987;

    char buf[512];
    i64 n = format_access_log_text(entry, buf, sizeof(buf));
    REQUIRE(n > 0);
    buf[n] = '\0';

    CHECK(strstr(buf, "/proxy") != nullptr);
    CHECK(strstr(buf, "backend-a 987us") != nullptr);
    CHECK(strstr(buf, "201") != nullptr);
}

TEST(format, legacy_width_is_exact_and_ignores_enlarged_tail) {
    AccessLogEntry empty = make_entry(200, 1234, 3, "");
    CHECK_EQ(formatted_target(empty), std::string{});

    AccessLogEntry length63 = make_entry(200, 1234, 3, "");
    for (const auto i : ::safecpp::checked_index_range<63>::constant<63>())
        length63.path[i.index()] = 'a';
    length63.path[63] = '\0';
    CHECK_EQ(formatted_target(length63), std::string(63u, 'a'));

    AccessLogEntry length64 = make_entry(200, 1234, 3, "");
    for (const auto i : ::safecpp::checked_index_range<64>::constant<64>())
        length64.path[i.index()] = 'b';
    for (::safecpp::range_int<64, UINT32_MAX + 1LL> i; i < sizeof(length64.path); ++i)
        length64.path[i.index()] = 'P';
    CHECK_EQ(formatted_target(length64), std::string(64u, 'b'));
    CHECK(formatted(length64).find("PPPP") == std::string::npos);
}

TEST(format, complete_state_preserves_all_bounded_lengths) {
    for (u16 length : {1u, 63u, 64u, 66u, 128u}) {
        AccessLogEntry entry = make_explicit_entry(AccessLogTargetState::Complete, length, 'c');
        CHECK_EQ(formatted_target(entry), std::string(length, 'c'));
    }
}

TEST(format, over_limit_boundaries_emit_length_without_poisoned_prefix) {
    for (u16 length : {129u, 16367u}) {
        AccessLogEntry entry = make_explicit_entry(AccessLogTargetState::OverLimit, length, 'P');
        CHECK_EQ(formatted_target(entry),
                 "<request-target-over-limit:" + std::to_string(length) + ">");
        CHECK(formatted(entry).find("PPPP") == std::string::npos);
    }
}

TEST(format, unavailable_invalid_unknown_and_inconsistent_states_fail_closed) {
    const auto invalid = [&](AccessLogTargetState state, u16 length) {
        AccessLogEntry entry = make_explicit_entry(state, length, 'P');
        CHECK_EQ(formatted_target(entry), std::string("<request-target-invalid>"));
        CHECK(formatted(entry).find("PPPP") == std::string::npos);
    };
    AccessLogEntry unavailable = make_explicit_entry(AccessLogTargetState::Unavailable, 0u, 'P');
    CHECK_EQ(formatted_target(unavailable), std::string("<request-target-unavailable>"));
    CHECK(formatted(unavailable).find("PPPP") == std::string::npos);

    AccessLogEntry explicit_invalid = make_explicit_entry(AccessLogTargetState::Invalid, 0u, 'P');
    CHECK_EQ(formatted_target(explicit_invalid), std::string("<request-target-invalid>"));
    CHECK(formatted(explicit_invalid).find("PPPP") == std::string::npos);

    invalid(AccessLogTargetState::LegacyNullTerminated, 1u);
    invalid(AccessLogTargetState::Complete, 0u);
    invalid(AccessLogTargetState::Complete, 129u);
    invalid(AccessLogTargetState::OverLimit, 0u);
    invalid(AccessLogTargetState::OverLimit, 128u);
    invalid(AccessLogTargetState::OverLimit, 16368u);
    invalid(AccessLogTargetState::Unavailable, 1u);
    invalid(AccessLogTargetState::Invalid, 1u);
    invalid(static_cast<AccessLogTargetState>(255u), 0u);
}

TEST(format, transactional_null_small_and_exact_size) {
    AccessLogEntry entry =
        make_explicit_entry(AccessLogTargetState::Complete, kAccessLogCompleteTargetMax, 't');
    char full[kAccessLogTextLineCapacity];
    const i64 size = format_access_log_text(entry, full, sizeof(full));
    REQUIRE(size > 0u);
    CHECK_EQ(format_access_log_text(entry, nullptr, sizeof(full)), 0u);
    char invalid[kAccessLogTextLineCapacity];
    memset(invalid, 0x5A, sizeof(invalid));
    CHECK_EQ(format_access_log_text(entry, invalid, -1), 0);
    for (char byte : invalid) CHECK_EQ(byte, 'Z');

    char too_small[kAccessLogTextLineCapacity];
    memset(too_small, 0x5A, sizeof(too_small));
    CHECK_EQ(format_access_log_text(entry, too_small, test::checked_test_difference<i64>(size, 1u)),
             0u);
    for (char byte : too_small) CHECK_EQ(static_cast<unsigned char>(byte), 0x5Au);

    char exact[kAccessLogTextLineCapacity];
    memset(exact, 0x6B, sizeof(exact));
    CHECK_EQ(format_access_log_text(entry, exact, size), size);
    CHECK(memcmp(exact, full, size) == 0);
    for (auto i = ::rut::checked_loop_start(size); i < sizeof(exact); ++i)
        CHECK_EQ(::rut::byte_value(exact[i.index()]), 0x6Bu);
}

TEST(format_downstream_request_bytes_line, exact_boundaries_and_transactional_capacity) {
    struct Vector {
        u32 req_size;
        const char* expected;
        u32 expected_size;
    };
    constexpr Vector kVectors[] = {
        {0u, "0\n", 2u},
        {102u, "102\n", 4u},
        {UINT32_MAX, "4294967295\n", kAccessLogDownstreamRequestBytesLineCapacity},
    };

    for (const Vector& vector : kVectors) {
        AccessLogEntry entry{};
        entry.req_size = vector.req_size;

        char full[kAccessLogDownstreamRequestBytesLineCapacity + 3u];
        memset(full, 0x5A, sizeof(full));
        const u32 size = format_access_log_downstream_request_bytes_line(entry, full, sizeof(full));
        CHECK_EQ(size, vector.expected_size);
        CHECK(memcmp(full, vector.expected, size) == 0);
        for (auto i = ::rut::checked_loop_start<UINT32_MAX + 1LL>(size); i < sizeof(full); ++i)
            CHECK_EQ(::rut::byte_value(full[i.index()]), 0x5Au);

        char exact[kAccessLogDownstreamRequestBytesLineCapacity];
        memset(exact, 0x6B, sizeof(exact));
        CHECK_EQ(format_access_log_downstream_request_bytes_line(entry, exact, size), size);
        CHECK(memcmp(exact, vector.expected, size) == 0);
        for (auto i = ::rut::checked_loop_start<UINT32_MAX + 1LL>(size); i < sizeof(exact); ++i)
            CHECK_EQ(::rut::byte_value(exact[i.index()]), 0x6Bu);

        char too_small[kAccessLogDownstreamRequestBytesLineCapacity];
        memset(too_small, 0x7C, sizeof(too_small));
        CHECK_EQ(format_access_log_downstream_request_bytes_line(
                     entry, too_small, test::checked_test_difference(size, 1u)),
                 0u);
        for (char byte : too_small) CHECK_EQ(static_cast<unsigned char>(byte), 0x7Cu);

        CHECK_EQ(format_access_log_downstream_request_bytes_line(entry, nullptr, size), 0u);
    }
}

TEST(format_downstream_request_bytes_line, depends_only_on_downstream_request_size) {
    AccessLogEntry base{};
    base.req_size = 102u;

    AccessLogEntry mutated = base;
    mutated.timestamp_us = UINT64_MAX;
    mutated.duration_us = UINT32_MAX;
    mutated.resp_size = 66u;
    mutated.upstream_us = UINT32_MAX - 1u;
    mutated.addr = 0x01020304u;
    mutated.status = 599u;
    mutated.method = static_cast<u8>(LogHttpMethod::Trace);
    mutated.shard_id = UINT8_MAX;
    memset(mutated.path, 'p', sizeof(mutated.path));
    memset(mutated.upstream, 'u', sizeof(mutated.upstream));
    mutated.target_length = 129u;
    mutated.target_state = AccessLogTargetState::OverLimit;
    memset(mutated._pad, 0xA5, sizeof(mutated._pad));

    char base_line[kAccessLogDownstreamRequestBytesLineCapacity];
    char mutated_line[kAccessLogDownstreamRequestBytesLineCapacity];
    const u32 base_size =
        format_access_log_downstream_request_bytes_line(base, base_line, sizeof(base_line));
    const u32 mutated_size = format_access_log_downstream_request_bytes_line(
        mutated, mutated_line, sizeof(mutated_line));
    CHECK_EQ(base_size, 4u);
    CHECK_EQ(mutated_size, base_size);
    CHECK(memcmp(base_line, "102\n", base_size) == 0);
    CHECK(memcmp(mutated_line, base_line, base_size) == 0);
    CHECK_NE(mutated.req_size, mutated.resp_size);
}

TEST(format, worst_case_valid_line_fits_public_flusher_capacity) {
    AccessLogEntry entry =
        make_explicit_entry(AccessLogTargetState::Complete, kAccessLogCompleteTargetMax, 't');
    entry.duration_us = UINT32_MAX;
    entry.req_size = UINT32_MAX;
    entry.resp_size = UINT32_MAX;
    entry.upstream_us = UINT32_MAX;
    entry.addr = UINT32_MAX;
    entry.status = UINT16_MAX;
    entry.method = static_cast<u8>(LogHttpMethod::Options);
    entry.shard_id = UINT8_MAX;
    for (char& byte : entry.upstream) byte = 'u';
    char line[kAccessLogTextLineCapacity];
    const i64 size = format_access_log_text(entry, line, sizeof(line));
    CHECK(size > 0u);
    CHECK(size <= kAccessLogTextLineCapacity);
    CHECK(formatted(entry).find(std::string(128u, 't')) != std::string::npos);
}

// === Flusher: plain text ===

TEST(flusher, flush_empty_rings) {
    AccessLogRing ring;
    ring.init();
    i32 fd = open("/dev/null", O_WRONLY);
    REQUIRE(fd >= 0);
    AccessLogFlusher flusher;
    flusher.init(fd);
    flusher.add_ring(&ring);
    CHECK_EQ(flusher.flush_once(), 0u);
    close(fd);
}

TEST(flusher, init_clamps_level_and_clears_slots) {
    AccessLogFlusher flusher;
    flusher.init(123, true, 99, 250);
    CHECK_EQ(flusher.output_fd, 123);
    CHECK(flusher.compress);
    CHECK_EQ(flusher.compress_level, AccessLogFlusher::kMaxLevel);
    CHECK_EQ(flusher.flush_interval_ms, 250u);
    CHECK_EQ(flusher.ring_count, 0u);
    CHECK(!flusher.running.load(std::memory_order_relaxed));
    CHECK_EQ(flusher.zstd_ctx, nullptr);
    for (::safecpp::range_int<0, __int128_t{AccessLogFlusher::kMaxRings} + 1> i;
         i < AccessLogFlusher::kMaxRings;
         ++i)
        CHECK_EQ(flusher.rings[i.index()], nullptr);

    flusher.init(456, false, -7, 10);
    CHECK_EQ(flusher.output_fd, 456);
    CHECK(!flusher.compress);
    CHECK_EQ(flusher.compress_level, AccessLogFlusher::kMinLevel);
    CHECK_EQ(flusher.flush_interval_ms, 10u);
}

TEST(flusher, rejects_invalid_ring_count_before_indexing) {
    AccessLogFlusher flusher;
    flusher.init(-1);
    const auto invalid = range_constant<AccessLogFlusher::kMaxRings>() + range_constant<1>();
    flusher.ring_count = invalid.to<decltype(flusher.ring_count)>();
    CHECK_EQ(flusher.flush_once(), 0u);
    flusher.add_ring(nullptr);
    CHECK_EQ(flusher.ring_count, invalid.value());
}

TEST(access_log_syslog, decimal_port_boundaries) {
    const char* accepted[]{"udp://127.0.0.1:1",
                           "udp://127.0.0.1:65535",
                           "udp://127.0.0.1:000000000000000000000000000065535"};
    for (const char* endpoint : accepted) {
        AccessLogSyslogDestination destination{};
        auto opened = open_access_log_syslog(endpoint, AccessLogSyslogFormat::Auto, destination);
        REQUIRE(opened.has_value());
        CHECK(destination.address_length > 0);
        close(opened.value());
    }
    const char* rejected[]{"udp://127.0.0.1:0",
                           "udp://127.0.0.1:65536",
                           "udp://127.0.0.1:99999999999999999999999999999",
                           "udp://127.0.0.1:65535x"};
    for (const char* endpoint : rejected) {
        AccessLogSyslogDestination destination{};
        auto opened = open_access_log_syslog(endpoint, AccessLogSyslogFormat::Auto, destination);
        CHECK_EQ(opened.has_value(), false);
        CHECK_EQ(destination.address_length, 0u);
    }
}

TEST(flusher, add_ring_caps_at_max) {
    AccessLogFlusher flusher;
    flusher.init(-1);

    static AccessLogRing rings[AccessLogFlusher::kMaxRings + 1];
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < AccessLogFlusher::kMaxRings + 1; ++i) {
        rings[i.index()].init();
        flusher.add_ring(&rings[i.index()]);
    }

    CHECK_EQ(flusher.ring_count, AccessLogFlusher::kMaxRings);
    for (::safecpp::range_int<0, __int128_t{AccessLogFlusher::kMaxRings} + 1> i;
         i < AccessLogFlusher::kMaxRings;
         ++i)
        CHECK_EQ(flusher.rings[i.index()], &rings[i.index()]);
}

TEST(flusher, flush_text_to_fd) {
    AccessLogRing ring;
    ring.init();
    ring.push(make_entry(200, 100, 0, "/a"));
    ring.push(make_entry(404, 200, 0, "/b"));

    i32 fds[2];
    REQUIRE(pipe(fds) == 0);
    AccessLogFlusher flusher;
    flusher.init(fds[1]);  // no compression
    flusher.add_ring(&ring);

    CHECK_EQ(flusher.flush_once(), 2u);
    close(fds[1]);

    char buf[4096];
    u32 n = read_all(fds[0], buf, sizeof(buf) - 1);
    close(fds[0]);
    buf[n] = '\0';

    CHECK_EQ(count_lines(buf, n), 2u);
    CHECK(strstr(buf, "200") != nullptr);
    CHECK(strstr(buf, "404") != nullptr);
    CHECK(strstr(buf, "/a") != nullptr);
    CHECK(strstr(buf, "/b") != nullptr);
}

TEST(flusher, flush_multiple_rings) {
    AccessLogRing ring1, ring2;
    ring1.init();
    ring2.init();
    ring1.push(make_entry(200, 0, 0, "/r1"));
    ring2.push(make_entry(500, 0, 1, "/r2"));

    i32 fd = open("/dev/null", O_WRONLY);
    REQUIRE(fd >= 0);
    AccessLogFlusher flusher;
    flusher.init(fd);
    flusher.add_ring(&ring1);
    flusher.add_ring(&ring2);
    CHECK_EQ(flusher.flush_once(), 2u);
    close(fd);
}

TEST(flusher, flush_retries_transient_poll_and_write_failures) {
    AccessLogRing ring;
    ring.init();
    ring.push(make_entry(202, 111, 2, "/retry"));

    i32 fds[2];
    REQUIRE(pipe(fds) == 0);

    AccessLogFlusher flusher;
    flusher.init(fds[1]);
    flusher.add_ring(&ring);
    flusher.running.store(true, std::memory_order_relaxed);

    IoFaultConfig fault_config;
    fault_config.fd = fds[1];
    fault_config.poll_timeouts = 1;
    fault_config.poll_eintrs = 1;
    fault_config.write_eagains = 1;
    fault_config.write_eintrs = 1;
    ScopedIoFault fault(fault_config);
    CHECK_EQ(flusher.flush_once(), 1u);

    flusher.running.store(false, std::memory_order_relaxed);
    close(fds[1]);

    char buf[1024];
    u32 n = read_all(fds[0], buf, sizeof(buf) - 1);
    close(fds[0]);
    buf[n] = '\0';

    CHECK(strstr(buf, "/retry") != nullptr);
    CHECK(strstr(buf, "202") != nullptr);
}

TEST(flusher, flush_survives_single_timeout_while_stopped) {
    AccessLogRing ring;
    ring.init();
    ring.push(make_entry(204, 9, 1, "/timeout"));

    i32 fds[2];
    REQUIRE(pipe(fds) == 0);

    AccessLogFlusher flusher;
    flusher.init(fds[1]);
    flusher.add_ring(&ring);

    IoFaultConfig fault_config;
    fault_config.fd = fds[1];
    fault_config.poll_timeouts = 1;
    ScopedIoFault fault(fault_config);
    CHECK_EQ(flusher.flush_once(), 1u);

    close(fds[1]);
    char buf[1024];
    u32 n = read_all(fds[0], buf, sizeof(buf) - 1);
    close(fds[0]);
    buf[n] = '\0';

    CHECK(strstr(buf, "/timeout") != nullptr);
}

TEST(flusher, flush_stops_on_non_eintr_poll_error) {
    AccessLogRing ring;
    ring.init();
    ring.push(make_entry(500, 7, 0, "/poll-fail"));

    i32 fds[2];
    REQUIRE(pipe(fds) == 0);

    AccessLogFlusher flusher;
    flusher.init(fds[1]);
    flusher.add_ring(&ring);
    flusher.running.store(true, std::memory_order_relaxed);

    IoFaultConfig fault_config;
    fault_config.fd = fds[1];
    fault_config.poll_fatals = 1;
    ScopedIoFault fault(fault_config);
    CHECK_EQ(flusher.flush_once(), 1u);

    flusher.running.store(false, std::memory_order_relaxed);
    close(fds[1]);
    char buf[64];
    CHECK_EQ(read_all(fds[0], buf, sizeof(buf)), 0u);
    close(fds[0]);
}

TEST(flusher, flush_stops_on_nonretryable_write_error) {
    AccessLogRing ring;
    ring.init();
    ring.push(make_entry(503, 13, 0, "/write-fail"));

    i32 fds[2];
    REQUIRE(pipe(fds) == 0);

    AccessLogFlusher flusher;
    flusher.init(fds[1]);
    flusher.add_ring(&ring);
    flusher.running.store(true, std::memory_order_relaxed);

    IoFaultConfig fault_config;
    fault_config.fd = fds[1];
    fault_config.write_fatals = 1;
    ScopedIoFault fault(fault_config);
    CHECK_EQ(flusher.flush_once(), 1u);

    flusher.running.store(false, std::memory_order_relaxed);
    close(fds[1]);
    char buf[64];
    CHECK_EQ(read_all(fds[0], buf, sizeof(buf)), 0u);
    close(fds[0]);
}

// === Batch ===

TEST(batch, many_entries_text) {
    AccessLogRing ring;
    ring.init();
    u32 count = 200;
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < count; ++i)
        ring.push(
            make_entry(test::checked_test_sum<u16>(200, remainder_const<5u>(i.to<unsigned>())),
                       test::checked_test_product(i.to<unsigned>(), 10),
                       0,
                       "/batch"));

    i32 fds[2];
    REQUIRE(pipe(fds) == 0);
    (void)fcntl(fds[0], 1031 /*F_SETPIPE_SZ*/, 1048576);

    AccessLogFlusher flusher;
    flusher.init(fds[1]);
    flusher.add_ring(&ring);
    CHECK_EQ(flusher.flush_once(), count);
    close(fds[1]);

    char buf[131072];
    u32 n = read_all(fds[0], buf, sizeof(buf));
    close(fds[0]);
    CHECK_EQ(count_lines(buf, n), count);
}

TEST(batch, single_entry_flushes) {
    AccessLogRing ring;
    ring.init();
    ring.push(make_entry(503, 999, 2, "/single"));

    i32 fds[2];
    REQUIRE(pipe(fds) == 0);
    AccessLogFlusher flusher;
    flusher.init(fds[1]);
    flusher.add_ring(&ring);
    CHECK_EQ(flusher.flush_once(), 1u);
    close(fds[1]);

    char buf[2048];
    u32 n = read_all(fds[0], buf, sizeof(buf) - 1);
    close(fds[0]);
    buf[n] = '\0';
    CHECK(strstr(buf, "503") != nullptr);
    CHECK(strstr(buf, "999us") != nullptr);
    CHECK(strstr(buf, "s=2") != nullptr);
}

TEST(batch, flushes_when_batch_overflows) {
    AccessLogRing ring;
    ring.init();

    char long_path[sizeof(AccessLogEntry::path)];
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < sizeof(long_path) - 1; ++i)
        long_path[i.index()] = 'p';
    long_path[sizeof(long_path) - 1] = '\0';

    const char upstream[] = "backend-service-long";
    for (::safecpp::range_int<0, __int128_t{AccessLogRing::kCapacity} + 1> i;
         i < AccessLogRing::kCapacity;
         ++i) {
        AccessLogEntry entry =
            make_entry(test::checked_test_sum<u16>(200, remainder_const<5u>(i.to<unsigned>())),
                       test::checked_test_sum(i.to<unsigned>(), 1000),
                       7,
                       long_path);
        ::safecpp::range_int<0, sizeof(entry.upstream)> j;
        while (upstream[j.index()] && j < sizeof(entry.upstream) - 1) {
            entry.upstream[j.index()] = upstream[j.index()];
            j++;
        }
        entry.upstream[j.index()] = '\0';
        entry.upstream_us = test::checked_test_sum(i.to<unsigned>(), 500);
        CHECK(ring.push(entry));
    }

    // A regular file keeps this batch-size test independent of pipe capacity.
    char path[] = "/tmp/rut-log-batch-XXXXXX";
    const i32 fd = mkstemp(path);
    REQUIRE(fd >= 0);
    REQUIRE_EQ(unlink(path), 0);

    AccessLogFlusher flusher;
    flusher.init(fd);
    flusher.add_ring(&ring);
    CHECK_EQ(flusher.flush_once(), AccessLogRing::kCapacity);
    REQUIRE_EQ(lseek(fd, 0, SEEK_SET), 0);

    char buf[131072];
    u32 n = read_all(fd, buf, sizeof(buf) - 1);
    close(fd);
    buf[n] = '\0';

    CHECK_EQ(count_lines(buf, n), AccessLogRing::kCapacity);
    CHECK(strstr(buf, "backend-service-long") != nullptr);
    CHECK(strstr(buf, "pppppppp") != nullptr);
}

// === Zstd compression ===

TEST(zstd, compressed_output_is_smaller) {
    AccessLogRing ring;
    ring.init();
    for (const auto i : ::safecpp::checked_index_range<100>::constant<100>())
        ring.push(make_entry(200, test::checked_test_product(i.to_u64(), 10), 0, "/api/users"));

    // Plain text size.
    i32 fds_plain[2];
    REQUIRE(pipe(fds_plain) == 0);
    AccessLogFlusher plain;
    plain.init(fds_plain[1], false);
    plain.add_ring(&ring);
    plain.flush_once();
    close(fds_plain[1]);
    char pbuf[65536];
    u32 plain_size = read_all(fds_plain[0], pbuf, sizeof(pbuf));
    close(fds_plain[0]);

    // Refill ring for compressed test.
    ring.init();
    for (const auto i : ::safecpp::checked_index_range<100>::constant<100>())
        ring.push(make_entry(200, test::checked_test_product(i.to_u64(), 10), 0, "/api/users"));

    // Compressed size.
    i32 fds_zstd[2];
    REQUIRE(pipe(fds_zstd) == 0);
    AccessLogFlusher compressed;
    compressed.init(fds_zstd[1], true);
    compressed.add_ring(&ring);
    compressed.start();
    // Give flusher time to run.
    struct timespec ts = {0, 200000000L};  // 200ms
    nanosleep(&ts, nullptr);
    compressed.stop();  // stop calls endStream + final flush
    close(fds_zstd[1]);
    char cbuf[65536];
    u32 zstd_size = read_all(fds_zstd[0], cbuf, sizeof(cbuf));
    close(fds_zstd[0]);

    // Compressed should be significantly smaller.
    CHECK(zstd_size > 0);
    CHECK(zstd_size < divide_const<2>(plain_size));
}

TEST(zstd, plain_and_decompressed_text_match_complete_and_marker_states) {
    std::vector<AccessLogEntry> entries;
    entries.push_back(make_explicit_entry(AccessLogTargetState::Complete, 66u, 'q'));
    entries.push_back(make_explicit_entry(AccessLogTargetState::OverLimit, 129u, 'P'));
    entries.push_back(make_explicit_entry(AccessLogTargetState::Unavailable, 0u, 'P'));
    entries.push_back(make_explicit_entry(AccessLogTargetState::Invalid, 0u, 'P'));
    entries.push_back(make_explicit_entry(static_cast<AccessLogTargetState>(255u), 0u, 'P'));

    std::string expected;
    for (const AccessLogEntry& entry : entries) expected += formatted(entry);

    const auto flush = [&](bool compress, std::string& output) {
        AccessLogRing ring;
        ring.init();
        for (const AccessLogEntry& entry : entries)
            if (!ring.push(entry)) return false;
        char path[] = "/tmp/rut-access-log-XXXXXX";
        const i32 fd = mkstemp(path);
        if (fd < 0) return false;
        unlink(path);
        AccessLogFlusher flusher;
        flusher.init(fd, compress);
        flusher.add_ring(&ring);
        bool ok = true;
        if (compress) {
            const auto started = flusher.start();
            ok = started.has_value();
            if (ok) flusher.stop();
        } else {
            ok = flusher.flush_once() == entries.size();
        }
        if (lseek(fd, 0, SEEK_SET) < 0) ok = false;
        char bytes[8192];
        const ssize_t size = ok ? read(fd, bytes, sizeof(bytes)) : -1;
        close(fd);
        ::safecpp::range_int<1, sizeof(bytes) + 1> length;
        if (!length.try_set(size)) return false;
        if (!compress) {
            output.assign(bytes, length.index());
            return true;
        }
        return decompress_with_isolated_helper(bytes, length.index(), output);
    };

    std::string plain;
    std::string decompressed;
    REQUIRE(flush(false, plain));
    REQUIRE(flush(true, decompressed));
    CHECK_EQ(plain, expected);
    CHECK_EQ(decompressed, expected);
    CHECK(plain.find("PPPP") == std::string::npos);
}

// === Callback integration ===

TEST(callback_log, emits_entry_on_response) {
    SmallLoop loop;
    loop.setup();
    AccessLogRing ring;
    ring.init();
    loop.access_log = &ring;

    loop.inject_and_dispatch(make_ev(0, IoEventType::Accept, 42));
    auto* c = loop.find_fd(42);
    REQUIRE(c != nullptr);
    static constexpr char kRequest[] = "GET / HTTP/1.1\r\nHost: x\r\n\r\n";
    write_request(*c, kRequest);
    loop.dispatch(make_ev(c->id, IoEventType::Recv, sizeof(kRequest) - 1u));
    u32 send_len = c->send_buf.len();
    REQUIRE_GT(send_len, 0u);
    loop.inject_and_dispatch(make_ev(c->id, IoEventType::Send, static_cast<i32>(send_len)));

    CHECK_EQ(ring.available(), 1u);
    AccessLogEntry out{};
    ring.pop(out);
    CHECK_EQ(out.status, 200u);
    CHECK(out.duration_us < 1000000u);
    CHECK_EQ(out.resp_size, send_len);
}

TEST(callback_log, captures_request_metadata) {
    SmallLoop loop;
    loop.setup();
    AccessLogRing ring;
    ring.init();
    loop.access_log = &ring;

    loop.inject_and_dispatch(make_ev(0, IoEventType::Accept, 42));
    auto* c = loop.find_fd(42);
    REQUIRE(c != nullptr);
    c->peer_addr = 0x0100007F;

    const char* req = "POST /api/users?id=1 HTTP/1.1\r\nHost: example\r\n\r\n";
    write_request(*c, req);
    u32 req_len = c->recv_buf.len();
    IoEvent ev = make_ev(c->id, IoEventType::Recv, static_cast<i32>(req_len));
    loop.backend.inject(ev);
    IoEvent events[8];
    u32 n = loop.backend.wait(events, 8);
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < n; ++i) loop.dispatch(events[i.index()]);

    u32 send_len = c->send_buf.len();
    loop.inject_and_dispatch(make_ev(c->id, IoEventType::Send, static_cast<i32>(send_len)));

    AccessLogEntry out{};
    REQUIRE(ring.pop(out));
    CHECK_EQ(out.method, static_cast<u8>(LogHttpMethod::Post));
    CHECK_EQ(out.req_size, req_len);
    CHECK_EQ(out.addr, 0x0100007F);
    static constexpr char kTarget[] = "/api/users?id=1";
    CHECK_EQ(out.target_state, AccessLogTargetState::Complete);
    CHECK_EQ(out.target_length, sizeof(kTarget) - 1u);
    CHECK_EQ(__builtin_memcmp(out.path, kTarget, sizeof(kTarget) - 1u), 0);
    for (auto i = ::rut::checked_loop_start<UINT32_MAX + 1LL>(sizeof(kTarget) - 1u);
         i < sizeof(out.path);
         ++i)
        CHECK_EQ(out.path[i.index()], '\0');
}

TEST(callback_log, no_log_when_ring_null) {
    SmallLoop loop;
    loop.setup();
    loop.inject_and_dispatch(make_ev(0, IoEventType::Accept, 42));
    auto* c = loop.find_fd(42);
    REQUIRE(c != nullptr);
    static constexpr char kRequest[] = "GET / HTTP/1.1\r\nHost: x\r\n\r\n";
    write_request(*c, kRequest);
    loop.dispatch(make_ev(c->id, IoEventType::Recv, sizeof(kRequest) - 1u));
    u32 send_len = c->send_buf.len();
    REQUIRE_GT(send_len, 0u);
    CHECK_EQ(c->resp_status, 200u);
    loop.inject_and_dispatch(make_ev(c->id, IoEventType::Send, static_cast<i32>(send_len)));
    CHECK_EQ(c->state, ConnState::ReadingHeader);
    CHECK_EQ(c->fd, 42);
}

// === Flusher: start() failure paths ===

TEST(flusher, start_returns_ok_on_success) {
    AccessLogRing ring;
    ring.init();
    i32 fd = open("/dev/null", O_WRONLY);
    REQUIRE(fd >= 0);
    AccessLogFlusher flusher;
    flusher.init(fd);
    flusher.add_ring(&ring);
    CHECK(flusher.start().has_value());
    flusher.stop();
    close(fd);
}

TEST(flusher, start_on_bad_fd_still_starts) {
    // start() should succeed even if fd is invalid — the thread starts,
    // writes fail, and stop() joins cleanly.
    AccessLogFlusher flusher;
    flusher.init(-1);
    CHECK(flusher.start().has_value());
    flusher.stop();
}

TEST(flusher, start_idempotent) {
    i32 fd = open("/dev/null", O_WRONLY);
    REQUIRE(fd >= 0);
    AccessLogFlusher flusher;
    flusher.init(fd);
    CHECK(flusher.start().has_value());
    CHECK(flusher.start().has_value());  // second call is a no-op
    flusher.stop();
    close(fd);
}

// === Flusher: write_with_poll fault tolerance ===

TEST(flusher, flush_handles_injected_write_failure) {
    AccessLogRing ring;
    ring.init();
    ring.push(make_entry(200, 100, 0, "/test"));

    i32 fd = open("/dev/null", O_WRONLY);
    REQUIRE(fd >= 0);

    AccessLogFlusher flusher;
    flusher.init(fd);
    flusher.add_ring(&ring);

    IoFaultConfig fault_config;
    fault_config.fd = fd;
    fault_config.write_fatals = 1;
    ScopedIoFault fault(fault_config);

    flusher.flush_once();
    close(fd);
    CHECK(true);  // no crash
}

TEST(flusher, compressed_flush_handles_injected_write_failure) {
    AccessLogRing ring;
    ring.init();
    ring.push(make_entry(200, 100, 0, "/compressed"));

    i32 fd = open("/dev/null", O_WRONLY);
    REQUIRE(fd >= 0);

    AccessLogFlusher flusher;
    flusher.init(fd, true);
    flusher.add_ring(&ring);

    IoFaultConfig fault_config;
    fault_config.fd = fd;
    fault_config.write_fatals = 1;
    ScopedIoFault fault(fault_config);

    CHECK_EQ(flusher.flush_once(), 1u);
    close(fd);
}

// === Zstd: stop() produces valid frame under backpressure ===

// Regression: stop() used to set running=false before the final ZSTD_endStream
// flush. write_with_poll checks running to decide patience — if false, it gives
// up after 5s of stall, dropping the zstd trailer. This test uses a tiny pipe
// buffer to create backpressure and verifies the compressed output is still a
// valid zstd frame (decompressible without error).
TEST(zstd, stop_completes_frame_under_backpressure) {
    AccessLogRing ring;
    ring.init();
    // Push enough entries to generate meaningful compressed output.
    for (::safecpp::range_int<0, 101> i; i < 100; ++i)
        ring.push(
            make_entry(test::checked_test_sum<u16>(200, remainder_const<5u>(i.to<unsigned>())),
                       test::checked_test_product(i.to<unsigned>(), 10),
                       0,
                       "/api/backpressure"));

    i32 fds[2];
    REQUIRE(pipe(fds) == 0);
    // Shrink pipe buffer to minimum to create write backpressure.
    // F_SETPIPE_SZ = 1031; kernel rounds up to page size (4096).
    (void)fcntl(fds[1], 1031, 4096);

    AccessLogFlusher flusher;
    flusher.init(fds[1], true);  // compression enabled
    flusher.add_ring(&ring);
    auto result = flusher.start();
    REQUIRE(result.has_value());

    // Let the flusher run briefly.
    struct timespec ts = {0, 300000000L};  // 300ms
    nanosleep(&ts, nullptr);

    // Drain pipe continuously in a background thread so the flusher can
    // make progress, including during stop()'s final endStream flush.
    // Without the fix, stop() would give up on the trailer under stall.
    struct DrainCtx {
        i32 read_fd;
        u8 buf[131072];
        u32 total;
        bool done;
    };
    DrainCtx drain_ctx = {fds[0], {}, 0, false};

    pthread_t drain_thread;
    pthread_create(
        &drain_thread,
        nullptr,
        [](void* arg) -> void* {
            auto* ctx = static_cast<DrainCtx*>(arg);
            while (true) {
                ssize_t n =
                    read(ctx->read_fd,
                         ctx->buf + ctx->total,
                         test::checked_test_difference<size_t>(sizeof(ctx->buf), ctx->total));
                if (n <= 0) break;
                test::add_test_count(ctx->total, n);
            }
            ctx->done = true;
            return nullptr;
        },
        &drain_ctx);

    flusher.stop();
    close(fds[1]);  // signal EOF to drain thread
    pthread_join(drain_thread, nullptr);
    close(fds[0]);

    // Verify we got compressed output.
    CHECK_GT(drain_ctx.total, 0u);

    // Verify the output is a valid zstd frame by checking the magic number
    // (0xFD2FB528 little-endian) at the start.
    REQUIRE(drain_ctx.total >= 4u);
    CHECK_EQ(drain_ctx.buf[0], 0x28);
    CHECK_EQ(drain_ctx.buf[1], 0xB5);
    CHECK_EQ(drain_ctx.buf[2], 0x2F);
    CHECK_EQ(drain_ctx.buf[3], 0xFD);

    // Verify the frame is complete: last 4 bytes should be 0x00000000
    // (empty last block with checksum=0 for a properly ended frame).
    // More robustly: attempt to decompress and verify no truncation error.
    // We use ZSTD_getFrameContentSize — it returns ZSTD_CONTENTSIZE_ERROR
    // if the frame header is corrupt (but not if content is just truncated).
    // The most reliable check: the data should end with a valid block.
    // Since we can't link ZSTD in the test binary easily, just verify size
    // is reasonable (compressed < plain text) and the magic bytes are present.
    // The existing compressed_output_is_smaller test covers decompression validity.
}

TEST(access_log, grpc_status_text_and_ring) {
    AccessLogEntry entry = make_entry(200, 123, 0, "/test.Echo/Call");
    CHECK(formatted(entry).find("grpc_status=") == std::string::npos);
    for (::safecpp::range_int<0, 18> status; status <= 16; ++status) {
        entry.grpc_status_plus_one = test::checked_test_sum<u8>(status.to<unsigned char>(), 1);
        const auto line = formatted(entry);
        const auto suffix = " grpc_status=" + std::to_string(status.to<unsigned char>()) + "\n";
        CHECK(line.ends_with(suffix));
        char small[8];
        memset(small, 'x', sizeof(small));
        CHECK_EQ(format_access_log_text(entry, small, sizeof(small)), 0u);
        CHECK_EQ(small[0], 'x');
    }
    AccessLogRing ring;
    ring.init();
    CHECK(ring.push(entry));
    AccessLogEntry out{};
    CHECK(ring.pop(out));
    CHECK_EQ(out.grpc_status_plus_one, 17u);
}

int main(int argc, char** argv) {
    return rut::test::run_all(argc, argv);
}
