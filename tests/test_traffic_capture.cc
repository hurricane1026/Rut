#include "rut/common/checked_index_range.h"
#include "test_buffer.h"
// Tests for traffic capture: CaptureEntry, CaptureRing, file I/O, and
// integration with the mock event loop (capture through callback pipeline).
#include "fault_injection.h"
#include "rut/common/mapped_unique.h"
#ifdef __linux__
#include "rut/runtime/epoll_event_loop.h"
#include "rut/runtime/iouring_event_loop.h"
#endif
#include "rut/runtime/traffic_capture.h"
#include "test.h"
#include "test_helpers.h"
#include <atomic>

#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

using namespace rut;
using rut::test_fault::IoFaultConfig;
using rut::test_fault::ScopedIoFault;
using rut::test_fault::single_read_eintr;
using rut::test_fault::single_write_eintr;

static bool captured_headers_contain(const CaptureEntry& entry, const char* text) {
    return entry.raw_header_len <= sizeof(entry.raw_headers) &&
           buf_contains(reinterpret_cast<const char*>(entry.raw_headers),
                        entry.raw_header_len,
                        text,
                        test_cstr_length(text));
}

static u8 capture_pattern_byte(size_t sequence, size_t offset) {
    return test::test_pattern_byte(sequence, 1u, offset);
}

// Compile-time interface checks: every EventLoop type that callbacks.h
// templates instantiate for MUST have capture_ring and set_capture().
// If a new loop type is added without these, this file won't compile.
namespace {
template <typename Loop>
void verify_capture_interface() {
    Loop* lp = nullptr;
    (void)lp->capture_ring;
    (void)lp->set_capture(nullptr);
}
// Force instantiation for all production + test loop types.
[[maybe_unused]] void compile_time_capture_check() {
#ifdef __linux__
    verify_capture_interface<EpollEventLoop>();
    verify_capture_interface<IoUringEventLoop>();
#else
    verify_capture_interface<KqueueEventLoop>();
#endif
    verify_capture_interface<SmallLoop>();
    // EventLoop<EpollBackend> and EventLoop<IoUringBackend> covered
    // by the concrete loop types above.
}
}  // namespace

TEST(capture_stage, slice_requires_live_connection_in_owning_loop) {
    SmallLoop loop;
    loop.setup();
    auto ring = make_mapped<CaptureRing>();
    REQUIRE(ring != nullptr);
    ring->init();
    REQUIRE(loop.set_capture(ring.get()));
    auto* live = loop.alloc_conn();
    REQUIRE(live != nullptr);
    REQUIRE(loop.capture_slice(*live) != nullptr);
    Connection snapshot;
    snapshot.reset();
    snapshot.id = live->id;
    CHECK(loop.capture_slice(snapshot) == nullptr);
    snapshot.id = SmallLoop::kMaxConns;
    CHECK(loop.capture_slice(snapshot) == nullptr);
    live->capture_header_len = 3;
    const auto handle = loop.conn_handle_of(*live);
    loop.free_conn(*live);
    CHECK(loop.resolve_conn(handle) == nullptr);
    CHECK(loop.capture_slice(*live) == nullptr);
    auto* reused = loop.alloc_conn();
    REQUIRE(reused == live);
    CHECK(loop.resolve_conn(handle) == nullptr);
    REQUIRE(loop.capture_slice(*reused) != nullptr);
    CHECK_EQ(reused->capture_header_len, 0);
    loop.free_conn(*reused);
}

// === CaptureEntry layout ===

TEST(capture_entry, size) {
    CHECK_EQ(sizeof(CaptureEntry), 8256u);
}

TEST(capture_entry, metadata_offset) {
    // raw_headers starts at offset 64
    CHECK_EQ(__builtin_offsetof(CaptureEntry, raw_headers), 64u);
}

// === capture_stage_headers edge cases (direct unit tests) ===

TEST(capture_stage, null_capture_buf) {
    Connection conn;
    conn.reset();
    conn.capture_header_len = 1;
    capture_stage_headers(conn, nullptr);
    CHECK_EQ(conn.capture_header_len, 0);
}

TEST(capture_stage, null_recv_data) {
    Connection conn;
    conn.reset();
    CaptureSlice buf{};
    // recv_buf has nullptr data (not bound)
    CHECK(conn.recv_buf.data() == nullptr);
    capture_stage_headers(conn, &buf);
    CHECK_EQ(conn.capture_header_len, 0);  // early return, no crash
}

TEST(capture_stage, zero_length_recv) {
    Connection conn;
    conn.reset();
    CaptureSlice capture_buf{};
    u8 recv_storage[128];
    conn.recv_buf.bind(recv_storage, 128);
    // recv_buf is bound but empty (len=0), header_end=0
    conn.req_header_end = 0;
    CHECK_EQ(conn.recv_buf.len(), 0u);
    capture_stage_headers(conn, &capture_buf);
    CHECK_EQ(conn.capture_header_len, 0);  // nothing to copy
}

TEST(capture_stage, normal_copy) {
    Connection conn;
    conn.reset();
    CaptureSlice capture_buf{};
    u8 recv_storage[256];
    conn.recv_buf.bind(recv_storage, 256);

    const char req[] = "GET / HTTP/1.1\r\nHost: x\r\n\r\n";
    conn.recv_buf.write(reinterpret_cast<const u8*>(req), sizeof(req) - 1);
    conn.req_header_end = sizeof(req) - 1;

    capture_stage_headers(conn, &capture_buf);
    CHECK_EQ(conn.capture_header_len, static_cast<u16>(sizeof(req) - 1));
    CHECK_EQ(capture_buf.data[0], u8{'G'});
    CHECK_EQ(capture_buf.data[1], u8{'E'});
    CHECK_EQ(capture_buf.data[2], u8{'T'});
}

TEST(capture_stage, header_end_zero_falls_back_to_recv_len) {
    Connection conn;
    conn.reset();
    CaptureSlice capture_buf{};
    u8 recv_storage[256];
    conn.recv_buf.bind(recv_storage, 256);

    const char data[] = "partial data";
    conn.recv_buf.write(reinterpret_cast<const u8*>(data), sizeof(data) - 1);
    conn.req_header_end = 0;  // parser didn't set it

    capture_stage_headers(conn, &capture_buf);
    // Falls back to recv_buf.len()
    CHECK_EQ(conn.capture_header_len, static_cast<u16>(sizeof(data) - 1));
}

// === CaptureRing ===

TEST(capture_ring, push_pop_single) {
    CaptureRing ring;
    ring.init();
    CHECK_EQ(ring.available(), 0u);

    CaptureEntry entry{};
    entry.resp_status = 200;
    entry.method = static_cast<u8>(LogHttpMethod::Get);
    const char* path = "GET / HTTP/1.1\r\nHost: test\r\n\r\n";
    const auto path_len = test_cstr_length(path);
    REQUIRE_LE(path_len, sizeof(entry.raw_headers));
    __builtin_memcpy(entry.raw_headers, path, path_len);
    entry.raw_header_len = test::checked_test_integer<u16>(path_len);

    CHECK(ring.push(entry));
    CHECK_EQ(ring.available(), 1u);

    CaptureEntry out{};
    CHECK(ring.pop(out));
    CHECK_EQ(out.resp_status, 200);
    CHECK_EQ(out.method, static_cast<u8>(LogHttpMethod::Get));
    CHECK_EQ(out.raw_header_len, static_cast<u16>(path_len));
    CHECK_EQ(ring.available(), 0u);
}

TEST(capture_ring, pop_empty) {
    CaptureRing ring;
    ring.init();
    CaptureEntry out{};
    CHECK(!ring.pop(out));
}

TEST(capture_ring, full_drops) {
    CaptureRing ring;
    ring.init();

    CaptureEntry entry{};
    for (::safecpp::range_int<0, __int128_t{CaptureRing::kCapacity} + 1> i;
         i < CaptureRing::kCapacity;
         ++i) {
        entry.resp_status = ::rut::test::checked_test_integer<u16>(i.to<unsigned>());
        CHECK(ring.push(entry));
    }
    CHECK_EQ(ring.available(), CaptureRing::kCapacity);

    // Ring full — push should fail
    entry.resp_status = 999;
    CHECK(!ring.push(entry));

    // Pop one, push should succeed again
    CaptureEntry out{};
    CHECK(ring.pop(out));
    CHECK_EQ(out.resp_status, 0);  // first entry
    CHECK(ring.push(entry));
}

TEST(capture_ring, begin_push_and_commit) {
    CaptureRing ring;
    ring.init();

    CaptureEntry* slot = nullptr;
    u32 wp = 0;
    CHECK(ring.begin_push(&slot, &wp));
    REQUIRE(slot != nullptr);

    __builtin_memset(slot, 0, sizeof(*slot));
    slot->resp_status = 201;
    slot->method = static_cast<u8>(LogHttpMethod::Post);
    slot->raw_header_len = 4;
    const u8 prefix[] = {'P', 'O', 'S', 'T'};
    for (const auto i : ::safecpp::checked_index_range<4>::constant<4>())
        slot->raw_headers[i.index()] = prefix[i.index()];
    ring.commit_push(wp);

    CHECK_EQ(ring.available(), 1u);

    CaptureEntry out{};
    CHECK(ring.pop(out));
    CHECK_EQ(out.resp_status, 201);
    CHECK_EQ(out.method, static_cast<u8>(LogHttpMethod::Post));
    CHECK_EQ(out.raw_header_len, 4);
    CHECK_EQ(out.raw_headers[0], 'P');
    CHECK_EQ(out.raw_headers[3], 'T');

    ring.pop(out);
    CHECK_EQ(ring.available(), 0u);

    CaptureEntry* full_slots[CaptureRing::kCapacity];
    for (::safecpp::range_int<0, __int128_t{CaptureRing::kCapacity} + 1> i;
         i < CaptureRing::kCapacity;
         ++i) {
        u32 full_wp = 0;
        CHECK(ring.begin_push(&full_slots[i.index()], &full_wp));
        CHECK_NE(full_slots[i.index()], nullptr);
        ring.commit_push(full_wp);
    }
    CHECK_EQ(ring.available(), CaptureRing::kCapacity);
    CHECK(!ring.begin_push(nullptr, nullptr));
}

TEST(capture_ring, fifo_order) {
    CaptureRing ring;
    ring.init();

    CaptureEntry entry{};
    for (const auto i : ::safecpp::checked_index_range<10>::constant<10>()) {
        entry.resp_status = test::checked_test_integer<u16>(
            (range_constant<100>() + range_int{i.to<unsigned>()}).value());
        ring.push(entry);
    }

    CaptureEntry out{};
    for (const auto i : ::safecpp::checked_index_range<10>::constant<10>()) {
        CHECK(ring.pop(out));
        CHECK_EQ(out.resp_status,
                 test::checked_test_integer<u16>(
                     (range_constant<100>() + range_int{i.to<unsigned>()}).value()));
    }
}

// === File header ===

TEST(capture_file, header_init_valid) {
    CaptureFileHeader hdr;
    capture_file_header_init(&hdr);
    CHECK(capture_file_header_valid(&hdr));
    CHECK_EQ(hdr.version, kCaptureFileVersion);
    CHECK_EQ(hdr.entry_size, static_cast<u32>(sizeof(CaptureEntry)));
    CHECK_EQ(hdr.entry_count, 0u);
}

TEST(capture_file, header_invalid_magic) {
    CaptureFileHeader hdr;
    capture_file_header_init(&hdr);
    hdr.magic[0] = 'X';
    CHECK(!capture_file_header_valid(&hdr));
}

TEST(capture_file, header_invalid_version) {
    CaptureFileHeader hdr;
    capture_file_header_init(&hdr);
    hdr.version = 3;
    CHECK(!capture_file_header_valid(&hdr));
}

TEST(capture_file, header_invalid_entry_size) {
    CaptureFileHeader hdr;
    capture_file_header_init(&hdr);
    hdr.entry_size = sizeof(CaptureEntry) - 1;
    CHECK(!capture_file_header_valid(&hdr));
}

// === File I/O round-trip ===

TEST(capture_file, write_read_roundtrip) {
    // Create temp file
    char path[] = "/tmp/rut_capture_test_XXXXXX";
    i32 fd = mkstemp(path);
    REQUIRE(fd >= 0);

    // Write header
    CaptureFileHeader hdr;
    capture_file_header_init(&hdr);
    hdr.entry_count = 3;
    ssize_t hw = write(fd, &hdr, sizeof(hdr));
    REQUIRE(hw >= 0);
    CHECK_EQ(hw, static_cast<ssize_t>(sizeof(hdr)));

    // Write 3 entries
    for (const auto i : ::safecpp::checked_index_range<3>::constant<3>()) {
        CaptureEntry entry{};
        entry.resp_status = test::checked_test_integer<u16>(
            (range_constant<200>() + range_int{i.to<unsigned>()}).value());
        entry.method = static_cast<u8>(LogHttpMethod::Get);
        entry.raw_header_len = 5;
        entry.raw_headers[0] = 'G';
        entry.raw_headers[1] = 'E';
        entry.raw_headers[2] = 'T';
        entry.raw_headers[3] = ' ';
        entry.raw_headers[4] = '/';
        CHECK_EQ(capture_write_entry(fd, entry), 0);
    }

    // Seek back and read
    lseek(fd, 0, SEEK_SET);

    CaptureFileHeader read_hdr;
    ssize_t hr = read(fd, &read_hdr, sizeof(read_hdr));
    REQUIRE(hr >= 0);
    CHECK_EQ(hr, static_cast<ssize_t>(sizeof(read_hdr)));
    CHECK(capture_file_header_valid(&read_hdr));
    CHECK_EQ(read_hdr.entry_count, 3u);

    for (const auto i : ::safecpp::checked_index_range<3>::constant<3>()) {
        CaptureEntry out{};
        CHECK_EQ(capture_read_entry(fd, out), 0);
        CHECK_EQ(out.resp_status,
                 test::checked_test_integer<u16>(
                     (range_constant<200>() + range_int{i.to<unsigned>()}).value()));
        CHECK_EQ(out.raw_header_len, 5);
        CHECK_EQ(out.raw_headers[0], static_cast<u8>('G'));
    }

    close(fd);
    unlink(path);
}

TEST(capture_file, read_truncated_entry_fails) {
    char path[] = "/tmp/rut_capture_truncated_XXXXXX";
    i32 fd = mkstemp(path);
    REQUIRE(fd >= 0);

    CaptureEntry entry{};
    entry.resp_status = 200;
    entry.raw_header_len = 3;
    entry.raw_headers[0] = 'G';
    entry.raw_headers[1] = 'E';
    entry.raw_headers[2] = 'T';

    const u8* bytes = reinterpret_cast<const u8*>(&entry);
    ssize_t written = write(fd, bytes, sizeof(CaptureEntry) - 1);
    REQUIRE(written >= 0);
    CHECK_EQ(written, static_cast<ssize_t>(sizeof(CaptureEntry) - 1));
    lseek(fd, 0, SEEK_SET);

    CaptureEntry out{};
    CHECK_EQ(capture_read_entry(fd, out), -1);

    close(fd);
    unlink(path);
}

TEST(capture_file, read_zeroed_entry_succeeds_as_empty) {
    char path[] = "/tmp/rut_capture_zeroed_XXXXXX";
    i32 fd = mkstemp(path);
    REQUIRE(fd >= 0);

    CaptureEntry entry{};
    CHECK_EQ(capture_write_entry(fd, entry), 0);
    lseek(fd, 0, SEEK_SET);

    CaptureEntry out{};
    CHECK_EQ(capture_read_entry(fd, out), 0);
    CHECK_EQ(out.resp_status, 0);
    CHECK_EQ(out.method, 0);
    CHECK_EQ(out.raw_header_len, 0);
    CHECK_EQ(out.raw_headers[0], 0u);
    CHECK_EQ(out.raw_headers[CaptureEntry::kMaxHeaderLen - 1], 0u);

    close(fd);
    unlink(path);
}

TEST(capture_file, write_entry_retries_eintr) {
    char path[] = "/tmp/rut_capture_write_eintr_XXXXXX";
    i32 fd = mkstemp(path);
    REQUIRE(fd >= 0);

    CaptureEntry entry{};
    entry.resp_status = 204;
    entry.raw_header_len = 4;
    entry.raw_headers[0] = 'H';
    entry.raw_headers[1] = 'E';
    entry.raw_headers[2] = 'A';
    entry.raw_headers[3] = 'D';

    {
        ScopedIoFault fault(single_write_eintr(fd));
        CHECK_EQ(capture_write_entry(fd, entry), 0);
        CHECK_EQ(fault.remaining_write_eintrs(), 0);
    }

    lseek(fd, 0, SEEK_SET);
    CaptureEntry out{};
    CHECK_EQ(capture_read_entry(fd, out), 0);
    CHECK_EQ(out.resp_status, 204);
    CHECK_EQ(out.raw_header_len, 4);
    CHECK_EQ(out.raw_headers[0], static_cast<u8>('H'));

    close(fd);
    unlink(path);
}

TEST(capture_file, read_entry_retries_eintr) {
    char path[] = "/tmp/rut_capture_read_eintr_XXXXXX";
    i32 fd = mkstemp(path);
    REQUIRE(fd >= 0);

    CaptureEntry entry{};
    entry.resp_status = 201;
    entry.method = static_cast<u8>(LogHttpMethod::Post);
    entry.raw_header_len = 5;
    entry.raw_headers[0] = 'P';
    entry.raw_headers[1] = 'O';
    entry.raw_headers[2] = 'S';
    entry.raw_headers[3] = 'T';
    entry.raw_headers[4] = ' ';
    CHECK_EQ(capture_write_entry(fd, entry), 0);

    lseek(fd, 0, SEEK_SET);
    CaptureEntry out{};
    {
        ScopedIoFault fault(single_read_eintr(fd));
        CHECK_EQ(capture_read_entry(fd, out), 0);
        CHECK_EQ(fault.remaining_read_eintrs(), 0);
    }
    CHECK_EQ(out.resp_status, 201);
    CHECK_EQ(out.method, static_cast<u8>(LogHttpMethod::Post));
    CHECK_EQ(out.raw_header_len, 5);
    CHECK_EQ(out.raw_headers[0], static_cast<u8>('P'));

    close(fd);
    unlink(path);
}

TEST(capture_file, write_entry_handles_short_write) {
    char path[] = "/tmp/rut_capture_short_write_XXXXXX";
    i32 fd = mkstemp(path);
    REQUIRE(fd >= 0);

    CaptureEntry entry{};
    entry.resp_status = 206;
    entry.raw_header_len = 3;
    entry.raw_headers[0] = 'P';
    entry.raw_headers[1] = 'A';
    entry.raw_headers[2] = 'R';

    {
        IoFaultConfig fault_config;
        fault_config.fd = fd;
        fault_config.write_short_len = 17;
        fault_config.write_shorts = 1;
        ScopedIoFault fault(fault_config);
        CHECK_EQ(capture_write_entry(fd, entry), 0);
    }

    lseek(fd, 0, SEEK_SET);
    CaptureEntry out{};
    CHECK_EQ(capture_read_entry(fd, out), 0);
    CHECK_EQ(out.resp_status, 206);
    CHECK_EQ(out.raw_header_len, 3);
    CHECK_EQ(out.raw_headers[0], static_cast<u8>('P'));

    close(fd);
    unlink(path);
}

TEST(capture_file, read_entry_handles_short_read) {
    char path[] = "/tmp/rut_capture_short_read_XXXXXX";
    i32 fd = mkstemp(path);
    REQUIRE(fd >= 0);

    CaptureEntry entry{};
    entry.resp_status = 207;
    entry.method = static_cast<u8>(LogHttpMethod::Put);
    entry.raw_header_len = 4;
    entry.raw_headers[0] = 'R';
    entry.raw_headers[1] = 'E';
    entry.raw_headers[2] = 'A';
    entry.raw_headers[3] = 'D';
    CHECK_EQ(capture_write_entry(fd, entry), 0);

    lseek(fd, 0, SEEK_SET);
    CaptureEntry out{};
    {
        IoFaultConfig fault_config;
        fault_config.fd = fd;
        fault_config.read_short_len = 19;
        fault_config.read_shorts = 1;
        ScopedIoFault fault(fault_config);
        CHECK_EQ(capture_read_entry(fd, out), 0);
    }
    CHECK_EQ(out.resp_status, 207);
    CHECK_EQ(out.method, static_cast<u8>(LogHttpMethod::Put));
    CHECK_EQ(out.raw_header_len, 4);
    CHECK_EQ(out.raw_headers[0], static_cast<u8>('R'));

    close(fd);
    unlink(path);
}

// === Integration: capture through mock event loop ===

TEST(capture_integration, basic_request_captured) {
    // Allocate ring on heap (too large for stack: 256 * 8256 = ~2MB)
    void* ring_mem = mmap(
        nullptr, sizeof(CaptureRing), PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    REQUIRE(ring_mem != MAP_FAILED);
    auto* ring = new (ring_mem) CaptureRing();
    ring->init();

    SmallLoop loop;
    loop.setup();
    REQUIRE(loop.set_capture(ring));

    // Accept connection
    loop.inject_and_dispatch(make_ev(0, IoEventType::Accept, 42));
    auto* conn = loop.find_fd(42);
    REQUIRE(conn != nullptr);
    CHECK(loop.capture_slice(*conn) != nullptr);

    // Inject a valid HTTP request into recv_buf
    conn->recv_buf.reset();
    const char req[] = "GET /api/test HTTP/1.1\r\nHost: example.com\r\n\r\n";
    u32 req_len = sizeof(req) - 1;
    conn->recv_buf.write(reinterpret_cast<const u8*>(req), req_len);

    // Dispatch recv — triggers on_header_received → capture_stage_headers
    // Use direct callback dispatch (recv_buf already has data)
    IoEvent recv_ev = make_ev(conn->id, IoEventType::Recv, static_cast<i32>(req_len));
    // Don't use inject_and_dispatch (it overwrites recv_buf with mock bytes).
    // Instead, inject directly and dispatch manually.
    loop.backend.inject(recv_ev);
    IoEvent events[8];
    u32 n = loop.backend.wait(events, 8);
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < n; ++i) loop.dispatch(events[i.index()]);

    // After on_header_received, the loop should have staged the headers
    CHECK_GT(conn->capture_header_len, 0);

    // Complete the send — triggers on_response_sent → on_request_complete → capture write
    loop.inject_and_dispatch(
        make_ev(conn->id, IoEventType::Send, static_cast<i32>(conn->send_buf.len())));

    // Ring should have one entry
    CHECK_EQ(ring->available(), 1u);

    CaptureEntry cap{};
    CHECK(ring->pop(cap));
    CHECK_EQ(cap.resp_status, 200);
    CHECK_EQ(cap.method, static_cast<u8>(LogHttpMethod::Get));
    CHECK_GT(cap.raw_header_len, 0);

    // Verify raw headers contain the request line
    bool found_get =
        cap.raw_headers[0] == 'G' && cap.raw_headers[1] == 'E' && cap.raw_headers[2] == 'T';
    CHECK(found_get);

    munmap(ring, sizeof(CaptureRing));
}

TEST(capture_integration, no_capture_when_disabled) {
    SmallLoop loop;
    loop.setup();
    // capture_ring is nullptr — no capture

    loop.inject_and_dispatch(make_ev(0, IoEventType::Accept, 42));
    auto* conn = loop.find_fd(42);
    REQUIRE(conn != nullptr);
    CHECK(loop.capture_slice(*conn) == nullptr);

    static constexpr char kRequest[] = "GET / HTTP/1.1\r\nHost: x\r\n\r\n";
    REQUIRE_EQ(conn->recv_buf.write(reinterpret_cast<const u8*>(kRequest), sizeof(kRequest) - 1u),
               sizeof(kRequest) - 1u);
    loop.dispatch(make_ev(conn->id, IoEventType::Recv, sizeof(kRequest) - 1u));
    const u32 send_len = conn->send_buf.len();
    REQUIRE_GT(send_len, 0u);
    CHECK_EQ(conn->resp_status, 200u);
    loop.inject_and_dispatch(make_ev(conn->id, IoEventType::Send, static_cast<i32>(send_len)));
    CHECK_EQ(conn->state, ConnState::ReadingHeader);
    CHECK_EQ(conn->fd, 42);
}

TEST(capture_integration, keepalive_captures_both) {
    void* ring_mem = mmap(
        nullptr, sizeof(CaptureRing), PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    REQUIRE(ring_mem != MAP_FAILED);
    auto* ring = new (ring_mem) CaptureRing();
    ring->init();

    SmallLoop loop;
    loop.setup();
    REQUIRE(loop.set_capture(ring));

    loop.inject_and_dispatch(make_ev(0, IoEventType::Accept, 42));
    auto* conn = loop.find_fd(42);
    REQUIRE(conn != nullptr);

    // Two keep-alive request cycles
    for ([[maybe_unused]] const auto cycle : ::safecpp::checked_index_range<2>::constant<2>()) {
        conn->recv_buf.reset();
        const char req[] = "GET / HTTP/1.1\r\nHost: x\r\n\r\n";
        conn->recv_buf.write(reinterpret_cast<const u8*>(req), sizeof(req) - 1);

        IoEvent recv_ev = make_ev(conn->id, IoEventType::Recv, static_cast<i32>(sizeof(req) - 1));
        loop.backend.inject(recv_ev);
        IoEvent events[8];
        u32 n = loop.backend.wait(events, 8);
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < n; ++i)
            loop.dispatch(events[i.index()]);

        loop.inject_and_dispatch(
            make_ev(conn->id, IoEventType::Send, static_cast<i32>(conn->send_buf.len())));
    }

    // Both requests captured
    CHECK_EQ(ring->available(), 2u);

    munmap(ring, sizeof(CaptureRing));
}

// === Runtime enable/disable via control block ===

TEST(capture_control, enable_via_control_block) {
    void* ring_mem = mmap(
        nullptr, sizeof(CaptureRing), PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    REQUIRE(ring_mem != MAP_FAILED);
    auto* ring = new (ring_mem) CaptureRing();
    ring->init();

    SmallLoop loop;
    loop.setup();

    // Wire control block
    ShardControlBlock ctrl{};
    ctrl.pending_capture.store(nullptr, std::memory_order_relaxed);
    loop.control = &ctrl;

    // Initially no capture
    CHECK(loop.capture_ring == nullptr);

    // Enable via control block
    ctrl.pending_capture.store(ring, std::memory_order_release);
    loop.poll_command();
    CHECK_EQ(loop.capture_ring, ring);

    munmap(ring, sizeof(CaptureRing));
}

TEST(capture_control, disable_via_control_block) {
    void* ring_mem = mmap(
        nullptr, sizeof(CaptureRing), PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    REQUIRE(ring_mem != MAP_FAILED);
    auto* ring = new (ring_mem) CaptureRing();
    ring->init();

    SmallLoop loop;
    loop.setup();

    ShardControlBlock ctrl{};
    ctrl.pending_capture.store(nullptr, std::memory_order_relaxed);
    loop.control = &ctrl;

    // Enable
    ctrl.pending_capture.store(ring, std::memory_order_release);
    loop.poll_command();
    CHECK_EQ(loop.capture_ring, ring);

    // Disable
    ctrl.pending_capture.store(kCaptureDisable, std::memory_order_release);
    loop.poll_command();
    CHECK(loop.capture_ring == nullptr);

    munmap(ring, sizeof(CaptureRing));
}

TEST(capture_control, enable_captures_disable_stops) {
    void* ring_mem = mmap(
        nullptr, sizeof(CaptureRing), PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    REQUIRE(ring_mem != MAP_FAILED);
    auto* ring = new (ring_mem) CaptureRing();
    ring->init();

    SmallLoop loop;
    loop.setup();
    REQUIRE(loop.set_capture(ring));

    // Accept + request with capture on
    loop.inject_and_dispatch(make_ev(0, IoEventType::Accept, 42));
    auto* conn = loop.find_fd(42);
    REQUIRE(conn != nullptr);

    conn->recv_buf.reset();
    const char req[] = "GET /on HTTP/1.1\r\nHost: x\r\n\r\n";
    conn->recv_buf.write(reinterpret_cast<const u8*>(req), sizeof(req) - 1);
    IoEvent recv_ev = make_ev(conn->id, IoEventType::Recv, static_cast<i32>(sizeof(req) - 1));
    loop.backend.inject(recv_ev);
    IoEvent events[8];
    u32 n = loop.backend.wait(events, 8);
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < n; ++i) loop.dispatch(events[i.index()]);
    loop.inject_and_dispatch(
        make_ev(conn->id, IoEventType::Send, static_cast<i32>(conn->send_buf.len())));

    CHECK_EQ(ring->available(), 1u);

    // Disable capture
    REQUIRE(loop.set_capture(nullptr));

    // Second request — should NOT be captured
    conn->recv_buf.reset();
    const char req2[] = "GET /off HTTP/1.1\r\nHost: x\r\n\r\n";
    conn->recv_buf.write(reinterpret_cast<const u8*>(req2), sizeof(req2) - 1);
    recv_ev = make_ev(conn->id, IoEventType::Recv, static_cast<i32>(sizeof(req2) - 1));
    loop.backend.inject(recv_ev);
    n = loop.backend.wait(events, 8);
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < n; ++i) loop.dispatch(events[i.index()]);
    loop.inject_and_dispatch(
        make_ev(conn->id, IoEventType::Send, static_cast<i32>(conn->send_buf.len())));

    // Still only 1 entry
    CHECK_EQ(ring->available(), 1u);

    munmap(ring, sizeof(CaptureRing));
}

TEST(capture_control, existing_connection_resolves_slice_on_enable) {
    void* ring_mem = mmap(
        nullptr, sizeof(CaptureRing), PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    REQUIRE(ring_mem != MAP_FAILED);
    auto* ring = new (ring_mem) CaptureRing();
    ring->init();

    SmallLoop loop;
    loop.setup();

    // Wire control block
    ShardControlBlock ctrl{};
    ctrl.pending_capture.store(nullptr, std::memory_order_relaxed);
    loop.control = &ctrl;

    // Accept connection BEFORE capture is enabled
    loop.inject_and_dispatch(make_ev(0, IoEventType::Accept, 42));
    auto* conn = loop.find_fd(42);
    REQUIRE(conn != nullptr);
    CHECK(loop.capture_slice(*conn) == nullptr);  // no capture yet

    // Enable capture via control block
    ctrl.pending_capture.store(ring, std::memory_order_release);
    loop.poll_command();
    CHECK_EQ(loop.capture_ring, ring);

    CHECK(loop.capture_slice(*conn) != nullptr);

    // Now send a request — it should be captured
    conn->recv_buf.reset();
    const char req[] = "GET /backfill HTTP/1.1\r\nHost: x\r\n\r\n";
    conn->recv_buf.write(reinterpret_cast<const u8*>(req), sizeof(req) - 1);
    IoEvent recv_ev = make_ev(conn->id, IoEventType::Recv, static_cast<i32>(sizeof(req) - 1));
    loop.backend.inject(recv_ev);
    IoEvent events[8];
    u32 n = loop.backend.wait(events, 8);
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < n; ++i) loop.dispatch(events[i.index()]);
    loop.inject_and_dispatch(
        make_ev(conn->id, IoEventType::Send, static_cast<i32>(conn->send_buf.len())));

    // Should have captured the request
    CHECK_EQ(ring->available(), 1u);

    CaptureEntry cap{};
    CHECK(ring->pop(cap));
    CHECK_EQ(cap.resp_status, 200);
    // Verify raw headers contain "/backfill"
    CHECK(captured_headers_contain(cap, "/backfill"));

    munmap(ring, sizeof(CaptureRing));
}

// --- State transition tests ---
// Cover all capture on/off × connection lifecycle combinations.

// Helper: send a request on an existing connection, bypassing inject_and_dispatch
// (which overwrites recv_buf with mock bytes). Returns send_buf length for send completion.
static u32 send_request(SmallLoop& loop, Connection& conn, const char* req_str) {
    const auto req_len = test_cstr_length(req_str);

    conn.recv_buf.reset();
    conn.recv_buf.write(reinterpret_cast<const u8*>(req_str), req_len);

    IoEvent recv_ev =
        make_ev(conn.id, IoEventType::Recv, test::checked_test_integer<IoEvent::Result>(req_len));
    loop.backend.inject(recv_ev);
    IoEvent events[8];
    u32 n = loop.backend.wait(events, 8);
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < n; ++i) loop.dispatch(events[i.index()]);

    u32 send_len = conn.send_buf.len();
    loop.inject_and_dispatch(make_ev(conn.id, IoEventType::Send, static_cast<i32>(send_len)));
    return send_len;
}

#ifdef __linux__
template <typename Loop>
static void check_capture_mapping_slots(rut::test::TestCase* _tc, Loop& loop) {
    struct Shutdown {
        Loop& loop;
        ~Shutdown() {
            if (loop.connection_capacity != 0) loop.shutdown();
        }
    } shutdown{loop};
    CaptureRing ring;
    ring.init();

    auto* first = loop.alloc_conn();
    REQUIRE(first != nullptr);
    CHECK(loop.capture_slice(*first) == nullptr);
    first->fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    REQUIRE_GE(first->fd, 0);
    const bool enabled = loop.set_capture(&ring);
    close(first->fd);
    first->fd = -1;
    REQUIRE(enabled);
    auto* const base = loop.capture_region_.data();
    REQUIRE(base != nullptr);
    REQUIRE_EQ(loop.capture_region_.size(), 3u);
    CaptureSlice* const slices[] = {base, base + 1, base + 2};
    REQUIRE_LT(first->id, 3u);
    CHECK_EQ(loop.capture_slice(*first), slices[first->id]);
    auto* second = loop.alloc_conn();
    REQUIRE(second != nullptr);
    REQUIRE_LT(second->id, 3u);
    CHECK_NE(second->id, first->id);
    CHECK_EQ(loop.capture_slice(*second), slices[second->id]);
    auto* const second_capture = loop.capture_slice(*second);
    loop.free_conn(*second);
    CHECK(loop.set_capture(nullptr));
    auto* reused = loop.alloc_conn();
    REQUIRE(reused == second);
    CHECK_EQ(loop.capture_slice(*reused), second_capture);
    auto* last = loop.alloc_conn();
    REQUIRE(last != nullptr);
    REQUIRE_LT(last->id, 3u);
    CHECK_NE(last->id, first->id);
    CHECK_NE(last->id, reused->id);
    CHECK_EQ(loop.capture_slice(*last), slices[last->id]);
    CHECK(loop.set_capture(&ring));
    CHECK_EQ(loop.capture_region_.data(), base);

    range_int<1> page_size;
    REQUIRE(page_size.try_set(sysconf(_SC_PAGESIZE)));
    constexpr auto kLastByte =
        range_constant<CaptureSlice::kSize>().scaled_by<3>() - range_constant<1>();
    u64 page_index = 0;
    REQUIRE(safecpp::try_unsigned_divide(kLastByte.to_u64(), page_size.to_u64(), &page_index));
    i64 last_page_offset = 0;
    REQUIRE(!mul_overflow(page_index, page_size.value(), &last_page_offset));
    range_int<0, 3> last_slice;
    range_int<0, CaptureSlice::kSize> byte_in_slice;
    REQUIRE(last_slice.try_set(divide_const<CaptureSlice::kSize>(last_page_offset)));
    REQUIRE(byte_in_slice.try_set(remainder_const<CaptureSlice::kSize>(last_page_offset)));
    auto* const first_page = base->data;
    auto* const last_page = last_slice.at(slices)->data + byte_in_slice.index();
    loop.free_conn(*last);
    loop.free_conn(*reused);
    loop.free_conn(*first);
    loop.shutdown();
    CHECK_FALSE(loop.capture_region_.initialized());
    for (auto* const page : {first_page, last_page}) {
        unsigned char residency = 0;
        const int result = mincore(page, 1, &residency);
        const int code = errno;
        CHECK_EQ(result, -1);
        CHECK_EQ(code, ENOMEM);
    }
}

TEST(capture_transition, epoll_mapping_backfills_allocates_and_reuses_slots) {
    EpollEventLoop loop;
    REQUIRE(loop.init(0, -1, 0, 3));
    check_capture_mapping_slots(_tc, loop);
}

TEST(capture_transition, iouring_mapping_backfills_allocates_and_reuses_slots) {
    IoUringEventLoop loop;
    if (!init_iouring_loop_with_retry(loop, "capture mapping", 3)) SKIP("io_uring unavailable");
    check_capture_mapping_slots(_tc, loop);
}
#endif

TEST(capture_transition, production_capture_persisted_tail_zero) {
    void* ring_mem = mmap(
        nullptr, sizeof(CaptureRing), PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    REQUIRE(ring_mem != MAP_FAILED);
    auto* ring = new (ring_mem) CaptureRing();
    ring->init();

    SmallLoop loop;
    loop.setup();
    REQUIRE(loop.set_capture(ring));

    loop.inject_and_dispatch(make_ev(0, IoEventType::Accept, 42));
    auto* conn = loop.find_fd(42);
    REQUIRE(conn != nullptr);
    auto* slice = loop.capture_slice(*conn);
    REQUIRE(slice != nullptr);
    for (::safecpp::range_int<0, __int128_t{CaptureEntry::kMaxHeaderLen} + 1> i;
         i < CaptureEntry::kMaxHeaderLen;
         ++i)
        slice->data[i.index()] = 0xA5;

    send_request(loop, *conn, "GET /tail-zero HTTP/1.1\r\nHost: x\r\n\r\n");

    CaptureEntry cap{};
    REQUIRE(ring->pop(cap));
    REQUIRE(cap.raw_header_len > 0u);
    REQUIRE(cap.raw_header_len < static_cast<u16>(CaptureEntry::kMaxHeaderLen));

    char path[] = "/tmp/rut_capture_tail_zero_XXXXXX";
    i32 fd = mkstemp(path);
    REQUIRE(fd >= 0);
    CHECK_EQ(capture_write_entry(fd, cap), 0);
    lseek(fd, 0, SEEK_SET);

    CaptureEntry out{};
    CHECK_EQ(capture_read_entry(fd, out), 0);
    CHECK_EQ(out.raw_header_len, cap.raw_header_len);
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < out.raw_header_len; ++i)
        CHECK_EQ(out.raw_headers[i.index()], cap.raw_headers[i.index()]);
    for (auto i = ::rut::checked_loop_start<UINT32_MAX + 1LL>(out.raw_header_len);
         i < CaptureEntry::kMaxHeaderLen;
         ++i) {
        CHECK_EQ(out.raw_headers[i.index()], 0u);
    }

    close(fd);
    unlink(path);
    munmap(ring, sizeof(CaptureRing));
}

// 2. on → accept → off → request: disable after accept, request not captured
TEST(capture_transition, on_accept_off_request) {
    void* ring_mem = mmap(
        nullptr, sizeof(CaptureRing), PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    REQUIRE(ring_mem != MAP_FAILED);
    auto* ring = new (ring_mem) CaptureRing();
    ring->init();

    SmallLoop loop;
    loop.setup();
    REQUIRE(loop.set_capture(ring));

    // Accept while capture is on
    loop.inject_and_dispatch(make_ev(0, IoEventType::Accept, 42));
    auto* conn = loop.find_fd(42);
    REQUIRE(conn != nullptr);
    CHECK(loop.capture_slice(*conn) != nullptr);

    // Disable capture
    REQUIRE(loop.set_capture(nullptr));

    // Request should NOT be captured (capture_ring is null at completion)
    send_request(loop, *conn, "GET /after-disable HTTP/1.1\r\nHost: x\r\n\r\n");
    CHECK_EQ(ring->available(), 0u);

    munmap(ring, sizeof(CaptureRing));
}

// 3. on → accept → off → on → request: capture resumes for both connections
TEST(capture_transition, on_off_on_reenable) {
    void* ring_mem = mmap(
        nullptr, sizeof(CaptureRing), PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    REQUIRE(ring_mem != MAP_FAILED);
    auto* ring = new (ring_mem) CaptureRing();
    ring->init();

    SmallLoop loop;
    loop.setup();

    ShardControlBlock ctrl{};
    ctrl.pending_capture.store(nullptr, std::memory_order_relaxed);
    loop.control = &ctrl;

    // Enable, accept, disable
    ctrl.pending_capture.store(ring, std::memory_order_release);
    loop.poll_command();
    loop.inject_and_dispatch(make_ev(0, IoEventType::Accept, 42));
    auto* conn = loop.find_fd(42);
    REQUIRE(conn != nullptr);
    CHECK(loop.capture_slice(*conn) != nullptr);

    ctrl.pending_capture.store(kCaptureDisable, std::memory_order_release);
    loop.poll_command();
    CHECK(loop.capture_ring == nullptr);

    // Accept a second connection while capture is off
    loop.inject_and_dispatch(make_ev(0, IoEventType::Accept, 43));
    auto* conn2 = loop.find_fd(43);
    REQUIRE(conn2 != nullptr);
    // Disabled capture preserves storage but does not stage bytes.
    CHECK(loop.capture_slice(*conn2) != nullptr);
    CHECK_EQ(conn2->capture_header_len, 0);

    // Re-enable — both live connections can use their own slots
    ctrl.pending_capture.store(ring, std::memory_order_release);
    loop.poll_command();
    CHECK_EQ(loop.capture_ring, ring);
    CHECK(loop.capture_slice(*conn) != nullptr);
    CHECK(loop.capture_slice(*conn2) != nullptr);

    // Requests on both should be captured
    send_request(loop, *conn, "GET /re1 HTTP/1.1\r\nHost: x\r\n\r\n");
    send_request(loop, *conn2, "GET /re2 HTTP/1.1\r\nHost: x\r\n\r\n");
    CHECK_EQ(ring->available(), 2u);

    munmap(ring, sizeof(CaptureRing));
}

// 4. Disable mid-request: headers staged (capture on), but completion sees capture off.
//    Should not crash, request silently not captured.
TEST(capture_transition, disable_mid_request) {
    void* ring_mem = mmap(
        nullptr, sizeof(CaptureRing), PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    REQUIRE(ring_mem != MAP_FAILED);
    auto* ring = new (ring_mem) CaptureRing();
    ring->init();

    SmallLoop loop;
    loop.setup();
    REQUIRE(loop.set_capture(ring));

    loop.inject_and_dispatch(make_ev(0, IoEventType::Accept, 42));
    auto* conn = loop.find_fd(42);
    REQUIRE(conn != nullptr);

    // Send request headers — triggers on_header_received, stages headers
    conn->recv_buf.reset();
    const char req[] = "GET /mid HTTP/1.1\r\nHost: x\r\n\r\n";
    conn->recv_buf.write(reinterpret_cast<const u8*>(req), sizeof(req) - 1);
    IoEvent recv_ev = make_ev(conn->id, IoEventType::Recv, static_cast<i32>(sizeof(req) - 1));
    loop.backend.inject(recv_ev);
    IoEvent events[8];
    u32 n = loop.backend.wait(events, 8);
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < n; ++i) loop.dispatch(events[i.index()]);

    // Headers are staged
    CHECK_GT(conn->capture_header_len, 0);

    // Disable capture BETWEEN header recv and send completion
    REQUIRE(loop.set_capture(nullptr));

    // Complete the send — on_request_complete sees capture_ring == nullptr
    loop.inject_and_dispatch(
        make_ev(conn->id, IoEventType::Send, static_cast<i32>(conn->send_buf.len())));

    // Not captured (ring was disabled at completion time)
    CHECK_EQ(ring->available(), 0u);
    // Connection still alive (keep-alive)
    CHECK_EQ(conn->state, ConnState::ReadingHeader);

    munmap(ring, sizeof(CaptureRing));
}

// 5. Mixed: conn1 accepted while off, conn2 accepted while on.
//    both connections should be captured.
TEST(capture_transition, mixed_conns_both_captured_after_enable) {
    void* ring_mem = mmap(
        nullptr, sizeof(CaptureRing), PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    REQUIRE(ring_mem != MAP_FAILED);
    auto* ring = new (ring_mem) CaptureRing();
    ring->init();

    SmallLoop loop;
    loop.setup();
    // capture off initially

    // Accept conn1 while capture off
    loop.inject_and_dispatch(make_ev(0, IoEventType::Accept, 42));
    auto* conn1 = loop.find_fd(42);
    REQUIRE(conn1 != nullptr);
    CHECK(loop.capture_slice(*conn1) == nullptr);

    // Enable capture
    REQUIRE(loop.set_capture(ring));
    CHECK(loop.capture_slice(*conn1) != nullptr);

    // Accept conn2 while capture on
    loop.inject_and_dispatch(make_ev(0, IoEventType::Accept, 43));
    auto* conn2 = loop.find_fd(43);
    REQUIRE(conn2 != nullptr);
    CHECK(loop.capture_slice(*conn2) != nullptr);

    // Both requests captured
    send_request(loop, *conn1, "GET /c1 HTTP/1.1\r\nHost: x\r\n\r\n");
    CHECK_EQ(ring->available(), 1u);

    send_request(loop, *conn2, "GET /c2 HTTP/1.1\r\nHost: x\r\n\r\n");
    CHECK_EQ(ring->available(), 2u);

    munmap(ring, sizeof(CaptureRing));
}

// 6. Close connection after disable — no crash.
TEST(capture_transition, close_after_disable) {
    void* ring_mem = mmap(
        nullptr, sizeof(CaptureRing), PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    REQUIRE(ring_mem != MAP_FAILED);
    auto* ring = new (ring_mem) CaptureRing();
    ring->init();

    SmallLoop loop;
    loop.setup();
    REQUIRE(loop.set_capture(ring));

    loop.inject_and_dispatch(make_ev(0, IoEventType::Accept, 42));
    auto* conn = loop.find_fd(42);
    REQUIRE(conn != nullptr);
    u32 cid = conn->id;

    // Disable capture, then close — should not crash
    REQUIRE(loop.set_capture(nullptr));
    loop.inject_and_dispatch(make_ev(cid, IoEventType::Recv, 0));  // EOF → close
    CHECK_EQ(loop.conns[cid].fd, -1);

    munmap(ring, sizeof(CaptureRing));
}

// 7. Keep-alive: capture off for req1, on for req2. req2 must NOT
//    contain stale header data from req1.
TEST(capture_transition, keepalive_off_then_on_no_stale) {
    void* ring_mem = mmap(
        nullptr, sizeof(CaptureRing), PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    REQUIRE(ring_mem != MAP_FAILED);
    auto* ring = new (ring_mem) CaptureRing();
    ring->init();

    SmallLoop loop;
    loop.setup();
    REQUIRE(loop.set_capture(ring));

    loop.inject_and_dispatch(make_ev(0, IoEventType::Accept, 42));
    auto* conn = loop.find_fd(42);
    REQUIRE(conn != nullptr);

    // Request 1 with capture on — establishes header_len
    send_request(loop, *conn, "GET /req1 HTTP/1.1\r\nHost: a\r\n\r\n");
    CHECK_EQ(ring->available(), 1u);

    // Disable capture, send request 2
    REQUIRE(loop.set_capture(nullptr));
    send_request(loop, *conn, "GET /req2-off HTTP/1.1\r\nHost: b\r\n\r\n");
    CHECK_EQ(ring->available(), 1u);  // still 1

    // Re-enable capture, send request 3
    REQUIRE(loop.set_capture(ring));
    send_request(loop, *conn, "GET /req3 HTTP/1.1\r\nHost: c\r\n\r\n");
    CHECK_EQ(ring->available(), 2u);  // 1 from req1 + 1 from req3

    // Verify req3's capture has the correct headers (not req1's stale data)
    CaptureEntry cap1{}, cap3{};
    ring->pop(cap1);  // req1
    ring->pop(cap3);  // req3

    // req3 headers should contain "/req3", not "/req1"
    CHECK(captured_headers_contain(cap3, "/req3"));

    munmap(ring, sizeof(CaptureRing));
}

// 8. The exact interleaving bug: capture on for header recv, off at completion,
//    then re-enabled before next request. Stale capture_header_len from req1
//    must not leak into the next request's capture entry.
TEST(capture_transition, stale_header_len_across_disable_reenable) {
    void* ring_mem = mmap(
        nullptr, sizeof(CaptureRing), PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    REQUIRE(ring_mem != MAP_FAILED);
    auto* ring = new (ring_mem) CaptureRing();
    ring->init();

    SmallLoop loop;
    loop.setup();
    REQUIRE(loop.set_capture(ring));

    loop.inject_and_dispatch(make_ev(0, IoEventType::Accept, 42));
    auto* conn = loop.find_fd(42);
    REQUIRE(conn != nullptr);

    // Request 1: headers staged (capture on), then disable before send completion
    conn->recv_buf.reset();
    const char r1[] = "GET /staged HTTP/1.1\r\nHost: x\r\nX-Big: aaaa\r\n\r\n";
    conn->recv_buf.write(reinterpret_cast<const u8*>(r1), sizeof(r1) - 1);
    IoEvent recv_ev = make_ev(conn->id, IoEventType::Recv, static_cast<i32>(sizeof(r1) - 1));
    loop.backend.inject(recv_ev);
    IoEvent events[8];
    u32 n = loop.backend.wait(events, 8);
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < n; ++i) loop.dispatch(events[i.index()]);

    CHECK_GT(conn->capture_header_len, 0);  // headers staged
    u16 stale_len = conn->capture_header_len;

    // Disable capture, complete the send
    REQUIRE(loop.set_capture(nullptr));
    loop.inject_and_dispatch(
        make_ev(conn->id, IoEventType::Send, static_cast<i32>(conn->send_buf.len())));
    CHECK_EQ(ring->available(), 0u);  // not captured (disabled at completion)

    // Re-enable capture
    REQUIRE(loop.set_capture(ring));

    // Request 2: shorter headers. capture_header_len must reflect req2, not req1.
    send_request(loop, *conn, "GET /s HTTP/1.1\r\nHost: x\r\n\r\n");
    CHECK_EQ(ring->available(), 1u);

    CaptureEntry cap{};
    ring->pop(cap);
    // req2 headers are shorter than req1's stale_len
    CHECK(cap.raw_header_len < stale_len);
    CHECK_EQ(cap.resp_status, 200);

    munmap(ring, sizeof(CaptureRing));
}

// 9. Ring overflow: push more entries than capacity, verify no crash,
//    oldest entries survive, overflow entries are dropped.
TEST(capture_ring, overflow_pressure) {
    CaptureRing ring;
    ring.init();

    CaptureEntry entry{};
    entry.method = static_cast<u8>(LogHttpMethod::Post);

    // Fill ring completely
    for (::safecpp::range_int<0, __int128_t{CaptureRing::kCapacity} + 1> i;
         i < CaptureRing::kCapacity;
         ++i) {
        entry.resp_status = ::rut::test::checked_test_integer<u16>(i.to<unsigned>());
        CHECK(ring.push(entry));
    }
    CHECK_EQ(ring.available(), CaptureRing::kCapacity);

    // Overflow: next 100 pushes should all fail
    for (const auto i : ::safecpp::checked_index_range<100>::constant<100>()) {
        entry.resp_status = test::checked_test_integer<u16>(
            (range_constant<9000>() + range_int{i.to<unsigned>()}).value());
        CHECK(!ring.push(entry));
    }
    CHECK_EQ(ring.available(), CaptureRing::kCapacity);

    // Drain half, then push should succeed again
    CaptureEntry out{};
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < CaptureRing::kCapacity / 2; ++i) {
        CHECK(ring.pop(out));
        CHECK_EQ(out.resp_status,
                 ::rut::test::checked_test_integer<u16>(i.to<unsigned>()));  // FIFO preserved
    }
    CHECK_EQ(ring.available(), CaptureRing::kCapacity / 2);

    // Push again — should succeed
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < CaptureRing::kCapacity / 2; ++i) {
        entry.resp_status = test::checked_test_integer<u16>(
            (range_constant<5000>() + range_int{i.to<unsigned>()}).value());
        CHECK(ring.push(entry));
    }
    CHECK_EQ(ring.available(), CaptureRing::kCapacity);
}

// ============================================================
// Systematic cross-state coverage
// ============================================================
//
// Notation: each request is labeled by capture state at
//   (header_received, request_complete)
// e.g. "on/on" = capture on at both points = captured
//      "on/off" = staged but not written
//      "off/on" = not staged, header_len=0, not written
//      "off/off" = not captured
//
// Keep-alive sequences test 2-3 requests per connection.

// --- A. Keep-alive toggle sequences ---

// A1: off → off → on (3 requests, capture only on for req3)
TEST(capture_cross, keepalive_off_off_on) {
    void* ring_mem = mmap(
        nullptr, sizeof(CaptureRing), PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    REQUIRE(ring_mem != MAP_FAILED);
    auto* ring = new (ring_mem) CaptureRing();
    ring->init();

    SmallLoop loop;
    loop.setup();

    // Accept while off
    loop.inject_and_dispatch(make_ev(0, IoEventType::Accept, 42));
    auto* conn = loop.find_fd(42);
    REQUIRE(conn != nullptr);

    // req1: off
    send_request(loop, *conn, "GET /r1 HTTP/1.1\r\nHost: x\r\n\r\n");
    CHECK_EQ(ring->available(), 0u);

    // req2: still off
    send_request(loop, *conn, "GET /r2 HTTP/1.1\r\nHost: x\r\n\r\n");
    CHECK_EQ(ring->available(), 0u);

    // Enable, req3: on
    REQUIRE(loop.set_capture(ring));
    send_request(loop, *conn, "GET /r3 HTTP/1.1\r\nHost: x\r\n\r\n");
    CHECK_EQ(ring->available(), 1u);

    CaptureEntry cap{};
    ring->pop(cap);
    CHECK_EQ(cap.resp_status, 200);
    // Verify it's req3's headers, not stale from req1/req2
    CHECK(captured_headers_contain(cap, "/r3"));

    munmap(ring, sizeof(CaptureRing));
}

// A2: off → on → off (3 requests, only req2 captured)
TEST(capture_cross, keepalive_off_on_off) {
    void* ring_mem = mmap(
        nullptr, sizeof(CaptureRing), PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    REQUIRE(ring_mem != MAP_FAILED);
    auto* ring = new (ring_mem) CaptureRing();
    ring->init();

    SmallLoop loop;
    loop.setup();

    loop.inject_and_dispatch(make_ev(0, IoEventType::Accept, 42));
    auto* conn = loop.find_fd(42);
    REQUIRE(conn != nullptr);

    // req1: off
    send_request(loop, *conn, "GET /r1 HTTP/1.1\r\nHost: x\r\n\r\n");
    CHECK_EQ(ring->available(), 0u);

    // Enable, req2: on
    REQUIRE(loop.set_capture(ring));
    send_request(loop, *conn, "GET /r2 HTTP/1.1\r\nHost: x\r\n\r\n");
    CHECK_EQ(ring->available(), 1u);

    // Disable, req3: off
    REQUIRE(loop.set_capture(nullptr));
    send_request(loop, *conn, "GET /r3 HTTP/1.1\r\nHost: x\r\n\r\n");
    CHECK_EQ(ring->available(), 1u);  // still 1

    munmap(ring, sizeof(CaptureRing));
}

// A3: on → on → off (3 requests, req1+req2 captured, req3 not)
TEST(capture_cross, keepalive_on_on_off) {
    void* ring_mem = mmap(
        nullptr, sizeof(CaptureRing), PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    REQUIRE(ring_mem != MAP_FAILED);
    auto* ring = new (ring_mem) CaptureRing();
    ring->init();

    SmallLoop loop;
    loop.setup();
    REQUIRE(loop.set_capture(ring));

    loop.inject_and_dispatch(make_ev(0, IoEventType::Accept, 42));
    auto* conn = loop.find_fd(42);
    REQUIRE(conn != nullptr);

    send_request(loop, *conn, "GET /r1 HTTP/1.1\r\nHost: x\r\n\r\n");
    CHECK_EQ(ring->available(), 1u);

    send_request(loop, *conn, "GET /r2 HTTP/1.1\r\nHost: x\r\n\r\n");
    CHECK_EQ(ring->available(), 2u);

    REQUIRE(loop.set_capture(nullptr));
    send_request(loop, *conn, "GET /r3 HTTP/1.1\r\nHost: x\r\n\r\n");
    CHECK_EQ(ring->available(), 2u);  // still 2

    munmap(ring, sizeof(CaptureRing));
}

// A4: on → off → off (3 requests, only req1 captured)
TEST(capture_cross, keepalive_on_off_off) {
    void* ring_mem = mmap(
        nullptr, sizeof(CaptureRing), PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    REQUIRE(ring_mem != MAP_FAILED);
    auto* ring = new (ring_mem) CaptureRing();
    ring->init();

    SmallLoop loop;
    loop.setup();
    REQUIRE(loop.set_capture(ring));

    loop.inject_and_dispatch(make_ev(0, IoEventType::Accept, 42));
    auto* conn = loop.find_fd(42);
    REQUIRE(conn != nullptr);

    send_request(loop, *conn, "GET /r1 HTTP/1.1\r\nHost: x\r\n\r\n");
    CHECK_EQ(ring->available(), 1u);

    REQUIRE(loop.set_capture(nullptr));
    send_request(loop, *conn, "GET /r2 HTTP/1.1\r\nHost: x\r\n\r\n");
    CHECK_EQ(ring->available(), 1u);

    send_request(loop, *conn, "GET /r3 HTTP/1.1\r\nHost: x\r\n\r\n");
    CHECK_EQ(ring->available(), 1u);

    munmap(ring, sizeof(CaptureRing));
}

// A5: Double toggle: on → off → on → off (4 requests)
TEST(capture_cross, keepalive_double_toggle) {
    void* ring_mem = mmap(
        nullptr, sizeof(CaptureRing), PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    REQUIRE(ring_mem != MAP_FAILED);
    auto* ring = new (ring_mem) CaptureRing();
    ring->init();

    SmallLoop loop;
    loop.setup();
    REQUIRE(loop.set_capture(ring));

    loop.inject_and_dispatch(make_ev(0, IoEventType::Accept, 42));
    auto* conn = loop.find_fd(42);
    REQUIRE(conn != nullptr);

    send_request(loop, *conn, "GET /a HTTP/1.1\r\nHost: x\r\n\r\n");
    CHECK_EQ(ring->available(), 1u);  // on

    REQUIRE(loop.set_capture(nullptr));
    send_request(loop, *conn, "GET /b HTTP/1.1\r\nHost: x\r\n\r\n");
    CHECK_EQ(ring->available(), 1u);  // off

    REQUIRE(loop.set_capture(ring));
    send_request(loop, *conn, "GET /c HTTP/1.1\r\nHost: x\r\n\r\n");
    CHECK_EQ(ring->available(), 2u);  // on

    REQUIRE(loop.set_capture(nullptr));
    send_request(loop, *conn, "GET /d HTTP/1.1\r\nHost: x\r\n\r\n");
    CHECK_EQ(ring->available(), 2u);  // off

    // Verify captured entries have correct headers
    CaptureEntry cap_a{}, cap_c{};
    ring->pop(cap_a);
    ring->pop(cap_c);

    CHECK(captured_headers_contain(cap_a, "/a"));
    CHECK(captured_headers_contain(cap_c, "/c"));

    munmap(ring, sizeof(CaptureRing));
}

// --- B. Per-request state: off at header, on at complete ---
// (enable between header_received and request_complete)
// Should NOT capture — header_len is 0, even though ring is now set.

TEST(capture_cross, enable_between_header_and_complete) {
    void* ring_mem = mmap(
        nullptr, sizeof(CaptureRing), PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    REQUIRE(ring_mem != MAP_FAILED);
    auto* ring = new (ring_mem) CaptureRing();
    ring->init();

    SmallLoop loop;
    loop.setup();
    // capture OFF initially

    loop.inject_and_dispatch(make_ev(0, IoEventType::Accept, 42));
    auto* conn = loop.find_fd(42);
    REQUIRE(conn != nullptr);

    // Recv request while capture OFF — headers not staged
    conn->recv_buf.reset();
    const char req[] = "GET /between HTTP/1.1\r\nHost: x\r\n\r\n";
    conn->recv_buf.write(reinterpret_cast<const u8*>(req), sizeof(req) - 1);
    IoEvent recv_ev = make_ev(conn->id, IoEventType::Recv, static_cast<i32>(sizeof(req) - 1));
    loop.backend.inject(recv_ev);
    IoEvent events[8];
    u32 n = loop.backend.wait(events, 8);
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < n; ++i) loop.dispatch(events[i.index()]);

    CHECK_EQ(conn->capture_header_len, 0);  // not staged

    // Enable capture BETWEEN header recv and send completion
    REQUIRE(loop.set_capture(ring));
    CHECK(loop.capture_slice(*conn) != nullptr);

    // Complete the send
    loop.inject_and_dispatch(
        make_ev(conn->id, IoEventType::Send, static_cast<i32>(conn->send_buf.len())));

    // Should NOT capture — capture_header_len is 0
    CHECK_EQ(ring->available(), 0u);

    // Next request SHOULD be captured normally
    send_request(loop, *conn, "GET /next HTTP/1.1\r\nHost: x\r\n\r\n");
    CHECK_EQ(ring->available(), 1u);

    munmap(ring, sizeof(CaptureRing));
}

// --- C. Multi-connection interleaved enable/disable ---

TEST(capture_cross, two_conns_alternating_capture) {
    void* ring_mem = mmap(
        nullptr, sizeof(CaptureRing), PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    REQUIRE(ring_mem != MAP_FAILED);
    auto* ring = new (ring_mem) CaptureRing();
    ring->init();

    SmallLoop loop;
    loop.setup();
    REQUIRE(loop.set_capture(ring));

    loop.inject_and_dispatch(make_ev(0, IoEventType::Accept, 42));
    loop.inject_and_dispatch(make_ev(0, IoEventType::Accept, 43));
    auto* c1 = loop.find_fd(42);
    auto* c2 = loop.find_fd(43);
    REQUIRE(c1 != nullptr);
    REQUIRE(c2 != nullptr);

    // req on c1 (on) — captured
    send_request(loop, *c1, "GET /c1r1 HTTP/1.1\r\nHost: x\r\n\r\n");
    CHECK_EQ(ring->available(), 1u);

    // Disable, req on c2 (off) — not captured
    REQUIRE(loop.set_capture(nullptr));
    send_request(loop, *c2, "GET /c2r1 HTTP/1.1\r\nHost: x\r\n\r\n");
    CHECK_EQ(ring->available(), 1u);

    // Re-enable, req on c2 (on) — captured
    REQUIRE(loop.set_capture(ring));
    send_request(loop, *c2, "GET /c2r2 HTTP/1.1\r\nHost: x\r\n\r\n");
    CHECK_EQ(ring->available(), 2u);

    // req on c1 (on) — captured
    send_request(loop, *c1, "GET /c1r2 HTTP/1.1\r\nHost: x\r\n\r\n");
    CHECK_EQ(ring->available(), 3u);

    munmap(ring, sizeof(CaptureRing));
}

// --- D. Cross with drain mode ---

TEST(capture_cross, capture_during_drain) {
    void* ring_mem = mmap(
        nullptr, sizeof(CaptureRing), PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    REQUIRE(ring_mem != MAP_FAILED);
    auto* ring = new (ring_mem) CaptureRing();
    ring->init();

    SmallLoop loop;
    loop.setup();
    REQUIRE(loop.set_capture(ring));

    loop.inject_and_dispatch(make_ev(0, IoEventType::Accept, 42));
    auto* conn = loop.find_fd(42);
    REQUIRE(conn != nullptr);

    // Enable drain mode
    loop.draining = true;

    // Request during drain — should still be captured, response is "Connection: close"
    send_request(loop, *conn, "GET /drain HTTP/1.1\r\nHost: x\r\n\r\n");

    // Connection closed (drain sends Connection: close, keep_alive=false)
    CHECK_EQ(ring->available(), 1u);

    CaptureEntry cap{};
    ring->pop(cap);
    CHECK_EQ(cap.resp_status, 200);  // still 200, just with Connection: close

    munmap(ring, sizeof(CaptureRing));
}

// --- E. Close with staged headers (capture on at header, conn reset before completion) ---

TEST(capture_cross, close_with_staged_headers) {
    void* ring_mem = mmap(
        nullptr, sizeof(CaptureRing), PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    REQUIRE(ring_mem != MAP_FAILED);
    auto* ring = new (ring_mem) CaptureRing();
    ring->init();

    SmallLoop loop;
    loop.setup();
    REQUIRE(loop.set_capture(ring));

    loop.inject_and_dispatch(make_ev(0, IoEventType::Accept, 42));
    auto* conn = loop.find_fd(42);
    REQUIRE(conn != nullptr);
    u32 cid = conn->id;

    // Recv request — headers staged
    conn->recv_buf.reset();
    const char req[] = "GET /close HTTP/1.1\r\nHost: x\r\n\r\n";
    conn->recv_buf.write(reinterpret_cast<const u8*>(req), sizeof(req) - 1);
    IoEvent recv_ev = make_ev(conn->id, IoEventType::Recv, static_cast<i32>(sizeof(req) - 1));
    loop.backend.inject(recv_ev);
    IoEvent events[8];
    u32 n = loop.backend.wait(events, 8);
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < n; ++i) loop.dispatch(events[i.index()]);

    CHECK_GT(conn->capture_header_len, 0);

    // Send fails → connection close (before on_request_complete writes capture)
    loop.inject_and_dispatch(make_ev(cid, IoEventType::Send, -32));  // EPIPE
    CHECK_EQ(loop.conns[cid].fd, -1);                                // closed

    // Headers were staged but never written to ring (close bypasses on_request_complete)
    CHECK_EQ(ring->available(), 0u);

    munmap(ring, sizeof(CaptureRing));
}

// --- F. Proxy flow with capture ---

TEST(capture_cross, proxy_cycle_captured) {
    void* ring_mem = mmap(
        nullptr, sizeof(CaptureRing), PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    REQUIRE(ring_mem != MAP_FAILED);
    auto* ring = new (ring_mem) CaptureRing();
    ring->init();

    SmallLoop loop;
    loop.setup();
    REQUIRE(loop.set_capture(ring));

    // Accept + recv request
    loop.inject_and_dispatch(make_ev(0, IoEventType::Accept, 42));
    auto* conn = loop.find_fd(42);
    REQUIRE(conn != nullptr);

    conn->recv_buf.reset();
    const char req[] = "GET /proxy HTTP/1.1\r\nHost: upstream\r\n\r\n";
    conn->recv_buf.write(reinterpret_cast<const u8*>(req), sizeof(req) - 1);
    IoEvent recv_ev = make_ev(conn->id, IoEventType::Recv, static_cast<i32>(sizeof(req) - 1));
    loop.backend.inject(recv_ev);
    IoEvent events[8];
    u32 n = loop.backend.wait(events, 8);
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < n; ++i) loop.dispatch(events[i.index()]);

    // Headers should be staged
    CHECK_GT(conn->capture_header_len, 0);

    // Switch to proxy mode
    conn->upstream_fd = 100;
    conn->set_slots(nullptr, nullptr, nullptr, &on_upstream_connected<SmallLoop>);
    conn->state = ConnState::Proxying;
    loop.submit_connect(*conn, nullptr, 0);

    // Proxy cycle: connect → send to upstream → recv response → send to client
    loop.inject_and_dispatch(make_ev(conn->id, IoEventType::UpstreamConnect, 0));
    loop.inject_and_dispatch(
        make_ev(conn->id, IoEventType::UpstreamSend, static_cast<i32>(sizeof(req) - 1)));
    inject_upstream_response(loop, *conn);

    // Complete: send proxy response to client
    loop.inject_and_dispatch(
        make_ev(conn->id, IoEventType::Send, static_cast<i32>(kMockHttpResponseLen)));

    // Proxy response captured with correct headers
    CHECK_EQ(ring->available(), 1u);

    CaptureEntry cap{};
    ring->pop(cap);
    CHECK_EQ(cap.resp_status, 200);
    // Verify raw headers contain "/proxy"
    CHECK(captured_headers_contain(cap, "/proxy"));

    munmap(ring, sizeof(CaptureRing));
}

// Proxy 502 (upstream connect failure) with capture
TEST(capture_cross, proxy_502_captured) {
    void* ring_mem = mmap(
        nullptr, sizeof(CaptureRing), PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    REQUIRE(ring_mem != MAP_FAILED);
    auto* ring = new (ring_mem) CaptureRing();
    ring->init();

    SmallLoop loop;
    loop.setup();
    REQUIRE(loop.set_capture(ring));

    loop.inject_and_dispatch(make_ev(0, IoEventType::Accept, 42));
    auto* conn = loop.find_fd(42);
    REQUIRE(conn != nullptr);

    conn->recv_buf.reset();
    const char req[] = "GET /fail HTTP/1.1\r\nHost: x\r\n\r\n";
    conn->recv_buf.write(reinterpret_cast<const u8*>(req), sizeof(req) - 1);
    IoEvent recv_ev = make_ev(conn->id, IoEventType::Recv, static_cast<i32>(sizeof(req) - 1));
    loop.backend.inject(recv_ev);
    IoEvent events[8];
    u32 n = loop.backend.wait(events, 8);
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < n; ++i) loop.dispatch(events[i.index()]);

    // Proxy connect fails → 502
    conn->upstream_fd = 100;
    conn->set_slots(nullptr, nullptr, nullptr, &on_upstream_connected<SmallLoop>);
    loop.inject_and_dispatch(make_ev(conn->id, IoEventType::UpstreamConnect, -111));

    // 502 response sent to client
    loop.inject_and_dispatch(
        make_ev(conn->id, IoEventType::Send, static_cast<i32>(conn->send_buf.len())));

    CHECK_EQ(ring->available(), 1u);
    CaptureEntry cap{};
    ring->pop(cap);
    CHECK_EQ(cap.resp_status, 502);

    munmap(ring, sizeof(CaptureRing));
}

// --- G. Ring overflow with live event loop ---

TEST(capture_cross, ring_overflow_live) {
    void* ring_mem = mmap(
        nullptr, sizeof(CaptureRing), PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    REQUIRE(ring_mem != MAP_FAILED);
    auto* ring = new (ring_mem) CaptureRing();
    ring->init();

    SmallLoop loop;
    loop.setup();
    REQUIRE(loop.set_capture(ring));

    loop.inject_and_dispatch(make_ev(0, IoEventType::Accept, 42));
    auto* conn = loop.find_fd(42);
    REQUIRE(conn != nullptr);

    // Send enough requests to overflow the ring (capacity = 256)
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < CaptureRing::kCapacity + 10; ++i) {
        send_request(loop, *conn, "GET / HTTP/1.1\r\nHost: x\r\n\r\n");
    }

    // Ring should be full at capacity, no crash
    CHECK_EQ(ring->available(), CaptureRing::kCapacity);

    // Drain some, then new requests succeed
    CaptureEntry out{};
    for ([[maybe_unused]] const auto i : ::safecpp::checked_index_range<10>::constant<10>())
        ring->pop(out);
    CHECK_EQ(ring->available(), CaptureRing::kCapacity - 10);

    send_request(loop, *conn, "GET /after HTTP/1.1\r\nHost: x\r\n\r\n");
    CHECK_EQ(ring->available(), CaptureRing::kCapacity - 10 + 1);

    munmap(ring, sizeof(CaptureRing));
}

// ============================================================
// End-to-end and failure path verification
// ============================================================

// H1. Full pipeline: event loop → ring → file → read back → verify headers
TEST(capture_e2e, pipeline_to_file) {
    void* ring_mem = mmap(
        nullptr, sizeof(CaptureRing), PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    REQUIRE(ring_mem != MAP_FAILED);
    auto* ring = new (ring_mem) CaptureRing();
    ring->init();

    SmallLoop loop;
    loop.setup();
    REQUIRE(loop.set_capture(ring));

    loop.inject_and_dispatch(make_ev(0, IoEventType::Accept, 42));
    auto* conn = loop.find_fd(42);
    REQUIRE(conn != nullptr);

    // Three distinct requests
    const char* reqs[] = {
        "GET /users HTTP/1.1\r\nHost: api.example.com\r\nAccept: application/json\r\n\r\n",
        "POST /login HTTP/1.1\r\nHost: api.example.com\r\nContent-Length: 0\r\n\r\n",
        "DELETE /session HTTP/1.1\r\nHost: api.example.com\r\nAuthorization: Bearer tok\r\n\r\n",
    };
    for (const auto i : ::safecpp::checked_index_range<3>::constant<3>()) {
        send_request(loop, *conn, reqs[i.index()]);
    }
    CHECK_EQ(ring->available(), 3u);

    // Write to temp file
    char path[] = "/tmp/rut_e2e_XXXXXX";
    i32 fd = mkstemp(path);
    REQUIRE(fd >= 0);

    CaptureFileHeader hdr;
    capture_file_header_init(&hdr);
    hdr.entry_count = 3;
    ssize_t hw = write(fd, &hdr, sizeof(hdr));
    CHECK_EQ(static_cast<u32>(hw), static_cast<u32>(sizeof(hdr)));

    CaptureEntry entry{};
    for ([[maybe_unused]] const auto i : ::safecpp::checked_index_range<3>::constant<3>()) {
        CHECK(ring->pop(entry));
        CHECK_EQ(capture_write_entry(fd, entry), 0);
    }
    CHECK_EQ(ring->available(), 0u);

    // Read back and verify
    lseek(fd, 0, SEEK_SET);

    CaptureFileHeader read_hdr;
    ssize_t hr = read(fd, &read_hdr, sizeof(read_hdr));
    CHECK_EQ(static_cast<u32>(hr), static_cast<u32>(sizeof(read_hdr)));
    CHECK(capture_file_header_valid(&read_hdr));
    CHECK_EQ(read_hdr.entry_count, 3u);

    // Verify each entry's headers match what was sent
    const char* expected_paths[] = {"/users", "/login", "/session"};
    const u8 expected_methods[] = {
        static_cast<u8>(LogHttpMethod::Get),
        static_cast<u8>(LogHttpMethod::Post),
        static_cast<u8>(LogHttpMethod::Delete),
    };

    for (const auto i : ::safecpp::checked_index_range<3>::constant<3>()) {
        CaptureEntry cap{};
        CHECK_EQ(capture_read_entry(fd, cap), 0);
        CHECK_EQ(cap.resp_status, 200);
        CHECK_EQ(cap.method, expected_methods[i.index()]);
        CHECK_GT(cap.raw_header_len, 0);

        CHECK(captured_headers_contain(cap, expected_paths[i.index()]));
    }

    // EOF — no more entries
    CaptureEntry eof_cap{};
    CHECK_EQ(capture_read_entry(fd, eof_cap), -1);

    close(fd);
    unlink(path);
    munmap(ring, sizeof(CaptureRing));
}

// H2. Empty file — read returns -1 immediately
TEST(capture_e2e, read_empty_file) {
    char path[] = "/tmp/rut_empty_XXXXXX";
    i32 fd = mkstemp(path);
    REQUIRE(fd >= 0);

    // Write only header, no entries
    CaptureFileHeader hdr;
    capture_file_header_init(&hdr);
    hdr.entry_count = 0;
    write(fd, &hdr, sizeof(hdr));

    lseek(fd, sizeof(hdr), SEEK_SET);
    CaptureEntry cap{};
    CHECK_EQ(capture_read_entry(fd, cap), -1);  // no entries

    close(fd);
    unlink(path);
}

// H3. Partial write recovery — truncated entry detected on read
TEST(capture_e2e, truncated_entry_read_fails) {
    char path[] = "/tmp/rut_trunc_XXXXXX";
    i32 fd = mkstemp(path);
    REQUIRE(fd >= 0);

    CaptureFileHeader hdr;
    capture_file_header_init(&hdr);
    hdr.entry_count = 1;
    write(fd, &hdr, sizeof(hdr));

    // Write only half an entry
    CaptureEntry entry{};
    entry.resp_status = 200;
    write(fd, &entry, sizeof(entry) / 2);

    lseek(fd, sizeof(hdr), SEEK_SET);
    CaptureEntry cap{};
    CHECK_EQ(capture_read_entry(fd, cap), -1);  // incomplete → error

    close(fd);
    unlink(path);
}

// H4. set_capture idempotent — calling twice with same ring reuses the mapping
TEST(capture_e2e, set_capture_idempotent) {
    void* ring_mem = mmap(
        nullptr, sizeof(CaptureRing), PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    REQUIRE(ring_mem != MAP_FAILED);
    auto* ring = new (ring_mem) CaptureRing();
    ring->init();

    SmallLoop loop;
    loop.setup();

    loop.inject_and_dispatch(make_ev(0, IoEventType::Accept, 42));
    auto* conn = loop.find_fd(42);
    REQUIRE(conn != nullptr);
    CHECK(loop.capture_slice(*conn) == nullptr);

    REQUIRE(loop.set_capture(ring));
    CHECK(loop.capture_slice(*conn) != nullptr);
    CaptureSlice* buf1 = loop.capture_slice(*conn);

    // Second set_capture with same ring — should reuse the same storage
    REQUIRE(loop.set_capture(ring));
    CHECK_EQ(loop.capture_slice(*conn), buf1);

    // Request works correctly
    send_request(loop, *conn, "GET /idem HTTP/1.1\r\nHost: x\r\n\r\n");
    CHECK_EQ(ring->available(), 1u);

    munmap(ring, sizeof(CaptureRing));
}

// H5. Disable then enable with different ring — old entries stay in old ring
TEST(capture_e2e, switch_ring) {
    auto* ring1 = static_cast<CaptureRing*>(mmap(
        nullptr, sizeof(CaptureRing), PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
    auto* ring2 = static_cast<CaptureRing*>(mmap(
        nullptr, sizeof(CaptureRing), PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
    REQUIRE(ring1 != MAP_FAILED);
    REQUIRE(ring2 != MAP_FAILED);
    ring1->init();
    ring2->init();

    SmallLoop loop;
    loop.setup();
    REQUIRE(loop.set_capture(ring1));

    loop.inject_and_dispatch(make_ev(0, IoEventType::Accept, 42));
    auto* conn = loop.find_fd(42);
    REQUIRE(conn != nullptr);

    // Request to ring1
    send_request(loop, *conn, "GET /r1 HTTP/1.1\r\nHost: x\r\n\r\n");
    CHECK_EQ(ring1->available(), 1u);
    CHECK_EQ(ring2->available(), 0u);

    // Switch to ring2
    REQUIRE(loop.set_capture(ring2));

    // Request to ring2
    send_request(loop, *conn, "GET /r2 HTTP/1.1\r\nHost: x\r\n\r\n");
    CHECK_EQ(ring1->available(), 1u);  // unchanged
    CHECK_EQ(ring2->available(), 1u);

    munmap(ring1, sizeof(CaptureRing));
    munmap(ring2, sizeof(CaptureRing));
}

// H6. Large header near 8KB limit — verify truncation flag
TEST(capture_e2e, large_header_near_limit) {
    void* ring_mem = mmap(
        nullptr, sizeof(CaptureRing), PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    REQUIRE(ring_mem != MAP_FAILED);
    auto* ring = new (ring_mem) CaptureRing();
    ring->init();

    SmallLoop loop;
    loop.setup();
    REQUIRE(loop.set_capture(ring));

    loop.inject_and_dispatch(make_ev(0, IoEventType::Accept, 42));
    auto* conn = loop.find_fd(42);
    REQUIRE(conn != nullptr);

    // Build a request with many headers that stays under SmallLoop's 4KB buf
    // (SmallLoop uses 4KB buffers, so we can't test the full 8KB path here,
    // but we can verify capture works near the buffer limit)
    conn->recv_buf.reset();
    const char prefix[] = "GET /big HTTP/1.1\r\nHost: x\r\n";
    conn->recv_buf.write(reinterpret_cast<const u8*>(prefix), sizeof(prefix) - 1);

    // Fill with padding headers up to ~3.5KB
    u32 target = 3500;
    while (conn->recv_buf.len() < target) {
        const char hdr[] = "X-Pad: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\r\n";
        u32 avail = conn->recv_buf.write_avail();
        if (avail < sizeof(hdr)) break;
        conn->recv_buf.write(reinterpret_cast<const u8*>(hdr), sizeof(hdr) - 1);
    }
    conn->recv_buf.write(reinterpret_cast<const u8*>("\r\n"), 2);

    u32 total = conn->recv_buf.len();
    IoEvent recv_ev = make_ev(conn->id, IoEventType::Recv, static_cast<i32>(total));
    loop.backend.inject(recv_ev);
    IoEvent events[8];
    u32 n = loop.backend.wait(events, 8);
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < n; ++i) loop.dispatch(events[i.index()]);

    loop.inject_and_dispatch(
        make_ev(conn->id, IoEventType::Send, static_cast<i32>(conn->send_buf.len())));

    CHECK_EQ(ring->available(), 1u);
    CaptureEntry cap{};
    ring->pop(cap);
    CHECK_GT(cap.raw_header_len, 100);               // captured something substantial
    CHECK(cap.raw_header_len <= total);              // not more than sent
    CHECK_EQ(cap.flags & kCaptureFlagTruncated, 0);  // not truncated (under 8KB)

    munmap(ring, sizeof(CaptureRing));
}

// ============================================================
// SPSC stress tests
// ============================================================

struct CaptureProducerCtx {
    CaptureRing* ring;
    u32 count;
    u32 pushed;
    u32 dropped;
};

static void* capture_producer(void* arg) {
    auto* ctx = static_cast<CaptureProducerCtx*>(arg);
    ctx->pushed = 0;
    ctx->dropped = 0;
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < ctx->count; ++i) {
        CaptureEntry entry{};
        entry.resp_status = ::rut::test::checked_test_integer<u16>(i.to<unsigned>() & 0xFFFF);
        entry.req_content_length = i.to<unsigned>();  // use as sequence number
        entry.raw_header_len = 10;
        // Write a recognizable pattern into raw_headers
        for (const auto j : ::safecpp::checked_index_range<10>::constant<10>())
            entry.raw_headers[j.index()] = capture_pattern_byte(i.to<unsigned>(), j.to_u64());
        if (ctx->ring->push(entry))
            test::add_test_count(ctx->pushed);
        else
            test::add_test_count(ctx->dropped);
    }
    return nullptr;
}

struct CaptureConsumerCtx {
    CaptureRing* ring;
    u32 consumed;
    u32 last_seq;
    bool order_ok;
    bool data_ok;
    bool stop;
};

static void* capture_consumer(void* arg) {
    auto* ctx = static_cast<CaptureConsumerCtx*>(arg);
    ctx->consumed = 0;
    ctx->last_seq = 0;
    ctx->order_ok = true;
    ctx->data_ok = true;
    CaptureEntry entry{};
    while (!ctx->stop || ctx->ring->available() > 0) {
        if (ctx->ring->pop(entry)) {
            u32 seq = entry.req_content_length;
            // Verify monotonic ordering
            if (seq < ctx->last_seq) ctx->order_ok = false;
            ctx->last_seq = seq;
            // Verify data integrity
            for (const auto j : ::safecpp::checked_index_range<10>::constant<10>()) {
                if (entry.raw_headers[j.index()] != capture_pattern_byte(seq, j.to<unsigned>()))
                    ctx->data_ok = false;
            }
            test::add_test_count(ctx->consumed);
        }
    }
    return nullptr;
}

// Dual-thread SPSC: verify no loss, no reorder, no data corruption.
TEST(capture_stress, spsc_concurrent) {
    void* ring_mem = mmap(
        nullptr, sizeof(CaptureRing), PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    REQUIRE(ring_mem != MAP_FAILED);
    auto* ring = new (ring_mem) CaptureRing();
    ring->init();

    CaptureProducerCtx prod{ring, 50000, 0, 0};
    CaptureConsumerCtx cons{ring, 0, 0, true, true, false};

    pthread_t prod_thread, cons_thread;
    pthread_create(&cons_thread, nullptr, capture_consumer, &cons);
    pthread_create(&prod_thread, nullptr, capture_producer, &prod);

    pthread_join(prod_thread, nullptr);
    cons.stop = true;
    pthread_join(cons_thread, nullptr);

    u32 remaining = ring->available();
    CHECK_EQ(prod.pushed, (range_int{cons.consumed} + range_int{remaining}).value());
    CHECK_EQ((range_int{prod.pushed} + range_int{prod.dropped}).value(), prod.count);
    CHECK(cons.order_ok);
    CHECK(cons.data_ok);

    munmap(ring, sizeof(CaptureRing));
}

// Backpressure: producer overwhelms consumer, verify drops + ordering.
TEST(capture_stress, spsc_backpressure) {
    void* ring_mem = mmap(
        nullptr, sizeof(CaptureRing), PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    REQUIRE(ring_mem != MAP_FAILED);
    auto* ring = new (ring_mem) CaptureRing();
    ring->init();

    CaptureProducerCtx prod{ring, CaptureRing::kCapacity * 5, 0, 0};

    pthread_t prod_thread;
    pthread_create(&prod_thread, nullptr, capture_producer, &prod);
    pthread_join(prod_thread, nullptr);

    u32 consumed = 0;
    u32 last_seq = 0;
    bool order_ok = true;
    bool data_ok = true;
    CaptureEntry entry{};

    // Drain in small batches after the producer has already overrun the ring.
    for ([[maybe_unused]] const auto batch : ::safecpp::checked_index_range<50>::constant<50>()) {
        for ([[maybe_unused]] const auto j : ::safecpp::checked_index_range<32>::constant<32>()) {
            if (ring->pop(entry)) {
                u32 seq = entry.req_content_length;
                if (seq < last_seq) order_ok = false;
                last_seq = seq;
                for (const auto k : ::safecpp::checked_index_range<10>::constant<10>()) {
                    if (entry.raw_headers[k.index()] != capture_pattern_byte(seq, k.to<unsigned>()))
                        data_ok = false;
                }
                test::add_test_count(consumed);
            }
        }
    }

    // Drain
    while (ring->pop(entry)) {
        u32 seq = entry.req_content_length;
        if (seq < last_seq) order_ok = false;
        last_seq = seq;
        test::add_test_count(consumed);
    }

    CHECK(order_ok);
    CHECK(data_ok);
    CHECK_EQ((range_int{prod.pushed} + range_int{prod.dropped}).value(), prod.count);
    CHECK_EQ(prod.pushed, consumed);
    CHECK_GT(prod.dropped, 0u);

    munmap(ring, sizeof(CaptureRing));
}

// Rapid enable/disable toggle with concurrent requests on SmallLoop.
// Verifies no crash, no corruption under rapid state changes.
TEST(capture_stress, rapid_toggle) {
    void* ring_mem = mmap(
        nullptr, sizeof(CaptureRing), PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    REQUIRE(ring_mem != MAP_FAILED);
    auto* ring = new (ring_mem) CaptureRing();
    ring->init();

    SmallLoop loop;
    loop.setup();

    loop.inject_and_dispatch(make_ev(0, IoEventType::Accept, 42));
    auto* conn = loop.find_fd(42);
    REQUIRE(conn != nullptr);

    // 200 requests with capture toggling every 3 requests
    u32 total_captured = 0;
    for (::safecpp::range_int<0, 201> i; i < 200; ++i) {
        if (remainder_const<3u>(i.to<unsigned>()) == 0) {
            REQUIRE(loop.set_capture(loop.capture_ring ? nullptr : ring));
        }

        bool was_on = (loop.capture_ring != nullptr);
        send_request(loop, *conn, "GET / HTTP/1.1\r\nHost: x\r\n\r\n");
        if (was_on) test::add_test_count(total_captured);
    }

    // Ring entries should match expected count (capped at capacity)
    u32 ring_count = ring->available();
    u32 expected =
        total_captured < CaptureRing::kCapacity ? total_captured : CaptureRing::kCapacity;
    CHECK_EQ(ring_count, expected);

    // Verify all entries in ring are valid (status 200, non-zero header_len)
    CaptureEntry cap{};
    while (ring->pop(cap)) {
        CHECK_EQ(cap.resp_status, 200);
        CHECK_GT(cap.raw_header_len, 0);
    }

    munmap(ring, sizeof(CaptureRing));
}

// ============================================================
// Coverage gap tests (from systematic review)
// ============================================================

// G1. Truncation flag: capture_stage_headers with >8KB data
TEST(capture_gap, truncation_flag_set) {
    Connection conn;
    conn.reset();
    // Allocate a large capture buf and recv buf
    CaptureSlice capture_buf{};
    // Use mmap for a recv buffer larger than 8KB
    u32 big_size = CaptureEntry::kMaxHeaderLen + 1024;
    u8* big_recv = static_cast<u8*>(
        mmap(nullptr, big_size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
    REQUIRE(big_recv != MAP_FAILED);

    conn.recv_buf.bind(big_recv, big_size);

    // Fill with data larger than 8KB
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < big_size; ++i)
        big_recv[i.index()] =
            ::rut::test::checked_test_sum<u8>('A', remainder_const<26u>(i.to<unsigned>()));
    conn.recv_buf.commit(big_size);
    conn.req_header_end = big_size;  // pretend headers are huge

    capture_stage_headers(conn, &capture_buf);
    CHECK_EQ(conn.capture_header_len, static_cast<u16>(CaptureEntry::kMaxHeaderLen));

    // Now simulate on_request_complete writing the entry
    CaptureRing ring;
    ring.init();
    CaptureEntry cap{};
    cap.raw_header_len = conn.capture_header_len;
    cap.flags =
        (conn.capture_header_len == CaptureEntry::kMaxHeaderLen) ? kCaptureFlagTruncated : 0;
    __builtin_memcpy(cap.raw_headers, capture_buf.data, conn.capture_header_len);
    ring.push(cap);

    CaptureEntry out{};
    ring.pop(out);
    CHECK_EQ(out.flags & kCaptureFlagTruncated, kCaptureFlagTruncated);
    CHECK_EQ(out.raw_header_len, static_cast<u16>(CaptureEntry::kMaxHeaderLen));
    CHECK_EQ(out.raw_headers[0], static_cast<u8>('A'));

    // Clean up — unbind before munmap to avoid Buffer destructor trap
    conn.recv_buf.bind(nullptr, 0);
    munmap(big_recv, big_size);
}

// G2. upstream_name: verify correct copy into captured entry, including boundary
TEST(capture_gap, upstream_name_copied) {
    void* ring_mem = mmap(
        nullptr, sizeof(CaptureRing), PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    REQUIRE(ring_mem != MAP_FAILED);
    auto* ring = new (ring_mem) CaptureRing();
    ring->init();

    SmallLoop loop;
    loop.setup();
    REQUIRE(loop.set_capture(ring));

    loop.inject_and_dispatch(make_ev(0, IoEventType::Accept, 42));
    auto* conn = loop.find_fd(42);
    REQUIRE(conn != nullptr);

    // Recv request, then manually set upstream_name (simulating proxy path)
    conn->recv_buf.reset();
    const char req[] = "GET /up HTTP/1.1\r\nHost: x\r\n\r\n";
    conn->recv_buf.write(reinterpret_cast<const u8*>(req), sizeof(req) - 1);
    IoEvent recv_ev = make_ev(conn->id, IoEventType::Recv, static_cast<i32>(sizeof(req) - 1));
    loop.backend.inject(recv_ev);
    IoEvent events[8];
    u32 n = loop.backend.wait(events, 8);
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < n; ++i) loop.dispatch(events[i.index()]);

    // Set upstream_name before completion
    const char up_name[] = "api-backend-v2";
    for (::safecpp::range_int<0, __int128_t{sizeof(up_name)} + 1> i; i < sizeof(up_name); ++i)
        conn->upstream_name[i.index()] = up_name[i.index()];

    // Complete send
    loop.inject_and_dispatch(
        make_ev(conn->id, IoEventType::Send, static_cast<i32>(conn->send_buf.len())));

    CHECK_EQ(ring->available(), 1u);
    CaptureEntry cap{};
    ring->pop(cap);

    // Verify upstream_name was copied correctly
    bool name_match = true;
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < sizeof(up_name) - 1; ++i) {
        if (cap.upstream_name[i.index()] != up_name[i.index()]) name_match = false;
    }
    CHECK(name_match);
    CHECK_EQ(cap.upstream_name[sizeof(up_name) - 1], '\0');

    munmap(ring, sizeof(CaptureRing));
}

// G2b. upstream_name at max length (23 chars + null) — no overflow
TEST(capture_gap, upstream_name_max_length) {
    Connection conn;
    conn.reset();
    // Fill upstream_name to max (23 chars + null = 24 bytes)
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < Connection::kMaxUpstreamNameLen - 1; ++i)
        conn.upstream_name[i.index()] =
            ::rut::test::checked_test_sum<char>('a', remainder_const<26u>(i.to<unsigned>()));
    conn.upstream_name[Connection::kMaxUpstreamNameLen - 1] = '\0';

    // Simulate the copy loop from on_request_complete
    CaptureEntry cap{};
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < sizeof(conn.upstream_name); ++i) {
        cap.upstream_name[i.index()] = conn.upstream_name[i.index()];
        if (conn.upstream_name[i.index()] == '\0') break;
    }

    // Verify: 23 chars copied, null terminated
    CHECK_EQ(cap.upstream_name[Connection::kMaxUpstreamNameLen - 1], '\0');
    CHECK_EQ(cap.upstream_name[0], 'a');
    CHECK_EQ(cap.upstream_name[22], static_cast<char>('a' + 22 % 26));
}

// G3. Metadata fields: timestamp, shard_id, content lengths
TEST(capture_gap, metadata_fields) {
    void* ring_mem = mmap(
        nullptr, sizeof(CaptureRing), PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    REQUIRE(ring_mem != MAP_FAILED);
    auto* ring = new (ring_mem) CaptureRing();
    ring->init();

    SmallLoop loop;
    loop.setup();
    loop.shard_id = 7;
    REQUIRE(loop.set_capture(ring));

    loop.inject_and_dispatch(make_ev(0, IoEventType::Accept, 42));
    auto* conn = loop.find_fd(42);
    REQUIRE(conn != nullptr);

    u64 before_us = realtime_us();
    send_request(loop, *conn, "GET / HTTP/1.1\r\nHost: x\r\n\r\n");
    u64 after_us = realtime_us();

    CaptureEntry cap{};
    ring->pop(cap);

    // Timestamp should be between before and after
    CHECK(cap.timestamp_us >= before_us);
    CHECK(cap.timestamp_us <= after_us);

    // shard_id comes from conn.shard_id (set at alloc)
    // SmallLoop doesn't set shard_id on conns, so it's 0
    CHECK_EQ(cap.shard_id, 0);

    // No body → content lengths should be 0
    CHECK_EQ(cap.req_content_length, 0u);

    // resp_content_length is the resp_size passed to on_request_complete
    CHECK_GT(cap.resp_content_length, 0u);

    munmap(ring, sizeof(CaptureRing));
}

// G5. File header validation: wrong version, wrong entry_size
TEST(capture_gap, file_header_wrong_version) {
    CaptureFileHeader hdr;
    capture_file_header_init(&hdr);
    hdr.version = 3;
    CHECK(!capture_file_header_valid(&hdr));
}

TEST(capture_gap, file_header_wrong_entry_size) {
    CaptureFileHeader hdr;
    capture_file_header_init(&hdr);
    hdr.entry_size = 100;
    CHECK(!capture_file_header_valid(&hdr));
}

TEST(capture_gap, file_header_wrong_magic_middle) {
    CaptureFileHeader hdr;
    capture_file_header_init(&hdr);
    hdr.magic[4] = 'X';  // corrupt middle of magic
    CHECK(!capture_file_header_valid(&hdr));
}

// G6. set_capture(nullptr) retains the shard mapping
TEST(capture_gap, disable_preserves_capture_storage) {
    void* ring_mem = mmap(
        nullptr, sizeof(CaptureRing), PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    REQUIRE(ring_mem != MAP_FAILED);
    auto* ring = new (ring_mem) CaptureRing();
    ring->init();

    SmallLoop loop;
    loop.setup();
    REQUIRE(loop.set_capture(ring));

    loop.inject_and_dispatch(make_ev(0, IoEventType::Accept, 42));
    auto* conn = loop.find_fd(42);
    REQUIRE(conn != nullptr);
    CHECK(loop.capture_slice(*conn) != nullptr);
    CaptureSlice* saved_buf = loop.capture_slice(*conn);

    REQUIRE(loop.set_capture(nullptr));
    CHECK_EQ(loop.capture_slice(*conn), saved_buf);

    loop.inject_and_dispatch(make_ev(0, IoEventType::Accept, 43));
    auto* second = loop.find_fd(43);
    REQUIRE(second != nullptr);
    REQUIRE(loop.capture_slice(*second) != nullptr);
    CHECK_NE(loop.capture_slice(*second), saved_buf);
    CHECK(loop.capture_ring == nullptr);

    munmap(ring, sizeof(CaptureRing));
}

int main(int argc, char** argv) {
    return rut::test::run_all(argc, argv);
}
