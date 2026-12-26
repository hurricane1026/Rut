// Benchmark: Connection alloc/free cycle + memory footprint.
//
// Measures before/after SlicePool integration.
// Build:  ninja -C build bench_connection
// Run:    ./build/bench/bench_connection

#include "bench.h"
#include "rut/common/checked_arithmetic.h"
#include "rut/common/range_int.h"
#include "rut/runtime/callbacks_impl.h"
#include "rut/runtime/connection.h"
#include "rut/runtime/event_loop.h"
#include "rut/runtime/slice_pool.h"

#include <fcntl.h>
#include <sys/mman.h>
#include <unistd.h>

using namespace rut;
using namespace rut::bench;

// Minimal mock backend (just enough for EventLoop to compile).
struct NullBackend {
    static constexpr bool kAsyncIo = false;
    i32 timer_fd = -1;
    core::Expected<void, Error> init(u32, i32) { return {}; }
    void add_accept() {}
    bool add_recv(i32, u32) { return true; }
    bool add_recv_upstream(i32, u32) { return true; }
    bool add_send(i32, u32, const u8*, u32) { return true; }
    bool add_send_upstream(i32, u32, const u8*, u32) { return true; }
    bool add_connect(i32, u32, const void*, u32) { return true; }
    void cancel_accept() {}
    u32 wait(IoEvent*, u32, Connection* = nullptr, u32 = 0) { return 0; }
    void shutdown() {}
};

using NullLoop = EventLoop<NullBackend>;

// Read RSS from /proc/self/statm (Linux-specific, in pages).
static u64 rss_bytes() {
    i32 fd = open("/proc/self/statm", 0);
    if (fd < 0) return 0;
    char buf[128];
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    range_int<1, sizeof(buf)> length;
    if (!length.try_set(n)) return 0;
    length.at(buf) = '\0';
    // statm format: "size resident shared text lib data dt"
    // Skip first field (vsize), read second (resident).
    const char* cursor = buf;
    while (*cursor && *cursor != ' ') ++cursor;
    while (*cursor == ' ') ++cursor;
    u64 pages = 0;
    while (*cursor >= '0' && *cursor <= '9') {
        const auto digit = bounded_remainder<16>(byte_value(*cursor));
        if (mul_overflow(pages, 10, &pages) || add_overflow(pages, digit.to_u64(), &pages))
            return 0;
        ++cursor;
    }
    const long page_size = sysconf(_SC_PAGESIZE);
    u64 bytes;
    return page_size > 0 && !mul_overflow(pages, page_size, &bytes) ? bytes : 0;
}

int main() {
    Bench b;
    b.title("Connection alloc/free");
    b.min_iterations(500000);
    b.warmup(50000);

    out("sizeof(Connection) = ");
    out_u64(sizeof(Connection));
    out(" bytes\n");
    out("sizeof(EventLoop<NullBackend>) = ");
    out_u64(sizeof(NullLoop));
    out(" bytes\n\n");

    // mmap the EventLoop (too large for stack).
    void* mem =
        mmap(nullptr, sizeof(NullLoop), PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mem == MAP_FAILED) {
        out("mmap failed\n");
        return 1;
    }
    auto* loop = new (mem) NullLoop();
    if (!loop->init(0, -1)) {
        out("init failed\n");
        return 1;
    }

    // Benchmark: alloc + free cycle
    b.run("alloc_free_cycle", [&] {
        Connection* c = loop->alloc_conn();
        if (c) loop->free_conn(*c);
        do_not_optimize(c);
    });

    // Benchmark: alloc 1000, then free all
    b.min_iterations(10000);
    b.warmup(1000);
    b.run("alloc_1000_free_1000", [&] {
        Connection* ptrs[1000];
        for (Connection*& connection : ptrs) connection = loop->alloc_conn();
        for (Connection* connection : ptrs)
            if (connection) loop->free_conn(*connection);
        do_not_optimize(ptrs);
    });

    // Memory footprint: allocate N connections, measure RSS
    out("\n=== Memory footprint ===\n");
    u64 rss_before = rss_bytes();
    constexpr u32 kAllocCount = 10000;
    Connection* conns[kAllocCount];
    u32 alloc_count = 0;
    for (Connection*& connection : conns) {
        connection = loop->alloc_conn();
        if (connection) {
            // Touch the buffers to force page faults
            if (connection->recv_buf.write_avail() > 0) {
                connection->recv_buf.write_ptr()[0] = 0;
                connection->recv_buf.commit(1);
            }
            if (connection->send_buf.write_avail() > 0) {
                connection->send_buf.write_ptr()[0] = 0;
                connection->send_buf.commit(1);
            }
            if (!try_add_to(&alloc_count, 1u)) RUT_TRAP("connection count overflow");
        }
    }
    const u64 rss_after = rss_bytes();
    const bool decreased = rss_after < rss_before;
    u64 rss_delta = 0;
    if (sub_overflow(
            decreased ? rss_before : rss_after, decreased ? rss_after : rss_before, &rss_delta))
        RUT_TRAP("RSS delta exceeds its storage");

    out("  Allocated: ");
    out_u64(alloc_count);
    out(" connections\n");
    out("  RSS before: ");
    out_u64_comma(divide_const<1024>(rss_before));
    out(" KB\n");
    out("  RSS after:  ");
    out_u64_comma(divide_const<1024>(rss_after));
    out(" KB\n");
    out("  RSS delta:  ");
    if (decreased) out("-");
    out_u64_comma(divide_const<1024>(rss_delta));
    out(" KB\n");
    out("  Per-conn:   ");
    u64 per_conn = 0;
    if (safecpp::try_unsigned_divide(rss_delta, alloc_count, &per_conn)) {
        if (decreased) out("-");
        out_u64(per_conn);
    } else {
        out("N/A");
    }
    out(" bytes\n");

    for (Connection* connection : conns)
        if (connection) loop->free_conn(*connection);

    loop->~NullLoop();
    munmap(mem, sizeof(NullLoop));
    return 0;
}
