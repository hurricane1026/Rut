#include "rut/runtime/epoll_backend.h"
#include "rut/runtime/io_uring_backend.h"
#include "test.h"
#include "test_helpers.h"

#include <errno.h>
#include <sys/socket.h>
#include <unistd.h>

using namespace rut;

namespace {
constexpr IoL4Mask kRead = kL4Read;
constexpr IoL4Mask kWrite = kL4Write;

struct Pair {
    int fd[2] = {-1, -1};
    bool init() {
        return socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, fd) == 0;
    }
    ~Pair() {
        if (fd[0] >= 0) close(fd[0]);
        if (fd[1] >= 0) close(fd[1]);
    }
};

i64 poll_one(EpollBackend& backend, IoEvent* events) {
    return backend.wait(events, 1, nullptr, 0, 10);
}
i64 poll_one(IoUringBackend& backend, IoEvent* events) {
    return backend.wait_l4(events, 1, false);
}

template <typename Backend>
bool find_event(Backend& backend,
                IoEventType type,
                IoWatchId id,
                IoWatchGeneration generation,
                IoEvent::Result* result) {
    for (auto i = range_int<0, 200>::constant<0>();;) {
        IoEvent events[8]{};
        const i64 n = poll_one(backend, events);
        for (auto j = range_int<0, 8>::constant<0>(); j.value() < n;) {
            const IoEvent& event = events[j.index()];
            if (event.type == type && event.conn_id == id &&
                event.non_upstream_generation == generation) {
                *result = event.result;
                return true;
            }
            if (!j.try_set((j + range_constant<1>()).value())) break;
        }
        usleep(1000);
        if (!i.try_set((i + range_constant<1>()).value())) break;
    }
    return false;
}

template <typename Backend>
void exercise(rut::test::TestCase* _tc, Backend& backend) {
    Pair pair;
    REQUIRE(pair.init());
    REQUIRE_FALSE(backend.l4_arm(pair.fd[0], 1, 0, kRead));
    REQUIRE_FALSE(backend.l4_arm(pair.fd[0], 1, 1, static_cast<IoL4Mask>(0x101)));
    REQUIRE_FALSE(backend.l4_arm(pair.fd[0], 1, 1, kL4Read | kL4Write));
    REQUIRE(backend.l4_arm(pair.fd[0], 1, 0xfedcba98u, kRead));
    REQUIRE(backend.l4_arm(pair.fd[0], 2, 7, kWrite));
    IoEvent::Result result = 0;
    REQUIRE(find_event(backend, IoEventType::L4Ready, 2, 7, &result));
    CHECK(result & std::to_underlying(kWrite));
    const char byte = 'x';
    REQUIRE_EQ(write(pair.fd[1], &byte, 1), 1);
    REQUIRE(find_event(backend, IoEventType::L4Ready, 1, 0xfedcba98u, &result));
    CHECK(result & std::to_underlying(kRead));
    // Leave data pending and rearm the identical interest.
    REQUIRE(backend.l4_arm(pair.fd[0], 1, 0xfedcba99u, kRead));
    REQUIRE(find_event(backend, IoEventType::L4Ready, 1, 0xfedcba99u, &result));
    CHECK(result & std::to_underlying(kRead));
    char received = 0;
    REQUIRE_EQ(read(pair.fd[0], &received, 1), 1);
    CHECK_EQ(received, byte);
    REQUIRE_EQ(write(pair.fd[1], &byte, 1), 1);
    REQUIRE(backend.l4_arm(pair.fd[0], 5, 21, kRead));
    REQUIRE(backend.l4_arm(pair.fd[0], 6, 22, kWrite));
    bool seen_read = false;
    bool seen_write = false;
    for (auto i = range_int<0, 200>::constant<0>();;) {
        IoEvent event{};
        if (poll_one(backend, &event) == 1 && event.type == IoEventType::L4Ready) {
            if (event.conn_id == 5 && event.non_upstream_generation == 21) {
                CHECK_FALSE(seen_read);
                CHECK(event.result & std::to_underlying(kRead));
                seen_read = true;
            } else if (event.conn_id == 6 && event.non_upstream_generation == 22) {
                CHECK_FALSE(seen_write);
                CHECK(event.result & std::to_underlying(kWrite));
                seen_write = true;
            } else {
                CHECK(false);
            }
        }
        if (seen_read && seen_write) break;
        usleep(1000);
        if (!i.try_set((i + range_constant<1>()).value())) break;
    }
    REQUIRE(seen_read && seen_write);
    REQUIRE_EQ(read(pair.fd[0], &received, 1), 1);
    REQUIRE(backend.l4_arm(pair.fd[1], 3, 11, kRead));
    REQUIRE_EQ(write(pair.fd[0], &byte, 1), 1);
    REQUIRE(find_event(backend, IoEventType::L4Ready, 3, 11, &result));
    CHECK(result & std::to_underlying(kRead));
    char drain = 0;
    REQUIRE_EQ(read(pair.fd[1], &drain, 1), 1);
    REQUIRE(backend.l4_arm(pair.fd[1], 4, 12, kRead));
    REQUIRE(backend.l4_cancel(pair.fd[1], 4, 12));
    bool ready = false;
    bool cancelled = false;
    for (auto i = range_int<0, 200>::constant<0>();;) {
        IoEvent events[8]{};
        const i64 n = poll_one(backend, events);
        for (auto j = range_int<0, 8>::constant<0>(); j.value() < n;) {
            const auto& event = events[j.index()];
            if (event.conn_id == 4 && event.non_upstream_generation == 12) {
                if (event.type == IoEventType::L4Ready) {
                    CHECK_EQ(event.result, -ECANCELED);
                    ready = true;
                }
                if (event.type == IoEventType::L4Cancel) {
                    CHECK_EQ(event.result, 0);
                    cancelled = true;
                }
            }
            if (!j.try_set((j + range_constant<1>()).value())) break;
        }
        if (ready && cancelled) break;
        usleep(1000);
        if (!i.try_set((i + range_constant<1>()).value())) break;
    }
    CHECK(ready);
    CHECK(cancelled);
    REQUIRE(backend.l4_arm(pair.fd[1], 4, 13, kRead));
    REQUIRE_EQ(write(pair.fd[0], &byte, 1), 1);
    REQUIRE(find_event(backend, IoEventType::L4Ready, 4, 13, &result));
}
}  // namespace

TEST(l4_poll, epoll_socketpair) {
    EpollBackend backend;
    REQUIRE(backend.init(0, -1, 16).has_value());
    REQUIRE_FALSE(backend.l4_arm(0, 1, 1, kRead));
    REQUIRE(backend.enable_l4());
    exercise(_tc, backend);
    backend.shutdown();
}

TEST(l4_poll, epoll_capacity) {
    EpollBackend backend;
    REQUIRE(backend.init(0, -1, 16).has_value());
    REQUIRE(backend.enable_l4());
    Pair pair;
    REQUIRE(pair.init());
    struct Descriptors {
        int values[EpollBackend::kL4Slots + 1]{};
        ~Descriptors() {
            for (int fd : values) {
                if (fd > 0) close(fd);
            }
        }
    } descriptors;
    for (auto i = range_int<0, __int128_t{EpollBackend::kL4Slots} + 1>::constant<0>();;) {
        int& fd = descriptors.values[i.index()];
        fd = dup(pair.fd[0]);
        REQUIRE(fd >= 0);
        const bool armed = backend.l4_arm(fd, i.to<IoWatchId>(), 1, kRead);
        if (i.value() == EpollBackend::kL4Slots)
            CHECK_FALSE(armed);
        else
            REQUIRE(armed);
        if (!i.try_set((i + range_constant<1>()).value())) break;
    }
    REQUIRE(backend.l4_cancel(descriptors.values[0], 0, 1));
    REQUIRE(backend.l4_arm(
        descriptors.values[EpollBackend::kL4Slots], EpollBackend::kL4Slots, 2, kRead));
    backend.shutdown();
}

TEST(l4_poll, iouring_socketpair) {
    IoUringBackend backend;
    auto init_result = backend.init(0, -1, 16);
    SKIP_IF_IO_URING_UNSUPPORTED_OR_FAIL(init_result, backend, "L4 backend.init");
    REQUIRE_FALSE(backend.l4_arm(0, 1, 1, kRead));
    REQUIRE(backend.enable_l4());
    exercise(_tc, backend);
    backend.shutdown();
}

int main(int argc, char** argv) {
    return rut::test::run_all(argc, argv);
}
