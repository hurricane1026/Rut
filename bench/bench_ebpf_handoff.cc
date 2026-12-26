// Exercise permanent upstream enrollment and byte-accurate atomic ownership.
#include "rut/common/checked_arithmetic.h"
#include "rut/common/checked_index_range.h"
#include "rut/common/ebpf_bytecode.h"
#include "rut/common/ebpf_handoff_bytecode.h"
#include "rut/common/range_int.h"
#include "rut/common/types.h"
#include "rut/runtime/ebpf_handoff.h"
#include "safecpp/checked_index_range.h"

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <linux/tcp.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>  // IWYU pragma: export
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <sys/resource.h>  // IWYU pragma: export
#include <sys/socket.h>    // IWYU pragma: export
#include <sys/time.h>      // IWYU pragma: export
#include <sys/types.h>
#include <time.h>  // IWYU pragma: export
#include <unistd.h>

using namespace rut;
// Use public POSIX headers above rather than glibc-private bits/asm headers.
// include-cleaner currently attributes these public types/macros to private
// implementation headers, even when the public umbrella is included directly.
// NOLINTBEGIN(misc-include-cleaner)
namespace {
struct Connection {
    int client = -1;
    int relay = -1;
    ~Connection() {
        if (client >= 0) close(client);
        if (relay >= 0) close(relay);
    }
    bool open() {
        int const kListener = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (kListener < 0) return false;
        sockaddr_in address{};
        address.sin_family = AF_INET;
        address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        socklen_t length = sizeof(address);
        bool ok = bind(kListener, reinterpret_cast<sockaddr*>(&address), length) == 0 &&
                  listen(kListener, 1) == 0 &&
                  getsockname(kListener, reinterpret_cast<sockaddr*>(&address), &length) == 0;
        if (ok) {
            client = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
            ok = client >= 0 && connect(client, reinterpret_cast<sockaddr*>(&address), length) == 0;
        }
        if (ok) relay = accept4(kListener, nullptr, nullptr, SOCK_CLOEXEC);
        close(kListener);
        if (!ok || relay < 0) return false;
        const int kSockets[] = {client, relay};
        for (const int kFd : kSockets) {
            const timeval kTimeout{5, 0};
            const int kOne = 1;
            if (setsockopt(kFd, SOL_SOCKET, SO_RCVTIMEO, &kTimeout, sizeof(kTimeout)) != 0 ||
                setsockopt(kFd, SOL_SOCKET, SO_SNDTIMEO, &kTimeout, sizeof(kTimeout)) != 0 ||
                setsockopt(kFd, IPPROTO_TCP, TCP_NODELAY, &kOne, sizeof(kOne)) != 0)
                return false;
        }
        return true;
    }
};
bool send_all(int fd, const void* data, size_t size) {
    const auto* bytes = reinterpret_cast<const u8*>(data);
    while (size) {
        ssize_t const kN = send(fd, bytes, size, MSG_NOSIGNAL);
        if (kN < 0 && errno == EINTR) continue;
        if (kN <= 0 || !try_subtract_from(&size, kN)) return false;
        bytes += kN;
    }
    return true;
}
bool read_exact(int fd, void* data, size_t length) {
    auto* bytes = reinterpret_cast<u8*>(data);
    size_t read = 0;
    while (read < length) {
        size_t remaining = 0;
        if (sub_overflow(length, read, &remaining)) return false;
        const ssize_t kN = recv(fd, bytes + read, remaining, MSG_WAITALL);
        if (kN < 0 && errno == EINTR) continue;
        if (kN <= 0) {
            fprintf(stderr, "exact recv: %zu/%zu stopped %zd errno %d\n", read, length, kN, errno);
            return false;
        }
        if (!try_add_to(&read, kN) || read > length) return false;
    }
    return true;
}
u64 now_ns() {
    timespec now{};
    u64 seconds, result;
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0 || now.tv_nsec < 0 ||
        mul_overflow(now.tv_sec, 1'000'000'000u, &seconds) ||
        add_overflow(seconds, now.tv_nsec, &result))
        return 0;
    return result;
}
u64 cpu_ns(const rusage& usage) {
    u64 seconds, micros, nanos, result;
    if (add_overflow(usage.ru_utime.tv_sec, usage.ru_stime.tv_sec, &seconds) ||
        add_overflow(usage.ru_utime.tv_usec, usage.ru_stime.tv_usec, &micros) ||
        mul_overflow(seconds, 1'000'000'000u, &seconds) || mul_overflow(micros, 1'000u, &nanos) ||
        add_overflow(seconds, nanos, &result))
        return 0;
    return result;
}
struct ThreadMeasurement {
    u64& cpu;
    rusage before{};
    explicit ThreadMeasurement(u64& value) : cpu(value) { getrusage(RUSAGE_THREAD, &before); }
    ~ThreadMeasurement() {
        rusage after{};
        getrusage(RUSAGE_THREAD, &after);
        if (sub_overflow(cpu_ns(after), cpu_ns(before), &cpu)) cpu = 0;
    }
};
u8 payload(u32 offset) {
    return bounded_remainder<251>(
               (ModularBits{offset} * ModularBits{131u} + ModularBits{divide_const<4096u>(offset)})
                   .bits())
        .to<u8>();
}
struct Writer {
    int fd;
    u32 size;
    u32 prequeue;
    u32 delay;
    const char* header;
    bool coalesced_tail = false;
    bool ok = false;
    u32 chunk_bytes = 4096;
    u64 cpu = 0;
};
void* write_response(void* argument) {
    auto& writer = *reinterpret_cast<Writer*>(argument);
    const ThreadMeasurement kMeasurement(writer.cpu);
    u8 initial[8192];
    const size_t kHeaderSize = strlen(writer.header);
    size_t initial_size = 0;
    if (add_overflow(kHeaderSize, writer.prequeue, &initial_size) ||
        initial_size > sizeof(initial) || writer.prequeue > writer.size)
        return nullptr;
    memcpy(initial, writer.header, kHeaderSize);
    u8* const data = initial + kHeaderSize;
    checked_index_range<sizeof(initial)> prequeued;
    if (!decltype(prequeued)::try_make(writer.prequeue, &prequeued)) return nullptr;
    for (const auto slot : prequeued)
        data[slot.index()] = payload(slot.to<decltype(writer.prequeue)>());
    if (!send_all(writer.fd, initial, initial_size)) return nullptr;
    if (writer.delay) usleep(writer.delay);
    constexpr char kSuccessor[] = "next-response-1234";
    u8 block[65536 + sizeof(kSuccessor) - 1];
    for (auto offset = range_int{writer.prequeue}; offset < writer.size;) {
        const auto left = range_int{writer.size} - offset;
        const auto count = left.min(range_int{writer.chunk_bytes});
        checked_index_range<65536> slots;
        if (count == 0 || !decltype(slots)::try_make(count.value(), &slots)) return nullptr;
        for (const auto slot : slots) {
            slot.at(block) = payload(offset.to<unsigned>());
            if (!offset.try_set((offset + range_constant<1>()).value())) return nullptr;
        }
        auto send_size = slots.size().index();
        if (writer.coalesced_tail && offset == writer.size) {
            memcpy(block + slots.size().index(), kSuccessor, sizeof(kSuccessor) - 1);
            if (!try_add_to(&send_size, sizeof(kSuccessor) - 1)) return nullptr;
        }
        if (!send_all(writer.fd, block, send_size)) return nullptr;
    }
    if ((!writer.coalesced_tail || writer.prequeue == writer.size) &&
        !send_all(writer.fd, kSuccessor, sizeof(kSuccessor) - 1))
        return nullptr;
    writer.ok = shutdown(writer.fd, SHUT_WR) == 0;
    return nullptr;
}
struct Reader {
    int fd;
    u32 size;
    u32 delay;
    const char* header;
    bool ok = false;
    u32 chunk_bytes = 4096;
    u64 cpu = 0;
};
void* read_response(void* argument) {
    auto& reader = *reinterpret_cast<Reader*>(argument);
    const ThreadMeasurement kMeasurement(reader.cpu);
    if (reader.delay) usleep(reader.delay);
    u8 block[65536];
    const size_t kHeaderSize = strlen(reader.header);
    if (kHeaderSize > sizeof(block) || !read_exact(reader.fd, block, kHeaderSize) ||
        memcmp(block, reader.header, kHeaderSize) != 0)
        return nullptr;
    for (range_int<0, __int128_t{UINT32_MAX} + 1> offset; offset < reader.size;) {
        const auto left = range_int{reader.size} - offset;
        const auto count = left.min(range_int{reader.chunk_bytes});
        checked_index_range<sizeof(block)> capacity;
        if (count == 0 || !decltype(capacity)::try_make(count.value(), &capacity)) return nullptr;
        const ssize_t kReceived = recv(reader.fd, block, capacity.size().index(), 0);
        if (kReceived < 0 && errno == EINTR) continue;
        decltype(capacity) received;
        if (kReceived <= 0 || !decltype(received)::try_make(kReceived, &received) ||
            received.size().value() > capacity.size().value())
            return nullptr;
        for (const auto slot : received) {
            if (slot.at(block) != payload(offset.to<unsigned>())) {
                fprintf(stderr, "response mismatch at %u\n", offset.to<unsigned>());
                return nullptr;
            }
            if (!offset.try_set((offset + range_constant<1>()).value())) return nullptr;
        }
    }
    reader.ok = true;
    return nullptr;
}
bool number(const char* text, u32& out) {
    if (!*text) return false;
    out = 0;
    for (; *text; ++text) {
        if (*text < '0' || *text > '9' || mul_overflow(out, 10u, &out) ||
            !try_add_to(&out, bounded_remainder<16>(byte_value(*text)).value()))
            return false;
    }
    return true;
}
bool load_export(const char* prefix, const char* suffix, void* out, size_t size) {
    char path[4096];
    const int kLength = snprintf(path, sizeof(path), "%s.%s", prefix, suffix);
    if (kLength < 0 || kLength >= range_constant<sizeof(path)>().value()) return false;
    const int kFd = open(path, O_RDONLY | O_CLOEXEC);
    if (kFd < 0) return false;
    auto* cursor = reinterpret_cast<u8*>(out);
    bool ok = true;
    while (size) {
        const ssize_t kN = read(kFd, cursor, size);
        if (kN < 0 && errno == EINTR) continue;
        if (kN <= 0 || !try_subtract_from(&size, kN)) {
            ok = false;
            break;
        }
        cursor += kN;
    }
    char extra = 0;
    ssize_t n;
    do {
        n = read(kFd, &extra, 1);
    } while (n < 0 && errno == EINTR);
    ok = ok && n == 0;
    close(kFd);
    return ok;
}
bool control_selftest(EbpfHandoffKernel& kernel) {
    constexpr u64 kCookie = ~u64{1};
    ebpf::HandoffState state{};
    state.control = 17;
    if (!EbpfHandoffKernel::update(kernel.fds[EbpfHandoffKernel::State], &kCookie, &state))
        return false;
    const u64 kDesired = (u64{ebpf::kHandoffOwned | 4096u} << 32u) | 17u;
    if (kernel.run_command({kCookie, 16, kDesired}) != EbpfHandoffKernel::Result::Retry ||
        !kernel.inspect(kCookie, state) || state.control != 17)
        return false;
    if (kernel.run_command({kCookie, 17, kDesired}) != EbpfHandoffKernel::Result::Committed ||
        kernel.run_command({kCookie, 17, kDesired}) != EbpfHandoffKernel::Result::Retry ||
        !kernel.inspect(kCookie, state) || state.control != kDesired)
        return false;
    state.failed = 1;
    if (!EbpfHandoffKernel::update(kernel.fds[EbpfHandoffKernel::State], &kCookie, &state) ||
        kernel.run_command({kCookie, kDesired, 17}) != EbpfHandoffKernel::Result::Retry ||
        kernel.publish_limit(kCookie, 100) != EbpfHandoffKernel::Result::Retry ||
        !kernel.inspect(kCookie, state) || state.control != kDesired || state.pass_limit)
        return false;
    if (!EbpfHandoffKernel::remove(kernel.fds[EbpfHandoffKernel::State], &kCookie)) return false;
    Connection source, target;
    u64 source_cookie = 0, target_cookie = 0;
    if (!source.open() || !target.open() || !EbpfHandoffKernel::cookie(source.relay, source_cookie))
        return false;
    state = {};
    state.control = 19;
    if (!EbpfHandoffKernel::update(kernel.fds[EbpfHandoffKernel::State], &source_cookie, &state))
        return false;
    if (kernel.enroll(source.relay, target.relay, &source_cookie, &target_cookie) ||
        !kernel.inspect(source_cookie, state) || state.control != 19)
        return false;
    if (!EbpfHandoffKernel::remove(kernel.fds[EbpfHandoffKernel::State], &source_cookie) ||
        !kernel.enroll(source.relay, target.relay, &source_cookie, &target_cookie))
        return false;
    // A duplicate target key must not delete the existing, successful enrollment.
    if (kernel.enroll(source.relay, target.relay, &source_cookie, &target_cookie)) return false;
    return kernel.inspect(source_cookie, state) && state.control == 0 &&
           kernel.retire(source_cookie, target_cookie);
}
constexpr i64 notification_capacity(i64 ring_size) {
    const auto available = range_int{ring_size}.max(range_constant<1>()) - range_constant<1>();
    return available.divided_by<24>().value();
}
static_assert(notification_capacity(4u * 1024u) == 170u);
static_assert(notification_capacity(16u * 1024u) == 682u);
static_assert(notification_capacity(64u * 1024u) == 2730u);

bool notification_selftest(EbpfHandoffKernel& kernel) {
    // Reusing connection slots before draining old events can exhaust the ring.
    // Verify that overflow is visible in flow state, and that draining preserves
    // the old cookie/generation rather than confusing it with a reused slot.
    const auto kCapacity = notification_capacity(kernel.ring_size);
    // init(16) makes the ring one base page; 64 KiB is the largest supported
    // Linux base page size. Keep this storage bounded and heap-free.
    constexpr auto kMaxCapacity = notification_capacity(64u * 1024u);
    static u64 cookies[kMaxCapacity + 3u]{};
    i64 iterations = 0;
    if (kCapacity > kMaxCapacity || add_overflow(kCapacity, 3u, &iterations)) return false;
    for (::safecpp::range_int<0> i; i < iterations; ++i) {
        Connection source, target;
        u64 target_cookie = 0;
        decltype(ebpf::HandoffNotification::generation) generation = 0;
        if (add_overflow(i.value(), 1u, &generation)) return false;
        if (!source.open() || !target.open() ||
            !kernel.enroll(
                source.relay, target.relay, &cookies[i.index()], &target_cookie, 7, generation) ||
            kernel.commit(cookies[i.index()], 0, 1) != EbpfHandoffKernel::Result::Committed)
            return false;
        // A packet crossing the body end passes intact to userspace and emits
        // a terminal event. Receiving it proves the verdict helper has returned.
        char received[2];
        if (!send_all(source.client, "ab", 2) || !read_exact(source.relay, received, 2) ||
            memcmp(received, "ab", 2) != 0)
            return false;
        ebpf::HandoffState state{};
        if (!kernel.inspect(cookies[i.index()], state) || ebpf::handoff_budget(state.control) ||
            state.tail_body != 1 || (state.failed != 0) != (i.value() >= kCapacity))
            return false;
        if (i.value() < kCapacity && (!send_all(source.client, "c", 1) ||
                                      !read_exact(source.relay, received, 1) || received[0] != 'c'))
            return false;
        if (!kernel.retire(cookies[i.index()], target_cookie)) return false;
    }
    ebpf::HandoffNotification event{};
    for (::safecpp::range_int<0> i; i < kCapacity; ++i) {
        decltype(ebpf::HandoffNotification::generation) generation = 0;
        if (add_overflow(i.value(), 1u, &generation) || !kernel.next_notification(event) ||
            event.source_cookie != cookies[i.index()] || event.connection_id != 7 ||
            event.generation != generation)
            return false;
    }
    if (kernel.next_notification(event)) return false;
    // Redirect failure must also wake the consumer, once, with its flow identity.
    Connection source, target;
    u64 source_cookie = 0, target_cookie = 0;
    if (!source.open() || !target.open() ||
        !kernel.enroll(source.relay, target.relay, &source_cookie, &target_cookie, 7, 999) ||
        kernel.commit(source_cookie, 0, 1) != EbpfHandoffKernel::Result::Committed ||
        !EbpfHandoffKernel::remove(kernel.fds[EbpfHandoffKernel::Target], &target_cookie) ||
        !send_all(source.client, "a", 1))
        return false;
    pollfd ready{kernel.fds[EbpfHandoffKernel::Ring], POLLIN, 0};
    if (poll(&ready, 1, 5000) <= 0 || !kernel.next_notification(event) ||
        event.source_cookie != source_cookie || event.connection_id != 7 || event.generation != 999)
        return false;
    ebpf::HandoffState state{};
    if (!kernel.inspect(source_cookie, state) || !state.failed || kernel.next_notification(event))
        return false;
    return kernel.retire(source_cookie, target_cookie) &&
           kernel.retire(source_cookie, target_cookie);
}
}  // namespace
int main(int argc, char** argv) {
    const char* mode = argc > 1 ? argv[1] : "";
    u32 size = 1048576, prequeue = 4096, delay = 10000, slow = 100000, chunk = 4096;
    bool packet = false, coalesced_tail = false, selftest = false, notifications = false;
    const char* export_prefix = nullptr;
    const bool kSplice = !strcmp(mode, "splice");
    bool valid =
        !strcmp(mode, "off") || !strcmp(mode, "auto") || !strcmp(mode, "required") || kSplice;
    for (char **arg = argv + 2, **end = argv + argc; valid && arg != end; ++arg) {
        if (!strcmp(*arg, "--handoff-prefix") && !export_prefix && arg + 1 != end) {
            export_prefix = *++arg;
            continue;
        }
        if (!strcmp(*arg, "--packet-verdict") && !packet) {
            packet = true;
            continue;
        }
        if (!strcmp(*arg, "--coalesced-tail") && !coalesced_tail) {
            coalesced_tail = true;
            continue;
        }
        if (!strcmp(*arg, "--control-selftest") && !selftest) {
            selftest = true;
            continue;
        }
        if (!strcmp(*arg, "--notification-selftest") && !notifications) {
            notifications = true;
            continue;
        }
        u32* value = nullptr;
        if (!strcmp(*arg, "--size")) value = &size;
        if (!strcmp(*arg, "--prequeue")) value = &prequeue;
        if (!strcmp(*arg, "--delay-us")) value = &delay;
        if (!strcmp(*arg, "--slow-reader-us")) value = &slow;
        if (!strcmp(*arg, "--chunk-bytes")) value = &chunk;
        if (!value) {
            valid = false;
            break;
        }
        ++arg;
        if (arg == end || !number(*arg, *value)) {
            valid = false;
            break;
        }
    }
    if (!valid || !size || size > ebpf::kHandoffBudgetMask || prequeue > 4096 || prequeue > size ||
        delay > 1000000 || slow > 1000000 || (notifications && (!packet || selftest)) ||
        (export_prefix && (!packet || !strcmp(mode, "off") || kSplice)) ||
        (kSplice && (selftest || notifications)) ||
        (chunk != 4096 && chunk != 16384 && chunk != 65536)) {
        fprintf(
            stderr,
            "usage: bench_ebpf_handoff off|auto|required|splice [--size N] [--prequeue 0..4096] "
            "[--delay-us N] [--slow-reader-us N] [--packet-verdict] [--coalesced-tail] "
            "[--control-selftest] [--notification-selftest] [--handoff-prefix PREFIX] "
            "[--chunk-bytes 4096|16384|65536]\n");
        return 2;
    }
    EbpfHandoffKernel kernel;
    const char* stage = nullptr;
    int unavailable = 0;
    bool available = strcmp(mode, "off") != 0 && !kSplice;
    ebpf::HandoffCode emitted{};
    if (export_prefix) {
        ebpf::emit_packet_handoff_bytecode(emitted);
        if (!load_export(export_prefix,
                         "packet-verdict.bpf",
                         emitted.verdict,
                         ::rut::range_int{emitted.verdict_count}
                             .scaled_by<sizeof(ebpf::Instruction)>()
                             .to_u64()) ||
            !load_export(export_prefix,
                         "handoff-commit.bpf",
                         emitted.commit,
                         ::rut::range_int{emitted.commit_count}
                             .scaled_by<sizeof(ebpf::Instruction)>()
                             .to_u64())) {
            fprintf(stderr, "invalid handoff export files\n");
            return 2;
        }
    }
    if (available) {
        stage = kernel.init(16, packet, export_prefix ? &emitted : nullptr);
        if (stage) {
            unavailable = errno;
            fprintf(
                stderr, "eBPF handoff %s: %s\n%s\n", stage, strerror(unavailable), kernel.verifier);
            kernel.destroy();
            if (!strcmp(mode, "required")) {
                printf("{\"available\":false,\"stage\":\"%s\",\"errno\":%d}\n", stage, unavailable);
                return 1;
            }
            available = false;
        }
    }
    if (selftest || notifications) {
        const bool kPassed =
            available && (notifications ? notification_selftest(kernel) : control_selftest(kernel));
        printf("{\"available\":%s,\"%s\":%s}\n",
               available ? "true" : "false",
               notifications ? "notification_selftest" : "control_selftest",
               kPassed ? "true" : "false");
        kernel.destroy();
        return available && !kPassed ? 1 : 0;
    }
    Connection source, target;
    if (!source.open() || !target.open()) return 2;
    rusage before{};
    getrusage(RUSAGE_SELF, &before);
    const u64 kStarted = now_ns();
    u64 relay_cpu = 0;
    rusage relay_before{};
    getrusage(RUSAGE_THREAD, &relay_before);
    struct Pipe {
        int fds[2] = {-1, -1};
        ~Pipe() {
            for (const int kFd : fds)
                if (kFd >= 0) close(kFd);
        }
    } pipe;
    if (kSplice && pipe2(pipe.fds, O_CLOEXEC) != 0) return 2;
    u64 source_cookie = 0, target_cookie = 0;
    if (available &&
        !kernel.enroll(source.relay, target.relay, &source_cookie, &target_cookie, 7, 19)) {
        perror("enroll");
        kernel.destroy();
        return 2;
    }
    const u64 kSetupDone = now_ns();
    char original[128], rewritten[128];
    snprintf(original,
             sizeof(original),
             "HTTP/1.1 200 OK\r\nContent-Length: %u\r\nX-Test: old\r\n\r\n",
             size);
    snprintf(rewritten,
             sizeof(rewritten),
             "HTTP/1.1 200 OK\r\nContent-Length: %u\r\nX-Test: rewritten\r\n\r\n",
             size);
    range_int<0, sizeof(original)> header_size;
    if (!header_size.try_set(strlen(original))) return 2;
    const u32 kHeaderSize = header_size.to<u32>();
    Writer writer{source.client, size, prequeue, delay, original, coalesced_tail};
    Reader reader{target.client, size, slow, rewritten};
    writer.chunk_bytes = reader.chunk_bytes = chunk;
    tcp_info initial_tcp{};
    static_assert(offsetof(tcp_info, tcpi_bytes_acked) == 120);
    socklen_t initial_tcp_length = sizeof(initial_tcp);
    if (getsockopt(target.relay, IPPROTO_TCP, TCP_INFO, &initial_tcp, &initial_tcp_length) != 0)
        return 2;
    u64 output_start = 0;
    if (!EbpfHandoffKernel::output_progress(target.relay, output_start)) return 2;
    pthread_t writer_thread{}, reader_thread{};
    if (pthread_create(&writer_thread, nullptr, write_response, &writer) != 0 ||
        pthread_create(&reader_thread, nullptr, read_response, &reader) != 0)
        return 2;
    char buffer[65536];
    bool ok =
        read_exact(source.relay, buffer, kHeaderSize) && memcmp(buffer, original, kHeaderSize) == 0;
    if (ok && available && !packet) {
        u64 limit = 0;
        ok = !add_overflow(kHeaderSize, size, &limit) &&
             kernel.publish_limit(source_cookie, limit) == EbpfHandoffKernel::Result::Committed;
    }
    ok = ok && send_all(target.relay, rewritten, strlen(rewritten));
    const u64 kHeaderDone = now_ns();
    u64 control_ns = 0;
    u32 copied = 0, redirected = 0, spliced = 0, retries = 0;
    bool committed = false;
    const auto time_expired = [kStarted] {
        u64 age = 0;
        return sub_overflow(now_ns(), kStarted, &age) || age > 5000000000ull;
    };
    while (ok && copied < size) {
        decltype(size) left = 0;
        if (sub_overflow(size, copied, &left)) {
            ok = false;
            break;
        }
        if (available) {
            u64 consumed = 0;
            if (add_overflow(kHeaderSize, copied, &consumed)) {
                ok = false;
                break;
            }
            const u64 kControlStart = now_ns();
            const auto kResult = kernel.commit(source_cookie, consumed, left);
            u64 elapsed = 0;
            if (sub_overflow(now_ns(), kControlStart, &elapsed) ||
                !try_add_to(&control_ns, elapsed)) {
                ok = false;
                break;
            }
            if (kResult == EbpfHandoffKernel::Result::Error) {
                perror("commit");
                ok = false;
                break;
            }
            if (kResult == EbpfHandoffKernel::Result::Committed) {
                committed = true;
                redirected = left;
                break;
            }
            if (!try_add_to(&retries, 1u)) {
                ok = false;
                break;
            }
        }
        if (kSplice) {
            const ssize_t kN =
                splice(source.relay, nullptr, pipe.fds[1], nullptr, left, SPLICE_F_MOVE);
            if (kN < 0 && errno == EINTR) continue;
            if (kN <= 0) {
                ok = false;
                break;
            }
            range_int<0, kI64ExclusiveEnd> pending;
            if (!pending.try_set(kN)) {
                ok = false;
                break;
            }
            for (; pending > 0;) {
                const ssize_t kSent = splice(
                    pipe.fds[0], nullptr, target.relay, nullptr, pending.to_u64(), SPLICE_F_MOVE);
                if (kSent < 0 && errno == EINTR) continue;
                if (kSent <= 0) {
                    ok = false;
                    break;
                }
                u32 sent;
                range_int<1, kI64ExclusiveEnd> sent_amount;
                decltype(size) remaining = 0;
                if (!sent_amount.try_set(kSent) || kSent > pending ||
                    !range_int(i64{kSent}).to(&sent) || sub_overflow(size, copied, &remaining) ||
                    sent > remaining || !pending.try_set((pending - sent_amount).value()) ||
                    !try_add_to(&copied, sent) || !try_add_to(&spliced, sent)) {
                    ok = false;
                    break;
                }
            }
            continue;
        }
        const ssize_t kN =
            recv(source.relay, buffer, left < chunk ? left : chunk, available ? MSG_DONTWAIT : 0);
        if (kN < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
            if (time_expired()) {
                ok = false;
                break;
            }
            usleep(100);
            continue;
        }
        u32 received;
        if (kN <= 0 || !range_int(i64{kN}).to(&received) || received > left ||
            !send_all(target.relay, buffer, received) || !try_add_to(&copied, received)) {
            ok = false;
            break;
        }
    }
    ebpf::HandoffState state{};
    const u64 kCopyDone = now_ns();
    if (ok && committed && packet) {
        ebpf::HandoffNotification notification{};
        pollfd ready{kernel.fds[EbpfHandoffKernel::Ring], POLLIN, 0};
        while (!kernel.next_notification(notification)) {
            const int kResult = poll(&ready, 1, 100);
            if ((kResult < 0 && errno != EINTR) || time_expired()) {
                ok = false;
                break;
            }
        }
        if (ok && (notification.source_cookie != source_cookie || notification.connection_id != 7 ||
                   notification.generation != 19))
            ok = false;
    }
    while (ok && committed) {
        if (!kernel.inspect(source_cookie, state) || state.failed) {
            ok = false;
            break;
        }
        if (!ebpf::handoff_budget(state.control)) break;
        if (packet) {
            ok = false;  // terminal notification must correspond to a terminal verdict
            break;
        }
        if (time_expired()) {
            ok = false;
            break;
        }
        usleep(100);
    }
    const u64 kRedirectDone = now_ns();
    u64 barrier_ns = 0;
    u32 barrier_checks = 0;
    if (ok && committed && packet && state.tail_body) {
        const u64 kBarrierStart = now_ns();
        u64 prefix = output_start;
        i64 redirected_prefix = 0;
        ok = !sub_overflow(size, state.tail_body, &redirected_prefix) && redirected_prefix >= 0 &&
             try_add_to(&prefix, strlen(rewritten)) && try_add_to(&prefix, redirected_prefix);
        while (ok) {
            u64 progress = 0;
            if (!try_add_to(&barrier_checks, 1u) ||
                !EbpfHandoffKernel::output_progress(target.relay, progress)) {
                ok = false;
                break;
            }
            if (progress >= prefix) break;
            if (time_expired()) {
                ok = false;
                break;
            }
            usleep(100);
        }
        if (sub_overflow(now_ns(), kBarrierStart, &barrier_ns)) ok = false;
        for (auto left = range_int{state.tail_body}; ok && left != 0;) {
            const unsigned kCount = left < sizeof(buffer) ? left.to<unsigned>() : sizeof(buffer);
            if (!read_exact(source.relay, buffer, kCount) ||
                !send_all(target.relay, buffer, kCount) || !try_add_to(&copied, kCount) ||
                !try_subtract_from(&redirected, kCount) ||
                !left.try_set((left - range_int{kCount}).value())) {
                ok = false;
                break;
            }
        }
    }
    const u64 kTailDone = now_ns();
    // A zero budget does not prove TX-backlog drain. The peer reader provides
    // the completion barrier in this probe; the runtime needs a separate proof.
    if (!ok) {
        ebpf::HandoffState failed_state{};
        if (available && kernel.inspect(source_cookie, failed_state))
            fprintf(stderr,
                    "failed state: control=%" PRIu64 " frame=%u failed=%u copied=%u\n",
                    failed_state.control,
                    failed_state.frame,
                    failed_state.failed,
                    copied);
        shutdown(source.client, SHUT_RDWR);
        shutdown(source.relay, SHUT_RDWR);
        shutdown(target.relay, SHUT_RDWR);
        shutdown(target.client, SHUT_RDWR);
    }
    pthread_join(writer_thread, nullptr);
    pthread_join(reader_thread, nullptr);
    const u64 kPeerDone = now_ns();
    constexpr char kSuccessor[] = "next-response-1234";
    char successor[sizeof(kSuccessor)]{};
    const bool kTailOk = ok && read_exact(source.relay, successor, sizeof(kSuccessor) - 1) &&
                         memcmp(successor, kSuccessor, sizeof(kSuccessor) - 1) == 0;
    char extra;
    const bool kBoundaryOk = kTailOk &&
                             recv(target.client, &extra, 1, MSG_PEEK | MSG_DONTWAIT) < 0 &&
                             (errno == EAGAIN || errno == EWOULDBLOCK);
    const bool kEofOk = kBoundaryOk && recv(source.relay, &extra, 1, 0) == 0 &&
                        shutdown(target.relay, SHUT_WR) == 0 &&
                        recv(target.client, &extra, 1, 0) == 0;
    bool retired = true;
    if (available) retired = kernel.retire(source_cookie, target_cookie);
    const u64 kFinished = now_ns();
    rusage after{};
    getrusage(RUSAGE_SELF, &after);
    rusage relay_after{};
    getrusage(RUSAGE_THREAD, &relay_after);
    decltype(copied) copied_body = 0;
    u64 elapsed = 0, cpu = 0, setup_ns = 0, header_ns = 0, copy_ns = 0, redirect_ns = 0,
        tail_ns = 0, peer_ns = 0, retire_ns = 0;
    const bool timestamps_ok =
        !sub_overflow(kFinished, kStarted, &elapsed) &&
        !sub_overflow(cpu_ns(after), cpu_ns(before), &cpu) &&
        !sub_overflow(cpu_ns(relay_after), cpu_ns(relay_before), &relay_cpu) &&
        !sub_overflow(kSetupDone, kStarted, &setup_ns) &&
        !sub_overflow(kHeaderDone, kSetupDone, &header_ns) &&
        !sub_overflow(kCopyDone, kHeaderDone, &copy_ns) &&
        !sub_overflow(kRedirectDone, kCopyDone, &redirect_ns) &&
        !sub_overflow(kTailDone, kRedirectDone, &tail_ns) &&
        !sub_overflow(kPeerDone, kTailDone, &peer_ns) &&
        !sub_overflow(kFinished, kPeerDone, &retire_ns);
    const bool kPassed = !sub_overflow(copied, spliced, &copied_body) && timestamps_ok && ok &&
                         writer.ok && reader.ok && kBoundaryOk && kEofOk && retired;
    kernel.destroy();
    printf(
        "{\"requested_mode\":\"%s\",\"available\":%s,\"backend\":\"%s\",\"transfer_ok\":%s,\"body_"
        "bytes\":%u,"
        "\"copied_body_bytes\":%u,\"redirected_body_bytes\":%u,\"spliced_body_bytes\":%u,"
        "\"successor_userspace_bytes\":%zu,"
        "\"half_close_ok\":%s,\"retired\":%s,\"commit_retries\":%u,\"unavailable_errno\":%d,"
        "\"elapsed_ns\":%" PRIu64 ",\"cpu_ns\":%" PRIu64
        ",\"packet_verdict\":%s,\"tail_body_bytes\":%u,"
        "\"chunk_bytes\":%u,\"relay_cpu_ns\":%" PRIu64 ",\"writer_cpu_ns\":%" PRIu64
        ",\"reader_cpu_ns\":%" PRIu64
        ","
        "\"setup_ns\":%" PRIu64 ",\"header_ns\":%" PRIu64 ",\"copy_or_handoff_ns\":%" PRIu64
        ",\"control_ns\":%" PRIu64
        ","
        "\"redirect_wait_ns\":%" PRIu64 ",\"tail_ns\":%" PRIu64 ",\"barrier_ns\":%" PRIu64
        ",\"barrier_checks\":%u,"
        "\"peer_join_ns\":%" PRIu64 ",\"retire_ns\":%" PRIu64 "}\n",
        mode,
        available ? "true" : "false",
        committed ? "sockhash" : (kSplice ? "splice" : "copy"),
        kPassed ? "true" : "false",
        size,
        copied_body,
        redirected,
        spliced,
        kTailOk ? sizeof(kSuccessor) - 1 : 0,
        kEofOk ? "true" : "false",
        retired ? "true" : "false",
        retries,
        unavailable,
        elapsed,
        cpu,
        packet ? "true" : "false",
        state.tail_body,
        chunk,
        relay_cpu,
        writer.cpu,
        reader.cpu,
        setup_ns,
        header_ns,
        copy_ns,
        control_ns,
        redirect_ns,
        tail_ns,
        barrier_ns,
        barrier_checks,
        peer_ns,
        retire_ns);
    return kPassed ? 0 : 1;
}
// NOLINTEND(misc-include-cleaner)
