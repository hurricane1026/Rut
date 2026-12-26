// Isolated Linux capability experiment. No Rut compiler/runtime integration.
// Emits a bounded eBPF program directly; no ELF loader, libbpf, or LLVM linkage.
#include "rut/common/checked_arithmetic.h"
#include "rut/common/checked_index_range.h"
#include "rut/common/ebpf_bytecode.h"
#include "rut/common/range_int.h"
#include "safecpp/checked_index_range.h"

#include <errno.h>
#include <fcntl.h>
#include <linux/bpf.h>
#include <linux/tls.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <unistd.h>

namespace {
using namespace rut;
static_assert(sizeof(bpf_insn) == 8);
struct Resources {
    int fds[4] = {-1, -1, -1, -1};
    bool inserted[2] = {false, false};
    ~Resources() {
        for (int fd : fds)
            if (fd >= 0) close(fd);
    }
};
struct Connection {
    int client = -1;
    int relay = -1;
    ~Connection() {
        if (client >= 0) close(client);
        if (relay >= 0) close(relay);
    }
    bool open() {
        int listener = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (listener < 0) return false;
        sockaddr_in address{};
        address.sin_family = AF_INET;
        address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        socklen_t length = sizeof(address);
        bool ok = bind(listener, reinterpret_cast<sockaddr*>(&address), length) == 0 &&
                  listen(listener, 1) == 0 &&
                  getsockname(listener, reinterpret_cast<sockaddr*>(&address), &length) == 0;
        if (ok) {
            client = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
            ok = client >= 0 && connect(client, reinterpret_cast<sockaddr*>(&address), length) == 0;
        }
        if (ok) relay = accept4(listener, nullptr, nullptr, SOCK_CLOEXEC);
        close(listener);
        if (!ok || relay < 0) return false;
        const int kSockets[] = {client, relay};
        for (int fd : kSockets) {
            const timeval kTimeout{5, 0};
            const int kOne = 1;
            if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &kTimeout, sizeof(kTimeout)) != 0 ||
                setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &kTimeout, sizeof(kTimeout)) != 0 ||
                setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &kOne, sizeof(kOne)) != 0)
                return false;
        }
        return true;
    }
};
int bpf_call(int command, union bpf_attr& attr) {
    int result;
    if (!range_int(i64{syscall(SYS_bpf, command, &attr, sizeof(attr))}).to(&result)) {
        errno = EOVERFLOW;
        return -1;
    }
    return result;
}
bpf_insn insn(uint8_t code, uint8_t dst, uint8_t src, int16_t offset, int32_t value) {
    bpf_insn result{};
    result.code = code;
    result.dst_reg = dst;
    result.src_reg = src;
    result.off = offset;
    result.imm = value;
    return result;
}
char verifier[16384];
int load(bpf_insn* program, unsigned count, bpf_attach_type attach) {
    const char kLicense[] = "GPL";
    union bpf_attr attr{};
    attr.prog_type = BPF_PROG_TYPE_SK_SKB;
    attr.expected_attach_type = attach;
    attr.insn_cnt = count;
    attr.insns = reinterpret_cast<uintptr_t>(program);
    attr.license = reinterpret_cast<uintptr_t>(kLicense);
    attr.log_buf = reinterpret_cast<uintptr_t>(verifier);
    attr.log_size = sizeof(verifier);
    attr.log_level = 1;
    return bpf_call(BPF_PROG_LOAD, attr);
}
bool attach(int map, int program, bpf_attach_type type) {
    union bpf_attr attr{};
    attr.target_fd = map;
    attr.attach_bpf_fd = program;
    attr.attach_type = type;
    return bpf_call(BPF_PROG_ATTACH, attr) == 0;
}
using SockmapKey = uint32_t;  // RUT_32BIT: ABI BPF_MAP_TYPE_SOCKMAP keys.
bool insert(int map, SockmapKey key, int socket_fd) {
    uint32_t value;
    if (!range_int(socket_fd).to(&value)) {
        errno = EBADF;
        return false;
    }
    union bpf_attr attr{};
    attr.map_fd = map;
    attr.key = reinterpret_cast<uintptr_t>(&key);
    attr.value = reinterpret_cast<uintptr_t>(&value);
    return bpf_call(BPF_MAP_UPDATE_ELEM, attr) == 0;
}
void templates(bpf_insn (&parser)[2], bpf_insn (&verdict)[10]) {
    parser[0] = insn(0x61, 0, 1, offsetof(__sk_buff, len), 0);
    parser[1] = insn(0x95, 0, 0, 0, 0);
    const bpf_insn kInstructions[] = {insn(0x61, 3, 1, offsetof(__sk_buff, local_port), 0),
                                      insn(0x15, 3, 0, 2, 0),
                                      insn(0xb7, 3, 0, 0, 0),
                                      insn(0x05, 0, 0, 1, 0),
                                      insn(0xb7, 3, 0, 0, 1),
                                      insn(0x18, 2, BPF_PSEUDO_MAP_FD, 0, 0),
                                      insn(0, 0, 0, 0, 0),
                                      insn(0xb7, 4, 0, 0, 0),
                                      insn(0x85, 0, 0, 0, BPF_FUNC_sk_redirect_map),
                                      insn(0x95, 0, 0, 0, 0)};
    memcpy(verdict, kInstructions, sizeof(verdict));
}
void body_templates(bpf_insn (&parser)[22], bpf_insn (&verdict)[31]) {
    static_assert(sizeof(bpf_insn) == sizeof(rut::ebpf::Instruction));
    static_assert(offsetof(__sk_buff, local_port) == rut::ebpf::kLocalPortOffset);
    static_assert(BPF_FUNC_map_lookup_elem == rut::ebpf::kMapLookupHelper);
    static_assert(BPF_FUNC_sk_redirect_map == rut::ebpf::kSocketRedirectHelper);
    rut::ebpf::BodyBytecode bytecode{};
    rut::ebpf::emit_body_bytecode(bytecode);
    memcpy(parser, bytecode.parser, sizeof(parser));
    memcpy(verdict, bytecode.verdict, sizeof(verdict));
}
bool artifact(const char* prefix, const char* suffix, void* bytes, size_t size, bool writing) {
    char path[4096];
    int length = snprintf(path, sizeof(path), "%s.%s.bpf", prefix, suffix);
    if (length < 0 || length >= range_constant<sizeof(path)>().value()) {
        errno = ENAMETOOLONG;
        return false;
    }
    int fd =
        open(path, writing ? O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC : O_RDONLY | O_CLOEXEC, 0600);
    if (fd < 0) return false;
    auto* data = reinterpret_cast<u8*>(bytes);
    while (size != 0) {
        const ssize_t n = writing ? write(fd, data, size) : read(fd, data, size);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0 || !try_subtract_from(&size, n)) {
            close(fd);
            errno = EINVAL;
            return false;
        }
        data += n;
    }
    char extra;
    const bool kOk = writing || read(fd, &extra, 1) == 0;
    int result = close(fd);
    if (!kOk) errno = EINVAL;
    return kOk && result == 0;
}
const char* setup(Resources& resources,
                  int front,
                  int upstream,
                  bool inject_failure,
                  const char* prefix,
                  bool bounded) {
    bpf_insn parser[2], verdict[10], body_parser[22], body_verdict[31];
    templates(parser, verdict);
    body_templates(body_parser, body_verdict);
    bpf_insn* selected_parser = bounded ? body_parser : parser;
    bpf_insn* selected_verdict = bounded ? body_verdict : verdict;
    unsigned parser_count = bounded ? 22 : 2;
    unsigned verdict_count = bounded ? 31 : 10;
    if (prefix && (!artifact(prefix,
                             bounded ? "body-parser" : "parser",
                             selected_parser,
                             ::rut::range_int{parser_count}.scaled_by<sizeof(bpf_insn)>().to_u64(),
                             false) ||
                   !artifact(prefix,
                             bounded ? "body-verdict" : "verdict",
                             selected_verdict,
                             ::rut::range_int{verdict_count}.scaled_by<sizeof(bpf_insn)>().to_u64(),
                             false)))
        return "artifact_read";
    // The prototype accepts only the fixed tunnel or fixed-budget templates.
    bpf_insn expected_parser[2], expected_verdict[10], expected_body_parser[22],
        expected_body_verdict[31];
    templates(expected_parser, expected_verdict);
    body_templates(expected_body_parser, expected_body_verdict);
    if (memcmp(selected_parser,
               bounded ? expected_body_parser : expected_parser,
               ::rut::range_int{parser_count}.scaled_by<sizeof(bpf_insn)>().to_u64()) != 0 ||
        memcmp(selected_verdict,
               bounded ? expected_body_verdict : expected_verdict,
               ::rut::range_int{verdict_count}.scaled_by<sizeof(bpf_insn)>().to_u64()) != 0) {
        errno = EINVAL;
        return "artifact_validate";
    }
    union bpf_attr attr{};
    attr.map_type = BPF_MAP_TYPE_SOCKMAP;
    attr.key_size = attr.value_size = sizeof(uint32_t);
    attr.max_entries = 2;
    resources.fds[0] = bpf_call(BPF_MAP_CREATE, attr);
    if (resources.fds[0] < 0) return "map_create";
    sockaddr_in address{};
    socklen_t length = sizeof(address);
    if (getsockname(front, reinterpret_cast<sockaddr*>(&address), &length) != 0)
        return "getsockname";
    if (bounded) {
        attr = {};
        attr.map_type = BPF_MAP_TYPE_ARRAY;
        attr.key_size = attr.value_size = sizeof(uint32_t);
        attr.max_entries = 2;
        resources.fds[3] = bpf_call(BPF_MAP_CREATE, attr);
        if (resources.fds[3] < 0) return "budget_map_create";
        for (auto index : checked_index_range<2>::constant<2>()) {
            const auto key = index.to<SockmapKey>();
            const uint32_t kValue = 1048576;
            attr = {};
            attr.map_fd = resources.fds[3];
            attr.key = reinterpret_cast<uintptr_t>(&key);
            attr.value = reinterpret_cast<uintptr_t>(&kValue);
            if (bpf_call(BPF_MAP_UPDATE_ELEM, attr) != 0) return "budget_init";
        }
        body_parser[3].imm = body_verdict[3].imm = ntohs(address.sin_port);
        body_parser[6].imm = body_verdict[6].imm = resources.fds[3];
        body_verdict[22].imm = resources.fds[0];
    } else {
        verdict[1].imm = ntohs(address.sin_port);
        verdict[5].imm = resources.fds[0];
    }
    resources.fds[1] = load(selected_parser, parser_count, BPF_SK_SKB_STREAM_PARSER);
    if (resources.fds[1] < 0) return "parser_load";
    resources.fds[2] = load(selected_verdict, verdict_count, BPF_SK_SKB_STREAM_VERDICT);
    if (resources.fds[2] < 0) return "verdict_load";
    if (!attach(resources.fds[0], resources.fds[1], BPF_SK_SKB_STREAM_PARSER))
        return "parser_attach";
    if (!attach(resources.fds[0], resources.fds[2], BPF_SK_SKB_STREAM_VERDICT))
        return "verdict_attach";
    // A consumed header and residual body can share an skb. Do not activate this
    // prototype on a nonempty receive queue; the regression fixture stalls otherwise.
    // This snapshot is not an atomic handoff guarantee against concurrent arrivals.
    int queued = 0;
    if (ioctl(front, FIONREAD, &queued) != 0) return "queue_probe";
    if (queued != 0) {
        errno = EAGAIN;
        return "prequeued_body";
    }
    if (!insert(resources.fds[0], 0, front)) return "front_insert";
    resources.inserted[0] = true;
    if (inject_failure) {
        errno = EIO;
        return "injected_after_front_insert";
    }
    if (!insert(resources.fds[0], 1, upstream)) return "upstream_insert";
    resources.inserted[1] = true;
    return nullptr;
}
bool send_all(int fd, const void* data, size_t size) {
    const auto* bytes = reinterpret_cast<const u8*>(data);
    while (size) {
        ssize_t n = send(fd, bytes, size, MSG_NOSIGNAL);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0 || !try_subtract_from(&size, n)) return false;
        bytes += n;
    }
    return true;
}
struct Transfer {
    int from;
    int to;
    size_t size;
    bool ok = false;
    size_t copied = 0;
};
void* copy_transfer(void* argument) {
    auto& transfer = *reinterpret_cast<Transfer*>(argument);
    char bytes[4096];
    while (transfer.copied < transfer.size) {
        size_t left = 0;
        if (sub_overflow(transfer.size, transfer.copied, &left)) return nullptr;
        ssize_t n = recv(transfer.from, bytes, left < sizeof(bytes) ? left : sizeof(bytes), 0);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0 ||
            !send_all(transfer.to, bytes, range_int(i64{n}).max(range_int<0, 1>{}).to_u64()))
            return nullptr;
        if (!try_add_to(&transfer.copied, n) || transfer.copied > transfer.size) return nullptr;
    }
    transfer.ok = true;
    return nullptr;
}
void* write_transfer(void* argument) {
    auto& transfer = *reinterpret_cast<Transfer*>(argument);
    u8 bytes[4113];
    for (::safecpp::range_int<0, __int128_t{sizeof(bytes)} + 1> i; i < sizeof(bytes); ++i)
        bytes[i.index()] = bounded_remainder<251>(remainder_const<4096>(i.to_u64())).to<u8>();
    // Send 4096-byte chunks until the remaining suffix fits in one final send.
    // The quotient fits in i64 even when size spans the full size_t domain.
    constexpr i64 kMaxChunks = __int128_t{UINT64_MAX} / 4096 + 1;
    range_int<0, kMaxChunks + 1> bulk_count;
    if (transfer.size > sizeof(bytes)) {
        size_t excess = 0;
        if (sub_overflow(transfer.size, sizeof(bytes), &excess)) return nullptr;
        const auto quotient = bounded_quotient<4096>(excess);
        if (!bulk_count.try_set(quotient.value())) return nullptr;
        if (bounded_remainder<4096>(excess) != 0 && !bulk_count.try_increment()) return nullptr;
    }
    size_t bulk_bytes = 0, tail = 0;
    if (mul_overflow(bulk_count.to_u64(), 4096u, &bulk_bytes) ||
        sub_overflow(transfer.size, bulk_bytes, &tail))
        return nullptr;
    checked_index_range<kMaxChunks> bulk;
    if (!decltype(bulk)::try_make(bulk_count.value(), &bulk)) return nullptr;
    for ([[maybe_unused]] const auto chunk : bulk)
        if (!send_all(transfer.from, bytes, 4096)) return nullptr;
    if (tail != 0 && !send_all(transfer.from, bytes, tail)) return nullptr;
    transfer.ok = true;
    return nullptr;
}
bool exchange(int sender,
              int receiver,
              int relay_from,
              int relay_to,
              bool kernel,
              size_t size,
              bool slow,
              size_t& copied,
              size_t tail = 0,
              size_t prequeued = 0) {
    size_t wire_bytes = 0;
    if (add_overflow(size, tail, &wire_bytes) || !try_subtract_from(&wire_bytes, prequeued))
        return false;
    Transfer writer{sender, -1, wire_bytes};
    Transfer relay{relay_from, relay_to, size};
    pthread_t writer_thread{}, relay_thread{};
    if (!kernel && pthread_create(&relay_thread, nullptr, copy_transfer, &relay) != 0) return false;
    if (pthread_create(&writer_thread, nullptr, write_transfer, &writer) != 0) {
        if (!kernel) pthread_join(relay_thread, nullptr);
        return false;
    }
    if (slow) usleep(100000);
    u8 bytes[4096];
    size_t received = 0;
    bool ok = true;
    while (received < size) {
        size_t left = 0;
        if (sub_overflow(size, received, &left)) {
            ok = false;
            break;
        }
        ssize_t n = recv(receiver, bytes, left < sizeof(bytes) ? left : sizeof(bytes), 0);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) {
            fprintf(stderr,
                    "payload receive stopped at %zu/%zu: %s\n",
                    received,
                    size,
                    strerror(errno));
            ok = false;
            break;
        }
        const u64 count = range_int(i64{n}).max(range_int<0, 1>{}).to_u64();
        for (::safecpp::range_int<0> i; i < count; ++i) {
            size_t position = 0;
            if (add_overflow(received, i.to_u64(), &position)) {
                ok = false;
                break;
            }
            if (bytes[i.index()] !=
                bounded_remainder<251>(remainder_const<4096>(position)).to<u8>()) {
                if (ok) {
                    const unsigned byte = bytes[i.index()];
                    fprintf(stderr, "payload mismatch at %zu: %u\n", position, byte);
                }
                ok = false;
            }
        }
        if (!try_add_to(&received, count) || received > size) {
            ok = false;
            break;
        }
    }
    pthread_join(writer_thread, nullptr);
    if (!kernel) pthread_join(relay_thread, nullptr);
    if (tail) {
        u8 successor[17];
        if (tail != sizeof(successor) ||
            recv(relay_from, successor, sizeof(successor), MSG_WAITALL) != sizeof(successor))
            ok = false;
        else
            for (::safecpp::range_int<0, __int128_t{sizeof(successor)} + 1> i;
                 i < sizeof(successor);
                 ++i)
                if (successor[i.index()] != i.to_u64()) ok = false;
    }
    if (tail) {
        char extra;
        if (recv(receiver, &extra, 1, MSG_PEEK | MSG_DONTWAIT) >= 0 ||
            (errno != EAGAIN && errno != EWOULDBLOCK))
            ok = false;
    }
    return try_add_to(&copied, relay.copied) && ok && writer.ok && (kernel || relay.ok) &&
           received == size;
}
int configure_tls(int socket_fd) {
    if (setsockopt(socket_fd, IPPROTO_TCP, TCP_ULP, "tls", sizeof("tls")) != 0) return errno;
    // Synthetic record keys only test setsockopt compatibility. No handshake or TLS traffic.
    tls12_crypto_info_aes_gcm_128 crypto{};
    crypto.info.version = TLS_1_2_VERSION;
    crypto.info.cipher_type = TLS_CIPHER_AES_GCM_128;
    if (setsockopt(socket_fd, SOL_TLS, TLS_TX, &crypto, sizeof(crypto)) != 0) return errno;
    return 0;
}
}  // namespace

int main(int argc, char** argv) {
    if (argc == 3 && !strcmp(argv[1], "emit")) {
        bpf_insn parser[2], verdict[10];
        templates(parser, verdict);
        bpf_insn body_parser[22], body_verdict[31];
        body_templates(body_parser, body_verdict);
        if (!artifact(argv[2], "parser", parser, sizeof(parser), true) ||
            !artifact(argv[2], "verdict", verdict, sizeof(verdict), true) ||
            !artifact(argv[2], "body-parser", body_parser, sizeof(body_parser), true) ||
            !artifact(argv[2], "body-verdict", body_verdict, sizeof(body_verdict), true)) {
            perror("emit");
            return 2;
        }
        printf(
            "{\"emitted\":true,\"parser_bytes\":%zu,\"verdict_bytes\":%zu,"
            "\"front_port_instruction\":1,\"map_fd_instruction\":5,"
            "\"body_parser_bytes\":176,\"body_verdict_bytes\":248,"
            "\"body_front_port_instruction\":3,\"body_budget_map_instruction\":6,"
            "\"body_socket_map_instruction\":22}\n",
            sizeof(parser),
            sizeof(verdict));
        return 0;
    }
    const char* mode = argc >= 2 ? argv[1] : "";
    bool inject = false, header = false, bounded = false, prequeued = false;
    const char* prefix = nullptr;
    bool valid =
        argc >= 2 && (!strcmp(mode, "off") || !strcmp(mode, "auto") || !strcmp(mode, "required"));
    for (char **arg = valid ? argv + 2 : argv, **end = argv + argc; valid && arg != end; ++arg) {
        if (!strcmp(*arg, "--fail-after-insert") && !inject)
            inject = true;
        else if (!strcmp(*arg, "--prequeued-body") && !prequeued)
            prequeued = true;
        else if (!strcmp(*arg, "--bounded-body") && !bounded)
            bounded = true;
        else if (!strcmp(*arg, "--header-rewrite") && !header)
            header = true;
        else if (!strcmp(*arg, "--bytecode") && !prefix && arg + 1 != end)
            prefix = *++arg;
        else
            valid = false;
    }
    if (!valid || (prequeued && !header)) {
        fprintf(stderr,
                "usage: bench_sockmap_probe emit PREFIX | off|auto|required "
                "[--bytecode PREFIX] [--fail-after-insert] [--header-rewrite] [--bounded-body] "
                "[--prequeued-body]\n");
        return 2;
    }
    Connection front, origin;
    if (!front.open() || !origin.open()) return 2;
    size_t header_bytes = 0;
    if (header) {
        // Controlled fixture: exact header boundary; no read-ahead and no parser claim.
        const char kOriginal[] = "GET / HTTP/1.1\r\nHost: old\r\nContent-Length: 1048576\r\n\r\n";
        const char kRewritten[] =
            "GET / HTTP/1.1\r\nHost: rewritten\r\nContent-Length: 1048576\r\n\r\n";
        char received[sizeof(kRewritten)]{};
        u8 queued[sizeof(kOriginal) - 1 + 4096];
        memcpy(queued, kOriginal, sizeof(kOriginal) - 1);
        u8* body = queued + sizeof(kOriginal) - 1;
        for (auto i : checked_index_range<4096>::constant<4096>())
            body[i.index()] = bounded_remainder<251>(i.to_u64()).to<u8>();
        if (!send_all(front.client,
                      queued,
                      (prequeued ? sizeof(kOriginal) - 1 + 4096 : sizeof(kOriginal) - 1)) ||
            recv(front.relay, received, sizeof(kOriginal) - 1, MSG_WAITALL) !=
                sizeof(kOriginal) - 1 ||
            memcmp(received, kOriginal, sizeof(kOriginal) - 1) != 0 ||
            !send_all(origin.relay, kRewritten, sizeof(kRewritten) - 1) ||
            recv(origin.client, received, sizeof(kRewritten) - 1, MSG_WAITALL) !=
                sizeof(kRewritten) - 1 ||
            memcmp(received, kRewritten, sizeof(kRewritten) - 1) != 0)
            return 1;
        header_bytes = sizeof(kOriginal) - 1;
    }
    Resources resources;
    const char* failed = nullptr;
    int error = 0;
    bool kernel = false;
    if (strcmp(mode, "off") != 0) {
        failed = setup(resources, front.relay, origin.relay, inject, prefix, bounded);
        error = failed ? errno : 0;
        if (failed) {
            // Roll back before payload forwarding; preserve the established connections.
            const bool kIneligible = !strcmp(failed, "prequeued_body");
            fprintf(stderr,
                    "eBPF %s at %s: %s\n%s\n",
                    kIneligible ? "ineligible" : "unavailable",
                    failed,
                    strerror(error),
                    verifier);
            printf("{\"mode\":\"%s\",\"backend\":\"%s\",\"stage\":\"%s\",\"errno\":%d}\n",
                   mode,
                   kIneligible ? "ineligible" : "unavailable",
                   failed,
                   error);
            if (!strcmp(mode, "required") && !kIneligible) return 1;
            if (resources.fds[0] >= 0) {
                for (auto index : checked_index_range<2>::constant<2>()) {
                    const auto key = index.to<SockmapKey>();
                    if (!resources.inserted[key]) continue;
                    union bpf_attr remove{};
                    remove.map_fd = resources.fds[0];
                    remove.key = reinterpret_cast<uintptr_t>(&key);
                    if (bpf_call(BPF_MAP_DELETE_ELEM, remove) != 0 && errno != ENOENT) {
                        fprintf(stderr, "rollback key %u: %s\n", key, strerror(errno));
                        return 2;
                    }
                }
            }
            for (int& fd : resources.fds) {
                if (fd >= 0) close(fd);
                fd = -1;
            }
        } else
            kernel = true;
    }
    size_t copied = 0;
    const bool kOk =
        exchange(front.client,
                 origin.client,
                 front.relay,
                 origin.relay,
                 kernel,
                 1048576,
                 true,
                 copied,
                 bounded && kernel ? 17 : 0,
                 prequeued ? 4096 : 0) &&
        exchange(origin.client,
                 front.client,
                 origin.relay,
                 front.relay,
                 kernel,
                 1048576,
                 true,
                 copied) &&
        ((bounded && kernel) ||
         exchange(
             front.client, origin.client, front.relay, origin.relay, kernel, 17, false, copied));
    // FIN propagation remains a userspace control operation; no payload is read here.
    char eof;
    const bool kHalfCloseOk =
        kOk && shutdown(front.client, SHUT_WR) == 0 && recv(front.relay, &eof, 1, 0) == 0 &&
        shutdown(origin.relay, SHUT_WR) == 0 && recv(origin.client, &eof, 1, 0) == 0 &&
        shutdown(origin.client, SHUT_WR) == 0 && recv(origin.relay, &eof, 1, 0) == 0 &&
        shutdown(front.relay, SHUT_WR) == 0 && recv(front.client, &eof, 1, 0) == 0;
    // Compatibility only: isolated fresh sockets and synthetic keys; no TLS traffic.
    int tls_only = -1, map_then_tls = -1, tls_then_map = -1;
    if (kernel) {
        Connection tls_front, tls_origin, tls;
        Resources tls_map;
        if (!tls_front.open() || !tls_origin.open() || !tls.open() ||
            setup(tls_map, tls_front.relay, tls_origin.relay, false, nullptr, false))
            return 2;
        map_then_tls = configure_tls(tls_front.relay);
        tls_only = configure_tls(tls.relay);
        if (tls_only == 0) tls_then_map = insert(tls_map.fds[0], 0, tls.relay) ? 0 : errno;
    }
    printf(
        "{\"mode\":\"%s\",\"backend\":\"%s\",\"transfer_ok\":%s,"
        "\"verified_bytes\":%u,\"relay_userspace_bytes\":%zu,\"header_userspace_bytes\":%zu,\"tls_"
        "only_errno\":%d,"
        "\"map_then_tls_errno\":%d,\"tls_then_map_errno\":%d,\"successor_userspace_bytes\":%u,"
        "\"half_close_ok\":%s}\n",
        mode,
        kernel ? "sockmap" : "copy",
        kOk ? "true" : "false",
        kOk ? 2097169u : 0u,
        copied,
        header_bytes,
        tls_only,
        map_then_tls,
        tls_then_map,
        bounded && kernel ? 17u : 0u,
        kHalfCloseOk ? "true" : "false");
    return kOk && kHalfCloseOk ? 0 : 1;
}
