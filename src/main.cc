#include "rut/common/checked_arithmetic.h"
#include "rut/common/checked_index_range.h"
#include "rut/common/modular_int.h"
#include "rut/common/range_int.h"
#include "rut/common/shard_limits.h"
#include "rut/platform/socket.h"
#include "rut/platform/write.h"
#include "rut/runtime/access_log_startup.h"
#include "rut/runtime/connection_capacity.h"
#include "rut/runtime/consumer_file.h"
#include "rut/runtime/consumer_registry.h"
#include "rut/runtime/format_integer.h"
#include "rut/runtime/jwe_startup.h"
#ifdef __linux__
#include "rut/runtime/epoll_event_loop.h"
#include "rut/runtime/io_backend.h"
#include "rut/runtime/io_uring_memlock.h"
#include "rut/runtime/iouring_event_loop.h"
#include "rut/runtime/l4_proxy.h"
#include "rut/runtime/l4_udp_proxy.h"
#include "rut/runtime/tls_preread.h"
#else
#include "rut/runtime/kqueue_event_loop.h"
#endif
#include "rut/runtime/config_reload_batch.h"
#include "rut/runtime/hotload_uds.h"
#include "rut/runtime/listener.h"
#include "rut/runtime/listener_context.h"
#include "rut/runtime/live_dns.h"
#include "rut/runtime/shard.h"
#include "rut/runtime/socket.h"
#include "rut/runtime/tls.h"
#include "safecpp/cstring_view.h"

#ifdef RUT_ENABLE_JIT
#include "rut/jit/runtime_helpers.h"
#include "rut/native_program.h"
#include "rut/runtime/mapped_array.h"
#endif

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <limits.h>
#ifdef __linux__
#include <linux/io_uring.h>
#endif
#include <utility>

#include <netinet/in.h>
#include <signal.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/socket.h>
#ifdef __linux__
#include <sys/syscall.h>
#endif
#include <time.h>
#include <unistd.h>

using namespace rut;

namespace {
const char* consumer_file_path = nullptr;

[[nodiscard]] bool read_consumers(ConsumerFile& target) {
    if (!read_private(consumer_file_path, target)) return false;
    json::Document scratch;
    const bool valid = consumer_registry_valid(scratch, target.view());
    rut_crypto_clear_v1(&scratch, sizeof(scratch));
    return valid;
}

LiveDnsControl live_dns_control;
LiveDnsDispatch* live_dns_dispatch = nullptr;
DnsResolver live_dns_resolver;
DnsQuery live_dns_query;
bool live_dns_pending = false;
LiveDnsMessage live_dns_pending_message{};
const RouteConfig* live_dns_config = nullptr;
// Read only during shard setup on the main thread. The owner and this snapshot
// remain alive until run_shards has joined every shard.
struct SigningStartupConfig {
    const RsaSigningKey* key;
    Str id;
};
const SigningStartupConfig* signing_startup_config = nullptr;
u64 live_dns_next[RouteConfig::kMaxUpstreams]{};
u64 live_dns_started = 0;
u64 live_dns_stale_ms = 0;
u32 live_dns_server = 0;
u16 live_dns_port = 53;
u32 live_dns_cursor = 0;
u32 live_dns_active = RouteConfig::kMaxUpstreams;

[[nodiscard]] u64 live_dns_deadline(u64 ttl) {
    u64 deadline = 0;
    if (add_overflow(ttl, live_dns_stale_ms, &deadline)) return UINT64_MAX;
    return deadline;
}
[[nodiscard]] bool next_tracked_ticket(u64 current, u64* out) {
    if (!out || current >= ShardControlBlock::kTrackedMaxTicket) return false;
    if (add_overflow(current, u64{1}, out)) return false;
    return true;
}
void live_dns_tick() {
    if (!live_dns_config) return;
    using Upstreams = checked_index_range<RouteConfig::kMaxUpstreams>;
    Upstreams upstreams;
    range_int<1, RouteConfig::kMaxUpstreams + 1> upstream_count;
    if (!Upstreams::try_make(live_dns_config->upstream_count, &upstreams) ||
        !upstream_count.try_set(upstreams.size().value()))
        return;
    if (live_dns_pending) {
        Upstreams::index_type pending;
        if (!pending.try_set(live_dns_pending_message.upstream) ||
            pending.value() >= upstream_count.value())
            return;
        if (!live_dns_dispatch || live_dns_dispatch->publish(live_dns_pending_message)) {
            pending.at(live_dns_next) = live_dns_pending_message.next_refresh;
            live_dns_pending = false;
        } else
            return;
    }
    using Milliseconds = decltype(bounded_quotient<1000>(u64{}));
    const auto now = bounded_quotient<1000>(monotonic_us());
    if (live_dns_active == RouteConfig::kMaxUpstreams) {
        Upstreams::index_type cursor;
        if (!cursor.try_set(live_dns_cursor) || cursor.value() >= upstream_count.value()) return;
        for (auto offset : upstreams) {
            const auto slot = bounded_remainder((cursor + offset).to_u64(), upstream_count);
            if (slot.at(live_dns_control.slots).enabled && now.to_u64() >= slot.at(live_dns_next)) {
                const auto next =
                    bounded_remainder((slot + range_constant<1>()).to_u64(), upstream_count);
                live_dns_active = slot.to<decltype(live_dns_active)>();
                live_dns_cursor = next.to<decltype(live_dns_cursor)>();
                live_dns_started = now.to_u64();
                break;
            }
        }
    }
    if (live_dns_active == RouteConfig::kMaxUpstreams) return;
    Upstreams::index_type slot;
    Milliseconds started;
    if (!slot.try_set(live_dns_active) || slot.value() >= upstream_count.value() ||
        !started.try_set(live_dns_started))
        return;
    u64 expires = 0;
    int result = live_dns_resolver.resolve(live_dns_query,
                                           slot.at(live_dns_config->upstreams).dns_host,
                                           live_dns_server,
                                           live_dns_port,
                                           1,
                                           now.to_u64(),
                                           &expires);
    const auto elapsed = (now - started).max(range_constant<0>());
    if (result == 0 && elapsed < 3000) return;
    const auto retry = (now + range_constant<1000>()).to_u64();
    LiveDnsSnapshot snapshot{};
    if (result == 1 && !live_dns_query.result.overflow &&
        snapshot.set(live_dns_query.result.addresses,
                     live_dns_query.result.count,
                     live_dns_deadline(expires))) {
        slot.at(live_dns_control.slots).snapshot = snapshot;
        live_dns_pending_message = {LiveDnsConfigToken::from_config(live_dns_config),
                                    slot.to<decltype(LiveDnsMessage::upstream)>(),
                                    snapshot,
                                    expires > now.to_u64() ? expires : retry};
        const bool delivered =
            !live_dns_dispatch || live_dns_dispatch->publish(live_dns_pending_message);
        live_dns_pending = !delivered;
        slot.at(live_dns_next) = delivered ? live_dns_pending_message.next_refresh : retry;
    } else {
        slot.at(live_dns_next) = retry;
    }
    live_dns_query.close();
    live_dns_query = DnsQuery{};
    live_dns_active = RouteConfig::kMaxUpstreams;
}
}  // namespace

// kMaxShards moved to rut/common/shard_limits.h (shared with the
// compiler front-end, which validates `shard:` selectors against it).
static constexpr u32 kDefaultDrainSecs = 30;

// Status messages go to stderr to avoid mixing with structured JSON access logs on stdout.
static void write_str(const char* s) {
    platform::write_diagnostic(s);
}

static void write_u64(u64 val) {
    char digits[kFormatIntegerBufferSize];
    const Str formatted = format_unsigned_integer(val, digits);
    range_int<1, kFormatIntegerBufferSize + 1> length;
    if (!length.try_set(formatted.len.value())) return;
    char buf[kFormatIntegerBufferSize + 1];
    __builtin_memcpy(buf, formatted.ptr, length.to_u64());
    buf[length.index()] = '\0';
    write_str(buf);
}

static void write_u32(u32 val) {
    write_u64(val);
}

static void write_i32_bits(int val) {
    write_u64(((range_int{val} + range_constant<0x100000000LL>()).to_u64()) & 0xffffffffULL);
}

static bool str_eq(const char* a, const char* b) {
    while (*a && *b) {
        if (*a != *b) return false;
        a++;
        b++;
    }
    return *a == *b;
}

[[nodiscard]] static bool valid_grpc_web_path(const char* path) {
    if (!path || *path != '/') return false;
    ++path;
    bool segment = false;
    bool dot = false;
    for (range_int<0, 254> i; *path && *path != '/';) {
        const char c = *path++;
        if (c == '.') {
            if (!segment) return false;
            dot = true;
            segment = false;
        } else if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_' ||
                   (segment && c >= '0' && c <= '9')) {
            segment = true;
        } else
            return false;
        if (!i.try_set((i + range_constant<1>()).value())) return false;
    }
    if (!dot || !segment || *path++ != '/') return false;
    segment = false;
    for (range_int<0, 254> i; *path;) {
        const char c = *path++;
        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_' ||
            (segment && c >= '0' && c <= '9'))
            segment = true;
        else
            return false;
        if (!i.try_set((i + range_constant<1>()).value())) return false;
    }
    return segment;
}

static bool starts_with_dash_dash(const char* s) {
    return s[0] != '\0' && s[0] == '-' && s[1] == '-';
}

// True only when the whole token is digits — so a numeric-looking path
// like "404.rut" is treated as a program path, not a port.
static bool is_all_digits(const char* s) {
    if (!s || !*s) return false;
    for (const char* p = s; *p; p++) {
        if (*p < '0' || *p > '9') return false;
    }
    return true;
}

template <i64 Begin, __int128_t End>
[[nodiscard]] static bool append_cli_digit(range_int<Begin, End>& value, char byte) {
    range_int<0, 10> digit;
    return digit.try_set((range_int{byte_value(byte)} - range_int<'0', '0' + 1>{}).value()) &&
           value.try_set((value.template scaled_by<10>() + digit).value());
}

static bool parse_cli_port(const char* s, u16& out) {
    if (!is_all_digits(s)) return false;
    range_int<0, 65536> value;
    for (const char* p = s; *p; p++) {
        if (!append_cli_digit(value, *p)) return false;
    }
    out = value.to<u16>();
    return true;
}

#ifdef __linux__
static bool detect_io_uring() {
    struct io_uring_params params;
    memset(&params, 0, sizeof(params));
    const long kSetup = syscall(__NR_io_uring_setup, 1, &params);
    if (kSetup >= 0) {
        int fd = -1;
        if (range_int{kSetup}.to(&fd)) close(fd);
        return true;
    }
    return false;
}

#endif

#ifdef __linux__
static volatile sig_atomic_t tcp_proxy_stop = 0;
static char tcp_proxy_host[INET_ADDRSTRLEN]{};
static u16 tcp_proxy_port = 0;
static bool udp_proxy_mode = false;
static bool mqtt_proxy_mode = false;
static bool tls_passthrough_mode = false;

static void tcp_proxy_ready(int, bool use_uring) {
    write_str(tls_passthrough_mode ? "TLS passthrough listening on "
              : mqtt_proxy_mode    ? "MQTT proxy listening on "
              : udp_proxy_mode     ? "UDP proxy listening on "
                                   : "TCP proxy listening on ");
    write_str(tcp_proxy_host);
    write_str(":");
    write_u32(tcp_proxy_port);
    write_str("\n");
    write_str(use_uring ? "Backend: io_uring\n" : "Backend: epoll\n");
}

static void stop_tcp_proxy(int) {
    tcp_proxy_stop = 1;
}

[[nodiscard]] static bool parse_tcp_endpoint(const char* text,
                                             sockaddr_in& endpoint,
                                             bool listener) {
    const char* colon = strrchr(text, ':');
    char host[INET_ADDRSTRLEN]{};
    range_int<1, INET_ADDRSTRLEN> length;
    uintptr_t distance;
    u16 port = 0;
    if (!colon ||
        sub_overflow(
            reinterpret_cast<uintptr_t>(colon), reinterpret_cast<uintptr_t>(text), &distance) ||
        !length.try_set(distance) || !parse_cli_port(colon + 1, port) || (!listener && port == 0))
        return false;
    memcpy(host, text, length.to_u64());
    endpoint.sin_family = AF_INET;
    endpoint.sin_port = htons(port);
    if (inet_pton(AF_INET, host, &endpoint.sin_addr) != 1) return false;
    const auto address = ntohl(endpoint.sin_addr.s_addr);
    if (listener && address == 0) return true;
    return address >= 0x01000000U && address < 0xe0000000U && address != 0xffffffffU;
}

[[nodiscard]] static bool tcp_target_is_local_ipv4(const sockaddr_in& target, bool* is_local) {
    *is_local = false;
    const auto target_address = ntohl(target.sin_addr.s_addr);
    struct ifaddrs* interfaces = nullptr;
    if (getifaddrs(&interfaces) < 0) return false;
    for (const struct ifaddrs* item = interfaces; item; item = item->ifa_next) {
        if (item->ifa_addr == nullptr || item->ifa_addr->sa_family != AF_INET) continue;
        const auto* address = reinterpret_cast<const sockaddr_in*>(item->ifa_addr);
        if (address->sin_addr.s_addr == target.sin_addr.s_addr) {
            *is_local = true;
            break;
        }
    }
    freeifaddrs(interfaces);
    // The entire 127/8 range is reserved for loopback even when an alias is
    // not separately listed by the platform's interface inventory.
    if ((target_address & 0xff000000U) == 0x7f000000U) *is_local = true;
    return true;
}

[[nodiscard]] static bool tcp_endpoint_loops(const sockaddr_in& listener,
                                             const sockaddr_in& target) {
    if (listener.sin_port != target.sin_port) return false;
    const auto local = ntohl(listener.sin_addr.s_addr);
    const auto remote = ntohl(target.sin_addr.s_addr);
    if (local == remote) return true;
    if (local != INADDR_ANY) return false;
    bool target_is_local = false;
    if (!tcp_target_is_local_ipv4(target, &target_is_local)) {
        write_str("TCP proxy local IPv4 inventory failed\n");
        return true;
    }
    return target_is_local;
}

[[nodiscard]] static bool valid_mqtt_id(const char* id) {
    const auto length = strnlen(id, 24);
    if (length == 0 || length > 23) return false;
    for (const char* p = id; *p; ++p)
        if (!((*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z') || (*p >= '0' && *p <= '9')))
            return false;
    return true;
}

[[nodiscard]] static int run_tcp_proxy_cli(
    int argc, char** argv, bool udp, bool mqtt, bool sni_mode) {
    udp_proxy_mode = udp;
    mqtt_proxy_mode = mqtt;
    tls_passthrough_mode = sni_mode;
    using Index = range_int<1, __int128_t{INT_MAX} + 1>;
    const auto next = [](Index i) -> Index {
        range_int<1, INT_MAX> body;
        if (!body.try_set(i.value())) RUT_TRAP("CLI argument cursor is terminal");
        return body + range_constant<1>();
    };
    const char* listen_text = nullptr;
    const char* target_text = nullptr;
    const char* id1 = nullptr;
    const char* id2 = nullptr;
    const char* target2_text = nullptr;
    SniTargetTable targets{};
    bool backend_seen = false;
    bool force_uring = false;
    bool force_epoll = false;
    for (auto i = Index::constant<1>(); i < argc; i = next(i)) {
        if (sni_mode && str_eq(argv[i.index()], "--tls-passthrough") && !listen_text) {
            i = next(i);
            if (i >= argc) {
                write_str("--tls-passthrough requires an IPv4:port listener\n");
                return 1;
            }
            listen_text = argv[i.index()];
        } else if (sni_mode && str_eq(argv[i.index()], "--sni-target")) {
            range_int<0, kMaxSniTargets> slot;
            if (!slot.try_set(targets.count)) {
                write_str("too many SNI targets\n");
                return 1;
            }
            i = next(i);
            if (i >= argc) {
                write_str("--sni-target requires a name and IPv4:port endpoint\n");
                return 1;
            }
            const char* name = argv[i.index()];
            range_int<1, 254> length;
            if (!length.try_set(strlen(name)) ||
                !tls_preread_normalize_name({name, length.value()},
                                            targets.entries[slot.index()].name)) {
                write_str("invalid SNI target name\n");
                return 1;
            }
            i = next(i);
            if (i >= argc || !parse_tcp_endpoint(
                                 argv[i.index()], targets.entries[slot.index()].address, false)) {
                write_str("invalid SNI target endpoint\n");
                return 1;
            }
            for (range_int<0, kMaxSniTargets> j; j < slot.value();) {
                if (str_eq(targets.entries[j.index()].name, targets.entries[slot.index()].name)) {
                    write_str("duplicate SNI target name\n");
                    return 1;
                }
                if (!j.try_set((j + range_constant<1>()).value())) break;
            }
            targets.count = (slot + range_constant<1>()).value();
        } else if (!sni_mode &&
                   str_eq(argv[i.index()],
                          mqtt  ? "--mqtt-proxy"
                          : udp ? "--udp-proxy"
                                : "--tcp-proxy") &&
                   !listen_text) {
            i = next(i);
            if (i >= argc) {
                write_str(mqtt  ? "--mqtt-proxy requires LISTEN ID1 TARGET1 ID2 TARGET2\n"
                          : udp ? "--udp-proxy requires two IPv4:port endpoints\n"
                                : "--tcp-proxy requires two IPv4:port endpoints\n");
                return 1;
            }
            listen_text = argv[i.index()];
            i = next(i);
            if (i >= argc) {
                write_str(mqtt  ? "--mqtt-proxy requires LISTEN ID1 TARGET1 ID2 TARGET2\n"
                          : udp ? "--udp-proxy requires two IPv4:port endpoints\n"
                                : "--tcp-proxy requires two IPv4:port endpoints\n");
                return 1;
            }
            if (mqtt) {
                id1 = argv[i.index()];
                i = next(i);
                if (i >= argc) {
                    write_str("--mqtt-proxy requires LISTEN ID1 TARGET1 ID2 TARGET2\n");
                    return 1;
                }
                target_text = argv[i.index()];
                i = next(i);
                if (i >= argc) {
                    write_str("--mqtt-proxy requires LISTEN ID1 TARGET1 ID2 TARGET2\n");
                    return 1;
                }
                id2 = argv[i.index()];
                i = next(i);
                if (i >= argc) {
                    write_str("--mqtt-proxy requires LISTEN ID1 TARGET1 ID2 TARGET2\n");
                    return 1;
                }
                target2_text = argv[i.index()];
            } else
                target_text = argv[i.index()];
        } else if (str_eq(argv[i.index()], "--backend") && !backend_seen) {
            i = next(i);
            if (i >= argc) {
                write_str("--backend requires auto, epoll or io_uring\n");
                return 1;
            }
            force_uring = str_eq(argv[i.index()], "io_uring");
            force_epoll = str_eq(argv[i.index()], "epoll");
            if (!force_uring && !force_epoll && !str_eq(argv[i.index()], "auto")) {
                write_str("--backend must be auto, epoll or io_uring\n");
                return 1;
            }
            backend_seen = true;
        } else {
            write_str(sni_mode
                          ? "--tls-passthrough cannot be mixed with other options or arguments\n"
                      : mqtt ? "--mqtt-proxy cannot be mixed with other options or arguments\n"
                      : udp  ? "--udp-proxy cannot be mixed with other options or arguments\n"
                             : "--tcp-proxy cannot be mixed with other options or arguments\n");
            return 1;
        }
    }
    sockaddr_in listener{};
    sockaddr_in target{};
    MqttRoute routes[2]{};
    if (!sni_mode && mqtt &&
        (!id1 || !id2 || !target2_text || !valid_mqtt_id(id1) || !valid_mqtt_id(id2) ||
         str_eq(id1, id2) || !parse_tcp_endpoint(target2_text, routes[1].target, false))) {
        write_str("invalid MQTT proxy routes\n");
        return 1;
    }
    if (!listen_text || !parse_tcp_endpoint(listen_text, listener, true) ||
        (sni_mode ? targets.count == 0
                  : (!target_text || !parse_tcp_endpoint(target_text, target, false) ||
                     (udp && listener.sin_addr.s_addr == 0)))) {
        write_str(udp ? "invalid UDP proxy endpoints or self-loop\n"
                      : "invalid TCP proxy endpoints or self-loop\n");
        return 1;
    }
    auto has_loop = [&]() {
        if (sni_mode) {
            range_int<0, kMaxSniTargets + 1> count;
            if (!count.try_set(targets.count)) return true;
            for (range_int<0, kMaxSniTargets> i; i < count.value();) {
                if (tcp_endpoint_loops(listener, targets.entries[i.index()].address)) return true;
                if (!i.try_set((i + range_constant<1>()).value())) break;
            }
            return false;
        }
        return tcp_endpoint_loops(listener, target) ||
               (mqtt && tcp_endpoint_loops(listener, routes[1].target));
    };
    if (has_loop()) {
        write_str(udp ? "invalid UDP proxy endpoints or self-loop\n"
                      : "invalid TCP proxy endpoints or self-loop\n");
        return 1;
    }
    if (mqtt) {
        routes[0].client_id = id1;
        routes[0].target = target;
        routes[1].client_id = id2;
    }
    const bool use_uring = !force_epoll && detect_io_uring();
    if (force_uring && !use_uring) {
        write_str("--backend io_uring requested, but io_uring is unavailable\n");
        return 1;
    }
    const int fd = socket(AF_INET,
                          udp ? (SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC)
                              : (SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC),
                          0);
    if (fd < 0) {
        write_str(udp ? "UDP proxy socket failed\n" : "TCP proxy socket failed\n");
        return 1;
    }
    const int reuse = 1;
    if ((!udp && setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse)) < 0) ||
        bind(fd, reinterpret_cast<const sockaddr*>(&listener), sizeof(listener)) < 0 ||
        (!udp && listen(fd, SOMAXCONN) < 0)) {
        write_str(udp ? "UDP proxy bind failed\n" : "TCP proxy bind/listen failed\n");
        close(fd);
        return 1;
    }
    socklen_t size = sizeof(listener);
    if (getsockname(fd, reinterpret_cast<sockaddr*>(&listener), &size) < 0 ||
        size != sizeof(listener) || has_loop()) {
        write_str(udp ? "UDP proxy listener invalid or self-loop\n"
                      : "TCP proxy listener invalid or self-loop\n");
        close(fd);
        return 1;
    }
    struct sigaction action{};
    action.sa_handler = stop_tcp_proxy;
    sigemptyset(&action.sa_mask);
    if (sigaction(SIGINT, &action, nullptr) < 0 || sigaction(SIGTERM, &action, nullptr) < 0) {
        write_str(udp ? "UDP proxy signal setup failed\n" : "TCP proxy signal setup failed\n");
        close(fd);
        return 1;
    }
    if (!inet_ntop(AF_INET, &listener.sin_addr, tcp_proxy_host, sizeof(tcp_proxy_host))) {
        write_str(udp ? "UDP proxy listener address invalid\n"
                      : "TCP proxy listener address invalid\n");
        close(fd);
        return 1;
    }
    tcp_proxy_port = ntohs(listener.sin_port);
    if (sni_mode)
        return rut::run_tls_passthrough(fd, targets, use_uring, &tcp_proxy_stop, tcp_proxy_ready);
    if (mqtt) return rut::run_mqtt_proxy(fd, routes, use_uring, &tcp_proxy_stop, tcp_proxy_ready);
    if (udp) return rut::run_udp_proxy(fd, target, use_uring, &tcp_proxy_stop, tcp_proxy_ready);
    return rut::run_tcp_proxy(fd, target, use_uring, &tcp_proxy_stop, tcp_proxy_ready);
}
#endif

// --- Signal handling for graceful shutdown ---

static void write_error(const char* prefix, const rut::Error& err) {
    write_str(prefix);
    write_str(" (errno=");
    write_i32_bits(err.code);
    write_str(", source=");
    write_u32(std::to_underlying(err.source));
    write_str(")\n");
}

#ifdef __linux__
static const char* io_uring_init_failure_detail_name(IoUringInitFailureDetail detail) {
    switch (detail) {
        case IoUringInitFailureDetail::None:
            return "None";
        case IoUringInitFailureDetail::InvalidLifecycle:
            return "InvalidLifecycle";
        case IoUringInitFailureDetail::SendStateStorage:
            return "SendStateStorage";
        case IoUringInitFailureDetail::QueueSetup:
            return "QueueSetup";
        case IoUringInitFailureDetail::QueueSetupFeatureFlagsUnsupported:
            return "QueueSetupFeatureFlagsUnsupported";
        case IoUringInitFailureDetail::SqRingMapping:
            return "SqRingMapping";
        case IoUringInitFailureDetail::SqeMapping:
            return "SqeMapping";
        case IoUringInitFailureDetail::CqRingMapping:
            return "CqRingMapping";
        case IoUringInitFailureDetail::RingSizeInvariant:
            return "RingSizeInvariant";
        case IoUringInitFailureDetail::TerminalWindowMapping:
            return "TerminalWindowMapping";
        case IoUringInitFailureDetail::TerminalSlotMapping:
            return "TerminalSlotMapping";
        case IoUringInitFailureDetail::ProvidedBufferMapping:
            return "ProvidedBufferMapping";
        case IoUringInitFailureDetail::ProvidedBufferRingMapping:
            return "ProvidedBufferRingMapping";
        case IoUringInitFailureDetail::ProvidedBufferRingRegistration:
            return "ProvidedBufferRingRegistration";
        case IoUringInitFailureDetail::ProvidedBufferRingUnsupported:
            return "ProvidedBufferRingUnsupported";
        case IoUringInitFailureDetail::TimerfdCreate:
            return "TimerfdCreate";
        case IoUringInitFailureDetail::TimerfdSettime:
            return "TimerfdSettime";
    }
    return "Unknown";
}
#endif

#ifdef __linux__
static void write_memlock_limit(rlim_t v) {
    if (v == RLIM_INFINITY) {
        write_str("unlimited");
    } else {
        write_u64(divide_const<1024>(u64{v}));
        write_str(" KiB");
    }
}

// True when the effective capability set holds CAP_IPC_LOCK (bit 14), which
// exempts io_uring memory from RLIMIT_MEMLOCK. Reads /proc/self/status.
static bool has_cap_ipc_lock() {
    const i32 fd = open("/proc/self/status", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    char buf[4096];
    const ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    range_int<1, sizeof(buf)> length;
    if (!length.try_set(n)) return false;
    length.at(buf) = '\0';

    static constexpr char kKey[] = "CapEff:";
    constexpr auto key_size = range_constant<sizeof(kKey) - 1>();
    checked_index_range<sizeof(buf) - key_size.value()> candidates;
    if (!decltype(candidates)::try_make((length - key_size).value(), &candidates)) return false;
    for (const auto start : candidates) {
        if (start != 0 && (start.max(range_constant<1>()) - range_constant<1>()).at(buf) != '\n')
            continue;
        if (memcmp(buf + start.index(), kKey, key_size.to_u64()) != 0) continue;

        // Only bit 14 is observed, so retain the low 16 bits even for long runs.
        range_int<0, 65536> caps;
        const auto digits = start + key_size;
        for (const char* p = buf + digits.index(); *p; p++) {
            const char c = *p;
            if (c == ' ' || c == '\t') continue;
            range_int<'0', '9' + 1> digit;
            range_int<'a', 'f' + 1> hex;
            range_int<0, 16> nibble;
            if (digit.try_set(byte_value(c)))
                nibble = digit - range_constant<'0'>();
            else if (hex.try_set(byte_value(c)))
                nibble = hex - range_constant<'a'>() + range_constant<10>();
            else
                break;
            caps = bounded_remainder<65536>((caps.scaled_by<16>() + nibble).to_u64());
        }
        return (caps.to<u16>() & 0x4000u) != 0;
    }
    return false;
}

// io_uring_setup / provided-buffer ring registration returning ENOMEM is
// usually the per-user RLIMIT_MEMLOCK budget (see io_uring_memlock.h), not
// kernel memory exhaustion. Explain it; startup behaviour is unchanged.
// will_fall_back: the caller retries on epoll (TLS), so the remedies are optional.
static void report_io_uring_enomem(u32 failed_shard,
                                   u32 shard_count,
                                   u32 connection_capacity,
                                   bool will_fall_back) {
    struct rlimit rl{};
    const bool have_limit = getrlimit(RLIMIT_MEMLOCK, &rl) == 0;
    const bool exempt = has_cap_ipc_lock() || (have_limit && rl.rlim_cur == RLIM_INFINITY);
    // The kernel charges whole host pages (16 KiB / 64 KiB on some arm64 and
    // ppc64 kernels), so the estimate must use the runtime page size.
    const long sys_page = sysconf(_SC_PAGESIZE);
    const u64 page_bytes =
        sys_page > 0 ? range_int{sys_page}.max(range_constant<0>()).to_u64() : 4096;
    const IoUringRingSizes sizes = io_uring_ring_sizes(connection_capacity);
    // The primary provided-buffer ring is required to start a shard; the large
    // ring is optional. Earlier shards can retain that optional ring while later
    // shards start, so the advertised startup minimum includes that overlap.
    const u64 required_per_shard_bytes = io_uring_shard_required_locked_bytes(
        sizes.sq_entries, sizes.cq_entries, kProvidedBufCount, page_bytes);
    const auto required_per_shard_kib = bounded_quotient<1024>(required_per_shard_bytes);
    const auto per_shard_kib = bounded_quotient<1024>(io_uring_shard_locked_bytes(
        sizes.sq_entries, sizes.cq_entries, kProvidedBufCount, kLargeProvidedBufCount, page_bytes));
    const u64 optional_per_shard_bytes =
        io_uring_pbuf_ring_locked_bytes(kLargeProvidedBufCount, page_bytes);
    const auto required_total_kib = bounded_quotient<1024>(io_uring_startup_min_locked_bytes(
        shard_count, required_per_shard_bytes, optional_per_shard_bytes));
    const u64 total_kib =
        iouring_memlock_detail::saturating_mul(per_shard_kib.to_u64(), shard_count);
    write_str("io_uring ring creation failed with ENOMEM at shard ");
    write_u32(failed_shard);
    write_str("; ");
    write_u32(failed_shard);
    write_str(" shard(s) initialised before it\n");
    if (exempt) {
        write_str(
            "CAP_IPC_LOCK appears held or the limit is unlimited, so RLIMIT_MEMLOCK is probably "
            "not the cause (unless running in a user namespace); ENOMEM may come from system or "
            "cgroup memory limits\n");
    } else {
        write_str(
            "This usually means the locked-memory limit (RLIMIT_MEMLOCK) is exhausted: "
            "io_uring ring memory is charged to it, shared by all processes of the user\n");
    }
    if (have_limit) {
        write_str("  RLIMIT_MEMLOCK: soft ");
        write_memlock_limit(rl.rlim_cur);
        write_str(", hard ");
        write_memlock_limit(rl.rlim_max);
        write_str("\n");
    }
    write_str("  io_uring needs at least ");
    write_u64(required_total_kib.to_u64());
    write_str(" KiB for ");
    write_u32(shard_count);
    write_str(" shard(s) to start (");
    write_u64(required_per_shard_kib.to_u64());
    write_str(" KiB per shard), ");
    write_u64(total_kib);
    write_str(" KiB (");
    write_u64(per_shard_kib.to_u64());
    write_str(" KiB per shard: SQ ");
    write_u32(sizes.sq_entries);
    write_str(" / CQ ");
    write_u32(sizes.cq_entries);
    write_str(" entries for --max-connections-per-shard ");
    write_u32(connection_capacity);
    write_str("), plus whatever this user's other io_uring processes hold\n");
    if (will_fall_back)
        write_str("  falling back to epoll (TLS); to keep io_uring:\n");
    else
        write_str("  remedies:\n");
    if (!exempt) {
        write_str("  raise the limit: ulimit -l ");
        write_u64(total_kib);
        write_str(" (KiB, in the launching shell); systemd LimitMEMLOCK=");
        write_u64(total_kib);
        write_str("K; container --ulimit memlock=");
        write_u64(iouring_memlock_detail::saturating_mul(total_kib, 1024));
        write_str("\n");
        if (have_limit && rl.rlim_cur != rl.rlim_max) {
            write_str("  (the soft limit can be raised up to the hard limit without privileges)\n");
        }
        write_str("  or grant CAP_IPC_LOCK\n");
    }
    write_str("  or run fewer shards (--shards N) or a smaller --max-connections-per-shard\n");
}
#endif

enum class RunShardsOutcomeKind : u8 {
    Success,
    Failure,
    IoUringStartupFailure,
};

struct RunShardsOutcome {
    RunShardsOutcomeKind kind = RunShardsOutcomeKind::Failure;

    i32 exit_code() const { return kind == RunShardsOutcomeKind::Success ? 0 : 1; }
};

static const char* source_live_start_error_name(SourceLiveAccessLogStartErrorKind kind) {
    switch (kind) {
        case SourceLiveAccessLogStartErrorKind::InvalidLifecycle:
            return "InvalidLifecycle";
        case SourceLiveAccessLogStartErrorKind::InvalidOutput:
            return "InvalidOutput";
        case SourceLiveAccessLogStartErrorKind::InvalidRingCount:
            return "InvalidRingCount";
        case SourceLiveAccessLogStartErrorKind::NullRing:
            return "NullRing";
        case SourceLiveAccessLogStartErrorKind::DuplicateRing:
            return "DuplicateRing";
        case SourceLiveAccessLogStartErrorKind::InvalidRingState:
            return "InvalidRingState";
        case SourceLiveAccessLogStartErrorKind::NullLease:
            return "NullLease";
        case SourceLiveAccessLogStartErrorKind::DuplicateLease:
            return "DuplicateLease";
        case SourceLiveAccessLogStartErrorKind::LeaseConflict:
            return "LeaseConflict";
        case SourceLiveAccessLogStartErrorKind::DataEventCreate:
            return "DataEventCreate";
        case SourceLiveAccessLogStartErrorKind::StopEventCreate:
            return "StopEventCreate";
        case SourceLiveAccessLogStartErrorKind::ThreadCreate:
            return "ThreadCreate";
    }
    return "Unknown";
}

static const char* source_live_fatal_name(SourceLiveAccessLogFatalKind kind) {
    switch (kind) {
        case SourceLiveAccessLogFatalKind::None:
            return "None";
        case SourceLiveAccessLogFatalKind::Notify:
            return "Notify";
        case SourceLiveAccessLogFatalKind::Poll:
            return "Poll";
        case SourceLiveAccessLogFatalKind::Write:
            return "Write";
        case SourceLiveAccessLogFatalKind::Protocol:
            return "Protocol";
        case SourceLiveAccessLogFatalKind::RingFull:
            return "RingFull";
    }
    return "Unknown";
}

static void report_source_live_fatal(const SourceLiveAccessLogFatal& fatal) {
    write_str("Fatal SourceLive access log failure (kind=");
    write_str(source_live_fatal_name(fatal.kind));
    write_str(", ring=");
    if (fatal.ring_index == kSourceLiveAccessLogNoRing)
        write_str("none");
    else
        write_u32(fatal.ring_index);
    write_str(", errno=");
    write_i32_bits(fatal.system_error);
    write_str(")\n");
}

static void report_source_live_start_error(const SourceLiveAccessLogStartError& error) {
    write_str("Failed to start SourceLive access log session (kind=");
    write_str(source_live_start_error_name(error.kind));
    write_str(", ring=");
    if (error.ring_index == kSourceLiveAccessLogNoRing)
        write_str("none");
    else
        write_u32(error.ring_index);
    write_str(", errno=");
    write_i32_bits(error.system_error);
    write_str(")\n");
}

struct HotloadStartupOptions {
    const char* uds_path = nullptr;
    DnsServerIpv4 upstream_dns_server = 0;
    u16 upstream_dns_port = 53;
#ifdef RUT_ENABLE_JIT
    NativeProgram* startup_program = nullptr;
    NativeProgram* alternate_program = nullptr;
#endif
};

#ifdef RUT_ENABLE_JIT
struct LiveProgramSlot {
    HotloadArtifactHandle tag{};
    MappedUnique<NativeProgram> program{};
};

template <typename EventLoopType, i64 N>
struct LiveProgramHotload {
    static constexpr i64 kMaxProgramSlots = HotloadEpochRing::kMaxRetiredArtifacts + 2;
    static constexpr i64 kCommitPollLimit = 2000;

    HotloadProgramContext context_tag{};
    Shard<EventLoopType> (&shards)[N];
    checked_index_range<N> shard_slots;
    // Declare slots BEFORE coordinator so ~HotloadCoordinator() runs while
    // every LiveProgramSlot backing its handles is still alive.
    LiveProgramSlot slots[kMaxProgramSlots]{};
    HotloadCoordinator<EventLoopType, N> coordinator;
    const NativeProgram* startup_program = nullptr;
    const EndpointTableStore* endpoint_table_store = nullptr;
    DnsServerIpv4 upstream_dns_server = 0;
    u16 upstream_dns_port = 53;
    range_int<-1, kMaxProgramSlots> active_slot = range_constant<-1>();
    range_int<-1, kMaxProgramSlots> staged_slot = range_constant<-1>();
    NativeProgramRegistrySnapshot active_registry_snapshot{};
    bool has_active_registry_snapshot = false;
    bool reclaim_barrier_pending = false;
    bool reclaim_pins_pending = false;

    LiveProgramHotload(Shard<EventLoopType> (&shards_in)[N],
                       checked_index_range<N> shard_slots_in,
                       i64 shard_count_in,
                       const RouteConfig* initial_cfg,
                       const NativeProgram* startup_program_in,
                       const EndpointTableStore* endpoint_table_store_in,
                       DnsServerIpv4 dns_server_in,
                       u16 dns_port_in)
        : shards(shards_in),
          shard_slots(shard_slots_in),
          coordinator(shards_in,
                      shard_count_in,
                      initial_cfg != nullptr ? 1ULL : 0ULL,
                      initial_cfg,
                      nullptr,
                      nullptr),
          startup_program(startup_program_in),
          endpoint_table_store(endpoint_table_store_in),
          upstream_dns_server(dns_server_in),
          upstream_dns_port(dns_port_in) {}

    LiveProgramHotload(const LiveProgramHotload&) = delete;
    [[nodiscard]] LiveProgramHotload& operator=(const LiveProgramHotload&) = delete;

    void shutdown() noexcept {
        coordinator.shutdown();
        for (const auto idx : checked_index_range<kMaxProgramSlots>::constant<kMaxProgramSlots>()) {
            LiveProgramSlot& slot = idx.at(slots);
            if (slot.program) {
                slot.program->destroy();
                slot.program.reset();
            }
        }
        active_slot = range_constant<-1>();
        staged_slot = range_constant<-1>();
        has_active_registry_snapshot = false;
        reclaim_barrier_pending = false;
        reclaim_pins_pending = false;
    }

    [[nodiscard]] const NativeProgram* active_native_program() const noexcept {
        range_int<0, kMaxProgramSlots> idx{};
        if (idx.try_set(active_slot.value()) && slots[idx.index()].program) {
            return slots[idx.index()].program.get();
        }
        return startup_program;
    }

    void restore_active_registries() noexcept {
        const NativeProgram* const kActive = active_native_program();
        if (kActive != nullptr) {
            if (has_active_registry_snapshot) {
                restore_native_program_registries(*kActive, active_registry_snapshot);
            } else {
                activate_native_program(*kActive);
            }
        }
        has_active_registry_snapshot = false;
    }

    void finalize_commit_outcome(HotloadCommitState state) noexcept {
        if (state == HotloadCommitState::Ack) {
            active_slot = staged_slot;
            staged_slot = range_constant<-1>();
            has_active_registry_snapshot = false;
            reclaim_pins_pending = false;
            return;
        }
        if (state == HotloadCommitState::Nack || state == HotloadCommitState::NackRolledBack ||
            state == HotloadCommitState::Degraded) {
            staged_slot = range_constant<-1>();
            if (state == HotloadCommitState::NackRolledBack) reclaim_pins_pending = false;
            restore_active_registries();
        }
    }

    static void retire_slot(HotloadArtifactHandle* raw) noexcept {
        if (raw == nullptr) return;
        auto* slot = reinterpret_cast<LiveProgramSlot*>(raw);
        if (slot->program) {
            slot->program->destroy();
            slot->program.reset();
        }
    }

    [[nodiscard]] HotloadUdsStatus prepare(u64 generation,
                                           const u8* artifact_bytes,
                                           i64 artifact_len) noexcept {
        if (coordinator.phase() != HotloadPhase::Idle) return HotloadUdsStatus::TransactionInFlight;
        if (generation == 0u || generation <= coordinator.active_generation())
            return HotloadUdsStatus::NonMonotonicGeneration;
        if (coordinator.retired_full()) return HotloadUdsStatus::BusyRetiredFull;

        range_int<-1, kMaxProgramSlots> free_slot = range_constant<-1>();
        for (const auto idx : checked_index_range<kMaxProgramSlots>::constant<kMaxProgramSlots>()) {
            if (!idx.at(slots).program) {
                if (free_slot.try_set(idx.value())) break;
            }
        }
        if (free_slot.value() < 0) return HotloadUdsStatus::BusyRetiredFull;

        auto loaded = make_mapped<NativeProgram>();
        if (!loaded) return HotloadUdsStatus::StoreUnavailable;

        char err_buf[256]{};
        if (!load_native_program_from_bytes(artifact_bytes,
                                            artifact_len,
                                            *loaded,
                                            err_buf,
                                            sizeof(err_buf),
                                            upstream_dns_server,
                                            upstream_dns_port)) {
            loaded->destroy();
            return HotloadUdsStatus::InvalidSnapshot;
        }
        const NativeProgram* const kActiveProgram = active_native_program();
        if (kActiveProgram != nullptr &&
            !native_program_registries_compatible(*kActiveProgram, *loaded)) {
            loaded->destroy();
            return HotloadUdsStatus::InvalidSnapshot;
        }

        range_int<0, kMaxProgramSlots> slot_idx{};
        if (!slot_idx.try_set(free_slot.value())) {
            loaded->destroy();
            return HotloadUdsStatus::StoreUnavailable;
        }
        LiveProgramSlot& dst = slots[slot_idx.index()];
        dst.program = loaded.take();
        dst.program->config.endpoint_table_store = endpoint_table_store;

        const HotloadStatus kStatus =
            coordinator.prepare(generation, &dst.program->config, &dst.tag, &retire_slot);
        if (kStatus != HotloadStatus::Ok) {
            dst.program->destroy();
            dst.program.reset();
            return hotload_status_to_uds_status(kStatus);
        }
        staged_slot = free_slot;
        return HotloadUdsStatus::Ok;
    }

    [[nodiscard]] HotloadUdsStatus commit(u64 generation) noexcept {
        if (coordinator.phase() != HotloadPhase::Prepared)
            return HotloadUdsStatus::NoPreparedCandidate;
        if (generation != 0u && generation != coordinator.candidate_generation())
            return HotloadUdsStatus::GenerationMismatch;

        range_int<0, kMaxProgramSlots> slot_idx{};
        const NativeProgram* const kActiveProgram = active_native_program();
        if (slot_idx.try_set(staged_slot.value()) && slots[slot_idx.index()].program) {
            if (kActiveProgram != nullptr &&
                !native_program_registries_compatible(*kActiveProgram,
                                                      *slots[slot_idx.index()].program)) {
                return HotloadUdsStatus::InvalidSnapshot;
            }
            active_registry_snapshot = snapshot_native_program_registries();
            has_active_registry_snapshot = true;
            if (kActiveProgram != nullptr) {
                restore_native_program_registries(*slots[slot_idx.index()].program,
                                                  active_registry_snapshot);
            } else {
                activate_native_program(*slots[slot_idx.index()].program);
            }
        }

        const HotloadStatus kBegin = coordinator.begin_commit();
        if (kBegin != HotloadStatus::Ok) {
            restore_active_registries();
            return hotload_status_to_uds_status(kBegin);
        }

        HotloadCommitState state = coordinator.poll_commit();
        for ([[maybe_unused]] const auto attempt :
             checked_index_range<kCommitPollLimit>::constant<kCommitPollLimit>()) {
            if (state == HotloadCommitState::Pending) {
                struct timespec delay = {0, 1'000'000L};
                nanosleep(&delay, nullptr);
                state = coordinator.poll_commit();
                continue;
            }
            if (state == HotloadCommitState::ReconcilingRollback) {
                struct timespec delay = {0, 1'000'000L};
                nanosleep(&delay, nullptr);
                state = coordinator.reconcile_step();
                continue;
            }
            break;
        }

        if (state == HotloadCommitState::Pending) {
            state = coordinator.cancel_commit();
            for ([[maybe_unused]] const auto attempt :
                 checked_index_range<kCommitPollLimit>::constant<kCommitPollLimit>()) {
                if (state == HotloadCommitState::Pending) {
                    struct timespec delay = {0, 1'000'000L};
                    nanosleep(&delay, nullptr);
                    state = coordinator.poll_commit();
                    continue;
                }
                if (state == HotloadCommitState::ReconcilingRollback) {
                    struct timespec delay = {0, 1'000'000L};
                    nanosleep(&delay, nullptr);
                    state = coordinator.reconcile_step();
                    continue;
                }
                break;
            }
        }

        finalize_commit_outcome(state);
        if (state == HotloadCommitState::Ack) return HotloadUdsStatus::Ok;
        if (state == HotloadCommitState::NackRolledBack) return HotloadUdsStatus::RolledBack;
        if (state == HotloadCommitState::Degraded) return HotloadUdsStatus::Degraded;
        if (state == HotloadCommitState::Pending ||
            state == HotloadCommitState::ReconcilingRollback)
            return HotloadUdsStatus::TransactionInFlight;
        return HotloadUdsStatus::PublishRejected;
    }

    [[nodiscard]] HotloadUdsStatus rollback(u64 generation) noexcept {
        if (coordinator.phase() != HotloadPhase::Prepared)
            return HotloadUdsStatus::NoPreparedCandidate;
        if (generation != 0u && generation != coordinator.candidate_generation())
            return HotloadUdsStatus::GenerationMismatch;
        coordinator.abort_prepared();
        staged_slot = range_constant<-1>();
        return HotloadUdsStatus::Ok;
    }

    [[nodiscard]] HotloadProgramHandler make_handler() noexcept {
        return HotloadProgramHandler{
            &context_tag,
            &on_prepare,
            &on_commit,
            &on_rollback,
        };
    }

    void tick(bool barrier_busy) noexcept {
        const HotloadPhase kPhase = coordinator.phase();
        if (kPhase == HotloadPhase::Committing) {
            const HotloadCommitState kState = coordinator.poll_commit();
            finalize_commit_outcome(kState);
        } else if (kPhase == HotloadPhase::ReconcilingRollbackQueued ||
                   kPhase == HotloadPhase::ReconcilingRollbackActive) {
            const HotloadCommitState kState = coordinator.reconcile_step();
            finalize_commit_outcome(kState);
        }

        if (coordinator.retired_count() == 0 || coordinator.phase() != HotloadPhase::Idle) return;
        if (!reclaim_barrier_pending && !reclaim_pins_pending) {
            if (barrier_busy) return;
            for (const auto i : shard_slots) {
                i.at(shards).control.tls_barrier_pending.store(true, std::memory_order_release);
            }
            reclaim_barrier_pending = true;
            return;
        }
        if (reclaim_barrier_pending) {
            for (const auto i : shard_slots) {
                if (i.at(shards).control.tls_barrier_pending.load(std::memory_order_acquire))
                    return;
            }
            // All shards acknowledged the barrier: release shared barrier ownership
            // immediately so SNI/TLS rotations are not blocked while long-lived pins drain.
            reclaim_barrier_pending = false;
            reclaim_pins_pending = true;
        }
        bool still_referencing_old[N]{};
        for (const auto i : shard_slots) {
            const auto& shard = i.at(shards);
            const i64 kPins = shard.epoch.active_pins.load(std::memory_order_acquire);
            const u64 kHttpActive =
                __atomic_load_n(&shard.shard_metrics.requests_active, __ATOMIC_ACQUIRE);
            const u64 kGrpcActive =
                __atomic_load_n(&shard.shard_metrics.grpc_active, __ATOMIC_ACQUIRE);
            i.at(still_referencing_old) = kPins > 0 || kHttpActive > 0u || kGrpcActive > 0u;
        }
        [[maybe_unused]] const i64 kReclaimed = coordinator.reclaim_retired(still_referencing_old);
        if (coordinator.retired_count() == 0) {
            reclaim_pins_pending = false;
        }
    }

    [[nodiscard]] static HotloadUdsStatus on_prepare(HotloadProgramContext* raw,
                                                     u64 generation,
                                                     const u8* bytes,
                                                     i64 len) noexcept {
        if (raw == nullptr) return HotloadUdsStatus::StoreUnavailable;
        return reinterpret_cast<LiveProgramHotload*>(raw)->prepare(generation, bytes, len);
    }

    [[nodiscard]] static HotloadUdsStatus on_commit(HotloadProgramContext* raw,
                                                    u64 generation) noexcept {
        if (raw == nullptr) return HotloadUdsStatus::StoreUnavailable;
        return reinterpret_cast<LiveProgramHotload*>(raw)->commit(generation);
    }

    [[nodiscard]] static HotloadUdsStatus on_rollback(HotloadProgramContext* raw,
                                                      u64 generation) noexcept {
        if (raw == nullptr) return HotloadUdsStatus::StoreUnavailable;
        return reinterpret_cast<LiveProgramHotload*>(raw)->rollback(generation);
    }
};
#endif

template <typename EventLoopType>
[[nodiscard]] static RunShardsOutcome run_shards(ListenerSpec listener,
                                                 u32 shard_count,
                                                 bool pin_cpus,
                                                 bool allow_limited_chunked_requests,
                                                 u32 drain_secs,
                                                 u32 pool_prealloc,
                                                 u32 connection_capacity,
                                                 bool upstream_idle_timeout_set,
                                                 u32 upstream_idle_timeout,
                                                 u32 upstream_pool_capacity,
                                                 i64 http_cache_capacity,
                                                 i32 upstream_max_requests,
                                                 [[maybe_unused]] bool h1_tls_reuse,
                                                 TlsServerContext* tls_server,
                                                 const char* tls_identity_path,
                                                 const char* grpc_web_path,
                                                 const char* grpc_json_path,
                                                 bool allow_io_uring_fallback,
                                                 const char* access_log_path,
                                                 bool access_log_compress,
                                                 i32 access_log_level,
                                                 bool access_log_path_only,
                                                 const char* access_log_syslog,
                                                 AccessLogSyslogFormat access_log_syslog_format,
                                                 SourceAccessLogFd* source_live_fd,
                                                 AccessLogFormatProfile source_live_format,
                                                 const RouteConfig* route_config,
                                                 const RouteConfig* alternate_config,
                                                 bool serve_metrics,
                                                 bool relay_stats_enabled,
                                                 JweStartupKey& jwe_key,
                                                 const HotloadStartupOptions& hotload_opts) {
    using ShardSlots = checked_index_range<kMaxShards>;
    ShardSlots shard_slots;
    if (!ShardSlots::try_make(shard_count, &shard_slots)) {
        write_str("Invalid shard count for startup\n");
        return {RunShardsOutcomeKind::Failure};
    }
    using UpstreamSlots = checked_index_range<RouteConfig::kMaxUpstreams>;
    UpstreamSlots live_upstreams;
    if (live_dns_config &&
        (route_config != live_dns_config ||
         !UpstreamSlots::try_make(live_dns_config->upstream_count, &live_upstreams))) {
        write_str("Invalid configuration for live upstream DNS shard startup\n");
        return {RunShardsOutcomeKind::Failure};
    }
    u16 port = listener.port;
    ListenerContext bound_listener_context{};
    // The control thread owns both generations until all shard threads join.
    ConsumerFile consumer_files[2];
    ConsumerFile* active_consumers = &consumer_files[0];
    ConsumerFile* spare_consumers = &consumer_files[1];
    if (consumer_file_path && !read_consumers(*active_consumers)) {
        write_str("Cannot load private Consumer registry\n");
        return {RunShardsOutcomeKind::Failure};
    }
    HotloadUdsServer hotload_uds{};
    if (hotload_opts.uds_path != nullptr) {
        auto uds_rc = hotload_uds.bind_and_listen(hotload_opts.uds_path);
        if (!uds_rc) {
            write_error("Failed to bind --hotload-uds socket", uds_rc.error());
            return {RunShardsOutcomeKind::Failure};
        }
    }
    // Control-plane dynamic endpoint table store for live ApplyEndpointSnapshot
    // (RUTE v1) updates over --hotload-uds. Declared before shards[] so it
    // outlives all shard threads; retired snapshots are reclaimed only after
    // every shard acknowledges the shared RCU barrier.
    EndpointTableStore endpoint_table_store{};
    EndpointTableStore* const kEndpointStorePtr =
        hotload_uds.is_open() ? &endpoint_table_store : nullptr;
#ifdef RUT_ENABLE_JIT
    struct StartupEndpointStoreBinding {
        NativeProgram* program = nullptr;
        NativeProgram* alternate = nullptr;
        StartupEndpointStoreBinding(NativeProgram* prog,
                                    NativeProgram* alt,
                                    const EndpointTableStore* store) noexcept
            : program(prog), alternate(alt) {
            if (store != nullptr) {
                if (program != nullptr) program->config.endpoint_table_store = store;
                if (alternate != nullptr) alternate->config.endpoint_table_store = store;
            }
        }
        StartupEndpointStoreBinding(const StartupEndpointStoreBinding&) = delete;
        [[nodiscard]] StartupEndpointStoreBinding& operator=(const StartupEndpointStoreBinding&) =
            delete;
        ~StartupEndpointStoreBinding() {
            if (program != nullptr) program->config.endpoint_table_store = nullptr;
            if (alternate != nullptr) alternate->config.endpoint_table_store = nullptr;
        }
    } startup_endpoint_store_binding{
        hotload_opts.startup_program, hotload_opts.alternate_program, kEndpointStorePtr};
#endif
    const bool kLiveProgramHotloadEnabled =
        hotload_uds.is_open() && alternate_config == nullptr && live_dns_config == nullptr;
    Shard<EventLoopType> shards[kMaxShards];
    BackgroundTimerDispatch timer_dispatch{};
    timer_dispatch.shard_count = shard_count;
    LiveDnsDispatch live_dns_dispatch_storage{};
    if (live_dns_config && !live_dns_dispatch_storage.init(shard_count)) {
        write_str("Failed to initialize live DNS shard queues\n");
        return {RunShardsOutcomeKind::Failure};
    }
    live_dns_dispatch = live_dns_config ? &live_dns_dispatch_storage : nullptr;
    CacheNotifyDispatch* notify = nullptr;
#ifdef RUT_ENABLE_JIT
    CacheNotifyDispatch notify_dispatch;
    if (route_config || kLiveProgramHotloadEnabled) {
        if (!notify_dispatch.init(shard_count, rut_helper_apply_cache_notification)) {
            write_str("Failed to initialize cross-shard notification queues\n");
            return {RunShardsOutcomeKind::Failure};
        }
        notify = &notify_dispatch;
    }
#endif
    // Cross-shard metrics registry for the built-in /metrics endpoint. Lives
    // for the whole serve duration (outlives the shard threads, which join
    // before this returns). Only populated under --metrics.
    ShardMetrics* metrics_ptrs[kMaxShards];

    // One process-shared limiter backing @rateLimit(scope: global). Lives for the
    // whole server run (run_shards joins all shard threads before returning), so
    // a stack local outlives every shard that points at it.
    static GlobalRateLimiter global_rl;
    global_rl.reset();
    // One process-shared per-upstream concurrency gauge (max-inflight limiting).
    static UpstreamConcurrency upstream_cc;
    upstream_cc.reset();

    const auto rollback_initialized_shards = [&shards](ShardSlots::index_type current) {
        ShardSlots initialized;
        if (!ShardSlots::try_make(current.value(), &initialized))
            RUT_TRAP("Invalid initialized shard count");
        for (const auto slot : initialized) {
            auto& shard = slot.at(shards);
            shard.stop();
            shard.join();
            shard.shutdown();
        }
    };

    // A single shard binds exclusively. Multiple shards use SO_REUSEPORT.
    // If port==0 (ephemeral), create shard 0 first to get the assigned port,
    // then create remaining sockets on that concrete port.
    for (const auto slot : shard_slots) {
        const auto shard_id = slot.to<decltype(Shard<EventLoopType>::id)>();
        ListenerContext derived_context{};
        const ListenerContext* expected_context = slot == 0 ? nullptr : &bound_listener_context;
        auto lfd_result = bind_listener_shard(
            listener, port, expected_context, &derived_context, shard_count > 1);
        if (!lfd_result) {
            write_str("Failed to create listen socket for shard ");
            write_u32(shard_id);
            write_error("", lfd_result.error());
            rollback_initialized_shards(slot);
            return {RunShardsOutcomeKind::Failure};
        }
        i32 lfd = lfd_result.value();
        if (slot == 0) {
            bound_listener_context = derived_context;
            port = bound_listener_context.port;
        }
        auto& shard = slot.at(shards);
        shard.owns_listen_fd = true;

        auto rc = shard.init(shard_id,
                             lfd,
                             pool_prealloc,
                             connection_capacity,
                             upstream_pool_capacity,
                             http_cache_capacity);
        if (rc) {
            if (signing_startup_config)
                shard.automatic_password_gateway.configure_signer(signing_startup_config->key,
                                                                  signing_startup_config->id);
            shard.upstream->idle_timeout_configured = upstream_idle_timeout_set;
            shard.upstream->idle_timeout_sec = upstream_idle_timeout;
            shard.upstream->max_requests = upstream_max_requests;
            shard.loop->allow_limited_chunked_requests = allow_limited_chunked_requests;
#ifdef __linux__
            shard.loop->h1_tls_reuse_enabled = h1_tls_reuse;
#endif
        }
        if (!rc) {
            write_str("Failed to init shard ");
            write_u32(shard_id);
            write_error("", rc.error());
#ifdef __linux__
            if (rc.error().source == Error::Source::IoUring) {
                write_str("io_uring startup initialization failed (detail=");
                write_str(io_uring_init_failure_detail_name(shard.init_failure_detail()));
                write_str(")\n");
            }
            if (rc.error().source == Error::Source::IoUring && rc.error().code == ENOMEM)
                report_io_uring_enomem(
                    shard_id, shard_count, connection_capacity, allow_io_uring_fallback);
#endif
            close(lfd);
            rollback_initialized_shards(slot);
            const RunShardsOutcomeKind outcome = rc.error().source == Error::Source::IoUring
                                                     ? RunShardsOutcomeKind::IoUringStartupFailure
                                                     : RunShardsOutcomeKind::Failure;
            return {outcome};
        }
        if constexpr (requires { shard.loop->tls_server; }) {
            shard.loop->tls_server = tls_server;
        }
        // Point every shard at the one shared limiter for @rateLimit(scope: global).
        if constexpr (requires { shard.loop->global_rl; }) {
            shard.loop->global_rl = &global_rl;
        }
        // …and at the one shared per-upstream concurrency gauge.
        if constexpr (requires { shard.loop->upstream_cc; }) {
            shard.loop->upstream_cc = &upstream_cc;
        }
        shard.loop->listener_context = bound_listener_context;
        shard.loop->grpc_web_path = grpc_web_path;
        shard.loop->grpc_json_path = grpc_json_path;

        // Hand the compiled routes to the shard. Read-only and shared by
        // every shard (share-nothing applies to mutable per-request
        // state, not the immutable config). spawn() seeds active_config
        // from this pointer. A null config keeps the legacy route-less
        // behavior (every request falls through to the default action).
        shard.route_config = PinnedConfigSlot::borrowed(route_config);
        shard.endpoint_table_store = kEndpointStorePtr;
        shard.loop->live_dns_dispatch = live_dns_config ? &live_dns_dispatch_storage : nullptr;
        shard.loop->live_dns_config = PinnedConfigSlot::borrowed(live_dns_config);
        for (const auto upstream : live_upstreams) {
            const auto& seed = upstream.at(live_dns_control.slots);
            auto& destination = upstream.at(shard.loop->live_dns_slots);
            destination.enabled = seed.enabled;
            destination.snapshot = seed.snapshot;
            upstream.at(shard.upstream->disabled_upstreams) = seed.enabled;
        }
    }

    for (const auto slot : shard_slots) {
        if (slot.at(shards).loop->attach_shard_work(
                timer_dispatch, notify, live_dns_config ? &live_dns_dispatch_storage : nullptr))
            continue;
        write_str("Failed to initialize cross-shard wakeup for shard ");
        write_u64(slot.to_u64());
        write_str("\n");
        for (const auto initialized : shard_slots) initialized.at(shards).shutdown();
        return {RunShardsOutcomeKind::Failure};
    }

    const auto shutdown_all_initialized = [&]() {
        for (const auto slot : shard_slots) slot.at(shards).shutdown();
    };

    // Wire the cross-shard metrics registry so any shard can serve an
    // aggregated GET /metrics. Done after all shards init (loops valid) and
    // before spawn (threads see a fully-built registry).
    if (serve_metrics) {
        for (const auto slot : shard_slots) slot.at(metrics_ptrs) = &slot.at(shards).shard_metrics;
        for (const auto slot : shard_slots) {
            auto* loop = slot.at(shards).loop;
            if constexpr (requires { loop->all_shard_metrics; }) {
                loop->all_shard_metrics = metrics_ptrs;
                loop->shard_metrics_count = shard_count;
            }
        }
        write_str("Metrics: built-in GET /metrics enabled (reserved path — shadows user routes)\n");
    }

    if ((access_log_path || access_log_syslog) && source_live_fd) {
        write_str("Conflicting legacy and SourceLive access log modes\n");
        shutdown_all_initialized();
        return {RunShardsOutcomeKind::Failure};
    }
    if (source_live_fd != nullptr && !*source_live_fd) {
        write_str("Invalid SourceLive access log descriptor\n");
        shutdown_all_initialized();
        return {RunShardsOutcomeKind::Failure};
    }

    // Periodic access log output uses the same per-shard rings for either sink.
    AccessLogFlusher log_flusher;
    i32 access_log_fd = -1;
    if (access_log_path || access_log_syslog) {
        AccessLogSyslogDestination destination{};
        if (access_log_syslog) {
            auto fd =
                open_access_log_syslog(access_log_syslog, access_log_syslog_format, destination);
            if (!fd) {
                write_error("Invalid or unavailable access log syslog endpoint", fd.error());
                shutdown_all_initialized();
                return {RunShardsOutcomeKind::Failure};
            }
            access_log_fd = fd.value();
        } else {
            access_log_fd = open(access_log_path, O_WRONLY | O_CREAT | O_APPEND, 0644);
        }
        if (access_log_fd < 0) {
            write_str("Failed to open access log: ");
            write_str(access_log_path);
            write_str("\n");
            shutdown_all_initialized();
            return {RunShardsOutcomeKind::Failure};
        }
        // Allocate per-shard access log rings.
        for (const auto slot : shard_slots) {
            auto rc = slot.at(shards).init_access_log(access_log_path_only);
            if (!rc) {
                write_str("Failed to init access log ring for shard ");
                write_u32(slot.to<decltype(shard_count)>());
                write_error("", rc.error());
                close(access_log_fd);
                shutdown_all_initialized();
                return {RunShardsOutcomeKind::Failure};
            }
        }
        if (access_log_syslog)
            log_flusher.init_syslog(access_log_fd, destination);
        else
            log_flusher.init(access_log_fd, access_log_compress, access_log_level);
        for (const auto slot : shard_slots) log_flusher.add_ring(slot.at(shards).log_ring);
    }

    SourceLiveAccessLogSession source_live_session;
    SourceLiveAccessLogRingBinding source_live_bindings[kMaxShards]{};
    SourceLiveAccessLogHostRingBinding source_live_host_bindings[kMaxShards]{};
    const bool source_live_host_profile =
        source_live_format == AccessLogFormatProfile::DownstreamHost;
    range_int<0, kMaxShards + 1> source_live_ring_count;
    bool source_live_started = false;
    auto release_source_live_rings = [&]() {
        checked_index_range<kMaxShards> rings;
        if (!decltype(rings)::try_make(source_live_ring_count.value(), &rings))
            RUT_TRAP("SourceLive ring count outside shard capacity");
        bool success = true;
        for (const auto i : rings) {
            auto released = i.at(shards).release_live_access_log();
            if (!released) {
                write_str("Failed to release SourceLive access log ring for shard ");
                write_u64(i.to_u64());
                write_str(" (reason=");
                write_u32(std::to_underlying(released.error()));
                write_str(")\n");
                success = false;
            }
        }
        source_live_ring_count = range_constant<0>();
        return success;
    };
    const auto fail_source_live_startup = [&]() -> RunShardsOutcome {
        if (!release_source_live_rings())
            write_str("SourceLive access log startup cleanup was incomplete\n");
        shutdown_all_initialized();
        return {RunShardsOutcomeKind::Failure};
    };
    if (source_live_fd != nullptr) {
        for (const auto i : shard_slots) {
            const auto next_count = i + range_constant<1>();
            auto& shard = i.at(shards);
            auto ring = shard.init_live_access_log_ring();
            if (!ring) {
                write_str("Failed to init SourceLive access log ring for shard ");
                write_u64(i.to_u64());
                write_str(" (reason=");
                write_u32(std::to_underlying(ring.error()));
                write_str(")\n");
                return fail_source_live_startup();
            }
            // Rollback owns the base ring even if the Host sidecar allocation fails.
            source_live_ring_count = next_count;
            if (source_live_host_profile) {
                auto host_ring = shard.init_live_access_log_host_ring();
                if (!host_ring) {
                    write_str("Failed to init SourceLive Host sidecar for shard ");
                    write_u64(i.to_u64());
                    write_str(" (reason=");
                    write_u32(std::to_underlying(host_ring.error()));
                    write_str(")\n");
                    return fail_source_live_startup();
                }
                i.at(source_live_host_bindings) = shard.live_access_log_host_binding();
            } else {
                i.at(source_live_bindings) = shard.live_access_log_binding();
            }
        }
    }

    // Block SIGINT/SIGTERM so sigwait() can catch them race-free.
    // Must block before spawning threads (threads inherit the mask).
    sigset_t wait_set;
    sigemptyset(&wait_set);
    sigaddset(&wait_set, SIGINT);
    sigaddset(&wait_set, SIGTERM);
    if (consumer_file_path || tls_identity_path) sigaddset(&wait_set, SIGHUP);
    if (alternate_config) {
        sigaddset(&wait_set, SIGUSR1);
        sigaddset(&wait_set, SIGUSR2);
    }
    pthread_sigmask(SIG_BLOCK, &wait_set, nullptr);

    if (source_live_fd != nullptr) {
        const auto ring_count = source_live_ring_count.to<decltype(shard_count)>();
        auto started =
            source_live_host_profile
                ? source_live_session.start_host(static_cast<SourceAccessLogFd&&>(*source_live_fd),
                                                 source_live_host_bindings,
                                                 ring_count)
                : source_live_session.start(static_cast<SourceAccessLogFd&&>(*source_live_fd),
                                            source_live_bindings,
                                            ring_count);
        if (!started) {
            report_source_live_start_error(started.error());
            return fail_source_live_startup();
        }
        source_live_started = true;
        for (const auto slot : shard_slots) {
            auto& shard = slot.at(shards);
            const auto shard_id = slot.to<decltype(shard_count)>();
            auto attached = source_live_host_profile
                                ? shard.attach_live_access_log_host(&source_live_session, shard_id)
                                : shard.attach_live_access_log(&source_live_session, shard_id);
            if (!attached) {
                write_str("Failed to attach SourceLive access log producer for shard ");
                write_u32(shard_id);
                write_str(" (reason=");
                write_u32(std::to_underlying(attached.error()));
                write_str(")\n");
                const SourceLiveAccessLogFinishResult finished = source_live_session.finish();
                source_live_started = false;
                if (finished.status == SourceLiveAccessLogFinishStatus::Fatal)
                    report_source_live_fatal(finished.fatal);
                return fail_source_live_startup();
            }
        }
    }

    bool source_live_fatal_reported = false;
    auto finish_source_live = [&]() {
        bool success = true;
        if (source_live_started) {
            const SourceLiveAccessLogFinishResult finished = source_live_session.finish();
            source_live_started = false;
            if (finished.status != SourceLiveAccessLogFinishStatus::Success) {
                success = false;
                if (finished.status == SourceLiveAccessLogFinishStatus::Fatal &&
                    !source_live_fatal_reported) {
                    report_source_live_fatal(finished.fatal);
                    source_live_fatal_reported = true;
                } else if (finished.status == SourceLiveAccessLogFinishStatus::InvalidLifecycle) {
                    write_str(
                        "Failed to finish SourceLive access log session (invalid lifecycle)\n");
                }
            }
        }
        if (!release_source_live_rings()) success = false;
        return success;
    };

    auto finish_access_logs_and_shutdown = [&]() {
        bool success = true;
        if (access_log_fd >= 0) {
            log_flusher.stop();
            if (log_flusher.syslog_send_failures() != 0) {
                write_str("Access log syslog send failures: ");
                write_u64(range_int{log_flusher.syslog_send_failures()}
                              .max(range_constant<0>())
                              .to_u64());
                write_str("\n");
            }
            if (close(access_log_fd) != 0) {
                write_str("Failed to close access log output\n");
                success = false;
            }
            access_log_fd = -1;
        }
        if (!finish_source_live()) success = false;
        if (relay_stats_enabled) {
            if constexpr (requires {
                              shards[0].loop->relay_admissions;
                              shards[0].loop->relay_pulled_bytes;
                              shards[0].loop->relay_written_bytes;
                          }) {
                u64 admissions = 0;
                u64 pulled = 0;
                u64 written = 0;
                for (const auto i : shard_slots) {
                    admissions = TelemetryCounter{admissions}
                                     .plus(i.at(shards).loop->relay_admissions)
                                     .raw();
                    pulled =
                        TelemetryCounter{pulled}.plus(i.at(shards).loop->relay_pulled_bytes).raw();
                    written = TelemetryCounter{written}
                                  .plus(i.at(shards).loop->relay_written_bytes)
                                  .raw();
                }
                write_str("RUT_RELAY_STATS admissions=");
                write_u64(admissions);
                write_str(" pulled_bytes=");
                write_u64(pulled);
                write_str(" written_bytes=");
                write_u64(written);
                write_str("\n");
            }
        }
        if (relay_stats_enabled) {
            if constexpr (requires { shards[0].loop->study_relay_turns; }) {
                for (const auto i : shard_slots) {
                    const auto& loop = *i.at(shards).loop;
                    write_str("RUT_SMALL_PHASE_SAMPLES count=");
                    write_u64(loop.study_small_phase_samples);
                    write_str(" drops=");
                    write_u64(loop.study_small_phase_drops);
                    write_str("\n");
                    checked_index_range<4> small_phase_kinds;
                    if (!checked_index_range<4>::try_make(4, &small_phase_kinds))
                        RUT_TRAP("small phase kind range invariant violated");
                    checked_index_range<32> histogram_bins;
                    if (!checked_index_range<32>::try_make(32, &histogram_bins))
                        RUT_TRAP("small phase bin range invariant violated");
                    for (const auto kind : small_phase_kinds) {
                        write_str("RUT_SMALL_PHASE kind=");
                        write_u64(kind.to_u64());
                        write_str(" sum_us=");
                        write_u64(kind.at(loop.study_small_phase_sum_us));
                        write_str(" max_us=");
                        write_u64(kind.at(loop.study_small_phase_max_us));
                        write_str(" hist=");
                        for (const auto bin : histogram_bins) {
                            write_u64(bin.at(kind.at(loop.study_small_phase_hist)));
                            write_str(",");
                        }
                        write_str("\n");
                    }
                    write_str("RUT_PHASE_STATS cq_calls=");
                    write_u64(loop.study_cq_splice_calls);
                    write_str(" cq_bytes=");
                    write_u64(loop.study_cq_splice_bytes);
                    write_str(" cq_ns=");
                    write_u64(loop.study_cq_phase_ns);
                    write_str(" flush_ns=");
                    write_u64(loop.study_flush_phase_ns);
                    write_str("\n");
                    write_str("RUT_PIPE_STATS large=");
                    write_u64(loop.study_large_pipes);
                    write_str(" small=");
                    write_u64(loop.study_small_pipes);
                    write_str("\n");
                    write_str("RUT_SPLICE_STATS read_calls=");
                    write_u64(loop.study_splice_calls[0]);
                    write_str(" write_calls=");
                    write_u64(loop.study_splice_calls[1]);
                    write_str(" read_eagain=");
                    write_u64(loop.study_splice_eagain[0]);
                    write_str(" write_eagain=");
                    write_u64(loop.study_splice_eagain[1]);
                    write_str(" read_short=");
                    write_u64(loop.study_splice_short[0]);
                    write_str(" write_short=");
                    write_u64(loop.study_splice_short[1]);
                    write_str(" budget_write_polls=");
                    write_u64(loop.study_write_budget_polls);
                    write_str("\n");
                    checked_index_range<3> wait_kinds;
                    if (!checked_index_range<3>::try_make(3, &wait_kinds))
                        RUT_TRAP("wait kind range invariant violated");
                    for (const auto kind : wait_kinds) {
                        write_str("RUT_WAIT_STATS kind=");
                        write_u64(kind.to_u64());
                        write_str(" sum_ns=");
                        write_u64(kind.at(loop.study_wait_sum_ns));
                        write_str(" max_ns=");
                        write_u64(kind.at(loop.study_wait_max_ns));
                        write_str(" hist=");
                        for (const auto bin : histogram_bins) {
                            write_u64(bin.at(kind.at(loop.study_wait_hist)));
                            write_str(",");
                        }
                        write_str("\n");
                    }
                    checked_index_range<2> syscall_kinds;
                    if (!checked_index_range<2>::try_make(2, &syscall_kinds))
                        RUT_TRAP("syscall kind range invariant violated");
                    for (const auto kind : syscall_kinds) {
                        write_str("RUT_SYSCALL_STATS kind=");
                        write_u64(kind.to_u64());
                        write_str(" hist=");
                        for (const auto bin : histogram_bins) {
                            write_u64(bin.at(kind.at(loop.study_syscall_hist)));
                            write_str(",");
                        }
                        write_str("\n");
                    }
                    write_str("RUT_SCHED_STATS turns=");
                    write_u64(loop.study_relay_turns);
                    write_str(" yields=");
                    write_u64(loop.study_relay_yields);
                    write_str(" calls=");
                    write_u64(loop.study_relay_calls);
                    write_str(" probes=");
                    write_u64(loop.study_cq_probes);
                    write_str(" inspected=");
                    write_u64(loop.study_cq_entries);
                    write_str(" types=");
                    constexpr auto kYieldTypeSlots =
                        range_constant<sizeof(loop.study_yield_types) /
                                       sizeof(loop.study_yield_types[0])>();
                    checked_index_range<kYieldTypeSlots.value()> yield_types;
                    if (!decltype(yield_types)::try_make(kYieldTypeSlots.value(), &yield_types))
                        RUT_TRAP("yield type range invariant violated");
                    for (const auto type : yield_types) {
                        write_u64(type.at(loop.study_yield_types));
                        write_str(",");
                    }
                    write_str("\n");
                }
            }
        }
        for (const auto i : shard_slots) i.at(shards).shutdown();
        return success;
    };

    auto publish_consumers = [&]() {
        for (const auto i : shard_slots)
            i.at(shards).control.pending_consumers.store(active_consumers,
                                                         std::memory_order_release);
    };
    bool adopting = consumer_file_path != nullptr;
    bool reload_requested = false;
    bool tls_requested = false;
    bool tls_adopting = false;
    bool sni_adopting = false;
    bool endpoint_adopting = false;
    if (adopting) publish_consumers();

    // The gate holds spawned threads until every key context is ready.
    JweStartupGate jwe_gate(jwe_key, shard_count);
    JweStartupGate* gate = jwe_key.configured() ? &jwe_gate : nullptr;
    for (const auto i : shard_slots) {
        auto pin = -1;
        if (pin_cpus) pin = i.template to<decltype(pin)>();
        auto rc = i.at(shards).spawn(pin, gate);
        if (!rc) {
            write_str("Failed to spawn shard ");
            write_u32(i.template to<decltype(shard_count)>());
            write_error("", rc.error());
            // Stop all already-spawned shards
            ShardSlots spawned;
            if (!ShardSlots::try_make(i.value(), &spawned))
                RUT_TRAP("spawned shard prefix exceeds startup range");
            if (gate) gate->abort();
            for (const auto j : spawned) j.at(shards).stop();
            for (const auto j : spawned) j.at(shards).join();
            jwe_key.clear();
            if (!finish_access_logs_and_shutdown()) write_str("Startup cleanup was incomplete\n");
            return {RunShardsOutcomeKind::Failure};
        }
    }

    if (gate && !gate->finish()) {
        write_str("Failed to initialize shard JWE key contexts\n");
        for (const auto i : shard_slots) i.at(shards).join();
        jwe_key.clear();
        if (!finish_access_logs_and_shutdown()) write_str("Startup cleanup was incomplete\n");
        return {RunShardsOutcomeKind::Failure};
    }

    // Start access log background flusher (if configured).
    if (access_log_fd >= 0) {
        auto flusher_rc = log_flusher.start();
        if (!flusher_rc) {
            write_error("Failed to start access log flusher", flusher_rc.error());
            for (const auto i : shard_slots) i.at(shards).stop();
            for (const auto i : shard_slots) i.at(shards).join();
            if (!finish_access_logs_and_shutdown()) write_str("Startup cleanup was incomplete\n");
            return {RunShardsOutcomeKind::Failure};
        }
    }

    write_str("Listening on port ");
    write_u32(port);
    write_str(" with ");
    write_u32(shard_count);
    write_str(" shard(s)\n");
    if (hotload_uds.is_open()) {
        write_str("Hotload UDS: listening on ");
        write_str(hotload_opts.uds_path);
        write_str("\n");
        if (live_dns_config != nullptr) {
            write_str(
                "Hotload UDS: live program hotload disabled while live upstream DNS is active\n");
        }
    }

    ConfigReloadBatch<EventLoopType, kMaxShards> config_batch(shards, shard_count);
#ifdef RUT_ENABLE_JIT
    LiveProgramHotload<EventLoopType, kMaxShards> live_program_hotload(
        shards,
        shard_slots,
        range_int{shard_count}.value(),
        route_config,
        hotload_opts.startup_program,
        kEndpointStorePtr,
        hotload_opts.upstream_dns_server,
        hotload_opts.upstream_dns_port);
    const HotloadProgramHandler kProgramHandler = live_program_hotload.make_handler();
    const HotloadProgramHandler* const kProgramHandlerPtr =
        kLiveProgramHotloadEnabled ? &kProgramHandler : nullptr;
#endif
    u64 config_ticket = 0;
    bool config_pending = false;
    bool config_live_alternate = false;
    bool config_target_alternate = false;
    bool config_failed = false;
    auto finish_config_batch = [&]() {
        if (!config_pending) return true;
        const auto snapshot = config_batch.poll(config_ticket);
        if (snapshot.outcome == ConfigBatchOutcome::Pending ||
            snapshot.outcome == ConfigBatchOutcome::Stale || !config_batch.consume(config_ticket)) {
            write_str("Config switch failed\n");
            return false;
        }
        config_pending = false;
        if (snapshot.outcome == ConfigBatchOutcome::Partial) {
            write_str("Config switch failed\n");
            return false;
        }
        if (snapshot.outcome == ConfigBatchOutcome::Installed) {
            config_live_alternate = config_target_alternate;
            write_str(config_live_alternate ? "Config installed: alternate ticket="
                                            : "Config installed: primary ticket=");
            write_u64(config_ticket);
            write_str("\n");
        } else {
            write_str("Config switch rejected or cancelled\n");
        }
        return true;
    };
    auto stop_all_shards = [&]() {
        hotload_uds.close();
        if (config_pending) {
            [[maybe_unused]] const auto cancelled = config_batch.cancel_queued(config_ticket);
        }
        for (const auto i : shard_slots) i.at(shards).stop();
        for (const auto i : shard_slots) i.at(shards).join();
#ifdef RUT_ENABLE_JIT
        live_program_hotload.shutdown();
#endif
        endpoint_table_store.reclaim_retired();
        const bool batch_ok = finish_config_batch();
        return finish_access_logs_and_shutdown() && batch_ok;
    };

    // Poll for SIGINT/SIGTERM — signals remain blocked and sigtimedwait() is
    // race-free, while the bounded timeout lets the control thread observe a
    // fatal backend error from a shard instead of waiting forever in sigwait().
    i32 sig = 0;
    u32 failed_shard = shard_count;
    i32 backend_error = 0;
    SourceLiveAccessLogFatal source_live_fatal{};
    auto observe_source_live_failure = [&]() {
        if (source_live_fatal.kind != SourceLiveAccessLogFatalKind::None) return true;
        if (!source_live_started) return false;
        source_live_fatal = source_live_session.fatal();
        return source_live_fatal.kind != SourceLiveAccessLogFatalKind::None;
    };
    auto observe_backend_failure = [&]() {
        if (backend_error != 0) return true;
        for (const auto i : shard_slots) {
            const auto code = i.at(shards).backend_failure_code();
            if (code != 0) {
                failed_shard = i.template to<decltype(failed_shard)>();
                backend_error = code;
                return true;
            }
        }
        return false;
    };
    auto report_backend_failure = [&]() {
        write_str("Fatal I/O backend failure on shard ");
        write_u32(failed_shard);
        write_str(" (errno=");
        write_i32_bits(backend_error);
        write_str(")\n");
    };
    auto report_runtime_failures = [&]() {
        if (source_live_fatal.kind != SourceLiveAccessLogFatalKind::None &&
            !source_live_fatal_reported) {
            report_source_live_fatal(source_live_fatal);
            source_live_fatal_reported = true;
        }
        if (backend_error != 0) report_backend_failure();
    };
    for (;;) {
        struct timespec timeout = {0, 100'000'000};  // 100ms control-plane poll
#ifdef __APPLE__
        // Darwin has sigwait but no sigtimedwait. Only consume blocked signals
        // after observing one pending, so fatal backend/log errors remain polled.
        sigset_t pending;
        sig = -1;
        if (sigpending(&pending) == 0 &&
            (sigismember(&pending, SIGINT) || sigismember(&pending, SIGTERM) ||
             ((consumer_file_path || tls_identity_path) && sigismember(&pending, SIGHUP)) ||
             (alternate_config &&
              (sigismember(&pending, SIGUSR1) || sigismember(&pending, SIGUSR2))))) {
            const int error = sigwait(&wait_set, &sig);
            if (error != 0) {
                sig = -1;
                errno = error;
            }
        } else {
            nanosleep(&timeout, nullptr);
            errno = EAGAIN;
        }
#else
        sig = sigtimedwait(&wait_set, nullptr, &timeout);
#endif
        // A fatal backend state takes precedence over a concurrently queued
        // shutdown signal; otherwise the process could report a graceful exit.
        const bool source_live_failed = observe_source_live_failure();
        const bool backend_failed = observe_backend_failure();
        if (source_live_failed || backend_failed) break;
        if (sig == SIGINT || sig == SIGTERM) break;
        // A queued shutdown takes precedence over a reload received in the same poll.
        if (sig == SIGHUP) {
            sigset_t shutdown_pending;
            if (sigpending(&shutdown_pending) == 0 && (sigismember(&shutdown_pending, SIGINT) ||
                                                       sigismember(&shutdown_pending, SIGTERM))) {
                sig = sigismember(&shutdown_pending, SIGINT) ? SIGINT : SIGTERM;
                break;
            }
        }
        if (sig < 0 && errno != EAGAIN && errno != EINTR) {
            write_str("Failed to wait for shutdown signal\n");
            live_dns_query.close();
            if (!stop_all_shards()) write_str("Shutdown cleanup was incomplete\n");
            return {RunShardsOutcomeKind::Failure};
        }
        if (alternate_config && (sig == SIGUSR1 || sig == SIGUSR2)) {
            const bool target = sig == SIGUSR1;
            if (config_pending) {
                write_str("Config switch busy\n");
            } else if (target == config_live_alternate) {
                write_str(target ? "Config already active: alternate\n"
                                 : "Config already active: primary\n");
            } else {
                u64 next_ticket = 0;
                if (!next_tracked_ticket(config_ticket, &next_ticket)) {
                    write_str("Config switch failed\n");
                    config_failed = true;
                    break;
                }
                config_ticket = next_ticket;
                const auto start =
                    config_batch.begin(target ? alternate_config : route_config, config_ticket);
                if (start == ConfigBatchStart::Started) {
                    config_pending = true;
                    config_target_alternate = target;
                } else {
                    write_str("Config switch busy or unavailable\n");
                }
            }
        }
        if (config_pending &&
            config_batch.poll(config_ticket).outcome != ConfigBatchOutcome::Pending &&
            !finish_config_batch()) {
            config_failed = true;
            break;
        }
        if (sig == SIGHUP) {
            if (consumer_file_path) reload_requested = true;
            if (tls_identity_path) tls_requested = true;
        }
        if (tls_adopting) {
            bool pending_tls = false;
            for (const auto i : shard_slots)
                if (i.at(shards).control.tls_barrier_pending.load(std::memory_order_acquire))
                    pending_tls = true;
            if (!pending_tls) {
                tls_server->retired_ctx.reset();
                tls_adopting = false;
                write_str("TLS identity reload: complete\n");
            }
        }
        if (tls_requested && !tls_adopting && !sni_adopting && !endpoint_adopting
#ifdef RUT_ENABLE_JIT
            && !live_program_hotload.reclaim_barrier_pending
#endif
        ) {
            tls_requested = false;
            auto candidate = prepare_tls_identity_context(*tls_server, tls_identity_path);
            if (!candidate ||
                !publish_tls_identity_context(*tls_server, candidate.value().take())) {
                write_str("TLS identity reload: failed\n");
            } else {
                for (const auto i : shard_slots)
                    i.at(shards).control.tls_barrier_pending.store(true, std::memory_order_release);
                tls_adopting = true;
                write_str("TLS identity reload: published\n");
            }
        }
        if (adopting) {
            bool pending_adoption = false;
            for (const auto i : shard_slots) {
                if (i.at(shards).control.pending_consumers.load(std::memory_order_acquire))
                    pending_adoption = true;
            }
            if (!pending_adoption) {
                adopting = false;
                rut_crypto_clear_v1(spare_consumers->data, sizeof(spare_consumers->data));
                write_str("Consumer registry active on all shards\n");
            }
        }
        if (reload_requested && !adopting) {
            reload_requested = false;
            if (read_consumers(*spare_consumers)) {
                ConsumerFile* previous = active_consumers;
                active_consumers = spare_consumers;
                spare_consumers = previous;
                publish_consumers();
                adopting = true;
            } else {
                rut_crypto_clear_v1(spare_consumers->data, sizeof(spare_consumers->data));
                write_str("Consumer registry reload rejected\n");
            }
        }
        if (sni_adopting) {
            bool pending_sni = false;
            for (const auto i : shard_slots)
                if (i.at(shards).control.tls_barrier_pending.load(std::memory_order_acquire))
                    pending_sni = true;
            if (!pending_sni) {
                reclaim_retired_sni_cert_table(*tls_server);
                sni_adopting = false;
            }
        }
        if (endpoint_adopting) {
            bool pending_endpoint = false;
            for (const auto i : shard_slots) {
                if (i.at(shards).control.tls_barrier_pending.load(std::memory_order_acquire))
                    pending_endpoint = true;
            }
            if (!pending_endpoint) {
                endpoint_table_store.reclaim_retired();
                endpoint_adopting = false;
            }
        }
        if (hotload_uds.is_open()) {
#ifdef RUT_ENABLE_JIT
            [[maybe_unused]] const i64 kHotloadServed =
                hotload_uds.poll_and_serve(kEndpointStorePtr, tls_server, kProgramHandlerPtr, 0);
#else
            [[maybe_unused]] const i64 kHotloadServed =
                hotload_uds.poll_and_serve(kEndpointStorePtr, tls_server, 0);
#endif
        }
#ifdef RUT_ENABLE_JIT
        if (kProgramHandlerPtr != nullptr) {
            live_program_hotload.tick(tls_adopting || sni_adopting || endpoint_adopting);
        }
#endif
        if (tls_server != nullptr && tls_server->retired_sni_table && !tls_adopting &&
            !sni_adopting && !endpoint_adopting
#ifdef RUT_ENABLE_JIT
            && !live_program_hotload.reclaim_barrier_pending
#endif
        ) {
            for (const auto i : shard_slots)
                i.at(shards).control.tls_barrier_pending.store(true, std::memory_order_release);
            sni_adopting = true;
        }
        if (endpoint_table_store.has_retired() && !tls_adopting && !sni_adopting &&
            !endpoint_adopting
#ifdef RUT_ENABLE_JIT
            && !live_program_hotload.reclaim_barrier_pending
#endif
        ) {
            for (const auto i : shard_slots) {
                i.at(shards).control.tls_barrier_pending.store(true, std::memory_order_release);
            }
            endpoint_adopting = true;
        }
        live_dns_tick();
    }

    hotload_uds.close();
    live_dns_query.close();
    if (source_live_fatal.kind != SourceLiveAccessLogFatalKind::None || backend_error != 0 ||
        config_failed) {
        report_runtime_failures();
        if (!stop_all_shards()) write_str("Shutdown cleanup was incomplete\n");
        return {RunShardsOutcomeKind::Failure};
    }

    write_str("Draining connections (");
    write_u32(drain_secs);
    write_str("s)...\n");

    // Begin graceful drain on all shards.
    // Each shard will: respond with Connection: close on new requests,
    // probabilistically close idle connections, and exit when empty or
    // when the drain deadline is reached.
    if (config_pending) {
        [[maybe_unused]] const auto cancelled = config_batch.cancel_queued(config_ticket);
    }
    for (const auto i : shard_slots) i.at(shards).drain(drain_secs);

    // Wait for all shard threads to finish (they exit after drain completes).
    for (const auto i : shard_slots) i.at(shards).join();
#ifdef RUT_ENABLE_JIT
    live_program_hotload.shutdown();
#endif
    endpoint_table_store.reclaim_retired();
    const bool source_live_failed_during_drain = observe_source_live_failure();
    const bool backend_failed_during_drain = observe_backend_failure();

    if (source_live_failed_during_drain || backend_failed_during_drain) report_runtime_failures();
    const bool batch_succeeded = finish_config_batch();
    const bool cleanup_succeeded = finish_access_logs_and_shutdown() && batch_succeeded;

    if (source_live_failed_during_drain || backend_failed_during_drain || !cleanup_succeeded) {
        return {RunShardsOutcomeKind::Failure};
    }

    write_str("Shutdown complete.\n");
    return {RunShardsOutcomeKind::Success};
}

int main(int argc, char** argv) {
    // Before any listener, connection or shard thread exists: a client that
    // disconnects mid-response must not kill the process (see ignore_sigpipe).
    if (!rut::platform::ignore_sigpipe()) {
        write_str("Failed to ignore SIGPIPE\n");
        return 1;
    }
    // L4 proxy modes are isolated processes; reject HTTP options in their parser.
    using ModeArgumentIndex = range_int<1, __int128_t{INT_MAX} + 1>;
    for (auto i = ModeArgumentIndex::constant<1>(); i < argc;) {
        if (str_eq(argv[i.index()], "--tcp-proxy") || str_eq(argv[i.index()], "--udp-proxy") ||
            str_eq(argv[i.index()], "--mqtt-proxy") ||
            str_eq(argv[i.index()], "--tls-passthrough") ||
            str_eq(argv[i.index()], "--sni-target")) {
#ifdef __linux__
            return run_tcp_proxy_cli(argc,
                                     argv,
                                     str_eq(argv[i.index()], "--udp-proxy"),
                                     str_eq(argv[i.index()], "--mqtt-proxy"),
                                     str_eq(argv[i.index()], "--tls-passthrough") ||
                                         str_eq(argv[i.index()], "--sni-target"));
#else
            write_str(
                "--tcp-proxy, --udp-proxy, --mqtt-proxy, --tls-passthrough and --sni-target "
                "require Linux\n");
            return 1;
#endif
        }
        range_int<1, INT_MAX> body;
        if (!body.try_set(i.value())) RUT_TRAP("CLI argument cursor is terminal");
        i = body + range_constant<1>();
    }
    bool cli_port_present = false;
    u16 cli_port = 0;
    u32 shard_count = 0;  // 0 = auto-detect
    bool pin_cpus = true;
    u32 drain_secs = kDefaultDrainSecs;
    bool allow_limited_chunked_requests = false;
    u32 pool_prealloc = 0;  // 0 = fully lazy
    u32 connection_capacity = kDefaultConnectionCapacity;
    i64 http_cache_capacity = MemoryHttpCacheStore::kCapacity;
    bool http_cache_capacity_specified = false;
    bool upstream_idle_timeout_set = false;
    u32 upstream_idle_timeout = 0;
    u32 upstream_pool_capacity = UpstreamPool::kMaxConns;
    bool upstream_pool_capacity_specified = false;
    i32 upstream_max_requests = 0;
    bool upstream_max_requests_specified = false;
    const char* jwe_key_path = nullptr;
    bool h1_tls_reuse = false;
    const char* jwt_signing_key_file = nullptr;
    const char* jwt_signing_key_id = nullptr;
    const char* tls_identity_file = nullptr;
    const char* hotload_uds_path = nullptr;
    const char* tls_cert_path = nullptr;
    const char* tls_key_path = nullptr;
    const char* tls_client_ca_path = nullptr;
    const char* tls_client_crl_path = nullptr;
    bool tls_client_crl_verify_issuer = false;
    const char* config_path = nullptr;
    const char* alternate_path = nullptr;
    ListenerSpec source_listener{};
    bool source_listener_present = false;
    AccessLogSinkSpec source_access_log{};
    const char* access_log_path = nullptr;
    const char* access_log_syslog = nullptr;
    AccessLogSyslogFormat access_log_syslog_format = AccessLogSyslogFormat::Auto;
    bool cli_access_log_path_present = false;
    bool cli_access_log_path_only = false;
    bool access_log_compress = false;
    bool cli_access_log_compress_present = false;
    bool environment_access_log_compress_present = false;
    bool relay_stats_enabled = false;
    // Advertise HTTP/2 over ALPN. Opt-in for now: h2 serves static/return-status
    // routes; JIT-handler and proxy routes answer 503 over h2 (follow-up).
    bool offer_h2 = false;
    const char* grpc_web_path = nullptr;
    const char* grpc_json_path = nullptr;
    // Serve an aggregated Prometheus exposition at GET /metrics on the data
    // listener. Opt-in (internal metrics shouldn't be public by default).
    bool serve_metrics = false;
    i32 access_log_level = AccessLogFlusher::kDefaultLevel;
    bool cli_access_log_level_present = false;
    enum class BackendSelection : u8 { Auto, Epoll, IoUring };
    BackendSelection backend_selection = BackendSelection::Auto;
    bool backend_specified = false;
    bool live_dns_enabled = false;
    range_int<0, 3601> upstream_dns_stale_ttl;
    u32 upstream_dns_server = 0;
    u16 upstream_dns_port = 53;
    bool upstream_dns_specified = false;
    bool ebpf_plan_requested = false;
    const char* ebpf_output_prefix = nullptr;
    [[maybe_unused]] u32 opt_level = 2;  // JIT IR optimization level (0=low/fast-start .. 3=high)

    using ArgumentIndex = range_int<1, __int128_t{INT_MAX} + 1>;
    const auto next_argument = [](ArgumentIndex index) -> ArgumentIndex {
        range_int<1, INT_MAX> body;
        if (!body.try_set(index.value())) RUT_TRAP("CLI argument cursor is terminal");
        return body + range_constant<1>();
    };

    // Simple arg parsing: [port] [program.rut | --compile PATH]
    //                      [--shards N] [--no-pin] [--drain N]
    //                      [--max-connections-per-shard N] [--http-cache-entries-per-shard N]
    //                      [--upstream-keepalive-pool-size N]
    //                      [--tls-cert PATH] [--tls-key PATH] [--tls-client-ca PATH]
    //                      [--tls-client-crl PATH] [--tls-client-crl-verify-issuer]
    //                      [--consumer-registry-file PATH]
    //                      [--allow-limited-chunked-requests]
    //                      [--access-log PATH | --access-log-syslog ENDPOINT]
    //                      [--access-log-syslog-format rfc3164|rfc5424]
    //                      [--access-log-compress] [--access-log-path-only]
    //                      [--metrics]
    // --metrics: serve an aggregated Prometheus exposition at GET /metrics.
    //   NOTE: this RESERVES the /metrics path — GET /metrics (and /metrics/,
    //   /metrics?…) is served by the built-in endpoint ahead of route matching,
    //   shadowing any user route on that path. Non-GET methods are unaffected.
    for (auto i = ArgumentIndex::constant<1>(); i < argc; i = next_argument(i)) {
        const auto next = next_argument(i);
        if (str_eq(argv[i.index()], "--alternate-config")) {
            if (alternate_path || next >= argc || !argv[next.index()][0] ||
                starts_with_dash_dash(argv[next.index()])) {
                write_str("--alternate-config requires one source path\n");
                return 1;
            }
            i = next;
            alternate_path = argv[i.index()];
            continue;
        }
        if (str_eq(argv[i.index()], "--hotload-uds")) {
            if (hotload_uds_path != nullptr || next >= argc || !argv[next.index()][0] ||
                starts_with_dash_dash(argv[next.index()])) {
                write_str("--hotload-uds requires one nonempty socket path\n");
                return 1;
            }
            size_t uds_len = 0;
            if (!::safecpp::bounded_strlen(
                    argv[next.index()], HotloadUdsServer::kMaxPathCapacity, &uds_len) ||
                uds_len == 0) {
                write_str("--hotload-uds path must be 1 to 107 bytes\n");
                return 1;
            }
            i = next;
            hotload_uds_path = argv[i.index()];
            continue;
        }
        if (str_eq(argv[i.index()], "--h1-tls-reuse")) {
#ifndef __linux__
            write_str("--h1-tls-reuse is only supported on Linux\n");
            return 1;
#endif
            if (h1_tls_reuse) {
                write_str("--h1-tls-reuse may only be specified once\n");
                return 1;
            }
            h1_tls_reuse = true;
            continue;
        }
        if (str_eq(argv[i.index()], "--upstream-keepalive-max-requests")) {
            if (upstream_max_requests_specified || next >= argc ||
                !is_all_digits(argv[next.index()])) {
                write_str(
                    "--upstream-keepalive-max-requests requires one integer from 0 to "
                    "2147483647\n");
                return 1;
            }
            range_int<0, __int128_t{INT32_MAX} + 1> value;
            i = next;
            for (const char* p = argv[i.index()]; *p; ++p) {
                if (!append_cli_digit(value, *p)) {
                    write_str("--upstream-keepalive-max-requests must be at most 2147483647\n");
                    return 1;
                }
            }
            upstream_max_requests = value.to<i32>();
            upstream_max_requests_specified = true;
            continue;
        }
        if (str_eq(argv[i.index()], "--upstream-keepalive-idle-timeout")) {
            if (upstream_idle_timeout_set || next >= argc || !is_all_digits(argv[next.index()])) {
                write_str(
                    "--upstream-keepalive-idle-timeout requires one integer from 0 to "
                    "2147483647\n");
                return 1;
            }
            range_int<0, __int128_t{INT32_MAX} + 1> value;
            i = next;
            for (const char* p = argv[i.index()]; *p; ++p) {
                if (!append_cli_digit(value, *p)) {
                    write_str("--upstream-keepalive-idle-timeout must be at most 2147483647\n");
                    return 1;
                }
            }
            upstream_idle_timeout = value.to<u32>();
            upstream_idle_timeout_set = true;
            continue;
        }
        if (str_eq(argv[i.index()], "--upstream-dns-stale-ttl")) {
            if (live_dns_enabled || next >= argc || !is_all_digits(argv[next.index()])) {
                write_str("--upstream-dns-stale-ttl requires one integer from 0 to 3600\n");
                return 1;
            }
            range_int<0, 3601> value;
            i = next;
            for (const char* p = argv[i.index()]; *p; ++p) {
                if (!append_cli_digit(value, *p)) {
                    write_str("invalid --upstream-dns-stale-ttl\n");
                    return 1;
                }
            }
            upstream_dns_stale_ttl = value;
            live_dns_enabled = true;
            continue;
        }
        if (str_eq(argv[i.index()], "--upstream-dns-resolver")) {
            if (upstream_dns_specified || next >= argc) {
                write_str("--upstream-dns-resolver requires one IPv4:port argument\n");
                return 1;
            }
            i = next;
            SAFECPP_NUL_TERMINATED const char* value = argv[i.index()];
            const char* colon = strrchr(value, ':');
            char address[16]{};
            range_int<1, sizeof(address)> len;
            const auto admit_host_length = [&] [[nodiscard]] {
                uintptr_t distance;
                return colon &&
                       !sub_overflow(reinterpret_cast<uintptr_t>(colon),
                                     reinterpret_cast<uintptr_t>(value),
                                     &distance) &&
                       len.try_set(distance);
            };
            if (!admit_host_length() || !parse_cli_port(colon + 1, upstream_dns_port) ||
                upstream_dns_port == 0) {
                write_str("invalid --upstream-dns-resolver IPv4:port\n");
                return 1;
            }
            memcpy(address, value, len.to_u64());
            in_addr ip{};
            if (inet_pton(AF_INET, address, &ip) != 1 || ip.s_addr == 0) {
                write_str("invalid --upstream-dns-resolver IPv4:port\n");
                return 1;
            }
            upstream_dns_server = ip.s_addr;
            upstream_dns_specified = true;
            continue;
        }
        if (str_eq(argv[i.index()], "--allow-limited-chunked-requests")) {
            allow_limited_chunked_requests = true;
            continue;
        }
        if (str_eq(argv[i.index()], "--backend")) {
            if (backend_specified) {
                write_str("--backend specified twice\n");
                return 1;
            }
            if (next >= argc || !argv[next.index()][0] ||
                starts_with_dash_dash(argv[next.index()])) {
                write_str("--backend requires auto, epoll or io_uring\n");
                return 1;
            }
            i = next;
            const char* value = argv[i.index()];
            if (str_eq(value, "auto"))
                backend_selection = BackendSelection::Auto;
            else if (str_eq(value, "epoll"))
                backend_selection = BackendSelection::Epoll;
            else if (str_eq(value, "io_uring"))
                backend_selection = BackendSelection::IoUring;
            else {
                write_str("--backend must be auto, epoll or io_uring\n");
                return 1;
            }
#ifndef __linux__
            if (backend_selection != BackendSelection::Auto) {
                write_str("--backend epoll and io_uring require Linux\n");
                return 1;
            }
#endif
            backend_specified = true;
            continue;
        }
        if (str_eq(argv[i.index()], "--ebpf-plan")) {
            ebpf_plan_requested = true;
            continue;
        }
        if (str_eq(argv[i.index()], "--emit-ebpf")) {
            if (next >= argc || !argv[next.index()][0] ||
                starts_with_dash_dash(argv[next.index()])) {
                write_str("--emit-ebpf requires an output prefix\n");
                return 1;
            }
            if (ebpf_output_prefix) {
                write_str("--emit-ebpf specified twice\n");
                return 1;
            }
            i = next;
            ebpf_output_prefix = argv[i.index()];
            ebpf_plan_requested = true;
            continue;
        }
        if (is_all_digits(argv[i.index()])) {
            if (!parse_cli_port(argv[i.index()], cli_port)) {
                write_str("CLI listen port must be between 0 and 65535\n");
                return 1;
            }
            cli_port_present = true;
        } else if (argv[i.index()][0] != '-') {
            // A bare positional that isn't a pure number is the .rut program
            // path (e.g. "404.rut"). Flag handlers advance past their values below.
            config_path = argv[i.index()];
        }
        if (next < argc) {
            if (str_eq(argv[i.index()], "--compile")) {
                if (!argv[next.index()][0] || starts_with_dash_dash(argv[next.index()])) {
                    write_str("--compile requires a program path\n");
                    return 1;
                }
                i = next;
                config_path = argv[i.index()];
                continue;
            } else if (str_eq(argv[i.index()], "--consumer-registry-file")) {
                if (consumer_file_path || !argv[next.index()][0] ||
                    starts_with_dash_dash(argv[next.index()])) {
                    write_str("--consumer-registry-file requires one private snapshot path\n");
                    return 1;
                }
                i = next;
                consumer_file_path = argv[i.index()];
                continue;
            } else if (str_eq(argv[i.index()], "--shards")) {
                if (argv[next.index()][0] < '0' || argv[next.index()][0] > '9') {
                    write_str("--shards requires a numeric argument\n");
                    return 1;
                }
                i = next;
                range_int<0, __int128_t{UINT32_MAX} + 1> parsed;
                for (const char* p = argv[i.index()]; *p >= '0' && *p <= '9'; p++) {
                    if (!append_cli_digit(parsed, *p)) {
                        write_str("--shards value is out of range\n");
                        return 1;
                    }
                }
                if (!parsed.to(&shard_count)) return 1;
            } else if (str_eq(argv[i.index()], "--drain")) {
                if (argv[next.index()][0] < '0' || argv[next.index()][0] > '9') {
                    write_str("--drain requires a numeric argument\n");
                    return 1;
                }
                i = next;
                range_int<0, __int128_t{UINT32_MAX} + 1> parsed;
                for (const char* p = argv[i.index()]; *p >= '0' && *p <= '9'; p++) {
                    if (!append_cli_digit(parsed, *p)) {
                        write_str("--drain value is out of range\n");
                        return 1;
                    }
                }
                if (!parsed.to(&drain_secs)) return 1;
            } else if (str_eq(argv[i.index()], "--pool-prealloc")) {
                if (argv[next.index()][0] < '0' || argv[next.index()][0] > '9') {
                    write_str("--pool-prealloc requires a numeric argument\n");
                    return 1;
                }
                i = next;
                range_int<0, __int128_t{UINT32_MAX} + 1> parsed;
                for (const char* p = argv[i.index()]; *p >= '0' && *p <= '9'; p++) {
                    if (!append_cli_digit(parsed, *p)) {
                        write_str("--pool-prealloc value is out of range\n");
                        return 1;
                    }
                }
                if (!parsed.to(&pool_prealloc)) return 1;
            } else if (str_eq(argv[i.index()], "--http-cache-entries-per-shard")) {
                if (http_cache_capacity_specified || !is_all_digits(argv[next.index()])) {
                    write_str(
                        "--http-cache-entries-per-shard requires one power of two from 4 to "
                        "1024\n");
                    return 1;
                }
                range_int<0, 1025> parsed;
                for (const char* p = argv[next.index()]; *p; ++p) {
                    if (!append_cli_digit(parsed, *p)) {
                        write_str(
                            "--http-cache-entries-per-shard requires one power of two from 4 to "
                            "1024\n");
                        return 1;
                    }
                }
                if (!MemoryHttpCacheStore::valid_capacity(parsed.value())) {
                    write_str(
                        "--http-cache-entries-per-shard requires one power of two from 4 to "
                        "1024\n");
                    return 1;
                }
                http_cache_capacity = parsed.value();
                http_cache_capacity_specified = true;
                i = next;
            } else if (str_eq(argv[i.index()], "--max-connections-per-shard")) {
                if (next >= argc) {
                    write_str("--max-connections-per-shard capacity requires an argument\n");
                    return 1;
                }
                const char* value = argv[next.index()];
                if (!is_all_digits(value)) {
                    write_str(
                        "--max-connections-per-shard capacity requires a non-negative decimal "
                        "integer\n");
                    return 1;
                }
                range_int<0, __int128_t{kMaxConnectionCapacity} + 1> parsed;
                bool overflow = false;
                for (const char* p = value; *p; p++) {
                    if (!append_cli_digit(parsed, *p)) {
                        overflow = true;
                        break;
                    }
                }
                if (overflow || parsed.value() == 0) {
                    write_str("--max-connections-per-shard capacity must be between 1 and ");
                    write_u32(kMaxConnectionCapacity);
                    write_str("\n");
                    return 1;
                }
#ifndef __linux__
                // The macOS kqueue development backend has fixed connection storage.
                if (parsed.value() != range_int{kDefaultConnectionCapacity}.value()) {
                    write_str("--max-connections-per-shard capacity other than ");
                    write_u32(kDefaultConnectionCapacity);
                    write_str(" requires a Linux backend\n");
                    return 1;
                }
#endif
                connection_capacity = parsed.to<u32>();
                i = next;
            } else if (str_eq(argv[i.index()], "--upstream-keepalive-pool-size")) {
                if (upstream_pool_capacity_specified) {
                    write_str("--upstream-keepalive-pool-size specified twice\n");
                    return 1;
                }
                upstream_pool_capacity_specified = true;
                const char* value = argv[next.index()];
                if (!is_all_digits(value)) {
                    write_str(
                        "--upstream-keepalive-pool-size requires a decimal integer between 0 and "
                        "4096\n");
                    return 1;
                }
                using Capacity = range_int<0, range_int{UpstreamPool::kMaxConns}.to<i64>() + 1>;
                Capacity parsed;
                for (const char* p = value; *p; ++p) {
                    if (!append_cli_digit(parsed, *p)) {
                        write_str("--upstream-keepalive-pool-size must be between 0 and 4096\n");
                        return 1;
                    }
                }
                upstream_pool_capacity = parsed.to<u32>();
                i = next;
            } else if (str_eq(argv[i.index()], "--access-log")) {
                if (next >= argc || starts_with_dash_dash(argv[next.index()])) {
                    write_str("--access-log requires a path argument\n");
                    return 1;
                }
                i = next;
                access_log_path = argv[i.index()];
                cli_access_log_path_present = true;
            } else if (str_eq(argv[i.index()], "--access-log-syslog")) {
                if (starts_with_dash_dash(argv[next.index()])) {
                    write_str("--access-log-syslog requires an endpoint argument\n");
                    return 1;
                }
                i = next;
                access_log_syslog = argv[i.index()];
            } else if (str_eq(argv[i.index()], "--access-log-syslog-format")) {
                i = next;
                const char* format = argv[i.index()];
                if (str_eq(format, "rfc3164"))
                    access_log_syslog_format = AccessLogSyslogFormat::Rfc3164;
                else if (str_eq(format, "rfc5424"))
                    access_log_syslog_format = AccessLogSyslogFormat::Rfc5424;
                else {
                    write_str("--access-log-syslog-format requires rfc3164 or rfc5424\n");
                    return 1;
                }
            } else if (str_eq(argv[i.index()], "--jwe-key-file")) {
                if (jwe_key_path || next >= argc || !argv[next.index()][0] ||
                    starts_with_dash_dash(argv[next.index()])) {
                    write_str("--jwe-key-file requires one path\n");
                    return 1;
                }
                i = next;
                jwe_key_path = argv[i.index()];
            } else if (str_eq(argv[i.index()], "--jwt-signing-key-file")) {
                if (jwt_signing_key_file || next >= argc ||
                    starts_with_dash_dash(argv[next.index()])) {
                    write_str("--jwt-signing-key-file requires one path\n");
                    return 1;
                }
                i = next;
                jwt_signing_key_file = argv[i.index()];
            } else if (str_eq(argv[i.index()], "--jwt-signing-key-id")) {
                if (jwt_signing_key_id || next >= argc ||
                    starts_with_dash_dash(argv[next.index()])) {
                    write_str("--jwt-signing-key-id requires one ID\n");
                    return 1;
                }
                i = next;
                jwt_signing_key_id = argv[i.index()];
            } else if (str_eq(argv[i.index()], "--tls-identity-file")) {
                if (tls_identity_file || next >= argc ||
                    starts_with_dash_dash(argv[next.index()]) || argv[next.index()][0] == '\0') {
                    write_str("--tls-identity-file requires one nonempty path\n");
                    return 1;
                }
                i = next;
                tls_identity_file = argv[i.index()];
            } else if (str_eq(argv[i.index()], "--grpc-web-unary")) {
                if (grpc_web_path || next >= argc || !valid_grpc_web_path(argv[next.index()])) {
                    write_str("--grpc-web-unary requires one valid /package.Service/Method path\n");
                    return 1;
                }
                i = next;
                grpc_web_path = argv[i.index()];
            } else if (str_eq(argv[i.index()], "--grpc-json-unary")) {
                if (grpc_json_path || next >= argc || !valid_grpc_web_path(argv[next.index()])) {
                    write_str(
                        "--grpc-json-unary requires one valid /package.Service/Method path\n");
                    return 1;
                }
                i = next;
                grpc_json_path = argv[i.index()];
            } else if (str_eq(argv[i.index()], "--tls-cert")) {
                if (next >= argc || starts_with_dash_dash(argv[next.index()])) {
                    write_str("--tls-cert requires a path argument\n");
                    return 1;
                }
                i = next;
                tls_cert_path = argv[i.index()];
            } else if (str_eq(argv[i.index()], "--tls-key")) {
                if (next >= argc || starts_with_dash_dash(argv[next.index()])) {
                    write_str("--tls-key requires a path argument\n");
                    return 1;
                }
                i = next;
                tls_key_path = argv[i.index()];
            } else if (str_eq(argv[i.index()], "--tls-client-ca")) {
                if (next >= argc || starts_with_dash_dash(argv[next.index()])) {
                    write_str("--tls-client-ca requires a path argument\n");
                    return 1;
                }
                i = next;
                tls_client_ca_path = argv[i.index()];
            } else if (str_eq(argv[i.index()], "--tls-client-crl")) {
                if (next >= argc || starts_with_dash_dash(argv[next.index()])) {
                    write_str("--tls-client-crl requires a path argument\n");
                    return 1;
                }
                i = next;
                tls_client_crl_path = argv[i.index()];
            } else if (str_eq(argv[i.index()], "--access-log-level")) {
                if (argv[next.index()][0] < '0' || argv[next.index()][0] > '9') {
                    write_str("--access-log-level requires a numeric argument\n");
                    return 1;
                }
                i = next;
                range_int<0, __int128_t{INT32_MAX} + 1> parsed;
                for (const char* p = argv[i.index()]; *p >= '0' && *p <= '9'; p++) {
                    if (!append_cli_digit(parsed, *p)) {
                        write_str("--access-log-level must be at most 2147483647\n");
                        return 1;
                    }
                }
                access_log_level = parsed.to<decltype(access_log_level)>();
                cli_access_log_level_present = true;
            } else if (str_eq(argv[i.index()], "--opt")) {
                if (argv[next.index()][0] < '0' || argv[next.index()][0] > '9') {
                    write_str("--opt requires a numeric argument (0-3)\n");
                    return 1;
                }
                i = next;
                range_int<0, 4> parsed;
                for (const char* p = argv[i.index()]; *p >= '0' && *p <= '9'; p++) {
                    if (!append_cli_digit(parsed, *p)) {
                        write_str("--opt must be between 0 and 3\n");
                        return 1;
                    }
                }
                if (!parsed.to(&opt_level)) return 1;
            }
        }
        if (str_eq(argv[i.index()], "--no-pin")) pin_cpus = false;
        if (str_eq(argv[i.index()], "--access-log-compress")) {
            access_log_compress = true;
            cli_access_log_compress_present = true;
        }
        if (str_eq(argv[i.index()], "--access-log-path-only")) cli_access_log_path_only = true;
        if (str_eq(argv[i.index()], "--tls-client-crl-verify-issuer"))
            tls_client_crl_verify_issuer = true;
        if (str_eq(argv[i.index()], "--h2")) offer_h2 = true;
        if (str_eq(argv[i.index()], "--metrics")) serve_metrics = true;
        // Catch flags that require a value but appear as the last argument.
        if (next_argument(i) >= argc) {
            if (str_eq(argv[i.index()], "--compile") || str_eq(argv[i.index()], "--shards") ||
                str_eq(argv[i.index()], "--drain") || str_eq(argv[i.index()], "--pool-prealloc") ||
                str_eq(argv[i.index()], "--tls-identity-file") ||
                str_eq(argv[i.index()], "--grpc-web-unary") ||
                str_eq(argv[i.index()], "--grpc-json-unary") ||
                str_eq(argv[i.index()], "--tls-cert") || str_eq(argv[i.index()], "--tls-key") ||
                str_eq(argv[i.index()], "--jwe-key-file") ||
                str_eq(argv[i.index()], "--jwt-signing-key-file") ||
                str_eq(argv[i.index()], "--jwt-signing-key-id") ||
                str_eq(argv[i.index()], "--tls-client-ca") ||
                str_eq(argv[i.index()], "--tls-client-crl") ||
                str_eq(argv[i.index()], "--access-log") ||
                str_eq(argv[i.index()], "--access-log-level") ||
                str_eq(argv[i.index()], "--access-log-syslog") ||
                str_eq(argv[i.index()], "--access-log-syslog-format") ||
                str_eq(argv[i.index()], "--opt") ||
                str_eq(argv[i.index()], "--consumer-registry-file") ||
                str_eq(argv[i.index()], "--http-cache-entries-per-shard") ||
                str_eq(argv[i.index()], "--max-connections-per-shard") ||
                str_eq(argv[i.index()], "--upstream-keepalive-pool-size")) {
                if (str_eq(argv[i.index()], "--max-connections-per-shard"))
                    write_str("--max-connections-per-shard capacity requires an argument\n");
                else {
                    write_str(argv[i.index()]);
                    write_str(" requires an argument\n");
                }
                return 1;
            }
        }
    }

    if (alternate_path) {
#if !defined(RUT_ENABLE_JIT) || !defined(__linux__)
        write_str("--alternate-config requires Linux and JIT\n");
        return 1;
#else
        if (!config_path || !cli_port_present || ebpf_plan_requested || live_dns_enabled ||
            cli_access_log_path_present || access_log_syslog || consumer_file_path) {
            write_str(
                "--alternate-config requires a primary source and CLI port; logs, consumer "
                "registry, eBPF and live DNS are unsupported\n");
            return 1;
        }
        sigset_t alternate_set;
        sigemptyset(&alternate_set);
        sigaddset(&alternate_set, SIGUSR1);
        sigaddset(&alternate_set, SIGUSR2);
        if (pthread_sigmask(SIG_BLOCK, &alternate_set, nullptr) != 0) {
            write_str("Cannot block configuration signals\n");
            return 1;
        }
#endif
    }
    if (ebpf_plan_requested) {
        if (jwt_signing_key_file || jwt_signing_key_id) {
            write_str("eBPF plan diagnostics do not accept JWT signing key options\n");
            return 1;
        }
        if (jwe_key_path) {
            write_str("eBPF plan diagnostics do not accept JWE key options\n");
            return 1;
        }
#if !RUT_ENABLE_EBPF
        write_str("eBPF plans require Linux, RUT_ENABLE_JIT=ON and RUT_ENABLE_EBPF=ON\n");
        return 1;
#else
        if (!config_path) {
            write_str("eBPF plans require a .rut source program\n");
            return 1;
        }
        if (tls_identity_file || tls_cert_path || tls_key_path || tls_client_ca_path ||
            tls_client_crl_path || tls_client_crl_verify_issuer || offer_h2 || grpc_web_path ||
            grpc_json_path) {
            write_str(
                "eBPF plan diagnostics use source listener metadata; TLS/h2 CLI options are "
                "unsupported\n");
            return 1;
        }
#endif
    }

    if (consumer_file_path && !config_path) {
        write_str("Consumer registry requires a program and a reload signal\n");
        return 1;
    }
    if (consumer_file_path || tls_identity_file) {
        // All later workers inherit the mask. Only the control thread consumes SIGHUP.
        sigset_t reload_set;
        sigemptyset(&reload_set);
        sigaddset(&reload_set, SIGHUP);
        if (pthread_sigmask(SIG_BLOCK, &reload_set, nullptr) != 0) {
            write_str("Consumer registry requires a program and a reload signal\n");
            return 1;
        }
    }

    // Environment variable override: RUE_ACCESS_LOG_COMPRESS=1
    // getenv without stdlib — scan environ directly.
    {
        extern char** environ;
        static const char kEnv[] = "RUE_ACCESS_LOG_COMPRESS=1";
        for (char** e = environ; *e; e++) {
            if (str_eq(*e, kEnv)) {
                access_log_compress = true;
                environment_access_log_compress_present = true;
                break;
            }
        }
        static const char kRelayEnv[] = "RUT_BENCH_RELAY_STATS=1";
        for (char** e = environ; *e; e++) {
            if (str_eq(*e, kRelayEnv)) {
                relay_stats_enabled = true;
                break;
            }
        }
    }

#ifdef __APPLE__
    // A single shard keeps the local development footprint small. Darwin's
    // SO_REUSEPORT does not provide Linux's listener load balancing contract.
    if (shard_count == 0) shard_count = 1;
    if (shard_count != 1) {
        write_str("macOS development mode supports --shards 1 only\n");
        return 1;
    }
    pin_cpus = false;
#else
    if (shard_count == 0) shard_count = detect_cpu_count();
#endif
    if (shard_count > kMaxShards) shard_count = kMaxShards;

    if ((jwt_signing_key_file && !jwt_signing_key_id) ||
        (!jwt_signing_key_file && jwt_signing_key_id)) {
        write_str("--jwt-signing-key-file and --jwt-signing-key-id must be provided together\n");
        return 1;
    }
    RsaSigningKey signing_key;
    Str signing_id{};
    if (jwt_signing_key_file) {
        range_int<0, 130> size;
        while (jwt_signing_key_id[size.index()] && size <= 128) {
            const char c = jwt_signing_key_id[size.index()];
            if (c < 0x21 || c > 0x7e) {
                write_str("invalid JWT signing key ID\n");
                return 1;
            }
            ++size;
        }
        if (size == 0 || size > 128 || !signing_key.load(jwt_signing_key_file)) {
            write_str("invalid JWT signing key configuration\n");
            return 1;
        }
        signing_id = {jwt_signing_key_id, size.value()};
    }

    if (tls_identity_file && (tls_cert_path || tls_key_path || tls_client_ca_path ||
                              tls_client_crl_path || tls_client_crl_verify_issuer)) {
        write_str(
            "--tls-identity-file cannot be combined with other TLS identity or client trust "
            "options\n");
        return 1;
    }
    if (tls_identity_file && hotload_uds_path) {
        write_str("--tls-identity-file cannot be combined with --hotload-uds\n");
        return 1;
    }
    if (grpc_web_path && grpc_json_path) {
        write_str("--grpc-web-unary and --grpc-json-unary are mutually exclusive\n");
        return 1;
    }
    if (grpc_json_path && (!tls_cert_path || !tls_key_path || !offer_h2)) {
        write_str("--grpc-json-unary requires TLS and --h2\n");
        return 1;
    }
    if (grpc_web_path && (!tls_cert_path || !tls_key_path || !offer_h2)) {
        write_str("--grpc-web-unary requires TLS and --h2\n");
        return 1;
    }
    if ((tls_cert_path && !tls_key_path) || (!tls_cert_path && tls_key_path)) {
        write_str("--tls-cert and --tls-key must be provided together\n");
        return 1;
    }
    if (tls_client_ca_path && (!tls_cert_path || !tls_key_path)) {
        write_str("--tls-client-ca requires --tls-cert and --tls-key\n");
        return 1;
    }

    if (tls_client_crl_path && !tls_client_ca_path) {
        write_str("--tls-client-crl requires --tls-client-ca\n");
        return 1;
    }

    if (tls_client_crl_verify_issuer && !tls_client_crl_path) {
        write_str("--tls-client-crl-verify-issuer requires --tls-client-crl\n");
        return 1;
    }

    TlsServerOwner tls_server;
    if (tls_identity_file || (tls_cert_path && tls_key_path)) {
        auto tls_result =
            tls_identity_file
                ? create_tls_server_context_from_identity_file(tls_identity_file, offer_h2)
                : create_tls_server_context(tls_cert_path,
                                            tls_key_path,
                                            offer_h2,
                                            tls_client_ca_path,
                                            tls_client_crl_path,
                                            tls_client_crl_verify_issuer);
        if (!tls_result) {
            write_error("Failed to initialize TLS", tls_result.error());
            return 1;
        }
        tls_server = tls_result.value().take();
        write_str("TLS: enabled\n");
        if (tls_client_ca_path) write_str("TLS client certificate verification: required\n");
        if (tls_client_crl_path) write_str("TLS client leaf CRL verification: required\n");
    }

    // Compile in a separate process and load native code/configuration.
    // Keep the owner alive until every shard has joined and keep the
    // 1.28 MB RouteConfig off the stack.
    const RouteConfig* route_config = nullptr;
    const RouteConfig* alternate_config = nullptr;
#ifdef RUT_ENABLE_JIT
    MappedArray<NativeProgram> program_storage;
    auto program_allocation = program_storage.init(alternate_path ? 2 : 1);
    if (!program_allocation) {
        write_error("Failed to allocate native program", program_allocation.error());
        return 1;
    }
    NativeProgram& program = program_storage[0];
    struct ProgramCleanup {
        MappedArray<NativeProgram>& storage;
        bool primary = false;
        bool alternate = false;
        ~ProgramCleanup() {
            if (alternate) storage[1].destroy();
            if (primary) storage[0].destroy();
        }
    } program_cleanup{program_storage};
    if (config_path) {
        char msg[512];
        if (!load_native_program(config_path,
                                 program,
                                 msg,
                                 sizeof(msg),
                                 bounded_remainder<256>(opt_level).to<u8>(),
                                 ebpf_plan_requested,
                                 upstream_dns_server,
                                 upstream_dns_port,
                                 alternate_path != nullptr)) {
            write_str("Failed to load ");
            write_str(config_path);
            write_str(": ");
            write_str(msg);
            write_str("\n");
            return 1;
        }
        program_cleanup.primary = true;
        if (alternate_path) {
            if (!load_native_program(alternate_path,
                                     program_storage[1],
                                     msg,
                                     sizeof(msg),
                                     bounded_remainder<256>(opt_level).to<u8>(),
                                     false,
                                     upstream_dns_server,
                                     upstream_dns_port,
                                     true)) {
                write_str("Failed to load alternate config: ");
                write_str(msg);
                write_str("\n");
                return 1;
            }
            program_cleanup.alternate = true;
            alternate_config = &program_storage[1].config;
        }
        if (ebpf_plan_requested) {
            bool ok;
            if (ebpf_output_prefix) {
                ok = export_ebpf_bytecode(program, ebpf_output_prefix, msg, sizeof(msg));
                if (!ok) {
                    write_str(msg);
                    write_str("\n");
                }
            } else
                ok = write_ebpf_plan_json(program, STDOUT_FILENO);
            return ok ? 0 : 1;
        }
        if (live_dns_enabled) {
            using UpstreamSlots = checked_index_range<RouteConfig::kMaxUpstreams>;
            UpstreamSlots upstreams;
            if (!UpstreamSlots::try_make(program.config.upstream_count, &upstreams)) {
                write_str("invalid upstream count for live DNS\n");
                return 1;
            }
            live_dns_stale_ms = upstream_dns_stale_ttl.scaled_by<1000>().to_u64();
            live_dns_server = upstream_dns_server;
            live_dns_port = upstream_dns_port;
            live_dns_resolver.init();
            for (const auto upstream : upstreams) {
                const auto& target = upstream.at(program.config.upstreams);
                if (!target.dns_host[0]) continue;
                using AddressSlots = checked_index_range<kMaxDnsAddresses>;
                AddressSlots address_slots;
                if (target.addr_count == 0 ||
                    !AddressSlots::try_make(target.addr_count, &address_slots) ||
                    target.addrs[0].sin_addr.s_addr == 0 || target.tls.enabled || target.http2 ||
                    !target.failover_mask.empty() || target.hc_enabled ||
                    target.passive_health.enabled || target.hc_require_initial_success ||
                    target.minimum_healthy_weight_percent) {
                    write_str(
                        "live upstream DNS requires 1–8 IPv4 addresses and no TLS, H2, failover or "
                        "health checks\n");
                    return 1;
                }
                auto& slot = upstream.at(live_dns_control.slots);
                slot.enabled = true;
                DnsResult addresses{};
                for (const auto address : address_slots)
                    address.at(addresses.addresses) = address.at(target.addrs).sin_addr.s_addr;
                const auto expires = upstream.at(program.dns_expires);
                if (!slot.snapshot.set(addresses.addresses,
                                       address_slots.size().to<decltype(slot.snapshot.count)>(),
                                       live_dns_deadline(expires))) {
                    write_str("invalid live upstream DNS addresses\n");
                    return 1;
                }
                upstream.at(live_dns_next) = expires;
            }
            live_dns_config = &program.config;
        }
        route_config = &program.config;
        source_listener_present = program.has_listener;
        if (source_listener_present) source_listener = program.listener;
        source_access_log = program.access_log;
        write_str("Loaded program: ");
        write_str(config_path);
        write_str(" (opt O");
        write_u32(opt_level);
        write_str(")\n");
    } else {
        write_str("No .rut program given — serving default routes only.\n");
    }
#else
    if (config_path) {
        write_str("This build has no JIT (RUT_ENABLE_JIT=OFF); cannot load ");
        write_str(config_path);
        write_str("\n");
        return 1;
    }
#endif

    const char* syslog_error = nullptr;
    if (access_log_syslog) {
        if (cli_access_log_path_present || source_access_log.present)
            syslog_error = "--access-log-syslog conflicts with --access-log and source accessLog\n";
        else if (access_log_compress || cli_access_log_level_present)
            syslog_error = "--access-log-syslog does not support compression options\n";
    } else if (access_log_syslog_format != AccessLogSyslogFormat::Auto) {
        syslog_error = "--access-log-syslog-format requires --access-log-syslog\n";
    }
    if (syslog_error) {
        write_str(syslog_error);
        return 1;
    }

    AccessLogStartupInputs access_log_inputs{};
    access_log_inputs.source = source_access_log;
    access_log_inputs.cli_path_present = cli_access_log_path_present;
    access_log_inputs.cli_path = access_log_path;
    access_log_inputs.cli_compression_present = cli_access_log_compress_present;
    access_log_inputs.cli_compression = access_log_compress;
    access_log_inputs.cli_level_present = cli_access_log_level_present;
    access_log_inputs.cli_level = access_log_level;
    access_log_inputs.environment_compression_present = environment_access_log_compress_present;
    access_log_inputs.cli_path_only = cli_access_log_path_only && !access_log_syslog;
    auto resolved_access_log = resolve_access_log_startup(access_log_inputs);
    if (!resolved_access_log) {
        switch (resolved_access_log.error()) {
            case AccessLogStartupResolutionError::InvalidSourceSpec:
                write_str("Invalid source accessLog metadata\n");
                break;
            case AccessLogStartupResolutionError::InvalidCliPath:
                write_str("Invalid --access-log path metadata\n");
                break;
            case AccessLogStartupResolutionError::ConflictingCliPath:
                write_str("Conflicting source accessLog and --access-log\n");
                break;
            case AccessLogStartupResolutionError::ConflictingCliCompression:
                write_str("Conflicting source accessLog and --access-log-compress\n");
                break;
            case AccessLogStartupResolutionError::ConflictingCliLevel:
                write_str("Conflicting source accessLog and --access-log-level\n");
                break;
            case AccessLogStartupResolutionError::ConflictingEnvironmentCompression:
                write_str("Conflicting source accessLog and RUE_ACCESS_LOG_COMPRESS=1\n");
                break;
            case AccessLogStartupResolutionError::CliPathOnlyRequiresLegacyLog:
                write_str("--access-log-path-only requires --access-log\n");
                break;
            case AccessLogStartupResolutionError::ConflictingCliPathOnly:
                write_str("Conflicting source accessLog and --access-log-path-only\n");
                break;
        }
        return 1;
    }

    SourceAccessLogFd source_live_fd;
    if (resolved_access_log->mode == AccessLogStartupMode::SourceLive) {
        auto source_fd = open_source_access_log(resolved_access_log->source_live);
        if (!source_fd) {
            write_str("Failed to open source accessLog: ");
            write_str(resolved_access_log->source_live.path);
            switch (source_fd.error().kind) {
                case SourceAccessLogOpenErrorKind::InvalidSpec:
                    write_str(" (invalid metadata)");
                    break;
                case SourceAccessLogOpenErrorKind::OpenFailed:
                    write_str(" (open failed, errno=");
                    write_i32_bits(source_fd.error().system_error);
                    write_str(")");
                    break;
                case SourceAccessLogOpenErrorKind::StatFailed:
                    write_str(" (fstat failed, errno=");
                    write_i32_bits(source_fd.error().system_error);
                    write_str(")");
                    break;
                case SourceAccessLogOpenErrorKind::NotRegularFile:
                    write_str(" (target is not a regular file)");
                    break;
            }
            write_str("\n");
            return 1;
        }
        source_live_fd = static_cast<SourceAccessLogFd&&>(source_fd.value());
    }

    access_log_path = resolved_access_log->mode == AccessLogStartupMode::LegacyCli
                          ? resolved_access_log->legacy_path
                          : nullptr;
    if (resolved_access_log->mode == AccessLogStartupMode::LegacyCli) {
        access_log_compress = resolved_access_log->legacy_compression;
        access_log_level = resolved_access_log->legacy_level;
    }

    const ListenerTransport cli_transport =
        tls_server != nullptr ? ListenerTransport::Tls : ListenerTransport::Cleartext;
    auto resolved_listener = resolve_listener_spec(
        source_listener_present, source_listener, cli_port_present, cli_port, cli_transport);
    if (!resolved_listener) {
        if (resolved_listener.error() == ListenerResolutionError::ConflictingTransport)
            write_str("Conflicting source cleartext listener and CLI TLS\n");
        else if (resolved_listener.error() == ListenerResolutionError::InvalidListenerSpec)
            write_str("Invalid source or CLI listener metadata\n");
        else
            write_str("Conflicting source and CLI listen ports\n");
        return 1;
    }
    const ListenerSpec listener = resolved_listener.value();
    if ((listener.transport == ListenerTransport::Tls) != (tls_server != nullptr)) {
        write_str("Resolved listener transport does not match CLI TLS settings\n");
        return 1;
    }
#ifdef RUT_ENABLE_JIT
    if (route_config != nullptr) {
        // Loading is side-effect free with respect to live Cache state. This
        // startup installation is the activation boundary (no shard exists
        // yet); live reload must pair the same call with its config swap and
        // RCU lifetime handoff.
        activate_native_program(program);
    }
#endif

    // Fail fast on a shard-pinned timer that can never fire with this
    // --shards value (selector >= shard_count) instead of serving with a
    // silently dead timer.
    if (route_config != nullptr) {
        const i32 bad = route_config->first_out_of_range_timer_shard(shard_count);
        if (bad >= 0) {
            write_str("Timer '");
            write_str(route_config->timers[bad].name);
            write_str("' pins shard ");
            write_i32_bits(route_config->timers[bad].shard);
            write_str(" but only ");
            write_u32(shard_count);
            write_str(" shard(s) are configured\n");
            return 1;
        }
    }

    JweStartupKey jwe_key;
    if (jwe_key_path && !jwe_key.load(jwe_key_path)) {
        write_str("Failed to load JWE key file\n");
#ifdef RUT_ENABLE_JIT
        program.destroy();
#endif
        return 1;
    }
    const SigningStartupConfig signing_startup{jwt_signing_key_file ? &signing_key : nullptr,
                                               signing_id};
    signing_startup_config = &signing_startup;
    RunShardsOutcome outcome{};
    const bool access_log_path_only =
        resolved_access_log->legacy_path_only || (access_log_syslog && cli_access_log_path_only);
    SourceAccessLogFd* source_live_fd_ptr =
        resolved_access_log->mode == AccessLogStartupMode::SourceLive ? &source_live_fd : nullptr;
    const AccessLogFormatProfile source_live_format =
        resolved_access_log->mode == AccessLogStartupMode::SourceLive
            ? resolved_access_log->source_live.format
            : AccessLogFormatProfile::None;
    HotloadStartupOptions hotload_opts{};
    hotload_opts.uds_path = hotload_uds_path;
    hotload_opts.upstream_dns_server = upstream_dns_server;
    hotload_opts.upstream_dns_port = upstream_dns_port;
#ifdef RUT_ENABLE_JIT
    hotload_opts.startup_program = config_path ? &program : nullptr;
    hotload_opts.alternate_program = alternate_config ? &program_storage[1] : nullptr;
#endif
#ifdef __APPLE__
    write_str(tls_server ? "Backend: kqueue (TLS, macOS development)\n"
                         : "Backend: kqueue (macOS development)\n");
    outcome = run_shards<KqueueEventLoop>(listener,
                                          shard_count,
                                          pin_cpus,
                                          allow_limited_chunked_requests,
                                          drain_secs,
                                          pool_prealloc,
                                          connection_capacity,
                                          upstream_idle_timeout_set,
                                          upstream_idle_timeout,
                                          upstream_pool_capacity,
                                          http_cache_capacity,
                                          upstream_max_requests,
                                          h1_tls_reuse,
                                          tls_server.get(),
                                          tls_identity_file,
                                          grpc_web_path,
                                          grpc_json_path,
                                          false,
                                          access_log_path,
                                          access_log_compress,
                                          access_log_level,
                                          access_log_path_only,
                                          access_log_syslog,
                                          access_log_syslog_format,
                                          source_live_fd_ptr,
                                          source_live_format,
                                          route_config,
                                          alternate_config,
                                          serve_metrics,
                                          relay_stats_enabled,
                                          jwe_key,
                                          hotload_opts);
#else
    // io_uring now terminates TLS too (event-loop TlsEngine), so it is preferred
    // whenever available — TLS no longer forces the epoll fallback.
    const bool use_io_uring = backend_selection != BackendSelection::Epoll && detect_io_uring();
    if (backend_selection == BackendSelection::IoUring && !use_io_uring) {
        write_str("--backend io_uring requested, but io_uring is unavailable\n");
        return 1;
    }
    if (use_io_uring) {
        write_str(tls_server ? "Backend: io_uring (TLS)\n" : "Backend: io_uring\n");
        outcome = run_shards<IoUringEventLoop>(
            listener,
            shard_count,
            pin_cpus,
            allow_limited_chunked_requests,
            drain_secs,
            pool_prealloc,
            connection_capacity,
            upstream_idle_timeout_set,
            upstream_idle_timeout,
            upstream_pool_capacity,
            http_cache_capacity,
            upstream_max_requests,
            h1_tls_reuse,
            tls_server.get(),
            tls_identity_file,
            grpc_web_path,
            grpc_json_path,
            tls_server != nullptr && backend_selection == BackendSelection::Auto,
            access_log_path,
            access_log_compress,
            access_log_level,
            access_log_path_only,
            access_log_syslog,
            access_log_syslog_format,
            source_live_fd_ptr,
            source_live_format,
            route_config,
            alternate_config,
            serve_metrics,
            relay_stats_enabled,
            jwe_key,
            hotload_opts);
        if (outcome.kind == RunShardsOutcomeKind::IoUringStartupFailure && tls_server &&
            backend_selection == BackendSelection::Auto) {
            write_str("Backend: io_uring TLS startup failed; falling back to epoll (TLS)\n");
            outcome = run_shards<EpollEventLoop>(listener,
                                                 shard_count,
                                                 pin_cpus,
                                                 allow_limited_chunked_requests,
                                                 drain_secs,
                                                 pool_prealloc,
                                                 connection_capacity,
                                                 upstream_idle_timeout_set,
                                                 upstream_idle_timeout,
                                                 upstream_pool_capacity,
                                                 http_cache_capacity,
                                                 upstream_max_requests,
                                                 h1_tls_reuse,
                                                 tls_server.get(),
                                                 tls_identity_file,
                                                 grpc_web_path,
                                                 grpc_json_path,
                                                 false,
                                                 access_log_path,
                                                 access_log_compress,
                                                 access_log_level,
                                                 access_log_path_only,
                                                 access_log_syslog,
                                                 access_log_syslog_format,
                                                 source_live_fd_ptr,
                                                 source_live_format,
                                                 route_config,
                                                 alternate_config,
                                                 serve_metrics,
                                                 relay_stats_enabled,
                                                 jwe_key,
                                                 hotload_opts);
        }
    } else {
        write_str(tls_server ? "Backend: epoll (TLS)\n" : "Backend: epoll\n");
        outcome = run_shards<EpollEventLoop>(listener,
                                             shard_count,
                                             pin_cpus,
                                             allow_limited_chunked_requests,
                                             drain_secs,
                                             pool_prealloc,
                                             connection_capacity,
                                             upstream_idle_timeout_set,
                                             upstream_idle_timeout,
                                             upstream_pool_capacity,
                                             http_cache_capacity,
                                             upstream_max_requests,
                                             h1_tls_reuse,
                                             tls_server.get(),
                                             tls_identity_file,
                                             grpc_web_path,
                                             grpc_json_path,
                                             false,
                                             access_log_path,
                                             access_log_compress,
                                             access_log_level,
                                             access_log_path_only,
                                             access_log_syslog,
                                             access_log_syslog_format,
                                             source_live_fd_ptr,
                                             source_live_format,
                                             route_config,
                                             alternate_config,
                                             serve_metrics,
                                             relay_stats_enabled,
                                             jwe_key,
                                             hotload_opts);
    }
#endif
    signing_startup_config = nullptr;
#ifdef RUT_ENABLE_JIT
    // Shards have joined inside run_shards; safe to release native code
    // and the owned configuration.
#endif
    return outcome.exit_code();
}
