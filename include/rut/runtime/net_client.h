#pragma once
#include "core/expected.h"
#include "rut/common/range_int.h"
#include "rut/common/upstream_tls.h"
#include "rut/runtime/arena.h"
#include "rut/runtime/dns.h"
#include "rut/runtime/error.h"
#include "rut/runtime/tls.h"

#include <pthread.h>

namespace rut {
struct NetEndpoint {
    char address[255]{};
    char dns_server[16]{};
    u16 dns_port = 53;
    u16 port = 0;
    u32 pool_idle_ms = 0;
    UpstreamTlsSpec tls{};
};
bool net_endpoint(Str configuration, bool datagram, NetEndpoint& endpoint);
enum class NetOp : u8 { Tcp, Udp, Send, Receive, ReadExactly, ReadLine, Close, Release };
struct NetReply {
    static constexpr i32 kPending = INT32_MIN;
    i32 status = -1;  // 0 complete; -1 transport, -2 timeout, -3 capacity, -4 invalid
    u32 retry_ms = 0;
    u32 scalar = 0;
    u32 length = 0;
    char bytes[8192]{};
};
// One producer shard, one bounded nonblocking I/O worker. Handles and sockets
// belong to an HTTP request/stream generation. Only explicitly released clean
// transports may enter the worker-owned idle pool; handles are never pooled.
class NetClientWorker {
public:
    static constexpr u32 kCapacity = 16;
    static constexpr u32 kMaxBytes = 8192;
    NetClientWorker() = default;
    NetClientWorker(const NetClientWorker&) = delete;
    NetClientWorker& operator=(const NetClientWorker&) = delete;
    ~NetClientWorker() { stop(); }
    core::Expected<void, Error> start();
    void stop();
    void cancel(u32 owner, u64 generation = 0);
    void adopt_config(const void* config);
    [[nodiscard]] NetReply call(u32 owner,
                                u64 generation,
                                NetOp operation,
                                u32 handle,
                                const NetEndpoint* endpoint,
                                Str bytes,
                                i32 amount,
                                u64 now_ms,
                                u32 timeout_ms,
                                const void* config = nullptr);

private:
    static constexpr i64 kMaxTimeoutMs = 60000;
    using TimeoutMs = range_int<1, kMaxTimeoutMs + 1>;
    using IoCount = range_int<0, range_int{kMaxBytes}.template to<i64>() + 1>;
    enum Phase : u8 { Empty, Queued, Running, Done, Idle, Cancelled };
    struct Slot {
        u32 phase = Empty;
        u32 owner = 0, token = 0;
        u64 generation = 0, started = 0, pool_epoch = 0;
        TimeoutMs timeout_ms;
        IoCount amount, offset, buffered;
        NetOp operation = NetOp::Tcp;
        bool datagram = false, eof = false, dns_ready = false;
        NetEndpoint endpoint{};
        DnsQuery dns{};
        u32 resolved = 0, address_index = 0;
        u64 dns_expires = 0;
        NetReply reply{};
        char pending[kMaxBytes]{};
        IoCount pending_length;
        char buffer[kMaxBytes]{};
        bool (*step)(Slot&) = nullptr;
        int fd = -1;
        TlsClientContext tls{};
        TlsSessionOwner ssl;
    };
    struct Parked {
        NetEndpoint endpoint{};
        u64 epoch = 0, since = 0, dns_expires = 0;
        u32 resolved = 0;
        int fd = -1;
        TlsClientContext tls{};
        TlsSessionOwner ssl;
    };
    DnsResolver resolver{};
    Parked parked[kCapacity]{};  // touched only by the worker
    u64 pool_epoch = 1;
    uintptr_t pool_config_token = 0;  // producer shard identity token only
    MmapArena storage;
    Slot* slots = nullptr;
    pthread_t thread{};
    u32 stopping = 0, next_token = 0;
    bool started = false;
    static void* entry(void*);
    void run();
    static void close(Slot&);
    static void close(Parked&);
    static bool clean(int fd, SSL* ssl);
    bool release(Slot&);
    bool borrow(Slot&);
    void sweep(u64 now);
    static bool success(Slot&, u32 scalar);
    static bool failed(Slot&);
    bool resolve(Slot&);
    static bool retry_connect(Slot&);
    static bool begin_connect(Slot&);
    static bool connected(Slot&);
    static bool handshake(Slot&);
    static bool write(Slot&);
    static bool read(Slot&);
};
}  // namespace rut
