#pragma once

#include "rut/common/types.h"
#include "rut/runtime/connection_base.h"
#include "rut/runtime/forward_auth.h"
#include "rut/runtime/http2_frame.h"
#include "rut/runtime/http_call.h"
#include "rut/runtime/jwt_sign_gateway.h"
#include "rut/runtime/net_client.h"
#include "rut/runtime/password_request.h"
#include "rut/runtime/rsa_crypto_worker.h"

namespace rut {
struct ConnectionBase;
class PasswordGateway;
constexpr u64 password_h2_generation(u32 stream_id) {
    return (u64{1} << 32u) | stream_id;
}

struct PasswordGatewayReply {
    PasswordRequestStatus status = PasswordRequestStatus::Unavailable;
    // Pending native handlers yield this many milliseconds using existing Timer
    // semantics, then call verify_password_for_request again on resume.
    u32 retry_ms = 0;
};

// Optional, per-loop, native HTTP password service. Lifecycle owner starts it
// before transferring it to the shard and stops it only after loop termination.
// Bind before run, or publish a newly started service through ShardControlBlock
// before adopting its requiring config. Do not replace an active service.
// verify/cancel/active_requests run exclusively on the owner shard (or after
// reclaiming it at shutdown). No configuration or connection pointer is retained
// by the worker/service.
class PasswordGateway {
public:
    using ConnectionId = decltype(ConnectionBase::id);  // RUT_32BIT: ABI accepted connection ID
    PasswordGateway() = default;
    ~PasswordGateway() { stop(); }
    PasswordGateway(const PasswordGateway&) = delete;
    PasswordGateway& operator=(const PasswordGateway&) = delete;
    // Shared async authentication lifecycle host; keeps the existing native feature flag.
    core::Expected<void, Error> start();
    // Cold process configuration; key and ID outlive this gateway and any restart.
    void configure_signer(const RsaSigningKey* key, Str id) {
        signer_key = key;
        signer_id = id;
    }
    [[nodiscard]] JwtSignGateway* signing_gateway() { return signer; }
    ForwardAuthWorker forward_auth;
    HttpCallWorker http_calls;
    HttpFireWorker http_fire;
    NetClientWorker net_clients;
    RsaCryptoWorker rsa_crypto;
    u64 next_race_epoch = 1;
    void stop();
    [[nodiscard]] PasswordGatewayReply verify(u32 connection,
                                              u64 generation,
                                              Str password,
                                              Str record,
                                              PasswordRequest::ClockMs now_ms,
                                              u32 timeout_ms);
    void cancel(ConnectionId connection);
    void cancel_request(ConnectionId connection, u64 generation);
    u32 active_requests() const;

private:
    struct Entry {
        PasswordRequest request;
        u32 connection = 0;
        u64 generation = 0;
        bool active = false;
    };
    // Member order ensures request adapters are destroyed before the worker.
    PasswordWorker worker;
    const RsaSigningKey* signer_key = nullptr;
    Str signer_id{};
    JwtSignGateway* signer = nullptr;
    Entry entries[PasswordWorker::kCapacity]{};
};

template <typename Loop>
PasswordGateway* request_password_gateway(Loop* loop) {
    if constexpr (requires { loop->password_gateway; }) return loop->password_gateway;
    return nullptr;
}

struct Http2Conn;

namespace detail {
// One frame per synchronous native call. Only the active frame is in TLS.
// The owning loop outlives the invocation and resolves both generations.
struct PasswordBinding {
    using NetStatus = decltype(NetReply::status);  // RUT_32BIT: ABI net_error_for_request result
    using Resolver = ConnectionBase* (*)(ConnHandle, H2Handle, Http2Conn**);
    PasswordBinding* previous = nullptr;
    PasswordGateway* gateway;
    Resolver resolve;
    Http2WireStreamId stream;
    u64 handler_generation;
    ConnHandle connection = ConnHandle::invalid();
    H2Handle h2_handle = H2Handle::invalid();
    NetStatus net_error = 0;
    bool pending = false;
    bool engaged = false;

    void enter();
    void leave();
    [[nodiscard]] u64 generation(const ConnectionBase& conn, Http2Conn* h2) const;
};
}  // namespace detail

template <typename Loop>
class PasswordHandlerScope final {
    // Each loop type supplies its own typed resolver. Nested invocations may
    // use a different loop, even when both loops have identical slot numbers.
    static inline thread_local Loop* active_loop_ = nullptr;
    Loop* previous_loop_;
    detail::PasswordBinding binding_;

    [[nodiscard]] static ConnectionBase* lookup(ConnHandle handle,
                                                H2Handle h2_handle,
                                                Http2Conn** h2) {
        if (!handle.valid() || !active_loop_) return nullptr;
        auto* conn = active_loop_->resolve_conn(handle);
        if (!conn || conn->h2.handle() != h2_handle) return nullptr;
        if constexpr (requires { active_loop_->resolve_h2(h2_handle); }) {
            if (h2_handle.valid()) *h2 = active_loop_->resolve_h2(h2_handle);
        }
        return conn;
    }

public:
    PasswordHandlerScope(PasswordGateway* service,
                         Loop& loop RUT_LIFETIMEBOUND,
                         ConnectionBase& conn,
                         Http2WireStreamId stream_id = 0)
        : previous_loop_(active_loop_),
          binding_{nullptr, service, lookup, stream_id, conn.handler_gen} {
        const auto handle = loop.conn_handle_of(conn);
        if (handle.valid() && loop.resolve_conn(handle) == &conn) {
            binding_.connection = handle;
            binding_.h2_handle = conn.h2.handle();
        }
        active_loop_ = &loop;
        binding_.enter();
    }
    ~PasswordHandlerScope() {
        binding_.leave();
        active_loop_ = previous_loop_;
    }
    PasswordHandlerScope(const PasswordHandlerScope&) = delete;
    PasswordHandlerScope& operator=(const PasswordHandlerScope&) = delete;
};

// Authenticated request/stream binding; returns explicit denial/unavailable or a
// bounded pending timer yield. Only status 1 authorizes forwarding.
ForwardAuthReply forward_auth_for_request(void* connection,
                                          Str header,
                                          const ForwardAuthPolicy& policy,
                                          Str credential,
                                          Str method,
                                          Str target,
                                          u32 timeout_ms);
HttpCallReply http_call_for_request(void* connection,
                                    const HttpsEndpoint& endpoint,
                                    Str request,
                                    u32 timeout_ms);
[[nodiscard]] HttpRaceReply http_race_two_for_request(ConnectionBase* connection,
                                                      HttpCallFrameHeader& frame,
                                                      const HttpsEndpoint endpoints[2],
                                                      const Str requests[2],
                                                      const i64 timeouts_ms[2]);
[[nodiscard]] HttpRaceReply http_race_timer_for_request(ConnectionBase* connection,
                                                        HttpCallFrameHeader& frame,
                                                        const HttpsEndpoint& endpoint,
                                                        Str request,
                                                        i64 timeout_ms,
                                                        u8 timer_arm,
                                                        i64 timer_ms);
[[nodiscard]] HttpFanoutReply http_fanout_for_request(ConnectionBase* connection,
                                                      HttpCallFrameHeader& frame,
                                                      u8 count,
                                                      const HttpsEndpoint* endpoints,
                                                      const Str* requests,
                                                      const i64* timeouts_ms);
[[nodiscard]] bool http_fire_for_request(void* connection,
                                         const HttpsEndpoint& endpoint,
                                         Str request,
                                         HttpFireWorker::TimeoutMs timeout_ms);
[[nodiscard]] RsaCryptoStatus rsa_crypto_for_request(ConnectionBase* connection,
                                                     bool first_call,
                                                     RsaCryptoOp op,
                                                     Str pem,
                                                     Str input,
                                                     u8* output,
                                                     i64 output_cap,
                                                     i64* output_len,
                                                     i64* retry_ms);

NetReply net_call_for_request(void* connection,
                              NetOp operation,
                              u32 handle,
                              const NetEndpoint* endpoint,
                              Str bytes,
                              i32 amount,
                              u32 timeout_ms);
i32 net_error_for_request(void* connection);
void net_set_error_for_request(void* connection, i32 status);

[[nodiscard]] JwtRs256IssueStatus jwt_issue_for_request(void* connection,
                                                        const JwtRs256IssuePolicy& policy,
                                                        Str subject,
                                                        i64 timeout_ms,
                                                        char* output,
                                                        i64 capacity,
                                                        i64* length,
                                                        i64* retry_ms = nullptr);
[[nodiscard]] JwtRs256IssueStatus jwt_reissue_for_request(void* connection,
                                                          Rs256Policies& sources,
                                                          u8 shard,
                                                          Str token,
                                                          Str source_configuration,
                                                          const JwtRs256IssuePolicy& policy,
                                                          i64 timeout_ms,
                                                          char* output,
                                                          i64 capacity,
                                                          i64* length,
                                                          i64* retry_ms = nullptr);

// Native HandlerFn API, also used by the bounded Rut/JIT header helper.
// First call copies credentials; subsequent calls for this request only poll the
// existing task (credential/timeout arguments cannot replace/extend it).
// Pending handlers MUST return TimerYield(retry_ms); never busy-loop or forward
// while waiting. Terminal statuses are explicit; only Matched authenticates.
// Wrong invocation, missing service and invalid request/stream identity fail closed.
PasswordGatewayReply verify_password_for_request(void* connection,
                                                 Str password,
                                                 Str record,
                                                 u32 timeout_ms);
}  // namespace rut
