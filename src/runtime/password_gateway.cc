#include "rut/runtime/password_gateway.h"

#include "core/expected.h"
#include "rut/common/checked_arithmetic.h"
#include "rut/common/modular_int.h"
#include "rut/common/range_int.h"
#include "rut/common/trap.h"
#include "rut/common/types.h"
#include "rut/runtime/access_log.h"
#include "rut/runtime/connection_base.h"
#include "rut/runtime/error.h"
#include "rut/runtime/forward_auth.h"
#include "rut/runtime/http2_conn.h"
#include "rut/runtime/password_request.h"
#include "rut/runtime/password_worker.h"

#include <errno.h>
#include <openssl/crypto.h>
#include <sys/mman.h>
#include <time.h>

namespace rut {
namespace {
constexpr i64 kMaxPasswordScopeDepth = 16;
thread_local detail::PasswordBinding* current_scope = nullptr;
thread_local range_int<0, kMaxPasswordScopeDepth + 1> scope_depth;
}  // namespace

void detail::PasswordBinding::enter() {
    if (!gateway && !current_scope) return;
    if (!scope_depth.try_increment()) RUT_TRAP("PasswordHandlerScope nesting depth exceeded");
    previous = current_scope;
    current_scope = this;
    engaged = true;
}

void detail::PasswordBinding::leave() {
    if (!engaged) return;
    if (current_scope != this || scope_depth <= 0)
        RUT_TRAP("PasswordHandlerScope exited out of order");
    if (!pending && gateway) {
        Http2Conn* h2 = nullptr;
        const auto* conn = resolve(connection, h2_handle, &h2);
        const auto request = conn ? generation(*conn, h2) : 0;
        if (request) {
            const auto id = conn->id;
            gateway->net_clients.cancel(id, request);
            gateway->rsa_crypto.cancel(id, request);
            if (auto* signing = gateway->signing_gateway()) signing->cancel(id, request);
        }
    }
    current_scope = previous;
    if (!scope_depth.try_decrement()) RUT_TRAP("PasswordHandlerScope depth underflow");
}

core::Expected<void, Error> PasswordGateway::start() {
    auto result = worker.start();
    if (!result) return result;
    auto auth = forward_auth.start();
    if (!auth) {
        worker.stop();
        return auth;
    }
    auto calls = http_calls.start();
    if (!calls) {
        forward_auth.stop();
        worker.stop();
    }
    if (!calls) return calls;
    auto fire = http_fire.start();
    if (!fire) {
        http_calls.stop();
        forward_auth.stop();
        worker.stop();
        return fire;
    }
    auto net = net_clients.start();
    if (!net) {
        http_fire.stop();
        http_calls.stop();
        forward_auth.stop();
        worker.stop();
    }
    if (!net) return net;
    auto rsa_crypto_ready = rsa_crypto.start();
    if (!rsa_crypto_ready) {
        net_clients.stop();
        http_fire.stop();
        http_calls.stop();
        forward_auth.stop();
        worker.stop();
        return rsa_crypto_ready;
    }
    if (signer_key) {
        void* memory = mmap(nullptr,
                            sizeof(JwtSignGateway),
                            PROT_READ | PROT_WRITE,
                            MAP_PRIVATE | MAP_ANONYMOUS,
                            -1,
                            0);
        if (memory == MAP_FAILED) {
            const auto error = Error::from_errno(Error::Source::Mmap);
            rsa_crypto.stop();
            net_clients.stop();
            http_fire.stop();
            http_calls.stop();
            forward_auth.stop();
            worker.stop();
            return core::make_unexpected(error);
        }
        signer = ::new (memory) JwtSignGateway();
        if (!signer->start(*signer_key, signer_id)) {
            signer->~JwtSignGateway();
            munmap(memory, sizeof(JwtSignGateway));
            signer = nullptr;
            rsa_crypto.stop();
            net_clients.stop();
            http_fire.stop();
            http_calls.stop();
            forward_auth.stop();
            worker.stop();
            return core::make_unexpected(Error::make(EINVAL, Error::Source::Thread));
        }
    }
    return rsa_crypto_ready;
}
void PasswordGateway::stop() {
    if (signer) {
        signer->stop();
        signer->~JwtSignGateway();
        munmap(signer, sizeof(JwtSignGateway));
        signer = nullptr;
    }
    rsa_crypto.stop();
    net_clients.stop();
    http_fire.stop();
    http_calls.stop();
    forward_auth.stop();
    for (auto& entry : entries) {
        entry.request.reset();
        entry.active = false;
    }
    worker.stop();
}
void PasswordGateway::cancel(ConnectionId connection) {
    if (signer) signer->cancel(connection);
    rsa_crypto.cancel(connection);
    net_clients.cancel(connection);
    HttpCallWorker::ConnectionId connection_id;
    if (connection_id.try_set(connection)) http_calls.cancel(connection_id);
    forward_auth.cancel(connection);
    for (auto& entry : entries) {
        if (!entry.active || entry.connection != connection) continue;
        entry.request.reset();
        entry.active = false;
    }
}
void PasswordGateway::cancel_request(ConnectionId connection, u64 generation) {
    if (signer) signer->cancel(connection, generation);
    rsa_crypto.cancel(connection, generation);
    net_clients.cancel(connection, generation);
    HttpCallWorker::ConnectionId connection_id;
    if (connection_id.try_set(connection)) http_calls.cancel(connection_id, generation);
    forward_auth.cancel(connection, generation);
    for (auto& entry : entries) {
        if (!entry.active || entry.connection != connection || entry.generation != generation)
            continue;
        entry.request.reset();
        entry.active = false;
    }
}
u32 PasswordGateway::active_requests() const {
    range_int<0, __int128_t{PasswordWorker::kCapacity} + 1> count;
    for (const auto& entry : entries)
        if (entry.active) ++count;
    return count.to<decltype(active_requests())>();
}
[[nodiscard]] PasswordGatewayReply PasswordGateway::verify(u32 connection,
                                                           u64 generation,
                                                           Str password,
                                                           Str record,
                                                           PasswordRequest::ClockMs now_ms,
                                                           u32 timeout_ms) {
    if (generation == 0) return {};
    if (worker.completion_fd() >= 0 && !worker.drain_completions()) {
        cancel(connection);
        return {};
    }
    Entry* found = nullptr;
    for (auto& entry : entries) {
        if (!entry.active || entry.connection != connection) continue;
        if (entry.generation == generation)
            found = &entry;
        else {
            entry.request.reset();
            entry.active = false;
        }
    }
    if (!found) {
        for (auto& entry : entries) {
            if (entry.active) continue;
            PasswordRequest::TimeoutMs timeout;
            if (!timeout.try_set(timeout_ms) ||
                !entry.request.begin(worker, password, record, now_ms, timeout))
                return {};
            entry.connection = connection;
            entry.generation = generation;
            entry.active = true;
            found = &entry;
            break;
        }
    }
    if (!found) return {};
    const auto kStatus = found->request.poll(now_ms.to_u64());
    if (kStatus == PasswordRequestStatus::Pending) {
        u64 kRemaining = 0;
        if (sub_overflow(found->request.deadline_ms(), now_ms.to_u64(), &kRemaining)) return {};
        return {kStatus, bounded_remainder<11>(kRemaining < 10 ? kRemaining : 10).to<unsigned>()};
    }
    const auto kResult = found->request.take();
    found->active = false;
    return {kResult, 0};
}
u64 detail::PasswordBinding::generation(const ConnectionBase& conn, Http2Conn* h2) const {
    if (conn.fd < 0) return 0;
    if (conn.protocol == ConnProtocol::Http11) {
        if (stream != 0 || conn.state != ConnState::ExecHandler ||
            conn.handler_gen != handler_generation)
            return 0;
        return handler_generation;
    }
    if (conn.protocol != ConnProtocol::Http2 || !h2 || stream == 0 || (stream & 1u) == 0 ||
        stream > 0x7fffffffu || (h2->async_stream != 0 && h2->async_stream != stream))
        return 0;
    const auto* active = h2->find_stream(stream);
    if (!active || active->state == Http2StreamState::Closed) return 0;
    return password_h2_generation(stream);
}

[[nodiscard]] static u64 auth_request_generation(void* connection) {
    if (!connection || !current_scope || !current_scope->gateway) return 0;
    Http2Conn* h2 = nullptr;
    const auto* conn =
        current_scope->resolve(current_scope->connection, current_scope->h2_handle, &h2);
    if (conn != connection) return 0;
    return current_scope->generation(*conn, h2);
}

[[nodiscard]] static JwtRs256IssueStatus finish_jwt_sign(JwtRs256IssueStatus status,
                                                         JwtSignGateway& signing,
                                                         char* output,
                                                         i64* length) {
    if (status != JwtRs256IssueStatus::Issued) return status;
    timespec published{};
    const u64 published_ms = monotonic_us() / 1000;
    if (clock_gettime(CLOCK_REALTIME, &published) == 0 && published.tv_nsec >= 0 &&
        published.tv_nsec < 1000000000 &&
        jwt_sign_publication_valid(signing.last_issued(),
                                   signing.last_expiry(),
                                   signing.last_started(),
                                   signing.last_deadline(),
                                   published.tv_sec,
                                   published_ms))
        return status;
    range_int<0, JwtRs256IssueRequest::kMaxTokenBytes + 1> size;
    if (output && size.try_set(*length)) OPENSSL_cleanse(output, size.to_u64());
    *length = 0;
    return JwtRs256IssueStatus::Failed;
}
JwtRs256IssueStatus jwt_issue_for_request(void* connection,
                                          const JwtRs256IssuePolicy& policy,
                                          Str subject,
                                          i64 timeout_ms,
                                          char* output,
                                          i64 capacity,
                                          i64* length,
                                          i64* retry_ms) {
    if (retry_ms) *retry_ms = 0;
    if (!length) return JwtRs256IssueStatus::Invalid;
    *length = 0;
    const u64 generation = auth_request_generation(connection);
    const u64 now_ms = monotonic_us() / 1000;
    timespec realtime{};
    if (!generation || !now_ms || !current_scope->gateway->signing_gateway() ||
        clock_gettime(CLOCK_REALTIME, &realtime) != 0 || realtime.tv_sec <= 0 ||
        realtime.tv_nsec < 0 || realtime.tv_nsec >= 1000000000)
        return JwtRs256IssueStatus::Failed;
    auto& conn = *reinterpret_cast<ConnectionBase*>(connection);
    const auto status = current_scope->gateway->signing_gateway()->issue(conn.id,
                                                                         generation,
                                                                         policy,
                                                                         subject,
                                                                         realtime.tv_sec,
                                                                         now_ms,
                                                                         timeout_ms,
                                                                         output,
                                                                         capacity,
                                                                         length);
    if (status == JwtRs256IssueStatus::Pending) {
        current_scope->pending = true;
        if (retry_ms) *retry_ms = current_scope->gateway->signing_gateway()->last_retry_ms();
    }
    return finish_jwt_sign(status, *current_scope->gateway->signing_gateway(), output, length);
}
JwtRs256IssueStatus jwt_reissue_for_request(void* connection,
                                            Rs256Policies& sources,
                                            u8 shard,
                                            Str token,
                                            Str source_configuration,
                                            const JwtRs256IssuePolicy& policy,
                                            i64 timeout_ms,
                                            char* output,
                                            i64 capacity,
                                            i64* length,
                                            i64* retry_ms) {
    if (retry_ms) *retry_ms = 0;
    if (!length) return JwtRs256IssueStatus::Invalid;
    *length = 0;
    const u64 generation = auth_request_generation(connection);
    const u64 now_ms = monotonic_us() / 1000;
    timespec realtime{};
    if (!generation || !now_ms || !current_scope->gateway->signing_gateway() ||
        clock_gettime(CLOCK_REALTIME, &realtime) != 0 || realtime.tv_sec <= 0 ||
        realtime.tv_nsec < 0 || realtime.tv_nsec >= 1000000000)
        return JwtRs256IssueStatus::Failed;
    auto& conn = *reinterpret_cast<ConnectionBase*>(connection);
    const auto status = current_scope->gateway->signing_gateway()->reissue(conn.id,
                                                                           generation,
                                                                           sources,
                                                                           shard,
                                                                           token,
                                                                           source_configuration,
                                                                           policy,
                                                                           realtime.tv_sec,
                                                                           now_ms,
                                                                           timeout_ms,
                                                                           output,
                                                                           capacity,
                                                                           length);
    if (status == JwtRs256IssueStatus::Pending) {
        current_scope->pending = true;
        if (retry_ms) *retry_ms = current_scope->gateway->signing_gateway()->last_retry_ms();
    }
    return finish_jwt_sign(status, *current_scope->gateway->signing_gateway(), output, length);
}
ForwardAuthReply forward_auth_for_request(void* connection,
                                          Str header,
                                          const ForwardAuthPolicy& policy,
                                          Str credential,
                                          Str method,
                                          Str target,
                                          u32 timeout_ms) {
    const auto kGeneration = auth_request_generation(connection);
    if (!kGeneration) return {};
    const auto& conn = *static_cast<ConnectionBase*>(connection);
    return current_scope->gateway->forward_auth.authorize(conn.id,
                                                          kGeneration,
                                                          header,
                                                          policy,
                                                          credential,
                                                          method,
                                                          target,
                                                          monotonic_us() / 1000,
                                                          timeout_ms);
}
PasswordGatewayReply verify_password_for_request(void* connection,
                                                 Str password,
                                                 Str record,
                                                 u32 timeout_ms) {
    const auto kGeneration = auth_request_generation(connection);
    if (!kGeneration) return {};
    auto& conn = *static_cast<ConnectionBase*>(connection);
    return current_scope->gateway->verify(
        conn.id, kGeneration, password, record, bounded_quotient<1000>(monotonic_us()), timeout_ms);
}
HttpCallReply http_call_for_request(void* connection,
                                    const HttpsEndpoint& endpoint,
                                    Str request,
                                    u32 timeout_ms) {
    const auto generation = auth_request_generation(connection);
    if (!generation) return {};
    const auto& conn = *static_cast<ConnectionBase*>(connection);
    HttpCallWorker::ConnectionId connection_id;
    HttpCallWorker::TimeoutMs timeout;
    if (!connection_id.try_set(conn.id) || !timeout.try_set(timeout_ms)) return {};
    auto reply = current_scope->gateway->http_calls.call(
        connection_id, generation, endpoint, request, monotonic_us() / 1000, timeout);
    if (reply.status == NetReply::kPending) current_scope->pending = true;
    return reply;
}
[[nodiscard]] static bool try_remaining_budget_ms(u64 now_ms,
                                                  u64 started_ms,
                                                  HttpCallWorker::TimeoutMs budget,
                                                  i64* remaining_ms) {
    u64 elapsed = 0;
    if (sub_overflow(now_ms, started_ms, &elapsed)) return false;
    range_int<0, HttpCallWorker::kMaxTimeoutMs + 1> elapsed_ms;
    if (!elapsed_ms.try_set(elapsed) || elapsed_ms.value() >= budget.value()) return false;
    *remaining_ms = (budget - elapsed_ms).value();
    return true;
}
[[nodiscard]] HttpRaceReply http_race_two_for_request(ConnectionBase* connection,
                                                      HttpCallFrameHeader& frame,
                                                      const HttpsEndpoint endpoints[2],
                                                      const Str requests[2],
                                                      const i64 timeouts_ms[2]) {
    HttpRaceReply out{};
    const auto generation = auth_request_generation(connection);
    if (!generation) {
        out.outcome = 2;
        out.reply.status = -1;
        return out;
    }
    const auto& conn = *connection;
    HttpCallWorker::ConnectionId connection_id;
    HttpCallWorker::TimeoutMs timeouts[2];
    if (!connection_id.try_set(conn.id) || !timeouts[0].try_set(timeouts_ms[0]) ||
        !timeouts[1].try_set(timeouts_ms[1])) {
        out.outcome = 2;
        out.reply.status = -4;
        return out;
    }
    const u64 now_ms = jwt_monotonic_ms();
    if (!frame.race_active()) {
        auto& next_epoch = current_scope->gateway->next_race_epoch;
        const auto epoch = next_epoch == 0 ? u64{1} : next_epoch;
        next_epoch = wrap_seq<GenerationSeqTag>(epoch).next().raw();
        auto reservation =
            current_scope->gateway->http_calls.reserve_batch(connection_id, generation, epoch);
        if (!reservation.valid()) {
            out.outcome = 2;
            out.reply.status = -3;
            return out;
        }
        if (!current_scope->gateway->http_calls.publish_batch(
                reservation, endpoints, requests, now_ms, timeouts)) {
            out.outcome = 2;
            out.reply.status = -4;
            return out;
        }
        frame.race_epoch = epoch;
        frame.race_started_ms = now_ms;
        frame.set_race_active(reservation.slots[0], reservation.slots[1]);
    }
    HttpCallWorker::BatchReservation reservation{};
    reservation.owner = &current_scope->gateway->http_calls;
    reservation.connection_id = connection_id;
    reservation.generation = generation;
    reservation.race_epoch = frame.race_epoch;
    reservation.count = 2;
    reservation.slots[0] = frame.race_slot0();
    reservation.slots[1] = frame.race_slot1();
    u8 winner = 0xff;
    HttpCallReply reply{};
    const auto poll =
        current_scope->gateway->http_calls.poll_race(reservation, now_ms, &winner, reply);
    if (poll == HttpCallWorker::BatchPoll::Pending) {
        const auto min_timeout = timeouts[0].min(timeouts[1]);
        i64 remaining = 0;
        i64 retry_ms = 1;
        if (try_remaining_budget_ms(now_ms, frame.race_started_ms, min_timeout, &remaining))
            retry_ms = remaining < 10 ? (remaining == 0 ? 1 : remaining) : 10;
        out.pending = true;
        out.retry_ms = retry_ms;
        current_scope->pending = true;
        return out;
    }
    frame.clear_race();
    if (poll == HttpCallWorker::BatchPoll::Ready) {
        out.outcome = 0;
        out.winner = winner;
        out.reply = reply;
        return out;
    }
    if (poll == HttpCallWorker::BatchPoll::TimedOut) {
        out.outcome = 1;
        out.winner = winner <= 1 ? winner : 0;
        out.reply = reply;
        out.reply.status = -2;
        return out;
    }
    out.outcome = 2;
    out.winner = 0;
    out.reply.status = -1;
    return out;
}
[[nodiscard]] HttpFanoutReply http_fanout_for_request(ConnectionBase* connection,
                                                      HttpCallFrameHeader& frame,
                                                      u8 count,
                                                      const HttpsEndpoint* endpoints,
                                                      const Str* requests,
                                                      const i64* timeouts_ms) {
    HttpFanoutReply out{};
    out.count = count;
    auto fill_error = [&](decltype(HttpCallReply::status) status) {
        for (u8 a = 0; a < count && a < HttpCallWorker::kMaxBatchArms; ++a)
            out.replies[a].status = status;
    };
    if (count < 2 || count > HttpCallWorker::kMaxBatchArms || !endpoints || !requests ||
        !timeouts_ms) {
        fill_error(-4);
        return out;
    }
    const auto generation = auth_request_generation(connection);
    if (!generation) {
        fill_error(-1);
        return out;
    }
    const auto& conn = *connection;
    HttpCallWorker::ConnectionId connection_id;
    HttpCallWorker::TimeoutMs timeouts[HttpCallWorker::kMaxBatchArms]{};
    if (!connection_id.try_set(conn.id)) {
        fill_error(-4);
        return out;
    }
    for (u8 a = 0; a < count; ++a) {
        if (!timeouts[a].try_set(timeouts_ms[a])) {
            fill_error(-4);
            return out;
        }
    }
    const u64 now_ms = jwt_monotonic_ms();
    if (!frame.race_active()) {
        auto& next_epoch = current_scope->gateway->next_race_epoch;
        const auto epoch = next_epoch == 0 ? u64{1} : next_epoch;
        next_epoch = wrap_seq<GenerationSeqTag>(epoch).next().raw();
        auto reservation = current_scope->gateway->http_calls.reserve_batch(
            connection_id, generation, epoch, count);
        if (!reservation.valid()) {
            fill_error(-3);
            return out;
        }
        if (!current_scope->gateway->http_calls.publish_batch(
                reservation, endpoints, requests, now_ms, timeouts)) {
            fill_error(-4);
            return out;
        }
        frame.race_epoch = epoch;
        frame.race_started_ms = now_ms;
        frame.set_batch_active(count, reservation.slots);
    }
    HttpCallWorker::BatchReservation reservation{};
    reservation.owner = &current_scope->gateway->http_calls;
    reservation.connection_id = connection_id;
    reservation.generation = generation;
    reservation.race_epoch = frame.race_epoch;
    reservation.count = count;
    for (u8 a = 0; a < count; ++a) reservation.slots[a] = frame.race_slot(a);
    u8 timed_out_mask = frame.race_timed_out_mask();
    i64 retry_ms = 10;
    const auto poll = current_scope->gateway->http_calls.poll_all(
        reservation, now_ms, &timed_out_mask, out.replies, &retry_ms);
    if (poll == HttpCallWorker::BatchPoll::Pending) {
        frame.set_race_timed_out_mask(timed_out_mask);
        out.pending = true;
        out.retry_ms = retry_ms == 0 ? 1 : retry_ms;
        current_scope->pending = true;
        return out;
    }
    frame.clear_race();
    if (poll == HttpCallWorker::BatchPoll::Ready) return out;
    fill_error(-1);
    return out;
}
[[nodiscard]] bool http_fire_for_request(void* connection,
                                         const HttpsEndpoint& endpoint,
                                         Str request,
                                         HttpFireWorker::TimeoutMs timeout_ms) {
    if (!connection || !current_scope || !current_scope->gateway) return false;
    return current_scope->gateway->http_fire.enqueue(
        endpoint, request, jwt_monotonic_ms(), timeout_ms);
}
[[nodiscard]] RsaCryptoStatus rsa_crypto_for_request(ConnectionBase* connection,
                                                     bool first_call,
                                                     RsaCryptoOp op,
                                                     Str pem,
                                                     Str input,
                                                     u8* output,
                                                     i64 output_cap,
                                                     i64* output_len,
                                                     i64* retry_ms) {
    if (retry_ms) *retry_ms = 0;
    if (!output_len) return RsaCryptoStatus::Invalid;
    *output_len = 0;
    const auto generation = auth_request_generation(connection);
    const u64 now_ms = jwt_monotonic_ms();
    if (!generation || !now_ms) return RsaCryptoStatus::Failed;
    const auto status = current_scope->gateway->rsa_crypto.call(first_call,
                                                                connection->id,
                                                                generation,
                                                                op,
                                                                pem,
                                                                input,
                                                                now_ms,
                                                                output,
                                                                output_cap,
                                                                output_len,
                                                                retry_ms);
    if (status == RsaCryptoStatus::Pending) current_scope->pending = true;
    return status;
}
[[nodiscard]] HttpRaceReply http_race_timer_for_request(ConnectionBase* connection,
                                                        HttpCallFrameHeader& frame,
                                                        const HttpsEndpoint& endpoint,
                                                        Str request,
                                                        i64 timeout_ms,
                                                        u8 timer_arm,
                                                        i64 timer_ms) {
    HttpRaceReply out{};
    HttpCallWorker::TimeoutMs timer_budget;
    if (timer_arm > 1 || !timer_budget.try_set(timer_ms)) {
        out.outcome = 2;
        out.reply.status = -4;
        return out;
    }
    const i64 http_arm = timer_arm == 0 ? 1 : 0;
    const auto generation = auth_request_generation(connection);
    if (!generation) {
        out.outcome = 2;
        out.winner = http_arm;
        out.reply.status = -1;
        return out;
    }
    const auto& conn = *connection;
    HttpCallWorker::ConnectionId connection_id;
    HttpCallWorker::TimeoutMs timeout;
    if (!connection_id.try_set(conn.id) || !timeout.try_set(timeout_ms)) {
        out.outcome = 2;
        out.winner = http_arm;
        out.reply.status = -4;
        return out;
    }
    const u64 now_ms = jwt_monotonic_ms();
    if (!frame.race_active()) {
        frame.race_started_ms = now_ms;
        frame.set_race_active(0, 0);
    }
    i64 rem_timer = 0;
    const bool timer_expired =
        !try_remaining_budget_ms(now_ms, frame.race_started_ms, timer_budget, &rem_timer);
    if (timer_arm == 0 && timer_expired) {
        current_scope->gateway->http_calls.cancel(connection_id, generation);
        frame.clear_race();
        out.outcome = 0;
        out.winner = 0;
        out.timer_won = true;
        return out;
    }
    auto reply = current_scope->gateway->http_calls.call(
        connection_id, generation, endpoint, request, now_ms, timeout);
    if (reply.status != NetReply::kPending) {
        frame.clear_race();
        out.outcome = reply.status == -2 ? 1 : 0;
        out.winner = http_arm;
        out.reply = reply;
        return out;
    }
    if (timer_expired) {
        current_scope->gateway->http_calls.cancel(connection_id, generation);
        frame.clear_race();
        out.outcome = 0;
        out.winner = timer_arm;
        out.timer_won = true;
        return out;
    }
    i64 retry = reply.retry_ms == 0 ? 1 : reply.retry_ms;
    if (rem_timer < retry) retry = rem_timer == 0 ? 1 : rem_timer;
    if (retry > 10) retry = 10;
    out.pending = true;
    out.retry_ms = retry;
    current_scope->pending = true;
    return out;
}
NetReply net_call_for_request(void* connection,
                              NetOp operation,
                              u32 handle,
                              const NetEndpoint* endpoint,
                              Str bytes,
                              i32 amount,
                              u32 timeout_ms) {
    const auto generation = auth_request_generation(connection);
    if (!generation) {
        if (current_scope) current_scope->net_error = -4;
        return {};
    }
    auto* const conn = reinterpret_cast<ConnectionBase*>(connection);
    auto reply = current_scope->gateway->net_clients.call(conn->id,
                                                          generation,
                                                          operation,
                                                          handle,
                                                          endpoint,
                                                          bytes,
                                                          amount,
                                                          monotonic_us() / 1000,
                                                          timeout_ms,
                                                          conn->request_config.config_ptr());
    if (reply.status == NetReply::kPending)
        current_scope->pending = true;
    else
        current_scope->net_error = reply.status;
    return reply;
}
i32 net_error_for_request(void* connection) {
    return auth_request_generation(connection) ? current_scope->net_error : -4;
}
void net_set_error_for_request(void* connection, i32 status) {
    if (auth_request_generation(connection)) current_scope->net_error = status;
}
}  // namespace rut
