#include "rut/jit/runtime_helpers.h"

#include "core/placement_new.h"
#include "rut/common/checked_arithmetic.h"
#include "rut/common/checked_index_range.h"
#include "rut/common/forward_target.h"
#include "rut/common/http_header_validation.h"
#include "rut/common/http_query.h"
#include "rut/common/load_balance.h"
#include "rut/common/modular_int.h"
#include "rut/common/range_int.h"
#include "rut/common/shard_limits.h"
#include "rut/common/timer_status.h"
#include "rut/common/trap.h"
#include "rut/common/types.h"
#include "rut/common/uri_normalize.h"
#include "rut/common/ws_message.h"
#include "rut/jit/handler_abi.h"
#include "rut/jit/regex_owner.h"
#include "rut/runtime/access_log.h"
#include "rut/runtime/arena.h"
#include "rut/runtime/auth.h"
#include "rut/runtime/bytes_concat.h"
#include "rut/runtime/cache_notify.h"
#include "rut/runtime/cache_table.h"
#include "rut/runtime/collected_values.h"
#include "rut/runtime/connection.h"
#include "rut/runtime/connection_base.h"
#include "rut/runtime/consistent_hash.h"
#include "rut/runtime/consumer_registry.h"
#include "rut/runtime/crypto_c.h"
#include "rut/runtime/format_integer.h"
#include "rut/runtime/forward_auth.h"
#include "rut/runtime/grpc_protocol.h"
#include "rut/runtime/hash.h"
#include "rut/runtime/http_call.h"
#include "rut/runtime/http_compress.h"
#include "rut/runtime/http_parser.h"
#include "rut/runtime/http_tokens.h"
#include "rut/runtime/jwt_claims.h"
#include "rut/runtime/jwt_hs256.h"
#include "rut/runtime/jwt_sign_config.h"
#include "rut/runtime/mapped_array.h"
#include "rut/runtime/metrics.h"
#include "rut/runtime/net_client.h"
#include "rut/runtime/oauth_introspection.h"
#include "rut/runtime/parse_integer.h"
#include "rut/runtime/parse_ip.h"
#include "rut/runtime/password.h"
#include "rut/runtime/password_gateway.h"
#include "rut/runtime/password_request.h"
#include "rut/runtime/regex_capture.h"
#include "rut/runtime/request_body_override.h"
#include "rut/runtime/route_params.h"
#include "rut/runtime/route_table.h"
#include "rut/runtime/signed_request.h"
#include "rut/runtime/string_ops.h"
#include "rut/runtime/string_split.h"
#include "rut/runtime/structured_log.h"
#include "rut/runtime/timer_control.h"
#include "rut/runtime/uuid.h"
#include "rut/runtime/webhook.h"
#include "rut/runtime/ws_frame.h"
#include "rut/runtime/ws_terminate.h"
#include <utility>

#include <openssl/crypto.h>
#include <sys/mman.h>
#include <unistd.h>

#if defined(__linux__) || defined(__APPLE__)
#include <sys/random.h>
#endif
#include <hs.h>
#include <hs_common.h>
#include <inttypes.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

using namespace rut;

extern "C" [[nodiscard]] u8 rut_helper_checked_wide(u8 op,
                                                    const __int128* a,
                                                    const __int128* b,
                                                    __int128* out) {
    if (!a || !b || !out) return 0;
    *out = 0;
    if (op == 0) {
        if (mul_overflow(*a, *b, out)) return 0;
        return 1;
    }
    if (op > 2) return 0;
    const auto divisor = *b;
    if (divisor == 0) return 0;
    if (divisor == -1) {
        if (op == 1) {
            if (sub_overflow(__int128{0}, *a, out)) return 0;
            return 1;
        }
        *out = 0;
    } else {
        const auto dividend = *a;
        *out = op == 1 ? dividend / divisor : dividend % divisor;
    }
    return 1;
}

namespace {
using RequestPosition = range_int<0, __int128_t{UINT32_MAX} + 1>;
using RequestByteIndex = range_int<0, UINT32_MAX>;
[[nodiscard]] bool narrow_helper_len(i64 value, u32* narrowed) {
    if (!narrowed) return false;
    range_int<0, __int128_t{UINT32_MAX} + 1> checked;
    if (!checked.try_set(value)) return false;
    *narrowed = checked.template to<u32>();
    return true;
}

[[nodiscard]] bool valid_helper_span(const char* ptr, i64 length) {
    return length >= 0 && (length == 0 || ptr != nullptr);
}

[[nodiscard]] bool valid_header_value_length(i64 length) {
    // Request-header rewriting and HPACK serialization enforce the same 32-bit
    // extent limit; reject incompatible values before publishing a mutation.
    range_int<0, __int128_t{UINT32_MAX} + 1> bounded;
    return bounded.try_set(length);
}

[[nodiscard]] bool narrow_external_span(const char* ptr, i64 length, u32* narrowed) {
    return valid_helper_span(ptr, length) && narrow_helper_len(length, narrowed);
}

}  // namespace

// ── Per-invocation parse cache (parse-once) ────────────────────────
//
// The handler ABI passes raw request bytes, and historically every
// rut_helper_req_* re-parsed the whole request from scratch — a handler
// reading method + path + 2 headers parsed 4 times. This cache parses
// the request once per handler invocation and serves all req_* helpers
// from the result.
//
// Safety: a shard event loop is single-threaded and a handler invocation
// runs to completion (yield or return) before the next one starts, so a
// thread-local cache safely serves every helper call within one
// invocation. The JIT emits one rut_helper_parse_prime() call at handler
// entry that force-parses for the current request and marks the cache
// `primed`. Only a primed cache is reused by helpers; an unprimed helper
// call (e.g. a direct caller that never primed) always parses fresh and
// leaves the cache unprimed — so two direct calls on a reused buffer
// whose contents changed never return a stale parse.

namespace {

struct ParseCache {
    const u8* data = nullptr;
    u32 len = 0;
    bool primed = false;  // set only by rut_helper_parse_prime()
    bool ok = false;      // parse reached ParseStatus::Complete
    u32 header_end = 0;   // byte offset past the header block (for body)
    ParsedRequest req;
};

thread_local ParseCache t_parse_cache;

// `time.nowMicros()` is latched per handler invocation: MIR substitutes a
// local's init tree at every use site, so without the latch each use of a
// now-bound local would re-read the clock and see a different value —
// silently wrong for GCRA-style code. The latch resets at parse_prime
// (one per invocation, emitted at handler entry) so "now" is stable
// within a request and fresh across requests.
struct TimeCache {
    i64 value = 0;
    bool valid = false;
};
thread_local TimeCache t_time_cache;
thread_local const u64* t_virtual_time_us = nullptr;

// Parse (data, len) into `pc`, populating ok / header_end / req. Leaves
// pc.primed untouched — callers set it.
void parse_into(ParseCache& pc, const u8* data, u32 len) {
    pc.data = data;
    pc.len = len;
    HttpParser parser;
    parser.reset();
    pc.req.reset();
    if (parser.parse(data, len, &pc.req) == ParseStatus::Complete) {
        pc.ok = true;
        pc.header_end = parser.header_end;
    } else {
        pc.ok = false;
        pc.header_end = 0;
    }
}

// Used by all req_* helpers. Reuses the primed parse when it matches this
// (data, len) — the JIT fast path where one prime serves every helper in
// the invocation. Otherwise parses fresh and marks the cache unprimed so
// it is never reused for a subsequent (possibly aliasing) direct call.
const ParseCache& parse_cached(const u8* data, u32 len) {
    ParseCache& pc = t_parse_cache;
    if (pc.primed && pc.data == data && pc.len == len) return pc;
    parse_into(pc, data, len);
    pc.primed = false;
    return pc;
}

}  // namespace

void rut_helper_parse_prime(const u8* req_data, JitRequestLength req_len) {
    t_time_cache.valid = false;  // fresh "now" per invocation
    // Parse once for this invocation and mark the cache primed so the
    // following req_* helper calls reuse it.
    ParseCache& pc = t_parse_cache;
    parse_into(pc, req_data, req_len);
    pc.primed = true;
}

void rut_helper_parse_unprime() {
    t_time_cache.valid = false;
    // Called at handler exit so the primed parse never outlives the
    // invocation that created it. Without this, a direct caller of
    // rut_helper_req_* on the same thread that happens to reuse the
    // handler's request buffer (same address and length, different bytes)
    // could match the stale primed entry; clearing the flag forces such a
    // caller to reparse.
    t_parse_cache.primed = false;
}

// ── Request Access ─────────────────────────────────────────────────

i32 rut_helper_req_connection_scalar(void* conn, i32 selector) {
    if (conn == nullptr) return 0;
    const auto& connection = *static_cast<const ConnectionBase*>(conn);
    if (selector == 0) return connection.peer_port;
    if (selector == 1) return connection.listener_context.port;
    if (selector == 2) return connection.tls_active && connection.tls_handshake_complete;
    return 0;
}

void rut_helper_req_routing_string(void* conn,
                                   const u8* data,
                                   JitRequestLength length,
                                   JitRoutingSelector selector,
                                   u8* has,
                                   const char** out,
                                   JitStringLength* out_length) {
    *has = 0;
    *out = nullptr;
    *out_length = 0;
    if (conn == nullptr || selector < 0 || selector > 2) return;
    auto& connection = *static_cast<ConnectionBase*>(conn);
    if (selector == 2) {
        if (!connection.tls_active || !connection.tls_handshake_complete ||
            connection.tls_server_name_length == 0)
            return;
        *out = connection.tls_server_name;
        *out_length = connection.tls_server_name_length;
    } else {
        const ParseCache& pc = parse_cached(data, length);
        if (!pc.ok) return;
        Str target = pc.req.path;
        if (!forward_target_valid(target)) return;
        range_int<0, 8193> target_length;
        if (!target_length.try_set(target.len.value())) return;
        const i64 target_len = target_length.value();
        const auto kRemaining = range_int<262144, 262145>{} - target_length;
        auto& arena = connection.json_arena;
        if (arena.backend.pool == nullptr || (!arena.current && !arena.init(arena.backend.pool)) ||
            arena.space_used() > kRemaining.to_u64())
            return;
        auto* bytes = reinterpret_cast<char*>(arena.alloc(target_len));
        i64 normalized_length = 0;
        if (!bytes || !normalize_forward_target(target, bytes, target_len, &normalized_length))
            return;
        if (selector == 0) {
            for (i64 i = 0; i < normalized_length; i++)
                if (bytes[i] == '?') {
                    normalized_length = i;
                    break;
                }
        }
        range_int<0, 8193> admitted_length;
        if (!admitted_length.try_set(normalized_length)) return;
        *out = bytes;
        *out_length = admitted_length.to<JitStringLength>();
    }
    *has = 1;
}

extern "C" void rut_helper_req_tls_client_cert_sha256(void* conn,
                                                      u8* out_has,
                                                      const char** out_ptr,
                                                      JitStringLength* out_len) {
    *out_has = 0;
    *out_ptr = nullptr;
    *out_len = 0;
    if (conn == nullptr) return;
    const auto* connection = static_cast<const ConnectionBase*>(conn);
    if (!connection->tls_active || !connection->tls_handshake_complete ||
        !connection->tls_client_cert_sha256_valid)
        return;
    *out_has = 1;
    *out_ptr = connection->tls_client_cert_sha256;
    *out_len = sizeof(connection->tls_client_cert_sha256);
}

extern "C" void rut_helper_req_tls_field(
    void* conn, i64 field_id, u8* out_has, const char** out_ptr, i64* out_len) {
    *out_has = 0;
    *out_ptr = nullptr;
    *out_len = 0;
    if (!conn) return;
    const auto* c = reinterpret_cast<const ConnectionBase*>(conn);
    if (!c->tls_active || !c->tls_handshake_complete) return;
    if (field_id == 0) {
        if (c->tls_server_name_length == 0) return;
        *out_ptr = c->tls_server_name;
        *out_len = c->tls_server_name_length;
        *out_has = 1;
    } else if (field_id == 1) {
        if (!c->tls_client_cert_sha256_valid || c->tls_client_subject_len == 0) return;
        *out_ptr = c->tls_client_subject;
        *out_len = c->tls_client_subject_len;
        *out_has = 1;
    } else if (field_id == 2) {
        if (!c->tls_client_cert_sha256_valid || c->tls_client_issuer_len == 0) return;
        *out_ptr = c->tls_client_issuer;
        *out_len = c->tls_client_issuer_len;
        *out_has = 1;
    } else if (field_id == 3) {
        if (!c->tls_client_cert_sha256_valid || c->tls_client_san_len == 0) return;
        *out_ptr = c->tls_client_san;
        *out_len = c->tls_client_san_len;
        *out_has = 1;
    }
}

extern "C" void rut_helper_req_set_backend_index(void* conn, i64 index) {
    if (!conn) return;
    auto& spec = reinterpret_cast<ConnectionBase*>(conn)->forward_load_balance;
    spec = {};
    range_int<0, UpstreamTarget::kMaxBackends> checked;
    if (checked.try_set(index)) {
        spec.backend_index = checked.to<u8>();
        spec.hash_status = 1;
    } else {
        spec.hash_status = 503;
    }
}

[[nodiscard]] static i64 timespec_to_unix_us(const timespec& ts) {
    range_int<0, INT64_MAX / 1'000'000> bounded_sec;
    range_int<0, 1'000'000'000> bounded_nsec;
    if (!bounded_sec.try_set(ts.tv_sec) || !bounded_nsec.try_set(ts.tv_nsec)) return 0;
    const auto sec_us = bounded_sec.scaled_by<1'000'000>();
    const auto nsec_us = bounded_nsec.divided_by<1000>();
    range_int<0, __int128_t{INT64_MAX} + 1> total_us;
    if (!total_us.try_set((sec_us + nsec_us).value())) return 0;
    return total_us.value();
}

extern "C" [[nodiscard]] u8 rut_helper_metric_op(
    void* /*conn*/, u8 op, const char* name, i64 name_len, i64 value) {
    if (!name || name_len <= 0 || !current_thread_custom_metrics_enabled()) return 0;
    auto* metrics = current_thread_shard_metrics();
    if (!metrics) return 0;
    if (op == 0) return metrics->inc_custom_counter(name, name_len, value) ? 1 : 0;
    if (op == 1) return metrics->set_custom_gauge(name, name_len, value) ? 1 : 0;
    if (op == 2) return metrics->observe_custom_histogram(name, name_len, value) ? 1 : 0;
    return 0;
}

extern "C" [[nodiscard]] u8 rut_helper_log_emit(void* /*conn*/,
                                                const char* level,
                                                i64 level_len,
                                                const char* msg,
                                                i64 msg_len,
                                                const char* fields,
                                                i64 fields_len) {
    auto* metrics = current_thread_shard_metrics();
    if (!level || level_len <= 0 || level_len > 16 || msg_len < 0 || msg_len > 2048 ||
        (msg_len > 0 && !msg) || fields_len < 0 || fields_len > 2048 ||
        (fields_len > 0 && !fields)) {
        if (metrics) metrics->on_custom_log(false);
        return 0;
    }
    char line[4096];
    json::Writer w{line, range_constant<sizeof(line) - 1>().value()};
    timespec ts{};
    const i64 unix_us = clock_gettime(CLOCK_REALTIME, &ts) == 0 ? timespec_to_unix_us(ts) : 0;
    char ts_buf[kFormatIntegerBufferSize];
    w.text(lit_str("{\"ts\":"));
    w.text(format_integer(unix_us, ts_buf));
    w.text(lit_str(",\"level\":"));
    if (!json::quote({level, level_len}, w)) {
        if (metrics) metrics->on_custom_log(false);
        return 0;
    }
    w.text(lit_str(",\"msg\":"));
    if (!json::quote({msg ? msg : "", msg_len}, w)) {
        if (metrics) metrics->on_custom_log(false);
        return 0;
    }
    if (fields_len > 0) {
        thread_local json::Document fields_doc;
        if (!fields_doc.parse({fields, fields_len})) {
            if (metrics) metrics->on_custom_log(false);
            return 0;
        }
        w.text(lit_str(",\"fields\":"));
        if (!fields_doc.write(0, w)) {
            if (metrics) metrics->on_custom_log(false);
            return 0;
        }
    }
    w.text(lit_str("}\n"));
    range_int<1, sizeof(line)> write_len;
    if (!w.ok || !write_len.try_set(w.len)) {
        if (metrics) metrics->on_custom_log(false);
        return 0;
    }
    const i64 shard_id = metrics ? metrics->custom_shard_id : -1;
    const bool ok = default_structured_log_queue().enqueue(line, write_len.value(), shard_id);
    if (metrics) metrics->on_custom_log(ok);
    return ok ? 1 : 0;
}

void rut_helper_req_path(const u8* req_data,
                         JitRequestLength req_len,
                         const char** out_ptr,
                         JitStringLength* out_len) {
    const ParseCache& pc = parse_cached(req_data, req_len);
    if (pc.ok && pc.req.path.len.to(out_len)) {
        *out_ptr = pc.req.path.ptr;
        return;
    }

    // Preserve the fallback spelling and borrowed lifetime after parser failure.
    *out_ptr = "/";
    *out_len = 1;
    if (!req_data) return;
    const auto limit = range_int{req_len};
    const auto last = limit - range_constant<1>();
    RequestPosition pos;
    RequestByteIndex byte_idx;
    while (byte_idx.try_set_at_most(pos, last) && req_data[byte_idx.index()] != ' ')
        if (!pos.try_increment()) return;
    if (pos == limit.value() || !pos.try_increment()) return;
    const auto first = pos;
    while (byte_idx.try_set_at_most(pos, last) && req_data[byte_idx.index()] != ' ' &&
           req_data[byte_idx.index()] != '\r')
        if (!pos.try_increment()) return;
    const Str source{reinterpret_cast<const char*>(req_data), limit};
    const Str path = source.slice(first.value(), pos.value());
    if (!path.len.to(out_len)) return;
    *out_ptr = path.ptr;
}

void rut_helper_req_path_only(const u8* req_data,
                              JitRequestLength req_len,
                              const char** out_ptr,
                              JitStringLength* out_len) {
    rut_helper_req_path(req_data, req_len, out_ptr, out_len);
    if (!out_ptr || !out_len || !*out_ptr) return;
    const char* path = *out_ptr;
    const i64 path_len = range_int{*out_len}.value();
    for (i64 i = 0; i < path_len; i++) {
        if (path[i] == '?' || path[i] == '#') {
            if (!range_int{i}.to(out_len)) *out_len = 0;
            return;
        }
    }
}

void rut_helper_req_body(const u8* req_data,
                         JitRequestLength req_len,
                         const char** out_ptr,
                         JitStringLength* out_len) {
    *out_ptr = "";
    *out_len = 0;

    const ParseCache& pc = parse_cached(req_data, req_len);
    if (!pc.ok) return;
    const ParsedRequest& req = pc.req;
    const auto kAvailable = range_int(req_len) - range_int(pc.header_end);
    if (kAvailable.value() <= 0) return;

    if (req.chunked) return;
    // Without a Content-Length the body framing is undefined: in HTTP/1
    // keep-alive the trailing octets are the next pipelined request, not this
    // request's body. The HTTP/2 bridge synthesizes a Content-Length for
    // DATA-only bodies (see h2_finish_body) so they take the path below.
    if (!req.has_content_length) return;
    if (req.content_length == 0 || kAvailable.value() < req.content_length) return;

    JitStringLength body_len = 0;
    if (!range_int(req.content_length).to(&body_len)) return;
    *out_ptr = reinterpret_cast<const char*>(req_data + pc.header_end);
    *out_len = body_len;
}

void rut_helper_req_http_version(const u8* req_data,
                                 JitRequestLength req_len,
                                 const char** out_ptr,
                                 JitStringLength* out_len) {
    *out_ptr = "";
    *out_len = 0;

    const ParseCache& pc = parse_cached(req_data, req_len);
    if (!pc.ok) return;
    const ParsedRequest& req = pc.req;

    if (req.version == HttpVersion::Http10) {
        *out_ptr = "HTTP/1.0";
        *out_len = 8;
        return;
    }
    if (req.version == HttpVersion::Http11) {
        *out_ptr = "HTTP/1.1";
        *out_len = 8;
        return;
    }
}

[[nodiscard]] u8 rut_helper_req_flag(const u8* req_data, JitRequestLength req_len, u8 flag) {
    const ParseCache& pc = parse_cached(req_data, req_len);
    if (!pc.ok) return 0;
    const ParsedRequest& req = pc.req;
    if (flag == 0) return req.keep_alive ? 1 : 0;
    if (flag == 1) return req.chunked ? 1 : 0;
    if (flag == 2) return req.has_content_length ? 1 : 0;
    if (flag == 3) return req.version == HttpVersion::Http10 ? 1 : 0;
    if (flag == 4) return req.version == HttpVersion::Http11 ? 1 : 0;
    return 0;
}

[[nodiscard]] u8 rut_helper_req_method(const u8* req_data, JitRequestLength req_len) {
    const ParseCache& pc = parse_cached(req_data, req_len);
    if (pc.ok) return std::to_underlying(pc.req.method);

    // Fallback: return Unknown
    return std::to_underlying(HttpMethod::Unknown);
}

[[nodiscard]] static bool lookup_req_header(const u8* req_data,
                                            decltype(ParseCache::len) req_len,
                                            const char* name,
                                            i64 name_len,
                                            Str* value,
                                            bool unique) {
    *value = {};
    const ParseCache& pc = parse_cached(req_data, req_len);
    if (!pc.ok) return false;
    bool found = false;
    for (i64 i = 0; i < range_int{pc.req.header_count}.value(); ++i) {
        const auto& header = pc.req.headers[i];
        if (!http_header_name_eq_ci(header.name.ptr, header.name.len.value(), name, name_len))
            continue;
        if (found) {
            *value = {};
            return false;
        }
        found = true;
        *value = header.value;
        if (!unique) return true;
    }
    return found;
}

static void lookup_req_header_abi(const u8* req_data,
                                  decltype(ParseCache::len) req_len,
                                  const char* name,
                                  decltype(ParseCache::len) name_len,
                                  u8* out_has_value,
                                  const char** out_ptr,
                                  decltype(ParseCache::len)* out_len,
                                  bool unique) {
    *out_has_value = 0;
    *out_ptr = nullptr;
    *out_len = 0;
    Str value;
    if (!lookup_req_header(req_data, req_len, name, name_len, &value, unique) ||
        !value.len.to(out_len))
        return;
    *out_has_value = 1;
    *out_ptr = value.ptr;
}

void rut_helper_req_header(const u8* req_data,
                           JitRequestLength req_len,
                           const char* name,
                           JitLookupNameLength name_len,
                           u8* out_has_value,
                           const char** out_ptr,
                           JitStringLength* out_len) {
    lookup_req_header_abi(req_data,
                          req_len,
                          name,
                          name_len,
                          out_has_value,
                          out_ptr,
                          out_len,
                          http_header_name_eq_ci(name, name_len, "Authorization", 13));
}

void rut_helper_req_header_at(const u8* req_data,
                              JitRequestLength req_len,
                              const char* name,
                              JitLookupNameLength name_len,
                              i64 index,
                              u8* out_has_value,
                              const char** out_ptr,
                              JitStringLength* out_len) {
    *out_has_value = 0;
    *out_ptr = nullptr;
    *out_len = 0;
    if (!req_data || !name || name_len == 0 || index < 0) return;
    for (i64 i = 0; i < range_int{name_len}.value(); ++i)
        if (!is_http_tchar(byte_value(name[i]))) return;
    const ParseCache& pc = parse_cached(req_data, req_len);
    if (!pc.ok) return;
    range_int<0, kMaxHeaders + 1> seen;
    for (i64 i = 0; i < range_int{pc.req.header_count}.value(); ++i) {
        const auto& header = pc.req.headers[i];
        if (!http_header_name_eq_ci(header.name.ptr, header.name.len.value(), name, name_len))
            continue;
        const bool selected = seen == index;
        if (!seen.try_increment()) return;
        if (!selected) continue;
        if (!header.value.len.to(out_len)) return;
        *out_has_value = 1;
        *out_ptr = header.value.ptr;
        return;
    }
}

[[nodiscard]] JitHeaderCount rut_helper_req_header_count(const u8* req_data,
                                                         JitRequestLength req_len,
                                                         const char* name,
                                                         JitLookupNameLength name_len) {
    if (!req_data || !name || name_len == 0) return -1;
    const i64 kNameLen = range_int{name_len}.value();
    for (i64 i = 0; i < kNameLen; ++i)
        if (!is_http_tchar(byte_value(name[i]))) return -1;
    const ParseCache& pc = parse_cached(req_data, req_len);
    if (!pc.ok) return -1;
    range_int<0, kMaxHeaders + 1> count;
    for (u32 i = 0; i < pc.req.header_count; ++i) {
        const auto& header = pc.req.headers[i];
        if (http_header_name_eq_ci(header.name.ptr, header.name.len.value(), name, name_len)) {
            if (!count.try_increment()) return -1;
        }
    }
    return count.to<JitHeaderCount>();
}

[[nodiscard]] void* rut_helper_req_header_all(void* conn,
                                              void* arena,
                                              const u8* req_data,
                                              JitRequestLength req_len,
                                              const char* name,
                                              JitLookupNameLength name_len) {
    if (!req_data || !name || !name_len) return nullptr;
    const i64 kNameLen = range_int{name_len}.value();
    for (i64 i = 0; i < kNameLen; ++i)
        if (!is_http_tchar(byte_value(name[i]))) return nullptr;
    const ParseCache& pc = parse_cached(req_data, req_len);
    if (!pc.ok) return nullptr;
    range_int<0, kMaxHeaders + 1> count;
    for (u32 i = 0; i < pc.req.header_count; ++i) {
        const auto& h = pc.req.headers[i];
        if (http_header_name_eq_ci(h.name.ptr, h.name.len.value(), name, name_len)) {
            if (!count.try_increment()) return nullptr;
        }
    }
    if (count > CollectedValues::kMaxItems) return nullptr;
    auto* storage = static_cast<SliceArena*>(arena);
    if (!storage && conn) storage = &static_cast<ConnectionBase*>(conn)->json_arena;
    const i64 offset = 0;
    auto* values = CollectedValues::create(
        storage, sizeof(Str), count.max(range_constant<1>()).value(), &offset, 1);
    if (!values) return nullptr;
    for (u32 i = 0; i < pc.req.header_count; ++i) {
        const auto& h = pc.req.headers[i];
        if (http_header_name_eq_ci(h.name.ptr, h.name.len.value(), name, name_len) &&
            !values->append(&h.value, sizeof(Str)))
            return nullptr;
    }
    return values;
}

extern "C" [[nodiscard]] void* rut_helper_http_call_frame(
    void* connection, void* context, u64 size, const u8* request, i64 length) {
    range_int<1, 131073> request_bytes;
    range_int<0, 8193> frame_bytes;
    if (!connection || !context || !request || !request_bytes.try_set(length) ||
        !frame_bytes.try_set(size) || size < sizeof(HttpCallFrameHeader))
        return nullptr;
    auto& conn = *static_cast<ConnectionBase*>(connection);
    auto& ctx = *static_cast<jit::HandlerCtx*>(context);
    if (!ctx.slot_count) return nullptr;
    HttpCallFrameHeader* saved = nullptr;
    __builtin_memcpy(static_cast<void*>(&saved), ctx.slots(), sizeof(HttpCallFrameHeader*));
    if (saved) return saved;
    auto& arena = conn.json_arena;
    const auto kRemaining = range_int<262144, 262145>{} - frame_bytes - request_bytes;
    if (!arena.backend.pool || (!arena.current && !arena.init(arena.backend.pool)) ||
        arena.space_used() > kRemaining.to_u64())
        return nullptr;
    void* frame_storage = arena.alloc(size);
    if (!frame_storage) return nullptr;
    auto* frame = ::new (frame_storage) HttpCallFrameHeader;
    void* snapshot_storage = request_bytes.value() > 8192 ? arena.alloc_bulk(request_bytes.value())
                                                          : arena.alloc(request_bytes.value());
    if (!snapshot_storage) return nullptr;
    auto* snapshot = ::new (snapshot_storage) u8[request_bytes.to_u64()];
    __builtin_memset(frame, 0, size);
    __builtin_memcpy(snapshot, request, request_bytes.to_u64());
    frame->set_request(snapshot);
    frame->length = request_bytes.to<decltype(frame->length)>();
    const uintptr_t kRequestStart = reinterpret_cast<uintptr_t>(request);
    const u32 kParamCount =
        ctx.route_param_count > kMaxRouteParams ? kMaxRouteParams : ctx.route_param_count;
    for (u32 i = 0; i < kParamCount; ++i) {
        auto& param = ctx.route_params[i];
        const uintptr_t kValueStart = reinterpret_cast<uintptr_t>(param.value);
        if (!param.value || kValueStart < kRequestStart) continue;
        const u64 distance =
            wrap_seq<RingSeqTag>(kValueStart).distance_since(wrap_seq<RingSeqTag>(kRequestStart));
        range_int<0, 262145> offset;
        if (distance > request_bytes.to_u64() || !offset.try_set(distance)) continue;
        const auto kAvailable = request_bytes - offset;
        if (param.value_len < 0 || param.value_len > kAvailable.value()) continue;
        param.value = reinterpret_cast<const char*>(snapshot + offset.value());
    }
    __builtin_memcpy(ctx.slots(), static_cast<const void*>(&frame), sizeof(HttpCallFrameHeader*));
    return frame;
}
extern "C" [[nodiscard]] u64 rut_helper_net_call(void* connection,
                                                 u32 operation,
                                                 u32 handle,
                                                 const char* data,
                                                 i64 data_length,
                                                 i32 amount,
                                                 u32 timeout,
                                                 u8* has,
                                                 u32* scalar,
                                                 const char** out,
                                                 i64* length) {
    *has = 0;
    *scalar = 0;
    *out = nullptr;
    *length = 0;
    if (!connection || operation > std::to_underlying(NetOp::Release)) return 0;
    if (data_length < 0 || (data_length != 0 && !data)) {
        net_set_error_for_request(connection, -4);
        return 0;
    }
    const auto op = static_cast<NetOp>(operation);
    NetEndpoint endpoint;
    const bool opening = op == NetOp::Tcp || op == NetOp::Udp;
    if (opening && !net_endpoint({data, data_length}, op == NetOp::Udp, endpoint)) {
        net_set_error_for_request(connection, -4);
        return 0;
    }
    auto reply = net_call_for_request(connection,
                                      op,
                                      handle,
                                      opening ? &endpoint : nullptr,
                                      opening ? Str{} : Str{data, data_length},
                                      amount,
                                      timeout);
    if (reply.status == NetReply::kPending)
        return (range_int{reply.retry_ms}.to_u64() << 32u) | 0x80000000u;
    if (reply.status != 0) return 0;
    *scalar = reply.scalar;
    if (reply.length) {
        auto& arena = static_cast<ConnectionBase*>(connection)->json_arena;
        range_int<1, sizeof(reply.bytes) + 1> reply_size;
        if (!reply_size.try_set(reply.length) || !arena.backend.pool ||
            (!arena.current && !arena.init(arena.backend.pool)) ||
            arena.space_used() > (range_constant<262144>() - reply_size).to_u64()) {
            net_set_error_for_request(connection, -3);
            return 0;
        }
        auto* storage =
            reinterpret_cast<char*>(arena.alloc(reply_size.to<decltype(reply.length)>()));
        if (!storage) {
            net_set_error_for_request(connection, -3);
            return 0;
        }
        __builtin_memcpy(storage, reply.bytes, reply_size.to_u64());
        *out = storage;
        *length = reply_size.to<decltype(reply.length)>();
    } else
        *out = "";
    *has = 1;
    return 0;
}
extern "C" i32 rut_helper_net_error(void* connection) {
    return net_error_for_request(connection);
}

extern "C" [[nodiscard]] u64 rut_helper_http_call(ConnectionBase* connection,
                                                  const char* policy,
                                                  i64 policy_len,
                                                  const char* request,
                                                  i64 request_len,
                                                  JitHttpCallTimeoutMs timeout,
                                                  HttpCallFrameHeader* frame,
                                                  u8* has,
                                                  const char** out,
                                                  i64* length) {
    *has = 0;
    *out = nullptr;
    *length = 0;
    if (!connection || policy_len < 0 || request_len < 0 || (policy_len != 0 && !policy) ||
        (request_len != 0 && !request))
        return 0;
    HttpCallReply reply;
    bool budget_exhausted = false;
    if (frame != nullptr && frame->http_call_active == 0) {
        range_int<INT64_MIN, 16> started;
        if (!started.try_set(frame->http_calls_started)) {
            reply.status = -3;
            budget_exhausted = true;
        } else {
            frame->http_calls_started = (started + range_constant<1>()).value();
            frame->http_call_active = 1;
        }
    }
    if (!budget_exhausted) {
        HttpsEndpoint endpoint;
        if (http_call_policy({policy, policy_len}, endpoint))
            reply = http_call_for_request(connection, endpoint, {request, request_len}, timeout);
    }
    if (reply.status == INT32_MIN) return (range_int{reply.retry_ms}.to_u64() << 32u) | 0x80000000u;
    Str result{reply.document, reply.length};
    if (reply.status != 0) {
        result = reply.status == -2 ? lit_str("{\"ok\":false,\"status\":0,\"error\":\"timeout\"}")
                 : reply.status == -3
                     ? lit_str("{\"ok\":false,\"status\":0,\"error\":\"capacity\"}")
                 : reply.status == -4
                     ? lit_str("{\"ok\":false,\"status\":0,\"error\":\"invalidRequest\"}")
                     : lit_str("{\"ok\":false,\"status\":0,\"error\":\"transport\"}");
    }
    auto& arena = connection->json_arena;
    range_int<0, 262145> result_size;
    if (!result_size.try_set(result.len.value()) || !arena.backend.pool ||
        (!arena.current && !arena.init(arena.backend.pool)) ||
        arena.space_used() > (range_int<262144, 262145>{} - result_size).to_u64()) {
        if (frame) frame->http_call_active = 0;
        return 0;
    }
    void* raw_storage = arena.alloc(result_size);
    if (!raw_storage) {
        if (frame) frame->http_call_active = 0;
        return 0;
    }
    auto* storage = ::new (raw_storage) char[result_size.to_u64()];
    __builtin_memcpy(storage, result.ptr, result_size.to_u64());
    if (frame) frame->http_call_active = 0;
    *has = 1;
    *out = storage;
    *length = result.len.value();
    return 0;
}

extern "C" [[nodiscard]] u64 rut_helper_forward_buffered(ConnectionBase* connection,
                                                         const char* policy,
                                                         i64 policy_len,
                                                         const char* raw_request,
                                                         i64 raw_request_len,
                                                         JitHttpCallTimeoutMs timeout,
                                                         HttpCallFrameHeader* frame,
                                                         u8* has,
                                                         const char** out,
                                                         i64* length) {
    *has = 0;
    *out = nullptr;
    *length = 0;
    if (!connection || policy_len <= 0 || !policy || raw_request_len <= 0 || !raw_request) return 0;
    HttpCallReply reply;
    bool budget_exhausted = false;
    if (frame != nullptr && frame->http_call_active == 0) {
        range_int<INT64_MIN, 16> started;
        if (!started.try_set(frame->http_calls_started)) {
            reply.status = -3;
            budget_exhausted = true;
        } else {
            frame->http_calls_started = (started + range_constant<1>()).value();
            frame->http_call_active = 1;
        }
    }
    if (!budget_exhausted) {
        HttpsEndpoint endpoint;
        if (http_call_policy({policy, policy_len}, endpoint)) {
            HttpParser parser;
            ParsedRequest parsed;
            parser.reset();
            parsed.reset();
            const u8* req_bytes = reinterpret_cast<const u8*>(raw_request);
            if (parser.parse(req_bytes, raw_request_len, &parsed) == ParseStatus::Complete) {
                const Str target =
                    connection->req_path_overridden ? connection->req_path_override : parsed.path;
                range_int<1, sizeof(endpoint.path)> path_len;
                if (target.ptr && path_len.try_set(target.len.value())) {
                    __builtin_memcpy(endpoint.path, target.ptr, path_len.to_u64());
                    endpoint.path[path_len.index()] = 0;
                    Str verb{};
                    switch (parsed.method) {
                        case HttpMethod::GET:
                            verb = lit_str("GET");
                            break;
                        case HttpMethod::HEAD:
                            verb = lit_str("HEAD");
                            break;
                        case HttpMethod::POST:
                            verb = lit_str("POST");
                            break;
                        case HttpMethod::PUT:
                            verb = lit_str("PUT");
                            break;
                        case HttpMethod::PATCH:
                            verb = lit_str("PATCH");
                            break;
                        case HttpMethod::DELETE:
                            verb = lit_str("DELETE");
                            break;
                        case HttpMethod::OPTIONS:
                            verb = lit_str("OPTIONS");
                            break;
                        default:
                            break;
                    }
                    if (verb.len.value() != 0 && endpoint.valid() &&
                        !connection->req_body_override_failed &&
                        !connection->req_header_override_overflow) {
                        char req_json[8192];
                        json::Writer w{req_json, sizeof(req_json)};
                        w.text(lit_str("{\"method\":\""));
                        w.text(verb);
                        w.text(lit_str("\",\"headers\":{"));
                        constexpr Str kSkip[] = {lit_str("Host"),
                                                 lit_str("Connection"),
                                                 lit_str("Keep-Alive"),
                                                 lit_str("Content-Length"),
                                                 lit_str("Transfer-Encoding"),
                                                 lit_str("Upgrade"),
                                                 lit_str("TE"),
                                                 lit_str("Trailer"),
                                                 lit_str("Proxy-Connection"),
                                                 lit_str("Accept-Encoding")};
                        auto header_name_eq = [](Str a, Str b) {
                            return a.len.value() == b.len.value() &&
                                   http_header_name_eq_ci(
                                       a.ptr, a.len.value(), b.ptr, b.len.value());
                        };
                        struct BufferedHeader {
                            Str name;
                            Str value;
                        };
                        constexpr i64 kMaxBufferedHeaders =
                            range_constant<kMaxHeaders>().value() +
                            range_constant<ConnectionBase::kMaxReqHeaderOverrides>().value();
                        BufferedHeader effective[kMaxBufferedHeaders]{};
                        range_int<0, kMaxBufferedHeaders + 1> effective_count;
                        range_int<0, kMaxHeaders + 1> parsed_hdr_count;
                        bool headers_ok = parsed_hdr_count.try_set(parsed.header_count);
                        for (range_int<0, kMaxHeaders> hi{};
                             headers_ok && hi.value() < parsed_hdr_count.value();) {
                            const Str hname = hi.at(parsed.headers).name;
                            const Str hval = hi.at(parsed.headers).value;
                            bool skip = false;
                            for (auto f : kSkip) {
                                if (header_name_eq(hname, f)) {
                                    skip = true;
                                    break;
                                }
                            }
                            if (!skip) {
                                range_int<0, kMaxBufferedHeaders> dst;
                                if (!dst.try_set(effective_count.value()) ||
                                    !effective_count.try_set(
                                        (effective_count + range_constant<1>()).value())) {
                                    headers_ok = false;
                                    break;
                                }
                                dst.at(effective) = {hname, hval};
                            }
                            if (!hi.try_set((hi + range_constant<1>()).value())) break;
                        }
                        range_int<0, ConnectionBase::kMaxReqHeaderOverrides + 1> override_count;
                        if (headers_ok &&
                            !override_count.try_set(connection->req_header_override_count))
                            headers_ok = false;
                        for (range_int<0, ConnectionBase::kMaxReqHeaderOverrides> slot{};
                             headers_ok && slot.value() < override_count.value();) {
                            const auto& field = slot.at(connection->req_header_overrides);
                            const Str name = field.name;
                            const Str val = field.value;
                            const auto mask = ModularBits{u16{1}}.shift_left(slot).bits();
                            const bool append = (connection->req_header_append_mask & mask) != 0;
                            const bool remove = (connection->req_header_remove_mask & mask) != 0;
                            if ((remove && (append || val.len.value() != 0)) || !name.ptr ||
                                name.len.value() <= 0 || (val.len.value() != 0 && !val.ptr) ||
                                validate_response_header(name.ptr, name.len, val.ptr, val.len) !=
                                    HttpHeaderValidation::Ok) {
                                headers_ok = false;
                                break;
                            }
                            if (remove) {
                                range_int<0, kMaxBufferedHeaders + 1> write_idx;
                                for (range_int<0, kMaxBufferedHeaders> ri{};
                                     ri.value() < effective_count.value();) {
                                    const auto entry = ri.at(effective);
                                    if (!header_name_eq(entry.name, name)) {
                                        range_int<0, kMaxBufferedHeaders> wi;
                                        if (!wi.try_set(write_idx.value()) ||
                                            !write_idx.try_set(
                                                (write_idx + range_constant<1>()).value())) {
                                            headers_ok = false;
                                            break;
                                        }
                                        wi.at(effective) = entry;
                                    }
                                    if (!ri.try_set((ri + range_constant<1>()).value())) break;
                                }
                                effective_count = write_idx;
                            } else if (append) {
                                for (range_int<0, kMaxBufferedHeaders> ri{};
                                     ri.value() < effective_count.value();) {
                                    if (header_name_eq(ri.at(effective).name, name)) {
                                        headers_ok = false;
                                        break;
                                    }
                                    if (!ri.try_set((ri + range_constant<1>()).value())) break;
                                }
                                if (!headers_ok) break;
                                range_int<0, kMaxBufferedHeaders> dst;
                                if (!dst.try_set(effective_count.value()) ||
                                    !effective_count.try_set(
                                        (effective_count + range_constant<1>()).value())) {
                                    headers_ok = false;
                                    break;
                                }
                                dst.at(effective) = {name, val};
                            } else {
                                bool replaced = false;
                                range_int<0, kMaxBufferedHeaders + 1> write_idx;
                                for (range_int<0, kMaxBufferedHeaders> ri{};
                                     ri.value() < effective_count.value();) {
                                    auto entry = ri.at(effective);
                                    if (header_name_eq(entry.name, name)) {
                                        if (!replaced) {
                                            replaced = true;
                                            entry = {name, val};
                                        } else {
                                            if (!ri.try_set((ri + range_constant<1>()).value()))
                                                break;
                                            continue;
                                        }
                                    }
                                    range_int<0, kMaxBufferedHeaders> wi;
                                    if (!wi.try_set(write_idx.value()) ||
                                        !write_idx.try_set(
                                            (write_idx + range_constant<1>()).value())) {
                                        headers_ok = false;
                                        break;
                                    }
                                    wi.at(effective) = entry;
                                    if (!ri.try_set((ri + range_constant<1>()).value())) break;
                                }
                                effective_count = write_idx;
                                if (!headers_ok) break;
                                if (!replaced) {
                                    range_int<0, kMaxBufferedHeaders> dst;
                                    if (!dst.try_set(effective_count.value()) ||
                                        !effective_count.try_set(
                                            (effective_count + range_constant<1>()).value())) {
                                        headers_ok = false;
                                        break;
                                    }
                                    dst.at(effective) = {name, val};
                                }
                            }
                            if (!slot.try_set((slot + range_constant<1>()).value())) break;
                        }
                        Str emitted_names[16]{};
                        range_int<0, 17> emitted_count;
                        bool first_hdr = true;
                        for (range_int<0, kMaxBufferedHeaders> ei{};
                             headers_ok && ei.value() < effective_count.value();) {
                            const Str hname = ei.at(effective).name;
                            const Str hval = ei.at(effective).value;
                            bool skip = false;
                            for (range_int<0, 16> si{}; si.value() < emitted_count.value();) {
                                if (header_name_eq(hname, si.at(emitted_names))) {
                                    skip = true;
                                    break;
                                }
                                if (!si.try_set((si + range_constant<1>()).value())) break;
                            }
                            if (!skip) {
                                range_int<0, 16> out_slot;
                                if (!out_slot.try_set(emitted_count.value()) ||
                                    !emitted_count.try_set(
                                        (emitted_count + range_constant<1>()).value())) {
                                    w.ok = false;
                                    break;
                                }
                                if (!first_hdr) w.put(',');
                                first_hdr = false;
                                if (!json::quote(hname, w)) {
                                    w.ok = false;
                                    break;
                                }
                                w.put(':');
                                range_int<0, kMaxBufferedHeaders + 1> match_count;
                                for (range_int<0, kMaxBufferedHeaders> mi = ei;
                                     mi.value() < effective_count.value();) {
                                    if (header_name_eq(hname, mi.at(effective).name) &&
                                        !match_count.try_set(
                                            (match_count + range_constant<1>()).value())) {
                                        w.ok = false;
                                        break;
                                    }
                                    if (!mi.try_set((mi + range_constant<1>()).value())) break;
                                }
                                if (!w.ok) break;
                                if (match_count.value() > 1) {
                                    w.put('[');
                                    bool first_val = true;
                                    for (range_int<0, kMaxBufferedHeaders> mi = ei;
                                         mi.value() < effective_count.value();) {
                                        if (header_name_eq(hname, mi.at(effective).name)) {
                                            if (!first_val) w.put(',');
                                            first_val = false;
                                            if (!json::quote(mi.at(effective).value, w)) {
                                                w.ok = false;
                                                break;
                                            }
                                        }
                                        if (!mi.try_set((mi + range_constant<1>()).value())) break;
                                    }
                                    w.put(']');
                                } else if (!json::quote(hval, w)) {
                                    w.ok = false;
                                    break;
                                }
                                if (!w.ok) break;
                                out_slot.at(emitted_names) = hname;
                            }
                            if (!ei.try_set((ei + range_constant<1>()).value())) break;
                        }
                        w.text(lit_str("},\"body\":"));
                        Str body{};
                        bool body_ok = true;
                        if (connection->req_body_overridden) {
                            body = connection->req_body_override;
                        } else if (parsed.chunked) {
                            body_ok = false;
                        } else if (parsed.has_content_length) {
                            range_int<1, kI64ExclusiveEnd> req_len;
                            range_int<0, kI64ExclusiveEnd> cl;
                            if (!req_len.try_set(raw_request_len) ||
                                range_int{parser.header_end}.value() > req_len.value() ||
                                !cl.try_set(parsed.content_length)) {
                                body_ok = false;
                            } else {
                                const auto available = req_len - range_int{parser.header_end};
                                if (cl.value() > available.value()) {
                                    body_ok = false;
                                } else if (cl.value() > 0) {
                                    body = {raw_request + range_int{parser.header_end}.index(),
                                            cl.value()};
                                }
                            }
                        }
                        if (!headers_ok || !body_ok) w.ok = false;
                        if (w.ok && !json::quote(body, w)) w.ok = false;
                        w.put('}');
                        if (w.ok) {
                            reply = http_call_for_request(
                                connection, endpoint, {req_json, w.len}, timeout);
                        }
                    }
                }
            }
        }
    }
    if (reply.status == INT32_MIN) return (range_int{reply.retry_ms}.to_u64() << 32u) | 0x80000000u;
    if (frame) frame->http_call_active = 0;
    if (reply.status != 0) return 0;  // fail-closed: nil on transport/timeout/capacity/invalid
    const Str result{reply.document, reply.length};
    auto& arena = connection->json_arena;
    range_int<0, 262145> result_size;
    if (!result_size.try_set(result.len.value()) || !arena.backend.pool ||
        (!arena.current && !arena.init(arena.backend.pool)) ||
        arena.space_used() > (range_int<262144, 262145>{} - result_size).to_u64())
        return 0;
    void* raw_storage = arena.alloc(result_size);
    if (!raw_storage) return 0;
    auto* storage = ::new (raw_storage) char[result_size.to_u64()];
    __builtin_memcpy(storage, result.ptr, result_size.to_u64());
    *has = 1;
    *out = storage;
    *length = result.len.value();
    return 0;
}

struct JwtTokenScratch {
    char bytes[JwtRs256IssueRequest::kMaxTokenBytes];
    ~JwtTokenScratch() { OPENSSL_cleanse(bytes, sizeof(bytes)); }
};
[[nodiscard]] static u64 pack_jwt_sign_pending_retry(i64 retry_ms) {
    range_int<1, JwtRs256IssueRequest::kMaxTimeoutMs + 1> bounded;
    if (!bounded.try_set(retry_ms)) bounded = range_constant<1>();
    return bounded.scaled_by<(1ULL << 32u)>().to_u64() | 0x80000000u;
}
[[nodiscard]] static u64 jwt_sign_call(bool reissue,
                                       ConnectionBase* connection,
                                       const char* policy,
                                       i64 policy_len,
                                       const char* value,
                                       i64 value_len,
                                       JitHttpCallTimeoutMs timeout,
                                       HttpCallFrameHeader* frame,
                                       u8* has,
                                       const char** out,
                                       i64* length) {
    *has = 0;
    *out = nullptr;
    *length = 0;
    if (!connection || !frame || !policy || policy_len <= 0 || !value || value_len <= 0) return 0;
    const bool first_call = !frame->http_call_active;
    if (first_call) {
        range_int<INT64_MIN, 16> started;
        if (!started.try_set(frame->http_calls_started)) return 0;
        frame->http_calls_started = (started + range_constant<1>()).value();
        frame->http_call_active = 1;
    }
    JwtSignConfig config;
    // The gateway snapshots all trusted fields on submission. A resume only
    // polls that request and must not parse the same fixed policy again.
    if (first_call && !config.parse({policy, policy_len}, reissue, false)) {
        frame->http_call_active = 0;
        return 0;
    }
    JwtTokenScratch result;
    i64 result_len = 0;
    i64 retry_ms = 0;
    JwtRs256IssueStatus status;
    if (reissue) {
        const auto* cfg = connection->request_config.config_ptr();
        if (!cfg || !cfg->rs256) {
            frame->http_call_active = 0;
            return 0;
        }
        status = jwt_reissue_for_request(connection,
                                         *cfg->rs256,
                                         connection->shard_id,
                                         {value, value_len},
                                         config.source_policy(),
                                         config.policy(),
                                         timeout,
                                         result.bytes,
                                         sizeof(result.bytes),
                                         &result_len,
                                         &retry_ms);
    } else {
        status = jwt_issue_for_request(connection,
                                       config.policy(),
                                       {value, value_len},
                                       timeout,
                                       result.bytes,
                                       sizeof(result.bytes),
                                       &result_len,
                                       &retry_ms);
    }
    if (status == JwtRs256IssueStatus::Pending) return pack_jwt_sign_pending_retry(retry_ms);
    frame->http_call_active = 0;
    if (status != JwtRs256IssueStatus::Issued) return 0;
    auto& arena = connection->json_arena;
    range_int<0, 262145> result_size;
    if (!result_size.try_set(result_len) || !arena.backend.pool ||
        (!arena.current && !arena.init(arena.backend.pool)) ||
        arena.space_used() > (range_int<262144, 262145>{} - result_size).to_u64())
        return 0;
    auto* storage = reinterpret_cast<char*>(arena.alloc(result_size));
    if (!storage) return 0;
    __builtin_memcpy(storage, result.bytes, result_size.to_u64());
    *has = 1;
    *out = storage;
    *length = result_len;
    return 0;
}
extern "C" u64 rut_helper_jwt_issue_rs256_async(ConnectionBase* conn,
                                                const char* policy,
                                                i64 policy_len,
                                                const char* value,
                                                i64 value_len,
                                                JitHttpCallTimeoutMs timeout,
                                                HttpCallFrameHeader* frame,
                                                u8* has,
                                                const char** out,
                                                i64* length) {
    return jwt_sign_call(
        false, conn, policy, policy_len, value, value_len, timeout, frame, has, out, length);
}
extern "C" u64 rut_helper_jwt_reissue_rs256_async(ConnectionBase* conn,
                                                  const char* policy,
                                                  i64 policy_len,
                                                  const char* value,
                                                  i64 value_len,
                                                  JitHttpCallTimeoutMs timeout,
                                                  HttpCallFrameHeader* frame,
                                                  u8* has,
                                                  const char** out,
                                                  i64* length) {
    return jwt_sign_call(
        true, conn, policy, policy_len, value, value_len, timeout, frame, has, out, length);
}

static void copy_http_reply_to_arena(ConnectionBase* connection,
                                     const HttpCallReply& reply,
                                     u8* has,
                                     const char** out,
                                     i64* length) {
    Str result{reply.document, reply.length};
    if (reply.status != 0) {
        result = reply.status == -2 ? lit_str("{\"ok\":false,\"status\":0,\"error\":\"timeout\"}")
                 : reply.status == -3
                     ? lit_str("{\"ok\":false,\"status\":0,\"error\":\"capacity\"}")
                 : reply.status == -4
                     ? lit_str("{\"ok\":false,\"status\":0,\"error\":\"invalidRequest\"}")
                     : lit_str("{\"ok\":false,\"status\":0,\"error\":\"transport\"}");
    }
    auto& arena = connection->json_arena;
    range_int<0, 262145> result_size;
    if (!result_size.try_set(result.len.value()) || !arena.backend.pool ||
        (!arena.current && !arena.init(arena.backend.pool)) ||
        arena.space_used() > (range_int<262144, 262145>{} - result_size).to_u64()) {
        return;
    }
    void* raw_storage = arena.alloc(result_size);
    if (!raw_storage) return;
    auto* storage = ::new (raw_storage) char[result_size.to_u64()];
    __builtin_memcpy(storage, result.ptr, result_size.to_u64());
    *has = 1;
    *out = storage;
    *length = result.len.value();
}

static void store_http_race_scalars(const HttpRaceReply& race,
                                    JitHttpRaceScalar* out_outcome,
                                    JitHttpRaceScalar* out_winner) {
    range_int<0, 3> outcome;
    range_int<0, 2> winner;
    *out_outcome = outcome.try_set(race.outcome) ? outcome.to<JitHttpRaceScalar>() : 2;
    *out_winner = winner.try_set(race.winner) ? winner.to<JitHttpRaceScalar>() : 0;
}

[[nodiscard]] static u64 pack_http_race_pending_retry(i64 retry_ms) {
    range_int<1, HttpCallWorker::kMaxTimeoutMs + 1> bounded;
    if (!bounded.try_set(retry_ms)) bounded = range_constant<1>();
    return bounded.scaled_by<(1ULL << 32u)>().to_u64() | 0x80000000u;
}

extern "C" [[nodiscard]] u64 rut_helper_http_race_two(ConnectionBase* connection,
                                                      const char* policy0,
                                                      i64 policy0_len,
                                                      const char* request0,
                                                      i64 request0_len,
                                                      JitHttpCallTimeoutMs timeout0,
                                                      const char* policy1,
                                                      i64 policy1_len,
                                                      const char* request1,
                                                      i64 request1_len,
                                                      JitHttpCallTimeoutMs timeout1,
                                                      HttpCallFrameHeader* frame,
                                                      JitHttpRaceScalar* out_outcome,
                                                      JitHttpRaceScalar* out_winner,
                                                      u8* has,
                                                      const char** out,
                                                      i64* length) {
    *out_outcome = 2;
    *out_winner = 0;
    *has = 0;
    *out = nullptr;
    *length = 0;
    if (!connection || !frame || policy0_len < 0 || request0_len < 0 || policy1_len < 0 ||
        request1_len < 0 || (policy0_len != 0 && !policy0) || (request0_len != 0 && !request0) ||
        (policy1_len != 0 && !policy1) || (request1_len != 0 && !request1))
        return 0;
    HttpRaceReply race{};
    if (!frame->race_active()) {
        range_int<INT64_MIN, 15> started;
        if (!started.try_set(frame->http_calls_started)) {
            race.outcome = 2;
            race.winner = 0;
            race.reply.status = -3;
            store_http_race_scalars(race, out_outcome, out_winner);
            copy_http_reply_to_arena(connection, race.reply, has, out, length);
            return 0;
        }
        frame->http_calls_started = (started + range_constant<2>()).value();
    }
    HttpsEndpoint endpoints[2]{};
    if (!http_call_policy({policy0, policy0_len}, endpoints[0]) ||
        !http_call_policy({policy1, policy1_len}, endpoints[1])) {
        frame->clear_race();
        race.outcome = 2;
        race.winner = 0;
        race.reply.status = -4;
        store_http_race_scalars(race, out_outcome, out_winner);
        copy_http_reply_to_arena(connection, race.reply, has, out, length);
        return 0;
    }
    const Str requests[2] = {{request0, request0_len}, {request1, request1_len}};
    const i64 timeouts[2] = {timeout0, timeout1};
    race = http_race_two_for_request(connection, *frame, endpoints, requests, timeouts);
    if (race.pending) return pack_http_race_pending_retry(race.retry_ms);
    store_http_race_scalars(race, out_outcome, out_winner);
    copy_http_reply_to_arena(connection, race.reply, has, out, length);
    return 0;
}

extern "C" [[nodiscard]] u64 rut_helper_http_race_timer(ConnectionBase* connection,
                                                        const char* policy,
                                                        i64 policy_len,
                                                        const char* request,
                                                        i64 request_len,
                                                        JitHttpCallTimeoutMs timeout,
                                                        i64 timer_arm,
                                                        i64 timer_ms,
                                                        HttpCallFrameHeader* frame,
                                                        JitHttpRaceScalar* out_outcome,
                                                        JitHttpRaceScalar* out_winner,
                                                        u8* has,
                                                        const char** out,
                                                        i64* length) {
    *out_outcome = 2;
    *out_winner = timer_arm == 0 ? 1 : 0;
    *has = 0;
    *out = nullptr;
    *length = 0;
    range_int<0, 2> checked_timer_arm;
    if (!connection || !frame || !checked_timer_arm.try_set(timer_arm) || timer_ms <= 0 ||
        timer_ms > 60000 || policy_len < 0 || request_len < 0 || (policy_len != 0 && !policy) ||
        (request_len != 0 && !request))
        return 0;
    HttpRaceReply race{};
    if (!frame->race_active()) {
        range_int<INT64_MIN, 16> started;
        if (!started.try_set(frame->http_calls_started)) {
            race.outcome = 2;
            race.winner = timer_arm == 0 ? 1 : 0;
            race.reply.status = -3;
            store_http_race_scalars(race, out_outcome, out_winner);
            copy_http_reply_to_arena(connection, race.reply, has, out, length);
            return 0;
        }
        frame->http_calls_started = (started + range_constant<1>()).value();
    }
    HttpsEndpoint endpoint{};
    if (!http_call_policy({policy, policy_len}, endpoint)) {
        frame->clear_race();
        race.outcome = 2;
        race.winner = timer_arm == 0 ? 1 : 0;
        race.reply.status = -4;
        store_http_race_scalars(race, out_outcome, out_winner);
        copy_http_reply_to_arena(connection, race.reply, has, out, length);
        return 0;
    }
    race = http_race_timer_for_request(connection,
                                       *frame,
                                       endpoint,
                                       {request, request_len},
                                       timeout,
                                       checked_timer_arm.to<u8>(),
                                       timer_ms);
    if (race.pending) return pack_http_race_pending_retry(race.retry_ms);
    store_http_race_scalars(race, out_outcome, out_winner);
    if (!race.timer_won) copy_http_reply_to_arena(connection, race.reply, has, out, length);
    return 0;
}

extern "C" [[nodiscard]] u64 rut_helper_http_fanout(ConnectionBase* connection,
                                                    i64 count,
                                                    const char* const* policies,
                                                    const i64* policy_lens,
                                                    const char* const* requests,
                                                    const i64* request_lens,
                                                    const JitHttpCallTimeoutMs* timeouts,
                                                    HttpCallFrameHeader* frame,
                                                    u8* out_has,
                                                    const char** out_ptrs,
                                                    i64* out_lens) {
    range_int<2, HttpCallWorker::kMaxBatchArms + 1> checked_count;
    if (!checked_count.try_set(count) || !out_has || !out_ptrs || !out_lens) return 0;
    const u8 arm_count = checked_count.to<u8>();
    for (u8 a = 0; a < arm_count; ++a) {
        out_has[a] = 0;
        out_ptrs[a] = nullptr;
        out_lens[a] = 0;
    }
    if (!connection || !frame || !policies || !policy_lens || !requests || !request_lens ||
        !timeouts)
        return 0;
    auto publish_all_status = [&](decltype(HttpCallReply::status) status) {
        HttpCallReply err{};
        err.status = status;
        for (u8 a = 0; a < arm_count; ++a)
            copy_http_reply_to_arena(connection, err, &out_has[a], &out_ptrs[a], &out_lens[a]);
    };
    for (u8 a = 0; a < arm_count; ++a) {
        if (policy_lens[a] < 0 || request_lens[a] < 0 || (policy_lens[a] != 0 && !policies[a]) ||
            (request_lens[a] != 0 && !requests[a])) {
            publish_all_status(-4);
            return 0;
        }
    }
    if (!frame->race_active()) {
        range_int<INT64_MIN, 17> started;
        if (!started.try_set(frame->http_calls_started) ||
            started.value() + checked_count.value() > 16) {
            publish_all_status(-3);
            return 0;
        }
        frame->http_calls_started = started.value() + checked_count.value();
    }
    HttpsEndpoint endpoints[HttpCallWorker::kMaxBatchArms]{};
    Str reqs[HttpCallWorker::kMaxBatchArms]{};
    i64 timeout_vals[HttpCallWorker::kMaxBatchArms]{};
    for (u8 a = 0; a < arm_count; ++a) {
        if (!http_call_policy({policies[a], policy_lens[a]}, endpoints[a])) {
            frame->clear_race();
            publish_all_status(-4);
            return 0;
        }
        reqs[a] = {requests[a], request_lens[a]};
        timeout_vals[a] = timeouts[a];
    }
    const auto fanout =
        http_fanout_for_request(connection, *frame, arm_count, endpoints, reqs, timeout_vals);
    if (fanout.pending) return pack_http_race_pending_retry(fanout.retry_ms);
    for (u8 a = 0; a < arm_count; ++a)
        copy_http_reply_to_arena(
            connection, fanout.replies[a], &out_has[a], &out_ptrs[a], &out_lens[a]);
    return 0;
}

extern "C" [[nodiscard]] u8 rut_helper_http_fire(ConnectionBase* connection,
                                                 const char* policy,
                                                 i64 policy_len,
                                                 const char* request,
                                                 i64 request_len,
                                                 JitHttpCallTimeoutMs timeout) {
    if (!connection || policy_len < 0 || request_len < 0 || (policy_len != 0 && !policy) ||
        (request_len != 0 && !request))
        return 0;
    HttpsEndpoint endpoint{};
    if (!http_call_policy({policy, policy_len}, endpoint)) return 0;
    HttpFireWorker::TimeoutMs bounded_timeout;
    if (!bounded_timeout.try_set(timeout)) return 0;
    return http_fire_for_request(connection, endpoint, {request, request_len}, bounded_timeout)
               ? u8{1}
               : u8{0};
}

extern "C" void rut_helper_http_decompress(ConnectionBase* conn,
                                           SliceArena* arena,
                                           const char* encoding,
                                           i64 encoding_len,
                                           const char* data,
                                           i64 data_len,
                                           JitDecompressMaxBytes max_bytes,
                                           u8* has,
                                           const char** out_ptr,
                                           i64* out_len) {
    *has = 0;
    *out_ptr = nullptr;
    *out_len = 0;
    range_int<1, kMaxHttpDecompressBytes + 1> cap;
    range_int<0, kMaxHttpDecompressInputBytes + 1> in_len_checked;
    if (!cap.try_set(max_bytes) || encoding_len <= 0 || !encoding ||
        !in_len_checked.try_set(data_len) || (in_len_checked.value() > 0 && !data))
        return;
    HttpEncoding enc = HttpEncoding::Identity;
    if (!http_parse_encoding({encoding, encoding_len}, &enc)) return;
    SliceArena* storage = arena;
    if (storage == nullptr && conn != nullptr) storage = &conn->json_arena;
    if (!storage || !storage->backend.pool) return;
    static thread_local u8 scratch[kMaxHttpDecompressBytes];
    i64 decoded_len = 0;
    if (!http_decompress_oneshot(*storage->backend.pool,
                                 enc,
                                 reinterpret_cast<const u8*>(data),
                                 in_len_checked.value(),
                                 scratch,
                                 cap.value(),
                                 &decoded_len))
        return;
    if (decoded_len == 0) {
        *out_ptr = "";
        *out_len = 0;
        *has = 1;
        return;
    }
    range_int<1, kMaxHttpDecompressBytes + 1> checked_len;
    if (!checked_len.try_set(decoded_len) ||
        storage->space_used() > (range_constant<262144>() - checked_len).to_u64() ||
        (storage->current == nullptr && !storage->init(storage->backend.pool)))
        return;
    void* raw_storage = storage->alloc_bulk(checked_len.value());
    if (!raw_storage) return;
    auto* result = ::new (raw_storage) char[checked_len.to_u64()];
    __builtin_memcpy(result, scratch, checked_len.to_u64());
    *out_ptr = result;
    *out_len = decoded_len;
    *has = 1;
}

static void rut_helper_aes_gcm_impl(bool encrypt,
                                    ConnectionBase* conn,
                                    SliceArena* arena,
                                    const char* key,
                                    i64 key_len,
                                    const char* nonce,
                                    i64 nonce_len,
                                    const char* input,
                                    i64 input_len,
                                    const char* aad,
                                    i64 aad_len,
                                    u8* has,
                                    const char** out_ptr,
                                    i64* out_len) {
    *has = 0;
    *out_ptr = nullptr;
    *out_len = 0;
    range_int<16, 33> klen;
    range_int<0, 65553> ilen;
    range_int<0, 16385> alen;
    if ((key_len != 16 && key_len != 32) || !klen.try_set(key_len) || !key || nonce_len != 12 ||
        !nonce || !ilen.try_set(input_len) || !alen.try_set(aad_len) || (input_len > 0 && !input) ||
        (aad_len > 0 && !aad))
        return;
    const i64 max_in = encrypt ? 65536 : 65552;
    if (input_len > max_in || (!encrypt && input_len < 16)) return;
    static thread_local u8 scratch[65552];
    rut_crypto_size_v1 produced = 0;
    const rut_crypto_flag_v1 ok =
        encrypt ? rut_crypto_aes_gcm_seal_v1(reinterpret_cast<const uint8_t*>(key),
                                             klen.to<rut_crypto_size_v1>(),
                                             reinterpret_cast<const uint8_t*>(nonce),
                                             12u,
                                             reinterpret_cast<const uint8_t*>(input),
                                             ilen.to<rut_crypto_size_v1>(),
                                             reinterpret_cast<const uint8_t*>(aad),
                                             alen.to<rut_crypto_size_v1>(),
                                             scratch,
                                             sizeof(scratch),
                                             &produced)
                : rut_crypto_aes_gcm_open_v1(reinterpret_cast<const uint8_t*>(key),
                                             klen.to<rut_crypto_size_v1>(),
                                             reinterpret_cast<const uint8_t*>(nonce),
                                             12u,
                                             reinterpret_cast<const uint8_t*>(input),
                                             ilen.to<rut_crypto_size_v1>(),
                                             reinterpret_cast<const uint8_t*>(aad),
                                             alen.to<rut_crypto_size_v1>(),
                                             scratch,
                                             sizeof(scratch),
                                             &produced);
    if (!ok) {
        rut_crypto_clear_v1(scratch, sizeof(scratch));
        return;
    }
    if (produced == 0) {
        *out_ptr = "";
        *out_len = 0;
        *has = 1;
        return;
    }
    SliceArena* storage = arena;
    if (storage == nullptr && conn != nullptr) storage = &conn->json_arena;
    range_int<1, 65553> checked_len;
    if (!checked_len.try_set(produced) || !storage || !storage->backend.pool ||
        storage->space_used() > (range_constant<262144>() - checked_len).to_u64() ||
        (storage->current == nullptr && !storage->init(storage->backend.pool))) {
        rut_crypto_clear_v1(scratch, sizeof(scratch));
        return;
    }
    void* raw_storage = storage->alloc_bulk(checked_len.value());
    if (!raw_storage) {
        rut_crypto_clear_v1(scratch, sizeof(scratch));
        return;
    }
    auto* result = ::new (raw_storage) char[checked_len.to_u64()];
    __builtin_memcpy(result, scratch, checked_len.to_u64());
    rut_crypto_clear_v1(scratch, checked_len.to<rut_crypto_size_v1>());
    *out_ptr = result;
    *out_len = checked_len.value();
    *has = 1;
}

extern "C" void rut_helper_aes_gcm_encrypt(ConnectionBase* conn,
                                           SliceArena* arena,
                                           const char* key,
                                           i64 key_len,
                                           const char* nonce,
                                           i64 nonce_len,
                                           const char* plaintext,
                                           i64 plaintext_len,
                                           const char* aad,
                                           i64 aad_len,
                                           u8* has,
                                           const char** out_ptr,
                                           i64* out_len) {
    rut_helper_aes_gcm_impl(true,
                            conn,
                            arena,
                            key,
                            key_len,
                            nonce,
                            nonce_len,
                            plaintext,
                            plaintext_len,
                            aad,
                            aad_len,
                            has,
                            out_ptr,
                            out_len);
}

extern "C" void rut_helper_aes_gcm_decrypt(ConnectionBase* conn,
                                           SliceArena* arena,
                                           const char* key,
                                           i64 key_len,
                                           const char* nonce,
                                           i64 nonce_len,
                                           const char* ciphertext,
                                           i64 ciphertext_len,
                                           const char* aad,
                                           i64 aad_len,
                                           u8* has,
                                           const char** out_ptr,
                                           i64* out_len) {
    rut_helper_aes_gcm_impl(false,
                            conn,
                            arena,
                            key,
                            key_len,
                            nonce,
                            nonce_len,
                            ciphertext,
                            ciphertext_len,
                            aad,
                            aad_len,
                            has,
                            out_ptr,
                            out_len);
}

[[nodiscard]] static u64 pack_rsa_crypto_pending_retry(i64 retry_ms) {
    range_int<1, RsaCryptoWorker::kMaxTimeoutMs + 1> bounded;
    if (!bounded.try_set(retry_ms)) bounded = range_constant<1>();
    return bounded.scaled_by<(1ULL << 32u)>().to_u64() | 0x80000000u;
}

[[nodiscard]] static u64 rut_helper_rsa_jwe_impl(RsaCryptoOp op,
                                                 ConnectionBase* conn,
                                                 SliceArena* arena,
                                                 const char* pem,
                                                 i64 pem_len,
                                                 const char* data,
                                                 i64 data_len,
                                                 HttpCallFrameHeader* frame,
                                                 u8* has,
                                                 const char** out_ptr,
                                                 i64* out_len) {
    *has = 0;
    *out_ptr = nullptr;
    *out_len = 0;
    if (!conn || !frame) return 0;
    const bool first_call = !frame->http_call_active;
    if (first_call) {
        range_int<INT64_MIN, 16> started;
        if (!started.try_set(frame->http_calls_started)) return 0;
        frame->http_calls_started = (started + range_constant<1>()).value();
        frame->http_call_active = 1;
    }
    i64 output_cap = RsaCryptoWorker::kMaxOutputBytes;
    if (op == RsaCryptoOp::OaepEncrypt || op == RsaCryptoOp::OaepDecrypt)
        output_cap = RsaCryptoWorker::kMaxOaepOutputBytes;
    else if (op == RsaCryptoOp::JweDecrypt)
        output_cap = RsaCryptoWorker::kMaxJwePlaintextBytes;
    static thread_local u8 scratch[RsaCryptoWorker::kMaxOutputBytes];
    i64 produced = 0;
    i64 retry_ms = 0;
    const auto status = rsa_crypto_for_request(conn,
                                               first_call,
                                               op,
                                               {pem, pem_len},
                                               {data, data_len},
                                               scratch,
                                               output_cap,
                                               &produced,
                                               &retry_ms);
    if (status == RsaCryptoStatus::Pending) return pack_rsa_crypto_pending_retry(retry_ms);
    frame->http_call_active = 0;
    if (status != RsaCryptoStatus::Succeeded) {
        rut_crypto_clear_v1(scratch, sizeof(scratch));
        return 0;
    }
    if (produced == 0) {
        rut_crypto_clear_v1(scratch, sizeof(scratch));
        *out_ptr = "";
        *out_len = 0;
        *has = 1;
        return 0;
    }
    SliceArena* storage = arena;
    if (storage == nullptr) storage = &conn->json_arena;
    range_int<1, RsaCryptoWorker::kMaxOutputBytes + 1> checked_len;
    if (!checked_len.try_set(produced) || !storage || !storage->backend.pool ||
        storage->space_used() > (range_constant<262144>() - checked_len).to_u64() ||
        (storage->current == nullptr && !storage->init(storage->backend.pool))) {
        rut_crypto_clear_v1(scratch, sizeof(scratch));
        return 0;
    }
    void* raw_storage = storage->alloc_bulk(checked_len.value());
    if (!raw_storage) {
        rut_crypto_clear_v1(scratch, sizeof(scratch));
        return 0;
    }
    auto* result = ::new (raw_storage) char[checked_len.to_u64()];
    __builtin_memcpy(result, scratch, checked_len.to_u64());
    rut_crypto_clear_v1(scratch, checked_len.to<rut_crypto_size_v1>());
    *out_ptr = result;
    *out_len = checked_len.value();
    *has = 1;
    return 0;
}

extern "C" [[nodiscard]] u64 rut_helper_rsa_oaep_encrypt(ConnectionBase* conn,
                                                         SliceArena* arena,
                                                         const char* pem,
                                                         i64 pem_len,
                                                         const char* data,
                                                         i64 data_len,
                                                         HttpCallFrameHeader* frame,
                                                         u8* has,
                                                         const char** out_ptr,
                                                         i64* out_len) {
    return rut_helper_rsa_jwe_impl(RsaCryptoOp::OaepEncrypt,
                                   conn,
                                   arena,
                                   pem,
                                   pem_len,
                                   data,
                                   data_len,
                                   frame,
                                   has,
                                   out_ptr,
                                   out_len);
}

extern "C" [[nodiscard]] u64 rut_helper_rsa_oaep_decrypt(ConnectionBase* conn,
                                                         SliceArena* arena,
                                                         const char* pem,
                                                         i64 pem_len,
                                                         const char* data,
                                                         i64 data_len,
                                                         HttpCallFrameHeader* frame,
                                                         u8* has,
                                                         const char** out_ptr,
                                                         i64* out_len) {
    return rut_helper_rsa_jwe_impl(RsaCryptoOp::OaepDecrypt,
                                   conn,
                                   arena,
                                   pem,
                                   pem_len,
                                   data,
                                   data_len,
                                   frame,
                                   has,
                                   out_ptr,
                                   out_len);
}

extern "C" [[nodiscard]] u64 rut_helper_jwe_encrypt(ConnectionBase* conn,
                                                    SliceArena* arena,
                                                    const char* pem,
                                                    i64 pem_len,
                                                    const char* data,
                                                    i64 data_len,
                                                    HttpCallFrameHeader* frame,
                                                    u8* has,
                                                    const char** out_ptr,
                                                    i64* out_len) {
    return rut_helper_rsa_jwe_impl(RsaCryptoOp::JweEncrypt,
                                   conn,
                                   arena,
                                   pem,
                                   pem_len,
                                   data,
                                   data_len,
                                   frame,
                                   has,
                                   out_ptr,
                                   out_len);
}

extern "C" [[nodiscard]] u64 rut_helper_jwe_decrypt(ConnectionBase* conn,
                                                    SliceArena* arena,
                                                    const char* pem,
                                                    i64 pem_len,
                                                    const char* data,
                                                    i64 data_len,
                                                    HttpCallFrameHeader* frame,
                                                    u8* has,
                                                    const char** out_ptr,
                                                    i64* out_len) {
    return rut_helper_rsa_jwe_impl(RsaCryptoOp::JweDecrypt,
                                   conn,
                                   arena,
                                   pem,
                                   pem_len,
                                   data,
                                   data_len,
                                   frame,
                                   has,
                                   out_ptr,
                                   out_len);
}

[[nodiscard]] u64 rut_helper_forward_auth_header(void* connection,
                                                 const u8* data,
                                                 u32 length,
                                                 const char* header,
                                                 i64 header_length,
                                                 const char* configuration,
                                                 i64 configuration_length,
                                                 u32 timeout_ms) {
    if (!connection || !data || !length || header_length < 0 || configuration_length < 0)
        return 0xffffffffu;
    const Str kHeader{header, header_length};
    const Str kConfiguration{configuration, configuration_length};
    if (!forward_auth_policy_valid(kHeader, kConfiguration, timeout_ms)) return 0xffffffffu;
    range_int<1, 129> header_size;
    if (!header_size.try_set(kHeader.len.value())) return 0xffffffffu;
    ForwardAuthPolicy policy;
    if (!policy.load(kConfiguration)) return 0xffffffffu;
    const auto& parsed = parse_cached(data, length);
    if (!parsed.ok) return 0xffffffffu;
    Str credential;
    if (!lookup_req_header(data, length, kHeader.ptr, kHeader.len.value(), &credential, true) ||
        credential.len.value() == 0 || credential.len.value() > 2048)
        return 0;
    // Preserve the exact request target between the first two validated spaces.
    const u8* cursor = data;
    const u8* const kLimit = data + range_int{length}.index();
    while (cursor < kLimit && *cursor != ' ') cursor += range_constant<1>().index();
    if (cursor == kLimit) return 0xffffffffu;
    const Str kMethod{reinterpret_cast<const char*>(data), cursor - data};
    cursor += range_constant<1>().index();
    const u8* const kTarget = cursor;
    while (cursor < kLimit && *cursor != ' ') cursor += range_constant<1>().index();
    if (cursor == kLimit) return 0xffffffffu;
    const auto kReply =
        forward_auth_for_request(connection,
                                 kHeader,
                                 policy,
                                 credential,
                                 kMethod,
                                 {reinterpret_cast<const char*>(kTarget), cursor - kTarget},
                                 timeout_ms);
    if (kReply.status == INT32_MIN)
        return (range_int{kReply.retry_ms}.to_u64() << 32u) | 0x80000000u;
    if (kReply.status == 1) {
        range_int<1, sizeof(policy.identity_header)> name_length;
        if (!name_length.try_set(strnlen(policy.identity_header, sizeof(policy.identity_header))))
            return 0xffffffffu;
        rut_helper_req_set_owned_header(connection,
                                        nullptr,
                                        policy.identity_header,
                                        name_length.to<decltype(ParseCache::len)>(),
                                        kReply.identity,
                                        kReply.identity_length);
        rut_helper_req_remove_header(
            connection, header, header_size.to<decltype(ParseCache::len)>());
        if (static_cast<ConnectionBase*>(connection)->req_header_override_overflow)
            return 0xffffffffu;
    }
    // The JIT ABI reads the signed status from the low 32 bits of the result.
    const auto status = range_int{kReply.status};
    constexpr auto kStatusModulus = range_constant<0x1'0000'0000>();
    return status < 0 ? (status + kStatusModulus).to_u64()
                      : status.max(range_constant<0>()).to_u64();
}

[[nodiscard]] u64 rut_helper_password_verify_header(void* connection,
                                                    const u8* data,
                                                    u32 length,
                                                    const char* header,
                                                    i64 header_length,
                                                    const char* record,
                                                    i64 record_length,
                                                    u32 timeout_ms) {
    if (header_length < 0 || record_length < 0) return 0xffffffffu;
    const Str kHeaderView{header, header_length};
    const Str kRecordView{record, record_length};
    if (!password_header_policy_valid(kHeaderView, kRecordView, timeout_ms)) return 0xffffffffu;
    Str password;
    if (!lookup_req_header(
            data, length, kHeaderView.ptr, kHeaderView.len.value(), &password, true) ||
        password.len.value() == 0 ||
        password.len.value() > range_constant<kPasswordMaxBytes>().value())
        return 0;
    const auto kReply = verify_password_for_request(connection, password, kRecordView, timeout_ms);
    if (kReply.status == PasswordRequestStatus::Pending)
        return (range_int{kReply.retry_ms}.to_u64() << 32u) | 0x80000000u;
    if (kReply.status == PasswordRequestStatus::Matched) return 1;
    if (kReply.status == PasswordRequestStatus::Rejected) return 0;
    if (kReply.status == PasswordRequestStatus::TimedOut) return 0xfffffffeu;
    return 0xffffffffu;
}

void rut_helper_req_unique_header(const u8* req_data,
                                  JitRequestLength req_len,
                                  const char* name,
                                  JitLookupNameLength name_len,
                                  u8* out_has_value,
                                  const char** out_ptr,
                                  JitStringLength* out_len) {
    lookup_req_header_abi(req_data, req_len, name, name_len, out_has_value, out_ptr, out_len, true);
}

namespace {
bool apply_request_body_override(ConnectionBase& conn, Str body) {
    if (body.len.value() > kMaxForwardBodyOverride || conn.req_body_overridden ||
        conn.req_body_override_failed || conn.req_malformed || !conn.recv_buf.valid() ||
        conn.recv_buf.is_released() || conn.req_header_end == 0 ||
        conn.req_body_mode != BodyMode::ContentLength || conn.req_body_remaining != 0)
        return false;
    const i64 total = conn.recv_buf.len();
    const i64 old_header_end = conn.req_header_end;
    request_body_override_detail::ParserSize bounded_total, bounded_header;
    if (!bounded_total.try_set(total) || !bounded_header.try_set(old_header_end) ||
        conn.req_content_length < 0 || conn.req_content_length > bounded_total - bounded_header)
        return false;
    const i64 old_body_len = conn.req_content_length;
    range_int<0, kI64ExclusiveEnd> initial_send;
    if (!initial_send.try_set(conn.req_initial_send_len) ||
        initial_send.value() < bounded_header.value() ||
        initial_send - bounded_header < old_body_len)
        return false;
    u8* data = conn.recv_slice.data();
    if (data == nullptr || data != conn.recv_buf.data()) return false;
    // Response header mutations may borrow request bytes, e.g.
    // resp.set("X-Request-Path", req.path). The terminator publishes them before
    // this helper runs, so pin those values before the in-place body rewrite
    // shifts the header lines and body they point into.
    if (!conn.snapshot_response_mutations_before_request_rewrite()) return false;
    range_int<0, __int128_t{kMaxForwardBodyOverride} + 1> body_length;
    if (!body_length.try_set(body.len.value())) return false;
    i64 new_total = total;
    i64 new_header_end = old_header_end;
    if (!replace_h1_body_in_place(
            data, &new_total, conn.recv_buf.capacity(), &new_header_end, old_body_len, body))
        return false;
    if (!bounded_header.try_set(new_header_end)) return false;
    const i64 initial_send_len = (bounded_header + body_length).value();
    conn.recv_buf.set_len(new_total);
    conn.req_header_end = bounded_header.to<decltype(conn.req_header_end)>();
    conn.req_content_length = body.len.value();
    conn.req_initial_send_len = initial_send_len;
    // The pinned snapshot still holds the pre-rewrite request, so a reused-socket
    // retry can no longer replay it; the rewritten bytes live in recv_buf instead.
    if (conn.response_mutations_snapshotted) conn.retry_req_snapshot_replayable = false;
    conn.req_body_overridden = true;
    // Body bytes changed even when the total length happens to match.
    t_parse_cache = {};
    return true;
}
}  // namespace

void rut_helper_req_set_body(void* conn, const char* body, i64 len) {
    if (conn == nullptr) return;
    auto& connection = *static_cast<ConnectionBase*>(conn);
    range_int<0, __int128_t{kMaxForwardBodyOverride} + 1> body_size;
    if (!body_size.try_set(len) || (len && !body) || connection.req_body_overridden ||
        connection.req_body_override_failed) {
        connection.req_body_override_failed = true;
        return;
    }
    if (!connection.h2.empty()) {
        connection.req_body_override = {body, len};
        connection.req_body_overridden = true;
        return;
    }
    if (!apply_request_body_override(connection, {body, len}))
        connection.req_body_override_failed = true;
}

void rut_helper_req_set_owned_body(void* conn, const char* body, i64 len) {
    if (conn == nullptr) return;
    auto& connection = *static_cast<ConnectionBase*>(conn);
    range_int<0, __int128_t{kMaxForwardBodyOverride} + 1> body_size;
    if (!body_size.try_set(len) || (len && !body) || connection.req_body_overridden ||
        connection.req_body_override_failed) {
        connection.req_body_override_failed = true;
        return;
    }
    const u32 narrowed = body_size.to<u32>();
    auto& arena = connection.json_arena;
    if (arena.backend.pool == nullptr || (!arena.current && !arena.init(arena.backend.pool)) ||
        arena.space_used() > (range_constant<262144>() - body_size).to_u64()) {
        connection.req_body_override_failed = true;
        return;
    }
    auto* copy = narrowed ? reinterpret_cast<char*>(arena.alloc(narrowed)) : nullptr;
    if (len && copy == nullptr) {
        connection.req_body_override_failed = true;
        return;
    }
    if (narrowed) __builtin_memcpy(copy, body, narrowed);
    if (!connection.h2.empty()) {
        connection.req_body_override = {copy, len};
        connection.req_body_overridden = true;
        return;
    }
    if (!apply_request_body_override(connection, {copy, len}))
        connection.req_body_override_failed = true;
}

// forward(set_path:) — record the path override on the connection. The proxy
// (on_upstream_connected) rewrites the request line from this before forwarding.
void rut_helper_req_set_path(void* conn, const char* path, i64 len) {
    if (conn == nullptr) return;
    auto* c = static_cast<ConnectionBase*>(conn);
    c->req_path_overridden = true;
    range_int<1, 8193> path_size;
    c->req_path_override = path_size.try_set(len) && path && forward_target_valid({path, len})
                               ? Str{path, len}
                               : Str{};
}

void rut_helper_req_set_owned_path(void* conn, const char* path, i64 len) {
    if (conn == nullptr) return;
    auto& c = *static_cast<ConnectionBase*>(conn);
    c.req_path_overridden = true;
    c.req_path_override = {};
    range_int<1, 8193> path_size;
    if (!path_size.try_set(len) || !path || !forward_target_valid({path, len})) return;
    const u32 narrowed = path_size.to<u32>();
    auto& arena = c.json_arena;
    if (arena.backend.pool == nullptr || (!arena.current && !arena.init(arena.backend.pool)) ||
        arena.space_used() > (range_constant<262144>() - path_size).to_u64())
        return;
    auto* copy = reinterpret_cast<char*>(arena.alloc(narrowed));
    if (copy == nullptr) return;
    __builtin_memcpy(copy, path, narrowed);
    c.req_path_override = {copy, len};
}

void rut_helper_req_set_hash(void* conn,
                             const char* key,
                             i64 len,
                             const char* seed,
                             i64 seed_len,
                             u32 ip,
                             u32 type,
                             const u8* req_data,
                             u32 req_len) {
    if (!conn) return;
    auto& spec = static_cast<ConnectionBase*>(conn)->forward_load_balance;
    __builtin_memset(spec.hash_digest, 0, sizeof(spec.hash_digest));
    spec.hash_status = 503;
    spec.hash_grpc = false;
    if (type == 2) {
        key = reinterpret_cast<const char*>(&ip);
        len = 4;
    }
    u8 decoded[16];
    if (seed_len >= 0 && (!seed_len || seed) && consistent_hash_seed({seed, seed_len}, decoded)) {
        if (!key || len <= 0 || len > 4096)
            spec.hash_status = 400;
        else if (consistent_hash_digest({key, len},
                                        bounded_remainder<256>(type).to<u8>(),
                                        {seed, seed_len},
                                        spec.hash_digest))
            spec.hash_status = 1;
    }
    // Transparent upgrades are not part of the initial consistent-hash contract.
    if (static_cast<ConnectionBase*>(conn)->req_wants_upgrade) spec.hash_status = 503;
    if (req_data && (spec.hash_status != 1 ||
                     (req_len >= 8 && __builtin_memcmp(req_data, "CONNECT ", 8) == 0))) {
        ParsedRequest request{};
        HttpParser parser;
        if (parser.parse(req_data, req_len, &request) == ParseStatus::Complete) {
            if (request.method == HttpMethod::CONNECT) spec.hash_status = 503;
            if (spec.hash_status != 1) spec.hash_grpc = grpc_request(request);
        }
    }
}

u32 rut_helper_req_set_load_balance(void* conn, u32 encoded) {
    if (!conn) {
        const auto p = bounded_remainder<256>(encoded).to<u8>();
        return (p == std::to_underlying(LoadBalancePolicy::ConsistentHash) ||
                p == std::to_underlying(LoadBalancePolicy::ExplicitBackend))
                   ? 503
                   : 0;
    }
    auto& spec = static_cast<ConnectionBase*>(conn)->forward_load_balance;
    const auto policy = LoadBalancePolicy{bounded_remainder<256>(encoded).to<u8>()};
    if (policy != LoadBalancePolicy::ConsistentHash && policy != LoadBalancePolicy::ExplicitBackend)
        spec = {};
    spec.site = bounded_remainder<65536>(encoded >> 8u).to<u16>();
    spec.policy = policy;
    if ((encoded >> 8u) > kMaxForwardSites || !forward_load_balance_valid(spec)) {
        spec = {0, LoadBalancePolicy::Invalid};
        return 503;
    }
    if (policy == LoadBalancePolicy::ConsistentHash && spec.hash_status != 1)
        return spec.hash_status == 400 ? 400 : 503;
    if (policy == LoadBalancePolicy::ExplicitBackend && spec.hash_status != 1) return 503;
    return 0;
}

void rut_helper_req_set_target_transform(void* conn, u32 transform_id) {
    auto* c = static_cast<ConnectionBase*>(conn);
    if (c->target_transform_recorded) {
        c->target_transform_id = kInvalidForwardTargetTransformId;
        return;
    }
    c->target_transform_recorded = true;
    range_int<1, kMaxForwardTargetTransforms + 1> checked_transform;
    c->target_transform_id = checked_transform.try_set(transform_id)
                                 ? checked_transform.to<u16>()
                                 : kInvalidForwardTargetTransformId;
}

static void record_req_header(
    void* conn, const char* name, i64 nlen, const char* val, i64 vlen, bool append) {
    auto* c = static_cast<ConnectionBase*>(conn);
    // Bounded record. The DSL frontend caps + dedupes entries so overflow is
    // unreachable from compiled .rut, but a direct-RIR route can emit more than the
    // table holds — flag it so apply_request_header_overrides fails the request
    // closed rather than silently dropping (and forwarding without) the override.
    range_int<0, ConnectionBase::kMaxReqHeaderOverrides> index;
    if (!index.try_set(c->req_header_override_count)) {
        c->req_header_override_overflow = true;
        return;
    }
    const auto next_count = index + range_constant<1>();
    c->req_header_override_count = next_count.to<decltype(c->req_header_override_count)>();
    auto& o = index.at(c->req_header_overrides);
    o.name = Str{name, nlen};
    o.value = Str{val, vlen};
    const auto bit = bounded_remainder<65536>(1u << index.to_u64()).to<u16>();
    const auto clear_mask = (~ModularBits<u16>{bit}).bits();
    c->req_header_remove_mask &= clear_mask;
    if (append)
        c->req_header_append_mask |= bit;
    else
        c->req_header_append_mask &= clear_mask;
}

void rut_helper_req_set_header(
    void* conn, const char* name, JitHeaderNameLength nlen, const char* val, i64 vlen) {
    if (!valid_header_value_length(vlen)) {
        if (conn) reinterpret_cast<ConnectionBase*>(conn)->req_header_override_overflow = true;
        return;
    }
    record_req_header(conn, name, nlen, val, vlen, false);
}

static void record_req_owned_header(
    void* conn, void* arena, const char* name, i64 nlen, const char* val, i64 vlen, bool append) {
    if (conn == nullptr) return;
    auto& c = *static_cast<ConnectionBase*>(conn);
    if (c.req_header_override_overflow) return;
    constexpr i64 kLimit = ConnectionBase::kMaxReqHeaderOwnedBytes;
    range_int<0, kLimit + 1> used, name_length, value_length;
    if (c.req_header_override_count >= ConnectionBase::kMaxReqHeaderOverrides || name == nullptr ||
        (val == nullptr && vlen != 0) || !used.try_set(c.req_header_owned_bytes) ||
        !name_length.try_set(nlen) || !value_length.try_set(vlen) ||
        (used + name_length + value_length).value() > kLimit ||
        validate_response_header(name, name_length, val, value_length) !=
            HttpHeaderValidation::Ok) {
        c.req_header_override_overflow = true;
        return;
    }
    if (arena == nullptr) {
        auto& owned = c.json_arena;
        if (owned.backend.pool == nullptr ||
            (owned.current == nullptr && !owned.init(owned.backend.pool))) {
            c.req_header_override_overflow = true;
            return;
        }
        arena = &owned;
    }
    const auto total = name_length + value_length;
    decltype(c.req_header_owned_bytes) next_used = 0;
    if (!(used + total).to(&next_used)) {
        c.req_header_override_overflow = true;
        return;
    }
    auto* storage = reinterpret_cast<char*>(reinterpret_cast<SliceArena*>(arena)->alloc(total));
    if (storage == nullptr) {
        c.req_header_override_overflow = true;
        return;
    }
    __builtin_memcpy(storage, name, name_length.to_u64());
    if (vlen != 0) __builtin_memcpy(storage + name_length.index(), val, value_length.to_u64());
    c.req_header_owned_bytes = next_used;
    record_req_header(&c, storage, nlen, storage + nlen, vlen, append);
}

void rut_helper_req_set_owned_header(void* conn,
                                     void* arena,
                                     const char* name,
                                     JitHeaderNameLength nlen,
                                     const char* val,
                                     i64 vlen) {
    if (!valid_header_value_length(vlen) || (vlen != 0 && val == nullptr)) {
        if (conn) reinterpret_cast<ConnectionBase*>(conn)->req_header_override_overflow = true;
        return;
    }
    record_req_owned_header(conn, arena, name, nlen, val, vlen, false);
}

void rut_helper_req_add_owned_header(void* conn,
                                     void* arena,
                                     const char* name,
                                     JitHeaderNameLength nlen,
                                     const char* val,
                                     i64 vlen) {
    if (!valid_header_value_length(vlen) || (vlen != 0 && val == nullptr)) {
        if (conn) reinterpret_cast<ConnectionBase*>(conn)->req_header_override_overflow = true;
        return;
    }
    record_req_owned_header(conn, arena, name, nlen, val, vlen, true);
}

void rut_helper_req_add_header(
    void* conn, const char* name, JitHeaderNameLength nlen, const char* val, i64 vlen) {
    if (!valid_header_value_length(vlen)) {
        if (conn) reinterpret_cast<ConnectionBase*>(conn)->req_header_override_overflow = true;
        return;
    }
    record_req_header(conn, name, nlen, val, vlen, true);
}

void rut_helper_req_remove_header(void* conn, const char* name, JitHeaderNameLength nlen) {
    auto* c = static_cast<ConnectionBase*>(conn);
    const u8 index = c->req_header_override_count;
    record_req_header(conn, name, nlen, "", 0, false);
    range_int<0, ConnectionBase::kMaxReqHeaderOverrides> bit;
    if (bit.try_set(index)) {
        const auto flag = ModularBits{u16{1}}.shift_left(bit).bits();
        c->req_header_remove_mask |= flag;
    }
}

[[nodiscard]] static bool ascii_header_name_eq(Str h, const char* name, i64 name_len) {
    if (h.len.value() != name_len) return false;
    for (i64 j = 0; j < name_len; j++) {
        u8 a = byte_value(h.ptr[j]);
        u8 b = byte_value(name[j]);
        if (a >= 'A' && a <= 'Z') a += 'a' - 'A';
        if (b >= 'A' && b <= 'Z') b += 'a' - 'A';
        if (a != b) return false;
    }
    return true;
}

static void record_resp_header(void* conn,
                               const char* name,
                               i64 nlen,
                               const char* val,
                               i64 vlen,
                               Connection::RespHeaderMutationMode mode) {
    if (conn == nullptr) return;
    auto* c = static_cast<Connection*>(conn);
    range_int<0, Connection::kMaxRespHeaderMutations> index;
    if (!index.try_set(c->resp_header_mutation_pending_count)) {
        c->resp_header_mutation_pending_overflow = true;
        return;
    }
    const auto next_count = index + range_constant<1>();
    c->resp_header_mutation_pending_count =
        next_count.to<decltype(c->resp_header_mutation_pending_count)>();
    auto& mutation = index.at(c->resp_header_mutations);
    mutation.name = {name, nlen};
    mutation.value = {val, vlen};
    mutation.mode = mode;
}

void rut_helper_resp_set_header(
    void* conn, const char* name, JitHeaderNameLength nlen, const char* val, i64 vlen) {
    if (!valid_header_value_length(vlen) || (vlen != 0 && val == nullptr)) {
        if (conn) reinterpret_cast<Connection*>(conn)->resp_header_mutation_pending_overflow = true;
        return;
    }
    record_resp_header(conn, name, nlen, val, vlen, Connection::RespHeaderMutationMode::Set);
}

void rut_helper_resp_set_optional_header(
    void* conn, const char* name, JitHeaderNameLength nlen, const char* val, i64 vlen, u8 present) {
    if (present == 0) {
        rut_helper_resp_remove_header(conn, name, nlen);
    } else if (present == 1) {
        rut_helper_resp_set_header(conn, name, nlen, val, vlen);
    } else if (conn) {
        static_cast<Connection*>(conn)->resp_header_mutation_pending_overflow = true;
    }
}

void rut_helper_resp_add_header(
    void* conn, const char* name, JitHeaderNameLength nlen, const char* val, i64 vlen) {
    if (!valid_header_value_length(vlen) || (vlen != 0 && val == nullptr)) {
        if (conn) reinterpret_cast<Connection*>(conn)->resp_header_mutation_pending_overflow = true;
        return;
    }
    record_resp_header(conn, name, nlen, val, vlen, Connection::RespHeaderMutationMode::Add);
}

void rut_helper_resp_remove_header(void* conn, const char* name, JitHeaderNameLength nlen) {
    record_resp_header(conn, name, nlen, nullptr, 0, Connection::RespHeaderMutationMode::Remove);
}

void rut_helper_resp_commit_headers(void* conn) {
    if (conn == nullptr) return;
    auto* c = static_cast<Connection*>(conn);
    c->resp_header_mutation_count = c->resp_header_mutation_pending_count;
    c->resp_header_mutation_overflow = c->resp_header_mutation_pending_overflow;
}

void rut_helper_resp_header(void* conn,
                            const char* name,
                            JitHeaderNameLength nlen,
                            u8 fallback_has,
                            const char* fallback_ptr,
                            i64 fallback_len,
                            u8* out_has,
                            const char** out_ptr,
                            i64* out_len) {
    u32 fallback_narrow = 0;
    if (!narrow_helper_len(fallback_len, &fallback_narrow) || (fallback_narrow && !fallback_ptr)) {
        *out_has = 0;
        *out_ptr = nullptr;
        *out_len = 0;
        return;
    }
    *out_has = fallback_has;
    *out_ptr = fallback_has ? fallback_ptr : nullptr;
    *out_len = fallback_has ? fallback_len : 0;
    if (conn == nullptr) return;
    auto* c = static_cast<Connection*>(conn);
    for (i64 i = 0; i < range_int{c->resp_header_mutation_pending_count}.value(); i++) {
        const auto& mutation = c->resp_header_mutations[i];
        if (!ascii_header_name_eq(mutation.name, name, nlen)) continue;
        if (mutation.mode == Connection::RespHeaderMutationMode::Remove) {
            *out_has = 0;
            *out_ptr = nullptr;
            *out_len = 0;
        } else if (mutation.mode == Connection::RespHeaderMutationMode::Set || !*out_has) {
            *out_has = 1;
            *out_ptr = mutation.value.ptr;
            *out_len = mutation.value.len.value();
        }
    }
}

static void req_cookie_impl(bool unique,
                            const u8* req_data,
                            JitRequestLength req_len,
                            const char* name,
                            i64 name_len,
                            u8* out_has_value,
                            const char** out_ptr,
                            JitStringLength* out_len) {
    *out_has_value = 0;
    *out_ptr = nullptr;
    *out_len = 0;
    if (!name || name_len == 0) return;

    const ParseCache& pc = parse_cached(req_data, req_len);
    if (!pc.ok) return;
    if (name_len < 0) return;
    const ParsedRequest& req = pc.req;
    for (i64 i = 0; i < range_int{req.header_count}.index(); ++i) {
        const auto& h = req.headers[i];
        if (!ascii_header_name_eq(h.name, "Cookie", 6)) continue;
        RequestPosition limit;
        if (!limit.try_set(h.value.len.value())) return;
        const auto last = limit - range_constant<1>();
        const char* p = h.value.ptr;
        RequestPosition pos;
        RequestByteIndex byte_idx;
        while (pos < limit.value()) {
            while (byte_idx.try_set_at_most(pos, last) &&
                   (p[byte_idx.index()] == ' ' || p[byte_idx.index()] == '\t' ||
                    p[byte_idx.index()] == ';'))
                if (!pos.try_increment()) return;
            const auto key_start = pos;
            while (byte_idx.try_set_at_most(pos, last) && p[byte_idx.index()] != '=' &&
                   p[byte_idx.index()] != ';')
                if (!pos.try_increment()) return;
            auto key_end = pos;
            while (key_end > key_start.value()) {
                auto previous = key_end;
                if (!previous.try_decrement() || !byte_idx.try_set_at_most(previous, last)) return;
                if (p[byte_idx.index()] != ' ' && p[byte_idx.index()] != '\t') break;
                key_end = previous;
            }
            if (!byte_idx.try_set_at_most(pos, last) || p[byte_idx.index()] != '=') {
                while (byte_idx.try_set_at_most(pos, last) && p[byte_idx.index()] != ';')
                    if (!pos.try_increment()) return;
                continue;
            }
            if (!pos.try_increment()) return;
            const auto value_start = pos;
            while (byte_idx.try_set_at_most(pos, last) && p[byte_idx.index()] != ';')
                if (!pos.try_increment()) return;
            auto value_end = pos;
            while (value_end > value_start.value()) {
                auto previous = value_end;
                if (!previous.try_decrement() || !byte_idx.try_set_at_most(previous, last)) return;
                if (p[byte_idx.index()] != ' ' && p[byte_idx.index()] != '\t') break;
                value_end = previous;
            }
            const Str key = h.value.slice(key_start.value(), key_end.value());
            if (key.eq({name, name_len})) {
                if (*out_has_value) {
                    *out_has_value = 0;
                    *out_ptr = nullptr;
                    *out_len = 0;
                    return;
                }
                const Str value = h.value.slice(value_start.value(), value_end.value());
                if (!value.len.to(out_len)) return;
                *out_has_value = 1;
                *out_ptr = value.ptr;
                if (!unique) return;
            }
        }
    }
}

void rut_helper_req_cookie(const u8* req_data,
                           JitRequestLength req_len,
                           const char* name,
                           JitLookupNameLength name_len,
                           u8* out_has_value,
                           const char** out_ptr,
                           JitStringLength* out_len) {
    req_cookie_impl(false, req_data, req_len, name, name_len, out_has_value, out_ptr, out_len);
}

void rut_helper_req_unique_cookie(const u8* req_data,
                                  JitRequestLength req_len,
                                  const char* name,
                                  JitLookupNameLength name_len,
                                  u8* out_has_value,
                                  const char** out_ptr,
                                  JitStringLength* out_len) {
    req_cookie_impl(true, req_data, req_len, name, name_len, out_has_value, out_ptr, out_len);
}

namespace {

// Keep request-target positions typed until producing a borrowed query view.
[[nodiscard]] bool request_query_slice(Str target, bool* present, Str* query) {
    *present = false;
    *query = {};
    RequestPosition limit;
    if (!limit.try_set(target.len.value())) return false;
    const auto last = limit - range_constant<1>();
    RequestPosition pos;
    RequestByteIndex byte_idx;
    while (byte_idx.try_set_at_most(pos, last) && target.ptr[byte_idx.index()] != '?' &&
           target.ptr[byte_idx.index()] != '#')
        if (!pos.try_increment()) return false;
    if (!byte_idx.try_set_at_most(pos, last) || target.ptr[byte_idx.index()] != '?') return true;
    if (!pos.try_increment()) return false;
    auto end = pos;
    while (byte_idx.try_set_at_most(end, last) && target.ptr[byte_idx.index()] != '#')
        if (!end.try_increment()) return false;
    *present = true;
    *query = target.slice(pos.value(), end.value());
    return true;
}

template <typename Fn>
[[nodiscard]] bool scan_query_components(Str query, Str name, Fn&& on_match) {
    RequestPosition limit;
    if (!limit.try_set(query.len.value())) return false;
    const auto last = limit - range_constant<1>();
    RequestPosition pos;
    RequestByteIndex byte_idx;
    while (byte_idx.try_set_at_most(pos, last)) {
        if (query.ptr[byte_idx.index()] == '&') {
            if (!pos.try_increment()) return false;
            continue;
        }
        const auto key_start = pos;
        while (byte_idx.try_set_at_most(pos, last) && query.ptr[byte_idx.index()] != '&' &&
               query.ptr[byte_idx.index()] != '=')
            if (!pos.try_increment()) return false;
        const auto key_end = pos;
        auto value_start = pos;
        if (byte_idx.try_set_at_most(pos, last) && query.ptr[byte_idx.index()] == '=') {
            if (!pos.try_increment()) return false;
            value_start = pos;
            while (byte_idx.try_set_at_most(pos, last) && query.ptr[byte_idx.index()] != '&')
                if (!pos.try_increment()) return false;
        }
        if (query.slice(key_start.value(), key_end.value()).eq(name) &&
            !on_match(query.slice(value_start.value(), pos.value())))
            break;
    }
    return true;
}

template <typename Fn>
[[nodiscard]] bool scan_matching_query_params(const u8* req_data,
                                              JitRequestLength req_len,
                                              const char* name,
                                              JitLookupNameLength name_len,
                                              Fn&& on_match) {
    if (!req_data || !http_query_name_valid({name, name_len})) return false;
    const ParseCache& pc = parse_cached(req_data, req_len);
    if (!pc.ok) return false;
    bool present{};
    Str query{};
    return request_query_slice(pc.req.path, &present, &query) &&
           scan_query_components(query, {name, name_len}, on_match);
}

}  // namespace

[[nodiscard]] JitHeaderCount rut_helper_req_query_count(const u8* req_data,
                                                        JitRequestLength req_len,
                                                        const char* name,
                                                        JitLookupNameLength name_len) {
    range_int<0, __int128_t{INT32_MAX} + 1> count;
    bool overflow = false;
    if (!scan_matching_query_params(req_data,
                                    req_len,
                                    name,
                                    name_len,
                                    [&](Str) {
                                        if (!count.try_increment()) {
                                            overflow = true;
                                            return false;
                                        }
                                        return true;
                                    }) ||
        overflow)
        return -1;
    return count.to<JitHeaderCount>();
}

void rut_helper_req_query_at(const u8* req_data,
                             JitRequestLength req_len,
                             const char* name,
                             JitLookupNameLength name_len,
                             i64 index,
                             u8* out_has_value,
                             const char** out_ptr,
                             JitStringLength* out_len) {
    *out_has_value = 0;
    *out_ptr = nullptr;
    *out_len = 0;
    if (index < 0) return;
    RequestPosition seen;
    if (!scan_matching_query_params(req_data, req_len, name, name_len, [&](Str val) {
            if (seen == index) {
                if (!val.len.to(out_len)) return false;
                *out_has_value = 1;
                *out_ptr = val.ptr;
                return false;
            }
            if (!seen.try_increment()) return false;
            return true;
        }))
        return;
}

void rut_helper_req_query(const u8* req_data,
                          JitRequestLength req_len,
                          const char* name,
                          JitLookupNameLength name_len,
                          u8* out_has_value,
                          const char** out_ptr,
                          JitStringLength* out_len) {
    *out_has_value = 0;
    *out_ptr = nullptr;
    *out_len = 0;
    if (!name || name_len == 0) return;

    const ParseCache& pc = parse_cached(req_data, req_len);
    if (!pc.ok) return;
    bool present{};
    Str query{};
    if (!request_query_slice(pc.req.path, &present, &query) || !present) return;
    const bool scanned = scan_query_components(query, {name, name_len}, [&](Str value) {
        if (!value.len.to(out_len)) return false;
        *out_has_value = 1;
        *out_ptr = value.ptr;
        return false;
    });
    if (!scanned) {
        *out_has_value = 0;
        *out_ptr = nullptr;
        *out_len = 0;
    }
}

[[nodiscard]] u8 rut_helper_str_transform(void* conn,
                                          void* arena,
                                          u32 mode,
                                          const char* text,
                                          i64 length,
                                          const char* needle,
                                          i64 needle_length,
                                          const char* replacement,
                                          i64 replacement_length,
                                          const char** output,
                                          i64* output_length) {
    if (!output || !output_length) return 0;
    *output = nullptr;
    *output_length = 0;
    Str input;
    Str match;
    Str substitute;
    if (!valid_helper_span(text, length) || !valid_helper_span(needle, needle_length) ||
        !valid_helper_span(replacement, replacement_length) ||
        !Str::try_make(text, length, &input) || !Str::try_make(needle, needle_length, &match) ||
        !Str::try_make(replacement, replacement_length, &substitute))
        return 0;
    auto* storage = static_cast<SliceArena*>(arena);
    if (!storage && conn) storage = &static_cast<ConnectionBase*>(conn)->json_arena;
    Str result;
    if (!transform_string(storage, input, match, substitute, mode, &result)) return 0;
    *output = result.ptr;
    *output_length = result.len.value();
    return 1;
}

[[nodiscard]] void* rut_helper_str_split(void* conn,
                                         void* arena,
                                         const char* data,
                                         i64 length,
                                         const char* separator,
                                         i64 separator_length) {
    auto* storage = static_cast<SliceArena*>(arena);
    if (!storage && conn) storage = &static_cast<ConnectionBase*>(conn)->json_arena;
    Str input;
    Str delimiter;
    if (!Str::try_make(data, length, &input) ||
        !Str::try_make(separator, separator_length, &delimiter))
        return nullptr;
    return split_string(storage, input, delimiter);
}

[[nodiscard]] void* rut_helper_req_query_all(void* conn,
                                             void* arena,
                                             const u8* req_data,
                                             JitRequestLength req_len,
                                             const char* name,
                                             JitLookupNameLength name_len) {
    if (!req_data || !http_query_name_valid({name, name_len})) return nullptr;
    const ParseCache& pc = parse_cached(req_data, req_len);
    if (!pc.ok) return nullptr;
    bool present{};
    Str query{};
    if (!request_query_slice(pc.req.path, &present, &query)) return nullptr;
    FixedVec<Str, CollectedValues::kMaxItems> matches;
    bool overflow = false;
    if (!scan_query_components(query,
                               {name, name_len},
                               [&](Str value) {
                                   if (!matches.push(value)) {
                                       overflow = true;
                                       return false;
                                   }
                                   return true;
                               }) ||
        overflow)
        return nullptr;
    auto* storage = static_cast<SliceArena*>(arena);
    if (!storage && conn) storage = &static_cast<ConnectionBase*>(conn)->json_arena;
    const i64 kOffset = 0;
    auto* values =
        CollectedValues::create(storage, sizeof(Str), matches.len ? matches.len : 1, &kOffset, 1);
    if (!values) return nullptr;
    for (u32 i = 0; i < matches.len; ++i)
        if (!values->append(&matches[i], sizeof(Str))) return nullptr;
    return values;
}

void rut_helper_req_query_string(const u8* req_data,
                                 JitRequestLength req_len,
                                 u8* out_has_value,
                                 const char** out_ptr,
                                 JitStringLength* out_len) {
    *out_has_value = 0;
    *out_ptr = nullptr;
    *out_len = 0;

    const ParseCache& pc = parse_cached(req_data, req_len);
    if (!pc.ok) return;
    bool present{};
    Str query{};
    if (!request_query_slice(pc.req.path, &present, &query) || !present || !query.len.to(out_len))
        return;
    *out_has_value = 1;
    *out_ptr = query.ptr;
}

void rut_helper_req_param(void* ctx,
                          const char* name,
                          JitLookupNameLength name_len,
                          const char** out_ptr,
                          JitStringLength* out_len) {
    *out_ptr = "";
    *out_len = 0;
    if (!ctx || !name) return;
    auto* hctx = static_cast<jit::HandlerCtx*>(ctx);
    const i64 n =
        hctx->route_param_count < kMaxRouteParams ? hctx->route_param_count : kMaxRouteParams;
    for (i64 i = 0; i < n; i++) {
        const RouteParam& p = hctx->route_params[i];
        if (p.name_len < 0 || p.value_len < 0 || (p.name_len != 0 && !p.name) ||
            (p.value_len != 0 && !p.value) || p.name_len != range_int{name_len}.value())
            continue;
        bool match = true;
        for (i64 j = 0; j < range_int{name_len}.value(); j++) {
            if (p.name[j] != name[j]) {
                match = false;
                break;
            }
        }
        if (!match) continue;
        JitStringLength value_len = 0;
        if (!range_int{p.value_len}.to(&value_len)) continue;
        *out_ptr = p.value ? p.value : "";
        *out_len = value_len;
        return;
    }
}

u32 rut_helper_req_remote_addr(void* conn) {
    auto* c = static_cast<Connection*>(conn);
    return c->peer_addr;
}

i64 rut_helper_time_now_micros() {
    TimeCache& tc = t_time_cache;
    if (!tc.valid) {
        const u64 now_us = t_virtual_time_us ? *t_virtual_time_us : rut::monotonic_us();
        // Handler simulations reject clocks outside the signed JIT ABI.
        range_int<0> now;
        if (!now.try_set(now_us)) RUT_TRAP("JIT clock exceeds the signed microsecond range");
        tc.value = now.value();
        tc.valid = true;
    }
    return tc.value;
}

const u64* rut_helper_time_set_virtual_clock(const u64* now_us) {
    const u64* previous = t_virtual_time_us;
    t_virtual_time_us = now_us;
    t_time_cache.valid = false;
    return previous;
}

static thread_local const i64* t_virtual_unix_sec = nullptr;

[[nodiscard]] u8 rut_helper_time_now_unix(i64* out_sec) {
    if (!out_sec) return 0;
    *out_sec = 0;
    if (t_virtual_unix_sec != nullptr) {
        if (*t_virtual_unix_sec <= 0) return 0;
        *out_sec = *t_virtual_unix_sec;
        return 1;
    }
    struct timespec now{};
    if (clock_gettime(CLOCK_REALTIME, &now) != 0 || now.tv_sec <= 0 || now.tv_nsec < 0 ||
        now.tv_nsec >= 1000000000L)
        return 0;
    *out_sec = range_int{now.tv_sec}.value();
    return 1;
}

[[nodiscard]] const i64* rut_helper_time_set_virtual_unix_sec(const i64* now_sec) {
    const i64* previous = t_virtual_unix_sec;
    t_virtual_unix_sec = now_sec;
    return previous;
}

void rut_helper_time_unlatch() {
    t_time_cache.valid = false;
}

[[nodiscard]] u64 rut_helper_req_content_length(const u8* req_data, JitRequestLength req_len) {
    const ParseCache& pc = parse_cached(req_data, req_len);
    if (!pc.ok || !pc.req.has_content_length) return 0;
    range_int<0> content_length;
    if (!content_length.try_set(pc.req.content_length)) return 0;
    return content_length.to_u64();
}

// ── Cache state ────────────────────────────────────────────────────
// One thread == one shard, so `thread_local` gives per-shard tables that
// both backends and direct-call tests reach without touching the handler
// ABI (the RateLimiter precedent). Tables (re)build lazily against the
// process registry: first touch allocates; a hot-reload capacity change is
// detected by the rounded-capacity compare and resets that instance's state
// (documented); an unchanged capacity persists across config swaps because
// the swap never touches thread-locals.
// Owns the per-shard tables so thread exit unmaps them — a bare
// thread_local CacheTable array has a trivial destructor and would leak
// the mmaps on shard stop/join/restart flows.
namespace rut {
struct CacheLocalState {
    i64 mapped_size = 0;

    struct ShardTables {
        CacheTable tables[CacheRegistry::kMaxInstances];
        u64 identities[CacheRegistry::kMaxInstances] = {};
        u32 birth_generations[CacheRegistry::kMaxInstances] = {};
        u32 generation = 0;
        bool alloc_failed_logged[CacheRegistry::kMaxInstances] = {};
        void reset() {
            for (auto& t : tables) t.destroy();
            for (u32 i = 0; i < CacheRegistry::kMaxInstances; i++) {
                identities[i] = 0;
                birth_generations[i] = 0;
                alloc_failed_logged[i] = false;
            }
            generation = 0;
        }
        ~ShardTables() { reset(); }
    };

    ShardTables shards[kMaxShards];
};
}  // namespace rut

namespace {

thread_local rut::CacheLocalState* t_default_cache_state = nullptr;
thread_local rut::CacheLocalState* t_active_cache_state = nullptr;
thread_local rut::u32 t_active_cache_shard = 0;
alignas(rut::CacheLocalState) thread_local unsigned char t_default_cache_storage[sizeof(
    rut::CacheLocalState)];

pthread_key_t g_default_cache_state_key;
pthread_once_t g_default_cache_state_key_once = PTHREAD_ONCE_INIT;
int g_default_cache_state_key_status = -1;
pthread_once_t g_thread_exit_cleanup_once = PTHREAD_ONCE_INIT;
bool g_cache_state_error_logged = false;
int g_thread_exit_cleanup_status = -1;

void cleanup_thread_state_at_exit();

void initialize_thread_exit_cleanup() {
    __atomic_store_n(
        &g_thread_exit_cleanup_status, atexit(cleanup_thread_state_at_exit), __ATOMIC_RELEASE);
}

bool register_thread_exit_cleanup() {
    return pthread_once(&g_thread_exit_cleanup_once, initialize_thread_exit_cleanup) == 0 &&
           __atomic_load_n(&g_thread_exit_cleanup_status, __ATOMIC_ACQUIRE) == 0;
}

void log_cache_state_error_once() {
    if (!__atomic_exchange_n(&g_cache_state_error_logged, true, __ATOMIC_RELAXED)) {
        fprintf(stderr,
                "rut: unable to install cache thread cleanup; cache-backed operations "
                "will miss on this thread\n");
    }
}

void destroy_cache_local_state(rut::CacheLocalState* state) {
    if (state == nullptr) return;
    const rut::i64 mapped_size = state->mapped_size;
    state->~CacheLocalState();
    if (mapped_size != 0) {
        rut::MmapBackend backend;
        backend.release(reinterpret_cast<rut::u8*>(state), mapped_size);
    }
}

void default_cache_state_thread_exit(void* value) {
    auto* state = static_cast<rut::CacheLocalState*>(value);
    t_default_cache_state = nullptr;
    if (t_active_cache_state == state) t_active_cache_state = nullptr;
    destroy_cache_local_state(state);
}

void cleanup_default_cache_state_at_exit() {
    if (__atomic_load_n(&g_default_cache_state_key_status, __ATOMIC_ACQUIRE) != 0) return;
    auto* state =
        static_cast<rut::CacheLocalState*>(pthread_getspecific(g_default_cache_state_key));
    if (state == nullptr) return;
    pthread_setspecific(g_default_cache_state_key, nullptr);
    default_cache_state_thread_exit(state);
}

void initialize_default_cache_state_key() {
    __atomic_store_n(
        &g_default_cache_state_key_status,
        pthread_key_create(&g_default_cache_state_key, default_cache_state_thread_exit),
        __ATOMIC_RELEASE);
}

rut::CacheLocalState* default_cache_state() {
    if (t_default_cache_state != nullptr) return t_default_cache_state;
    if (!register_thread_exit_cleanup() ||
        pthread_once(&g_default_cache_state_key_once, initialize_default_cache_state_key) != 0 ||
        __atomic_load_n(&g_default_cache_state_key_status, __ATOMIC_ACQUIRE) != 0) {
        log_cache_state_error_once();
        return nullptr;
    }
    auto* state = ::new (t_default_cache_storage) rut::CacheLocalState{};
    if (pthread_setspecific(g_default_cache_state_key, state) != 0) {
        state->~CacheLocalState();
        log_cache_state_error_once();
        return nullptr;
    }
    t_default_cache_state = state;
    return state;
}

rut::CacheLocalState::ShardTables* shard_cache_tables() {
    rut::CacheLocalState* state =
        t_active_cache_state != nullptr ? t_active_cache_state : default_cache_state();
    if (state == nullptr) return nullptr;
    return &state->shards[t_active_cache_shard];
}

struct CacheRegistrySnapshot {
    u32 generation;
    i64 count;
    u64 seed;
    i64 capacities[rut::CacheRegistry::kMaxInstances];
    u64 identities[rut::CacheRegistry::kMaxInstances];
    u32 births[rut::CacheRegistry::kMaxInstances];

    [[nodiscard]] i64 resolve(u64 identity, i64 hint) const {
        if (hint >= 0 && hint < count && identities[hint] == identity) return hint;
        for (i64 i = 0; i < count; ++i) {
            if (identities[i] == identity) return i;
        }
        return count;
    }
};

bool read_cache_registry(CacheRegistrySnapshot& snapshot, bool* retryable = nullptr) {
    if (retryable != nullptr) *retryable = false;
    auto& reg = rut::cache_registry();
    // Read descriptors from one complete registry publication.
    for (i32 tries = 0; tries <= 8; ++tries) {
        const u32 generation = reg.generation.load(std::memory_order_acquire);
        if (generation == 0) return false;
        if ((generation & 1u) != 0) continue;
        snapshot.generation = generation;
        snapshot.count = reg.count.load(std::memory_order_relaxed);
        snapshot.seed = reg.seed.load(std::memory_order_relaxed);
        for (u32 i = 0; i < rut::CacheRegistry::kMaxInstances; ++i) {
            snapshot.capacities[i] = reg.capacities[i].load(std::memory_order_relaxed);
            snapshot.identities[i] = reg.identities[i].load(std::memory_order_relaxed);
            snapshot.births[i] = reg.birth_generations[i].load(std::memory_order_relaxed);
        }
        // Keep the descriptor loads before the validation read.
        std::atomic_thread_fence(std::memory_order_acq_rel);
        if (reg.generation.load(std::memory_order_acquire) == generation) return true;
    }
    if (retryable != nullptr) *retryable = true;
    return false;
}

[[nodiscard]] rut::CacheTable* cache_table_for(i64 instance,
                                               rut::u64 expected_identity = 0,
                                               i64 expected_birth = 0,
                                               bool* registry_retryable = nullptr) {
    rut::CacheLocalState::ShardTables* t_state_ptr = shard_cache_tables();
    if (t_state_ptr == nullptr) {
        log_cache_state_error_once();
        return nullptr;
    }
    rut::CacheLocalState::ShardTables& t_state = *t_state_ptr;
    auto* t_tables = t_state.tables;
    auto* t_identities = t_state.identities;
    auto* t_birth_generations = t_state.birth_generations;
    rut::u32& t_generation = t_state.generation;
    auto* t_alloc_failed_logged = t_state.alloc_failed_logged;
    CacheRegistrySnapshot snapshot;
    if (!read_cache_registry(snapshot, registry_retryable)) {
        return nullptr;
    }
    const u32 gen = snapshot.generation;
    const i64 live_count = snapshot.count;
    const auto* snap_caps = snapshot.capacities;
    const auto* snap_idents = snapshot.identities;
    const auto* snap_births = snapshot.births;
    if (gen != t_generation) {
        // A publish happened since this shard last looked. Drop tables
        // whose instance disappeared, moved (identity change from a
        // rename/reorder), or resized — reusing them would read another
        // logical cache's entries; keeping stale ones would leak the mmap.
        // Identical declarations keep their table (state persists across
        // reloads, documented).
        for (rut::u32 i = 0; i < rut::CacheRegistry::kMaxInstances; i++) {
            if (t_tables[i].slots == nullptr) continue;
            // Birth-generation compare closes the skipped-generation hole:
            // if the instance was removed and re-added while this shard was
            // idle (A→B→C), C's birth differs from the birth this table was
            // built under, even though identity and capacity match A's.
            const bool live =
                range_int{i}.value() < live_count && snap_idents[i] == t_identities[i] &&
                snap_births[i] == t_birth_generations[i] &&
                rut::CacheTable::round_capacity(snap_caps[i]) == t_tables[i].slot_count.value();
            if (!live) {
                t_tables[i].destroy();
                t_identities[i] = 0;
                t_birth_generations[i] = 0;
            }
        }
        t_generation = gen;
    }
    // A long-lived handler may retain its old declaration index across reload.
    // Resolve its compiled name identity inside THIS validated snapshot, before
    // touching a table; a separate registry lookup could race another publish.
    if (expected_identity != 0) instance = snapshot.resolve(expected_identity, instance);
    if (instance < 0 || instance >= live_count ||
        (expected_birth != 0 && range_int{snap_births[instance]}.value() != expected_birth))
        return nullptr;
    const i64 cap = snap_caps[instance];
    if (cap <= 0) return nullptr;
    rut::CacheTable& t = t_tables[instance];
    const auto rounded = rut::CacheTable::round_capacity(cap);
    if (rounded == 0 || rounded >= rut::CacheTable::kMappedSlotEnd) return nullptr;
    if (t.slot_count.value() != rounded.value()) {
        if (!t.init(cap, snapshot.seed)) {
            // Fail VISIBLY (fixed-capacity axiom): a silent nullptr would
            // degrade every cache op on this shard to miss/no-op — for a
            // rate limit that silently admits all traffic. Fail-closed
            // needs an error path in the handler ABI; recorded follow-up.
            if (!t_alloc_failed_logged[instance]) {
                t_alloc_failed_logged[instance] = true;
                fprintf(stderr,
                        "rut: cache table mmap failed (instance %" PRId64 ", capacity %" PRId64
                        ") — cache ops "
                        "degrade to miss/no-op on this shard\n",
                        instance,
                        cap);
            }
            return nullptr;
        }
        t_identities[instance] = snap_idents[instance];
        t_birth_generations[instance] = snap_births[instance];
        t_alloc_failed_logged[instance] = false;
    }
    return &t;
}
}  // namespace

void rut_helper_cache_get(u32 instance, u32 key_ip, u8* out_has, i64* out_val) {
    rut::CacheTable* t = cache_table_for(instance);
    i64 v = 0;
    if (t != nullptr && t->get(key_ip, &v)) {
        *out_has = 1;
        *out_val = v;
        return;
    }
    *out_has = 0;
    *out_val = 0;
}

[[nodiscard]] i64 rut_helper_timer_schedule(const char* name, i64 length, i64 delay) {
    if (!valid_helper_span(name, length))
        return timer_schedule_failure_code(TimerScheduleFailure::Unavailable);
    const auto control = rut::active_timer_control;
    return control.schedule ? control.schedule(control.context, name, length, delay)
                            : timer_schedule_failure_code(TimerScheduleFailure::Unavailable);
}

i64 rut_helper_timer_change(i64 handle, i64 delay, u32 cancel) {
    const auto control = rut::active_timer_control;
    return control.change && control.change(control.context, handle, delay, cancel != 0) ? 1 : 0;
}

[[nodiscard]] i64 rut_helper_timer_cancel(const char* name, i64 length) {
    if (!valid_helper_span(name, length)) return 0;
    const auto control = rut::active_timer_control;
    return control.cancel && control.cancel(control.context, name, length) ? 1 : 0;
}

void rut_helper_cache_set(u32 instance, u32 key_ip, i64 val) {
    rut::CacheTable* t = cache_table_for(instance);
    if (t != nullptr) t->set(key_ip, val);
}

void rut_helper_cache_get_bound(u32 instance, u64 identity, u32 key_ip, u8* out_has, i64* out_val) {
    const rut::CacheTable* table = identity != 0 ? cache_table_for(instance, identity) : nullptr;
    i64 value = 0;
    const bool kFound = table && table->get(key_ip, &value);
    *out_has = kFound ? 1u : 0u;
    *out_val = kFound ? value : 0;
}

void rut_helper_cache_set_bound(u32 instance, u64 identity, u32 key_ip, i64 value) {
    rut::CacheTable* table = identity != 0 ? cache_table_for(instance, identity) : nullptr;
    if (table) table->set(key_ip, value);
}

u8 rut_helper_notify_cache_set_to_shard(u64 identity, u32 key, i64 value, i64 target_shard) {
    const auto [dispatch, shard] = rut::active_cache_notify;
    if (!dispatch || identity == 0) return 0;
    CacheRegistrySnapshot snapshot;
    if (!read_cache_registry(snapshot)) return 0;
    const i64 instance = snapshot.resolve(identity, snapshot.count);
    if (instance == snapshot.count) return 0;
    const rut::CacheNotifyMessage message{identity, value, snapshot.births[instance], key};
    return dispatch->send(shard, target_shard, message);
}

rut::CacheNotifyApplyResult rut_helper_apply_cache_notification(
    const rut::CacheNotifyMessage& message) {
    if (message.identity == 0 || message.birth_generation == 0)
        return rut::CacheNotifyApplyResult::Discard;
    bool registry_retryable = false;
    auto* table = cache_table_for(rut::CacheRegistry::kMaxInstances,
                                  message.identity,
                                  message.birth_generation,
                                  &registry_retryable);
    if (!table)
        return registry_retryable ? rut::CacheNotifyApplyResult::Retry
                                  : rut::CacheNotifyApplyResult::Discard;
    table->set(message.key, message.value);
    return rut::CacheNotifyApplyResult::Applied;
}

u32 rut_helper_cache_select_local_shard(u32 shard_id) {
    const u32 previous = t_active_cache_shard;
    if (shard_id < rut::kMaxShards) t_active_cache_shard = shard_id;
    return previous;
}

rut::CacheLocalState* rut_helper_cache_select_local_state(rut::CacheLocalState* state) {
    rut::CacheLocalState* previous = t_active_cache_state;
    t_active_cache_state = state;
    return previous;
}

rut::CacheLocalState* rut_helper_cache_create_local_state() {
    rut::MmapBackend backend;
    rut::i64 mapped_size = 0;
    auto* memory = backend.acquire(
        range_int<sizeof(rut::CacheLocalState), __int128_t{sizeof(rut::CacheLocalState)} + 1>{}
            .value(),
        &mapped_size);
    if (memory == nullptr) return nullptr;
    auto* state = ::new (memory) rut::CacheLocalState{};
    state->mapped_size = mapped_size;
    return state;
}

void rut_helper_cache_destroy_local_state(rut::CacheLocalState* state) {
    if (state == nullptr) return;
    if (t_active_cache_state == state) t_active_cache_state = nullptr;
    if (t_default_cache_state == state) {
        t_default_cache_state = nullptr;
        if (__atomic_load_n(&g_default_cache_state_key_status, __ATOMIC_ACQUIRE) == 0)
            pthread_setspecific(g_default_cache_state_key, nullptr);
    }
    destroy_cache_local_state(state);
}

void rut_helper_cache_reset_state(rut::CacheLocalState* state) {
    if (state == nullptr) return;
    for (auto& shard : state->shards) shard.reset();
}

void rut_helper_cache_reset_local_state() {
    rut::CacheLocalState* state =
        t_active_cache_state != nullptr ? t_active_cache_state : t_default_cache_state;
    if (state == nullptr) return;
    for (auto& shard : state->shards) shard.reset();
}

extern "C" u8 rut_helper_hash_available(void* conn, void* arena) {
    auto* storage = static_cast<SliceArena*>(arena);
    if (storage == nullptr && conn != nullptr)
        storage = &static_cast<ConnectionBase*>(conn)->json_arena;
    return storage != nullptr && storage->backend.pool != nullptr;
}

extern "C" void rut_helper_hash_publish(void* conn,
                                        void* arena,
                                        const char* text,
                                        i64 length,
                                        i64 computed,
                                        u8* has_value,
                                        const char** out_ptr,
                                        i64* out_len) {
    *has_value = 0;
    *out_ptr = nullptr;
    *out_len = 0;
    range_int<1, kMaxHashHexBytes + 1> checked_length;
    if (!checked_length.try_set(length) || computed <= 0 || !text) return;
    auto* storage = static_cast<SliceArena*>(arena);
    if (storage == nullptr && conn != nullptr)
        storage = &static_cast<ConnectionBase*>(conn)->json_arena;
    const auto remaining_budget = range_constant<kHashRequestBudget>() - checked_length;
    if (!storage || !storage->backend.pool || storage->space_used() > remaining_budget.to_u64() ||
        (storage->current == nullptr && !storage->init(storage->backend.pool)))
        return;
    auto* result = static_cast<char*>(storage->alloc(length));
    if (!result) return;
    __builtin_memcpy(result, text, checked_length.to_u64());
    *out_ptr = result;
    *out_len = length;
    *has_value = 1;
}

extern "C" void rut_helper_hash(void* conn,
                                void* arena,
                                u32 operation,
                                const char* a,
                                u32 a_len,
                                const char* b,
                                u32 b_len,
                                u8* has_value,
                                const char** out_ptr,
                                u32* out_len) {
    *has_value = 0;
    *out_ptr = nullptr;
    *out_len = 0;
    const bool kKeyed = (operation & kHashHmacFlag) != 0;
    const u32 kAlgorithm = operation & ~kHashHmacFlag;
    if (kAlgorithm > std::to_underlying(HashAlgorithm::Sha512)) return;
    auto* storage = static_cast<SliceArena*>(arena);
    if (storage == nullptr && conn != nullptr)
        storage = &static_cast<ConnectionBase*>(conn)->json_arena;
    if (storage == nullptr || storage->backend.pool == nullptr) return;
    char text[kMaxHashHexBytes];
    u32 length = 0;
    if (!rut_crypto_digest_hex_v1(kAlgorithm,
                                  reinterpret_cast<const u8*>(kKeyed ? b : a),
                                  kKeyed ? b_len : a_len,
                                  reinterpret_cast<const u8*>(kKeyed ? a : nullptr),
                                  kKeyed ? a_len : 0,
                                  kKeyed ? 1u : 0u,
                                  reinterpret_cast<u8*>(text),
                                  sizeof(text),
                                  &length))
        return;
    range_int<0, kMaxHashHexBytes + 1> digest_length;
    if (!digest_length.try_set(length)) {
        rut_crypto_clear_v1(text, sizeof(text));
        return;
    }
    const auto remaining_budget = range_constant<kHashRequestBudget>() - digest_length;
    if (storage->space_used() <= remaining_budget.to_u64() &&
        (storage->current != nullptr || storage->init(storage->backend.pool))) {
        auto* result = static_cast<char*>(storage->alloc(length));
        if (result != nullptr) {
            __builtin_memcpy(result, text, length);
            *out_ptr = result;
            *out_len = length;
            *has_value = 1;
        }
    }
    rut_crypto_clear_v1(text, sizeof(text));
}

extern "C" void rut_helper_jwt_issue_hs256(void* conn,
                                           void* arena,
                                           const char* subject,
                                           i64 subject_len,
                                           const char* issuer,
                                           i64 issuer_len,
                                           const char* audience,
                                           i64 audience_len,
                                           const char* key,
                                           i64 key_len,
                                           JitJwtTtlSeconds ttl_seconds,
                                           u8* has_value,
                                           const char** out_ptr,
                                           i64* out_len) {
    *has_value = 0;
    *out_ptr = nullptr;
    *out_len = 0;
    Str validated_key, validated_subject, validated_issuer, validated_audience;
    if (!Str::try_make(key, key_len, &validated_key) ||
        !Str::try_make(subject, subject_len, &validated_subject) ||
        !Str::try_make(issuer, issuer_len, &validated_issuer) ||
        !Str::try_make(audience, audience_len, &validated_audience))
        return;
    auto* storage = static_cast<SliceArena*>(arena);
    if (storage == nullptr && conn != nullptr)
        storage = &static_cast<ConnectionBase*>(conn)->json_arena;
    if (storage == nullptr || storage->backend.pool == nullptr) return;

    struct timespec now{};
    if (clock_gettime(CLOCK_REALTIME, &now) != 0 || now.tv_sec <= 0 || now.tv_nsec < 0 ||
        now.tv_nsec >= 1000000000)
        return;

    char token[kMaxJwtHs256TokenBytes];
    u32 token_len = 0;
    const bool kIssued = jwt_hs256_issue(validated_key,
                                         validated_subject,
                                         validated_issuer,
                                         validated_audience,
                                         now.tv_sec,
                                         ttl_seconds,
                                         token,
                                         sizeof(token),
                                         token_len);
    if (!kIssued) {
        rut_crypto_clear_v1(token, sizeof(token));
        return;
    }
    range_int<1, kMaxJwtHs256TokenBytes + 1> token_size;
    if (!token_size.try_set(token_len) ||
        storage->space_used() > (range_constant<kHashRequestBudget>() - token_size).to_u64() ||
        (storage->current == nullptr && !storage->init(storage->backend.pool))) {
        rut_crypto_clear_v1(token, sizeof(token));
        return;
    }

    auto* output = static_cast<char*>(storage->alloc(token_len));
    if (output == nullptr) {
        rut_crypto_clear_v1(token, sizeof(token));
        return;
    }
    __builtin_memcpy(output, token, token_len);
    rut_crypto_clear_v1(token, sizeof(token));
    *has_value = 1;
    *out_ptr = output;
    *out_len = token_len;
}

extern "C" void rut_helper_jwt_issue_hs256_with_id(void* conn,
                                                   void* arena,
                                                   const char* subject,
                                                   i64 subject_len,
                                                   const char* issuer,
                                                   i64 issuer_len,
                                                   const char* audience,
                                                   i64 audience_len,
                                                   const char* token_id,
                                                   i64 token_id_len,
                                                   const char* key,
                                                   i64 key_len,
                                                   JitJwtTtlSeconds ttl_seconds,
                                                   u8* has_value,
                                                   const char** out_ptr,
                                                   i64* out_len) {
    *has_value = 0;
    *out_ptr = nullptr;
    *out_len = 0;
    Str validated_key, validated_subject, validated_issuer, validated_audience, validated_token_id;
    if (!Str::try_make(key, key_len, &validated_key) ||
        !Str::try_make(subject, subject_len, &validated_subject) ||
        !Str::try_make(issuer, issuer_len, &validated_issuer) ||
        !Str::try_make(audience, audience_len, &validated_audience) ||
        !Str::try_make(token_id, token_id_len, &validated_token_id))
        return;
    auto* storage = static_cast<SliceArena*>(arena);
    if (storage == nullptr && conn != nullptr)
        storage = &static_cast<ConnectionBase*>(conn)->json_arena;
    if (storage == nullptr || storage->backend.pool == nullptr) return;

    struct timespec now{};
    if (clock_gettime(CLOCK_REALTIME, &now) != 0 || now.tv_sec <= 0 || now.tv_nsec < 0 ||
        now.tv_nsec >= 1000000000)
        return;

    char token[kMaxJwtHs256TokenBytes];
    u32 token_len = 0;
    const bool kIssued = jwt_hs256_issue_with_id(validated_key,
                                                 validated_subject,
                                                 validated_issuer,
                                                 validated_audience,
                                                 validated_token_id,
                                                 now.tv_sec,
                                                 ttl_seconds,
                                                 token,
                                                 sizeof(token),
                                                 token_len);
    if (!kIssued) {
        rut_crypto_clear_v1(token, sizeof(token));
        return;
    }
    range_int<1, kMaxJwtHs256TokenBytes + 1> token_size;
    if (!token_size.try_set(token_len) ||
        storage->space_used() > (range_constant<kHashRequestBudget>() - token_size).to_u64() ||
        (storage->current == nullptr && !storage->init(storage->backend.pool))) {
        rut_crypto_clear_v1(token, sizeof(token));
        return;
    }

    auto* output = static_cast<char*>(storage->alloc(token_len));
    if (output == nullptr) {
        rut_crypto_clear_v1(token, sizeof(token));
        return;
    }
    __builtin_memcpy(output, token, token_len);
    rut_crypto_clear_v1(token, sizeof(token));
    *has_value = 1;
    *out_ptr = output;
    *out_len = token_len;
}

extern "C" void rut_helper_jwt_issue_hs256_with_id_and_scope(void* conn,
                                                             void* arena,
                                                             const char* subject,
                                                             i64 subject_len,
                                                             const char* issuer,
                                                             i64 issuer_len,
                                                             const char* audience,
                                                             i64 audience_len,
                                                             const char* token_id,
                                                             i64 token_id_len,
                                                             const char* scope,
                                                             i64 scope_len,
                                                             const char* key,
                                                             i64 key_len,
                                                             JitJwtTtlSeconds ttl_seconds,
                                                             u8* has_value,
                                                             const char** out_ptr,
                                                             i64* out_len) {
    *has_value = 0;
    *out_ptr = nullptr;
    *out_len = 0;
    Str validated_key, validated_subject, validated_issuer, validated_audience, validated_token_id,
        validated_scope;
    if (!Str::try_make(key, key_len, &validated_key) ||
        !Str::try_make(subject, subject_len, &validated_subject) ||
        !Str::try_make(issuer, issuer_len, &validated_issuer) ||
        !Str::try_make(audience, audience_len, &validated_audience) ||
        !Str::try_make(token_id, token_id_len, &validated_token_id) ||
        !Str::try_make(scope, scope_len, &validated_scope))
        return;
    auto* storage = static_cast<SliceArena*>(arena);
    if (storage == nullptr && conn != nullptr)
        storage = &static_cast<ConnectionBase*>(conn)->json_arena;
    if (storage == nullptr || storage->backend.pool == nullptr) return;

    struct timespec now{};
    if (clock_gettime(CLOCK_REALTIME, &now) != 0 || now.tv_sec <= 0 || now.tv_nsec < 0 ||
        now.tv_nsec >= 1000000000)
        return;

    char token[kMaxJwtHs256TokenBytes];
    u32 token_len = 0;
    const bool kIssued = jwt_hs256_issue_with_id_and_scope(validated_key,
                                                           validated_subject,
                                                           validated_issuer,
                                                           validated_audience,
                                                           validated_token_id,
                                                           validated_scope,
                                                           now.tv_sec,
                                                           ttl_seconds,
                                                           token,
                                                           sizeof(token),
                                                           token_len);
    if (!kIssued) {
        rut_crypto_clear_v1(token, sizeof(token));
        return;
    }
    range_int<1, kMaxJwtHs256TokenBytes + 1> token_size;
    if (!token_size.try_set(token_len) ||
        storage->space_used() > (range_constant<kHashRequestBudget>() - token_size).to_u64() ||
        (storage->current == nullptr && !storage->init(storage->backend.pool))) {
        rut_crypto_clear_v1(token, sizeof(token));
        return;
    }

    auto* output = static_cast<char*>(storage->alloc(token_len));
    if (output == nullptr) {
        rut_crypto_clear_v1(token, sizeof(token));
        return;
    }
    __builtin_memcpy(output, token, token_len);
    rut_crypto_clear_v1(token, sizeof(token));
    *has_value = 1;
    *out_ptr = output;
    *out_len = token_len;
}

extern "C" void rut_helper_uuid(
    void* conn, void* arena, u8* has_value, const char** out_ptr, i64* out_len) {
    *has_value = 0;
    *out_ptr = nullptr;
    *out_len = 0;
    auto* storage = static_cast<SliceArena*>(arena);
    if (storage == nullptr && conn != nullptr)
        storage = &static_cast<ConnectionBase*>(conn)->json_arena;
    if (storage == nullptr || storage->backend.pool == nullptr) return;
    // Arena allocations are 8-byte aligned; account for the full 40 bytes.
    constexpr u32 kStoredBytes = (kUuidTextLength + 7u) & ~7u;
    if (storage->space_used() > kUuidRequestBudget - kStoredBytes) return;
    char text[kUuidTextLength];
    if (!generate_uuid(text, [](u8* bytes, u32 size) -> i32 {
#ifdef __linux__
            const ssize_t got = getrandom(bytes, size, GRND_NONBLOCK);
            int result = -1;
            return range_int{got}.to(&result) ? result : -1;
#else
            int result = -1;
            return getentropy(bytes, size) == 0 && range_int{size}.to(&result) ? result : -1;
#endif
        }))
        return;
    if (storage->current == nullptr && !storage->init(storage->backend.pool)) return;
    auto* result = static_cast<char*>(storage->alloc(kUuidTextLength));
    if (result == nullptr) return;
    __builtin_memcpy(result, text, kUuidTextLength);
    *out_ptr = result;
    *out_len = kUuidTextLength;
    *has_value = 1;
}

extern "C" void rut_helper_random_bytes(
    void* conn, void* arena, i64 count, u8* has_value, const char** out_ptr, i64* out_len) {
    *has_value = 0;
    *out_ptr = nullptr;
    *out_len = 0;
    constexpr i64 kMaxRandomBytes = 4096;
    using RandomLength = range_int<1, kMaxRandomBytes + 1>;
    RandomLength length;
    if (!length.try_set(count)) return;
    auto* storage = reinterpret_cast<SliceArena*>(arena);
    if (storage == nullptr && conn != nullptr)
        storage = &reinterpret_cast<ConnectionBase*>(conn)->json_arena;
    if (storage == nullptr || storage->backend.pool == nullptr) return;
    const auto stored_bytes = align_up<8>(length);
    const auto remaining_budget = range_constant<kUuidRequestBudget>() - stored_bytes;
    if (storage->space_used() > remaining_budget.to_u64()) return;
    u8 raw[kMaxRandomBytes];
    bool ok = true;
#ifdef __linux__
    const i64 n = getrandom(raw, length.to_u64(), GRND_NONBLOCK);
    ok = n == length.value();
#else
    range_int<0, kMaxRandomBytes + 1> offset;
    range_int<0, kMaxRandomBytes> start;
    const auto last = length - range_constant<1>();
    while (start.try_set_at_most(offset, last)) {
        RandomLength remaining;
        if (!remaining.try_set((length - offset).value())) {
            ok = false;
            break;
        }
        const auto chunk = remaining.min(range_constant<256>());
        decltype(offset) next;
        if (!next.try_set_at_most(offset + chunk, length) ||
            getentropy(raw + start.index(), chunk.to_u64()) != 0) {
            ok = false;
            break;
        }
        offset = next;
    }
#endif
    if (!ok) {
        rut_crypto_clear_v1(raw, length.to<rut_crypto_size_v1>());
        return;
    }
    if (storage->current == nullptr && !storage->init(storage->backend.pool)) {
        rut_crypto_clear_v1(raw, length.to<rut_crypto_size_v1>());
        return;
    }
    auto* result = reinterpret_cast<char*>(storage->alloc(length));
    if (result == nullptr) {
        rut_crypto_clear_v1(raw, length.to<rut_crypto_size_v1>());
        return;
    }
    __builtin_memcpy(result, raw, length.to_u64());
    rut_crypto_clear_v1(raw, length.to<rut_crypto_size_v1>());
    *out_ptr = result;
    *out_len = length.value();
    *has_value = 1;
}

// ── String Operations ──────────────────────────────────────────────

[[nodiscard]] u8 rut_helper_str_has_prefix(const char* s, i64 s_len, const char* pfx, i64 pfx_len) {
    if (!valid_helper_span(s, s_len) || !valid_helper_span(pfx, pfx_len) || pfx_len > s_len)
        return 0;
    for (i64 i = 0; i < pfx_len; i++) {
        if (s[i] != pfx[i]) return 0;
    }
    return 1;
}

[[nodiscard]] u8 rut_helper_http_token_list_allows(const char* allowed,
                                                   i64 allowed_len,
                                                   const char* requested,
                                                   i64 requested_len,
                                                   u8 case_sensitive) {
    if (!valid_helper_span(allowed, allowed_len) || !valid_helper_span(requested, requested_len))
        return 0;
    return case_sensitive <= 1 &&
           http_token_list_allows(
               {allowed, allowed_len}, {requested, requested_len}, case_sensitive != 0);
}

[[nodiscard]] u8 rut_helper_http_origin_list_allows(
    const char* allowed, i64 allowed_len, const char* origin, i64 origin_len, u8 credentials) {
    if (!valid_helper_span(allowed, allowed_len) || !valid_helper_span(origin, origin_len))
        return 0;
    return credentials <= 1 &&
           http_origin_list_allows({allowed, allowed_len}, {origin, origin_len}, credentials != 0);
}

[[nodiscard]] u8 rut_helper_bearer_matches(const char* authorization,
                                           i64 authorization_len,
                                           const char* key,
                                           i64 key_len) {
    if (!valid_helper_span(authorization, authorization_len) || !valid_helper_span(key, key_len))
        return 0;
    return bearer_matches({authorization, authorization_len}, {key, key_len});
}

[[nodiscard]] rut::u8 rut_helper_standard_webhook_valid(const char* id,
                                                        rut::i64 id_len,
                                                        const char* timestamp,
                                                        rut::i64 timestamp_len,
                                                        const char* signature,
                                                        rut::i64 signature_len,
                                                        const char* body,
                                                        rut::i64 body_len,
                                                        const char* raw_key,
                                                        rut::i64 raw_key_len) {
    if (!valid_helper_span(id, id_len) || !valid_helper_span(timestamp, timestamp_len) ||
        !valid_helper_span(signature, signature_len) || !valid_helper_span(body, body_len) ||
        !valid_helper_span(raw_key, raw_key_len))
        return 0;
    return standard_webhook_valid_now({id, id_len},
                                      {timestamp, timestamp_len},
                                      {signature, signature_len},
                                      {body, body_len},
                                      {raw_key, raw_key_len});
}

[[nodiscard]] rut::u8 rut_helper_signed_request_valid(rut::u8 method,
                                                      const char* target,
                                                      rut::i64 target_len,
                                                      const char* authorization,
                                                      rut::i64 authorization_len,
                                                      const char* date,
                                                      rut::i64 date_len,
                                                      const char* digest,
                                                      rut::i64 digest_len,
                                                      const char* body,
                                                      rut::i64 body_len,
                                                      const char* key_id,
                                                      rut::i64 key_id_len,
                                                      const char* key,
                                                      rut::i64 key_len) {
    if (!valid_helper_span(target, target_len) ||
        !valid_helper_span(authorization, authorization_len) ||
        !valid_helper_span(date, date_len) || !valid_helper_span(digest, digest_len) ||
        !valid_helper_span(body, body_len) || !valid_helper_span(key_id, key_id_len) ||
        !valid_helper_span(key, key_len) || body_len > __int128_t{16} * 1024)
        return 0;
    const char* kMethod = nullptr;
    i64 kMethodLen = 0;
    switch (static_cast<HttpMethod>(method)) {
        case HttpMethod::GET:
            kMethod = "GET";
            kMethodLen = 3;
            break;
        case HttpMethod::POST:
            kMethod = "POST";
            kMethodLen = 4;
            break;
        case HttpMethod::PUT:
            kMethod = "PUT";
            kMethodLen = 3;
            break;
        case HttpMethod::DELETE:
            kMethod = "DELETE";
            kMethodLen = 6;
            break;
        case HttpMethod::PATCH:
            kMethod = "PATCH";
            kMethodLen = 5;
            break;
        case HttpMethod::HEAD:
            kMethod = "HEAD";
            kMethodLen = 4;
            break;
        case HttpMethod::OPTIONS:
            kMethod = "OPTIONS";
            kMethodLen = 7;
            break;
        case HttpMethod::TRACE:
            kMethod = "TRACE";
            kMethodLen = 5;
            break;
        case HttpMethod::CONNECT:
        case HttpMethod::Unknown:
        default:
            return 0;
    }
    timespec kNow{};
    if (clock_gettime(CLOCK_REALTIME, &kNow) != 0 || kNow.tv_sec <= 0 || kNow.tv_nsec < 0 ||
        kNow.tv_nsec >= 1000000000)
        return 0;
    return signed_request_hmac_sha256_valid({kMethod, kMethodLen},
                                            {target, target_len},
                                            {authorization, authorization_len},
                                            {date, date_len},
                                            {digest, digest_len},
                                            {body, body_len},
                                            {key_id, key_id_len},
                                            {key, key_len},
                                            kNow.tv_sec);
}

[[nodiscard]] u8 rut_helper_hmac_sha256_matches(const char* message,
                                                i64 message_len,
                                                const char* key,
                                                i64 key_len,
                                                const char* signature,
                                                i64 signature_len,
                                                const char* prefix,
                                                i64 prefix_len) {
    range_int<0, __int128_t{1024} * 1024 + 1> message_size;
    range_int<1, __int128_t{4096} + 1> key_size;
    range_int<0, __int128_t{64} + 1> prefix_size;
    range_int<64, __int128_t{128} + 1> signature_size;
    if (!message_size.try_set(message_len) || !key_size.try_set(key_len) ||
        !prefix_size.try_set(prefix_len) || !signature_size.try_set(signature_len) ||
        (message_len && !message) || !key || !signature || (prefix_len && !prefix) ||
        signature_size.value() != prefix_size.value() + 64)
        return 0;
    return rut_crypto_hmac_sha256_matches_v1(reinterpret_cast<const u8*>(message),
                                             message_size.to<u32>(),
                                             reinterpret_cast<const u8*>(key),
                                             key_size.to<u32>(),
                                             reinterpret_cast<const u8*>(signature),
                                             signature_size.to<u32>(),
                                             reinterpret_cast<const u8*>(prefix),
                                             prefix_size.to<u32>())
               ? 1u
               : 0u;
}

[[nodiscard]] u8 rut_helper_basic_matches(const char* authorization,
                                          i64 authorization_len,
                                          const char* credentials,
                                          i64 credentials_len) {
    if (!valid_helper_span(authorization, authorization_len) ||
        !valid_helper_span(credentials, credentials_len))
        return 0;
    return basic_matches({authorization, authorization_len}, {credentials, credentials_len});
}

[[nodiscard]] u8 rut_helper_str_constant_time_equal(const char* a,
                                                    i64 a_len,
                                                    const char* b,
                                                    i64 b_len) {
    static_assert(kMaxConstantTimeEqualBytes == 16u * 1024u);
    range_int<0, __int128_t{kMaxConstantTimeEqualBytes} + 1> a_size;
    range_int<0, __int128_t{kMaxConstantTimeEqualBytes} + 1> b_size;
    if (!a_size.try_set(a_len) || !b_size.try_set(b_len) || a_size.value() != b_size.value() ||
        (a_len && !a) || (b_len && !b))
        return 0;
    return rut_crypto_equal_bounded_v1(reinterpret_cast<const u8*>(a),
                                       a_size.to<u32>(),
                                       reinterpret_cast<const u8*>(b),
                                       b_size.to<rut_crypto_size_v1>()) != 0;
}

[[nodiscard]] u8 rut_helper_str_eq(const char* a, i64 a_len, const char* b, i64 b_len) {
    if (!valid_helper_span(a, a_len) || !valid_helper_span(b, b_len) || a_len != b_len) return 0;
    for (i64 i = 0; i < a_len; i++) {
        if (a[i] != b[i]) return 0;
    }
    return 1;
}

[[nodiscard]] u8 rut_helper_str_contains(const char* text,
                                         i64 text_len,
                                         const char* needle,
                                         i64 needle_len) {
    if (!valid_helper_span(text, text_len) || !valid_helper_span(needle, needle_len)) return 0;
    if (needle_len == 0) return 1;
    if (needle_len > text_len) return 0;
    // `valid_helper_span` proves non-negative lengths and the non-null shape.
    // On the supported Linux64 target, INT64_MAX fits in size_t; keep this
    // proof adjacent to the only narrowing so this remains the libc memmem
    // search rather than regressing to an O(n*m) hand-rolled loop.
    range_int<0, kI64ExclusiveEnd> text_size;
    range_int<0, kI64ExclusiveEnd> needle_size;
    if (!text_size.try_set(text_len) || !needle_size.try_set(needle_len)) return 0;
    const auto* found = ::memmem(text, text_size.to_u64(), needle, needle_size.to_u64());
    return found != nullptr;
}

namespace rut {
namespace {
void dispose_regex_database(hs_database_t* db) noexcept {
    hs_free_database(db);
}
}  // namespace
using RegexDatabaseOwner = UniquePtr<hs_database_t, dispose_regex_database>;

struct RegexHandle {
    CaptureRegexOwner capture_program;
    RegexDatabaseOwner db;
    u64 generation = 0;
    i64 active_scans = 0;
    bool closing = false;
    pthread_mutex_t mutex = {};
    pthread_cond_t no_active_scans = {};
};
}  // namespace rut

[[nodiscard]] i32 rut_helper_str_cmp(const char* a, i64 a_len, const char* b, i64 b_len) {
    if (!valid_helper_span(a, a_len) || !valid_helper_span(b, b_len)) return 0;
    const i64 n = a_len < b_len ? a_len : b_len;
    for (i64 i = 0; i < n; i++) {
        unsigned char ac = byte_value(a[i]);
        unsigned char bc = byte_value(b[i]);
        if (ac < bc) return -1;
        if (ac > bc) return 1;
    }
    if (a_len < b_len) return -1;
    if (a_len > b_len) return 1;
    return 0;
}

namespace {

struct RegexMatchCtx {
    u32 len = 0;
    bool matched = false;
};

struct RegexScratchSlot {
    const void* handle = nullptr;
    u64 generation = 0;
    hs_scratch_t* scratch = nullptr;
};

struct RegexScratchIndexEntry {
    u64 generation = 0;  // zero means empty; live handles never use generation zero
    u32 slot_index = 0;
};

u64 regex_generation_hash(u64 generation) {
    ModularBits bits{generation};
    bits ^= bits.shift_right<30>();
    bits *= ModularBits{u64{0xBF58476D1CE4E5B9ull}};
    bits ^= bits.shift_right<27>();
    bits *= ModularBits{u64{0x94D049BB133111EBull}};
    bits ^= bits.shift_right<31>();
    return bits.bits();
}

struct RegexScratchCache {
    RegexScratchSlot* slots = nullptr;
    u32 count = 0;
    u32 cap = 0;
    i64 slots_mapped_size = 0;
    RegexScratchIndexEntry* index = nullptr;
    u32 index_cap = 0;
    i64 index_mapped_size = 0;
    i64 mapped_size = 0;
    RegexScratchCache* next = nullptr;
    RegexScratchCache* prev = nullptr;
    pthread_mutex_t mutex = {};

    using SlotCount = range_int<0, (1ULL << 30u) + 1>;
    using SlotCapacity = range_int<32, (1ULL << 30u) + 1>;
    using IndexCount = range_int<0, (1ULL << 31u) + 1>;
    using IndexCapacity = range_int<64, (1ULL << 31u) + 1>;
    using IndexPosition = range_int<0, 1ULL << 31u>;

    [[nodiscard]] IndexCapacity checked_index_capacity() const {
        IndexCapacity capacity;
        if (!capacity.try_set(index_cap)) RUT_TRAP("regex scratch index exceeds capacity");
        return capacity;
    }

    [[nodiscard]] static IndexPosition masked_index(u64 value, IndexPosition mask) {
        IndexPosition position;
        if (!position.try_set(value & mask.to<decltype(index_cap)>()))
            RUT_TRAP("regex scratch bucket exceeds capacity");
        return position;
    }

    [[nodiscard]] SlotCount checked_count() const {
        SlotCount limit;
        SlotCount admitted;
        if (!limit.try_set(cap) || !admitted.try_set(count) || admitted > limit.value())
            RUT_TRAP("regex scratch count exceeds capacity");
        return admitted;
    }

    u32 find_index(u64 generation, u32* bucket = nullptr) const {
        if (generation == 0 || index_cap == 0) return UINT32_MAX;
        const u64 hash = regex_generation_hash(generation);
        const auto capacity = checked_index_capacity();
        const IndexPosition mask = capacity - range_constant<1>();
        const auto start = masked_index(hash, mask);
        for (IndexCount probe; probe < capacity.value();) {
            const auto at = masked_index((start + probe).to<decltype(index_cap)>(), mask);
            if (index[at.index()].generation == 0) {
                if (bucket != nullptr) *bucket = at.to<decltype(index_cap)>();
                return UINT32_MAX;
            }
            if (index[at.index()].generation == generation) {
                if (bucket != nullptr) *bucket = at.to<decltype(index_cap)>();
                return index[at.index()].slot_index;
            }
            if (!probe.try_set((probe + range_constant<1>()).value()))
                RUT_TRAP("regex scratch probe exceeds capacity");
        }
        if (bucket != nullptr) *bucket = UINT32_MAX;
        return UINT32_MAX;
    }

    bool insert_index(u64 generation, u32 slot_index) {
        u32 bucket = UINT32_MAX;
        const u32 existing = find_index(generation, &bucket);
        if (existing != UINT32_MAX) {
            index[bucket].slot_index = slot_index;
            return true;
        }
        if (bucket == UINT32_MAX) return false;
        index[bucket] = {generation, slot_index};
        return true;
    }

    void remove_index(u64 generation) {
        u32 hole = UINT32_MAX;
        if (find_index(generation, &hole) == UINT32_MAX || hole == UINT32_MAX) return;
        IndexPosition hole_position;
        if (!hole_position.try_set(hole)) RUT_TRAP("regex scratch hole exceeds capacity");
        index[hole_position.index()] = {};
        const IndexPosition mask = checked_index_capacity() - range_constant<1>();
        auto scan =
            masked_index((hole_position + range_constant<1>()).to<decltype(index_cap)>(), mask);
        while (index[scan.index()].generation != 0) {
            const RegexScratchIndexEntry entry = index[scan.index()];
            index[scan.index()] = {};
            // Removing the hole temporarily can break the probe chain. Reinsert
            // each following entry; the table stays below 50% load and bounded.
            insert_index(entry.generation, entry.slot_index);
            scan = masked_index((scan + range_constant<1>()).to<decltype(index_cap)>(), mask);
        }
    }

    bool reserve(u32 min_cap) {
        if (cap >= min_cap && index_cap / 2 >= cap) return true;
        SlotCapacity capacity;
        if (cap != 0 && !capacity.try_set(cap)) return false;
        while (capacity < min_cap) {
            if (!capacity.try_set(capacity.scaled_by<2>().value())) return false;
        }
        const auto new_cap = capacity.to<decltype(cap)>();
        const auto index_count = capacity.scaled_by<2>();
        const auto new_index_cap = index_count.to<decltype(index_cap)>();

        rut::MmapBackend backend;
        i64 new_slots_size = 0;
        auto* new_slots = reinterpret_cast<RegexScratchSlot*>(backend.acquire(
            capacity.scaled_by<sizeof(RegexScratchSlot)>().value(), &new_slots_size));
        if (new_slots == nullptr) return false;
        i64 new_index_size = 0;
        auto* new_index = reinterpret_cast<RegexScratchIndexEntry*>(backend.acquire(
            index_count.scaled_by<sizeof(RegexScratchIndexEntry)>().value(), &new_index_size));
        if (new_index == nullptr) {
            backend.release(reinterpret_cast<u8*>(new_slots), new_slots_size);
            return false;
        }

        for (u32 i = 0; i < new_cap; i++) ::new (&new_slots[i]) RegexScratchSlot{};
        for (u32 i = 0; i < new_index_cap; i++) ::new (&new_index[i]) RegexScratchIndexEntry{};

        for (u32 i = 0; i < count; i++) {
            new_slots[i] = slots[i];
            const u64 hash = regex_generation_hash(new_slots[i].generation);
            const IndexPosition mask = index_count - range_constant<1>();
            auto at = masked_index(hash, mask);
            bool inserted = false;
            for (IndexCount probe; probe < index_count.value();) {
                if (new_index[at.index()].generation == 0) {
                    new_index[at.index()] = {new_slots[i].generation, i};
                    inserted = true;
                    break;
                }
                at = masked_index((at + range_constant<1>()).to<decltype(index_cap)>(), mask);
                if (!probe.try_set((probe + range_constant<1>()).value()))
                    RUT_TRAP("regex scratch rehash probe exceeds capacity");
            }
            if (!inserted) {
                for (u32 j = 0; j < new_cap; j++) new_slots[j].~RegexScratchSlot();
                for (u32 j = 0; j < new_index_cap; j++) new_index[j].~RegexScratchIndexEntry();
                backend.release(reinterpret_cast<u8*>(new_slots), new_slots_size);
                backend.release(reinterpret_cast<u8*>(new_index), new_index_size);
                return false;
            }
        }

        if (slots != nullptr) {
            for (u32 i = 0; i < cap; i++) slots[i].~RegexScratchSlot();
            backend.release(reinterpret_cast<u8*>(slots), slots_mapped_size);
        }
        if (index != nullptr) {
            for (u32 i = 0; i < index_cap; i++) index[i].~RegexScratchIndexEntry();
            backend.release(reinterpret_cast<u8*>(index), index_mapped_size);
        }
        cap = new_cap;
        slots = new_slots;
        slots_mapped_size = new_slots_size;
        index = new_index;
        index_cap = new_index_cap;
        index_mapped_size = new_index_size;
        return true;
    }

    void remove_at(u32 idx) {
        if (idx >= count) return;
        const auto current = checked_count();
        const auto remaining = current.max(range_constant<1>()) - range_constant<1>();
        range_int<0, 1ULL << 30u> position;
        if (!position.try_set(idx)) RUT_TRAP("regex scratch slot exceeds capacity");
        const u64 generation = slots[position.index()].generation;
        if (slots[position.index()].scratch) hs_free_scratch(slots[position.index()].scratch);
        remove_index(generation);
        count = remaining.to<decltype(count)>();
        if (position != remaining.value()) {
            slots[position.index()] = slots[remaining.index()];
            insert_index(slots[position.index()].generation, position.to<decltype(count)>());
        }
        slots[remaining.index()] = {};
    }

    hs_scratch_t* get(const RegexHandle* handle) {
        const u32 existing = find_index(handle->generation);
        if (existing != UINT32_MAX) {
            if (existing < count && slots[existing].handle == handle &&
                slots[existing].generation == handle->generation)
                return slots[existing].scratch;
            return nullptr;
        }
        hs_scratch_t* scratch = nullptr;
        if (hs_alloc_scratch(handle->db.get(), &scratch) != HS_SUCCESS || !scratch) return nullptr;
        const auto current = checked_count();
        constexpr auto one = range_constant<1>();
        range_int<0, 1ULL << 30u> position;
        if (!position.try_set(current.value()) ||
            !reserve((position + one).to<decltype(count)>())) {
            hs_free_scratch(scratch);
            return nullptr;
        }
        slots[position.index()] = {handle, handle->generation, scratch};
        if (!insert_index(handle->generation, position.to<decltype(count)>())) {
            slots[position.index()] = {};
            hs_free_scratch(scratch);
            return nullptr;
        }
        count = (position + one).to<decltype(count)>();
        return scratch;
    }

    void prune_handle(const RegexHandle* handle);
};

struct LiveRegexHandle {
    const void* handle = nullptr;
    u64 generation = 0;
};

using LiveRegexCount = range_int<0, __int128_t{UINT32_MAX} + 1>;

thread_local RegexScratchCache* t_regex_scratch_cache = nullptr;
u64 g_regex_generation = 1;

MappedArray<LiveRegexHandle> g_regex_live_handles;
u32 g_regex_live_count = 0;
pthread_mutex_t g_regex_registry_mutex = PTHREAD_MUTEX_INITIALIZER;

RegexScratchCache* g_regex_caches = nullptr;
pthread_mutex_t g_regex_cache_list_mutex = PTHREAD_MUTEX_INITIALIZER;

pthread_key_t g_regex_cache_key;
pthread_once_t g_regex_cache_key_once = PTHREAD_ONCE_INIT;
int g_regex_cache_key_status = -1;

void register_cache(RegexScratchCache* cache) {
    pthread_mutex_lock(&g_regex_cache_list_mutex);
    cache->prev = nullptr;
    cache->next = g_regex_caches;
    if (cache->next != nullptr) cache->next->prev = cache;
    g_regex_caches = cache;
    pthread_mutex_unlock(&g_regex_cache_list_mutex);
}

void unregister_cache(RegexScratchCache* cache) {
    pthread_mutex_lock(&g_regex_cache_list_mutex);
    if (cache->prev != nullptr) {
        cache->prev->next = cache->next;
    } else if (g_regex_caches == cache) {
        g_regex_caches = cache->next;
    }
    if (cache->next != nullptr) cache->next->prev = cache->prev;
    cache->next = nullptr;
    cache->prev = nullptr;
    pthread_mutex_unlock(&g_regex_cache_list_mutex);
}

void destroy_regex_scratch_cache(RegexScratchCache* cache) {
    if (cache == nullptr) return;
    unregister_cache(cache);
    for (u32 i = 0; i < cache->count; i++) {
        if (cache->slots[i].scratch != nullptr) hs_free_scratch(cache->slots[i].scratch);
    }
    rut::MmapBackend backend;
    if (cache->slots != nullptr) {
        for (u32 i = 0; i < cache->cap; i++) cache->slots[i].~RegexScratchSlot();
        backend.release(reinterpret_cast<u8*>(cache->slots), cache->slots_mapped_size);
    }
    if (cache->index != nullptr) {
        for (u32 i = 0; i < cache->index_cap; i++) cache->index[i].~RegexScratchIndexEntry();
        backend.release(reinterpret_cast<u8*>(cache->index), cache->index_mapped_size);
    }
    pthread_mutex_destroy(&cache->mutex);
    const i64 mapped_size = cache->mapped_size;
    cache->~RegexScratchCache();
    backend.release(reinterpret_cast<u8*>(cache), mapped_size);
}

void regex_cache_thread_exit(void* value) {
    auto* cache = static_cast<RegexScratchCache*>(value);
    t_regex_scratch_cache = nullptr;
    destroy_regex_scratch_cache(cache);
}

void cleanup_thread_state_at_exit() {
    if (__atomic_load_n(&g_regex_cache_key_status, __ATOMIC_ACQUIRE) == 0) {
        auto* cache = static_cast<RegexScratchCache*>(pthread_getspecific(g_regex_cache_key));
        if (cache != nullptr) {
            pthread_setspecific(g_regex_cache_key, nullptr);
            regex_cache_thread_exit(cache);
        }
    }
    cleanup_default_cache_state_at_exit();
}

void initialize_regex_cache_key() {
    __atomic_store_n(&g_regex_cache_key_status,
                     pthread_key_create(&g_regex_cache_key, regex_cache_thread_exit),
                     __ATOMIC_RELEASE);
}

RegexScratchCache* get_regex_scratch_cache() {
    if (t_regex_scratch_cache != nullptr) return t_regex_scratch_cache;
    if (pthread_once(&g_regex_cache_key_once, initialize_regex_cache_key) != 0 ||
        __atomic_load_n(&g_regex_cache_key_status, __ATOMIC_ACQUIRE) != 0 ||
        !register_thread_exit_cleanup())
        return nullptr;

    auto* cache = static_cast<RegexScratchCache*>(pthread_getspecific(g_regex_cache_key));
    if (cache == nullptr) {
        rut::MmapBackend backend;
        i64 mapped_size = 0;
        auto* memory = backend.acquire(
            range_int<sizeof(RegexScratchCache), __int128_t{sizeof(RegexScratchCache)} + 1>{}
                .value(),
            &mapped_size);
        if (memory == nullptr) return nullptr;
        cache = ::new (memory) RegexScratchCache{};
        cache->mapped_size = mapped_size;
        if (pthread_mutex_init(&cache->mutex, nullptr) != 0) {
            cache->~RegexScratchCache();
            backend.release(memory, mapped_size);
            return nullptr;
        }
        if (pthread_setspecific(g_regex_cache_key, cache) != 0) {
            pthread_mutex_destroy(&cache->mutex);
            cache->~RegexScratchCache();
            backend.release(memory, mapped_size);
            return nullptr;
        }
        register_cache(cache);
    }
    t_regex_scratch_cache = cache;
    return cache;
}

static bool register_regex_handle(RegexHandle* handle) {
    pthread_mutex_lock(&g_regex_registry_mutex);
    bool generation_available = false;
    for (u64 attempt = 0; attempt <= g_regex_live_count; attempt++) {
        constexpr auto kOne = decltype(g_regex_generation){1};
        const auto candidate = g_regex_generation == 0 ? kOne : g_regex_generation;
        g_regex_generation = wrap_seq<GenerationSeqTag>(candidate).next(kOne).raw();
        generation_available = true;
        for (u32 i = 0; i < g_regex_live_count; i++) {
            if (g_regex_live_handles[i].generation == candidate) {
                generation_available = false;
                break;
            }
        }
        if (generation_available) {
            handle->generation = candidate;
            break;
        }
    }
    if (!generation_available) {
        pthread_mutex_unlock(&g_regex_registry_mutex);
        return false;
    }
    const auto kCapacity = range_int{g_regex_live_handles.size()};
    const i64 kNextCapacity = kCapacity.value() ? kCapacity.scaled_by<2>().value() : 32;
    if (range_int{g_regex_live_count}.value() == kCapacity.value() &&
        !g_regex_live_handles.reserve_trivial(kNextCapacity)) {
        pthread_mutex_unlock(&g_regex_registry_mutex);
        return false;
    }

    range_int<0, UINT32_MAX> index;
    if (!index.try_set(g_regex_live_count)) {
        pthread_mutex_unlock(&g_regex_registry_mutex);
        return false;
    }
    const auto next_count = (index + range_constant<1>()).to<decltype(g_regex_live_count)>();
    g_regex_live_handles.construct_to(next_count);
    g_regex_live_handles[index.to<decltype(g_regex_live_handles.size())>()] = {handle,
                                                                               handle->generation};
    g_regex_live_count = next_count;
    pthread_mutex_unlock(&g_regex_registry_mutex);
    return true;
}

static bool begin_regex_scan(RegexHandle* handle, hs_database_t** db) {
    pthread_mutex_lock(&handle->mutex);
    if (handle->closing || !handle->db || !try_add_to(&handle->active_scans, 1)) {
        pthread_mutex_unlock(&handle->mutex);
        return false;
    }
    *db = handle->db.get();
    pthread_mutex_unlock(&handle->mutex);
    return true;
}

static void end_regex_scan(RegexHandle* handle) {
    pthread_mutex_lock(&handle->mutex);
    range_int<1, __int128_t{INT64_MAX} + 1> active;
    if (active.try_set(handle->active_scans))
        handle->active_scans = (active - range_constant<1>()).to<decltype(handle->active_scans)>();
    if (handle->closing && handle->active_scans == 0) {
        pthread_cond_signal(&handle->no_active_scans);
    }
    pthread_mutex_unlock(&handle->mutex);
}

// The caller keeps the handle alive through scan acquisition. Once acquired,
// close waits for the pin before releasing the compiled program.
class RegexScanPin {
public:
    explicit RegexScanPin(RegexHandle& handle) {
        pthread_mutex_lock(&handle.mutex);
        if (!handle.closing && (handle.capture_program || handle.db) &&
            try_add_to(&handle.active_scans, 1)) {
            handle_ = &handle;
        }
        pthread_mutex_unlock(&handle.mutex);
    }

    RegexScanPin(const RegexScanPin&) = delete;
    [[nodiscard]] RegexScanPin& operator=(const RegexScanPin&) = delete;
    ~RegexScanPin() {
        if (handle_) end_regex_scan(handle_);
    }

    [[nodiscard]] explicit operator bool() const noexcept { return handle_ != nullptr; }
    [[nodiscard]] bool has_capture() const noexcept { return handle_ && handle_->capture_program; }
    [[nodiscard]] hs_database_t* database() const& RUT_LIFETIMEBOUND { return handle_->db.get(); }
    [[nodiscard]] hs_database_t* database() const&& = delete;

    [[nodiscard]] const CaptureRegexProgram& program() const& RUT_LIFETIMEBOUND {
        return *handle_->capture_program;
    }
    [[nodiscard]] const CaptureRegexProgram& program() const&& = delete;

private:
    RegexHandle* handle_ = nullptr;
};

static void release_regex_handle(RegexHandle* handle) {
    handle->~RegexHandle();
    munmap(handle, sizeof(RegexHandle));
}

static void unregister_regex_handle(const RegexHandle* handle) {
    pthread_mutex_lock(&g_regex_registry_mutex);
    const auto count = range_int{g_regex_live_count};
    for (LiveRegexCount cursor; cursor < count.value();) {
        range_int<0, UINT32_MAX> slot;
        if (!slot.try_set(cursor.value())) break;
        auto& entry = g_regex_live_handles.data()[slot.index()];
        if (entry.handle == handle && entry.generation == handle->generation) {
            const auto last = count.max(range_constant<1>()) - range_constant<1>();
            g_regex_live_count = last.to<decltype(g_regex_live_count)>();
            if (slot != last.value()) entry = g_regex_live_handles.data()[last.index()];
            break;
        }
        if (!cursor.try_set_at_most(slot + range_constant<1>(), count)) break;
    }
    pthread_mutex_unlock(&g_regex_registry_mutex);

    pthread_mutex_lock(&g_regex_cache_list_mutex);
    for (RegexScratchCache* cache = g_regex_caches; cache; cache = cache->next) {
        pthread_mutex_lock(&cache->mutex);
        cache->prune_handle(handle);
        pthread_mutex_unlock(&cache->mutex);
    }
    pthread_mutex_unlock(&g_regex_cache_list_mutex);
}

void RegexScratchCache::prune_handle(const RegexHandle* handle) {
    const u32 slot_index = find_index(handle->generation);
    if (slot_index != UINT32_MAX && slot_index < count && slots[slot_index].handle == handle &&
        slots[slot_index].generation == handle->generation) {
        remove_at(slot_index);
    }
}

static int on_full_regex_match(
    unsigned int, unsigned long long, unsigned long long to, unsigned int, void* context) {
    auto* ctx = static_cast<RegexMatchCtx*>(context);
    if (to == ctx->len) {
        ctx->matched = true;
        return 1;
    }
    return 0;
}

static void regex_runtime_error(const char* msg) {
    fprintf(stderr, "rut regex runtime error: %s\n", msg);
}

}  // namespace

void* rut_helper_regex_adopt(void* database) {
    auto db = RegexDatabaseOwner::adopt(reinterpret_cast<hs_database_t*>(database));
    void* storage = mmap(
        nullptr, sizeof(RegexHandle), PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (storage == MAP_FAILED) {
        regex_runtime_error("out of memory while allocating regex handle");
        return nullptr;
    }
    auto* handle = new (storage) RegexHandle{};
    handle->db = db.take();
    if (pthread_mutex_init(&handle->mutex, nullptr) != 0) {
        regex_runtime_error("regex mutex initialization failed");
        release_regex_handle(handle);
        return nullptr;
    }
    if (pthread_cond_init(&handle->no_active_scans, nullptr) != 0) {
        regex_runtime_error("regex condition initialization failed");
        pthread_mutex_destroy(&handle->mutex);
        release_regex_handle(handle);
        return nullptr;
    }
    if (!register_regex_handle(handle)) {
        regex_runtime_error("out of regex handle registry slots");
        pthread_cond_destroy(&handle->no_active_scans);
        pthread_mutex_destroy(&handle->mutex);
        release_regex_handle(handle);
        return nullptr;
    }
    return handle;
}

[[nodiscard]] void* rut_helper_regex_capture_compile(const char* pattern, i64 length) {
    range_int<1, 1025> pattern_size;
    if (!pattern_size.try_set(length) || !pattern) return nullptr;
    auto program = capture_regex_compile({pattern, length});
    if (!program) return nullptr;
    void* raw = rut_helper_regex_adopt(nullptr);
    if (!raw) return nullptr;
    reinterpret_cast<RegexHandle*>(raw)->capture_program = program.take();
    return raw;
}

[[nodiscard]] u8 rut_helper_regex_capture(void* connection,
                                          const char* subject,
                                          i64 length,
                                          void* db,
                                          u32 group,
                                          const char** output,
                                          i64* output_length) {
    if (!output || !output_length) return 2;
    *output = nullptr;
    *output_length = 0;
    if (!connection || !db) return 2;
    Str input;
    if (!valid_helper_span(subject, length) || !Str::try_make(subject, length, &input)) return 2;
    if (!reinterpret_cast<ConnectionBase*>(connection)->json_arena.backend.pool) return 2;
    RegexScanPin scan(*reinterpret_cast<RegexHandle*>(db));
    if (!scan.has_capture()) return 2;
    CaptureRegexSpan span;
    const u8 state = capture_regex_match(scan.program(), input, group, &span);
    if (state == 1) {
        *output = input.ptr + span.begin.index();
        *output_length = span.length.value();
    }
    return state;
}

[[nodiscard]] u8 rut_helper_regex_replace(void* conn,
                                          void* arena,
                                          const char* text,
                                          i64 length,
                                          void* db,
                                          const char* replacement,
                                          i64 replacement_length,
                                          const char** output,
                                          i64* output_length) {
    if (!output || !output_length || !valid_helper_span(text, length) ||
        !valid_helper_span(replacement, replacement_length))
        return 0;
    *output = nullptr;
    *output_length = 0;
    auto* storage = reinterpret_cast<SliceArena*>(arena);
    if (!storage && conn) storage = &reinterpret_cast<ConnectionBase*>(conn)->json_arena;
    if (!storage || !db) return 0;
    RegexScanPin scan(*reinterpret_cast<RegexHandle*>(db));
    if (!scan.has_capture()) return 0;
    Str result;
    const u8 state = capture_regex_replace(
        scan.program(), *storage, {text, length}, {replacement, replacement_length}, &result);
    if (state) {
        *output = result.ptr;
        *output_length = result.len.value();
    }
    return state;
}

SerializedRegex::~SerializedRegex() {
    reset();
}

void SerializedRegex::reset() noexcept {
    if (bytes_) {
        if (mapped_)
            munmap(bytes_, length_);
        else
            // Vectorscan uses its default miscellaneous heap allocator.
            free(bytes_);
    }
    bytes_ = nullptr;
    length_ = 0;
    mapped_ = false;
}

[[nodiscard]] bool SerializedRegex::encode(void* database) {
    reset();
    if (!database) return false;
    RegexScanPin scan(*reinterpret_cast<RegexHandle*>(database));
    if (!scan) return false;
    if (scan.has_capture()) {
        if (!capture_regex_serialize(scan.program(), &bytes_, &length_)) return false;
        mapped_ = true;
        return true;
    }
    size_t n = 0;
    char* encoded = nullptr;
    if (hs_serialize_database(scan.database(), &encoded, &n) != HS_SUCCESS) return false;
    bytes_ = encoded;
    length_ = n;
    return true;
}

void* rut_helper_regex_deserialize(const char* bytes, u64 length) {
    if (bytes && length >= kCaptureRegexMarkerLength &&
        __builtin_memcmp(bytes, kCaptureRegexMarker, kCaptureRegexMarkerLength) == 0) {
        range_int<1, 1025> checked_len;
        if (!checked_len.try_set(length - kCaptureRegexMarkerLength)) return nullptr;
        return rut_helper_regex_capture_compile(bytes + kCaptureRegexMarkerLength,
                                                checked_len.to<unsigned int>());
    }
    hs_database_t* db = nullptr;
    if (hs_deserialize_database(bytes, length, &db) != HS_SUCCESS) return nullptr;
    return rut_helper_regex_adopt(db);
}

void rut::detail::dispose_regex_handle(RegexHandle* handle) noexcept {
    rut_helper_regex_free(handle);
}

void rut_helper_regex_free(void* db) {
    if (!db) return;
    auto* handle = static_cast<RegexHandle*>(db);
    pthread_mutex_lock(&handle->mutex);
    handle->closing = true;
    while (handle->active_scans) {
        pthread_cond_wait(&handle->no_active_scans, &handle->mutex);
    }
    pthread_mutex_unlock(&handle->mutex);

    unregister_regex_handle(handle);
    pthread_cond_destroy(&handle->no_active_scans);
    pthread_mutex_destroy(&handle->mutex);
    release_regex_handle(handle);
}

[[nodiscard]] static WsJsonStringScanResult regex_match_result(const char* s, i64 s_len, void* db) {
    u32 subject_size = 0;
    if (!narrow_external_span(s, s_len, &subject_size) || !db) return WsJsonStringScanResult::Error;
    auto* handle = static_cast<RegexHandle*>(db);
    hs_database_t* regex_db = nullptr;
    if (!begin_regex_scan(handle, &regex_db)) return WsJsonStringScanResult::Error;
    RegexScratchCache* cache = get_regex_scratch_cache();
    if (cache == nullptr) {
        end_regex_scan(handle);
        regex_runtime_error("unable to create thread-local scratch cache");
        return WsJsonStringScanResult::Error;
    }
    pthread_mutex_lock(&cache->mutex);
    hs_scratch_t* scratch = cache->get(handle);
    if (!scratch) {
        pthread_mutex_unlock(&cache->mutex);
        end_regex_scan(handle);
        regex_runtime_error("scratch allocation failed");
        return WsJsonStringScanResult::Error;
    }

    RegexMatchCtx ctx{};
    ctx.len = subject_size;
    hs_error_t rc = hs_scan(regex_db, s, subject_size, 0, scratch, on_full_regex_match, &ctx);
    pthread_mutex_unlock(&cache->mutex);
    end_regex_scan(handle);
    if (rc != HS_SUCCESS && rc != HS_SCAN_TERMINATED) return WsJsonStringScanResult::Error;
    return ctx.matched ? WsJsonStringScanResult::Match : WsJsonStringScanResult::NoMatch;
}

[[nodiscard]] u8 rut_helper_str_has_suffix(const char* text,
                                           i64 size,
                                           const char* needle,
                                           i64 needle_size) {
    if (!valid_helper_span(text, size) || !valid_helper_span(needle, needle_size) ||
        needle_size > size)
        return 0;
    if (!needle_size) return 1;
    const Str value{text, size};
    const Str ending{needle, needle_size};
    const auto first = value.len - ending.len;
    return value.slice(first.value(), value.len.value()).eq(ending);
}

[[nodiscard]] u8 rut_helper_str_concat(
    void* conn, void* arena, const RawStr* parts, i64 count, const char** out_ptr, i64* out_size) {
    if (!out_ptr || !out_size) return 0;
    *out_ptr = nullptr;
    *out_size = 0;
    static constexpr i64 kMaxParts = 64;
    static constexpr i64 kBudget = 262144;
    checked_index_range<kMaxParts> slots;
    if (!parts || !decltype(slots)::try_make(count, &slots) || slots.size() == 0) return 0;
    using ConcatLength = range_int<0, kBudget + 1>;
    struct CheckedPart {
        const char* ptr;
        ConcatLength size;
    };
    CheckedPart checked_parts[kMaxParts];
    ConcatLength size;
    for (auto slot : slots) {
        const auto& part = parts[slot.index()];
        ConcatLength part_size;
        if (!part_size.try_set(part.len) || (!part.ptr && part_size != 0) ||
            !size.try_set_at_most(size + part_size, range_constant<kBudget>()))
            return 0;
        slot.at(checked_parts) = {part.ptr, part_size};
    }
    if (size == 0) {
        *out_ptr = "";
        return 1;
    }
    auto* storage = static_cast<SliceArena*>(arena);
    if (!storage && conn) storage = &static_cast<ConnectionBase*>(conn)->json_arena;
    if (!storage || !storage->backend.pool ||
        storage->space_used() > (range_constant<kBudget>() - size).to_u64() ||
        (!storage->current && !storage->init(storage->backend.pool)))
        return 0;
    void* raw_storage = storage->alloc(size);
    if (!raw_storage) return 0;
    auto* result = ::new (raw_storage) char[size.to_u64()];
    // The admitted sum bounds each copy and cursor step within the new array.
    auto* cursor = result;
    for (auto slot : slots) {
        const auto& part = slot.at(checked_parts);
        if (part.size == 0) continue;
        __builtin_memcpy(cursor, part.ptr, part.size.to_u64());
        cursor += part.size.index();
    }
    *out_ptr = result;
    *out_size = size.value();
    return 1;
}

[[nodiscard]] u8 rut_helper_str_regex_result(const char* s, i64 s_len, void* db) {
    return std::to_underlying(regex_match_result(s, s_len, db));
}

[[nodiscard]] u8 rut_helper_str_regex_match(const char* s, i64 s_len, void* db) {
    return regex_match_result(s, s_len, db) == WsJsonStringScanResult::Match ? 1u : 0u;
}

u8 rut_helper_regex_backend_available() {
    return 1;
}

extern "C" u32 rut_helper_regex_scratch_cache_entry_count_for_test() {
    RegexScratchCache* cache = t_regex_scratch_cache;
    if (cache == nullptr) return 0;
    pthread_mutex_lock(&cache->mutex);
    const u32 count = cache->count;
    pthread_mutex_unlock(&cache->mutex);
    return count;
}

extern "C" u32 rut_helper_regex_scratch_cache_count_for_test() {
    pthread_mutex_lock(&g_regex_cache_list_mutex);
    u32 count = 0;
    for (RegexScratchCache* cache = g_regex_caches; cache != nullptr; cache = cache->next)
        if (!try_add_to(&count, decltype(count){1})) break;
    pthread_mutex_unlock(&g_regex_cache_list_mutex);
    return count;
}

void rut_helper_str_trim_ascii(const char* s, i64 size, const char** out_ptr, i64* out_size) {
    if (!out_ptr || !out_size) return;
    *out_ptr = nullptr;
    *out_size = 0;
    if (!valid_helper_span(s, size)) return;
    const Str result = trim_ascii_string({s, size});
    *out_ptr = result.ptr;
    *out_size = result.len.value();
}

void rut_helper_str_trim_prefix(
    const char* s, i64 s_len, const char* pfx, i64 pfx_len, const char** out_ptr, i64* out_len) {
    if (!out_ptr || !out_len) return;
    if (!valid_helper_span(s, s_len) || !valid_helper_span(pfx, pfx_len)) {
        *out_ptr = nullptr;
        *out_len = 0;
        return;
    }
    *out_ptr = s;
    *out_len = s_len;
    if (pfx_len == 0 || pfx_len > s_len) return;
    const Str value{s, s_len};
    const Str prefix{pfx, pfx_len};
    if (value.slice(0, prefix.len.value()).eq(prefix)) {
        const Str remainder = value.slice(prefix.len.value(), value.len.value());
        *out_ptr = remainder.ptr;
        *out_len = remainder.len.value();
    }
}

void rut_helper_str_trim_suffix(const char* s,
                                i64 s_len,
                                const char* suffix,
                                i64 suffix_len,
                                const char** out_ptr,
                                i64* out_len) {
    if (!out_ptr || !out_len) return;
    if (!valid_helper_span(s, s_len) || !valid_helper_span(suffix, suffix_len)) {
        *out_ptr = nullptr;
        *out_len = 0;
        return;
    }
    *out_ptr = s;
    *out_len = s_len;
    if (suffix_len == 0 || suffix_len > s_len) return;
    const Str value{s, s_len};
    const Str ending{suffix, suffix_len};
    const auto first = value.len - ending.len;
    if (value.slice(first.value(), value.len.value()).eq(ending)) *out_len = first.value();
}

// JSON workspace is shard-thread local and cannot escape a synchronous helper.
// Persistent results belong to the caller's request arena or validated input.
#include "rut/runtime/json.h"

namespace {

[[nodiscard]] bool b64url_decode(Str in, char* out, i64 cap, i64* out_len) {
    if (!out_len) return false;
    *out_len = 0;
    StrLength capacity;
    if (!capacity.try_set(cap) || (cap && !out) || (in.len.value() && !in.ptr)) return false;
    StrLength written;
    if (in.len.value() % 4 == 1) return false;
    u32 acc = 0;
    range_int<0, 8> bits;
    for (StrLength cursor; cursor < in.len.value();) {
        range_int<0, INT64_MAX> slot;
        if (!slot.try_set(cursor.value())) RUT_TRAP("Base64URL input cursor invariant violated");
        const char c = in.ptr[slot.index()];
        u32 value = 0;
        range_int<'A', 'Z' + 1> upper;
        range_int<'a', 'z' + 1> lower;
        range_int<'0', '9' + 1> digit;
        if (upper.try_set(byte_value(c)))
            value = (upper - range_constant<'A'>()).to<u8>();
        else if (lower.try_set(byte_value(c)))
            value = (lower - range_constant<'a'>() + range_constant<26>()).to<u8>();
        else if (digit.try_set(byte_value(c)))
            value = (digit - range_constant<'0'>() + range_constant<52>()).to<u8>();
        else if (c == '-')
            value = 62;
        else if (c == '_')
            value = 63;
        else
            return false;
        acc = ModularBits{acc}.shift_left<6>().bits() | value;
        const auto accumulated = bits + range_constant<6>();
        if (accumulated >= 8) {
            bits = accumulated.max(range_constant<8>()) - range_constant<8>();
            range_int<0, INT64_MAX> output_slot;
            if (written >= capacity.value()) return false;
            if (!output_slot.try_set(written.value()))
                RUT_TRAP("Base64URL output cursor invariant violated");
            const u8 byte = bounded_remainder<256>(acc >> bits.to_u64()).to<u8>();
            __builtin_memcpy(out + output_slot.index(), &byte, 1);
            written = output_slot + range_constant<1>();
            *out_len = written.value();
        } else {
            bits = accumulated.min(range_constant<7>());
        }
        if (!cursor.try_set_at_most(slot + range_constant<1>(), in.len))
            RUT_TRAP("Base64URL input length invariant violated");
    }
    // A canonical unpadded base64url tail has its unused low bits cleared.
    if (bits != 0 && (acc & ((1u << bits.to_u64()) - 1u)) != 0) return false;
    return true;
}

// Verify an HS256/384/512 JWT and return its claims object. The payload bytes
// are copied into payload_out so the caller can persist them after this
// synchronous helper returns.
[[nodiscard]] bool jwt_decode_claims(Str token,
                                     Str secret,
                                     Str algorithm,
                                     bool pinned,
                                     json::Document& document,
                                     char* payload_out,
                                     i64* payload_len) {
    if (!payload_len) return false;
    *payload_len = 0;
    if (pinned && (algorithm.ptr == nullptr ||
                   (!algorithm.eq(lit_str("HS256")) && !algorithm.eq(lit_str("HS384")) &&
                    !algorithm.eq(lit_str("HS512")))))
        return false;
    if (token.ptr == nullptr || secret.ptr == nullptr) return false;
    constexpr i64 kMaxEncodedBytes =
        range_int<json::kMaxBytes, __int128_t{json::kMaxBytes} + 1>{}.scaled_by<3>().to<i64>();
    if (token.len.value() > kMaxEncodedBytes) return false;
    const char* first = nullptr;
    const char* second = nullptr;
    for (i64 i = 0; i < token.len.value(); ++i) {
        if (token.ptr[i] != '.') continue;
        if (first == nullptr)
            first = token.ptr + i;
        else if (second == nullptr)
            second = token.ptr + i;
        else
            return false;
    }
    if (first == nullptr || second == nullptr) return false;
    range_int<0, __int128_t{kMaxEncodedBytes} + 1> token_length;
    range_int<0, __int128_t{kMaxEncodedBytes} + 1> first_offset;
    range_int<0, __int128_t{kMaxEncodedBytes} + 1> second_offset;
    if (!token_length.try_set(token.len.value()) || !first_offset.try_set(first - token.ptr) ||
        !second_offset.try_set(second - token.ptr) ||
        second_offset.value() <= first_offset.value() ||
        second_offset.value() >= token_length.value())
        return false;
    const i64 header_b64_len = first_offset.value();
    const i64 payload_b64_len =
        (second_offset - first_offset - range_int<1, 2>{}).max(range_int<0, 1>{}).value();
    const i64 signature_b64_len =
        (token_length - second_offset - range_int<1, 2>{}).max(range_int<0, 1>{}).value();
    if (header_b64_len == 0 || payload_b64_len == 0 || signature_b64_len == 0) return false;

    char header_bytes[json::kMaxBytes];
    i64 header_len = 0;
    if (!b64url_decode(
            {token.ptr, header_b64_len}, header_bytes, sizeof(header_bytes), &header_len))
        return false;
    if (header_len > 1024) return false;
    if (!document.parse({header_bytes, header_len})) return false;
    if (document.nodes[0].kind != json::Kind::Object) return false;
    HashAlgorithm digest_kind = HashAlgorithm::Sha256;
    bool has_alg = false;
    char key_bytes[16];
    char value_bytes[16];
    bool has_crit = false;
    for (i64 node = document.nodes[0].child; node != json::kNone;
         node = document.nodes[node].next) {
        json::Writer key_writer{key_bytes, sizeof(key_bytes)};
        if (!document.string(document.nodes[node].key, key_writer) || !key_writer.ok) continue;
        const Str key{key_bytes, key_writer.len};
        if (key.eq(lit_str("crit"))) {
            has_crit = true;
            continue;
        }
        if (key.eq(lit_str("b64"))) {
            if (document.nodes[node].kind != json::Kind::Boolean ||
                !document.raw(node).eq(lit_str("true")))
                return false;
            continue;
        }
        if (!key.eq(lit_str("alg"))) continue;
        if (has_alg) return false;
        if (document.nodes[node].kind != json::Kind::String) return false;
        json::Writer value_writer{value_bytes, sizeof(value_bytes)};
        if (!document.string(node, value_writer) || !value_writer.ok) return false;
        const Str alg{value_bytes, value_writer.len};
        if (pinned && !alg.eq(algorithm)) return false;
        if (alg.eq(lit_str("HS256")))
            digest_kind = HashAlgorithm::Sha256;
        else if (alg.eq(lit_str("HS384")))
            digest_kind = HashAlgorithm::Sha384;
        else if (alg.eq(lit_str("HS512")))
            digest_kind = HashAlgorithm::Sha512;
        else
            return false;
        has_alg = true;
    }
    if (has_crit || !has_alg) return false;
    const i64 min_secret_len = digest_kind == HashAlgorithm::Sha256   ? 32
                               : digest_kind == HashAlgorithm::Sha384 ? 48
                                                                      : 64;
    if (secret.len.value() < min_secret_len) return false;

    char signature[kMaxHashDigestBytes];
    i64 signature_len = 0;
    if (!b64url_decode(
            {second + 1, signature_b64_len}, signature, sizeof(signature), &signature_len))
        return false;

    unsigned char expected[kMaxHashDigestBytes];
    u32 expected_len = 0;
    range_int<0, __int128_t{INT32_MAX} + 1> secret_size;
    if (!secret_size.try_set(secret.len.value()) || token.len.value() > 0x7fffffff) return false;
    const u32 signing_len = second_offset.to<u32>();
    if (!rut_crypto_hmac_long_key_v1(std::to_underlying(digest_kind),
                                     reinterpret_cast<const u8*>(token.ptr),
                                     signing_len,
                                     reinterpret_cast<const u8*>(secret.ptr),
                                     secret_size.to<u32>(),
                                     expected,
                                     sizeof(expected),
                                     &expected_len))
        return false;
    if (signature_len != range_int{expected_len}.value() ||
        !rut_crypto_equal_v1(reinterpret_cast<const u8*>(signature), expected, expected_len))
        return false;

    if (!b64url_decode({first + 1, payload_b64_len}, payload_out, json::kMaxBytes, payload_len))
        return false;
    if (!document.parse({payload_out, *payload_len})) return false;
    if (document.nodes[0].kind != json::Kind::Object) return false;
    return true;
}

}  // namespace

[[nodiscard]] u8 rut_helper_jwt_claims_valid_with_lifetime(const char* claims,
                                                           i64 claims_len,
                                                           const char* issuer,
                                                           i64 issuer_len,
                                                           const char* audience,
                                                           i64 audience_len,
                                                           i64 max_age_seconds,
                                                           i64 max_lifetime_seconds) {
    if (!valid_helper_span(claims, claims_len) || !valid_helper_span(issuer, issuer_len) ||
        !valid_helper_span(audience, audience_len))
        return 0;
    timespec now{};
    if (clock_gettime(CLOCK_REALTIME, &now) != 0 || now.tv_sec <= 0 || now.tv_nsec < 0 ||
        now.tv_nsec >= 1000000000)
        return 0;
    thread_local json::Document document;
    return jwt_claims_valid_with_lifetime(document,
                                          {claims, claims_len},
                                          {issuer, issuer_len},
                                          {audience, audience_len},
                                          now.tv_sec,
                                          max_age_seconds,
                                          max_lifetime_seconds)
               ? 1u
               : 0u;
}

extern "C" [[nodiscard]] u8 rut_helper_ws_json_has_path(const char* payload,
                                                        u64 len,
                                                        const char* path,
                                                        JitJsonPathLength path_len) {
    return ws_json_has_path(reinterpret_cast<const u8*>(payload), len, {path, path_len}) ? 1 : 0;
}

extern "C" u8 rut_helper_ws_json_valid(const char* payload, u64 len) {
    return ws_valid_json_payload(reinterpret_cast<const u8*>(payload), len) ? 1u : 0u;
}

extern "C" void rut_helper_ws_begin_message(void* conn) {
    if (conn == nullptr) return;
    auto& connection = *static_cast<ConnectionBase*>(conn);
    // Admission is complete before a message callback can run. Keep the shard
    // pool binding while returning all previous evaluation slices to that pool.
    connection.ws_handler_output = {};
    connection.json_arena.destroy();
    connection.jit_response_body = {};
    connection.jit_response_body_valid = false;
}

extern "C" u32 rut_helper_ws_connection_scalar(void* conn, u32 field) {
    if (!conn) return 0;
    const auto& connection = *static_cast<const ConnectionBase*>(conn);
    const auto kField = static_cast<WsMessageFieldId>(field);
    if (kField == WsMessageFieldId::ConnectionRemoteAddr) return connection.peer_addr;
    if (kField == WsMessageFieldId::ConnectionRemotePort) return connection.peer_port;
    if (kField == WsMessageFieldId::ConnectionIsTls) return connection.tls_active ? 1u : 0u;
    const auto kClose = connection.ws_session_close_context();
    if (kField == WsMessageFieldId::CloseCode) return kClose.client.code;
    if (kField == WsMessageFieldId::CloseUpstreamCode) return kClose.upstream.code;
    if (kField == WsMessageFieldId::CloseWasClean) return kClose.was_clean ? 1u : 0u;
    return 0;
}

extern "C" void rut_helper_ws_close_reason(void* conn,
                                           u32 field,
                                           const char** out_ptr,
                                           i64* out_len) {
    if (!out_ptr || !out_len) return;
    *out_ptr = nullptr;
    *out_len = 0;
    Str reason{};
    if (conn) {
        const auto kContext = static_cast<const ConnectionBase*>(conn)->ws_session_close_context();
        if (field == std::to_underlying(WsMessageFieldId::CloseReason))
            reason = kContext.client.reason;
        if (field == std::to_underlying(WsMessageFieldId::CloseUpstreamReason))
            reason = kContext.upstream.reason;
    }
    if (!valid_helper_span(reason.ptr, reason.len.value())) return;
    *out_ptr = reason.ptr;
    *out_len = reason.len.value();
}

extern "C" void rut_helper_ws_connection_subprotocol(void* conn,
                                                     const char** out_ptr,
                                                     i64* out_len) {
    if (!out_ptr || !out_len) return;
    *out_ptr = nullptr;
    *out_len = 0;
    const auto* connection = static_cast<const ConnectionBase*>(conn);
    const Str kProtocol = !connection ? Str{}
                          : connection->ws_negotiated_subprotocol.len.value()
                              ? connection->ws_negotiated_subprotocol
                              : connection->ws_subprotocol;
    if (!valid_helper_span(kProtocol.ptr, kProtocol.len.value())) return;
    *out_ptr = kProtocol.ptr;
    *out_len = kProtocol.len.value();
}

[[nodiscard]] u32 rut_helper_ws_forward(void* conn, const char* payload, i64 len, u8 opcode) {
    u32 payload_size = 0;
    if (!valid_helper_span(payload, len)) {
        if (conn) {
            reinterpret_cast<ConnectionBase*>(conn)->ws_handler_output = {
                {}, 1011, WsOpcode::Close, true};
            return std::to_underlying(WsFrameAction::CloseDynamic);
        }
        return std::to_underlying(WsFrameAction::Close);
    }
    if (!conn) return std::to_underlying(WsFrameAction::Close);
    auto& connection = *static_cast<ConnectionBase*>(conn);
    const i64 kCap = connection.ws_max_message_size ? connection.ws_max_message_size
                                                    : kWsTerminateMessageCapacity;
    range_int<0, kI64ExclusiveEnd> cap;
    range_int<0, kI64ExclusiveEnd> max_cap;
    if (!cap.try_set(kCap) || !max_cap.try_set(kWsMaxMessageCapacity) || len > cap.value() ||
        len > max_cap.value()) {
        connection.ws_handler_output = {{}, 1009, WsOpcode::Close, true};
        return std::to_underlying(WsFrameAction::CloseDynamic);
    }
    if (!narrow_helper_len(len, &payload_size)) {
        connection.ws_handler_output = {{}, 1009, WsOpcode::Close, true};
        return std::to_underlying(WsFrameAction::CloseDynamic);
    }
    if ((opcode != 1 && opcode != 2) ||
        (opcode == 1 && !ws_valid_text_payload({payload, payload_size}))) {
        connection.ws_handler_output = {{}, 1011, WsOpcode::Close, true};
        return std::to_underlying(WsFrameAction::CloseDynamic);
    }
    const WsOpcode message_opcode = opcode == 1 ? WsOpcode::Text : WsOpcode::Binary;
    connection.ws_handler_output = {{payload, payload_size}, 1000, message_opcode, true};
    return std::to_underlying(WsFrameAction::ForwardDynamic);
}

[[nodiscard]] u32 rut_helper_ws_close(void* conn, i64 code, const char* reason, i64 len) {
    u32 reason_size = 0;
    if (!valid_helper_span(reason, len)) {
        if (conn) {
            reinterpret_cast<ConnectionBase*>(conn)->ws_handler_output = {
                {}, 1011, WsOpcode::Close, true};
            return std::to_underlying(WsFrameAction::CloseDynamic);
        }
        return std::to_underlying(WsFrameAction::Close);
    }
    if (!conn) return std::to_underlying(WsFrameAction::Close);
    auto& connection = *static_cast<ConnectionBase*>(conn);
    // Check before narrowing: a large integer must never wrap to a valid wire code.
    range_int<0, __int128_t{UINT16_MAX} + 1> close_code;
    i64 safe_code = code;
    if (!close_code.try_set(code) || !ws_valid_close_code(close_code.to<u32>()) ||
        !ws_valid_close_reason({reason, len}) || !narrow_helper_len(len, &reason_size)) {
        safe_code = 1011;
        reason = nullptr;
        reason_size = 0;
    }
    range_int<0, __int128_t{UINT16_MAX} + 1> wire_code;
    if (!wire_code.try_set(safe_code))
        wire_code = range_int<0, __int128_t{UINT16_MAX} + 1>::constant<1011>();
    connection.ws_handler_output = {
        {reason, reason_size}, wire_code.to<u16>(), WsOpcode::Close, true};
    return std::to_underlying(WsFrameAction::CloseDynamic);
}

extern "C" [[nodiscard]] u8 rut_helper_ws_json_string_regex_at_path(
    const char* payload, u64 len, const char* path, JitJsonPathLength path_len, void* database) {
    return std::to_underlying(ws_json_scan_string_at_path(
        reinterpret_cast<const u8*>(payload),
        len,
        {path, path_len},
        [](void* context, Str decoded) {
            return regex_match_result(decoded.ptr, decoded.len.value(), context);
        },
        database));
}

extern "C" [[nodiscard]] u8 rut_helper_ws_json_string_at_path(const char* payload,
                                                              u64 len,
                                                              const char* path,
                                                              JitJsonPathLength path_len) {
    return ws_json_string_at_path(reinterpret_cast<const u8*>(payload), len, {path, path_len}) ? 1u
                                                                                               : 0u;
}

extern "C" [[nodiscard]] u8 rut_helper_ws_json_string_equals_at_path(
    const char* payload,
    u64 len,
    const char* path,
    JitJsonPathLength path_len,
    const char* expected,
    JitJsonOperandLength expected_len) {
    return ws_json_string_equals_at_path(reinterpret_cast<const u8*>(payload),
                                         len,
                                         {path, path_len},
                                         {expected, expected_len})
               ? 1u
               : 0u;
}

extern "C" [[nodiscard]] u8 rut_helper_ws_json_string_matches_at_path(
    const char* payload,
    u64 len,
    const char* path,
    JitJsonPathLength path_len,
    const char* expected,
    JitJsonOperandLength expected_len,
    u8 operation) {
    return ws_json_string_matches_at_path(reinterpret_cast<const u8*>(payload),
                                          len,
                                          {path, path_len},
                                          {expected, expected_len},
                                          static_cast<WsJsonStringMatch>(operation))
               ? 1u
               : 0u;
}

extern "C" [[nodiscard]] u8 rut_helper_ws_json_number_text_at_path(const char* payload,
                                                                   u64 len,
                                                                   const char* path,
                                                                   JitJsonPathLength path_len) {
    return ws_json_number_text_at_path(reinterpret_cast<const u8*>(payload), len, {path, path_len})
               ? 1u
               : 0u;
}

extern "C" [[nodiscard]] u8 rut_helper_ws_json_number_text_matches_at_path(
    const char* payload,
    u64 len,
    const char* path,
    JitJsonPathLength path_len,
    const char* expected,
    JitJsonOperandLength expected_len,
    u8 operation) {
    return ws_json_number_text_matches_at_path(reinterpret_cast<const u8*>(payload),
                                               len,
                                               {path, path_len},
                                               {expected, expected_len},
                                               static_cast<WsJsonStringMatch>(operation))
               ? 1u
               : 0u;
}

extern "C" [[nodiscard]] u8 rut_helper_ws_json_stringify_at_path(const char* payload,
                                                                 u64 len,
                                                                 const char* path,
                                                                 JitJsonPathLength path_len) {
    return ws_json_stringify_at_path(reinterpret_cast<const u8*>(payload), len, {path, path_len})
               ? 1u
               : 0u;
}

extern "C" [[nodiscard]] u8 rut_helper_ws_json_stringify_matches_at_path(
    const char* payload,
    u64 len,
    const char* path,
    JitJsonPathLength path_len,
    const char* expected,
    JitJsonOperandLength expected_len,
    u8 operation) {
    return ws_json_stringify_matches_at_path(reinterpret_cast<const u8*>(payload),
                                             len,
                                             {path, path_len},
                                             {expected, expected_len},
                                             static_cast<WsJsonStringMatch>(operation))
               ? 1u
               : 0u;
}

extern "C" [[nodiscard]] u8 rut_helper_ws_json_bool_at_path(const char* payload,
                                                            u64 len,
                                                            const char* path,
                                                            JitJsonPathLength path_len) {
    return ws_json_bool_at_path(reinterpret_cast<const u8*>(payload), len, {path, path_len}) ? 1u
                                                                                             : 0u;
}

extern "C" [[nodiscard]] u8 rut_helper_ws_json_bool_equals_at_path(
    const char* payload, u64 len, const char* path, JitJsonPathLength path_len, u8 expected) {
    return ws_json_bool_equals_at_path(
               reinterpret_cast<const u8*>(payload), len, {path, path_len}, expected != 0)
               ? 1u
               : 0u;
}

extern "C" [[nodiscard]] u8 rut_helper_ws_json_int_at_path(const char* payload,
                                                           u64 len,
                                                           const char* path,
                                                           JitJsonPathLength path_len) {
    return ws_json_int_at_path(reinterpret_cast<const u8*>(payload), len, {path, path_len}) ? 1u
                                                                                            : 0u;
}

extern "C" [[nodiscard]] u8 rut_helper_ws_json_int_compare_at_path(const char* payload,
                                                                   u64 len,
                                                                   const char* path,
                                                                   JitJsonPathLength path_len,
                                                                   i64 expected,
                                                                   u8 comparison) {
    return ws_json_int_compare_at_path(reinterpret_cast<const u8*>(payload),
                                       len,
                                       {path, path_len},
                                       expected,
                                       static_cast<WsJsonIntComparison>(comparison))
               ? 1u
               : 0u;
}

extern "C" [[nodiscard]] u8 rut_helper_ws_json_kind_equals_at_path(
    const char* payload,
    u64 len,
    const char* path,
    JitJsonPathLength path_len,
    const char* expected,
    JitJsonOperandLength expected_len) {
    return ws_json_kind_equals_at_path(reinterpret_cast<const u8*>(payload),
                                       len,
                                       {path, path_len},
                                       {expected, expected_len})
               ? 1u
               : 0u;
}

extern "C" [[nodiscard]] u8 rut_helper_ws_json_count_at_path(const char* payload,
                                                             u64 len,
                                                             const char* path,
                                                             JitJsonPathLength path_len) {
    return ws_json_count_at_path(reinterpret_cast<const u8*>(payload), len, {path, path_len}) ? 1u
                                                                                              : 0u;
}

extern "C" [[nodiscard]] u8 rut_helper_ws_json_count_compare_at_path(const char* payload,
                                                                     u64 len,
                                                                     const char* path,
                                                                     JitJsonPathLength path_len,
                                                                     JitJsonCount expected,
                                                                     u8 comparison) {
    return ws_json_count_compare_at_path(reinterpret_cast<const u8*>(payload),
                                         len,
                                         {path, path_len},
                                         expected,
                                         static_cast<WsJsonIntComparison>(comparison))
               ? 1u
               : 0u;
}

namespace {
void oauth_string_result(json::Op op,
                         void* conn,
                         SliceArena* arena,
                         Str value,
                         Str secret,
                         u8* has_value,
                         const char** out_ptr,
                         i64* out_len) {
    struct Sensitive {
        char bytes[2048];
        ~Sensitive() { rut_crypto_clear_v1(this, sizeof(*this)); }
    } result;
    json::Writer output{result.bytes, sizeof(result.bytes)};
    const bool kOk = op == json::Op::OauthPkceS256 ? oauth_pkce_s256(value, output)
                     : op == json::Op::OauthFormComponent
                         ? oauth_form_component(value, output)
                         : oauth_client_basic_authorization(value, secret, output);
    if (!kOk) return;
    if (!arena && conn) {
        auto& owned = static_cast<ConnectionBase*>(conn)->json_arena;
        if (!owned.backend.pool || (!owned.current && !owned.init(owned.backend.pool))) return;
        arena = &owned;
    }
    if (!arena) return;
    auto* storage = arena;
    range_int<0, 262145> output_size;
    if (!output_size.try_set(output.len) ||
        storage->space_used() > (range_constant<262144>() - output_size).to_u64())
        return;
    void* raw_storage = storage->alloc(output_size.to<u32>());
    if (!raw_storage) return;
    auto* bytes = ::new (raw_storage) char[output_size.to_u64()];
    __builtin_memcpy(bytes, output.data, output_size.to_u64());
    *has_value = 1;
    *out_ptr = bytes;
    *out_len = output_size.value();
}
}  // namespace

extern "C" void rut_helper_json(void* conn,
                                SliceArena* arena,
                                u32 op,
                                const char* a,
                                i64 a_len,
                                const char* b,
                                i64 b_len,
                                const char* c,
                                i64 c_len,
                                i64 number,
                                u8* has_value,
                                const char** out_ptr,
                                i64* out_len,
                                i64* out_number) {
    *has_value = 0;
    *out_ptr = nullptr;
    *out_len = 0;
    *out_number = 0;
    if (a_len < 0 || b_len < 0 || c_len < 0 || (a_len && !a) || (b_len && !b) || (c_len && !c))
        return;
    if (op == u8(json::Op::OauthClientBasicAuthorization) || op == u8(json::Op::OauthPkceS256) ||
        op == u8(json::Op::OauthFormComponent)) {
        oauth_string_result(
            json::Op(op), conn, arena, {a, a_len}, {b, b_len}, has_value, out_ptr, out_len);
        return;
    }
    if (op > std::to_underlying(json::Op::Sha256HexValid) &&
        op != std::to_underlying(json::Op::JwtVerifyEs256) &&
        op != std::to_underlying(json::Op::OauthIntrospectionRequest) &&
        op != std::to_underlying(json::Op::OauthIntrospectionValid) &&
        op != std::to_underlying(json::Op::OauthClientCredentialsRequest) &&
        op != std::to_underlying(json::Op::OauthClientCredentialsResourceRequest) &&
        op != std::to_underlying(json::Op::OauthTokenExchangeRequest) &&
        op != std::to_underlying(json::Op::JwtCertificateBound) &&
        op != std::to_underlying(json::Op::JwtHasAllScopes) &&
        op != std::to_underlying(json::Op::JwtHasAnyScope) &&
        op != std::to_underlying(json::Op::ConsumerAuthenticate) &&
        op != std::to_underlying(json::Op::ConsumerAuthenticateQuery) &&
        op != std::to_underlying(json::Op::ConsumerAuthenticateForm) &&
        op != std::to_underlying(json::Op::ConsumerAuthenticateMtls))
        return;
    const json::Limits limits = json::global_limits();
    thread_local json::Document document;
    MappedArray<json::Node> custom_nodes;
    MappedArray<char> custom_scratch;
    MappedArray<char> custom_other;
    MappedArray<char> custom_out;
    char default_bytes[json::kMaxBytes];
    char* out_ptr_buf = default_bytes;
    i64 out_cap = json::kMaxBytes;
    if (limits.max_bytes > json::kMaxBytes || limits.max_nodes > json::kMaxNodes ||
        limits.max_depth > json::kMaxDepth) {
        range_int<1, __int128_t{UINT32_MAX} + 1> node_count, byte_count;
        if (!node_count.try_set(limits.max_nodes) || !byte_count.try_set(limits.max_bytes)) return;
        if (!custom_nodes.init(node_count.to<decltype(custom_nodes.size())>())) return;
        if (!custom_scratch.init(byte_count.to<decltype(custom_scratch.size())>())) return;
        if (!custom_other.init(byte_count.to<decltype(custom_other.size())>())) return;
        if (!custom_out.init(byte_count.to<decltype(custom_out.size())>())) return;
        document.configure(limits, custom_nodes.data(), custom_scratch.data(), custom_other.data());
        out_ptr_buf = custom_out.data();
        out_cap = limits.max_bytes;
    } else {
        document.configure(limits, nullptr, nullptr, nullptr);
        out_cap = limits.max_bytes;
    }
    json::Writer writer{out_ptr_buf, out_cap};
    Str view{};
    i64 scalar = 0;
    const auto operation = static_cast<json::Op>(op);
    if (operation == json::Op::ConsumerAuthenticateQuery ||
        operation == json::Op::ConsumerAuthenticateForm) {
        if (!consumer_registry_authenticate_fields(document,
                                                   resolve_consumer_config({b, b_len}),
                                                   {c, c_len},
                                                   {a, a_len},
                                                   operation == json::Op::ConsumerAuthenticateQuery,
                                                   writer))
            return;
    } else if (operation == json::Op::ConsumerAuthenticate) {
        if (!consumer_registry_authenticate(
                document, resolve_consumer_config({b, b_len}), {c, c_len}, {a, a_len}, writer))
            return;
    } else if (operation == json::Op::ConsumerAuthenticateMtls) {
        u8 has_fingerprint = 0;
        const char* fingerprint = nullptr;
        u32 fingerprint_len = 0;
        rut_helper_req_tls_client_cert_sha256(
            conn, &has_fingerprint, &fingerprint, &fingerprint_len);
        if (!has_fingerprint ||
            !consumer_registry_authenticate_mtls(document,
                                                 resolve_consumer_config({a, a_len}),
                                                 {fingerprint, fingerprint_len},
                                                 writer))
            return;
    } else if (operation == json::Op::OauthIntrospectionRequest) {
        if (!oauth_introspection_request({a, a_len}, {b, b_len}, writer)) return;
    } else if (operation == json::Op::OauthClientCredentialsRequest) {
        if (!oauth_client_credentials_request({a, a_len}, {b, b_len}, writer)) return;
    } else if (operation == json::Op::OauthClientCredentialsResourceRequest) {
        if (!oauth_client_credentials_request({a, a_len}, {b, b_len}, {c, c_len}, writer)) return;
    } else if (operation == json::Op::OauthTokenExchangeRequest) {
        if (!oauth_token_exchange_request(document, {a, a_len}, {b, b_len}, {c, c_len}, writer))
            return;
    } else if (operation == json::Op::OauthIntrospectionValid) {
        struct timespec now{};
        if (clock_gettime(CLOCK_REALTIME, &now) != 0 || now.tv_sec <= 0 || now.tv_nsec < 0 ||
            now.tv_nsec >= 1000000000)
            return;
        scalar = oauth_introspection_valid(document, {a, a_len}, {b, b_len}, now.tv_sec) ? 1 : 0;
        view = {"", 0};
    } else if (operation == json::Op::Sha256HexValid) {
        scalar = rut_helper_sha256_hex_valid(a, a_len);
        view = {"", 0};
    } else if (operation == json::Op::JwtHasScope) {
        scalar = jwt_has_scope(document, {a, a_len}, {b, b_len}) ? 1 : 0;
        view = {"", 0};
    } else if (operation == json::Op::JwtHasAllScopes) {
        scalar = jwt_has_all_scopes(document, {a, a_len}, {b, b_len}) ? 1 : 0;
        view = {"", 0};
    } else if (operation == json::Op::JwtHasAnyScope) {
        scalar = jwt_has_any_scope(document, {a, a_len}, {b, b_len}) ? 1 : 0;
        view = {"", 0};
    } else if (operation == json::Op::JwtCertificateBound) {
        scalar = jwt_certificate_bound(document, {a, a_len}, {b, b_len}) ? 1 : 0;
        view = {"", 0};
    } else if (operation == json::Op::JwtHasGroup) {
        scalar = jwt_has_group(document, {a, a_len}, {b, b_len}) ? 1 : 0;
        view = {"", 0};
    } else if (operation == json::Op::JwtClaimsValid) {
        struct timespec now{};
        if (clock_gettime(CLOCK_REALTIME, &now) != 0 || now.tv_sec <= 0 || now.tv_nsec < 0 ||
            now.tv_nsec >= 1000000000)
            return;
        scalar = jwt_claims_valid(document, {a, a_len}, {b, b_len}, {c, c_len}, now.tv_sec) ? 1 : 0;
        // This boolean operation borrows no output and needs no JSON arena.
        view = {"", 0};
    } else if (operation == json::Op::JwtVerifyRs256) {
        auto* connection = static_cast<ConnectionBase*>(conn);
        const auto* cfg = connection ? connection->request_config.config_ptr() : nullptr;
        if (!cfg || !cfg->rs256) return;
        struct timespec now{};
        if (clock_gettime(CLOCK_REALTIME, &now) != 0 || now.tv_sec <= 0 || now.tv_nsec < 0 ||
            now.tv_nsec >= 1000000000)
            return;
        char payload[json::kMaxBytes];
        i64 length = 0;
        if (!cfg->rs256->verify(connection->shard_id,
                                {b, b_len},
                                document,
                                {a, a_len},
                                now.tv_sec,
                                payload,
                                sizeof(payload),
                                &length))
            return;
        writer.text({payload, length});
        if (!writer.ok) return;
    } else if (operation == json::Op::JwtVerifyEs256) {
        auto* connection = static_cast<ConnectionBase*>(conn);
        const auto* cfg = connection ? connection->request_config.config_ptr() : nullptr;
        if (!cfg || !cfg->es256) return;
        struct timespec now{};
        if (clock_gettime(CLOCK_REALTIME, &now) != 0 || now.tv_sec <= 0 || now.tv_nsec < 0 ||
            now.tv_nsec >= 1000000000)
            return;
        char payload[json::kMaxBytes];
        i64 length = 0;
        if (!cfg->es256->verify(connection->shard_id,
                                {b, b_len},
                                document,
                                {a, a_len},
                                now.tv_sec,
                                payload,
                                sizeof(payload),
                                &length))
            return;
        writer.text({payload, length});
        if (!writer.ok) return;
    } else if (operation == json::Op::BearerToken) {
        view = bearer_token({a, a_len});
        if (view.ptr == nullptr) return;
    } else if (operation == json::Op::JwtDecode || operation == json::Op::JwtDecodePinned) {
        char payload[json::kMaxBytes];
        i64 payload_len = 0;
        if (!jwt_decode_claims({a, a_len},
                               {b, b_len},
                               {c, c_len},
                               operation == json::Op::JwtDecodePinned,
                               document,
                               payload,
                               &payload_len))
            return;
        writer.text({payload, payload_len});
        if (!writer.ok) return;
    } else if (!json::apply(document,
                            operation,
                            {a, a_len},
                            {b, b_len},
                            {c, c_len},
                            number,
                            writer,
                            view,
                            scalar)) {
        return;
    }
    const bool scalar_only = operation == json::Op::AsBool || operation == json::Op::AsInt ||
                             operation == json::Op::AsI32 || operation == json::Op::Count;
    if (scalar_only) view = {"", 0};
    // Edits must not publish a document that exceeds the parser's depth/node
    // budget after inserting an independently valid subtree.
    if (view.ptr == nullptr && operation != json::Op::AsString &&
        !document.parse({out_ptr_buf, writer.len}))
        return;
    if (view.ptr == nullptr) {
        if (arena == nullptr && conn != nullptr) {
            auto& owned = static_cast<ConnectionBase*>(conn)->json_arena;
            if (owned.backend.pool == nullptr) return;
            if (owned.current == nullptr && !owned.init(owned.backend.pool)) return;
            arena = &owned;
        }
        if (arena == nullptr) return;
        // A request cannot retain unbounded intermediate JSON results.
        constexpr i64 kMaxJsonResultBytes =
            SlicePool::kBulkSliceSize - SliceArena::Block::kHeaderSize;
        range_int<0, __int128_t{kMaxJsonResultBytes} + 1> writer_size;
        if (!writer_size.try_set(writer.len)) return;
        range_int<1, __int128_t{kMaxJsonResultBytes} + 1> requested_bytes;
        if (!requested_bytes.try_set(writer.len ? writer.len : 1)) return;
        const u64 charged_bytes = align_up<8>(requested_bytes).to_u64();
        range_int<0, 262145> arena_used;
        if (!arena_used.try_set(arena->space_used()) ||
            charged_bytes > (range_constant<262144>() - arena_used).to_u64())
            return;
        // Large retained JSON values can use one request-owned bulk pool block.
        // Keep the per-result bound below its usable payload after the Arena header.
        // Allocate a byte even for empty strings so nullptr remains failure.
        const u32 allocation_size = writer.len ? writer_size.to<u32>() : 1;
        void* raw_storage = arena->alloc_bulk(allocation_size);
        if (raw_storage == nullptr) return;
        auto* storage = ::new (raw_storage) char[allocation_size];
        if (writer.len) __builtin_memcpy(storage, out_ptr_buf, writer_size.to_u64());
        view = {storage, writer.len};
    }
    *has_value = 1;
    *out_ptr = view.ptr;
    *out_len = view.len.value();
    *out_number = scalar;
}

[[nodiscard]] u8 rut_helper_sha256_hex_valid(const char* value, i64 len) {
    if (len < 0 || (len && !value)) return 0;
    return sha256_hex_format_valid(Str{value, len}) ? 1 : 0;
}

[[nodiscard]] u32 rut_helper_crypto_digest_hex_i64(u32 algorithm,
                                                   const u8* data,
                                                   i64 data_len,
                                                   const u8* key,
                                                   i64 key_len,
                                                   u32 keyed,
                                                   u8* output,
                                                   i64 capacity,
                                                   i64* output_len) {
    if (!output_len) return 0;
    *output_len = 0;
    range_int<0, __int128_t{UINT32_MAX} + 1> data_size;
    range_int<0, __int128_t{UINT32_MAX} + 1> key_size;
    range_int<0, __int128_t{UINT32_MAX} + 1> output_capacity;
    if (!data_size.try_set(data_len) || !key_size.try_set(key_len) ||
        !output_capacity.try_set(capacity) || (data_len && !data) || (key_len && !key) ||
        (capacity && !output))
        return 0;
    u32 narrowed = 0;
    const u32 ok = rut_crypto_digest_hex_v1(algorithm,
                                            data,
                                            data_size.to<u32>(),
                                            key,
                                            key_size.to<u32>(),
                                            keyed,
                                            output,
                                            output_capacity.to<u32>(),
                                            &narrowed);
    if (!ok) return 0;
    *output_len = narrowed;
    return 1;
}

extern "C" void rut_helper_resp_body(
    void* conn, const char* ptr, i64 len, const u8* request, i64 request_len) {
    if (conn == nullptr) return;
    auto& c = *static_cast<ConnectionBase*>(conn);
    c.jit_response_body = {};
    c.jit_response_body_valid = false;
    c.jit_response_head = false;
    range_int<0, __int128_t{SlicePool::kSliceSize} + 1> body_size;
    range_int<0, __int128_t{UINT32_MAX} + 1> request_size;
    if (!body_size.try_set(len) || !request_size.try_set(request_len) || (len && !ptr) ||
        (request_len && !request)) {
        return;
    }
    const auto& parsed = parse_cached(request, request_size.to<u32>());
    if (!parsed.ok || ptr == nullptr) return;
    c.jit_response_body = {ptr, len};
    c.jit_response_head = parsed.req.method == HttpMethod::HEAD;
    c.jit_response_body_valid = true;
}

[[nodiscard]] rut::u8 rut_helper_ip_parse(const char* data,
                                          rut::i64 length,
                                          rut::JitIpv4Address* output) {
    if (!output) return 0;
    *output = 0;
    if (!valid_helper_span(data, length)) return 0;
    return rut::parse_ipv4_address({data, length}, *output) ? 1u : 0u;
}

[[nodiscard]] rut::u8 rut_helper_ip_in_cidr(rut::JitIpv4Address ip_net,
                                            const char* cidr,
                                            rut::i64 cidr_len) {
    if (!valid_helper_span(cidr, cidr_len)) return 0;
    return rut::ipv4_in_cidr(ip_net, {cidr, cidr_len}) ? 1u : 0u;
}

using Fnv32Bits = u32;  // RUT_32BIT: ABI FNV-32 hash arithmetic width.

extern "C" rut::JitFnv32 rut_helper_fnv32(const char* data, rut::i64 length) {
    if (!valid_helper_span(data, length)) return 0;
    Fnv32Bits hash = 2166136261u;
    for (i64 i = 0; i < length; ++i) {
        hash ^= byte_value(data[i]);
        hash = (ModularBits{hash} * ModularBits{Fnv32Bits{16777619u}}).bits();
    }
    constexpr u64 kSignBit = u64{1} << 31u;
    const auto low = bounded_remainder<kSignBit>(hash);
    return hash < kSignBit ? low.template to<rut::JitFnv32>()
                           : (range_int<INT32_MIN, 0>{} + low).template to<rut::JitFnv32>();
}

extern "C" rut::i64 rut_helper_fnv64(const char* data, rut::i64 length) {
    if (!valid_helper_span(data, length)) return 0;
    u64 hash = 14695981039346656037ULL;
    for (i64 i = 0; i < length; ++i) {
        hash ^= byte_value(data[i]);
        hash = (ModularBits{hash} * ModularBits{u64{1099511628211ULL}}).bits();
    }
    return signed_wrapping_value(hash);
}

[[nodiscard]] rut::u8 rut_helper_parse_int(const char* data,
                                           rut::i64 length,
                                           rut::JitIntegerWidth bits,
                                           rut::i64* output) {
    if (!output) return 0;
    *output = 0;
    if (!valid_helper_span(data, length)) return 0;
    if (bits == 32) return rut::parse_integer32({data, length}, output);
    if (bits == 64) return rut::parse_integer64({data, length}, output);
    return 0;
}

extern "C" [[nodiscard]] rut::i32 rut_helper_bytes_find(const char* data,
                                                        rut::i64 length,
                                                        const char* delimiter,
                                                        rut::i64 delimiter_length,
                                                        rut::i32 start) {
    if (length < 0 || delimiter_length < 0 || length > INT32_MAX || start < 0 || start > length ||
        (!data && length) || (!delimiter && delimiter_length))
        return -1;
    if (delimiter_length == 0) return start;
    range_int<0, __int128_t{INT32_MAX} + 1> extent;
    range_int<0, INT32_MAX> source_slot;
    if (!extent.try_set(length) || !source_slot.try_set(start)) return -1;
    const auto remaining = (extent - source_slot).max(range_constant<0>());
    range_int<0, __int128_t{INT32_MAX} + 1> delim_size;
    if (!delim_size.try_set(delimiter_length) || delim_size.value() > remaining.value()) return -1;
    const auto* found = reinterpret_cast<const char*>(
        memmem(data + source_slot.index(), remaining.to_u64(), delimiter, delim_size.to_u64()));
    if (!found) return -1;
    range_int<0, INT32_MAX> result;
    if (!result.try_set(found - data)) return -1;
    return result.to<decltype(start)>();
}

extern "C" void* rut_helper_collect_new(void* conn,
                                        void* arena,
                                        rut::JitCollectionSize width,
                                        rut::JitCollectionSize capacity,
                                        const rut::JitCollectionSize* offsets,
                                        rut::JitCollectionSize strings) {
    auto* storage = static_cast<rut::SliceArena*>(arena);
    if (!storage && conn) storage = &static_cast<rut::ConnectionBase*>(conn)->json_arena;
    if (rut::range_int{strings}.value() > rut::CollectedValues::kMaxStrings ||
        (strings && !offsets))
        return nullptr;
    rut::i64 converted_offsets[rut::CollectedValues::kMaxStrings]{};
    for (rut::i64 i = 0; i < rut::range_int{strings}.value(); ++i)
        converted_offsets[i] = offsets[i];
    return rut::CollectedValues::create(storage, width, capacity, converted_offsets, strings);
}
extern "C" rut::u8 rut_helper_collect_push(void* collection,
                                           const void* value,
                                           rut::JitCollectionSize width) {
    auto* values = reinterpret_cast<rut::CollectedValues*>(collection);
    return values && values->append(value, width);
}
extern "C" rut::JitCollectionCount rut_helper_collect_count(const void* collection) {
    const auto* values = reinterpret_cast<const rut::CollectedValues*>(collection);
    return values ? values->count.to<rut::JitCollectionCount>() : 0;
}
extern "C" const void* rut_helper_collect_get(const void* collection,
                                              rut::JitCollectionIndex index,
                                              rut::JitCollectionSize width) {
    const auto* values = reinterpret_cast<const rut::CollectedValues*>(collection);
    return values ? values->get(index, width) : nullptr;
}

extern "C" [[nodiscard]] const char* rut_helper_bytes_concat(void* conn,
                                                             void* arena,
                                                             const char* left,
                                                             rut::i64 left_len,
                                                             const char* right,
                                                             rut::i64 right_len,
                                                             rut::i32 limit) {
    auto* storage = static_cast<rut::SliceArena*>(arena);
    if (!storage && conn) storage = &static_cast<rut::ConnectionBase*>(conn)->json_arena;
    rut::Str left_view;
    rut::Str right_view;
    if (!rut::Str::try_make(left, left_len, &left_view) ||
        !rut::Str::try_make(right, right_len, &right_view))
        return nullptr;
    return rut::concat_bytes(storage, left_view, right_view, limit);
}

[[nodiscard]] rut::u8 rut_helper_format_int(
    void* conn, void* arena, rut::i64 value, const char** out_ptr, rut::i64* out_size) {
    if (!out_ptr || !out_size) return 0;
    char buffer[rut::kFormatIntegerBufferSize];
    const rut::Str kText = rut::format_integer(value, buffer);
    const rut::RawStr raw{kText.ptr, kText.len.value()};
    return rut_helper_str_concat(conn, arena, &raw, 1, out_ptr, out_size);
}

[[nodiscard]] rut::u8 rut_helper_format_wide_int(
    void* conn, void* arena, __int128 value, const char** out_ptr, rut::i64* out_size) {
    if (!out_ptr || !out_size) return 0;
    char buffer[rut::kWideFormatIntegerBufferSize];
    const rut::Str text = rut::format_integer_wide(value, buffer);
    const rut::RawStr raw{text.ptr, text.len.value()};
    return rut_helper_str_concat(conn, arena, &raw, 1, out_ptr, out_size);
}
