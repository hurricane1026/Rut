#include "rut/common/byte_span.h"
#include "rut/common/http_header_validation.h"
#include "rut/common/range_int.h"
#include "rut/common/types.h"
#include "rut/runtime/access_log.h"
#include "rut/runtime/callbacks_impl.h"  // IWYU pragma: keep
#include "rut/runtime/chunked_parser.h"
#include "rut/runtime/connection.h"
#include "rut/runtime/connection_base.h"
#include "rut/runtime/format_integer.h"
#include "safecpp/checked_index_range.h"
#ifdef __APPLE__
#include "rut/runtime/kqueue_event_loop.h"  // IWYU pragma: keep
#else
#include "rut/runtime/epoll_event_loop.h"  // IWYU pragma: keep
#endif
#include "rut/runtime/http_outbound_permit.h"
#include "rut/runtime/http_parser.h"
#ifdef __linux__
#include "rut/runtime/iouring_event_loop.h"  // IWYU pragma: keep
#endif
#include "rut/runtime/route_canon.h"
#include "rut/runtime/traffic_capture.h"
#include <utility>

#include <arpa/inet.h>

namespace rut {

void grpc_record_handshake_result(Connection& conn, Http2Conn* h2, bool success, u64 now_us) {
    if (success) return;
    if (h2 == nullptr || h2->grpc.session_failure_recorded) return;
    h2->grpc.session_failure_recorded = true;
    grpc_record_connect_result(conn, success, now_us);
}

#ifdef __APPLE__
using NativeReactorEventLoop = KqueueEventLoop;
#else
using NativeReactorEventLoop = EpollEventLoop;
#endif

// EventLoopCRTP calls h1_tls_detach directly from headers that are also used
// by no-JIT rut builds. Emit the backend instances here, where the callback
// implementation is visible, so those builds do not rely on JIT-only users.
template bool h1_tls_idle_child_clean<NativeReactorEventLoop>(NativeReactorEventLoop*,
                                                              Connection&,
                                                              ConnHandle);
template void h1_tls_detach<NativeReactorEventLoop>(NativeReactorEventLoop*, Connection&);
template bool h1_tls_dispatch_owner_event<NativeReactorEventLoop>(NativeReactorEventLoop*,
                                                                  Connection&,
                                                                  IoEvent);
#ifdef __linux__
template void resume_connect_retries<NativeReactorEventLoop>(NativeReactorEventLoop*, u32);
template void expire_connect_attempt<NativeReactorEventLoop>(NativeReactorEventLoop*, Connection&);
template void resume_connect_retries<IoUringEventLoop>(IoUringEventLoop*, u32);
template void expire_connect_attempt<IoUringEventLoop>(IoUringEventLoop*, Connection&);
#endif

bool h2_apply_forward_request_overrides(Connection& conn, const RouteConfig* config) {
    if (conn.target_transform_recorded &&
        (config == nullptr || !config->target_transform_id_is_valid(conn.target_transform_id) ||
         config->target_transforms[::rut::one_based_index(conn.target_transform_id)].mode ==
             ForwardTargetTransformMode::CleanPrefix ||
         !materialize_request_target_transform(conn, *config)))
        return false;
    return rewrite_request_line_path(conn) && apply_request_header_overrides(conn);
}

[[nodiscard]] u8 map_log_method(HttpMethod method) {
    switch (method) {
        case HttpMethod::GET:
            return std::to_underlying(LogHttpMethod::Get);
        case HttpMethod::POST:
            return std::to_underlying(LogHttpMethod::Post);
        case HttpMethod::PUT:
            return std::to_underlying(LogHttpMethod::Put);
        case HttpMethod::DELETE:
            return std::to_underlying(LogHttpMethod::Delete);
        case HttpMethod::PATCH:
            return std::to_underlying(LogHttpMethod::Patch);
        case HttpMethod::HEAD:
            return std::to_underlying(LogHttpMethod::Head);
        case HttpMethod::OPTIONS:
            return std::to_underlying(LogHttpMethod::Options);
        case HttpMethod::CONNECT:
            return std::to_underlying(LogHttpMethod::Connect);
        case HttpMethod::TRACE:
            return std::to_underlying(LogHttpMethod::Trace);
        case HttpMethod::Unknown:
            return std::to_underlying(LogHttpMethod::Other);
    }
    return std::to_underlying(LogHttpMethod::Other);
}

[[nodiscard]] u8 parse_log_method_fallback(const u8* data, i64 len, LogMethodLength* method_len) {
    *method_len = range_constant<0>();
    if (len >= 4 && data[0] == 'G' && data[1] == 'E' && data[2] == 'T' && data[3] == ' ') {
        *method_len = range_constant<3>();
        return std::to_underlying(LogHttpMethod::Get);
    }
    if (len >= 5 && data[0] == 'P' && data[1] == 'O' && data[2] == 'S' && data[3] == 'T' &&
        data[4] == ' ') {
        *method_len = range_constant<4>();
        return std::to_underlying(LogHttpMethod::Post);
    }
    if (len >= 4 && data[0] == 'P' && data[1] == 'U' && data[2] == 'T' && data[3] == ' ') {
        *method_len = range_constant<3>();
        return std::to_underlying(LogHttpMethod::Put);
    }
    if (len >= 7 && data[0] == 'D' && data[1] == 'E' && data[2] == 'L' && data[3] == 'E' &&
        data[4] == 'T' && data[5] == 'E' && data[6] == ' ') {
        *method_len = range_constant<6>();
        return std::to_underlying(LogHttpMethod::Delete);
    }
    if (len >= 6 && data[0] == 'P' && data[1] == 'A' && data[2] == 'T' && data[3] == 'C' &&
        data[4] == 'H' && data[5] == ' ') {
        *method_len = range_constant<5>();
        return std::to_underlying(LogHttpMethod::Patch);
    }
    if (len >= 5 && data[0] == 'H' && data[1] == 'E' && data[2] == 'A' && data[3] == 'D' &&
        data[4] == ' ') {
        *method_len = range_constant<4>();
        return std::to_underlying(LogHttpMethod::Head);
    }
    if (len >= 8 && data[0] == 'O' && data[1] == 'P' && data[2] == 'T' && data[3] == 'I' &&
        data[4] == 'O' && data[5] == 'N' && data[6] == 'S' && data[7] == ' ') {
        *method_len = range_constant<7>();
        return std::to_underlying(LogHttpMethod::Options);
    }
    if (len >= 8 && data[0] == 'C' && data[1] == 'O' && data[2] == 'N' && data[3] == 'N' &&
        data[4] == 'E' && data[5] == 'C' && data[6] == 'T' && data[7] == ' ') {
        *method_len = range_constant<7>();
        return std::to_underlying(LogHttpMethod::Connect);
    }
    if (len >= 6 && data[0] == 'T' && data[1] == 'R' && data[2] == 'A' && data[3] == 'C' &&
        data[4] == 'E' && data[5] == ' ') {
        *method_len = range_constant<5>();
        return std::to_underlying(LogHttpMethod::Trace);
    }
    return std::to_underlying(LogHttpMethod::Other);
}

using RequestMetadataIndex = range_int<0, __int128_t{UINT32_MAX} + 1>;
using RequestMetadataByteIndex = range_int<0, UINT32_MAX>;

[[nodiscard]] static bool connect_authority_target_is_valid(const u8* data,
                                                            RequestMetadataIndex start,
                                                            RequestMetadataIndex end) {
    const auto last = end - range_constant<1>();
    RequestMetadataByteIndex start_byte;
    if (!data || !start_byte.try_set_at_most(start, last)) return false;
    auto host_end = start;
    RequestMetadataByteIndex host_end_byte;
    if (data[start_byte.index()] == '[') {
        host_end = start_byte + range_constant<1>();
        while (host_end_byte.try_set_at_most(host_end, last) && data[host_end_byte.index()] != ']')
            host_end = host_end_byte + range_constant<1>();
        if (host_end == (start_byte + range_constant<1>()).value() ||
            !host_end_byte.try_set_at_most(host_end, last) || data[host_end_byte.index()] != ']')
            return false;
        const auto host_last = host_end_byte - range_constant<1>();
        auto ipv_future = start_byte + range_constant<1>();
        RequestMetadataByteIndex ipv_future_byte;
        if (!ipv_future_byte.try_set_at_most(ipv_future, host_last)) return false;
        if (data[ipv_future_byte.index()] == 'v' || data[ipv_future_byte.index()] == 'V') {
            ipv_future = ipv_future_byte + range_constant<1>();
            const auto version_start = ipv_future;
            while (ipv_future_byte.try_set_at_most(ipv_future, host_last)) {
                const u8 c = data[ipv_future_byte.index()];
                const bool hex =
                    (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
                if (!hex) break;
                ipv_future = ipv_future_byte + range_constant<1>();
            }
            if (ipv_future == version_start.value() ||
                !ipv_future_byte.try_set_at_most(ipv_future, host_last) ||
                data[ipv_future_byte.index()] != '.')
                return false;
            ipv_future = ipv_future_byte + range_constant<1>();
            const auto payload_start = ipv_future;
            while (ipv_future_byte.try_set_at_most(ipv_future, host_last)) {
                const u8 c = data[ipv_future_byte.index()];
                const bool alpha_num =
                    (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9');
                const bool unreserved = alpha_num || c == '-' || c == '.' || c == '_' || c == '~';
                const bool subdelim = c == '!' || c == '$' || c == '&' || c == '\'' || c == '(' ||
                                      c == ')' || c == '*' || c == '+' || c == ',' || c == ';' ||
                                      c == '=';
                if (!unreserved && !subdelim && c != ':') return false;
                ipv_future = ipv_future_byte + range_constant<1>();
            }
            if (ipv_future == payload_start.value()) return false;
            host_end = host_end_byte + range_constant<1>();
        } else {
            range_int<0, 128> host_len;
            char host[128];
            if (!host_len.try_set((host_end_byte - ipv_future_byte).value())) return false;
            __builtin_memcpy(host, data + ipv_future_byte.index(), host_len.to_u64());
            host[host_len.index()] = '\0';
            in6_addr address{};
            if (inet_pton(AF_INET6, host, &address) != 1) return false;
            host_end = host_end_byte + range_constant<1>();
        }
    } else {
        while (host_end_byte.try_set_at_most(host_end, last) && data[host_end_byte.index()] != ':')
            host_end = host_end_byte + range_constant<1>();
        if (host_end == start_byte.value()) return false;
        const auto host_last = host_end - range_constant<1>();
        auto cursor = start;
        RequestMetadataByteIndex body;
        while (body.try_set_at_most(cursor, host_last)) {
            const u8 c = data[body.index()];
            const bool alpha_num =
                (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9');
            const bool unreserved = alpha_num || c == '-' || c == '.' || c == '_' || c == '~';
            const bool subdelim = c == '!' || c == '$' || c == '&' || c == '\'' || c == '(' ||
                                  c == ')' || c == '*' || c == '+' || c == ',' || c == ';' ||
                                  c == '=';
            if (c == '%') {
                RequestMetadataByteIndex h_idx;
                RequestMetadataByteIndex l_idx;
                if (!h_idx.try_set_at_most(body + range_constant<1>(), host_last) ||
                    !l_idx.try_set_at_most(body + range_constant<2>(), host_last))
                    return false;
                const u8 h = data[h_idx.index()], l = data[l_idx.index()];
                const bool hex_h =
                    (h >= '0' && h <= '9') || (h >= 'a' && h <= 'f') || (h >= 'A' && h <= 'F');
                const bool hex_l =
                    (l >= '0' && l <= '9') || (l >= 'a' && l <= 'f') || (l >= 'A' && l <= 'F');
                if (!hex_h || !hex_l) return false;
                cursor = l_idx + range_constant<1>();
            } else if (!unreserved && !subdelim) {
                return false;
            } else {
                cursor = body + range_constant<1>();
            }
        }
    }
    if (!host_end_byte.try_set_at_most(host_end, last) || data[host_end_byte.index()] != ':')
        return false;
    host_end = host_end_byte + range_constant<1>();
    if (host_end == end.value()) return false;
    range_int<0, 65536> port;
    while (host_end_byte.try_set_at_most(host_end, last)) {
        const u8 c = data[host_end_byte.index()];
        if (c < '0' || c > '9') return false;
        range_int<0, 10> digit;
        if (!digit.try_set((range_int{c} - range_constant<'0'>()).value()) ||
            !port.try_set((port.scaled_by<10>() + digit).value()))
            return false;
        host_end = host_end_byte + range_constant<1>();
    }
    return port.value() != 0;
}

void capture_request_metadata(Connection& conn) {
    conn.begin_request_metadata_episode();
    conn.req_strict_h1_complete = false;
    conn.req_target_has_fragment = false;
    conn.req_target_form_unsupported = false;
    conn.req_target_form_reject_before_pre_route = false;
    conn.req_method = std::to_underlying(LogHttpMethod::Other);
    conn.downstream_req_size = conn.recv_buf.len();
    conn.req_size = conn.downstream_req_size;
    conn.req_path[0] = '/';
    conn.req_path[1] = '\0';
    // Default canonical view = "" pointing into req_path[] (the canon of
    // origin-form "/"). If neither the strict parser nor the fallback
    // path-extractor recover anything, dispatch still gets a chance to
    // hit a configured "/" catchall — matches pre-round-7 behavior
    // where the dispatch site canonicalized the default conn.req_path
    // on the fly. Parser overrides this with a real canon for origin-
    // form, or clears it to {nullptr, 0} for non-origin-form so those
    // targets cannot fall into the catchall.
    conn.req_path_canon = Str{conn.req_path + 1, 0};
    conn.upstream_us = 0;
    conn.upstream_name[0] = '\0';
    conn.capture_header_len = 0;
    // Reset request body state (prevents stale Chunked mode from
    // previous keep-alive request bleeding into the next).
    conn.req_body_mode = BodyMode::None;
    conn.req_body_remaining = 0;
    conn.req_body_abandoned = false;
    conn.req_chunk_parser.reset();
    conn.req_chunk_decoded_bytes = 0;
    conn.req_chunk_limit_route_ref = 0;
    conn.req_malformed = false;
    // Default to "request asked the origin to close": only a cleanly parsed
    // keep-alive request flips this true. A request we can't strictly parse
    // (fallback path below) must never qualify its upstream fd for pooling.
    conn.req_keep_alive = false;
    conn.req_client_keep_alive = false;
    conn.req_client_connection_close = false;
    conn.req_client_connection_close_exact = false;
    conn.req_client_connection_keep_alive_exact = false;
    conn.req_client_has_content_length = false;
    conn.req_client_content_length_count = 0;
    conn.req_client_transfer_encoding = RequestTransferEncoding::Unparsed;
    conn.req_client_has_transfer_encoding = false;
    conn.req_client_single_chunked = false;
    conn.req_client_has_te = false;
    conn.req_client_has_expect = false;
    conn.req_client_has_upgrade_header = false;
    conn.req_client_upgrade_token = false;
    conn.req_client_connection_count = 0;
    conn.req_http_version = 255;
    conn.req_wants_upgrade = false;
    conn.req_upgrade_is_websocket = false;
    conn.req_header_end = 0;
    conn.req_initial_send_len = 0;
    conn.req_content_length = 0;

    const u8* data = conn.recv_buf.data();
    const u32 kLen = conn.recv_buf.len();
    if (!data || kLen == 0) return;

    // Keep this safety witness independent of strict method parsing.  An
    // extension or malformed method can make HttpParser return before it
    // reaches the target, but a fragment is still invalid request-target
    // input and must never reach an any-method route or upstream.
    const auto header_len = range_int{kLen};
    const auto header_last = header_len - range_constant<1>();
    RequestMetadataIndex target_start;
    RequestMetadataByteIndex target_start_byte;
    while (target_start_byte.try_set_at_most(target_start, header_last) &&
           data[target_start_byte.index()] != ' ' && data[target_start_byte.index()] != '\r' &&
           data[target_start_byte.index()] != '\n')
        target_start = target_start_byte + range_constant<1>();
    if (target_start_byte.try_set_at_most(target_start, header_last) &&
        data[target_start_byte.index()] == ' ') {
        target_start = target_start_byte + range_constant<1>();
        auto target_end = target_start;
        RequestMetadataByteIndex target_end_byte;
        bool target_has_slash = false;
        while (target_end_byte.try_set_at_most(target_end, header_last) &&
               data[target_end_byte.index()] != ' ' && data[target_end_byte.index()] != '\r' &&
               data[target_end_byte.index()] != '\n') {
            conn.req_target_has_fragment |= data[target_end_byte.index()] == '#';
            target_has_slash |= data[target_end_byte.index()] == '/';
            target_end = target_end_byte + range_constant<1>();
        }
        // Ordinary routing supports origin-form, plus the existing asterisk
        // responder and CONNECT authority handling. Absolute-form is not
        // implemented: reject it before application routing, including when
        // an extension method bypasses the strict parser. A leading "//" is
        // still origin-form path data, not an absolute URI.
        const bool connect = target_start == 8 && __builtin_memcmp(data, "CONNECT ", 8) == 0;
        if (target_start_byte.try_set_at_most(target_start, target_end - range_constant<1>())) {
            const bool origin = data[target_start_byte.index()] == '/';
            const bool asterisk = target_end == (target_start_byte + range_constant<1>()).value() &&
                                  data[target_start_byte.index()] == '*';
            const bool connect_authority_valid =
                !connect || connect_authority_target_is_valid(data, target_start, target_end);
            conn.req_target_form_unsupported =
                connect ? (origin || target_has_slash || !connect_authority_valid)
                        : (!origin && !asterisk);
            conn.req_target_form_reject_before_pre_route =
                conn.req_target_form_unsupported && !(connect && origin);
        }
    }

    HttpParser parser{};
    ParsedRequest req{};
    parser.reset();
    const ParseStatus parse_status = parser.parse(data, kLen, &req);
    conn.req_target_has_fragment |= req.target_has_fragment;
    if (parse_status == ParseStatus::Complete) {
        u32 raw_target_offset = 0;
        u32 raw_target_length = 0;
        u32 offset = 0;
        u32 path_len = 0;
        if (reinterpret_cast<uintptr_t>(data) >= 4096 && req.path.len.value() != 0 &&
            range_int(req.path.len.value()).to(&path_len) &&
            byte_span_offset_within(data, kLen, req.path.ptr, path_len, &offset) &&
            (range_int(offset) + range_int(path_len)).value() <
                range_int{parser.header_end}.value() &&
            data[offset] == '/' && req.path_canon.ptr != nullptr) {
            raw_target_offset = offset;
            raw_target_length = path_len;
        }
        conn.req_header_end = parser.header_end;
        conn.req_http_version = std::to_underlying(req.version);
        // Require BOTH Connection: upgrade and an Upgrade header — Connection is
        // hop-by-hop, so the token alone is not a valid client upgrade request.
        conn.req_wants_upgrade = req.upgrade && req.has_upgrade_header;
        conn.req_upgrade_is_websocket = req.upgrade_is_websocket;
        // req.keep_alive already folds in the HTTP version default and a
        // "Connection: close" token (close → false). This is the verbatim-
        // forwarded request's keep-alive intent toward the origin.
        conn.req_keep_alive = req.keep_alive && !req.connection_close;
        conn.req_client_keep_alive = conn.req_keep_alive;
        conn.req_client_connection_close = req.connection_close;
        conn.req_client_has_content_length = req.has_content_length;
        conn.req_client_content_length_count = req.content_length_count;
        conn.req_client_transfer_encoding = req.transfer_encoding;
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < req.header_count; ++i) {
            const Str name = req.headers[i.index()].name;
            const bool is_transfer_encoding =
                http_header_name_eq_ci(name.ptr, name.len.value(), "transfer-encoding", 17);
            if (is_transfer_encoding) {
                const Str value = req.headers[i.index()].value;
                conn.req_client_single_chunked =
                    !conn.req_client_has_transfer_encoding &&
                    req.transfer_encoding == RequestTransferEncoding::FinalChunked &&
                    http_header_name_eq_ci(value.ptr, value.len.value(), "chunked", 7);
            }
            conn.req_client_has_transfer_encoding |= is_transfer_encoding;
            conn.req_client_has_te |= http_header_name_eq_ci(name.ptr, name.len.value(), "te", 2);
            conn.req_client_has_expect |=
                http_header_name_eq_ci(name.ptr, name.len.value(), "expect", 6);
            conn.req_client_has_upgrade_header |=
                http_header_name_eq_ci(name.ptr, name.len.value(), "upgrade", 7);
            if (http_header_name_eq_ci(req.headers[i.index()].name.ptr,
                                       req.headers[i.index()].name.len.value(),
                                       "connection",
                                       10)) {
                conn.req_client_upgrade_token |= http_outbound_connection_value_nominates(
                    req.headers[i.index()].value.ptr,
                    req.headers[i.index()].value.len.value(),
                    "upgrade",
                    7);
                if (conn.req_client_connection_count < 255) {
                    range_int<0, 255> previous;
                    if (!previous.try_set(conn.req_client_connection_count))
                        RUT_TRAP("request connection-header count exceeds byte domain");
                    conn.req_client_connection_count =
                        (previous + range_constant<1>())
                            .to<decltype(conn.req_client_connection_count)>();
                }
            }
        }
        if (conn.req_client_connection_count == 1) {
            for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < req.header_count; ++i) {
                if (http_header_name_eq_ci(req.headers[i.index()].name.ptr,
                                           req.headers[i.index()].name.len.value(),
                                           "connection",
                                           10)) {
                    conn.req_client_connection_close_exact =
                        req.headers[i.index()].value.len.value() == 5 &&
                        http_header_name_eq_ci(req.headers[i.index()].value.ptr,
                                               req.headers[i.index()].value.len.value(),
                                               "close",
                                               5);
                    conn.req_client_connection_keep_alive_exact =
                        http_connection_value_is_exact_keep_alive(
                            req.headers[i.index()].value.ptr,
                            req.headers[i.index()].value.len.value());
                    break;
                }
            }
        }
        conn.req_method = map_log_method(req.method);
        i64 copy_len = req.path.len.value();
        constexpr i64 kPathLimit = sizeof(conn.req_path) - 1;
        if (copy_len > kPathLimit) copy_len = kPathLimit;
        for (::safecpp::range_int<0> i; i < copy_len; ++i)
            conn.req_path[i.index()] = req.path.ptr[i.index()];
        conn.req_path[copy_len] = '\0';
        // The canonical path is a view into the full parser-input path. The
        // copied path may be shorter, so prove the original relationship and
        // clamp both offset and length to the bytes actually copied.
        if (req.path_canon.ptr != nullptr) {
            u64 raw_offset = 0;
            range_int<0, kI64ExclusiveEnd> offset;
            if (!byte_span_offset_within(req.path.ptr,
                                         req.path.len.to_u64(),
                                         req.path_canon.ptr,
                                         req.path_canon.len.to_u64(),
                                         &raw_offset) ||
                !offset.try_set(raw_offset)) {
                conn.req_path_canon = {nullptr, 0};
            } else {
                i64 canon_off = offset.value();
                i64 canon_len = req.path_canon.len.value();
                if (canon_off >= copy_len) {
                    canon_off = copy_len;
                    canon_len = 0;
                } else {
                    const auto available =
                        (range_int{copy_len}.max(range_constant<0>()) - offset).value();
                    if (canon_len > available) canon_len = available;
                }
                conn.req_path_canon = Str{conn.req_path + canon_off, canon_len};
            }
        } else {
            conn.req_path_canon = {nullptr, 0};
        }
        const auto length = range_int{kLen};
        const auto header_end = range_int{parser.header_end};
        constexpr auto one = range_constant<1>();
        constexpr auto zero = range_constant<0>();
        const auto body_in_buffer = (length - header_end).max(zero);
        u32 chunk_consumed = 0;
        if (req.chunked) {
            conn.req_body_mode = BodyMode::Chunked;
            conn.req_body_remaining = 0;
            conn.req_chunk_parser.reset();
            range_int<0, UINT32_MAX> header_slot;
            if (header_slot.try_set_at_most(header_end, length - one)) {
                const u8* body_start = data + header_slot.index();
                range_int<0, __int128_t{UINT32_MAX} + 1> pos;
                range_int<0, UINT32_MAX> body_slot;
                while (body_slot.try_set_at_most(pos, body_in_buffer - one)) {
                    i64 consumed = 0, out_start = 0, out_len = 0;
                    const auto remaining = (body_in_buffer - body_slot).max(zero);
                    const ChunkStatus kChunkStatus =
                        conn.req_chunk_parser.feed(body_start + body_slot.index(),
                                                   remaining.value(),
                                                   &consumed,
                                                   &out_start,
                                                   &out_len);
                    range_int<0, __int128_t{UINT32_MAX} + 1> consumed_bytes;
                    if (!consumed_bytes.try_set(consumed) ||
                        !pos.try_set_at_most(body_slot + consumed_bytes, body_in_buffer)) {
                        conn.req_malformed = true;
                        break;
                    }

                    if (kChunkStatus == ChunkStatus::Data) {
                        range_int<0, __int128_t{UINT32_MAX} + 1> previous, chunk, total;
                        if (!previous.try_set(conn.req_chunk_decoded_bytes) ||
                            !chunk.try_set(out_len) || !total.try_set((previous + chunk).value())) {
                            conn.req_malformed = true;
                            break;
                        }
                        conn.req_chunk_decoded_bytes = total.value();
                    }
                    if (kChunkStatus == ChunkStatus::Done || kChunkStatus == ChunkStatus::NeedMore)
                        break;
                    if (kChunkStatus == ChunkStatus::Error) {
                        conn.req_malformed = true;
                        break;
                    }
                }
                chunk_consumed = pos.to<decltype(chunk_consumed)>();
            }
            if (conn.req_malformed) {
                conn.req_initial_send_len = 0;
            } else {
                conn.req_initial_send_len =
                    (range_int{parser.header_end} + range_int{chunk_consumed}).value();
            }
        } else if (req.has_content_length && req.content_length > 0) {
            conn.req_body_mode = BodyMode::ContentLength;
            conn.req_content_length = req.content_length;
            const auto declared = range_int{req.content_length}.max(zero);
            conn.req_body_remaining = (declared - body_in_buffer).max(zero).value();
        }
        if (conn.req_body_mode == BodyMode::None) {
            conn.req_initial_send_len = parser.header_end;
        } else if (conn.req_body_mode == BodyMode::ContentLength) {
            const auto kBodyInBuf = (range_int{kLen} - range_int{parser.header_end})
                                        .max(range_constant<0>())
                                        .to<decltype(conn.recv_buf.len())>();
            const u32 kBodyInInitial = range_int{conn.req_content_length}
                                           .max(range_int{u32{0}})
                                           .min(range_int{kBodyInBuf})
                                           .to<u32>();
            conn.req_initial_send_len =
                (range_int{parser.header_end} + range_int{kBodyInInitial}).value();
        }
        if (conn.req_initial_send_len > 0) {
            conn.downstream_req_size = conn.req_initial_send_len;
            conn.req_size = conn.req_initial_send_len;
        }
        conn.req_strict_h1_complete =
            (req.version == HttpVersion::Http10 || req.version == HttpVersion::Http11) &&
            conn.req_header_end != 0;
        // The strict parser intentionally accepts fragment spelling as part of
        // its historical origin-form-like target contract.  Capture it exactly
        // here; consumers that disallow fragments continue to gate on
        // req_target_has_fragment before using this witness.
        if (conn.req_strict_h1_complete && !conn.req_malformed && raw_target_offset != 0 &&
            raw_target_length != 0) {
            conn.req_raw_target_episode = conn.req_metadata_episode;
            conn.req_raw_target_offset = raw_target_offset;
            conn.req_raw_target_length = raw_target_length;
        }
        return;
    }

    LogMethodLength method_len;
    const auto kLength = range_int{kLen};
    const auto kLast = kLength - range_constant<1>();
    conn.req_method = parse_log_method_fallback(data, kLength.value(), &method_len);
    const auto kPathStart = method_len + range_constant<1>();
    if (method_len.value() == 0 || kPathStart.value() >= kLength.value() ||
        data[method_len.index()] != ' ')
        return;

    RequestMetadataIndex path_end = kPathStart;
    RequestMetadataByteIndex path_byte;
    while (path_byte.try_set_at_most(path_end, kLast)) {
        const u8 byte = data[path_byte.index()];
        if (byte == ' ' || byte == '\r' || byte == '\n') break;
        path_end = path_byte + range_constant<1>();
    }

    if (path_end == kPathStart.value() || data[kPathStart.index()] != '/') {
        // Recognized method + space + something, but the something isn't
        // origin-form (asterisk-form "*", authority-form "host:port",
        // empty path, etc.). Clear the default canon-of-"/" view so the
        // dispatch fast path returns nullptr — non-origin-form targets
        // must not fall into a "/" catchall via the fast path. We
        // intentionally do NOT clear in the earlier method_len==0 case:
        // pure-junk requests with no recognizable structure default to
        // routing the configured "/" route (matches pre-round-7 fail-
        // open behavior; covered by test_traffic_replay's
        // malformed_request_hits_catchall).
        conn.req_path_canon = {nullptr, 0};
        return;
    }

    const auto kPathLength = path_end - kPathStart;
    const auto kCopyLength =
        kPathLength.max(range_constant<0>()).min(range_constant<sizeof(conn.req_path) - 1>());
    __builtin_memmove(conn.req_path, data + kPathStart.index(), kCopyLength.to_u64());
    conn.req_path[kCopyLength.index()] = '\0';
    // The strict parser failed (no path_canon emitted), but we recovered
    // a valid origin-form request-target. Synthesize a canonical view
    // over conn.req_path[] so the dispatch hot path can route this
    // request — matches the pre-round-7 behavior where the dispatch
    // site canonicalized conn.req_path on the fly.
    conn.req_path_canon = canonicalize_request(Str{conn.req_path, kCopyLength});
}

[[nodiscard]] i64 pipeline_leftover(const Connection& conn) {
    const auto length = range_int{conn.recv_buf.len()};
    const auto offset = range_int{conn.req_initial_send_len}.max(range_constant<0>());
    range_int<0, UINT32_MAX> request_end;
    if (offset == 0 || !request_end.try_set_at_most(offset, length - range_constant<1>())) return 0;
    return (length - request_end).value();
}

PipelineTransitionResult pipeline_transition_status(const Connection& conn) {
    if (conn.pipeline_depth >= Connection::kMaxPipelineDepth)
        return PipelineTransitionResult::LimitExceeded;
    return PipelineTransitionResult::Advanced;
}

PipelineTransitionResult pipeline_advance(Connection& conn) {
    const PipelineTransitionResult kTransition = pipeline_transition_status(conn);
    if (kTransition != PipelineTransitionResult::Advanced) return kTransition;
    const auto depth = range_int{conn.pipeline_depth}.min(
        range_constant<__int128_t{Connection::kMaxPipelineDepth} - 1>());
    conn.pipeline_depth = (depth + range_constant<1>()).template to<u16>();
    return PipelineTransitionResult::Advanced;
}

PipelineTransitionResult pipeline_shift(Connection& conn) {
    const i64 kLeftover = pipeline_leftover(conn);
    range_int<1> leftover;
    if (!leftover.try_set(kLeftover)) return PipelineTransitionResult::NoSuccessor;
    const PipelineTransitionResult kStatus = pipeline_transition_status(conn);
    if (kStatus != PipelineTransitionResult::Advanced) return kStatus;
    const PipelineTransitionResult kTransition = pipeline_advance(conn);
    if (kTransition != PipelineTransitionResult::Advanced) return kTransition;
    const auto start = range_int{conn.req_initial_send_len}
                           .max(range_constant<1>())
                           .min(range_constant<UINT32_MAX - 1>());
    const u8* src = conn.recv_buf.data() + start.index();
    conn.reset_request_receive_buffer();
    u8* dst = conn.recv_buf.write_ptr();
    __builtin_memmove(dst, src, leftover.to_u64());
    conn.recv_buf.commit(leftover.value());
    return PipelineTransitionResult::Advanced;
}

bool pipeline_stash(Connection& conn) {
    const i64 kLeftover = pipeline_leftover(conn);
    if (kLeftover == 0) {
        conn.pipeline_stash_len = 0;
        return true;
    }
    const u32 kStashOff = conn.retry_req_send_len;
    if (kStashOff == 0) conn.send_buf.reset();
    if (kLeftover > range_int{conn.send_buf.write_avail()}.value() ||
        !range_int{kLeftover}.to(&conn.pipeline_stash_len)) {
        conn.pipeline_stash_len = 0;
        return false;
    }
    const auto start = range_int{conn.req_initial_send_len}
                           .max(range_constant<1>())
                           .min(range_constant<UINT32_MAX - 1>());
    const u8* src = conn.recv_buf.data() + start.index();
    conn.send_buf.append_up_to_capacity(src, kLeftover);
    return true;
}

PipelineTransitionResult pipeline_recover(Connection& conn, bool count_transition) {
    range_int<1, __int128_t{UINT16_MAX} + 1> stashed;
    if (!stashed.try_set(conn.pipeline_stash_len)) return PipelineTransitionResult::NoSuccessor;
    if (count_transition) {
        const PipelineTransitionResult kStatus = pipeline_transition_status(conn);
        if (kStatus != PipelineTransitionResult::Advanced) return kStatus;
    }
    const u8* stash = conn.send_buf.data();
    range_int<0, UINT32_MAX> stash_start;
    if (!stash_start.try_set_at_most(range_int{conn.retry_req_send_len},
                                     range_int{conn.send_buf.len()} - stashed))
        return PipelineTransitionResult::LimitExceeded;
    const u8* src = stash + stash_start.index();
    const auto capacity = range_int{conn.recv_buf.capacity_u32()};
    range_int<0, UINT32_MAX> existing;
    if (!existing.try_set_at_most(range_int{conn.recv_buf.len()}, capacity - stashed))
        return PipelineTransitionResult::LimitExceeded;
    const auto total = existing + stashed;
    if (count_transition) {
        const PipelineTransitionResult kTransition = pipeline_advance(conn);
        if (kTransition != PipelineTransitionResult::Advanced) return kTransition;
    }
    conn.pipeline_stash_len = 0;
    conn.retry_req_send_len = 0;
    if (existing == 0) {
        // HTTP/1 pipeline path (and the common WS case): recv_buf is empty, just
        // restore the stash.
        conn.reset_request_receive_buffer();
        u8* dst = conn.recv_buf.write_ptr();
        __builtin_memmove(dst, src, stashed.to_u64());
        conn.recv_buf.commit(stashed.value());
    } else {
        // Bytes already read into recv_buf (client frames that raced in before
        // tunnel install while an io_uring multishot recv stayed armed) came
        // AFTER the stash, so they must follow it — not be dropped. Shift them up
        // by the stash length and prepend the stash. base == recv_buf.data().
        u8* base = conn.recv_buf.write_ptr() - existing.index();
        conn.clear_raw_request_target_witness();
        __builtin_memmove(base + stashed.index(), base, existing.to_u64());
        __builtin_memmove(base, src, stashed.to_u64());
        conn.recv_buf.set_len(total.value());
    }
    conn.send_buf.reset();
    return PipelineTransitionResult::Advanced;
}

extern const char kResponse200[] =
    "HTTP/1.1 200 OK\r\n"
    "Content-Length: 2\r\n"
    "Connection: keep-alive\r\n"
    "\r\n"
    "OK";

extern const char kResponse200Close[] =
    "HTTP/1.1 200 OK\r\n"
    "Content-Length: 2\r\n"
    "Connection: close\r\n"
    "\r\n"
    "OK";

static_assert(sizeof(kResponse200) - 1 == kResponse200Len, "kResponse200Len must match payload");
static_assert(sizeof(kResponse200Close) - 1 == kResponse200CloseLen,
              "kResponse200CloseLen must match payload");

void capture_stage_headers(Connection& conn, CaptureSlice* slice) {
    conn.capture_header_len = 0;
    if (!slice) return;
    const u8* data = conn.recv_buf.data();
    if (!data) return;
    u32 len = conn.req_header_end;
    if (len == 0) len = conn.recv_buf.len();
    if (len == 0) return;
    range_int<0, __int128_t{CaptureEntry::kMaxHeaderLen} + 1> copy_len;
    if (!copy_len.try_set(len)) copy_len = range_constant<CaptureEntry::kMaxHeaderLen>();
    __builtin_memcpy(slice->data, data, copy_len.to_u64());
    conn.capture_header_len = copy_len.to<u16>();
}

namespace {
struct ReasonPhrase {
    const char* text;
    range_int<0, 64> length;
    template <size_t N>
    constexpr ReasonPhrase(const char (&literal)[N])
        : text(literal), length(range_constant<N - 1>()) {
        static_assert(N > 0 && N <= 64);
    }
};
}  // namespace

[[nodiscard]] static ReasonPhrase status_reason_phrase(u16 code) {
    switch (code) {
        case 200:
            return "OK";
        case 201:
            return "Created";
        case 204:
            return "No Content";
        case 205:
            return "Reset Content";
        case 301:
            return "Moved Permanently";
        case 302:
            return "Found";
        case 304:
            return "Not Modified";
        case 400:
            return "Bad Request";
        case 401:
            return "Unauthorized";
        case 403:
            return "Forbidden";
        case 404:
            return "Not Found";
        case 405:
            return "Method Not Allowed";
        case 406:
            return "Not Acceptable";
        case 429:
            return "Too Many Requests";
        case 500:
            return "Internal Server Error";
        case 502:
            return "Bad Gateway";
        case 503:
            return "Service Unavailable";
        default:
            return "Unknown";
    }
}

[[nodiscard]] const char* status_reason(u16 code) {
    return status_reason_phrase(code).text;
}

// Envoy H1 profile: mirrors `CodeUtility::toString`
// (source/common/http/codes.cc, Envoy v1.39.1) exactly, including every
// numeric `Code` value Envoy's header (envoy/http/codes.h) names -- not just
// the small set the legacy `status_reason` table above covers for local
// responses. Deliberately a separate table (not a delegation to
// `status_reason`): the two tables serve different admission domains and
// must not be coupled.
//
// Codex round-11 (PR #698): the `header_order: .upstream` admission in
// `build_upstream_order_response_headers` accepts every status 200..599
// except the no-body codes 204/205/304. The original `canonical_status_reason`
// delegated to `status_reason`, whose table only names 14 codes and falls
// back to "Unknown" for everything else; this function used to detect that
// fallback by content and fail closed, so an admitted-but-unlisted status
// (e.g. 202, 206, 307, 308, 409, 422, 504) was silently rejected instead of
// forwarded. Envoy itself never rejects here: `CodeUtility::toString` falls
// through an unmatched `Code` to `return "Unknown";` and the caller still
// sends that phrase on the wire. This table now does the same for any code
// outside the named set -- it always succeeds (the only failure is a null
// `out`).
[[nodiscard]] static ReasonPhrase envoy_canonical_status_reason_table(u16 code) {
    switch (code) {
        // 1xx
        case 100:
            return "Continue";
        case 101:
            return "Switching Protocols";
        // 2xx
        case 200:
            return "OK";
        case 201:
            return "Created";
        case 202:
            return "Accepted";
        case 203:
            return "Non-Authoritative Information";
        case 204:
            return "No Content";
        case 205:
            return "Reset Content";
        case 206:
            return "Partial Content";
        case 207:
            return "Multi-Status";
        case 208:
            return "Already Reported";
        case 226:
            return "IM Used";
        // 3xx
        case 300:
            return "Multiple Choices";
        case 301:
            return "Moved Permanently";
        case 302:
            return "Found";
        case 303:
            return "See Other";
        case 304:
            return "Not Modified";
        case 305:
            return "Use Proxy";
        case 307:
            return "Temporary Redirect";
        case 308:
            return "Permanent Redirect";
        // 4xx
        case 400:
            return "Bad Request";
        case 401:
            return "Unauthorized";
        case 402:
            return "Payment Required";
        case 403:
            return "Forbidden";
        case 404:
            return "Not Found";
        case 405:
            return "Method Not Allowed";
        case 406:
            return "Not Acceptable";
        case 407:
            return "Proxy Authentication Required";
        case 408:
            return "Request Timeout";
        case 409:
            return "Conflict";
        case 410:
            return "Gone";
        case 411:
            return "Length Required";
        case 412:
            return "Precondition Failed";
        case 413:
            return "Payload Too Large";
        case 414:
            return "URI Too Long";
        case 415:
            return "Unsupported Media Type";
        case 416:
            return "Range Not Satisfiable";
        case 417:
            return "Expectation Failed";
        case 421:
            return "Misdirected Request";
        case 422:
            return "Unprocessable Entity";
        case 423:
            return "Locked";
        case 424:
            return "Failed Dependency";
        case 425:
            return "Too Early";
        case 426:
            return "Upgrade Required";
        case 428:
            return "Precondition Required";
        case 429:
            return "Too Many Requests";
        case 431:
            return "Request Header Fields Too Large";
        // 5xx
        case 500:
            return "Internal Server Error";
        case 501:
            return "Not Implemented";
        case 502:
            return "Bad Gateway";
        case 503:
            return "Service Unavailable";
        case 504:
            return "Gateway Timeout";
        case 505:
            return "HTTP Version Not Supported";
        case 506:
            return "Variant Also Negotiates";
        case 507:
            return "Insufficient Storage";
        case 508:
            return "Loop Detected";
        case 510:
            return "Not Extended";
        case 511:
            return "Network Authentication Required";
        case 599:
            return "Last Unassigned Server Error Code";
        default:
            return "Unknown";
    }
}

bool canonical_status_reason(u16 code, Str* out) {
    if (out == nullptr) return false;
    const auto reason = envoy_canonical_status_reason_table(code);
    *out = {reason.text, reason.length};
    return true;
}

// Shared writer: status line + Content-Length + Connection header,
// used by both the default (reason-phrase) body path and the custom
// body path. Leaves the builder positioned just past "\r\n" so the
// caller can write the body bytes (if any). Callers pre-compute the
// reason string so status_reason/strlen only runs once per response.
static void write_response_headers(Connection& conn,
                                   u16 code,
                                   const char* reason,
                                   i64 reason_len,
                                   i64 body_len,
                                   bool keep_alive,
                                   const char* content_type,
                                   i64 content_type_len,
                                   HttpVersion response_version) {
    conn.send_buf.reset();
    const char* version = response_version == HttpVersion::Http10 ? "HTTP/1.0 " : "HTTP/1.1 ";
    conn.send_buf.append_up_to_capacity(reinterpret_cast<const u8*>(version), 9);
    char code_buf[3];
    code_buf[0] = last_decimal_digit(range_int{code}.divided_by<100>().to_u64());
    code_buf[1] = last_decimal_digit(range_int{code}.divided_by<10>().to_u64());
    code_buf[2] = last_decimal_digit(range_int{code}.to_u64());
    conn.send_buf.append_up_to_capacity(reinterpret_cast<const u8*>(code_buf), 3);
    conn.send_buf.append_up_to_capacity(reinterpret_cast<const u8*>(" "), 1);
    conn.send_buf.append_up_to_capacity(reinterpret_cast<const u8*>(reason), reason_len);
    conn.send_buf.append_up_to_capacity(reinterpret_cast<const u8*>("\r\n"), 2);
    // Content-Length: decimal digits, always emitted (even for 0).
    conn.send_buf.append_up_to_capacity(reinterpret_cast<const u8*>("Content-Length: "), 16);
    const auto body = range_int{body_len}.max(range_constant<0>());
    if (body.value() >= 1000000000) {
        char d = last_decimal_digit(body.divided_by<1000000000>().to_u64());
        conn.send_buf.append_up_to_capacity(reinterpret_cast<const u8*>(&d), 1);
    }
    if (body.value() >= 100000000) {
        char d = last_decimal_digit(body.divided_by<100000000>().to_u64());
        conn.send_buf.append_up_to_capacity(reinterpret_cast<const u8*>(&d), 1);
    }
    if (body.value() >= 10000000) {
        char d = last_decimal_digit(body.divided_by<10000000>().to_u64());
        conn.send_buf.append_up_to_capacity(reinterpret_cast<const u8*>(&d), 1);
    }
    if (body.value() >= 1000000) {
        char d = last_decimal_digit(body.divided_by<1000000>().to_u64());
        conn.send_buf.append_up_to_capacity(reinterpret_cast<const u8*>(&d), 1);
    }
    if (body.value() >= 100000) {
        char d = last_decimal_digit(body.divided_by<100000>().to_u64());
        conn.send_buf.append_up_to_capacity(reinterpret_cast<const u8*>(&d), 1);
    }
    if (body.value() >= 10000) {
        char d = last_decimal_digit(body.divided_by<10000>().to_u64());
        conn.send_buf.append_up_to_capacity(reinterpret_cast<const u8*>(&d), 1);
    }
    if (body.value() >= 1000) {
        char d = last_decimal_digit(body.divided_by<1000>().to_u64());
        conn.send_buf.append_up_to_capacity(reinterpret_cast<const u8*>(&d), 1);
    }
    if (body.value() >= 100) {
        char d = last_decimal_digit(body.divided_by<100>().to_u64());
        conn.send_buf.append_up_to_capacity(reinterpret_cast<const u8*>(&d), 1);
    }
    if (body.value() >= 10) {
        char d = last_decimal_digit(body.divided_by<10>().to_u64());
        conn.send_buf.append_up_to_capacity(reinterpret_cast<const u8*>(&d), 1);
    }
    char d = last_decimal_digit(body.to_u64());
    conn.send_buf.append_up_to_capacity(reinterpret_cast<const u8*>(&d), 1);
    conn.send_buf.append_up_to_capacity(reinterpret_cast<const u8*>("\r\n"), 2);
    if (content_type_len > 0) {
        conn.send_buf.append_up_to_capacity(reinterpret_cast<const u8*>("Content-Type: "), 14);
        conn.send_buf.append_up_to_capacity(reinterpret_cast<const u8*>(content_type),
                                            content_type_len);
        conn.send_buf.append_up_to_capacity(reinterpret_cast<const u8*>("\r\n"), 2);
    }
    if (keep_alive)
        conn.send_buf.append_up_to_capacity(
            reinterpret_cast<const u8*>("Connection: keep-alive\r\n"), 24);
    else
        conn.send_buf.append_up_to_capacity(reinterpret_cast<const u8*>("Connection: close\r\n"),
                                            19);
    conn.send_buf.append_up_to_capacity(reinterpret_cast<const u8*>("\r\n"), 2);
}

void format_static_response(
    Connection& conn, u16 code, bool keep_alive, bool headers_only, HttpVersion response_version) {
    const auto phrase = status_reason_phrase(code);
    const char* reason = phrase.text;
    const auto reason_len = phrase.length.value();
    const bool kNoBody = (code < 200 || code == 204 || code == 205 || code == 304);
    const bool kSuppressBody = kNoBody || headers_only;
    // HEAD carries the representation length in Content-Length while emitting
    // no body bytes on the wire.
    const i64 kBodyLen = kNoBody ? 0 : reason_len;
    decltype(conn.send_buf.len()) header_body_len = 0;
    if (!range_int{kBodyLen}.to(&header_body_len)) header_body_len = 0;
    write_response_headers(
        conn, code, reason, reason_len, header_body_len, keep_alive, nullptr, 0, response_version);
    if (!kSuppressBody && kBodyLen > 0)
        conn.send_buf.append_up_to_capacity(reinterpret_cast<const u8*>(reason), kBodyLen);
}

void format_response_with_body(Connection& conn,
                               u16 code,
                               const char* body_data,
                               u32 body_len,
                               bool keep_alive,
                               bool headers_only,
                               HttpVersion response_version) {
    // 204 / 304 / 1xx carry no body per HTTP spec; fall back to the
    // default formatter for those codes even if a body was supplied.
    const bool kNoBody = (code < 200 || code == 204 || code == 205 || code == 304);
    if (kNoBody) {
        format_static_response(conn, code, keep_alive, headers_only, response_version);
        return;
    }
    const auto phrase = status_reason_phrase(code);
    const char* reason = phrase.text;
    const auto reason_len = phrase.length.value();
    static const char kDefaultContentType[] = "text/plain; charset=utf-8";
    write_response_headers(conn,
                           code,
                           reason,
                           reason_len,
                           body_len,
                           keep_alive,
                           kDefaultContentType,
                           sizeof(kDefaultContentType) - 1,
                           response_version);
    if (!headers_only && body_len > 0)
        conn.send_buf.append_up_to_capacity(reinterpret_cast<const u8*>(body_data), body_len);
}

// Case-insensitive compare against a string literal. Templated on the
// array size so the literal length is resolved at compile time — the
// per-header-pair loop in format_response_with_body_and_headers calls
// this on every entry, and we don't want a strlen-equivalent scan
// baked into that loop. `N` includes the trailing NUL, so we subtract
// one to get the byte length.
template <u32 N>
[[nodiscard]] static bool header_name_eq_literal_ci(const char* data,
                                                    i64 len,
                                                    const char (&literal)[N]) {
    return http_header_name_eq_ci(data, len, literal, N - 1);
}

// Write a decimal body_len (Content-Length) to the send_buf as ASCII
// digits, leading zeros suppressed. Emits at least one digit even for
// body_len == 0, so "Content-Length: 0\r\n" comes out whole. Mirrors
// the cascading-threshold pattern in write_response_headers so small
// body_len values (the common case) don't pay for ten divisions.
static void write_content_length_digits(Connection& conn, u32 body_len) {
    if (body_len >= 1000000000u) {
        char d = last_decimal_digit(divide_const<1000000000u>(body_len));
        conn.send_buf.append_up_to_capacity(reinterpret_cast<const u8*>(&d), 1);
    }
    if (body_len >= 100000000u) {
        char d = last_decimal_digit(divide_const<100000000u>(body_len));
        conn.send_buf.append_up_to_capacity(reinterpret_cast<const u8*>(&d), 1);
    }
    if (body_len >= 10000000u) {
        char d = last_decimal_digit(divide_const<10000000u>(body_len));
        conn.send_buf.append_up_to_capacity(reinterpret_cast<const u8*>(&d), 1);
    }
    if (body_len >= 1000000u) {
        char d = last_decimal_digit(divide_const<1000000u>(body_len));
        conn.send_buf.append_up_to_capacity(reinterpret_cast<const u8*>(&d), 1);
    }
    if (body_len >= 100000u) {
        char d = last_decimal_digit(divide_const<100000u>(body_len));
        conn.send_buf.append_up_to_capacity(reinterpret_cast<const u8*>(&d), 1);
    }
    if (body_len >= 10000u) {
        char d = last_decimal_digit(divide_const<10000u>(body_len));
        conn.send_buf.append_up_to_capacity(reinterpret_cast<const u8*>(&d), 1);
    }
    if (body_len >= 1000u) {
        char d = last_decimal_digit(divide_const<1000u>(body_len));
        conn.send_buf.append_up_to_capacity(reinterpret_cast<const u8*>(&d), 1);
    }
    if (body_len >= 100u) {
        char d = last_decimal_digit(divide_const<100u>(body_len));
        conn.send_buf.append_up_to_capacity(reinterpret_cast<const u8*>(&d), 1);
    }
    if (body_len >= 10u) {
        char d = last_decimal_digit(divide_const<10u>(body_len));
        conn.send_buf.append_up_to_capacity(reinterpret_cast<const u8*>(&d), 1);
    }
    char d = last_decimal_digit(body_len);
    conn.send_buf.append_up_to_capacity(reinterpret_cast<const u8*>(&d), 1);
}

// Count ASCII digits needed to represent `v` in base 10 (at least 1).
static u32 decimal_digit_count(u32 v) {
    range_int<0, UINT32_MAX + 1LL> value;
    if (!value.try_set(v)) RUT_TRAP("decimal digit count input exceeds range");
    range_int<1, 11> n = range_constant<1>();
    while (value >= 10u) {
        const auto quotient = value.divided_by<10>();
        if (!value.try_set(quotient.value())) RUT_TRAP("decimal digit count division failed");
        const auto next = n + range_constant<1>();
        if (!n.try_set(next.value())) RUT_TRAP("decimal digit count overflow");
    }
    return n.to<decltype(v)>();
}

bool format_response_with_body_and_headers(Connection& conn,
                                           u16 code,
                                           const char* body_data,
                                           u32 body_len,
                                           const ResponseHeaderKV* headers,
                                           u32 header_count,
                                           bool keep_alive,
                                           bool body_is_fallback_reason_phrase,
                                           bool suppress_default_content_type,
                                           bool headers_only,
                                           bool fallback_headers_only,
                                           HttpVersion response_version) {
    auto outbound_permit = OutboundH1HeaderLedger::try_admit_local_response(
        code, headers, range_int{header_count}.value());
    if (!outbound_permit) {
        conn.resp_status = 500;
        conn.keep_alive = false;
        format_static_response(
            conn, 500, /*keep_alive=*/false, fallback_headers_only, response_version);
        return false;
    }
    const i64 admitted_headers = admit_outbound_h1_headers(outbound_permit.transfer());
    if (admitted_headers != range_int{header_count}.value()) {
        conn.resp_status = 500;
        conn.keep_alive = false;
        format_static_response(
            conn, 500, /*keep_alive=*/false, fallback_headers_only, response_version);
        return false;
    }
    const bool kNoBody = (code < 200 || code == 204 || code == 205 || code == 304);
    const u32 body_len_emit = kNoBody ? 0 : body_len;
    const auto phrase = status_reason_phrase(code);
    const char* reason = phrase.text;
    const auto reason_len = phrase.length.value();

    // Scan user headers once: is there a user-supplied Content-Type?
    // (If so, skip the default "text/plain".) Content-Length is
    // always dropped — we recompute from body_len_emit to keep framing
    // honest regardless of what the user writes.
    bool user_has_content_type = false;
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < header_count; ++i) {
        if (header_name_eq_literal_ci(
                headers[i.index()].key_data, headers[i.index()].key_len, "Content-Type")) {
            user_has_content_type = true;
            break;
        }
    }
    // Skip the default Content-Type when the body is a system-
    // generated reason phrase (fallback path). The bytes aren't
    // user content — format_static_response would have emitted no
    // Content-Type at all here, so suppressing it keeps the fallback
    // wire shape consistent regardless of whether headers are present.
    const bool emit_default_content_type = !user_has_content_type &&
                                           !suppress_default_content_type && body_len_emit > 0 &&
                                           !body_is_fallback_reason_phrase;

    // Precompute the exact number of bytes we're about to write.
    // Buffer::write() silently truncates on capacity — if we ran past
    // the send_buf we'd ship a response with a Content-Length that
    // doesn't match the bytes actually on the wire, which hangs or
    // poisons clients. Instead, if the full response doesn't fit, we
    // fail closed: emit a 500 + Connection: close via the fallback
    // formatter. The cap is per-connection (send_buf is a 16KB
    // slice), so this only trips on pathological hand-built configs.
    constexpr u32 kStatusLineFixed = 15;      // 9 + 3 + 1 + 2 status-line bytes
    constexpr u32 kContentLengthPrefix = 16;  // "Content-Length: "
    constexpr u32 kDefaultContentTypeLine =
        sizeof("Content-Type: text/plain; charset=utf-8\r\n") - 1;
    constexpr u32 kConnKeepAliveLine = 24;  // "Connection: keep-alive\r\n"
    constexpr u32 kConnCloseLine = 19;      // "Connection: close\r\n"
    StrLength remaining;
    bool fits = remaining.try_set(conn.send_buf.capacity());
    auto reserve = [&](i64 bytes) {
        if (!fits) return;
        StrLength required;
        if (!required.try_set(bytes) || required > remaining.value()) {
            fits = false;
            return;
        }
        fits = remaining.try_set((remaining - required).value());
    };
    reserve(kStatusLineFixed);
    reserve(reason_len);
    reserve(kContentLengthPrefix);
    reserve(decimal_digit_count(body_len_emit));
    reserve(2);
    if (emit_default_content_type) reserve(kDefaultContentTypeLine);
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < header_count; ++i) {
        if (header_name_eq_literal_ci(
                headers[i.index()].key_data, headers[i.index()].key_len, "Content-Length")) {
            continue;
        }
        reserve(headers[i.index()].key_len);
        reserve(2);
        reserve(headers[i.index()].value_len);
        reserve(2);
    }
    reserve(keep_alive ? kConnKeepAliveLine : kConnCloseLine);
    reserve(2);  // blank line terminator
    if (!headers_only) reserve(body_len_emit);
    if (!fits) {
        // Fail closed: force connection close and emit a small 500.
        // format_static_response uses the reason-phrase body which is
        // guaranteed to fit. Update conn state too — resp_status and
        // keep_alive were set upstream assuming the happy path; if we
        // leave them, on_response_sent would reuse the socket despite
        // the wire saying "Connection: close" and metrics would log
        // the original status rather than the 500 we actually sent.
        conn.resp_status = 500;
        conn.keep_alive = false;
        format_static_response(
            conn, 500, /*keep_alive=*/false, fallback_headers_only, response_version);
        return false;
    }

    conn.send_buf.reset();
    // Status line: "HTTP/1.x <3-digit code> <reason>\r\n"
    const char* version = response_version == HttpVersion::Http10 ? "HTTP/1.0 " : "HTTP/1.1 ";
    conn.send_buf.append_up_to_capacity(reinterpret_cast<const u8*>(version), 9);
    char code_buf[3];
    code_buf[0] = last_decimal_digit(range_int{code}.divided_by<100>().to_u64());
    code_buf[1] = last_decimal_digit(range_int{code}.divided_by<10>().to_u64());
    code_buf[2] = last_decimal_digit(range_int{code}.to_u64());
    conn.send_buf.append_up_to_capacity(reinterpret_cast<const u8*>(code_buf), 3);
    conn.send_buf.append_up_to_capacity(reinterpret_cast<const u8*>(" "), 1);
    conn.send_buf.append_up_to_capacity(reinterpret_cast<const u8*>(reason), reason_len);
    conn.send_buf.append_up_to_capacity(reinterpret_cast<const u8*>("\r\n"), 2);
    // Content-Length (from body_len_emit, not the user's headers).
    conn.send_buf.append_up_to_capacity(reinterpret_cast<const u8*>("Content-Length: "), 16);
    write_content_length_digits(conn, body_len_emit);
    conn.send_buf.append_up_to_capacity(reinterpret_cast<const u8*>("\r\n"), 2);
    // Default Content-Type only if the user didn't supply one AND
    // we're actually going to send a body. No-body responses (1xx /
    // 204 / 304 and redirect-style header-only responses) shouldn't
    // advertise a Content-Type — matches format_static_response.
    if (emit_default_content_type) {
        static const char kDefaultContentType[] = "Content-Type: text/plain; charset=utf-8\r\n";
        conn.send_buf.append_up_to_capacity(reinterpret_cast<const u8*>(kDefaultContentType),
                                            sizeof(kDefaultContentType) - 1);
    }
    // User-supplied headers, skipping Content-Length.
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < header_count; ++i) {
        if (header_name_eq_literal_ci(
                headers[i.index()].key_data, headers[i.index()].key_len, "Content-Length")) {
            continue;
        }
        conn.send_buf.append_up_to_capacity(
            reinterpret_cast<const u8*>(headers[i.index()].key_data), headers[i.index()].key_len);
        conn.send_buf.append_up_to_capacity(reinterpret_cast<const u8*>(": "), 2);
        conn.send_buf.append_up_to_capacity(
            reinterpret_cast<const u8*>(headers[i.index()].value_data),
            headers[i.index()].value_len);
        conn.send_buf.append_up_to_capacity(reinterpret_cast<const u8*>("\r\n"), 2);
    }
    // Connection + blank line.
    if (keep_alive)
        conn.send_buf.append_up_to_capacity(
            reinterpret_cast<const u8*>("Connection: keep-alive\r\n"), 24);
    else
        conn.send_buf.append_up_to_capacity(reinterpret_cast<const u8*>("Connection: close\r\n"),
                                            19);
    conn.send_buf.append_up_to_capacity(reinterpret_cast<const u8*>("\r\n"), 2);

    if (!headers_only && body_len_emit > 0) {
        conn.send_buf.append_up_to_capacity(reinterpret_cast<const u8*>(body_data), body_len_emit);
    }
    return true;
}

void prepare_early_response_state(Connection& conn) {
    const bool kHasRemainingBody =
        (conn.req_body_mode == BodyMode::ContentLength && conn.req_body_remaining > 0) ||
        (conn.req_body_mode == BodyMode::Chunked &&
         conn.req_chunk_parser.state != ChunkedParser::State::Complete);
    if (kHasRemainingBody) {
        conn.req_body_abandoned = true;
        conn.reset_request_receive_buffer();
        conn.keep_alive = false;
    } else {
        // A lossy downstream CQE may have appended a damaged successor after
        // this complete request. Preserve the response owner while discarding
        // that suffix; stashing it would expose truncated bytes to the parser.
        if (conn.req_body_lossy_successor)
            conn.recv_buf.reset();
        else if (!pipeline_stash(conn))
            conn.keep_alive = false;
        conn.reset_request_receive_buffer();
    }
    if (conn.upstream_start_us == 0) conn.upstream_start_us = monotonic_us();
}

u32 consume_upstream_sent(Connection& conn) {
    const i64 kSent = conn.upstream_send_len;
    const i64 kTotal = conn.upstream_recv_buf.len();
    conn.upstream_send_len = 0;
    if (kSent >= kTotal) {
        conn.upstream_recv_buf.reset();
        return 0;
    }
    range_int<0> remaining;
    i64 left = 0;
    if (!try_difference(kTotal, kSent, &left) || !remaining.try_set(left)) {
        conn.upstream_recv_buf.reset();
        return 0;
    }
    decltype(conn.upstream_recv_buf.len()) remaining_len = 0;
    if (!remaining.to(&remaining_len)) {
        conn.upstream_recv_buf.reset();
        return 0;
    }
    const u8* src = conn.upstream_recv_buf.data() + kSent;
    conn.upstream_recv_buf.reset();
    u8* dst = conn.upstream_recv_buf.write_ptr();
    __builtin_memmove(dst, src, remaining.to_u64());
    conn.upstream_recv_buf.commit(remaining.value());
    return remaining_len;
}

template void on_request_complete<NativeReactorEventLoop>(NativeReactorEventLoop*,
                                                          Connection&,
                                                          u16,
                                                          i64);
template void pipeline_dispatch<NativeReactorEventLoop>(NativeReactorEventLoop*,
                                                        Connection&,
                                                        RUT_CONSUME_PARAM KeepAlivePermit&&);
template void on_header_received<NativeReactorEventLoop>(void*, Connection&, IoEvent);
template void on_response_sent<NativeReactorEventLoop>(void*, Connection&, IoEvent);
template void on_jit_wait_send_sent<NativeReactorEventLoop>(void*, Connection&, IoEvent);
template void on_upstream_connected<NativeReactorEventLoop>(void*, Connection&, IoEvent);
template void on_upstream_request_sent<NativeReactorEventLoop>(void*, Connection&, IoEvent);
template void on_upstream_response<NativeReactorEventLoop>(void*, Connection&, IoEvent);
template void on_proxy_response_sent<NativeReactorEventLoop>(void*, Connection&, IoEvent);
template void continue_http1_request_boundary<NativeReactorEventLoop>(NativeReactorEventLoop*,
                                                                      Connection&);
template void on_response_header_sent<NativeReactorEventLoop>(void*, Connection&, IoEvent);
template void on_response_body_recvd<NativeReactorEventLoop>(void*, Connection&, IoEvent);
template void on_response_body_sent<NativeReactorEventLoop>(void*, Connection&, IoEvent);
template void handle_early_upstream_recv<NativeReactorEventLoop>(NativeReactorEventLoop*,
                                                                 Connection&,
                                                                 IoEvent,
                                                                 bool);
template void on_body_send_with_early_response<NativeReactorEventLoop>(void*, Connection&, IoEvent);
template void on_request_body_sent<NativeReactorEventLoop>(void*, Connection&, IoEvent);
template void on_early_upstream_recvd<NativeReactorEventLoop>(void*, Connection&, IoEvent);
template void on_early_upstream_recvd_send_inflight<NativeReactorEventLoop>(void*,
                                                                            Connection&,
                                                                            IoEvent);
template void on_request_body_recvd<NativeReactorEventLoop>(void*, Connection&, IoEvent);
template void on_jit_request_body_recvd<NativeReactorEventLoop>(void*, Connection&, IoEvent);
template void resume_jit_handler<NativeReactorEventLoop>(NativeReactorEventLoop*, Connection&);
template void respond_upstream_timeout<NativeReactorEventLoop>(NativeReactorEventLoop*,
                                                               Connection&);
template void expire_upstream_write_idle<NativeReactorEventLoop>(NativeReactorEventLoop*,
                                                                 Connection&);
template void h2_proxy_fail<NativeReactorEventLoop>(NativeReactorEventLoop*, Connection&, u16);
template void h2_proxy_timeout<NativeReactorEventLoop>(NativeReactorEventLoop*, Connection&);
template void grpc_tick<NativeReactorEventLoop>(NativeReactorEventLoop*, Connection&);
template void grpc_deadline_fired<NativeReactorEventLoop>(NativeReactorEventLoop*, Connection&);
template void throttle_resume<NativeReactorEventLoop>(NativeReactorEventLoop*, Connection&);
#if RUT_ENABLE_WEBSOCKET
template bool ws_handle_timer_tick<NativeReactorEventLoop>(NativeReactorEventLoop*, Connection&);
#endif
// Emit probe callbacks for the native reactor and io_uring loops.
template bool start_health_probe<NativeReactorEventLoop>(NativeReactorEventLoop*, u16, u32);
#ifdef __linux__
template bool start_health_probe<IoUringEventLoop>(IoUringEventLoop*, u16, u32);
template void record_probe_if_current<IoUringEventLoop>(IoUringEventLoop*,
                                                        Connection&,
                                                        ActiveProbeOutcome,
                                                        u64);
#endif

void release_health_probe_guard(Connection& conn) {
    if (conn.health_probe_guard_inherited ||
        (conn.is_health_probe && !conn.health_probe_guard_transferred))
        set_probe_in_flight(conn.upstream_idx, conn.upstream_backend_idx, false);
    conn.health_probe_guard_inherited = false;
    conn.is_health_probe = false;
}

// Out-of-line definition (declared in callbacks.h, documented in callbacks_impl.h)
// — odr-used from sweep_health_probes in multiple TUs, so a single strong symbol
// here avoids multiple-definition.
void reset_backend_health() {
    for (::safecpp::range_int<0, __int128_t{RouteConfig::kMaxUpstreams} + 1> u;
         u < RouteConfig::kMaxUpstreams;
         ++u)
        for (::safecpp::range_int<0, __int128_t{UpstreamTarget::kMaxBackends} + 1> b;
             b < UpstreamTarget::kMaxBackends;
             ++b) {
            BackendHealth* h = backend_health(u.to<::safecpp::u16>(), b.to<unsigned>());
            if (h != nullptr) *h = {};
        }
}

bool probe_backend_latched_down(u16 upstream_id, u32 backend_idx) {
    const BackendHealth* h = backend_health(upstream_id, backend_idx);
    return h && (h->active_down || h->passive_down);
}

bool probe_in_flight(u16 upstream_id, u32 backend_idx) {
    const bool* s = probe_in_flight_slot(upstream_id, backend_idx);
    return s != nullptr && *s;
}

// The probe teardown / config-pin helpers are also odr-used directly from the
// epoll timer tick (stalled-probe reap), where only their callbacks.h
// declarations are visible — emit the epoll instantiations here.
template void free_probe_conn<NativeReactorEventLoop>(NativeReactorEventLoop*, Connection&);
template void record_probe_if_current<NativeReactorEventLoop>(NativeReactorEventLoop*,
                                                              Connection&,
                                                              ActiveProbeOutcome,
                                                              u64);

#ifdef __linux__
template bool h1_tls_idle_child_clean<IoUringEventLoop>(IoUringEventLoop*, Connection&, ConnHandle);
template void h1_tls_detach<IoUringEventLoop>(IoUringEventLoop*, Connection&);
template bool h1_tls_dispatch_owner_event<IoUringEventLoop>(IoUringEventLoop*,
                                                            Connection&,
                                                            IoEvent);
template void on_request_complete<IoUringEventLoop>(IoUringEventLoop*, Connection&, u16, i64);
template void pipeline_dispatch<IoUringEventLoop>(IoUringEventLoop*,
                                                  Connection&,
                                                  RUT_CONSUME_PARAM KeepAlivePermit&&);
template void on_header_received<IoUringEventLoop>(void*, Connection&, IoEvent);
template void on_response_sent<IoUringEventLoop>(void*, Connection&, IoEvent);
template void on_jit_wait_send_sent<IoUringEventLoop>(void*, Connection&, IoEvent);
template void on_upstream_connected<IoUringEventLoop>(void*, Connection&, IoEvent);
template void on_upstream_request_sent<IoUringEventLoop>(void*, Connection&, IoEvent);
template void on_upstream_response<IoUringEventLoop>(void*, Connection&, IoEvent);
template void h2_on_upstream_response<IoUringEventLoop>(void*, Connection&, IoEvent);
template void on_proxy_response_sent<IoUringEventLoop>(void*, Connection&, IoEvent);
template void continue_http1_request_boundary<IoUringEventLoop>(IoUringEventLoop*, Connection&);
template void on_response_header_sent<IoUringEventLoop>(void*, Connection&, IoEvent);
template void on_complete_response_sent<IoUringEventLoop>(void*, Connection&, IoEvent);
template void on_response_body_recvd<IoUringEventLoop>(void*, Connection&, IoEvent);
template void on_response_body_sent<IoUringEventLoop>(void*, Connection&, IoEvent);
template void pump_response_read_deadline_body<IoUringEventLoop>(IoUringEventLoop*, Connection&);
template void handle_early_upstream_recv<IoUringEventLoop>(IoUringEventLoop*,
                                                           Connection&,
                                                           IoEvent,
                                                           bool);
template void on_body_send_with_early_response<IoUringEventLoop>(void*, Connection&, IoEvent);
template void on_request_body_sent<IoUringEventLoop>(void*, Connection&, IoEvent);
template void on_early_upstream_recvd<IoUringEventLoop>(void*, Connection&, IoEvent);
template void on_early_upstream_recvd_send_inflight<IoUringEventLoop>(void*, Connection&, IoEvent);
template void on_request_body_recvd<IoUringEventLoop>(void*, Connection&, IoEvent);
template void on_jit_request_body_recvd<IoUringEventLoop>(void*, Connection&, IoEvent);
template void resume_jit_handler<IoUringEventLoop>(IoUringEventLoop*, Connection&);
template void record_passive_timeout<IoUringEventLoop>(IoUringEventLoop*, Connection&);
template void respond_upstream_timeout<IoUringEventLoop>(IoUringEventLoop*, Connection&);
template void expire_upstream_write_idle<IoUringEventLoop>(IoUringEventLoop*, Connection&);
template void respond_request_body_overflow<IoUringEventLoop>(IoUringEventLoop*, Connection&);
template void h2_proxy_fail<IoUringEventLoop>(IoUringEventLoop*, Connection&, u16);
template void h2_proxy_timeout<IoUringEventLoop>(IoUringEventLoop*, Connection&);
template void grpc_tls_ready<IoUringEventLoop>(IoUringEventLoop*, Connection&);
template void grpc_tick<IoUringEventLoop>(IoUringEventLoop*, Connection&);
template void grpc_deadline_fired<IoUringEventLoop>(IoUringEventLoop*, Connection&);
template void throttle_resume<IoUringEventLoop>(IoUringEventLoop*, Connection&);
#if RUT_ENABLE_WEBSOCKET
template bool ws_handle_timer_tick<IoUringEventLoop>(IoUringEventLoop*, Connection&);
template bool ws_finish_tls_shutdown<IoUringEventLoop>(IoUringEventLoop*, Connection&);
#endif

#endif

}  // namespace rut
