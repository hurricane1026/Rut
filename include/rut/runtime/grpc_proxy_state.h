#pragma once

#include "rut/common/load_balance.h"
#include "rut/common/types.h"
#include "rut/runtime/access_log.h"
#include "rut/runtime/pool_handle.h"
#include "rut/runtime/slice_pool.h"
#include "rut/runtime/tls.h"

namespace rut {
struct WsH2Session;

// One RPC, allocated from the shard's existing bulk SlicePool. Payloads stay
// opaque (including compressed protobuf messages and binary metadata). Queue
// capacities match the advertised stream window; credit is returned on drain.
struct GrpcExchange {
    static constexpr i64 kWindow = 65535;
    static constexpr u32 kHeaders = 16384;
    static constexpr u32 kMaxResponseMutations = 16;
    using MutationByteCount = range_int<0, __int128_t{kHeaders} + 1>;
    struct ResponseMutation {
        MutationByteCount name_offset;
        MutationByteCount name_len;
        MutationByteCount value_offset;
        MutationByteCount value_len;
        u8 mode;
    };
    ConnHandle downstream;
    ConnHandle upstream;
    u32 downstream_stream;
    u32 upstream_stream;
    u64 started_us;
    u64 staged_response_bytes;
    AccessLogEntry log_entry;  // owned path/upstream; never borrow decoded HPACK storage
    u8 response_status;
    bool observed;
    bool grpc_web;
    bool grpc_json;
    bool web_default_content_type;
    bool web_response_headers_seen;
    i64 web_upload_len;
    i64 web_upload_offset;
    i64 web_result_len;
    i64 web_result_offset;
    bool websocket;  // opaque Extended CONNECT exchange, with HTTP (not gRPC) errors
    bool ws_accepted;
    SlicePool::BulkHandle handle;
    SliceSlot::Link<WsH2Session> ws_storage;
    [[nodiscard]] WsH2Session* ws() const RUT_LIFETIMEBOUND { return ws_storage.get(); }
    u32 ws_offers_len;
    u64 deadline_us;
    u64 request_bytes;
    i64 expected_request_bytes;
    bool has_request_length;
    bool request_end;
    bool request_headers_sent;
    bool request_end_sent;
    bool response_end;
    bool response_headers_sent;
    bool response_end_sent;
    u8 failure;
    u32* backend_active;
    bool slot_held;
    u16 upstream_id;
    i64 upload_len;
    i64 download_len;
    u64 response_bytes;
    i64 expected_response_bytes;
    i64 request_headers_len;
    u32 request_trailers_len;
    i64 response_headers_len;
    u32 response_trailers_len;
    bool has_response_length;
    MutationByteCount response_mutation_bytes;
    u8 response_mutation_count;
    bool response_mutation_overflow;
    ResponseMutation response_mutations[kMaxResponseMutations];
    u8 upload[kWindow];
    u8 download[kWindow];
    u8 request_headers[kHeaders];
    u8 request_trailers[kHeaders];
    u8 response_headers[kHeaders];
    u8 response_trailers[kHeaders];
    u8 response_mutation_storage[kHeaders];
    u8 ws_offers[kHeaders];

    void init() {
        downstream = upstream = ConnHandle::invalid();
        downstream_stream = upstream_stream = 0;
        started_us = staged_response_bytes = 0;
        log_entry = {};
        response_status = 2;
        observed = false;
        grpc_json = grpc_web = web_default_content_type = web_response_headers_seen = false;
        web_upload_len = web_upload_offset = web_result_len = web_result_offset = 0;
        websocket = false;
        ws_accepted = false;
        handle = {};
        ws_storage = {};
        ws_offers_len = 0;
        deadline_us = request_bytes = 0;
        expected_request_bytes = 0;
        has_request_length = request_end = request_headers_sent = request_end_sent = false;
        response_end = response_headers_sent = response_end_sent = false;
        failure = 0;
        backend_active = nullptr;
        slot_held = false;
        upstream_id = 0;
        upload_len = download_len = 0;
        response_bytes = 0;
        expected_response_bytes = 0;
        request_headers_len = request_trailers_len = 0;
        response_headers_len = response_trailers_len = 0;
        has_response_length = false;
        response_mutation_bytes = {};
        response_mutation_count = 0;
        response_mutation_overflow = false;
    }
};

[[nodiscard]] inline bool grpc_pop(u8* buf, i64* len, i64 n) {
    if (!len) return false;
    range_int<0, GrpcExchange::kWindow + 1> available;
    range_int<0> consumed;
    if (!available.try_set(*len) || !consumed.try_set(n) || consumed.value() > available.value())
        return false;
    const auto remaining = (available - consumed).max(range_constant<0>());
    if (remaining.value()) __builtin_memmove(buf, buf + consumed.index(), remaining.to_u64());
    *len = remaining.value();
    return true;
}

// The same bounded index belongs to downstream and upstream HTTP/2 sessions.
// Only upstream sessions join the shard-local pool; mappings keep stream IDs
// independent on the two hops, allowing multiple downstream clients to share it.
struct GrpcProxyState {
    static constexpr i64 kStreamSlots = 64;
    using Slot = range_int<0, kStreamSlots>;

    TlsClientContext client_tls;
    bool tls_verified;
    SlicePool::BulkHandle streams[kStreamSlots];
    ConnHandle pool_next;
    u32 active;

private:
    i64 cursor;

public:
    [[nodiscard]] bool read_cursor(Slot* out) const { return out && out->try_set(cursor); }
    void set_cursor(Slot value) { cursor = value.value(); }
    i64 control_len;
    u32 pending_cancel_count;
    // At most 64 header-sent streams can be awaiting cancellation.
    u32 pending_cancels[64];
    u64 connected_at_us;
    u64 idle_since_us;
    u64 timer_deadline_us;
    bool upstream;
    bool websocket_http1;  // one dedicated TCP/TLS upstream, using the same bounded mapping
    bool websocket_http1_downstream;  // one H1 upgraded client mapped to an H2 stream
    bool websocket_http1_eof;
    bool websocket_http1_headers;
    bool connecting;
    bool busy;
    bool preface_sent;
    bool session_failure_recorded;
    u8 control[4096];

    void init() {
        client_tls = {};
        tls_verified = false;
        for (auto& stream : streams) stream = {};
        pool_next = ConnHandle::invalid();
        active = pending_cancel_count = 0;
        control_len = 0;
        set_cursor(Slot{});
        connected_at_us = idle_since_us = timer_deadline_us = 0;
        upstream = connecting = busy = preface_sent = session_failure_recorded = false;
        websocket_http1 = websocket_http1_downstream = false;
        websocket_http1_eof = websocket_http1_headers = false;
    }
};
}  // namespace rut
