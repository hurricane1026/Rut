#include "rut/runtime/http2_conn.h"

#include "rut/common/buffer.h"
#include "rut/common/checked_index_range.h"
#include "rut/common/http_header_validation.h"
#include "rut/common/range_int.h"
#include "rut/common/route_host.h"
#include "rut/runtime/format_integer.h"
#include "rut/runtime/grpc_json.h"
#include "rut/runtime/grpc_web.h"
#include "rut/runtime/http_outbound_permit.h"
#include "rut/runtime/http_parser.h"
#include "rut/runtime/parse_integer.h"
#include "rut/runtime/route_canon.h"
#include "rut/runtime/slice_pool.h"
#include "safecpp/checked_index_range.h"
#include <utility>

#include <time.h>

namespace rut {

namespace {

[[nodiscard]] u32 read_u32(const u8* p) {
    return (range_int{p[0]}.scaled_by<(1u << 24u)>() + range_int{p[1]}.scaled_by<(1u << 16u)>() +
            range_int{p[2]}.scaled_by<(1u << 8u)>() + range_int{p[3]})
        .to<u32>();
}

constexpr auto kFrameHeader = range_int<kFrameHeaderSize, __int128_t{kFrameHeaderSize} + 1>{};
constexpr u32 kShortControlFrame = (kFrameHeader + range_int<4, 5>{}).to<u32>();
constexpr u32 kLongControlFrame = (kFrameHeader + range_int<8, 9>{}).to<u32>();
using ConnectionWindow = range_int<0, range_int{kMaxWindowSize}.template to<i64>() + 1>;
using StreamSlots = checked_index_range<Http2Conn::kMaxStreams>;
using DecodedHeaderSlots = checked_index_range<Http2Conn::kMaxHeadersPerReq>;

[[nodiscard]] bool connection_window_add(i64 current, i64 credit, i64* out) {
    ConnectionWindow window;
    ConnectionWindow increment;
    ConnectionWindow next;
    if (!window.try_set(current) || !increment.try_set(credit) ||
        !next.try_set((window + increment).value()))
        return false;
    *out = next.template to<i64>();
    return true;
}

template <i64 Limit>
[[nodiscard]] bool increment_bounded_counter(i64* counter) {
    range_int<0, Limit> bounded;
    if (!bounded.try_set(*counter)) return false;
    *counter = (bounded + range_constant<1>()).value();
    return true;
}

[[nodiscard]] i64 monotonic_control_sec() {
    struct timespec ts{};
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0 || ts.tv_sec < 0) return -1;
    range_int<0, kI64ExclusiveEnd> sec;
    return sec.try_set(ts.tv_sec) ? sec.value() : -1;
}

template <i64 Limit, i64 RefillPerSec>
void refill_token_bucket(i64* used, i64* last_refill_sec, i64 now_sec) {
    range_int<0, kI64ExclusiveEnd> now;
    if (!now.try_set(now_sec)) return;
    range_int<0, kI64ExclusiveEnd> last;
    if (!last.try_set(*last_refill_sec)) {
        *last_refill_sec = now.value();
        return;
    }
    if (now.value() <= last.value()) return;
    const auto elapsed = (now - last).max(range_constant<0>());
    *last_refill_sec = now.value();
    constexpr i64 kMaxElapsedToDrain = (Limit + RefillPerSec - 1) / RefillPerSec;
    if (elapsed.value() >= kMaxElapsedToDrain) {
        *used = 0;
        return;
    }
    range_int<0, kMaxElapsedToDrain> bounded_elapsed;
    if (!bounded_elapsed.try_set(elapsed.value())) {
        *used = 0;
        return;
    }
    const auto refill = bounded_elapsed.template scaled_by<RefillPerSec>();
    range_int<0, Limit + 1> current;
    if (!current.try_set(*used)) {
        *used = Limit;
        return;
    }
    *used = (current - refill).max(range_constant<0>()).value();
}

[[nodiscard]] bool resolve_cached_now_sec(i64* cached_now_sec) {
    if (!cached_now_sec) return false;
    if (*cached_now_sec < 0) *cached_now_sec = monotonic_control_sec();
    return *cached_now_sec >= 0;
}

[[nodiscard]] bool consume_inbound_control_frame(Http2Conn& c, i64* cached_now_sec) {
    if (resolve_cached_now_sec(cached_now_sec)) c.refill_inbound_control_budget(*cached_now_sec);
    return increment_bounded_counter<Http2Conn::kMaxInboundControlFrames>(
        &c.inbound_control_frames);
}

[[nodiscard]] bool consume_peer_rst_frame(Http2Conn& c, i64* cached_now_sec) {
    if (resolve_cached_now_sec(cached_now_sec)) c.refill_peer_rst_budget(*cached_now_sec);
    return increment_bounded_counter<Http2Conn::kMaxPeerRstStreams>(&c.peer_rst_count);
}

}  // namespace

void Http2Conn::refill_inbound_control_budget(i64 now_sec) {
    refill_token_bucket<kMaxInboundControlFrames, kInboundControlRefillPerSec>(
        &inbound_control_frames, &inbound_control_refill_sec, now_sec);
}

void Http2Conn::refill_peer_rst_budget(i64 now_sec) {
    refill_token_bucket<kMaxPeerRstStreams, kPeerRstRefillPerSec>(
        &peer_rst_count, &peer_rst_refill_sec, now_sec);
}

void Http2Conn::init() {
    grpc.init();
    on_trailers = nullptr;
    client = false;
    peer_settings_seen = false;
    peer_goaway = false;
    peer_last_stream = 0x7fffffffu;
    conn_recv_credit = 0;
    recv_credit_failed = false;
    hpack_dec.init(kDefaultHeaderTableSize);
    hpack_enc.init(kDefaultHeaderTableSize);
    our_settings.set_defaults();
    // Advertise our limits: bounded concurrent streams; keep the default window.
    our_settings.max_concurrent_streams = kMaxStreams;
    our_settings.has_max_concurrent_streams = true;
    peer_settings.set_defaults();
    conn_send_window = kDefaultInitialWindowSize;
    conn_recv_window = kDefaultInitialWindowSize;
    preface_seen = false;
    our_settings_sent = false;
    goaway_sent = false;
    last_stream_id = 0;
    cont_stream = 0;
    cont_end_stream = false;
    cont_discard = false;
    cont_refuse = false;
    cont_frame_count = 0;
    peer_rst_count = 0;
    peer_rst_refill_sec = -1;
    empty_data_frames = 0;
    inbound_control_frames = 0;
    inbound_control_refill_sec = -1;
    non_productive_frames = 0;
    hdr_block_len = 0;
    nstreams = 0;
    pending_stream = 0;
    pending_is_head = false;
    pending_body_start = 0;
    pending_synth_len = 0;
    pending_body_len = 0;
    pending_content_length = 0;
    pending_has_content_length = false;
    pending_buffer_body = false;
    pending_grpc_web = false;
    pending_grpc_json = false;
    pending_request_forwardable = false;
    pending_prepared_forward = false;
    pending_overflow = false;
    pending_route_config = PinnedConfigSlot::borrowed(nullptr);
    pending_route_ref = 0;
    pending_route_action = RouteAction::Static;
    pending_static_status = 200;
    pending_load_balance = {};
    pending_forward_upstream_id = 0;
    pending_jit_fn = nullptr;
    pending_route_param_count = 0;
    for (::safecpp::range_int<0, __int128_t{kMaxRouteParams} + 1> i; i < kMaxRouteParams; ++i) {
        pending_route_params[i.index()] = {};
    }
    pending_local_outcome = false;
    pending_local_status = 0;
    pending_local_body_idx = 0;
    pending_local_headers_idx = 0;
    pending_local_is_head = false;
    pending_local_cfg = PinnedConfigSlot::borrowed(nullptr);
    pending_local_mutation_count = 0;
    pending_local_mutation_overflow = false;
    pending_local_mutation_bytes = 0;
    async_stream = 0;
    async_headers_received_us = 0;
    async_is_head = false;
    async_proxy_response_seen = false;
    async_kind = H2AsyncKind::None;
    async_cfg = PinnedConfigSlot::borrowed(nullptr);
    async_synth_len = 0;
    async_synth_sent = 0;
    async_request_body_followed = false;
    async_request_body_buffered_for_forward = false;
    async_request_stream_open = false;
    async_request_forwardable = false;
    async_request_has_content_length = false;
    async_request_content_length = 0;
    async_timer_ms = 0;
    async_fn = nullptr;
    async_state = 0;
    async_load_balance = {};
    async_upstream_id = 0;
    pending_http_cache_ttl = pending_http_cache_route = 0;
    async_http_cache_ttl = async_http_cache_route = 0;
    async_resp_len = 0;
    outbound_stream = 0;
    outbound_config = PinnedConfigSlot::borrowed(nullptr);
    outbound_body_ref = 0;
    outbound_body_len = 0;
    outbound_body_offset = 0;
    outbound_final_staged = false;
    outbound_source = H2OutboundBodySource::None;
    queued_stream = 0;
    queued_config = PinnedConfigSlot::borrowed(nullptr);
    queued_body_ref = 0;
    queued_body_len = 0;
    queued_body_offset = 0;
    queued_final_staged = false;
    queued_source = H2OutboundBodySource::None;
    jit_outbound_slice = SliceSlot{nullptr, 0};
    jit_outbound_pool = nullptr;
    jit_queued_slice = SliceSlot{nullptr, 0};
    jit_queued_pool = nullptr;
    response_flush_pending = false;
}

void h2_clear_outbound(Http2Conn& h2) {
    if (!h2.jit_outbound_slice.empty() && h2.jit_outbound_pool != nullptr)
        h2.jit_outbound_slice.release(*h2.jit_outbound_pool);
    h2.jit_outbound_slice = SliceSlot{nullptr, 0};
    h2.jit_outbound_pool = nullptr;
    h2.outbound_stream = 0;
    h2.outbound_config = PinnedConfigSlot::borrowed(nullptr);
    h2.outbound_body_ref = 0;
    h2.outbound_body_len = 0;
    h2.outbound_body_offset = 0;
    h2.outbound_final_staged = false;
    h2.outbound_source = H2OutboundBodySource::None;

    if (!h2.jit_queued_slice.empty() && h2.jit_queued_pool != nullptr)
        h2.jit_queued_slice.release(*h2.jit_queued_pool);
    h2.jit_queued_slice = SliceSlot{nullptr, 0};
    h2.jit_queued_pool = nullptr;
    h2.queued_stream = 0;
    h2.queued_config = PinnedConfigSlot::borrowed(nullptr);
    h2.queued_body_ref = 0;
    h2.queued_body_len = 0;
    h2.queued_body_offset = 0;
    h2.queued_final_staged = false;
    h2.queued_source = H2OutboundBodySource::None;
}

[[nodiscard]] Http2Stream* Http2Conn::find_stream(Http2WireStreamId id) {
    StreamSlots slots;
    if (!StreamSlots::try_make(nstreams, &slots)) return nullptr;
    for (const auto slot : slots) {
        auto& stream = slot.at(streams);
        if (stream.id == id && stream.state != Http2StreamState::Closed) return &stream;
    }
    return nullptr;
}

namespace {

// Reuse a Closed slot or grow; returns null when the table is full of live
// streams (caller should RST_STREAM with REFUSED_STREAM).
[[nodiscard]] Http2Stream* alloc_stream(Http2Conn& c, Http2WireStreamId id) {
    i32 send_window;
    i32 recv_window;
    send_window = 0;
    recv_window = 0;
    if (!range_int(c.peer_settings.initial_window_size).to(&send_window) ||
        !range_int(c.our_settings.initial_window_size).to(&recv_window))
        return nullptr;
    StreamSlots slots;
    if (!StreamSlots::try_make(c.nstreams, &slots)) return nullptr;
    Http2Stream* s = nullptr;
    for (const auto slot : slots) {
        auto& stream = slot.at(c.streams);
        if (stream.state == Http2StreamState::Closed && stream.recv_unconsumed == 0) {
            s = &stream;
            break;
        }
    }
    if (!s) {
        StreamSlots::index_type slot;
        if (!slot.try_set(slots.size().value())) return nullptr;
        s = &slot.at(c.streams);
        c.nstreams = (slot + range_constant<1>()).to<decltype(c.nstreams)>();
    }
    *s = {};
    s->id = id;
    s->state = Http2StreamState::Open;
    s->send_window = send_window;
    s->recv_window = recv_window;
    return s;
}

}  // namespace

void Http2Conn::init_client() {
    init();
    client = true;
    preface_seen = true;
    our_settings_sent = true;
    our_settings.enable_push = 0;
}

[[nodiscard]] Http2Stream* Http2Conn::open_stream(Http2WireStreamId id) {
    if (!client || peer_goaway || id == 0 || (id & 1u) == 0 || id <= last_stream_id) return nullptr;
    Http2Stream* s = alloc_stream(*this, id);
    if (s) last_stream_id = id;
    return s;
}

[[nodiscard]] bool Http2Conn::consume_data(Http2WireStreamId stream_id, i64 len) {
    // A completed stream can still own delivered bytes awaiting downstream I/O.
    StreamSlots slots;
    if (!StreamSlots::try_make(nstreams, &slots)) return false;
    Http2Stream* s = nullptr;
    for (const auto slot : slots) {
        auto& stream = slot.at(streams);
        if (stream.id == stream_id) s = &stream;
    }
    if (!s || !s->manual_window) return false;
    range_int<0, __int128_t{UINT32_MAX} + 1> consumed;
    if (!consumed.try_set(len)) return false;
    u32 unconsumed;
    u32 stream_credit;
    u32 conn_credit;
    unconsumed = 0;
    stream_credit = 0;
    conn_credit = 0;
    if (!(range_int(s->recv_unconsumed) - consumed).to(&unconsumed) ||
        !(range_int(s->recv_credit) + consumed).to(&stream_credit) ||
        !(range_int(conn_recv_credit) + consumed).to(&conn_credit))
        return false;
    s->recv_unconsumed = unconsumed;
    s->recv_credit = stream_credit;
    conn_recv_credit = conn_credit;
    return true;
}

// --- Response serialization ---

namespace {
using HpackStringLength = range_int<0, UINT32_MAX + 1LL>;

using FramePayload = decltype(Http2FrameHeader::length);

// After the 7-bit prefix, a 32-bit length needs at most five base-128 octets.
[[nodiscard]] constexpr range_int<1, 7> hpack_string_length_octets(HpackStringLength value) {
    constexpr i64 kPrefix = 127;
    if (value < kPrefix) return range_constant<1>();
    if (value < kPrefix + (1u << 7u)) return range_constant<2>();
    if (value < kPrefix + (1u << 14u)) return range_constant<3>();
    if (value < kPrefix + (1u << 21u)) return range_constant<4>();
    if (value < kPrefix + (1u << 28u)) return range_constant<5>();
    return range_constant<6>();
}

[[nodiscard]] constexpr auto hpack_field_bound(HpackStringLength name, HpackStringLength value) {
    return range_constant<1>() + hpack_string_length_octets(name) + name +
           hpack_string_length_octets(value) + value;
}

template <typename Size>
[[nodiscard]] bool add_encoded(Size* used, i64 encoded) {
    Size count;
    return count.try_set(encoded) && used->try_set((*used + count).value());
}

[[nodiscard]] i64 http2_write_headers_admitted(u8* out,
                                               i64 out_cap,
                                               Http2WireStreamId stream_id,
                                               const hpack::Header* hs,
                                               i64 n,
                                               bool end_stream,
                                               RUT_CONSUME_PARAM OutboundH2HeaderPermit&& permit) {
    const i64 admitted = admit_outbound_h2_headers(permit.transfer());
    if (admitted != n || out_cap < range_constant<kFrameHeaderSize>().value() || n < 0) return 0;
    range_int<0, kI64ExclusiveEnd> header_count;
    if (!header_count.try_set(n)) return 0;
    FramePayload payload;
    range_int<0, INT64_MAX> i;
    while (i < header_count.value()) {
        // Prefix width follows the actual 32-bit lengths; check in i64 so huge
        // direct inputs are rejected before any pointer arithmetic.
        HpackStringLength name_len;
        HpackStringLength value_len;
        if (!name_len.try_set(hs[i.index()].name.len.value()) ||
            !value_len.try_set(hs[i.index()].value.len.value()))
            return 0;
        const auto worst = payload + hpack_field_bound(name_len, value_len);
        if (worst > kMaxAllowedFrameSize || kFrameHeader + worst > out_cap) return 0;
        range_int<0, kMaxAllowedFrameSize> start;
        if (!start.try_set(payload.value())) return 0;
        const auto offset = kFrameHeader + start;
        if (!add_encoded(&payload,
                         hpack::encode_header(
                             out + offset.index(), hs[i.index()].name, hs[i.index()].value)))
            return 0;
        const auto next_index = i + range_constant<1>();
        if (next_index.value() == n) break;
        if (!i.try_set(next_index.value())) return 0;
    }
    u8 flags = http2_flag::kEndHeaders;
    if (end_stream) flags |= http2_flag::kEndStream;
    Http2FrameHeader h;
    h.length = payload;
    h.type = std::to_underlying(Http2FrameType::Headers);
    h.flags = flags;
    h.stream_id = stream_id;
    if (write_frame_header(out, h) != kFrameHeaderSize) return 0;
    return (kFrameHeader + payload).value();
}
}  // namespace

[[nodiscard]] i64 http2_write_headers(u8* out,
                                      i64 out_cap,
                                      Http2WireStreamId stream_id,
                                      const hpack::Header* hs,
                                      i64 n,
                                      bool end_stream) {
    const auto frame_hdr = range_constant<kFrameHeaderSize>();
    if (out_cap < frame_hdr.value()) return 0;
    range_int<0, kI64ExclusiveEnd> cap;
    if (!cap.try_set(out_cap)) return 0;
    const auto avail = (cap - frame_hdr).max(range_constant<0>());
    const auto max_payload = avail.min(range_constant<kMaxAllowedFrameSize>());
    auto permit = OutboundH2HeaderLedger::try_admit_headers(
        hs, n, /*allow_request_te_trailers=*/true, max_payload.value());
    if (!permit) return 0;
    return http2_write_headers_admitted(
        out, out_cap, stream_id, hs, n, end_stream, permit.transfer());
}

[[nodiscard]] i64 http2_write_data(
    u8* out, i64 out_cap, Http2WireStreamId stream_id, const u8* data, i64 len, bool end_stream) {
    FramePayload payload;
    if (!payload.try_set(len) || (kFrameHeader + payload).value() > out_cap) return 0;
    Http2FrameHeader h;
    h.length = payload;
    h.type = std::to_underlying(Http2FrameType::Data);
    h.flags = end_stream ? http2_flag::kEndStream : 0;
    h.stream_id = stream_id;
    if (write_frame_header(out, h) != kFrameHeaderSize) return 0;
    u8* const body = out + kFrameHeader.index();
    for (FramePayload i; i < payload.value();) {
        range_int<0, kMaxAllowedFrameSize> slot;
        if (!slot.try_set(i.value())) return 0;
        body[slot.index()] = data[slot.index()];
        i = slot + range_constant<1>();
    }
    return (kFrameHeader + payload).value();
}

[[nodiscard]] static i64 http2_write_response_admitted(
    u8* out,
    i64 out_cap,
    hpack::Encoder& enc,
    Http2WireStreamId stream_id,
    u16 status,
    const hpack::Header* hdrs,
    i64 nhdrs,
    const u8* body,
    i64 body_len,
    bool headers_only,
    bool end_stream,
    i64 advertised_length,
    RUT_CONSUME_PARAM OutboundH2HeaderPermit&& permit) {
    const i64 admitted = admit_outbound_h2_headers(permit.transfer());
    range_int<0, UINT32_MAX + 1LL> header_count;
    if (admitted != nhdrs || !header_count.try_set(nhdrs)) return 0;
    // Encode the header block: :status, caller headers, then content-length when
    // there's a body. Sized for the bounded route-config header set + slack.
    u8 hblock[8192];
    // A pending dynamic table size update (from a peer SETTINGS_HEADER_TABLE_SIZE
    // change) MUST lead the header block, before any field (RFC 7541 §4.2).
    using BlockBytes = range_int<0, sizeof(hblock) + 1>;
    constexpr i64 kCapacity = sizeof(hblock);
    // At most two six-octet size updates precede the status field.
    constexpr i64 kMaxPending = 12;
    range_int<0, kMaxPending + 1> pending;
    if (!pending.try_set(enc.emit_pending_size_update(hblock))) return 0;
    BlockBytes hb = pending;
    char sbuf[3];
    sbuf[0] = last_decimal_digit(divide_const<100>(status));
    sbuf[1] = last_decimal_digit(divide_const<10>(status));
    sbuf[2] = last_decimal_digit(status);
    static_assert(kMaxPending +
                      hpack_field_bound(range_constant<7>(), range_constant<3>()).value() <=
                  kCapacity);
    if (!add_encoded(&hb, enc.encode(hblock + pending.index(), Str{":status", 7}, Str{sbuf, 3})))
        return 0;
    // Reserve a complete content-length field before admitting caller headers.
    // Bound each literal before encoding, even when indexing would save space.
    if (body_len < 0) return 0;
    const bool no_cl_status = (status < 200 || status == 204);
    const bool has_content_length =
        !no_cl_status && (body_len > 0 || (headers_only && advertised_length >= 0));
    const i64 cl_value = headers_only && advertised_length >= 0 ? advertised_length : body_len;
    constexpr auto kMaxCl = hpack_field_bound(range_constant<14>(), range_constant<19>());
    BlockBytes reserve;
    if (has_content_length) reserve = range_constant<kMaxCl.value()>();
    range_int<0, UINT32_MAX> header_index;
    while (header_index < header_count.value()) {
        const auto& field = hdrs[header_index.index()];
        HpackStringLength name_len;
        HpackStringLength value_len;
        if (!name_len.try_set(field.name.len.value()) ||
            !value_len.try_set(field.value.len.value()))
            return 0;
        range_int<0, kCapacity> slot;
        const auto room =
            range_constant<kCapacity>() - hpack_field_bound(name_len, value_len) - reserve;
        if (!slot.try_set_at_most(hb, room)) return 0;
        // HTTP/2 header names MUST be lowercase (RFC 7540 §8.1.2); the route
        // config (or a proxied upstream) may hold mixed case (HTTP/1 tolerates it).
        // Lowercase into a small buffer before encoding.
        u8 lname[256];
        Str name = field.name;
        range_int<0, sizeof(lname) + 1> short_length;
        if (short_length.try_set(name_len.value())) {
            if (short_length > 0) {
                const auto last = short_length.max(range_constant<1>()) - range_constant<1>();
                range_int<0, sizeof(lname)> name_index;
                do {
                    const u8 ch = byte_value(name.ptr[name_index.index()]);
                    if (ch >= 'A' && ch <= 'Z') {
                        name_index.at(lname) = bounded_remainder<256>(ch | 0x20u).to<u8>();
                    } else {
                        name_index.at(lname) = ch;
                    }
                } while (name_index.try_set_at_most(name_index + range_constant<1>(), last));
            }
            name = Str{reinterpret_cast<const char*>(lname), short_length};
        } else {
            // Too long to lowercase in our buffer. Forwarding it verbatim would emit
            // an uppercase (invalid) HTTP/2 name, so reject the response (→ 502)
            // unless it's already all-lowercase. A >256-byte field name is
            // pathological regardless.
            range_int<0, UINT32_MAX> name_index;
            while (name_index < name.len.value()) {
                const char kC = name.ptr[name_index.index()];
                if (kC >= 'A' && kC <= 'Z') return 0;
                const auto next_name_index = name_index + range_constant<1>();
                if (next_name_index.value() == name.len.value()) break;
                if (!name_index.try_set(next_name_index.value())) return 0;
            }
        }
        if (!add_encoded(&hb, enc.encode(hblock + slot.index(), name, field.value))) return 0;
        if (!header_index.try_set((header_index + range_constant<1>()).value())) break;
    }
    if (has_content_length) {
        char clbuf[kFormatIntegerBufferSize];
        const Str decimal = format_integer(cl_value, clbuf);
        range_int<0, kCapacity> slot;
        if (decimal.empty() || !slot.try_set_at_most(hb, range_constant<kCapacity>() - kMaxCl) ||
            !add_encoded(&hb,
                         enc.encode(hblock + slot.index(), lit_str("content-length"), decimal)))
            return 0;
    }

    const bool kEndOnHeaders = headers_only ? end_stream : (body_len == 0);
    const auto headers_size = kFrameHeader + hb;
    if (headers_size > out_cap) return 0;
    FramePayload payload;
    if (!headers_only && body_len > 0 &&
        (!payload.try_set(body_len) || headers_size + kFrameHeader + payload > out_cap))
        return 0;

    Http2FrameHeader h;
    h.length = hb;
    h.type = std::to_underlying(Http2FrameType::Headers);
    h.flags = http2_flag::kEndHeaders;
    if (kEndOnHeaders) h.flags |= http2_flag::kEndStream;
    h.stream_id = stream_id;
    if (write_frame_header(out, h) != kFrameHeaderSize) return 0;
    u8* const block = out + kFrameHeader.index();
    __builtin_memcpy(block, hblock, hb.to_u64());
    if (headers_only || body_len == 0) return headers_size.value();
    const auto data_size = kFrameHeader + payload;
    if (!http2_write_data(
            out + headers_size.index(), data_size.value(), stream_id, body, payload.value(), true))
        return 0;
    return (headers_size + data_size).value();
}

[[nodiscard]] static i64 http2_write_response_impl(u8* out,
                                                   i64 out_cap,
                                                   hpack::Encoder& enc,
                                                   Http2WireStreamId stream_id,
                                                   u16 status,
                                                   const hpack::Header* hdrs,
                                                   i64 nhdrs,
                                                   const u8* body,
                                                   i64 body_len,
                                                   bool headers_only,
                                                   bool end_stream,
                                                   i64 advertised_length = -1) {
    auto permit = OutboundH2HeaderLedger::try_admit_response(
        status, hdrs, nhdrs, body_len, headers_only, advertised_length);
    if (!permit) return 0;
    return http2_write_response_admitted(out,
                                         out_cap,
                                         enc,
                                         stream_id,
                                         status,
                                         hdrs,
                                         nhdrs,
                                         body,
                                         body_len,
                                         headers_only,
                                         end_stream,
                                         advertised_length,
                                         permit.transfer());
}

[[nodiscard]] i64 http2_write_response_headers(u8* out,
                                               i64 out_cap,
                                               hpack::Encoder& enc,
                                               Http2WireStreamId stream_id,
                                               u16 status,
                                               const hpack::Header* hdrs,
                                               i64 nhdrs,
                                               i64 body_len,
                                               bool end_stream) {
    if (body_len < 0 || (body_len != 0 && end_stream)) return 0;
    auto staged = enc;
    const i64 n = http2_write_response_impl(
        out, out_cap, staged, stream_id, status, hdrs, nhdrs, nullptr, body_len, true, end_stream);
    if (n != 0) enc = staged;
    return n;
}

[[nodiscard]] i64 http2_write_head_response_headers(u8* out,
                                                    i64 out_cap,
                                                    hpack::Encoder& enc,
                                                    Http2WireStreamId stream_id,
                                                    u16 status,
                                                    const hpack::Header* hdrs,
                                                    i64 nhdrs,
                                                    i64 representation_length) {
    if (representation_length < 0) return 0;
    auto staged = enc;
    const i64 n = http2_write_response_impl(out,
                                            out_cap,
                                            staged,
                                            stream_id,
                                            status,
                                            hdrs,
                                            nhdrs,
                                            nullptr,
                                            0,
                                            true,
                                            true,
                                            representation_length);
    if (n != 0) enc = staged;
    return n;
}

[[nodiscard]] i64 http2_write_response(u8* out,
                                       i64 out_cap,
                                       hpack::Encoder& enc,
                                       Http2WireStreamId stream_id,
                                       u16 status,
                                       const hpack::Header* hdrs,
                                       i64 nhdrs,
                                       const u8* body,
                                       i64 body_len) {
    if (body_len < 0 || body_len > range_constant<kMaxAllowedFrameSize>().value()) return 0;
    auto staged = enc;
    const i64 n = http2_write_response_impl(
        out, out_cap, staged, stream_id, status, hdrs, nhdrs, body, body_len, false, false);
    if (n != 0) enc = staged;
    return n;
}

namespace {

using RequestInputSlots = checked_index_range<INT64_MAX>;

template <size_t N>
[[nodiscard]] bool h2_str_eq(Str a, const char (&b)[N]) {
    return a.eq(lit_str(b));
}

[[nodiscard]] HttpMethod h2_method_from_str(Str m) {
    if (h2_str_eq(m, "GET")) return HttpMethod::GET;
    if (h2_str_eq(m, "POST")) return HttpMethod::POST;
    if (h2_str_eq(m, "PUT")) return HttpMethod::PUT;
    if (h2_str_eq(m, "DELETE")) return HttpMethod::DELETE;
    if (h2_str_eq(m, "PATCH")) return HttpMethod::PATCH;
    if (h2_str_eq(m, "HEAD")) return HttpMethod::HEAD;
    if (h2_str_eq(m, "OPTIONS")) return HttpMethod::OPTIONS;
    if (h2_str_eq(m, "CONNECT")) return HttpMethod::CONNECT;
    if (h2_str_eq(m, "TRACE")) return HttpMethod::TRACE;
    return HttpMethod::Unknown;
}

// Canonicalize an origin-form request path identically to the HTTP/1 parser:
// strip all leading '/' and trailing '/' runs, exclude query (?) and fragment
// (#). Non-origin-form targets (such as OPTIONS "*") produce {nullptr, 0} so
// RouteConfig::match_canonical treats H1 and H2 identically.
[[nodiscard]] Str h2_canon_path(Str path) {
    RequestInputSlots bytes;
    if (!path.ptr || path.len == 0 || path.ptr[0] != '/' ||
        !RequestInputSlots::try_make(path.len.value(), &bytes))
        return {};
    StrLength stop;
    for (const auto offset : bytes) {
        const char byte = path.ptr[offset.index()];
        if (byte == '?' || byte == '#') break;
        stop = offset + range_constant<1>();
    }
    return finalize_path_canonical(path.ptr, stop.value());
}

[[nodiscard]] bool h2_path_bytes_ok(Str path) {
    RequestInputSlots bytes;
    if (!path.ptr || path.len == 0 || !RequestInputSlots::try_make(path.len.value(), &bytes))
        return false;
    const char* const end = path.ptr + bytes.size().index();
    for (const char* byte = path.ptr; byte != end; byte += range_constant<1>().index()) {
        const u8 ch = byte_value(*byte);
        // Match HTTP/1 kUriTable: visible ASCII only (0x21..0x7E). Rejects SP,
        // HTAB, NUL, CR, LF, all other C0 controls, DEL, and high bytes so H2
        // targets cannot corrupt synthesized HTTP/1 request lines.
        if (ch < 0x21 || ch > 0x7e) return false;
    }
    return true;
}

[[nodiscard]] bool h2_scheme_ok(Str scheme) {
    RequestInputSlots bytes;
    if (!scheme.ptr || scheme.len == 0 || scheme.len.value() > 32 ||
        !RequestInputSlots::try_make(scheme.len.value(), &bytes))
        return false;
    const u8 first = byte_value(scheme.ptr[0]);
    if (!((first >= 'a' && first <= 'z') || (first >= 'A' && first <= 'Z'))) return false;
    const char* const end = scheme.ptr + bytes.size().index();
    for (const char* byte = scheme.ptr + range_constant<1>().index(); byte != end;
         byte += range_constant<1>().index()) {
        const u8 ch = byte_value(*byte);
        const bool alpha = (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z');
        const bool digit = ch >= '0' && ch <= '9';
        if (!alpha && !digit && ch != '+' && ch != '-' && ch != '.') return false;
    }
    return true;
}

[[nodiscard]] bool h2_authority_ok(Str authority) {
    if (authority.len.value() == 0) return true;
    char normalized[254];
    u16 normalized_len = 0;
    return route_host_from_authority(authority, normalized, &normalized_len);
}

[[nodiscard]] bool h2_value_to_i64(Str v, i64* out) {
    // Content-Length permits leading zeros but no sign, including signed zero.
    return !v.empty() && v.ptr[0] >= '0' && v.ptr[0] <= '9' && parse_integer<true>(v, out);
}

// RFC 9110 §5.5 / RFC 9113 §8.2.1 field-value validation, matching HTTP/1's
// kHeaderValueTable plus HTTP/2's prohibition on leading/trailing SP/HTAB.
// Rejects NUL, CR, LF, all other C0 controls (except internal HTAB), and DEL
// so crafted H2 headers cannot inject or desynchronize synthesized H1 requests.
[[nodiscard]] bool h2_value_ok(Str v) {
    RequestInputSlots bytes;
    if (!RequestInputSlots::try_make(v.len.value(), &bytes)) return false;
    if (bytes.size() == 0) return true;
    if (!v.ptr) return false;
    const u8 first = byte_value(v.ptr[0]);
    const u8 last =
        byte_value(v.ptr[(bytes.size().max(range_constant<1>()) - range_constant<1>()).index()]);
    if (first == ' ' || first == '\t' || last == ' ' || last == '\t') return false;
    const char* const end = v.ptr + bytes.size().index();
    for (const char* byte = v.ptr; byte != end; byte += range_constant<1>().index()) {
        const u8 ch = byte_value(*byte);
        if ((ch < 0x20 && ch != '\t') || ch == 0x7f) return false;
    }
    return true;
}

// A regular field name must be a non-empty lowercase HTTP/2 token (§8.1.2): no
// uppercase, no control chars / space / DEL, and no ':' (which would split the
// HTTP/1 line). Pseudo-headers (leading ':') are validated separately.
[[nodiscard]] bool h2_name_ok(Str n) {
    RequestInputSlots bytes;
    if (n.len == 0 || !n.ptr || !RequestInputSlots::try_make(n.len.value(), &bytes)) return false;
    const char* const end = n.ptr + bytes.size().index();
    for (const char* byte = n.ptr; byte != end; byte += range_constant<1>().index()) {
        const auto kCh = byte_value(*byte);
        if ((kCh >= 'a' && kCh <= 'z') || (kCh >= '0' && kCh <= '9')) continue;
        switch (kCh) {
            case '!':
            case '#':
            case '$':
            case '%':
            case '&':
            case '\'':
            case '*':
            case '+':
            case '-':
            case '.':
            case '^':
            case '_':
            case '`':
            case '|':
            case '~':
                break;
            default:
                return false;
        }
    }
    return true;
}

// Connection-specific headers MUST be treated as malformed in HTTP/2 (§8.1.2.2).
[[nodiscard]] bool h2_is_connection_header(Str n) {
    return h2_str_eq(n, "connection") || h2_str_eq(n, "transfer-encoding") ||
           h2_str_eq(n, "keep-alive") || h2_str_eq(n, "upgrade") ||
           h2_str_eq(n, "proxy-connection");
}

}  // namespace

[[nodiscard]] bool h2_headers_to_request(const hpack::Header* hs,
                                         i64 n,
                                         ParsedRequest* req,
                                         Str* protocol) {
    req->reset();
    if (protocol) *protocol = {};
    req->version = HttpVersion::Http11;  // h2 maps to HTTP/1.1 semantics
    req->keep_alive = true;              // h2 connections persist
    req->transfer_encoding = RequestTransferEncoding::None;
    RequestInputSlots headers;
    if (!RequestInputSlots::try_make(n, &headers) || (n != 0 && hs == nullptr)) return false;

    using StoredHeaderSlots = checked_index_range<kMaxHeaders>;
    StoredHeaderSlots::count_type count;
    auto append = [&] [[nodiscard]] (Str name, Str value) {
        StoredHeaderSlots::index_type slot;
        if (!slot.try_set(count.value())) return false;
        slot.at(req->headers) = {name, value, {}};
        count = slot + range_constant<1>();
        req->header_count = count.to<decltype(req->header_count)>();
        return true;
    };
    bool have_method = false;
    bool have_path = false;
    bool have_authority = false;
    bool have_nonempty_authority = false;
    bool have_scheme = false;
    bool have_protocol = false;
    Str scheme{};
    Str authority{};
    bool have_content_length = false;
    bool have_regular_host = false;
    bool seen_regular = false;
    // Publish the safety witness independently of semantic header order. Even
    // when a later validation error makes the block malformed, exact routing
    // must still see a fragment in any supplied :path value before a 400 can be
    // staged. The values are HPACK-decoded bounded views owned by this block.
    for (const auto slot : headers) {
        const auto& header = hs[slot.index()];
        if (header.name.ptr == nullptr || header.name.len == 0 || !h2_str_eq(header.name, ":path"))
            continue;
        const Str value = header.value;
        RequestInputSlots bytes;
        if (value.len == 0 || !value.ptr || !RequestInputSlots::try_make(value.len.value(), &bytes))
            continue;
        const char* const end = value.ptr + bytes.size().index();
        for (const char* byte = value.ptr; byte != end; byte += range_constant<1>().index())
            req->target_has_fragment |= *byte == '#';
    }
    for (const auto slot : headers) {
        const auto& header = hs[slot.index()];
        const Str kName = header.name;
        const Str kValue = header.value;
        if (kName.len.value() <= 0 || kName.ptr == nullptr) return false;
        if (kName.ptr[0] == ':') {
            // Pseudo-header: MUST precede all regular headers (§8.1.2.1), must be
            // a recognized request pseudo-header, and its value must be
            // injection-free (a CRLF in :path/:authority would split the request).
            if (seen_regular) return false;
            if (!h2_value_ok(kValue)) return false;
            if (h2_str_eq(kName, ":method")) {
                if (have_method) return false;  // duplicate
                req->method = h2_method_from_str(kValue);
                if (req->method == HttpMethod::Unknown) return false;
                have_method = true;
            } else if (h2_str_eq(kName, ":path")) {
                if (have_path) return false;
                if (!h2_path_bytes_ok(kValue)) return false;
                req->path = kValue;
                req->path_canon = h2_canon_path(kValue);
                have_path = true;
            } else if (h2_str_eq(kName, ":authority")) {
                if (have_authority) return false;
                if (!h2_authority_ok(kValue)) return false;
                if (kValue.len.value() != 0) {
                    if (!append(lit_str("host"), kValue)) return false;
                    have_nonempty_authority = true;
                }
                have_authority = true;
                authority = kValue;
            } else if (h2_str_eq(kName, ":protocol")) {
                if (!protocol || have_protocol || !h2_name_ok(kValue)) return false;
                have_protocol = true;
                *protocol = kValue;
            } else if (!h2_str_eq(kName, ":scheme")) {
                // :scheme is recognized and dropped; any other pseudo-header
                // (incl. response pseudo-headers like :status) is malformed.
                return false;
            } else {
                if (have_scheme || !h2_scheme_ok(kValue)) return false;
                have_scheme = true;
                scheme = kValue;
            }
            continue;
        }
        // Regular header: reject names/values that would corrupt the synthesized
        // HTTP/1 request, plus connection-specific headers (§8.1.2.2).
        seen_regular = true;
        if (!h2_name_ok(kName) || !h2_value_ok(kValue)) return false;
        if (h2_is_connection_header(kName)) return false;
        if (h2_str_eq(kName, "te") && !h2_str_eq(kValue, "trailers")) return false;
        // RFC 9113 §8.3.1: when both :authority and Host are present, they must
        // agree (ASCII case-insensitively) and Host must not be duplicated.
        // Drop a single matching regular Host so it neither consumes header
        // capacity nor synthesizes duplicate Host lines in HTTP/1.
        if (h2_str_eq(kName, "host") && have_nonempty_authority) {
            if (have_regular_host ||
                !http_header_name_eq_ci(
                    kValue.ptr, kValue.len.value(), authority.ptr, authority.len.value()))
                return false;
            have_regular_host = true;
            continue;
        }
        if (!append(kName, kValue)) return false;
        if (h2_str_eq(kName, "content-length")) {
            i64 cl = 0;
            if (have_content_length || !h2_value_to_i64(kValue, &cl)) return false;
            have_content_length = true;
            req->content_length = cl;
            req->has_content_length = true;
            req->content_length_count = 1;
        }
    }
    if (have_protocol) {
        // RFC 8441 requires all four request pseudo-headers. This is a
        // WebSocket gateway, not an arbitrary authority CONNECT proxy.
        if (req->method != HttpMethod::CONNECT || !protocol->eq({"websocket", 9}) ||
            !have_authority || !have_scheme || authority.len.value() == 0 ||
            (!scheme.eq({"http", 4}) && !scheme.eq({"https", 5})) || req->path.len.value() == 0 ||
            req->path.ptr[0] != '/' || req->target_has_fragment)
            return false;
        StoredHeaderSlots stored;
        if (!StoredHeaderSlots::try_make(count.value(), &stored)) return false;
        for (const auto slot : stored) {
            const Str kName = slot.at(req->headers).name;
            if (h2_str_eq(kName, "content-length") || h2_str_eq(kName, "te") ||
                h2_str_eq(kName, "expect") || h2_str_eq(kName, "sec-websocket-key") ||
                h2_str_eq(kName, "sec-websocket-accept"))
                return false;
        }
    }
    if (!have_method || !have_path) return false;
    const bool valid_target_form = req->path.ptr[0] == '/' || (req->method == HttpMethod::OPTIONS &&
                                                               req->path.eq(Str{"*", 1}));
    if (!valid_target_form) return false;
    return true;
}

namespace {

// Append-and-bounds helper bound to one process() call.
struct OutWriter {
    Buffer buf;
    OutWriter(u8* ptr, i64 capacity) noexcept : buf(ptr, capacity) {}
    [[nodiscard]] bool room(i64 n) const { return n >= 0 && n <= buf.write_avail(); }
    [[nodiscard]] i64 len() const { return buf.len(); }
    [[nodiscard]] u8* write_ptr() { return buf.write_ptr(); }
    void commit(i64 n) { buf.commit(n); }

    // Fixed-width control frames already have a protocol size. Reserve that
    // exact span before calling their serializers.
    template <i64 Size, typename Write, typename... Args>
    [[nodiscard]] bool emit(Write write, Args... args) {
        constexpr i64 kSize = Size;
        static_assert(kSize > 0);
        range_int<0, INT64_MAX> start;
        if (!room(kSize) || !start.try_set(buf.len())) return false;
        write(buf.write_ptr(), args...);
        buf.commit(kSize);
        return true;
    }
};

// Decode the accumulated header block and deliver it; reset assembly state.
[[nodiscard]] Http2Error finish_headers(Http2Conn& c,
                                        Http2WireStreamId stream_id,
                                        bool end_stream,
                                        bool refuse,
                                        OutWriter& w,
                                        void* cb_ctx) {
    hpack::Header hs[Http2Conn::kMaxHeadersPerReq];
    i64 nh = 0;
    if (!hpack::decode_header_block(c.hpack_dec,
                                    c.hdr_block,
                                    c.hdr_block_len,
                                    c.hdr_scratch,
                                    Http2Conn::kHeaderScratchCap,
                                    hs,
                                    Http2Conn::kMaxHeadersPerReq,
                                    &nh)) {
        return Http2Error::CompressionError;
    }
    c.hdr_block_len = 0;
    c.cont_stream = 0;
    c.cont_discard = false;
    c.cont_refuse = false;
    c.cont_frame_count = 0;
    if (refuse) {
        if (Http2Stream* s = c.find_stream(stream_id)) s->state = Http2StreamState::Closed;
        if (!w.emit<kShortControlFrame>(write_rst_stream, stream_id, Http2Error::RefusedStream))
            return Http2Error::InternalError;
        return Http2Error::NoError;
    }
    DecodedHeaderSlots headers;
    if (!DecodedHeaderSlots::try_make(nh, &headers)) return Http2Error::CompressionError;
    if (c.client) {
        bool status_seen = false;
        bool informational = false;
        bool regular = false;
        for (const auto slot : headers) {
            const auto& header = slot.at(hs);
            if (header.name.eq({":status", 7})) {
                if (regular || status_seen) return Http2Error::ProtocolError;
                status_seen = true;
                checked_index_range<3> digits;
                if (!decltype(digits)::try_make(header.value.len.value(), &digits) ||
                    digits.size() != 3 || header.value.ptr[0] < '1')
                    return Http2Error::ProtocolError;
                for (const auto digit : digits) {
                    const char byte = header.value.ptr[digit.index()];
                    if (byte < '0' || byte > '9') return Http2Error::ProtocolError;
                }
                informational = header.value.ptr[0] == '1';
                if (header.value.eq({"101", 3})) return Http2Error::ProtocolError;
            } else {
                regular = true;
                if (!h2_name_ok(header.name) || !h2_value_ok(header.value) ||
                    h2_is_connection_header(header.name) || header.name.eq({"te", 2}))
                    return Http2Error::ProtocolError;
            }
        }
        if (!status_seen || (informational && end_stream)) return Http2Error::ProtocolError;
        if (informational) {
            if (auto* stream = c.find_stream(stream_id)) {
                range_int<0, Http2Conn::kMaxInterimResponses> interim;
                if (!interim.try_set(stream->interim_headers_count))
                    return Http2Error::EnhanceYourCalm;
                const auto next_interim = interim + range_constant<1>();
                stream->interim_headers_count = next_interim.template to<u8>();
                stream->got_headers = false;
            }
            if (!increment_bounded_counter<Http2Conn::kMaxNonProductiveFrames>(
                    &c.non_productive_frames))
                return Http2Error::EnhanceYourCalm;
        } else {
            c.empty_data_frames = 0;
            c.non_productive_frames = 0;
        }
    } else {
        c.empty_data_frames = 0;
        c.non_productive_frames = 0;
    }
    if (c.on_headers) c.on_headers(cb_ctx, c, stream_id, hs, headers.size().value(), end_stream);
    return Http2Error::NoError;
}

// Decode a second header block we will not deliver (illegal repeat, or request
// trailers), keeping the HPACK decoder dynamic table in sync. When has_pseudo is
// non-null it reports whether the block contained any pseudo-header (a ':' name),
// which disqualifies it from being valid trailers (RFC 7540 §8.1.2.1).
[[nodiscard]] Http2Error discard_headers(Http2Conn& c, void* cb_ctx, bool* has_pseudo = nullptr) {
    hpack::Header hs[Http2Conn::kMaxHeadersPerReq];
    i64 nh = 0;
    if (!hpack::decode_header_block(c.hpack_dec,
                                    c.hdr_block,
                                    c.hdr_block_len,
                                    c.hdr_scratch,
                                    Http2Conn::kHeaderScratchCap,
                                    hs,
                                    Http2Conn::kMaxHeadersPerReq,
                                    &nh)) {
        return Http2Error::CompressionError;
    }
    if (has_pseudo) *has_pseudo = false;
    DecodedHeaderSlots headers;
    if (!DecodedHeaderSlots::try_make(nh, &headers)) return Http2Error::CompressionError;
    if (has_pseudo) {
        for (const auto slot : headers) {
            const auto& header = slot.at(hs);
            if (!h2_name_ok(header.name) || !h2_value_ok(header.value) ||
                h2_is_connection_header(header.name) || header.name.eq({"content-length", 14}) ||
                header.name.eq({"te", 2})) {
                *has_pseudo = true;  // pseudo-header or malformed trailer: reset this stream
            }
        }
    }
    const Http2WireStreamId stream_id = c.cont_stream;
    const bool end_stream = c.cont_end_stream;
    Http2Stream* stream = c.find_stream(stream_id);
    if (has_pseudo && !*has_pseudo && end_stream && stream &&
        (stream->state == Http2StreamState::Open ||
         stream->state == Http2StreamState::HalfClosedLocal)) {
        c.empty_data_frames = 0;
        c.non_productive_frames = 0;
        if (c.on_trailers) c.on_trailers(cb_ctx, c, stream_id, hs, headers.size().value(), true);
    }
    c.hdr_block_len = 0;
    c.cont_stream = 0;
    c.cont_discard = false;
    c.cont_frame_count = 0;
    return Http2Error::NoError;
}

// Append a header-block fragment, guarding the assembly buffer.
[[nodiscard]] Http2Error append_fragment(Http2Conn& c, const u8* p, i64 n) {
    range_int<0, range_constant<kMaxAllowedFrameSize>().value() + 1> length;
    if (!length.try_set(n)) return Http2Error::CompressionError;
    using FragmentSlots = checked_index_range<Http2Conn::kHeaderBlockCap>;
    FragmentSlots bytes;
    FragmentSlots::count_type cursor, end;
    if (!cursor.try_set(c.hdr_block_len) || !FragmentSlots::try_make(length.value(), &bytes) ||
        !end.try_set((cursor + bytes.size()).value()))
        return Http2Error::CompressionError;
    if (bytes.size() != 0) {
        FragmentSlots::index_type start;
        if (!start.try_set(cursor.value())) return Http2Error::CompressionError;
        u8* const fragment = c.hdr_block + start.index();
        for (const auto offset : bytes) fragment[offset.index()] = p[offset.index()];
    }
    c.hdr_block_len = end.to<decltype(c.hdr_block_len)>();
    return Http2Error::NoError;
}

void clear_pending_upload(Http2Conn& c, Http2WireStreamId stream_id) {
    if (c.pending_stream != stream_id) return;
    c.pending_stream = 0;
    c.pending_is_head = false;
    c.pending_body_start = 0;
    c.pending_synth_len = 0;
    c.pending_body_len = 0;
    c.pending_content_length = 0;
    c.pending_has_content_length = false;
    c.pending_buffer_body = false;
    c.pending_grpc_web = false;
    c.pending_grpc_json = false;
    c.pending_request_forwardable = false;
    c.pending_prepared_forward = false;
    c.pending_overflow = false;
    c.pending_route_config = PinnedConfigSlot::borrowed(nullptr);
    c.pending_route_ref = 0;
    c.pending_route_action = RouteAction::Static;
    c.pending_static_status = 200;
    c.pending_load_balance = {};
    c.pending_forward_upstream_id = 0;
    c.pending_jit_fn = nullptr;
    c.pending_route_param_count = 0;
    for (::safecpp::range_int<0, __int128_t{kMaxRouteParams} + 1> i; i < kMaxRouteParams; ++i) {
        c.pending_route_params[i.index()] = {};
    }
    c.pending_local_outcome = false;
    c.pending_local_status = 0;
    c.pending_local_body_idx = 0;
    c.pending_local_headers_idx = 0;
    c.pending_local_is_head = false;
    c.pending_local_cfg = PinnedConfigSlot::borrowed(nullptr);
    c.pending_local_mutation_count = 0;
    c.pending_local_mutation_overflow = false;
    c.pending_local_mutation_bytes = 0;
}

[[nodiscard]] Http2Error reset_known_stream(
    Http2Conn& c, Http2WireStreamId stream_id, Http2Error error, OutWriter& w, void* cb_ctx) {
    Http2Stream* s = c.find_stream(stream_id);
    if (!w.emit<kShortControlFrame>(write_rst_stream, stream_id, error))
        return Http2Error::InternalError;
    clear_pending_upload(c, stream_id);
    if (s == nullptr || s->state == Http2StreamState::Closed) return Http2Error::NoError;
    s->state = Http2StreamState::Closed;
    if (c.on_reset) c.on_reset(cb_ctx, c, stream_id, error);
    return Http2Error::NoError;
}

}  // namespace

struct FrameResult {
    Http2Error error;
    bool wait_for_output;

    constexpr FrameResult(Http2Error error, bool wait_for_output = false)
        : error(error), wait_for_output(wait_for_output) {}
};

// A frame that needs more output capacity stays buffered without applying its
// state changes. Connection errors close after attempting GOAWAY.
[[nodiscard]] static FrameResult handle_frame(Http2Conn& c,
                                              const Http2FrameHeader& h,
                                              const u8* payload,
                                              OutWriter& w,
                                              void* cb_ctx,
                                              i64* cached_now_sec) {
    const auto kType = Http2FrameType{h.type};

    // A pending CONTINUATION admits only a CONTINUATION on the same stream.
    if (c.cont_stream != 0 &&
        (kType != Http2FrameType::Continuation || h.stream_id != c.cont_stream)) {
        return Http2Error::ProtocolError;
    }

    switch (kType) {
        case Http2FrameType::Settings: {
            if (h.stream_id != 0) return Http2Error::ProtocolError;
            if (h.flags & http2_flag::kAck) {
                if (h.length != 0) return Http2Error::FrameSizeError;
                return Http2Error::NoError;
            }
            const auto old_window = range_int{c.peer_settings.initial_window_size};
            Http2Settings parsed_settings = c.peer_settings;
            const Http2Error kErr = parse_settings(payload, h.length.value(), &parsed_settings);
            if (kErr != Http2Error::NoError) return kErr;
            // Adjust live stream send windows by the INITIAL_WINDOW_SIZE delta.
            const auto delta = range_int{parsed_settings.initial_window_size} - old_window;
            StreamSlots slots;
            if (delta.value() != 0) {
                if (!StreamSlots::try_make(c.nstreams, &slots)) return Http2Error::InternalError;
                for (const auto slot : slots) {
                    const auto& stream = slot.at(c.streams);
                    if (stream.state == Http2StreamState::Closed) continue;
                    i32 next;
                    if (!(range_int{stream.send_window} + delta).to(&next))
                        return Http2Error::FlowControlError;
                }
            }
            if (!w.room(kFrameHeaderSize)) return {Http2Error::NoError, true};
            if (!consume_inbound_control_frame(c, cached_now_sec))
                return Http2Error::EnhanceYourCalm;
            // The peer's SETTINGS_HEADER_TABLE_SIZE bounds the dynamic table our
            // encoder may index against. React (resize + arm a §6.3 update for the
            // next response header block) so we never index into a table the peer
            // shrank. No-op when the value is unchanged.
            if (!c.hpack_enc.set_table_size(parsed_settings.header_table_size))
                return Http2Error::InternalError;
            c.peer_settings = parsed_settings;
            if (delta.value() != 0) {
                for (const auto slot : slots) {
                    auto& stream = slot.at(c.streams);
                    if (stream.state == Http2StreamState::Closed) continue;
                    if (!(range_int{stream.send_window} + delta).to(&stream.send_window))
                        return Http2Error::FlowControlError;
                }
            }
            c.peer_settings_seen = true;
            return w.emit<kFrameHeaderSize>(write_settings_ack) ? Http2Error::NoError
                                                                : Http2Error::InternalError;
        }

        case Http2FrameType::Headers: {
            if (h.stream_id == 0 || (h.stream_id & 1u) == 0) return Http2Error::ProtocolError;
            c.cont_frame_count = 0;
            const u8* p = payload;
            Http2WireFrameLength n = h.length.to<Http2WireFrameLength>();
            u8 pad = 0;
            if (h.flags & http2_flag::kPadded) {
                if (n < 1) return Http2Error::ProtocolError;
                pad = p[0];
                ++p;
                if (!(h.length - range_constant<1>()).to(&n)) return Http2Error::ProtocolError;
            }
            if (h.flags & http2_flag::kPriority) {
                if (!(range_int(n) - range_int<5, 6>{}).to(&n)) return Http2Error::ProtocolError;
                if ((read_u32(p) & 0x7fffffffu) == h.stream_id) return Http2Error::ProtocolError;
                p += 5;
            }
            if (!(range_int(n) - range_int(pad)).to(&n)) return Http2Error::ProtocolError;

            Http2Stream* s = c.find_stream(h.stream_id);
            bool new_stream = false;
            if (!s) {
                if (c.client) {
                    if (h.stream_id > c.last_stream_id) return Http2Error::ProtocolError;
                    // A response can race our RST_STREAM. Decode it to retain
                    // HPACK synchronization, without resurrecting the RPC.
                    const Http2Error err = append_fragment(c, p, n);
                    if (err != Http2Error::NoError) return err;
                    c.cont_stream = h.stream_id;
                    c.cont_end_stream = false;
                    c.cont_discard = true;
                    if (h.flags & http2_flag::kEndHeaders) {
                        const Http2Error decoded = discard_headers(c, cb_ctx);
                        if (decoded != Http2Error::NoError) return decoded;
                        return reset_known_stream(
                            c, h.stream_id, Http2Error::StreamClosed, w, cb_ctx);
                    }
                    return Http2Error::NoError;
                }
                if (h.stream_id <= c.last_stream_id) return Http2Error::ProtocolError;
                s = alloc_stream(c, h.stream_id);
                c.last_stream_id = h.stream_id;
                new_stream = true;
                if (!s) {
                    return w.emit<kShortControlFrame>(
                               write_rst_stream, h.stream_id, Http2Error::RefusedStream)
                               ? Http2Error::NoError
                               : Http2Error::InternalError;
                }
            }
            if (s->got_headers) {
                // A second HEADERS block on an already-open stream is either
                // request trailers (RFC 7540 §8.1: END_STREAM set, stream still
                // receiving body) or an illegal second request header block.
                // Decode it either way to keep the HPACK decoder in sync, then
                // finalize the buffered upload (trailers) or reset the stream.
                const bool kEndStream = (h.flags & http2_flag::kEndStream) != 0;
                const Http2Error kAe = append_fragment(c, p, n);
                if (kAe != Http2Error::NoError) return kAe;
                if (h.flags & http2_flag::kEndHeaders) {
                    c.cont_stream = h.stream_id;
                    c.cont_end_stream = kEndStream;
                    bool has_pseudo = false;
                    const Http2Error kDe = discard_headers(c, cb_ctx, &has_pseudo);
                    if (kDe != Http2Error::NoError) return kDe;
                    // Valid request trailers: END_STREAM, no pseudo-headers, on a
                    // stream still receiving its body.
                    if (kEndStream && !has_pseudo &&
                        (s->state == Http2StreamState::Open ||
                         s->state == Http2StreamState::HalfClosedLocal)) {
                        // Valid request trailers end the peer's side: close fully if
                        // we already responded (HalfClosedLocal), else half-close remote.
                        s->state = (s->state == Http2StreamState::Open)
                                       ? Http2StreamState::HalfClosedRemote
                                       : Http2StreamState::Closed;
                        if (c.pending_stream == h.stream_id && c.on_data)
                            c.on_data(cb_ctx, c, h.stream_id, nullptr, 0, /*end_stream=*/true);
                        return Http2Error::NoError;
                    }
                    return reset_known_stream(c, h.stream_id, Http2Error::ProtocolError, w, cb_ctx);
                }
                c.cont_stream = h.stream_id;
                c.cont_end_stream = kEndStream;  // carry END_STREAM for trailers
                c.cont_discard = true;
                return Http2Error::NoError;
            }
            s->got_headers = true;
            const bool kEndStream = (h.flags & http2_flag::kEndStream) != 0;
            const Http2Error kAe = append_fragment(c, p, n);
            if (kAe != Http2Error::NoError) return kAe;
            if (h.flags & http2_flag::kEndHeaders) {
                if (kEndStream)
                    s->state = (s->state == Http2StreamState::Open)
                                   ? Http2StreamState::HalfClosedRemote
                                   : Http2StreamState::Closed;
                return finish_headers(
                    c,
                    h.stream_id,
                    kEndStream,
                    new_stream && (c.goaway_sent ||
                                   (c.outbound_stream != 0 && h.stream_id != c.outbound_stream)),
                    w,
                    cb_ctx);
            }
            c.cont_stream = h.stream_id;
            c.cont_end_stream = kEndStream;
            c.cont_refuse =
                new_stream &&
                (c.goaway_sent || (c.outbound_stream != 0 && h.stream_id != c.outbound_stream));
            return Http2Error::NoError;
        }

        case Http2FrameType::Continuation: {
            // A CONTINUATION with no HEADERS awaiting it is a connection error
            // (§6.10). (A mismatched stream id was already rejected at the top.)
            if (c.cont_stream == 0) return Http2Error::ProtocolError;
            if (!increment_bounded_counter<Http2Conn::kMaxContinuationFrames>(&c.cont_frame_count))
                return Http2Error::EnhanceYourCalm;
            const Http2Error kAe = append_fragment(c, payload, h.length.to<Http2WireFrameLength>());
            if (kAe != Http2Error::NoError) return kAe;
            if (h.flags & http2_flag::kEndHeaders) {
                Http2Stream* s = c.find_stream(h.stream_id);
                if (c.cont_discard) {
                    const bool kTrailerEnd = c.cont_end_stream;  // before discard resets
                    bool has_pseudo = false;
                    const Http2Error kDe = discard_headers(c, cb_ctx, &has_pseudo);
                    if (kDe != Http2Error::NoError) return kDe;
                    if (kTrailerEnd && !has_pseudo && s &&
                        (s->state == Http2StreamState::Open ||
                         s->state == Http2StreamState::HalfClosedLocal)) {
                        s->state = (s->state == Http2StreamState::Open)
                                       ? Http2StreamState::HalfClosedRemote
                                       : Http2StreamState::Closed;
                        if (c.pending_stream == h.stream_id && c.on_data)
                            c.on_data(cb_ctx, c, h.stream_id, nullptr, 0, /*end_stream=*/true);
                        return Http2Error::NoError;
                    }
                    return reset_known_stream(c, h.stream_id, Http2Error::ProtocolError, w, cb_ctx);
                }
                if (s && c.cont_end_stream)
                    s->state = (s->state == Http2StreamState::Open)
                                   ? Http2StreamState::HalfClosedRemote
                                   : Http2StreamState::Closed;
                return finish_headers(c, h.stream_id, c.cont_end_stream, c.cont_refuse, w, cb_ctx);
            }
            return Http2Error::NoError;
        }

        case Http2FrameType::Data: {
            if (h.stream_id == 0) return Http2Error::ProtocolError;
            // Connection-level flow control counts the whole frame payload.
            ConnectionWindow current;
            ConnectionWindow remaining_conn;
            const auto frame_payload = range_int{h.length};
            if (!current.try_set(c.conn_recv_window)) return Http2Error::FlowControlError;
            const i64 remaining_value = (current - frame_payload).value();
            if (remaining_value < 0 || remaining_value > current ||
                !remaining_conn.try_set(remaining_value))
                return Http2Error::FlowControlError;
            c.conn_recv_window = remaining_conn.template to<i64>();

            Http2Stream* s = c.find_stream(h.stream_id);
            if (!s) {
                // RFC 9113 §5.1 / §6.1: DATA on an idle stream is a connection error.
                if ((h.stream_id & 1u) == 0 || h.stream_id > c.last_stream_id)
                    return Http2Error::ProtocolError;
                if (!w.emit<kShortControlFrame>(
                        write_rst_stream, h.stream_id, Http2Error::StreamClosed))
                    return Http2Error::InternalError;
                // Still replenish the connection window for the consumed octets.
                c.conn_recv_window = current.template to<i64>();
                if (h.length > 0 &&
                    !w.emit<kShortControlFrame>(write_window_update,
                                                Http2WireStreamId{0},
                                                h.length.to<Http2WireFrameLength>()))
                    return Http2Error::InternalError;
                return Http2Error::NoError;
            }
            if (s->state == Http2StreamState::HalfClosedRemote) {
                if (!w.emit<kShortControlFrame>(
                        write_rst_stream, h.stream_id, Http2Error::StreamClosed))
                    return Http2Error::InternalError;
                // Still replenish the connection window for the consumed octets.
                c.conn_recv_window = current.template to<i64>();
                if (h.length > 0 &&
                    !w.emit<kShortControlFrame>(write_window_update,
                                                Http2WireStreamId{0},
                                                h.length.to<Http2WireFrameLength>()))
                    return Http2Error::InternalError;
                return Http2Error::NoError;
            }

            const u8* p = payload;
            Http2WireFrameLength n = h.length.to<Http2WireFrameLength>();
            u8 pad = 0;
            if (h.flags & http2_flag::kPadded) {
                if (n < 1) return Http2Error::ProtocolError;
                pad = p[0];
                ++p;
                if (!(h.length - range_constant<1>()).to(&n)) return Http2Error::ProtocolError;
            }
            if (!(range_int(n) - range_int(pad)).to(&n)) return Http2Error::ProtocolError;

            if (c.client && !s->got_headers) return Http2Error::ProtocolError;
            const auto remaining = range_int(s->recv_window) - frame_payload;
            if (remaining.value() < 0) {
                const Http2Error reset =
                    reset_known_stream(c, h.stream_id, Http2Error::FlowControlError, w, cb_ctx);
                if (!(range_int(c.conn_recv_credit) + frame_payload).to(&c.conn_recv_credit))
                    return Http2Error::FlowControlError;
                return reset;
            }
            s->recv_window = remaining.max(range_int<0, 1>{}).to<i32>();

            const bool kEndStream = (h.flags & http2_flag::kEndStream) != 0;
            if (n == 0 && !kEndStream) {
                if (!increment_bounded_counter<Http2Conn::kMaxConsecutiveEmptyData>(
                        &c.empty_data_frames))
                    return Http2Error::EnhanceYourCalm;
            } else {
                c.empty_data_frames = 0;
                if (n > 0) c.non_productive_frames = 0;
            }
            if (s->manual_window &&
                !(range_int(s->recv_unconsumed) + range_int(n)).to(&s->recv_unconsumed))
                return Http2Error::FlowControlError;
            if (c.on_data) c.on_data(cb_ctx, c, h.stream_id, p, n, kEndStream);
            // DATA on a HalfClosedLocal stream (we already responded; on_data above
            // discards it) completes the stream once the peer ends it — close fully
            // so the slot frees. An Open stream only half-closes its remote side.
            if (kEndStream && s->state != Http2StreamState::Closed)
                s->state = (s->state == Http2StreamState::HalfClosedLocal)
                               ? Http2StreamState::Closed
                               : Http2StreamState::HalfClosedRemote;

            // Padding consumes flow-control credit but is never delivered.
            if (s->manual_window) {
                // n is the frame payload minus the validated padding and pad-length byte.
                const auto padding = (frame_payload - range_int(n)).max(range_int<0, 1>{});
                u32 stream_credit;
                u32 conn_credit;
                stream_credit = 0;
                conn_credit = 0;
                if (!(range_int(s->recv_credit) + padding).to(&stream_credit) ||
                    !(range_int(c.conn_recv_credit) + padding).to(&conn_credit))
                    return Http2Error::FlowControlError;
                s->recv_credit = stream_credit;
                c.conn_recv_credit = conn_credit;
                return Http2Error::NoError;
            }
            // Auto-replenish for legacy body-buffering handlers.
            if (!(range_int(s->recv_window) + frame_payload).to(&s->recv_window))
                return Http2Error::FlowControlError;
            if (!connection_window_add(
                    c.conn_recv_window, h.length.to<Http2WireFrameLength>(), &c.conn_recv_window))
                return Http2Error::FlowControlError;
            if (h.length > 0) {
                if (!w.emit<kShortControlFrame>(write_window_update,
                                                Http2WireStreamId{0},
                                                h.length.to<Http2WireFrameLength>()) ||
                    (!kEndStream &&
                     !w.emit<kShortControlFrame>(
                         write_window_update, h.stream_id, h.length.to<Http2WireFrameLength>())))
                    return Http2Error::InternalError;
            }
            return Http2Error::NoError;
        }

        case Http2FrameType::WindowUpdate: {
            if (h.length != 4) return Http2Error::FrameSizeError;
            const u32 kInc = read_u32(payload) & 0x7fffffffu;
            if (h.stream_id == 0) {
                if (kInc == 0) return Http2Error::ProtocolError;
                if (!connection_window_add(c.conn_send_window, kInc, &c.conn_send_window))
                    return Http2Error::FlowControlError;
            } else {
                Http2Stream* s = c.find_stream(h.stream_id);
                if (!s) {
                    // Idle stream (never opened) is a connection error (§5.1);
                    // a closed stream is benign.
                    if ((h.stream_id & 1u) == 0 || h.stream_id > c.last_stream_id)
                        return Http2Error::ProtocolError;
                    return Http2Error::NoError;
                }
                if (kInc == 0) {
                    return reset_known_stream(c, h.stream_id, Http2Error::ProtocolError, w, cb_ctx);
                }
                if (!(range_int(s->send_window) + range_int(kInc)).to(&s->send_window))
                    return reset_known_stream(
                        c, h.stream_id, Http2Error::FlowControlError, w, cb_ctx);
            }
            return Http2Error::NoError;
        }

        case Http2FrameType::RstStream: {
            if (h.stream_id == 0) return Http2Error::ProtocolError;
            if (h.length != 4) return Http2Error::FrameSizeError;
            Http2Stream* s = c.find_stream(h.stream_id);
            if (!s && ((h.stream_id & 1u) == 0 || h.stream_id > c.last_stream_id))
                return Http2Error::ProtocolError;
            if (!consume_peer_rst_frame(c, cached_now_sec)) return Http2Error::EnhanceYourCalm;
            clear_pending_upload(c, h.stream_id);
            if (s) s->state = Http2StreamState::Closed;
            if (c.on_reset) c.on_reset(cb_ctx, c, h.stream_id, Http2Error{read_u32(payload)});
            return Http2Error::NoError;
        }

        case Http2FrameType::Ping: {
            if (h.stream_id != 0) return Http2Error::ProtocolError;
            if (h.length != 8) return Http2Error::FrameSizeError;
            if (!(h.flags & http2_flag::kAck)) {
                if (!w.room(kLongControlFrame)) return {Http2Error::NoError, true};
                if (!consume_inbound_control_frame(c, cached_now_sec))
                    return Http2Error::EnhanceYourCalm;
                if (!w.emit<kLongControlFrame>([&](u8* out) {
                        const Http2FrameHeader ack{
                            .length = range_constant<8>(),
                            .stream_id = 0,
                            .type = std::to_underlying(Http2FrameType::Ping),
                            .flags = http2_flag::kAck,
                        };
                        const auto kHeaderLen = write_frame_header(out, ack);
                        __builtin_memmove(out + kHeaderLen.index(), payload, 8);
                    }))
                    return {Http2Error::NoError, true};
            }
            return Http2Error::NoError;
        }

        case Http2FrameType::Goaway:
            if (h.stream_id != 0) return Http2Error::ProtocolError;
            if (h.length < 8) return Http2Error::FrameSizeError;
            c.peer_goaway = true;
            c.peer_last_stream = read_u32(payload) & 0x7fffffffu;
            return Http2Error::NoError;  // Existing streams may drain.

        case Http2FrameType::PushPromise:
            return Http2Error::ProtocolError;  // clients may not push

        case Http2FrameType::Priority:
            // RFC 9113 §6.3 / §5.3.1: PRIORITY requires a non-zero stream ID,
            // exact 5-byte payload, and cannot depend on itself. Bound consecutive
            // PRIORITY frames to mitigate CVE-2019-9513 resource loops.
            if (h.stream_id == 0) return Http2Error::ProtocolError;
            if (h.length != 5) return Http2Error::FrameSizeError;
            if ((read_u32(payload) & 0x7fffffffu) == h.stream_id) return Http2Error::ProtocolError;
            if (!increment_bounded_counter<Http2Conn::kMaxNonProductiveFrames>(
                    &c.non_productive_frames))
                return Http2Error::EnhanceYourCalm;
            return Http2Error::NoError;

        default:
            // Bound consecutive unknown extension frames so peers cannot spin
            // the frame loop indefinitely with 0-byte unknown frames.
            if (!increment_bounded_counter<Http2Conn::kMaxNonProductiveFrames>(
                    &c.non_productive_frames))
                return Http2Error::EnhanceYourCalm;
            return Http2Error::NoError;
    }
}

[[nodiscard]] Http2Result Http2Conn::process(
    const u8* in, i64 len, u8* out, i64 out_cap, i64* out_written, void* cb_ctx, i64 now_sec) {
    if (!out_written) return {0, true};
    *out_written = 0;
    StrLength input, capacity;
    if (!input.try_set(len) || !capacity.try_set(out_cap) || (!in && len) || (!out && out_cap))
        return {0, true};
    OutWriter w{out, capacity.value()};
    StrLength pos;
    i64 cached_now_sec = now_sec;
    using FrameStart = range_int<0, __int128_t{INT64_MAX} - kFrameHeader.value() + 1>;

    if (recv_credit_failed) {
        goaway_sent =
            w.emit<kLongControlFrame>(write_goaway, last_stream_id, Http2Error::FlowControlError) ||
            goaway_sent;
        *out_written = w.len();
        return {0, true};
    }

    if (!preface_seen) {
        const ParseStatus kPs = match_client_preface(in, len);
        if (kPs == ParseStatus::Error) {
            goaway_sent = w.emit<kLongControlFrame>(
                              write_goaway, last_stream_id, Http2Error::ProtocolError) ||
                          goaway_sent;
            *out_written = w.len();
            return {0, true};
        }
        if (kPs == ParseStatus::Incomplete) {
            *out_written = 0;
            return {0, false};
        }
        pos = range_constant<kClientPrefaceLen>();
        preface_seen = true;
        if (!our_settings_sent && w.room(64)) {
            range_int<0, INT64_MAX> start;
            if (!start.try_set(w.len())) return {pos.value(), true};
            const i64 written = write_settings_frame(w.write_ptr(), our_settings).value();
            if (!w.room(written)) return {pos.value(), true};
            w.commit(written);
            our_settings_sent = true;
        }
    }

    while (true) {
        if (conn_recv_credit && w.room(kShortControlFrame)) {
            i64 next_window = 0;
            if (!connection_window_add(conn_recv_window, conn_recv_credit, &next_window)) {
                goaway_sent = w.emit<kLongControlFrame>(
                                  write_goaway, last_stream_id, Http2Error::FlowControlError) ||
                              goaway_sent;
                *out_written = w.len();
                return {pos.value(), true};
            }
            if (w.emit<kShortControlFrame>(write_window_update, u32{0}, conn_recv_credit)) {
                conn_recv_window = next_window;
                conn_recv_credit = 0;
            }
        }
        StreamSlots slots;
        if (!StreamSlots::try_make(nstreams, &slots)) {
            goaway_sent = w.emit<kLongControlFrame>(
                              write_goaway, last_stream_id, Http2Error::InternalError) ||
                          goaway_sent;
            *out_written = w.len();
            return {pos.value(), true};
        }
        for (const auto slot : slots) {
            Http2Stream& s = slot.at(streams);
            if (s.recv_credit && w.room(kShortControlFrame)) {
                if (s.state == Http2StreamState::Open ||
                    s.state == Http2StreamState::HalfClosedLocal) {
                    i32 next_window;
                    next_window = 0;
                    if (!(range_int(s.recv_window) + range_int(s.recv_credit)).to(&next_window)) {
                        goaway_sent =
                            w.emit<kLongControlFrame>(
                                write_goaway, last_stream_id, Http2Error::FlowControlError) ||
                            goaway_sent;
                        *out_written = w.len();
                        return {pos.value(), true};
                    }
                    if (!w.emit<kShortControlFrame>(write_window_update, s.id, s.recv_credit))
                        continue;
                    s.recv_window = next_window;
                }
                s.recv_credit = 0;
            }
        }
        const auto available = (input - pos).max(range_constant<0>());
        if (available < kFrameHeader.value()) break;
        FrameStart header_start;
        if (!header_start.try_set(pos.value())) break;
        const auto* frame = in + header_start.index();
        Http2FrameHeader h{};
        if (parse_frame_header(frame, kFrameHeaderSize, &h) != ParseStatus::Complete) break;
        if (h.length > our_settings.max_frame_size) {
            goaway_sent = w.emit<kLongControlFrame>(
                              write_goaway, last_stream_id, Http2Error::FrameSizeError) ||
                          goaway_sent;
            *out_written = w.len();
            return {pos.value(), true};
        }
        const auto frame_size = kFrameHeader + range_int(h.length);
        if (available < frame_size.value()) break;  // wait for full payload

        if ((client || grpc.active) && !w.room(26)) break;
        const Http2FrameType kType{h.type};
        if (client && !peer_settings_seen &&
            (kType != Http2FrameType::Settings || (h.flags & http2_flag::kAck))) {
            *out_written = w.len();
            return {pos.value(), true};
        }

        // Refusing a stream is retryable: do not consume a new stream's
        // HEADERS, or the final CONTINUATION of a refused block, unless the
        // control writer can publish the mandatory RST_STREAM. The caller
        // compacts this untouched frame and retries it after flushing output.
        const bool kNewOwnedConflict =
            (goaway_sent || outbound_stream != 0) && kType == Http2FrameType::Headers &&
            h.stream_id > last_stream_id && h.stream_id != outbound_stream &&
            find_stream(h.stream_id) == nullptr;
        const bool kFinalOwnedConflict = kType == Http2FrameType::Continuation && cont_refuse &&
                                         (h.flags & http2_flag::kEndHeaders) != 0;
        if ((kNewOwnedConflict || kFinalOwnedConflict) && !w.room(kShortControlFrame)) break;

        // Legacy body buffering replenishes both the stream and connection
        // windows for nonempty DATA. Keep such a frame unconsumed until both
        // updates can be emitted. Unknown and half-closed streams also need
        // room for their RST_STREAM plus connection credit update; manual
        // windows and empty DATA do not emit either pair.
        if (kType == Http2FrameType::Data) {
            const bool kEndStream = (h.flags & http2_flag::kEndStream) != 0;
            constexpr i64 kControlFrameBytes = kShortControlFrame;
            constexpr i64 kControlPairBytes = 2 * kControlFrameBytes;
            if (!w.room(kControlPairBytes)) {
                const Http2Stream* stream = find_stream(h.stream_id);
                const bool kClosed = !stream || stream->state == Http2StreamState::HalfClosedRemote;
                const i64 kRequiredControl =
                    kClosed ? (h.length == 0 ? kControlFrameBytes : kControlPairBytes)
                            : (h.length == 0 || stream->manual_window
                                   ? 0
                                   : (kEndStream ? kControlFrameBytes : kControlPairBytes));
                if (!w.room(kRequiredControl)) break;
            }
        }

        // A serving callback parked a stream (one-at-a-time wait/proxy). We still
        // drain control frames already coalesced in this buffer — above all a
        // RST_STREAM that cancels the parked stream (the client sent HEADERS +
        // RST_STREAM in one packet): processing it now fires on_reset, which frees
        // the async slot so we never arm a timer / open an upstream and later reply
        // on a cancelled stream. Request frames (HEADERS / CONTINUATION / DATA /
        // PUSH_PROMISE) start new work and are HPACK-order-dependent, so stop at the
        // first one and leave it buffered until the parked stream resumes — else the
        // next coalesced stream would be dispatched now and refused (503).
        if (async_stream != 0) {
            if (kType == Http2FrameType::Headers || kType == Http2FrameType::Continuation ||
                kType == Http2FrameType::Data || kType == Http2FrameType::PushPromise)
                break;
        }
        if (response_flush_pending && outbound_stream == 0) {
            if (kType == Http2FrameType::Headers || kType == Http2FrameType::Continuation ||
                kType == Http2FrameType::Data || kType == Http2FrameType::PushPromise)
                break;
        }

        const auto left = (available - frame_size).max(range_constant<0>());
        const FrameResult result =
            handle_frame(*this, h, frame + kFrameHeader.index(), w, cb_ctx, &cached_now_sec);
        if (result.wait_for_output) break;
        pos = (input - left).max(range_constant<0>());
        if (result.error != Http2Error::NoError || recv_credit_failed) {
            goaway_sent = w.emit<kLongControlFrame>(
                              write_goaway,
                              last_stream_id,
                              recv_credit_failed ? Http2Error::FlowControlError : result.error) ||
                          goaway_sent;
            *out_written = w.len();
            return {pos.value(), true};
        }
    }

    *out_written = w.len();
    return {pos.value(), false};
}

}  // namespace rut
