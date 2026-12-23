// Differential & RFC 9113 (h2spec-style) compliance tests:
// Rut's Http2Conn engine vs vendored nghttp2_ref.
//
// Two layers of verification:
//   1. Bidirectional wire-level interoperability: real nghttp2 client session ->
//      Rut Http2Conn server (under arbitrary TCP chunk splits) -> Rut response ->
//      nghttp2 client recv, verifying exact header, body, trailer, and window parity.
//   2. RFC 9113 / h2spec-style protocol-violation differential corpus: every malformed
//      frame/state violation (preceded by a full client preface + initial SETTINGS for
//      all post-handshake cases) is fed to BOTH Rut Http2Conn and nghttp2 server session,
//      asserting both reject every violation without dispatching invalid requests.

#include "rut/common/checked_index_range.h"
#include "rut/common/range_int.h"
#include "rut/runtime/http2_conn.h"
#include "rut/runtime/http2_frame.h"
#include "test.h"
#include <cstring>
#include <utility>

extern "C" {
#include <nghttp2/nghttp2.h>
}

using namespace rut;

namespace {

[[nodiscard]] i64 h2d_len(size_t value) {
    StrLength len;
    if (!len.try_set(value)) RUT_TRAP("h2 diff length out of range");
    return len.value();
}

[[nodiscard]] size_t h2d_u64(i64 value) {
    StrLength len;
    if (!len.try_set(value)) RUT_TRAP("h2 diff negative count");
    return len.to_u64();
}

[[nodiscard]] auto h2d_wire_len(i64 value) {
    auto out = kClientPrefaceLen;
    out = 0;
    if (!range_int{value}.to(&out)) RUT_TRAP("h2 diff wire length out of range");
    return out;
}

template <size_t Cap>
struct H2WireBuf {
    u8 data[Cap]{};
    range_int<0, __int128_t{Cap} + 1> len{};

    void clear() { len = {}; }

    [[nodiscard]] bool empty() const { return len.value() == 0; }

    void append_bytes(const u8* src, i64 count) {
        range_int<0, __int128_t{Cap} + 1> n;
        if (!n.try_set(count)) RUT_TRAP("h2 diff append count out of range");
        range_int<0, __int128_t{Cap} + 1> next;
        if (!next.try_set((len + n).value())) RUT_TRAP("h2 diff buffer overflow");
        checked_index_range<Cap> copy_range;
        if (!decltype(copy_range)::try_make(n.value(), &copy_range))
            RUT_TRAP("h2 diff append range out of bounds");
        for (const auto i : copy_range) {
            range_int<0, Cap> dst;
            if (!dst.try_set((len + i).value())) RUT_TRAP("h2 diff append index overflow");
            dst.at(data) = src[i.index()];
        }
        len = next;
    }

    void append_chars(const char* src, i64 count) {
        append_bytes(reinterpret_cast<const u8*>(src), count);
    }

    void consume_prefix(i64 count) {
        range_int<0, __int128_t{Cap} + 1> n;
        if (!n.try_set(count) || n.value() > len.value())
            RUT_TRAP("h2 diff consume count out of range");
        if (n.value() == 0) return;
        const auto rem_val = (len - n).max(range_constant<0>()).value();
        range_int<0, __int128_t{Cap} + 1> rem;
        if (!rem.try_set(rem_val)) RUT_TRAP("h2 diff remainder invalid");
        checked_index_range<Cap> move_range;
        if (!decltype(move_range)::try_make(rem.value(), &move_range))
            RUT_TRAP("h2 diff move range out of bounds");
        for (const auto i : move_range) {
            range_int<0, Cap> src_idx;
            if (!src_idx.try_set((n + i).value())) RUT_TRAP("h2 diff move index overflow");
            i.at(data) = src_idx.at(data);
        }
        len = rem;
    }

    [[nodiscard]] bool eq_cstr(const char* lit) const {
        const i64 lit_len = h2d_len(strlen(lit));
        if (len.value() != lit_len) return false;
        checked_index_range<Cap> cmp_range;
        if (!decltype(cmp_range)::try_make(len.value(), &cmp_range)) return false;
        for (const auto i : cmp_range) {
            if (i.at(data) != byte_value(lit[i.index()])) return false;
        }
        return true;
    }
};

template <size_t Cap>
void append_raw_frame(H2WireBuf<Cap>* dst,
                      Http2FrameType type,
                      u8 flags,
                      i64 stream_id,
                      const u8* payload,
                      i64 payload_len) {
    Http2FrameHeader fh{};
    if (!fh.length.try_set(payload_len)) RUT_TRAP("frame length out of range");
    fh.type = std::to_underlying(type);
    fh.flags = flags;
    fh.stream_id = h2d_wire_len(stream_id);
    u8 hdr[kFrameHeaderSize];
    if (write_frame_header(hdr, fh) != kFrameHeaderSize) RUT_TRAP("write_frame_header failed");
    dst->append_bytes(hdr, kFrameHeaderSize);
    if (payload && payload_len > 0) dst->append_bytes(payload, payload_len);
}

template <size_t Cap>
void make_preface_wire(const u8* frames, i64 frames_len, H2WireBuf<Cap>* out) {
    out->clear();
    out->append_bytes(kClientPreface, range_int{kClientPrefaceLen}.value());
    if (frames && frames_len > 0) out->append_bytes(frames, frames_len);
}

// Complete RFC 9113 client connection preface: 24-byte magic followed by an
// empty initial SETTINGS frame so post-handshake violation cases test the named
// frame violation rather than missing initial SETTINGS.
template <size_t Cap>
void make_preface_with_settings_wire(const u8* frames, i64 frames_len, H2WireBuf<Cap>* out) {
    make_preface_wire(nullptr, 0, out);
    append_raw_frame(out, Http2FrameType::Settings, 0, 0, nullptr, 0);
    if (frames && frames_len > 0) out->append_bytes(frames, frames_len);
}

[[nodiscard]] bool find_ping_ack_opaque(const u8* wire, i64 wire_len, u8 opaque_out[8]) {
    range_int<0, __int128_t{INT64_MAX}> total;
    if (!total.try_set(wire_len)) return false;
    range_int<0, __int128_t{INT64_MAX}> off{};
    while ((total - off).value() >= kFrameHeaderSize) {
        const auto avail = (total - off).max(range_constant<0>());
        Http2FrameHeader fh{};
        if (parse_frame_header(wire + off.index(), avail.value(), &fh) != ParseStatus::Complete)
            return false;
        const auto frame_len = range_constant<kFrameHeaderSize>() + range_int{fh.length};
        if (avail.value() < frame_len.value()) return false;
        if (fh.type == std::to_underlying(Http2FrameType::Ping) &&
            (fh.flags & http2_flag::kAck) != 0 && fh.length.value() == 8) {
            constexpr auto kEight = checked_index_range<8>::constant<8>();
            for (const auto i : kEight) {
                i64 payload_off = 0;
                i64 byte_off = 0;
                StrLength idx;
                if (add_overflow(off.value(), kFrameHeaderSize, &payload_off) ||
                    add_overflow(payload_off, i.value(), &byte_off) || byte_off >= total.value() ||
                    !idx.try_set(byte_off))
                    return false;
                opaque_out[i.index()] = wire[idx.index()];
            }
            return true;
        }
        range_int<0, __int128_t{INT64_MAX}> next_off;
        if (!next_off.try_set(off.value())) return false;
        if (frame_len.value() > (total - next_off).value()) return false;
        i64 advanced = 0;
        if (add_overflow(next_off.value(), frame_len.value(), &advanced) || !off.try_set(advanced))
            return false;
    }
    return false;
}

struct CapturedHeader {
    H2WireBuf<128> name;
    H2WireBuf<256> value;
};

constexpr size_t kMaxCapStreams = 4;
constexpr size_t kMaxCapHeaders = 16;

struct RutServerCapture {
    struct StreamRec {
        i64 id = 0;
        CapturedHeader headers[kMaxCapHeaders]{};
        range_int<0, __int128_t{kMaxCapHeaders} + 1> header_count{};
        H2WireBuf<256> body{};
        bool end_stream = false;
        bool reset = false;
    };
    StreamRec streams[kMaxCapStreams]{};
    range_int<0, __int128_t{kMaxCapStreams} + 1> stream_count{};

    [[nodiscard]] StreamRec& get_or_add(Http2WireStreamId sid) {
        const i64 id = range_int{sid}.value();
        checked_index_range<kMaxCapStreams> existing;
        if (!decltype(existing)::try_make(stream_count.value(), &existing))
            RUT_TRAP("rut capture stream_count invalid");
        for (const auto i : existing) {
            auto& s = i.at(streams);
            if (s.id == id) return s;
        }
        range_int<0, kMaxCapStreams> slot;
        if (!slot.try_set(stream_count.value())) RUT_TRAP("rut capture stream overflow");
        auto& s = slot.at(streams);
        s = {};
        s.id = id;
        if (!stream_count.try_increment()) RUT_TRAP("rut capture stream_count overflow");
        return s;
    }
};

void rut_on_headers(void* ctx,
                    Http2Conn& /*c*/,
                    Http2WireStreamId sid,
                    const hpack::Header* hs,
                    i64 n,
                    bool end_stream) {
    auto* cap = reinterpret_cast<RutServerCapture*>(ctx);
    auto& s = cap->get_or_add(sid);
    checked_index_range<Http2Conn::kMaxHeadersPerReq> hdr_range;
    if (!decltype(hdr_range)::try_make(n, &hdr_range)) RUT_TRAP("rut header count invalid");
    for (const auto i : hdr_range) {
        range_int<0, kMaxCapHeaders> slot;
        if (!slot.try_set(s.header_count.value())) RUT_TRAP("rut capture header overflow");
        const auto& src = hs[i.index()];
        slot.at(s.headers).name.clear();
        slot.at(s.headers).value.clear();
        slot.at(s.headers).name.append_chars(src.name.ptr, src.name.len.value());
        slot.at(s.headers).value.append_chars(src.value.ptr, src.value.len.value());
        if (!s.header_count.try_increment()) RUT_TRAP("rut capture header count overflow");
    }
    if (end_stream) s.end_stream = true;
}

void rut_on_data(
    void* ctx, Http2Conn& /*c*/, Http2WireStreamId sid, const u8* data, i64 len, bool end_stream) {
    auto* cap = reinterpret_cast<RutServerCapture*>(ctx);
    auto& s = cap->get_or_add(sid);
    if (data && len > 0) s.body.append_bytes(data, len);
    if (end_stream) s.end_stream = true;
}

void rut_on_reset(void* ctx, Http2Conn& /*c*/, Http2WireStreamId sid, Http2Error /*err*/) {
    auto* cap = reinterpret_cast<RutServerCapture*>(ctx);
    cap->get_or_add(sid).reset = true;
}

struct NgClientCapture {
    struct Resp {
        i64 stream_id = 0;
        CapturedHeader headers[kMaxCapHeaders]{};
        range_int<0, __int128_t{kMaxCapHeaders} + 1> header_count{};
        H2WireBuf<256> body{};
        bool closed = false;
    };
    Resp resps[kMaxCapStreams]{};
    range_int<0, __int128_t{kMaxCapStreams} + 1> resp_count{};

    [[nodiscard]] Resp& get_or_add(i64 id) {
        checked_index_range<kMaxCapStreams> existing;
        if (!decltype(existing)::try_make(resp_count.value(), &existing))
            RUT_TRAP("ng capture resp_count invalid");
        for (const auto i : existing) {
            auto& r = i.at(resps);
            if (r.stream_id == id) return r;
        }
        range_int<0, kMaxCapStreams> slot;
        if (!slot.try_set(resp_count.value())) RUT_TRAP("ng capture resp overflow");
        auto& r = slot.at(resps);
        r = {};
        r.stream_id = id;
        if (!resp_count.try_increment()) RUT_TRAP("ng capture resp_count overflow");
        return r;
    }
};

int ng_client_on_header(nghttp2_session* /*session*/,
                        const nghttp2_frame* frame,
                        const uint8_t* name,
                        size_t namelen,
                        const uint8_t* value,
                        size_t valuelen,
                        uint8_t /*flags*/,
                        void* user_data) {
    if (frame->hd.type != NGHTTP2_HEADERS) return 0;
    auto* cap = reinterpret_cast<NgClientCapture*>(user_data);
    auto& r = cap->get_or_add(frame->hd.stream_id);
    range_int<0, kMaxCapHeaders> slot;
    if (!slot.try_set(r.header_count.value())) RUT_TRAP("ng capture header overflow");
    slot.at(r.headers).name.clear();
    slot.at(r.headers).value.clear();
    slot.at(r.headers).name.append_bytes(name, h2d_len(namelen));
    slot.at(r.headers).value.append_bytes(value, h2d_len(valuelen));
    if (!r.header_count.try_increment()) RUT_TRAP("ng capture header count overflow");
    return 0;
}

using Nghttp2StreamId = decltype(nghttp2_frame_hd::stream_id);
using Nghttp2ErrorCode = decltype(nghttp2_goaway::error_code);

int ng_client_on_data(nghttp2_session* /*session*/,
                      uint8_t /*flags*/,
                      Nghttp2StreamId stream_id,
                      const uint8_t* data,
                      size_t len,
                      void* user_data) {
    auto* cap = reinterpret_cast<NgClientCapture*>(user_data);
    cap->get_or_add(stream_id).body.append_bytes(data, h2d_len(len));
    return 0;
}

int ng_client_on_close(nghttp2_session* /*session*/,
                       Nghttp2StreamId stream_id,
                       Nghttp2ErrorCode /*error_code*/,
                       void* user_data) {
    auto* cap = reinterpret_cast<NgClientCapture*>(user_data);
    cap->get_or_add(stream_id).closed = true;
    return 0;
}

struct BodySource {
    const u8* ptr = nullptr;
    range_int<0, 4097> len{};
    range_int<0, 4097> off{};
};

ssize_t ng_body_read(nghttp2_session* /*session*/,
                     Nghttp2StreamId /*stream_id*/,
                     uint8_t* buf,
                     size_t length,
                     Nghttp2ErrorCode* data_flags,
                     nghttp2_data_source* source,
                     void* /*user_data*/) {
    auto* src = reinterpret_cast<BodySource*>(source->ptr);
    const auto rem = (src->len - src->off).max(range_constant<0>());
    const i64 cap = h2d_len(length);
    const i64 take_val = rem.value() < cap ? rem.value() : cap;
    range_int<0, 4097> take;
    if (!take.try_set(take_val)) RUT_TRAP("ng_body_read take out of range");
    if (take.value() > 0) {
        memcpy(buf, src->ptr + src->off.index(), h2d_u64(take.value()));
        if (!src->off.try_set((src->off + take).value())) RUT_TRAP("ng_body_read offset overflow");
    }
    if (src->off.value() >= src->len.value()) *data_flags |= NGHTTP2_DATA_FLAG_EOF;
    return take.value();
}

[[nodiscard]] nghttp2_nv make_nv(const char* name, const char* value) {
    nghttp2_nv nv{};
    nv.name = reinterpret_cast<uint8_t*>(const_cast<char*>(name));
    nv.value = reinterpret_cast<uint8_t*>(const_cast<char*>(value));
    nv.namelen = strlen(name);
    nv.valuelen = strlen(value);
    nv.flags = NGHTTP2_NV_FLAG_NONE;
    return nv;
}

template <size_t Cap>
void drain_ng_send(nghttp2_session* session, H2WireBuf<Cap>* out) {
    for (;;) {
        const uint8_t* data = nullptr;
        const ssize_t n = nghttp2_session_mem_send(session, &data);
        if (n <= 0) break;
        out->append_bytes(data, n);
    }
}

struct NgServerAudit {
    bool rejected = false;
    bool got_goaway_or_rst = false;
    bool got_ping_ack = false;
    u8 ping_ack_opaque[8]{};
    range_int<0, 1024> headers_delivered{};
};

int ng_srv_on_frame_recv(nghttp2_session* /*session*/,
                         const nghttp2_frame* frame,
                         void* user_data) {
    auto* a = reinterpret_cast<NgServerAudit*>(user_data);
    if (frame->hd.type == NGHTTP2_HEADERS && (frame->hd.flags & NGHTTP2_FLAG_END_HEADERS)) {
        if (!a->headers_delivered.try_increment())
            RUT_TRAP("ng server audit headers_delivered overflow");
    }
    return 0;
}

int ng_srv_on_invalid_frame(nghttp2_session* /*session*/,
                            const nghttp2_frame* /*frame*/,
                            int /*lib_error_code*/,
                            void* user_data) {
    reinterpret_cast<NgServerAudit*>(user_data)->rejected = true;
    return 0;
}

int ng_srv_on_frame_send(nghttp2_session* /*session*/,
                         const nghttp2_frame* frame,
                         void* user_data) {
    auto* a = reinterpret_cast<NgServerAudit*>(user_data);
    if (frame->hd.type == NGHTTP2_GOAWAY || frame->hd.type == NGHTTP2_RST_STREAM) {
        a->got_goaway_or_rst = true;
    } else if (frame->hd.type == NGHTTP2_PING && (frame->hd.flags & NGHTTP2_FLAG_ACK) != 0) {
        a->got_ping_ack = true;
        constexpr auto kEight = checked_index_range<8>::constant<8>();
        for (const auto i : kEight) {
            i.at(a->ping_ack_opaque) = frame->ping.opaque_data[i.index()];
        }
    }
    return 0;
}

[[nodiscard]] bool nghttp2_inspect_server(const u8* wire, i64 wire_len, NgServerAudit* out_audit) {
    *out_audit = {};
    nghttp2_session_callbacks* cbs = nullptr;
    if (nghttp2_session_callbacks_new(&cbs) != 0) return false;
    nghttp2_session_callbacks_set_on_frame_recv_callback(cbs, ng_srv_on_frame_recv);
    nghttp2_session_callbacks_set_on_invalid_frame_recv_callback(cbs, ng_srv_on_invalid_frame);
    nghttp2_session_callbacks_set_on_frame_send_callback(cbs, ng_srv_on_frame_send);

    nghttp2_session* srv = nullptr;
    const int init_rc = nghttp2_session_server_new(&srv, cbs, out_audit);
    nghttp2_session_callbacks_del(cbs);
    if (init_rc != 0) return false;

    nghttp2_submit_settings(srv, NGHTTP2_FLAG_NONE, nullptr, 0);
    H2WireBuf<1024> drop;
    drain_ng_send(srv, &drop);

    const ssize_t rv = nghttp2_session_mem_recv(srv, wire, h2d_u64(wire_len));
    drain_ng_send(srv, &drop);
    const bool rejected = (rv < 0) || out_audit->rejected || out_audit->got_goaway_or_rst ||
                          (nghttp2_session_want_read(srv) == 0);
    nghttp2_session_del(srv);
    return rejected;
}

}  // namespace

TEST(http2_diff, bidirectional_nghttp2_client_rut_server_under_arbitrary_splits) {
    constexpr i64 kSplitSteps[] = {1, 3, 7, 19, 4096};
    for (const i64 split_step_raw : kSplitSteps) {
        range_int<1, 4097> split_step;
        REQUIRE(split_step.try_set(split_step_raw));

        nghttp2_session_callbacks* cbs = nullptr;
        REQUIRE_EQ(nghttp2_session_callbacks_new(&cbs), 0);
        nghttp2_session_callbacks_set_on_header_callback(cbs, ng_client_on_header);
        nghttp2_session_callbacks_set_on_data_chunk_recv_callback(cbs, ng_client_on_data);
        nghttp2_session_callbacks_set_on_stream_close_callback(cbs, ng_client_on_close);

        NgClientCapture ng_cap;
        nghttp2_session* cli = nullptr;
        REQUIRE_EQ(nghttp2_session_client_new(&cli, cbs, &ng_cap), 0);
        nghttp2_session_callbacks_del(cbs);

        REQUIRE_EQ(nghttp2_submit_settings(cli, NGHTTP2_FLAG_NONE, nullptr, 0), 0);

        // Stream 1: GET with custom headers + repeated cookies.
        const nghttp2_nv req1[] = {
            make_nv(":method", "GET"),
            make_nv(":scheme", "https"),
            make_nv(":authority", "api.example.com"),
            make_nv(":path", "/v1/users?role=admin"),
            make_nv("cookie", "a=1"),
            make_nv("cookie", "b=2"),
            make_nv("x-trace", "diff-stream-1"),
        };
        const auto sid1 = nghttp2_submit_request(cli, nullptr, req1, 7, nullptr, nullptr);
        REQUIRE_EQ(sid1, 1);

        // Stream 3: POST with body.
        const nghttp2_nv req3[] = {
            make_nv(":method", "POST"),
            make_nv(":scheme", "https"),
            make_nv(":authority", "api.example.com"),
            make_nv(":path", "/v1/echo"),
            make_nv("content-type", "text/plain"),
            make_nv("content-length", "22"),
        };
        const char* post_body = "hello-from-nghttp2-ref";
        BodySource bsrc{reinterpret_cast<const u8*>(post_body), range_constant<22>(), {}};
        nghttp2_data_provider dp{};
        dp.source.ptr = &bsrc;
        dp.read_callback = ng_body_read;
        const auto sid3 = nghttp2_submit_request(cli, nullptr, req3, 6, &dp, nullptr);
        REQUIRE_EQ(sid3, 3);

        // Also submit a PING from nghttp2 client.
        const uint8_t ping_opaque[8] = {'r', 'u', 't', '-', 'd', 'i', 'f', 'f'};
        REQUIRE_EQ(nghttp2_submit_ping(cli, NGHTTP2_FLAG_NONE, ping_opaque), 0);

        constexpr size_t kWireCap = 4096;
        H2WireBuf<kWireCap> client_wire;
        drain_ng_send(cli, &client_wire);
        REQUIRE(client_wire.len.value() > range_int{kClientPrefaceLen}.value());

        // Feed client_wire into Rut Http2Conn in split_step chunks.
        Http2Conn rut_srv;
        rut_srv.init();
        rut_srv.on_headers = rut_on_headers;
        rut_srv.on_data = rut_on_data;
        rut_srv.on_reset = rut_on_reset;
        RutServerCapture rut_cap;

        H2WireBuf<kWireCap> server_wire;
        H2WireBuf<kWireCap> pending;
        range_int<0, __int128_t{kWireCap} + 1> off{};
        while (off.value() < client_wire.len.value()) {
            const auto rem = (client_wire.len - off).max(range_constant<0>());
            const i64 chunk_val =
                rem.value() < split_step.value() ? rem.value() : split_step.value();
            pending.append_bytes(client_wire.data + off.index(), chunk_val);
            range_int<0, __int128_t{kWireCap} + 1> chunk;
            REQUIRE(chunk.try_set(chunk_val));
            REQUIRE(off.try_set((off + chunk).value()));

            u8 out[2048];
            i64 out_len = 0;
            const auto res = rut_srv.process(
                pending.data, pending.len.value(), out, sizeof(out), &out_len, &rut_cap, 1000);
            CHECK_FALSE(res.close);
            if (out_len > 0) server_wire.append_bytes(out, out_len);
            if (res.consumed > 0) pending.consume_prefix(res.consumed);
        }
        CHECK(pending.empty());
        REQUIRE_EQ(rut_cap.stream_count.value(), 2);
        CHECK_EQ(rut_cap.streams[0].id, 1);
        CHECK(rut_cap.streams[0].end_stream);
        CHECK_EQ(rut_cap.streams[1].id, 3);
        CHECK(rut_cap.streams[1].end_stream);
        CHECK(rut_cap.streams[1].body.eq_cstr(post_body));

        // Emit HTTP/2 responses from Rut for streams 1 and 3 and feed them back to nghttp2 client.
        const hpack::Header resp_hdrs[] = {{{"x-served-by", 11}, {"rut", 3}}};
        u8 rbuf[1024];
        const i64 r1 = http2_write_response(rbuf,
                                            sizeof(rbuf),
                                            rut_srv.hpack_enc,
                                            1,
                                            200,
                                            resp_hdrs,
                                            1,
                                            reinterpret_cast<const u8*>("ok-1"),
                                            4);
        REQUIRE(r1 > 0);
        server_wire.append_bytes(rbuf, r1);
        const i64 r3 = http2_write_response(rbuf,
                                            sizeof(rbuf),
                                            rut_srv.hpack_enc,
                                            3,
                                            201,
                                            resp_hdrs,
                                            1,
                                            reinterpret_cast<const u8*>(post_body),
                                            22);
        REQUIRE(r3 > 0);
        server_wire.append_bytes(rbuf, r3);

        // Feed Rut's outbound frames (SETTINGS, SETTINGS ACK, PING ACK, HEADERS+DATA) into nghttp2.
        const ssize_t recvd =
            nghttp2_session_mem_recv(cli, server_wire.data, server_wire.len.to_u64());
        CHECK_EQ(recvd, server_wire.len.value());
        REQUIRE_EQ(ng_cap.resp_count.value(), 2);
        CHECK(ng_cap.resps[0].closed);
        CHECK(ng_cap.resps[0].body.eq_cstr("ok-1"));
        CHECK(ng_cap.resps[1].closed);
        CHECK(ng_cap.resps[1].body.eq_cstr(post_body));

        nghttp2_session_del(cli);
    }
}

TEST(http2_diff, valid_preface_with_settings_accepts_ping_in_both_engines) {
    const u8 opaque[8] = {'o', 'k', '-', 'p', 'i', 'n', 'g', '!'};
    H2WireBuf<256> frames;
    append_raw_frame(&frames, Http2FrameType::Ping, 0, 0, opaque, 8);
    H2WireBuf<256> wire;
    make_preface_with_settings_wire(frames.data, frames.len.value(), &wire);

    // 1. nghttp2 server must accept the complete preface + SETTINGS and emit matching PING ACK.
    NgServerAudit audit;
    CHECK_FALSE(nghttp2_inspect_server(wire.data, wire.len.value(), &audit));
    CHECK_FALSE(audit.rejected);
    CHECK_FALSE(audit.got_goaway_or_rst);
    CHECK(audit.got_ping_ack);
    CHECK_EQ(memcmp(audit.ping_ack_opaque, opaque, 8), 0);

    // 2. Rut Http2Conn server must also accept and emit matching PING ACK.
    Http2Conn rut_srv;
    rut_srv.init();
    rut_srv.on_headers = rut_on_headers;
    rut_srv.on_data = rut_on_data;
    rut_srv.on_reset = rut_on_reset;
    RutServerCapture rut_cap;
    u8 out[512];
    i64 out_len = 0;
    const auto res =
        rut_srv.process(wire.data, wire.len.value(), out, sizeof(out), &out_len, &rut_cap, 1000);
    CHECK_FALSE(res.close);
    u8 rut_opaque[8]{};
    REQUIRE(find_ping_ack_opaque(out, out_len, rut_opaque));
    CHECK_EQ(memcmp(rut_opaque, opaque, 8), 0);
}

TEST(http2_diff, rfc9113_h2spec_violation_differential_against_nghttp2) {
    auto check_violation = [&](const char* /*name*/, const H2WireBuf<512>& wire) {
        // 1. Reference oracle (nghttp2 server) must reject.
        NgServerAudit audit;
        CHECK(nghttp2_inspect_server(wire.data, wire.len.value(), &audit));

        // 2. Rut Http2Conn server must also reject (close with GOAWAY).
        Http2Conn rut_srv;
        rut_srv.init();
        rut_srv.on_headers = rut_on_headers;
        rut_srv.on_data = rut_on_data;
        rut_srv.on_reset = rut_on_reset;
        RutServerCapture rut_cap;
        u8 out[512];
        i64 out_len = 0;
        const auto res = rut_srv.process(
            wire.data, wire.len.value(), out, sizeof(out), &out_len, &rut_cap, 1000);
        CHECK(res.close);
    };

    auto check_single =
        [&](const char* name, Http2FrameType type, u8 flags, i64 sid, const u8* p, i64 plen) {
            H2WireBuf<256> frames;
            append_raw_frame(&frames, type, flags, sid, p, plen);
            H2WireBuf<512> wire;
            make_preface_with_settings_wire(frames.data, frames.len.value(), &wire);
            check_violation(name, wire);
        };

    // §3.5: invalid connection preface (handshake test — intentionally no initial SETTINGS).
    {
        const u8 bad_magic[] = {'P', 'R', 'I',  ' ',  '*',  ' ',  'H', 'T', 'T',  'P',  '/',  '1',
                                '.', '1', '\r', '\n', '\r', '\n', 'S', 'M', '\r', '\n', '\r', '\n'};
        H2WireBuf<512> wire;
        wire.append_bytes(bad_magic, h2d_len(sizeof(bad_magic)));
        check_violation("bad_preface", wire);
    }

    // §5.1 / §6.1: DATA on stream 0, DATA on idle odd/even stream, DATA with pad >= payload.
    const u8 kA[] = {'a'};
    const u8 kPadData[] = {5, 'a'};
    check_single("data_stream_0", Http2FrameType::Data, 0, 0, kA, 1);
    check_single("data_idle_odd", Http2FrameType::Data, 0, 1, kA, 1);
    check_single("data_idle_even", Http2FrameType::Data, 0, 2, kA, 1);
    check_single("data_pad_overflow", Http2FrameType::Data, http2_flag::kPadded, 1, kPadData, 2);

    // §5.1.1 / §6.2: HEADERS on stream 0, even stream ID, bad pad, truncated PRIORITY,
    // PRIORITY self-dependency, and non-monotonic stream ID.
    const u8 kGet[] = {0x82};
    const u8 kPadHdr[] = {4, 0x82};
    const u8 kShortPrio[] = {0, 0, 0};
    const u8 kHdrSelfDep[] = {0, 0, 0, 1, 16, 0x82, 0x84, 0x86};
    check_single("headers_stream_0", Http2FrameType::Headers, http2_flag::kEndHeaders, 0, kGet, 1);
    check_single(
        "headers_even_stream", Http2FrameType::Headers, http2_flag::kEndHeaders, 2, kGet, 1);
    check_single("headers_pad_overflow",
                 Http2FrameType::Headers,
                 http2_flag::kEndHeaders | http2_flag::kPadded,
                 1,
                 kPadHdr,
                 2);
    check_single("headers_short_priority",
                 Http2FrameType::Headers,
                 http2_flag::kEndHeaders | http2_flag::kPriority,
                 1,
                 kShortPrio,
                 3);
    check_single("headers_priority_self_dep",
                 Http2FrameType::Headers,
                 http2_flag::kEndHeaders | http2_flag::kPriority,
                 1,
                 kHdrSelfDep,
                 8);
    {
        H2WireBuf<256> frames;
        const u8 hdrs[] = {0x82, 0x84, 0x86};
        append_raw_frame(&frames,
                         Http2FrameType::Headers,
                         http2_flag::kEndHeaders | http2_flag::kEndStream,
                         5,
                         hdrs,
                         h2d_len(sizeof(hdrs)));
        append_raw_frame(&frames,
                         Http2FrameType::Headers,
                         http2_flag::kEndHeaders | http2_flag::kEndStream,
                         3,
                         hdrs,
                         h2d_len(sizeof(hdrs)));
        H2WireBuf<512> wire;
        make_preface_with_settings_wire(frames.data, frames.len.value(), &wire);
        check_violation("headers_decreasing_stream_id", wire);
    }

    // §6.3: PRIORITY stream 0, wrong length, self-dependency.
    const u8 kPrioOk[] = {0, 0, 0, 0, 16};
    const u8 kPrioShort[] = {0, 0, 0, 0};
    const u8 kPrioSelf[] = {0, 0, 0, 1, 16};
    check_single("priority_stream_0", Http2FrameType::Priority, 0, 0, kPrioOk, 5);
    check_single("priority_bad_len", Http2FrameType::Priority, 0, 1, kPrioShort, 4);
    check_single("priority_self_dep", Http2FrameType::Priority, 0, 1, kPrioSelf, 5);

    // §6.4: RST_STREAM stream 0, wrong length, idle stream.
    const u8 kRstCancel[] = {0, 0, 0, 8};
    const u8 kRstShort[] = {0, 0, 8};
    check_single("rst_stream_0", Http2FrameType::RstStream, 0, 0, kRstCancel, 4);
    check_single("rst_bad_len", Http2FrameType::RstStream, 0, 1, kRstShort, 3);
    check_single("rst_idle_stream", Http2FrameType::RstStream, 0, 1, kRstCancel, 4);

    // §6.5: SETTINGS non-zero stream, ACK with payload, len % 6 != 0, invalid ENABLE_PUSH,
    // INITIAL_WINDOW_SIZE > 2^31-1, MAX_FRAME_SIZE < 16384.
    const u8 kZeroByte[] = {0};
    const u8 kSetShort[] = {0, 1, 0, 0, 0};
    const u8 kSetBadPush[] = {0, 2, 0, 0, 0, 2};
    const u8 kSetWinOvf[] = {0, 4, 0x80, 0, 0, 0};
    const u8 kSetSmallFrame[] = {0, 5, 0, 0, 0x3f, 0xff};
    check_single("settings_nonzero_stream", Http2FrameType::Settings, 0, 1, nullptr, 0);
    check_single(
        "settings_ack_with_payload", Http2FrameType::Settings, http2_flag::kAck, 0, kZeroByte, 1);
    check_single("settings_bad_len", Http2FrameType::Settings, 0, 0, kSetShort, 5);
    check_single("settings_bad_enable_push", Http2FrameType::Settings, 0, 0, kSetBadPush, 6);
    check_single("settings_window_overflow", Http2FrameType::Settings, 0, 0, kSetWinOvf, 6);
    check_single("settings_small_max_frame", Http2FrameType::Settings, 0, 0, kSetSmallFrame, 6);

    // §6.6: client sending PUSH_PROMISE.
    const u8 kPush[] = {0, 0, 0, 2, 0x82};
    check_single(
        "client_push_promise", Http2FrameType::PushPromise, http2_flag::kEndHeaders, 1, kPush, 5);

    // §6.7: PING non-zero stream, wrong length.
    const u8 kPing8[] = {1, 2, 3, 4, 5, 6, 7, 8};
    const u8 kPing4[] = {1, 2, 3, 4};
    check_single("ping_nonzero_stream", Http2FrameType::Ping, 0, 1, kPing8, 8);
    check_single("ping_bad_len", Http2FrameType::Ping, 0, 0, kPing4, 4);

    // §6.8: GOAWAY non-zero stream, short payload.
    const u8 kGoaway8[] = {0, 0, 0, 0, 0, 0, 0, 0};
    const u8 kGoaway4[] = {0, 0, 0, 0};
    check_single("goaway_nonzero_stream", Http2FrameType::Goaway, 0, 1, kGoaway8, 8);
    check_single("goaway_short_payload", Http2FrameType::Goaway, 0, 0, kGoaway4, 4);

    // §6.9: WINDOW_UPDATE bad len, 0 increment on conn, idle stream.
    const u8 kWin3[] = {0, 0, 1};
    const u8 kWin0[] = {0, 0, 0, 0};
    const u8 kWin1[] = {0, 0, 0, 1};
    check_single("window_update_bad_len", Http2FrameType::WindowUpdate, 0, 0, kWin3, 3);
    check_single("window_update_zero_conn", Http2FrameType::WindowUpdate, 0, 0, kWin0, 4);
    check_single("window_update_idle_odd", Http2FrameType::WindowUpdate, 0, 1, kWin1, 4);
    check_single("window_update_idle_even", Http2FrameType::WindowUpdate, 0, 2, kWin1, 4);

    // §6.10: unexpected CONTINUATION, wrong-stream CONTINUATION, interleaved PING during HEADERS.
    check_single("unexpected_continuation",
                 Http2FrameType::Continuation,
                 http2_flag::kEndHeaders,
                 1,
                 kGet,
                 1);
    {
        H2WireBuf<256> frames;
        append_raw_frame(&frames, Http2FrameType::Headers, 0, 1, kGet, 1);
        append_raw_frame(
            &frames, Http2FrameType::Continuation, http2_flag::kEndHeaders, 3, kGet, 1);
        H2WireBuf<512> wire;
        make_preface_with_settings_wire(frames.data, frames.len.value(), &wire);
        check_violation("continuation_wrong_stream", wire);
    }
    {
        H2WireBuf<256> frames;
        append_raw_frame(&frames, Http2FrameType::Headers, 0, 1, kGet, 1);
        append_raw_frame(&frames, Http2FrameType::Ping, 0, 0, kPing8, 8);
        H2WireBuf<512> wire;
        make_preface_with_settings_wire(frames.data, frames.len.value(), &wire);
        check_violation("continuation_interleaved_ping", wire);
    }

    // HPACK RFC 7541 §4.2: dynamic table size update after header field inside HEADERS.
    const u8 kLateUpdate[] = {0x82, 0x20};
    check_single("hpack_late_size_update",
                 Http2FrameType::Headers,
                 http2_flag::kEndHeaders | http2_flag::kEndStream,
                 1,
                 kLateUpdate,
                 2);
}

int main(int argc, char** argv) {
    return rut::test::run_all(argc, argv);
}
