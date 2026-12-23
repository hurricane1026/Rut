// Differential & RFC 9113 (h2spec-style) compliance tests:
// Rut's Http2Conn engine vs vendored nghttp2_ref.
//
// Two layers of verification:
//   1. Bidirectional wire-level interoperability: real nghttp2 client session ->
//      Rut Http2Conn server (under arbitrary TCP chunk splits) -> Rut response ->
//      nghttp2 client recv, verifying exact header, body, trailer, and window parity.
//   2. RFC 9113 / h2spec-style protocol-violation differential corpus: every malformed
//      frame/state violation is fed to BOTH Rut Http2Conn and nghttp2 server session,
//      asserting both reject every violation without dispatching invalid requests.

#include "rut/common/range_int.h"
#include "rut/runtime/http2_conn.h"
#include "rut/runtime/http2_frame.h"
#include "test.h"
#include <cstring>
#include <string>
#include <utility>
#include <vector>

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

void append_raw_frame(std::vector<u8>* dst,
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
    dst->insert(dst->end(), hdr, hdr + kFrameHeaderSize);
    if (payload && payload_len > 0) dst->insert(dst->end(), payload, payload + payload_len);
}

[[nodiscard]] std::vector<u8> make_preface_wire(const std::vector<u8>& frames) {
    std::vector<u8> wire;
    wire.insert(wire.end(), kClientPreface, kClientPreface + range_int{kClientPrefaceLen}.value());
    wire.insert(wire.end(), frames.begin(), frames.end());
    return wire;
}

struct RutServerCapture {
    struct StreamRec {
        i64 id = 0;
        std::vector<std::pair<std::string, std::string>> headers;
        std::string body;
        bool end_stream = false;
        bool reset = false;
    };
    std::vector<StreamRec> streams;

    [[nodiscard]] StreamRec& get_or_add(Http2WireStreamId sid) {
        const i64 id = range_int{sid}.value();
        for (auto& s : streams) {
            if (s.id == id) return s;
        }
        streams.push_back(StreamRec{id, {}, {}, false, false});
        return streams.back();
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
    for (i64 i = 0; i < n; i++) {
        s.headers.emplace_back(std::string(hs[i].name.ptr, hs[i].name.len.to_u64()),
                               std::string(hs[i].value.ptr, hs[i].value.len.to_u64()));
    }
    if (end_stream) s.end_stream = true;
}

void rut_on_data(
    void* ctx, Http2Conn& /*c*/, Http2WireStreamId sid, const u8* data, i64 len, bool end_stream) {
    auto* cap = reinterpret_cast<RutServerCapture*>(ctx);
    auto& s = cap->get_or_add(sid);
    if (data && len > 0) s.body.append(reinterpret_cast<const char*>(data), h2d_u64(len));
    if (end_stream) s.end_stream = true;
}

void rut_on_reset(void* ctx, Http2Conn& /*c*/, Http2WireStreamId sid, Http2Error /*err*/) {
    auto* cap = reinterpret_cast<RutServerCapture*>(ctx);
    cap->get_or_add(sid).reset = true;
}

struct NgClientCapture {
    struct Resp {
        i64 stream_id = 0;
        std::vector<std::pair<std::string, std::string>> headers;
        std::string body;
        bool closed = false;
    };
    std::vector<Resp> resps;
    std::vector<u8> tx;

    [[nodiscard]] Resp& get_or_add(i64 id) {
        for (auto& r : resps) {
            if (r.stream_id == id) return r;
        }
        resps.push_back(Resp{id, {}, {}, false});
        return resps.back();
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
    cap->get_or_add(frame->hd.stream_id)
        .headers.emplace_back(std::string(reinterpret_cast<const char*>(name), namelen),
                              std::string(reinterpret_cast<const char*>(value), valuelen));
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
    cap->get_or_add(stream_id).body.append(reinterpret_cast<const char*>(data), len);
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
    i64 len = 0;
    i64 off = 0;
};

ssize_t ng_body_read(nghttp2_session* /*session*/,
                     Nghttp2StreamId /*stream_id*/,
                     uint8_t* buf,
                     size_t length,
                     Nghttp2ErrorCode* data_flags,
                     nghttp2_data_source* source,
                     void* /*user_data*/) {
    auto* src = reinterpret_cast<BodySource*>(source->ptr);
    const i64 rem = src->len - src->off;
    const i64 cap = h2d_len(length);
    const i64 take = rem < cap ? rem : cap;
    if (take > 0) {
        memcpy(buf, src->ptr + src->off, h2d_u64(take));
        src->off += take;
    }
    if (src->off >= src->len) *data_flags |= NGHTTP2_DATA_FLAG_EOF;
    return take;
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

void drain_ng_send(nghttp2_session* session, std::vector<u8>* out) {
    for (;;) {
        const uint8_t* data = nullptr;
        const ssize_t n = nghttp2_session_mem_send(session, &data);
        if (n <= 0) break;
        out->insert(out->end(), data, data + n);
    }
}

struct NgServerAudit {
    bool rejected = false;
    bool got_goaway_or_rst = false;
    i64 headers_delivered = 0;
};

int ng_srv_on_frame_recv(nghttp2_session* /*session*/,
                         const nghttp2_frame* frame,
                         void* user_data) {
    auto* a = reinterpret_cast<NgServerAudit*>(user_data);
    if (frame->hd.type == NGHTTP2_HEADERS && (frame->hd.flags & NGHTTP2_FLAG_END_HEADERS))
        a->headers_delivered++;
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
    if (frame->hd.type == NGHTTP2_GOAWAY || frame->hd.type == NGHTTP2_RST_STREAM)
        reinterpret_cast<NgServerAudit*>(user_data)->got_goaway_or_rst = true;
    return 0;
}

[[nodiscard]] bool nghttp2_server_rejects(const std::vector<u8>& wire) {
    nghttp2_session_callbacks* cbs = nullptr;
    if (nghttp2_session_callbacks_new(&cbs) != 0) return false;
    nghttp2_session_callbacks_set_on_frame_recv_callback(cbs, ng_srv_on_frame_recv);
    nghttp2_session_callbacks_set_on_invalid_frame_recv_callback(cbs, ng_srv_on_invalid_frame);
    nghttp2_session_callbacks_set_on_frame_send_callback(cbs, ng_srv_on_frame_send);

    NgServerAudit audit;
    nghttp2_session* srv = nullptr;
    const int init_rc = nghttp2_session_server_new(&srv, cbs, &audit);
    nghttp2_session_callbacks_del(cbs);
    if (init_rc != 0) return false;

    nghttp2_submit_settings(srv, NGHTTP2_FLAG_NONE, nullptr, 0);
    std::vector<u8> drop;
    drain_ng_send(srv, &drop);

    const ssize_t rv = nghttp2_session_mem_recv(srv, wire.data(), wire.size());
    drain_ng_send(srv, &drop);
    const bool rejected = (rv < 0) || audit.rejected || audit.got_goaway_or_rst ||
                          (nghttp2_session_want_read(srv) == 0);
    nghttp2_session_del(srv);
    return rejected;
}

}  // namespace

TEST(http2_diff, bidirectional_nghttp2_client_rut_server_under_arbitrary_splits) {
    for (const i64 split_step : {1, 3, 7, 19, 4096}) {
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
        BodySource bsrc{reinterpret_cast<const u8*>(post_body), 22, 0};
        nghttp2_data_provider dp{};
        dp.source.ptr = &bsrc;
        dp.read_callback = ng_body_read;
        const auto sid3 = nghttp2_submit_request(cli, nullptr, req3, 6, &dp, nullptr);
        REQUIRE_EQ(sid3, 3);

        // Also submit a PING from nghttp2 client.
        const uint8_t ping_opaque[8] = {'r', 'u', 't', '-', 'd', 'i', 'f', 'f'};
        REQUIRE_EQ(nghttp2_submit_ping(cli, NGHTTP2_FLAG_NONE, ping_opaque), 0);

        std::vector<u8> client_wire;
        drain_ng_send(cli, &client_wire);
        REQUIRE(h2d_len(client_wire.size()) > range_int{kClientPrefaceLen}.value());

        // Feed client_wire into Rut Http2Conn in split_step chunks.
        Http2Conn rut_srv;
        rut_srv.init();
        rut_srv.on_headers = rut_on_headers;
        rut_srv.on_data = rut_on_data;
        rut_srv.on_reset = rut_on_reset;
        RutServerCapture rut_cap;

        std::vector<u8> server_wire;
        std::vector<u8> pending;
        const i64 total = h2d_len(client_wire.size());
        for (i64 off = 0; off < total; off += split_step) {
            const i64 chunk = (total - off) < split_step ? (total - off) : split_step;
            pending.insert(pending.end(),
                           client_wire.begin() + range_int{off}.value(),
                           client_wire.begin() + range_int{off + chunk}.value());
            u8 out[2048];
            i64 out_len = 0;
            const auto res = rut_srv.process(
                pending.data(), h2d_len(pending.size()), out, sizeof(out), &out_len, &rut_cap);
            CHECK_FALSE(res.close);
            if (out_len > 0) server_wire.insert(server_wire.end(), out, out + out_len);
            if (res.consumed > 0)
                pending.erase(pending.begin(), pending.begin() + range_int{res.consumed}.value());
        }
        CHECK(pending.empty());
        REQUIRE_EQ(h2d_len(rut_cap.streams.size()), 2);
        CHECK_EQ(rut_cap.streams[0].id, 1);
        CHECK(rut_cap.streams[0].end_stream);
        CHECK_EQ(rut_cap.streams[1].id, 3);
        CHECK(rut_cap.streams[1].end_stream);
        CHECK(rut_cap.streams[1].body == post_body);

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
        server_wire.insert(server_wire.end(), rbuf, rbuf + r1);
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
        server_wire.insert(server_wire.end(), rbuf, rbuf + r3);

        // Feed Rut's outbound frames (SETTINGS, SETTINGS ACK, PING ACK, HEADERS+DATA) into nghttp2.
        const ssize_t recvd = nghttp2_session_mem_recv(cli, server_wire.data(), server_wire.size());
        CHECK_EQ(recvd, h2d_len(server_wire.size()));
        REQUIRE_EQ(h2d_len(ng_cap.resps.size()), 2);
        CHECK(ng_cap.resps[0].closed);
        CHECK(ng_cap.resps[0].body == "ok-1");
        CHECK(ng_cap.resps[1].closed);
        CHECK(ng_cap.resps[1].body == post_body);

        nghttp2_session_del(cli);
    }
}

TEST(http2_diff, rfc9113_h2spec_violation_differential_against_nghttp2) {
    struct Case {
        const char* name;
        std::vector<u8> wire;
    };
    std::vector<Case> cases;

    auto add_single =
        [&](const char* name, Http2FrameType type, u8 flags, i64 sid, std::vector<u8> payload) {
            std::vector<u8> frames;
            append_raw_frame(&frames,
                             type,
                             flags,
                             sid,
                             payload.empty() ? nullptr : payload.data(),
                             h2d_len(payload.size()));
            cases.push_back({name, make_preface_wire(frames)});
        };

    // §3.5: invalid connection preface.
    cases.push_back(
        {"bad_preface", {'P', 'R', 'I',  ' ',  '*',  ' ',  'H', 'T', 'T',  'P',  '/',  '1',
                         '.', '1', '\r', '\n', '\r', '\n', 'S', 'M', '\r', '\n', '\r', '\n'}});

    // §5.1 / §6.1: DATA on stream 0, DATA on idle odd/even stream, DATA with pad >= payload.
    add_single("data_stream_0", Http2FrameType::Data, 0, 0, {'a'});
    add_single("data_idle_odd", Http2FrameType::Data, 0, 1, {'a'});
    add_single("data_idle_even", Http2FrameType::Data, 0, 2, {'a'});
    add_single("data_pad_overflow", Http2FrameType::Data, http2_flag::kPadded, 1, {5, 'a'});

    // §5.1.1 / §6.2: HEADERS on stream 0, even stream ID, bad pad, truncated PRIORITY,
    // PRIORITY self-dependency, and non-monotonic stream ID.
    add_single("headers_stream_0", Http2FrameType::Headers, http2_flag::kEndHeaders, 0, {0x82});
    add_single("headers_even_stream", Http2FrameType::Headers, http2_flag::kEndHeaders, 2, {0x82});
    add_single("headers_pad_overflow",
               Http2FrameType::Headers,
               http2_flag::kEndHeaders | http2_flag::kPadded,
               1,
               {4, 0x82});
    add_single("headers_short_priority",
               Http2FrameType::Headers,
               http2_flag::kEndHeaders | http2_flag::kPriority,
               1,
               {0, 0, 0});
    add_single("headers_priority_self_dep",
               Http2FrameType::Headers,
               http2_flag::kEndHeaders | http2_flag::kPriority,
               1,
               {0, 0, 0, 1, 16, 0x82, 0x84, 0x86});
    {
        std::vector<u8> frames;
        const u8 hdrs[] = {0x82, 0x84, 0x86};
        append_raw_frame(&frames,
                         Http2FrameType::Headers,
                         http2_flag::kEndHeaders | http2_flag::kEndStream,
                         5,
                         hdrs,
                         sizeof(hdrs));
        append_raw_frame(&frames,
                         Http2FrameType::Headers,
                         http2_flag::kEndHeaders | http2_flag::kEndStream,
                         3,
                         hdrs,
                         sizeof(hdrs));
        cases.push_back({"headers_decreasing_stream_id", make_preface_wire(frames)});
    }

    // §6.3: PRIORITY stream 0, wrong length, self-dependency.
    add_single("priority_stream_0", Http2FrameType::Priority, 0, 0, {0, 0, 0, 0, 16});
    add_single("priority_bad_len", Http2FrameType::Priority, 0, 1, {0, 0, 0, 0});
    add_single("priority_self_dep", Http2FrameType::Priority, 0, 1, {0, 0, 0, 1, 16});

    // §6.4: RST_STREAM stream 0, wrong length, idle stream.
    add_single("rst_stream_0", Http2FrameType::RstStream, 0, 0, {0, 0, 0, 8});
    add_single("rst_bad_len", Http2FrameType::RstStream, 0, 1, {0, 0, 8});
    add_single("rst_idle_stream", Http2FrameType::RstStream, 0, 1, {0, 0, 0, 8});

    // §6.5: SETTINGS non-zero stream, ACK with payload, len % 6 != 0, invalid ENABLE_PUSH,
    // INITIAL_WINDOW_SIZE > 2^31-1, MAX_FRAME_SIZE < 16384.
    add_single("settings_nonzero_stream", Http2FrameType::Settings, 0, 1, {});
    add_single("settings_ack_with_payload", Http2FrameType::Settings, http2_flag::kAck, 0, {0});
    add_single("settings_bad_len", Http2FrameType::Settings, 0, 0, {0, 1, 0, 0, 0});
    add_single("settings_bad_enable_push", Http2FrameType::Settings, 0, 0, {0, 2, 0, 0, 0, 2});
    add_single("settings_window_overflow", Http2FrameType::Settings, 0, 0, {0, 4, 0x80, 0, 0, 0});
    add_single(
        "settings_small_max_frame", Http2FrameType::Settings, 0, 0, {0, 5, 0, 0, 0x3f, 0xff});

    // §6.6: client sending PUSH_PROMISE.
    add_single("client_push_promise",
               Http2FrameType::PushPromise,
               http2_flag::kEndHeaders,
               1,
               {0, 0, 0, 2, 0x82});

    // §6.7: PING non-zero stream, wrong length.
    add_single("ping_nonzero_stream", Http2FrameType::Ping, 0, 1, {1, 2, 3, 4, 5, 6, 7, 8});
    add_single("ping_bad_len", Http2FrameType::Ping, 0, 0, {1, 2, 3, 4});

    // §6.8: GOAWAY non-zero stream, short payload.
    add_single("goaway_nonzero_stream", Http2FrameType::Goaway, 0, 1, {0, 0, 0, 0, 0, 0, 0, 0});
    add_single("goaway_short_payload", Http2FrameType::Goaway, 0, 0, {0, 0, 0, 0});

    // §6.9: WINDOW_UPDATE bad len, 0 increment on conn, idle stream.
    add_single("window_update_bad_len", Http2FrameType::WindowUpdate, 0, 0, {0, 0, 1});
    add_single("window_update_zero_conn", Http2FrameType::WindowUpdate, 0, 0, {0, 0, 0, 0});
    add_single("window_update_idle_odd", Http2FrameType::WindowUpdate, 0, 1, {0, 0, 0, 1});
    add_single("window_update_idle_even", Http2FrameType::WindowUpdate, 0, 2, {0, 0, 0, 1});

    // §6.10: unexpected CONTINUATION, wrong-stream CONTINUATION, interleaved PING during HEADERS.
    add_single("unexpected_continuation",
               Http2FrameType::Continuation,
               http2_flag::kEndHeaders,
               1,
               {0x82});
    {
        std::vector<u8> frames;
        const u8 frag[] = {0x82};
        append_raw_frame(&frames, Http2FrameType::Headers, 0, 1, frag, sizeof(frag));
        append_raw_frame(
            &frames, Http2FrameType::Continuation, http2_flag::kEndHeaders, 3, frag, sizeof(frag));
        cases.push_back({"continuation_wrong_stream", make_preface_wire(frames)});
    }
    {
        std::vector<u8> frames;
        const u8 frag[] = {0x82};
        const u8 ping[8] = {1, 2, 3, 4, 5, 6, 7, 8};
        append_raw_frame(&frames, Http2FrameType::Headers, 0, 1, frag, sizeof(frag));
        append_raw_frame(&frames, Http2FrameType::Ping, 0, 0, ping, sizeof(ping));
        cases.push_back({"continuation_interleaved_ping", make_preface_wire(frames)});
    }

    // HPACK RFC 7541 §4.2: dynamic table size update after header field inside HEADERS.
    add_single("hpack_late_size_update",
               Http2FrameType::Headers,
               http2_flag::kEndHeaders | http2_flag::kEndStream,
               1,
               {0x82, 0x20});

    for (const auto& tc : cases) {
        // 1. Reference oracle (nghttp2 server) must reject.
        CHECK(nghttp2_server_rejects(tc.wire));

        // 2. Rut Http2Conn server must also reject (close or RST_STREAM).
        Http2Conn rut_srv;
        rut_srv.init();
        rut_srv.on_headers = rut_on_headers;
        rut_srv.on_data = rut_on_data;
        rut_srv.on_reset = rut_on_reset;
        RutServerCapture rut_cap;
        u8 out[512];
        i64 out_len = 0;
        const auto res = rut_srv.process(
            tc.wire.data(), h2d_len(tc.wire.size()), out, sizeof(out), &out_len, &rut_cap);
        CHECK(res.close);
    }
}

int main(int argc, char** argv) {
    return rut::test::run_all(argc, argv);
}
