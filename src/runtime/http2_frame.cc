#include "rut/runtime/http2_frame.h"

#include "rut/common/integer_types.h"
#include "rut/common/range_int.h"
#include "safecpp/checked_index_range.h"
#include <utility>

namespace rut {

namespace {

constexpr auto kHeaderLength = Http2FrameHeaderBytes{};

// Big-endian readers/writers. HTTP/2 integers are network byte order.
[[nodiscard]] auto read_u24(const u8* p) {
    return range_int{p[0]}.scaled_by<(1u << 16u)>() + range_int{p[1]}.scaled_by<(1u << 8u)>() +
           range_int{p[2]};
}
[[nodiscard]] u32 read_u32(const u8* p) {
    return (range_int{p[0]}.scaled_by<(1u << 24u)>() + range_int{p[1]}.scaled_by<(1u << 16u)>() +
            range_int{p[2]}.scaled_by<(1u << 8u)>() + range_int{p[3]})
        .to<u32>();
}
[[nodiscard]] u16 read_u16(const u8* p) {
    return (range_int(p[0]).scaled_by<256>() + range_int(p[1])).to<u16>();
}
void write_u24(u8* p, i64 input) {
    range_int<0, 1ULL << 24u> value;
    if (!value.try_set(input)) return;
    const auto v = value.to_u64();
    p[0] = bounded_remainder<256>(shift_right_bits<16u>(v)).to<u8>();
    p[1] = bounded_remainder<256>(shift_right_bits<8u>(v)).to<u8>();
    p[2] = bounded_remainder<256>(v).to<u8>();
}
void write_u32(u8* p, i64 input) {
    range_int<0, UINT32_MAX + 1LL> value;
    if (!value.try_set(input)) return;
    const auto v = value.to_u64();
    p[0] = bounded_remainder<256>(shift_right_bits<24u>(v)).to<u8>();
    p[1] = bounded_remainder<256>(shift_right_bits<16u>(v)).to<u8>();
    p[2] = bounded_remainder<256>(shift_right_bits<8u>(v)).to<u8>();
    p[3] = bounded_remainder<256>(v).to<u8>();
}
void write_u16(u8* p, u16 v) {
    const u64 wide = v;
    p[0] = bounded_remainder<256>(shift_right_bits<8u>(wide)).to<u8>();
    p[1] = bounded_remainder<256>(wide).to<u8>();
}

// Emit a frame header into out and return the byte just past it.
[[nodiscard]] u8* emit_header(u8* out,
                              decltype(Http2FrameHeader::length) length,
                              Http2FrameType type,
                              u8 flags,
                              Http2WireStreamId stream_id) {
    Http2FrameHeader h;
    h.length = length;
    h.type = std::to_underlying(type);
    h.flags = flags;
    h.stream_id = stream_id;
    return out + write_frame_header(out, h).index();
}

}  // namespace

// "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
const u8 kClientPreface[kClientPrefaceLen] = {0x50, 0x52, 0x49, 0x20, 0x2a, 0x20, 0x48, 0x54,
                                              0x54, 0x50, 0x2f, 0x32, 0x2e, 0x30, 0x0d, 0x0a,
                                              0x0d, 0x0a, 0x53, 0x4d, 0x0d, 0x0a, 0x0d, 0x0a};

[[nodiscard]] ParseStatus parse_frame_header(const u8* buf, i64 len, Http2FrameHeader* out) {
    if (len < range_constant<kFrameHeaderSize>().value()) return ParseStatus::Incomplete;
    out->length = read_u24(buf);
    out->type = buf[3];
    out->flags = buf[4];
    // Mask off the reserved high bit of the stream id (§4.1).
    out->stream_id = read_u32(buf + 5) & 0x7fffffffu;
    return ParseStatus::Complete;
}

[[nodiscard]] Http2FrameHeaderBytes write_frame_header(u8* out, const Http2FrameHeader& h) {
    write_u24(out, h.length.to<Http2WireFrameLength>());
    out[3] = h.type;
    out[4] = h.flags;
    write_u32(out + 5, h.stream_id & 0x7fffffffu);
    return kHeaderLength;
}

[[nodiscard]] ParseStatus match_client_preface(const u8* buf, i64 len) {
    constexpr i64 kPrefaceLen = range_constant<kClientPrefaceLen>().value();
    const i64 kCmp = len < kPrefaceLen ? len : kPrefaceLen;
    for (::safecpp::range_int<0> i; i < kCmp; ++i) {
        if (buf[i.index()] != kClientPreface[i.index()]) return ParseStatus::Error;
    }
    if (len < kPrefaceLen) return ParseStatus::Incomplete;
    return ParseStatus::Complete;
}

[[nodiscard]] Http2Error parse_settings(const u8* payload, i64 len, Http2Settings* s) {
    range_int<0, range_constant<kMaxAllowedFrameSize>().value() + 1> payload_len;
    if (!payload_len.try_set(len) || remainder_const<6>(len) != 0)
        return Http2Error::FrameSizeError;
    for (::safecpp::range_int<0> i; i < payload_len.divided_by<6>().value(); ++i) {
        const u16 kId = read_u16(payload);
        const auto kVal = read_u32(payload + 2);
        switch (Http2SettingId{kId}) {
            case Http2SettingId::HeaderTableSize:
                s->header_table_size = kVal;
                break;
            case Http2SettingId::EnablePush:
                if (kVal > 1u) return Http2Error::ProtocolError;
                s->enable_push = kVal;
                break;
            case Http2SettingId::EnableConnectProtocol:
                if (kVal > 1u || (s->enable_connect_protocol == 1u && kVal == 0u))
                    return Http2Error::ProtocolError;
                s->enable_connect_protocol = kVal;
                break;
            case Http2SettingId::MaxConcurrentStreams:
                s->max_concurrent_streams = kVal;
                s->has_max_concurrent_streams = true;
                break;
            case Http2SettingId::InitialWindowSize:
                if (kVal > kMaxWindowSize) return Http2Error::FlowControlError;
                s->initial_window_size = kVal;
                break;
            case Http2SettingId::MaxFrameSize:
                if (kVal < kDefaultMaxFrameSize || kVal > kMaxAllowedFrameSize)
                    return Http2Error::ProtocolError;
                s->max_frame_size = kVal;
                break;
            case Http2SettingId::MaxHeaderListSize:
                s->max_header_list_size = kVal;
                s->has_max_header_list_size = true;
                break;
            default:
                // Unknown setting — ignore (§6.5.2).
                break;
        }
        payload += range_constant<6>().index();
    }
    return Http2Error::NoError;
}

[[nodiscard]] Http2SettingsFrameBytes write_settings_frame(u8* out, const Http2Settings& s) {
    constexpr i64 kMaxSettings = 6;
    range_int<0, kMaxSettings + 1> count;
    auto append = [&](Http2SettingId id, i64 value) {
        range_int<1, kMaxSettings + 1> next;
        if (!next.try_set((count + range_constant<1>()).value())) return false;
        const auto position = kHeaderLength + (next - range_constant<1>()).scaled_by<6>();
        write_u16(out + position.index(), std::to_underlying(id));
        write_u32(out + (position + range_constant<2>()).index(), value);
        count = next;
        return true;
    };
    if (s.enable_connect_protocol &&
        !append(Http2SettingId::EnableConnectProtocol, s.enable_connect_protocol))
        return {};
    // Advertise the settings that differ from protocol defaults.
    if (s.header_table_size != kDefaultHeaderTableSize &&
        !append(Http2SettingId::HeaderTableSize, s.header_table_size))
        return {};
    if (s.enable_push != 1u && !append(Http2SettingId::EnablePush, s.enable_push)) return {};
    if (s.has_max_concurrent_streams &&
        !append(Http2SettingId::MaxConcurrentStreams, s.max_concurrent_streams))
        return {};
    if (s.initial_window_size != kDefaultInitialWindowSize &&
        !append(Http2SettingId::InitialWindowSize, s.initial_window_size))
        return {};
    if (s.max_frame_size != kDefaultMaxFrameSize &&
        !append(Http2SettingId::MaxFrameSize, s.max_frame_size))
        return {};

    const auto payload = count.scaled_by<6>();
    Http2FrameHeader header{payload, 0, std::to_underlying(Http2FrameType::Settings), 0};
    if (write_frame_header(out, header) != kFrameHeaderSize) return {};
    return kHeaderLength + payload;
}

[[nodiscard]] Http2FrameHeaderBytes write_settings_ack(u8* out) {
    return write_frame_header(out,
                              Http2FrameHeader{range_constant<0>(),
                                               0,
                                               std::to_underlying(Http2FrameType::Settings),
                                               http2_flag::kAck});
}

[[nodiscard]] i64 write_goaway(u8* out,
                               decltype(Http2FrameHeader::stream_id) last_stream_id,
                               Http2Error error) {
    u8* p = emit_header(out, range_constant<8>(), Http2FrameType::Goaway, 0, 0);
    write_u32(p, last_stream_id & 0x7fffffffu);
    write_u32(p + 4, std::to_underlying(error));
    return (kHeaderLength + range_int<8, 9>{}).value();
}

[[nodiscard]] i64 write_window_update(u8* out,
                                      decltype(Http2FrameHeader::stream_id) stream_id,
                                      Http2WindowIncrement increment) {
    u8* p = emit_header(out, range_constant<4>(), Http2FrameType::WindowUpdate, 0, stream_id);
    write_u32(p, increment & 0x7fffffffu);
    return (kHeaderLength + range_int<4, 5>{}).value();
}

[[nodiscard]] Http2RstStreamBytes write_rst_stream(u8* out,
                                                   decltype(Http2FrameHeader::stream_id) stream_id,
                                                   Http2Error error) {
    u8* p = emit_header(out, range_constant<4>(), Http2FrameType::RstStream, 0, stream_id);
    write_u32(p, std::to_underlying(error));
    return kHeaderLength + range_int<4, 5>{};
}

}  // namespace rut
