#include "rut/runtime/tls_preread.h"

#include "rut/runtime/dns.h"

#include <openssl/bytestring.h>
#include <string.h>

namespace rut {
bool tls_preread_normalize_name(Str input, char (&out)[254]) {
    range_int<1, 254> len;
    if (!input.ptr || !len.try_set(input.len.value()) ||
        input.ptr[(len - range_constant<1>()).index()] == '.')
        return false;
    char normalized[254]{};
    if (memchr(input.ptr, 0, len.to_u64())) return false;
    memcpy(normalized, input.ptr, len.to_u64());
    normalized[len.index()] = 0;
    if (!dns_hostname(normalized)) return false;
    memcpy(out, normalized, (len + range_constant<1>()).to_u64());
    return true;
}

[[nodiscard]] static bool parse_hello(CBS body, char (&name)[254]) {
    u16 version = 0;
    CBS session, suites, compression, extensions;
    if (!CBS_get_u16(&body, &version) || version != 0x0303 || !CBS_skip(&body, 32) ||
        !CBS_get_u8_length_prefixed(&body, &session) || CBS_len(&session) > 32 ||
        !CBS_get_u16_length_prefixed(&body, &suites) || CBS_len(&suites) == 0 ||
        bounded_remainder<2>(CBS_len(&suites)).value() != 0 ||
        !CBS_get_u8_length_prefixed(&body, &compression) || CBS_len(&compression) == 0 ||
        !CBS_get_u16_length_prefixed(&body, &extensions) || CBS_len(&body) != 0)
        return false;
    bool seen = false;
    char candidate[254]{};
    while (CBS_len(&extensions)) {
        u16 type = 0;
        CBS ext;
        if (!CBS_get_u16(&extensions, &type) || !CBS_get_u16_length_prefixed(&extensions, &ext))
            return false;
        if (type != 0) continue;
        if (seen) return false;
        seen = true;
        CBS list, host;
        u8 kind = 0;
        if (!CBS_get_u16_length_prefixed(&ext, &list) || CBS_len(&ext) ||
            !CBS_get_u8(&list, &kind) || kind != 0 || !CBS_get_u16_length_prefixed(&list, &host) ||
            CBS_len(&list) || CBS_len(&host) > 253)
            return false;
        range_int<0, 254> host_len;
        if (!host_len.try_set(CBS_len(&host)) ||
            !tls_preread_normalize_name(
                {reinterpret_cast<const char*>(CBS_data(&host)), host_len.value()}, candidate))
            return false;
    }
    if (!seen) return false;
    memcpy(name, candidate, sizeof(candidate));
    return true;
}

TlsPrereadResult tls_preread(TlsPrereadState& state,
                             const u8* wire,
                             i64 wire_len,
                             u8* scratch,
                             i64 scratch_capacity,
                             char (&name)[254]) {
    range_int<0, kTlsPrereadLimit + 1> end, pos, assembled, cap;
    if (!wire || !scratch || !end.try_set(wire_len) || !pos.try_set(state.consumed) ||
        !assembled.try_set(state.assembled) || !cap.try_set(scratch_capacity) ||
        pos > end.value() || assembled > cap.value())
        return TlsPrereadResult::Reject;
    while (pos < end.value()) {
        range_int<0, kTlsPrereadLimit + 1> remaining;
        if (!remaining.try_set((end - pos).value())) return TlsPrereadResult::Reject;
        if (remaining < 5) break;
        CBS header;
        CBS_init(&header, wire + pos.index(), remaining.to_u64());
        u8 type = 0;
        u16 version = 0, size = 0;
        if (!CBS_get_u8(&header, &type) || !CBS_get_u16(&header, &version) ||
            !CBS_get_u16(&header, &size) || type != 22 || version < 0x0301 || version > 0x0303 ||
            size == 0)
            return TlsPrereadResult::Reject;
        range_int<1, 65536> payload;
        if (!payload.try_set(size)) return TlsPrereadResult::Reject;
        const auto total = payload + range_constant<5>();
        if (total > (range_constant<kTlsPrereadLimit>() - pos).value() ||
            payload > (cap - assembled).value())
            return TlsPrereadResult::Reject;
        if (remaining < total.value()) break;
        const auto start = pos + range_constant<5>();
        memcpy(scratch + assembled.index(), wire + start.index(), payload.to_u64());
        if (!assembled.try_set((assembled + payload).value()) ||
            !pos.try_set((pos + total).value()))
            return TlsPrereadResult::Reject;
        state.consumed = pos.value();
        state.assembled = assembled.value();
        if (assembled >= 4) {
            CBS handshake;
            CBS_init(&handshake, scratch, assembled.to_u64());
            u8 kind = 0, a = 0, b = 0, c = 0;
            if (!CBS_get_u8(&handshake, &kind) || !CBS_get_u8(&handshake, &a) ||
                !CBS_get_u8(&handshake, &b) || !CBS_get_u8(&handshake, &c) || kind != 1)
                return TlsPrereadResult::Reject;
            const auto length =
                range_int{a}.scaled_by<65536>() + range_int{b}.scaled_by<256>() + range_int{c};
            const auto complete = length + range_constant<4>();
            if (complete > kTlsPrereadLimit || complete > cap.value())
                return TlsPrereadResult::Reject;
            if (assembled > complete.value()) return TlsPrereadResult::Reject;
            if ((complete - assembled).value() > (range_constant<kTlsPrereadLimit>() - pos).value())
                return TlsPrereadResult::Reject;
            if (assembled == complete.value())
                return parse_hello(handshake, name) ? TlsPrereadResult::Found
                                                    : TlsPrereadResult::Reject;
        }
    }
    return end == kTlsPrereadLimit ? TlsPrereadResult::Reject : TlsPrereadResult::NeedMore;
}
}  // namespace rut
