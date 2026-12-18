#pragma once

#include "rut/common/range_int.h"
#include "rut/common/types.h"

namespace rut {
// Owned, pointer-free configuration: safe in native artifacts and RCU snapshots.
struct UpstreamTlsSpec {
    bool enabled = false;
    char ca[256]{};
    char server_name[254]{};
    char cert[256]{};
    char key[256]{};
};
[[nodiscard]] inline bool valid_probe_tls_name(Str name) {
    range_int<1, 254> name_length;
    if (!name.ptr || !name_length.try_set(name.len.value())) return false;
    range_int<0, 64> label;
    char previous = 0;
    bool has_nonnumeric = false;
    const auto last_byte = name_length - range_constant<1>();
    range_int<0, 253> i;
    do {
        const char c = name.ptr[i.index()];
        if ((c < '0' || c > '9') && c != '.') has_nonnumeric = true;
        if (c == '.') {
            if (label == 0 || label > 63 || previous == '-') return false;
            label = range_constant<0>();
        } else {
            if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
                  c == '-') ||
                (label == 0 && c == '-'))
                return false;
            const auto next_label = label + range_constant<1>();
            if (!label.try_set(next_label.value())) return false;
        }
        previous = c;
    } while (i.try_set_at_most(i + range_constant<1>(), last_byte));
    return label != 0 && label <= 63 && previous != '-' && has_nonnumeric;
}
inline bool valid_upstream_tls(const UpstreamTlsSpec& spec) {
    if (!spec.enabled) return true;
    const auto kLiteral = []<size_t Capacity>(
                              const char (&value)[Capacity], bool required, StrLength* length) {
        range_int<0, Capacity> i;
        do {
            const u8 kByte = byte_value(i.at(value));
            if (!kByte) {
                if (i == 0 && required) return false;
                if (length) *length = i;
                return true;
            }
            if (kByte < 32 || kByte == 127 || kByte == '\\') return false;
        } while (i.try_set((i + range_constant<1>()).value()));
        return false;
    };
    StrLength server_name_length, cert_length, key_length;
    if (!kLiteral(spec.ca, true, nullptr) ||
        !kLiteral(spec.server_name, true, &server_name_length) ||
        !kLiteral(spec.cert, false, &cert_length) || !kLiteral(spec.key, false, &key_length) ||
        ((cert_length != 0) != (key_length != 0)))
        return false;
    range_int<1, sizeof(spec.server_name)> validated_server_name_length;
    if (!validated_server_name_length.try_set(server_name_length.value())) return false;
    const auto last_byte = validated_server_name_length - range_constant<1>();
    range_int<0, sizeof(spec.server_name)> server_name_index;
    do {
        const char kChar = server_name_index.at(spec.server_name);
        if (!((kChar >= 'a' && kChar <= 'z') || (kChar >= 'A' && kChar <= 'Z') ||
              (kChar >= '0' && kChar <= '9') || kChar == '.' || kChar == '-'))
            return false;
    } while (server_name_index.try_set_at_most(server_name_index + range_constant<1>(), last_byte));
    return true;
}
}  // namespace rut
