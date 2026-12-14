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
    range_int<0, 254> i;
    while (i.value() < name_length.value()) {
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
        if (!i.try_set((i + range_constant<1>()).value())) return false;
    }
    return label != 0 && label <= 63 && previous != '-' && has_nonnumeric;
}
inline bool valid_upstream_tls(const UpstreamTlsSpec& spec) {
    if (!spec.enabled) return true;
    const auto kLiteral = [](const char* value, u32 capacity, bool required, u32* length) {
        range_int<0, 257> bounded_capacity;
        if (!bounded_capacity.try_set(capacity)) return false;
        range_int<0, 257> i;
        while (i.value() < bounded_capacity.value()) {
            const u8 kByte = byte_value(value[i.index()]);
            if (!kByte) {
                if (i == 0 && required) return false;
                if (length) *length = i.to<u32>();
                return true;
            }
            if (kByte < 32 || kByte == 127 || kByte == '\\') return false;
            if (!i.try_set((i + range_constant<1>()).value())) return false;
        }
        return false;
    };
    u32 server_name_length = 0;
    u32 cert_length = 0;
    u32 key_length = 0;
    if (!kLiteral(spec.ca, sizeof(spec.ca), true, nullptr) ||
        !kLiteral(spec.server_name, sizeof(spec.server_name), true, &server_name_length) ||
        !kLiteral(spec.cert, sizeof(spec.cert), false, &cert_length) ||
        !kLiteral(spec.key, sizeof(spec.key), false, &key_length) ||
        ((cert_length != 0) != (key_length != 0)))
        return false;
    range_int<0, 255> validated_server_name_length;
    if (!validated_server_name_length.try_set(server_name_length)) return false;
    range_int<0, 255> server_name_index;
    while (server_name_index.value() < validated_server_name_length.value()) {
        const char kChar = spec.server_name[server_name_index.index()];
        if (!((kChar >= 'a' && kChar <= 'z') || (kChar >= 'A' && kChar <= 'Z') ||
              (kChar >= '0' && kChar <= '9') || kChar == '.' || kChar == '-'))
            return false;
        if (!server_name_index.try_set((server_name_index + range_constant<1>()).value()))
            return false;
    }
    return true;
}
}  // namespace rut
