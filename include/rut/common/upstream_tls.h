#pragma once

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
    if (!name.ptr || name.len.value() == 0 || name.len.value() > 253) return false;
    i64 label = 0;
    char previous = 0;
    bool has_nonnumeric = false;
    for (i64 i = 0; i < name.len.value(); ++i) {
        const char c = name.ptr[i];
        if ((c < '0' || c > '9') && c != '.') has_nonnumeric = true;
        if (c == '.') {
            if (!label || label > 63 || previous == '-') return false;
            label = 0;
        } else {
            if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
                  c == '-') ||
                (!label && c == '-'))
                return false;
            ++label;
        }
        previous = c;
    }
    return label && label <= 63 && previous != '-' && has_nonnumeric;
}
inline bool valid_upstream_tls(const UpstreamTlsSpec& spec) {
    if (!spec.enabled) return true;
    const auto kLiteral = [](const char* value, i64 capacity, bool required) {
        for (i64 i = 0; i < capacity; i++) {
            const u8 kByte = byte_value(value[i]);
            if (!kByte) return i != 0 || !required;
            if (kByte < 32 || kByte == 127 || kByte == '\\') return false;
        }
        return false;
    };
    if (!kLiteral(spec.ca, sizeof(spec.ca), true) ||
        !kLiteral(spec.server_name, sizeof(spec.server_name), true) ||
        !kLiteral(spec.cert, sizeof(spec.cert), false) ||
        !kLiteral(spec.key, sizeof(spec.key), false) || ((spec.cert[0] != 0) != (spec.key[0] != 0)))
        return false;
    for (i64 i = 0; spec.server_name[i]; i++) {
        const char kChar = spec.server_name[i];
        if (!((kChar >= 'a' && kChar <= 'z') || (kChar >= 'A' && kChar <= 'Z') ||
              (kChar >= '0' && kChar <= '9') || kChar == '.' || kChar == '-'))
            return false;
    }
    return true;
}
}  // namespace rut
