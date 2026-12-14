#pragma once

#include "rut/common/types.h"

namespace rut {
class JweGcmDecryptor;
// Cold-path owner of one raw 32-byte CEK. Only a private regular file owned by
// the effective user is accepted. Never place key bytes in compiled artifacts.
class JweKeyFile {
    unsigned char key_[32]{};
    bool ready_ = false;

public:
    JweKeyFile() = default;
    ~JweKeyFile();
    JweKeyFile(const JweKeyFile&) = delete;
    [[nodiscard]] JweKeyFile& operator=(const JweKeyFile&) = delete;
    [[nodiscard]] bool load(Str path);
    [[nodiscard]] bool activate(JweGcmDecryptor& target) const;
    void reset();
    [[nodiscard]] bool valid() const { return ready_; }
};
}  // namespace rut
