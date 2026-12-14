#include "rut/runtime/jwe_key_file.h"

#include "rut/runtime/jwe_gcm.h"

#include <errno.h>
#include <fcntl.h>
#include <openssl/crypto.h>
#include <sys/stat.h>
#include <unistd.h>

namespace rut {
namespace {
struct KeyScratch {
    unsigned char bytes[33]{};
    ~KeyScratch() { OPENSSL_cleanse(bytes, sizeof(bytes)); }
};
}  // namespace

JweKeyFile::~JweKeyFile() {
    reset();
}
void JweKeyFile::reset() {
    OPENSSL_cleanse(key_, sizeof(key_));
    ready_ = false;
}

bool JweKeyFile::load(Str path) {
    if (ready_ || !path.ptr || path.len.value() <= 0 || path.len.value() > 1024) return false;
    char name[1025];
    for (i64 i = 0; i < path.len.value(); ++i) {
        if (path.ptr[i] == '\0') return false;
        name[i] = path.ptr[i];
    }
    name[path.len.index()] = 0;
    const int fd = open(name, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) return false;
    struct stat metadata{};
    bool ok = fstat(fd, &metadata) == 0 && S_ISREG(metadata.st_mode) &&
              metadata.st_uid == geteuid() && (metadata.st_mode & 077) == 0 &&
              metadata.st_size == 32;
    KeyScratch scratch;
    i64 read_count = 0;
    while (ok && read_count < 33) {
        range_int<0, 34> remaining;
        if (!remaining.try_set(33 - read_count)) {
            ok = false;
            break;
        }
        const auto n = read(fd, scratch.bytes + read_count, remaining.to_u64());
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) ok = false;
        if (n <= 0) break;
        if (n > 33 - read_count) {
            ok = false;
            break;
        }
        read_count += n;
    }
    if (close(fd) != 0) ok = false;
    if (!ok || read_count != 32) return false;
    for (i64 i = 0; i < 32; ++i) key_[i] = scratch.bytes[i];
    ready_ = true;
    return true;
}

bool JweKeyFile::activate(JweGcmDecryptor& target) const {
    return ready_ && target.init({reinterpret_cast<const char*>(key_), sizeof(key_)});
}
}  // namespace rut
