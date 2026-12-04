#include "rut/runtime/traffic_capture.h"

#include "rut/common/range_int.h"
#include "rut/common/types.h"

#include <errno.h>
#include <unistd.h>

namespace rut {

using CaptureEntryByteCount = range_int<0, sizeof(CaptureEntry) + 1>;

void capture_file_header_init(CaptureFileHeader* hdr) {
    __builtin_memset(hdr, 0, sizeof(*hdr));
    hdr->magic[0] = 'R';
    hdr->magic[1] = 'U';
    hdr->magic[2] = 'T';
    hdr->magic[3] = 'C';
    hdr->magic[4] = 'A';
    hdr->magic[5] = 'P';
    hdr->magic[6] = '0';
    hdr->magic[7] = '1';
    hdr->version = kCaptureFileVersion;
    hdr->entry_size = sizeof(CaptureEntry);
}

bool capture_file_header_valid(const CaptureFileHeader* hdr) {
    return hdr->magic[0] == 'R' && hdr->magic[1] == 'U' && hdr->magic[2] == 'T' &&
           hdr->magic[3] == 'C' && hdr->magic[4] == 'A' && hdr->magic[5] == 'P' &&
           hdr->magic[6] == '0' && hdr->magic[7] == '1' &&
           (hdr->version == 1 || hdr->version == kCaptureFileVersion) &&
           hdr->entry_size == sizeof(CaptureEntry);
}

i32 capture_write_entry(i32 fd, const CaptureEntry& entry) {
    const u8* p = reinterpret_cast<const u8*>(&entry);
    CaptureEntryByteCount remaining = range_constant<sizeof(CaptureEntry)>();
    while (remaining > 0) {
        const ssize_t kBytesWritten = write(fd, p, remaining.to_u64());
        if (kBytesWritten < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (kBytesWritten == 0 || kBytesWritten > remaining) return -1;
        const auto kWritten = range_int{kBytesWritten}.max(range_constant<0>());
        p += kWritten.index();
        remaining = (remaining - kWritten).max(range_constant<0>());
    }
    return 0;
}

i32 capture_read_entry(i32 fd, CaptureEntry& entry) {
    u8* p = reinterpret_cast<u8*>(&entry);
    CaptureEntryByteCount remaining = range_constant<sizeof(CaptureEntry)>();
    while (remaining > 0) {
        const ssize_t kBytesRead = read(fd, p, remaining.to_u64());
        if (kBytesRead < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (kBytesRead == 0 || kBytesRead > remaining) return -1;
        const auto kRead = range_int{kBytesRead}.max(range_constant<0>());
        p += kRead.index();
        remaining = (remaining - kRead).max(range_constant<0>());
    }
    return 0;
}

i32 capture_read_entry_v1(i32 fd, CaptureEntry& entry) {
    const i32 rc = capture_read_entry(fd, entry);
    if (rc == 0) {
        entry.peer_port = 0;
        __builtin_memset(entry._reserved, 0, sizeof(entry._reserved));
    }
    return rc;
}

}  // namespace rut
