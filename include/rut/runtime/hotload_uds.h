#pragma once

#include "core/expected.h"
#include "rut/common/mapped_unique.h"
#include "rut/common/types.h"
#include "rut/runtime/endpoint_table.h"
#include "rut/runtime/error.h"
#include "rut/runtime/hotload_controller.h"

namespace rut {

inline constexpr i64 kHotloadUdsMaxPayloadBytes = 1048576;
inline constexpr i64 kHotloadUdsMaxFrameBytes =
    HotloadControlHeader::kHeaderSize + kHotloadUdsMaxPayloadBytes;
inline constexpr i64 kHotloadUdsClientIoTimeoutMs = 2000;

enum class HotloadUdsStatus : u8 {
    Ok = 0,
    MalformedFrame = 1,
    UnsupportedOp = 2,
    StoreUnavailable = 3,
    InvalidSnapshot = 4,
    GenerationMismatch = 5,
    NonMonotonicGeneration = 6,
    BusyRetiredFull = 7,
    IoTimeout = 8,
    OversizedPayload = 9,
};

struct HotloadUdsScratch {
    u8 frame_buf[kHotloadUdsMaxFrameBytes]{};
};

// Live Unix Domain Socket control-plane server connecting RUTH v1
// HotloadControlFrame directly into EndpointTableStore with Ack/Nack responses.
// Owns only the listening socket fd, bound socket path, and a bounded mmap
// scratch buffer; does not retain any persistent raw pointer to runtime stores.
class HotloadUdsServer {
public:
    static constexpr i64 kMaxPathCapacity = 108;
    static constexpr i64 kListenBacklog = 8;

    HotloadUdsServer() = default;
    HotloadUdsServer(const HotloadUdsServer&) = delete;
    [[nodiscard]] HotloadUdsServer& operator=(const HotloadUdsServer&) = delete;
    HotloadUdsServer(HotloadUdsServer&&) = delete;
    [[nodiscard]] HotloadUdsServer& operator=(HotloadUdsServer&&) = delete;

    ~HotloadUdsServer() { close(); }

    [[nodiscard]] bool is_open() const noexcept { return fd_ >= 0; }
    [[nodiscard]] i64 fd() const noexcept { return fd_; }
    [[nodiscard]] const char* socket_path() const noexcept {
        return path_len_ > 0 ? path_ : nullptr;
    }

    [[nodiscard]] core::Expected<void, Error> bind_and_listen(const char* socket_path) noexcept;
    void close() noexcept;

    // Polls the listening UDS socket for up to timeout_ms and handles at most
    // one control-plane client connection.
    // Returns 1 if a client request was handled, 0 on timeout/EAGAIN/EINTR,
    // or -1 on invalid server state or fatal listener error.
    [[nodiscard]] i64 poll_and_serve(EndpointTableStore* endpoint_store, i64 timeout_ms) noexcept;

private:
    i64 fd_ = -1;
    char path_[kMaxPathCapacity]{};
    i64 path_len_ = 0;
    u64 bound_dev_ = 0;
    u64 bound_ino_ = 0;
    bool has_bound_identity_ = false;
    MappedUnique<HotloadUdsScratch> scratch_{};
};

// Sends a single RUTH v1 control-plane frame to a HotloadUdsServer and reads
// its Ack/Nack response header within timeout_ms.
[[nodiscard]] core::Expected<HotloadControlHeader, Error> send_hotload_uds_frame(
    const char* socket_path,
    HotloadControlOp op,
    u64 generation,
    const u8* payload,
    i64 payload_len,
    i64 timeout_ms) noexcept;

}  // namespace rut
