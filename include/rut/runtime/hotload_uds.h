#pragma once

#include "core/expected.h"
#include "rut/common/mapped_unique.h"
#include "rut/common/types.h"
#include "rut/runtime/endpoint_table.h"
#include "rut/runtime/error.h"
#include "rut/runtime/hotload_controller.h"
#include "rut/runtime/tls.h"

namespace rut {

inline constexpr i64 kHotloadUdsMaxPayloadBytes = 1048576;
inline constexpr i64 kHotloadUdsMaxFrameBytes =
    HotloadControlHeader::kHeaderSize + kHotloadUdsMaxPayloadBytes;
inline constexpr i64 kHotloadUdsClientIoTimeoutMs = 2000;

// Compact binary SNI manifest payload ("RUTS" v1, little-endian).
inline constexpr u64 kSniManifestMagic = 0x52555453u;  // "RUTS"
inline constexpr u16 kSniManifestVersion = 1u;
inline constexpr i64 kSniManifestHeaderSize = 10;
inline constexpr i64 kSniManifestMaxEntries = kSniMaxExactEntries + kSniMaxWildcardEntries;
inline constexpr i64 kSniManifestMaxPathLen = 4095;
inline constexpr i64 kSniManifestPathBufCap = kSniManifestMaxPathLen + 1;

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
    PublishRejected = 10,
    TransactionInFlight = 11,
    NoPreparedCandidate = 12,
    RolledBack = 13,
    Degraded = 14,
};

// Opaque typed base tag for slow-path program hotload controller state so
// HotloadUdsServer stays LLVM-free and never stores raw void* pointers.
struct HotloadProgramContext {};

using HotloadPrepareProgramFn = HotloadUdsStatus (*)(HotloadProgramContext* ctx,
                                                     u64 generation,
                                                     const u8* artifact_bytes,
                                                     i64 artifact_len);
using HotloadCommitProgramFn = HotloadUdsStatus (*)(HotloadProgramContext* ctx, u64 generation);
using HotloadRollbackProgramFn = HotloadUdsStatus (*)(HotloadProgramContext* ctx, u64 generation);

struct HotloadProgramHandler {
    HotloadProgramContext* ctx = nullptr;
    HotloadPrepareProgramFn prepare_fn = nullptr;
    HotloadCommitProgramFn commit_fn = nullptr;
    HotloadRollbackProgramFn rollback_fn = nullptr;
};

[[nodiscard]] HotloadUdsStatus hotload_status_to_uds_status(HotloadStatus status) noexcept;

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
    [[nodiscard]] i64 poll_and_serve(EndpointTableStore* endpoint_store,
                                     TlsServerContext* tls_ctx,
                                     i64 timeout_ms) noexcept;
    [[nodiscard]] i64 poll_and_serve(EndpointTableStore* endpoint_store,
                                     TlsServerContext* tls_ctx,
                                     const HotloadProgramHandler* program_handler,
                                     i64 timeout_ms) noexcept;

private:
    i64 fd_ = -1;
    char path_[kMaxPathCapacity]{};
    i64 path_len_ = 0;
    u64 bound_dev_ = 0;
    u64 bound_ino_ = 0;
    bool has_bound_identity_ = false;
    MappedUnique<HotloadUdsScratch> scratch_{};
};

// Encodes an SNI certificate manifest into the compact RUTS v1 binary format
// (little-endian). Returns the encoded byte length (> 0) on success, or -1 on
// invalid arguments, empty/overlong strings, or insufficient buffer capacity.
[[nodiscard]] i64 encode_sni_snapshot_payload(const char* default_identity_path,
                                              const SniCertEntrySpec* entries,
                                              i64 entry_count,
                                              u8* out,
                                              i64 out_cap) noexcept;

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
