#pragma once

#include "core/expected.h"
#include "rut/common/mapped_unique.h"
#include "rut/common/types.h"
#include "rut/runtime/mapped_array.h"
#include <atomic>

#include <netinet/in.h>
#include <sys/socket.h>

namespace rut {

inline constexpr u32 kEndpointSnapshotMagic = 0x52555445u;  // "RUTE"
inline constexpr u16 kEndpointSnapshotSchemaVersion = 1u;
inline constexpr u32 kEndpointSnapshotHeaderBytes = 64u;
inline constexpr u32 kEndpointSnapshotGroupRecordBytes = 12u;
inline constexpr u32 kEndpointSnapshotEndpointRecordBytes = 24u;
inline constexpr u32 kEndpointSnapshotDigestBytes = 32u;

inline constexpr u32 kMaxEndpointGroups = 4096u;
inline constexpr u32 kMaxEndpoints = 65536u;
inline constexpr u32 kMaxEndpointSnapshotPayloadBytes =
    kMaxEndpointGroups * kEndpointSnapshotGroupRecordBytes +
    kMaxEndpoints * kEndpointSnapshotEndpointRecordBytes;
inline constexpr u32 kMaxEndpointSnapshotFileBytes =
    kEndpointSnapshotHeaderBytes + kMaxEndpointSnapshotPayloadBytes;

enum class EndpointFamily : u8 {
    IPv4 = 4,
    IPv6 = 6,
};

enum class EndpointFlags : u8 {
    None = 0u,
    Draining = 1u << 0u,
    Terminating = 1u << 1u,
};

inline constexpr u8 kValidEndpointFlagsMask = static_cast<u8>(
    static_cast<u8>(EndpointFlags::Draining) | static_cast<u8>(EndpointFlags::Terminating));

enum class EndpointLoadError : u8 {
    InvalidHeader,
    BadMagic,
    UnsupportedSchemaVersion,
    InvalidGeneration,
    CapacityExceeded,
    PayloadLengthMismatch,
    ChecksumMismatch,
    InvalidGroupOrder,
    InvalidGroupRange,
    OverlappingGroupRange,
    InvalidEndpoint,
    IoError,
    AllocationFailed,
};

struct EndpointAddr {
    EndpointFamily family = EndpointFamily::IPv4;
    u8 flags = 0;
    u16 port = 0;     // Host byte order; must be > 0 in validated snapshots.
    u16 weight = 1;   // 1..65535
    u16 zone_id = 0;  // 0 = unspecified
    u8 addr[16]{};    // Network byte order (IPv4: first 4 bytes, trailing 12 zero bytes).

    [[nodiscard]] static EndpointAddr make_ipv4(const u8 ip[4],
                                                u16 port_host,
                                                u16 weight_val = 1,
                                                u16 zone = 0,
                                                u8 flag_bits = 0) noexcept {
        EndpointAddr ep{};
        ep.family = EndpointFamily::IPv4;
        ep.flags = flag_bits;
        ep.port = port_host;
        ep.weight = weight_val;
        ep.zone_id = zone;
        if (ip != nullptr) __builtin_memcpy(ep.addr, ip, 4u);
        return ep;
    }

    [[nodiscard]] static EndpointAddr make_ipv6(const u8 ip[16],
                                                u16 port_host,
                                                u16 weight_val = 1,
                                                u16 zone = 0,
                                                u8 flag_bits = 0) noexcept {
        EndpointAddr ep{};
        ep.family = EndpointFamily::IPv6;
        ep.flags = flag_bits;
        ep.port = port_host;
        ep.weight = weight_val;
        ep.zone_id = zone;
        if (ip != nullptr) __builtin_memcpy(ep.addr, ip, 16u);
        return ep;
    }

    [[nodiscard]] constexpr bool is_draining() const noexcept {
        return (flags & static_cast<u8>(EndpointFlags::Draining)) != 0u;
    }

    [[nodiscard]] constexpr bool is_terminating() const noexcept {
        return (flags & static_cast<u8>(EndpointFlags::Terminating)) != 0u;
    }

    [[nodiscard]] constexpr bool is_eligible() const noexcept {
        return !is_draining() && !is_terminating();
    }

    // Stable connection-pool and health-check identity: (family, addr, port).
    [[nodiscard]] bool same_identity(const EndpointAddr& other) const noexcept {
        if (family != other.family || port != other.port) return false;
        const size_t kBytes = family == EndpointFamily::IPv4 ? 4u : 16u;
        return __builtin_memcmp(addr, other.addr, kBytes) == 0;
    }

    [[nodiscard]] bool operator==(const EndpointAddr& other) const noexcept {
        return same_identity(other);
    }

    [[nodiscard]] bool operator!=(const EndpointAddr& other) const noexcept {
        return !same_identity(other);
    }

    [[nodiscard]] bool to_sockaddr_in(sockaddr_in& out) const noexcept;
    [[nodiscard]] bool to_sockaddr_in6(sockaddr_in6& out) const noexcept;
    [[nodiscard]] bool to_sockaddr(sockaddr_storage& out, socklen_t& out_len) const noexcept;
};

static_assert(sizeof(EndpointAddr) == 24u, "EndpointAddr must remain compact (24 bytes)");
static_assert(__is_trivially_copyable(EndpointAddr) && __is_standard_layout(EndpointAddr));

struct EndpointGroupSlice {
    u32 upstream_id = 0;
    u32 offset = 0;
    u32 count = 0;
};

static_assert(sizeof(EndpointGroupSlice) == 12u, "EndpointGroupSlice must be 12 bytes");
static_assert(__is_trivially_copyable(EndpointGroupSlice) &&
              __is_standard_layout(EndpointGroupSlice));

struct EndpointTableSnapshot {
    u64 generation = 0;
    u32 group_count = 0;
    u32 endpoint_count = 0;
    MappedArray<EndpointGroupSlice> groups{};
    MappedArray<EndpointAddr> endpoints{};

    EndpointTableSnapshot() = default;
    EndpointTableSnapshot(const EndpointTableSnapshot&) = delete;
    EndpointTableSnapshot& operator=(const EndpointTableSnapshot&) = delete;
    EndpointTableSnapshot(EndpointTableSnapshot&&) = delete;
    EndpointTableSnapshot& operator=(EndpointTableSnapshot&&) = delete;
    ~EndpointTableSnapshot() = default;

    // Zero-allocation, lock-free O(log group_count) binary search by upstream_id.
    [[nodiscard]] bool find_group(u32 upstream_id,
                                  const EndpointAddr*& out_endpoints,
                                  u32& out_count) const noexcept;

    // Counts non-draining, non-terminating endpoints matching preferred_zone.
    // Returns 0 when preferred_zone == 0 (unspecified) or eps == nullptr.
    [[nodiscard]] static u32 count_zone_eligible(const EndpointAddr* eps,
                                                 u32 count,
                                                 u16 preferred_zone) noexcept;
};

// Returns exact encoded byte size for a snapshot with the given counts.
[[nodiscard]] constexpr u64 endpoint_snapshot_encoded_size(u32 group_count,
                                                           u32 endpoint_count) noexcept {
    return u64{kEndpointSnapshotHeaderBytes} +
           u64{group_count} * u64{kEndpointSnapshotGroupRecordBytes} +
           u64{endpoint_count} * u64{kEndpointSnapshotEndpointRecordBytes};
}

// Encodes groups and endpoints into the compact binary snapshot format with SHA-256.
// Intended for control-plane producers and tests; callers should pass validated inputs
// (tests may intentionally pass invalid records to exercise fail-closed loader checks).
[[nodiscard]] core::Expected<u32, EndpointLoadError> encode_endpoint_snapshot(
    u64 generation,
    const EndpointGroupSlice* groups,
    u32 group_count,
    const EndpointAddr* endpoints,
    u32 endpoint_count,
    u8* out_buf,
    u64 out_capacity) noexcept;

// Fail-closed decoder from an in-memory byte buffer.
[[nodiscard]] core::Expected<MappedUnique<EndpointTableSnapshot>, EndpointLoadError>
load_endpoint_snapshot_from_bytes(const u8* data, u64 len) noexcept;

// Fail-closed loader from a regular file (O_NOFOLLOW | O_CLOEXEC, size-capped).
[[nodiscard]] core::Expected<MappedUnique<EndpointTableSnapshot>, EndpointLoadError>
load_endpoint_snapshot_from_file(const char* path) noexcept;

// RCU-style single-publisher / multi-reader snapshot store.
// Readers call acquire() lock-free; publisher enforces monotonic generation and
// retains the previous snapshot in retired_ until reclaim_retired() is called
// after an RCU grace period / epoch drain.
class EndpointTableStore {
public:
    EndpointTableStore() = default;
    EndpointTableStore(const EndpointTableStore&) = delete;
    EndpointTableStore& operator=(const EndpointTableStore&) = delete;
    EndpointTableStore(EndpointTableStore&&) = delete;
    EndpointTableStore& operator=(EndpointTableStore&&) = delete;

    ~EndpointTableStore() {
        active_.store(nullptr, std::memory_order_release);
        retired_.reset();
        current_.reset();
    }

    // Hot-path lock-free read. Returned pointer stays valid until the caller's
    // RCU read-side section ends and reclaim_retired() runs.
    [[nodiscard]] const EndpointTableSnapshot* acquire() const noexcept {
        return active_.load(std::memory_order_acquire);
    }

    [[nodiscard]] u64 current_generation() const noexcept {
        return current_ ? current_->generation : 0u;
    }

    [[nodiscard]] bool has_retired() const noexcept { return static_cast<bool>(retired_); }

    // Publishes a new snapshot atomically.
    // Fails closed (returns false without modifying active state) if:
    //  - next is null or next->generation == 0
    //  - a previous retired snapshot has not yet been reclaimed
    //  - next->generation <= current_generation()
    [[nodiscard]] bool publish(MappedUnique<EndpointTableSnapshot> next) noexcept {
        if (!next || next->generation == 0u) return false;
        if (retired_) return false;
        if (current_ && next->generation <= current_->generation) return false;

        const EndpointTableSnapshot* next_ptr = next.get();
        retired_ = current_.take();
        current_ = next.take();
        active_.store(next_ptr, std::memory_order_release);
        return true;
    }

    // Releases the retired snapshot after all readers have drained past the
    // publication epoch.
    void reclaim_retired() noexcept { retired_.reset(); }

private:
    std::atomic<const EndpointTableSnapshot*> active_{nullptr};
    MappedUnique<EndpointTableSnapshot> current_{};
    MappedUnique<EndpointTableSnapshot> retired_{};
};

}  // namespace rut
