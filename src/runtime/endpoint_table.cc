#include "rut/runtime/endpoint_table.h"

#include "rut/common/checked_index_range.h"
#include "rut/common/range_int.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

namespace rut {
namespace {

constexpr i64 kSeenBitsetBytes = kMaxEndpoints / 8;
static_assert(kMaxEndpoints % 8 == 0);

[[nodiscard]] u16 read_le16(const u8* p) noexcept {
    return static_cast<u16>(u64{p[0]} | (u64{p[1]} << 8u));
}

[[nodiscard]] u64 read_le32(const u8* p) noexcept {
    return u64{p[0]} | (u64{p[1]} << 8u) | (u64{p[2]} << 16u) | (u64{p[3]} << 24u);
}

[[nodiscard]] u64 read_le64(const u8* p) noexcept {
    return read_le32(p) | (read_le32(p + 4) << 32u);
}

void write_le16(u8* p, u16 v) noexcept {
    p[0] = static_cast<u8>(u64{v} & 0xffu);
    p[1] = static_cast<u8>((u64{v} >> 8u) & 0xffu);
}

void write_le32(u8* p, u64 v) noexcept {
    p[0] = static_cast<u8>(v & 0xffu);
    p[1] = static_cast<u8>((v >> 8u) & 0xffu);
    p[2] = static_cast<u8>((v >> 16u) & 0xffu);
    p[3] = static_cast<u8>((v >> 24u) & 0xffu);
}

void write_le64(u8* p, u64 v) noexcept {
    write_le32(p, v & 0xffffffffu);
    write_le32(p + 4, (v >> 32u) & 0xffffffffu);
}

[[nodiscard]] bool compute_snapshot_sha256(
    const u8 header_prefix[32],
    const u8* payload,
    range_int<0, __int128_t{kMaxEndpointSnapshotPayloadBytes} + 1> payload_len,
    u8 out_digest[kEndpointSnapshotDigestBytes]) noexcept {
    u8 header_zeroed[kEndpointSnapshotHeaderBytes]{};
    __builtin_memcpy(header_zeroed, header_prefix, 32u);

    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    if (ctx == nullptr) return false;

    unsigned int digest_len = 0;
    bool ok = EVP_DigestInit_ex(ctx, EVP_sha256(), nullptr) == 1 &&
              EVP_DigestUpdate(ctx, header_zeroed, sizeof(header_zeroed)) == 1;
    if (ok && payload_len.value() > 0) {
        ok = payload != nullptr && EVP_DigestUpdate(ctx, payload, payload_len.to_u64()) == 1;
    }
    if (ok) {
        ok = EVP_DigestFinal_ex(ctx, out_digest, &digest_len) == 1 &&
             digest_len == static_cast<unsigned int>(kEndpointSnapshotDigestBytes);
    }
    EVP_MD_CTX_free(ctx);
    return ok;
}

[[nodiscard]] bool ipv4_trailing_bytes_zero(const u8 addr[16]) noexcept {
    constexpr auto kTrailing = checked_index_range<12>::constant<12>();
    for (const auto i : kTrailing) {
        const auto pos = range_constant<4>() + i;
        if (addr[pos.index()] != 0u) return false;
    }
    return true;
}

}  // namespace

bool EndpointAddr::to_sockaddr_in(sockaddr_in& out) const noexcept {
    if (family != EndpointFamily::IPv4 || port == 0u) return false;
    __builtin_memset(&out, 0, sizeof(out));
    out.sin_family = AF_INET;
    out.sin_port = htons(port);
    __builtin_memcpy(&out.sin_addr, addr, 4u);
    return true;
}

bool EndpointAddr::to_sockaddr_in6(sockaddr_in6& out) const noexcept {
    if (family != EndpointFamily::IPv6 || port == 0u) return false;
    __builtin_memset(&out, 0, sizeof(out));
    out.sin6_family = AF_INET6;
    out.sin6_port = htons(port);
    __builtin_memcpy(&out.sin6_addr, addr, 16u);
    return true;
}

bool EndpointAddr::to_sockaddr(sockaddr_storage& out, socklen_t& out_len) const noexcept {
    if (family == EndpointFamily::IPv4) {
        sockaddr_in v4{};
        if (!to_sockaddr_in(v4)) return false;
        __builtin_memset(&out, 0, sizeof(out));
        __builtin_memcpy(&out, &v4, sizeof(v4));
        out_len = sizeof(sockaddr_in);
        return true;
    }
    if (family == EndpointFamily::IPv6) {
        sockaddr_in6 v6{};
        if (!to_sockaddr_in6(v6)) return false;
        __builtin_memset(&out, 0, sizeof(out));
        __builtin_memcpy(&out, &v6, sizeof(v6));
        out_len = sizeof(sockaddr_in6);
        return true;
    }
    return false;
}

bool EndpointTableSnapshot::find_group(i64 upstream_id,
                                       const EndpointAddr*& out_endpoints,
                                       i64& out_count) const noexcept {
    out_endpoints = nullptr;
    out_count = 0;
    if (upstream_id < 0 || group_count <= 0 || !groups.initialized()) return false;

    range_int<0, __int128_t{kMaxEndpointGroups} + 1> lo{};
    range_int<0, __int128_t{kMaxEndpointGroups} + 1> hi{};
    if (!hi.try_set(group_count)) return false;

    const EndpointGroupSlice* group_data = groups.data();
    while (lo.value() < hi.value()) {
        range_int<1, __int128_t{kMaxEndpointGroups} + 1> span{};
        if (!span.try_set((hi - lo).value())) break;
        range_int<0, kMaxEndpointGroups> half{};
        if (!half.try_set(bounded_quotient<2>(span.to_u64()).value())) break;
        range_int<0, kMaxEndpointGroups> mid{};
        if (!mid.try_set((lo + half).value())) break;

        const EndpointGroupSlice& slice = group_data[mid.index()];
        if (slice.upstream_id == upstream_id) {
            out_count = slice.count;
            if (slice.count == 0) {
                out_endpoints = nullptr;
            } else {
                if (!endpoints.initialized()) return false;
                range_int<0, kMaxEndpoints> ep_offset{};
                if (!ep_offset.try_set(slice.offset)) return false;
                out_endpoints = endpoints.data() + ep_offset.index();
            }
            return true;
        }
        if (slice.upstream_id < upstream_id) {
            if (!lo.try_set((mid + range_constant<1>()).value())) break;
        } else {
            if (!hi.try_set(mid.value())) break;
        }
    }
    return false;
}

i64 EndpointTableSnapshot::count_zone_eligible(const EndpointAddr* eps,
                                               i64 count,
                                               u16 preferred_zone) noexcept {
    if (eps == nullptr || count <= 0 || preferred_zone == 0u) return 0;
    checked_index_range<kMaxEndpoints> indices{};
    if (!checked_index_range<kMaxEndpoints>::try_make(count, &indices)) return 0;

    range_int<0, __int128_t{kMaxEndpoints} + 1> eligible{};
    for (const auto i : indices) {
        const EndpointAddr& ep = eps[i.index()];
        if (ep.is_eligible() && ep.zone_id == preferred_zone) {
            range_int<0, kMaxEndpoints> current{};
            if (!current.try_set(eligible.value())) break;
            if (!eligible.try_set((current + range_constant<1>()).value())) break;
        }
    }
    return eligible.value();
}

core::Expected<i64, EndpointLoadError> encode_endpoint_snapshot(u64 generation,
                                                                const EndpointGroupSlice* groups,
                                                                i64 group_count,
                                                                const EndpointAddr* endpoints,
                                                                i64 endpoint_count,
                                                                u8* out_buf,
                                                                u64 out_capacity) noexcept {
    range_int<0, __int128_t{kMaxEndpointGroups} + 1> checked_groups{};
    range_int<0, __int128_t{kMaxEndpoints} + 1> checked_endpoints{};
    if (!checked_groups.try_set(group_count) || !checked_endpoints.try_set(endpoint_count))
        return core::make_unexpected(EndpointLoadError::CapacityExceeded);
    if ((group_count > 0 && groups == nullptr) || (endpoint_count > 0 && endpoints == nullptr))
        return core::make_unexpected(EndpointLoadError::InvalidHeader);

    const i64 kTotalSize64 = endpoint_snapshot_encoded_size(group_count, endpoint_count);
    range_int<kEndpointSnapshotHeaderBytes, __int128_t{kMaxEndpointSnapshotFileBytes} + 1>
        total_size{};
    if (!total_size.try_set(kTotalSize64))
        return core::make_unexpected(EndpointLoadError::CapacityExceeded);
    if (out_buf == nullptr || out_capacity < total_size.to_u64())
        return core::make_unexpected(EndpointLoadError::PayloadLengthMismatch);

    const auto kPayloadLen = total_size - range_constant<kEndpointSnapshotHeaderBytes>();

    __builtin_memset(out_buf, 0, static_cast<size_t>(kEndpointSnapshotHeaderBytes));
    write_le32(out_buf + 0, kEndpointSnapshotMagic);
    write_le16(out_buf + 4, kEndpointSnapshotSchemaVersion);
    write_le16(out_buf + 6, 0u);
    write_le64(out_buf + 8, generation);
    write_le32(out_buf + 16, checked_groups.to_u64());
    write_le32(out_buf + 20, checked_endpoints.to_u64());
    write_le32(out_buf + 24, kPayloadLen.to_u64());
    write_le32(out_buf + 28, 0u);

    range_int<0, __int128_t{kMaxEndpointSnapshotFileBytes} + 1> cursor{};
    if (!cursor.try_set(kEndpointSnapshotHeaderBytes))
        return core::make_unexpected(EndpointLoadError::InvalidHeader);

    checked_index_range<kMaxEndpointGroups> group_indices{};
    if (!checked_index_range<kMaxEndpointGroups>::try_make(group_count, &group_indices))
        return core::make_unexpected(EndpointLoadError::CapacityExceeded);
    for (const auto i : group_indices) {
        const EndpointGroupSlice& g = groups[i.index()];
        range_int<0, __int128_t{UINT32_MAX} + 1> uid{};
        range_int<0, __int128_t{UINT32_MAX} + 1> slice_off{};
        range_int<0, __int128_t{UINT32_MAX} + 1> slice_cnt{};
        if (!uid.try_set(g.upstream_id) || !slice_off.try_set(g.offset) ||
            !slice_cnt.try_set(g.count))
            return core::make_unexpected(EndpointLoadError::InvalidGroupRange);

        u8* dst = out_buf + cursor.index();
        write_le32(dst + 0, uid.to_u64());
        write_le32(dst + 4, slice_off.to_u64());
        write_le32(dst + 8, slice_cnt.to_u64());
        if (!cursor.try_set((cursor + range_constant<kEndpointSnapshotGroupRecordBytes>()).value()))
            return core::make_unexpected(EndpointLoadError::CapacityExceeded);
    }

    checked_index_range<kMaxEndpoints> ep_indices{};
    if (!checked_index_range<kMaxEndpoints>::try_make(endpoint_count, &ep_indices))
        return core::make_unexpected(EndpointLoadError::CapacityExceeded);
    for (const auto i : ep_indices) {
        const EndpointAddr& ep = endpoints[i.index()];
        u8* dst = out_buf + cursor.index();
        dst[0] = static_cast<u8>(ep.family);
        dst[1] = ep.flags;
        write_le16(dst + 2, ep.port);
        write_le16(dst + 4, ep.weight);
        write_le16(dst + 6, ep.zone_id);
        __builtin_memcpy(dst + 8, ep.addr, 16u);
        if (!cursor.try_set(
                (cursor + range_constant<kEndpointSnapshotEndpointRecordBytes>()).value()))
            return core::make_unexpected(EndpointLoadError::CapacityExceeded);
    }

    u8 digest[kEndpointSnapshotDigestBytes]{};
    if (!compute_snapshot_sha256(
            out_buf, out_buf + kEndpointSnapshotHeaderBytes, kPayloadLen, digest)) {
        return core::make_unexpected(EndpointLoadError::ChecksumMismatch);
    }
    __builtin_memcpy(out_buf + 32, digest, static_cast<size_t>(kEndpointSnapshotDigestBytes));
    return total_size.value();
}

core::Expected<MappedUnique<EndpointTableSnapshot>, EndpointLoadError>
load_endpoint_snapshot_from_bytes(const u8* data, u64 len) noexcept {
    if (data == nullptr || len < static_cast<u64>(kEndpointSnapshotHeaderBytes))
        return core::make_unexpected(EndpointLoadError::InvalidHeader);
    if (len > static_cast<u64>(kMaxEndpointSnapshotFileBytes))
        return core::make_unexpected(EndpointLoadError::CapacityExceeded);

    const u64 kMagic = read_le32(data + 0);
    if (kMagic != kEndpointSnapshotMagic) return core::make_unexpected(EndpointLoadError::BadMagic);

    const u16 kVersion = read_le16(data + 4);
    if (kVersion != kEndpointSnapshotSchemaVersion)
        return core::make_unexpected(EndpointLoadError::UnsupportedSchemaVersion);

    const u16 kReserved1 = read_le16(data + 6);
    const u64 kGeneration = read_le64(data + 8);
    const u64 kGroupCountRaw = read_le32(data + 16);
    const u64 kEndpointCountRaw = read_le32(data + 20);
    const u64 kPayloadLenRaw = read_le32(data + 24);
    const u64 kReserved2 = read_le32(data + 28);

    if (kReserved1 != 0u || kReserved2 != 0u)
        return core::make_unexpected(EndpointLoadError::InvalidHeader);
    if (kGeneration == 0u) return core::make_unexpected(EndpointLoadError::InvalidGeneration);

    range_int<0, __int128_t{kMaxEndpointGroups} + 1> group_count{};
    range_int<0, __int128_t{kMaxEndpoints} + 1> endpoint_count{};
    if (!group_count.try_set(kGroupCountRaw) || !endpoint_count.try_set(kEndpointCountRaw))
        return core::make_unexpected(EndpointLoadError::CapacityExceeded);

    const i64 kExpectedTotal =
        endpoint_snapshot_encoded_size(group_count.value(), endpoint_count.value());
    const i64 kExpectedPayload = kExpectedTotal - kEndpointSnapshotHeaderBytes;
    range_int<0, __int128_t{kMaxEndpointSnapshotPayloadBytes} + 1> payload_len{};
    if (!payload_len.try_set(kPayloadLenRaw) || payload_len.value() != kExpectedPayload ||
        len != static_cast<u64>(kExpectedTotal))
        return core::make_unexpected(EndpointLoadError::PayloadLengthMismatch);

    const u8* payload = data + kEndpointSnapshotHeaderBytes;
    u8 computed_digest[kEndpointSnapshotDigestBytes]{};
    if (!compute_snapshot_sha256(data, payload, payload_len, computed_digest))
        return core::make_unexpected(EndpointLoadError::ChecksumMismatch);
    if (CRYPTO_memcmp(
            computed_digest, data + 32, static_cast<size_t>(kEndpointSnapshotDigestBytes)) != 0)
        return core::make_unexpected(EndpointLoadError::ChecksumMismatch);

    auto snapshot = make_mapped<EndpointTableSnapshot>();
    if (!snapshot) return core::make_unexpected(EndpointLoadError::AllocationFailed);
    snapshot->generation = kGeneration;
    snapshot->group_count = group_count.value();
    snapshot->endpoint_count = endpoint_count.value();

    using MappedSize = decltype(snapshot->groups.size());
    if (group_count.value() > 0 && !snapshot->groups.init(group_count.to<MappedSize>()))
        return core::make_unexpected(EndpointLoadError::AllocationFailed);
    if (endpoint_count.value() > 0 && !snapshot->endpoints.init(endpoint_count.to<MappedSize>()))
        return core::make_unexpected(EndpointLoadError::AllocationFailed);

    // Track claimed endpoint indices to reject overlapping group slices in O(N).
    u8 seen_endpoints[kSeenBitsetBytes]{};

    range_int<0, __int128_t{kMaxEndpointSnapshotPayloadBytes} + 1> offset{};
    checked_index_range<kMaxEndpointGroups> group_indices{};
    if (!checked_index_range<kMaxEndpointGroups>::try_make(group_count.value(), &group_indices))
        return core::make_unexpected(EndpointLoadError::CapacityExceeded);

    i64 prev_upstream_id = 0;
    for (const auto i : group_indices) {
        const u8* rec = payload + offset.index();
        const i64 kUpstreamId = static_cast<i64>(read_le32(rec + 0));
        const i64 kSliceOffset = static_cast<i64>(read_le32(rec + 4));
        const i64 kSliceCount = static_cast<i64>(read_le32(rec + 8));
        if (!offset.try_set((offset + range_constant<kEndpointSnapshotGroupRecordBytes>()).value()))
            return core::make_unexpected(EndpointLoadError::PayloadLengthMismatch);

        if (i.value() > 0 && kUpstreamId <= prev_upstream_id)
            return core::make_unexpected(EndpointLoadError::InvalidGroupOrder);
        prev_upstream_id = kUpstreamId;

        if (kSliceOffset > endpoint_count.value() ||
            kSliceCount > endpoint_count.value() - kSliceOffset)
            return core::make_unexpected(EndpointLoadError::InvalidGroupRange);

        checked_index_range<kMaxEndpoints> slice_indices{};
        if (!checked_index_range<kMaxEndpoints>::try_make(kSliceCount, &slice_indices))
            return core::make_unexpected(EndpointLoadError::InvalidGroupRange);

        range_int<0, __int128_t{kMaxEndpoints} + 1> base{};
        if (!base.try_set(kSliceOffset))
            return core::make_unexpected(EndpointLoadError::InvalidGroupRange);

        for (const auto j : slice_indices) {
            range_int<0, kMaxEndpoints> ep_idx{};
            if (!ep_idx.try_set((base + j).value()))
                return core::make_unexpected(EndpointLoadError::InvalidGroupRange);
            range_int<0, kSeenBitsetBytes> byte_idx{};
            if (!byte_idx.try_set(bounded_quotient<8>(ep_idx.to_u64()).value()))
                return core::make_unexpected(EndpointLoadError::InvalidGroupRange);
            const auto bit_idx = bounded_remainder<8>(ep_idx.to_u64());
            const u8 kMask = bit_mask_at<u8>(bit_idx);
            if ((seen_endpoints[byte_idx.index()] & kMask) != 0u)
                return core::make_unexpected(EndpointLoadError::OverlappingGroupRange);
            seen_endpoints[byte_idx.index()] =
                static_cast<u8>(seen_endpoints[byte_idx.index()] | kMask);
        }

        snapshot->groups.data()[i.index()] = EndpointGroupSlice{
            .upstream_id = kUpstreamId,
            .offset = kSliceOffset,
            .count = kSliceCount,
        };
    }

    checked_index_range<kMaxEndpoints> ep_indices{};
    if (!checked_index_range<kMaxEndpoints>::try_make(endpoint_count.value(), &ep_indices))
        return core::make_unexpected(EndpointLoadError::CapacityExceeded);

    for (const auto i : ep_indices) {
        const u8* rec = payload + offset.index();
        const u8 kFamilyRaw = rec[0];
        const u8 kFlags = rec[1];
        const u16 kPort = read_le16(rec + 2);
        const u16 kWeight = read_le16(rec + 4);
        const u16 kZoneId = read_le16(rec + 6);
        const u8* addr_bytes = rec + 8;
        if (!offset.try_set(
                (offset + range_constant<kEndpointSnapshotEndpointRecordBytes>()).value()))
            return core::make_unexpected(EndpointLoadError::PayloadLengthMismatch);

        if (kFamilyRaw != static_cast<u8>(EndpointFamily::IPv4) &&
            kFamilyRaw != static_cast<u8>(EndpointFamily::IPv6))
            return core::make_unexpected(EndpointLoadError::InvalidEndpoint);
        if ((kFlags & static_cast<u8>(~kValidEndpointFlagsMask)) != 0u)
            return core::make_unexpected(EndpointLoadError::InvalidEndpoint);
        if (kPort == 0u || kWeight == 0u)
            return core::make_unexpected(EndpointLoadError::InvalidEndpoint);
        if (kFamilyRaw == static_cast<u8>(EndpointFamily::IPv4) &&
            !ipv4_trailing_bytes_zero(addr_bytes))
            return core::make_unexpected(EndpointLoadError::InvalidEndpoint);

        EndpointAddr ep{};
        ep.family = static_cast<EndpointFamily>(kFamilyRaw);
        ep.flags = kFlags;
        ep.port = kPort;
        ep.weight = kWeight;
        ep.zone_id = kZoneId;
        __builtin_memcpy(ep.addr, addr_bytes, 16u);
        snapshot->endpoints.data()[i.index()] = ep;
    }

    return snapshot;
}

core::Expected<MappedUnique<EndpointTableSnapshot>, EndpointLoadError>
load_endpoint_snapshot_from_file(const char* path) noexcept {
    if (path == nullptr || path[0] == '\0')
        return core::make_unexpected(EndpointLoadError::IoError);

    const int kFd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if (kFd < 0) return core::make_unexpected(EndpointLoadError::IoError);

    struct stat st{};
    if (fstat(kFd, &st) != 0 || !S_ISREG(st.st_mode)) {
        (void)close(kFd);
        return core::make_unexpected(EndpointLoadError::IoError);
    }

    range_int<kEndpointSnapshotHeaderBytes, __int128_t{kMaxEndpointSnapshotFileBytes} + 1>
        file_size{};
    if (!file_size.try_set(st.st_size)) {
        (void)close(kFd);
        return core::make_unexpected(st.st_size > static_cast<off_t>(kMaxEndpointSnapshotFileBytes)
                                         ? EndpointLoadError::CapacityExceeded
                                         : EndpointLoadError::InvalidHeader);
    }

    // Allocate one extra byte so concurrent file growth is detected as trailing bytes.
    const auto kBufCap = file_size + range_constant<1>();
    MappedArray<u8> buffer{};
    using BufSize = decltype(buffer.size());
    if (!buffer.init(kBufCap.to<BufSize>())) {
        (void)close(kFd);
        return core::make_unexpected(EndpointLoadError::AllocationFailed);
    }

    range_int<0, __int128_t{kMaxEndpointSnapshotFileBytes} + 2> total_read{};
    bool read_ok = true;
    while (total_read.value() < kBufCap.value()) {
        range_int<1, __int128_t{kMaxEndpointSnapshotFileBytes} + 2> remaining{};
        if (!remaining.try_set((kBufCap - total_read).value())) break;
        const ssize_t kN = read(kFd, buffer.data() + total_read.index(), remaining.to_u64());
        if (kN < 0) {
            if (errno == EINTR) continue;
            read_ok = false;
            break;
        }
        if (kN == 0) break;
        range_int<1, __int128_t{kMaxEndpointSnapshotFileBytes} + 2> chunk{};
        if (!chunk.try_set(kN) || !total_read.try_set((total_read + chunk).value())) {
            read_ok = false;
            break;
        }
    }

    const bool kCloseOk = close(kFd) == 0;
    if (!read_ok || !kCloseOk) return core::make_unexpected(EndpointLoadError::IoError);
    if (total_read.value() != file_size.value())
        return core::make_unexpected(EndpointLoadError::PayloadLengthMismatch);

    return load_endpoint_snapshot_from_bytes(buffer.data(), total_read.to_u64());
}

}  // namespace rut
