#include "rut/runtime/endpoint_table.h"

#include "rut/common/checked_index_range.h"
#include "rut/common/modular_int.h"
#include "rut/common/range_int.h"
#include <utility>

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
    const u64 kVal = range_int{p[0]}.to_u64() | shift_left_bits<8u>(range_int{p[1]}.to_u64());
    return bounded_remainder<65536>(kVal).to<u16>();
}

[[nodiscard]] u64 read_le32(const u8* p) noexcept {
    return range_int{p[0]}.to_u64() | shift_left_bits<8u>(range_int{p[1]}.to_u64()) |
           shift_left_bits<16u>(range_int{p[2]}.to_u64()) |
           shift_left_bits<24u>(range_int{p[3]}.to_u64());
}

[[nodiscard]] u64 read_le64(const u8* p) noexcept {
    return read_le32(p) | shift_left_bits<32u>(read_le32(p + range_constant<4>().index()));
}

void write_le16(u8* p, u16 v) noexcept {
    const u64 kBits = range_int{v}.to_u64();
    p[0] = bounded_remainder<256>(kBits).to<u8>();
    p[1] = bounded_remainder<256>(shift_right_bits<8u>(kBits)).to<u8>();
}

void write_le32(u8* p, u64 v) noexcept {
    p[0] = bounded_remainder<256>(v).to<u8>();
    p[1] = bounded_remainder<256>(shift_right_bits<8u>(v)).to<u8>();
    p[2] = bounded_remainder<256>(shift_right_bits<16u>(v)).to<u8>();
    p[3] = bounded_remainder<256>(shift_right_bits<24u>(v)).to<u8>();
}

void write_le64(u8* p, u64 v) noexcept {
    write_le32(p, v);
    write_le32(p + range_constant<4>().index(), shift_right_bits<32u>(v));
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
             range_int{digest_len}.value() == kEndpointSnapshotDigestBytes;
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

bool EndpointAddr::to_sockaddr_in(sockaddr_in* out) const noexcept {
    if (out == nullptr || family != EndpointFamily::IPv4 || port == 0u) return false;
    __builtin_memset(out, 0, sizeof(*out));
    out->sin_family = AF_INET;
    out->sin_port = htons(port);
    __builtin_memcpy(&out->sin_addr, addr, 4u);
    return true;
}

bool EndpointAddr::to_sockaddr_in6(sockaddr_in6* out) const noexcept {
    if (out == nullptr || family != EndpointFamily::IPv6 || port == 0u) return false;
    __builtin_memset(out, 0, sizeof(*out));
    out->sin6_family = AF_INET6;
    out->sin6_port = htons(port);
    __builtin_memcpy(&out->sin6_addr, addr, 16u);
    return true;
}

bool EndpointAddr::to_sockaddr(sockaddr_storage* out, i64* out_len) const noexcept {
    if (out == nullptr || out_len == nullptr) return false;
    if (family == EndpointFamily::IPv4) {
        sockaddr_in v4{};
        if (!to_sockaddr_in(&v4)) return false;
        __builtin_memset(out, 0, sizeof(*out));
        __builtin_memcpy(out, &v4, sizeof(v4));
        *out_len = range_constant<sizeof(sockaddr_in)>().value();
        return true;
    }
    if (family == EndpointFamily::IPv6) {
        sockaddr_in6 v6{};
        if (!to_sockaddr_in6(&v6)) return false;
        __builtin_memset(out, 0, sizeof(*out));
        __builtin_memcpy(out, &v6, sizeof(v6));
        *out_len = range_constant<sizeof(sockaddr_in6)>().value();
        return true;
    }
    return false;
}

bool EndpointTableSnapshot::find_group(i64 upstream_id,
                                       const EndpointAddr** out_endpoints,
                                       i64* out_count) const noexcept {
    if (out_endpoints != nullptr) *out_endpoints = nullptr;
    if (out_count != nullptr) *out_count = 0;
    if (out_endpoints == nullptr || out_count == nullptr) return false;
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
            *out_count = slice.count;
            if (slice.count == 0) {
                *out_endpoints = nullptr;
            } else {
                if (!endpoints.initialized()) return false;
                range_int<0, kMaxEndpoints> ep_offset{};
                if (!ep_offset.try_set(slice.offset)) return false;
                *out_endpoints = endpoints.data() + ep_offset.index();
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

    __builtin_memset(out_buf, 0, range_constant<kEndpointSnapshotHeaderBytes>().to_u64());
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
        dst[0] = std::to_underlying(ep.family);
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
    __builtin_memcpy(out_buf + 32, digest, range_constant<kEndpointSnapshotDigestBytes>().to_u64());
    return total_size.value();
}

core::Expected<MappedUnique<EndpointTableSnapshot>, EndpointLoadError>
load_endpoint_snapshot_from_bytes(const u8* data, u64 len) noexcept {
    if (data == nullptr || len < range_constant<kEndpointSnapshotHeaderBytes>().to_u64())
        return core::make_unexpected(EndpointLoadError::InvalidHeader);
    if (len > range_constant<kMaxEndpointSnapshotFileBytes>().to_u64())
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

    range_int<kEndpointSnapshotHeaderBytes, __int128_t{kMaxEndpointSnapshotFileBytes} + 1>
        expected_total{};
    if (!expected_total.try_set(
            endpoint_snapshot_encoded_size(group_count.value(), endpoint_count.value())))
        return core::make_unexpected(EndpointLoadError::CapacityExceeded);
    const auto kExpectedPayload = expected_total - range_constant<kEndpointSnapshotHeaderBytes>();

    range_int<0, __int128_t{kMaxEndpointSnapshotPayloadBytes} + 1> payload_len{};
    if (!payload_len.try_set(kPayloadLenRaw) || payload_len.value() != kExpectedPayload.value() ||
        len != expected_total.to_u64())
        return core::make_unexpected(EndpointLoadError::PayloadLengthMismatch);

    const u8* payload = data + kEndpointSnapshotHeaderBytes;
    u8 computed_digest[kEndpointSnapshotDigestBytes]{};
    if (!compute_snapshot_sha256(data, payload, payload_len, computed_digest))
        return core::make_unexpected(EndpointLoadError::ChecksumMismatch);
    if (CRYPTO_memcmp(computed_digest,
                      data + 32,
                      range_constant<kEndpointSnapshotDigestBytes>().to_u64()) != 0)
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
        range_int<0, __int128_t{UINT32_MAX} + 1> upstream_id{};
        range_int<0, __int128_t{kMaxEndpoints} + 1> slice_offset{};
        range_int<0, __int128_t{kMaxEndpoints} + 1> slice_count{};
        if (!upstream_id.try_set(read_le32(rec + 0)))
            return core::make_unexpected(EndpointLoadError::InvalidGroupOrder);
        if (!slice_offset.try_set(read_le32(rec + 4)) || !slice_count.try_set(read_le32(rec + 8)))
            return core::make_unexpected(EndpointLoadError::InvalidGroupRange);
        if (!offset.try_set((offset + range_constant<kEndpointSnapshotGroupRecordBytes>()).value()))
            return core::make_unexpected(EndpointLoadError::PayloadLengthMismatch);

        if (i.value() > 0 && upstream_id.value() <= prev_upstream_id)
            return core::make_unexpected(EndpointLoadError::InvalidGroupOrder);
        prev_upstream_id = upstream_id.value();

        if ((slice_offset + slice_count).value() > endpoint_count.value())
            return core::make_unexpected(EndpointLoadError::InvalidGroupRange);

        checked_index_range<kMaxEndpoints> slice_indices{};
        if (!checked_index_range<kMaxEndpoints>::try_make(slice_count.value(), &slice_indices))
            return core::make_unexpected(EndpointLoadError::InvalidGroupRange);

        for (const auto j : slice_indices) {
            range_int<0, kMaxEndpoints> ep_idx{};
            if (!ep_idx.try_set((slice_offset + j).value()))
                return core::make_unexpected(EndpointLoadError::InvalidGroupRange);
            range_int<0, kSeenBitsetBytes> byte_idx{};
            if (!byte_idx.try_set(bounded_quotient<8>(ep_idx.to_u64()).value()))
                return core::make_unexpected(EndpointLoadError::InvalidGroupRange);
            const auto bit_idx = bounded_remainder<8>(ep_idx.to_u64());
            const u8 kMask = bit_mask_at<u8>(bit_idx);
            if ((seen_endpoints[byte_idx.index()] & kMask) != 0)
                return core::make_unexpected(EndpointLoadError::OverlappingGroupRange);
            seen_endpoints[byte_idx.index()] =
                (ModularBits<u8>{seen_endpoints[byte_idx.index()]} | ModularBits<u8>{kMask}).bits();
        }

        snapshot->groups.data()[i.index()] = EndpointGroupSlice{
            .upstream_id = upstream_id.value(),
            .offset = slice_offset.value(),
            .count = slice_count.value(),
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

        if (kFamilyRaw != std::to_underlying(EndpointFamily::IPv4) &&
            kFamilyRaw != std::to_underlying(EndpointFamily::IPv6))
            return core::make_unexpected(EndpointLoadError::InvalidEndpoint);
        if ((ModularBits<u8>{kFlags} & ModularBits<u8>{kValidEndpointFlagsMask}).bits() != kFlags)
            return core::make_unexpected(EndpointLoadError::InvalidEndpoint);
        if (kPort == 0u || kWeight == 0u)
            return core::make_unexpected(EndpointLoadError::InvalidEndpoint);
        if (kFamilyRaw == std::to_underlying(EndpointFamily::IPv4) &&
            !ipv4_trailing_bytes_zero(addr_bytes))
            return core::make_unexpected(EndpointLoadError::InvalidEndpoint);

        EndpointAddr ep{};
        ep.family = kFamilyRaw == std::to_underlying(EndpointFamily::IPv4) ? EndpointFamily::IPv4
                                                                           : EndpointFamily::IPv6;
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
        [[maybe_unused]] const int kClosed = close(kFd);
        return core::make_unexpected(EndpointLoadError::IoError);
    }

    range_int<kEndpointSnapshotHeaderBytes, __int128_t{kMaxEndpointSnapshotFileBytes} + 1>
        file_size{};
    if (!file_size.try_set(st.st_size)) {
        [[maybe_unused]] const int kClosed = close(kFd);
        return core::make_unexpected(range_int{st.st_size}.value() > kMaxEndpointSnapshotFileBytes
                                         ? EndpointLoadError::CapacityExceeded
                                         : EndpointLoadError::InvalidHeader);
    }

    // Allocate one extra byte so concurrent file growth is detected as trailing bytes.
    const auto kBufCap = file_size + range_constant<1>();
    MappedArray<u8> buffer{};
    using BufSize = decltype(buffer.size());
    if (!buffer.init(kBufCap.to<BufSize>())) {
        [[maybe_unused]] const int kClosed = close(kFd);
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
