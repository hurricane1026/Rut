#include "rut/runtime/hotload_controller.h"

#include "rut/common/modular_int.h"
#include <utility>

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <string.h>

namespace rut {

namespace {

void write_be16(u8* dst, u16 value) {
    const u64 wide = value;
    dst[0] = bounded_remainder<256>(shift_right_bits<8u>(wide)).to<u8>();
    dst[1] = bounded_remainder<256>(wide).to<u8>();
}

void write_be32(u8* dst, u64 value) {
    dst[0] = bounded_remainder<256>(shift_right_bits<24u>(value)).to<u8>();
    dst[1] = bounded_remainder<256>(shift_right_bits<16u>(value)).to<u8>();
    dst[2] = bounded_remainder<256>(shift_right_bits<8u>(value)).to<u8>();
    dst[3] = bounded_remainder<256>(value).to<u8>();
}

void write_be64(u8* dst, u64 value) {
    dst[0] = bounded_remainder<256>(shift_right_bits<56u>(value)).to<u8>();
    dst[1] = bounded_remainder<256>(shift_right_bits<48u>(value)).to<u8>();
    dst[2] = bounded_remainder<256>(shift_right_bits<40u>(value)).to<u8>();
    dst[3] = bounded_remainder<256>(shift_right_bits<32u>(value)).to<u8>();
    dst[4] = bounded_remainder<256>(shift_right_bits<24u>(value)).to<u8>();
    dst[5] = bounded_remainder<256>(shift_right_bits<16u>(value)).to<u8>();
    dst[6] = bounded_remainder<256>(shift_right_bits<8u>(value)).to<u8>();
    dst[7] = bounded_remainder<256>(value).to<u8>();
}

[[nodiscard]] u16 read_be16(const u8* src) {
    return (range_int{src[0]}.scaled_by<256>() + range_int{src[1]}).to<u16>();
}

[[nodiscard]] u64 read_be32(const u8* src) {
    const ModularBits<u64> b0{src[0]};
    const ModularBits<u64> b1{src[1]};
    const ModularBits<u64> b2{src[2]};
    const ModularBits<u64> b3{src[3]};
    return (b0.shift_left<24u>() | b1.shift_left<16u>() | b2.shift_left<8u>() | b3).bits();
}

[[nodiscard]] u64 read_be64(const u8* src) {
    const ModularBits<u64> b0{src[0]};
    const ModularBits<u64> b1{src[1]};
    const ModularBits<u64> b2{src[2]};
    const ModularBits<u64> b3{src[3]};
    const ModularBits<u64> b4{src[4]};
    const ModularBits<u64> b5{src[5]};
    const ModularBits<u64> b6{src[6]};
    const ModularBits<u64> b7{src[7]};
    return (b0.shift_left<56u>() | b1.shift_left<48u>() | b2.shift_left<40u>() |
            b3.shift_left<32u>() | b4.shift_left<24u>() | b5.shift_left<16u>() |
            b6.shift_left<8u>() | b7)
        .bits();
}

[[nodiscard]] bool try_parse_control_op(u8 raw, HotloadControlOp* out) {
    switch (raw) {
        case std::to_underlying(HotloadControlOp::PrepareProgram):
            if (out != nullptr) *out = HotloadControlOp::PrepareProgram;
            return true;
        case std::to_underlying(HotloadControlOp::Commit):
            if (out != nullptr) *out = HotloadControlOp::Commit;
            return true;
        case std::to_underlying(HotloadControlOp::ApplyEndpointSnapshot):
            if (out != nullptr) *out = HotloadControlOp::ApplyEndpointSnapshot;
            return true;
        case std::to_underlying(HotloadControlOp::ApplySniSnapshot):
            if (out != nullptr) *out = HotloadControlOp::ApplySniSnapshot;
            return true;
        case std::to_underlying(HotloadControlOp::Ack):
            if (out != nullptr) *out = HotloadControlOp::Ack;
            return true;
        case std::to_underlying(HotloadControlOp::Nack):
            if (out != nullptr) *out = HotloadControlOp::Nack;
            return true;
        case std::to_underlying(HotloadControlOp::Rollback):
            if (out != nullptr) *out = HotloadControlOp::Rollback;
            return true;
        default:
            return false;
    }
}

}  // namespace

void HotloadEpochRing::invoke_and_clear(Entry& entry) {
    HotloadRetireFn fn = entry.retire_fn;
    HotloadArtifactHandle* handle = entry.handle;
    entry = Entry{};
    if (fn != nullptr) fn(handle);
}

HotloadStatus HotloadEpochRing::enqueue(u64 retired_generation,
                                        const RouteConfig* config_ptr,
                                        HotloadArtifactHandle* handle,
                                        HotloadRetireFn retire_fn) {
    range_int<0, kMaxRetiredArtifacts> slot;
    if (!slot.try_set(count_.value())) return HotloadStatus::BusyRetiredFull;
    const auto next_count = count_ + range_constant<1>();
    if (!count_.try_set(next_count.value())) return HotloadStatus::BusyRetiredFull;

    Entry& dst = entries_[slot.index()];
    dst.occupied = true;
    dst.retired_generation = retired_generation;
    dst.config_slot = PinnedConfigSlot::borrowed(config_ptr);
    dst.handle = handle;
    dst.retire_fn = retire_fn;
    return HotloadStatus::Ok;
}

i64 HotloadEpochRing::reclaim_quiescent(u64 min_pinned_generation) {
    checked_index_range<kMaxRetiredArtifacts> active_range{};
    if (!checked_index_range<kMaxRetiredArtifacts>::try_make(count_.value(), &active_range))
        return 0;

    range_int<0, kMaxRetiredArtifacts + 1> write_idx{};
    range_int<0, kMaxRetiredArtifacts + 1> reclaimed{};
    for (const auto index : active_range) {
        Entry& entry = index.at(entries_);
        if (entry.occupied && entry.retired_generation < min_pinned_generation) {
            invoke_and_clear(entry);
            const auto next_reclaimed = reclaimed + range_constant<1>();
            if (!reclaimed.try_set(next_reclaimed.value())) break;
        } else if (entry.occupied) {
            range_int<0, kMaxRetiredArtifacts> dst_slot;
            if (dst_slot.try_set(write_idx.value())) {
                if (dst_slot.value() != index.value()) {
                    entries_[dst_slot.index()] = entry;
                    entry = Entry{};
                }
                write_idx = dst_slot + range_constant<1>();
            }
        }
    }
    count_ = write_idx;
    return reclaimed.value();
}

i64 HotloadEpochRing::reclaim_unreferenced(const RouteConfig* const* active_configs,
                                           i64 active_count,
                                           const RouteConfig* const* inflight_request_configs,
                                           i64 inflight_request_count) {
    if (active_count < 0 || (active_count > 0 && active_configs == nullptr)) return 0;
    if (inflight_request_count < 0 ||
        (inflight_request_count > 0 && inflight_request_configs == nullptr))
        return 0;
    checked_index_range<kMaxRetiredArtifacts> active_range{};
    if (!checked_index_range<kMaxRetiredArtifacts>::try_make(count_.value(), &active_range))
        return 0;
    checked_index_range<kMaxShards> shard_range{};
    if (active_count > 0 && !checked_index_range<kMaxShards>::try_make(active_count, &shard_range))
        return 0;
    range_int<0> request_limit{};
    if (!request_limit.try_set(inflight_request_count)) return 0;

    range_int<0, kMaxRetiredArtifacts + 1> write_idx{};
    range_int<0, kMaxRetiredArtifacts + 1> reclaimed{};
    for (const auto index : active_range) {
        Entry& entry = index.at(entries_);
        const RouteConfig* const entry_cfg = entry.config_slot.config_ptr();
        bool referenced = (entry_cfg == nullptr);
        if (!referenced && active_count > 0) {
            for (const auto shard_idx : shard_range) {
                if (active_configs[shard_idx.index()] == entry_cfg) {
                    referenced = true;
                    break;
                }
            }
        }
        if (!referenced && request_limit.value() > 0) {
            for (range_int<0> req_idx{}; req_idx < request_limit.value(); ++req_idx) {
                if (inflight_request_configs[req_idx.index()] == entry_cfg) {
                    referenced = true;
                    break;
                }
            }
        }
        if (entry.occupied && !referenced) {
            invoke_and_clear(entry);
            const auto next_reclaimed = reclaimed + range_constant<1>();
            if (!reclaimed.try_set(next_reclaimed.value())) break;
        } else if (entry.occupied) {
            range_int<0, kMaxRetiredArtifacts> dst_slot;
            if (dst_slot.try_set(write_idx.value())) {
                if (dst_slot.value() != index.value()) {
                    entries_[dst_slot.index()] = entry;
                    entry = Entry{};
                }
                write_idx = dst_slot + range_constant<1>();
            }
        }
    }
    count_ = write_idx;
    return reclaimed.value();
}

i64 HotloadEpochRing::reclaim_by_mask(const bool* shard_still_referencing_old, i64 shard_count) {
    if (shard_count < 0 || (shard_count > 0 && shard_still_referencing_old == nullptr)) return 0;
    if (shard_count > 0) {
        checked_index_range<kMaxShards> shard_range{};
        if (!checked_index_range<kMaxShards>::try_make(shard_count, &shard_range)) return 0;
        for (const auto shard_idx : shard_range) {
            if (shard_still_referencing_old[shard_idx.index()]) return 0;
        }
    }
    return reclaim_all_for_shutdown();
}

i64 HotloadEpochRing::reclaim_all_for_shutdown() {
    checked_index_range<kMaxRetiredArtifacts> active_range{};
    if (!checked_index_range<kMaxRetiredArtifacts>::try_make(count_.value(), &active_range))
        return 0;

    range_int<0, kMaxRetiredArtifacts + 1> reclaimed{};
    for (const auto index : active_range) {
        Entry& entry = index.at(entries_);
        if (entry.occupied) {
            invoke_and_clear(entry);
            const auto next_reclaimed = reclaimed + range_constant<1>();
            if (!reclaimed.try_set(next_reclaimed.value())) break;
        }
    }
    count_ = range_constant<0>();
    return reclaimed.value();
}

bool compute_hotload_sha256(const u8* data,
                            i64 len,
                            u8 out_digest[HotloadControlHeader::kSha256Size]) {
    range_int<0, HotloadControlHeader::kMaxPayloadLen + 1> checked_len;
    if (out_digest == nullptr || !checked_len.try_set(len) ||
        (checked_len.value() > 0 && data == nullptr))
        return false;
    static constexpr u8 kEmptyByte = 0;
    const u8* input = checked_len.value() > 0 ? data : &kEmptyByte;
    unsigned int digest_len = 0;
    return EVP_Digest(
               input, checked_len.to_u64(), out_digest, &digest_len, EVP_sha256(), nullptr) == 1 &&
           digest_len == range_constant<HotloadControlHeader::kSha256Size>().to<unsigned int>();
}

HotloadFrameError encode_hotload_frame(
    const HotloadControlHeader& header, const u8* payload, u8* out_buf, i64 out_cap, i64* out_len) {
    if (out_buf == nullptr || out_len == nullptr) return HotloadFrameError::NullBuffer;
    *out_len = 0;
    if (header.magic != HotloadControlHeader::kMagic) return HotloadFrameError::InvalidMagic;
    if (header.version != HotloadControlHeader::kVersion)
        return HotloadFrameError::UnsupportedVersion;
    if (!try_parse_control_op(std::to_underlying(header.op), nullptr))
        return HotloadFrameError::InvalidOp;
    range_int<0, HotloadControlHeader::kMaxPayloadLen + 1> payload_size;
    if (!payload_size.try_set(header.payload_len)) return HotloadFrameError::OversizedPayload;
    if (payload_size.value() > 0 && payload == nullptr) return HotloadFrameError::NullBuffer;

    const auto total_size = range_constant<HotloadControlHeader::kHeaderSize>() + payload_size;
    if (out_cap < total_size.value()) return HotloadFrameError::BufferTooSmall;

    u8 digest[HotloadControlHeader::kSha256Size]{};
    if (!compute_hotload_sha256(payload, payload_size.value(), digest))
        return HotloadFrameError::DigestFailed;

    write_be32(out_buf + 0, header.magic);
    write_be16(out_buf + 4, header.version);
    out_buf[6] = std::to_underlying(header.op);
    out_buf[7] = 0;
    write_be16(out_buf + 8, header.status_code);
    write_be16(out_buf + 10, 0);
    write_be64(out_buf + 12, header.generation);
    write_be32(out_buf + 20, payload_size.to_u64());
    memcpy(out_buf + 24, digest, HotloadControlHeader::kSha256Size);
    if (payload_size.value() > 0) {
        memcpy(out_buf + HotloadControlHeader::kHeaderSize, payload, payload_size.to_u64());
    }
    *out_len = total_size.value();
    return HotloadFrameError::Ok;
}

HotloadFrameError decode_hotload_frame(const u8* in_buf,
                                       i64 in_len,
                                       HotloadControlHeader* out_header,
                                       const u8** out_payload) {
    if (out_payload != nullptr) *out_payload = nullptr;
    if (in_buf == nullptr || out_header == nullptr) return HotloadFrameError::NullBuffer;
    if (in_len < HotloadControlHeader::kHeaderSize) return HotloadFrameError::TruncatedHeader;

    const u64 magic = read_be32(in_buf + 0);
    if (magic != HotloadControlHeader::kMagic) return HotloadFrameError::InvalidMagic;
    const u16 version = read_be16(in_buf + 4);
    if (version != HotloadControlHeader::kVersion) return HotloadFrameError::UnsupportedVersion;
    const u8 raw_op = in_buf[6];
    HotloadControlOp parsed_op = HotloadControlOp::PrepareProgram;
    if (!try_parse_control_op(raw_op, &parsed_op)) return HotloadFrameError::InvalidOp;
    const u8 reserved0 = in_buf[7];
    const u16 status_code = read_be16(in_buf + 8);
    const u16 reserved1 = read_be16(in_buf + 10);
    if (reserved0 != 0 || reserved1 != 0) return HotloadFrameError::NonZeroReserved;

    const u64 generation = read_be64(in_buf + 12);
    const u64 raw_payload_len = read_be32(in_buf + 20);
    range_int<0, HotloadControlHeader::kMaxPayloadLen + 1> payload_size;
    if (!payload_size.try_set(raw_payload_len)) return HotloadFrameError::OversizedPayload;

    const auto required_size = range_constant<HotloadControlHeader::kHeaderSize>() + payload_size;
    if (in_len < required_size.value()) return HotloadFrameError::TruncatedPayload;

    const u8* payload_ptr =
        payload_size.value() > 0 ? (in_buf + HotloadControlHeader::kHeaderSize) : nullptr;
    u8 computed[HotloadControlHeader::kSha256Size]{};
    if (!compute_hotload_sha256(payload_ptr, payload_size.value(), computed))
        return HotloadFrameError::DigestFailed;
    if (CRYPTO_memcmp(computed, in_buf + 24, HotloadControlHeader::kSha256Size) != 0)
        return HotloadFrameError::ChecksumMismatch;

    out_header->magic = magic;
    out_header->version = version;
    out_header->op = parsed_op;
    out_header->status_code = status_code;
    out_header->generation = generation;
    out_header->payload_len = payload_size.value();
    memcpy(out_header->sha256, in_buf + 24, HotloadControlHeader::kSha256Size);
    if (out_payload != nullptr) *out_payload = payload_ptr;
    return HotloadFrameError::Ok;
}

}  // namespace rut
