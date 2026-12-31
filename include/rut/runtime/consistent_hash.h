#pragma once

#include "rut/common/checked_arithmetic.h"
#include "rut/common/checked_index_range.h"
#include "rut/common/load_balance.h"
#include "rut/common/range_int.h"
#include "rut/runtime/hash.h"

#include <netinet/in.h>

namespace rut {
inline bool consistent_hash_seed(Str text, u8 (&seed)[16]) {
    if (text.len.value() != 32 || !text.ptr) return false;
    using Nibble = range_int<0, 16>;
    const auto decode = [](char byte, Nibble& nibble) {
        range_int<'0', '9' + 1> digit;
        if (digit.try_set(byte_value(byte))) {
            nibble = digit - range_constant<'0'>();
            return true;
        }
        range_int<'a', 'f' + 1> lower;
        if (!lower.try_set(byte_value(byte))) return false;
        nibble = lower - range_constant<'a' - 10>();
        return true;
    };
    u8 nonzero = 0;
    range_int<0, 16> i;
    do {
        const auto offset = i.scaled_by<2>();
        Nibble high;
        Nibble low;
        if (!decode(text.ptr[offset.index()], high) ||
            !decode(text.ptr[(offset + range_constant<1>()).index()], low))
            return false;
        const auto value = (high.scaled_by<16>() + low).to<u8>();
        i.at(seed) = value;
        nonzero |= value;
    } while (i.try_set((i + range_constant<1>()).value()));
    return nonzero != 0;
}

inline bool consistent_hash_digest(Str key, u8 type, Str seed_text, u8 (&digest)[32]) {
    if (!key.ptr || key.len.value() == 0 || key.len.value() > 4096 || (type != 1 && type != 2) ||
        (type == 2 && key.len.value() != 4))
        return false;
    u8 seed[16];
    if (!consistent_hash_seed(seed_text, seed)) return false;
    const u8 prefix[5] = {type,
                          bounded_remainder<256>(shift_right_bits<24>(key.len.to_u64())).to<u8>(),
                          bounded_remainder<256>(shift_right_bits<16>(key.len.to_u64())).to<u8>(),
                          bounded_remainder<256>(shift_right_bits<8>(key.len.to_u64())).to<u8>(),
                          bounded_remainder<256>(key.len.to_u64()).to<u8>()};
    const Str parts[] = {{"rut-lb-key-v1", 13}, {reinterpret_cast<const char*>(prefix), 5}, key};
    u32 length = 0;
    const bool ok = hash_digest_parts(HashAlgorithm::Sha256,
                                      parts,
                                      3,
                                      {reinterpret_cast<const char*>(seed), 16},
                                      true,
                                      digest,
                                      32,
                                      length) &&
                    length == 32;
    __builtin_memset(seed, 0, sizeof(seed));
    return ok;
}

using ConsistentHashCost = range_int<1, range_constant<65>().scaled_by<4'294'967'296LL>().value()>;

[[nodiscard]] inline ConsistentHashCost consistent_hash_cost(u64 hash) {
    if (hash == 0) hash = 1;
    constexpr i64 kFractionBits = 32;
    using LeadingZeros = range_int<0, 65>;
    range_int<0, 64> leading_zeros;
    if (!leading_zeros.try_set(LeadingZeros::count_leading_zeros(hash).value())) return {};
    using Wide = unsigned __int128;
    const Wide wide_hash{hash};
    Wide x = ModularBits<Wide>{wide_hash}.shift_left(leading_zeros).bits();
    u64 fraction = 0;
    // Visit each fractional bit exactly once, from most to least significant.
    for (const auto position : checked_index_range<kFractionBits>::constant<kFractionBits>()) {
        const u64 bit = bit_mask_at<u64>(range_constant<kFractionBits - 1>() - position);
        if (x >= (Wide{1} << 64u)) return {};
        const u64 hi_bits = shift_right_bits<32>(x) & 0xffffffffu;
        const u64 lo_bits = x & 0xffffffffu;
        range_int<0, 0x100000000LL> hi;
        range_int<0, 0x100000000LL> lo;
        if (!hi.try_set(hi_bits) || !lo.try_set(lo_bits)) return {};
        const u64 x_u64 = shift_left_bits<32>(hi.to_u64()) | lo.to_u64();
        const Wide wide_x = x_u64;
        Wide square;
        if (::safecpp::mul_overflow(wide_x, wide_x, &square)) return {};
        Wide y = divide_const<(Wide{1} << 63u)>(square);
        if (y >= (Wide{1} << 64u)) {
            y = divide_const<2>(y);
            fraction |= bit;
        }
        x = y;
    }
    const auto whole = leading_zeros + range_int<1, 2>::constant<1>();
    constexpr i64 kFractionScale = u64{1} << range_constant<kFractionBits>().to_u64();
    const auto cost =
        whole.scaled_by<kFractionScale>() - bounded_remainder<kFractionScale>(fraction);
    return cost;
}

[[nodiscard]] inline bool consistent_hash_score_addr(const u8 (&digest)[32],
                                                     u8 family_byte,
                                                     const u8* addr,
                                                     i64 addr_len,
                                                     u16 port_network_order,
                                                     ConsistentHashCost& cost) {
    if (!addr || (family_byte == 4 ? addr_len != 4 : (family_byte != 6 || addr_len != 16)) ||
        port_network_order == 0)
        return false;
    u8 endpoint[19]{};
    endpoint[0] = family_byte;
    const size_t kAddrBytes = family_byte == 4 ? 4u : 16u;
    const i64 kPortOffset = family_byte == 4 ? 5 : 17;
    __builtin_memcpy(endpoint + 1, addr, kAddrBytes);
    __builtin_memcpy(endpoint + kPortOffset, &port_network_order, 2u);
    const i64 kEndpointLen = family_byte == 4 ? 7 : 19;
    const Str parts[] = {{"rut-lb-hrw-v1", 13},
                         {reinterpret_cast<const char*>(digest), 32},
                         {reinterpret_cast<const char*>(endpoint), kEndpointLen}};
    u8 output[32];
    u32 length = 0;
    if (!hash_digest_parts(HashAlgorithm::Sha256, parts, 3, {}, false, output, 32, length) ||
        length != 32)
        return false;
    ModularBits<u64> hash{0};
    range_int<0, 8> i;
    do {
        hash = hash.shift_left<8>() | ModularBits<u64>{output[i.index()]};
    } while (i.try_set((i + range_constant<1>()).value()));
    cost = consistent_hash_cost(hash.bits());
    return true;
}

[[nodiscard]] inline bool consistent_hash_score(const u8 (&digest)[32],
                                                const sockaddr_in& address,
                                                ConsistentHashCost& cost) {
    u8 addr[4]{};
    static_assert(sizeof(address.sin_addr.s_addr) == sizeof(addr));
    __builtin_memcpy(addr, &address.sin_addr.s_addr, sizeof(addr));
    return consistent_hash_score_addr(digest, 4u, addr, 4, address.sin_port, cost);
}

inline bool consistent_hash_endpoint_less(const sockaddr_in& a, const sockaddr_in& b) {
    const auto* ap = reinterpret_cast<const u8*>(&a.sin_addr.s_addr);
    const auto* bp = reinterpret_cast<const u8*>(&b.sin_addr.s_addr);
    range_int<0, 4> i;
    do {
        if (ap[i.index()] != bp[i.index()]) return ap[i.index()] < bp[i.index()];
    } while (i.try_set((i + range_constant<1>()).value()));
    return ntohs(a.sin_port) < ntohs(b.sin_port);
}

// No cursor, allocation, floating point or declaration-order dependency.
[[nodiscard]] inline i64 select_consistent_hash(const ForwardLoadBalance& spec,
                                                const sockaddr_in* addresses,
                                                const u16* weights,
                                                i64 count,
                                                BackendMask eligible) {
    if (spec.hash_status != 1 || !addresses || !weights) return count;
    using BackendSlots = checked_index_range<kMaxStaticBackends>;
    BackendSlots backends;
    if (!BackendSlots::try_make(count, &backends)) return count;
    BackendSlots::index_type best;
    ConsistentHashCost best_cost;
    bool found = false;
    for (const auto slot : backends) {
        const auto& address = addresses[slot.index()];
        if (address.sin_family != AF_INET || address.sin_port == 0) return count;
        BackendSlots previous;
        if (!BackendSlots::try_make(slot.value(), &previous)) return count;
        for (const auto prior : previous) {
            const auto& prior_address = addresses[prior.index()];
            if (address.sin_addr.s_addr == prior_address.sin_addr.s_addr &&
                address.sin_port == prior_address.sin_port)
                return count;
        }
        const auto weight = weights[slot.index()];
        if (weight == 0 || (eligible & backend_bit(slot)).empty()) continue;
        ConsistentHashCost cost;
        if (!consistent_hash_score(spec.hash_digest, address, cost)) return count;
        if (!found) {
            found = true;
            best = slot;
            best_cost = cost;
            continue;
        }
        const auto candidate = cost * range_int<0, 65536>{weights[best.index()]};
        const auto incumbent = best_cost * range_int<0, 65536>{weight};
        if (candidate.value() < incumbent.value() ||
            (candidate.value() == incumbent.value() &&
             consistent_hash_endpoint_less(address, addresses[best.index()]))) {
            best = slot;
            best_cost = cost;
        }
    }
    return found ? best.value() : count;
}
}  // namespace rut
