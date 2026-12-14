#pragma once

#include "rut/common/load_balance.h"
#include "rut/common/range_int.h"
#include "rut/runtime/hash.h"

#include <netinet/in.h>

namespace rut {
inline bool consistent_hash_seed(Str text, u8 (&seed)[16]) {
    if (text.len.value() != 32 || !text.ptr) return false;
    u8 nonzero = 0;
    range_int<0, 16> i;
    do {
        u8 value = 0;
        range_int<0, 2> j;
        do {
            const char c = text.ptr[(i.scaled_by<2>() + j).index()];
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
            value = u8((value << 4) | (c <= '9' ? range_int{c - '0'}.template to<i64>()
                                                : range_int{c - 'a'}.template to<i64>() + 10));
        } while (j.try_set((j + range_constant<1>()).value()));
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
                          bounded_remainder<256>(key.len.to_u64() >> 24).to<u8>(),
                          bounded_remainder<256>(key.len.to_u64() >> 16).to<u8>(),
                          bounded_remainder<256>(key.len.to_u64() >> 8).to<u8>(),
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

inline ConsistentHashCost consistent_hash_cost(u64 hash) {
    if (hash == 0) hash = 1;
    constexpr int kFractionBits = 32;
    using LeadingZeros = range_int<0, 65>;
    range_int<0, 64> leading_zeros;
    if (!leading_zeros.try_set(LeadingZeros::count_leading_zeros(hash).value())) return {};
    using Wide = unsigned __int128;
    Wide x = Wide{hash} << leading_zeros.to_u64();
    u32 fraction = 0;
    // Visit each fractional bit exactly once, from most to least significant.
    for (u32 bit = u32{1} << (kFractionBits - 1); bit != 0; bit >>= 1) {
        // RUT_INTEGER_RANGE: x is normalized to [2^63,2^64), so x*x fits Wide.
        Wide y = (x * x) / (Wide{1} << 63);
        if (y >= (Wide{1} << 64)) {
            y /= 2;
            fraction |= bit;
        }
        x = y;
    }
    const auto whole = leading_zeros + range_int<1, 2>::constant<1>();
    constexpr i64 kFractionScale = u64{1} << kFractionBits;
    const auto cost = whole.scaled_by<kFractionScale>() - range_int(fraction);
    return cost;
}

inline bool consistent_hash_score(const u8 (&digest)[32],
                                  const sockaddr_in& address,
                                  ConsistentHashCost& cost) {
    u8 endpoint[7] = {4};
    __builtin_memcpy(endpoint + 1, &address.sin_addr.s_addr, 4);
    __builtin_memcpy(endpoint + 5, &address.sin_port, 2);
    const Str parts[] = {{"rut-lb-hrw-v1", 13},
                         {reinterpret_cast<const char*>(digest), 32},
                         {reinterpret_cast<const char*>(endpoint), 7}};
    u8 output[32];
    u32 length = 0;
    if (!hash_digest_parts(HashAlgorithm::Sha256, parts, 3, {}, false, output, 32, length) ||
        length != 32)
        return false;
    u64 hash = 0;
    range_int<0, 8> i;
    do {
        hash = (hash << 8) | output[i.index()];
    } while (i.try_set((i + range_constant<1>()).value()));
    cost = consistent_hash_cost(hash);
    return true;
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
                                                u8 eligible) {
    range_int<0, 9> bounded_count;
    if (spec.hash_status != 1 || !addresses || !weights || !bounded_count.try_set(count))
        return count;
    auto best = bounded_count;
    ConsistentHashCost best_cost;
    range_int<0, 9> i;
    while (i.value() < bounded_count.value()) {
        if (addresses[i.index()].sin_family != AF_INET || addresses[i.index()].sin_port == 0)
            return count;
        range_int<0, 9> j;
        while (j.value() < i.value()) {
            if (addresses[i.index()].sin_addr.s_addr == addresses[j.index()].sin_addr.s_addr &&
                addresses[i.index()].sin_port == addresses[j.index()].sin_port)
                return count;
            if (!j.try_set((j + range_constant<1>()).value())) return count;
        }
        if (weights[i.index()] && (eligible & (1u << i.index()))) {
            ConsistentHashCost cost;
            if (!consistent_hash_score(spec.hash_digest, addresses[i.index()], cost)) return count;
            if (best == bounded_count.value()) {
                best = i;
                best_cost = cost;
            } else {
                const auto candidate = cost * range_int<0, 65536>{weights[best.index()]};
                const auto incumbent = best_cost * range_int<0, 65536>{weights[i.index()]};
                if (candidate.value() < incumbent.value() ||
                    (candidate.value() == incumbent.value() &&
                     consistent_hash_endpoint_less(addresses[i.index()], addresses[best.index()]))) {
                    best = i;
                    best_cost = cost;
                }
            }
        }
        if (!i.try_set((i + range_constant<1>()).value())) return count;
    }
    return best.value();
}
}  // namespace rut
