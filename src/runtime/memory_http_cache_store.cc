#include "rut/runtime/memory_http_cache_store.h"

#include "rut/common/checked_index_range.h"
#include "rut/common/range_int.h"

namespace rut {

bool MemoryHttpCacheStore::matches(const Entry& entry, KeyView key) {
    return entry.config == key.config && entry.hash == key.hash && entry.key_len == key.len &&
           __builtin_memcmp(entry.key, key.bytes, key.len) == 0;
}
bool MemoryHttpCacheStore::find(KeyView key, Record& record) const {
    if (!key.bytes || key.len > kMaxKey) return false;
    const auto start = bounded_remainder<kCapacity / kWays>(key.hash).scaled_by<kWays>();
    constexpr auto kBucketWidth = range_int<kWays, __int128_t{kWays} + 1>::constant<kWays>();
    const u32 kStart = start.to<u32>();
    const u32 kEnd = (start + kBucketWidth).to<u32>();
    for (auto i = ::rut::checked_loop_start<UINT32_MAX + 1LL>(kStart); i < kEnd; ++i) {
        const auto& entry = entries_[i.index()];
        if (entry.ready && matches(entry, key)) {
            record = {View::borrowed(entry.response, entry.response_len),
                      entry.stored_us,
                      entry.expires_us,
                      entry.initial_age_us};
            return true;
        }
    }
    return false;
}
[[nodiscard]] MemoryHttpCacheStore::Token MemoryHttpCacheStore::reserve(KeyView key,
                                                                        i64 ttl,
                                                                        u64 now_us) {
    if (!key.bytes || key.len > kMaxKey || ttl < 0 || ttl > range_int{UINT32_MAX}.to<i64>())
        return {};
    u64 next_generation = 0;
    if (add_overflow(generation_, u64{1}, &next_generation)) return {};
    const auto start = bounded_remainder<kCapacity / kWays>(key.hash).scaled_by<kWays>();
    constexpr auto kBucketWidth = range_int<kWays, __int128_t{kWays} + 1>::constant<kWays>();
    const u32 kStart = start.to<u32>();
    const u32 kEnd = (start + kBucketWidth).to<u32>();
    u32 victim = kStart;
    for (auto i = ::rut::checked_loop_start<UINT32_MAX + 1LL>(kStart); i < kEnd; ++i) {
        const auto& entry = entries_[i.index()];
        if (entry.ready && matches(entry, key)) {
            victim = i.to<unsigned>();
            break;
        }
        if ((!entry.ready && !entry.pending) || entry.generation < entries_[victim].generation)
            victim = i.to<unsigned>();
    }
    auto& entry = entries_[victim];
    entry.ready = entry.ready && matches(entry, key);
    entry.pending = true;
    generation_ = next_generation;
    entry.generation = next_generation;
    entry.hash = key.hash;
    entry.config = key.config;
    entry.host = key.host;
    entry.fill = {now_us, ttl};
    entry.key_len = key.len;
    __builtin_memcpy(entry.key, key.bytes, key.len);
    return {entry.generation, victim};
}
bool MemoryHttpCacheStore::inspect(Token token, Fill& fill) const {
    if (!token.generation || token.slot >= kCapacity) return false;
    const auto& entry = entries_[token.slot];
    if (entry.generation != token.generation || !entry.pending) return false;
    fill = entry.fill;
    return true;
}
bool MemoryHttpCacheStore::publish(Token token, const Record& record) {
    Fill fill;
    range_int<0, range_constant<kMaxResponse>().value() + 1> response_len;
    if (!inspect(token, fill) || !record.response.valid() ||
        !response_len.try_set(record.response.len()))
        return false;
    auto& entry = entries_[token.slot];
    __builtin_memcpy(entry.response, record.response.data(), response_len.to_u64());
    entry.response_len = response_len.to<decltype(entry.response_len)>();
    entry.stored_us = record.stored_us;
    entry.expires_us = record.expires_us;
    entry.initial_age_us = record.initial_age_us;
    entry.pending = false;
    entry.ready = true;
    return true;
}
void MemoryHttpCacheStore::cancel(Token token) {
    Fill fill;
    if (inspect(token, fill)) entries_[token.slot].pending = false;
}
void MemoryHttpCacheStore::discard(Token token) {
    Fill fill;
    if (inspect(token, fill)) {
        entries_[token.slot].pending = false;
        entries_[token.slot].ready = false;
    }
}
void MemoryHttpCacheStore::invalidate_host(u64 config, u64 host) {
    for (auto& entry : entries_)
        if (entry.config == config && entry.host == host) {
            entry.ready = false;
            entry.pending = false;
        }
}

}  // namespace rut
