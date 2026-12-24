#pragma once

#include "rut/runtime/http_cache_store.h"
#include "rut/runtime/mapped_array.h"

namespace rut {

// Fixed bounded storage; no HTTP parsing or freshness decisions here.
struct MemoryHttpCacheStore : HttpCacheStorage {
    static constexpr u32 kCapacity = 64;
    static constexpr u32 kWays = 4;
    static_assert(kWays == 4);
    static constexpr i64 kMaxCapacity = 1024;
    [[nodiscard]] static constexpr bool valid_capacity(i64 n) {
        range_int<4, kMaxCapacity + 1> capacity;
        return capacity.try_set(n) &&
               (capacity.to_u64() & (capacity - range_constant<1>()).to_u64()) == 0u;
    }

private:
    struct Entry {
        u64 generation = 0;
        u64 hash = 0;
        u64 config = 0;
        u64 host = 0;
        Fill fill{};
        u64 stored_us = 0;
        u64 expires_us = 0;
        u64 initial_age_us = 0;
        u32 key_len = 0;
        u32 response_len = 0;
        bool pending = false;
        bool ready = false;
        char key[kMaxKey];
        u8 response[kMaxResponse];
    };
    Entry entries_[kCapacity]{};
    MappedArray<Entry> extra_;
    range_int<4, kMaxCapacity + 1> capacity_ =
        range_int<4, kMaxCapacity + 1>::constant<kCapacity>();
    u64 generation_ = 0;
    bool configured_ = false;
    [[nodiscard]] Entry& entry(decltype(Token::slot) i) {
        return extra_.initialized() ? extra_[i] : entries_[i];
    }
    [[nodiscard]] const Entry& entry(decltype(Token::slot) i) const {
        return extra_.initialized() ? extra_[i] : entries_[i];
    }
    static bool matches(const Entry& entry, KeyView key);

public:
    [[nodiscard]] bool init(i64 capacity) {
        if (!valid_capacity(capacity) || configured_) return false;
        range_int<4, kMaxCapacity + 1> bounded;
        if (!bounded.try_set(capacity)) return false;
        if (capacity != 64 && !extra_.init(bounded.to<decltype(Token::slot)>())) return false;
        capacity_ = bounded;
        configured_ = true;
        return true;
    }
    bool find(KeyView key, Record& record) const;
    [[nodiscard]] Token reserve(KeyView key, i64 ttl, u64 now_us);
    bool inspect(Token token, Fill& fill) const;
    bool publish(Token token, const Record& record);
    void cancel(Token token);
    void discard(Token token);
    void invalidate_host(u64 config, u64 host);
};

}  // namespace rut
