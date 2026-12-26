#pragma once

#include "rut/common/range_int.h"
#include "rut/runtime/memory_http_cache_store.h"

namespace rut {

// HTTP semantics are independent of storage layout and eviction policy.
using CacheIdentityWord = u32;  // RUT_32BIT: ABI Existing route and peer identity hash bytes.
using CacheDeltaSeconds = range_int<0, __int128_t{UINT32_MAX} + 1>;

struct HttpCachePolicy : HttpCacheStorage {
    static constexpr i64 kMaxTtl = 86400;
    static constexpr i64 kMaxValidator = 1024;
    struct Key {
        char bytes[kMaxKey];
        u32 len = 0;
        u64 hash = 0;
        u64 config = 0;
        u64 host = 0;
        bool eligible = false;
        bool http10 = false;
        bool unsafe = false;
        bool only_cached = false;
        bool conditional = false;
        char validator[kMaxValidator]{};
        range_int<0, kMaxValidator + 1> validator_len;
        CacheDeltaSeconds max_age = CacheDeltaSeconds::constant<UINT32_MAX>();
        CacheDeltaSeconds min_fresh;
    };
    enum class Result : u8 { Bypass, Miss, Hit, NotModified, OnlyCachedMiss };
    [[nodiscard]] static bool make_key(const u8* request,
                                       i64 length,
                                       u64 config,
                                       CacheIdentityWord route,
                                       bool tls,
                                       CacheIdentityWord peer,
                                       Key& key);
    [[nodiscard]] static bool response_can_buffer(const u8* response, i64 length, i64* total);
    [[nodiscard]] static bool read_response(const Key& key,
                                            const Record& record,
                                            u64 now_us,
                                            bool keep_alive,
                                            u8* output,
                                            i64 capacity,
                                            i64* written,
                                            bool* not_modified = nullptr);
    [[nodiscard]] static bool prepare_record(
        const Fill& fill, const u8* response, i64 length, u64 now_us, u64 wall_us, Record& record);
};

// Store implements the contract in http_cache_store.h. Selection is compile-time:
// no virtual dispatch, allocation or backend I/O is introduced by this wrapper.
template <typename Store>
class HttpResponseCache : public HttpCachePolicy {
    Store storage_{};

public:
    [[nodiscard]] bool init(i64 capacity) { return storage_.init(capacity); }
    [[nodiscard]] Result begin(const Key& key,
                               i64 ttl,
                               u64 now_us,
                               bool keep_alive,
                               u8* output,
                               i64 capacity,
                               i64* written,
                               Token& token) {
        token = {};
        if (!written) return Result::Bypass;
        *written = 0;
        range_int<1, kMaxTtl + 1> bounded_ttl;
        if (!key.eligible || !bounded_ttl.try_set(ttl) || !output)
            return key.only_cached && ttl > 0 ? Result::OnlyCachedMiss : Result::Bypass;
        const KeyView kStorageKey{key.bytes, key.len, key.hash, key.config, key.host};
        Record record;
        bool not_modified = false;
        if (storage_.find(kStorageKey, record) &&
            read_response(
                key, record, now_us, keep_alive, output, capacity, written, &not_modified))
            return not_modified ? Result::NotModified : Result::Hit;
        *written = 0;
        if (key.only_cached) return Result::OnlyCachedMiss;
        if (key.conditional) return Result::Bypass;
        token = storage_.reserve(kStorageKey, bounded_ttl.value(), now_us);
        return token.generation ? Result::Miss : Result::Bypass;
    }
    [[nodiscard]] bool commit(
        Token token, const u8* response, i64 length, u64 now_us, u64 wall_us) {
        Fill fill;
        if (!storage_.inspect(token, fill)) return false;
        Record record;
        if (!prepare_record(fill, response, length, now_us, wall_us, record) ||
            !storage_.publish(token, record)) {
            storage_.discard(token);
            return false;
        }
        return true;
    }
    bool pending(Token token) const {
        Fill fill;
        return storage_.inspect(token, fill);
    }
    void cancel(Token token) { storage_.cancel(token); }
    void invalidate_host(u64 config, u64 host) { storage_.invalidate_host(config, host); }
};

using HttpCache = HttpResponseCache<MemoryHttpCacheStore>;
HttpCache& local_http_cache();
void bind_local_http_cache(HttpCache* cache);
u64 http_cache_config_identity();
[[nodiscard]] u64 http_cache_wall_us();

}  // namespace rut
