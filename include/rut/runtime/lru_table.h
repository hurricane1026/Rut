#pragma once

#include "rut/common/checked_arithmetic.h"
#include "rut/common/linear_type.h"
#include "rut/runtime/hash_table.h"
#include "rut/runtime/mapped_array.h"

namespace rut {

struct LruSpec {
    i64 capacity = 0;
    i64 ttl_us = 0;
    i64 max_key_bytes = 0;
    i64 max_value_bytes = 0;
};

// Single-owner byte cache. HashTable moves slots on deletion, so its values
// are stable node numbers. Each node owns a second key copy for eviction.
class LruTable {
public:
    static constexpr i64 kMaxValueBytes = 16384;

    LruTable() = default;
    LruTable(const LruTable&) = delete;
    [[nodiscard]] LruTable& operator=(const LruTable&) = delete;
    ~LruTable() { destroy(); }

    [[nodiscard]] bool init(
        i64 capacity, i64 max_key_bytes, i64 max_value_bytes, i64 ttl_us, u64 seed) {
        HashTable::MappedBytes mapped;
        HashTable::MappedBytes stride;
        ValueBytes values;
        if (storage_.initialized() ||
            !validate_spec({capacity, ttl_us, max_key_bytes, max_value_bytes}, &mapped, &stride) ||
            !values.try_set(max_value_bytes))
            return false;
        if (!index_.init(HashKeyKind::Str, capacity, max_key_bytes, seed)) return false;
        if (!storage_.init_lazy(mapped.to<decltype(storage_.size())>())) {
            index_.destroy();
            return false;
        }
        stride_ = stride;
        value_limit_ = values;
        ttl_us_ = ttl_us;
        return true;
    }

    [[nodiscard]] static bool validate_spec(const LruSpec& spec) {
        HashTable::MappedBytes mapped;
        HashTable::MappedBytes stride;
        return validate_spec(spec, &mapped, &stride);
    }

    void destroy() {
        index_.destroy();
        storage_.destroy();
        access_ = {};
        expiry_ = {};
        free_ = kNone;
        last_us_ = 0;
        ttl_us_ = 0;
    }

    // Includes expired entries until looked up, removed or reused.
    [[nodiscard]] i64 resident_count() const { return index_.count(); }

    [[nodiscard]] bool set(
        const char* key, i64 key_len, const char* value, i64 value_len, i64 now_us) {
        ValueBytes length;
        i64 expires = 0;
        if (!valid(key, key_len, now_us) || !length.try_set(value_len) ||
            value_len > value_limit_.value() || (value_len != 0 && !value) ||
            add_overflow(now_us, ttl_us_, &expires))
            return false;

        Id id = lookup(key, key_len);
        if (id != kNone.value()) {
            unlink<&Node::access>(access_, id);
            unlink<&Node::expiry>(expiry_, id);
        } else {
            if (index_.count() == index_.capacity.value()) {
                // Fixed TTL and monotonic writes keep expiry order sorted.
                erase(node(expiry_.first).expires <= now_us ? expiry_.first : access_.first);
            }
            if (free_ != kNone.value()) {
                id = free_;
                free_ = node(id).access.next;
            } else {
                // All previously constructed nodes are resident.
                id = index_.live_count;
                ::new (slot(id)) Node{};
            }
            // A validated key and a free HashTable slot guarantee insertion.
            if (!index_.set_str(key, key_len, id.value())) RUT_TRAP("LRU index insertion failed");
            Node& entry = node(id);
            if (!entry.key_len.try_set(key_len)) RUT_TRAP("invalid LRU key length");
            if (key_len != 0) ::memcpy(key_data(id), key, entry.key_len.to_u64());
        }
        Node& entry = node(id);
        if (value_len != 0) ::memcpy(value_data(id), value, length.to_u64());
        entry.value_len = length;
        entry.expires = expires;
        append<&Node::access>(access_, id);
        append<&Node::expiry>(expiry_, id);
        last_us_ = now_us;
        return true;
    }

    // Size an exact copy without exposing a view or promoting the entry.
    // A negative result means no value is available. Re-check on get().
    [[nodiscard]] i64 value_size(const char* key, i64 key_len, i64 now_us) {
        if (!valid(key, key_len, now_us)) return -1;
        const Id id = live_entry(key, key_len, now_us);
        return id == kNone.value() ? -1 : node(id).value_len.value();
    }

    // A short buffer leaves the destination, output length and recency untouched.
    [[nodiscard]] bool get(
        const char* key, i64 key_len, i64 now_us, char* out, i64 out_capacity, i64* out_len) {
        if (!valid(key, key_len, now_us) || !out_len || out_capacity < 0 ||
            (!out && out_capacity != 0))
            return false;
        const Id id = live_entry(key, key_len, now_us);
        if (id == kNone.value()) return false;
        const Node& entry = node(id);
        if (entry.value_len > out_capacity) return false;
        if (entry.value_len != 0) ::memcpy(out, value_data(id), entry.value_len.to_u64());
        *out_len = entry.value_len.value();
        unlink<&Node::access>(access_, id);
        append<&Node::access>(access_, id);
        return true;
    }

    [[nodiscard]] bool remove(const char* key, i64 key_len, i64 now_us) {
        if (!valid(key, key_len, now_us)) return false;
        const Id id = live_entry(key, key_len, now_us);
        if (id == kNone.value()) return false;
        erase(id);
        return true;
    }

private:
    using Id = HashTable::CapacityCount;
    static constexpr Id kNone = Id::constant<HashTable::kMaxCapacity>();
    using ValueBytes = range_int<0, kMaxValueBytes + 1>;

    struct Links {
        Id prev = kNone;
        Id next = kNone;
    };
    struct List {
        Id first = kNone;
        Id last = kNone;
    };
    struct Node {
        Links access;
        Links expiry;
        i64 expires = 0;
        HashTable::KeyBytesLimit key_len;
        ValueBytes value_len;
    };
    static_assert(kTriviallyDestructible<Node>);

    HashTable index_;
    MappedArray<char> storage_;
    HashTable::MappedBytes stride_;
    ValueBytes value_limit_;
    List access_;
    List expiry_;
    Id free_ = kNone;
    i64 last_us_ = 0;
    i64 ttl_us_ = 0;

    [[nodiscard]] static bool validate_spec(const LruSpec& spec,
                                            HashTable::MappedBytes* mapped,
                                            HashTable::MappedBytes* stride_out) {
        const auto index_bytes =
            HashTable::compute_mapped_bytes(HashKeyKind::Str, spec.capacity, spec.max_key_bytes);
        Id count;
        HashTable::KeyBytesLimit keys;
        ValueBytes values;
        if (index_bytes == 0 || spec.ttl_us <= 0 || !count.try_set(spec.capacity) ||
            !keys.try_set(spec.max_key_bytes) || spec.max_value_bytes <= 0 ||
            !values.try_set(spec.max_value_bytes))
            return false;
        const auto stride = align_up<alignof(Node)>(range_constant<sizeof(Node)>() + keys + values);
        const auto bytes = count * stride;
        return index_bytes + bytes <= HashTable::kMaxMappedBytes &&
               mapped->try_set(bytes.value()) && stride_out->try_set(stride.value());
    }

    [[nodiscard]] bool valid(const char* key, i64 len, i64 now_us) const {
        return storage_.initialized() && now_us >= last_us_ && len >= 0 &&
               len <= index_.max_key_bytes.value() && (key || len == 0);
    }

    [[nodiscard]] Id lookup(const char* key, i64 len) const {
        i64 raw = 0;
        if (!index_.get_str(key, len, &raw)) return kNone;
        Id id;
        if (!id.try_set(raw) || raw >= index_.capacity.value()) RUT_TRAP("invalid LRU node id");
        return id;
    }

    [[nodiscard]] Id live_entry(const char* key, i64 key_len, i64 now_us) {
        last_us_ = now_us;
        const Id id = lookup(key, key_len);
        if (id != kNone.value() && node(id).expires <= now_us) {
            erase(id);
            return kNone;
        }
        return id;
    }

    [[nodiscard]] char* slot(Id id) { return storage_.data() + (id * stride_).index(); }
    [[nodiscard]] Node& node(Id id) { return *reinterpret_cast<Node*>(slot(id)); }
    [[nodiscard]] char* key_data(Id id) { return slot(id) + sizeof(Node); }
    [[nodiscard]] char* value_data(Id id) { return key_data(id) + index_.max_key_bytes.index(); }

    template <Links Node::* Order>
    void unlink(List& list, Id id) {
        const Links links = node(id).*Order;
        if (links.prev == kNone.value())
            list.first = links.next;
        else
            (node(links.prev).*Order).next = links.next;
        if (links.next == kNone.value())
            list.last = links.prev;
        else
            (node(links.next).*Order).prev = links.prev;
    }

    template <Links Node::* Order>
    void append(List& list, Id id) {
        node(id).*Order = {list.last, kNone};
        if (list.last == kNone.value())
            list.first = id;
        else
            (node(list.last).*Order).next = id;
        list.last = id;
    }

    void erase(Id id) {
        Node& entry = node(id);
        if (!index_.del_str(key_data(id), entry.key_len.value()))
            RUT_TRAP("missing LRU index entry");
        unlink<&Node::access>(access_, id);
        unlink<&Node::expiry>(expiry_, id);
        entry.access.next = free_;
        free_ = id;
    }
};

}  // namespace rut
