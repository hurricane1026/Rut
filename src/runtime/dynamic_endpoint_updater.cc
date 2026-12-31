#include "rut/runtime/dynamic_endpoint_updater.h"

#include "rut/common/checked_arithmetic.h"
#include "rut/common/range_int.h"

namespace rut {

namespace {

[[nodiscard]] bool endpoint_addr_valid(const EndpointAddr& ep) noexcept {
    if (ep.port == 0 || ep.weight == 0) return false;
    if ((ModularBits<u8>{ep.flags} & ~ModularBits<u8>{kValidEndpointFlagsMask}).bits() != 0)
        return false;
    if (ep.family == EndpointFamily::IPv4) {
        for (range_int<4, 17> i{range_constant<4>()}; i.value() < 16; ++i) {
            if (ep.addr[i.index()] != 0) return false;
        }
        return true;
    }
    return ep.family == EndpointFamily::IPv6;
}

}  // namespace

core::Expected<u64, EndpointLoadError> DynamicEndpointUpdater::apply_snapshot_bytes(
    const u8* data, u64 len) noexcept {
    if (store_.has_retired()) return core::Unexpected(EndpointLoadError::InvalidGeneration);
    auto loaded = load_endpoint_snapshot_from_bytes(data, len);
    if (!loaded.has_value()) return core::Unexpected(loaded.error());
    const u64 gen = loaded.value()->generation;
    if (!store_.publish(loaded.value().take())) {
        return core::Unexpected(EndpointLoadError::InvalidGeneration);
    }
    return gen;
}

core::Expected<u64, EndpointLoadError> DynamicEndpointUpdater::apply_snapshot_file(
    const char* path) noexcept {
    if (store_.has_retired()) return core::Unexpected(EndpointLoadError::InvalidGeneration);
    auto loaded = load_endpoint_snapshot_from_file(path);
    if (!loaded.has_value()) return core::Unexpected(loaded.error());
    const u64 gen = loaded.value()->generation;
    if (!store_.publish(loaded.value().take())) {
        return core::Unexpected(EndpointLoadError::InvalidGeneration);
    }
    return gen;
}

core::Expected<u64, EndpointLoadError> DynamicEndpointUpdater::apply_group_endpoints(
    i64 upstream_id, const EndpointAddr* endpoints, i64 count) noexcept {
    if (store_.has_retired()) return core::Unexpected(EndpointLoadError::InvalidGeneration);

    range_int<0, __int128_t{UINT32_MAX} + 1> checked_uid{};
    if (!checked_uid.try_set(upstream_id)) {
        return core::Unexpected(EndpointLoadError::InvalidGroupOrder);
    }

    range_int<0, __int128_t{kMaxEndpoints} + 1> new_ep_count{};
    if (!new_ep_count.try_set(count)) {
        return core::Unexpected(EndpointLoadError::CapacityExceeded);
    }
    if (new_ep_count.value() > 0 && endpoints == nullptr) {
        return core::Unexpected(EndpointLoadError::InvalidEndpoint);
    }

    for (range_int<0, __int128_t{kMaxEndpoints} + 1> i; i < new_ep_count; ++i) {
        if (!endpoint_addr_valid(endpoints[i.index()])) {
            return core::Unexpected(EndpointLoadError::InvalidEndpoint);
        }
    }

    u64 next_gen = 0;
    if (add_overflow(store_.current_generation(), u64{1}, &next_gen) || next_gen == 0u) {
        return core::Unexpected(EndpointLoadError::InvalidGeneration);
    }

    const EndpointTableSnapshot* prev = store_.acquire();
    range_int<0, __int128_t{kMaxEndpointGroups} + 1> prev_groups{};
    if (prev != nullptr && !prev_groups.try_set(prev->group_count)) {
        return core::Unexpected(EndpointLoadError::CapacityExceeded);
    }

    using MappedSize = decltype(EndpointTableSnapshot::groups.size());
    bool found_existing = false;
    i64 total_endpoints = new_ep_count.value();
    if (prev != nullptr) {
        for (range_int<0, __int128_t{kMaxEndpointGroups} + 1> i; i < prev_groups; ++i) {
            const EndpointGroupSlice& g = prev->groups[i.to<MappedSize>()];
            if (g.upstream_id == checked_uid.value()) {
                found_existing = true;
                continue;
            }
            i64 next_total = 0;
            if (!try_sum(total_endpoints, g.count, &next_total)) {
                return core::Unexpected(EndpointLoadError::CapacityExceeded);
            }
            total_endpoints = next_total;
        }
    }

    constexpr i64 kOne = 1;
    i64 total_groups = prev_groups.value();
    if (!found_existing) {
        i64 next_groups = 0;
        if (!try_sum(total_groups, kOne, &next_groups)) {
            return core::Unexpected(EndpointLoadError::CapacityExceeded);
        }
        total_groups = next_groups;
    }

    range_int<0, __int128_t{kMaxEndpointGroups} + 1> checked_groups{};
    range_int<0, __int128_t{kMaxEndpoints} + 1> checked_endpoints{};
    if (!checked_groups.try_set(total_groups) || !checked_endpoints.try_set(total_endpoints)) {
        return core::Unexpected(EndpointLoadError::CapacityExceeded);
    }

    auto next = make_mapped<EndpointTableSnapshot>();
    if (!next) return core::Unexpected(EndpointLoadError::AllocationFailed);
    next->generation = next_gen;
    next->group_count = checked_groups.value();
    next->endpoint_count = checked_endpoints.value();

    if (checked_groups.value() > 0 && !next->groups.init(checked_groups.to<MappedSize>())) {
        return core::Unexpected(EndpointLoadError::AllocationFailed);
    }
    if (checked_endpoints.value() > 0 &&
        !next->endpoints.init(checked_endpoints.to<MappedSize>())) {
        return core::Unexpected(EndpointLoadError::AllocationFailed);
    }

    i64 out_group = 0;
    i64 out_ep = 0;
    bool inserted = false;

    auto emit_updated_group = [&]() -> bool {
        range_int<0, __int128_t{kMaxEndpointGroups} + 1> g_idx{};
        if (!g_idx.try_set(out_group) || g_idx.value() >= checked_groups.value()) return false;
        next->groups[g_idx.to<MappedSize>()] =
            EndpointGroupSlice{checked_uid.value(), out_ep, new_ep_count.value()};
        for (range_int<0, __int128_t{kMaxEndpoints} + 1> k; k < new_ep_count; ++k) {
            range_int<0, __int128_t{kMaxEndpoints} + 1> dst_idx{};
            if (!dst_idx.try_set(out_ep) || dst_idx.value() >= checked_endpoints.value()) {
                return false;
            }
            next->endpoints[dst_idx.to<MappedSize>()] = endpoints[k.index()];
            i64 next_ep = 0;
            if (!try_sum(out_ep, kOne, &next_ep)) return false;
            out_ep = next_ep;
        }
        i64 next_g = 0;
        if (!try_sum(out_group, kOne, &next_g)) return false;
        out_group = next_g;
        inserted = true;
        return true;
    };

    if (prev != nullptr) {
        for (range_int<0, __int128_t{kMaxEndpointGroups} + 1> i; i < prev_groups; ++i) {
            const EndpointGroupSlice& g = prev->groups[i.to<MappedSize>()];
            if (!inserted && g.upstream_id >= checked_uid.value()) {
                if (!emit_updated_group()) {
                    return core::Unexpected(EndpointLoadError::InvalidGroupRange);
                }
                if (g.upstream_id == checked_uid.value()) continue;
            }
            range_int<0, __int128_t{kMaxEndpointGroups} + 1> g_idx{};
            range_int<0, __int128_t{kMaxEndpoints} + 1> src_count{};
            if (!g_idx.try_set(out_group) || g_idx.value() >= checked_groups.value() ||
                !src_count.try_set(g.count)) {
                return core::Unexpected(EndpointLoadError::InvalidGroupRange);
            }
            next->groups[g_idx.to<MappedSize>()] =
                EndpointGroupSlice{g.upstream_id, out_ep, g.count};
            for (range_int<0, __int128_t{kMaxEndpoints} + 1> k; k < src_count; ++k) {
                i64 src_pos = 0;
                range_int<0, __int128_t{kMaxEndpoints} + 1> src_idx{};
                range_int<0, __int128_t{kMaxEndpoints} + 1> dst_idx{};
                if (!try_sum(g.offset, k.value(), &src_pos) || !src_idx.try_set(src_pos) ||
                    src_idx.value() >= prev->endpoint_count || !dst_idx.try_set(out_ep) ||
                    dst_idx.value() >= checked_endpoints.value()) {
                    return core::Unexpected(EndpointLoadError::InvalidGroupRange);
                }
                next->endpoints[dst_idx.to<MappedSize>()] =
                    prev->endpoints[src_idx.to<MappedSize>()];
                i64 next_ep = 0;
                if (!try_sum(out_ep, kOne, &next_ep)) {
                    return core::Unexpected(EndpointLoadError::InvalidGroupRange);
                }
                out_ep = next_ep;
            }
            i64 next_g = 0;
            if (!try_sum(out_group, kOne, &next_g)) {
                return core::Unexpected(EndpointLoadError::InvalidGroupRange);
            }
            out_group = next_g;
        }
    }

    if (!inserted) {
        if (!emit_updated_group()) {
            return core::Unexpected(EndpointLoadError::InvalidGroupRange);
        }
    }

    if (!store_.publish(next.take())) {
        return core::Unexpected(EndpointLoadError::InvalidGeneration);
    }
    return next_gen;
}

}  // namespace rut
