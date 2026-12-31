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

    using GroupCount = range_int<0, __int128_t{kMaxEndpointGroups} + 1>;
    using EndpointCount = range_int<0, __int128_t{kMaxEndpoints} + 1>;

    range_int<0, __int128_t{UINT32_MAX} + 1> checked_uid{};
    if (!checked_uid.try_set(upstream_id)) {
        return core::Unexpected(EndpointLoadError::InvalidGroupOrder);
    }

    EndpointCount new_ep_count{};
    if (!new_ep_count.try_set(count)) {
        return core::Unexpected(EndpointLoadError::CapacityExceeded);
    }
    if (new_ep_count.value() > 0 && endpoints == nullptr) {
        return core::Unexpected(EndpointLoadError::InvalidEndpoint);
    }

    for (EndpointCount i; i < new_ep_count; ++i) {
        if (!endpoint_addr_valid(endpoints[i.index()])) {
            return core::Unexpected(EndpointLoadError::InvalidEndpoint);
        }
    }

    u64 next_gen = 0;
    if (add_overflow(store_.current_generation(), u64{1}, &next_gen) || next_gen == 0u) {
        return core::Unexpected(EndpointLoadError::InvalidGeneration);
    }

    const EndpointTableSnapshot* prev = store_.acquire();
    GroupCount prev_groups{};
    EndpointCount prev_endpoints{};
    if (prev != nullptr && (!prev_groups.try_set(prev->group_count) ||
                            !prev_endpoints.try_set(prev->endpoint_count))) {
        return core::Unexpected(EndpointLoadError::CapacityExceeded);
    }

    using MappedSize = decltype(EndpointTableSnapshot::groups.size());
    bool found_existing = false;
    EndpointCount total_endpoints = new_ep_count;
    if (prev != nullptr) {
        for (GroupCount i; i < prev_groups; ++i) {
            const EndpointGroupSlice& g = prev->groups[i.to<MappedSize>()];
            if (g.upstream_id == checked_uid.value()) {
                found_existing = true;
                continue;
            }
            EndpointCount group_count{};
            if (!group_count.try_set(g.count) ||
                !total_endpoints.try_set_at_most(total_endpoints + group_count,
                                                 range_constant<kMaxEndpoints>())) {
                return core::Unexpected(EndpointLoadError::CapacityExceeded);
            }
        }
    }

    GroupCount total_groups = prev_groups;
    if (!found_existing && !total_groups.try_set_at_most(total_groups + range_constant<1>(),
                                                         range_constant<kMaxEndpointGroups>())) {
        return core::Unexpected(EndpointLoadError::CapacityExceeded);
    }

    auto next = make_mapped<EndpointTableSnapshot>();
    if (!next) return core::Unexpected(EndpointLoadError::AllocationFailed);
    next->generation = next_gen;
    next->group_count = total_groups.value();
    next->endpoint_count = total_endpoints.value();

    if (total_groups.value() > 0 && !next->groups.init(total_groups.to<MappedSize>())) {
        return core::Unexpected(EndpointLoadError::AllocationFailed);
    }
    if (total_endpoints.value() > 0 && !next->endpoints.init(total_endpoints.to<MappedSize>())) {
        return core::Unexpected(EndpointLoadError::AllocationFailed);
    }

    GroupCount out_group{};
    EndpointCount out_ep{};
    bool inserted = false;

    auto emit_updated_group = [&]() -> bool {
        if (out_group >= total_groups) return false;
        next->groups[out_group.to<MappedSize>()] =
            EndpointGroupSlice{checked_uid.value(), out_ep.value(), new_ep_count.value()};
        for (EndpointCount k; k < new_ep_count; ++k) {
            if (out_ep >= total_endpoints) return false;
            next->endpoints[out_ep.to<MappedSize>()] = endpoints[k.index()];
            if (!out_ep.try_set_at_most(out_ep + range_constant<1>(), total_endpoints)) {
                return false;
            }
        }
        if (!out_group.try_set_at_most(out_group + range_constant<1>(), total_groups)) {
            return false;
        }
        inserted = true;
        return true;
    };

    if (prev != nullptr) {
        for (GroupCount i; i < prev_groups; ++i) {
            const EndpointGroupSlice& g = prev->groups[i.to<MappedSize>()];
            if (!inserted && g.upstream_id >= checked_uid.value()) {
                if (!emit_updated_group()) {
                    return core::Unexpected(EndpointLoadError::InvalidGroupRange);
                }
                if (g.upstream_id == checked_uid.value()) continue;
            }
            EndpointCount src_offset{};
            EndpointCount src_count{};
            if (out_group >= total_groups || !src_offset.try_set(g.offset) ||
                !src_count.try_set(g.count)) {
                return core::Unexpected(EndpointLoadError::InvalidGroupRange);
            }
            next->groups[out_group.to<MappedSize>()] =
                EndpointGroupSlice{g.upstream_id, out_ep.value(), src_count.value()};
            for (EndpointCount k; k < src_count; ++k) {
                EndpointCount src_idx{};
                if (!src_idx.try_set_at_most(src_offset + k, prev_endpoints) ||
                    src_idx >= prev_endpoints || out_ep >= total_endpoints) {
                    return core::Unexpected(EndpointLoadError::InvalidGroupRange);
                }
                next->endpoints[out_ep.to<MappedSize>()] =
                    prev->endpoints[src_idx.to<MappedSize>()];
                if (!out_ep.try_set_at_most(out_ep + range_constant<1>(), total_endpoints)) {
                    return core::Unexpected(EndpointLoadError::InvalidGroupRange);
                }
            }
            if (!out_group.try_set_at_most(out_group + range_constant<1>(), total_groups)) {
                return core::Unexpected(EndpointLoadError::InvalidGroupRange);
            }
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
