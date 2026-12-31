#pragma once

#include "core/expected.h"
#include "rut/common/types.h"
#include "rut/runtime/endpoint_table.h"

namespace rut {

// Single-publisher runtime bridge for updating dynamic upstream endpoints
// without recompiling .rut programs.
//
// Supports both:
//   - Notify path: apply_snapshot_bytes() / apply_snapshot_file() for full
//     RUTE v1 binary snapshots pushed by a control plane or admin route.
//   - Pull path: apply_group_endpoints() for updating a single upstream_id
//     from a DNS resolver, EndpointSlice puller, or Rut client while keeping
//     all other upstream groups intact.
//
// Readers on every worker shard acquire the active snapshot lock-free via
// store().acquire().
class DynamicEndpointUpdater {
public:
    DynamicEndpointUpdater() = default;
    DynamicEndpointUpdater(const DynamicEndpointUpdater&) = delete;
    [[nodiscard]] DynamicEndpointUpdater& operator=(const DynamicEndpointUpdater&) = delete;
    DynamicEndpointUpdater(DynamicEndpointUpdater&&) = delete;
    [[nodiscard]] DynamicEndpointUpdater& operator=(DynamicEndpointUpdater&&) = delete;
    ~DynamicEndpointUpdater() = default;

    [[nodiscard]] const EndpointTableStore& store() const noexcept { return store_; }
    [[nodiscard]] u64 current_generation() const noexcept { return store_.current_generation(); }
    [[nodiscard]] bool has_retired() const noexcept { return store_.has_retired(); }

    void reclaim_retired() noexcept { store_.reclaim_retired(); }

    // Decodes a validated RUTE v1 binary snapshot and publishes it atomically.
    // Fails closed if the snapshot is invalid, its generation is not strictly
    // greater than current_generation(), or a prior retired snapshot is still
    // awaiting reclamation.
    [[nodiscard]] core::Expected<u64, EndpointLoadError> apply_snapshot_bytes(const u8* data,
                                                                              u64 len) noexcept;

    // Loads and publishes a validated RUTE v1 binary snapshot from a regular file.
    [[nodiscard]] core::Expected<u64, EndpointLoadError> apply_snapshot_file(
        const char* path) noexcept;

    // Replaces (or inserts) the endpoint list for a single upstream_id while
    // preserving all other groups from the current active snapshot, increments
    // generation monotonically, and publishes atomically.
    // Passing count == 0 publishes an explicit empty group (which fails closed
    // to 503 on forward).
    [[nodiscard]] core::Expected<u64, EndpointLoadError> apply_group_endpoints(
        i64 upstream_id, const EndpointAddr* endpoints, i64 count) noexcept;

private:
    EndpointTableStore store_{};
};

}  // namespace rut
