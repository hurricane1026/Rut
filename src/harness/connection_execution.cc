#include "rut/harness/connection_execution.h"

#include "safecpp/checked_index_range.h"

#include <unistd.h>

namespace rut::harness {
namespace {

void close_owned_descriptors(Connection& connection) {
    const i32 descriptors[] = {connection.fd, connection.upstream_fd, connection.idle_return_fd};
    for (const auto i : ::safecpp::checked_index_range<3>::constant<3>()) {
        if (descriptors[i.index()] < 0) continue;
        bool duplicate = false;
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> j; j < i.to<unsigned>(); ++j) {
            if (descriptors[j.index()] == descriptors[i.index()]) duplicate = true;
        }
        if (!duplicate) ::close(descriptors[i.index()]);
    }
}

}  // namespace

ConnectionExecution::ConnectionExecution() {
    json_pool_ready = json_pool.init(64).has_value();
    connection.json_arena.backend.pool = &json_pool;
    // The aggregate member is zero-initialized, including its descriptors.
    // Establish the descriptor sentinel before using the ownership-aware reset.
    connection.fd = -1;
    connection.upstream_fd = -1;
    connection.idle_return_fd = -1;
    reset();
}

ConnectionExecution::~ConnectionExecution() {
    destroy();
    json_pool.destroy();
}

void ConnectionExecution::reset(u32 peer_addr, u16 peer_port, u32 shard_id) {
    close_owned_descriptors(connection);
    connection.reset();
    connection.json_arena.backend.pool = &json_pool;
    connection.send_buf.bind(send_storage, sizeof(send_storage));
    connection.peer_addr = peer_addr;
    connection.peer_port = peer_port;
    connection.shard_id = bounded_remainder<256>(shard_id).to<u8>();
}

u64 ConnectionExecution::invariant_violations() const {
    u64 violations = 0;
    if (connection.on_recv != nullptr || connection.on_send != nullptr ||
        connection.on_upstream_recv != nullptr || connection.on_upstream_send != nullptr)
        violations |= invariant_bit(ConnectionInvariant::CallbackSlotsClear);
    if (connection.pending_handler_fn != nullptr || connection.handler_ctx != nullptr)
        violations |= invariant_bit(ConnectionInvariant::NoPendingHandler);
    if (connection.pending_ops != 0)
        violations |= invariant_bit(ConnectionInvariant::NoPendingOperations);
    if (connection.yield_armed || connection.yield_timeout_armed)
        violations |= invariant_bit(ConnectionInvariant::NoArmedYield);
    if (connection.upstream_fd != -1)
        violations |= invariant_bit(ConnectionInvariant::NoUpstreamDescriptor);
    return violations;
}

void ConnectionExecution::destroy() {
    close_owned_descriptors(connection);
    connection.reset();
}

const char* connection_invariant_name(ConnectionInvariant invariant) {
    switch (invariant) {
        case ConnectionInvariant::CallbackSlotsClear:
            return "callback-slots-clear";
        case ConnectionInvariant::NoPendingHandler:
            return "no-pending-handler";
        case ConnectionInvariant::NoPendingOperations:
            return "no-pending-operations";
        case ConnectionInvariant::NoArmedYield:
            return "no-armed-yield";
        case ConnectionInvariant::NoUpstreamDescriptor:
            return "no-upstream-descriptor";
    }
    return "unknown";
}

}  // namespace rut::harness
