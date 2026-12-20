#pragma once

#include "rut/runtime/connection_base.h"

namespace rut::test {
// A single, non-recycled slot for direct native/JIT handler tests.
struct PasswordLoop {
    ConnectionBase connection{};

    [[nodiscard]] ConnHandle conn_handle_of(const ConnectionBase& conn) const {
        return &conn == &connection ? ConnHandle{connection.id, 1} : ConnHandle::invalid();
    }
    [[nodiscard]] ConnectionBase* resolve_conn(ConnHandle handle) {
        return handle == conn_handle_of(connection) ? &connection : nullptr;
    }
};
}  // namespace rut::test
