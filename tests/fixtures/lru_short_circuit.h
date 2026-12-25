#pragma once

#include "rut/common/mapped_unique.h"
#include "rut/jit/handler_abi.h"
#include "rut/runtime/arena.h"
#include "rut/runtime/connection_base.h"
#include "rut/runtime/route_table.h"
#include "rut/runtime/slice_pool.h"
#include "test.h"

namespace rut::test::lru_short_circuit {
inline constexpr char kSource[] = R"rut(
let c = LRU<str, str>(capacity: 2, ttl: 1h)
route GET "/a" { c.set("a", "A") return 201 }
route GET "/b" { c.set("b", "B") return 201 }
route GET "/branch" { if req.path == "/never" && c.get("a") != nil { return 500 } else { return 204 } }
route GET "/c" { c.set("c", "C") return 201 }
route GET "/getA" { if let v = c.get("a") { return 200 } else { return 404 } }
route GET "/getB" { if let v = c.get("b") { return 200 } else { return 404 } }
)rut";

inline void check(TestCase* _tc, const RouteConfig& config) {
    REQUIRE_EQ(config.route_count, 6u);
    auto conn = make_mapped<ConnectionBase>();
    REQUIRE(conn);
    conn->request_config.set_borrowed(&config);
    SlicePool pool;
    REQUIRE(pool.init(8, 0, 0, 2));
    SliceArena arena;
    REQUIRE(arena.init(&pool));
    const char request[] = "GET /branch HTTP/1.1\r\nHost: test\r\n\r\n";
    const auto invoke = [&](const RouteEntry& route) {
        jit::HandlerCtx context{};
        return jit::HandlerResult::unpack(route.fn(conn.get(),
                                                   &context,
                                                   reinterpret_cast<const u8*>(request),
                                                   sizeof(request) - 1,
                                                   &arena))
            .status_code;
    };
    CHECK_EQ(invoke(config.routes[0]), 201u);
    CHECK_EQ(invoke(config.routes[1]), 201u);
    CHECK_EQ(invoke(config.routes[2]), 204u);
    CHECK_EQ(invoke(config.routes[3]), 201u);
    CHECK_EQ(invoke(config.routes[4]), 404u);
    CHECK_EQ(invoke(config.routes[5]), 200u);
    arena.destroy();
    pool.destroy();
}
}  // namespace rut::test::lru_short_circuit
