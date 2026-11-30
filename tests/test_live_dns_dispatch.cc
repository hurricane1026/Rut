#include "rut/runtime/connection.h"
#include "rut/runtime/event_loop.h"
#include "rut/runtime/live_dns.h"
#include "test.h"

using namespace rut;

struct FakeLiveDnsLoop : EventLoopCRTP<FakeLiveDnsLoop> {
    u32 shard_id = 0;
    const sockaddr_in* submitted = nullptr;

    bool submit_connect_impl(Connection&, const void* address, u32 length) {
        if (length != sizeof(sockaddr_in)) return false;
        submitted = static_cast<const sockaddr_in*>(address);
        return true;
    }
};

TEST(live_dns_dispatch, destinations_drain_independently) {
    LiveDnsDispatch dispatch;
    REQUIRE(dispatch.init(2));
    ShardWakeChannel wake0;
    ShardWakeChannel wake1;
    dispatch.attach(0, wake0);
    dispatch.attach(1, wake1);
    RouteConfig config{};
    const LiveDnsMessage message{&config, 3, 0x0100007fu, 100, 90};
    REQUIRE(dispatch.publish(message));
    LiveDnsMessage received{};
    REQUIRE(dispatch.consume(0, received));
    CHECK_EQ(received.address, message.address);
    CHECK(dispatch.has_incoming(1));
    REQUIRE(dispatch.consume(1, received));
    CHECK_EQ(received.address, message.address);
    CHECK(!dispatch.has_incoming(0));
    CHECK(!dispatch.has_incoming(1));
}

TEST(live_dns_dispatch, full_destination_has_no_partial_publish_and_retries) {
    LiveDnsDispatch dispatch;
    REQUIRE(dispatch.init(2));
    ShardWakeChannel wake0;
    ShardWakeChannel wake1;
    dispatch.attach(0, wake0);
    dispatch.attach(1, wake1);
    RouteConfig config{};
    LiveDnsMessage message{&config, 1, 0x0100007fu, 100, 90};
    for (u32 i = 0; i < RouteConfig::kMaxUpstreams; ++i) {
        message.address = static_cast<u32>(i + 1);
        REQUIRE(dispatch.publish(message));
        LiveDnsMessage received{};
        REQUIRE(dispatch.consume(0, received));
    }
    message.address = 0x0200007fu;
    CHECK(!dispatch.publish(message));
    CHECK(!dispatch.has_incoming(0));
    LiveDnsMessage received{};
    for (u32 i = 0; i < RouteConfig::kMaxUpstreams; ++i) REQUIRE(dispatch.consume(1, received));
    REQUIRE(dispatch.publish(message));
    REQUIRE(dispatch.consume(0, received));
    CHECK_EQ(received.address, message.address);
    REQUIRE(dispatch.consume(1, received));
    CHECK_EQ(received.address, message.address);
}

TEST(live_dns_snapshot, copied_endpoint_survives_refresh_and_expiry) {
    LiveDnsShardSlot slot{0x0100007fu, 1000, true};
    sockaddr_in pinned{};
    REQUIRE(slot.snapshot(10, pinned, 8080));
    slot.address = 0x0200007fu;
    slot.stale_until = 11;
    CHECK_EQ(pinned.sin_addr.s_addr, 0x0100007fu);
    CHECK(!slot.snapshot(12, pinned, 8080));
    CHECK_EQ(pinned.sin_addr.s_addr, 0x0100007fu);
}

TEST(live_dns_connection, pin_submit_uses_old_endpoint_after_refresh_and_expiry) {
    FakeLiveDnsLoop loop;
    LiveDnsDispatch dispatch;
    REQUIRE(dispatch.init(1));
    ShardWakeChannel wake;
    dispatch.attach(0, wake);
    loop.live_dns_dispatch = &dispatch;
    RouteConfig config{};
    config.upstream_count = 1;
    config.upstreams[0].addrs[0].sin_port = 8080;
    loop.live_dns_config = &config;
    loop.live_dns_slots[0] = {0x0100007fu, ~u64{0}, true};
    Connection connection{};
    connection.request_config = &config;
    connection.upstream_idx = 0;
    connection.upstream_backend_idx = 0;
    connection.protocol = ConnProtocol::Http11;
    REQUIRE(loop.pin_live_dns(connection, &config, 0));
    connection.set_live_dns_pinned(true);
    loop.live_dns_slots[0] = {0x0200007fu, 1, true};
    REQUIRE(loop.submit_connect(connection, nullptr, 0));
    CHECK_EQ(loop.submitted->sin_addr.s_addr, 0x0100007fu);
    CHECK_EQ(connection.upstream_us, 0u);
}

int main(int argc, char** argv) {
    return rut::test::run_all(argc, argv);
}
