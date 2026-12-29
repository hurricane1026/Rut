#include "rut/runtime/connection.h"
#include "rut/runtime/event_loop.h"
#include "rut/runtime/live_dns.h"
#include "safecpp/checked_index_range.h"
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
    LiveDnsMessage message{LiveDnsConfigToken::from_config(&config), 3};
    const u32 ips[] = {0x0100007fu};
    REQUIRE(message.snapshot.set(ips, 1, 100));
    REQUIRE(dispatch.publish(message));
    LiveDnsMessage received{};
    REQUIRE(dispatch.consume(0, received));
    CHECK_EQ(received.snapshot.addresses[0], message.snapshot.addresses[0]);
    CHECK(dispatch.has_incoming(1));
    REQUIRE(dispatch.consume(1, received));
    CHECK_EQ(received.snapshot.addresses[0], message.snapshot.addresses[0]);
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
    LiveDnsMessage message{LiveDnsConfigToken::from_config(&config), 1};
    message.snapshot.count = 1;
    for (::safecpp::range_int<0, __int128_t{RouteConfig::kMaxUpstreams} + 1> i;
         i < RouteConfig::kMaxUpstreams;
         ++i) {
        message.snapshot.addresses[0] = test::checked_test_sum(i.to<unsigned>(), 1);
        REQUIRE(dispatch.publish(message));
        LiveDnsMessage received{};
        REQUIRE(dispatch.consume(0, received));
    }
    message.snapshot.addresses[0] = 0x0200007fu;
    CHECK(!dispatch.publish(message));
    CHECK(!dispatch.has_incoming(0));
    LiveDnsMessage received{};
    for (::safecpp::range_int<0, __int128_t{RouteConfig::kMaxUpstreams} + 1> i;
         i < RouteConfig::kMaxUpstreams;
         ++i)
        REQUIRE(dispatch.consume(1, received));
    REQUIRE(dispatch.publish(message));
    REQUIRE(dispatch.consume(0, received));
    CHECK_EQ(received.snapshot.addresses[0], message.snapshot.addresses[0]);
    REQUIRE(dispatch.consume(1, received));
    CHECK_EQ(received.snapshot.addresses[0], message.snapshot.addresses[0]);
}

TEST(live_dns_dispatch, last_shard_and_unattached_publish_are_fail_closed) {
    LiveDnsDispatch dispatch;
    REQUIRE(dispatch.init(kMaxShards));
    ShardWakeChannel wakes[kMaxShards];
    for (::safecpp::range_int<0, __int128_t{kMaxShards} + 1> shard; shard < kMaxShards; ++shard)
        dispatch.attach(shard.value(), wakes[shard.index()]);
    dispatch.attach(kMaxShards, wakes[0]);
    CHECK_FALSE(dispatch.has_incoming(kMaxShards));

    RouteConfig config{};
    LiveDnsMessage message{LiveDnsConfigToken::from_config(&config), 1};
    const decltype(in_addr::s_addr) ip = 0x0100007fu;
    REQUIRE(message.snapshot.set(&ip, 1, 100));
    REQUIRE(dispatch.publish(message));
    LiveDnsMessage received{};
    REQUIRE(dispatch.consume(kMaxShards - 1, received));
    CHECK_EQ(received.snapshot.addresses[0], ip);
    CHECK_FALSE(dispatch.consume(kMaxShards, received));

    LiveDnsDispatch unattached;
    REQUIRE(unattached.init(1));
    CHECK_FALSE(unattached.publish(message));
    ShardWakeChannel wake;
    unattached.attach(0, wake);
    REQUIRE(unattached.publish(message));
    CHECK(unattached.has_incoming(0));
}

TEST(live_dns_snapshot, canonical_and_owned) {
    LiveDnsSnapshot snapshot{};
    const u32 ips[] = {htonl(0x7f000002), htonl(0x7f000001)};
    REQUIRE(snapshot.set(ips, 2, 1000));
    CHECK_EQ(snapshot.addresses[0], ips[1]);
    CHECK_EQ(snapshot.addresses[1], ips[0]);
    LiveDnsSnapshot copy = snapshot;
    REQUIRE(snapshot.set(ips, 1, 10));
    CHECK_EQ(copy.count, 2u);
    CHECK_EQ(copy.addresses[0], ips[1]);
    const u32 duplicate[] = {ips[0], ips[0]};
    CHECK(!snapshot.set(duplicate, 2, 10));
}

TEST(live_dns_connection, selection_and_pin_survive_refresh) {
    FakeLiveDnsLoop loop;
    LiveDnsDispatch dispatch;
    REQUIRE(dispatch.init(1));
    ShardWakeChannel wake;
    dispatch.attach(0, wake);
    loop.live_dns_dispatch = &dispatch;
    RouteConfig config{};
    config.upstream_count = 1;
    config.upstreams[0].addrs[0].sin_port = htons(8080);
    loop.live_dns_config = PinnedConfigSlot::borrowed(&config);
    auto& slot = loop.live_dns_slots[0];
    slot.enabled = true;
    const u32 ips[] = {htonl(0x7f000002), htonl(0x7f000001)};
    REQUIRE(slot.snapshot.set(ips, 2, ~u64{0}));
    Connection connection{};
    connection.request_config.set_borrowed(&config);
    connection.upstream_idx = 0;
    connection.upstream_backend_idx = 0;
    connection.protocol = ConnProtocol::Http11;
    connection.forward_load_balance.policy = LoadBalancePolicy::RoundRobin;
    connection.forward_load_balance.site = 1;
    REQUIRE(loop.pin_live_dns(connection, &config, 0));
    CHECK_EQ(connection.live_dns_address.sin_addr.s_addr, ips[1]);
    REQUIRE(loop.pin_live_dns(connection, &config, 0));
    CHECK_EQ(connection.live_dns_address.sin_addr.s_addr, ips[0]);
    connection.set_live_dns_pinned(true);
    REQUIRE(slot.snapshot.set(ips + 1, 1, 1));
    REQUIRE(loop.submit_connect(connection, nullptr, 0));
    CHECK_EQ(loop.submitted->sin_addr.s_addr, ips[0]);
    CHECK(!loop.pin_live_dns(connection, &config, 0));
    REQUIRE(slot.snapshot.set(ips, 2, ~u64{0}));
    connection.forward_load_balance.site = 0;
    CHECK(!loop.pin_live_dns(connection, &config, 0));
    connection.forward_load_balance.site = kMaxForwardSites + 1;
    CHECK(!loop.pin_live_dns(connection, &config, 0));
    connection.forward_load_balance.site = kMaxForwardSites;
    REQUIRE(loop.pin_live_dns(connection, &config, 0));
    connection.forward_load_balance.policy = LoadBalancePolicy::LeastRequests;
    CHECK(!loop.pin_live_dns(connection, &config, 0));
    REQUIRE(slot.snapshot.set(ips, 1, ~u64{0}));
    REQUIRE(loop.pin_live_dns(connection, &config, 0));
}

TEST(live_dns_snapshot, eight_address_boundary) {
    LiveDnsSnapshot snapshot{};
    u32 ips[9]{};
    for (const auto i : ::safecpp::checked_index_range<9>::constant<9>())
        ips[i.index()] = htonl(test::checked_test_sum(i.to_u64(), 0x7f000001));
    REQUIRE(snapshot.set(ips, 8, 42));
    CHECK_EQ(snapshot.count, 8u);
    CHECK(!snapshot.set(ips, 9, 99));
    CHECK(!snapshot.set(ips, 0, 99));
    const decltype(in_addr::s_addr) duplicate[] = {ips[0], ips[0]};
    CHECK(!snapshot.set(duplicate, 2, 99));
    ips[0] = 0;
    CHECK(!snapshot.set(ips, 1, 99));
    CHECK_EQ(snapshot.count, 8u);
    CHECK_EQ(snapshot.stale_until, 42u);
    FakeLiveDnsLoop loop;
    LiveDnsDispatch dispatch;
    REQUIRE(dispatch.init(1));
    loop.live_dns_dispatch = &dispatch;
    RouteConfig config{};
    config.upstreams[0].addrs[0].sin_port = htons(8080);
    loop.live_dns_config = PinnedConfigSlot::borrowed(&config);
    loop.live_dns_slots[0].enabled = true;
    snapshot.stale_until = ~u64{0};
    loop.live_dns_slots[0].snapshot = snapshot;
    Connection connection{};
    connection.forward_load_balance.policy = LoadBalancePolicy::RoundRobin;
    connection.forward_load_balance.site = 1;
    for (const auto i : ::safecpp::checked_index_range<8>::constant<8>()) {
        REQUIRE(loop.pin_live_dns(connection, &config, 0));
        CHECK_EQ(connection.live_dns_address.sin_addr.s_addr, snapshot.addresses[i.index()]);
    }
}

TEST(live_dns_connection, hash_matches_static_selector) {
    FakeLiveDnsLoop loop;
    LiveDnsDispatch dispatch;
    REQUIRE(dispatch.init(1));
    loop.live_dns_dispatch = &dispatch;
    RouteConfig config{};
    config.upstream_count = 1;
    config.upstreams[0].addrs[0].sin_port = htons(8181);
    loop.live_dns_config = PinnedConfigSlot::borrowed(&config);
    auto& slot = loop.live_dns_slots[0];
    slot.enabled = true;
    const u32 ips[] = {htonl(0x7f000003), htonl(0x7f000001), htonl(0x7f000002)};
    REQUIRE(slot.snapshot.set(ips, 3, ~u64{0}));
    sockaddr_in addresses[3]{};
    const u16 weights[] = {1, 1, 1};
    for (const auto i : ::safecpp::checked_index_range<3>::constant<3>()) {
        addresses[i.index()].sin_family = AF_INET;
        addresses[i.index()].sin_port = htons(8181);
        addresses[i.index()].sin_addr.s_addr = slot.snapshot.addresses[i.index()];
    }
    Connection connection{};
    connection.forward_load_balance.policy = LoadBalancePolicy::ConsistentHash;
    connection.forward_load_balance.site = 1;
    connection.forward_load_balance.hash_status = 1;
    for (const auto i : ::safecpp::checked_index_range<16>::constant<16>()) {
        connection.forward_load_balance.hash_digest[0] =
            ::safecpp::bounded_remainder<256>(i.to_u64()).to<u8>();
        const auto expected = select_consistent_hash(
            connection.forward_load_balance, addresses, weights, 3, BackendMask{7});
        REQUIRE(expected >= 0 && expected < 3);
        REQUIRE(loop.pin_live_dns(connection, &config, 0));
        CHECK_EQ(connection.live_dns_address.sin_addr.s_addr, addresses[expected].sin_addr.s_addr);
        CHECK_EQ(connection.live_dns_address.sin_port, htons(8181));
    }
    connection.forward_load_balance.hash_status = 400;
    CHECK(!loop.pin_live_dns(connection, &config, 0));
}

int main(int argc, char** argv) {
    return rut::test::run_all(argc, argv);
}
