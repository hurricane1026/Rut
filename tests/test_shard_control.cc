// Per-shard independent control system tests.
#include "es256_fixture.h"
#include "rs256_fixture.h"
#include "rut/common/checked_index_range.h"
#include "rut/runtime/config_reload_batch.h"
#include "rut/runtime/consumer_file.h"
#include "rut/runtime/consumer_registry.h"
#include "rut/runtime/mapped_array.h"
#include "rut/runtime/route_table.h"
#include "safecpp/checked_index_range.h"
#ifdef __linux__
#include "rut/runtime/iouring_event_loop.h"
#endif
#include "format_precision.h"
#include "rut/runtime/shard.h"
#include "rut/runtime/shard_control.h"
#include "rut/runtime/socket.h"
#include "test.h"
#include "test_helpers.h"

#include <stdlib.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>

using namespace rut;

// ============================================================
// Fixtures
// ============================================================

// RealLoop: mapped storage with explicit socket and loop shutdown.
struct RealLoopF {
    MappedUnique<RealLoop> loop;
    i32 lfd = -1;
    bool ok = false;

    void SetUp() {
        auto lfd_result = create_listen_socket(0);
        if (!lfd_result.has_value()) return;
        lfd = lfd_result.value();
        loop = make_mapped<RealLoop>();
        if (!loop) return;
        ok = loop->init(0, lfd).has_value();
    }
    void TearDown() {
        if (loop) {
            loop->shutdown();
            loop.reset();
        }
        if (lfd >= 0) close(lfd);
    }
};

// SmallLoop + ShardEpoch: for epoch-tracking tests through request cycles.
struct EpochLoopF {
    SmallLoop loop;
    ShardEpoch ep{};

    void SetUp() {
        loop.setup();
        ep.epoch = 0;
        loop.epoch = &ep;
    }
    void TearDown() {}

    bool dispatch_complete_request(Connection& conn) {
        static constexpr char kRequest[] = "GET / HTTP/1.1\r\nHost: x\r\n\r\n";
        if (conn.recv_buf.write(reinterpret_cast<const u8*>(kRequest), sizeof(kRequest) - 1u) !=
            sizeof(kRequest) - 1u)
            return false;
        loop.dispatch(make_ev(conn.id, IoEventType::Recv, static_cast<i32>(sizeof(kRequest) - 1u)));
        return true;
    }
};

// Shard<RealLoop> with listen socket (non-spawned only).
struct ShardF {
    Shard<RealLoop> shard;
    i32 lfd = -1;
    bool ok = false;

    void SetUp() {
        auto lfd_result = create_listen_socket(0);
        if (!lfd_result.has_value()) return;
        lfd = lfd_result.value();
        ok = shard.init(0, lfd).has_value();
    }
    void TearDown() {
        if (ok) shard.shutdown();
        if (lfd >= 0) close(lfd);
    }
};

// === ShardControlBlock tests ===

TEST(shard_control, control_block_init_zero) {
    ShardControlBlock cb{};
    CHECK(cb.pending_config == nullptr);
    CHECK(cb.pending_jit == nullptr);
    CHECK(cb.pending_password_gateway == nullptr);
}

TEST_F(ShardF, password_gateway_starts_lazily_on_reload_and_survives_join) {
    REQUIRE(self.ok);
    RouteConfig cfg{};
    cfg.route_count = 1;
    cfg.routes[0].action = RouteAction::JitHandler;
    cfg.routes[0].needs_password_gateway = 1;
    REQUIRE(self.shard.spawn().has_value());
    CHECK_FALSE(self.shard.password_gateway_started);
    REQUIRE(self.shard.reload_config_unchecked(&cfg));
    self.shard.stop();
    self.shard.join();
    CHECK(self.shard.password_gateway_started);
    CHECK(self.shard.loop->password_gateway == &self.shard.automatic_password_gateway);
    CHECK(self.shard.active_config.config_ptr() == &cfg);
    CHECK(self.shard.control.pending_password_gateway == nullptr);
    REQUIRE(self.shard.spawn().has_value());
    self.shard.stop();
    self.shard.join();
    CHECK(self.shard.password_gateway_started);
    self.shard.shutdown();
    self.ok = false;
    CHECK_FALSE(self.shard.password_gateway_started);
    CHECK(self.shard.loop == nullptr);
}

TEST_F(ShardF, password_gateway_startup_rejects_invalid_metadata) {
    REQUIRE(self.ok);
    RouteConfig cfg{};
    cfg.route_count = 1;
    cfg.routes[0].action = RouteAction::JitHandler;
    cfg.routes[0].needs_password_gateway = 2;
    self.shard.route_config = PinnedConfigSlot::borrowed(&cfg);
    CHECK_FALSE(self.shard.spawn().has_value());
    CHECK_FALSE(self.shard.password_gateway_started);
    CHECK_FALSE(self.shard.reload_config_unchecked(&cfg));
    cfg.routes[0].needs_password_gateway = 1;
    cfg.routes[0].action = RouteAction::Static;
    CHECK_FALSE(self.shard.spawn().has_value());
    cfg.routes[0].action = RouteAction::JitHandler;
    REQUIRE(self.shard.spawn().has_value());
    self.shard.stop();
    self.shard.join();
    CHECK(self.shard.password_gateway_started);
    CHECK(self.shard.loop->password_gateway == &self.shard.automatic_password_gateway);
    self.shard.shutdown();
    self.ok = false;
}

TEST(shard_control, jwe_metadata_and_publication) {
    struct ProbeLoop {
        void run() {}
        [[nodiscard]] bool set_capture(CaptureRing*) { return true; }
    } probe;
    RouteConfig good{};
    RouteConfig needs{};
    REQUIRE(good.add_static("/good", kRouteMethodGet, 200));
    REQUIRE(needs.add_static("/jwe", kRouteMethodGet, 200));
    CHECK(needs.jwe_metadata_valid());
    CHECK_FALSE(needs.requires_jwe());
    needs.routes[0].needs_jwe = 2;
    CHECK_FALSE(needs.jwe_metadata_valid());
    needs.routes[0].needs_jwe = 1;
    CHECK_FALSE(needs.jwe_metadata_valid());
    needs.routes[0].action = RouteAction::JitHandler;
    CHECK(needs.jwe_metadata_valid());
    CHECK(needs.requires_jwe());

    Shard<ProbeLoop> shard;
    shard.loop = &probe;
    REQUIRE(shard.reload_config_unchecked(&good));
    CHECK(Shard<ProbeLoop>::candidate_valid(&good, 1));
    needs.routes[0].needs_jwe = 2;
    CHECK_FALSE(Shard<ProbeLoop>::candidate_valid(&needs, 1));
    CHECK_FALSE(shard.reload_config_unchecked(&needs));
    CHECK(shard.active_config.config_ptr() == &good);
    needs.routes[0].needs_jwe = 1;
    CHECK_FALSE(Shard<ProbeLoop>::candidate_valid(&needs, 1));
    CHECK_FALSE(shard.reload_config_unchecked(&needs));
    CHECK(shard.active_config.config_ptr() == &good);
    shard.route_config = PinnedConfigSlot::borrowed(&needs);
    // Clear the preinstalled config so spawn validates the route seed.
    shard.active_config.set_borrowed(nullptr);
    CHECK_FALSE(shard.spawn().has_value());
    CHECK(shard.active_config.config_ptr() == nullptr);
    shard.route_config = PinnedConfigSlot::borrowed(&good);
    REQUIRE(shard.spawn().has_value());
    CHECK_FALSE(shard.reload_config_unchecked(&needs));
    CHECK(shard.control.pending_config.load(std::memory_order_acquire) == nullptr);
    CHECK(shard.active_config.config_ptr() == &good);
    shard.join();
    shard.loop = nullptr;
}

TEST(shard_control, jwe_gate_allows_queue_and_join_discards_pending) {
    struct ProbeLoop {
        void run() {}
        [[nodiscard]] bool set_capture(CaptureRing*) { return true; }
    } probe;
    RouteConfig good{};
    RouteConfig needs{};
    REQUIRE(good.add_static("/good", kRouteMethodGet, 200));
    REQUIRE(needs.add_static("/jwe", kRouteMethodGet, 200));
    needs.routes[0].action = RouteAction::JitHandler;
    needs.routes[0].needs_jwe = 1;
    char path[] = "/tmp/rut-jwe-shard-XXXXXX";
    const int fd = mkstemp(path);
    REQUIRE(fd >= 0);
    const char raw[32]{};
    constexpr ssize_t kRawLen = sizeof(raw);
    const bool wrote = write(fd, raw, sizeof(raw)) == kRawLen;
    close(fd);
    JweStartupKey key;
    const bool loaded = wrote && key.load(path);
    unlink(path);
    REQUIRE(loaded);
    JweStartupGate gate(key, 1);
    Shard<ProbeLoop> shard;
    shard.loop = &probe;
    shard.route_config = PinnedConfigSlot::borrowed(&good);
    const auto started = shard.spawn(-1, &gate);
    if (!started) gate.abort();
    REQUIRE(started.has_value());
    CHECK_FALSE(shard.reload_config_unchecked(&needs));
    CHECK(shard.control.pending_config.load(std::memory_order_acquire) == nullptr);
    CHECK(shard.active_config.config_ptr() == &good);
    const bool bound = gate.finish();
    if (!bound) {
        shard.join();
        shard.loop = nullptr;
    }
    REQUIRE(bound);
    CHECK_FALSE(key.configured());
    CHECK(shard.reload_config_unchecked(&needs));
    CHECK(shard.control.pending_config.load(std::memory_order_acquire) == &needs);
    shard.join();
    CHECK(shard.active_config.config_ptr() == &good);
    CHECK(shard.control.pending_config.load(std::memory_order_acquire) == nullptr);
    CHECK_FALSE(shard.reload_config_unchecked(&needs));
    shard.loop = nullptr;
}

TEST(shard_control, jwe_aborted_gate_rejects_queue) {
    struct ProbeLoop {
        void run() {}
        [[nodiscard]] bool set_capture(CaptureRing*) { return true; }
    } probe;
    RouteConfig good{};
    RouteConfig needs{};
    REQUIRE(good.add_static("/good", kRouteMethodGet, 200));
    REQUIRE(needs.add_static("/jwe", kRouteMethodGet, 200));
    needs.routes[0].action = RouteAction::JitHandler;
    needs.routes[0].needs_jwe = 1;
    char path[] = "/tmp/rut-jwe-abort-XXXXXX";
    const int fd = mkstemp(path);
    REQUIRE(fd >= 0);
    const char raw[32]{};
    constexpr ssize_t kRawLen = sizeof(raw);
    const bool wrote = write(fd, raw, sizeof(raw)) == kRawLen;
    close(fd);
    JweStartupKey key;
    const bool loaded = wrote && key.load(path);
    unlink(path);
    REQUIRE(loaded);
    JweStartupGate gate(key, 1);
    Shard<ProbeLoop> shard;
    shard.loop = &probe;
    shard.route_config = PinnedConfigSlot::borrowed(&good);
    const auto started = shard.spawn(-1, &gate);
    if (!started) gate.abort();
    REQUIRE(started.has_value());
    gate.abort();
    CHECK_FALSE(gate.running());
    CHECK_FALSE(shard.reload_config_unchecked(&needs));
    CHECK(shard.control.pending_config.load(std::memory_order_acquire) == nullptr);
    CHECK(shard.active_config.config_ptr() == &good);
    shard.join();
    shard.loop = nullptr;
}

TEST(shard_control, control_block_config_write_read) {
    ShardControlBlock cb{};
    RouteConfig cfg{};
    cfg.route_count = 42;

    cb.pending_config.store(&cfg, std::memory_order_release);

    CHECK(cb.pending_config.load(std::memory_order_acquire) == &cfg);
    CHECK_EQ(cb.pending_config.load(std::memory_order_acquire)->route_count, 42u);
}

TEST(shard_control, control_block_jit_write_read) {
    ShardControlBlock cb{};
    OpaqueJitCode fake_code{};

    cb.pending_jit.store(&fake_code, std::memory_order_release);

    CHECK(cb.pending_jit.load(std::memory_order_acquire) == &fake_code);
}

TEST(shard_control, control_block_alignas) {
    // Verify ShardControlBlock is cache-line aligned.
    CHECK_EQ(alignof(ShardControlBlock), 64u);
}

// === ShardEpoch tests ===

TEST(shard_control, epoch_starts_zero) {
    ShardEpoch ep{};
    CHECK_EQ(ep.epoch, 0u);
}

TEST_F(RealLoopF, epoch_enter_leave_increments) {
    REQUIRE(self.ok);
    ShardEpoch ep{};
    ep.epoch = 0;
    self.loop->epoch = &ep;

    self.loop->epoch_enter();
    CHECK_EQ(ep.epoch, 1u);

    self.loop->epoch_leave();
    CHECK_EQ(ep.epoch, 2u);
}

TEST_F(RealLoopF, epoch_noop_when_null) {
    REQUIRE(self.ok);
    CHECK(self.loop->epoch == nullptr);
    self.loop->epoch_enter();
    self.loop->epoch_leave();
}

TEST(shard_control, epoch_alignas) {
    CHECK_EQ(alignof(ShardEpoch), 64u);
}

// === poll_command tests (using SmallLoop-style approach) ===

TEST_F(RealLoopF, poll_command_noop_when_null) {
    REQUIRE(self.ok);
    CHECK(self.loop->control == nullptr);
    self.loop->poll_command();
}

TEST_F(RealLoopF, poll_command_reload) {
    REQUIRE(self.ok);
    PinnedConfigSlot active_config{};
    ShardControlBlock cb{};
    RouteConfig cfg{};
    cfg.route_count = 7;

    self.loop->config_ptr = &active_config;
    self.loop->control = &cb;
    cb.pending_config.store(&cfg, std::memory_order_release);
    self.loop->poll_command();

    CHECK(active_config.config_ptr() == &cfg);
    CHECK_EQ(active_config.config_ptr()->route_count, 7u);
    CHECK(cb.pending_config == nullptr);
}

TEST_F(RealLoopF, poll_command_rate_limit_adopts_semantic_ids) {
    REQUIRE(self.ok);
    RouteConfig initial{};
    REQUIRE(initial.add_static("/limited", kRouteMethodGet, 204));
    REQUIRE(initial.add_route_rate_limit_rule(0, 1, 60));
    REQUIRE(initial.add_route_rate_limit_rule(0, 1, 60, RateLimitScope::Global));

    RouteConfig reordered{};
    REQUIRE(reordered.add_static("/other", kRouteMethodGet, 204));
    REQUIRE(reordered.add_static("/limited", kRouteMethodGet, 204));
    REQUIRE(reordered.add_route_rate_limit_rule(1, 1, 60, RateLimitScope::Global));
    REQUIRE(reordered.add_route_rate_limit_rule(1, 1, 60));
    CHECK_EQ(reordered.routes[1].rate_limit_ids[0], initial.routes[0].rate_limit_ids[1]);
    CHECK_EQ(reordered.routes[1].rate_limit_ids[1], initial.routes[0].rate_limit_ids[0]);

    PinnedConfigSlot active_config = PinnedConfigSlot::borrowed(&initial);
    ShardControlBlock cb{};
    GlobalRateLimiter global{};
    global.reset();
    self.loop->config_ptr = &active_config;
    self.loop->control = &cb;
    self.loop->global_rl = &global;

    RateLimitKeyInput input{};
    CHECK(!rate_limit_exceeded(self.loop.get(),
                               initial.routes[0].rate_limit,
                               initial.routes[0].rate_limit_ids,
                               input,
                               1000));

    cb.pending_config.store(&reordered, std::memory_order_release);
    self.loop->poll_command();
    CHECK(active_config.config_ptr() == &reordered);
    CHECK(rate_limit_exceeded(self.loop.get(),
                              reordered.routes[1].rate_limit,
                              reordered.routes[1].rate_limit_ids,
                              input,
                              1000));
}

TEST_F(RealLoopF, rate_limit_negative_route_mutations_are_atomic) {
    REQUIRE(self.ok);
    RouteConfig cfg{};
    REQUIRE(cfg.add_static("/limited", kRouteMethodGet, 204));
    REQUIRE(cfg.set_route_rate_limit(0, 3, 60, 4));
    const RateLimitRule saved = cfg.routes[0].rate_limit.rules[0];
    const u64 saved_id = cfg.routes[0].rate_limit_ids[0];
    CHECK_FALSE(cfg.set_route_rate_limit(0, -1, 60, 4));
    CHECK(rate_limit_rule_identity_equal(saved, cfg.routes[0].rate_limit.rules[0]));
    CHECK_EQ(saved_id, cfg.routes[0].rate_limit_ids[0]);
    CHECK_FALSE(cfg.add_route_rate_limit_rule(0, 3, -1));
    CHECK_EQ(cfg.routes[0].rate_limit.count, 1u);
}

TEST_F(RealLoopF, rate_limit_key_length_boundaries_are_atomic) {
    REQUIRE(self.ok);
    RouteConfig cfg{};
    REQUIRE(cfg.add_static("/keys", kRouteMethodGet, 204));
    REQUIRE(cfg.add_route_rate_limit_rule(0, 3, 60, RateLimitScope::Shard, 4));
    const u8 before_count = cfg.routes[0].rate_limit.rules[0].key.count;
    const char exact_name[] = "abcdefghijklmnopqrstuvwxyz123456";
    REQUIRE(cfg.add_route_rate_limit_key(0, RateLimitKeyKind::Header, exact_name, 32));
    CHECK_EQ(cfg.routes[0].rate_limit.rules[0].key.count,
             ::rut::test::checked_test_sum<int>(before_count, 1));
    CHECK_NE(cfg.routes[0].rate_limit_ids[0], 0u);
    const auto saved = cfg.routes[0].rate_limit;
    const auto rules_equal = [&]() {
        if (cfg.routes[0].rate_limit.count != saved.count) return false;
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < saved.count; ++i)
            if (!rate_limit_rule_identity_equal(cfg.routes[0].rate_limit.rules[i.index()],
                                                saved.rules[i.index()]))
                return false;
        return true;
    };
    const u64 before_rules[kMaxRateLimitRules] = {
        cfg.routes[0].rate_limit_ids[0],
        cfg.routes[0].rate_limit_ids[1],
        cfg.routes[0].rate_limit_ids[2],
        cfg.routes[0].rate_limit_ids[3],
    };
    const i64 invalid_lengths[] = {INT64_MIN, INT64_MAX, 33};
    for (const i64 invalid : invalid_lengths) {
        CHECK_FALSE(cfg.add_route_rate_limit_key(0, RateLimitKeyKind::Header, exact_name, invalid));
        CHECK(rules_equal());
        for (::safecpp::range_int<0, __int128_t{kMaxRateLimitRules} + 1> i; i < kMaxRateLimitRules;
             ++i)
            CHECK_EQ(cfg.routes[0].rate_limit_ids[i.index()], before_rules[i.index()]);
    }
    CHECK_FALSE(cfg.add_route_rate_limit_key(0, RateLimitKeyKind::Ip, exact_name, 1));
    CHECK(rules_equal());
    for (::safecpp::range_int<0, __int128_t{kMaxRateLimitRules} + 1> i; i < kMaxRateLimitRules; ++i)
        CHECK_EQ(cfg.routes[0].rate_limit_ids[i.index()], before_rules[i.index()]);
    RouteConfig same{};
    REQUIRE(same.add_static("/keys", kRouteMethodGet, 204));
    REQUIRE(same.add_route_rate_limit_rule(0, 3, 60, RateLimitScope::Shard, 4));
    REQUIRE(same.add_route_rate_limit_key(0, RateLimitKeyKind::Header, exact_name, 32));
    CHECK_EQ(same.routes[0].rate_limit_ids[0], cfg.routes[0].rate_limit_ids[0]);
}

TEST_F(RealLoopF, poll_command_shard_rate_limit_preserves_history) {
    REQUIRE(self.ok);
    RouteConfig initial{};
    REQUIRE(initial.add_static("/limited", kRouteMethodGet, 204));
    REQUIRE(initial.add_route_rate_limit_rule(0, 1, 60));
    RouteConfig reordered{};
    REQUIRE(reordered.add_static("/other", kRouteMethodGet, 204));
    REQUIRE(reordered.add_static("/limited", kRouteMethodGet, 204));
    REQUIRE(reordered.add_route_rate_limit_rule(1, 1, 60));
    CHECK_EQ(reordered.routes[1].rate_limit_ids[0], initial.routes[0].rate_limit_ids[0]);

    PinnedConfigSlot active_config = PinnedConfigSlot::borrowed(&initial);
    ShardControlBlock cb{};
    self.loop->config_ptr = &active_config;
    self.loop->control = &cb;
    RateLimitKeyInput input{};
    CHECK(!rate_limit_exceeded(self.loop.get(),
                               initial.routes[0].rate_limit,
                               initial.routes[0].rate_limit_ids,
                               input,
                               1000));
    cb.pending_config.store(&reordered, std::memory_order_release);
    self.loop->poll_command();
    CHECK(active_config.config_ptr() == &reordered);
    CHECK(rate_limit_exceeded(self.loop.get(),
                              reordered.routes[1].rate_limit,
                              reordered.routes[1].rate_limit_ids,
                              input,
                              1000));
}

TEST_F(RealLoopF, poll_command_header_case_rate_limit_preserves_history) {
    REQUIRE(self.ok);
    RouteConfig initial{};
    REQUIRE(initial.add_static("/limited", kRouteMethodGet, 204));
    REQUIRE(initial.add_route_rate_limit_rule(0, 1, 60));
    REQUIRE(initial.add_route_rate_limit_key(0, RateLimitKeyKind::Header, "X-Key", 5));

    RouteConfig reloaded{};
    REQUIRE(reloaded.add_static("/limited", kRouteMethodGet, 204));
    REQUIRE(reloaded.add_route_rate_limit_rule(0, 1, 60));
    REQUIRE(reloaded.add_route_rate_limit_key(0, RateLimitKeyKind::Header, "x-key", 5));
    CHECK_EQ(reloaded.routes[0].rate_limit_ids[0], initial.routes[0].rate_limit_ids[0]);

    PinnedConfigSlot active_config = PinnedConfigSlot::borrowed(&initial);
    ShardControlBlock cb{};
    self.loop->config_ptr = &active_config;
    self.loop->control = &cb;
    RateLimitKeyInput input{};
    static constexpr char raw[] = "GET /limited HTTP/1.1\r\nX-Key: same\r\n\r\n";
    input.req_buf = raw;
    input.req_header_end = sizeof(raw) - 1;
    CHECK(!rate_limit_exceeded(self.loop.get(),
                               initial.routes[0].rate_limit,
                               initial.routes[0].rate_limit_ids,
                               input,
                               1000));

    cb.pending_config.store(&reloaded, std::memory_order_release);
    self.loop->poll_command();
    CHECK(active_config.config_ptr() == &reloaded);
    CHECK(rate_limit_exceeded(self.loop.get(),
                              reloaded.routes[0].rate_limit,
                              reloaded.routes[0].rate_limit_ids,
                              input,
                              1000));
}

TEST_F(RealLoopF, poll_command_global_rate_limit_preserves_history) {
    REQUIRE(self.ok);
    RouteConfig initial{};
    REQUIRE(initial.add_static("/limited", kRouteMethodGet, 204));
    REQUIRE(initial.add_route_rate_limit_rule(0, 1, 60, RateLimitScope::Global));
    RouteConfig reordered{};
    REQUIRE(reordered.add_static("/other", kRouteMethodGet, 204));
    REQUIRE(reordered.add_static("/limited", kRouteMethodGet, 204));
    REQUIRE(reordered.add_route_rate_limit_rule(1, 1, 60, RateLimitScope::Global));
    CHECK_EQ(reordered.routes[1].rate_limit_ids[0], initial.routes[0].rate_limit_ids[0]);

    PinnedConfigSlot active_config = PinnedConfigSlot::borrowed(&initial);
    ShardControlBlock cb{};
    GlobalRateLimiter global{};
    global.reset();
    self.loop->config_ptr = &active_config;
    self.loop->control = &cb;
    self.loop->global_rl = &global;
    RateLimitKeyInput input{};
    CHECK(!rate_limit_exceeded(self.loop.get(),
                               initial.routes[0].rate_limit,
                               initial.routes[0].rate_limit_ids,
                               input,
                               1000));
    cb.pending_config.store(&reordered, std::memory_order_release);
    self.loop->poll_command();
    CHECK(active_config.config_ptr() == &reordered);
    CHECK(rate_limit_exceeded(self.loop.get(),
                              reordered.routes[1].rate_limit,
                              reordered.routes[1].rate_limit_ids,
                              input,
                              1000));
}

TEST(shard_control, rate_limit_ids_follow_route_and_policy_semantics) {
    static RouteConfig original{};
    REQUIRE(original.add_static("/limited", kRouteMethodGet, 204));
    REQUIRE(original.add_route_rate_limit_rule(0, 1, 60));
    REQUIRE(original.add_route_rate_limit_rule(0, 2, 60, RateLimitScope::Global));
    const u64 shard_id = original.routes[0].rate_limit_ids[0];
    const u64 global_id = original.routes[0].rate_limit_ids[1];

    static RouteConfig reordered{};
    REQUIRE(reordered.add_static("/limited", kRouteMethodGet, 204));
    REQUIRE(reordered.add_route_rate_limit_rule(0, 2, 60, RateLimitScope::Global));
    REQUIRE(reordered.add_route_rate_limit_rule(0, 1, 60));
    CHECK_EQ(reordered.routes[0].rate_limit_ids[0], global_id);
    CHECK_EQ(reordered.routes[0].rate_limit_ids[1], shard_id);

    static RouteConfig shifted{};
    REQUIRE(shifted.add_static("/other", kRouteMethodGet, 204));
    REQUIRE(shifted.add_static("/limited", kRouteMethodGet, 204));
    REQUIRE(shifted.add_route_rate_limit_rule(1, 1, 60));
    REQUIRE(shifted.add_route_rate_limit_rule(1, 2, 60, RateLimitScope::Global));
    CHECK_EQ(shifted.routes[1].rate_limit_ids[0], shard_id);
    CHECK_EQ(shifted.routes[1].rate_limit_ids[1], global_id);

    static RouteConfig changed{};
    REQUIRE(changed.add_static("/limited", kRouteMethodGet, 204));
    REQUIRE(changed.add_route_rate_limit_rule(0, 3, 60));
    CHECK_NE(changed.routes[0].rate_limit_ids[0], shard_id);

    static RouteConfig keyed{};
    REQUIRE(keyed.add_static("/limited", kRouteMethodGet, 204));
    REQUIRE(keyed.add_route_rate_limit_rule(0, 1, 60));
    REQUIRE(keyed.add_route_rate_limit_key(0, RateLimitKeyKind::Header, "X-Key", 5));
    CHECK_NE(keyed.routes[0].rate_limit_ids[0], shard_id);

    static RouteConfig changed_path{};
    REQUIRE(changed_path.add_static("/other", kRouteMethodGet, 204));
    REQUIRE(changed_path.add_route_rate_limit_rule(0, 1, 60));
    CHECK_NE(changed_path.routes[0].rate_limit_ids[0], shard_id);

    static RouteConfig changed_key_kind{};
    REQUIRE(changed_key_kind.add_static("/limited", kRouteMethodGet, 204));
    REQUIRE(changed_key_kind.add_route_rate_limit_rule(0, 1, 60));
    REQUIRE(changed_key_kind.add_route_rate_limit_key(0, RateLimitKeyKind::Query, "X-Key", 5));
    CHECK_NE(changed_key_kind.routes[0].rate_limit_ids[0], keyed.routes[0].rate_limit_ids[0]);

    static RouteConfig changed_key_name{};
    REQUIRE(changed_key_name.add_static("/limited", kRouteMethodGet, 204));
    REQUIRE(changed_key_name.add_route_rate_limit_rule(0, 1, 60));
    REQUIRE(changed_key_name.add_route_rate_limit_key(0, RateLimitKeyKind::Header, "Y-Key", 5));
    CHECK_NE(changed_key_name.routes[0].rate_limit_ids[0], keyed.routes[0].rate_limit_ids[0]);

    RateLimiter shard{};
    GlobalRateLimiter global{};
    global.reset();
    RateLimitKeyInput input{};
    CHECK(!rate_limit_exceeded_with_limiters(shard,
                                             &global,
                                             original.routes[0].rate_limit,
                                             original.routes[0].rate_limit_ids,
                                             input,
                                             1000));
    CHECK(rate_limit_exceeded_with_limiters(shard,
                                            &global,
                                            reordered.routes[0].rate_limit,
                                            reordered.routes[0].rate_limit_ids,
                                            input,
                                            1000));
    // A changed policy uses a fresh shard namespace and does not inherit the
    // prior route's shard bucket, while the global table remains shared.
    CHECK(!rate_limit_exceeded_with_limiters(shard,
                                             &global,
                                             changed.routes[0].rate_limit,
                                             changed.routes[0].rate_limit_ids,
                                             input,
                                             1000));

    static RouteConfig duplicates{};
    REQUIRE(duplicates.add_static("/limited", kRouteMethodGet, 204));
    REQUIRE(duplicates.add_route_rate_limit_rule(0, 1, 60));
    REQUIRE(duplicates.add_route_rate_limit_rule(0, 1, 60));
    CHECK_NE(duplicates.routes[0].rate_limit_ids[0], duplicates.routes[0].rate_limit_ids[1]);

    static RouteConfig duplicates_with_unrelated{};
    REQUIRE(duplicates_with_unrelated.add_static("/limited", kRouteMethodGet, 204));
    REQUIRE(duplicates_with_unrelated.add_route_rate_limit_rule(0, 1, 60));
    REQUIRE(duplicates_with_unrelated.add_route_rate_limit_rule(0, 2, 60));
    REQUIRE(duplicates_with_unrelated.add_route_rate_limit_rule(0, 1, 60));
    CHECK_EQ(duplicates_with_unrelated.routes[0].rate_limit_ids[0],
             duplicates.routes[0].rate_limit_ids[0]);
    CHECK_EQ(duplicates_with_unrelated.routes[0].rate_limit_ids[2],
             duplicates.routes[0].rate_limit_ids[1]);

    static RouteConfig header_case_duplicates{};
    REQUIRE(header_case_duplicates.add_static("/limited", kRouteMethodGet, 204));
    REQUIRE(header_case_duplicates.add_route_rate_limit_rule(0, 1, 60));
    REQUIRE(
        header_case_duplicates.add_route_rate_limit_key(0, RateLimitKeyKind::Header, "X-Key", 5));
    REQUIRE(header_case_duplicates.add_route_rate_limit_rule(0, 1, 60));
    REQUIRE(
        header_case_duplicates.add_route_rate_limit_key(0, RateLimitKeyKind::Header, "x-key", 5));
    CHECK_NE(header_case_duplicates.routes[0].rate_limit_ids[0],
             header_case_duplicates.routes[0].rate_limit_ids[1]);

    static RouteConfig header_case_duplicates_reordered{};
    REQUIRE(header_case_duplicates_reordered.add_static("/limited", kRouteMethodGet, 204));
    REQUIRE(header_case_duplicates_reordered.add_route_rate_limit_rule(0, 1, 60));
    REQUIRE(header_case_duplicates_reordered.add_route_rate_limit_key(
        0, RateLimitKeyKind::Header, "x-key", 5));
    REQUIRE(header_case_duplicates_reordered.add_route_rate_limit_rule(0, 1, 60));
    REQUIRE(header_case_duplicates_reordered.add_route_rate_limit_key(
        0, RateLimitKeyKind::Header, "X-Key", 5));
    CHECK_EQ(header_case_duplicates_reordered.routes[0].rate_limit_ids[0],
             header_case_duplicates.routes[0].rate_limit_ids[0]);
    CHECK_EQ(header_case_duplicates_reordered.routes[0].rate_limit_ids[1],
             header_case_duplicates.routes[0].rate_limit_ids[1]);
}

TEST_F(RealLoopF, poll_command_swap_jit) {
    REQUIRE(self.ok);
    OpaqueJitCode* jit_code = nullptr;
    ShardControlBlock cb{};
    self.loop->control = &cb;
    self.loop->jit_code_ptr = &jit_code;

    OpaqueJitCode fake_code{};
    cb.pending_jit.store(&fake_code, std::memory_order_release);
    self.loop->poll_command();

    CHECK(jit_code == &fake_code);
    CHECK(cb.pending_jit == nullptr);
}

TEST_F(RealLoopF, poll_command_none_is_noop) {
    REQUIRE(self.ok);
    PinnedConfigSlot active_config{};
    ShardControlBlock cb{};
    self.loop->config_ptr = &active_config;
    self.loop->control = &cb;

    self.loop->poll_command();
    CHECK(active_config.config_ptr() == nullptr);
}

TEST_F(RealLoopF, poll_command_simultaneous_config_and_jit) {
    REQUIRE(self.ok);
    PinnedConfigSlot active_config{};
    OpaqueJitCode* jit_code = nullptr;
    ShardControlBlock cb{};

    self.loop->config_ptr = &active_config;
    self.loop->jit_code_ptr = &jit_code;
    self.loop->control = &cb;

    RouteConfig cfg{};
    cfg.route_count = 55;
    OpaqueJitCode fake_jit{};

    cb.pending_config.store(&cfg, std::memory_order_release);
    cb.pending_jit.store(&fake_jit, std::memory_order_release);
    self.loop->poll_command();

    CHECK(active_config.config_ptr() == &cfg);
    CHECK_EQ(active_config.config_ptr()->route_count, 55u);
    CHECK(jit_code == &fake_jit);
    CHECK(cb.pending_config == nullptr);
    CHECK(cb.pending_jit == nullptr);
}

// === Shard integration tests ===

TEST_F(ShardF, init_wiring) {
    REQUIRE(self.ok);
    CHECK(self.shard.control.pending_config == nullptr);
    CHECK(self.shard.control.pending_jit == nullptr);
    CHECK(self.shard.loop->control == &self.shard.control);
    CHECK(self.shard.loop->epoch == &self.shard.epoch);
    CHECK(self.shard.loop->config_ptr == &self.shard.active_config);
    CHECK(self.shard.loop->jit_code_ptr == &self.shard.jit_code);
}

// The checked reload API refuses a config whose shard-pinned timer can never
// fire with this process's shard count (same fail-fast main.cc applies to the
// startup config) — hot-reload callers cannot skip the validation.
TEST(shard_control, reload_config_refuses_out_of_range_timer_shard) {
    using namespace rut;
    static RouteConfig cfg{};
    REQUIRE(cfg.add_timer(
        "t",
        1,
        /*interval_ms=*/1000,
        [](void*, jit::HandlerCtx*, const u8*, u32, void*) -> u64 { return 0; },
        /*shard=*/5));
    Shard<RealLoop> shard{};
    CHECK(!shard.reload_config(&cfg, /*shard_count=*/2));  // dead pin refused
    CHECK(shard.active_config.config_ptr() == nullptr);    // nothing installed
    CHECK(shard.reload_config(&cfg, /*shard_count=*/8));   // in range: installs
    CHECK(shard.active_config.config_ptr() == &cfg);
}

// Release builds skip the byte-level re-scan of admitted forward policies on
// the request path, so publication is the trust boundary: a hand-built config
// whose public policy tables bypass the add_* builders (here a server value
// with an injected header) must be refused by every publish entry point.
TEST(shard_control, publish_refuses_hand_built_invalid_forward_policies) {
    using namespace rut;
    static RouteConfig cfg{};
    ForwardResponsePolicySpec response{};
    response.version = ResponsePolicyVersion::Http11;
    response.framing = ResponsePolicyFraming::ContentLength;
    response.connection = ResponsePolicyConnection::Request;
    response.date = ResponsePolicyDate::Current;
    response.head_mode = ResponsePolicyHeadMode::Reject;
    response.server = {"rut", 3};
    ForwardFailurePolicySpec failure{};
    failure.version = ForwardFailurePolicyVersion::Http11;
    failure.status_code = 502;
    failure.date = ForwardFailurePolicyDate::Current;
    failure.connection = ForwardFailurePolicyConnection::Request;
    failure.head_mode = FailurePolicyHeadMode::Reject;
    failure.reason = {"Bad Gateway", 11};
    failure.content_type = {"text/plain", 10};
    failure.server = {"rut", 3};
    failure.body = {"bad", 3};
    REQUIRE_EQ(cfg.add_response_policy(response), 1u);
    REQUIRE_EQ(cfg.add_failure_policy(failure), 1u);
    REQUIRE_EQ(cfg.add_policy_bundle(1, 1), 1u);
    CHECK(cfg.forward_policy_tables_valid());

    static constexpr char kInjected[] = "rut\r\nX-Injected: yes";
    const ForwardResponsePolicySpec saved_response = cfg.response_policies[0];
    cfg.response_policies[0].server = {kInjected, sizeof(kInjected) - 1u};
    CHECK_FALSE(cfg.forward_policy_tables_valid());
    Shard<RealLoop> shard{};
    CHECK_FALSE(shard.reload_config(&cfg, /*shard_count=*/1));
    CHECK_FALSE(shard.reload_config_unchecked(&cfg));
    CHECK(shard.active_config.config_ptr() == nullptr);

    cfg.response_policies[0] = saved_response;
    const ForwardFailurePolicySpec owned_failure = cfg.failure_policies[0];
    cfg.failure_policies[0].reason = {"bad\r", 4};
    CHECK_FALSE(cfg.forward_policy_tables_valid());
    CHECK_FALSE(shard.reload_config(&cfg, /*shard_count=*/1));
    CHECK(shard.active_config.config_ptr() == nullptr);

    // Valid bytes are not enough: a string outside the config's own pool
    // (here a caller-owned literal) could change after publication.
    const ForwardFailurePolicySpec saved_failure = owned_failure;
    cfg.failure_policies[0].reason = {"Bad Gateway", 11};
    CHECK_FALSE(cfg.forward_policy_tables_valid());
    CHECK_FALSE(shard.reload_config(&cfg, /*shard_count=*/1));
    cfg.failure_policies[0] = saved_failure;
    cfg.response_policies[0].server = {"rut", 3};
    CHECK_FALSE(cfg.forward_policy_tables_valid());
    cfg.response_policies[0] = saved_response;
    // Dangling views are refused by the ownership check before any byte scan
    // (these addresses are never mapped; dereferencing them would crash).
    cfg.response_policies[0].server = {reinterpret_cast<const char*>(0x10), 8};
    CHECK_FALSE(cfg.forward_policy_tables_valid());
    cfg.response_policies[0] = saved_response;
    cfg.response_policies[0].hide_header_count = 1;
    cfg.response_policies[0].hide_headers[0] = {reinterpret_cast<const char*>(0x20), 8};
    CHECK_FALSE(cfg.forward_policy_tables_valid());
    cfg.response_policies[0].hide_header_count = kMaxResponsePolicyHideHeaders + 1;
    CHECK_FALSE(cfg.forward_policy_tables_valid());
    cfg.response_policies[0] = saved_response;
    cfg.failure_policies[0].body = {reinterpret_cast<const char*>(0x30), 8};
    CHECK_FALSE(cfg.forward_policy_tables_valid());
    cfg.failure_policies[0] = saved_failure;
    CHECK(cfg.forward_policy_tables_valid());
    const u32 saved_used = cfg.response_policy_bytes_used;
    cfg.response_policy_bytes_used = RouteConfig::kResponsePolicyBytesPoolBytes + 1u;
    CHECK_FALSE(cfg.forward_policy_tables_valid());
    cfg.response_policy_bytes_used = saved_used;

    CHECK(shard.reload_config(&cfg, /*shard_count=*/1));
    CHECK(shard.active_config.config_ptr() == &cfg);
}

TEST(shard_control, publish_refuses_stale_or_malformed_rate_limit_ids) {
    static RouteConfig cfg{};
    REQUIRE(cfg.add_static("/limited", kRouteMethodGet, 204));
    REQUIRE(cfg.add_route_rate_limit_rule(0, 1, 60));

    cfg.routes[0].rate_limit.rules[0].max = 2;
    CHECK_FALSE(cfg.rate_limit_ids_valid());
    Shard<RealLoop> shard{};
    CHECK_FALSE(shard.reload_config(&cfg, /*shard_count=*/1));
    CHECK(shard.active_config.config_ptr() == nullptr);

    cfg.routes[0].rate_limit.rules[0].max = 1;
    CHECK(cfg.refresh_route_rate_limit_ids(0));
    cfg.routes[0].rate_limit.count = kMaxRateLimitRules + 1;
    CHECK_FALSE(cfg.rate_limit_ids_valid());
    cfg.routes[0].rate_limit.count = 1;
    cfg.routes[0].rate_limit.rules[0].key.count = kMaxRateLimitKeyComponents + 1;
    CHECK_FALSE(cfg.rate_limit_ids_valid());
    cfg.routes[0].rate_limit.rules[0].key.count = 1;
    cfg.routes[0].rate_limit.rules[0].key.comps[0].kind = RateLimitKeyKind::Header;
    cfg.routes[0].rate_limit.rules[0].key.comps[0].name_len = RateLimitKeyComponent::kMaxName + 1;
    CHECK_FALSE(cfg.rate_limit_ids_valid());
    cfg.routes[0].rate_limit.rules[0].key.comps[0].name_len = 0;
    cfg.routes[0].rate_limit.rules[0].key.comps[0].kind = static_cast<RateLimitKeyKind>(255);
    CHECK_FALSE(cfg.rate_limit_ids_valid());
    cfg.routes[0].rate_limit.rules[0].key.comps[0].kind = RateLimitKeyKind::Ip;
    cfg.routes[0].rate_limit.rules[0].key.comps[0].name_len = 1;
    CHECK_FALSE(cfg.rate_limit_ids_valid());
    cfg.routes[0].rate_limit.rules[0].key.comps[0].name_len = 0;
    cfg.routes[0].rate_limit.rules[0].scope = static_cast<RateLimitScope>(255);
    CHECK_FALSE(cfg.rate_limit_ids_valid());

    static RouteConfig stale_spawn{};
    REQUIRE(stale_spawn.add_static("/limited", kRouteMethodGet, 204));
    REQUIRE(stale_spawn.add_route_rate_limit_rule(0, 1, 60));
    stale_spawn.routes[0].rate_limit.rules[0].window_sec = 61;
    auto lfd_result = create_listen_socket(0);
    REQUIRE(lfd_result.has_value());
    const i32 lfd = lfd_result.value();
    Shard<RealLoop> spawn_shard;
    REQUIRE(spawn_shard.init(0, lfd).has_value());
    spawn_shard.route_config = PinnedConfigSlot::borrowed(&stale_spawn);
    CHECK_FALSE(spawn_shard.spawn().has_value());
    CHECK(spawn_shard.active_config.config_ptr() == nullptr);
    spawn_shard.shutdown();
    close(lfd);
}

// spawn() validates its seed config before installing it: a rejected startup
// config must not stay installed and shadow a corrected one on retry.
TEST(shard_control, spawn_rejects_invalid_seed_without_installing_it) {
    using namespace rut;
    static RouteConfig bad{};
    static RouteConfig good{};
    ForwardResponsePolicySpec response{};
    response.version = ResponsePolicyVersion::Http11;
    response.framing = ResponsePolicyFraming::ContentLength;
    response.connection = ResponsePolicyConnection::Request;
    response.date = ResponsePolicyDate::Current;
    response.head_mode = ResponsePolicyHeadMode::Reject;
    response.server = {"rut", 3};
    REQUIRE_EQ(bad.add_response_policy(response), 1u);
    static constexpr char kInjected[] = "rut\r\nX-Injected: yes";
    bad.response_policies[0].server = {kInjected, sizeof(kInjected) - 1u};
    REQUIRE_EQ(good.add_response_policy(response), 1u);

    auto lfd_result = create_listen_socket(0);
    REQUIRE(lfd_result.has_value());
    const i32 lfd = lfd_result.value();
    Shard<RealLoop> shard;
    REQUIRE(shard.init(0, lfd).has_value());
    shard.route_config = PinnedConfigSlot::borrowed(&bad);
    CHECK_FALSE(shard.spawn().has_value());
    CHECK(shard.active_config.config_ptr() == nullptr);
    shard.route_config = PinnedConfigSlot::borrowed(&good);
    REQUIRE(shard.spawn().has_value());
    CHECK(shard.active_config.config_ptr() == &good);
    shard.stop();
    shard.join();
    shard.shutdown();
    close(lfd);
}

TEST(shard_control, password_config_rejected_for_loop_without_gateway_capability) {
    struct ProbeLoop {
        void run() {}
        [[nodiscard]] bool set_capture(CaptureRing*) { return true; }
    } probe;
    RouteConfig cfg;
    REQUIRE(cfg.add_static("/password", kRouteMethodGet, 200));
    cfg.routes[0].action = RouteAction::JitHandler;
    cfg.routes[0].needs_password_gateway = 1;

    Shard<ProbeLoop> shard;
    shard.loop = &probe;
    CHECK_FALSE(shard.reload_config(&cfg, 1));
    CHECK(shard.active_config.config_ptr() == nullptr);
    CHECK_FALSE(shard.password_gateway_started);
    CHECK(shard.control.pending_config.load(std::memory_order_acquire) == nullptr);
    CHECK(shard.control.pending_password_gateway.load(std::memory_order_acquire) == nullptr);

    shard.route_config = PinnedConfigSlot::borrowed(&cfg);
    CHECK_FALSE(shard.spawn().has_value());
    CHECK(shard.active_config.config_ptr() == nullptr);
    CHECK_FALSE(shard.password_gateway_started);
    shard.route_config = PinnedConfigSlot::borrowed(nullptr);
    REQUIRE(shard.spawn().has_value());
    CHECK_FALSE(shard.reload_config(&cfg, 1));
    CHECK(shard.active_config.config_ptr() == nullptr);
    CHECK_FALSE(shard.password_gateway_started);
    CHECK(shard.control.pending_config.load(std::memory_order_acquire) == nullptr);
    CHECK(shard.control.pending_password_gateway.load(std::memory_order_acquire) == nullptr);
    shard.join();
    shard.loop = nullptr;
}

TEST(shard_control, shard_reload_config) {
    // Spawn a real shard, send ReloadConfig, verify active_config changes.
    auto lfd_result = create_listen_socket(0);
    REQUIRE(lfd_result.has_value());
    i32 lfd = lfd_result.value();

    Shard<RealLoop> shard;
    auto rc = shard.init(0, lfd);
    REQUIRE(rc.has_value());
    CHECK(shard.active_config.config_ptr() == nullptr);

    auto spawn_rc = shard.spawn();
    REQUIRE(spawn_rc.has_value());

    // Allocate a RouteConfig via mmap (no malloc).
    void* cfg_mem = mmap(
        nullptr, sizeof(RouteConfig), PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    REQUIRE(cfg_mem != MAP_FAILED);
    auto* cfg = new (cfg_mem) RouteConfig();
    cfg->route_count = 99;

    shard.reload_config_unchecked(cfg);

    // Give the shard thread time to process the command.
    // Poll until active_config is updated or timeout after ~100ms.
    for ([[maybe_unused]] const auto i : ::safecpp::checked_index_range<2000>::constant<2000>()) {
        const RouteConfig* cur = shard.active_config.config_ptr();
        if (cur == cfg) break;
        usleep(1000);
    }

    const RouteConfig* cur = shard.active_config.config_ptr();
    CHECK(cur == cfg);

    shard.stop();
    shard.join();
    shard.shutdown();
    close(lfd);
    munmap(cfg_mem, sizeof(RouteConfig));
}

TEST(shard_control, shard_swap_jit) {
    // Spawn a real shard, send SwapJit, verify jit_code changes.
    auto lfd_result = create_listen_socket(0);
    REQUIRE(lfd_result.has_value());
    i32 lfd = lfd_result.value();

    Shard<RealLoop> shard;
    auto rc = shard.init(0, lfd);
    REQUIRE(rc.has_value());
    CHECK(shard.jit_code == nullptr);

    auto spawn_rc = shard.spawn();
    REQUIRE(spawn_rc.has_value());

    OpaqueJitCode fake_jit{};  // NOP
    shard.swap_jit(&fake_jit);

    // Poll until jit_code is updated.
    for ([[maybe_unused]] const auto i : ::safecpp::checked_index_range<2000>::constant<2000>()) {
        OpaqueJitCode* cur = shard.jit_code;
        if (cur == &fake_jit) break;
        usleep(1000);
    }

    OpaqueJitCode* cur = shard.jit_code;
    CHECK(cur == &fake_jit);

    shard.stop();
    shard.join();
    shard.shutdown();
    close(lfd);
}

// === Epoch through real request cycles (SmallLoop) ===

TEST_F(EpochLoopF, odd_during_request) {
    // Accept + recv triggers epoch_enter. Send triggers epoch_leave.
    self.loop.inject_and_dispatch(make_ev(0, IoEventType::Accept, 42));
    auto* c = self.loop.find_fd(42);
    REQUIRE(c != nullptr);
    CHECK_EQ(self.ep.epoch, 0u);

    static constexpr char kRequest[] = "GET / HTTP/1.1\r\nHost: x\r\n\r\n";
    REQUIRE_EQ(c->recv_buf.write(reinterpret_cast<const u8*>(kRequest), sizeof(kRequest) - 1),
               sizeof(kRequest) - 1);
    self.loop.dispatch(make_ev(c->id, IoEventType::Recv, sizeof(kRequest) - 1));
    CHECK_EQ(self.ep.epoch, 1u);
    CHECK_EQ(c->state, ConnState::Sending);

    self.loop.inject_and_dispatch(
        make_ev(c->id, IoEventType::Send, static_cast<i32>(c->send_buf.len())));
    CHECK_EQ(self.ep.epoch, 2u);
    CHECK_EQ(c->state, ConnState::ReadingHeader);
}

TEST_F(EpochLoopF, across_keepalive) {
    // Two full request cycles. Each cycle = +2 (enter+leave).
    self.loop.inject_and_dispatch(make_ev(0, IoEventType::Accept, 42));
    auto* c = self.loop.find_fd(42);
    REQUIRE(c != nullptr);

    static constexpr char kRequest[] = "GET / HTTP/1.1\r\nHost: x\r\n\r\n";
    REQUIRE_EQ(c->recv_buf.write(reinterpret_cast<const u8*>(kRequest), sizeof(kRequest) - 1),
               sizeof(kRequest) - 1);
    self.loop.dispatch(make_ev(c->id, IoEventType::Recv, sizeof(kRequest) - 1));
    CHECK_EQ(self.ep.epoch, 1u);
    self.loop.inject_and_dispatch(
        make_ev(c->id, IoEventType::Send, static_cast<i32>(c->send_buf.len())));
    CHECK_EQ(self.ep.epoch, 2u);

    REQUIRE_EQ(c->recv_buf.write(reinterpret_cast<const u8*>(kRequest), sizeof(kRequest) - 1),
               sizeof(kRequest) - 1);
    self.loop.dispatch(make_ev(c->id, IoEventType::Recv, sizeof(kRequest) - 1));
    CHECK_EQ(self.ep.epoch, 3u);
    self.loop.inject_and_dispatch(
        make_ev(c->id, IoEventType::Send, static_cast<i32>(c->send_buf.len())));
    CHECK_EQ(self.ep.epoch, 4u);
}

TEST_F(EpochLoopF, on_error_close) {
    // Verify epoch_leave is called even on the error path.
    self.loop.inject_and_dispatch(make_ev(0, IoEventType::Accept, 42));
    auto* c = self.loop.find_fd(42);
    REQUIRE(c != nullptr);
    u32 cid = c->id;

    REQUIRE(self.dispatch_complete_request(*c));
    CHECK_EQ(self.ep.epoch, 1u);

    self.loop.inject_and_dispatch(make_ev(cid, IoEventType::Send, -32));
    CHECK_EQ(self.ep.epoch, 2u);
    CHECK_EQ(self.loop.conns[cid].fd, -1);
}

// === Config pointer through request cycle ===

TEST(shard_control, config_ptr_readable_in_loop) {
    // Set loop.config_ptr to point to a local RouteConfig*.
    // Verify loop.config_ptr->config_ptr() reads the config.
    SmallLoop loop;
    loop.setup();

    RouteConfig cfg{};
    cfg.route_count = 77;
    PinnedConfigSlot active = PinnedConfigSlot::borrowed(&cfg);
    loop.config_ptr = &active;

    CHECK(loop.config_ptr != nullptr);
    CHECK(loop.config_ptr->config_ptr() == &cfg);
    CHECK_EQ(loop.config_ptr->config_ptr()->route_count, 77u);
}

TEST(shard_control, consumer_snapshot_acknowledges_adoption_before_reuse) {
    ShardControlBlock cb{};
    ConsumerFile first{}, second{};
    first.data[0] = '1';
    second.data[0] = '2';
    first.len = second.len = 1;
    const Str live = lit_str("@live");
    CHECK_EQ(resolve_consumer_config(live).len, 0);
    cb.pending_consumers.store(&first, std::memory_order_release);
    cb.adopt_consumers();
    CHECK(cb.pending_consumers.load(std::memory_order_acquire) == nullptr);
    cb.pending_consumers.store(&second, std::memory_order_release);
    CHECK(resolve_consumer_config(live).eq(lit_str("1")));
    cb.adopt_consumers();
    CHECK(cb.pending_consumers.load(std::memory_order_acquire) == nullptr);
    CHECK(resolve_consumer_config(live).eq(lit_str("2")));
    CHECK(resolve_consumer_config(lit_str("static")).eq(lit_str("static")));
    set_shard_consumers(nullptr);
}

TEST(shard_control, reload_config_updates_ptr) {
    // Set initial config, poll_command with pending_config pointing to a new config.
    SmallLoop loop;
    loop.setup();

    MappedArray<RouteConfig> configs;
    REQUIRE(configs.init(2).has_value());
    configs.construct_to(2);
    RouteConfig& cfg1 = configs[0];
    cfg1.route_count = 10;
    RouteConfig& cfg2 = configs[1];
    cfg2.route_count = 20;

    PinnedConfigSlot active = PinnedConfigSlot::borrowed(&cfg1);
    ShardControlBlock cb{};

    loop.config_ptr = &active;
    loop.control = &cb;

    CHECK(active.config_ptr() == &cfg1);

    // Send config update.
    cb.pending_config.store(&cfg2, std::memory_order_release);
    loop.poll_command();

    CHECK(active.config_ptr() == &cfg2);
    CHECK_EQ(active.config_ptr()->route_count, 20u);
    CHECK(cb.pending_config == nullptr);
}

// === Command sequencing ===

TEST(shard_control, sequential_commands) {
    // Send config update, consume it, then send JIT update, consume it.
    SmallLoop loop;
    loop.setup();

    RouteConfig cfg{};
    cfg.route_count = 42;
    PinnedConfigSlot active{};
    OpaqueJitCode* jit_code = nullptr;
    ShardControlBlock cb{};

    loop.config_ptr = &active;
    loop.jit_code_ptr = &jit_code;
    loop.control = &cb;

    // First: config reload.
    cb.pending_config.store(&cfg, std::memory_order_release);
    loop.poll_command();
    CHECK(active.config_ptr() == &cfg);
    CHECK(cb.pending_config == nullptr);

    // Second: JIT swap.
    OpaqueJitCode fake_jit{};
    cb.pending_jit.store(&fake_jit, std::memory_order_release);
    loop.poll_command();
    CHECK(jit_code == &fake_jit);
    CHECK(cb.pending_jit == nullptr);

    // Both were applied.
    CHECK(active.config_ptr() == &cfg);
    CHECK(jit_code == &fake_jit);
}

// === Stop behavior ===

TEST(shard_control, stop_does_not_affect_other_shards) {
    // Create two real shards. Stop one. Verify the other is still running.
    auto lfd1_result = create_listen_socket(0);
    REQUIRE(lfd1_result.has_value());
    i32 lfd1 = lfd1_result.value();

    auto lfd2_result = create_listen_socket(0);
    REQUIRE(lfd2_result.has_value());
    i32 lfd2 = lfd2_result.value();

    Shard<RealLoop> shard1;
    Shard<RealLoop> shard2;
    REQUIRE(shard1.init(0, lfd1).has_value());
    REQUIRE(shard2.init(1, lfd2).has_value());

    REQUIRE(shard1.spawn().has_value());
    REQUIRE(shard2.spawn().has_value());

    // Stop shard1.
    shard1.stop();
    shard1.join();

    // shard2 should still be running.
    CHECK(!shard1.loop->is_running());
    CHECK(shard2.loop->is_running());

    shard2.stop();
    shard2.join();

    shard1.shutdown();
    shard2.shutdown();
    close(lfd1);
    close(lfd2);
}

// === JIT pointer ===

TEST(shard_control, jit_swap_updates_ptr) {
    // Set jit_code_ptr, send JIT updates, verify the pointer was updated.
    SmallLoop loop;
    loop.setup();

    OpaqueJitCode* jit_code = nullptr;
    ShardControlBlock cb{};
    loop.jit_code_ptr = &jit_code;
    loop.control = &cb;

    OpaqueJitCode code_a{};
    OpaqueJitCode code_b{};

    // First swap.
    cb.pending_jit.store(&code_a, std::memory_order_release);
    loop.poll_command();
    CHECK(jit_code == &code_a);

    // Second swap overwrites.
    cb.pending_jit.store(&code_b, std::memory_order_release);
    loop.poll_command();
    CHECK(jit_code == &code_b);
}

// === Wake timeliness (real shard) ===

TEST(shard_control, command_processed_within_timer_tick) {
    // Spawn a real shard, send ReloadConfig with known config pointer.
    // Shard processes commands on each event loop iteration (timer tick = 1s).
    auto lfd_result = create_listen_socket(0);
    REQUIRE(lfd_result.has_value());
    i32 lfd = lfd_result.value();

    Shard<RealLoop> shard;
    REQUIRE(shard.init(0, lfd).has_value());
    CHECK(shard.active_config.config_ptr() == nullptr);

    REQUIRE(shard.spawn().has_value());

    void* cfg_mem = mmap(
        nullptr, sizeof(RouteConfig), PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    REQUIRE(cfg_mem != MAP_FAILED);
    auto* cfg = new (cfg_mem) RouteConfig();
    cfg->route_count = 123;

    shard.reload_config_unchecked(cfg);

    // Sleep 1.5s — shard processes on next timer tick (~1s interval).
    struct timespec ts = {1, 500000000L};
    nanosleep(&ts, nullptr);

    const RouteConfig* cur = shard.active_config.config_ptr();
    CHECK(cur == cfg);
    CHECK_EQ(cur->route_count, 123u);

    shard.stop();
    shard.join();
    shard.shutdown();
    close(lfd);
    munmap(cfg_mem, sizeof(RouteConfig));
}

// === Edge cases ===

TEST_F(RealLoopF, poll_command_without_config_ptr) {
    REQUIRE(self.ok);
    ShardControlBlock cb{};
    self.loop->control = &cb;
    self.loop->config_ptr = nullptr;

    RouteConfig cfg{};
    cfg.route_count = 50;
    cb.pending_config.store(&cfg, std::memory_order_release);

    self.loop->poll_command();
    CHECK(cb.pending_config == nullptr);
}

TEST_F(RealLoopF, poll_command_without_jit_ptr) {
    REQUIRE(self.ok);
    ShardControlBlock cb{};
    self.loop->control = &cb;
    self.loop->jit_code_ptr = nullptr;

    OpaqueJitCode fake_code{};
    cb.pending_jit.store(&fake_code, std::memory_order_release);

    self.loop->poll_command();
    CHECK(cb.pending_jit == nullptr);
}

// === Direct apply when shard not running ===

TEST_F(ShardF, reload_before_spawn_applies_directly) {
    REQUIRE(self.ok);
    RouteConfig cfg{};
    self.shard.reload_config_unchecked(&cfg);
    CHECK_EQ(self.shard.active_config.config_ptr(), &cfg);
}

TEST_F(ShardF, swap_jit_before_spawn_applies_directly) {
    REQUIRE(self.ok);
    OpaqueJitCode dummy{};
    self.shard.swap_jit(&dummy);
    CHECK_EQ(self.shard.jit_code, &dummy);
}

TEST(shard_control, reload_after_stop_applies_directly) {
    // Spawn, stop, join, then reload — should not hang.
    Shard<RealLoop> s;
    auto lfd_result = create_listen_socket(0);
    REQUIRE(lfd_result.has_value());
    i32 lfd = lfd_result.value();
    auto rc = s.init(0, lfd);
    REQUIRE(rc.has_value());

    s.spawn(false);
    s.stop();
    s.join();

    RouteConfig cfg{};
    s.reload_config_unchecked(&cfg);  // must not hang
    CHECK_EQ(s.active_config.config_ptr(), &cfg);

    s.shutdown();
    close(lfd);
}

// === Seed active_config from route_config in spawn ===

TEST(shard_control, spawn_seeds_active_config_from_route_config) {
    // route_config is set after init(), before spawn().
    // active_config should reflect it after spawn.
    auto lfd_result = create_listen_socket(0);
    REQUIRE(lfd_result.has_value());
    i32 lfd = lfd_result.value();

    Shard<RealLoop> s;
    auto rc = s.init(0, lfd);
    REQUIRE(rc.has_value());

    // route_config set AFTER init, BEFORE spawn (standard pattern).
    RouteConfig cfg{};
    cfg.route_count = 42;
    s.route_config = PinnedConfigSlot::borrowed(&cfg);

    REQUIRE(s.spawn(false).has_value());

    // active_config should be seeded from route_config.
    CHECK_EQ(s.active_config.config_ptr(), &cfg);

    s.stop();
    s.join();
    s.shutdown();
    close(lfd);
}

// === Reload between stop and join ===

TEST(shard_control, reload_after_stop_before_join) {
    // stop() → reload_config() → join(): must not deadlock,
    // and the reload must take effect.
    auto lfd_result = create_listen_socket(0);
    REQUIRE(lfd_result.has_value());
    i32 lfd = lfd_result.value();

    Shard<RealLoop> s;
    REQUIRE(s.init(0, lfd).has_value());
    REQUIRE(s.spawn(false).has_value());

    s.stop();
    // Shard thread is exiting or has exited.
    // Sleep briefly to let it finish its final iteration.
    struct timespec ts = {0, 100000000L};  // 100ms
    nanosleep(&ts, nullptr);

    RouteConfig new_cfg{};
    new_cfg.route_count = 99;
    s.reload_config_unchecked(&new_cfg);  // must not deadlock

    s.join();

    // After join, reload should have taken effect.
    CHECK_EQ(s.active_config.config_ptr(), &new_cfg);

    s.shutdown();
    close(lfd);
}

// === Stale command drained on join ===

TEST(shard_control, join_clears_stale_pending_without_overwrite) {
    // reload(A) → stop → reload(B) overwrites A in pending → join applies B.
    // With atomic pointer exchange, B is the latest store. join() picks it up.
    auto lfd_result = create_listen_socket(0);
    REQUIRE(lfd_result.has_value());
    i32 lfd = lfd_result.value();

    Shard<RealLoop> s;
    REQUIRE(s.init(0, lfd).has_value());
    REQUIRE(s.spawn(false).has_value());

    RouteConfig old_cfg{};
    old_cfg.route_count = 77;
    s.reload_config_unchecked(&old_cfg);  // queue via control block (thread_spawned=true)
    s.stop();

    // thread_spawned is still true, so this overwrites old_cfg in pending_config.
    RouteConfig new_cfg{};
    new_cfg.route_count = 99;
    s.reload_config_unchecked(&new_cfg);

    s.join();  // applies whatever is pending (new_cfg, since it overwrote old_cfg)

    CHECK_EQ(s.active_config.config_ptr(), &new_cfg);
    CHECK_EQ(s.active_config.config_ptr()->route_count, 99u);

    s.shutdown();
    close(lfd);
}

// === Idle upstream pool drained on stopped-shard reload paths ===
//
// poll_command() drains the idle pool on every config adopt, but that only runs
// on the shard thread. A reload applied while the shard is NOT running (direct
// apply in reload_config, or pending-apply in join) must drain too — otherwise
// idle fds parked under the OLD config survive into the new config and could be
// handed out for a now-different (upstream_id, backend_idx). These exercise the
// real RealLoop + real UpstreamPool wired by Shard::init().

TEST_F(ShardF, reload_before_spawn_drains_idle_pool) {
    REQUIRE(self.ok);
    REQUIRE(self.shard.upstream != nullptr);
    // Park a live fd as though a prior config had pooled it.
    const i32 fd = UpstreamPool::create_socket();
    REQUIRE(fd >= 0);
    REQUIRE(self.shard.upstream->put_idle(fd, /*upstream_id=*/1, /*backend_idx=*/0, /*now_sec=*/0));
    CHECK_EQ(self.shard.upstream->idle_count, 1u);

    RouteConfig cfg{};
    self.shard.reload_config_unchecked(&cfg);  // not-running direct-apply path
    CHECK_EQ(self.shard.active_config.config_ptr(), &cfg);
    CHECK_EQ(self.shard.upstream->idle_count, 0u);  // drained (fd closed by drain())
}

// === Graceful-drain pool teardown stays on the shard thread (F2) ===
//
// RealLoop::drain(period) runs on the CONTROL/caller thread (Shard::drain).
// It must NOT mutate the share-nothing UpstreamPool: the shard's event-loop thread
// may concurrently be in take_idle/put_idle/sweep, and touching the pool here would
// race fd reuse and corrupt idle_count/free_stack. The pool is instead emptied on the
// shard thread, in run()'s drain block (which calls upstream->drain()). This verifies
// the control-thread drain() leaves the pool intact and only flips draining_; the
// shard-thread step (modeled by the explicit upstream->drain() below) is what closes
// the parked fds — guaranteeing a draining shard ends with no open pooled fds.
TEST_F(ShardF, drain_defers_idle_pool_teardown_to_shard_thread) {
    REQUIRE(self.ok);
    REQUIRE(self.shard.upstream != nullptr);
    REQUIRE(self.shard.loop != nullptr);
    const i32 fd = UpstreamPool::create_socket();
    REQUIRE(fd >= 0);
    REQUIRE(self.shard.upstream->put_idle(fd, /*upstream_id=*/1, /*backend_idx=*/0, /*now_sec=*/0));
    CHECK_EQ(self.shard.upstream->idle_count, 1u);

    self.shard.loop->drain(0);  // control-thread method (Shard::drain → loop->drain)
    CHECK(self.shard.loop->is_draining());
    CHECK_EQ(self.shard.upstream->idle_count, 1u);  // pool untouched — no cross-thread race

    // What run()'s drain block does on the shard thread, the first time it observes
    // draining_: empty the pool. Closes the parked fd; idle_count → 0.
    self.shard.upstream->drain();
    CHECK_EQ(self.shard.upstream->idle_count, 0u);
}

TEST(shard_control, reload_after_join_drains_idle_pool) {
    // spawn → stop → join → reload: direct-apply path (thread_spawned=false).
    auto lfd_result = create_listen_socket(0);
    REQUIRE(lfd_result.has_value());
    i32 lfd = lfd_result.value();

    Shard<RealLoop> s;
    REQUIRE(s.init(0, lfd).has_value());
    REQUIRE(s.spawn(false).has_value());
    s.stop();
    s.join();  // thread gone — no race touching the pool from the main thread

    REQUIRE(s.upstream != nullptr);
    const i32 fd = UpstreamPool::create_socket();
    REQUIRE(fd >= 0);
    REQUIRE(s.upstream->put_idle(fd, /*upstream_id=*/2, /*backend_idx=*/1, /*now_sec=*/0));
    CHECK_EQ(s.upstream->idle_count, 1u);

    RouteConfig cfg{};
    cfg.route_count = 7;
    s.reload_config_unchecked(&cfg);  // direct apply (not running)
    CHECK_EQ(s.active_config.config_ptr(), &cfg);
    CHECK_EQ(s.upstream->idle_count, 0u);  // drained

    s.shutdown();
    close(lfd);
}

TEST(shard_control, join_applies_pending_reload_drains_idle_pool) {
    // spawn → stop → (let thread exit) → reload (queues to pending) → join applies
    // + drains. Exercises the join() pending-apply branch's drain.
    auto lfd_result = create_listen_socket(0);
    REQUIRE(lfd_result.has_value());
    i32 lfd = lfd_result.value();

    Shard<RealLoop> s;
    REQUIRE(s.init(0, lfd).has_value());
    REQUIRE(s.spawn(false).has_value());
    s.stop();
    // Let the thread fully exit so its final poll_command() can't consume the
    // reload — forcing the join() pending-apply path to be the one that drains.
    struct timespec ts = {0, 100000000L};  // 100ms
    nanosleep(&ts, nullptr);

    REQUIRE(s.upstream != nullptr);
    const i32 fd = UpstreamPool::create_socket();
    REQUIRE(fd >= 0);
    REQUIRE(s.upstream->put_idle(fd, /*upstream_id=*/3, /*backend_idx=*/0, /*now_sec=*/0));
    CHECK_EQ(s.upstream->idle_count, 1u);

    RouteConfig new_cfg{};
    new_cfg.route_count = 99;
    s.reload_config_unchecked(&new_cfg);  // thread_spawned still true → queues to pending_config

    s.join();  // applies new_cfg AND drains the pool
    CHECK_EQ(s.active_config.config_ptr(), &new_cfg);
    CHECK_EQ(s.upstream->idle_count, 0u);  // drained on the pending-apply path

    s.shutdown();
    close(lfd);
}

// === Epoch via timer close ===

TEST_F(EpochLoopF, leave_on_timer_close) {
    self.loop.inject_and_dispatch(make_ev(0, IoEventType::Accept, 42));
    auto* c = self.loop.find_fd(42);
    REQUIRE(c != nullptr);
    CHECK_EQ(self.ep.epoch, 0u);

    u32 cid = c->id;
    REQUIRE(self.dispatch_complete_request(*c));
    CHECK_EQ(self.ep.epoch, 1u);

    // Move to current timer slot, then fire timer.tick() → close → epoch_leave.
    self.loop.timer.refresh(c, 0);
    self.loop.inject_and_dispatch(make_ev(0, IoEventType::Timeout, 1));
    CHECK_EQ(self.ep.epoch, 2u);
    CHECK_EQ(self.loop.conns[cid].fd, -1);
}

TEST_F(EpochLoopF, concurrent_requests) {
    // Two connections: recv on both (2 enters), send both (2 leaves) → epoch=4.
    self.loop.inject_and_dispatch(make_ev(0, IoEventType::Accept, 42));
    auto* c1 = self.loop.find_fd(42);
    REQUIRE(c1 != nullptr);

    self.loop.inject_and_dispatch(make_ev(0, IoEventType::Accept, 43));
    auto* c2 = self.loop.find_fd(43);
    REQUIRE(c2 != nullptr);

    CHECK_EQ(self.ep.epoch, 0u);

    REQUIRE(self.dispatch_complete_request(*c1));
    CHECK_EQ(self.ep.epoch, 1u);
    REQUIRE(self.dispatch_complete_request(*c2));
    CHECK_EQ(self.ep.epoch, 2u);

    self.loop.inject_and_dispatch(
        make_ev(c1->id, IoEventType::Send, static_cast<i32>(c1->send_buf.len())));
    CHECK_EQ(self.ep.epoch, 3u);
    self.loop.inject_and_dispatch(
        make_ev(c2->id, IoEventType::Send, static_cast<i32>(c2->send_buf.len())));
    CHECK_EQ(self.ep.epoch, 4u);
}

TEST_F(EpochLoopF, monotonic_under_load) {
    // 5 full request cycles → epoch = 10.
    for (const auto i : ::safecpp::checked_index_range<5>::constant<5>()) {
        auto fake_fd = test::checked_test_sum<int>(100, i.to<unsigned>());
        self.loop.inject_and_dispatch(make_ev(0, IoEventType::Accept, fake_fd));
        auto* c = self.loop.find_fd(fake_fd);
        REQUIRE(c != nullptr);

        REQUIRE(self.dispatch_complete_request(*c));
        CHECK_EQ(self.ep.epoch,
                 test::checked_test_sum(test::checked_test_product(i.to<unsigned>(), 2), 1));

        self.loop.inject_and_dispatch(
            make_ev(c->id, IoEventType::Send, static_cast<i32>(c->send_buf.len())));
        CHECK_EQ(self.ep.epoch,
                 test::checked_test_sum(test::checked_test_product(i.to<unsigned>(), 2), 2));
    }
    CHECK_EQ(self.ep.epoch, 10u);
}

// === Config pointer updates after multiple reloads ===

TEST(shard_control, config_ptr_updates_after_reload) {
    // Wire SmallLoop with config_ptr → active RouteConfig. Set initial config.
    // Send config update with new config. Call poll_command. Verify
    // *config_ptr now points to new config. Send ANOTHER update. Verify
    // updated again.
    SmallLoop loop;
    loop.setup();

    MappedArray<RouteConfig> configs;
    REQUIRE(configs.init(3).has_value());
    RouteConfig& cfg1 = configs[0];
    cfg1.route_count = 10;
    RouteConfig& cfg2 = configs[1];
    cfg2.route_count = 20;
    RouteConfig& cfg3 = configs[2];
    cfg3.route_count = 30;

    PinnedConfigSlot active = PinnedConfigSlot::borrowed(&cfg1);
    ShardControlBlock cb{};

    loop.config_ptr = &active;
    loop.control = &cb;

    CHECK(active.config_ptr() == &cfg1);
    CHECK_EQ(active.config_ptr()->route_count, 10u);

    // First reload: cfg1 → cfg2.
    cb.pending_config.store(&cfg2, std::memory_order_release);
    loop.poll_command();

    CHECK(active.config_ptr() == &cfg2);
    CHECK_EQ(active.config_ptr()->route_count, 20u);
    CHECK(cb.pending_config == nullptr);

    // Second reload: cfg2 → cfg3.
    cb.pending_config.store(&cfg3, std::memory_order_release);
    loop.poll_command();

    CHECK(active.config_ptr() == &cfg3);
    CHECK_EQ(active.config_ptr()->route_count, 30u);
    CHECK(cb.pending_config == nullptr);
}

// === Swap JIT after stop before join ===

TEST(shard_control, swap_jit_after_stop_before_join) {
    // Create real shard, spawn, stop, sleep 100ms, swap_jit(new ptr), join.
    // Verify jit_code == new ptr. (Mirrors reload_after_stop_before_join
    // but for JIT.)
    auto lfd_result = create_listen_socket(0);
    REQUIRE(lfd_result.has_value());
    i32 lfd = lfd_result.value();

    Shard<RealLoop> shard;
    REQUIRE(shard.init(0, lfd).has_value());
    REQUIRE(shard.spawn(false).has_value());

    shard.stop();
    // Shard thread is exiting or has exited.
    // Sleep briefly to let it finish its final iteration.
    struct timespec ts = {0, 100000000L};  // 100ms
    nanosleep(&ts, nullptr);

    OpaqueJitCode fake_jit{};   // NOP
    shard.swap_jit(&fake_jit);  // must not deadlock

    shard.join();

    // After join, swap should have taken effect.
    CHECK(shard.jit_code == &fake_jit);

    shard.shutdown();
    close(lfd);
}

// === Fire-and-forget overwrite: last write wins ===

TEST(shard_control, consecutive_reload_last_wins) {
    // Two rapid reload_config calls before shard polls.
    // Only the second config should be applied.
    SmallLoop loop;
    loop.setup();

    PinnedConfigSlot active{};
    ShardControlBlock cb{};
    loop.config_ptr = &active;
    loop.control = &cb;

    MappedArray<RouteConfig> configs;
    REQUIRE(configs.init(2).has_value());
    configs.construct_to(2);
    RouteConfig& cfg1 = configs[0];
    cfg1.route_count = 11;
    RouteConfig& cfg2 = configs[1];
    cfg2.route_count = 22;

    // Two writes, no poll in between — second overwrites first.
    cb.pending_config.store(&cfg1, std::memory_order_release);
    cb.pending_config.store(&cfg2, std::memory_order_release);

    loop.poll_command();
    CHECK_EQ(active.config_ptr(), &cfg2);
    CHECK_EQ(active.config_ptr()->route_count, 22u);
}

TEST(shard_control, consecutive_swap_jit_last_wins) {
    SmallLoop loop;
    loop.setup();

    OpaqueJitCode* active_jit = nullptr;
    ShardControlBlock cb{};
    loop.jit_code_ptr = &active_jit;
    loop.control = &cb;

    OpaqueJitCode jit1{};
    OpaqueJitCode jit2{};

    cb.pending_jit.store(&jit1, std::memory_order_release);
    cb.pending_jit.store(&jit2, std::memory_order_release);

    loop.poll_command();
    CHECK_EQ(active_jit, &jit2);
}

// === Lifecycle: reload after join applies directly ===

TEST(shard_control, reload_after_join_applies_directly) {
    auto lfd_result = create_listen_socket(0);
    REQUIRE(lfd_result.has_value());
    i32 lfd = lfd_result.value();

    Shard<RealLoop> s;
    REQUIRE(s.init(0, lfd).has_value());
    REQUIRE(s.spawn(false).has_value());
    s.stop();
    s.join();

    // After join, thread_spawned=false. reload should apply directly.
    RouteConfig cfg{};
    cfg.route_count = 88;
    REQUIRE(s.reload_config_unchecked(&cfg));
    CHECK_EQ(s.active_config.config_ptr(), &cfg);

    s.shutdown();
    close(lfd);
}

// === Epoch: force_close_all during drain deadline ===

TEST_F(EpochLoopF, leave_on_force_close_all) {
    // Simulate drain deadline: force_close_all closes all connections.
    self.loop.inject_and_dispatch(make_ev(0, IoEventType::Accept, 42));
    self.loop.inject_and_dispatch(make_ev(0, IoEventType::Accept, 43));
    auto* c1 = self.loop.find_fd(42);
    auto* c2 = self.loop.find_fd(43);
    REQUIRE(c1 != nullptr);
    REQUIRE(c2 != nullptr);

    REQUIRE(self.dispatch_complete_request(*c1));
    REQUIRE(self.dispatch_complete_request(*c2));
    CHECK_EQ(self.ep.epoch, 2u);

    self.loop.close_conn(*c1);
    self.loop.close_conn(*c2);
    CHECK_EQ(self.ep.epoch, 4u);
    CHECK_EQ(self.loop.conns[c1->id].fd, -1);
    CHECK_EQ(self.loop.conns[c2->id].fd, -1);
}

// === Fire-and-forget: real shard config+jit simultaneous ===

TEST(shard_control, real_shard_simultaneous_config_and_jit) {
    auto lfd_result = create_listen_socket(0);
    REQUIRE(lfd_result.has_value());
    i32 lfd = lfd_result.value();

    Shard<RealLoop> shard;
    REQUIRE(shard.init(0, lfd).has_value());
    REQUIRE(shard.spawn(false).has_value());

    void* cfg_mem = mmap(
        nullptr, sizeof(RouteConfig), PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    REQUIRE(cfg_mem != MAP_FAILED);
    auto* cfg = new (cfg_mem) RouteConfig();
    cfg->route_count = 55;

    OpaqueJitCode fake_jit{};

    // Fire both simultaneously.
    shard.reload_config_unchecked(cfg);
    shard.swap_jit(&fake_jit);

    // Poll until both applied (up to 2s).
    for ([[maybe_unused]] const auto i : ::safecpp::checked_index_range<2000>::constant<2000>()) {
        const RouteConfig* cur_cfg = shard.active_config.config_ptr();
        OpaqueJitCode* cur_jit = shard.jit_code;
        if (cur_cfg == cfg && cur_jit == &fake_jit) break;
        usleep(1000);
    }

    CHECK_EQ(shard.active_config.config_ptr(), cfg);
    CHECK_EQ(shard.jit_code, &fake_jit);

    shard.stop();
    shard.join();
    shard.shutdown();
    close(lfd);
    cfg->~RouteConfig();
    munmap(cfg_mem, sizeof(RouteConfig));
}

// === Shard capture control ===

TEST_F(ShardF, capture_enable_before_spawn) {
    REQUIRE(self.ok);
    CaptureRing* ring = self.shard.enable_capture();
    REQUIRE(ring != nullptr);
    CHECK_EQ(self.shard.capture_ring, ring);
    CHECK_EQ(self.shard.loop->capture_ring, ring);
}

TEST_F(ShardF, capture_enable_returns_existing) {
    REQUIRE(self.ok);
    CaptureRing* ring1 = self.shard.enable_capture();
    CaptureRing* ring2 = self.shard.enable_capture();
    CHECK_EQ(ring1, ring2);
}

TEST_F(ShardF, capture_disable_before_spawn) {
    REQUIRE(self.ok);
    self.shard.enable_capture();
    CHECK(self.shard.loop->capture_ring != nullptr);
    self.shard.disable_capture();
    CHECK(self.shard.loop->capture_ring == nullptr);
    CHECK(self.shard.capture_ring != nullptr);
}

TEST_F(ShardF, capture_free_ring_idempotent) {
    REQUIRE(self.ok);
    self.shard.free_capture_ring();
    CHECK(self.shard.capture_ring == nullptr);
    self.shard.enable_capture();
    self.shard.free_capture_ring();
    self.shard.free_capture_ring();
    CHECK(self.shard.capture_ring == nullptr);
}

TEST(shard_capture, enable_after_spawn_via_control_block) {
    auto lfd_result = create_listen_socket(0);
    REQUIRE(lfd_result.has_value());
    i32 lfd = lfd_result.value();
    u16 port = get_port(lfd);
    Shard<RealLoop> shard;
    REQUIRE(shard.init(0, lfd).has_value());
    REQUIRE(shard.spawn().has_value());
    CaptureRing* ring = shard.enable_capture();
    REQUIRE(ring != nullptr);
    // Connect a dummy client to wake epoll_wait so poll_command() runs.
    i32 dummy = connect_to(port);
    for ([[maybe_unused]] const auto i : ::safecpp::checked_index_range<2000>::constant<2000>()) {
        if (shard.loop->capture_ring == ring) break;
        usleep(1000);
    }
    if (dummy >= 0) close(dummy);
    CHECK_EQ(shard.loop->capture_ring, ring);
    CHECK(shard.loop->capture_region_ != nullptr);
    shard.stop();
    shard.join();
    shard.shutdown();
    close(lfd);
}

TEST(shard_capture, disable_after_spawn_via_control_block) {
    auto lfd_result = create_listen_socket(0);
    REQUIRE(lfd_result.has_value());
    i32 lfd = lfd_result.value();
    u16 port = get_port(lfd);
    Shard<RealLoop> shard;
    REQUIRE(shard.init(0, lfd).has_value());
    REQUIRE(shard.spawn().has_value());
    CaptureRing* ring = shard.enable_capture();
    REQUIRE(ring != nullptr);
    // Dummy connection to wake epoll_wait for poll_command.
    i32 dummy = connect_to(port);
    for ([[maybe_unused]] const auto i : ::safecpp::checked_index_range<2000>::constant<2000>()) {
        if (shard.loop->capture_ring == ring) break;
        usleep(1000);
    }
    shard.disable_capture();
    // Another dummy to wake for disable poll_command.
    i32 dummy2 = connect_to(port);
    for ([[maybe_unused]] const auto i : ::safecpp::checked_index_range<2000>::constant<2000>()) {
        if (shard.loop->capture_ring == nullptr) break;
        usleep(1000);
    }
    if (dummy >= 0) close(dummy);
    if (dummy2 >= 0) close(dummy2);
    CHECK(shard.loop->capture_ring == nullptr);
    CHECK(shard.loop->capture_region_ != nullptr);
    shard.stop();
    shard.join();
    shard.shutdown();
    close(lfd);
}

TEST_F(ShardF, capture_shutdown_cleans_up) {
    REQUIRE(self.ok);
    self.shard.enable_capture();
    CHECK(self.shard.capture_ring != nullptr);
    // Manually call shutdown to verify cleanup, then update fixture-owned
    // state so TearDown() does not attempt to clean up the same resources.
    self.shard.shutdown();
    CHECK(self.shard.capture_ring == nullptr);
    if (self.lfd >= 0) {
        close(self.lfd);
        self.lfd = -1;
    }
    self.ok = false;
}

int main(int argc, char** argv) {
    return rut::test::run_all(argc, argv);
}

namespace {
template <typename Loop>
void rs256_reload_activates_only_the_adopting_shard(rut::test::TestCase* _tc) {
    test::Rs256Fixture old_key;
    test::Rs256Fixture new_key;
    REQUIRE(old_key.init());
    REQUIRE(new_key.init());
    Rs256Policies old_owner;
    Rs256Policies new_owner;
    REQUIRE(old_owner.load(&old_key.policy, 1));
    REQUIRE(new_owner.load(&new_key.policy, 1));
    MappedArray<RouteConfig> before_storage;
    MappedArray<RouteConfig> after_storage;
    MappedArray<Loop> loop_storage;
    REQUIRE(before_storage.init(1).has_value());
    REQUIRE(after_storage.init(1).has_value());
    REQUIRE(loop_storage.init(1).has_value());
    auto* before = before_storage.data();
    auto* after = after_storage.data();
    auto* loop = loop_storage.data();
    CHECK_EQ(remainder_const<alignof(RouteConfig)>(reinterpret_cast<uintptr_t>(before)), 0u);
    CHECK_EQ(remainder_const<alignof(RouteConfig)>(reinterpret_cast<uintptr_t>(after)), 0u);
    CHECK_EQ(remainder_const<alignof(Loop)>(reinterpret_cast<uintptr_t>(loop)), 0u);
    REQUIRE(before->add_rs256_configuration(old_key.policy));
    REQUIRE(after->add_rs256_configuration(new_key.policy));
    before->rs256 = &old_owner;
    after->rs256 = &new_owner;
    REQUIRE(before->activate_rs256(3));
    PinnedConfigSlot active = PinnedConfigSlot::borrowed(before);
    ShardControlBlock control;
    loop->shard_id = 3;
    loop->control = &control;
    loop->config_ptr = &active;
    control.pending_config.store(after, std::memory_order_release);
    loop->poll_command();
    CHECK(active.config_ptr() == after);
    CHECK(control.pending_config.load(std::memory_order_acquire) == nullptr);
    json::Document document;
    char payload[8192];
    char token[4096];
    i64 length = 0;
    auto verify = [&](Rs256Policies& owner, u32 shard, Str policy, Str jwt) {
        return owner.verify(
            shard, policy, document, jwt, 2000000000, payload, sizeof(payload), &length);
    };
    const Str old_token =
        old_key.sign(test::Rs256Fixture::header, test::Rs256Fixture::claims, token);
    CHECK(verify(old_owner, 3, old_key.policy, old_token));
    CHECK(!verify(new_owner, 3, new_key.policy, old_token));
    const Str new_token =
        new_key.sign(test::Rs256Fixture::header, test::Rs256Fixture::claims, token);
    CHECK(verify(new_owner, 3, new_key.policy, new_token));
    CHECK(!verify(new_owner, 2, new_key.policy, new_token));
    CHECK(!verify(old_owner, 3, old_key.policy, new_token));
}
}  // namespace

TEST(shard_control, rs256_reload_activates_epoll_shard_without_replacing_inflight_policy) {
    rs256_reload_activates_only_the_adopting_shard<RealLoop>(_tc);
}
#ifdef __linux__
TEST(shard_control, rs256_reload_activates_iouring_shard_without_replacing_inflight_policy) {
    rs256_reload_activates_only_the_adopting_shard<IoUringEventLoop>(_tc);
}
#endif

namespace {
template <typename Loop>
void es256_reload_cancels_retired_refresh(rut::test::TestCase* _tc) {
    struct Listener {
        i32 fd = -1;
        ~Listener() {
            if (fd >= 0) close(fd);
        }
    } listener;
    const auto socket = create_listen_socket(0);
    REQUIRE(socket.has_value());
    listener.fd = socket.value();
    test::Es256Fixture old_key, new_key;
    REQUIRE(old_key.init());
    REQUIRE(new_key.init());
    char configuration[4096];
    const int size = snprintf(
        configuration,
        sizeof(configuration),
        "%.*s,\"remoteJwks\":{\"address\":\"127.0.0.1\",\"port\":%u,"
        "\"serverName\":\"localhost\",\"ca\":\"%s\",\"path\":\"/keys\","
        "\"refreshSeconds\":1,\"maxAgeSeconds\":2,\"timeoutSeconds\":60}}",
        test::format_precision(::rut::test::checked_test_difference(old_key.policy.len.value(), 1)),
        old_key.policy.ptr,
        get_port(listener.fd),
        RUT_TESTDATA_DIR "/localhost_cert.pem");
    REQUIRE(size > 0 && static_cast<u32>(size) < sizeof(configuration));
    const Str remote{configuration, static_cast<u32>(size)};
    Es256Policies old_owner, new_owner;
    REQUIRE(old_owner.load(&remote, 1));
    REQUIRE(new_owner.load(&new_key.policy, 1));
    REQUIRE(old_owner.activate(3));
    REQUIRE(old_owner.activate(4));
    // The TCP listener deliberately never responds to the TLS handshake.
    old_owner.maintain(3);
    old_owner.maintain(4);
    REQUIRE(old_owner.fetch_busy(3));
    REQUIRE(old_owner.fetch_busy(4));
    MappedArray<RouteConfig> configs;
    MappedArray<Loop> loops;
    REQUIRE(configs.init(2).has_value());
    REQUIRE(loops.init(1).has_value());
    auto* before = &configs[0];
    auto* after = &configs[1];
    REQUIRE(before->add_es256_configuration(remote));
    REQUIRE(after->add_es256_configuration(new_key.policy));
    before->es256 = &old_owner;
    after->es256 = &new_owner;
    CHECK(before->jwks_fetch_busy(3));
    PinnedConfigSlot active = PinnedConfigSlot::borrowed(before);
    ShardControlBlock control;
    auto* loop = loops.data();
    loop->shard_id = 3;
    loop->control = &control;
    loop->config_ptr = &active;
    control.pending_config.store(after, std::memory_order_release);
    loop->poll_command();
    CHECK(active.config_ptr() == after);
    CHECK(!before->jwks_fetch_busy(3));
    CHECK(before->jwks_fetch_busy(4));
    before->cancel_jwks(4);
    CHECK(!before->jwks_fetch_busy(4));
    json::Document document;
    char token_bytes[4096], payload[8192];
    const Str token =
        new_key.sign(test::Es256Fixture::header, test::Es256Fixture::claims, token_bytes);
    REQUIRE(token.len.value());
    i64 length = 0;
    CHECK(new_owner.verify(
        3, new_key.policy, document, token, 2000000000, payload, sizeof(payload), &length));
    CHECK(!new_owner.verify(
        4, new_key.policy, document, token, 2000000000, payload, sizeof(payload), &length));
}
}  // namespace

TEST(shard_control, es256_reload_cancels_only_retired_epoll_shard_refresh) {
    es256_reload_cancels_retired_refresh<RealLoop>(_tc);
}
#ifdef __linux__
TEST(shard_control, es256_reload_cancels_only_retired_iouring_shard_refresh) {
    es256_reload_cancels_retired_refresh<IoUringEventLoop>(_tc);
}
#endif

TEST(shard_control, owned_jwt_configurations_remain_distinct_and_select_their_keys) {
    test::Rs256Fixture rs_first, rs_second;
    test::Es256Fixture es_first, es_second;
    REQUIRE(rs_first.init());
    REQUIRE(rs_second.init());
    REQUIRE(es_first.init());
    REQUIRE(es_second.init());
    MappedArray<RouteConfig> configs;
    REQUIRE(configs.init(1).has_value());
    RouteConfig& config = configs[0];
    REQUIRE(config.add_rs256_configuration(rs_first.policy));
    REQUIRE(config.add_rs256_configuration(rs_second.policy));
    REQUIRE(config.add_es256_configuration(es_first.policy));
    REQUIRE(config.add_es256_configuration(es_second.policy));
    CHECK(config.rs256_configurations[0].eq(rs_first.policy));
    CHECK(config.rs256_configurations[1].eq(rs_second.policy));
    CHECK(config.es256_configurations[0].eq(es_first.policy));
    CHECK(config.es256_configurations[1].eq(es_second.policy));
    CHECK(config.rs256_configurations[0].ptr + config.rs256_configurations[0].len.value() <=
          config.rs256_configurations[1].ptr);
    CHECK(config.es256_configurations[0].ptr + config.es256_configurations[0].len.value() <=
          config.es256_configurations[1].ptr);
    Rs256Policies rs;
    Es256Policies es;
    REQUIRE(rs.load(config.rs256_configurations, config.rs256_configuration_count));
    REQUIRE(es.load(config.es256_configurations, config.es256_configuration_count));
    REQUIRE(rs.activate(0));
    REQUIRE(es.activate(0));
    json::Document document;
    char token_bytes[4096], payload[8192];
    i64 length = 0;
    Str token = rs_first.sign(test::Rs256Fixture::header, test::Rs256Fixture::claims, token_bytes);
    REQUIRE(token.len.value() != 0);
    CHECK(rs.verify(0,
                    config.rs256_configurations[0],
                    document,
                    token,
                    2000000000,
                    payload,
                    sizeof(payload),
                    &length));
    CHECK(!rs.verify(0,
                     config.rs256_configurations[1],
                     document,
                     token,
                     2000000000,
                     payload,
                     sizeof(payload),
                     &length));
    token = es_first.sign(test::Es256Fixture::header, test::Es256Fixture::claims, token_bytes);
    REQUIRE(token.len.value() != 0);
    CHECK(es.verify(0,
                    config.es256_configurations[0],
                    document,
                    token,
                    2000000000,
                    payload,
                    sizeof(payload),
                    &length));
    CHECK(!es.verify(0,
                     config.es256_configurations[1],
                     document,
                     token,
                     2000000000,
                     payload,
                     sizeof(payload),
                     &length));
}

struct CacheRetryLoop : RealLoop {
    static inline bool fail_init = true;
    core::Expected<void, Error> init(decltype(Shard<RealLoop>::id) shard_id,
                                     decltype(Shard<RealLoop>::listen_fd) listen_fd,
                                     decltype(Shard<RealLoop>::id) prealloc) {
        if (fail_init) {
            fail_init = false;
            return core::make_unexpected(Error::make(EINVAL, Error::Source::Mmap));
        }
        return RealLoop::init(shard_id, listen_fd, prealloc);
    }
};

TEST(shard_control, cache_allocation_rolled_back_after_loop_failure) {
    auto lfd = create_listen_socket(0);
    REQUIRE(lfd.has_value());
    Shard<CacheRetryLoop> shard;
    CacheRetryLoop::fail_init = true;
    CHECK(!shard.init(0, lfd.value(), 0, kDefaultConnectionCapacity, UpstreamPool::kMaxConns, 4));
    CHECK(!shard.http_cache.initialized());
    REQUIRE(shard.init(0, lfd.value(), 0, kDefaultConnectionCapacity, UpstreamPool::kMaxConns, 4));
    HttpCache::Key key{};
    key.eligible = true;
    key.bytes[0] = 'x';
    key.len = 1;
    u8 output[HttpCache::kMaxResponse]{};
    i64 written = 0;
    HttpCache::Token token;
    REQUIRE(shard.http_cache[0].begin(key, 10, 1, false, output, sizeof(output), &written, token) ==
            HttpCache::Result::Miss);
    auto duplicate =
        shard.init(0, lfd.value(), 0, kDefaultConnectionCapacity, UpstreamPool::kMaxConns, 4);
    REQUIRE(!duplicate);
    CHECK(duplicate.error().code == EBUSY);
    REQUIRE(shard.http_cache.initialized());
    CHECK(shard.http_cache[0].pending(token));
    shard.http_cache[0].cancel(token);
    shard.shutdown();
    close(lfd.value());
}

TEST(shard_control, tracked_ticket_claim_cancel_and_aba) {
    ShardControlBlock control{};
    MappedArray<RouteConfig> configs;
    REQUIRE(configs.init(1).has_value());
    auto* cfg = configs.data();
    CHECK_FALSE(control.queue_tracked(nullptr, 1));
    CHECK_FALSE(control.queue_tracked(cfg, 0));
    CHECK_FALSE(control.queue_tracked(cfg, (u64{1} << 61) + 1));
    REQUIRE(control.queue_tracked(cfg, 1));
    CHECK_FALSE(control.cancel_tracked((u64{1} << 61) + 1));
    CHECK(control.tracked_phase(1) == TrackedConfigPhase::Queued);
    CHECK_FALSE(control.queue_tracked(cfg, 2));
    REQUIRE(control.cancel_tracked(1));
    CHECK(control.tracked_phase(1) == TrackedConfigPhase::Cancelled);
    u64 ticket = 0;
    CHECK(control.claim_tracked(&ticket) == nullptr);
    CHECK_EQ(ticket, 0u);
    REQUIRE(control.consume_tracked(1));
    CHECK(control.tracked_phase(1) == TrackedConfigPhase::Stale);
    CHECK_FALSE(control.queue_tracked(cfg, 1));
    REQUIRE(control.queue_tracked(cfg, 2));
    CHECK(control.claim_tracked(nullptr) == nullptr);
    CHECK(control.claim_tracked(&ticket) == cfg);
    CHECK_EQ(ticket, 2u);
    CHECK_FALSE(control.cancel_tracked(2));
    control.finish_tracked(1, true);
    control.finish_tracked((u64{1} << 61) + 2, true);
    CHECK(control.tracked_phase(2) == TrackedConfigPhase::Installing);
    control.finish_tracked(2, true);
    CHECK(control.tracked_phase(2) == TrackedConfigPhase::Installed);
    REQUIRE(control.consume_tracked(2));
    CHECK_FALSE(control.consume_tracked(2));
    REQUIRE(control.queue_tracked(cfg, 3));
    control.stop_queued_tracked();
    CHECK(control.tracked_phase(3) == TrackedConfigPhase::Stopped);
    REQUIRE(control.consume_tracked(3));
    const u64 last = ShardControlBlock::kTrackedMaxTicket;
    REQUIRE(control.queue_tracked(cfg, last));
    REQUIRE(control.cancel_tracked(last));
    REQUIRE(control.consume_tracked(last));
    CHECK_FALSE(control.queue_tracked(cfg, last));
}

namespace {
template <typename Loop>
void tracked_poll_install(rut::test::TestCase* _tc) {
    MappedArray<Loop> storage;
    MappedArray<RouteConfig> configs;
    REQUIRE(storage.init(1).has_value());
    REQUIRE(configs.init(2).has_value());
    auto* loop = storage.data();
    auto* before = &configs.data()[0];
    auto* after = &configs.data()[1];
    ShardControlBlock control{};
    PinnedConfigSlot active = PinnedConfigSlot::borrowed(nullptr);
    loop->control = &control;
    loop->config_ptr = &active;
    MappedArray<UpstreamPool> pool_storage;
    REQUIRE(pool_storage.init(1).has_value());
    auto* pool = pool_storage.data();
    pool->init();
    loop->upstream = pool;
    control.pending_config.store(before, std::memory_order_release);
    CHECK_FALSE(control.queue_tracked(after, 1));
    loop->poll_command();
    CHECK(active.config_ptr() == before);
    const auto fd = UpstreamPool::create_socket();
    REQUIRE(fd >= 0);
    REQUIRE(pool->put_idle(fd, 1, 0, 0));
    REQUIRE(control.queue_tracked(after, 1));
    loop->poll_command();
    CHECK(pool->idle_count.load(std::memory_order_acquire) == 0);
    CHECK(active.config_ptr() == after);
    CHECK(control.tracked_phase(1) == TrackedConfigPhase::Installed);
    REQUIRE(control.consume_tracked(1));
    loop->config_ptr = nullptr;
    REQUIRE(control.queue_tracked(before, 2));
    loop->poll_command();
    CHECK(control.tracked_phase(2) == TrackedConfigPhase::Failed);
    REQUIRE(control.consume_tracked(2));
    loop->config_ptr = &active;
    REQUIRE(control.queue_tracked(before, 3));
    control.tracked_cfg.store(nullptr, std::memory_order_release);
    loop->poll_command();
    CHECK(control.tracked_phase(3) == TrackedConfigPhase::Failed);
    REQUIRE(control.consume_tracked(3));
}
}  // namespace

TEST(shard_control, tracked_install_epoll_or_kqueue) {
    tracked_poll_install<RealLoop>(_tc);
}
#ifdef __linux__
TEST(shard_control, tracked_install_iouring) {
    tracked_poll_install<IoUringEventLoop>(_tc);
}
#endif

TEST_F(ShardF, tracked_requires_spawn_and_blocks_legacy_until_consumed) {
    REQUIRE(self.ok);
    MappedArray<RouteConfig> configs;
    REQUIRE(configs.init(2).has_value());
    auto* cfg = &configs.data()[0];
    auto* invalid = &configs.data()[1];
    REQUIRE(invalid->add_timer(
        "t", 1, 1000, [](void*, jit::HandlerCtx*, const u8*, auto, void*) -> u64 { return 0; }, 5));
    CHECK_FALSE(self.shard.queue_tracked_config(cfg, 1, 1));
    // stop before spawn makes run skip its polling loop deterministically.
    self.shard.stop();
    REQUIRE(self.shard.spawn(false).has_value());
    CHECK_FALSE(self.shard.queue_tracked_config(cfg, -1, 1));
    CHECK_FALSE(self.shard.queue_tracked_config(cfg, i64{UINT32_MAX} + 1, 1));
    CHECK_FALSE(self.shard.queue_tracked_config(nullptr, 1, 1));
    CHECK_FALSE(self.shard.queue_tracked_config(invalid, 1, 1));
    self.shard.control.pending_config.store(cfg, std::memory_order_release);
    CHECK_FALSE(self.shard.queue_tracked_config(cfg, 1, 1));
    self.shard.control.pending_config.store(nullptr, std::memory_order_release);
    REQUIRE(self.shard.queue_tracked_config(cfg, 1, 1));
    CHECK_FALSE(self.shard.reload_config_unchecked(cfg));
    self.shard.join();
    CHECK(self.shard.control.tracked_phase(1) == TrackedConfigPhase::Stopped);
    CHECK_FALSE(self.shard.reload_config_unchecked(cfg));
    REQUIRE(self.shard.control.consume_tracked(1));
    CHECK(self.shard.reload_config_unchecked(cfg));
    self.shard.active_config.set_borrowed(nullptr);
}

TEST_F(ShardF, tracked_real_spawn_installs_and_retains_result) {
    REQUIRE(self.ok);
    MappedArray<RouteConfig> configs;
    REQUIRE(configs.init(1).has_value());
    auto* cfg = configs.data();
    REQUIRE(self.shard.spawn(false).has_value());
    const bool queued = self.shard.queue_tracked_config(cfg, 1, 1);
    for ([[maybe_unused]] const auto attempt : checked_index_range<300>::constant<300>()) {
        if (self.shard.control.tracked_phase(1) == TrackedConfigPhase::Installed) break;
        struct timespec delay = {0, 10000000L};
        nanosleep(&delay, nullptr);
    }
    self.shard.stop();
    self.shard.join();
    const auto phase = self.shard.control.tracked_phase(1);
    const bool adopted = self.shard.active_config.config_ptr() == cfg;
    self.shard.active_config.set_borrowed(nullptr);
    CHECK(queued);
    CHECK(phase == TrackedConfigPhase::Installed);
    CHECK(adopted);
    CHECK(self.shard.control.consume_tracked(1));
}

namespace {
template <typename Loop>
void tracked_batch_real(rut::test::TestCase* _tc) {
    static Shard<Loop> shards[2];
    MappedArray<RouteConfig> configs;
    REQUIRE(configs.init(1).has_value());
    auto* cfg = configs.data();
    auto first = create_listen_socket(0);
    auto second = create_listen_socket(0);
    REQUIRE(first.has_value());
    REQUIRE(second.has_value());
    auto first_init = shards[0].init(0, first.value());
#ifdef __linux__
    if (!first_init &&
        io_uring_init_error_is_unsupported(first_init.error(), shards[0].init_failure_detail())) {
        close(first.value());
        close(second.value());
        SKIP("io_uring unavailable");
    }
#endif
    REQUIRE(first_init.has_value());
    auto second_init = shards[1].init(1, second.value());
#ifdef __linux__
    if (!second_init &&
        io_uring_init_error_is_unsupported(second_init.error(), shards[1].init_failure_detail())) {
        shards[0].shutdown();
        close(first.value());
        close(second.value());
        SKIP("io_uring unavailable");
    }
#endif
    if (!second_init) {
        shards[0].shutdown();
        close(first.value());
        close(second.value());
        CHECK(second_init.has_value());
        return;
    }
    const auto idle_first = UpstreamPool::create_socket();
    const auto idle_second = UpstreamPool::create_socket();
    REQUIRE(idle_first >= 0 && idle_second >= 0);
    REQUIRE(shards[0].upstream->put_idle(idle_first, 1, 0, 0));
    REQUIRE(shards[1].upstream->put_idle(idle_second, 1, 0, 0));
    auto first_spawn = shards[0].spawn(false);
    if (!first_spawn) {
        shards[0].shutdown();
        shards[1].shutdown();
        close(first.value());
        close(second.value());
        CHECK(first_spawn.has_value());
        return;
    }
    auto second_spawn = shards[1].spawn(false);
    if (!second_spawn) {
        shards[0].stop();
        shards[0].join();
        shards[0].shutdown();
        shards[1].shutdown();
        close(first.value());
        close(second.value());
        CHECK(second_spawn.has_value());
        return;
    }
    ConfigReloadBatch<Loop, 2> batch(shards, 2);
    CHECK(batch.begin(nullptr, 1) == ConfigBatchStart::Invalid);
    const auto started = batch.begin(cfg, 1);
    ConfigBatchSnapshot result{};
    for ([[maybe_unused]] const auto attempt : checked_index_range<300>::constant<300>()) {
        result = batch.poll(1);
        if (result.outcome != ConfigBatchOutcome::Pending) break;
        struct timespec delay = {0, 10000000L};
        nanosleep(&delay, nullptr);
    }
    shards[0].stop();
    shards[1].stop();
    shards[0].join();
    shards[1].join();
    CHECK(started == ConfigBatchStart::Started);
    CHECK(result.outcome == ConfigBatchOutcome::Installed);
    CHECK(result.count == 2);
    CHECK(shards[0].upstream->idle_count.load(std::memory_order_acquire) == 0);
    CHECK(shards[1].upstream->idle_count.load(std::memory_order_acquire) == 0);
    CHECK(batch.consume(1));
    CHECK(batch.poll(1).outcome == ConfigBatchOutcome::Stale);
    shards[0].active_config.set_borrowed(nullptr);
    shards[1].active_config.set_borrowed(nullptr);
    shards[0].shutdown();
    shards[1].shutdown();
    close(first.value());
    close(second.value());
}

}  // namespace

TEST(shard_control, tracked_batch_real_epoll_or_kqueue) {
    tracked_batch_real<RealLoop>(_tc);
}
#ifdef __linux__
TEST(shard_control, tracked_batch_real_iouring) {
    tracked_batch_real<IoUringEventLoop>(_tc);
}
#endif

TEST(shard_control, tracked_batch_deterministic_partial_and_cancel) {
    static Shard<RealLoop> shards[2];
    MappedArray<RouteConfig> configs;
    REQUIRE(configs.init(1).has_value());
    auto* cfg = configs.data();
    auto first = create_listen_socket(0);
    auto second = create_listen_socket(0);
    REQUIRE(first.has_value());
    REQUIRE(second.has_value());
    REQUIRE(shards[0].init(0, first.value()).has_value());
    REQUIRE(shards[1].init(1, second.value()).has_value());
    // No workers are spawned in this deterministic state-machine test.
    shards[0].thread_spawned = true;
    shards[1].thread_spawned = true;
    ConfigReloadBatch<RealLoop, 2> batch(shards, 2);
    ConfigReloadBatch<RealLoop, 2> zero(shards, 0);
    ConfigReloadBatch<RealLoop, 2> excess(shards, 3);
    CHECK(zero.begin(cfg, 1) == ConfigBatchStart::Invalid);
    CHECK(excess.begin(cfg, 1) == ConfigBatchStart::Invalid);
    shards[1].thread_spawned = false;
    CHECK(batch.begin(cfg, 1) == ConfigBatchStart::Unavailable);
    shards[1].thread_spawned = true;
    shards[1].control.pending_config.store(cfg, std::memory_order_release);
    CHECK(batch.begin(cfg, 1) == ConfigBatchStart::Busy);
    CHECK(shards[0].control.tracked_phase(1) == TrackedConfigPhase::Stale);
    shards[1].control.pending_config.store(nullptr, std::memory_order_release);
    CHECK(batch.begin(cfg, 1) == ConfigBatchStart::Started);
    CHECK_FALSE(batch.consume(1));
    CHECK(batch.cancel_queued(99).outcome == ConfigBatchOutcome::Stale);
    u64 claimed = 0;
    CHECK(shards[0].control.claim_tracked(&claimed) == cfg);
    CHECK(claimed == 1);
    CHECK(batch.cancel_queued(1).outcome == ConfigBatchOutcome::Pending);
    shards[0].control.finish_tracked(1, true);
    CHECK(batch.poll(1).outcome == ConfigBatchOutcome::Partial);
    CHECK(batch.consume(1));
    CHECK(batch.begin(cfg, 1) == ConfigBatchStart::Busy);
    CHECK(batch.begin(cfg, 2) == ConfigBatchStart::Started);
    CHECK(batch.cancel_queued(2).outcome == ConfigBatchOutcome::Cancelled);
    CHECK(batch.consume(2));
    CHECK(batch.begin(cfg, 3) == ConfigBatchStart::Started);
    shards[0].control.stop_queued_tracked();
    shards[1].control.stop_queued_tracked();
    CHECK(batch.poll(3).outcome == ConfigBatchOutcome::Rejected);
    CHECK(batch.consume(3));
    CHECK(batch.begin(cfg, 4) == ConfigBatchStart::Started);
    CHECK(batch.cancel_queued(4).outcome == ConfigBatchOutcome::Cancelled);
    CHECK(shards[0].control.consume_tracked(4));
    CHECK(batch.poll(4).outcome == ConfigBatchOutcome::Stale);
    CHECK_FALSE(batch.consume(4));
    CHECK(shards[1].control.consume_tracked(4));
    shards[0].thread_spawned = false;
    shards[1].thread_spawned = false;
    shards[0].shutdown();
    shards[1].shutdown();
    close(first.value());
    close(second.value());
}
