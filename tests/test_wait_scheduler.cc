#include "rut/common/checked_index_range.h"
#include "rut/compiler/ast.h"
#include "rut/compiler/verifier.h"
#include "rut/runtime/mapped_array.h"
#include "safecpp/checked_index_range.h"
#include "test_helpers.h"

#include <sys/socket.h>

namespace {
u32 calls = 0;
u32 order[512]{};
SmallLoop* closing_loop = nullptr;
Connection* closing_owner = nullptr;
Connection* replacing_owner = nullptr;
u32 real_response_calls = 0;
u32 real_response_order[129]{};
u32 real_response_expected[129]{};

u64 terminal_status(void* raw, jit::HandlerCtx*, const u8*, u32, void*) {
    const auto& conn = *static_cast<Connection*>(raw);
    if (real_response_calls < 129) real_response_order[real_response_calls] = conn.id;
    test::add_test_count(real_response_calls);
    return jit::HandlerResult::make_status(204).pack();
}

u32 observed_kind;
i32 observed_result;

u64 trace_completion(void* raw, jit::HandlerCtx* ctx, const u8* data, u32 len, void* config) {
    observed_kind = ctx->resume_event_kind;
    observed_result = ctx->resume_event_result;
    return terminal_status(raw, ctx, data, len, config);
}

u64 rewait(void* raw, jit::HandlerCtx* ctx, const u8*, u32, void*) {
    auto& conn = *static_cast<Connection*>(raw);
    if (calls < 512) order[calls] = conn.id;
    test::add_test_count(calls);
    if (closing_owner) {
        Connection* victim = closing_owner;
        closing_owner = nullptr;
        closing_loop->close_conn(*victim);
        if (replacing_owner) {
            auto* fresh = closing_loop->alloc_conn();
            fresh->fd = 43;
            test::add_test_count(
                fresh->handler_gen);  // a newly accepted request, not the retired wait
            fresh->handler_state = 1;
            fresh->pending_yield_kind = jit::YieldKind::Send;
            fresh->pending_handler_fn = &rewait;
            fresh->transition_to_exec_handler_wait();
            closing_loop->defer_jit_handler(*fresh);
            replacing_owner = fresh;
        }
    }
    u16 next_state = 0;
    if (add_overflow(ctx->state, 1u, &next_state)) test::test_arithmetic_failure();
    return jit::HandlerResult::make_yield(next_state, jit::YieldKind::Send).pack();
}

void publish(SmallLoop& loop, Connection& c, u32 id) {
    c.reset();
    c.id = id;
    c.fd = 42;
    c.handler_gen = 1;
    c.handler_state = 1;
    c.pending_yield_kind = jit::YieldKind::Send;
    c.pending_handler_fn = &rewait;
    c.transition_to_exec_handler_wait();
    loop.defer_jit_handler(c);
}

// Independent owner storage lets the CRTP queue be tested beyond the mock
// backend's 64 socket slots. These handlers never submit kernel operations.
struct Owners {
    SmallLoop loop;
    rut::MappedArray<Connection> nodes;
    explicit Owners(decltype(nodes.size()) n) {
        if (!nodes.init(n)) RUT_TRAP("Failed to map test connections");
        loop.setup();
        loop.setup_external_conns(nodes.data(), n);
        calls = 0;
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < n; ++i)
            publish(loop, nodes.data()[i.index()], i.to<unsigned>());
    }
    ~Owners() {
        loop.discard_ready_jit_handlers();
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < nodes.size(); ++i)
            loop.timer.remove(&nodes.data()[i.index()]);
    }
};
}  // namespace

TEST(wait_scheduler, receive_wait_trace_matches_rir_arms) {
    struct Scenario {
        jit::YieldKind kind;
        u32 payload;
        bool timer_wins;
    };
    using enum jit::YieldKind;
    for (auto [kind, payload, timer_wins] : {Scenario{Recv, 0, false},
                                             Scenario{Recv, 25, false},
                                             Scenario{Any, 0, false},
                                             Scenario{Any, 25, false},
                                             Scenario{Any, 25, true}}) {
        SmallLoop loop;
        loop.setup();
        loop.inject_and_dispatch(make_ev(0, IoEventType::Accept, 42));
        auto* conn = loop.find_fd(42);
        REQUIRE(conn != nullptr);

        JitDispatchOutcome out{};
        out.kind = JitDispatchOutcome::Kind::EventYield;
        out.next_state = 1;
        out.yield_kind = kind;
        out.timer_ms = payload;
        loop.backend.clear_ops();
        real_response_calls = 0;
        handle_jit_outcome(&loop, *conn, out, &trace_completion, true);
        const u8 arms = rir::verify_yield_default_arm_mask(static_cast<u8>(kind), payload);
        CHECK_EQ(loop.backend.count_ops(MockOp::Recv), (arms & kWaitEventArmRecv) ? 1u : 0u);
        CHECK_EQ(loop.last_yield_ms, (arms & kWaitEventArmTimer) ? payload : 0u);

        loop.dispatch(make_ev(conn->id, IoEventType::Send, 1));
        CHECK_EQ(real_response_calls, 0u);
        if (timer_wins) {
            // The wheel visits the current slot before advancing to the due slot.
            loop.dispatch(make_ev(0, IoEventType::Timeout, 0));
            loop.dispatch(make_ev(0, IoEventType::Timeout, 0));
        } else {
            loop.inject_and_dispatch(make_ev(conn->id, IoEventType::Recv, 12));
        }
        CHECK_EQ(real_response_calls, 1u);
        CHECK_EQ(conn->pending_handler_fn, nullptr);
        CHECK_EQ(conn->resp_status, 204);
        CHECK_EQ(observed_kind,
                 static_cast<u32>(timer_wins ? jit::YieldKind::Timer : jit::YieldKind::Recv));
        CHECK_EQ(observed_result, timer_wins ? 0 : 12);
    }
}

TEST(wait_scheduler, batch_limit_and_fifo_at_64_65_and_129_owners) {
    for (u32 count : {64u, 65u, 129u}) {
        Owners owners(count);
        for ([[maybe_unused]] const auto turn : ::safecpp::checked_index_range<3>::constant<3>()) {
            const u32 before = calls;
            owners.loop.drain_ready_jit_handlers();
            size_t completed = 0;
            REQUIRE(!sub_overflow(calls, before, &completed));
            CHECK_EQ(completed, 64u);
            CHECK(owners.loop.has_ready_jit_handlers());
        }
        checked_index_range<512> observed;
        REQUIRE(checked_index_range<512>::try_make(calls, &observed));
        range_int<1> batch_size;
        REQUIRE(batch_size.try_set(count));
        for (auto i : observed)
            CHECK_EQ(i.at(order), bounded_remainder(i.to_u64(), batch_size).value());
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < count; ++i) {
            CHECK(owners.nodes.data()[i.index()].handler_state >= 2);
            CHECK(owners.nodes.data()[i.index()].jit_ready_queued);
        }
    }
}

TEST(wait_scheduler, busy_fetch_does_not_pause_ready_handlers) {
    Owners owners(1);
    CHECK_FALSE(
        owners.loop.fetch_idle_pause_allowed(true, 0, owners.loop.has_ready_jit_handlers()));
    owners.loop.drain_ready_jit_handlers();
    CHECK_FALSE(
        owners.loop.fetch_idle_pause_allowed(true, 0, owners.loop.has_ready_jit_handlers()));
    owners.loop.drain_ready_jit_handlers();
    SmallLoop idle;
    idle.setup();
    CHECK(idle.fetch_idle_pause_allowed(true, 0, idle.has_ready_jit_handlers()));
}

TEST(wait_scheduler, terminal_response_send_failure_closes_owner) {
    SmallLoop loop;
    loop.setup();
    auto* conn = loop.alloc_conn();
    REQUIRE(conn != nullptr);
    conn->fd = 42;
    loop.backend.fail_send = true;
    JitDispatchOutcome outcome{};
    outcome.kind = JitDispatchOutcome::Kind::ReturnStatus;
    outcome.status_code = 204;

    handle_jit_outcome(&loop, *conn, outcome, nullptr, false, nullptr);

    CHECK_EQ(conn->fd, -1);
    CHECK_EQ(loop.send_submit_attempts, 1u);
}

TEST(wait_scheduler, epoll_ready_responses_survive_prefilled_completion_ring) {
#if defined(__linux__)
    constexpr u32 kOwners = 129;
    for (u32 prefill_count : {32u, EpollBackend::kPendingCap}) {
        auto loop = make_mapped<RealLoop>();
        REQUIRE(loop != nullptr);
        REQUIRE(loop->init(0, -1, 0).has_value());
        i32 peers[kOwners];
        for (::safecpp::range_int<0, __int128_t{kOwners} + 1> i; i < kOwners; ++i)
            peers[i.index()] = -1;
        static const u8 byte = 'x';
        for (::safecpp::range_int<0, __int128_t{kOwners} + 1> i; i < kOwners; ++i) {
            i32 sockets[2] = {-1, -1};
            REQUIRE_EQ(socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, sockets), 0);
            peers[i.index()] = sockets[1];
            Connection* conn = loop->alloc_conn();
            REQUIRE(conn != nullptr);
            real_response_expected[i.index()] = conn->id;
            conn->fd = sockets[0];
            conn->handler_gen = 1;
            conn->handler_state = 1;
            conn->pending_yield_kind = jit::YieldKind::Send;
            conn->pending_handler_fn = &terminal_status;
            conn->transition_to_exec_handler_wait();
            loop->defer_jit_handler(*conn);
        }

        // Keep one real kernel readiness record competing with the synthetic ring.
        i32 kernel_sockets[2] = {-1, -1};
        REQUIRE_EQ(socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, kernel_sockets), 0);
        Connection* kernel_owner = loop->alloc_conn();
        REQUIRE(kernel_owner != nullptr);
        kernel_owner->fd = kernel_sockets[0];
        REQUIRE(loop->backend.add_recv(kernel_owner->fd, kernel_owner->id));
        REQUIRE_EQ(send(kernel_sockets[1], &byte, 1, MSG_NOSIGNAL), 1);
        i32 second_kernel_sockets[2] = {-1, -1};
        REQUIRE_EQ(socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, second_kernel_sockets), 0);
        Connection* second_kernel_owner = loop->alloc_conn();
        REQUIRE(second_kernel_owner != nullptr);
        second_kernel_owner->fd = second_kernel_sockets[0];
        REQUIRE(loop->backend.add_recv(second_kernel_owner->fd, second_kernel_owner->id));
        REQUIRE_EQ(send(second_kernel_sockets[1], &byte, 1, MSG_NOSIGNAL), 1);

        // Seed actual EpollBackend completions before ready owners begin replying.
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < prefill_count; ++i) {
            Connection& conn = loop->conns[real_response_expected[i.index()]];
            REQUIRE(loop->backend.add_send(conn.fd, conn.id, &byte, 1));
        }
        real_response_calls = 0;
        u32 polls = 0;
        u32 kernel_events = 0;
        u32 kernel_owner_events = 0;
        u32 second_kernel_owner_events = 0;
        u32 send_completions[kOwners]{};
        bool drained = false;
        for ([[maybe_unused]] const auto turn :
             ::safecpp::checked_index_range<1024>::constant<1024>()) {
            if (loop->has_ready_jit_handlers()) loop->drain_ready_jit_handlers();
            bool active_send = false;
            for (::safecpp::range_int<0, __int128_t{kOwners} + 1> i; i < kOwners; ++i) {
                const auto& state = loop->backend.send_state[real_response_expected[i.index()]];
                active_send = active_send || state.remaining;
            }
            if (!loop->has_ready_jit_handlers() && !active_send && !loop->backend.pending_count) {
                drained = true;
                break;
            }
            (void)send(kernel_sockets[1], &byte, 1, MSG_NOSIGNAL);
            (void)send(second_kernel_sockets[1], &byte, 1, MSG_NOSIGNAL);
            IoEvent event{};
            const u32 count =
                loop->backend.wait(&event, 1, loop->conns, loop->connection_capacity, 0);
            CHECK_EQ(count, 1u);
            if (event.type == IoEventType::Send) {
                for (::safecpp::range_int<0, __int128_t{kOwners} + 1> i; i < kOwners; ++i) {
                    if (event.conn_id == real_response_expected[i.index()])
                        test::add_test_count(send_completions[i.index()]);
                }
            }
            if (event.type == IoEventType::Recv) {
                test::add_test_count(kernel_events);
                Connection* owner = event.conn_id == kernel_owner->id          ? kernel_owner
                                    : event.conn_id == second_kernel_owner->id ? second_kernel_owner
                                                                               : nullptr;
                REQUIRE(owner != nullptr);
                if (owner == kernel_owner)
                    test::add_test_count(kernel_owner_events);
                else
                    test::add_test_count(second_kernel_owner_events);
                owner->recv_buf.reset();
            }
            test::add_test_count(polls);
            CHECK_LE(loop->backend.pending_count, EpollBackend::kPendingCap);
        }
        CHECK(drained);
        CHECK_EQ(real_response_calls, kOwners);
        CHECK_GT(polls, 0u);
        CHECK_GT(kernel_events, 1u);
        CHECK_GT(kernel_owner_events, 0u);
        CHECK_GT(second_kernel_owner_events, 0u);
        for (::safecpp::range_int<0, __int128_t{kOwners} + 1> i; i < kOwners; ++i)
            CHECK_EQ(real_response_order[i.index()], real_response_expected[i.index()]);
        for (::safecpp::range_int<0, __int128_t{kOwners} + 1> i; i < kOwners; ++i)
            CHECK_EQ(send_completions[i.index()], i.to<unsigned>() < prefill_count ? 2u : 1u);

        while (loop->backend.pending_count) {
            IoEvent event{};
            CHECK_EQ(loop->backend.wait(&event, 1, loop->conns, loop->connection_capacity, 0), 1u);
        }
        for (::safecpp::range_int<0, __int128_t{kOwners} + 1> i; i < kOwners; ++i) {
            char response[1024];
            size_t received = 0;
            while (received < sizeof(response)) {
                size_t available = 0;
                if (sub_overflow(sizeof(response), received, &available))
                    test::test_arithmetic_failure();
                const ssize_t n = recv(peers[i.index()], response + received, available, 0);
                if (n <= 0) break;
                if (!try_add_to(&received, n)) test::test_arithmetic_failure();
            }
            CHECK_GT(received, 0);
            const unsigned offset = i.to<unsigned>() < prefill_count ? 1u : 0u;
            i64 message_size = 0;
            CHECK(!sub_overflow(received, offset, &message_size));
            CHECK(buf_contains(response + offset, message_size, "HTTP/1.1 204", 12));
            CHECK_GT(find_test_http_header_end(response + offset, message_size), 0u);
        }
        loop->shutdown();
        close(kernel_sockets[1]);
        close(second_kernel_sockets[1]);
        for (i32 fd : peers)
            if (fd >= 0) close(fd);
    }
#endif
}

TEST(wait_scheduler, peer_close_inside_detached_batch_cancels_resume) {
    SmallLoop loop;
    loop.setup();
    auto* first = loop.alloc_conn();
    auto* second = loop.alloc_conn();
    REQUIRE(first && second);
    const u32 first_id = first->id;
    const u32 second_id = second->id;
    publish(loop, *first, first_id);
    publish(loop, *second, second_id);
    closing_loop = &loop;
    closing_owner = second;
    replacing_owner = nullptr;
    calls = 0;
    loop.drain_ready_jit_handlers();
    CHECK_EQ(calls, 1u);
    CHECK_EQ(second->fd, -1);
    loop.discard_ready_jit_handlers();
    loop.close_conn(*first);
    closing_loop = nullptr;
}

TEST(wait_scheduler, peer_close_and_reuse_inside_batch_cannot_resume_new_generation) {
    SmallLoop loop;
    loop.setup();
    auto* first = loop.alloc_conn();
    auto* second = loop.alloc_conn();
    REQUIRE(first && second);
    const u32 first_id = first->id;
    const u32 second_id = second->id;
    publish(loop, *first, first_id);
    publish(loop, *second, second_id);
    closing_loop = &loop;
    closing_owner = second;
    replacing_owner = second;
    calls = 0;
    loop.drain_ready_jit_handlers();
    REQUIRE_EQ(replacing_owner, second);
    CHECK_EQ(calls, 1u);
    CHECK_EQ(second->handler_state, 1u);
    CHECK(second->jit_ready_queued);
    loop.drain_ready_jit_handlers();
    CHECK_EQ(calls, 3u);  // first's next wait and the new request each run once
    CHECK_EQ(second->handler_state, 2u);
    loop.close_conn(*first);
    loop.close_conn(*second);
    closing_loop = nullptr;
    replacing_owner = nullptr;
}

TEST(wait_scheduler, generation_or_continuation_change_invalidates_queued_resume) {
    for (bool change_generation : {false, true}) {
        Owners owners(1);
        if (change_generation)
            test::add_test_count(owners.nodes[0].handler_gen);
        else
            test::add_test_count(owners.nodes[0].handler_state);
        owners.loop.drain_ready_jit_handlers();
        CHECK_EQ(calls, 0u);
        CHECK(!owners.loop.has_ready_jit_handlers());
    }
}

TEST(wait_scheduler, kernel_send_cannot_steal_ready_queue_completion) {
    SmallLoop loop;
    loop.setup();
    loop.inject_and_dispatch(make_ev(0, IoEventType::Accept, 42));
    auto* c = loop.find_fd(42);
    REQUIRE(c);
    const u32 id = c->id;
    publish(loop, *c, id);
    calls = 0;
    loop.dispatch(make_ev(c->id, IoEventType::Send, 37));
    CHECK_EQ(calls, 0u);
    CHECK_EQ(c->handler_state, 1u);
    loop.drain_ready_jit_handlers();
    CHECK_EQ(calls, 1u);
    CHECK_EQ(c->jit_ctx()->resume_event_result, 0);
    loop.close_conn(*c);
}

TEST(wait_scheduler, stale_conn_handle_in_jit_ready_links_fails_closed) {
    SmallLoop loop;
    loop.setup();
    auto* a = loop.alloc_conn();
    auto* b = loop.alloc_conn();
    REQUIRE(a && b);
    const auto a_id = a->id;
    const auto b_id = b->id;
    publish(loop, *a, a_id);
    publish(loop, *b, b_id);
    CHECK(a->jit_ready_next == loop.conn_handle_of(*b));
    CHECK(b->jit_ready_prev == loop.conn_handle_of(*a));

    // Release b's generation without unlinking to simulate a corrupted stale link,
    // then verify drain/discard stops safely without dereferencing a dead slot.
    CHECK_FALSE(loop.conn_generations.release(b_id));
    calls = 0;
    loop.drain_ready_jit_handlers();
    CHECK_EQ(calls, 1u);
    CHECK(a->jit_ready_queued);
    CHECK_FALSE(b->jit_ready_next.valid());

    // Re-acquire b's slot with a new generation and verify stale handle cannot alias it.
    const ConnHandle stale_a = loop.conn_handle_of(*a);
    loop.discard_ready_jit_handlers();
    CHECK_FALSE(loop.has_ready_jit_handlers());
    CHECK_FALSE(a->jit_ready_prev.valid());
    CHECK_FALSE(a->jit_ready_next.valid());
    CHECK(loop.conn_generations.acquire(b_id));
    CHECK(loop.conn_handle_of(*b) != stale_a);
    loop.close_conn(*a);
    loop.close_conn(*b);
}

int main(int argc, char** argv) {
    return rut::test::run_all(argc, argv);
}
