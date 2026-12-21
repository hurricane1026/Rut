#include "rut/runtime/connection_base.h"
#include "rut/runtime/keep_alive_permit.h"
#include "test.h"

using namespace rut;

namespace {

void dummy_header_callback(void* /*lp*/, ConnectionBase& /*conn*/, IoEvent /*ev*/) {}

void init_reusable_http1_conn(ConnectionBase& conn, decltype(ConnectionBase::id) id) {
    conn.reset();
    conn.id = id;
    conn.protocol = ConnProtocol::Http11;
    conn.keep_alive = true;
    conn.req_malformed = false;
    conn.req_body_abandoned = false;
    conn.req_body_mode = BodyMode::None;
    conn.req_body_remaining = 0;
    conn.state = ConnState::Sending;
}

bool consume_and_report_permit(const ConnectionBase& conn, bool loop_draining) {
    auto permit = KeepAliveLedger::try_prove_http1_keep_alive(conn, loop_draining);
    if (!permit) return false;
    permit.dismiss();
    return true;
}

}  // namespace

TEST(keep_alive_permit, boundary_input_rejects_every_unsafe_framing_state) {
    Http1KeepAliveBoundaryInput base{};
    base.is_http11 = true;
    base.keep_alive = true;
    base.body_framing = Http1BodyFraming::None;
    base.req_body_remaining = 0;
    CHECK(base.is_reusable());

    {
        auto x = base;
        x.is_http11 = false;
        CHECK_FALSE(x.is_reusable());
    }
    {
        auto x = base;
        x.keep_alive = false;
        CHECK_FALSE(x.is_reusable());
    }
    {
        auto x = base;
        x.loop_draining = true;
        CHECK_FALSE(x.is_reusable());
    }
    {
        auto x = base;
        x.req_malformed = true;
        CHECK_FALSE(x.is_reusable());
    }
    {
        auto x = base;
        x.req_body_abandoned = true;
        CHECK_FALSE(x.is_reusable());
    }
    {
        auto x = base;
        x.body_framing = Http1BodyFraming::ContentLength;
        x.req_body_remaining = 0;
        CHECK(x.is_reusable());
        x.req_body_remaining = 1;
        CHECK_FALSE(x.is_reusable());
        x.req_body_remaining = -1;
        CHECK_FALSE(x.is_reusable());
    }
    {
        auto x = base;
        x.body_framing = Http1BodyFraming::Chunked;
        x.req_chunk_state = ChunkedParser::State::Complete;
        CHECK(x.is_reusable());
        x.req_chunk_state = ChunkedParser::State::Size;
        CHECK_FALSE(x.is_reusable());
        x.req_chunk_state = ChunkedParser::State::Data;
        CHECK_FALSE(x.is_reusable());
        x.req_chunk_state = ChunkedParser::State::Trailer;
        CHECK_FALSE(x.is_reusable());
    }
    {
        auto x = base;
        x.body_framing = Http1BodyFraming::UntilClose;
        CHECK_FALSE(x.is_reusable());
    }
}

TEST(keep_alive_permit, rejects_unread_or_abandoned_body_even_when_keep_alive_flag_is_true) {
    // Even if an upstream callback forgot to clear conn.keep_alive, the
    // physical boundary ledger must refuse to mint a KeepAlivePermit.
    {
        ConnectionBase conn{};
        init_reusable_http1_conn(conn, 7);
        conn.req_body_mode = BodyMode::ContentLength;
        conn.req_body_remaining = 64;
        CHECK_FALSE(consume_and_report_permit(conn, false));
    }
    {
        ConnectionBase conn{};
        init_reusable_http1_conn(conn, 7);
        conn.req_body_mode = BodyMode::Chunked;
        conn.req_chunk_parser.reset();
        CHECK_FALSE(consume_and_report_permit(conn, false));
    }
    {
        ConnectionBase conn{};
        init_reusable_http1_conn(conn, 7);
        conn.req_body_abandoned = true;
        CHECK_FALSE(consume_and_report_permit(conn, false));
    }
    {
        ConnectionBase conn{};
        init_reusable_http1_conn(conn, 7);
        conn.req_body_mode = BodyMode::UntilClose;
        CHECK_FALSE(consume_and_report_permit(conn, false));
    }
    {
        ConnectionBase conn{};
        init_reusable_http1_conn(conn, 7);
        CHECK_FALSE(consume_and_report_permit(conn, /*loop_draining=*/true));
    }
}

TEST(keep_alive_permit, valid_permit_transitions_to_reading_next_http1_header) {
    ConnectionBase conn{};
    init_reusable_http1_conn(conn, 42);
    conn.req_body_mode = BodyMode::Chunked;
    conn.req_chunk_parser.state = ChunkedParser::State::Complete;
    auto permit = KeepAliveLedger::try_prove_http1_keep_alive(conn, false);
    if (!permit) {
        CHECK(false);
        return;
    }
    CHECK_EQ(permit.conn_id(), 42);
    conn.transition_to_reading_next_http1_header(permit.transfer(), &dummy_header_callback);
    CHECK_EQ(conn.state, ConnState::ReadingHeader);
    CHECK_EQ(conn.on_recv, &dummy_header_callback);
    CHECK_EQ(conn.on_send, nullptr);
}

int main(int argc, char** argv) {
    return rut::test::run_all(argc, argv);
}
