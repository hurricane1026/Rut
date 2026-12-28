#include "safecpp/linear_type.h"

#include <span>

namespace storage_invalidation_cases {

struct SAFECPP_SLOT SplitBuffer {
    SAFECPP_VIEW const char* whole() const;
    SAFECPP_VIEW_REGION(head) std::span<const char> head() const;
    SAFECPP_VIEW_REGION(tail) std::span<const char> tail() const;
    SAFECPP_VIEW_REGION(meta) std::span<const char> meta() const;
    SAFECPP_VIEW_REGION(head) const char* head_ptr() const;
    SAFECPP_VIEW_REGION(tail) const char* tail_ptr() const;

    SAFECPP_INVALIDATES_REGION(head) void consume_head(unsigned n);
    SAFECPP_INVALIDATES_REGION(tail) void truncate_tail(unsigned n);
    SAFECPP_INVALIDATES_REGION(head) SAFECPP_INVALIDATES_REGION(tail) void consume_head_and_tail();
    SAFECPP_INVALIDATES_REGION(head) SAFECPP_INVALIDATES_REGION(all) void consume_head_and_all();
    SAFECPP_INVALIDATES_REGION(head) SAFECPP_INVALIDATES void consume_head_and_invalidates();
    SAFECPP_REBINDS void rebind();
    SAFECPP_INVALIDATES_REGION(all) void arena_reset();
};

struct SAFECPP_POOLED_OBJECT ConnWithSplitBuf {
    SplitBuffer buf;
};
void close_conn(ConnWithSplitBuf* c SAFECPP_INVALIDATES);

void consume_head_free(SplitBuffer& buf SAFECPP_INVALIDATES_REGION(head));
void rebind_free(SplitBuffer& buf SAFECPP_REBINDS);
std::span<const char> free_head_view(const SplitBuffer& buf SAFECPP_VIEW_REGION(head));
std::span<const char> free_tail_view(const SplitBuffer& buf SAFECPP_VIEW_REGION(tail));

// Redeclaration mismatch on region contract must be rejected.
// expected-note@+1 {{first declaration is here}}
const char* mismatched_region(const SplitBuffer& buf SAFECPP_VIEW_REGION(head));
// expected-error@+1 {{resource contract must be declared on the first declaration}}
const char* mismatched_region(const SplitBuffer& buf SAFECPP_VIEW_REGION(tail));

// Multi-region invalidation redeclaration: order-independent match is allowed,
// adding a new region on a later declaration must be rejected.
void multi_region_reordered(
    SplitBuffer& buf SAFECPP_INVALIDATES_REGION(head) SAFECPP_INVALIDATES_REGION(tail));
void multi_region_reordered(
    SplitBuffer& buf SAFECPP_INVALIDATES_REGION(tail) SAFECPP_INVALIDATES_REGION(head));

// expected-note@+1 {{first declaration is here}}
void multi_region_widened(SplitBuffer& buf SAFECPP_INVALIDATES_REGION(head));
// expected-error@+2 {{resource contract must be declared on the first declaration}}
void multi_region_widened(
    SplitBuffer& buf SAFECPP_INVALIDATES_REGION(head) SAFECPP_INVALIDATES_REGION(tail));

void consume_head_and_tail_free(
    SplitBuffer& buf SAFECPP_INVALIDATES_REGION(head) SAFECPP_INVALIDATES_REGION(tail));

void wrap_head(SplitBuffer& buf) { buf.consume_head(1); }
void wrap_head_outer(SplitBuffer& buf) { wrap_head(buf); }
void wrap_head_and_tail(SplitBuffer& buf) {
    buf.consume_head(1);
    buf.truncate_tail(1);
}
void wrap_head_and_rebind(SplitBuffer& buf) {
    buf.consume_head(1);
    buf.rebind();
}
void wrap_rebind(SplitBuffer& buf) { buf.rebind(); }
void wrap_head_cond(SplitBuffer& buf, bool flag) {
    if (flag) buf.consume_head(1);
}
void wrap_head_or_tail_cond(SplitBuffer& buf, bool flag) {
    if (flag)
        buf.consume_head(1);
    else
        buf.truncate_tail(1);
}
void wrap_free_head_and_tail(SplitBuffer& buf) { consume_head_and_tail_free(buf); }

struct PairView {
    std::span<const char> header;
    std::span<const char> body;
};

char good_disjoint_tail_preserved(SplitBuffer& buf) {
    auto h = buf.head();
    auto t = buf.tail();
    (void)h;
    buf.consume_head(4);
    // Tail has a proven disjoint region and survives consuming head.
    return t.front();
}

char good_free_function_region_preserved(SplitBuffer& buf) {
    auto t = free_tail_view(buf);
    consume_head_free(buf);
    return t.front();
}

char good_nested_conn_slot_disjoint_preserved(ConnWithSplitBuf* conn) {
    auto t = conn->buf.tail();
    conn->buf.consume_head(4);
    return t.front();
}

char good_disjoint_ptr_preserved(SplitBuffer& buf) {
    const char* t = buf.tail_ptr();
    consume_head_free(buf);
    return *t;
}

char good_unrelated_owner(SplitBuffer& a, SplitBuffer& b) {
    auto h = a.head();
    b.consume_head(4);
    b.rebind();
    b.arena_reset();
    return h.front();
}

char good_fresh_lookup_after_consume(SplitBuffer& buf) {
    auto h = buf.head();
    (void)h;
    buf.consume_head(4);
    h = buf.head();
    return h.front();
}

char good_lambda_disjoint_tail(SplitBuffer& buf) {
    auto t = buf.tail();
    auto read_tail = [t] { return t.front(); };
    buf.consume_head(2);
    return read_tail();
}

char bad_head_used_after_consume_head(SplitBuffer& buf) {
    auto h = buf.head();
    buf.consume_head(4);
    // expected-warning@+1 {{after owning lease/slot}}
    return h.front();
}

char bad_free_head_view_invalidated(SplitBuffer& buf) {
    auto h = free_head_view(buf);
    buf.consume_head(4);
    // expected-warning@+1 {{after owning lease/slot}}
    return h.front();
}

char bad_nested_conn_close_kills_disjoint_tail(ConnWithSplitBuf* conn) {
    auto t = conn->buf.tail();
    close_conn(conn);
    // expected-warning@+1 {{after owning lease/slot}}
    return t.front();
}

char bad_lambda_captures_consumed_head(SplitBuffer& buf) {
    auto h = buf.head();
    auto read_head = [h] { return h.front(); };
    buf.consume_head(2);
    // expected-warning@+1 {{after owning lease/slot}}
    return read_head();
}

char bad_loop_carried_head_invalidation(SplitBuffer& buf, int n) {
    auto h = buf.head();
    char acc = 0;
    for (int i = 0; i < n; ++i) {
        // expected-warning@+1 {{after owning lease/slot}}
        acc += h.front();
        buf.consume_head(1);
    }
    return acc;
}

char bad_head_subspan_used_after_consume(SplitBuffer& buf) {
    auto sub = buf.head().subspan(1);
    consume_head_free(buf);
    // expected-warning@+1 {{after owning lease/slot}}
    return sub.front();
}

char bad_unclassified_view_invalidated_by_region_consume(SplitBuffer& buf) {
    // Plain SAFECPP_VIEW has no proven disjoint region; any region change invalidates it.
    const char* p = buf.whole();
    buf.consume_head(1);
    // expected-warning@+1 {{after owning lease/slot}}
    return *p;
}

char bad_rebind_invalidates_disjoint_region(SplitBuffer& buf) {
    auto t = buf.tail();
    buf.rebind();
    // expected-warning@+1 {{after owning lease/slot}}
    return t.front();
}

char bad_arena_reset_invalidates_disjoint_region(SplitBuffer& buf) {
    auto t = buf.tail();
    buf.arena_reset();
    // expected-warning@+1 {{after owning lease/slot}}
    return t.front();
}

char bad_free_rebind_invalidates_region(SplitBuffer& buf) {
    const char* t = buf.tail_ptr();
    rebind_free(buf);
    // expected-warning@+1 {{after owning lease/slot}}
    return *t;
}

char bad_branch_join_mixes_regions(SplitBuffer& buf, bool pick_head) {
    std::span<const char> view = pick_head ? buf.head() : buf.tail();
    buf.consume_head(2);
    // May point into head on one path; must be invalidated.
    // expected-warning@+1 {{after owning lease/slot}}
    return view.front();
}

char aggregate_preserves_disjoint_sibling(SplitBuffer& buf) {
    PairView pair{buf.head(), buf.tail()};
    buf.consume_head(2);
    return pair.body.front();
}

char aggregate_invalidates_consumed_member(SplitBuffer& buf) {
    PairView pair{buf.head(), buf.tail()};
    buf.consume_head(2);
    // expected-warning@+1 {{after owning lease/slot}}
    return pair.header.front();
}

char good_multi_region_method_preserves_meta(SplitBuffer& buf) {
    auto m = buf.meta();
    buf.consume_head_and_tail();
    return m.front();
}

char bad_multi_region_method_invalidates_head(SplitBuffer& buf) {
    auto h = buf.head();
    buf.consume_head_and_tail();
    // expected-warning@+1 {{after owning lease/slot}}
    return h.front();
}

char bad_multi_region_method_invalidates_tail(SplitBuffer& buf) {
    auto t = buf.tail();
    buf.consume_head_and_tail();
    // expected-warning@+1 {{after owning lease/slot}}
    return t.front();
}

char good_multi_region_param_preserves_meta(SplitBuffer& buf) {
    auto m = buf.meta();
    consume_head_and_tail_free(buf);
    return m.front();
}

char bad_multi_region_param_invalidates_head(SplitBuffer& buf) {
    auto h = buf.head();
    consume_head_and_tail_free(buf);
    // expected-warning@+1 {{after owning lease/slot}}
    return h.front();
}

char bad_multi_region_param_invalidates_tail(SplitBuffer& buf) {
    auto t = buf.tail();
    consume_head_and_tail_free(buf);
    // expected-warning@+1 {{after owning lease/slot}}
    return t.front();
}

char bad_region_plus_all_invalidates_meta(SplitBuffer& buf) {
    auto m = buf.meta();
    buf.consume_head_and_all();
    // expected-warning@+1 {{after owning lease/slot}}
    return m.front();
}

char bad_region_plus_invalidates_kills_meta(SplitBuffer& buf) {
    auto m = buf.meta();
    buf.consume_head_and_invalidates();
    // expected-warning@+1 {{after owning lease/slot}}
    return m.front();
}

char good_wrap_head_preserves_tail(SplitBuffer& buf) {
    auto t = buf.tail();
    wrap_head(buf);
    return t.front();
}

char bad_wrap_head_invalidates_head(SplitBuffer& buf) {
    auto h = buf.head();
    wrap_head(buf);
    // expected-warning@+1 {{after owning lease/slot}}
    return h.front();
}

char good_wrap_head_outer_preserves_tail(SplitBuffer& buf) {
    auto t = buf.tail();
    wrap_head_outer(buf);
    return t.front();
}

char bad_wrap_head_outer_invalidates_head(SplitBuffer& buf) {
    auto h = buf.head();
    wrap_head_outer(buf);
    // expected-warning@+1 {{after owning lease/slot}}
    return h.front();
}

char good_wrap_head_and_tail_preserves_meta(SplitBuffer& buf) {
    auto m = buf.meta();
    wrap_head_and_tail(buf);
    return m.front();
}

char bad_wrap_head_and_tail_invalidates_head(SplitBuffer& buf) {
    auto h = buf.head();
    wrap_head_and_tail(buf);
    // expected-warning@+1 {{after owning lease/slot}}
    return h.front();
}

char bad_wrap_head_and_tail_invalidates_tail(SplitBuffer& buf) {
    auto t = buf.tail();
    wrap_head_and_tail(buf);
    // expected-warning@+1 {{after owning lease/slot}}
    return t.front();
}

char good_wrap_free_multi_preserves_meta(SplitBuffer& buf) {
    auto m = buf.meta();
    wrap_free_head_and_tail(buf);
    return m.front();
}

char bad_wrap_free_multi_invalidates_tail(SplitBuffer& buf) {
    auto t = buf.tail();
    wrap_free_head_and_tail(buf);
    // expected-warning@+1 {{after owning lease/slot}}
    return t.front();
}

char bad_wrap_rebind_invalidates_meta(SplitBuffer& buf) {
    auto m = buf.meta();
    wrap_rebind(buf);
    // expected-warning@+1 {{after owning lease/slot}}
    return m.front();
}

char bad_wrap_head_and_rebind_invalidates_meta(SplitBuffer& buf) {
    auto m = buf.meta();
    wrap_head_and_rebind(buf);
    // expected-warning@+1 {{after owning lease/slot}}
    return m.front();
}

char good_wrap_head_cond_false_preserves_head_and_tail(SplitBuffer& buf) {
    auto h = buf.head();
    auto t = buf.tail();
    wrap_head_cond(buf, false);
    return h.front() + t.front();
}

char good_wrap_head_cond_unknown_preserves_tail(SplitBuffer& buf, bool flag) {
    auto t = buf.tail();
    wrap_head_cond(buf, flag);
    return t.front();
}

char bad_wrap_head_cond_true_invalidates_head(SplitBuffer& buf) {
    auto h = buf.head();
    wrap_head_cond(buf, true);
    // expected-warning@+1 {{after owning lease/slot}}
    return h.front();
}

char bad_wrap_head_cond_unknown_invalidates_head(SplitBuffer& buf, bool flag) {
    auto h = buf.head();
    wrap_head_cond(buf, flag);
    // expected-warning@+1 {{after owning lease/slot}}
    return h.front();
}

char good_wrap_head_or_tail_cond_true_preserves_tail(SplitBuffer& buf) {
    auto t = buf.tail();
    wrap_head_or_tail_cond(buf, true);
    return t.front();
}

char bad_wrap_head_or_tail_cond_false_invalidates_tail(SplitBuffer& buf) {
    auto t = buf.tail();
    wrap_head_or_tail_cond(buf, false);
    // expected-warning@+1 {{after owning lease/slot}}
    return t.front();
}

// Loop-carried, conditional short-circuit, and multi-level template forwarding cases.
char bad_loop_carried_head_invalidation_for(SplitBuffer& buf, int n) {
    auto h = buf.head();
    char acc = 0;
    for (int i = 0; i < n; ++i) {
        // expected-warning@+1 {{after owning lease/slot}}
        acc += h.front();
        buf.consume_head(1);
    }
    return acc;
}

char good_loop_refreshed_head_view(SplitBuffer& buf, int n) {
    char acc = 0;
    for (int i = 0; i < n; ++i) {
        auto h = buf.head();
        acc += h.front();
        buf.consume_head(1);
    }
    return acc;
}

char good_loop_disjoint_tail_preserved(SplitBuffer& buf, int n) {
    auto t = buf.tail();
    char acc = 0;
    for (int i = 0; i < n; ++i) {
        acc += t.front();
        buf.consume_head(1);
    }
    return acc;
}

char bad_while_loop_invalidation(SplitBuffer& buf, int n) {
    auto h = buf.head();
    char acc = 0;
    while (n-- > 0) {
        // expected-warning@+1 {{after owning lease/slot}}
        acc += h.front();
        wrap_head(buf);
    }
    return acc;
}

template <typename B>
void template_wrap_head(B& b) {
    b.consume_head(1);
}

template <typename B>
void template_wrap_head_l2(B& b) {
    template_wrap_head(b);
}

char good_template_wrap_preserves_tail(SplitBuffer& buf) {
    auto t = buf.tail();
    template_wrap_head_l2(buf);
    return t.front();
}

char bad_template_wrap_invalidates_head(SplitBuffer& buf) {
    auto h = buf.head();
    template_wrap_head_l2(buf);
    // expected-warning@+1 {{after owning lease/slot}}
    return h.front();
}

char bad_short_circuit_invalidation(SplitBuffer& buf, bool flag) {
    auto h = buf.head();
    if (flag && (buf.consume_head(1), true)) {
        // expected-warning@+1 {{after owning lease/slot}}
        return h.front();
    }
    // Reaching here implies flag == false, so consume_head(1) never executed.
    return h.front();
}

char bad_short_circuit_join_invalidation(SplitBuffer& buf, bool flag) {
    auto h = buf.head();
    if (flag && (buf.consume_head(1), true)) {
        (void)0;
    }
    // Joined path may have executed consume_head(1).
    // expected-warning@+1 {{after owning lease/slot}}
    return h.front();
}

char good_short_circuit_preserves_tail(SplitBuffer& buf, bool flag) {
    auto t = buf.tail();
    if (flag && (buf.consume_head(1), true)) {
        return t.front();
    }
    return t.front();
}

}  // namespace storage_invalidation_cases
