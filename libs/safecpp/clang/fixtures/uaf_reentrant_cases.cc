#include "safecpp/linear_type.h"

#include <span>
#include <typeinfo>

namespace reentrant_cases {

struct SAFECPP_SLOT SAFECPP_OWNER_KIND(Conn) ConnSlot {
    SAFECPP_VIEW const char* header() const;
    SAFECPP_VIEW std::span<const char> payload() const;
};

struct SAFECPP_POOLED_OBJECT SAFECPP_OWNER_KIND(Conn) PooledConn {
    int fd;
};

struct SAFECPP_SLOT SAFECPP_OWNER_KIND(Config) ConfigSlot {
    SAFECPP_VIEW const char* value() const;
};

struct SAFECPP_STABLE_LEASE ConnPin {
    explicit ConnPin(ConnSlot&);
    explicit ConnPin(PooledConn*);
    SAFECPP_INVALIDATES void release();
};

ConnPin pin_conn(ConnSlot&);

using EventFn = void (*)();
struct EventDispatcher {
    SAFECPP_MAY_REENTER(Conn) void flush();
    EventFn on_event SAFECPP_MAY_REENTER(Conn);
};

SAFECPP_MAY_REENTER(Conn) void dispatch_conn_events();
SAFECPP_MAY_REENTER_ALL void dispatch_any_event();

// Transitive helper in the same TU: automatically summarized as may_reenter(Conn).
void transitive_dispatch() { dispatch_conn_events(); }

// Mutual recursion cycle: both ping() and pong() must inherit may_reenter(Conn)
// regardless of which function is queried first.
void mutual_pong(int depth);
void mutual_ping(int depth) {
    if (depth > 0) mutual_pong(depth - 1);
}
void mutual_pong(int depth) {
    if (depth > 0) mutual_ping(depth - 1);
    else dispatch_conn_events();
}

char good_pinned_across_reenter(ConnSlot& conn) {
    ConnPin pin(conn);
    const char* h = conn.header();
    dispatch_conn_events();
    return *h;
}

char good_factory_pin_across_reenter(ConnSlot& conn) {
    auto pin = pin_conn(conn);
    const char* h = conn.header();
    mutual_ping(2);
    return *h;
}

int good_pooled_conn_pinned(PooledConn* conn) {
    ConnPin pin(conn);
    dispatch_conn_events();
    return conn->fd;
}

char good_pinned_span_across_reenter(ConnSlot& conn) {
    ConnPin pin(conn);
    auto body = conn.payload();
    dispatch_conn_events();
    return body.front();
}

char good_fresh_lookup_after_reenter(ConnSlot& conn) {
    const char* h = conn.header();
    (void)h;
    dispatch_conn_events();
    h = conn.header();
    return *h;
}

char good_unrelated_kind_preserved(ConfigSlot& cfg) {
    const char* v = cfg.value();
    dispatch_conn_events();
    return *v;
}

char bad_unpinned_after_direct_reenter(ConnSlot& conn) {
    const char* h = conn.header();
    dispatch_conn_events();
    // expected-warning@+1 {{after owning lease/slot}}
    return *h;
}

char bad_unpinned_after_mutual_recursion(ConnSlot& conn) {
    const char* h = conn.header();
    mutual_ping(3);
    // expected-warning@+1 {{after owning lease/slot}}
    return *h;
}

char bad_unpinned_after_member_reenter(ConnSlot& conn, EventDispatcher& disp) {
    const char* h = conn.header();
    disp.flush();
    // expected-warning@+1 {{after owning lease/slot}}
    return *h;
}

char bad_unpinned_after_member_callback_field(ConnSlot& conn, EventDispatcher& disp) {
    const char* h = conn.header();
    disp.on_event();
    // expected-warning@+1 {{after owning lease/slot}}
    return *h;
}

int bad_unpinned_pooled_conn_after_reenter(PooledConn* conn) {
    dispatch_conn_events();
    // expected-warning@+1 {{use of connection or pooled object after close/free}}
    return conn->fd;
}

char bad_unpinned_span_after_transitive_reenter(ConnSlot& conn) {
    auto body = conn.payload();
    transitive_dispatch();
    // expected-warning@+1 {{after owning lease/slot}}
    return body.front();
}

char bad_lambda_captured_view_across_reenter(ConnSlot& conn) {
    auto read = [p = conn.header()] { return *p; };
    dispatch_conn_events();
    // expected-warning@+1 {{after owning lease/slot}}
    return read();
}

char bad_other_conn_not_pinned(ConnSlot& pinned, ConnSlot& other) {
    ConnPin pin(pinned);
    const char* h_pinned = pinned.header();
    const char* h_other = other.header();
    dispatch_conn_events();
    (void)*h_pinned;
    // expected-warning@+1 {{after owning lease/slot}}
    return *h_other;
}

char bad_pin_scope_ended(ConnSlot& conn) {
    const char* h = conn.header();
    {
        ConnPin pin(conn);
        dispatch_conn_events();
        (void)*h;
    }
    dispatch_conn_events();
    // expected-warning@+1 {{after owning lease/slot}}
    return *h;
}

char bad_pin_released_early(ConnSlot& conn) {
    ConnPin pin(conn);
    const char* h = conn.header();
    pin.release();
    dispatch_conn_events();
    // expected-warning@+1 {{after owning lease/slot}}
    return *h;
}

char bad_pin_conditionally_released_before_reenter(ConnSlot& conn, bool drop) {
    ConnPin pin(conn);
    const char* h = conn.header();
    if (drop) pin.release();
    dispatch_conn_events();
    // expected-warning@+1 {{after owning lease/slot}}
    return *h;
}

char bad_conditional_reenter_branch_join(ConnSlot& conn, bool notify) {
    const char* h = conn.header();
    if (notify) dispatch_conn_events();
    // expected-warning@+1 {{after owning lease/slot}}
    return *h;
}

using ReenterCallback = void (*)();
char bad_indirect_reentrant_callback(ConnSlot& conn, ReenterCallback cb SAFECPP_MAY_REENTER(Conn)) {
    const char* h = conn.header();
    cb();
    // expected-warning@+1 {{after owning lease/slot}}
    return *h;
}

char bad_reenter_all_invalidates_config(ConfigSlot& cfg) {
    const char* v = cfg.value();
    dispatch_any_event();
    // expected-warning@+1 {{after owning lease/slot}}
    return *v;
}

SAFECPP_NO_REENTER void bad_no_reenter_calls_reentrant() {
    // expected-warning@+1 {{SAFECPP_NO_REENTER function invokes reentrant call}}
    transitive_dispatch();
}

SAFECPP_NO_REENTER void bad_no_reenter_calls_indirect(ReenterCallback cb SAFECPP_MAY_REENTER(Conn)) {
    // expected-warning@+1 {{SAFECPP_NO_REENTER function invokes reentrant call}}
    cb();
}

auto make_uninvoked_reentrant_lambda() {
    return [] { dispatch_conn_events(); };
}

auto make_nested_uninvoked_lambda() {
    return [inner = [] { dispatch_conn_events(); }] { return inner; };
}

int reentrant_capture_value() {
    dispatch_conn_events();
    return 1;
}

auto make_lambda_with_reentrant_capture() {
    return [x = reentrant_capture_value()] { return x; };
}

char good_uninvoked_lambda_helper_preserves_view(ConnSlot& conn) {
    const char* h = conn.header();
    auto cb = make_uninvoked_reentrant_lambda();
    auto unused = [] { dispatch_conn_events(); };
    (void)cb;
    (void)unused;
    return *h;
}

char good_nested_uninvoked_lambda_preserves_view(ConnSlot& conn) {
    const char* h = conn.header();
    auto cb = make_nested_uninvoked_lambda();
    (void)cb;
    return *h;
}

SAFECPP_NO_REENTER void good_no_reenter_builds_uninvoked_lambda() {
    auto cb = make_uninvoked_reentrant_lambda();
    auto unused = [] { dispatch_conn_events(); };
    (void)cb;
    (void)unused;
}

char bad_invoked_returned_lambda(ConnSlot& conn) {
    const char* h = conn.header();
    auto cb = make_uninvoked_reentrant_lambda();
    cb();
    // expected-warning@+1 {{after owning lease/slot}}
    return *h;
}

char bad_iife_reentrant_lambda(ConnSlot& conn) {
    const char* h = conn.header();
    [&] { dispatch_conn_events(); }();
    // expected-warning@+1 {{after owning lease/slot}}
    return *h;
}

char bad_lambda_reentrant_capture_init(ConnSlot& conn) {
    const char* h = conn.header();
    auto cb = make_lambda_with_reentrant_capture();
    (void)cb;
    // expected-warning@+1 {{after owning lease/slot}}
    return *h;
}

SAFECPP_NO_REENTER void bad_no_reenter_invokes_lambda() {
    auto cb = make_uninvoked_reentrant_lambda();
    // expected-warning@+1 {{SAFECPP_NO_REENTER function invokes reentrant call}}
    cb();
}

SAFECPP_NO_REENTER void bad_no_reenter_reentrant_capture_init() {
    // expected-warning@+1 {{SAFECPP_NO_REENTER function invokes reentrant call}}
    auto cb = make_lambda_with_reentrant_capture();
    (void)cb;
}

struct Pump {
    Pump() { dispatch_conn_events(); }
};

struct AnnotatedPump {
    SAFECPP_MAY_REENTER(Conn) AnnotatedPump();
};

struct WrapperPump {
    Pump p;
    WrapperPump() {}
};

struct DefaultedWrapperPump {
    Pump p;
};

struct DerivedPump : Pump {
    DerivedPump() {}
};

void helper_constructs_pump() {
    Pump p;
    (void)p;
}

void helper_constructs_annotated_pump() {
    AnnotatedPump p;
    (void)p;
}

void helper_constructs_wrapper_pump() {
    WrapperPump w;
    (void)w;
}

void helper_constructs_defaulted_wrapper() {
    DefaultedWrapperPump w;
    (void)w;
}

void helper_constructs_derived_pump() {
    DerivedPump d;
    (void)d;
}

char good_pinned_across_pump(ConnSlot& conn) {
    ConnPin pin(conn);
    const char* h = conn.header();
    Pump p;
    (void)p;
    return *h;
}

char bad_helper_constructs_pump(ConnSlot& conn) {
    const char* h = conn.header();
    helper_constructs_pump();
    // expected-warning@+1 {{after owning lease/slot}}
    return *h;
}

char bad_direct_constructs_pump(ConnSlot& conn) {
    const char* h = conn.header();
    Pump p;
    (void)p;
    // expected-warning@+1 {{after owning lease/slot}}
    return *h;
}

char bad_direct_constructs_annotated_pump(ConnSlot& conn) {
    const char* h = conn.header();
    AnnotatedPump p;
    (void)p;
    // expected-warning@+1 {{after owning lease/slot}}
    return *h;
}

char bad_temp_constructs_pump(ConnSlot& conn) {
    const char* h = conn.header();
    (void)Pump();
    // expected-warning@+1 {{after owning lease/slot}}
    return *h;
}

char bad_helper_constructs_annotated_pump(ConnSlot& conn) {
    const char* h = conn.header();
    helper_constructs_annotated_pump();
    // expected-warning@+1 {{after owning lease/slot}}
    return *h;
}

char bad_helper_constructs_wrapper_pump(ConnSlot& conn) {
    const char* h = conn.header();
    helper_constructs_wrapper_pump();
    // expected-warning@+1 {{after owning lease/slot}}
    return *h;
}

char bad_helper_constructs_defaulted_wrapper(ConnSlot& conn) {
    const char* h = conn.header();
    helper_constructs_defaulted_wrapper();
    // expected-warning@+1 {{after owning lease/slot}}
    return *h;
}

char bad_helper_constructs_derived_pump(ConnSlot& conn) {
    const char* h = conn.header();
    helper_constructs_derived_pump();
    // expected-warning@+1 {{after owning lease/slot}}
    return *h;
}

SAFECPP_NO_REENTER void bad_no_reenter_constructs_pump() {
    // expected-warning@+1 {{SAFECPP_NO_REENTER function invokes reentrant call}}
    Pump p;
    (void)p;
}

SAFECPP_NO_REENTER void bad_no_reenter_calls_pump_helper() {
    // expected-warning@+1 {{SAFECPP_NO_REENTER function invokes reentrant call}}
    helper_constructs_pump();
}

SAFECPP_MAY_REENTER(Conn) int reentrant_int();

void helper_unevaluated_ops() {
    (void)sizeof(reentrant_int());
    (void)sizeof(Pump{});
    (void)alignof(decltype(reentrant_int()));
    (void)noexcept(reentrant_int());
    (void)noexcept(Pump{});
    (void)typeid(reentrant_int());
    decltype(reentrant_int()) x = 0;
    (void)x;
    (void)requires { reentrant_int(); };
}

char good_unevaluated_helper_preserves_view(ConnSlot& conn) {
    const char* h = conn.header();
    helper_unevaluated_ops();
    return *h;
}

SAFECPP_NO_REENTER void good_no_reenter_calls_unevaluated_helper() {
    helper_unevaluated_ops();
}

struct DtorPump {
    ~DtorPump() { dispatch_conn_events(); }
};

struct AnnotatedDtorPump {
    SAFECPP_MAY_REENTER(Conn) ~AnnotatedDtorPump();
};

struct DefaultedDtorWrapper {
    DtorPump p;
};

struct DerivedDtorWrapper : DtorPump {};

void helper_destroys_dtor_pump() {
    DtorPump p;
    (void)p;
}

void helper_destroys_annotated_dtor_pump() {
    AnnotatedDtorPump p;
    (void)p;
}

void helper_destroys_defaulted_dtor_wrapper() {
    DefaultedDtorWrapper w;
    (void)w;
}

void helper_destroys_derived_dtor_wrapper() {
    DerivedDtorWrapper d;
    (void)d;
}

void helper_destroys_dtor_pump_array() {
    DtorPump arr[2];
    (void)arr;
}

void helper_destroys_temp_dtor_pump() {
    (void)DtorPump{};
}

void helper_deletes_dtor_pump(DtorPump* p) {
    delete p;
}

void helper_unevaluated_dtor_ops() {
    (void)sizeof(DtorPump{});
    (void)noexcept(DtorPump{});
}

char good_unevaluated_dtor_preserves_view(ConnSlot& conn) {
    const char* h = conn.header();
    helper_unevaluated_dtor_ops();
    return *h;
}

char good_dtor_after_return_value(ConnSlot& conn) {
    const char* h = conn.header();
    DtorPump p;
    (void)p;
    return *h;
}

char good_pinned_across_dtor_pump(ConnSlot& conn) {
    const char* h = conn.header();
    {
        ConnPin pin(conn);
        DtorPump p;
        (void)p;
    }
    return *h;
}

char bad_helper_destroys_dtor_pump(ConnSlot& conn) {
    const char* h = conn.header();
    helper_destroys_dtor_pump();
    // expected-warning@+1 {{after owning lease/slot}}
    return *h;
}

char bad_helper_destroys_annotated_dtor_pump(ConnSlot& conn) {
    const char* h = conn.header();
    helper_destroys_annotated_dtor_pump();
    // expected-warning@+1 {{after owning lease/slot}}
    return *h;
}

char bad_helper_destroys_defaulted_dtor_wrapper(ConnSlot& conn) {
    const char* h = conn.header();
    helper_destroys_defaulted_dtor_wrapper();
    // expected-warning@+1 {{after owning lease/slot}}
    return *h;
}

char bad_helper_destroys_derived_dtor_wrapper(ConnSlot& conn) {
    const char* h = conn.header();
    helper_destroys_derived_dtor_wrapper();
    // expected-warning@+1 {{after owning lease/slot}}
    return *h;
}

char bad_helper_destroys_dtor_pump_array(ConnSlot& conn) {
    const char* h = conn.header();
    helper_destroys_dtor_pump_array();
    // expected-warning@+1 {{after owning lease/slot}}
    return *h;
}

char bad_helper_destroys_temp_dtor_pump(ConnSlot& conn) {
    const char* h = conn.header();
    helper_destroys_temp_dtor_pump();
    // expected-warning@+1 {{after owning lease/slot}}
    return *h;
}

char bad_helper_deletes_dtor_pump(ConnSlot& conn, DtorPump* p) {
    const char* h = conn.header();
    helper_deletes_dtor_pump(p);
    // expected-warning@+1 {{after owning lease/slot}}
    return *h;
}

char bad_direct_scope_exit_dtor_pump(ConnSlot& conn) {
    const char* h = conn.header();
    {
        DtorPump p;
        (void)p;
    }
    // expected-warning@+1 {{after owning lease/slot}}
    return *h;
}

char bad_direct_temp_dtor_pump(ConnSlot& conn) {
    const char* h = conn.header();
    (void)DtorPump{};
    // expected-warning@+1 {{after owning lease/slot}}
    return *h;
}

char bad_direct_delete_dtor_pump(ConnSlot& conn, DtorPump* p) {
    const char* h = conn.header();
    delete p;
    // expected-warning@+1 {{after owning lease/slot}}
    return *h;
}

SAFECPP_NO_REENTER void bad_no_reenter_destroys_dtor_pump() {
    // expected-warning@+1 {{SAFECPP_NO_REENTER function invokes reentrant call}}
    DtorPump p;
    (void)p;
}

SAFECPP_NO_REENTER void bad_no_reenter_calls_dtor_pump_helper() {
    // expected-warning@+1 {{SAFECPP_NO_REENTER function invokes reentrant call}}
    helper_destroys_dtor_pump();
}

struct SAFECPP_STABLE_LEASE ScopedConnPin {
    explicit ScopedConnPin(ConnSlot&);
    ~ScopedConnPin() {}
};

char good_scoped_pin_outlives_dtor_pump(ConnSlot& conn) {
    const char* h = conn.header();
    {
        ScopedConnPin pin(conn);
        DtorPump p;
        (void)p;
    }
    return *h;
}

char bad_scoped_pin_destroyed_before_dtor_pump(ConnSlot& conn) {
    const char* h = conn.header();
    {
        DtorPump p;
        ScopedConnPin pin(conn);
        (void)p;
    }
    // expected-warning@+1 {{after owning lease/slot}}
    return *h;
}

void helper_constexpr_false() {
    if constexpr (false) {
        dispatch_conn_events();
    }
}

void helper_constexpr_true_else_discarded() {
    if constexpr (true) {
    } else {
        dispatch_conn_events();
    }
}

void helper_constexpr_false_then_discarded() {
    if constexpr (false) {
        dispatch_conn_events();
    } else {
    }
}

void helper_constexpr_nested_clean() {
    if constexpr (false) {
        dispatch_conn_events();
    } else if constexpr (true) {
    } else {
        dispatch_conn_events();
    }
}

void helper_constexpr_discarded_dtor() {
    if constexpr (false) {
        DtorPump p;
        (void)p;
    }
}

void helper_constexpr_true_taken() {
    if constexpr (true) {
        dispatch_conn_events();
    }
}

void helper_constexpr_false_else_taken() {
    if constexpr (false) {
    } else {
        dispatch_conn_events();
    }
}

void helper_constexpr_nested_taken() {
    if constexpr (false) {
    } else if constexpr (true) {
        dispatch_conn_events();
    }
}

template <bool B>
void helper_constexpr_template() {
    if constexpr (B) {
        dispatch_conn_events();
    }
}

void helper_constexpr_init_reentrant() {
    if constexpr (int x = reentrant_int(); false) {
        (void)x;
    }
}

char good_constexpr_discarded_preserves_view(ConnSlot& conn) {
    const char* h = conn.header();
    helper_constexpr_false();
    helper_constexpr_true_else_discarded();
    helper_constexpr_false_then_discarded();
    helper_constexpr_nested_clean();
    helper_constexpr_discarded_dtor();
    helper_constexpr_template<false>();
    return *h;
}

SAFECPP_NO_REENTER void good_no_reenter_calls_constexpr_discarded() {
    helper_constexpr_false();
    helper_constexpr_true_else_discarded();
    helper_constexpr_false_then_discarded();
    helper_constexpr_nested_clean();
    helper_constexpr_discarded_dtor();
    helper_constexpr_template<false>();
}

char bad_constexpr_true_taken(ConnSlot& conn) {
    const char* h = conn.header();
    helper_constexpr_true_taken();
    // expected-warning@+1 {{after owning lease/slot}}
    return *h;
}

char bad_constexpr_false_else_taken(ConnSlot& conn) {
    const char* h = conn.header();
    helper_constexpr_false_else_taken();
    // expected-warning@+1 {{after owning lease/slot}}
    return *h;
}

char bad_constexpr_nested_taken(ConnSlot& conn) {
    const char* h = conn.header();
    helper_constexpr_nested_taken();
    // expected-warning@+1 {{after owning lease/slot}}
    return *h;
}

char bad_constexpr_template_true(ConnSlot& conn) {
    const char* h = conn.header();
    helper_constexpr_template<true>();
    // expected-warning@+1 {{after owning lease/slot}}
    return *h;
}

char bad_constexpr_init_reentrant(ConnSlot& conn) {
    const char* h = conn.header();
    helper_constexpr_init_reentrant();
    // expected-warning@+1 {{after owning lease/slot}}
    return *h;
}

SAFECPP_NO_REENTER void bad_no_reenter_calls_constexpr_true() {
    // expected-warning@+1 {{SAFECPP_NO_REENTER function invokes reentrant call}}
    helper_constexpr_true_taken();
}

SAFECPP_NO_REENTER void bad_no_reenter_calls_constexpr_init_reentrant() {
    // expected-warning@+1 {{SAFECPP_NO_REENTER function invokes reentrant call}}
    helper_constexpr_init_reentrant();
}

int consume_default_reentrant(int = reentrant_int()) { return 0; }

struct CtorDefaultReentrant {
    explicit CtorDefaultReentrant(int = reentrant_int()) {}
};

struct AggDefaultReentrant {
    int x = reentrant_int();
};

void helper_calls_default_arg() { consume_default_reentrant(); }
void helper_calls_explicit_arg() { consume_default_reentrant(0); }
void helper_constructs_default_arg_ctor() {
    CtorDefaultReentrant c;
    (void)c;
}
void helper_constructs_agg_default_init() {
    AggDefaultReentrant a{};
    (void)a;
}
void helper_constructs_agg_explicit_init() {
    AggDefaultReentrant a{0};
    (void)a;
}
void helper_sizeof_default_arg() { (void)sizeof(consume_default_reentrant()); }

char good_explicit_arg_and_unevaluated_default_arg(ConnSlot& conn) {
    const char* h = conn.header();
    consume_default_reentrant(0);
    helper_calls_explicit_arg();
    helper_constructs_agg_explicit_init();
    helper_sizeof_default_arg();
    return *h;
}

SAFECPP_NO_REENTER void good_no_reenter_explicit_arg_and_unevaluated_default() {
    consume_default_reentrant(0);
    helper_calls_explicit_arg();
    helper_constructs_agg_explicit_init();
    helper_sizeof_default_arg();
}

char bad_helper_default_arg(ConnSlot& conn) {
    const char* h = conn.header();
    helper_calls_default_arg();
    // expected-warning@+1 {{after owning lease/slot}}
    return *h;
}

char bad_direct_default_arg(ConnSlot& conn) {
    const char* h = conn.header();
    consume_default_reentrant();
    // expected-warning@+1 {{after owning lease/slot}}
    return *h;
}

char bad_helper_ctor_default_arg(ConnSlot& conn) {
    const char* h = conn.header();
    helper_constructs_default_arg_ctor();
    // expected-warning@+1 {{after owning lease/slot}}
    return *h;
}

char bad_direct_ctor_default_arg(ConnSlot& conn) {
    const char* h = conn.header();
    CtorDefaultReentrant c;
    (void)c;
    // expected-warning@+1 {{after owning lease/slot}}
    return *h;
}

char bad_helper_agg_default_init(ConnSlot& conn) {
    const char* h = conn.header();
    helper_constructs_agg_default_init();
    // expected-warning@+1 {{after owning lease/slot}}
    return *h;
}

char bad_direct_agg_default_init(ConnSlot& conn) {
    const char* h = conn.header();
    AggDefaultReentrant a{};
    (void)a;
    // expected-warning@+1 {{after owning lease/slot}}
    return *h;
}

SAFECPP_NO_REENTER void bad_no_reenter_direct_default_arg() {
    // expected-warning@+1 {{SAFECPP_NO_REENTER function invokes reentrant call}}
    consume_default_reentrant();
}

SAFECPP_NO_REENTER void bad_no_reenter_helper_default_arg() {
    // expected-warning@+1 {{SAFECPP_NO_REENTER function invokes reentrant call}}
    helper_calls_default_arg();
}

SAFECPP_NO_REENTER void bad_no_reenter_direct_agg_default_init() {
    // expected-warning@+1 {{SAFECPP_NO_REENTER function invokes reentrant call}}
    AggDefaultReentrant a{};
    (void)a;
}

constexpr void consteval_pump_only() {
    if consteval {
        (void)reentrant_int();
    }
}

constexpr void not_consteval_safe_else_pump() {
    if !consteval {
    } else {
        (void)reentrant_int();
    }
}

constexpr void consteval_safe_else_pump() {
    if consteval {
    } else {
        (void)reentrant_int();
    }
}

constexpr void not_consteval_pump() {
    if !consteval {
        (void)reentrant_int();
    }
}

char good_consteval_only_helpers(ConnSlot& conn) {
    const char* h = conn.header();
    consteval_pump_only();
    not_consteval_safe_else_pump();
    return *h;
}

SAFECPP_NO_REENTER void good_no_reenter_consteval_only_helpers() {
    consteval_pump_only();
    not_consteval_safe_else_pump();
}

char bad_consteval_else_runtime_pump(ConnSlot& conn) {
    const char* h = conn.header();
    consteval_safe_else_pump();
    // expected-warning@+1 {{after owning lease/slot}}
    return *h;
}

char bad_not_consteval_runtime_pump(ConnSlot& conn) {
    const char* h = conn.header();
    not_consteval_pump();
    // expected-warning@+1 {{after owning lease/slot}}
    return *h;
}

SAFECPP_NO_REENTER void bad_no_reenter_consteval_else_pump() {
    // expected-warning@+1 {{SAFECPP_NO_REENTER function invokes reentrant call}}
    consteval_safe_else_pump();
}

SAFECPP_NO_REENTER void bad_no_reenter_not_consteval_pump() {
    // expected-warning@+1 {{SAFECPP_NO_REENTER function invokes reentrant call}}
    not_consteval_pump();
}

void helper_unused_local_class_method() {
    struct Local {
        void unused() { (void)reentrant_int(); }
        void used() {}
    };
    Local l;
    l.used();
}

void helper_unused_local_class_default_init() {
    struct Local {
        int x = reentrant_int();
    };
    (void)sizeof(Local);
}

void helper_used_local_class_method() {
    struct Local {
        void run() { (void)reentrant_int(); }
    };
    Local l;
    l.run();
}

void helper_used_local_class_static_method() {
    struct Local {
        static void run() { (void)reentrant_int(); }
    };
    Local::run();
}

void helper_used_local_class_ctor() {
    struct Local {
        Local() { (void)reentrant_int(); }
    };
    Local l;
    (void)l;
}

void helper_used_local_class_dtor() {
    struct Local {
        ~Local() { (void)reentrant_int(); }
    };
    Local l;
    (void)l;
}

void helper_used_local_class_default_init() {
    struct Local {
        int x = reentrant_int();
    };
    Local l{};
    (void)l;
}

char good_unused_local_class_helpers(ConnSlot& conn) {
    const char* h = conn.header();
    helper_unused_local_class_method();
    helper_unused_local_class_default_init();
    return *h;
}

SAFECPP_NO_REENTER void good_no_reenter_unused_local_class_helpers() {
    helper_unused_local_class_method();
    helper_unused_local_class_default_init();
}

char bad_used_local_class_method(ConnSlot& conn) {
    const char* h = conn.header();
    helper_used_local_class_method();
    // expected-warning@+1 {{after owning lease/slot}}
    return *h;
}

char bad_used_local_class_static(ConnSlot& conn) {
    const char* h = conn.header();
    helper_used_local_class_static_method();
    // expected-warning@+1 {{after owning lease/slot}}
    return *h;
}

char bad_used_local_class_ctor(ConnSlot& conn) {
    const char* h = conn.header();
    helper_used_local_class_ctor();
    // expected-warning@+1 {{after owning lease/slot}}
    return *h;
}

char bad_used_local_class_dtor(ConnSlot& conn) {
    const char* h = conn.header();
    helper_used_local_class_dtor();
    // expected-warning@+1 {{after owning lease/slot}}
    return *h;
}

char bad_used_local_class_default_init(ConnSlot& conn) {
    const char* h = conn.header();
    helper_used_local_class_default_init();
    // expected-warning@+1 {{after owning lease/slot}}
    return *h;
}

SAFECPP_NO_REENTER void bad_no_reenter_local_class_method() {
    // expected-warning@+1 {{SAFECPP_NO_REENTER function invokes reentrant call}}
    helper_used_local_class_method();
}

char good_unrelated_pin_alias_released(ConnSlot& conn1, ConnSlot& conn2) {
    ConnPin pin1(conn1);
    ConnPin pin2(conn2);
    auto& alias2 = pin2;
    const char* h1 = conn1.header();
    alias2.release();
    dispatch_conn_events();
    return *h1;
}

char bad_pin_ref_alias_released_early(ConnSlot& conn) {
    ConnPin pin(conn);
    auto& alias = pin;
    const char* h = conn.header();
    alias.release();
    dispatch_conn_events();
    // expected-warning@+1 {{after owning lease/slot}}
    return *h;
}

char bad_pin_chained_ref_alias_released_early(ConnSlot& conn) {
    ConnPin pin(conn);
    auto& alias1 = pin;
    auto& alias2 = alias1;
    const char* h = conn.header();
    alias2.release();
    dispatch_conn_events();
    // expected-warning@+1 {{after owning lease/slot}}
    return *h;
}

char bad_pin_ptr_alias_released_early(ConnSlot& conn) {
    ConnPin pin(conn);
    ConnPin* p = &pin;
    const char* h = conn.header();
    p->release();
    dispatch_conn_events();
    // expected-warning@+1 {{after owning lease/slot}}
    return *h;
}

char bad_pin_ptr_deref_alias_released_early(ConnSlot& conn) {
    ConnPin pin(conn);
    ConnPin* p = &pin;
    const char* h = conn.header();
    (*p).release();
    dispatch_conn_events();
    // expected-warning@+1 {{after owning lease/slot}}
    return *h;
}

char bad_pin_conditional_ptr_alias_released_early(ConnSlot& conn1, ConnSlot& conn2, bool first) {
    ConnPin pin1(conn1);
    ConnPin pin2(conn2);
    ConnPin* p = first ? &pin1 : &pin2;
    const char* h1 = conn1.header();
    p->release();
    dispatch_conn_events();
    // expected-warning@+1 {{after owning lease/slot}}
    return *h1;
}

char bad_pin_ptr_to_ptr_released_early(ConnSlot& conn) {
    ConnPin pin(conn);
    ConnPin* p = &pin;
    ConnPin** pp = &p;
    const char* h = conn.header();
    (*pp)->release();
    dispatch_conn_events();
    // expected-warning@+1 {{after owning lease/slot}}
    return *h;
}

char bad_pin_ref_alias_conditionally_released(ConnSlot& conn, bool drop) {
    ConnPin pin(conn);
    auto& alias = pin;
    const char* h = conn.header();
    if (drop) alias.release();
    dispatch_conn_events();
    // expected-warning@+1 {{after owning lease/slot}}
    return *h;
}

struct CleanCustomAlloc {
    static void* operator new(decltype(sizeof(0)));
    static void operator delete(void*) noexcept;
};

struct ReentrantNew {
    SAFECPP_MAY_REENTER(Conn) static void* operator new(decltype(sizeof(0)));
    static void operator delete(void*) noexcept;
};

struct ReentrantDelete {
    static void* operator new(decltype(sizeof(0)));
    SAFECPP_MAY_REENTER(Conn) static void operator delete(void*) noexcept;
};

struct ReentrantDeleteBody {
    static void operator delete(void*) noexcept { dispatch_conn_events(); }
};

struct ReentrantArrayAlloc {
    SAFECPP_MAY_REENTER(Conn) static void* operator new[](decltype(sizeof(0)));
    SAFECPP_MAY_REENTER(Conn) static void operator delete[](void*) noexcept;
};

struct ReentrantPlacementTag {};
struct ReentrantPlacementDelete {
    ReentrantPlacementDelete();
    static void* operator new(decltype(sizeof(0)), ReentrantPlacementTag);
    SAFECPP_MAY_REENTER(Conn) static void operator delete(void*, ReentrantPlacementTag) noexcept;
};

void helper_clean_new_delete(CleanCustomAlloc* p) {
    auto* q = new CleanCustomAlloc();
    delete p;
    delete q;
}

void helper_reentrant_new() {
    auto* p = new ReentrantNew();
    (void)p;
}

void helper_reentrant_delete(ReentrantDelete* p) { delete p; }

void helper_reentrant_delete_body(ReentrantDeleteBody* p) { delete p; }

void helper_reentrant_array_new() {
    auto* p = new ReentrantArrayAlloc[2];
    (void)p;
}

void helper_reentrant_array_delete(ReentrantArrayAlloc* p) { delete[] p; }

void helper_reentrant_placement_new() {
    auto* p = new (ReentrantPlacementTag{}) ReentrantPlacementDelete();
    (void)p;
}

char good_clean_custom_new_delete(ConnSlot& conn, CleanCustomAlloc* p) {
    const char* h = conn.header();
    helper_clean_new_delete(p);
    auto* q = new CleanCustomAlloc();
    delete q;
    return *h;
}

char bad_direct_reentrant_new(ConnSlot& conn) {
    const char* h = conn.header();
    auto* p = new ReentrantNew();
    (void)p;
    // expected-warning@+1 {{after owning lease/slot}}
    return *h;
}

char bad_helper_reentrant_new(ConnSlot& conn) {
    const char* h = conn.header();
    helper_reentrant_new();
    // expected-warning@+1 {{after owning lease/slot}}
    return *h;
}

char bad_direct_reentrant_delete(ConnSlot& conn, ReentrantDelete* p) {
    const char* h = conn.header();
    delete p;
    // expected-warning@+1 {{after owning lease/slot}}
    return *h;
}

char bad_helper_reentrant_delete(ConnSlot& conn, ReentrantDelete* p) {
    const char* h = conn.header();
    helper_reentrant_delete(p);
    // expected-warning@+1 {{after owning lease/slot}}
    return *h;
}

char bad_helper_reentrant_delete_body(ConnSlot& conn, ReentrantDeleteBody* p) {
    const char* h = conn.header();
    helper_reentrant_delete_body(p);
    // expected-warning@+1 {{after owning lease/slot}}
    return *h;
}

char bad_direct_reentrant_array_new(ConnSlot& conn) {
    const char* h = conn.header();
    auto* p = new ReentrantArrayAlloc[2];
    (void)p;
    // expected-warning@+1 {{after owning lease/slot}}
    return *h;
}

char bad_helper_reentrant_array_new(ConnSlot& conn) {
    const char* h = conn.header();
    helper_reentrant_array_new();
    // expected-warning@+1 {{after owning lease/slot}}
    return *h;
}

char bad_direct_reentrant_array_delete(ConnSlot& conn, ReentrantArrayAlloc* p) {
    const char* h = conn.header();
    delete[] p;
    // expected-warning@+1 {{after owning lease/slot}}
    return *h;
}

char bad_helper_reentrant_array_delete(ConnSlot& conn, ReentrantArrayAlloc* p) {
    const char* h = conn.header();
    helper_reentrant_array_delete(p);
    // expected-warning@+1 {{after owning lease/slot}}
    return *h;
}

char bad_helper_reentrant_placement_new(ConnSlot& conn) {
    const char* h = conn.header();
    helper_reentrant_placement_new();
    // expected-warning@+1 {{after owning lease/slot}}
    return *h;
}

SAFECPP_NO_REENTER void bad_no_reenter_custom_new_delete(ReentrantDelete* p) {
    // expected-warning@+1 {{SAFECPP_NO_REENTER function invokes reentrant call}}
    auto* q = new ReentrantNew();
    (void)q;
    // expected-warning@+1 {{SAFECPP_NO_REENTER function invokes reentrant call}}
    delete p;
}

int may_throw_init_arg();

struct TrivialNewReentrantDelete {
    int x;
    static void* operator new(decltype(sizeof(0)));
    SAFECPP_MAY_REENTER(Conn) static void operator delete(void*) noexcept;
};

struct NoexceptCtorReentrantDelete {
    NoexceptCtorReentrantDelete() noexcept {}
    static void* operator new(decltype(sizeof(0)));
    SAFECPP_MAY_REENTER(Conn) static void operator delete(void*) noexcept;
};

void helper_nonthrowing_new_with_reentrant_delete() {
    auto* a = new TrivialNewReentrantDelete;
    auto* b = new TrivialNewReentrantDelete();
    auto* c = new TrivialNewReentrantDelete{};
    auto* d = new NoexceptCtorReentrantDelete();
    (void)a;
    (void)b;
    (void)c;
    (void)d;
}

void helper_throwing_arg_new_with_reentrant_delete() {
    auto* a = new TrivialNewReentrantDelete{may_throw_init_arg()};
    (void)a;
}

char good_nonthrowing_new_with_reentrant_delete(ConnSlot& conn) {
    const char* h = conn.header();
    helper_nonthrowing_new_with_reentrant_delete();
    auto* a = new TrivialNewReentrantDelete;
    auto* b = new NoexceptCtorReentrantDelete();
    (void)a;
    (void)b;
    return *h;
}

SAFECPP_NO_REENTER void good_no_reenter_nonthrowing_new_with_reentrant_delete() {
    helper_nonthrowing_new_with_reentrant_delete();
    auto* a = new TrivialNewReentrantDelete;
    auto* b = new NoexceptCtorReentrantDelete();
    (void)a;
    (void)b;
}

char bad_direct_throwing_arg_new_with_reentrant_delete(ConnSlot& conn) {
    const char* h = conn.header();
    auto* a = new TrivialNewReentrantDelete{may_throw_init_arg()};
    (void)a;
    // expected-warning@+1 {{after owning lease/slot}}
    return *h;
}

char bad_helper_throwing_arg_new_with_reentrant_delete(ConnSlot& conn) {
    const char* h = conn.header();
    helper_throwing_arg_new_with_reentrant_delete();
    // expected-warning@+1 {{after owning lease/slot}}
    return *h;
}

struct UnwindGuard {
    ~UnwindGuard() { dispatch_conn_events(); }
};

struct ThrowingMemberCtor {
    ThrowingMemberCtor();
};

struct CtorThrowInBody {
    UnwindGuard g;
    CtorThrowInBody() { throw 1; }
};

struct CtorThrowCaughtInBody {
    UnwindGuard g;
    CtorThrowCaughtInBody() {
        try {
            throw 1;
        } catch (...) {
        }
    }
};

struct CtorThrowInLaterInit {
    UnwindGuard g;
    int x = may_throw_init_arg();
    CtorThrowInLaterInit() {}
};

struct CtorGuardAfterThrow {
    int x = may_throw_init_arg();
    UnwindGuard g;
    CtorGuardAfterThrow() {}
};

struct CtorThrowWithBase : UnwindGuard {
    CtorThrowWithBase() { throw 1; }
};

struct CtorDelegatingThrow {
    UnwindGuard g;
    CtorDelegatingThrow(int) {}
    CtorDelegatingThrow() : CtorDelegatingThrow(0) { throw 1; }
};

struct CtorDefaultedThrow {
    UnwindGuard g;
    ThrowingMemberCtor m;
};

struct AggUnwind {
    UnwindGuard g;
    int x;
};

struct CtorNoexceptWithGuard {
    UnwindGuard g;
    CtorNoexceptWithGuard() noexcept {}
};

void helper_unwind_body() {
    try {
        (void)new CtorThrowInBody;
    } catch (...) {
    }
}

void helper_unwind_later_init() {
    try {
        (void)new CtorThrowInLaterInit;
    } catch (...) {
    }
}

void helper_unwind_base() {
    try {
        (void)new CtorThrowWithBase;
    } catch (...) {
    }
}

void helper_unwind_delegating() {
    try {
        (void)new CtorDelegatingThrow;
    } catch (...) {
    }
}

void helper_unwind_defaulted() {
    try {
        (void)new CtorDefaultedThrow;
    } catch (...) {
    }
}

void helper_unwind_agg() {
    try {
        (void)new AggUnwind{UnwindGuard{}, may_throw_init_arg()};
    } catch (...) {
    }
}

void helper_noexcept_with_guard() {
    auto* p = new CtorNoexceptWithGuard;
    (void)p;
}

void helper_guard_after_throw() {
    try {
        (void)new CtorGuardAfterThrow;
    } catch (...) {
    }
}

void helper_caught_throw_in_body() {
    auto* p = new CtorThrowCaughtInBody;
    (void)p;
}

char good_nonthrowing_ctor_with_guard(ConnSlot& conn) {
    const char* h = conn.header();
    helper_noexcept_with_guard();
    helper_guard_after_throw();
    helper_caught_throw_in_body();
    return *h;
}

SAFECPP_NO_REENTER void good_no_reenter_nonthrowing_ctor_with_guard() {
    helper_noexcept_with_guard();
    helper_guard_after_throw();
    helper_caught_throw_in_body();
}

char bad_helper_unwind_body(ConnSlot& conn) {
    const char* h = conn.header();
    helper_unwind_body();
    // expected-warning@+1 {{after owning lease/slot}}
    return *h;
}

char bad_helper_unwind_later_init(ConnSlot& conn) {
    const char* h = conn.header();
    helper_unwind_later_init();
    // expected-warning@+1 {{after owning lease/slot}}
    return *h;
}

char bad_helper_unwind_base(ConnSlot& conn) {
    const char* h = conn.header();
    helper_unwind_base();
    // expected-warning@+1 {{after owning lease/slot}}
    return *h;
}

char bad_helper_unwind_delegating(ConnSlot& conn) {
    const char* h = conn.header();
    helper_unwind_delegating();
    // expected-warning@+1 {{after owning lease/slot}}
    return *h;
}

char bad_helper_unwind_defaulted(ConnSlot& conn) {
    const char* h = conn.header();
    helper_unwind_defaulted();
    // expected-warning@+1 {{after owning lease/slot}}
    return *h;
}

char bad_helper_unwind_agg(ConnSlot& conn) {
    const char* h = conn.header();
    helper_unwind_agg();
    // expected-warning@+1 {{after owning lease/slot}}
    return *h;
}

char bad_direct_unwind_body(ConnSlot& conn) {
    const char* h = conn.header();
    try {
        (void)new CtorThrowInBody;
    } catch (...) {
    }
    // expected-warning@+1 {{after owning lease/slot}}
    return *h;
}

char bad_direct_unwind_agg(ConnSlot& conn) {
    const char* h = conn.header();
    try {
        (void)new AggUnwind{UnwindGuard{}, may_throw_init_arg()};
    } catch (...) {
    }
    // expected-warning@+1 {{after owning lease/slot}}
    return *h;
}

SAFECPP_NO_REENTER void bad_no_reenter_unwind_body() {
    try {
        // expected-warning@+1 {{SAFECPP_NO_REENTER function invokes reentrant call}}
        (void)new CtorThrowInBody;
    } catch (...) {
    }
}

void inspect_pin_const_ref(const ConnPin&);
void touch_pin_ref(ConnPin&);
void inspect_pin_ptr(ConnPin*);
void drop_pin_ref(ConnPin& pin SAFECPP_INVALIDATES) { pin.release(); }
void drop_pin_ptr(ConnPin* pin SAFECPP_INVALIDATES) { pin->release(); }
void drop_pin_rv(ConnPin&& pin SAFECPP_INVALIDATES) { pin.release(); }
void take_pin_val(ConnPin pin) { pin.release(); }
void drop_pin_and_pump(ConnPin& pin SAFECPP_INVALIDATES) {
    pin.release();
    dispatch_conn_events();
}

char good_non_consuming_pin_calls(ConnSlot& conn1, ConnSlot& conn2) {
    ConnPin pin1(conn1);
    ConnPin pin2(conn2);
    const char* h1 = conn1.header();
    inspect_pin_const_ref(pin1);
    touch_pin_ref(pin1);
    inspect_pin_ptr(&pin1);
    drop_pin_ref(pin2);
    dispatch_conn_events();
    return *h1;
}

char good_moved_pin_still_live(ConnSlot& conn) {
    ConnPin pin(conn);
    ConnPin moved(static_cast<ConnPin&&>(pin));
    (void)moved;
    const char* h = conn.header();
    dispatch_conn_events();
    return *h;
}

char bad_drop_pin_ref(ConnSlot& conn) {
    ConnPin pin(conn);
    const char* h = conn.header();
    drop_pin_ref(pin);
    dispatch_conn_events();
    // expected-warning@+1 {{after owning lease/slot}}
    return *h;
}

char bad_drop_pin_ref_alias(ConnSlot& conn) {
    ConnPin pin(conn);
    auto& alias = pin;
    const char* h = conn.header();
    drop_pin_ref(alias);
    dispatch_conn_events();
    // expected-warning@+1 {{after owning lease/slot}}
    return *h;
}

char bad_drop_pin_deref_ptr(ConnSlot& conn) {
    ConnPin pin(conn);
    ConnPin* p = &pin;
    const char* h = conn.header();
    drop_pin_ref(*p);
    dispatch_conn_events();
    // expected-warning@+1 {{after owning lease/slot}}
    return *h;
}

char bad_drop_pin_ptr(ConnSlot& conn) {
    ConnPin pin(conn);
    const char* h = conn.header();
    drop_pin_ptr(&pin);
    dispatch_conn_events();
    // expected-warning@+1 {{after owning lease/slot}}
    return *h;
}

char bad_drop_pin_ptr_alias(ConnSlot& conn) {
    ConnPin pin(conn);
    ConnPin* p = &pin;
    const char* h = conn.header();
    drop_pin_ptr(p);
    dispatch_conn_events();
    // expected-warning@+1 {{after owning lease/slot}}
    return *h;
}

char bad_drop_pin_rv(ConnSlot& conn) {
    ConnPin pin(conn);
    const char* h = conn.header();
    drop_pin_rv(static_cast<ConnPin&&>(pin));
    dispatch_conn_events();
    // expected-warning@+1 {{after owning lease/slot}}
    return *h;
}

char bad_take_pin_val(ConnSlot& conn) {
    ConnPin pin(conn);
    const char* h = conn.header();
    take_pin_val(static_cast<ConnPin&&>(pin));
    dispatch_conn_events();
    // expected-warning@+1 {{after owning lease/slot}}
    return *h;
}

char bad_drop_pin_and_pump(ConnSlot& conn) {
    ConnPin pin(conn);
    const char* h = conn.header();
    drop_pin_and_pump(pin);
    // expected-warning@+1 {{after owning lease/slot}}
    return *h;
}

char bad_moved_pin_released(ConnSlot& conn) {
    ConnPin pin(conn);
    ConnPin moved(static_cast<ConnPin&&>(pin));
    const char* h = conn.header();
    moved.release();
    dispatch_conn_events();
    // expected-warning@+1 {{after owning lease/slot}}
    return *h;
}

int helper_builtin_constant_p_reentrant() { return __builtin_constant_p(reentrant_int()); }

char good_helper_builtin_constant_p_preserves_view(ConnSlot& conn) {
    const char* h = conn.header();
    (void)helper_builtin_constant_p_reentrant();
    (void)__builtin_constant_p(reentrant_int());
    return *h;
}

SAFECPP_NO_REENTER int good_no_reenter_builtin_constant_p() {
    (void)helper_builtin_constant_p_reentrant();
    return __builtin_constant_p(reentrant_int());
}

int helper_real_reentrant_after_builtin() {
    (void)__builtin_constant_p(0);
    return reentrant_int();
}

char bad_real_reentrant_after_builtin(ConnSlot& conn) {
    const char* h = conn.header();
    (void)helper_real_reentrant_after_builtin();
    // expected-warning@+1 {{after owning lease/slot}}
    return *h;
}

int may_throw_filler_init();
int no_throw_filler_init() noexcept;

struct ThrowingFillerArray {
    int x = may_throw_filler_init();
    static void* operator new[](decltype(sizeof(0))) noexcept;
    SAFECPP_MAY_REENTER(Conn) static void operator delete[](void*) noexcept;
};

struct NoThrowFillerArray {
    int x = no_throw_filler_init();
    static void* operator new[](decltype(sizeof(0))) noexcept;
    SAFECPP_MAY_REENTER(Conn) static void operator delete[](void*) noexcept;
};

struct ThrowingFillerDtor {
    int x = may_throw_filler_init();
    ~ThrowingFillerDtor() { dispatch_conn_events(); }
};

void helper_new_throwing_filler_array() {
    auto* p = new ThrowingFillerArray[2]{};
    (void)p;
}

void helper_new_partial_throwing_filler_array() {
    auto* p = new ThrowingFillerArray[2]{{0}};
    (void)p;
}

void helper_new_nothrow_filler_array() {
    auto* p = new NoThrowFillerArray[2]{};
    (void)p;
}

void helper_agg_throwing_filler_dtor() {
    ThrowingFillerDtor arr[2]{};
    (void)arr;
}

void helper_agg_partial_throwing_filler_dtor() {
    ThrowingFillerDtor arr[2]{{0}};
    (void)arr;
}

char bad_new_throwing_filler_array(ConnSlot& conn) {
    const char* h = conn.header();
    helper_new_throwing_filler_array();
    // expected-warning@+1 {{after owning lease/slot}}
    return *h;
}

SAFECPP_NO_REENTER void bad_no_reenter_new_throwing_filler_array() {
    // expected-warning@+1 {{SAFECPP_NO_REENTER function invokes reentrant call}}
    helper_new_throwing_filler_array();
}

char bad_new_partial_throwing_filler_array(ConnSlot& conn) {
    const char* h = conn.header();
    helper_new_partial_throwing_filler_array();
    // expected-warning@+1 {{after owning lease/slot}}
    return *h;
}

char good_new_nothrow_filler_array(ConnSlot& conn) {
    const char* h = conn.header();
    helper_new_nothrow_filler_array();
    return *h;
}

SAFECPP_NO_REENTER void good_no_reenter_new_nothrow_filler_array() {
    helper_new_nothrow_filler_array();
}

char bad_agg_throwing_filler_dtor(ConnSlot& conn) {
    const char* h = conn.header();
    helper_agg_throwing_filler_dtor();
    // expected-warning@+1 {{after owning lease/slot}}
    return *h;
}

char bad_agg_partial_throwing_filler_dtor(ConnSlot& conn) {
    const char* h = conn.header();
    helper_agg_partial_throwing_filler_dtor();
    // expected-warning@+1 {{after owning lease/slot}}
    return *h;
}

struct FillerReentrantCall {
    int x = reentrant_int();
};

char bad_direct_agg_throwing_filler_dtor(ConnSlot& conn) {
    const char* h = conn.header();
    ThrowingFillerDtor arr[2]{};
    (void)arr;
    // expected-warning@+1 {{after owning lease/slot}}
    return *h;
}

char bad_direct_agg_partial_throwing_filler_dtor(ConnSlot& conn) {
    const char* h = conn.header();
    ThrowingFillerDtor arr[2]{{0}};
    (void)arr;
    // expected-warning@+1 {{after owning lease/slot}}
    return *h;
}

char good_direct_agg_single_throwing_filler(ConnSlot& conn) {
    const char* h = conn.header();
    ThrowingFillerDtor arr[1]{};
    (void)arr;
    return *h;
}

char bad_direct_agg_filler_call_reentrant(ConnSlot& conn) {
    const char* h = conn.header();
    FillerReentrantCall arr[2]{};
    (void)arr;
    // expected-warning@+1 {{after owning lease/slot}}
    return *h;
}

struct ThrowingElemDtor {
    ThrowingElemDtor();
    ~ThrowingElemDtor() { dispatch_conn_events(); }
};

struct NoThrowElemDtor {
    NoThrowElemDtor() noexcept;
    ~NoThrowElemDtor() { dispatch_conn_events(); }
};

void helper_new_throwing_elem_array_2() {
    try {
        (void)new ThrowingElemDtor[2];
    } catch (...) {
    }
}

void helper_new_throwing_elem_array_dyn(unsigned n) {
    try {
        (void)new ThrowingElemDtor[n];
    } catch (...) {
    }
}

void helper_new_throwing_elem_array_1() {
    try {
        (void)new ThrowingElemDtor[1];
    } catch (...) {
    }
}

void helper_new_throwing_elem_array_1x2() {
    try {
        (void)new ThrowingElemDtor[1][2];
    } catch (...) {
    }
}

void helper_new_nothrow_elem_array_2() {
    try {
        (void)new NoThrowElemDtor[2];
    } catch (...) {
    }
}

char bad_helper_new_throwing_elem_array_2(ConnSlot& conn) {
    const char* h = conn.header();
    helper_new_throwing_elem_array_2();
    // expected-warning@+1 {{after owning lease/slot}}
    return *h;
}

SAFECPP_NO_REENTER void bad_no_reenter_new_throwing_elem_array_2() {
    // expected-warning@+1 {{SAFECPP_NO_REENTER function invokes reentrant call}}
    helper_new_throwing_elem_array_2();
}

char bad_direct_new_throwing_elem_array_2(ConnSlot& conn) {
    const char* h = conn.header();
    try {
        (void)new ThrowingElemDtor[2];
    } catch (...) {
    }
    // expected-warning@+1 {{after owning lease/slot}}
    return *h;
}

SAFECPP_NO_REENTER void bad_no_reenter_direct_new_throwing_elem_array_2() {
    try {
        // expected-warning@+1 {{SAFECPP_NO_REENTER function invokes reentrant call}}
        (void)new ThrowingElemDtor[2];
    } catch (...) {
    }
}

char bad_helper_new_throwing_elem_array_dyn(ConnSlot& conn, unsigned n) {
    const char* h = conn.header();
    helper_new_throwing_elem_array_dyn(n);
    // expected-warning@+1 {{after owning lease/slot}}
    return *h;
}

char bad_direct_new_throwing_elem_array_dyn(ConnSlot& conn, unsigned n) {
    const char* h = conn.header();
    try {
        (void)new ThrowingElemDtor[n];
    } catch (...) {
    }
    // expected-warning@+1 {{after owning lease/slot}}
    return *h;
}

char bad_helper_new_throwing_elem_array_1x2(ConnSlot& conn) {
    const char* h = conn.header();
    helper_new_throwing_elem_array_1x2();
    // expected-warning@+1 {{after owning lease/slot}}
    return *h;
}

char bad_direct_stack_throwing_elem_array_2(ConnSlot& conn) {
    const char* h = conn.header();
    ThrowingElemDtor arr[2];
    (void)arr;
    // expected-warning@+1 {{after owning lease/slot}}
    return *h;
}

char good_helper_new_nothrow_elem_array_2(ConnSlot& conn) {
    const char* h = conn.header();
    helper_new_nothrow_elem_array_2();
    return *h;
}

SAFECPP_NO_REENTER void good_no_reenter_new_nothrow_elem_array_2() {
    helper_new_nothrow_elem_array_2();
}

char good_direct_new_nothrow_elem_array_2(ConnSlot& conn) {
    const char* h = conn.header();
    try {
        (void)new NoThrowElemDtor[2];
    } catch (...) {
    }
    return *h;
}

char good_helper_new_throwing_elem_array_1(ConnSlot& conn) {
    const char* h = conn.header();
    helper_new_throwing_elem_array_1();
    return *h;
}

char good_direct_new_throwing_elem_array_1(ConnSlot& conn) {
    const char* h = conn.header();
    try {
        (void)new ThrowingElemDtor[1];
    } catch (...) {
    }
    return *h;
}

char good_direct_stack_throwing_elem_array_1(ConnSlot& conn) {
    const char* h = conn.header();
    ThrowingElemDtor arr[1];
    (void)arr;
    return *h;
}

struct ThrowingDtorLocal {
    ~ThrowingDtorLocal() noexcept(false) {}
};

struct ContainsThrowingDtorLocal {
    ThrowingDtorLocal inner;
};

struct NoThrowDtorLocal {
    ~NoThrowDtorLocal() {}
};

struct CtorLocalThrowingDtor {
    UnwindGuard g;
    CtorLocalThrowingDtor() { ThrowingDtorLocal local; }
};

struct CtorNestedLocalThrowingDtor {
    UnwindGuard g;
    CtorNestedLocalThrowingDtor() { ContainsThrowingDtorLocal local; }
};

struct CtorTempThrowingDtor {
    UnwindGuard g;
    CtorTempThrowingDtor() { (void)ThrowingDtorLocal{}; }
};

struct CtorArrayThrowingDtor {
    UnwindGuard g;
    CtorArrayThrowingDtor() { ThrowingDtorLocal arr[2]; }
};

struct CtorRefTempThrowingDtor {
    UnwindGuard g;
    CtorRefTempThrowingDtor() {
        const ThrowingDtorLocal& r = ThrowingDtorLocal{};
        (void)r;
    }
};

struct CtorLocalNoThrowDtor {
    UnwindGuard g;
    CtorLocalNoThrowDtor() { NoThrowDtorLocal local; }
};

struct CtorStaticLocalThrowingDtor {
    UnwindGuard g;
    CtorStaticLocalThrowingDtor() {
        static ThrowingDtorLocal local;
        (void)local;
    }
};

struct CtorCaughtLocalThrowingDtor {
    UnwindGuard g;
    CtorCaughtLocalThrowingDtor() {
        try {
            ThrowingDtorLocal local;
            (void)local;
        } catch (...) {
        }
    }
};

void helper_ctor_local_throwing_dtor() {
    try {
        (void)new CtorLocalThrowingDtor;
    } catch (...) {
    }
}

void helper_ctor_nested_local_throwing_dtor() {
    try {
        (void)new CtorNestedLocalThrowingDtor;
    } catch (...) {
    }
}

void helper_ctor_temp_throwing_dtor() {
    try {
        (void)new CtorTempThrowingDtor;
    } catch (...) {
    }
}

void helper_ctor_array_throwing_dtor() {
    try {
        (void)new CtorArrayThrowingDtor;
    } catch (...) {
    }
}

void helper_ctor_ref_temp_throwing_dtor() {
    try {
        (void)new CtorRefTempThrowingDtor;
    } catch (...) {
    }
}

void helper_ctor_local_nothrow_dtor() {
    auto* a = new CtorLocalNoThrowDtor;
    (void)a;
}

void helper_ctor_static_local_throwing_dtor() {
    auto* a = new CtorStaticLocalThrowingDtor;
    (void)a;
}

void helper_ctor_caught_local_throwing_dtor() {
    auto* a = new CtorCaughtLocalThrowingDtor;
    (void)a;
}

char bad_helper_ctor_local_throwing_dtor(ConnSlot& conn) {
    const char* h = conn.header();
    helper_ctor_local_throwing_dtor();
    // expected-warning@+1 {{after owning lease/slot}}
    return *h;
}

SAFECPP_NO_REENTER void bad_no_reenter_ctor_local_throwing_dtor() {
    // expected-warning@+1 {{SAFECPP_NO_REENTER function invokes reentrant call}}
    helper_ctor_local_throwing_dtor();
}

char bad_helper_ctor_nested_local_throwing_dtor(ConnSlot& conn) {
    const char* h = conn.header();
    helper_ctor_nested_local_throwing_dtor();
    // expected-warning@+1 {{after owning lease/slot}}
    return *h;
}

char bad_helper_ctor_temp_throwing_dtor(ConnSlot& conn) {
    const char* h = conn.header();
    helper_ctor_temp_throwing_dtor();
    // expected-warning@+1 {{after owning lease/slot}}
    return *h;
}

char bad_helper_ctor_array_throwing_dtor(ConnSlot& conn) {
    const char* h = conn.header();
    helper_ctor_array_throwing_dtor();
    // expected-warning@+1 {{after owning lease/slot}}
    return *h;
}

char bad_helper_ctor_ref_temp_throwing_dtor(ConnSlot& conn) {
    const char* h = conn.header();
    helper_ctor_ref_temp_throwing_dtor();
    // expected-warning@+1 {{after owning lease/slot}}
    return *h;
}

char good_helper_ctor_local_nothrow_dtor(ConnSlot& conn) {
    const char* h = conn.header();
    helper_ctor_local_nothrow_dtor();
    return *h;
}

SAFECPP_NO_REENTER void good_no_reenter_ctor_local_nothrow_dtor() {
    helper_ctor_local_nothrow_dtor();
}

char good_helper_ctor_static_local_throwing_dtor(ConnSlot& conn) {
    const char* h = conn.header();
    helper_ctor_static_local_throwing_dtor();
    return *h;
}

char good_helper_ctor_caught_local_throwing_dtor(ConnSlot& conn) {
    const char* h = conn.header();
    helper_ctor_caught_local_throwing_dtor();
    return *h;
}

struct CtorFuncTryThrow {
    UnwindGuard g;
    CtorFuncTryThrow() try : g() {
        throw 1;
    } catch (...) {
    }
};

struct CtorFuncTryNestedCatch {
    UnwindGuard g;
    CtorFuncTryNestedCatch() try : g() {
        try {
            throw 1;
        } catch (...) {
        }
    } catch (...) {
    }
};

struct CtorFuncTryDiscardedThrow {
    UnwindGuard g;
    CtorFuncTryDiscardedThrow() try : g() {
        if constexpr (false) {
            throw 1;
        }
    } catch (...) {
    }
};

struct CtorIfConstexprFalseThrow {
    UnwindGuard g;
    CtorIfConstexprFalseThrow() : g() {
        if constexpr (false) {
            throw 1;
        }
    }
};

struct CtorIfConstexprTrueElseThrow {
    UnwindGuard g;
    CtorIfConstexprTrueElseThrow() : g() {
        if constexpr (true) {
        } else {
            throw 1;
        }
    }
};

struct CtorIfConstevalThrow {
    UnwindGuard g;
    CtorIfConstevalThrow() : g() {
        if consteval {
            throw 1;
        }
    }
};

struct CtorIfConstexprTrueThrow {
    UnwindGuard g;
    CtorIfConstexprTrueThrow() : g() {
        if constexpr (true) {
            throw 1;
        }
    }
};

struct CtorIfConstexprFalseElseThrow {
    UnwindGuard g;
    CtorIfConstexprFalseElseThrow() : g() {
        if constexpr (false) {
        } else {
            throw 1;
        }
    }
};

struct CtorIfConstexprInitThrow {
    UnwindGuard g;
    CtorIfConstexprInitThrow() : g() {
        if constexpr (int x = may_throw_init_arg(); false) {
            (void)x;
        }
    }
};

void helper_ctor_func_try_throw() {
    try {
        (void)new CtorFuncTryThrow;
    } catch (...) {
    }
}

void helper_ctor_func_try_nested_catch() {
    auto* a = new CtorFuncTryNestedCatch;
    (void)a;
}

void helper_ctor_func_try_discarded_throw() {
    auto* a = new CtorFuncTryDiscardedThrow;
    (void)a;
}

void helper_ctor_if_constexpr_false_throw() {
    auto* a = new CtorIfConstexprFalseThrow;
    (void)a;
}

void helper_ctor_if_constexpr_true_else_throw() {
    auto* a = new CtorIfConstexprTrueElseThrow;
    (void)a;
}

void helper_ctor_if_consteval_throw() {
    auto* a = new CtorIfConstevalThrow;
    (void)a;
}

void helper_ctor_if_constexpr_true_throw() {
    try {
        (void)new CtorIfConstexprTrueThrow;
    } catch (...) {
    }
}

void helper_ctor_if_constexpr_false_else_throw() {
    try {
        (void)new CtorIfConstexprFalseElseThrow;
    } catch (...) {
    }
}

void helper_ctor_if_constexpr_init_throw() {
    try {
        (void)new CtorIfConstexprInitThrow;
    } catch (...) {
    }
}

char bad_helper_ctor_func_try_throw(ConnSlot& conn) {
    const char* h = conn.header();
    helper_ctor_func_try_throw();
    // expected-warning@+1 {{after owning lease/slot}}
    return *h;
}

SAFECPP_NO_REENTER void bad_no_reenter_ctor_func_try_throw() {
    // expected-warning@+1 {{SAFECPP_NO_REENTER function invokes reentrant call}}
    helper_ctor_func_try_throw();
}

char good_helper_ctor_func_try_nested_catch(ConnSlot& conn) {
    const char* h = conn.header();
    helper_ctor_func_try_nested_catch();
    return *h;
}

SAFECPP_NO_REENTER void good_no_reenter_ctor_func_try_nested_catch() {
    helper_ctor_func_try_nested_catch();
}

char good_helper_ctor_func_try_discarded_throw(ConnSlot& conn) {
    const char* h = conn.header();
    helper_ctor_func_try_discarded_throw();
    return *h;
}

char good_helper_ctor_discarded_throws(ConnSlot& conn) {
    const char* h = conn.header();
    helper_ctor_if_constexpr_false_throw();
    helper_ctor_if_constexpr_true_else_throw();
    helper_ctor_if_consteval_throw();
    return *h;
}

SAFECPP_NO_REENTER void good_no_reenter_ctor_discarded_throws() {
    helper_ctor_if_constexpr_false_throw();
    helper_ctor_if_constexpr_true_else_throw();
    helper_ctor_if_consteval_throw();
}

char bad_helper_ctor_if_constexpr_true_throw(ConnSlot& conn) {
    const char* h = conn.header();
    helper_ctor_if_constexpr_true_throw();
    // expected-warning@+1 {{after owning lease/slot}}
    return *h;
}

char bad_helper_ctor_if_constexpr_false_else_throw(ConnSlot& conn) {
    const char* h = conn.header();
    helper_ctor_if_constexpr_false_else_throw();
    // expected-warning@+1 {{after owning lease/slot}}
    return *h;
}

char bad_helper_ctor_if_constexpr_init_throw(ConnSlot& conn) {
    const char* h = conn.header();
    helper_ctor_if_constexpr_init_throw();
    // expected-warning@+1 {{after owning lease/slot}}
    return *h;
}

SAFECPP_NO_REENTER void bad_no_reenter_ctor_if_constexpr_true_throw() {
    // expected-warning@+1 {{SAFECPP_NO_REENTER function invokes reentrant call}}
    helper_ctor_if_constexpr_true_throw();
}

constexpr int constexpr_value_runtime_reenter() {
    if (!__builtin_is_constant_evaluated()) dispatch_conn_events();
    return 42;
}

consteval int consteval_calls_runtime_branch() {
    return constexpr_value_runtime_reenter();
}

struct ConstexprReentrantGuard {
    int x = 0;
    constexpr explicit ConstexprReentrantGuard(int v) : x(v) {
        if (!__builtin_is_constant_evaluated()) dispatch_conn_events();
    }
    constexpr ~ConstexprReentrantGuard() {
        if (!__builtin_is_constant_evaluated()) dispatch_conn_events();
    }
};

constexpr ConstexprReentrantGuard make_constexpr_guard() {
    return ConstexprReentrantGuard(1);
}

void helper_constexpr_init_only() {
    constexpr int n = constexpr_value_runtime_reenter();
    (void)n;
}

void helper_const_init_only() {
    const int n = constexpr_value_runtime_reenter();
    (void)n;
}

void helper_constinit_static_only() {
    static constinit int k = constexpr_value_runtime_reenter();
    (void)k;
}

void helper_consteval_init_only() {
    int n = consteval_calls_runtime_branch();
    (void)n;
}

void helper_runtime_init_reenter() {
    int n = constexpr_value_runtime_reenter();
    (void)n;
}

void helper_constexpr_guard_runtime_dtor() {
    constexpr ConstexprReentrantGuard g = make_constexpr_guard();
    (void)g;
}

char good_helper_constant_evaluated_inits(ConnSlot& conn) {
    const char* h = conn.header();
    helper_constexpr_init_only();
    helper_const_init_only();
    helper_constinit_static_only();
    helper_consteval_init_only();
    return *h;
}

SAFECPP_NO_REENTER void good_no_reenter_helper_constant_evaluated_inits() {
    helper_constexpr_init_only();
    helper_const_init_only();
    helper_constinit_static_only();
    helper_consteval_init_only();
}

char good_direct_constant_evaluated_inits(ConnSlot& conn) {
    const char* h = conn.header();
    constexpr int n = constexpr_value_runtime_reenter();
    const int c = constexpr_value_runtime_reenter();
    static constinit int k = constexpr_value_runtime_reenter();
    int imm = consteval_calls_runtime_branch();
    (void)n;
    (void)c;
    (void)k;
    (void)imm;
    return *h;
}

SAFECPP_NO_REENTER void good_no_reenter_direct_constant_evaluated_inits() {
    constexpr int n = constexpr_value_runtime_reenter();
    const int c = constexpr_value_runtime_reenter();
    static constinit int k = constexpr_value_runtime_reenter();
    int imm = consteval_calls_runtime_branch();
    (void)n;
    (void)c;
    (void)k;
    (void)imm;
}

char bad_helper_runtime_init_reenter(ConnSlot& conn) {
    const char* h = conn.header();
    helper_runtime_init_reenter();
    // expected-warning@+1 {{after owning lease/slot}}
    return *h;
}

SAFECPP_NO_REENTER void bad_no_reenter_helper_runtime_init_reenter() {
    // expected-warning@+1 {{SAFECPP_NO_REENTER function invokes reentrant call}}
    helper_runtime_init_reenter();
}

char bad_direct_runtime_init_reenter(ConnSlot& conn) {
    const char* h = conn.header();
    int n = constexpr_value_runtime_reenter();
    (void)n;
    // expected-warning@+1 {{after owning lease/slot}}
    return *h;
}

SAFECPP_NO_REENTER void bad_no_reenter_direct_runtime_init_reenter() {
    // expected-warning@+1 {{SAFECPP_NO_REENTER function invokes reentrant call}}
    int n = constexpr_value_runtime_reenter();
    (void)n;
}

char bad_helper_constexpr_guard_runtime_dtor(ConnSlot& conn) {
    const char* h = conn.header();
    helper_constexpr_guard_runtime_dtor();
    // expected-warning@+1 {{after owning lease/slot}}
    return *h;
}

SAFECPP_NO_REENTER void bad_no_reenter_helper_constexpr_guard_runtime_dtor() {
    // expected-warning@+1 {{SAFECPP_NO_REENTER function invokes reentrant call}}
    helper_constexpr_guard_runtime_dtor();
}

char bad_direct_constexpr_guard_runtime_dtor(ConnSlot& conn) {
    const char* h = conn.header();
    {
        constexpr ConstexprReentrantGuard g = make_constexpr_guard();
        (void)g;
    }
    // expected-warning@+1 {{after owning lease/slot}}
    return *h;
}

SAFECPP_NO_REENTER void bad_no_reenter_direct_constexpr_guard_runtime_dtor() {
    // expected-warning@+1 {{SAFECPP_NO_REENTER function invokes reentrant call}}
    constexpr ConstexprReentrantGuard g = make_constexpr_guard();
    (void)g;
}

struct PolyTypeidBase {
    virtual ~PolyTypeidBase() = default;
};

PolyTypeidBase& may_throw_poly_ref();

struct CtorUnevaluatedTypeid {
    UnwindGuard g;
    CtorUnevaluatedTypeid() : g() { (void)typeid(may_throw_init_arg()); }
};

struct CtorTypeOperandTypeid {
    UnwindGuard g;
    CtorTypeOperandTypeid() : g() { (void)typeid(int); }
};

struct CtorEvalPolyTypeidCall {
    UnwindGuard g;
    // expected-warning@+1 {{expression with side effects will be evaluated}}
    CtorEvalPolyTypeidCall() : g() { (void)typeid(may_throw_poly_ref()); }
};

struct CtorEvalPolyTypeidDeref {
    UnwindGuard g;
    explicit CtorEvalPolyTypeidDeref(PolyTypeidBase* p) : g() { (void)typeid(*p); }
};

struct CtorStmtExprThrow {
    UnwindGuard g;
    CtorStmtExprThrow() : g() {
        int x = ({
            throw 1;
            0;
        });
        (void)x;
    }
};

void helper_ctor_unevaluated_typeid() {
    auto* a = new CtorUnevaluatedTypeid;
    (void)a;
}

void helper_ctor_type_operand_typeid() {
    auto* a = new CtorTypeOperandTypeid;
    (void)a;
}

void helper_ctor_eval_poly_typeid_call() {
    try {
        (void)new CtorEvalPolyTypeidCall;
    } catch (...) {
    }
}

void helper_ctor_eval_poly_typeid_deref(PolyTypeidBase* p) {
    try {
        (void)new CtorEvalPolyTypeidDeref(p);
    } catch (...) {
    }
}

void helper_ctor_stmt_expr_throw() {
    try {
        (void)new CtorStmtExprThrow;
    } catch (...) {
    }
}

char good_helper_ctor_unevaluated_typeid(ConnSlot& conn) {
    const char* h = conn.header();
    helper_ctor_unevaluated_typeid();
    helper_ctor_type_operand_typeid();
    return *h;
}

SAFECPP_NO_REENTER void good_no_reenter_ctor_unevaluated_typeid() {
    helper_ctor_unevaluated_typeid();
    helper_ctor_type_operand_typeid();
}

char bad_helper_ctor_eval_poly_typeid_call(ConnSlot& conn) {
    const char* h = conn.header();
    helper_ctor_eval_poly_typeid_call();
    // expected-warning@+1 {{after owning lease/slot}}
    return *h;
}

SAFECPP_NO_REENTER void bad_no_reenter_ctor_eval_poly_typeid_call() {
    // expected-warning@+1 {{SAFECPP_NO_REENTER function invokes reentrant call}}
    helper_ctor_eval_poly_typeid_call();
}

char bad_helper_ctor_eval_poly_typeid_deref(ConnSlot& conn, PolyTypeidBase* p) {
    const char* h = conn.header();
    helper_ctor_eval_poly_typeid_deref(p);
    // expected-warning@+1 {{after owning lease/slot}}
    return *h;
}

char bad_helper_ctor_stmt_expr_throw(ConnSlot& conn) {
    const char* h = conn.header();
    helper_ctor_stmt_expr_throw();
    // expected-warning@+1 {{after owning lease/slot}}
    return *h;
}

}  // namespace reentrant_cases
