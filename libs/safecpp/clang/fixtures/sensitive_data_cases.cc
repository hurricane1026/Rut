#include "safecpp/sensitive_context.h"

namespace sensitive_cases {

struct AuthHeaderTag {};

SAFECPP_LOG_SINK void log_entry(const char* label, ...);
void audit_field(const char* label, const char* msg SAFECPP_LOG_SINK);
SAFECPP_REDACTED const char* redact_raw(const char* secret);

struct Logger {
    SAFECPP_LOG_SINK void info(const char* msg) const;
    void record(const char* tag, const char* detail SAFECPP_LOG_SINK) const;
};

struct AuditRecord {
    SAFECPP_LOG_SINK const char* summary;
    const char* public_note;
};

struct RequestSecrets {
    SAFECPP_SENSITIVE const char* bearer_token;
    const char* public_path;
};

void good_logging(const safecpp::sensitive_value<AuthHeaderTag>& auth,
                  const RequestSecrets& req,
                  const Logger& logger,
                  AuditRecord& rec) {
    auto red = auth.redact();
    log_entry("auth", red.text, red.original_size);
    audit_field("token", redact_raw(req.bearer_token));
    logger.info(redact_raw(req.bearer_token));
    logger.record("path", req.public_path);
    log_entry("path", req.public_path);
    rec.summary = redact_raw(req.bearer_token);
    AuditRecord ok{redact_raw(req.bearer_token), req.public_path};
    (void)ok;
}

void good_taint_cleared_by_overwrite(const RequestSecrets& req) {
    const char* value = req.bearer_token;
    value = req.public_path;
    log_entry("safe", value);
}

void bad_logging(const safecpp::sensitive_value<AuthHeaderTag>& auth,
                 const RequestSecrets& req,
                 const safecpp::secret_buffer<32>& secret_buf,
                 const Logger& logger,
                 AuditRecord& rec) {
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("auth", auth);
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    audit_field("token", req.bearer_token);
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    logger.info(req.bearer_token);
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    logger.record("token", req.bearer_token);
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("buf", secret_buf.size());
    // expected-warning@+1 {{[sensitive] unredacted sensitive value assigned to log sink field}}
    rec.summary = req.bearer_token;
    // expected-warning@+1 {{[sensitive] unredacted sensitive value assigned to log sink field}}
    AuditRecord init_leak{req.bearer_token, req.public_path};
    (void)init_leak;
}

void bad_local_alias_propagation(const RequestSecrets& req, bool branch) {
    const char* alias = req.bearer_token;
    const char* second = alias;
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("aliased", second);

    const char* merged = req.public_path;
    if (branch) merged = req.bearer_token;
    // Tainted on one branch -> must still be rejected after join.
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    audit_field("merged", merged);
}

void bad_forwarded_out_param_logged(const safecpp::sensitive_value<AuthHeaderTag>& auth,
                                    const safecpp::origin_authority& orig) {
    const safecpp::u8* raw_ptr = nullptr;
    size_t raw_len = 0;
    if (auth.try_forward(orig, orig, safecpp::forward_policy::SameOriginOnly, &raw_ptr,
                         &raw_len) == safecpp::forward_outcome::Forwarded) {
        // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
        log_entry("forwarded", raw_ptr);
    }
}

void bad_lambda_capture_leak(const RequestSecrets& req) {
    const char* alias = req.bearer_token;
    auto by_ref = [&] {
        // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
        log_entry("ref-lambda", alias);
    };
    auto by_init = [copy = req.bearer_token] {
        // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
        audit_field("init-lambda", copy);
    };
    by_ref();
    by_init();
}

template <typename F>
void run_callback(F&& fn) {
    fn();
}

void good_lambda_capture_not_tainted_at_use(const RequestSecrets& req) {
    const char* p = req.public_path;
    auto by_val = [p] {
        log_entry("val-before-taint", p);
    };
    auto by_init_val = [copy = p] {
        log_entry("init-val-before-taint", copy);
    };
    auto early_ref = [&] {
        log_entry("ref-called-before-taint", p);
    };
    early_ref();
    p = req.bearer_token;
    by_val();
    by_init_val();
}

void bad_lambda_ref_tainted_after_creation(const RequestSecrets& req, bool branch) {
    const char* p = req.public_path;
    auto implicit_ref = [&] {
        // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
        log_entry("late-implicit-ref", p);
    };
    auto explicit_ref = [&p] {
        // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
        log_entry("late-explicit-ref", p);
    };
    auto init_ref = [&r = p] {
        // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
        log_entry("late-init-ref", r);
    };
    auto branch_ref = [&] {
        // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
        log_entry("late-branch-ref", p);
    };
    auto copied_ref = implicit_ref;
    auto passed_ref = [&] {
        // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
        log_entry("late-passed-ref", p);
    };
    auto nested_outer = [&] {
        auto nested_inner = [&] {
            // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
            log_entry("late-nested-ref", p);
        };
        nested_inner();
    };
    auto called_twice = [&] {
        // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
        log_entry("late-twice-ref", p);
    };
    called_twice();
    if (branch) p = req.bearer_token;
    branch_ref();
    p = req.bearer_token;
    implicit_ref();
    explicit_ref();
    init_ref();
    copied_ref();
    run_callback(passed_ref);
    nested_outer();
    called_twice();
}

void bad_lambda_ref_in_nested_exprs(const RequestSecrets& req) {
    struct Pair {
        int a;
        int b;
    };
    const char* p = req.public_path;
    auto assign_ref = [&] {
        // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
        log_entry("late-assign-ref", p);
        return 1;
    };
    auto unary_ref = [&] {
        // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
        log_entry("late-unary-ref", p);
        return false;
    };
    auto init_list_ref = [&] {
        // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
        log_entry("late-init-list-ref", p);
        return 2;
    };
    auto compare_ref = [&] {
        // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
        log_entry("late-compare-ref", p);
        return 3;
    };
    int r = 0;
    p = req.bearer_token;
    r = assign_ref();
    (void)!unary_ref();
    (void)(compare_ref() == 3);
    Pair pair{init_list_ref(), r};
    (void)pair;
}

void bad_conditional_leak(const RequestSecrets& req, bool use_secret) {
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    audit_field("field", use_secret ? req.bearer_token : req.public_path);
}

void good_ref_alias_sanitized(const RequestSecrets& req) {
    const char* p = req.bearer_token;
    const char*& alias = p;
    alias = req.public_path;
    log_entry("safe-p", p);
    log_entry("safe-alias", alias);
}

void bad_ref_alias_propagation(const RequestSecrets& req) {
    const char* p = req.public_path;
    const char*& alias = p;
    const char*& alias2 = alias;
    const char* const& cref = p;
    p = req.bearer_token;
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("ref-alias", alias);
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("ref-alias2", alias2);
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("const-ref-alias", cref);

    const char* q = req.public_path;
    const char*& qref = q;
    qref = req.bearer_token;
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("written-via-ref", q);

    const char* const& mref = req.bearer_token;
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("direct-member-ref", mref);

    const char* late = req.public_path;
    const char*& late_alias = late;
    auto fn = [&] {
        // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
        log_entry("lambda-ref-alias", late_alias);
    };
    late = req.bearer_token;
    fn();
}

struct FieldBox {
    const char* ptr;
    const char* safe;
};

struct NestedFieldBox {
    FieldBox a;
    FieldBox b;
    const char* other;
};

void good_local_field_sanitized(const RequestSecrets& req) {
    FieldBox box{req.public_path, req.public_path};
    auto by_val_before = [box] {
        log_entry("val-before-field-taint", box.ptr);
    };
    box.ptr = req.bearer_token;
    log_entry("safe-sibling", box.safe);
    by_val_before();
    box.ptr = req.public_path;
    log_entry("sanitized-field", box.ptr);

    box.ptr = req.bearer_token;
    box = FieldBox{req.public_path, req.public_path};
    log_entry("after-whole-reset", box.ptr);

    NestedFieldBox nested{};
    nested.a.ptr = req.bearer_token;
    log_entry("other-inner", nested.b.ptr);
    log_entry("same-inner-safe", nested.a.safe);
    log_entry("outer-safe", nested.other);
}

void bad_local_field_assignments(const RequestSecrets& req, bool branch) {
    FieldBox box{};
    box.ptr = req.bearer_token;
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("box-ptr", box.ptr);
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("box-whole", box);

    FieldBox& bref = box;
    bref.safe = req.bearer_token;
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("via-ref", box.safe);

    FieldBox copy = box;
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("copy", copy.ptr);

    FieldBox branch_box{};
    if (branch) branch_box.ptr = req.bearer_token;
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("branch-ptr", branch_box.ptr);
    log_entry("branch-safe", branch_box.safe);

    NestedFieldBox nested{};
    nested.a.ptr = req.bearer_token;
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("nested-ptr", nested.a.ptr);
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("nested-sub", nested.a);

    NestedFieldBox sub_assign{};
    sub_assign.a = FieldBox{req.bearer_token, req.public_path};
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("sub-ptr", sub_assign.a.ptr);
    log_entry("sub-other", sub_assign.b.ptr);

    FieldBox lambda_box{};
    auto by_ref = [&] {
        // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
        log_entry("lam-ptr", lambda_box.ptr);
        log_entry("lam-safe", lambda_box.safe);
    };
    lambda_box.ptr = req.bearer_token;
    by_ref();

    FieldBox ref_init_box{};
    auto by_ref_init = [&b = ref_init_box] {
        // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
        log_entry("init-lam-ptr", b.ptr);
        log_entry("init-lam-safe", b.safe);
    };
    ref_init_box.ptr = req.bearer_token;
    by_ref_init();

    FieldBox val_after{};
    val_after.ptr = req.bearer_token;
    auto by_val_after = [val_after] {
        // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
        log_entry("val-after-ptr", val_after.ptr);
        log_entry("val-after-safe", val_after.safe);
    };
    by_val_after();
}

void bad_forwarded_field_out_param(const safecpp::sensitive_value<AuthHeaderTag>& auth,
                                   const safecpp::origin_authority& orig) {
    struct ForwardBox {
        const safecpp::u8* ptr;
        const char* safe;
    };
    ForwardBox out{nullptr, "ok"};
    size_t raw_len = 0;
    if (auth.try_forward(orig, orig, safecpp::forward_policy::SameOriginOnly, &out.ptr,
                         &raw_len) == safecpp::forward_outcome::Forwarded) {
        // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
        log_entry("forwarded-field", out.ptr);
        log_entry("forwarded-safe", out.safe);
    }
}

struct SmallStringArray {
    const char* data[2]{};
    const char*& operator[](size_t i) { return data[i]; }
    const char* operator[](size_t i) const { return data[i]; }
};

struct ArrayFieldBox {
    const char* values[2]{};
    SmallStringArray custom{};
    const char* safe = nullptr;
};

void good_clean_array_writes(const RequestSecrets& req) {
    const char* values[2]{};
    values[0] = req.public_path;
    log_entry("clean-arr", values[0]);

    ArrayFieldBox box{};
    box.values[0] = req.bearer_token;
    log_entry("clean-sibling-after-arr-write", box.safe);
    box.custom[0] = req.bearer_token;
    log_entry("clean-sibling-after-custom-write", box.safe);
}

void bad_array_element_writes(const RequestSecrets& req) {
    const char* values[2]{};
    values[0] = req.bearer_token;
    // Weak update: overwriting another element must not clear taint.
    values[1] = req.public_path;
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("arr-elem", values[0]);

    const char* matrix[2][2]{};
    matrix[0][1] = req.bearer_token;
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("matrix-elem", matrix[0][1]);

    ArrayFieldBox box{};
    box.values[0] = req.bearer_token;
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("member-arr-elem", box.values[0]);

    FieldBox boxes[2]{};
    boxes[0].ptr = req.bearer_token;
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("struct-arr-field", boxes[0].ptr);

    SmallStringArray custom{};
    custom[0] = req.bearer_token;
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("custom-subscript", custom[0]);

    ArrayFieldBox custom_box{};
    custom_box.custom[0] = req.bearer_token;
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("member-custom-subscript", custom_box.custom[0]);

    const char* late[2]{};
    auto fn = [&] {
        // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
        log_entry("lambda-arr-elem", late[0]);
    };
    late[0] = req.bearer_token;
    fn();
}

void bad_forwarded_array_out_param(const safecpp::sensitive_value<AuthHeaderTag>& auth,
                                   const safecpp::origin_authority& orig) {
    const safecpp::u8* values[2]{};
    struct ForwardArrayBox {
        const safecpp::u8* values[2]{};
        const char* safe = "ok";
    };
    ForwardArrayBox box{};
    size_t raw_len = 0;
    if (auth.try_forward(orig, orig, safecpp::forward_policy::SameOriginOnly, &values[0],
                         &raw_len) == safecpp::forward_outcome::Forwarded) {
        // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
        log_entry("forwarded-arr-elem", values[0]);
    }
    if (auth.try_forward(orig, orig, safecpp::forward_policy::SameOriginOnly, &box.values[0],
                         &raw_len) == safecpp::forward_outcome::Forwarded) {
        // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
        log_entry("forwarded-member-arr-elem", box.values[0]);
        log_entry("forwarded-member-arr-safe", box.safe);
    }
}

void may_throw();
const char* may_throw_safe();

void good_catch_handler_logging(const RequestSecrets& req) {
    const char* p = req.public_path;
    try {
        may_throw();
        p = req.bearer_token;
    } catch (...) {
        log_entry("catch-before-taint", p);
    }

    const char* q = req.bearer_token;
    try {
        q = req.public_path;
        may_throw();
    } catch (...) {
        log_entry("catch-after-sanitize", q);
    }
}

void bad_catch_handler_logging(const RequestSecrets& req) {
    try {
        may_throw();
    } catch (...) {
        // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
        log_entry("catch-call-eh", req.bearer_token);
    }

    try {
        throw 1;
    } catch (...) {
        // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
        log_entry("catch-throw-eh", req.bearer_token);
    }

    const char* p = req.public_path;
    try {
        p = req.bearer_token;
        may_throw();
    } catch (...) {
        // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
        log_entry("catch-tainted-before-call", p);
    }

    const char* q = req.bearer_token;
    try {
        q = may_throw_safe();
    } catch (...) {
        // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
        log_entry("catch-kill-may-throw", q);
    }
}

SAFECPP_SENSITIVE extern const char* default_secret_token;
SAFECPP_LOG_SINK void log_default_secret(const char* value = default_secret_token);

struct AuditWithDefaultSecret {
    SAFECPP_LOG_SINK const char* summary = default_secret_token;
    const char* note = "ok";
};

struct BoxWithDefaultSecret {
    const char* ptr = default_secret_token;
};

void good_default_arg_and_init_override(const RequestSecrets& req) {
    log_default_secret(req.public_path);
    AuditWithDefaultSecret audit{req.public_path, "ok"};
    (void)audit;
    BoxWithDefaultSecret box{req.public_path};
    log_entry("override-default-init", box.ptr);
}

void bad_default_arg_and_init() {
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_default_secret();

    // expected-warning@+1 {{[sensitive] unredacted sensitive value assigned to log sink field}}
    AuditWithDefaultSecret audit{};
    (void)audit;

    BoxWithDefaultSecret box{};
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("default-init-box", box.ptr);
}

struct PlainBase {
    const char* tag;
};

struct EmptyBase {};

struct SinkBase {
    SAFECPP_LOG_SINK const char* base_msg;
};

struct DerivedLogRecord : PlainBase {
    SAFECPP_LOG_SINK const char* text;
};

struct MultiBaseLogRecord : PlainBase, EmptyBase {
    SAFECPP_LOG_SINK const char* text;
};

struct DerivedWithSinkBase : SinkBase {
    const char* note;
};

struct OuterAuditRecord {
    AuditRecord inner;
};

union LogUnion {
    int id;
    SAFECPP_LOG_SINK const char* msg;
};

void good_aggregate_base_and_union_inits(const RequestSecrets& req) {
    // Base carries a sensitive non-sink value; derived sink field is public.
    DerivedLogRecord ok{{req.bearer_token}, req.public_path};
    (void)ok;
    DerivedLogRecord desig_ok{.text = req.public_path};
    (void)desig_ok;
    LogUnion u_ok{.id = 1};
    (void)u_ok;
}

void bad_aggregate_base_nested_array_union_inits(const RequestSecrets& req) {
    // expected-warning@+1 {{[sensitive] unredacted sensitive value assigned to log sink field}}
    DerivedLogRecord derived{{nullptr}, req.bearer_token};
    (void)derived;

    // expected-warning@+1 {{[sensitive] unredacted sensitive value assigned to log sink field}}
    MultiBaseLogRecord multi{{nullptr}, {}, req.bearer_token};
    (void)multi;

    // expected-warning@+1 {{[sensitive] unredacted sensitive value assigned to log sink field}}
    DerivedWithSinkBase sink_base{{req.bearer_token}, "ok"};
    (void)sink_base;

    // expected-warning@+1 {{[sensitive] unredacted sensitive value assigned to log sink field}}
    DerivedLogRecord desig_bad{.text = req.bearer_token};
    (void)desig_bad;

    // expected-warning@+1 {{[sensitive] unredacted sensitive value assigned to log sink field}}
    OuterAuditRecord outer{{req.bearer_token, req.public_path}};
    (void)outer;

    // expected-warning@+1 {{[sensitive] unredacted sensitive value assigned to log sink field}}
    AuditRecord arr[1] = {{req.bearer_token, req.public_path}};
    (void)arr;

    // expected-warning@+1 {{[sensitive] unredacted sensitive value assigned to log sink field}}
    LogUnion u_bad{.msg = req.bearer_token};
    (void)u_bad;
}

struct AssignSinkFn {
    SAFECPP_LOG_SINK AssignSinkFn& operator=(const char* value);
    AssignSinkFn& operator+=(const char* value SAFECPP_LOG_SINK);
};

struct AssignSinkParam {
    AssignSinkParam& operator=(const char* value SAFECPP_LOG_SINK);
};

struct CtorSinkFn {
    SAFECPP_LOG_SINK explicit CtorSinkFn(const char* value);
};

struct CtorSinkParam {
    explicit CtorSinkParam(const char* value SAFECPP_LOG_SINK);
};

struct CtorSinkDefault {
    explicit CtorSinkDefault(const char* value SAFECPP_LOG_SINK = default_secret_token);
};

void consume_ctor_sink(const CtorSinkParam& rec);

CtorSinkParam good_assign_and_ctor_sinks(const RequestSecrets& req) {
    AssignSinkFn fn_sink{};
    fn_sink = req.public_path;
    fn_sink += req.public_path;
    AssignSinkParam param_sink{};
    param_sink = req.public_path;

    // Previously tainted receiver must not trigger on a clean RHS assignment.
    fn_sink = req.bearer_token;  // expected-warning {{[sensitive] unredacted sensitive value passed to log sink}}
    fn_sink = req.public_path;

    CtorSinkFn ctor_fn(req.public_path);
    (void)ctor_fn;
    CtorSinkParam ctor_param(req.public_path);
    (void)ctor_param;
    CtorSinkDefault ctor_default(req.public_path);
    (void)ctor_default;
    (void)sizeof(CtorSinkParam(req.bearer_token));
    return CtorSinkParam(req.public_path);
}

CtorSinkParam bad_assign_and_ctor_sinks(const RequestSecrets& req) {
    AssignSinkFn fn_sink{};
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    fn_sink = req.bearer_token;
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    fn_sink += req.bearer_token;

    AssignSinkParam param_sink{};
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    param_sink = req.bearer_token;

    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    CtorSinkFn ctor_fn(req.bearer_token);
    (void)ctor_fn;

    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    CtorSinkParam ctor_param{req.bearer_token};
    (void)ctor_param;

    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    CtorSinkDefault ctor_default;
    (void)ctor_default;

    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    consume_ctor_sink(CtorSinkParam(req.bearer_token));

    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    return CtorSinkParam(req.bearer_token);
}

struct MemberInitLogger {
    SAFECPP_LOG_SINK const char* text;

    explicit MemberInitLogger(const char* ok) : text(ok) {}
    MemberInitLogger(SAFECPP_SENSITIVE const char* token, int) : text(redact_raw(token)) {}
    // expected-warning@+1 {{[sensitive] unredacted sensitive value assigned to log sink field}}
    MemberInitLogger(SAFECPP_SENSITIVE const char* token, bool) : text(token) {}
    // expected-warning@+1 {{[sensitive] unredacted sensitive value assigned to log sink field}}
    explicit MemberInitLogger(const RequestSecrets& req) : text(req.bearer_token) {}
};

struct DefaultMemberInitLogger {
    SAFECPP_LOG_SINK const char* text = default_secret_token;

    // expected-warning@+1 {{[sensitive] unredacted sensitive value assigned to log sink field}}
    DefaultMemberInitLogger() {}
    explicit DefaultMemberInitLogger(const char* ok) : text(ok) {}
};

struct NestedMemberInitLogger {
    AuditRecord audit;

    explicit NestedMemberInitLogger(const char* ok) : audit{ok, ok} {}
    // expected-warning@+2 {{[sensitive] unredacted sensitive value assigned to log sink field}}
    explicit NestedMemberInitLogger(const RequestSecrets& req)
        : audit{req.bearer_token, req.public_path} {}
};

struct MemberCtorSinkInitLogger {
    CtorSinkParam sink_member;

    explicit MemberCtorSinkInitLogger(const char* ok) : sink_member(ok) {}
    // expected-warning@+2 {{[sensitive] unredacted sensitive value passed to log sink}}
    explicit MemberCtorSinkInitLogger(const RequestSecrets& req)
        : sink_member(req.bearer_token) {}
};

struct DerivedCtorSinkInitLogger : CtorSinkParam {
    explicit DerivedCtorSinkInitLogger(const char* ok) : CtorSinkParam(ok) {}
    // expected-warning@+2 {{[sensitive] unredacted sensitive value passed to log sink}}
    explicit DerivedCtorSinkInitLogger(const RequestSecrets& req)
        : CtorSinkParam(req.bearer_token) {}
};

struct DelegatingCtorSinkLogger {
    explicit DelegatingCtorSinkLogger(const char* value SAFECPP_LOG_SINK) { (void)value; }
    DelegatingCtorSinkLogger(const RequestSecrets& req, int)
        : DelegatingCtorSinkLogger(req.public_path) {}
    // expected-warning@+2 {{[sensitive] unredacted sensitive value passed to log sink}}
    explicit DelegatingCtorSinkLogger(const RequestSecrets& req)
        : DelegatingCtorSinkLogger(req.bearer_token) {}
};

struct DerivedAggBaseCtorLogger : SinkBase {
    explicit DerivedAggBaseCtorLogger(const char* ok) : SinkBase{ok} {}
    // expected-warning@+2 {{[sensitive] unredacted sensitive value assigned to log sink field}}
    explicit DerivedAggBaseCtorLogger(const RequestSecrets& req)
        : SinkBase{req.bearer_token} {}
};

void good_generic_lambda_captures(const RequestSecrets& req) {
    const char* p = req.public_path;
    auto by_val = [p](auto) {
        log_entry("generic-clean-val", p);
    };
    auto by_init = [copy = redact_raw(req.bearer_token)](auto) {
        log_entry("generic-clean-init", copy);
    };
    auto early_ref = [&](auto) {
        log_entry("generic-early-ref", p);
    };
    early_ref(0);
    p = req.bearer_token;
    by_val(0);
    by_val("a");
    by_init(1);
}

template <typename F>
void run_generic_callback(F&& fn) {
    fn(0);
}

void bad_generic_lambda_captures(const RequestSecrets& req) {
    auto by_init = [secret = req.bearer_token](auto) {
        // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
        log_entry("generic-init-secret", secret);
    };
    by_init(0);
    by_init("a");

    const char* tok = req.bearer_token;
    auto by_val = [=](auto) {
        // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
        log_entry("generic-val-secret", tok);
    };
    by_val(0);

    FieldBox box{};
    box.ptr = req.bearer_token;
    auto by_val_field = [box](auto) {
        // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
        log_entry("generic-field-secret", box.ptr);
        log_entry("generic-field-safe", box.safe);
    };
    by_val_field(0);

    const char* late = req.public_path;
    auto by_ref = [&](auto) {
        // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
        log_entry("generic-late-ref", late);
    };
    auto by_ref_passed = [&](auto) {
        // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
        log_entry("generic-late-ref-passed", late);
    };
    late = req.bearer_token;
    by_ref(0);
    run_generic_callback(by_ref_passed);

    auto nested = [secret = req.bearer_token](auto) {
        auto inner = [secret](auto) {
            // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
            log_entry("generic-nested", secret);
        };
        inner(0);
    };
    nested(0);
}

SAFECPP_LOG_SINK int log_entry_int(const char* value);
int consume_sink_default(int = log_entry_int(default_secret_token));
int log_default_secret_int(const char* value SAFECPP_LOG_SINK = default_secret_token);
int consume_nested_sink_default(int = log_default_secret_int());
void consume_ctor_in_default(CtorSinkParam = CtorSinkParam(default_secret_token));

extern const char* g_tainted_out;
int consume_assign_in_default(int = (g_tainted_out = default_secret_token, 0));

struct DefaultInitSinkCall {
    int x = log_entry_int(default_secret_token);
};

struct DefaultInitSinkCallCtor {
    int x = log_entry_int(default_secret_token);
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    DefaultInitSinkCallCtor() {}
    explicit DefaultInitSinkCallCtor(int ok) : x(ok) {}
};

void good_default_arg_nested_sink_overrides(const RequestSecrets& req) {
    consume_sink_default(0);
    consume_nested_sink_default(0);
    consume_ctor_in_default(CtorSinkParam(req.public_path));
    consume_assign_in_default(0);
    (void)sizeof(consume_sink_default());
    DefaultInitSinkCall s{0};
    (void)s;
    DefaultInitSinkCallCtor sc(0);
    (void)sc;
}

void bad_default_arg_nested_sinks() {
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    consume_sink_default();
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    consume_nested_sink_default();
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    consume_ctor_in_default();
    consume_assign_in_default();
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("from-default-assign", g_tainted_out);
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    DefaultInitSinkCall s{};
    (void)s;
}

struct NonTrivialBox {
    const char* ptr;
    NonTrivialBox(const char* p) : ptr(p) {}
    NonTrivialBox(const char* p, int) : ptr(p) {}
    ~NonTrivialBox() {}
};

NonTrivialBox make_nontrivial_box(const char* p);

void good_nontrivial_temporaries(const RequestSecrets& req) {
    auto clean = NonTrivialBox(req.public_path);
    log_entry("nt-clean", clean.ptr);

    auto overwritten = NonTrivialBox(req.bearer_token);
    overwritten = NonTrivialBox(req.public_path);
    log_entry("nt-overwritten", overwritten.ptr);
}

void bad_nontrivial_temporaries(const RequestSecrets& req) {
    auto b1 = NonTrivialBox(req.bearer_token);
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("nt-func-cast", b1.ptr);

    auto b2 = NonTrivialBox{req.bearer_token};
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("nt-brace-temp", b2.ptr);

    auto b3 = NonTrivialBox(req.bearer_token, 1);
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("nt-multi-arg-temp", b3.ptr);

    NonTrivialBox b4 = req.bearer_token;
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("nt-implicit-conv", b4.ptr);

    NonTrivialBox b5(req.public_path);
    b5 = NonTrivialBox(req.bearer_token);
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("nt-assigned-temp", b5.ptr);

    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("nt-direct-temp-member", NonTrivialBox(req.bearer_token).ptr);

    auto b6 = make_nontrivial_box(req.bearer_token);
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("nt-factory-temp", b6.ptr);

    NonTrivialBox arr[1] = {NonTrivialBox(req.bearer_token)};
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("nt-array-temp", arr[0].ptr);

    auto fn_init = [b = NonTrivialBox(req.bearer_token)]() {
        // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
        log_entry("nt-init-capture", b.ptr);
    };
    fn_init();

    auto fn_cap = [b1]() {
        // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
        log_entry("nt-lambda-temp-wrapper", b1.ptr);
    };
    fn_cap();
}

struct ParenAggBox {
    const char* ptr;
    const char* note = "ok";
};

struct ParenSinkAgg {
    SAFECPP_LOG_SINK const char* msg;
};

struct ParenDerivedSink : PlainBase {
    SAFECPP_LOG_SINK const char* text;
};

struct ParenOuterSink {
    ParenSinkAgg inner;
};

struct ParenCtorHolder {
    ParenSinkAgg inner;
    explicit ParenCtorHolder(const char* ok) : inner(ok) {}
    // expected-warning@+1 {{[sensitive] unredacted sensitive value assigned to log sink field}}
    explicit ParenCtorHolder(const RequestSecrets& req) : inner(req.bearer_token) {}
};

union ParenLogUnion {
    SAFECPP_LOG_SINK const char* msg;
    int id;
};

struct ParenDefaultArg {
    int x = 0;
    const char* p = nullptr;
};
void consume_paren_default(
    ParenDefaultArg = ParenDefaultArg(log_entry_int(default_secret_token), nullptr));

void good_paren_agg_inits(const RequestSecrets& req) {
    ParenAggBox clean(req.public_path);
    log_entry("paren-clean", clean.ptr);

    ParenAggBox overwritten(req.bearer_token);
    overwritten = ParenAggBox(req.public_path);
    log_entry("paren-overwritten", overwritten.ptr);

    ParenSinkAgg sink_ok(req.public_path);
    (void)sink_ok;

    ParenDerivedSink derived_ok(PlainBase(req.bearer_token), req.public_path);
    (void)derived_ok;

    ParenLogUnion union_ok(req.public_path);
    (void)union_ok;

    consume_paren_default(ParenDefaultArg(0, req.public_path));
}

void bad_paren_agg_inits(const RequestSecrets& req) {
    ParenAggBox b1(req.bearer_token);
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("paren-direct", b1.ptr);

    auto b2 = ParenAggBox(req.bearer_token);
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("paren-func-cast", b2.ptr);

    ParenAggBox b3(req.public_path);
    b3 = ParenAggBox(req.bearer_token);
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("paren-assign", b3.ptr);

    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("paren-temp-member", ParenAggBox(req.bearer_token).ptr);

    const char* arr[2](req.bearer_token, req.public_path);
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("paren-array", arr[0]);

    // expected-warning@+1 {{[sensitive] unredacted sensitive value assigned to log sink field}}
    ParenSinkAgg s(req.bearer_token);
    (void)s;

    // expected-warning@+1 {{[sensitive] unredacted sensitive value assigned to log sink field}}
    ParenDerivedSink d(PlainBase(nullptr), req.bearer_token);
    (void)d;

    // expected-warning@+1 {{[sensitive] unredacted sensitive value assigned to log sink field}}
    ParenOuterSink o((ParenSinkAgg(req.bearer_token)));
    (void)o;

    // expected-warning@+1 {{[sensitive] unredacted sensitive value assigned to log sink field}}
    ParenLogUnion u(req.bearer_token);
    (void)u;

    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    consume_paren_default();
}

struct ThrowingSecretReader {
    void read(const char** out) const;
    void clear_or_throw(const char** out) const;
};

void bad_eh_out_param_taint(SAFECPP_SENSITIVE const ThrowingSecretReader& secret,
                            const RequestSecrets& req) {
    const char* p = req.public_path;
    try {
        secret.read(&p);
    } catch (...) {
        // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
        log_entry("eh-out-param", p);
    }

    FieldBox box{req.public_path, req.public_path};
    try {
        secret.read(&box.ptr);
    } catch (...) {
        // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
        log_entry("eh-field-out-param", box.ptr);
        log_entry("eh-field-safe", box.safe);
    }

    const char* q = req.bearer_token;
    try {
        q = may_throw_safe();
    } catch (...) {
        // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
        log_entry("eh-pre-call-kept", q);
    }
}

void good_eh_out_param_clean(SAFECPP_SENSITIVE const ThrowingSecretReader& secret,
                             const RequestSecrets& req) {
    const char* clean = req.public_path;
    try {
        may_throw();
    } catch (...) {
        log_entry("eh-clean", clean);
    }

    const char* p = req.public_path;
    try {
        secret.read(&p);
    } catch (...) {
        p = req.public_path;
    }
    p = req.public_path;
    log_entry("eh-overwritten-after-try", p);
}

struct TextBuf {
    TextBuf& operator=(const char* s);
    TextBuf& operator+=(const char* s);
    TextBuf& operator<<=(const char* s);
};

TextBuf& operator-=(TextBuf& buf, const char* s);

struct TextBufBox {
    TextBuf buf{};
    const char* safe = nullptr;
};

struct SinkTextField {
    SAFECPP_LOG_SINK TextBuf buf{};
};

extern TextBuf g_default_text_buf;
int consume_compound_in_default(int = (g_default_text_buf += default_secret_token, 0));

void good_overloaded_compound_assign(const RequestSecrets& req) {
    TextBuf clean{};
    clean += req.public_path;
    clean -= req.public_path;
    log_entry("compound-clean", clean);

    TextBuf reset{};
    reset += req.bearer_token;
    reset = req.public_path;
    log_entry("compound-reset", reset);

    consume_compound_in_default(0);
}

void bad_overloaded_compound_assign(const RequestSecrets& req) {
    TextBuf text{};
    text += req.bearer_token;
    // Weak update: appending clean data must not clear existing taint.
    text += req.public_path;
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("compound-member-plus", text);

    TextBuf shifted{};
    shifted <<= req.bearer_token;
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("compound-shift", shifted);

    TextBuf free_op{};
    free_op -= req.bearer_token;
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("compound-free-minus", free_op);

    TextBufBox box{};
    box.buf += req.bearer_token;
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("compound-field", box.buf);
    log_entry("compound-field-safe", box.safe);

    TextBuf arr[2]{};
    arr[0] += req.bearer_token;
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("compound-array", arr[0]);

    SinkTextField sink{};
    // expected-warning@+1 {{[sensitive] unredacted sensitive value assigned to log sink field}}
    sink.buf += req.bearer_token;

    consume_compound_in_default();
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("compound-default-arg", g_default_text_buf);
}

struct PairLikeTuple {
    const char* first;
    const char* second;
};

}  // namespace sensitive_cases

namespace std {
template <typename T>
struct tuple_size;
template <size_t I, typename T>
struct tuple_element;
template <>
struct tuple_size<sensitive_cases::PairLikeTuple> {
    static constexpr size_t value = 2;
};
template <size_t I>
struct tuple_element<I, sensitive_cases::PairLikeTuple> {
    using type = const char*;
};

template <typename T>
class initializer_list {
    const T* array_ = nullptr;
    size_t len_ = 0;

    constexpr initializer_list(const T* a, size_t l) noexcept : array_(a), len_(l) {}

public:
    constexpr initializer_list() noexcept = default;
    constexpr const T* begin() const noexcept { return array_; }
    constexpr const T* end() const noexcept { return array_ + len_; }
    constexpr size_t size() const noexcept { return len_; }
};

template <typename T>
void swap(T& a, T& b) {
    T tmp = a;
    a = b;
    b = tmp;
}

template <typename T, typename U = T>
T exchange(T& obj, U&& new_val) {
    T old = obj;
    obj = static_cast<U&&>(new_val);
    return old;
}

template <typename T>
void iter_swap(T* a, T* b) {
    swap(*a, *b);
}
}  // namespace std

namespace sensitive_cases {

template <size_t I>
const char*& get(PairLikeTuple& p) {
    return I == 0 ? p.first : p.second;
}

template <size_t I>
const char* get(const PairLikeTuple& p) {
    return I == 0 ? p.first : p.second;
}

void good_structured_bindings(const RequestSecrets& req) {
    FieldBox clean{req.public_path, req.public_path};
    auto [cp, cs] = clean;
    log_entry("sb-clean-val", cp);
    log_entry("sb-clean-safe", cs);

    FieldBox partial{req.public_path, req.public_path};
    partial.ptr = req.bearer_token;
    auto& [pp, ps] = partial;
    (void)pp;
    log_entry("sb-ref-clean-sibling", ps);

    FieldBox cleared{req.public_path, req.public_path};
    cleared.ptr = req.bearer_token;
    auto& [xp, xs] = cleared;
    xp = req.public_path;
    log_entry("sb-ref-cleared", cleared.ptr);
    log_entry("sb-ref-cleared-safe", xs);

    PairLikeTuple clean_pair{req.public_path, req.public_path};
    auto [ct1, ct2] = clean_pair;
    log_entry("sb-tuple-clean", ct1);
    log_entry("sb-tuple-clean2", ct2);
    auto& [cr1, cr2] = clean_pair;
    log_entry("sb-tuple-ref-clean", cr1);
    log_entry("sb-tuple-ref-clean2", cr2);
    const auto& [ccr1, ccr2] = clean_pair;
    log_entry("sb-tuple-cref-clean", ccr1);
    log_entry("sb-tuple-cref-clean2", ccr2);

    auto fn_safe = [ps]() {
        log_entry("sb-lambda-safe-sibling", ps);
    };
    fn_safe();
}

void bad_structured_bindings(const RequestSecrets& req,
                             SAFECPP_SENSITIVE const ThrowingSecretReader& secret) {
    FieldBox box{req.bearer_token, req.public_path};
    auto [p1, s1] = box;
    (void)s1;
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("sb-by-val", p1);

    FieldBox partial{req.public_path, req.public_path};
    partial.ptr = req.bearer_token;
    auto [p_copy, s_copy] = partial;
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("sb-partial-copy-secret", p_copy);
    log_entry("sb-partial-copy-safe", s_copy);

    FieldBox target{req.public_path, req.public_path};
    auto& [tp, ts] = target;
    tp = req.bearer_token;
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("sb-write-through-ref", target.ptr);
    log_entry("sb-write-through-ref-safe", ts);

    FieldBox out_box{req.public_path, req.public_path};
    auto& [op, os] = out_box;
    secret.read(&op);
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("sb-out-param", out_box.ptr);
    log_entry("sb-out-param-safe", os);

    FieldBox local_write{req.public_path, req.public_path};
    auto [lp, ls] = local_write;
    lp = req.bearer_token;
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("sb-local-write", lp);
    log_entry("sb-local-write-safe", ls);

    const char* arr[2] = {req.bearer_token, req.public_path};
    auto [a1, a2] = arr;
    (void)a2;
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("sb-array-val", a1);

    const char* arr2[2] = {req.public_path, req.public_path};
    auto& [b1, b2] = arr2;
    (void)b2;
    b1 = req.bearer_token;
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("sb-array-ref-write", arr2[0]);

    PairLikeTuple tuple_box{req.bearer_token, req.public_path};
    auto [t1, t2] = tuple_box;
    (void)t2;
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("sb-tuple-val", t1);

    auto& [tr1, tr2] = tuple_box;
    (void)tr2;
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("sb-tuple-ref", tr1);

    const auto& [tcr1, tcr2] = tuple_box;
    (void)tcr2;
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("sb-tuple-cref", tcr1);

    PairLikeTuple clean_tuple_write{req.public_path, req.public_path};
    auto& [tw1, tw2] = clean_tuple_write;
    (void)tw2;
    tw1 = req.bearer_token;
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("sb-tuple-ref-write", tw1);

    AuditRecord sink_box{req.public_path, req.public_path};
    auto& [sink_msg, sink_note] = sink_box;
    (void)sink_note;
    // expected-warning@+1 {{[sensitive] unredacted sensitive value assigned to log sink field}}
    sink_msg = req.bearer_token;

    auto fn_val = [p_copy]() {
        // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
        log_entry("sb-lambda-val", p_copy);
    };
    fn_val();

    FieldBox late_box{req.public_path, req.public_path};
    auto& [late_p, late_s] = late_box;
    (void)late_s;
    auto fn_ref = [&late_p]() {
        // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
        log_entry("sb-lambda-ref", late_p);
    };
    late_p = req.bearer_token;
    fn_ref();
}

}  // namespace sensitive_cases

inline void* operator new(decltype(sizeof(0)), void* p) noexcept { return p; }

namespace sensitive_cases {

void good_heap_initializers(const RequestSecrets& req) {
    auto clean = new FieldBox{req.public_path, req.public_path};
    log_entry("new-clean", clean->ptr);

    auto overwritten = new FieldBox{req.bearer_token, req.public_path};
    overwritten = new FieldBox{req.public_path, req.public_path};
    log_entry("new-overwritten", overwritten->ptr);

    auto sink_ok = new ParenSinkAgg{req.public_path};
    (void)sink_ok;

    auto ctor_ok = new CtorSinkParam(req.public_path);
    (void)ctor_ok;

    // expected-warning@+1 {{expression with side effects has no effect in an unevaluated context}}
    (void)sizeof(new ParenSinkAgg{req.bearer_token});
}

void bad_heap_initializers(const RequestSecrets& req) {
    auto b1 = new FieldBox{req.bearer_token, req.public_path};
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("new-brace-agg", b1->ptr);

    auto b2 = new FieldBox(req.bearer_token, req.public_path);
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("new-paren-agg", b2->ptr);

    auto b3 = new NonTrivialBox(req.bearer_token);
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("new-ctor-obj", b3->ptr);

    auto scalar = new const char*(req.bearer_token);
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("new-scalar", *scalar);

    auto arr = new const char*[1]{req.bearer_token};
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("new-array", arr[0]);

    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("new-direct-member", (new FieldBox{req.bearer_token, req.public_path})->ptr);

    // expected-warning@+1 {{[sensitive] unredacted sensitive value assigned to log sink field}}
    auto sink_brace = new ParenSinkAgg{req.bearer_token};
    (void)sink_brace;

    // expected-warning@+1 {{[sensitive] unredacted sensitive value assigned to log sink field}}
    auto sink_paren = new ParenSinkAgg(req.bearer_token);
    (void)sink_paren;

    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    auto sink_ctor = new CtorSinkParam(req.bearer_token);
    (void)sink_ctor;

    FieldBox slot{req.public_path, req.public_path};
    new (&slot) FieldBox{req.bearer_token, req.public_path};
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("new-placement-addr", slot.ptr);

    FieldBox slot2{req.public_path, req.public_path};
    FieldBox* slot_ptr = &slot2;
    new (slot_ptr) FieldBox{req.bearer_token, req.public_path};
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("new-placement-ptr", slot_ptr->ptr);
}

struct SmartFieldBoxPtr {
    FieldBox* p = nullptr;
    FieldBox* operator->() const { return p; }
    FieldBox& operator*() const { return *p; }
};

struct PtrFieldHolder {
    FieldBox* box_ptr = nullptr;
    const char* safe = nullptr;
};

void good_pointer_member_writes(const RequestSecrets& req) {
    auto clean = new FieldBox{};
    clean->ptr = req.public_path;
    log_entry("ptr-clean", clean->ptr);

    auto reset = new FieldBox{};
    reset->ptr = req.bearer_token;
    reset = new FieldBox{req.public_path, req.public_path};
    log_entry("ptr-reset", reset->ptr);
}

void bad_pointer_member_writes(const RequestSecrets& req,
                               SAFECPP_SENSITIVE const ThrowingSecretReader& secret) {
    auto box = new FieldBox{};
    box->ptr = req.bearer_token;
    // Weak update: writing clean data to another field must not clear taint.
    box->safe = req.public_path;
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("ptr-arrow-write", box->ptr);

    auto deref_box = new FieldBox{};
    (*deref_box).ptr = req.bearer_token;
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("ptr-deref-member", deref_box->ptr);

    const char* slot = req.public_path;
    const char** slot_pp = &slot;
    *slot_pp = req.bearer_token;
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("ptr-deref-scalar", *slot_pp);

    const char* arr[2]{req.public_path, req.public_path};
    const char** arr_p = arr;
    *(arr_p + 1) = req.bearer_token;
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("ptr-arith-deref", *(arr_p + 1));

    PtrFieldHolder holder{new FieldBox{}, req.public_path};
    holder.box_ptr->ptr = req.bearer_token;
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("ptr-holder-field", holder.box_ptr->ptr);
    log_entry("ptr-holder-safe", holder.safe);

    SmartFieldBoxPtr sp{new FieldBox{}};
    sp->ptr = req.bearer_token;
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("ptr-smart-arrow", sp->ptr);

    SmartFieldBoxPtr sp2{new FieldBox{}};
    (*sp2).ptr = req.bearer_token;
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("ptr-smart-deref", sp2->ptr);

    FieldBox* ptrs[2]{new FieldBox{}, new FieldBox{}};
    ptrs[0]->ptr = req.bearer_token;
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("ptr-array-arrow", ptrs[0]->ptr);

    auto out_box = new FieldBox{};
    secret.read(&out_box->ptr);
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("ptr-out-param", out_box->ptr);

    auto tbox = new TextBufBox{};
    tbox->buf += req.bearer_token;
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("ptr-compound-assign", tbox->buf);

    AuditRecord sink_storage{req.public_path, req.public_path};
    AuditRecord* sink_ptr = &sink_storage;
    // expected-warning@+1 {{[sensitive] unredacted sensitive value assigned to log sink field}}
    sink_ptr->summary = req.bearer_token;
}

struct NestedRefOuter {
    FieldBox inner;
};

void good_field_bound_references(const RequestSecrets& req) {
    FieldBox cleared{req.public_path, req.public_path};
    const char*& alias = cleared.ptr;
    cleared.ptr = req.bearer_token;
    cleared.ptr = req.public_path;
    log_entry("ref-field-cleared", alias);

    FieldBox via_ref{req.public_path, req.public_path};
    via_ref.ptr = req.bearer_token;
    const char*& r = via_ref.ptr;
    r = req.public_path;
    log_entry("ref-field-cleared-via-ref", via_ref.ptr);

    FieldBox sib{req.public_path, req.public_path};
    const char*& safe_alias = sib.safe;
    sib.ptr = req.bearer_token;
    log_entry("ref-field-sibling", safe_alias);

    FieldBox cap_box{req.public_path, req.public_path};
    const char*& cap_alias = cap_box.ptr;
    auto by_val = [cap_alias] { log_entry("ref-field-by-val-clean", cap_alias); };
    cap_box.ptr = req.bearer_token;
    by_val();

    const char* const& tmp_ref = may_throw_safe();
    log_entry("ref-temp-clean", tmp_ref);
}

void bad_field_bound_references(const RequestSecrets& req,
                                SAFECPP_SENSITIVE const ThrowingSecretReader& secret) {
    FieldBox box{req.public_path, req.public_path};
    const char*& alias = box.ptr;
    const char* const& calias = box.ptr;
    box.ptr = req.bearer_token;
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("ref-field-read", alias);
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("ref-field-const-read", calias);

    FieldBox chain{req.public_path, req.public_path};
    const char*& a1 = chain.ptr;
    const char*& a2 = a1;
    chain.ptr = req.bearer_token;
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("ref-field-chain", a2);

    FieldBox wr{req.public_path, req.public_path};
    const char*& walias = wr.ptr;
    walias = req.bearer_token;
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("ref-field-write", wr.ptr);
    log_entry("ref-field-write-safe", wr.safe);

    FieldBox outb{req.public_path, req.public_path};
    const char*& oalias = outb.ptr;
    secret.read(&oalias);
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("ref-field-out-param", outb.ptr);

    const char* arr[2]{req.public_path, req.public_path};
    const char*& elem = arr[0];
    arr[0] = req.bearer_token;
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("ref-elem-read", elem);

    const char* arr2[2]{req.public_path, req.public_path};
    const char*& elem2 = arr2[0];
    elem2 = req.bearer_token;
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("ref-elem-write", arr2[0]);

    auto pbox = new FieldBox{};
    const char*& palias = pbox->ptr;
    pbox->ptr = req.bearer_token;
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("ref-arrow-read", palias);

    NestedRefOuter outer{};
    FieldBox& iref = outer.inner;
    iref.ptr = req.bearer_token;
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("ref-nested-write", outer.inner.ptr);
    log_entry("ref-nested-write-safe", outer.inner.safe);

    AuditRecord sink_rec{req.public_path, req.public_path};
    const char*& sref = sink_rec.summary;
    // expected-warning@+1 {{[sensitive] unredacted sensitive value assigned to log sink field}}
    sref = req.bearer_token;

    FieldBox lam_box{req.public_path, req.public_path};
    const char*& lam_alias = lam_box.ptr;
    auto lam = [&] {
        // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
        log_entry("ref-field-lambda", lam_alias);
    };
    lam_box.ptr = req.bearer_token;
    lam();

    NestedRefOuter lam_outer{};
    FieldBox& lam_iref = lam_outer.inner;
    auto lam2 = [&] {
        // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
        log_entry("ref-nested-lambda-ptr", lam_iref.ptr);
        log_entry("ref-nested-lambda-safe", lam_iref.safe);
    };
    lam_outer.inner.ptr = req.bearer_token;
    lam2();

    const FieldBox& tmp_box = FieldBox{req.bearer_token, req.public_path};
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("ref-temp-box", tmp_box.ptr);
}

struct RefOutParamReader {
    void read_ref(const char*& out) const;
    void inspect_const_ref(const char* const& in) const;
    void read_len(size_t& out_len) const;
};

void good_ref_out_params(SAFECPP_SENSITIVE const RefOutParamReader& secret,
                         const RefOutParamReader& clean_reader,
                         const RequestSecrets& req) {
    const char* clean = req.public_path;
    secret.inspect_const_ref(clean);
    log_entry("ref-out-const-in", clean);

    size_t len = 0;
    secret.read_len(len);
    log_entry("ref-out-size", len);

    const char* other = req.public_path;
    clean_reader.read_ref(other);
    log_entry("ref-out-clean-recv", other);
}

void bad_ref_out_params(SAFECPP_SENSITIVE const RefOutParamReader& secret,
                        const RequestSecrets& req) {
    const char* p = req.public_path;
    secret.read_ref(p);
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("ref-out-var", p);

    FieldBox box{req.public_path, req.public_path};
    secret.read_ref(box.ptr);
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("ref-out-field", box.ptr);
    log_entry("ref-out-field-safe", box.safe);

    const char* arr[2]{req.public_path, req.public_path};
    secret.read_ref(arr[0]);
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("ref-out-array", arr[0]);

    auto pbox = new FieldBox{};
    secret.read_ref(pbox->ptr);
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("ref-out-arrow", pbox->ptr);

    FieldBox alias_box{req.public_path, req.public_path};
    const char*& alias = alias_box.ptr;
    secret.read_ref(alias);
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("ref-out-field-alias", alias_box.ptr);

    FieldBox sb_box{req.public_path, req.public_path};
    auto& [sb_ptr, sb_safe] = sb_box;
    secret.read_ref(sb_ptr);
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("ref-out-sb", sb_box.ptr);
    log_entry("ref-out-sb-safe", sb_safe);

    const char* eh_p = req.public_path;
    try {
        secret.read_ref(eh_p);
    } catch (...) {
        // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
        log_entry("ref-out-eh", eh_p);
    }
}

void good_conditional_lvalue_and_local_sink(const RequestSecrets& req, bool cond) {
    const char* a = req.public_path;
    const char* b = req.public_path;
    (cond ? a : b) = req.public_path;
    log_entry("cond-clean-a", a);
    log_entry("cond-clean-b", b);

    SAFECPP_LOG_SINK const char* ok = req.public_path;
    (void)ok;
    SAFECPP_LOG_SINK const char* ok_redacted = redact_raw(req.bearer_token);
    (void)ok_redacted;
}

void bad_conditional_lvalue_and_local_sink(const RequestSecrets& req,
                                           SAFECPP_SENSITIVE const RefOutParamReader& secret,
                                           SAFECPP_SENSITIVE const ThrowingSecretReader& ptr_secret,
                                           bool cond,
                                           bool cond2) {
    const char* a = req.public_path;
    const char* b = req.public_path;
    (cond ? a : b) = req.bearer_token;
    // Weak update: writing clean data to a conditional lvalue must not clear prior taint.
    (cond2 ? a : b) = req.public_path;
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("cond-assign-a", a);
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("cond-assign-b", b);

    const char* n1 = req.public_path;
    const char* n2 = req.public_path;
    const char* n3 = req.public_path;
    (cond ? n1 : (cond2 ? n2 : n3)) = req.bearer_token;
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("cond-nested-1", n1);
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("cond-nested-2", n2);
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("cond-nested-3", n3);

    const char* comma_a = req.public_path;
    (may_throw(), comma_a) = req.bearer_token;
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("comma-assign", comma_a);

    FieldBox fb1{req.public_path, req.public_path};
    FieldBox fb2{req.public_path, req.public_path};
    (cond ? fb1.ptr : fb2.ptr) = req.bearer_token;
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("cond-field-1", fb1.ptr);
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("cond-field-2", fb2.ptr);
    log_entry("cond-field-safe-1", fb1.safe);
    log_entry("cond-field-safe-2", fb2.safe);

    FieldBox db1{req.public_path, req.public_path};
    FieldBox db2{req.public_path, req.public_path};
    (cond ? db1 : db2).ptr = req.bearer_token;
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("cond-dot-1", db1.ptr);
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("cond-dot-2", db2.ptr);
    log_entry("cond-dot-safe-1", db1.safe);
    log_entry("cond-dot-safe-2", db2.safe);

    auto* p1 = new FieldBox{};
    auto* p2 = new FieldBox{};
    (cond ? p1 : p2)->ptr = req.bearer_token;
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("cond-arrow-1", p1->ptr);
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("cond-arrow-2", p2->ptr);

    const char* d1 = req.public_path;
    const char* d2 = req.public_path;
    *(cond ? &d1 : &d2) = req.bearer_token;
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("cond-deref-1", d1);
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("cond-deref-2", d2);

    TextBuf tb1{};
    TextBuf tb2{};
    (cond ? tb1 : tb2) += req.bearer_token;
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("cond-compound-1", tb1);
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("cond-compound-2", tb2);

    AuditRecord sink_rec{req.public_path, req.public_path};
    const char* fallback_ptr = req.public_path;
    // expected-warning@+1 {{[sensitive] unredacted sensitive value assigned to log sink field}}
    (cond ? sink_rec.summary : fallback_ptr) = req.bearer_token;

    const char* out1 = req.public_path;
    const char* out2 = req.public_path;
    ptr_secret.read(&(cond ? out1 : out2));
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("cond-out-addr-lval-1", out1);
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("cond-out-addr-lval-2", out2);

    const char* out3 = req.public_path;
    const char* out4 = req.public_path;
    ptr_secret.read(cond ? &out3 : &out4);
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("cond-out-addr-branch-1", out3);
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("cond-out-addr-branch-2", out4);

    const char* out5 = req.public_path;
    const char* out6 = req.public_path;
    secret.read_ref(cond ? out5 : out6);
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("cond-out-ref-1", out5);
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("cond-out-ref-2", out6);

    // expected-warning@+1 {{[sensitive] unredacted sensitive value assigned to log sink field}}
    SAFECPP_LOG_SINK const char* local_sink = req.bearer_token;
    (void)local_sink;

    // expected-warning@+1 {{[sensitive] unredacted sensitive value assigned to log sink field}}
    SAFECPP_LOG_SINK FieldBox local_sink_box{req.bearer_token, req.public_path};
    (void)local_sink_box;

    // expected-warning@+1 {{[sensitive] unredacted sensitive value assigned to log sink field}}
    SAFECPP_LOG_SINK const char* local_sink_arr[1]{req.bearer_token};
    (void)local_sink_arr;

    // expected-warning@+1 {{[sensitive] unredacted sensitive value assigned to log sink field}}
    SAFECPP_LOG_SINK const char* const& local_sink_ref = req.bearer_token;
    (void)local_sink_ref;

    // expected-warning@+1 {{[sensitive] unredacted sensitive value assigned to log sink field}}
    if (SAFECPP_LOG_SINK const char* cond_sink = req.bearer_token) (void)cond_sink;
}

struct CtorInitTaintBox {
    const char* ptr;
    const char* safe;

    CtorInitTaintBox(const char* ok) : ptr(ok), safe(ok) {
        log_entry("ctor-init-clean", ptr);
        log_entry("ctor-init-clean-safe", safe);
    }

    CtorInitTaintBox(SAFECPP_SENSITIVE const char* token, int) : ptr(token), safe("ok") {
        // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
        log_entry("ctor-init-leak", ptr);
        log_entry("ctor-init-safe", safe);
    }

    CtorInitTaintBox(SAFECPP_SENSITIVE const char* token, long) : ptr(token), safe("ok") {
        ptr = "ok";
        log_entry("ctor-init-overwritten", ptr);
    }

    CtorInitTaintBox(SAFECPP_SENSITIVE const char* token, short) : ptr(token), safe("ok") {
        const char*& alias = ptr;
        // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
        log_entry("ctor-init-ref-alias", alias);
    }

    CtorInitTaintBox(SAFECPP_SENSITIVE const char* token, char) : ptr(token), safe("ok") {
        auto lam = [this] {
            // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
            log_entry("ctor-init-this-lambda", ptr);
            log_entry("ctor-init-this-lambda-safe", safe);
        };
        lam();
    }

    CtorInitTaintBox(SAFECPP_SENSITIVE const char* token, bool) : ptr(redact_raw(token)), safe("ok") {
        log_entry("ctor-init-redacted", ptr);
    }

    CtorInitTaintBox() : ptr("ok"), safe("ok") {
        auto lam = [this] {
            // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
            log_entry("ctor-late-this-lambda", ptr);
        };
        ptr = default_secret_token;
        lam();
    }

    CtorInitTaintBox(int) : ptr("ok"), safe("ok") {
        auto lam = [*this] { log_entry("ctor-star-this-lambda", ptr); };
        ptr = default_secret_token;
        lam();
    }
};

struct CtorDefaultMemberTaintBox {
    const char* ptr = default_secret_token;
    const char* safe = "ok";

    CtorDefaultMemberTaintBox() {
        // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
        log_entry("ctor-default-member-leak", this->ptr);
        log_entry("ctor-default-member-safe", this->safe);
    }
};

void good_local_pointer_aliases(const RequestSecrets& req, bool cond) {
    const char* value = req.public_path;
    auto* const alias = &value;
    *alias = req.public_path;
    log_entry("ptr-alias-clean-val", value);
    log_entry("ptr-alias-clean-deref", *alias);

    const char* a = req.public_path;
    const char* b = req.public_path;
    auto* p = &a;
    p = &b;
    *p = req.bearer_token;
    log_entry("ptr-alias-reassigned-clean-a", a);

    const char* c = req.bearer_token;
    const char* d = req.public_path;
    auto* cp = &c;
    cp = &d;
    log_entry("ptr-alias-reassigned-read-clean", *cp);

    const char* cleared = req.public_path;
    auto* const clear_p = &cleared;
    *clear_p = req.bearer_token;
    cleared = req.public_path;
    log_entry("ptr-alias-cleared-val", cleared);
    log_entry("ptr-alias-cleared-deref", *clear_p);

    FieldBox box{req.public_path, req.public_path};
    FieldBox* sp = &box;
    sp->ptr = req.bearer_token;
    log_entry("ptr-alias-struct-safe", box.safe);
    log_entry("ptr-alias-struct-arrow-safe", sp->safe);

    const char* x = req.public_path;
    const char* y = req.public_path;
    const char* const* const_pp = &x;
    (void)const_pp;
    auto* sel = cond ? &x : &y;
    *sel = req.public_path;
    log_entry("ptr-alias-cond-clean-x", x);
    log_entry("ptr-alias-cond-clean-y", y);
}

void bad_local_pointer_aliases(const RequestSecrets& req,
                               SAFECPP_SENSITIVE const ThrowingSecretReader& ptr_secret,
                               bool cond) {
    // Exact Codex counterexample: immutable pointer alias to local variable.
    const char* value = nullptr;
    auto* const alias = &value;
    *alias = req.bearer_token;
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("ptr-alias-const-val", value);
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("ptr-alias-const-deref", *alias);

    // Mutable pointer alias and branching reassignment.
    const char* a = req.public_path;
    const char* b = req.public_path;
    auto* mp = &a;
    if (cond) mp = &b;
    *mp = req.bearer_token;
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("ptr-alias-branch-a", a);
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("ptr-alias-branch-b", b);

    // Weak update must not clear prior taint via alias.
    const char* kept = req.public_path;
    auto* const kp = &kept;
    *kp = req.bearer_token;
    *kp = req.public_path;
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("ptr-alias-weak-kept", kept);

    // Chained pointer aliases and pointer-to-pointer indirection.
    const char* chain_val = req.public_path;
    auto* p1 = &chain_val;
    auto* p2 = p1;
    *p2 = req.bearer_token;
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("ptr-alias-chain", chain_val);

    const char* pp_val = req.public_path;
    auto* pp_mid = &pp_val;
    auto** pp_top = &pp_mid;
    **pp_top = req.bearer_token;
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("ptr-alias-double-deref", pp_val);

    // Field pointer alias (`&obj.field`) and struct pointer (`&obj`).
    FieldBox fbox{req.public_path, req.public_path};
    auto* fp = &fbox.ptr;
    *fp = req.bearer_token;
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("ptr-alias-field", fbox.ptr);
    log_entry("ptr-alias-field-safe", fbox.safe);

    FieldBox sbox{req.public_path, req.public_path};
    FieldBox* sp = &sbox;
    sp->ptr = req.bearer_token;
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("ptr-alias-struct-obj", sbox.ptr);
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("ptr-alias-struct-arrow", sp->ptr);
    log_entry("ptr-alias-struct-obj-safe", sbox.safe);

    FieldBox dbox{req.public_path, req.public_path};
    FieldBox* dsp = &dbox;
    (*dsp).ptr = req.bearer_token;
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("ptr-alias-struct-deref-dot", dbox.ptr);
    log_entry("ptr-alias-struct-deref-dot-safe", dbox.safe);

    // Conditional pointer alias.
    const char* c1 = req.public_path;
    const char* c2 = req.public_path;
    auto* cp = cond ? &c1 : &c2;
    *cp = req.bearer_token;
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("ptr-alias-cond-1", c1);
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("ptr-alias-cond-2", c2);

    // Read through alias after direct write to target.
    const char* rval = req.public_path;
    auto* const rp = &rval;
    rval = req.bearer_token;
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("ptr-alias-read-after-direct-write", *rp);

    // Out-parameter through pointer alias.
    const char* oval = req.public_path;
    auto* const op = &oval;
    ptr_secret.read(op);
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("ptr-alias-out-param", oval);

    // Array decay + pointer arithmetic alias.
    const char* arr[2]{req.public_path, req.public_path};
    auto* ap = &arr[0] + 1;
    *ap = req.bearer_token;
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("ptr-alias-array-arith", arr[1]);

    // Log-sink field written through pointer alias.
    AuditRecord sink_rec{req.public_path, req.public_path};
    auto* sink_p = &sink_rec.summary;
    // expected-warning@+1 {{[sensitive] unredacted sensitive value assigned to log sink field}}
    *sink_p = req.bearer_token;

    // Local log-sink variable written through pointer alias.
    SAFECPP_LOG_SINK const char* local_sink = req.public_path;
    auto* local_sink_p = &local_sink;
    // expected-warning@+1 {{[sensitive] unredacted sensitive value assigned to log sink field}}
    *local_sink_p = req.bearer_token;
}

void bad_local_pointer_alias_unknown_and_refs(
    const RequestSecrets& req,
    SAFECPP_SENSITIVE const ThrowingSecretReader& ptr_secret,
    const char** unknown_ptr,
    bool cond) {
    // Partial conditional with unresolved branch must still taint the pointer itself.
    const char* a = req.public_path;
    const char** p1 = cond ? &a : unknown_ptr;
    *p1 = req.bearer_token;
    a = req.public_path;
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("ptr-alias-partial-cond-unknown", *p1);

    // Branch merge with unknown reassignment must still taint the pointer itself.
    const char* b = req.public_path;
    const char** p2 = &b;
    if (cond) p2 = unknown_ptr;
    *p2 = req.bearer_token;
    b = req.public_path;
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("ptr-alias-merge-unknown", *p2);

    // Out-parameter through partially-resolved pointer alias.
    const char* c = req.public_path;
    const char** p3 = cond ? &c : unknown_ptr;
    ptr_secret.read(p3);
    c = req.public_path;
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("ptr-alias-out-param-unknown", *p3);

    // Member write through reference bound to `*sp`.
    FieldBox box{req.public_path, req.public_path};
    FieldBox* sp = &box;
    FieldBox& ref = *sp;
    ref.ptr = req.bearer_token;
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("ptr-alias-deref-ref-member", box.ptr);
    log_entry("ptr-alias-deref-ref-safe", box.safe);

    // Member write through reference bound to `osp->inner`.
    NestedRefOuter outer{};
    NestedRefOuter* osp = &outer;
    FieldBox& iref = osp->inner;
    iref.ptr = req.bearer_token;
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("ptr-alias-arrow-ref-member", outer.inner.ptr);
    log_entry("ptr-alias-arrow-ref-safe", outer.inner.safe);

    // Structured binding over `*sp`.
    FieldBox sbox{req.public_path, req.public_path};
    FieldBox* sbp = &sbox;
    auto& [sb_ptr, sb_safe] = *sbp;
    sb_ptr = req.bearer_token;
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("ptr-alias-deref-sb-member", sbox.ptr);
    log_entry("ptr-alias-deref-sb-safe", sb_safe);

    // Pointer-to-pointer field read through `sp->ptr_field`.
    struct PtrToPtrHolder {
        const char** ptr_field;
        const char* safe;
    };
    const char* target = req.public_path;
    PtrToPtrHolder holder{nullptr, req.public_path};
    holder.ptr_field = &target;
    PtrToPtrHolder* hp = &holder;
    *hp->ptr_field = req.bearer_token;
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("ptr-alias-arrow-ptr-field", target);
    log_entry("ptr-alias-arrow-ptr-field-safe", holder.safe);
}

SAFECPP_LOG_SINK int log_entry_int(const char* value);

struct CleanFillerBox {
    const char* ptr = nullptr;
};

struct SecretFillerBox {
    const char* ptr = default_secret_token;
};

struct SinkFillerBox {
    SAFECPP_LOG_SINK const char* text = default_secret_token;
};

struct CallInFillerBox {
    int rc = log_entry_int(default_secret_token);
};

struct OuterSecretArrayFiller {
    SecretFillerBox values[2]{};
};

void good_array_filler_defaults() {
    CleanFillerBox clean[2]{};
    log_entry("filler-clean", clean[1].ptr);
}

void bad_array_filler_defaults(const RequestSecrets& req) {
    SecretFillerBox values[2]{};
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("filler-default", values[1].ptr);

    SecretFillerBox partial[2]{{req.public_path}};
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("filler-partial", partial[1].ptr);

    SecretFillerBox grid[2][2]{};
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("filler-2d", grid[1][1].ptr);

    OuterSecretArrayFiller outer{};
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("filler-member-array", outer.values[1].ptr);

    // expected-warning@+1 {{[sensitive] unredacted sensitive value assigned to log sink field}}
    SinkFillerBox sink_arr[2]{};
    (void)sink_arr;

    // expected-warning@+1 {{[sensitive] unredacted sensitive value assigned to log sink field}}
    SinkFillerBox sink_partial[2]{{req.public_path}};
    (void)sink_partial;

    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    CallInFillerBox call_arr[2]{};
    (void)call_arr;
}

void bad_decayed_array_pointer_arith(const RequestSecrets& req) {
    const char* arr[2]{req.public_path, req.public_path};
    auto* p = arr + 1;
    *p = req.bearer_token;
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("ptr-alias-decayed-arr-add", arr[1]);

    const char* arr2[2]{req.public_path, req.public_path};
    *(arr2 + 1) = req.bearer_token;
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("ptr-alias-decayed-arr-deref-add", arr2[1]);
}

struct InitBase {
    const char* ptr;
    explicit InitBase(const char* p) : ptr(p) {}
};

struct InitGrandBase {
    const char* gp;
    explicit InitGrandBase(const char* p) : gp(p) {}
};

struct InitMidBase : InitGrandBase {
    explicit InitMidBase(const char* p) : InitGrandBase(p) {}
};

struct InitSafeBase {
    const char* safe;
    explicit InitSafeBase(const char* p) : safe(p) {}
};

struct InitAggBase {
    const char* a;
    const char* b;
};

struct DerivedBaseInitBad : InitBase {
    explicit DerivedBaseInitBad(SAFECPP_SENSITIVE const char* token) : InitBase(token) {
        // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
        log_entry("base-init-bad", ptr);
    }
};

struct DerivedBaseInitClean : InitBase {
    explicit DerivedBaseInitClean(const RequestSecrets& req) : InitBase(req.public_path) {
        log_entry("base-init-clean", ptr);
    }
};

struct DerivedBaseInitOverwriteClean : InitBase {
    DerivedBaseInitOverwriteClean(SAFECPP_SENSITIVE const char* token, const RequestSecrets& req)
        : InitBase(token) {
        ptr = req.public_path;
        log_entry("base-init-overwrite-clean", ptr);
    }
};

struct DerivedMultiLevelBaseInitBad : InitMidBase {
    explicit DerivedMultiLevelBaseInitBad(SAFECPP_SENSITIVE const char* token)
        : InitMidBase(token) {
        // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
        log_entry("grand-base-init-bad", gp);
    }
};

struct DerivedMultiBaseInitSelective : InitBase, InitSafeBase {
    DerivedMultiBaseInitSelective(SAFECPP_SENSITIVE const char* token, const RequestSecrets& req)
        : InitBase(token), InitSafeBase(req.public_path) {
        // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
        log_entry("multi-base-tainted", ptr);
        log_entry("multi-base-safe", safe);
    }
};

struct DerivedAggBasePositional : InitAggBase {
    DerivedAggBasePositional(SAFECPP_SENSITIVE const char* token, const RequestSecrets& req)
        : InitAggBase{token, req.public_path} {
        // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
        log_entry("agg-base-a", a);
        log_entry("agg-base-b", b);
    }
};

struct DerivedDelegatingCtorBad {
    const char* ptr;
    DerivedDelegatingCtorBad(const char* p, int) : ptr(p) {}
    explicit DerivedDelegatingCtorBad(SAFECPP_SENSITIVE const char* token)
        : DerivedDelegatingCtorBad(token, 0) {
        // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
        log_entry("delegating-ctor-bad", ptr);
    }
};

struct DerivedBaseInitLambdaBad : InitBase {
    explicit DerivedBaseInitLambdaBad(SAFECPP_SENSITIVE const char* token) : InitBase(token) {
        auto fn = [this]() {
            // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
            log_entry("base-init-lambda-bad", ptr);
        };
        fn();
    }
};

struct DerivedBaseInitCallSinkBad : InitBase {
    explicit DerivedBaseInitCallSinkBad(SAFECPP_SENSITIVE const char* token)
        // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
        : InitBase(log_entry_int(token) ? "" : "") {}
};

struct SecretDefaultBase {
    const char* ptr = default_secret_token;
    const char* safe = "ok";
    SecretDefaultBase() = default;
};

struct DerivedFromDefaultSecretBase : SecretDefaultBase {
    DerivedFromDefaultSecretBase() {
        // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
        log_entry("default-base-ptr", ptr);
        log_entry("default-base-safe", safe);
    }
};

struct GrandDefaultSecretBase {
    const char* gp = default_secret_token;
    const char* gsafe = "ok";
};

struct MidDefaultBase : GrandDefaultSecretBase {};

struct DerivedFromNestedDefaultBase : MidDefaultBase {
    DerivedFromNestedDefaultBase() {
        // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
        log_entry("nested-default-base-gp", gp);
        log_entry("nested-default-base-gsafe", gsafe);
    }
};

struct CleanDefaultBase {
    const char* ptr = "ok";
    CleanDefaultBase() = default;
};

struct DerivedFromCleanDefaultBase : CleanDefaultBase {
    DerivedFromCleanDefaultBase() { log_entry("clean-default-base", ptr); }
};

struct ParenOmitSecretBase {
    const char* a;
    const char* b = default_secret_token;
};

struct DerivedParenOmitSecretBase : ParenOmitSecretBase {
    explicit DerivedParenOmitSecretBase(const RequestSecrets& req)
        : ParenOmitSecretBase(req.public_path) {
        log_entry("paren-omit-a", a);
        // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
        log_entry("paren-omit-b", b);
    }
};

void good_pointer_alias_log_sink(const RequestSecrets& req) {
    char clean_buf[2]{};
    char* calias = clean_buf;
    clean_buf[0] = req.public_path[0];
    log_entry("ptr-alias-clean-buf", calias);

    const char* cleared = req.public_path;
    const char** cp = &cleared;
    cleared = req.bearer_token;
    cleared = req.public_path;
    log_entry("ptr-alias-cleared-target", cp);

    FieldBox fbox{req.public_path, req.public_path};
    fbox.ptr = req.bearer_token;
    const char** safe_fp = &fbox.safe;
    log_entry("ptr-alias-clean-sibling-field", safe_fp);
}

void bad_pointer_alias_log_sink(const RequestSecrets& req) {
    char buf[2]{};
    char* alias = buf;
    buf[0] = req.bearer_token[0];
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("ptr-alias-direct-buf", alias);
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("ptr-alias-arith-buf", alias + 1);

    char buf2[2]{};
    char* p1 = buf2;
    char* p2 = p1;
    buf2[0] = req.bearer_token[0];
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("ptr-alias-chained-buf", p2);

    char buf3[2]{};
    struct CharPtrHolder {
        char* p;
    };
    CharPtrHolder holder{nullptr};
    holder.p = buf3;
    buf3[0] = req.bearer_token[0];
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("ptr-alias-field-buf", holder.p);

    FieldBox fbox{req.public_path, req.public_path};
    const char** fp = &fbox.ptr;
    fbox.ptr = req.bearer_token;
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("ptr-alias-tainted-field", fp);

    char buf4[2]{};
    char* p4 = buf4;
    char** pp4 = &p4;
    buf4[0] = req.bearer_token[0];
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("ptr-alias-double-deref", *pp4);
}

void good_ref_snapshot_after_rebind(const RequestSecrets& req) {
    const char* a = req.public_path;
    const char* b = req.public_path;
    auto** p = &a;
    const char*& r = *p;
    p = &b;
    b = req.bearer_token;
    log_entry("ref-snap-clean-a", r);

    b = req.public_path;
    r = req.bearer_token;
    log_entry("ref-snap-clean-b-after-write", b);

    FieldBox box1{req.public_path, req.public_path};
    FieldBox box2{req.public_path, req.public_path};
    FieldBox* sp = &box1;
    FieldBox& ref = *sp;
    sp = &box2;
    ref.ptr = req.bearer_token;
    log_entry("ref-snap-box1-safe", box1.safe);
    log_entry("ref-snap-box2-ptr-clean", box2.ptr);

    NestedRefOuter o1{};
    NestedRefOuter o2{};
    NestedRefOuter* osp = &o1;
    FieldBox& iref = osp->inner;
    osp = &o2;
    iref.ptr = req.bearer_token;
    log_entry("ref-snap-o1-safe", o1.inner.safe);
    log_entry("ref-snap-o2-clean", o2.inner.ptr);

    FieldBox sbox1{req.public_path, req.public_path};
    FieldBox sbox2{req.public_path, req.public_path};
    FieldBox* sbp = &sbox1;
    auto& [sb_ptr, sb_safe] = *sbp;
    sbp = &sbox2;
    sb_ptr = req.bearer_token;
    log_entry("ref-snap-sb-safe", sb_safe);
    log_entry("ref-snap-sbox2-clean", sbox2.ptr);

    const char* t1 = req.public_path;
    const char* t2 = req.public_path;
    const char** p1 = &t1;
    const char** p2 = &t2;
    const char*** pp = &p1;
    const char**& rp = *pp;
    pp = &p2;
    *rp = req.bearer_token;
    log_entry("ref-snap-ptr-ref-t2-clean", t2);
}

void bad_ref_snapshot_after_rebind(const RequestSecrets& req, const char** unknown_p, bool cond) {
    // Exact Codex case: reference snapshot stays bound to `a` after `p = &b`.
    const char* a = req.public_path;
    const char* b = req.public_path;
    auto** p = &a;
    const char*& r = *p;
    p = &b;
    r = req.bearer_token;
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("ref-snap-codex-a", a);

    // Reading snapshotted ref after `a` becomes sensitive and `p` rebinds.
    const char* ra = req.public_path;
    const char* rb = req.public_path;
    auto** rp0 = &ra;
    const char*& rr = *rp0;
    rp0 = &rb;
    ra = req.bearer_token;
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("ref-snap-read-ra", rr);

    // Struct ref snapshot survives pointer rebind.
    FieldBox box1{req.public_path, req.public_path};
    FieldBox box2{req.public_path, req.public_path};
    FieldBox* sp = &box1;
    FieldBox& ref = *sp;
    sp = &box2;
    ref.ptr = req.bearer_token;
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("ref-snap-box1-ptr", box1.ptr);

    // Nested member ref snapshot survives pointer rebind.
    NestedRefOuter o1{};
    NestedRefOuter o2{};
    NestedRefOuter* osp = &o1;
    FieldBox& iref = osp->inner;
    osp = &o2;
    iref.ptr = req.bearer_token;
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("ref-snap-o1-ptr", o1.inner.ptr);

    // Structured binding snapshot survives pointer rebind.
    FieldBox sbox1{req.public_path, req.public_path};
    FieldBox sbox2{req.public_path, req.public_path};
    FieldBox* sbp = &sbox1;
    auto& [sb_ptr, sb_safe] = *sbp;
    sbp = &sbox2;
    sb_ptr = req.bearer_token;
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("ref-snap-sb-sbox1-ptr", sbox1.ptr);

    // Pointer-ref snapshot survives pointer rebind.
    const char* t1 = req.public_path;
    const char* t2 = req.public_path;
    const char** p1 = &t1;
    const char** p2 = &t2;
    const char*** pp = &p1;
    const char**& rp = *pp;
    pp = &p2;
    *rp = req.bearer_token;
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("ref-snap-ptr-ref-t1", t1);

    // Log-sink variable written through snapshotted ref after pointer rebind.
    SAFECPP_LOG_SINK const char* sink = req.public_path;
    const char* other = req.public_path;
    const char** sp2 = &sink;
    const char*& sr = *sp2;
    sp2 = &other;
    // expected-warning@+1 {{[sensitive] unredacted sensitive value assigned to log sink field}}
    sr = req.bearer_token;

    // Partial conditional ref snapshot keeps `ref_unknown` fallback on `ru`.
    const char* ua = req.public_path;
    const char** ubase = cond ? &ua : unknown_p;
    const char*& ru = *ubase;
    ubase = &b;
    ru = req.bearer_token;
    ua = req.public_path;
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("ref-snap-partial-unknown", ru);

    // Lambda capturing snapshotted ref after pointer rebind.
    const char* la = req.public_path;
    const char* lb = req.public_path;
    auto** lp = &la;
    const char*& lr = *lp;
    lp = &lb;
    auto log_lr = [&lr]() {
        // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
        log_entry("ref-snap-lambda-lr", lr);
    };
    la = req.bearer_token;
    log_lr();

    // Chained reference aliases over snapshotted references must preserve the snapshot.
    const char* ca = req.public_path;
    const char* cb = req.public_path;
    auto** cp = &ca;
    const char*& cr1 = *cp;
    const char*& cr2 = cr1;
    cp = &cb;
    cr2 = req.bearer_token;
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("ref-snap-chain-write-ca", ca);
    log_entry("ref-snap-chain-write-cb-clean", cb);

    const char* cra = req.public_path;
    const char* crb = req.public_path;
    auto** crp = &cra;
    const char*& crr1 = *crp;
    const char*& crr2 = crr1;
    crp = &crb;
    cra = req.bearer_token;
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("ref-snap-chain-read-crr2", crr2);

    FieldBox cbox1{req.public_path, req.public_path};
    FieldBox cbox2{req.public_path, req.public_path};
    FieldBox* csp = &cbox1;
    FieldBox& cref1 = *csp;
    FieldBox& cref2 = cref1;
    csp = &cbox2;
    cref2.ptr = req.bearer_token;
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("ref-snap-chain-box1-ptr", cbox1.ptr);
    log_entry("ref-snap-chain-box1-safe", cbox1.safe);
    log_entry("ref-snap-chain-box2-ptr", cbox2.ptr);

    const char* ct1 = req.public_path;
    const char* ct2 = req.public_path;
    const char** cp1 = &ct1;
    const char** cp2 = &ct2;
    const char*** cpp = &cp1;
    const char**& crp1 = *cpp;
    const char**& crp2 = crp1;
    cpp = &cp2;
    *crp2 = req.bearer_token;
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("ref-snap-chain-ptr-ref-ct1", ct1);
    log_entry("ref-snap-chain-ptr-ref-ct2", ct2);

    SAFECPP_LOG_SINK const char* csink = req.public_path;
    const char* cother = req.public_path;
    const char** csp2 = &csink;
    const char*& csr1 = *csp2;
    const char*& csr2 = csr1;
    csp2 = &cother;
    // expected-warning@+1 {{[sensitive] unredacted sensitive value assigned to log sink field}}
    csr2 = req.bearer_token;
}

struct MiniString {
    MiniString& append(const char*);
    MiniString& assign(const char*);
    void push_back(char);
    void swap(MiniString&);
    size_t copy(char*, size_t, size_t = 0) const;
    const char* c_str() const;
};

struct MiniStringBox {
    MiniString text;
    const char* safe;
};

void good_mutating_string_methods(const RequestSecrets& req) {
    MiniString text;
    text.append(req.public_path);
    log_entry("str-append-clean", text.c_str());

    MiniString redacted;
    redacted.append(redact_raw(req.bearer_token));
    log_entry("str-append-redacted", redacted.c_str());

    MiniStringBox box{{}, req.public_path};
    box.text.append(req.bearer_token);
    log_entry("str-box-sibling-clean", box.safe);

    MiniString s1;
    MiniString s2;
    MiniString* sp = &s1;
    MiniString& r = *sp;
    sp = &s2;
    r.append(req.bearer_token);
    log_entry("str-ref-snap-s2-clean", s2.c_str());
}

void bad_mutating_string_methods(const RequestSecrets& req) {
    MiniString text;
    text.append(req.bearer_token);
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("str-append-bad", text.c_str());

    MiniString pushed;
    pushed.push_back(req.bearer_token[0]);
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("str-push-back-bad", pushed.c_str());

    MiniString assigned;
    assigned.assign(req.bearer_token);
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("str-assign-bad", assigned.c_str());

    MiniString chained;
    chained.append(req.public_path).append(req.bearer_token);
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("str-chained-bad", chained.c_str());

    MiniString target;
    MiniString* tp = &target;
    tp->append(req.bearer_token);
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("str-arrow-bad", target.c_str());

    MiniString target2;
    MiniString* tp2 = &target2;
    tp2->append(req.public_path).append(req.bearer_token);
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("str-arrow-chained-bad", target2.c_str());

    MiniString s1;
    MiniString s2;
    MiniString* sp = &s1;
    MiniString& r = *sp;
    sp = &s2;
    r.append(req.bearer_token);
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("str-ref-snap-s1-bad", s1.c_str());

    MiniStringBox box{{}, req.public_path};
    box.text.append(req.bearer_token);
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("str-box-text-bad", box.text.c_str());

    SAFECPP_LOG_SINK MiniString sink_text;
    // expected-warning@+1 {{[sensitive] unredacted sensitive value assigned to log sink field}}
    sink_text.append(req.bearer_token);

    MiniString eh_text;
    try {
        eh_text.append(req.bearer_token);
    } catch (...) {
        // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
        log_entry("str-eh-append-bad", eh_text.c_str());
    }
}

struct AggPtrHolder {
    char* p;
};

struct PairPtrHolder {
    char* p;
    char* q;
};

struct OuterPtrHolder {
    AggPtrHolder inner;
    char* safe;
};

void good_agg_pointer_field_aliases(const RequestSecrets& req) {
    char clean_buf[2]{};
    AggPtrHolder clean_h{clean_buf};
    clean_buf[0] = req.public_path[0];
    log_entry("agg-ptr-clean", clean_h.p);

    char buf[2]{};
    AggPtrHolder h{buf};
    h = AggPtrHolder{clean_buf};
    buf[0] = req.bearer_token[0];
    log_entry("agg-ptr-overwritten-clean", h.p);

    char buf2[2]{};
    PairPtrHolder ph{buf2, clean_buf};
    buf2[0] = req.bearer_token[0];
    log_entry("agg-ptr-sibling-clean", ph.q);

    char buf3[2]{};
    OuterPtrHolder o{AggPtrHolder{buf3}, clean_buf};
    buf3[0] = req.bearer_token[0];
    log_entry("agg-ptr-nested-safe-clean", o.safe);

    // Self-referential aggregate swap reads pre-assignment targets.
    char dirty_buf[2]{};
    PairPtrHolder swapped{dirty_buf, clean_buf};
    swapped = PairPtrHolder{swapped.q, swapped.p};
    dirty_buf[0] = req.bearer_token[0];
    log_entry("agg-ptr-swap-clean", swapped.p);

    // Clean sibling field read via pointer into array of aggregates.
    char arr_dirty[2]{};
    PairPtrHolder pair_arr[2]{PairPtrHolder{arr_dirty, clean_buf}};
    PairPtrHolder* pap = pair_arr;
    arr_dirty[0] = req.bearer_token[0];
    log_entry("agg-ptr-arr-sibling-clean", pap->q);
}

void bad_agg_pointer_field_aliases(const RequestSecrets& req, bool cond) {
    // Exact Codex case: brace aggregate init preserves pointer-field alias.
    char buf[2]{};
    AggPtrHolder h{buf};
    buf[0] = req.bearer_token[0];
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("agg-ptr-codex", h.p);

    // Paren aggregate init.
    char pbuf[2]{};
    AggPtrHolder hp(pbuf);
    pbuf[0] = req.bearer_token[0];
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("agg-ptr-paren", hp.p);

    // Aggregate copy init (`=` and direct-init).
    char cbuf[2]{};
    AggPtrHolder ch{cbuf};
    AggPtrHolder ch2 = ch;
    AggPtrHolder ch3(ch);
    cbuf[0] = req.bearer_token[0];
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("agg-ptr-copy-eq", ch2.p);
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("agg-ptr-copy-direct", ch3.p);

    // Aggregate copy assign.
    char abuf[2]{};
    AggPtrHolder ah{abuf};
    AggPtrHolder ah2{nullptr};
    ah2 = ah;
    abuf[0] = req.bearer_token[0];
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("agg-ptr-copy-assign", ah2.p);

    // Aggregate reassignment and list assignment.
    char rbuf[2]{};
    AggPtrHolder rh{nullptr};
    rh = AggPtrHolder{rbuf};
    rbuf[0] = req.bearer_token[0];
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("agg-ptr-reassign", rh.p);

    char lbuf[2]{};
    AggPtrHolder lh{nullptr};
    lh = {lbuf};
    lbuf[0] = req.bearer_token[0];
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("agg-ptr-list-assign", lh.p);

    // Nested aggregate init and copy.
    char nbuf[2]{};
    char clean_buf[2]{};
    OuterPtrHolder o{AggPtrHolder{nbuf}, clean_buf};
    AggPtrHolder nh{nbuf};
    OuterPtrHolder o2{nh, clean_buf};
    nbuf[0] = req.bearer_token[0];
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("agg-ptr-nested-lit", o.inner.p);
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("agg-ptr-nested-copy", o2.inner.p);

    // Write through aggregate-initialized pointer field.
    char wbuf[2]{};
    AggPtrHolder wh{wbuf};
    *wh.p = req.bearer_token[0];
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("agg-ptr-indirect-write", wbuf);

    // Structured binding copy from aggregate with pointer field.
    char sbuf[2]{};
    AggPtrHolder sh{sbuf};
    auto [sp] = sh;
    sbuf[0] = req.bearer_token[0];
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("agg-ptr-sb-copy", sp);

    // Conditional aggregate copy and conditional aggregate literal.
    char cond_buf[2]{};
    AggPtrHolder h_t{cond_buf};
    AggPtrHolder h_c{clean_buf};
    AggPtrHolder hc = cond ? h_t : h_c;
    cond_buf[0] = req.bearer_token[0];
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("agg-ptr-cond-copy", hc.p);

    char cond_lit_buf[2]{};
    AggPtrHolder hcl = cond ? AggPtrHolder{cond_lit_buf} : h_c;
    cond_lit_buf[0] = req.bearer_token[0];
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("agg-ptr-cond-lit", hcl.p);

    // Array of aggregates with implicit value-initialized trailing element.
    char arr_buf[2]{};
    AggPtrHolder arr[2]{AggPtrHolder{arr_buf}};
    AggPtrHolder* ap = arr;
    arr_buf[0] = req.bearer_token[0];
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("agg-ptr-arr", arr[0].p);
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("agg-ptr-arr-arrow", ap->p);
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("agg-ptr-arr-deref-dot", (*ap).p);

    char arr_wbuf[2]{};
    AggPtrHolder warr[2]{AggPtrHolder{arr_wbuf}};
    AggPtrHolder* wap = warr;
    *wap->p = req.bearer_token[0];
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("agg-ptr-arr-arrow-write", arr_wbuf);
}

template <typename T>
struct MiniVec {
    T first{};
    MiniVec() = default;
    MiniVec(std::initializer_list<T> list) {
        if (list.size() > 0) first = *list.begin();
    }
    void assign(std::initializer_list<T> list) {
        if (list.size() > 0) first = *list.begin();
    }
    const T& front() const { return first; }
};

struct IlSinkBox {
    explicit IlSinkBox(const char* v SAFECPP_LOG_SINK) : text(v) {}
    const char* text;
};

struct IlSinkAgg {
    SAFECPP_LOG_SINK const char* text;
};

void good_initializer_list_wrappers(const RequestSecrets& req) {
    std::initializer_list<const char*> clean{req.public_path};
    log_entry("il-clean", *clean.begin());

    MiniVec<const char*> clean_vec{req.public_path};
    log_entry("il-vec-clean", clean_vec.front());

    MiniVec<const char*> clean_multi{req.public_path, req.public_path};
    log_entry("il-vec-multi-clean", clean_multi.front());

    std::initializer_list<IlSinkBox> clean_ctor{IlSinkBox{req.public_path}};
    (void)clean_ctor;

    std::initializer_list<IlSinkAgg> clean_agg{IlSinkAgg{req.public_path}};
    (void)clean_agg;
}

void bad_initializer_list_wrappers(const RequestSecrets& req) {
    std::initializer_list<const char*> values{req.bearer_token};
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("il-direct", *values.begin());

    MiniVec<const char*> vec{req.bearer_token};
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("il-vec", vec.front());

    MiniVec<const char*> vec2{req.public_path, req.bearer_token};
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("il-vec-second", vec2.front());

    std::initializer_list<const char*> assigned{req.public_path};
    assigned = {req.bearer_token};
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("il-assign", *assigned.begin());

    MiniVec<const char*> mut_vec;
    mut_vec.assign({req.bearer_token});
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("il-vec-assign", mut_vec.front());

    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    std::initializer_list<IlSinkBox> bad_ctor{IlSinkBox{req.bearer_token}};
    (void)bad_ctor;

    // expected-warning@+1 {{[sensitive] unredacted sensitive value assigned to log sink field}}
    std::initializer_list<IlSinkAgg> bad_agg{IlSinkAgg{req.bearer_token}};
    (void)bad_agg;
}

struct ByteCopySinkBox {
    SAFECPP_LOG_SINK char buf[8]{};
};

void good_byte_copy_primitives(const RequestSecrets& req) {
    char buf[8]{};
    __builtin_memcpy(buf, req.public_path, 4);
    log_entry("byte-copy-clean", buf);

    __builtin_memset(buf, 0, sizeof(buf));
    log_entry("byte-fill-clean", buf);

    FieldBox fbox{req.public_path, req.public_path};
    __builtin_memcpy(&fbox.ptr, &req.bearer_token, sizeof(fbox.ptr));
    log_entry("byte-copy-sibling-clean", fbox.safe);
}

void bad_byte_copy_primitives(const RequestSecrets& req) {
    // Exact Codex case.
    char buf[8]{};
    __builtin_memcpy(buf, req.bearer_token, sizeof(buf));
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("byte-copy-memcpy", buf);

    char mv_buf[8]{};
    __builtin_memmove(mv_buf, req.bearer_token, sizeof(mv_buf));
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("byte-copy-memmove", mv_buf);

    char st_buf[8]{};
    __builtin_strcpy(st_buf, req.bearer_token);
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("byte-copy-strcpy", st_buf);

    char fill_buf[8]{};
    __builtin_memset(fill_buf, req.bearer_token[0], sizeof(fill_buf));
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("byte-copy-memset", fill_buf);

    char bc_buf[8]{};
    __builtin_bcopy(req.bearer_token, bc_buf, 4);
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("byte-copy-bcopy", bc_buf);

    char abuf[8]{};
    char* alias = abuf;
    __builtin_memcpy(alias, req.bearer_token, 4);
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("byte-copy-alias", abuf);

    FieldBox fbox{req.public_path, req.public_path};
    __builtin_memcpy(&fbox.ptr, &req.bearer_token, sizeof(fbox.ptr));
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("byte-copy-field", fbox.ptr);

    FieldBox abox{req.public_path, req.public_path};
    __builtin_memcpy(__builtin_addressof(abox.ptr), __builtin_addressof(req.bearer_token),
                     sizeof(abox.ptr));
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("byte-copy-addressof", abox.ptr);

    ByteCopySinkBox sink_box{};
    // expected-warning@+1 {{[sensitive] unredacted sensitive value assigned to log sink field}}
    __builtin_memcpy(sink_box.buf, req.bearer_token, 4);
}

struct LambdaThisHolder {
    const char* secret_field = nullptr;
    char* p = nullptr;

    void good_star_this_before_taint(const RequestSecrets& req) {
        auto get = [*this] { return secret_field; };
        secret_field = req.bearer_token;
        log_entry("lambda-star-this-clean", get());
    }

    void bad_this_tainted(const RequestSecrets& req) {
        secret_field = req.bearer_token;
        auto get = [this] { return secret_field; };
        // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
        log_entry("lambda-this-bad", get());
    }

    void bad_this_late_taint(const RequestSecrets& req) {
        auto get = [this] { return secret_field; };
        secret_field = req.bearer_token;
        // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
        log_entry("lambda-this-late-bad", get());
    }

    void bad_star_this_tainted(const RequestSecrets& req) {
        secret_field = req.bearer_token;
        auto get = [*this] { return secret_field; };
        // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
        log_entry("lambda-star-this-bad", get());
    }

    void bad_this_ptr_field_tainted(const RequestSecrets& req) {
        char buf[2]{};
        this->p = buf;
        buf[0] = req.bearer_token[0];
        auto get = [this] { return this->p; };
        // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
        log_entry("lambda-this-ptr-field-bad", get());
    }

    void bad_this_ptr_field_late_taint(const RequestSecrets& req) {
        char buf[2]{};
        this->p = buf;
        auto get = [this] { return this->p; };
        buf[0] = req.bearer_token[0];
        // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
        log_entry("lambda-this-ptr-field-late-bad", get());
    }
};

struct SAFECPP_SENSITIVE SensitiveLambdaThis {
    const char* data = "x";

    void bad_sensitive_this_capture() {
        auto get = [this] { return data; };
        // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
        log_entry("lambda-sensitive-this-bad", get());
    }
};

void good_lambda_closure_values(const RequestSecrets& req) {
    const char* pub = req.public_path;
    auto ok = [pub] { return pub; };
    log_entry("lambda-closure-clean", ok());

    const char* token = req.bearer_token;
    auto get = [token] { return token; };
    log_entry("lambda-closure-redacted", redact_raw(get()));

    // By-ref capture called before referent becomes sensitive stays clean.
    const char* s = req.public_path;
    auto early = [&s] { return s; };
    log_entry("lambda-closure-ref-early-clean", early());
    s = req.bearer_token;
}

void bad_lambda_closure_values(const RequestSecrets& req) {
    // Exact Codex case: by-value capture returned through closure value.
    const char* token = req.bearer_token;
    auto get_val = [token] { return token; };
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("lambda-closure-val", get_val());

    // By-ref capture of already-sensitive variable.
    auto get_ref = [&token] { return token; };
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("lambda-closure-ref", get_ref());

    // Init-capture.
    auto get_init = [x = token] { return x; };
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("lambda-closure-init", get_init());

    // Immediately invoked lambda expression (IIFE).
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("lambda-closure-iife", [token] { return token; }());

    // Copied closure value.
    auto get_copy = get_val;
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("lambda-closure-copy", get_copy());

    // Late taint through by-reference capture (and copied closure).
    const char* s = nullptr;
    auto get_late = [&s] { return s; };
    auto get_late_copy = get_late;
    s = req.bearer_token;
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("lambda-closure-late-ref", get_late());
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("lambda-closure-late-ref-copy", get_late_copy());

    // Captured struct holding a pointer field pointing to a tainted buffer.
    char hbuf[2]{};
    AggPtrHolder h{hbuf};
    hbuf[0] = req.bearer_token[0];
    auto get_holder = [h] { return h.p; };
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("lambda-closure-struct-ptr-field", get_holder());

    // Late-tainted closure invoked through struct member and pointer deref.
    const char* s2 = nullptr;
    auto late_mem = [&s2] { return s2; };
    struct FnHolder {
        decltype(late_mem) fn;
    };
    FnHolder fh{late_mem};
    auto* fp = &late_mem;
    s2 = req.bearer_token;
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("lambda-closure-member-late-ref", fh.fn());
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("lambda-closure-ptr-late-ref", (*fp)());

    // Nested by-ref capture over a late-tainted inner closure.
    const char* s3 = nullptr;
    auto inner = [&s3] { return s3; };
    auto outer = [&inner] { return inner(); };
    s3 = req.bearer_token;
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("lambda-closure-nested-late-ref", outer());
}

void good_swap_and_exchange(const RequestSecrets& req) {
    MiniString a;
    MiniString b;
    a.append(req.public_path);
    a.swap(b);
    std::swap(a, b);
    log_entry("swap-clean", b.c_str());

    MiniString secret;
    secret.append(req.bearer_token);
    MiniString text;
    secret.swap(text);
    log_entry("swap-redacted", redact_raw(text.c_str()));

    MiniString clean_str;
    clean_str.append(req.public_path);
    char clean_buf[16]{};
    clean_str.copy(clean_buf, 4);
    log_entry("clean-copy", clean_buf);
}

struct SwapPtrHolder {
    char* p;
    void swap(SwapPtrHolder& other);
    void bad_this_arrow_swap(SwapPtrHolder& other, const RequestSecrets& req) {
        char dirty_buf[2]{};
        this->p = dirty_buf;
        this->swap(other);
        dirty_buf[0] = req.bearer_token[0];
        // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
        log_entry("swap-this-arrow-alias", other.p);
    }
};

void bad_swap_and_exchange(const RequestSecrets& req) {
    // Exact Codex case: receiver taint flows into swap argument.
    MiniString secret;
    secret.append(req.bearer_token);
    MiniString text;
    secret.swap(text);
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("swap-member", text.c_str());

    // Reverse direction.
    MiniString rev_text;
    rev_text.swap(secret);
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("swap-member-rev", rev_text.c_str());

    // Pointer receiver and dereferenced argument.
    MiniString ptr_dst;
    MiniString* sp = &secret;
    sp->swap(ptr_dst);
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("swap-arrow-recv", ptr_dst.c_str());

    MiniString deref_dst;
    MiniString* tp = &deref_dst;
    secret.swap(*tp);
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("swap-deref-arg", deref_dst.c_str());

    // Free std::swap in both directions and with pointers/pointer aliases.
    MiniString s_dst1;
    std::swap(secret, s_dst1);
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("std-swap-1", s_dst1.c_str());

    MiniString s_dst2;
    std::swap(s_dst2, secret);
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("std-swap-2", s_dst2.c_str());

    const char* p1 = req.bearer_token;
    const char* p2 = req.public_path;
    std::swap(p1, p2);
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("std-swap-ptr", p2);

    char abuf[2]{};
    char clean_buf[2]{};
    char* ap1 = abuf;
    char* ap2 = clean_buf;
    std::swap(ap1, ap2);
    abuf[0] = req.bearer_token[0];
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("std-swap-ptr-alias", ap2);

    // std::swap of aggregates preserving pointer-field aliases.
    char hbuf[2]{};
    AggPtrHolder ha{hbuf};
    AggPtrHolder hb{clean_buf};
    std::swap(ha, hb);
    hbuf[0] = req.bearer_token[0];
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("std-swap-agg-ptr-alias", hb.p);

    // std::exchange into destination and returned old value.
    MiniString ex_dst;
    std::exchange(ex_dst, secret);
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("std-exchange-dst", ex_dst.c_str());

    MiniString clean_str;
    auto old = std::exchange(secret, clean_str);
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("std-exchange-ret", old.c_str());

    // std::iter_swap on raw pointers.
    char ibuf1[2]{};
    ibuf1[0] = req.bearer_token[0];
    char ibuf2[2]{};
    std::iter_swap(ibuf1, ibuf2);
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("std-iter-swap", ibuf2);

    // Member copy() into char buffer.
    char copy_buf[16]{};
    secret.copy(copy_buf, 8);
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("string-copy", copy_buf);

    // Swapping secret into a SAFECPP_LOG_SINK target.
    SAFECPP_LOG_SINK MiniString sink_dst;
    // expected-warning@+1 {{[sensitive] unredacted sensitive value assigned to log sink field}}
    secret.swap(sink_dst);

    // Arrow receiver swap propagates pointer-field aliases.
    char swbuf[2]{};
    SwapPtrHolder sa{swbuf};
    SwapPtrHolder sb{clean_buf};
    SwapPtrHolder* sp_holder = &sa;
    sp_holder->swap(sb);
    swbuf[0] = req.bearer_token[0];
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("swap-arrow-ptr-alias", sb.p);

    // iter_swap propagates pointer and record pointer-field aliases.
    char ibuf_a[2]{};
    char ibuf_b[2]{};
    char* pp1 = ibuf_a;
    char* pp2 = ibuf_b;
    std::iter_swap(&pp1, &pp2);
    ibuf_a[0] = req.bearer_token[0];
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("iter-swap-ptr-alias", pp2);

    char ihbuf[2]{};
    AggPtrHolder iha{ihbuf};
    AggPtrHolder ihb{clean_buf};
    std::iter_swap(&iha, &ihb);
    ihbuf[0] = req.bearer_token[0];
    // expected-warning@+1 {{[sensitive] unredacted sensitive value passed to log sink}}
    log_entry("iter-swap-agg-ptr-alias", ihb.p);
}

}  // namespace sensitive_cases
