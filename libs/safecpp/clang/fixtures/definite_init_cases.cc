#include <typeinfo>
#include <new>

namespace definite_init {
using TypeInfo = std::type_info;
struct Pair { int a, b = 7; };
struct Frame { Pair head, tail; unsigned mode : 2; };

int branches(bool flag) {
    int x, y;
    if (flag) x = 1;
    else x = 2;
    if (flag) y = 3;
    // expected-warning@+1 {{read before definite initialization of 'y'}}
    return x + y;
}

int early(bool flag) {
    int x;
    if (flag) return 0;
    x = 42;
    return x;
}

int loops(int n) {
    int last;
    for (int i = 0; i < n; ++i) {
        int item;
        if (i == 0) item = i;
        // expected-warning@+1 {{read before definite initialization of 'item'}}
        last = item;
    }
    // expected-warning@+1 {{read before definite initialization of 'last'}}
    return last;
}

int always_runs() {
    int value;
    do { value = 1; } while (false);
    return value;
}

void ops(bool flag) {
    // expected-warning@+1 {{read before definite initialization of 'self'}}
    int self = self;
    int count;
    // expected-warning@+1 {{read before definite initialization of 'count'}}
    ++count;
    int total;
    // expected-warning@+1 {{read before definite initialization of 'total'}}
    total += count;
    int* pointer;
    // expected-warning@+1 {{read before definite initialization of 'pointer'}}
    if (pointer) return;
    int unused;
    (void)sizeof(unused);
    static int persistent;
    int zero{};
    int ok = persistent + zero;
    if (false) ok = unused;
    int maybe;
    flag && (maybe = 2);
    // expected-warning@+1 {{read before definite initialization of 'maybe'}}
    ok += maybe;
}

int nested(bool flag) {
    Frame one, two;
    one.head.a = 1;
    if (flag) one.tail.a = 2;
    int ok = one.head.a + one.tail.b;
    // expected-warning@+1 {{read before definite initialization of 'one.tail.a'}}
    ok += one.tail.a;
    // expected-warning@+1 {{read before definite initialization of 'two.head.a'}}
    ok += two.head.a;
    // expected-warning@+1 {{read before definite initialization of 'one.mode'}}
    return ok + one.mode;
}

int stable_pointer() {
    Pair s;
    auto* ptr = &s;
    // expected-warning@+1 {{read before definite initialization of 's.a'}}
    int before = ptr->a;
    ptr->a = 2;
    return s.a + before;
}

int rebound_pointer() {
    Pair one, two;
    auto* ptr = &one;
    ptr = &two;
    ptr->a = 2;
    // expected-warning@+1 {{read before definite initialization of 'one.a'}}
    return one.a;
}

int value_init() {
    Frame f{};
    Pair a{.b = 2};
    Pair b;
    b = a;
    return f.head.a + f.tail.b + b.a;
}

int copy() {
    Pair src;
    // expected-warning@+1 {{read before definite initialization of 'src.a'}}
    Pair dst = src;
    return dst.b;
}

int aliases() {
    Pair s;
    auto& r = s;
    auto* const p = &s;
    // expected-warning@+1 {{read before definite initialization of 's.a'}}
    int x = p->a;
    r.a = 9;
    return x + p->a;
}

struct Packet {
    int id;
    int count = 0;
    int size;
    // expected-warning@+1 {{constructor may leave field 'this.size' uninitialized}}
    Packet(bool valid) : id(1) {
        if (!valid) return;
        size = 4;
    }
    Packet(int n) : id(n), size(id + count) {}
    Packet() : Packet(1) {}
    Packet(double n) {
        if (n < 0) throw 7;
        id = 0;
        size = 1;
    }
};

struct Order {
    int first, later;
    // expected-warning@+1 {{read before definite initialization of 'this.later'}}
    Order() : first(later), later(1) {}
};

struct Nested {
    Pair data;
    // expected-warning@+1 {{constructor may leave field 'this.data.a' uninitialized}}
    Nested() {}
    Nested(int n) { data.a = n; }
};

template <typename T>
T choose(bool ok) {
    T result;
    if (ok) result = T{};
    // expected-warning@+1 {{read before definite initialization of 'result'}}
    return result;
}

int instantiate() {
    auto f = []() {
        double x;
        // expected-warning@+1 {{read before definite initialization of 'x'}}
        return x;
    };
    return choose<int>(false) + int(f());
}

struct Defaults {
    int a;
    // expected-warning@+1 {{read before definite initialization of 'this.a'}}
    int b = a;
};
int default_expression() {
    Defaults data;
    return data.b;
}

struct Value {
    int x;
    Value() = default;
};
int zero_init() {
    Value zero{};
    Value other;
    // expected-warning@+1 {{read before definite initialization of 'other.x'}}
    return zero.x + other.x;
}

void fill_if(bool ok, int* dst) {
    if (ok) *dst = 1;
}

int outputs(int x) {
    Pair data;
    if (__builtin_add_overflow(x, 1, &data.a)) return data.a;
    int other;
    fill_if(false, &other);
    // expected-warning@+1 {{read before definite initialization of 'other'}}
    return data.a + other;
}

int select(int n) {
    int code;
    switch (n) {
    case 0: return 1;
    case 1: code = 2; break;
    default: code = 3; break;
    }
    return code;
}

Pair by_value() {
    Pair result;
    // expected-warning@+1 {{read before definite initialization of 'result.a'}}
    return result;
}

int conditional(bool flag) {
    int x, y = 1;
    // expected-warning@+1 {{read before definite initialization of 'x'}}
    int result = flag ? x : y;
    // expected-warning@+1 {{read before definite initialization of 'x'}}
    result += (y, x);
    int z;
    result += flag ? (z = 1, z) : y;
    return true ? result : x;
}

int capture() {
    int value;
    // expected-warning@+1 {{read before definite initialization of 'value'}}
    auto read = [value] { return value; };
    return read();
}

void may_throw();
void does_not_throw() noexcept {}

struct CursorSource {
    int* data() const noexcept;
    int size() const noexcept;
};

struct CompleteCursor {
    int* data;
    int size;
    explicit CompleteCursor(CursorSource src) : data(src.data()), size(src.size()) {}
};

struct PartialCursor {
    int* data;
    int size;
    // expected-warning@+1 {{constructor may leave field 'this.size' uninitialized}}
    explicit PartialCursor(CursorSource src) : data(src.data()) {}
};

int caught_exception_leaves_value_uninitialized() {
    int value;
    try {
        may_throw();
        value = 1;
    } catch (...) {
    }
    // expected-warning@+1 {{read before definite initialization of 'value'}}
    return value;
}

int caught_exception_initializes_only_handler_path() {
    int value;
    try {
        may_throw();
    } catch (...) {
        value = 1;
    }
    // expected-warning@+1 {{read before definite initialization of 'value'}}
    return value;
}

int nonthrowing_call_preserves_initialization() {
    int value;
    try {
        does_not_throw();
        value = 1;
    } catch (...) {
    }
    return value;
}

struct ConstructorEscapesOnCall {
    int value;
    ConstructorEscapesOnCall() {
        may_throw();
        value = 1;
    }
};
int constructor_escaping_exception_is_not_a_exit_path() {
    ConstructorEscapesOnCall value;
    return value.value;
}

struct ConstructorCatchesException {
    int value;
    ConstructorCatchesException() {
        try {
            may_throw();
            value = 1;
        } catch (...) {
            value = 2;
        }
    }
};
int constructor_catch_path_initializes_value() {
    ConstructorCatchesException value;
    return value.value;
}

struct ConstructorPropagatesException {
    int value;
    ConstructorPropagatesException() { throw 1; }
};
void constructor_propagates_exception() { ConstructorPropagatesException value; }

struct ConstructorCallNoInit {
    int value;
    // expected-warning@+1 {{constructor may leave field 'this.value' uninitialized}}
    ConstructorCallNoInit() { may_throw(); }
};
struct FunctionTryEmptyHandler {
    int value;
    FunctionTryEmptyHandler() try { throw 1; } catch (...) {}
};
struct FunctionTryBranchingHandler {
    int value;
    FunctionTryBranchingHandler(bool flag) try {
        throw 1;
    } catch (...) {
        if (flag) may_throw();
    }
};
struct FunctionTryNormalBody {
    int value;
    // expected-warning@+1 {{constructor may leave field 'this.value' uninitialized}}
    FunctionTryNormalBody(bool flag) try {
        if (flag) value = 1;
    } catch (int) {
    }
};
int function_try_constructor_controls(bool flag) {
    FunctionTryEmptyHandler empty;
    FunctionTryBranchingHandler branching(flag);
    FunctionTryNormalBody normal(flag);
    return empty.value + branching.value + normal.value;
}
struct FunctionTryD {
    ~FunctionTryD() noexcept;
};
struct FunctionTryCleanup {
    int x;
    FunctionTryCleanup(bool b) try {
        throw 1;
    } catch (...) {
        FunctionTryD d;
        if (b) throw 1;
    }
};
struct FunctionTryNested {
    int x;
    FunctionTryNested(bool b) try {
        throw 1;
    } catch (...) {
        try {
            throw 1;
        } catch (...) {
        }
    }
};

struct ConditionalConstructorWrite {
    int value;
    ConditionalConstructorWrite() { (true ? value : value) = 1; }
};
struct DynamicSameConstructorWrite {
    int value;
    DynamicSameConstructorWrite(bool flag) { (flag ? value : value) = 1; }
};
struct DynamicDistinctConstructorWrite {
    int first;
    int second;
    // expected-warning@+2 {{constructor may leave field 'this.first' uninitialized}}
    // expected-warning@+1 {{constructor may leave field 'this.second' uninitialized}}
    DynamicDistinctConstructorWrite(bool flag) { (flag ? first : second) = 1; }
};
int conditional_constructor_writes(bool flag) {
    ConditionalConstructorWrite a;
    DynamicSameConstructorWrite b(flag);
    DynamicDistinctConstructorWrite c(flag);
    return a.value + b.value + c.first + c.second;
}

struct AggregateMemberConstructorInit {
    int prior = 1;
    Pair value;
    AggregateMemberConstructorInit() : value{1, value.a} {}
};
struct AggregateMemberConstructorForward {
    Pair value;
    // expected-warning@+1 {{read before definite initialization of 'this.value.b'}}
    AggregateMemberConstructorForward() : value{value.b, 1} {}
};
struct AggregateMemberConstructorParenInit {
    int prior = 1;
    Pair value;
    AggregateMemberConstructorParenInit() : value(1, value.a) {}
};
int aggregate_member_constructor_initializers() {
    AggregateMemberConstructorInit valid;
    AggregateMemberConstructorParenInit paren;
    AggregateMemberConstructorForward forward;
    return valid.value.b + paren.value.b + forward.value.b;
}

int conditional_defaulted_assignment() {
    Pair source{1, 2};
    Pair destination;
    (true ? destination : destination) = source;
    return destination.a;
}

int conditional_noop_reference_cast_read(bool flag) {
    int first;
    int second;
    // expected-warning@+2 {{read before definite initialization of 'first'}}
    // expected-warning@+1 {{read before definite initialization of 'second'}}
    return (static_cast<int&>((flag ? first : second)));
}
struct NestedConstructorInner {
    int x;
};
struct NestedConstructorOuter {
    int a;
    NestedConstructorInner inner;
};
struct NestedConstructorAggregate {
    NestedConstructorOuter p;
    NestedConstructorAggregate() : p{1, {p.a}} {}
};
struct NestedConstructorUnrelatedRead {
    int sibling;
    NestedConstructorOuter p;
    // expected-warning@+1 {{read before definite initialization of 'this.sibling'}}
    NestedConstructorUnrelatedRead() : p{1, {sibling}} { sibling = 1; }
};
struct NestedConstructorLaterRead {
    NestedConstructorOuter p;
    int later;
    // expected-warning@+1 {{read before definite initialization of 'this.later'}}
    NestedConstructorLaterRead() : p{1, {later}} { later = 1; }
};
int nested_constructor_aggregate_prefixes() {
    NestedConstructorAggregate valid;
    NestedConstructorUnrelatedRead invalid;
    NestedConstructorLaterRead later;
    return valid.p.inner.x + invalid.p.inner.x + later.p.inner.x;
}
int conditional_member_projection(bool flag) {
    Pair first, second;
    // expected-warning@+2 {{read before definite initialization of 'first.a'}}
    // expected-warning@+1 {{read before definite initialization of 'second.a'}}
    int read = (flag ? first : second).a;
    (flag ? first : first).a = 1;
    return read + first.a;
}
int conditional_member_projection_predecessors(bool flag) {
    Pair first, second;
    return (flag ? (first.a = 1, first) : (second.a = 1, second)).a;
}
int conditional_member_projection_wrappers(bool flag) {
    Pair first;
    ((0, flag ? first : first)).a = 1;
    (static_cast<Pair&>(flag ? first : first)).a = 1;
    return first.a;
}
struct NestedProjectionPair {
    Pair inner;
};
int conditional_nested_member_projection(bool flag) {
    NestedProjectionPair first, second;
    // expected-warning@+2 {{read before definite initialization of 'first.inner.a'}}
    // expected-warning@+1 {{read before definite initialization of 'second.inner.a'}}
    return (flag ? first : second).inner.a;
}
bool aggregate_default_member_condition();
struct DefaultMemberProjectedAssignment {
    Pair source{};
    int first = ((true ? a : a).inner = source, a.inner.a);
    NestedProjectionPair a;
    NestedProjectionPair b;
};
int default_member_projected_assignment() {
    DefaultMemberProjectedAssignment value{};
    return value.first;
}
struct DefaultMemberDistinctProjectedAssignment {
    Pair source{};
    // expected-warning@+1 {{read before definite initialization of 'value.a.inner.a'}}
    int first = ((aggregate_default_member_condition() ? a : b).inner = source, a.inner.a);
    NestedProjectionPair a;
    NestedProjectionPair b;
};
int default_member_distinct_projected_assignment() {
    DefaultMemberDistinctProjectedAssignment value{};
    return value.first;
}
struct DefaultMemberScalarProjectedAssignment {
    int source = 1;
    int first = ((true ? a : a).inner.a = source, a.inner.a);
    NestedProjectionPair a;
};
int default_member_scalar_projected_assignment() {
    DefaultMemberScalarProjectedAssignment value{};
    return value.first;
}
struct DefaultMemberScalarDistinctAssignment {
    int source = 1;
    // expected-warning@+1 {{read before definite initialization of 'value.a.inner.a'}}
    int first = ((aggregate_default_member_condition() ? a : b).inner.a = source, a.inner.a);
    NestedProjectionPair a;
    NestedProjectionPair b;
};
int default_member_scalar_distinct_assignment() {
    DefaultMemberScalarDistinctAssignment value{};
    return value.first;
}
struct CleanupAggregateTemporary {
    ~CleanupAggregateTemporary() {}
};
struct CleanupAggregateLocal {
    int a;
    int b;
};
int cleanup_aggregate_local() {
    CleanupAggregateLocal value{(CleanupAggregateTemporary{}, 1), value.a};
    return value.b;
}
int cleanup_aggregate_local_forward() {
    // expected-warning@+1 {{read before definite initialization of 'value.b'}}
    CleanupAggregateLocal value{(CleanupAggregateTemporary{}, value.b), 1};
    return value.b;
}
struct CleanupAggregateConstructor {
    int a;
    int b;
    CleanupAggregateConstructor() : a((CleanupAggregateTemporary{}, 1)), b(a) {}
};
int cleanup_aggregate_constructor() {
    CleanupAggregateConstructor value;
    return value.b;
}
struct CleanupAggregateMemberConstructor {
    CleanupAggregateLocal pair;
    CleanupAggregateMemberConstructor()
        : pair{(CleanupAggregateTemporary{}, 1), pair.a} {}
};
int cleanup_aggregate_member_constructor() {
    CleanupAggregateMemberConstructor value;
    return value.pair.b;
}
struct CleanupAggregateMemberConstructorForward {
    CleanupAggregateLocal pair;
    CleanupAggregateMemberConstructorForward()
        // expected-warning@+1 {{read before definite initialization of 'this.pair.b'}}
        : pair{(CleanupAggregateTemporary{}, pair.b), 1} {}
};
int cleanup_aggregate_member_constructor_forward() {
    CleanupAggregateMemberConstructorForward value;
    return value.pair.b;
}
struct P {
    int a;
    int b;
    int c;
};
unsigned bit_cast_scalar_source() {
    int value;
    // expected-warning@+1 {{read before definite initialization of 'value'}}
    return __builtin_bit_cast(unsigned, value);
}
int bit_cast_aggregate_field_source() {
    P value;
    // expected-warning@+1 {{read before definite initialization of 'value.a'}}
    return __builtin_bit_cast(int, value.a);
}
int bit_cast_conditional_projection_source(bool flag) {
    P first, second;
    // expected-warning@+2 {{read before definite initialization of 'first.a'}}
    // expected-warning@+1 {{read before definite initialization of 'second.a'}}
    return __builtin_bit_cast(int, (flag ? first : second).a);
}
int bit_cast_initialized_projection_source(bool flag) {
    P first{1, 2, 3}, second{4, 5, 6};
    return __builtin_bit_cast(int, (flag ? first : second).a);
}
struct BitCastDefaultMember {
    // expected-warning@+1 {{read before definite initialization of 'value.later'}}
    int first = __builtin_bit_cast(int, later);
    int later;
};
struct BitCastDefaultMemberDiscarded {
    // expected-warning@+1 {{read before definite initialization of 'discarded.later'}}
    int first = (static_cast<void>(__builtin_bit_cast(int, later)), 1);
    int later = 1;
};
struct BitCastDefaultMemberComma {
    // expected-warning@+1 {{read before definite initialization of 'comma.later'}}
    int first = (__builtin_bit_cast(int, later), 1);
    int later = 1;
};
struct BitCastToVoidControl {
    int first = (static_cast<void>(later), 1);
    int later;
};
void bit_cast_default_member_controls() {
    BitCastDefaultMember value{};
    BitCastDefaultMemberDiscarded discarded{};
    BitCastDefaultMemberComma comma{};
    BitCastToVoidControl control{};
}
struct CleanupDmiInner {
    int a;
    int b;
};
struct CleanupDmiToken {
    ~CleanupDmiToken() {}
};
struct CleanupDmiValid {
    CleanupDmiInner inner = CleanupDmiInner{(CleanupDmiToken{}, 1), inner.a};
};
int cleanup_dmi_valid() {
    CleanupDmiValid value{};
    return value.inner.b;
}
bool binary_conditional_flag();
[[noreturn]] int binary_conditional_die();
struct BinaryConditionalTrue {
    int first = (true ?: later);
    int later = 1;
};
struct BinaryConditionalForward {
    // expected-warning@+1 {{read before definite initialization of 'forward.later'}}
    int first = (binary_conditional_flag() ?: later);
    int later = 1;
};
struct BinaryConditionalWrite {
    int first = (binary_conditional_flag() ?: (later = 1));
    int later;
};
struct BinaryConditionalNoreturnConstant {
    int first = ((0 ?: binary_conditional_die()), later);
    int later;
};
struct BinaryConditionalNoreturnDynamic {
    // expected-warning@+1 {{read before definite initialization of 'dynamic.later'}}
    int first = ((binary_conditional_flag() ?: binary_conditional_die()), later);
    int later;
};
void binary_conditional_controls() {
    BinaryConditionalTrue value{};
    BinaryConditionalForward forward{};
    BinaryConditionalWrite written{};
    BinaryConditionalNoreturnConstant constant{};
}
void binary_conditional_noreturn_dynamic_control() {
    BinaryConditionalNoreturnDynamic dynamic{};
}
struct StaticStorageZeroInit {
    int a;
    // expected-warning@+1 {{read before definite initialization of 'this.a'}}
    int b = *(&a);
};
StaticStorageZeroInit namespace_zero_init;
thread_local StaticStorageZeroInit thread_zero_init;
int static_zero_init_control() {
    static StaticStorageZeroInit local_zero_init;
    return namespace_zero_init.b + thread_zero_init.b + local_zero_init.b;
}
int automatic_zero_init_control() {
    StaticStorageZeroInit value;
    return value.b;
}
struct StaticOnlyZeroInit {
    int a;
    int b = *(&a);
};
static StaticOnlyZeroInit static_only_zero_init;
int static_only_zero_init_control() { return static_only_zero_init.b; }
struct NewZeroInitNegative {
    int a;
    // expected-warning@+1 {{read before definite initialization of 'this.a'}}
    int b = *(&a);
};
int new_zero_init_negative() {
    NewZeroInitNegative* value = new NewZeroInitNegative;
    return value->b;
}
struct StaticNewZeroInitNegative {
    int a;
    // expected-warning@+1 {{read before definite initialization of 'this.a'}}
    int b = *(&a);
};
int static_pointer_new_zero_init_negative() {
    static StaticNewZeroInitNegative* value = new StaticNewZeroInitNegative;
    return value->b;
}
struct BoundDmiInner {
    int a;
    int b;
    ~BoundDmiInner() {}
};
struct BoundDmiValid {
    BoundDmiInner inner = BoundDmiInner{1, inner.a};
};
struct BoundDmiForward {
    // expected-warning@+1 {{read before definite initialization of 'forward.inner.a'}}
    BoundDmiInner inner = BoundDmiInner{inner.a, 1};
};
int bound_dmi_controls() {
    BoundDmiValid value{};
    BoundDmiForward forward{};
    return value.inner.b + forward.inner.b;
}
int binary_conditional_source_read(bool flag) {
    P first{1, 2, 3}, second;
    // expected-warning@+1 {{read before definite initialization of 'second.a'}}
    return first.a ?: second.a;
}
int binary_conditional_source_read_initialized(bool flag) {
    P first{1, 2, 3}, second{4, 5, 6};
    return first.a ?: second.a;
}
int binary_conditional_copy_read(bool flag) {
    Pair first{1, 2}, second;
    // expected-warning@+1 {{read before definite initialization of 'second.a'}}
    return first.a ?: second.a;
}
struct BinaryConditionalCopyType {
    int a = 1;
    int b;
    explicit operator bool() const { return true; }
};
int binary_conditional_common_copy() {
    BinaryConditionalCopyType source;
    BinaryConditionalCopyType fallback{};
    // expected-warning@+1 {{read before definite initialization of 'source.b'}}
    BinaryConditionalCopyType result = source ?: fallback;
    return result.b;
}
struct TerminatingAggregateElement {
    int a;
    int b;
};
struct TerminatingAggregateDmi {
    TerminatingAggregateElement inner = {(throw 1, 0), inner.b};
};
void terminating_aggregate_element_control() {
    try {
        TerminatingAggregateDmi value{};
    } catch (...) {
    }
}
struct NestedTerminatingInner {
    int a;
    int b;
};
struct NestedTerminatingOuter {
    NestedTerminatingInner i;
    int c;
};
struct NestedTerminatingAggregate {
    NestedTerminatingOuter outer = {{(throw 1, 0), outer.i.b}, outer.c};
};
void nested_terminating_aggregate_control() {
    try {
        NestedTerminatingAggregate value{};
    } catch (...) {
    }
}
bool nested_terminating_flag();
struct NestedDynamicTerminatingAggregate {
    NestedTerminatingOuter outer = {
        // expected-warning@+2 {{read before definite initialization of 'value.outer.i.b'}}
        // expected-warning@+1 {{read before definite initialization of 'value.outer.c'}}
        {nested_terminating_flag() ? (throw 1, 0) : 1, outer.i.b}, outer.c};
};
void nested_dynamic_terminating_aggregate_control() {
    NestedDynamicTerminatingAggregate value{};
}
int conditional_arrow_member_projection(bool flag) {
    P first, second;
    auto* first_ptr = &first;
    auto* second_ptr = &second;
    // expected-warning@+2 {{read before definite initialization of 'first.a'}}
    // expected-warning@+1 {{read before definite initialization of 'second.a'}}
    return flag ? first_ptr->a : second_ptr->a;
}
int conditional_arrow_member_projection_initialized(bool flag) {
    P first{1, 2, 3}, second{4, 5, 6};
    auto* first_ptr = &first;
    auto* second_ptr = &second;
    return flag ? first_ptr->a : second_ptr->a;
}
struct ArrowNestedProjection {
    NestedProjectionPair inner;
};
int conditional_arrow_nested_projection(bool flag) {
    ArrowNestedProjection first, second;
    auto* first_ptr = &first;
    auto* second_ptr = &second;
    // expected-warning@+2 {{read before definite initialization of 'first.inner.inner.a'}}
    // expected-warning@+1 {{read before definite initialization of 'second.inner.inner.a'}}
    return flag ? first_ptr->inner.inner.a : second_ptr->inner.inner.a;
}
int conditional_arrow_defaulted_copy(bool flag) {
    ArrowNestedProjection first, second;
    auto* first_ptr = &first;
    auto* second_ptr = &second;
    // expected-warning@+2 {{read before definite initialization of 'first.inner.inner.a'}}
    // expected-warning@+1 {{read before definite initialization of 'second.inner.inner.a'}}
    Pair result = flag ? first_ptr->inner.inner : second_ptr->inner.inner;
    return result.a;
}
int ordinary_temporary_aggregate_destination() {
    // expected-warning@+1 {{read before definite initialization of 'p.b'}}
    P p{(static_cast<void>(P{1, 2, 3}), p.b), 0, 0};
    return p.b;
}
int ordinary_unrelated_temporary_reads_prior() {
    P p{1, (static_cast<void>(P{p.a, 2, 3}), 0), 0};
    return p.b;
}
int comma_aggregate_destination() {
    P value = (0, P{1, value.a, 0});
    return value.b;
}
struct CommaAggregateMember {
    P value;
    CommaAggregateMember() : value((0, P{1, value.a, 0})) {}
};
int comma_aggregate_member_destination() {
    CommaAggregateMember value;
    return value.value.b;
}
int parenthesized_pointer_alias() {
    P s;
    auto* p = &s;
    (p)->a = 1;
    return s.a;
}
P make_aggregate_for_default();
int conditional_factory_aggregate_destination(bool flag) {
    P p = flag ? make_aggregate_for_default() : P{1, p.a, 0};
    return p.b;
}
struct ChooseDefaultMemberSelected {
    int first = __builtin_choose_expr(1, 1, later + 1);
    int later = 1;
};
struct ChooseDefaultMemberUnselected {
    int first = __builtin_choose_expr(0, later + 1, 1);
    int later = 1;
};
struct ChooseDefaultMemberRead {
    // expected-warning@+1 {{read before definite initialization of 'read.later'}}
    int first = __builtin_choose_expr(1, later + 1, 1);
    int later = 1;
};
struct ChooseDefaultMemberWrite {
    int first = (__builtin_choose_expr(1, later = 1, other = 1), later);
    int later;
    int other;
};
struct ChooseUnselectedWrite {
    // expected-warning@+1 {{read before definite initialization of 'unselected.other'}}
    int first = (__builtin_choose_expr(1, later = 1, other = 1), other);
    int later;
    int other;
};
int choose_default_member_controls() {
    ChooseDefaultMemberSelected selected{};
    ChooseDefaultMemberUnselected value{};
    ChooseDefaultMemberRead read{};
    ChooseDefaultMemberWrite written{};
    ChooseUnselectedWrite unselected{};
    return selected.first + value.first + read.first + written.first + unselected.first;
}
struct ChooseI {
    int a;
    int b;
};
struct ChooseB {
    ChooseI i = __builtin_choose_expr(1, ChooseI{1, i.a}, ChooseI{0, 0});
};
int choose_default_member_exact_selected() {
    ChooseB value{};
    ChooseI local = __builtin_choose_expr(1, ChooseI{1, local.a}, ChooseI{0, 0});
    return value.i.b + local.b;
}
struct ChooseBForwardRead {
    // expected-warning@+1 {{read before definite initialization of 'value.i.a'}}
    ChooseI i = __builtin_choose_expr(1, ChooseI{i.a, 1}, ChooseI{0, 0});
};
int choose_default_member_forward_read() {
    ChooseBForwardRead value{};
    return value.i.b;
}
int choose_source_selected_read() {
    int value;
    // expected-warning@+1 {{read before definite initialization of 'value'}}
    return __builtin_choose_expr(1, value, value);
}
int choose_source_selected_projection() {
    P value;
    // expected-warning@+1 {{read before definite initialization of 'value.a'}}
    return __builtin_choose_expr(1, value, value).a;
}
int choose_source_discarded_projection() {
    P first{}, second;
    second.a = 1;
    return __builtin_choose_expr(0, first, second).a;
}
int choose_source_comma_lhs_read() {
    int value;
    // expected-warning@+1 {{read before definite initialization of 'value'}}
    return (value + 1, 0);
}
struct ChooseDmiInner {
    int a;
    int b;
};
struct ChooseDmiOuter {
    ChooseDmiInner i;
};
struct ChooseDmiNested {
    ChooseDmiOuter outer = {(void(), ChooseDmiInner{1, outer.i.a})};
};
struct ChooseDmiNestedForward {
    // expected-warning@+1 {{read before definite initialization of 'forward.outer.i.a'}}
    ChooseDmiOuter outer = {(void(), ChooseDmiInner{outer.i.a, 1})};
};
int choose_dmi_nested_destination() {
    ChooseDmiNested value{};
    ChooseDmiNestedForward forward{};
    return value.outer.i.b + forward.outer.i.b;
}
struct ChooseDmiNestedCommaLhs {
    // expected-warning@+1 {{read before definite initialization of 'value.later'}}
    ChooseDmiOuter outer = {((void)(later + 1), ChooseDmiInner{1, outer.i.a})};
    int later;
};
bool choose_dmi_nested_flag();
struct ChooseDmiNestedConditional {
    ChooseDmiOuter outer = {
        // expected-warning@+1 {{read before definite initialization of 'conditional.outer.i.b'}}
        choose_dmi_nested_flag() ? ChooseDmiInner{1, outer.i.a} : ChooseDmiInner{outer.i.b, 0}};
};
int choose_dmi_nested_wrappers() {
    ChooseDmiNestedCommaLhs value{};
    ChooseDmiNestedConditional conditional{};
    return value.outer.i.b + conditional.outer.i.b;
}
ChooseDmiInner choose_dmi_make_inner();
struct ChooseDmiFactoryOuter {
    ChooseDmiInner i;
    int c;
};
struct ChooseDmiFactory {
    ChooseDmiFactoryOuter outer = {choose_dmi_make_inner(), outer.i.a};
};
void choose_dmi_factory_destination() {
    ChooseDmiFactory value{};
}
int choose_cfg_selected_destination() {
    int value;
    __builtin_choose_expr(1, value, value) = 1;
    return value;
}
int choose_cfg_discarded_destination() {
    P a, b;
    __builtin_choose_expr(0, a, b).a = 1;
    // expected-warning@+1 {{read before definite initialization of 'a.a'}}
    return a.a + b.a;
}
[[noreturn]] void choose_does_not_return();
struct ChooseNoreturnDefault {
    int first = (choose_does_not_return(), later);
    int later = 1;
};
void choose_noreturn_default_control() { ChooseNoreturnDefault value{}; }
bool choose_dynamic_flag();
[[noreturn]] int choose_does_not_return_value();
[[noreturn]] int choose_does_not_return_arg(int);
struct ChooseNoreturnDynamic {
    int first = (choose_dynamic_flag() ? choose_does_not_return_value() : (later = 1), later);
    int later = 1;
};
struct ChooseNoreturnArgument {
    // expected-warning@+1 {{read before definite initialization of 'argument.later'}}
    int first = choose_does_not_return_arg(later);
    int later = 1;
};
struct ChooseNoreturnSelected {
    int first = (__builtin_choose_expr(1, choose_does_not_return_value(), 0), later);
    int later;
};
struct ChooseNoreturnDiscarded {
    // expected-warning@+1 {{read before definite initialization of 'discarded.later'}}
    int first = (__builtin_choose_expr(0, choose_does_not_return_value(), 0), later);
    int later;
};
void choose_noreturn_dynamic_control() {
    ChooseNoreturnDynamic dynamic{};
    ChooseNoreturnArgument argument{};
    ChooseNoreturnSelected selected{};
}
void choose_noreturn_discarded_control() {
    ChooseNoreturnDiscarded discarded{};
}
int pointer_rebind_not_alias() {
    P s, t;
    auto* p = &s;
    (p) = &t;
    (p)->a = 1;
    // expected-warning@+1 {{read before definite initialization of 's.a'}}
    return s.a;
}
int unrelated_temporary_cast_forward() {
    // expected-warning@+1 {{read before definite initialization of 'value.b'}}
    P value = ((void)P{1, 2, 3}, P{value.b, 0, 0});
    return value.a;
}
int ordinary_nested_ordered_aggregate_destination() {
    P p{1, p.a, p.b};
    return p.c;
}
int ordinary_nested_forward_aggregate_destination() {
    // expected-warning@+1 {{read before definite initialization of 'p.b'}}
    P p{p.b, 1, 0};
    return p.c;
}
struct ConstructorTemporaryAggregateDestination {
    int a;
    int b;
    int c;
    ConstructorTemporaryAggregateDestination()
        // expected-warning@+1 {{read before definite initialization of 'this.b'}}
        : a((static_cast<void>(P{1, 2, 3}), b)), b(0), c(0) {}
};
struct ConstructorForwardAggregateDestination {
    int a;
    int b;
    int c;
    ConstructorForwardAggregateDestination()
        // expected-warning@+1 {{read before definite initialization of 'this.b'}}
        : a(b), b(0), c(0) {}
};
struct C {
    P p;
    C()
        // expected-warning@+1 {{read before definite initialization of 'this.p.b'}}
        : p{(static_cast<void>(P{1, 2, 3}), p.b), 0, 0} {}
};
struct TemporaryAggregateDefaultMember {
    // expected-warning@+1 {{read before definite initialization of 'value.inner.b'}}
    Pair inner = (static_cast<void>(CleanupAggregateTemporary{}), Pair{inner.b, 0});
};
int temporary_aggregate_default_member() {
    TemporaryAggregateDefaultMember value{};
    return value.inner.a;
}
struct ThrowingDefaultMember {
    int first = (throw 1, later);
    int later = 1;
};
int throwing_default_member() {
    try {
        ThrowingDefaultMember value{};
        return value.first;
    } catch (...) {
        return 0;
    }
}
struct ThrowingDefaultMemberOperand {
    // expected-warning@+1 {{read before definite initialization of 'value.later'}}
    int first = (throw later, 0);
    int later = 1;
};
int throwing_default_member_operand() {
    try {
        ThrowingDefaultMemberOperand value{};
        return value.first;
    } catch (...) {
        return 0;
    }
}
void consume_cleanup_pair(Pair);
struct TemporaryPairDefaultMember {
    // expected-warning@+1 {{read before definite initialization of 'value.inner.b'}}
    Pair inner = (static_cast<void>(Pair{1, 2}), Pair{inner.b, 0});
};
int temporary_pair_default_member() {
    TemporaryPairDefaultMember value{};
    return value.inner.a;
}
struct ParenthesizedTemporaryPairDefaultMember {
    Pair inner = (static_cast<void>(Pair{1, 2}), Pair{1, inner.a});
};
int parenthesized_temporary_pair_default_member() {
    ParenthesizedTemporaryPairDefaultMember value{};
    return value.inner.a;
}
struct ArgumentPairDefaultMember {
    // expected-warning@+1 {{read before definite initialization of 'value.later'}}
    int first = (consume_cleanup_pair(Pair{1, 2}), later);
    int later = 1;
};
int argument_pair_default_member() {
    ArgumentPairDefaultMember value{};
    return value.first;
}
struct ConditionalThrowDefaultMember {
    // expected-warning@+1 {{read before definite initialization of 'value.later'}}
    int first = (aggregate_default_member_condition() ? throw 1 : later, later);
    int later = 1;
};
struct ConditionalThrowWriteDefaultMember {
    int first = ((aggregate_default_member_condition() ? throw 1 : (later = 1)), later);
    int later;
};
int conditional_throw_write_default_member() {
    try {
        ConditionalThrowWriteDefaultMember value{};
        return value.first;
    } catch (...) {
        return 0;
    }
}
int conditional_throw_default_member() {
    try {
        ConditionalThrowDefaultMember value{};
        return value.first;
    } catch (...) {
        return 0;
    }
}
struct BothThrowDefaultMember {
    int first = (aggregate_default_member_condition() ? throw 1 : throw 2, later);
    int later = 1;
};
int both_throw_default_member() {
    try {
        BothThrowDefaultMember value{};
        return value.first;
    } catch (...) {
        return 0;
    }
}
struct CastThrowDefaultMember {
    int n = (static_cast<void>(throw 1), later);
    int later = 1;
};
struct AssignmentThrowDefaultMember {
    int n = ((x = (throw 1, 1)), later);
    int x;
    int later = 1;
};
struct ShortCircuitThrowDefaultMember {
    int n = (true && (throw 1, true), later);
    int later = 1;
};
int abrupt_default_member_controls() {
    try {
        CastThrowDefaultMember a{};
        AssignmentThrowDefaultMember b{};
        ShortCircuitThrowDefaultMember d{};
        return a.n + b.n + d.n;
    } catch (...) {
        return 0;
    }
}
struct UnknownAndThrowDefaultMember {
    // expected-warning@+1 {{read before definite initialization of 'a.later'}}
    int n = (aggregate_default_member_condition() && (throw 1, true), later);
    int later;
};
struct UnknownOrThrowDefaultMember {
    // expected-warning@+1 {{read before definite initialization of 'b.later'}}
    int n = (aggregate_default_member_condition() || (throw 1, true), later);
    int later;
};
int unknown_short_circuit_throw_default_members() {
    try {
        UnknownAndThrowDefaultMember a{};
        UnknownOrThrowDefaultMember b{};
        return a.n + b.n;
    } catch (...) {
        return 0;
    }
}
struct OverflowDefaultMember {
    int first = (__builtin_add_overflow(1, 2, &later), later);
    int later;
};
int overflow_default_member_projection() {
    OverflowDefaultMember value{};
    return value.first;
}
struct ThisProjectionDefaultMember {
    // expected-warning@+1 {{read before definite initialization of 'value.later'}}
    int first = (*this).later;
    int later = 1;
};
int this_projection_default_member() {
    ThisProjectionDefaultMember value{};
    return value.first;
}
struct ThisProjectionDefaultMemberInitialized {
    int later = 1;
    int first = (*this).later;
};
int this_projection_default_member_initialized() {
    ThisProjectionDefaultMemberInitialized value{};
    return value.first;
}
struct ThisProjectionCopyDefaultMember {
    // expected-warning@+1 {{read before definite initialization of 'value.later.a'}}
    Pair first = (*this).later;
    Pair later;
};
int this_projection_copy_default_member() {
    ThisProjectionCopyDefaultMember value{};
    return value.first.a;
}
struct ConditionalProjectionDefaultMember {
    // expected-warning@+1 {{read before definite initialization of 'value.a.a'}}
    int first = (true ? a : b).a;
    Pair a;
    Pair b;
};
int conditional_projection_default_member() {
    ConditionalProjectionDefaultMember value{};
    return value.first;
}
struct ConditionalProjectionDefaultMemberInitialized {
    int a = 1;
    int b = 2;
    int first = (true ? a : b);
};
int conditional_projection_default_member_initialized() {
    ConditionalProjectionDefaultMemberInitialized value{};
    return value.first;
}
struct AlignmentDefaultMember {
    // expected-warning@+1 {{'alignof' applied to an expression is a GNU extension}}
    unsigned long first = alignof(later + 1);
    int later = 1;
};
int alignment_default_member() {
    AlignmentDefaultMember value{};
    return value.first;
}
struct PreferredAlignmentDefaultMember {
    unsigned long first = __alignof__(later + 1);
    int later = 1;
};
int preferred_alignment_default_member() {
    PreferredAlignmentDefaultMember value{};
    return value.first;
}
struct AlignmentAssignmentDefaultMember {
    // expected-warning@+1 {{read before definite initialization of 'value.later'}}
    int first = (__alignof__(later = 1), later);
    int later;
};
int alignment_assignment_default_member() {
    AlignmentAssignmentDefaultMember value{};
    return value.first;
}
int forward_overflow(int* output) {
    return __builtin_add_overflow(1, 2, output);
}
struct OverflowForwardDefaultMember {
    int first = (forward_overflow(&later), later);
    int later;
};
int overflow_forward_default_member_projection() {
    OverflowForwardDefaultMember value{};
    return value.first;
}
int conditional_projected_default_copy(bool flag) {
    NestedProjectionPair first, second;
    // expected-warning@+2 {{read before definite initialization of 'first.inner.a'}}
    // expected-warning@+1 {{read before definite initialization of 'second.inner.a'}}
    Pair result = (flag ? first : second).inner;
    return result.a;
}
struct DefaultProjectedCopyInner {
    int x;
};
struct DefaultProjectedCopyOuter {
    DefaultProjectedCopyInner i;
};
struct DefaultProjectedCopyMember {
    // expected-warning@+1 {{read before definite initialization of 'value.a.i.x'}}
    DefaultProjectedCopyInner first = (true ? a : b).i;
    DefaultProjectedCopyOuter a;
    DefaultProjectedCopyOuter b;
};
int default_projected_copy_member() {
    DefaultProjectedCopyMember value{};
    return value.first.x;
}
struct DefaultProjectedCopyMemberInitialized {
    DefaultProjectedCopyOuter a{{1}};
    DefaultProjectedCopyOuter b{{2}};
    DefaultProjectedCopyInner first = (true ? a : b).i;
};
int default_projected_copy_member_initialized() {
    DefaultProjectedCopyMemberInitialized value{};
    return value.first.x;
}
struct DefaultProjectedCopyCastMember {
    // expected-warning@+1 {{read before definite initialization of 'value.a.i.x'}}
    DefaultProjectedCopyInner first = static_cast<DefaultProjectedCopyOuter&>(true ? a : b).i;
    DefaultProjectedCopyOuter a;
    DefaultProjectedCopyOuter b;
};
int default_projected_copy_cast_member() {
    DefaultProjectedCopyCastMember value{};
    return value.first.x;
}
struct DefaultProjectedCopyCastMemberInitialized {
    DefaultProjectedCopyOuter a{{1}};
    DefaultProjectedCopyOuter b{{2}};
    DefaultProjectedCopyInner first = static_cast<DefaultProjectedCopyOuter&>(true ? a : b).i;
};
int default_projected_copy_cast_member_initialized() {
    DefaultProjectedCopyCastMemberInitialized value{};
    return value.first.x;
}
int initialized_projected_default_copy(bool flag) {
    NestedProjectionPair first{{1, 2}}, second{{3, 4}};
    Pair result = (flag ? first : second).inner;
    return result.a;
}
int conditional_projected_default_assignment(bool flag) {
    Pair source{1, 2};
    NestedProjectionPair first, second;
    (flag ? first : first).inner = source;
    return first.inner.a;
}
struct ProjectedCopyOuter {
    Pair i;
};
struct ProjectedCopyPair {
    ProjectedCopyOuter a;
};
int interleaved_projected_default_assignment(bool flag) {
    ProjectedCopyPair first, second;
    Pair source{};
    (static_cast<ProjectedCopyOuter&>((flag ? first : first).a)).i = source;
    return first.a.i.a;
}
int comma_interleaved_projected_default_assignment(bool flag) {
    ProjectedCopyPair first, second;
    Pair source{};
    ((void)0, (flag ? first : first).a).i = source;
    return first.a.i.a;
}
int nested_conditional_projected_default_assignment(bool flag, bool other) {
    ProjectedCopyPair first, second;
    Pair source{};
    (flag ? (other ? first : first).a : first.a).i = source;
    return first.a.i.a;
}
int nested_conditional_projected_default_assignment_distinct(bool flag, bool other) {
    ProjectedCopyPair first, second;
    Pair source{};
    (flag ? (other ? first : second).a : first.a).i = source;
    // expected-warning@+1 {{read before definite initialization of 'first.a.i.a'}}
    return first.a.i.a;
}
int distinct_projected_default_assignment(bool flag) {
    ProjectedCopyPair first, second;
    Pair source{};
    (static_cast<ProjectedCopyOuter&>((flag ? first : second).a)).i = source;
    // expected-warning@+1 {{read before definite initialization of 'first.a.i.a'}}
    return first.a.i.a;
}

struct ConditionalCopySource {
    int value;
};
int default_copy_conditional_sources(bool flag) {
    ConditionalCopySource first, second;
    // expected-warning@+2 {{read before definite initialization of 'first.value'}}
    // expected-warning@+1 {{read before definite initialization of 'second.value'}}
    ConditionalCopySource result = flag ? first : second;
    return result.value;
}
int default_copy_conditional_sources_initialized(bool flag) {
    ConditionalCopySource first{1}, second{2};
    ConditionalCopySource result = flag ? first : second;
    return result.value;
}
int default_assign_conditional_sources(bool flag) {
    ConditionalCopySource first, second, result{1};
    // expected-warning@+2 {{read before definite initialization of 'first.value'}}
    // expected-warning@+1 {{read before definite initialization of 'second.value'}}
    result = flag ? first : second;
    return result.value;
}

struct ConditionalCustomChild {
    int value;
    ConditionalCustomChild() = default;
    ConditionalCustomChild(const ConditionalCustomChild&) : value(0) {}
};
struct ConditionalCustomOuter {
    ConditionalCustomChild child;
    ConditionalCustomOuter() = default;
    ConditionalCustomOuter(const ConditionalCustomOuter&) = default;
};

struct AggregateOrder {
    int a;
    int b;
};
int aggregate_initializer_reads_prior_member() {
    AggregateOrder value{1, value.a};
    return value.b;
}
int aggregate_initializer_reads_prior_member_expression() {
    AggregateOrder value{1, value.a + 1};
    return value.b;
}
struct NestedAggregateInit {
    int a;
    int b;
};
struct WrappedNestedAggregate {
    int head;
    NestedAggregateInit inner;
};
int wrapped_nested_aggregate_destination() {
    WrappedNestedAggregate value{0, (void(), NestedAggregateInit{1, value.inner.a})};
    return value.inner.b;
}
struct WrappedNestedAggregateForward {
    int head;
    NestedAggregateInit inner;
};
int wrapped_nested_aggregate_forward() {
    // expected-warning@+1 {{read before definite initialization of 'value.inner.a'}}
    WrappedNestedAggregate value{0, (void(), NestedAggregateInit{value.inner.a, 1})};
    return value.inner.b;
}
struct ConstructorAggregateMember {
    WrappedNestedAggregate outer;
    ConstructorAggregateMember()
        : outer{1, (void(), NestedAggregateInit{outer.head, outer.inner.a})} {}
};
int constructor_aggregate_member_destination() {
    ConstructorAggregateMember value;
    return value.outer.inner.b;
}
int aggregate_initializer_reads_later_member() {
    // expected-warning@+1 {{read before definite initialization of 'value.b'}}
    AggregateOrder value{value.b, 1};
    return value.a;
}

struct AggregateBase {
    int z;
};
struct AggregateDerived : AggregateBase {
    int a;
    int b;
};
int aggregate_initializer_base_indexing() {
    // expected-warning@+1 {{read before definite initialization of 'value.a'}}
    AggregateDerived value{{1}, value.a, 2};
    return value.b;
}

struct AggregateUnnamedBitfield {
    unsigned : 1;
    int a;
    int b;
};
int aggregate_initializer_unnamed_bitfield() {
    AggregateUnnamedBitfield value{1, value.a};
    return value.b;
}
struct AggregateAnonymousUnion {
    union {
        int member;
    };
    int a;
    int b;
};
int aggregate_initializer_anonymous_union_prior_member() {
    AggregateAnonymousUnion value{{1}, 1, value.a};
    return value.b;
}
int aggregate_initializer_anonymous_union_self_member() {
    // expected-warning@+1 {{read before definite initialization of 'value.a'}}
    AggregateAnonymousUnion value{{1}, value.a, 2};
    return value.b;
}
struct AggregateDefaultMemberRead {
    // expected-warning@+1 {{read before definite initialization of 'value.later'}}
    int first = later + 1;
    int later = 1;
};
int aggregate_default_member_reads_later() {
    AggregateDefaultMemberRead value{};
    return value.first;
}
struct AggregateDefaultMemberReadInitialized {
    int first = 1;
    int later = 2;
};
struct AggregateDefaultMemberReadPrior {
    int first = 1;
    int later = first + 1;
};
struct AggregateDefaultMemberList {
    // expected-warning@+1 {{braces around scalar initializer}}
    Pair inner = {{1}, inner.a};
};
struct AggregateDefaultMemberForwardList {
    // expected-warning@+1 {{read before definite initialization of 'value.inner.b'}}
    Pair inner = {inner.b, 2};
};
int aggregate_default_member_list_order() {
    AggregateDefaultMemberList value{};
    return value.inner.a;
}
int aggregate_default_member_forward_list() {
    AggregateDefaultMemberForwardList value{};
    return value.inner.b;
}
struct AggregateDefaultMemberNestedForwardList {
    // expected-warning@+2 {{braces around scalar initializer}}
    // expected-warning@+1 {{read before definite initialization of 'value.inner.b'}}
    Pair inner = {{inner.b}, 1};
};
int aggregate_default_member_nested_forward_list() {
    AggregateDefaultMemberNestedForwardList value{};
    return value.inner.b;
}
struct AggregateReferenceElement {
    int& ref;
};
struct AggregateReferenceElementDefault {
    AggregateReferenceElement inner = {later};
    int later = 1;
};
int aggregate_reference_element_default() {
    AggregateReferenceElementDefault value{};
    return value.inner.ref;
}
struct NestedDefaultCtxInner {
    // expected-warning@+1 {{read before definite initialization of 'value.inner.b'}}
    int a = b;
    int b = 1;
};
struct NestedDefaultCtxOuter {
    NestedDefaultCtxInner inner = {};
};
int nested_default_member_context() {
    NestedDefaultCtxOuter value{};
    return value.inner.a;
}
struct NestedDefaultCtxPartial {
    NestedDefaultCtxInner inner = {3};
};
int nested_default_member_partial_context() {
    NestedDefaultCtxPartial value{};
    return value.inner.a;
}
struct NestedDefaultCtxValueInner {
    int a;
    int b = a;
};
struct NestedDefaultCtxValueOuter {
    NestedDefaultCtxValueInner inner = {};
};
int nested_default_member_value_init() {
    NestedDefaultCtxValueOuter value{};
    return value.inner.b;
}
struct AggregateDefaultMemberBraceControls {
    int scalar = {1};
    int array[2] = {1, array[0]};
};
int aggregate_default_member_brace_controls() {
    AggregateDefaultMemberBraceControls value{};
    return value.scalar + value.array[1];
}
struct AggregateBaseDM {
    int base;
};
struct AggregateDerivedDM : AggregateBaseDM {
    int child;
};
struct DerivedAggregateDefaultMember {
    AggregateDerivedDM value = {{value.base}, 1};
};
int derived_aggregate_default_member() {
    DerivedAggregateDefaultMember value{};
    return value.value.child;
}
struct TypeidDefaultMemberUnevaluated {
    const TypeInfo& first = typeid(later + 1);
    int later = 1;
};
int typeid_default_member_unevaluated() {
    TypeidDefaultMemberUnevaluated value{};
    return value.later;
}
struct TypeidDefaultMemberEvaluated {
    // expected-warning@+1 {{read before definite initialization of 'value.later'}}
    int first = (typeid(later = 1), later);
    int later;
};
int typeid_default_member_evaluated() {
    TypeidDefaultMemberEvaluated value{};
    return value.first;
}
struct TypeidOperandPolymorphic {
    virtual ~TypeidOperandPolymorphic() = default;
};
struct TypeidPolymorphicDefaultMember {
    // expected-warning@+1 {{read before definite initialization of 'value.later'}}
    const TypeInfo& first = typeid(*later);
    TypeidOperandPolymorphic* later = nullptr;
};
int typeid_polymorphic_default_member() {
    TypeidPolymorphicDefaultMember value{};
    return value.later != nullptr;
}
struct TypeidPolymorphicExceptionHolder {
    TypeidOperandPolymorphic* pointer;
    const TypeInfo& info = typeid(*pointer);
};
int typeid_polymorphic_exception_test(TypeidOperandPolymorphic* pointer) {
    int x;
    try { TypeidPolymorphicExceptionHolder value{pointer}; x = 1; }
    catch (...) {}
    // expected-warning@+1 {{read before definite initialization of 'x'}}
    return x;
}
struct TypeidPolymorphicControls {
    TypeidOperandPolymorphic& reference;
    const TypeInfo& reference_info = typeid(reference);
    const TypeInfo& address_info = typeid(*&reference);
};
struct TypeidNonPolymorphic { int value; };
struct TypeidNonPolymorphicControl {
    TypeidNonPolymorphic* pointer;
    const TypeInfo& info = typeid(*pointer);
};
int typeid_type_operand_controls(TypeidOperandPolymorphic& reference,
                                 TypeidNonPolymorphic* pointer) {
    int x;
    try {
        TypeidPolymorphicControls polymorphic{reference};
        TypeidNonPolymorphicControl non_polymorphic{pointer};
        x = 1;
    } catch (...) {}
    return x;
}
struct TypeidKnownNullPolymorphic {
    const TypeInfo& info = typeid(*static_cast<TypeidOperandPolymorphic*>(nullptr));
};
int typeid_known_null_polymorphic_control() {
    int x;
    try { TypeidKnownNullPolymorphic value{}; x = 1; }
    catch (...) {}
    // expected-warning@+1 {{read before definite initialization of 'x'}}
    return x;
}
struct TypeidDefaultMemberAssignment {
    int first = (typeid(later = 1), 0);
    int later;
};
struct TypeidPolymorphic {
    virtual ~TypeidPolymorphic() = default;
};
int typeid_default_member_controls() {
    TypeidDefaultMemberAssignment value{};
    TypeidPolymorphic object;
    TypeidPolymorphic* pointer = &object;
    return value.first + (typeid(*pointer) == typeid(TypeidPolymorphic));
}
int aggregate_default_member_reads_prior() {
    AggregateDefaultMemberReadPrior value{};
    return value.later;
}
int aggregate_default_member_read_is_initialized() {
    AggregateDefaultMemberReadInitialized value{};
    return value.first;
}
struct AggregateDefaultMemberUnevaluated {
    int* ptr = &later;
    int n = sizeof(later + 1);
    int later = 1;
};
int aggregate_default_member_unevaluated_controls() {
    AggregateDefaultMemberUnevaluated value{};
    return value.later;
}
struct AggregateDefaultMemberRmw {
    // expected-warning@+1 {{read before definite initialization of 'value.later'}}
    int first = later++;
    int later = 1;
};
struct AggregateDefaultMemberCompound {
    // expected-warning@+1 {{read before definite initialization of 'value.later'}}
    int first = (later += 1);
    int later = 1;
};
int aggregate_default_member_compound_warning() {
    AggregateDefaultMemberCompound value{};
    return value.first;
}
int aggregate_default_member_rmw_warning() {
    AggregateDefaultMemberRmw value{};
    return value.first;
}
bool aggregate_default_member_condition();
void aggregate_default_member_by_ref(int&);
struct AggregateDefaultMemberControlFlow {
    int false_conditional = false ? later : 0;
    int false_short_circuit = false && later;
    int true_short_circuit = true || later;
    // expected-warning@+1 {{read before definite initialization of 'value.later'}}
    int true_conditional = true ? later : 0;
    // expected-warning@+1 {{read before definite initialization of 'value.later'}}
    int dynamic_short_circuit = aggregate_default_member_condition() && later;
    int later = 1;
};
int aggregate_default_member_control_flow() {
    AggregateDefaultMemberControlFlow value{};
    return value.false_conditional + value.false_short_circuit + value.true_short_circuit;
}

struct ThrowingScopeDestructor {
    ~ThrowingScopeDestructor() noexcept(false) { throw 1; }
};
int implicit_destructor_exception_preserves_pre_call_facts() {
    int value;
    try {
        {
            ThrowingScopeDestructor object;
        }
        value = 1;
    } catch (...) {
    }
    // expected-warning@+1 {{read before definite initialization of 'value'}}
    return value;
}
int implicit_destructor_same_block_facts() {
    int value;
    try {
        ThrowingScopeDestructor first;
        value = 1;
        ThrowingScopeDestructor second;
    } catch (...) {
        return value;
    }
    return value;
}
struct NonthrowingScopeDestructor {
    ~NonthrowingScopeDestructor() noexcept {}
};
int implicit_nonthrowing_destructor_control() {
    int value;
    try {
        {
            NonthrowingScopeDestructor object;
        }
        value = 1;
    } catch (...) {
    }
    return value;
}
int destructor_handler_sequence_control() {
    int value;
    try {
        ThrowingScopeDestructor object;
    } catch (...) {
    }
    value = 1;
    try {
        may_throw();
    } catch (...) {
        return value;
    }
    return value;
}
struct ConstructorWithThrowingScopeDestructor {
    int value;
    ConstructorWithThrowingScopeDestructor() {
        {
            ThrowingScopeDestructor object;
        }
        value = 1;
    }
};
int constructor_implicit_destructor_escape_control() {
    ConstructorWithThrowingScopeDestructor value;
    return value.value;
}
int nested_typed_destructor_handler_route() {
    int value;
    try {
        try {
            ThrowingScopeDestructor object;
        } catch (double) {
        }
        value = 1;
    } catch (int) {
    }
    // expected-warning@+1 {{read before definite initialization of 'value'}}
    return value;
}
int nested_catch_all_destructor_handler_control() {
    int value;
    try {
        try {
            ThrowingScopeDestructor object;
        } catch (...) {
            return 0;
        }
        value = 1;
    } catch (int) {
    }
    return value;
}
int destructor_decl_scope_excludes_inner_handler() {
    int value;
    try {
        ThrowingScopeDestructor object;
        try {
            return 0;
        } catch (...) {
            value = 1;
        }
    } catch (...) {
    }
    // expected-warning@+1 {{read before definite initialization of 'value'}}
    return value;
}
int destructor_decl_scope_reaches_inner_handler() {
    int value;
    try {
        try {
            ThrowingScopeDestructor object;
            return 0;
        } catch (...) {
            value = 1;
        }
    } catch (...) {
    }
    return value;
}
struct NestedDefaultMemberInner {
    // expected-warning@+1 {{read before definite initialization of 'value.inner.later'}}
    int first = later;
    int later = 1;
};
struct NestedDefaultMemberOuter {
    NestedDefaultMemberInner inner;
};
int nested_default_member_read() {
    NestedDefaultMemberOuter value{};
    return value.inner.first;
}
struct NestedAggregatePlainInner {
    int first;
    int later;
};
struct NestedAggregatePlainOuter {
    NestedAggregatePlainInner inner;
};
int nested_aggregate_prior_member() {
    NestedAggregatePlainOuter value{{1, value.inner.first}};
    return value.inner.later;
}
struct NestedAggregateBase {
    int base;
};
struct NestedAggregateDerived : NestedAggregateBase {
    int first;
    int later;
};
struct NestedAggregateDerivedOuter {
    NestedAggregateDerived inner;
};
int nested_aggregate_derived_prior_member() {
    NestedAggregateDerivedOuter value{{{1}, 1, value.inner.first}};
    return value.inner.later;
}
int nested_aggregate_derived_forward_read() {
    // expected-warning@+1 {{read before definite initialization of 'value.inner.later'}}
    NestedAggregateDerivedOuter value{{{1}, 1, value.inner.later}};
    return value.inner.first;
}
struct ReferenceDefaultMemberBinding {
    int& ref = later;
    int* ptr = &later;
    int assigned = (later = 2);
    int later = 1;
};
int reference_default_member_binding() {
    ReferenceDefaultMemberBinding value{};
    return value.assigned;
}
struct LvalueConditionalDefaultMember {
    // expected-warning@+1 {{read before definite initialization of 'value.later'}}
    int first = true ? later : other;
    int later = 1;
    int other = 2;
};
struct SequencedDefaultMemberWrite {
    int first = (later = 1, later);
    int later = 2;
};
struct DefaultMemberReferenceArgument {
    int first = (aggregate_default_member_by_ref(later), 0);
    int later = 1;
};
struct DefaultMemberSequencedBranches {
    // expected-warning@+1 {{read before definite initialization of 'value.later'}}
    int one_arm = (aggregate_default_member_condition() ? (later = 1) : 0, later);
    int both_arms = (aggregate_default_member_condition() ? (later = 1) : (later = 2), later);
    int later = 3;
};
struct DiscardedLogicalDefaultMember {
    // expected-warning@+1 {{read before definite initialization of 'value.later'}}
    int first = (false || later, 0);
    int later = 3;
};
int discarded_logical_default_member() {
    DiscardedLogicalDefaultMember value{};
    return value.first;
}
int lvalue_conditional_default_member() {
    LvalueConditionalDefaultMember value{};
    return value.first;
}
int sequenced_default_member_write() {
    SequencedDefaultMemberWrite value{};
    return value.first;
}
int default_member_reference_argument() {
    DefaultMemberReferenceArgument value{};
    return value.first;
}
int default_member_sequenced_branches() {
    DefaultMemberSequencedBranches value{};
    return value.both_arms;
}
struct ParenthesizedAggregate {
    int a;
    int b;
};
int parenthesized_aggregate_prior_member() {
    ParenthesizedAggregate value(1, value.a);
    return value.b;
}
int parenthesized_aggregate_forward_read() {
    // expected-warning@+1 {{read before definite initialization of 'value.b'}}
    ParenthesizedAggregate value(value.b, 1);
    return value.a;
}
struct NestedPrefixInner {
    int value;
};
struct NestedPrefixOuter {
    int first;
    NestedPrefixInner child;
};
int nested_outer_prefix_default_member() {
    NestedPrefixOuter value{1, {value.first}};
    return value.child.value;
}
struct MemberBaseDefault {
    // expected-warning@+1 {{read before definite initialization of 'value.later'}}
    int first = later->x;
    struct Point { int x; }* later = nullptr;
};
int member_base_default_member() {
    MemberBaseDefault value{};
    return value.first;
}
struct MemberBaseExpressionHolder {
    int x;
};
struct MemberBaseExpressionDefault {
    MemberBaseExpressionHolder holder{7};
    // expected-warning@+1 {{read before definite initialization of 'value.later'}}
    int first = (later + 1, holder).x;
    int later = 2;
};
int member_base_expression_default_member() {
    MemberBaseExpressionDefault value{};
    return value.first;
}
struct CommaDiscardedDefault {
    int first = (later, 0);
    int later = 1;
};
int comma_discarded_default_member() {
    CommaDiscardedDefault value{};
    return value.first;
}
struct DeepAggregateInner {
    int x;
};
struct DeepAggregateMiddle {
    int y;
    DeepAggregateInner i;
};
struct DeepAggregateOuter {
    int first;
    DeepAggregateMiddle m;
    int last;
};
int deep_aggregate_prior_members() {
    DeepAggregateOuter value{1, {2, {value.first + value.m.y}}, 3};
    return value.m.i.x;
}
int deep_aggregate_forward_member() {
    // expected-warning@+1 {{read before definite initialization of 'value.last'}}
    DeepAggregateOuter value{1, {2, {value.last}}, 3};
    return value.m.i.x;
}
struct DefaultedCopyInner {
    int x;
};
struct DefaultedCopyMember {
    // expected-warning@+1 {{read before definite initialization of 'value.later.x'}}
    DefaultedCopyInner first = later;
    DefaultedCopyInner later;
};
int defaulted_copy_member_initializer() {
    DefaultedCopyMember value{};
    return value.first.x;
}
struct ValidPriorDefaultedCopy {
    DefaultedCopyInner prior{1};
    DefaultedCopyInner first = prior;
    DefaultedCopyInner later;
};
int valid_prior_defaulted_copy() {
    ValidPriorDefaultedCopy value{};
    return value.first.x;
}
struct AssignmentDefaultMemberDirect {
    DefaultedCopyInner dst{};
    // expected-warning@+1 {{read before definite initialization of 'value.later.x'}}
    int n = (dst = later, 1);
    DefaultedCopyInner later;
};
int assignment_default_member_direct() {
    AssignmentDefaultMemberDirect value{};
    return value.n;
}
struct AssignmentDefaultMemberConditional {
    DefaultedCopyInner prior{1};
    DefaultedCopyInner dst{};
    // expected-warning@+1 {{read before definite initialization of 'value.later.x'}}
    int n = (dst = (aggregate_default_member_condition() ? later : prior), 1);
    DefaultedCopyInner later;
};
int assignment_default_member_conditional() {
    AssignmentDefaultMemberConditional value{};
    return value.n;
}
struct DynamicDefaultedDestination {
    DefaultedCopyInner prior{1};
    // expected-warning@+1 {{read before definite initialization of 'value.first.x'}}
    int n = ((aggregate_default_member_condition() ? first : second) = prior, first.x);
    DefaultedCopyInner first;
    DefaultedCopyInner second;
};
int dynamic_defaulted_destination() {
    DynamicDefaultedDestination value{};
    return value.n;
}
struct CommaDefaultedDestination {
    DefaultedCopyInner prior{1};
    DefaultedCopyInner destination{};
    // expected-warning@+1 {{read before definite initialization of 'value.later'}}
    int n = ((later += 1, destination) = prior, 1);
    int later;
};
int comma_defaulted_destination() {
    CommaDefaultedDestination value{};
    return value.n;
}
struct NestedCommaConditionalCopy {
    DefaultedCopyInner prior{1};
    // expected-warning@+1 {{read before definite initialization of 'value.later.x'}}
    DefaultedCopyInner n = (0, aggregate_default_member_condition() ? later : prior);
    DefaultedCopyInner later;
};
int nested_comma_conditional_copy() {
    NestedCommaConditionalCopy value{};
    return value.n.x;
}
struct CustomCopyInner {
    int x;
    CustomCopyInner() = default;
    CustomCopyInner(const CustomCopyInner&) : x(0) {}
};
struct CustomCopyDefaultMember {
    CustomCopyInner first = later;
    CustomCopyInner later;
};
int custom_copy_default_member() {
    CustomCopyDefaultMember value{};
    return value.first.x;
}
struct ConditionalCopyDefaultMember {
    // expected-warning@+1 {{read before definite initialization of 'value.later.x'}}
    DefaultedCopyInner first = aggregate_default_member_condition() ? later
                                                                      : DefaultedCopyInner{1};
    DefaultedCopyInner later;
};
int conditional_copy_default_member() {
    ConditionalCopyDefaultMember value{};
    return value.first.x;
}
struct AssignmentDestinationDefaultMember {
    // expected-warning@+1 {{read before definite initialization of 'value.later'}}
    int first = (*later = 1);
    int* later = nullptr;
};
int assignment_destination_default_member() {
    AssignmentDestinationDefaultMember value{};
    return value.first;
}
struct LogicalRhsSideEffectDefault {
    int first = true && (later = 1, later);
    int later = 2;
};
int logical_rhs_side_effect_default() {
    LogicalRhsSideEffectDefault value{};
    return value.first;
}
struct DereferenceAddressDefault {
    // expected-warning@+1 {{read before definite initialization of 'value.later'}}
    int first = *&later;
    int later = 1;
};
struct ConditionalIncrementDefault {
    // expected-warning@+2 {{read before definite initialization of 'value.later'}}
    // expected-warning@+1 {{read before definite initialization of 'value.other'}}
    int first = ++(aggregate_default_member_condition() ? later : other);
    int later = 1;
    int other = 2;
};
int dereference_address_default() {
    DereferenceAddressDefault value{};
    return value.first;
}
int conditional_increment_default() {
    ConditionalIncrementDefault value{};
    return value.first;
}
struct ConditionalAssignmentTargetDefault {
    int first = (((true ? later : other) = 1), later);
    int later = 2;
    int other = 3;
};

struct ExplicitReferenceCastDefault {
    // expected-warning@+1 {{read before definite initialization of 'value.later'}}
    int first = static_cast<int&>(later);
    int later = 1;
};
int explicit_reference_cast_default() {
    ExplicitReferenceCastDefault value{};
    return value.first;
}

int conditional_assignment_target_default() {
    ConditionalAssignmentTargetDefault value{};
    return value.first;
}
struct DynamicAssignmentTargetDefault {
    // expected-warning@+1 {{read before definite initialization of 'value.later'}}
    int first = (((aggregate_default_member_condition() ? later : other) = 1), later);
    int later = 2;
    int other = 3;
};
int dynamic_assignment_target_default() {
    DynamicAssignmentTargetDefault value{};
    return value.first;
}
struct ConditionalCompoundTargetDefault {
    // expected-warning@+1 {{read before definite initialization of 'value.later'}}
    int first = ((true ? later : other) += 1);
    int later = 2;
    int other = 3;
};
int conditional_compound_target_default() {
    ConditionalCompoundTargetDefault value{};
    return value.first;
}
struct NoexceptDefaultMember {
    bool first = noexcept(later + 1);
    // expected-warning@+1 {{read before definite initialization of 'value.later'}}
    int second = later;
    int later = 2;
};
int noexcept_default_member_control() {
    NoexceptDefaultMember value{};
    return value.first;
}
struct AddressDefaultMember {
    // expected-warning@+1 {{read before definite initialization of 'value.later'}}
    int* first = &*later;
    int* later = nullptr;
};
int address_default_member_read() {
    AddressDefaultMember value{};
    return *value.first;
}
struct AddressBindingDefaultMember {
    int** first = &later;
    int* later = nullptr;
};
int address_default_member_control() {
    AddressBindingDefaultMember value{};
    return **value.first;
}
struct StructuredBindingPair {
    int x;
    int y;
};
int structured_binding_read() {
    StructuredBindingPair pair;
    auto& [x, y] = pair;
    // expected-warning@+1 {{read before definite initialization of 'pair.x'}}
    return x;
}
int structured_binding_write_sibling() {
    StructuredBindingPair pair;
    auto& [x, y] = pair;
    x = 1;
    // expected-warning@+1 {{read before definite initialization of 'pair.y'}}
    return y;
}
struct TemporaryThrowingDestructor {
    TemporaryThrowingDestructor() noexcept = default;
    ~TemporaryThrowingDestructor() noexcept(false) { throw 1; }
};
int temporary_destructor_exception_path() {
    int value;
    try {
        TemporaryThrowingDestructor{};
        value = 1;
    } catch (...) {
    }
    // expected-warning@+1 {{read before definite initialization of 'value'}}
    return value;
}
struct TemporaryNonthrowingDestructor {
    ~TemporaryNonthrowingDestructor() noexcept {}
};
int temporary_nonthrowing_destructor_control() {
    int value;
    try {
        TemporaryNonthrowingDestructor{};
        value = 1;
    } catch (...) {
    }
    return value;
}
struct DynamicNoneDestructor {
    ~DynamicNoneDestructor() throw() {}
};
int dynamic_none_destructor_control() {
    int value;
    try {
        { DynamicNoneDestructor d; }
        value = 1;
    } catch (...) {
    }
    return value;
}

struct ExplicitDefaultAssignment {
    int value;
    ExplicitDefaultAssignment& operator=(const ExplicitDefaultAssignment&) = default;
};
int explicit_default_assignment_initializes_destination() {
    ExplicitDefaultAssignment source{1}, destination;
    destination.operator=(source);
    return destination.value;
}
int explicit_default_assignment_checks_source() {
    ExplicitDefaultAssignment source, destination{1};
    // expected-warning@+1 {{read before definite initialization of 'source.value'}}
    destination.operator=(source);
    return destination.value;
}

struct ThrowingMemberAssignment {
    int value;
    ThrowingMemberAssignment() : value(0) {}
    ThrowingMemberAssignment& operator=(const ThrowingMemberAssignment&) { throw 1; }
};
struct OuterThrowingAssignment {
    ThrowingMemberAssignment first;
    int tail;
    OuterThrowingAssignment() = default;
    OuterThrowingAssignment& operator=(const OuterThrowingAssignment&) = default;
};
int exceptional_default_assignment_preserves_pre_call_facts() {
    OuterThrowingAssignment source{}, destination;
    try {
        destination = source;
    } catch (...) {
    }
    // expected-warning@+1 {{read before definite initialization of 'destination.tail'}}
    return destination.tail;
}
int exceptional_default_assignment_initialized_control() {
    OuterThrowingAssignment source{}, destination;
    destination.tail = 1;
    try {
        destination = source;
    } catch (...) {
    }
    return destination.tail;
}
int conditional_default_copy_delegates_custom_child(bool flag) {
    ConditionalCustomOuter first, second;
    ConditionalCustomOuter result = flag ? first : second;
    return result.child.value;
}

struct CustomCopy {
    int value;
    CustomCopy() = default;
    CustomCopy(const CustomCopy&) : value(0) {}
};
struct DefaultOuterCopy {
    CustomCopy child;
    DefaultOuterCopy() = default;
    DefaultOuterCopy(const DefaultOuterCopy&) = default;
};
int custom_copy_does_not_read_nested_source() {
    DefaultOuterCopy source;
    DefaultOuterCopy target = source;
    return target.child.value;
}

struct CustomAssign {
    int value;
    int untouched;
    CustomAssign& operator=(const CustomAssign&) {
        value = 0;
        return *this;
    }
};
struct DefaultOuterAssign {
    CustomAssign child;
    DefaultOuterAssign() = default;
    DefaultOuterAssign& operator=(const DefaultOuterAssign&) = default;
};
int custom_assign_does_not_read_nested_source() {
    DefaultOuterAssign source, target;
    target = source;
    // expected-warning@+1 {{read before definite initialization of 'target.child.untouched'}}
    return target.child.untouched;
}

struct CustomMove {
    int value;
    CustomMove() = default;
    CustomMove(CustomMove&&) : value(0) {}
};
struct DefaultOuterMove {
    CustomMove child;
    DefaultOuterMove() = default;
    DefaultOuterMove(DefaultOuterMove&&) = default;
};
int custom_move_does_not_read_nested_source() {
    DefaultOuterMove source;
    DefaultOuterMove target = static_cast<DefaultOuterMove&&>(source);
    return target.child.value;
}

struct CustomCopyWithDefaultMove {
    int value;
    CustomCopyWithDefaultMove() = default;
    CustomCopyWithDefaultMove(const CustomCopyWithDefaultMove&) : value(0) {}
    CustomCopyWithDefaultMove(CustomCopyWithDefaultMove&&) = default;
};
struct DefaultOuterMoveWithCustomCopy {
    CustomCopyWithDefaultMove child;
    DefaultOuterMoveWithCustomCopy() = default;
    DefaultOuterMoveWithCustomCopy(DefaultOuterMoveWithCustomCopy&&) = default;
};
int default_move_must_read_nested_source() {
    DefaultOuterMoveWithCustomCopy source;
    // expected-warning@+2 {{read before definite initialization of 'source.child.value'}}
    DefaultOuterMoveWithCustomCopy target =
        static_cast<DefaultOuterMoveWithCustomCopy&&>(source);
    return target.child.value;
}

struct CustomCopyAssignWithDefaultMove {
    int value;
    CustomCopyAssignWithDefaultMove() = default;
    CustomCopyAssignWithDefaultMove& operator=(const CustomCopyAssignWithDefaultMove&) {
        value = 0;
        return *this;
    }
    CustomCopyAssignWithDefaultMove& operator=(CustomCopyAssignWithDefaultMove&&) = default;
};
struct DefaultOuterMoveAssignWithCustomCopy {
    CustomCopyAssignWithDefaultMove child;
    DefaultOuterMoveAssignWithCustomCopy() = default;
    DefaultOuterMoveAssignWithCustomCopy& operator=(DefaultOuterMoveAssignWithCustomCopy&&) =
        default;
};
int default_move_assignment_must_read_nested_source() {
    DefaultOuterMoveAssignWithCustomCopy source, target;
    // expected-warning@+1 {{read before definite initialization of 'source.child.value'}}
    target = static_cast<DefaultOuterMoveAssignWithCustomCopy&&>(source);
    return target.child.value;
}

int conditional_read_modify_write(bool flag) {
    int initialized_a = 1;
    int initialized_b = 2;
    (flag ? initialized_a : initialized_b) += 1;
    ++(flag ? initialized_a : initialized_b);
    return initialized_a + initialized_b;
}

int conditional_read_modify_write_uninitialized(bool flag) {
    int uninitialized_a, uninitialized_b;
    // expected-warning@+2 {{read before definite initialization of 'uninitialized_a'}}
    // expected-warning@+1 {{read before definite initialization of 'uninitialized_b'}}
    (flag ? uninitialized_a : uninitialized_b) += 1;
    // expected-warning@+2 {{read before definite initialization of 'uninitialized_a'}}
    // expected-warning@+1 {{read before definite initialization of 'uninitialized_b'}}
    ++(flag ? uninitialized_a : uninitialized_b);
    return 0;
}

struct TripleDmiThrow { int a = (throw 1, 0); };
bool triple_dmi_flag();
struct TripleDmiDynamicThrow { int a = triple_dmi_flag() ? 1 : throw 1; };
struct TripleDmiUnevaluatedThrow { int a = noexcept(throw 1); };
int triple_dmi_may_throw();
int triple_dmi_noexcept() noexcept;
int triple_dmi_throw_none() throw();
struct TripleDmiCallThrow { int a = triple_dmi_may_throw(); };
struct TripleDmiCallNoexcept { int a = triple_dmi_noexcept(); };
struct TripleDmiCallThrowNone { int a = triple_dmi_throw_none(); };
struct TripleDmiIndirectNoexcept {
    int (*fp)() noexcept;
    int a = fp();
};
int triple_dmi_call_throw_exit() {
    int x;
    try { TripleDmiCallThrow value{}; x = 1; }
    catch (...) {}
    // expected-warning@+1 {{read before definite initialization of 'x'}}
    return x;
}
int triple_dmi_call_throw_catch_write() {
    int x;
    try { TripleDmiCallThrow value{}; }
    catch (...) { x = 1; }
    // expected-warning@+1 {{read before definite initialization of 'x'}}
    return x;
}
int triple_dmi_call_noexcept_control() {
    int x;
    try { TripleDmiCallNoexcept value{}; x = 1; }
    catch (...) {}
    return x;
}
int triple_dmi_call_noexcept_indirect() {
    int x;
    try { TripleDmiIndirectNoexcept value{triple_dmi_noexcept}; x = 1; }
    catch (...) {}
    return x;
}
int triple_dmi_call_throw_none_control() {
    int x;
    try { TripleDmiCallThrowNone value{}; x = 1; }
    catch (...) {}
    return x;
}
struct GlobalAssignmentLeaf {
    GlobalAssignmentLeaf& operator=(const GlobalAssignmentLeaf&);
};
struct GlobalAssignmentOuter {
    GlobalAssignmentLeaf leaf;
};
GlobalAssignmentOuter global_assignment_outer;
struct GlobalAssignmentDmi {
    int value = ((global_assignment_outer = GlobalAssignmentOuter{}), 1);
};
int global_assignment_dmi_control() {
    int x;
    try { GlobalAssignmentDmi value{}; x = 1; }
    catch (...) {}
    // expected-warning@+1 {{read before definite initialization of 'x'}}
    return x;
}
struct TripleDmiCtorThrow {
    TripleDmiCtorThrow();
};
struct TripleDmiCtorNoexcept {
    TripleDmiCtorNoexcept() noexcept;
};
struct TripleDmiCtorHolder {
    TripleDmiCtorThrow member = TripleDmiCtorThrow();
};
struct TripleDmiCtorNoexceptHolder {
    TripleDmiCtorNoexcept member = TripleDmiCtorNoexcept();
};
int triple_dmi_ctor_throw_control() {
    int x;
    try { TripleDmiCtorHolder value{}; x = 1; }
    catch (...) {}
    // expected-warning@+1 {{read before definite initialization of 'x'}}
    return x;
}
int triple_dmi_ctor_noexcept_control() {
    int x;
    try { TripleDmiCtorNoexceptHolder value{}; x = 1; }
    catch (...) {}
    return x;
}
int triple_dmi_throw_exit() {
    int x;
    try { TripleDmiThrow value{}; x = 1; }
    catch (...) {}
    // expected-warning@+1 {{read before definite initialization of 'x'}}
    return x;
}
int triple_dmi_throw_return() {
    int x;
    try { TripleDmiThrow value{}; return x; }
    catch (...) { return 1; }
}
int triple_dmi_throw_catch_write() {
    int x;
    try { TripleDmiThrow value{}; }
    catch (...) { x = 1; }
    return x;
}
int triple_dmi_dynamic_throw() {
    int x;
    try { TripleDmiDynamicThrow value{}; x = 1; }
    catch (...) {}
    // expected-warning@+1 {{read before definite initialization of 'x'}}
    return x;
}
int triple_dmi_unevaluated_throw() {
    int x;
    try { TripleDmiUnevaluatedThrow value{}; x = 1; }
    catch (...) {}
    return x;
}

struct TriplePointer { int x; };
int triple_pointer_conditional(bool b) {
    TriplePointer s, t;
    auto* p = &s;
    auto* q = &t;
    // expected-warning@+2 {{read before definite initialization of 's.x'}}
    // expected-warning@+1 {{read before definite initialization of 't.x'}}
    return (b ? p : q)->x;
}
int triple_pointer_conditional_initialized(bool b) {
    TriplePointer s{}, t{};
    auto* p = &s;
    auto* q = &t;
    return (b ? p : q)->x;
}

struct TripleGNUConditional { int x; explicit operator bool() const { return false; } };
int triple_gnu_same_target() {
    TripleGNUConditional p;
    (p ?: p) = TripleGNUConditional{};
    return p.x;
}
int triple_gnu_distinct_target() {
    TripleGNUConditional p, q;
    (p ?: q) = TripleGNUConditional{};
    // expected-warning@+1 {{read before definite initialization of 'p.x'}}
    return p.x;
}
struct DtorTemporaryTest { DtorTemporaryTest() noexcept {} ~DtorTemporaryTest() noexcept(false); };
struct DtorTemporaryHolder { int a = (DtorTemporaryTest{}, 0); };
int dtor_temporary_throw_test() {
    int x;
    try { DtorTemporaryHolder value{}; x = 1; }
    catch (...) {}
    // expected-warning@+1 {{read before definite initialization of 'x'}}
    return x;
}
struct DtorTemporarySkipped { int a = true ? 1 : (DtorTemporaryTest{}, 0); };
int dtor_temporary_skipped_test() {
    int x;
    try { DtorTemporarySkipped value{}; x = 1; }
    catch (...) {}
    return x;
}
struct DtorTemporaryElided { DtorTemporaryTest t = DtorTemporaryTest(); };
int dtor_temporary_elided_test() {
    int x;
    try { DtorTemporaryElided value{}; x = 1; }
    catch (...) {}
    return x;
}
struct DtorTemporaryArgument { DtorTemporaryArgument(const DtorTemporaryTest&) noexcept; };
struct DtorTemporaryArgumentHolder {
    DtorTemporaryArgument a = DtorTemporaryArgument(DtorTemporaryTest{});
};
int dtor_temporary_argument_test() {
    int x;
    try { DtorTemporaryArgumentHolder value{}; x = 1; }
    catch (...) {}
    // expected-warning@+1 {{read before definite initialization of 'x'}}
    return x;
}
[[noreturn]] void dtor_temporary_stop() noexcept;
struct DtorTemporaryStopHolder { int a = (DtorTemporaryTest{}, dtor_temporary_stop(), 0); };
int dtor_temporary_stop_test() {
    int x;
    try { DtorTemporaryStopHolder value{}; }
    catch (...) { return x; }
    return 1;
}
bool dtor_temporary_branch_flag() noexcept;
struct DtorTemporaryBranchHolder {
    int a = dtor_temporary_branch_flag() ? (DtorTemporaryTest{}, dtor_temporary_stop(), 0) : 1;
};
int dtor_temporary_branch_test() {
    int x;
    try { DtorTemporaryBranchHolder value{}; x = 1; }
    catch (...) { return x; }
    return 1;
}
struct DtorTemporaryShortCircuitHolder {
    int a = dtor_temporary_branch_flag() && (DtorTemporaryTest{}, dtor_temporary_stop(), true);
};
int dtor_temporary_short_circuit_test() {
    int x;
    try { DtorTemporaryShortCircuitHolder value{}; }
    catch (...) { return x; }
    return 1;
}
struct DtorTemporaryGNUConditionalHolder {
    int a = dtor_temporary_branch_flag() ?: (DtorTemporaryTest{}, dtor_temporary_stop(), true);
};
int dtor_temporary_gnu_conditional_test() {
    int x;
    try { DtorTemporaryGNUConditionalHolder value{}; }
    catch (...) { return x; }
    return 1;
}
[[noreturn]] int dtor_noreturn_throw();
struct DtorNoreturnThrowHolder { int a = dtor_noreturn_throw(); };
int dtor_noreturn_throw_test() {
    int x;
    try { DtorNoreturnThrowHolder value{}; }
    catch (...) {
        // expected-warning@+1 {{read before definite initialization of 'x'}}
        return x;
    }
    return 1;
}
struct NewDmiThrowHolder { int* p = new int(0); };
int new_dmi_throw_test() {
    int x;
    try { NewDmiThrowHolder value{}; x = 1; delete value.p; }
    catch (...) {}
    // expected-warning@+1 {{read before definite initialization of 'x'}}
    return x;
}
struct NoexceptNewObject {
    static void* operator new(unsigned long) noexcept;
};
struct NewDmiNoexceptHolder { NoexceptNewObject* p = new NoexceptNewObject; };
int new_dmi_noexcept_test() {
    int x;
    try { NewDmiNoexceptHolder value{}; x = 1; }
    catch (...) {}
    return x;
}
struct NewDmiInitializerThrowHolder {
    int* first = new int((throw 1, 0));
    int second = later;
    int later = 1;
};
int new_dmi_initializer_throw_test() {
    try { NewDmiInitializerThrowHolder value{}; }
    catch (...) { return 1; }
    return 1;
}
struct NullableNewInitializerThrowObject {
    static void* operator new(__SIZE_TYPE__) noexcept;
    NullableNewInitializerThrowObject(int);
};
struct NullableNewInitializerThrowHolder {
    int first = (new NullableNewInitializerThrowObject((throw 1, 0)), 0);
    // expected-warning@+1 {{read before definite initialization of 'value.later'}}
    int second = later;
    int later = 1;
};
int nullable_new_initializer_throw_test() {
    NullableNewInitializerThrowHolder value{};
    return value.later;
}
struct NewDmiBoundThrowHolder {
    int* first = new int[(throw 1, 1)]{later};
    int second = later;
    int later = 1;
};
int new_dmi_bound_throw_test() {
    try { NewDmiBoundThrowHolder value{}; }
    catch (...) { return 1; }
    return 1;
}
struct PlacementThrowNewObject {
    static void* operator new(__SIZE_TYPE__, int);
    PlacementThrowNewObject(int) noexcept;
};
struct NewDmiPlacementThrowHolder {
    int* first = (int*)new ((throw 1, 0)) PlacementThrowNewObject(later);
    int second = later;
    int later = 1;
};
int new_dmi_placement_throw_test() {
    try { NewDmiPlacementThrowHolder value{}; }
    catch (...) { return 1; }
    return 1;
}
struct NoreturnNewDmiObject {
    [[noreturn]] static void* operator new(__SIZE_TYPE__);
    NoreturnNewDmiObject(int) noexcept;
};
struct NewDmiNoreturnAllocatorHolder {
    NoreturnNewDmiObject* first = new NoreturnNewDmiObject(later);
    int second = later;
    int later = 1;
};
int new_dmi_noreturn_allocator_test() {
    int x;
    try { NewDmiNoreturnAllocatorHolder value{}; x = 1; }
    catch (...) {}
    // expected-warning@+1 {{read before definite initialization of 'x'}}
    return x;
}
struct NoreturnNoexceptNewDmiObject {
    [[noreturn]] static void* operator new(__SIZE_TYPE__) noexcept;
    NoreturnNoexceptNewDmiObject(int) noexcept;
};
struct NewDmiNoreturnNoexceptHolder {
    NoreturnNoexceptNewDmiObject* first = new NoreturnNoexceptNewDmiObject(later);
    int second = later;
    int later = 1;
};
int new_dmi_noreturn_noexcept_control() {
    int x;
    try { NewDmiNoreturnNoexceptHolder value{}; x = 1; }
    catch (...) {}
    return x;
}
int conditional_deref_scalar(bool b) {
    int first, second;
    auto* p = &first;
    auto* q = &second;
    // expected-warning@+2 {{read before definite initialization of 'first'}}
    // expected-warning@+1 {{read before definite initialization of 'second'}}
    return *(b ? p : q);
}
int conditional_deref_mixed_lvalue_prvalue(bool b) {
    int x, y = 0;
    auto* p = &x;
    // expected-warning@+1 {{read before definite initialization of 'x'}}
    return *(b ? p : &y);
}
int conditional_deref_mixed_initialized(bool b) {
    int x = 1, y = 0;
    auto* p = &x;
    return *(b ? p : &y);
}
int conditional_deref_expression(bool b) {
    int first, second;
    auto* p = &first;
    auto* q = &second;
    // expected-warning@+2 {{read before definite initialization of 'first'}}
    // expected-warning@+1 {{read before definite initialization of 'second'}}
    return b ? *p : *q;
}
struct ConditionalDerefValue { int value; };
int conditional_arrow_nested(bool b) {
    ConditionalDerefValue first, second{};
    auto* p = &first;
    // expected-warning@+1 {{read before definite initialization of 'first.value'}}
    return (b ? &second : p)->value;
}
ConditionalDerefValue conditional_copy_nested(bool b) {
    ConditionalDerefValue first, second{};
    auto* p = &first;
    // expected-warning@+1 {{read before definite initialization of 'first.value'}}
    return *(b ? &second : p);
}
int conditional_comma_arrow_active(bool b) {
    ConditionalDerefValue first, second{};
    auto* p = &first;
    // expected-warning@+1 {{read before definite initialization of 'first.value'}}
    return (void(), (b ? &second : p))->value;
}
ConditionalDerefValue conditional_comma_copy_active(bool b) {
    ConditionalDerefValue first, second{};
    auto* p = &first;
    // expected-warning@+1 {{read before definite initialization of 'first.value'}}
    return *(void(), (b ? p : &second));
}
int conditional_comma_live_control(bool b) {
    ConditionalDerefValue first{1}, second{2};
    auto* p = &first;
    return (void(), (b ? &second : p))->value;
}
struct CopyTerminatingCommaDmi {
    ConditionalDerefValue first = (throw 1, later);
    ConditionalDerefValue later;
};
int copy_terminating_comma_dmi_control() {
    try { CopyTerminatingCommaDmi value{}; }
    catch (...) { return 1; }
    return 1;
}
struct TrackedConditionalCopyThrowingPrefix {
    ConditionalDerefValue first = (throw 1, later);
    ConditionalDerefValue later;
};
struct TrackedConditionalCopyThrowingCondition {
    ConditionalDerefValue first = (throw 1, false) ? left : right;
    ConditionalDerefValue left, right;
};
struct TrackedConditionalCopyLivePrefix {
    // expected-warning@+1 {{read before definite initialization of 'value.later.value'}}
    ConditionalDerefValue first = (void(), later);
    ConditionalDerefValue later;
};
void tracked_conditional_copy_prefix_cases() {
    try { TrackedConditionalCopyThrowingPrefix value{}; } catch (...) {}
    try { TrackedConditionalCopyThrowingCondition value{}; } catch (...) {}
    TrackedConditionalCopyLivePrefix value{};
}
int tracked_conditional_copy_prefix_write(bool b) {
    ConditionalDerefValue first, second{};
    auto* p = &first;
    return (first.value = 1, b ? p : &second)->value;
}
struct TrackedConditionalCopyOneLiveArm {
    bool b;
    ConditionalDerefValue live{};
    ConditionalDerefValue first =
        b ? (throw 1, later) : (later.value = 1, live);
    int second = later.value;
    ConditionalDerefValue later;
};
struct TrackedConditionalCopyNoLiveArms {
    bool b;
    ConditionalDerefValue first =
        b ? (throw 1, later) : (throw 2, later);
    int second = later.value;
    ConditionalDerefValue later;
};
void tracked_conditional_copy_arm_cases(bool b) {
    try { TrackedConditionalCopyOneLiveArm value{b}; } catch (...) {}
    try { TrackedConditionalCopyNoLiveArms value{b}; } catch (...) {}
}
ConditionalDerefValue conditional_deref_copy(bool b) {
    ConditionalDerefValue first, second;
    auto* p = &first;
    auto* q = &second;
    // expected-warning@+2 {{read before definite initialization of 'first.value'}}
    // expected-warning@+1 {{read before definite initialization of 'second.value'}}
    return b ? *p : *q;
}
struct ConditionalDerefPair { int first, second; };
int conditional_deref_projected(bool b) {
    ConditionalDerefPair first, second;
    auto* p = &first;
    auto* q = &second;
    // expected-warning@+2 {{read before definite initialization of 'first.first'}}
    // expected-warning@+1 {{read before definite initialization of 'second.first'}}
    return (*(b ? p : q)).first;
}
struct NestedImplicitInner {
    int a;
    // expected-warning@+1 {{read before definite initialization of 'this.a'}}
    int b = *(&a);
};
struct NestedImplicitOuter { NestedImplicitInner inner; };
int nested_implicit_default_test() {
    NestedImplicitOuter value;
    return value.inner.b;
}
struct NestedZeroInner { int a; int b = *(&a); };
struct NestedZeroOuter {
    NestedZeroInner inner;
    NestedZeroOuter() = default;
};
int nested_implicit_value_test() {
    NestedZeroOuter value{};
    return value.inner.b;
}
int nested_implicit_static_test() {
    static NestedZeroOuter value;
    return value.inner.b;
}
thread_local NestedZeroOuter nested_implicit_thread_value;
int nested_implicit_thread_test() { return nested_implicit_thread_value.inner.b; }
struct InheritedCtorBase { InheritedCtorBase(int) {} };
struct InheritedCtorDerived : InheritedCtorBase {
    using InheritedCtorBase::InheritedCtorBase;
    int a;
    // expected-warning@+1 {{read before definite initialization of 'this.a'}}
    int b = *(&a);
};
int inherited_ctor_default_member_test() {
    InheritedCtorDerived value(1);
    return value.b;
}
struct InheritedCtorSafe : InheritedCtorBase {
    using InheritedCtorBase::InheritedCtorBase;
    int a = 1;
    int b = *(&a);
};
int inherited_ctor_initialized_test() {
    InheritedCtorSafe value(1);
    return value.b;
}
struct InheritedCtorStatic : InheritedCtorBase {
    using InheritedCtorBase::InheritedCtorBase;
    int a;
    int b = *(&a);
};
static InheritedCtorStatic inherited_ctor_static_value(1);
thread_local InheritedCtorStatic inherited_ctor_thread_value(1);
int inherited_ctor_static_controls() {
    return inherited_ctor_static_value.b + inherited_ctor_thread_value.b;
}
int conditional_deref_assignment(bool b) {
    ConditionalDerefPair first, second;
    auto* p = &first;
    auto* q = &second;
    *(b ? p : q) = ConditionalDerefPair{};
    // expected-warning@+1 {{read before definite initialization of 'first.second'}}
    return first.second;
}
struct NullableNewDmiObject {
    static void* operator new(__SIZE_TYPE__) noexcept;
    NullableNewDmiObject(int) noexcept;
};
struct NullableNewDmiHolder {
    // expected-warning@+1 {{read before definite initialization of 'value.later'}}
    int n = ((void)new NullableNewDmiObject(later = 1), later);
    int later;
};
int nullable_new_dmi_test() {
    NullableNewDmiHolder value{};
    return value.later;
}
struct ThrowingNewDmiObject {
    static void* operator new(__SIZE_TYPE__);
    ThrowingNewDmiObject(int) noexcept;
};
struct ThrowingNewDmiHolder {
    int n = ((void)new ThrowingNewDmiObject(later = 1), later);
    int later;
};
int throwing_new_dmi_test() {
    int x;
    try { ThrowingNewDmiHolder value{}; x = 1; }
    catch (...) {}
    // expected-warning@+1 {{read before definite initialization of 'x'}}
    return x;
}
struct ConditionalConditionThrowHolder {
    int first = ((throw 1, false) ? 0 : 1);
    int second = later;
    int later = 1;
};
int conditional_condition_throw_test() {
    try { ConditionalConditionThrowHolder value{}; }
    catch (...) { return 1; }
    return 1;
}
[[noreturn]] bool conditional_condition_stop() noexcept;
struct ConditionalConditionNoexceptHolder {
    int first = conditional_condition_stop() ? 0 : 1;
    int second = later;
    int later = 1;
};
int conditional_condition_noexcept_test() {
    ConditionalConditionNoexceptHolder value{};
    return value.second;
}
bool conditional_condition_reachable() noexcept;
struct ConditionalConditionReachableHolder {
    int first = conditional_condition_reachable() ? 0 : 1;
    // expected-warning@+1 {{read before definite initialization of 'value.later'}}
    int second = later + 1;
    int later;
};
int conditional_condition_reachable_test() {
    ConditionalConditionReachableHolder value{};
    return value.second;
}
int dmi_call_argument_consumer(int);
struct DmiCallArgumentThrowHolder {
    int first = dmi_call_argument_consumer((throw 1, 0));
    int second = later;
    int later = 1;
};
int dmi_call_argument_throw_test() {
    try { DmiCallArgumentThrowHolder value{}; }
    catch (...) { return 1; }
    return 1;
}
struct DmiConstructorArgumentThrow {
    DmiConstructorArgumentThrow(int) noexcept;
};
struct DmiConstructorArgumentThrowHolder {
    DmiConstructorArgumentThrow first = DmiConstructorArgumentThrow((throw 1, 0));
    int second = later;
    int later = 1;
};
int dmi_constructor_argument_throw_test() {
    try { DmiConstructorArgumentThrowHolder value{}; }
    catch (...) { return 1; }
    return 1;
}
[[noreturn]] int dmi_noreturn_noexcept_argument() noexcept;
int dmi_indirect_consumer(int);
struct DmiNoexceptNoreturnArgumentHolder {
    int first = dmi_indirect_consumer(dmi_noreturn_noexcept_argument());
    int second = later;
    int later = 1;
};
int dmi_noreturn_noexcept_argument_test() {
    try { DmiNoexceptNoreturnArgumentHolder value{}; }
    catch (...) { return 1; }
    return 1;
}
using DmiIndirectFunction = int (*)(int);
extern DmiIndirectFunction dmi_indirect_function;
struct DmiIndirectArgumentThrowHolder {
    int first = dmi_indirect_function((throw 1, 0));
    int second = later;
    int later = 1;
};
int dmi_indirect_argument_throw_test() {
    try { DmiIndirectArgumentThrowHolder value{}; }
    catch (...) { return 1; }
    return 1;
}
int dmi_call_termination_consumer(int);
[[noreturn]] int dmi_call_termination_stop() noexcept;
struct DmiCallTerminationHolder {
    int first = dmi_call_termination_consumer(dmi_call_termination_stop());
    int second = later;
    int later = 1;
};
int dmi_call_termination_test() {
    int x;
    try { DmiCallTerminationHolder value{}; x = 1; }
    catch (...) { return x; }
    return 1;
}
struct DmiDestinationStopObject {
    struct Part {
        Part& operator=(const Part&);
    } value;
    DmiDestinationStopObject& operator=(const DmiDestinationStopObject&) = default;
};
DmiDestinationStopObject dmi_destination_stop_object;
struct DmiDestinationStopHolder {
    int first = (((dmi_call_termination_stop(), dmi_destination_stop_object) =
                  DmiDestinationStopObject{}),
                 1);
};
int dmi_destination_stop_test() {
    int x;
    try { DmiDestinationStopHolder value{}; x = 1; }
    catch (...) { return x; }
    return 1;
}
struct UnevaluatedBuiltinDmiHolder {
    int first = __builtin_constant_p(later + 1);
    int later;
};
int unevaluated_builtin_dmi_test() {
    UnevaluatedBuiltinDmiHolder value{};
    return value.first;
}
struct AddressTerminationDmiHolder {
    int* pointer = &(dmi_call_termination_stop(), later);
    int second = later;
    int later;
};
int address_termination_dmi_test() {
    AddressTerminationDmiHolder value{};
    return value.pointer != nullptr;
}
struct ConditionalPointerWrite { int x; };
struct ArithmeticTerminationHolder {
    int first = 1 + (throw 1, 0);
    int second = later;
    int later = 1;
};
int arithmetic_termination_test() {
    try { ArithmeticTerminationHolder value{}; }
    catch (...) { return 1; }
    return 1;
}
struct DeleteDmiThrowObject { ~DeleteDmiThrowObject() noexcept(false); };
struct DeleteDmiThrowHolder {
    DeleteDmiThrowObject* pointer;
    int first = (delete pointer, 0);
};
int delete_dmi_throw_test(DeleteDmiThrowObject* pointer) {
    int x;
    try { DeleteDmiThrowHolder value{pointer}; x = 1; }
    catch (...) {}
    // expected-warning@+1 {{read before definite initialization of 'x'}}
    return x;
}
struct DeleteDmiNoexceptObject { ~DeleteDmiNoexceptObject() noexcept; };
struct DeleteDmiNoexceptHolder {
    DeleteDmiNoexceptObject* pointer;
    int first = (delete pointer, 0);
};
int delete_dmi_noexcept_test(DeleteDmiNoexceptObject* pointer) {
    int x;
    try { DeleteDmiNoexceptHolder value{pointer}; x = 1; }
    catch (...) {}
    return x;
}
struct DeleteDmiNullHolder {
    DeleteDmiThrowObject* pointer = nullptr;
    int first = (delete pointer, 0);
};
int delete_dmi_null_test() {
    DeleteDmiNullHolder value{};
    return value.first;
}
struct DynamicCastDmiBase { virtual ~DynamicCastDmiBase() = default; };
struct DynamicCastDmiDerived : DynamicCastDmiBase {};
struct DynamicCastDmiHolder {
    DynamicCastDmiBase& base;
    DynamicCastDmiDerived& derived = dynamic_cast<DynamicCastDmiDerived&>(base);
};
int dynamic_cast_dmi_reference_test(DynamicCastDmiBase& base) {
    int x;
    try { DynamicCastDmiHolder value{base}; x = 1; }
    catch (...) {}
    // expected-warning@+1 {{read before definite initialization of 'x'}}
    return x;
}
struct DynamicCastDmiPointerHolder {
    DynamicCastDmiBase* base;
    DynamicCastDmiDerived* derived = dynamic_cast<DynamicCastDmiDerived*>(base);
};
int dynamic_cast_dmi_pointer_test(DynamicCastDmiBase* base) {
    int x;
    try { DynamicCastDmiPointerHolder value{base}; x = 1; }
    catch (...) {}
    return x;
}
struct DynamicCastDmiUpcastHolder {
    DynamicCastDmiDerived& derived;
    DynamicCastDmiBase& base = dynamic_cast<DynamicCastDmiBase&>(derived);
};
int dynamic_cast_dmi_upcast_test(DynamicCastDmiDerived& derived) {
    int x;
    try { DynamicCastDmiUpcastHolder value{derived}; x = 1; }
    catch (...) {}
    return x;
}
struct AssignmentTerminationDmiHolder {
    int first = ((throw 1, later) = 0);
    int second = later;
    int later = 1;
};
struct CompoundAssignmentTerminationDmiHolder {
    int first = ((throw 1, later) += 1);
    int second = later;
    int later = 1;
};
int assignment_termination_dmi_test() {
    try { AssignmentTerminationDmiHolder value{}; }
    catch (...) { return 1; }
    return 1;
}
int compound_assignment_termination_dmi_test() {
    try { CompoundAssignmentTerminationDmiHolder value{}; }
    catch (...) { return 1; }
    return 1;
}
int conditional_pointer_write_same(bool b) {
    ConditionalPointerWrite value;
    auto* p = &value;
    auto* q = &value;
    (b ? p : q)->x = 1;
    return value.x;
}
int conditional_pointer_write_distinct(bool b) {
    ConditionalPointerWrite first, second;
    auto* p = &first;
    auto* q = &second;
    (b ? p : q)->x = 1;
    // expected-warning@+1 {{read before definite initialization of 'first.x'}}
    return first.x;
}

bool tracked_pointer_dmi_flag();
[[noreturn]] int* tracked_pointer_dmi_stop() noexcept;
struct TrackedPointerDmiDirect {
    // expected-warning@+1 {{read before definite initialization of 'direct.later'}}
    int first = *(true ? &later : &later);
    int later = 1;
};
struct TrackedPointerDmiNegative {
    int a = 1;
    int first = *(false ? &later : &a);
    int later = 1;
};
struct TrackedPointerDmiDynamic {
    int a = 1;
    // expected-warning@+1 {{read before definite initialization of 'value.later'}}
    int first = *(tracked_pointer_dmi_flag() ? &later : &a);
    int later = 1;
};
struct TrackedPointerDmiNested {
    struct Item { int x; } a{};
    // expected-warning@+1 {{read before definite initialization of 'nested.z.x'}}
    int first = (*(tracked_pointer_dmi_flag() ? &a : &z)).x;
    Item z;
};
struct TrackedPointerDmiArrow {
    struct Item { int x; } a{};
    // expected-warning@+1 {{read before definite initialization of 'arrow.z.x'}}
    int first = (tracked_pointer_dmi_flag() ? &a : &z)->x;
    Item z;
};
struct TrackedPointerDmiNoreturn {
    int first = (*(tracked_pointer_dmi_flag() ? &a : tracked_pointer_dmi_stop()) = 1, a);
    int a;
};
bool tracked_pointer_cleanup_flag() noexcept;
[[noreturn]] int* tracked_pointer_cleanup_stop() noexcept;
struct TrackedPointerCleanupConditional {
    int a = 1;
    int b = *(tracked_pointer_cleanup_flag()
                 ? (DtorTemporaryTest{}, tracked_pointer_cleanup_stop())
                 : &a);
};
int tracked_pointer_cleanup_conditional_test() {
    int x;
    try {
        TrackedPointerCleanupConditional value{};
        x = 1;
    } catch (...) {
        return x;
    }
    return 1;
}
struct TrackedCommaPointerItem { int k; };
int tracked_comma_pointer_arrow(bool flag) {
    TrackedCommaPointerItem x, y{};
    auto* p = &x;
    // expected-warning@+1 {{read before definite initialization of 'x.k'}}
    return (flag ? (void(), p) : &y)->k;
}
TrackedCommaPointerItem tracked_comma_pointer_copy(bool flag) {
    TrackedCommaPointerItem x, y{};
    auto* p = &x;
    // expected-warning@+1 {{read before definite initialization of 'x.k'}}
    return *(flag ? (void(), p) : &y);
}
int tracked_comma_pointer_scalar(bool flag) {
    int x, y = 0;
    auto* const p = &x;
    // expected-warning@+1 {{read before definite initialization of 'x'}}
    return *(flag ? (void(), p) : &y);
}
int tracked_comma_pointer_scalar_live(bool flag) {
    int x, y = 0;
    auto* const p = &x;
    return *(flag ? (x = 1, p) : &y);
}
int tracked_comma_pointer_rebound(bool flag) {
    int x, y = 0;
    auto* p = &x;
    (void(), p) = &y;
    return *(flag ? (void(), p) : &y);
}
struct TrackedTerminatingArrow {
    int first = (throw 1, this)->later;
    int second = later;
    int later = 1;
};
struct TrackedTerminatingDot {
    int first = (throw 1, *this).later;
    int second = later;
    int later = 1;
};
struct TrackedLiveMember {
    // expected-warning@+1 {{read before definite initialization of 'value.later'}}
    int first = (void(), this)->later;
    int later = 1;
};
void tracked_terminating_member_cases() {
    try {
        TrackedTerminatingArrow arrow{};
    } catch (...) {}
    try {
        TrackedTerminatingDot dot{};
    } catch (...) {}
    TrackedLiveMember value{};
}
struct TrackedGNUCopyI {
    int x;
    explicit operator bool() const { return false; }
};
struct TrackedGNUCopySource {
    TrackedGNUCopyI a{};
    // expected-warning@+1 {{read before definite initialization of 'value.b.x'}}
    TrackedGNUCopyI out = a ?: b;
    TrackedGNUCopyI b;
};
struct TrackedGNUCopyInitialized {
    TrackedGNUCopyI a{}, b{};
    TrackedGNUCopyI out = a ?: b;
};
struct TrackedGNUAssignDeadTrue {
    bool flag;
    int first = ((flag ? (throw 1, later) : later) = 1);
    int second = later;
    int later;
};
struct TrackedGNUAssignDeadFalse {
    bool flag;
    int first = ((flag ? later : (throw 1, later)) = 1);
    int second = later;
    int later;
};
struct TrackedGNUAssignDistinct {
    bool flag;
    int first = ((flag ? other : later) = 1);
    // expected-warning@+1 {{read before definite initialization of 'value2.later'}}
    int second = later;
    int later, other;
};
void tracked_gnu_copy_assignment_cases(bool flag) {
    TrackedGNUCopySource value{};
    TrackedGNUCopyInitialized initialized{};
    try { TrackedGNUAssignDeadTrue dead_true{flag}; } catch (...) {}
    try { TrackedGNUAssignDeadFalse dead_false{flag}; } catch (...) {}
    TrackedGNUAssignDistinct value2{flag};
}
struct TrackedPendingDeadArm {
    bool flag;
    int first = ((flag ? (DtorTemporaryTest{}, tracked_pointer_cleanup_stop(), later)
                       : later) = 1);
    int second = later;
    int later;
};
struct TrackedPendingBothDead {
    bool flag;
    int first = ((flag ? (DtorTemporaryTest{}, tracked_pointer_cleanup_stop(), later)
                       : (tracked_pointer_cleanup_stop(), later)) = 1);
    int second = later;
    int later;
};
void tracked_pending_assignment_cases(bool flag) {
    try { TrackedPendingDeadArm value{flag}; } catch (...) {}
    try { TrackedPendingBothDead value{flag}; } catch (...) {}
}
struct TrackedMaterializedTerminationValue { int n; };
struct TrackedMaterializedTermination {
    int first =
        TrackedMaterializedTerminationValue{(throw 1, 0)}.n;
    int second = later;
    int later = 1;
};
bool tracked_materialized_flag();
struct TrackedMaterializedNontermination {
    int first =
        TrackedMaterializedTerminationValue{(tracked_materialized_flag() ? throw 1 : 0)}.n;
    // expected-warning@+1 {{read before definite initialization of 'value.later'}}
    int second = later;
    int later;
};
void tracked_materialized_termination_cases() {
    try { TrackedMaterializedTermination value{}; } catch (...) {}
    TrackedMaterializedNontermination value{};
}
struct TrackedArrowAssignment {
    int first = ((true ? this : this)->later = 1);
    int second = later;
    int later;
};
struct TrackedArrowProjectedAssignment {
    bool flag;
    int first = ((flag ? this : this)->later.value = 1);
    int second = later.value;
    ConditionalDerefValue later;
};
struct TrackedArrowCompoundAssignment {
    bool flag;
    // expected-warning@+1 {{read before definite initialization of 'compound.later'}}
    int first = ((flag ? this : this)->later += 1);
    int second = later;
    int later;
};
void tracked_arrow_assignment_cases(bool flag) {
    TrackedArrowAssignment plain{};
    TrackedArrowProjectedAssignment projected{flag};
    TrackedArrowCompoundAssignment compound{flag};
    (void)plain;
    (void)projected;
    (void)compound;
}
int tracked_nested_gnu_pointer_read(bool flag) {
    int x, y = 0;
    auto* const p = &x;
    auto* const q = &y;
    // expected-warning@+1 {{read before definite initialization of 'x'}}
    return *(flag ? (p ?: q) : &y);
}
int tracked_nested_gnu_arrow_read(bool flag) {
    ConditionalDerefValue x, y{};
    auto* const p = &x;
    auto* const q = &y;
    // expected-warning@+1 {{read before definite initialization of 'x.value'}}
    return (flag ? (p ?: q) : &y)->value;
}
ConditionalDerefValue tracked_nested_gnu_copy_read(bool flag) {
    ConditionalDerefValue x, y{};
    auto* const p = &x;
    auto* const q = &y;
    // expected-warning@+1 {{read before definite initialization of 'x.value'}}
    return *(flag ? (p ?: q) : &y);
}
struct TrackedArrayThrowingDefault {
    TrackedArrayThrowingDefault(int = (throw 1, 0)) {}
};
struct TrackedZeroArrayDefault {
    TrackedArrayThrowingDefault* items = new TrackedArrayThrowingDefault[0];
    // expected-warning@+1 {{read before definite initialization of 'zero.later'}}
    int second = later;
    int later = 1;
};
struct TrackedDynamicArrayDefault {
    unsigned count;
    TrackedArrayThrowingDefault* items = new TrackedArrayThrowingDefault[count];
    // expected-warning@+1 {{read before definite initialization of 'dynamic.later'}}
    int second = later;
    int later = 1;
};
struct TrackedPositiveArrayDefault {
    TrackedArrayThrowingDefault* items = new TrackedArrayThrowingDefault[1];
    int second = later;
    int later = 1;
};
struct TrackedExplicitArrayInitializer {
    unsigned count;
    int* items = new int[count]{(throw 1, 0)};
    int second = later;
    int later = 1;
};
struct TrackedSubscriptIndexThrow {
    int first = (&later)[(throw 1, 0)];
    int second = later;
    int later = 1;
};
struct TrackedSubscriptBaseThrow {
    int first = (throw 1, &later)[later];
    int second = later;
    int later = 1;
};
struct TrackedSubscriptReversedThrow {
    int* ptr;
    int first = (throw 1, 0)[ptr];
    int second = later;
    int later = 1;
};
struct TrackedOrdinarySubscript {
    int* ptr;
    int first = ptr[0];
    // expected-warning@+1 {{read before definite initialization of 'ordinary.later'}}
    int second = later;
    int later = 1;
};
struct TrackedConditionalArrayInitializer {
    unsigned count;
    bool flag;
    int* items = new int[count]{flag ? throw 1 : 1};
    // expected-warning@+1 {{read before definite initialization of 'conditional.later'}}
    int second = later;
    int later = 1;
};
struct TrackedPositiveArrayTemporary {
    ~TrackedPositiveArrayTemporary() noexcept(false);
};
[[noreturn]] int tracked_positive_array_stop() noexcept;
struct TrackedPositiveArrayElement {
    static void* operator new[](unsigned long) noexcept;
    TrackedPositiveArrayElement(
        int = (TrackedPositiveArrayTemporary{}, tracked_positive_array_stop())) noexcept;
};
struct TrackedPositiveArrayHolder {
    unsigned count;
    TrackedPositiveArrayElement* items = new TrackedPositiveArrayElement[1];
};
struct TrackedTemporaryPair {
    int a;
    int b;
};
struct TrackedListConstructor {
    TrackedListConstructor(int, int);
};
struct TrackedListConstructorThrow {
    int first = (TrackedListConstructor{(throw 1, 0), later}, 0);
    int second = later;
    int later = 1;
};
struct TrackedParenConstructorThrow {
    // expected-warning@+1 {{read before definite initialization of 'paren_ctor.later'}}
    int first = (TrackedListConstructor((throw 1, 0), later), 0);
    int second = later;
    int later = 1;
};
struct TrackedListConstructorReachable {
    // expected-warning@+1 {{read before definite initialization of 'list_ctor.later'}}
    int first = (TrackedListConstructor{0, later}, 0);
    // expected-warning@+1 {{read before definite initialization of 'list_ctor.later'}}
    int second = later;
    int later = 1;
};
struct TrackedNoReturnNoexcept {
    [[noreturn]] TrackedNoReturnNoexcept() noexcept;
};
struct TrackedNoReturnMayThrow {
    [[noreturn]] TrackedNoReturnMayThrow();
};
struct TrackedNoReturnArgument {
    [[noreturn]] TrackedNoReturnArgument(int) noexcept;
};
struct TrackedNoReturnNoexceptMember {
    int first = (TrackedNoReturnNoexcept{}, 0);
    int second = later;
    int later = 1;
};
struct TrackedNoReturnMayThrowMember {
    int first = (TrackedNoReturnMayThrow{}, 0);
    int second = later;
    int later = 1;
};
struct TrackedNoReturnArgumentMember {
    // expected-warning@+1 {{read before definite initialization of 'noreturn_arg.later'}}
    int first = (TrackedNoReturnArgument{later}, 0);
    int second = later;
    int later = 1;
};
struct TrackedNoReturnTemporaryDestructor {
    [[noreturn]] ~TrackedNoReturnTemporaryDestructor() noexcept;
};
struct TrackedNoReturnDestructorMember {
    int first = (TrackedNoReturnTemporaryDestructor{}, 0);
    int second = later;
    int later = 1;
};
struct TrackedNoReturnDestructorRead {
    // expected-warning@+1 {{read before definite initialization of 'dtor_read.later'}}
    int first = (TrackedNoReturnTemporaryDestructor{}, later);
    int second = later;
    int later = 1;
};
struct TrackedNoReturnDestructorConditional {
    bool flag;
    int first = flag ? (TrackedNoReturnTemporaryDestructor{}, 0) : 0;
    // expected-warning@+1 {{read before definite initialization of 'dtor_conditional.later'}}
    int second = later;
    int later = 1;
};
struct TrackedTypeidPolymorphic {
    virtual ~TrackedTypeidPolymorphic() = default;
};
struct TrackedEvaluatedTypeidThrow {
    TrackedTypeidPolymorphic* pointer;
    const TypeInfo& info = typeid(*(throw 1, pointer));
    int second = later;
    int later = 1;
};
struct TrackedUnevaluatedTypeidThrow {
    int* pointer;
    const TypeInfo& info = typeid(*(throw 1, pointer));
    // expected-warning@+1 {{read before definite initialization of 'unevaluated.later'}}
    int second = later;
    int later = 1;
};
struct TrackedCleanupMixedArms {
    bool flag;
    int first = (flag ? (later = 1, TrackedPositiveArrayTemporary{}, 0)
                      : (TrackedNoReturnTemporaryDestructor{}, 0),
                 // expected-warning@+1 {{read before definite initialization of 'mixed.later'}}
                 later);
    int second = later;
    int later;
};
struct TrackedNestedCleanupStop {
    [[noreturn]] ~TrackedNestedCleanupStop() noexcept;
};
struct TrackedNestedCleanupInner {
    int first = (TrackedNestedCleanupStop{}, 0);
    int second = later;
    int later = 1;
};
struct TrackedNestedCleanupOuter {
    TrackedNestedCleanupInner inner{};
    int sibling = later;
    int later = 1;
};
struct TrackedNestedCleanupMid {
    TrackedNestedCleanupInner inner;
    int sibling = later;
    int later;
};
struct TrackedNestedCleanupDeep {
    TrackedNestedCleanupMid mid = {{}};
    int sibling = later;
    int later;
};
struct TrackedNestedCleanupLive {
    bool flag;
    int first = flag ? (TrackedNestedCleanupStop{}, 0) : 0;
    // expected-warning@+1 {{read before definite initialization of 'live.later'}}
    int second = later;
    int later = 1;
};
bool tracked_alive_flag();
struct TrackedDynamicNestedCleanupInner {
    int first = tracked_alive_flag() ? (TrackedNestedCleanupStop{}, 0) : 0;
    // expected-warning@+1 {{read before definite initialization of 'value.mid.inner.later'}}
    int second = later;
    int later;
};
struct TrackedDynamicNestedCleanupMid {
    TrackedDynamicNestedCleanupInner inner;
    // expected-warning@+1 {{read before definite initialization of 'value.mid.later'}}
    int second = later;
    int later;
};
struct TrackedDynamicNestedCleanupOuter {
    TrackedDynamicNestedCleanupMid mid = {{}};
    // expected-warning@+1 {{read before definite initialization of 'value.later'}}
    int second = later;
    int later;
};
struct TrackedShiftThrowingLeft {
    int first = ((throw 1, 0) << later);
    int later = 1;
};
struct TrackedShiftRightThrowingLeft {
    int first = ((throw 1, 0) >> later);
    int later = 1;
};
struct TrackedShiftReachableRight {
    // expected-warning@+1 {{read before definite initialization of 'value.later'}}
    int first = (1 >> later);
    int later = 1;
};
struct TrackedShiftThrowingRight {
    // expected-warning@+1 {{read before definite initialization of 'value.later'}}
    int first = (later << (throw 1, 0));
    int later = 1;
};
struct TrackedShiftWritingLeft {
    int first = ((later = 1) << later);
    int later;
};
struct TrackedShiftTemporaryLeft {
    // expected-warning@+1 {{read before definite initialization of 'value.later'}}
    int first = ((TrackedNestedCleanupStop{}, 0) << later);
    int later = 1;
};
struct TrackedDeleteMandatory {
    int first = (delete new TrackedNestedCleanupStop, 0);
    int second = later;
    int later = 1;
};
struct TrackedDeleteSameExpression {
    int first = (delete new TrackedNestedCleanupStop, later);
    int later = 1;
};
struct TrackedDeletePointer {
    TrackedNestedCleanupStop* pointer;
    int first = (delete pointer, 0);
    // expected-warning@+1 {{read before definite initialization of 'value.later'}}
    int second = later;
    int later;
};
struct TrackedDeleteNothrow {
    int first = (delete new (std::nothrow) TrackedNestedCleanupStop, 0);
    // expected-warning@+1 {{read before definite initialization of 'value.later'}}
    int second = later;
    int later;
};
struct TrackedDeleteArrayPositive {
    int first = (delete[] new TrackedNestedCleanupStop[1], 0);
    int second = later;
    int later;
};
struct TrackedDeleteArrayZero {
    int first = (delete[] new TrackedNestedCleanupStop[0], 0);
    // expected-warning@+1 {{read before definite initialization of 'value.later'}}
    int second = later;
    int later;
};
struct TrackedDeleteArrayDynamic {
    unsigned count;
    int first = (delete[] new TrackedNestedCleanupStop[count], 0);
    // expected-warning@+1 {{read before definite initialization of 'value.later'}}
    int second = later;
    int later;
};
struct TrackedOverloadedBox {
    TrackedOverloadedBox& operator=(int);
    TrackedOverloadedBox& operator+=(int);
};
TrackedOverloadedBox& tracked_choose_box(int);
struct TrackedOverloadedAssignment {
    int first = (tracked_choose_box(later) = (later = 1), 0);
    int later;
};
struct TrackedOverloadedCompound {
    int first = (tracked_choose_box(later) += (later = 1), 0);
    int later;
};
struct TrackedOverloadedExplicit {
    // expected-warning@+1 {{read before definite initialization of 'explicit_call.later'}}
    int first = (tracked_choose_box(later).operator=(later = 1), 0);
    int later;
};
struct TrackedOverloadedTerminating {
    int first = (tracked_choose_box(later) = (throw 1, 0), 0);
    int later;
};
TrackedOverloadedBox& tracked_choose_box_noexcept(int) noexcept;
struct TrackedOverloadedHandler {
    int first = (tracked_choose_box_noexcept(1) = 1, 0);
};
struct TrackedOperatorToken {
    int operator[](int);
    int operator()(int);
};
struct TrackedOperatorCommaToken {};
int operator,(TrackedOperatorCommaToken, int);
TrackedOperatorCommaToken operator<<(TrackedOperatorCommaToken, int);
TrackedOperatorToken operator<<(TrackedOperatorToken, int);
TrackedOperatorToken operator>>(TrackedOperatorToken, int);
TrackedOperatorToken operator&&(TrackedOperatorToken, int);
TrackedOperatorToken operator||(TrackedOperatorToken, int);
TrackedOperatorToken tracked_operator_explicit(TrackedOperatorToken, int);
struct TrackedOperatorCommaTermination {
    int first = ((throw 1, TrackedOperatorCommaToken{}), later);
    int later = 1;
};
struct TrackedOperatorLiveCall {
    int first = (tracked_operator_explicit(TrackedOperatorToken{}, 1), 0);
};
struct TrackedGnuProjectionI {
    int x;
    explicit operator bool() const { return false; }
};
struct TrackedGnuProjectionS {
    TrackedGnuProjectionI a{};
    // expected-warning@+1 {{read before definite initialization of 'value.b.x'}}
    int out = (a ?: b).x;
    TrackedGnuProjectionI b;
    explicit operator bool() const { return false; }
};
struct TrackedGnuProjectionNested {
    TrackedGnuProjectionS a{};
    // expected-warning@+1 {{read before definite initialization of 'nested.b.a.x'}}
    int out = (a ?: b).a.x;
    TrackedGnuProjectionS b;
};
struct TrackedGnuProjectionTerminating {
    TrackedGnuProjectionI a{};
    int out = ((throw 1, a) ?: b).x;
    TrackedGnuProjectionI b;
};
struct TrackedGnuProjectionCleanI {
    int x = 1;
    constexpr explicit operator bool() const noexcept { return true; }
};
struct TrackedGnuProjectionClean {
    TrackedGnuProjectionCleanI a{}, b{};
    int out = (a ?: b).x;
};
struct TrackedGnuProjectionThrowI {
    int x = 1;
    explicit operator bool() const;
};
struct TrackedGnuProjectionThrow {
    TrackedGnuProjectionThrowI a{}, b{};
    int out = (a ?: b).x;
};
struct TrackedGnuProjectionFalse {
    int x;
    constexpr explicit operator bool() const noexcept { return false; }
};
struct TrackedGnuProjectionVirtual {
    int x;
    virtual constexpr explicit operator bool() const noexcept { return true; }
};
struct TrackedGnuProjectionNonliteral {
    int x;
    constexpr explicit operator bool() const noexcept { return x > 0; }
};
struct TrackedGnuProjectionOverloadedBool {
    int x;
    constexpr explicit operator bool() const noexcept { return true; }
    constexpr explicit operator bool() noexcept { return false; }
};
struct TrackedGnuProjectionBoolControls {
    TrackedGnuProjectionFalse a{};
    // expected-warning@+1 {{read before definite initialization of 'controls.b.x'}}
    int false_out = (a ?: b).x;
    TrackedGnuProjectionFalse b;
    TrackedGnuProjectionVirtual va{};
    // expected-warning@+1 {{read before definite initialization of 'controls.vb.x'}}
    int virtual_out = (va ?: vb).x;
    TrackedGnuProjectionVirtual vb;
    TrackedGnuProjectionNonliteral na{};
    // expected-warning@+1 {{read before definite initialization of 'controls.nb.x'}}
    int nonliteral_out = (na ?: nb).x;
    TrackedGnuProjectionNonliteral nb;
    TrackedGnuProjectionOverloadedBool oa{};
    // expected-warning@+1 {{read before definite initialization of 'controls.ob.x'}}
    int overloaded_out = (oa ?: ob).x;
    TrackedGnuProjectionOverloadedBool ob;
};
struct TrackedGnuCopyThrowI {
    int n;
    explicit operator bool() const;
};
struct TrackedGnuCopyThrow {
    TrackedGnuCopyThrowI a{};
    TrackedGnuCopyThrowI out = a ?: a;
};
struct TrackedGnuCopyNoexceptI {
    int n;
    explicit operator bool() const noexcept;
};
struct TrackedGnuCopyNoexcept {
    TrackedGnuCopyNoexceptI a{};
    TrackedGnuCopyNoexceptI out = a ?: a;
};
struct TrackedGnuCopyNoReturnI {
    int n;
    [[noreturn]] explicit operator bool() const noexcept;
};
struct TrackedGnuCopyNoReturn {
    TrackedGnuCopyNoReturnI a{};
    TrackedGnuCopyNoReturnI out = a ?: b;
    int second = later;
    int later;
    TrackedGnuCopyNoReturnI b;
};
struct TrackedGnuCopyConstTrueI {
    int n;
    constexpr explicit operator bool() const noexcept { return true; }
};
struct TrackedGnuCopyConstTrue {
    TrackedGnuCopyConstTrueI a{};
    TrackedGnuCopyConstTrueI out = a ?: b;
    TrackedGnuCopyConstTrueI b;
};
struct TrackedGnuCopyConstFalseI {
    int n;
    constexpr explicit operator bool() const noexcept { return false; }
};
struct TrackedGnuCopyConstFalse {
    TrackedGnuCopyConstFalseI a{};
    // expected-warning@+1 {{read before definite initialization of 'copy_value.b.n'}}
    TrackedGnuCopyConstFalseI out = a ?: b;
    TrackedGnuCopyConstFalseI b;
};
struct TrackedGnuDiscardedThrowI {
    int n;
    explicit operator bool() const;
};
struct TrackedGnuDiscardedThrow {
    TrackedGnuDiscardedThrowI a{};
    int n = ((a ?: a), 0);
};
struct TrackedGnuScalarThrow {
    int n = 0 ?: (throw 1, 0);
    int second = later;
    int later;
};
struct TrackedOperatorShiftLeft {
    int first = (((throw 1, TrackedOperatorToken{}) << later), 0);
    int later = 1;
};
struct TrackedOperatorShiftRight {
    int first = (((throw 1, TrackedOperatorToken{}) >> later), 0);
    int later = 1;
};
struct TrackedOperatorSubscript {
    int first = ((throw 1, TrackedOperatorToken{})[later]);
    int later = 1;
};
struct TrackedOperatorCall {
    int first = (throw 1, TrackedOperatorToken{})(later);
    int later = 1;
};
struct TrackedOperatorLogical {
    // expected-warning@+1 {{read before definite initialization of 'logical.later'}}
    int first = ((TrackedOperatorToken{} && later), 0);
    int later;
};
struct TrackedOperatorExplicit {
    // expected-warning@+1 {{read before definite initialization of 'explicit_call.later'}}
    int first = (operator<<((throw 1, TrackedOperatorToken{}), later), 0);
    int later = 1;
};
struct TrackedNestedThrowDestructor {
    [[noreturn]] ~TrackedNestedThrowDestructor() noexcept(false);
};
struct TrackedNestedThrowInner {
    int first = (TrackedNestedThrowDestructor{}, 0);
};
struct TrackedNestedThrowOuter {
    TrackedNestedThrowInner inner{};
};
struct TrackedTemporaryInitializerList {
    int first = (TrackedTemporaryPair{(throw 1, 0), later}, 0);
    int second = later;
    int later = 1;
};
struct TrackedTemporaryParenInitializer {
    int first = (TrackedTemporaryPair((throw 1, 0), later), 0);
    int second = later;
    int later = 1;
};
struct TrackedTemporaryReachableInitializer {
    // expected-warning@+1 {{read before definite initialization of 'reachable.later'}}
    int first = (TrackedTemporaryPair{0, later}, 0);
    // expected-warning@+1 {{read before definite initialization of 'reachable.later'}}
    int second = later;
    int later = 1;
};
struct TrackedProjectedConditionalRead {
    bool flag;
    TrackedTemporaryPair p{};
    int first = (flag ? (throw 1, p) : (later = 1, p)).a;
    int second = later;
    int later;
};
struct TrackedProjectionThrowArm {
    ~TrackedProjectionThrowArm() noexcept(false);
};
[[noreturn]] void tracked_projection_stop() noexcept;
struct TrackedProjectionCatchRead {
    bool flag;
    TrackedTemporaryPair p{};
    int first = (flag ? (TrackedProjectionThrowArm{}, tracked_projection_stop(), p) : p).a;
};
int tracked_positive_array_nullable_case(unsigned count) {
    int x;
    try {
        TrackedPositiveArrayHolder holder{count};
        x = 1;
    } catch (...) {}
    return x;
}
void tracked_array_and_subscript_termination_cases(unsigned count) {
    try {
        TrackedZeroArrayDefault zero{};
        (void)zero;
    } catch (...) {}
    try {
        TrackedDynamicArrayDefault dynamic{count};
        (void)dynamic;
    } catch (...) {}
    try {
        TrackedPositiveArrayDefault positive{};
        (void)positive;
    } catch (...) {}
    try {
        TrackedExplicitArrayInitializer explicit_initializer{0};
        (void)explicit_initializer;
    } catch (...) {}
    TrackedConditionalArrayInitializer conditional{count, true};
    (void)conditional;
    try {
        TrackedSubscriptIndexThrow index{};
        (void)index;
    } catch (...) {}
    try {
        TrackedSubscriptBaseThrow base{};
        (void)base;
    } catch (...) {}
    try {
        TrackedSubscriptReversedThrow reversed{};
        (void)reversed;
    } catch (...) {}
    TrackedOrdinarySubscript ordinary{};
    (void)ordinary;
}
int tracked_temporary_and_projection_cases(bool flag) {
    try {
        TrackedListConstructorThrow list_ctor_throw{};
        (void)list_ctor_throw;
    } catch (...) {}
    try {
        TrackedParenConstructorThrow paren_ctor{};
        (void)paren_ctor;
    } catch (...) {}
    try {
        TrackedListConstructorReachable list_ctor{};
        (void)list_ctor;
    } catch (...) {}
    try {
        TrackedTemporaryInitializerList temporary{};
        (void)temporary;
    } catch (...) {}
    try {
        TrackedTemporaryParenInitializer temporary_paren{};
        (void)temporary_paren;
    } catch (...) {}
    TrackedTemporaryReachableInitializer reachable{};
    (void)reachable;
    try {
        TrackedProjectedConditionalRead projected_dynamic{flag};
        (void)projected_dynamic;
    } catch (...) {}
    int x;
    try {
        TrackedProjectionCatchRead projection{flag};
        x = 1;
    } catch (...) {}
    return x;
}
int tracked_noreturn_noexcept_case() {
    int x;
    try {
        TrackedNoReturnNoexceptMember no_throw{};
        x = 1;
    } catch (...) {}
    return x;
}
int tracked_noreturn_may_throw_case() {
    int x;
    try {
        TrackedNoReturnMayThrowMember may_throw{};
        x = 1;
    } catch (...) {}
    // expected-warning@+1 {{read before definite initialization of 'x'}}
    int first = x;
    (void)first;
    // expected-warning@+1 {{read before definite initialization of 'x'}}
    return x;
}
void tracked_noreturn_argument_case() {
    TrackedNoReturnArgumentMember noreturn_arg{};
    (void)noreturn_arg;
}
void tracked_noreturn_destructor_case() {
    TrackedNoReturnDestructorMember dtor{};
    (void)dtor;
}
void tracked_noreturn_destructor_read_case() {
    TrackedNoReturnDestructorRead dtor_read{};
    (void)dtor_read;
}
void tracked_noreturn_destructor_conditional_case(bool flag) {
    TrackedNoReturnDestructorConditional dtor_conditional{flag};
    (void)dtor_conditional;
    (void)flag;
}
void tracked_evaluated_typeid_case(TrackedTypeidPolymorphic* pointer) {
    try {
        TrackedEvaluatedTypeidThrow evaluated{pointer};
        (void)evaluated;
    } catch (...) {}
}
void tracked_unevaluated_typeid_case() {
    TrackedUnevaluatedTypeidThrow unevaluated{nullptr};
    (void)unevaluated;
}
void tracked_cleanup_mixed_case(bool flag) {
    TrackedCleanupMixedArms mixed{flag};
    (void)mixed;
}
void tracked_nested_cleanup_case() {
    TrackedNestedCleanupOuter value{};
    (void)value;
}
void tracked_nested_cleanup_deep_case() {
    TrackedNestedCleanupDeep deep{};
    (void)deep;
}
void tracked_nested_cleanup_live_case(bool flag) {
    TrackedNestedCleanupLive live{flag};
    (void)live;
}
void tracked_dynamic_nested_cleanup_case() {
    TrackedDynamicNestedCleanupOuter value{};
    (void)value;
}
void tracked_shift_throwing_left_case() {
    try {
        TrackedShiftThrowingLeft value{};
        (void)value;
    } catch (...) {}
}
void tracked_shift_right_throwing_left_case() {
    try {
        TrackedShiftRightThrowingLeft value{};
        (void)value;
    } catch (...) {}
}
void tracked_shift_reachable_right_case() {
    try {
        TrackedShiftReachableRight value{};
        (void)value;
    } catch (...) {}
}
void tracked_shift_throwing_right_case() {
    try {
        TrackedShiftThrowingRight value{};
        (void)value;
    } catch (...) {}
}
void tracked_shift_writing_left_case() {
    try {
        TrackedShiftWritingLeft value{};
        (void)value;
    } catch (...) {}
}
void tracked_shift_temporary_left_case() {
    try {
        TrackedShiftTemporaryLeft value{};
        (void)value;
    } catch (...) {}
}
void tracked_delete_mandatory_case() {
    try {
        TrackedDeleteMandatory value{};
        (void)value;
    } catch (...) {}
}
void tracked_delete_same_expression_case() {
    try {
        TrackedDeleteSameExpression value{};
        (void)value;
    } catch (...) {}
}
void tracked_delete_pointer_case(TrackedNestedCleanupStop* pointer) {
    try {
        TrackedDeletePointer value{pointer};
        (void)value;
    } catch (...) {}
}
void tracked_delete_nothrow_case() {
    try {
        TrackedDeleteNothrow value{};
        (void)value;
    } catch (...) {}
}
void tracked_delete_array_positive_case() {
    try {
        TrackedDeleteArrayPositive value{};
        (void)value;
    } catch (...) {}
}
void tracked_delete_array_zero_case() {
    try {
        TrackedDeleteArrayZero value{};
        (void)value;
    } catch (...) {}
}
void tracked_delete_array_dynamic_case(unsigned count) {
    try {
        TrackedDeleteArrayDynamic value{count};
        (void)value;
    } catch (...) {}
}
int tracked_address_conditional_case(bool flag) {
    int x, y = 0;
    auto* const pointer = &(flag ? x : y);
    // expected-warning@+1 {{read before definite initialization of 'x'}}
    return *pointer;
}
int tracked_address_initialized_between_case(bool flag) {
    int x, y = 0;
    auto* const pointer = &(flag ? x : y);
    x = 1;
    return *pointer;
}
struct TrackedAddressRecord {
    int value;
};
int tracked_address_field_case(bool flag) {
    TrackedAddressRecord x, y{};
    auto* const pointer = &(flag ? x : y);
    // expected-warning@+1 {{read before definite initialization of 'x.value'}}
    return pointer->value;
}
void tracked_overloaded_assignment_cases() {
    TrackedOverloadedAssignment assignment{};
    TrackedOverloadedCompound compound{};
    TrackedOverloadedExplicit explicit_call{};
    try {
        TrackedOverloadedTerminating terminating{};
        (void)terminating;
    } catch (...) {}
    (void)assignment;
    (void)compound;
    (void)explicit_call;
}
int tracked_overloaded_handler_case() {
    int x;
    try {
        TrackedOverloadedHandler value{};
        x = 1;
    } catch (...) {}
    // expected-warning@+1 {{read before definite initialization of 'x'}}
    return x;
}
void tracked_operator_ordering_cases() {
    try {
        TrackedOperatorShiftLeft left{};
        (void)left;
    } catch (...) {}
    try {
        TrackedOperatorShiftRight right{};
        (void)right;
    } catch (...) {}
    try {
        TrackedOperatorSubscript subscript{};
        (void)subscript;
    } catch (...) {}
    try {
        TrackedOperatorCall call{};
        (void)call;
    } catch (...) {}
    TrackedOperatorLogical logical{};
    TrackedOperatorExplicit explicit_call{};
    (void)logical;
    (void)explicit_call;
}
int tracked_operator_eh_case() {
    int x;
    try {
        TrackedOperatorLiveCall value{};
        x = 1;
    } catch (...) {}
    // expected-warning@+1 {{read before definite initialization of 'x'}}
    return x;
}
void tracked_operator_comma_case() {
    try {
        TrackedOperatorCommaTermination value{};
        (void)value;
    } catch (...) {}
}
void tracked_gnu_projection_cases() {
    TrackedGnuProjectionS value{};
    TrackedGnuProjectionNested nested{};
    try {
        TrackedGnuProjectionTerminating terminating{};
        (void)terminating;
    } catch (...) {}
    (void)value;
    (void)nested;
    TrackedGnuProjectionClean clean{};
    (void)clean;
    TrackedGnuProjectionBoolControls controls{};
    (void)controls;
    TrackedGnuCopyConstTrue true_copy{};
    TrackedGnuCopyConstFalse copy_value{};
    (void)true_copy;
    (void)copy_value;
}
int tracked_gnu_copy_eh_case() {
    int x;
    try {
        TrackedGnuCopyThrow value{};
        x = 1;
    } catch (...) {}
    // expected-warning@+1 {{read before definite initialization of 'x'}}
    return x;
}
int tracked_gnu_projection_eh_case() {
    int x;
    try {
        TrackedGnuProjectionThrow value{};
        x = 1;
    } catch (...) {}
    // expected-warning@+1 {{read before definite initialization of 'x'}}
    return x;
}
int tracked_gnu_copy_noexcept_case() {
    int x;
    try {
        TrackedGnuCopyNoexcept value{};
        x = 1;
    } catch (...) {}
    return x;
}
void tracked_gnu_copy_noreturn_case() {
    try {
        TrackedGnuCopyNoReturn value{};
        (void)value;
    } catch (...) {}
}
int tracked_gnu_discarded_case() {
    int x;
    try {
        TrackedGnuDiscardedThrow value{};
        x = 1;
    } catch (...) {}
    // expected-warning@+1 {{read before definite initialization of 'x'}}
    return x;
}
void tracked_gnu_scalar_throw_case() {
    try {
        TrackedGnuScalarThrow value{};
        (void)value;
    } catch (...) {}
}
int tracked_pointer_write_through_case(bool flag) {
    int x, y;
    auto* const pointer = &(flag ? x : y);
    *pointer = 1;
    return *pointer;
}
int tracked_pointer_distinct_write_case(bool flag) {
    int x, y;
    auto* const pointer = &(flag ? x : y);
    *pointer = 1;
    // expected-warning@+1 {{read before definite initialization of 'x'}}
    return x;
}
namespace tracked_conditional_pointer_review {
int one_branch(bool b, bool c) {
    int x, y = 0;
    auto* const pointer = &(b ? x : y);
    if (c) *pointer = 1;
    // expected-warning@+1 {{read before definite initialization of 'x'}}
    return *pointer;
}
int read_before_write(bool b) {
    int x, y = 0;
    auto* const pointer = &(b ? x : y);
    // expected-warning@+1 {{read before definite initialization of 'x'}}
    int value = *pointer;
    *pointer = 1;
    // expected-warning@+1 {{read before definite initialization of 'x'}}
    return value + x;
}
int both_branches(bool b, bool c) {
    int x, y = 0;
    auto* const pointer = &(b ? x : y);
    if (c) *pointer = 1;
    else *pointer = 2;
    return *pointer;
}
int rebound(bool b) {
    int x, y = 0;
    auto* pointer = &(b ? x : y);
    pointer = &y;
    return *pointer;
}
struct Pair { int x, y; };
Pair whole_write(bool b) {
    Pair x, y;
    auto* const pointer = &(b ? x : y);
    *pointer = Pair{};
    return *pointer;
}
int projected_write(bool b) {
    Pair x, y;
    auto* const pointer = &(b ? x : y);
    pointer->x = 1;
    return (*pointer).x;
}
int sibling_read(bool b) {
    Pair x, y;
    auto* const pointer = &(b ? x : y);
    pointer->x = 1;
    // expected-warning@+1 {{read before definite initialization of 'x.y'}}
    return pointer->y;
}
int direct_read(bool b) {
    Pair x, y;
    auto* const pointer = &(b ? x : y);
    pointer->x = 1;
    // expected-warning@+1 {{read before definite initialization of 'x.x'}}
    return x.x;
}
} // namespace tracked_conditional_pointer_review
int tracked_nested_throw_handler() {
    int x;
    try {
        TrackedNestedThrowOuter value{};
        x = 1;
    } catch (...) {}
    // expected-warning@+1 {{read before definite initialization of 'x'}}
    return x;
}
int tracked_pending_assignment_handler(bool flag) {
    int x;
    try {
        TrackedPendingDeadArm value{flag};
        x = 1;
    } catch (...) {}
    return x;
}
void tracked_pointer_dmi_cases() {
    TrackedPointerDmiDirect direct{};
    TrackedPointerDmiNegative negative{};
    TrackedPointerDmiDynamic value{};
    TrackedPointerDmiNested nested{};
    TrackedPointerDmiArrow arrow{};
    TrackedPointerDmiNoreturn noreturn{};
    (void)direct;
    (void)negative;
    (void)value;
    (void)nested;
    (void)arrow;
    (void)noreturn;
}

namespace tracked_temporary_and_assignment {
struct DirectThrowing {
    int value = (may_throw(), 0);
};
struct NestedThrowingInner {
    int value = (may_throw(), 0);
};
struct NestedThrowingOuter {
    NestedThrowingInner inner{};
};
struct NoexceptDmi {
    int value = 1;
};

int direct_catch_read() {
    int x;
    try {
        (void)DirectThrowing{};
        x = 1;
    } catch (...) {}
    // expected-warning@+1 {{read before definite initialization of 'x'}}
    return x;
}
int nested_catch_read() {
    int x;
    try {
        (void)NestedThrowingOuter{};
        x = 1;
    } catch (...) {}
    // expected-warning@+1 {{read before definite initialization of 'x'}}
    return x;
}
int noexcept_catch_read() {
    int x;
    try {
        (void)NoexceptDmi{};
        x = 1;
    } catch (...) {}
    return x;
}

struct GnuFalse {
    int x;
    constexpr explicit operator bool() const noexcept { return false; }
};
struct GnuTrue {
    int x;
    constexpr explicit operator bool() const noexcept { return true; }
};
struct GnuDynamic {
    int x;
    explicit operator bool() const;
};
struct GnuFalseDestination {
    GnuFalse a{};
    int first = ((a ?: b).x = 1);
    int second = b.x;
    GnuFalse b;
};
struct GnuTrueDestination {
    GnuTrue a{};
    int first = ((a ?: b).x = 1);
    // expected-warning@+1 {{read before definite initialization of 'true_value.b.x'}}
    int second = b.x;
    GnuTrue b;
};
struct GnuDynamicDestination {
    GnuDynamic a{};
    int first = ((a ?: b).x = 1);
    // expected-warning@+1 {{read before definite initialization of 'dynamic_value.b.x'}}
    int second = b.x;
    GnuDynamic b;
};
struct GnuCompoundDestination {
    GnuFalse a{};
    // expected-warning@+1 {{read before definite initialization of 'compound_value.b.x'}}
    int first = ((a ?: b).x += 1);
    GnuFalse b;
};

void gnu_destination_cases() {
    GnuFalseDestination false_value{};
    GnuTrueDestination true_value{};
    GnuDynamicDestination dynamic_value{};
    GnuCompoundDestination compound_value{};
    (void)false_value;
    (void)true_value;
    (void)dynamic_value;
    (void)compound_value;
}

int named_stop_handler() {
    int x;
    try {
        TrackedNoReturnMayThrowMember value{};
        x = 1;
    } catch (...) {}
    // expected-warning@+1 {{read before definite initialization of 'x'}}
    return x;
}
int unnamed_stop_handler() {
    int x;
    try {
        (void)TrackedNoReturnDestructorMember{};
        x = 1;
    } catch (...) {}
    return x;
}
struct TrackedPointerMemberP {
    int x;
};
struct TrackedPointerMemberDirectThrow {
    int first = ((throw 1, TrackedPointerMemberP{}).* *(&member));
    int TrackedPointerMemberP::*member = &TrackedPointerMemberP::x;
};
struct TrackedPointerMemberArrowThrow {
    int first = ((throw 1, static_cast<TrackedPointerMemberP*>(nullptr))->*
                 *(&member));
    int TrackedPointerMemberP::*member = &TrackedPointerMemberP::x;
};
struct TrackedPointerMemberLive {
    // expected-warning@+1 {{read before definite initialization of 'live.member'}}
    int first = (TrackedPointerMemberP{}.* *(&member));
    int TrackedPointerMemberP::*member = &TrackedPointerMemberP::x;
};
struct TrackedPointerMemberArrowLive {
    // expected-warning@+1 {{read before definite initialization of 'arrow_live.pointer'}}
    int first = (pointer->* &TrackedPointerMemberP::x);
    TrackedPointerMemberP* pointer;
};
struct TrackedPointerMemberCleanup {
    // expected-warning@+2 {{read before definite initialization of 'cleanup.member'}}
    int first = ((TrackedNoReturnTemporaryDestructor{}, TrackedPointerMemberP{}).*
                 *(&member));
    int TrackedPointerMemberP::*member = &TrackedPointerMemberP::x;
};
void tracked_pointer_member_cases() {
    try {
        TrackedPointerMemberDirectThrow direct{};
        (void)direct;
    } catch (...) {}
    try {
        TrackedPointerMemberArrowThrow arrow{};
        (void)arrow;
    } catch (...) {}
    TrackedPointerMemberLive live{};
    TrackedPointerMemberArrowLive arrow_live{};
    TrackedPointerMemberCleanup cleanup{};
    (void)live;
    (void)arrow_live;
    (void)cleanup;
}
struct TrackedDiscardTemporaryInner {
    int value = (may_throw(), 0);
};
struct TrackedDiscardTemporaryOuter {
    TrackedDiscardTemporaryInner inner{};
};
struct TrackedDiscardTemporaryDeep {
    int first = (TrackedDiscardTemporaryOuter{}, 0);
};
struct TrackedDiscardTemporaryNamed {
    int first = (TrackedDiscardTemporaryInner{}, 0);
};
struct TrackedDiscardTemporaryStop {
    int first = (TrackedNoReturnTemporaryDestructor{}, 0);
    int second = later;
    int later = 1;
};
struct TrackedDiscardStopOuter {
    int first = (TrackedDiscardTemporaryStop{}, later);
    int second = later;
    int later;
};
struct TrackedDiscardTemporaryNoexceptInner {
    int value = 0;
};
struct TrackedDiscardTemporaryNoexceptOuter {
    TrackedDiscardTemporaryNoexceptInner inner{};
};
int tracked_discard_nested_handler() {
    int x;
    try {
        (void)TrackedDiscardTemporaryOuter{};
        x = 1;
    } catch (...) {}
    // expected-warning@+1 {{read before definite initialization of 'x'}}
    return x;
}
int tracked_discard_deep_handler() {
    int x;
    try {
        (void)TrackedDiscardTemporaryDeep{};
        x = 1;
    } catch (...) {}
    // expected-warning@+1 {{read before definite initialization of 'x'}}
    return x;
}
int tracked_discard_named_handler() {
    int x;
    try {
        TrackedDiscardTemporaryNamed value{};
        x = 1;
    } catch (...) {}
    // expected-warning@+1 {{read before definite initialization of 'x'}}
    return x;
}
int tracked_discard_noexcept_handler() {
    int x;
    try {
        (void)TrackedDiscardTemporaryNoexceptOuter{};
        x = 1;
    } catch (...) {}
    return x;
}
void tracked_discard_stop_same_expression() {
    TrackedDiscardStopOuter value{};
    (void)value;
}
namespace tracked_common_pointer_write {
int same_scalar(bool flag) {
    int value;
    auto* pointer = &(flag ? value : value);
    *pointer = 1;
    return value;
}
struct Pair {
    int x;
    int y;
};
int same_projected(bool flag) {
    Pair value;
    auto* pointer = &(flag ? value : value);
    pointer->x = 1;
    return value.x;
}
int distinct_scalar(bool flag) {
    int first, second;
    auto* pointer = &(flag ? first : second);
    *pointer = 1;
    // expected-warning@+1 {{read before definite initialization of 'first'}}
    return first;
}
int same_defaulted_assignment(bool flag) {
    Pair value;
    Pair source{};
    auto* pointer = &(flag ? value : value);
    *pointer = source;
    return value.x;
}
int external_scalar_arm(bool flag, int* external) {
    int value;
    auto* const pointer = &(flag ? value : *external);
    *pointer = 1;
    // expected-warning@+1 {{read before definite initialization of 'value'}}
    return value;
}
struct ExternalPair {
    int x;
};
int external_projected_arm(bool flag, ExternalPair* external) {
    ExternalPair value;
    auto* const pointer = &(flag ? value : *external);
    *pointer = ExternalPair{};
    // expected-warning@+1 {{read before definite initialization of 'value.x'}}
    return value.x;
}
}  // namespace tracked_common_pointer_write
struct TemporaryReference {
    int& ref;
};
struct TemporaryReferenceValue {
    int& ref;
    int value;
};
struct TemporaryReferenceHolder {
    int first = (TemporaryReference{later}, 0);
    // expected-warning@+1 {{read before definite initialization of 'value.later'}}
    int second = (TemporaryReferenceValue{later, later}, 0);
    int later;
};
struct TemporaryReferenceParenHolder {
    int first = (TemporaryReference(later), 0);
    int later;
};
void temporary_reference_binding_cases() {
    TemporaryReferenceHolder value{};
    TemporaryReferenceParenHolder paren{};
    (void)value;
    (void)paren;
}
struct TrackedConstReferencePrvalue {
    const int& ref;
};
struct TrackedConstReferenceArithmetic {
    // expected-warning@+1 {{read before definite initialization of 'arithmetic.later'}}
    int first = (TrackedConstReferencePrvalue{later + 1}, 0);
    int later;
};
struct TrackedNestedReference {
    TrackedConstReferencePrvalue ref;
};
struct TrackedNestedReferenceHolder {
    int first = (TrackedNestedReference{{later}}, 0);
    int later;
};
void tracked_const_reference_cases() {
    TrackedConstReferenceArithmetic arithmetic{};
    TrackedNestedReferenceHolder nested{};
    (void)arithmetic;
    (void)nested;
}
}  // namespace tracked_temporary_and_assignment

namespace noexcept_member_eh_edges {
struct Resource {};
int may_throw_int();
Resource make_throwing_resource();

struct Arena {
    Resource* get_resource() noexcept { return &resource; }
    Resource* get_resource_expr() noexcept(true) { return &resource; }
    virtual Resource* get_virtual_resource() noexcept { return &resource; }
    int consume(int v) noexcept { return v; }
    int with_throwing_default(int v = may_throw_int()) noexcept { return v; }
    int with_throwing_ref_default(const Resource& r = make_throwing_resource()) noexcept {
        (void)r;
        return 1;
    }
    int with_nothrow_default(int v = 42) noexcept { return v; }
    Resource resource;
};

struct NonTemplateCtorInit {
    Resource* mr;
    int size{0};
    explicit NonTemplateCtorInit(Arena& arena) noexcept : mr(arena.get_resource()) {}
};

template <typename Char = char>
struct TemplateCtorInit {
    Resource* mr;
    Char* ext{nullptr};
    int size{0};
    int cap{64};

    explicit TemplateCtorInit(Resource* r) noexcept : mr(r) {}

    template <typename A>
    explicit TemplateCtorInit(A& arena) noexcept : mr(arena.get_resource()) {}
};

struct CtorBodyMemberCall {
    Resource* mr;
    int size{0};
    explicit CtorBodyMemberCall(Arena& arena) noexcept { mr = arena.get_resource(); }
};

struct CtorVirtualAndFnPtr {
    Resource* mr;
    int x;
    CtorVirtualAndFnPtr(Arena& arena, int (*fn)() noexcept) noexcept
        : mr(arena.get_virtual_resource()), x(fn()) {}
};

struct CtorStillReportsMissingField {
    Resource* mr;
    int missing;
    // expected-warning@+1 {{constructor may leave field 'this.missing' uninitialized}}
    explicit CtorStillReportsMissingField(Arena& arena) noexcept : mr(arena.get_resource()) {}
};

int member_noexcept_in_try(Arena& arena) {
    int value;
    try {
        (void)arena.get_resource();
        (void)arena.get_resource_expr();
        (void)arena.get_virtual_resource();
        (void)arena.with_nothrow_default();
        value = 1;
    } catch (...) {
    }
    return value;
}

int fn_ptr_noexcept_in_try(int (*fn)() noexcept) {
    int value;
    try {
        (void)fn();
        value = 1;
    } catch (...) {
    }
    return value;
}

int member_noexcept_with_throwing_arg_still_warns(Arena& arena) {
    int value;
    try {
        (void)arena.consume(may_throw_int());
        value = 1;
    } catch (...) {
    }
    // expected-warning@+1 {{read before definite initialization of 'value'}}
    return value;
}

int member_noexcept_with_throwing_default_arg_still_warns(Arena& arena) {
    int value;
    try {
        (void)arena.with_throwing_default();
        value = 1;
    } catch (...) {
    }
    // expected-warning@+1 {{read before definite initialization of 'value'}}
    return value;
}

int member_noexcept_with_throwing_ref_default_arg_still_warns(Arena& arena) {
    int value;
    try {
        (void)arena.with_throwing_ref_default();
        value = 1;
    } catch (...) {
    }
    // expected-warning@+1 {{read before definite initialization of 'value'}}
    return value;
}

int instantiate_noexcept_member_cases(Arena& arena, int (*fn)() noexcept) {
    NonTemplateCtorInit nt(arena);
    TemplateCtorInit<char> tmpl(arena);
    CtorBodyMemberCall body(arena);
    CtorVirtualAndFnPtr vfn(arena, fn);
    CtorStillReportsMissingField miss(arena);
    (void)nt;
    (void)tmpl;
    (void)body;
    (void)vfn;
    (void)miss;
    return member_noexcept_in_try(arena) + fn_ptr_noexcept_in_try(fn) +
           member_noexcept_with_throwing_arg_still_warns(arena) +
           member_noexcept_with_throwing_default_arg_still_warns(arena) +
           member_noexcept_with_throwing_ref_default_arg_still_warns(arena);
}
}  // namespace noexcept_member_eh_edges
}  // namespace definite_init
