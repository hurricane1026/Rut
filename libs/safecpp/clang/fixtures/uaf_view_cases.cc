#include "safecpp/linear_type.h"
#include <span>
#include <string_view>

namespace view_tests {
struct SAFECPP_SLOT Store {
    SAFECPP_VIEW const char* data() const;
    SAFECPP_INVALIDATES void reset();
};
Store tracked_default_source;
struct TrackedDefaultView {
    const char* data = tracked_default_source.data();
};
const char* tracked_default_reference_pointer;
struct TrackedDefaultReference {
    const char*& value = tracked_default_reference_pointer;
};
struct Slice {
    const char* data;
    int size;
};
struct Pair {
    Slice left, right;
};
using Bytes = std::span<const char>;
char field(Store& a, Store& b) {
    Pair p{{a.data(), 1}, {b.data(), 2}};
    a.reset();
    char good = p.right.data[0] + p.left.size;
    // expected-warning@+1 {{after owning lease/slot}}
    return good + p.left.data[0];
}
char subview(Store& a) {
    Bytes bytes(a.data(), 4);
    auto tail = bytes.subspan(1).last<2>();
    a.reset();
    // expected-warning@+1 {{after owning lease/slot}}
    return tail.front();
}
char callback(Store& a) {
    auto read = [p = a.data()] { return *p; };
    a.reset();
    // expected-warning@+1 {{after owning lease/slot}}
    return read();
}
char copy(Store& a) {
    char x = *a.data();
    auto read = [x] { return x; };
    a.reset();
    return read();
}

char branch(Store& a, Store& b, bool use_a) {
    Slice s{b.data(), 1};
    if (use_a) s.data = a.data();
    auto copy = s;
    a.reset();
    // expected-warning@+1 {{after owning lease/slot}}
    return copy.data[0];
}
char refresh(Store& a, Store& b) {
    Slice s{a.data(), 1};
    const char* old = s.data;
    a.reset();
    s.data = a.data();
    char fresh = *s.data;
    s = Slice{b.data(), 1};
    a.reset();
    // expected-warning@+1 {{after owning lease/slot}}
    return fresh + *s.data + *old;
}
char chain(Store& a) {
    Bytes bytes(a.data(), 4);
    const char* p = bytes.first(3).subspan<1>().data();
    const auto& c = bytes[1];
    const char value = bytes[0];
    a.reset();
    bytes = Bytes(a.data(), 1);
    char fresh = bytes[0] + value;
    // expected-warning@+1 {{after owning lease/slot}}
    fresh += c;
    // expected-warning@+1 {{after owning lease/slot}}
    return fresh + *p;
}
char choose(Store& a, Store& b, bool flag) {
    auto s = flag ? Slice{a.data(), 1} : Slice{b.data(), 1};
    b.reset();
    // expected-warning@+1 {{after owning lease/slot}}
    return s.data[0];
}
char captured(Store& a, Store& b) {
    auto p = a.data();
    auto read = [p] { return *p; };
    auto other = read;
    p = b.data();
    a.reset();
    // expected-warning@+1 {{after owning lease/slot}}
    return other() + *p;
}
char fresh_callback(Store& a) {
    auto p = a.data();
    auto read = [&p] { return *p; };
    a.reset();
    p = a.data();
    return read();
}

char by_reference(Store& a) {
    const auto* p = a.data();
    auto read = [&p] { return *p; };
    a.reset();
    // expected-warning@+1 {{after owning lease/slot}}
    return read();
}
char scalar_reference_capture(Store& a) {
    const char& c = *a.data();
    auto read = [&c] { return c; };
    a.reset();
    // expected-warning@+1 {{after owning lease/slot}}
    return read();
}
char scalar_reference_copy(Store& a) {
    const char& c = *a.data();
    auto read = [c] { return c; };
    a.reset();
    return read();
}
char nested_reference_capture(Store& a) {
    auto p = a.data();
    auto inner = [&p] { return *p; };
    auto outer = [&inner] { return inner(); };
    a.reset();
    // expected-warning@+1 {{after owning lease/slot}}
    return outer();
}
char nested_reference_refresh(Store& a) {
    auto p = a.data();
    auto inner = [&p] { return *p; };
    auto outer = [&inner] { return inner(); };
    a.reset();
    p = a.data();
    return outer();
}
char pointer_reference_alias(Store& a) {
    auto p = a.data();
    auto& q = p;
    auto read = [&q] { return *q; };
    a.reset();
    // expected-warning@+1 {{after owning lease/slot}}
    return read();
}
char pointer_reference_nested(Store& a) {
    auto p = a.data();
    auto& q = p;
    auto read = [&q] { return *q; };
    auto outer = [&read] { return read(); };
    a.reset();
    // expected-warning@+1 {{after owning lease/slot}}
    return outer();
}
char pointer_reference_refresh(Store& a) {
    auto p = a.data();
    auto& q = p;
    auto read = [&q] { return *q; };
    a.reset();
    q = a.data();
    return read();
}
auto scalar_local_reference_escape() {
    Store local;
    const auto& c = *local.data();
    // expected-warning@+1 {{borrowed view escapes}}
    return [&c] { return c; };
}
auto scalar_caller_reference_escape(Store& a) {
    const auto& c = *a.data();
    return [&c] { return c; };
}
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wreturn-stack-address"
auto pointer_reference_escape(Store& a) {
    auto p = a.data();
    auto& q = p;
    // expected-warning@+1 {{borrowed view escapes}}
    return [&q] { return *q; };
}
#pragma clang diagnostic pop
auto scalar_reference_copy_escape() {
    Store local;
    const auto& c = *local.data();
    return [c] { return c; };
}
char nested_reference_deep(Store& a) {
    auto p = a.data();
    auto inner = [&p] { return *p; };
    auto middle = [&inner] { return inner(); };
    auto outer = [&middle] { return middle(); };
    a.reset();
    // expected-warning@+1 {{after owning lease/slot}}
    return outer();
}
Slice local_return() {
    Store local;
    // expected-warning@+1 {{borrowed view escapes}}
    return {local.data(), 1};
}
Bytes local_span() {
    Store local;
    Bytes view(local.data(), 3);
    // expected-warning@+1 {{borrowed view escapes}}
    return view.last(1);
}
auto local_callback() {
    Store local;
    // expected-warning@+1 {{borrowed view escapes}}
    return [p = local.data()] { return p[0]; };
}
template <typename F> void submit(F callback SAFECPP_ASYNC_RETAINED) { (void)callback; }
void async_scalar_local_reference() {
    Store local;
    const auto& c = *local.data();
    // expected-warning@+1 {{borrowed view escapes}}
    submit([&c] { return c; });
}
void async_scalar_caller_reference(Store& a) {
    const auto& c = *a.data();
    submit([&c] { return c; });
}
void enqueue() {
    Store local;
    // expected-warning@+1 {{borrowed view escapes}}
    submit([p = local.data()] { return *p; });
}
Slice external(Store& a) { return {a.data(), 2}; }
char branch_refresh(Store& a, bool flag) {
    Slice s{a.data(), 1};
    a.reset();
    if (flag) s.data = a.data();
    // expected-warning@+1 {{after owning lease/slot}}
    return *s.data;
}
char independent(Store& a, Store& b) {
    Slice s{a.data(), 1};
    auto copy = s;
    copy.data = b.data();
    a.reset();
    return *copy.data + s.size;
}
char alias(Store& a) {
    Slice s{a.data(), 1};
    const auto& same = s;
    a.reset();
    // expected-warning@+1 {{after owning lease/slot}}
    return *same.data;
}
char alias_refresh(Store& a) {
    Bytes s(a.data(), 1);
    auto& same = s;
    a.reset();
    same = {a.data(), 1};
    return s[0];
}
int capture_length(Store& a) {
    Slice s{a.data(), 1};
    auto get_size = [s] { return s.size; };
    auto read = [&s] { return *s.data; };
    a.reset();
    int value = get_size();
    // expected-warning@+1 {{after owning lease/slot}}
    return value + read();
}
char substring(Store& a) {
    std::string_view text(a.data(), 4);
    auto part = text.substr(1);
    a.reset();
    // expected-warning@+1 {{after owning lease/slot}}
    return part[1];
}
char early(Store& a, bool stop) {
    Slice s{a.data(), 1};
    if (stop) {
        a.reset();
        return 0;
    }
    return *s.data;
}
void submit_reference() {
    Store local;
    auto p = local.data();
    // expected-warning@+1 {{borrowed view escapes}}
    submit([&p] { return *p; });
}
struct Packet {
    Bytes body;
    int type;
};
int metadata(Store& a) {
    Packet p{{a.data(), 2}, 1};
    auto length = [p] { return p.body.size(); };
    auto read = [p] { return p.body.front(); };
    a.reset();
    int result = p.body.size_bytes() + p.body.empty() + length();
    // expected-warning@+1 {{after owning lease/slot}}
    return result + read();
}
struct SAFECPP_BORROW_GUARD Guard {
    const char& operator*() const;
};
Slice leak_guard(const Guard& guard) {
    // expected-error@+1 {{borrowed view escapes}}
    return {&*guard, 1};
}
Bytes leak_subview(const Guard& guard) {
    // expected-error@+1 {{borrowed view escapes}}
    return Bytes(&*guard, 1).first(1);
}
auto leak_capture(const Guard& guard) {
    // expected-error@+1 {{borrowed view escapes}}
    return [p = &*guard] { return *p; };
}
char copy_guard(const Guard& guard) { return *guard; }

struct PointerReferenceField {
    const char*& value;
};
struct ScalarReferenceField {
    const char& value;
};
char tracked_scalar_reference_field_alias(Store& a) {
    const char& source = *a.data();
    ScalarReferenceField ref{source};
    const char& alias = ref.value;
    a.reset();
    // expected-warning@+1 {{after owning lease/slot}}
    return alias;
}
char tracked_scalar_reference_field_value_copy(Store& a) {
    const char& source = *a.data();
    ScalarReferenceField ref{source};
    const char copy = ref.value;
    a.reset();
    return copy;
}
char tracked_reference_rebind(Store& a, Store& b) {
    auto p = a.data();
    PointerReferenceField ref{p};
    p = b.data();
    b.reset();
    // expected-warning@+1 {{after owning lease/slot}}
    return *ref.value;
}
char tracked_reference_old_owner_clean(Store& a, Store& b) {
    auto p = a.data();
    PointerReferenceField ref{p};
    p = b.data();
    a.reset();
    return *ref.value;
}
char tracked_reference_copy(Store& a, Store& b) {
    auto p = a.data();
    PointerReferenceField ref{p};
    auto copy = ref;
    p = b.data();
    b.reset();
    // expected-warning@+1 {{after owning lease/slot}}
    return *copy.value;
}
char tracked_reference_pointer_snapshot(Store& a, Store& b) {
    auto p = a.data();
    PointerReferenceField ref{p};
    p = b.data();
    auto snapshot = ref.value;
    p = a.data();
    b.reset();
    // expected-warning@+1 {{after owning lease/slot}}
    return *snapshot;
}
char tracked_reference_field_refresh(Store& a, Store& b) {
    auto p = a.data();
    PointerReferenceField ref{p};
    a.reset();
    ref.value = b.data();
    return *p;
}
char tracked_reference_field_reassign(Store& a, Store& b) {
    auto p = a.data();
    PointerReferenceField ref{p};
    ref.value = b.data();
    b.reset();
    // expected-warning@+1 {{after owning lease/slot}}
    return *p;
}
char tracked_reference_field_offset(Store& a, Store& b) {
    auto p = a.data();
    PointerReferenceField ref{p};
    auto& q = ref.value;
    p = b.data();
    auto old = q + 1;
    p = a.data();
    b.reset();
    // expected-warning@+1 {{after owning lease/slot}}
    return *old;
}
char tracked_reference_field_live_alias(Store& a, Store& b) {
    auto p = a.data();
    PointerReferenceField ref{p};
    auto& q = ref.value;
    p = b.data();
    b.reset();
    // expected-warning@+1 {{after owning lease/slot}}
    return *q;
}
char tracked_reference_field_live_alias_clean(Store& a, Store& b) {
    auto p = a.data();
    PointerReferenceField ref{p};
    auto& q = ref.value;
    p = b.data();
    a.reset();
    return *q;
}
char tracked_reference_field_assignment_alias(Store& a, Store& b) {
    auto p = a.data();
    PointerReferenceField ref{p};
    auto& q = ref.value;
    q = b.data();
    b.reset();
    // expected-warning@+1 {{after owning lease/slot}}
    return *p;
}
char tracked_reference_field_null_write(Store& a) {
    const char* pointer = nullptr;
    PointerReferenceField ref{pointer};
    ref.value = a.data();
    a.reset();
    // expected-warning@+1 {{after owning lease/slot}}
    return *pointer;
}
char tracked_deferred_alias_field_write(Store& a, Store& b) {
    Slice source{a.data(), 1};
    auto& pointer = source.data;
    PointerReferenceField ref{pointer};
    ref.value = b.data();
    b.reset();
    // expected-warning@+1 {{after owning lease/slot}}
    return *source.data;
}
char tracked_deferred_alias_field_write_clean(Store& a, Store& b) {
    Slice source{a.data(), 1};
    auto& pointer = source.data;
    PointerReferenceField ref{pointer};
    ref.value = b.data();
    a.reset();
    return *source.data;
}
char tracked_nested_deferred_alias_field_write(Store& a, Store& b) {
    Slice source{a.data(), 1};
    auto& pointer = source.data;
    PointerReferenceField first{pointer};
    PointerReferenceField second{first.value};
    second.value = b.data();
    b.reset();
    // expected-warning@+1 {{after owning lease/slot}}
    return *source.data;
}
char tracked_weak_deferred_alias_old_owner(Store& a, Store& b, Store& c, bool flag) {
    Slice first{a.data(), 1}, second{b.data(), 1};
    PointerReferenceField selected{flag ? first.data : second.data};
    PointerReferenceField nested{selected.value};
    nested.value = c.data();
    a.reset();
    // expected-warning@+1 {{after owning lease/slot}}
    return *first.data;
}
char tracked_weak_deferred_alias_new_owner(Store& a, Store& b, Store& c) {
    Slice first{a.data(), 1}, second{b.data(), 1};
    PointerReferenceField selected{first.data};
    PointerReferenceField nested{selected.value};
    nested.value = c.data();
    c.reset();
    // expected-warning@+1 {{after owning lease/slot}}
    return *first.data;
}
char tracked_record_reference_alias(Store& a) {
    Slice source{a.data(), 1};
    struct LocalRecordReference {
        Slice& value;
    };
    LocalRecordReference first{source};
    Slice& alias = first.value;
    LocalRecordReference second{alias};
    a.reset();
    // expected-warning@+1 {{after owning lease/slot}}
    return *second.value.data;
}
struct TrackedInheritedViewBase {
    const char* data;
};
struct TrackedInheritedView : TrackedInheritedViewBase {
    int size;
};
char tracked_inherited_view(Store& a) {
    TrackedInheritedView value{{a.data()}, 1};
    a.reset();
    // expected-warning@+1 {{after owning lease/slot}}
    return *value.data;
}
char tracked_inherited_view_copy(Store& a) {
    TrackedInheritedView value{{a.data()}, 1};
    auto copy = value;
    a.reset();
    // expected-warning@+1 {{after owning lease/slot}}
    return *copy.data;
}
char tracked_inherited_view_capture(Store& a) {
    TrackedInheritedView value{{a.data()}, 1};
    auto read = [value] { return *value.data; };
    a.reset();
    // expected-warning@+1 {{after owning lease/slot}}
    return read();
}
struct TrackedVirtualBase {
    const char* data;
};
struct TrackedVirtualLeft : virtual TrackedVirtualBase {};
struct TrackedVirtualRight : virtual TrackedVirtualBase {};
struct TrackedVirtualDiamond : TrackedVirtualLeft, TrackedVirtualRight {};
char tracked_virtual_base_bad(Store& a) {
    TrackedVirtualDiamond value;
    value.TrackedVirtualLeft::data = a.data();
    a.reset();
    // expected-warning@+1 {{after owning lease/slot}}
    return *value.TrackedVirtualRight::data;
}
char tracked_virtual_base_refresh(Store& a, Store& b) {
    TrackedVirtualDiamond value;
    value.TrackedVirtualLeft::data = a.data();
    value.TrackedVirtualRight::data = b.data();
    a.reset();
    return *value.TrackedVirtualRight::data;
}
struct TrackedDiamondBase {
    const char* data;
};
struct TrackedDiamondDerived : TrackedDiamondBase {
    const char* extra;
};
struct TrackedDiamondLeft : TrackedDiamondBase {};
struct TrackedDiamondRight : TrackedDiamondBase {};
struct TrackedDiamondBoth : TrackedDiamondLeft, TrackedDiamondRight {};
char tracked_diamond_extra(Store& a, Store& b) {
    TrackedDiamondDerived value{{a.data()}, b.data()};
    TrackedDiamondBase& base = value;
    base = TrackedDiamondBase{a.data()};
    b.reset();
    // expected-warning@+1 {{after owning lease/slot}}
    return *value.extra;
}
char tracked_diamond_clean(Store& a, Store& b) {
    TrackedDiamondBoth value{{{a.data()}}, {{b.data()}}};
    a.reset();
    return *value.TrackedDiamondRight::data;
}
char tracked_diamond_dirty(Store& a, Store& b) {
    TrackedDiamondBoth value{{{a.data()}}, {{b.data()}}};
    value.TrackedDiamondRight::data = b.data();
    a.reset();
    // expected-warning@+1 {{after owning lease/slot}}
    return *value.TrackedDiamondLeft::data;
}
char tracked_diamond_slice(Store& a, Store& b) {
    TrackedDiamondBoth value{{{a.data()}}, {{b.data()}}};
    TrackedDiamondBase copy = static_cast<TrackedDiamondRight&>(value);
    a.reset();
    return *copy.data;
}
char tracked_diamond_sliced(Store& a, Store& b) {
    TrackedDiamondBoth value{{{a.data()}}, {{b.data()}}};
    TrackedDiamondBase copy = static_cast<TrackedDiamondRight&>(value);
    b.reset();
    // expected-warning@+1 {{after owning lease/slot}}
    return *copy.data;
}
char tracked_explicit_default_assignment(Store& a, Store& b) {
    Slice value{a.data(), 1};
    value.operator=(Slice{b.data(), 1});
    b.reset();
    // expected-warning@+1 {{after owning lease/slot}}
    return *value.data;
}
char tracked_conditional_diamond_capture(Store& a, Store& b, Store& c, bool flag) {
    TrackedDiamondBoth value{{{a.data()}}, {{b.data()}}};
    auto read = [&base = flag ? static_cast<TrackedDiamondBase&>(
                                   static_cast<TrackedDiamondLeft&>(value))
                             : static_cast<TrackedDiamondBase&>(
                                   static_cast<TrackedDiamondRight&>(value))] {
        return *base.data;
    };
    value.TrackedDiamondLeft::data = c.data();
    value.TrackedDiamondRight::data = c.data();
    c.reset();
    // expected-warning@+1 {{after owning lease/slot}}
    return read();
}
struct SpanReferenceField {
    Bytes& value;
};
char tracked_span_reference_snapshot(Store& a, Store& b) {
    Bytes source(a.data(), 2);
    SpanReferenceField ref{source};
    Bytes copy = ref.value;
    source = Bytes(b.data(), 2);
    a.reset();
    // expected-warning@+1 {{after owning lease/slot}}
    return copy[0];
}
char tracked_span_reference_record_copy(Store& a, Store& b) {
    Bytes source(a.data(), 2);
    SpanReferenceField ref{source};
    auto copy = ref;
    source = Bytes(b.data(), 2);
    b.reset();
    // expected-warning@+1 {{after owning lease/slot}}
    return copy.value[0];
}
char tracked_span_reference_refresh(Store& a, Store& b) {
    Bytes source(a.data(), 2);
    SpanReferenceField ref{source};
    source = Bytes(b.data(), 2);
    a.reset();
    return ref.value[0];
}
char tracked_span_reference_alias_snapshot(Store& a, Store& b) {
    Bytes source(a.data(), 2);
    SpanReferenceField ref{source};
    Bytes& alias = ref.value;
    Bytes copy = alias;
    source = Bytes(b.data(), 2);
    a.reset();
    // expected-warning@+1 {{after owning lease/slot}}
    return copy[0];
}
char tracked_span_reference_nested_assignment(Store& a, Store& b) {
    Bytes source(a.data(), 2);
    SpanReferenceField first{source};
    SpanReferenceField second{first.value};
    second.value = Bytes(b.data(), 2);
    b.reset();
    // expected-warning@+1 {{after owning lease/slot}}
    return source[0];
}
char tracked_lifetime_extended_span(Store& a) {
    const auto& bytes = Bytes(a.data(), 1);
    a.reset();
    // expected-warning@+1 {{after owning lease/slot}}
    return bytes[0];
}
int tracked_lifetime_extended_span_size(Store& a) {
    const auto& bytes = Bytes(a.data(), 1);
    a.reset();
    return static_cast<int>(bytes.size());
}
struct StringReferenceField {
    std::string_view& value;
};
char tracked_string_reference_snapshot(Store& a, Store& b) {
    std::string_view source(a.data(), 2);
    StringReferenceField ref{source};
    std::string_view copy = ref.value;
    source = std::string_view(b.data(), 2);
    a.reset();
    // expected-warning@+1 {{after owning lease/slot}}
    return copy[0];
}
struct TrackedRecordReference {
    Slice& value;
};
struct TrackedCustomCopy {
    const char* data;
    explicit TrackedCustomCopy(const char* value) : data(value) {}
    TrackedCustomCopy(const TrackedCustomCopy& other) : data("safe") { (void)other; }
};
char tracked_custom_copy_does_not_propagate(Store& a) {
    TrackedCustomCopy first{a.data()};
    TrackedCustomCopy second = first;
    a.reset();
    return *second.data;
}
char tracked_ancestor_reference_snapshot(Store& a) {
    Slice source{a.data(), 1};
    TrackedRecordReference record{source};
    PointerReferenceField pointer{record.value.data};
    const char* copy = pointer.value;
    a.reset();
    // expected-warning@+1 {{after owning lease/slot}}
    return *copy;
}
char tracked_ancestor_reference_snapshot_clean(Store& a, Store& b) {
    Slice source{a.data(), 1};
    TrackedRecordReference record{source};
    PointerReferenceField pointer{record.value.data};
    source.data = b.data();
    const char* copy = pointer.value;
    a.reset();
    return *copy;
}
char tracked_record_reference_copy(Store& a, Store& b) {
    Slice source{a.data(), 1};
    TrackedRecordReference ref{source};
    Slice copy = ref.value;
    source.data = b.data();
    a.reset();
    // expected-warning@+1 {{after owning lease/slot}}
    return *copy.data;
}
int tracked_record_reference_sibling(Store& a) {
    Slice source{a.data(), 1};
    TrackedRecordReference ref{source};
    a.reset();
    return ref.value.size;
}
char tracked_record_reference_read(Store& a) {
    Slice source{a.data(), 1};
    TrackedRecordReference ref{source};
    a.reset();
    // expected-warning@+1 {{after owning lease/slot}}
    return *ref.value.data;
}
char tracked_record_reference_write(Store& a, Store& b) {
    Slice source{a.data(), 1};
    TrackedRecordReference ref{source};
    ref.value.data = b.data();
    b.reset();
    // expected-warning@+1 {{after owning lease/slot}}
    return *source.data;
}
char tracked_nested_reference_assignment(Store& a, Store& b) {
    auto p = a.data();
    PointerReferenceField first{p};
    PointerReferenceField second{first.value};
    second.value = b.data();
    b.reset();
    // expected-warning@+1 {{after owning lease/slot}}
    return *p;
}
char tracked_conditional_reference_copy(Store& a, Store& b, Store& c, bool flag) {
    Slice x{a.data(), 1}, y{b.data(), 2};
    TrackedRecordReference first{x};
    TrackedRecordReference second{y};
    auto ref = flag ? first : second;
    Slice copy = ref.value;
    x.data = c.data();
    y.data = c.data();
    a.reset();
    // expected-warning@+1 {{after owning lease/slot}}
    return *copy.data;
}
char tracked_conditional_record_reference_field(Store& a, Store& b, Store& c, bool flag) {
    Slice first{a.data(), 1}, second{b.data(), 2};
    TrackedRecordReference ref{flag ? first : second};
    first.data = c.data();
    second.data = c.data();
    c.reset();
    // expected-warning@+1 {{after owning lease/slot}}
    return *ref.value.data;
}
char tracked_conditional_local_record_read(Store& a, bool flag) {
    Slice first{a.data(), 1}, second{a.data(), 2};
    Slice& ref = flag ? first : second;
    a.reset();
    // expected-warning@+1 {{after owning lease/slot}}
    return *ref.data;
}
int tracked_conditional_local_record_clean(Store& a, bool flag) {
    Slice first{a.data(), 1}, second{a.data(), 2};
    Slice& ref = flag ? first : second;
    a.reset();
    return ref.size;
}
char tracked_conditional_local_record_weak_write(Store& a, Store& b, bool flag) {
    Slice first{a.data(), 1}, second{a.data(), 2};
    Slice& ref = flag ? first : second;
    ref = Slice{b.data(), 1};
    b.reset();
    // expected-warning@+1 {{after owning lease/slot}}
    return *first.data;
}
char tracked_conditional_pointer_field_alias(Store& a, Store& b, Store& c, bool flag) {
    Slice first{a.data(), 1}, second{b.data(), 2};
    const char*& pointer = flag ? first.data : second.data;
    first.data = c.data();
    second.data = c.data();
    c.reset();
    // expected-warning@+1 {{after owning lease/slot}}
    return *pointer;
}
int tracked_conditional_reference_size(Store& a, Store& b, bool flag) {
    Slice x{a.data(), 1}, y{b.data(), 2};
    TrackedRecordReference first{x};
    TrackedRecordReference second{y};
    auto ref = flag ? first : second;
    a.reset();
    return ref.value.size;
}
char tracked_conditional_reference_read(Store& a, Store& b, bool flag) {
    Slice x{a.data(), 1}, y{b.data(), 2};
    TrackedRecordReference first{x};
    TrackedRecordReference second{y};
    auto ref = flag ? first : second;
    a.reset();
    // expected-warning@+1 {{after owning lease/slot}}
    return *ref.value.data;
}
char tracked_conditional_reference_write(Store& a, Store& b, Store& c, bool flag) {
    Slice x{a.data(), 1}, y{b.data(), 2};
    TrackedRecordReference first{x};
    TrackedRecordReference second{y};
    auto ref = flag ? first : second;
    ref.value.data = c.data();
    c.reset();
    // expected-warning@+1 {{after owning lease/slot}}
    return *x.data;
}
char tracked_capture_record_by_value(Store& a) {
    Slice source{a.data(), 1};
    TrackedRecordReference ref{source};
    auto read = [ref] { return *ref.value.data; };
    a.reset();
    // expected-warning@+1 {{after owning lease/slot}}
    return read();
}
void tracked_capture_metadata_escape(Store& a) {
    Bytes bytes(a.data(), 1);
    // expected-warning@+1 {{borrowed view escapes}}
    submit([&bytes] { return bytes.size(); });
}
void tracked_capture_metadata_wrapper_escape(Store& a) {
    Bytes bytes(a.data(), 1);
    SpanReferenceField ref{bytes};
    // expected-warning@+1 {{borrowed view escapes}}
    submit([ref] { return ref.value.size(); });
}
void tracked_capture_extended_temporary_metadata_escape(Store& a) {
    const auto& bytes = Bytes(a.data(), 1);
    // expected-warning@+1 {{borrowed view escapes}}
    submit([&bytes] { return bytes.size(); });
}
void tracked_capture_extended_temporary_read_escape(Store& a) {
    const auto& bytes = Bytes(a.data(), 1);
    // expected-warning@+1 {{borrowed view escapes}}
    submit([&bytes] { return bytes.front(); });
}
void tracked_capture_caller_view_clean(const Bytes& bytes) {
    submit([&bytes] { return bytes.size(); });
}
char tracked_init_capture_escape(Store& a) {
    auto read = [&c = *a.data()] { return c; };
    a.reset();
    // expected-warning@+1 {{after owning lease/slot}}
    return read();
}
char tracked_init_capture_clean(Store& a, Store& b) {
    auto read = [&c = *a.data()] { return c; };
    b.reset();
    return read();
}
char tracked_conditional_init_capture_escape(Store& a, Store& b, Store& c, bool flag) {
    auto first = a.data();
    auto second = b.data();
    auto read = [&value = flag ? first : second] { return *value; };
    first = c.data();
    second = c.data();
    c.reset();
    // expected-warning@+1 {{after owning lease/slot}}
    return read();
}
int tracked_init_capture_conditional_metadata_clean(Store& a, bool flag) {
    Bytes first(a.data(), 1), second(a.data(), 2);
    auto read = [&view = flag ? first : second] { return view.size(); };
    a.reset();
    return read();
}
char tracked_lifetime_view_assignment(Store& a, Store& b) {
    auto&& bytes = Bytes(a.data(), 1);
    bytes = Bytes(b.data(), 1);
    b.reset();
    // expected-warning@+1 {{after owning lease/slot}}
    return bytes[0];
}
int tracked_named_view_metadata_alias(Store& a) {
    Bytes bytes(a.data(), 1);
    Bytes& alias = bytes;
    a.reset();
    return static_cast<int>(alias.size());
}
int tracked_capture_metadata_immediate(Store& a) {
    Bytes bytes(a.data(), 1);
    auto read = [&bytes] { return bytes.size(); };
    a.reset();
    return read();
}
char tracked_default_member_view_escape() {
    TrackedDefaultView value{};
    tracked_default_source.reset();
    // expected-warning@+1 {{after owning lease/slot}}
    return *value.data;
}
char tracked_default_reference_rebind(Store& a, Store& b) {
    tracked_default_reference_pointer = a.data();
    TrackedDefaultReference value{};
    tracked_default_reference_pointer = b.data();
    b.reset();
    // expected-warning@+1 {{after owning lease/slot}}
    return *value.value;
}
} // namespace view_tests
