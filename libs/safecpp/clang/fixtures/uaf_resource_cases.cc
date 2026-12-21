#include "safecpp/linear_type.h"

namespace resource_tests {

template <typename T>
struct SAFECPP_LEASE Ticket {
    SAFECPP_VIEW const T* inspect() const;
    SAFECPP_INVALIDATES void yield();
};

template <>
struct Ticket<int> {
    SAFECPP_VIEW const int* inspect() const;
    SAFECPP_INVALIDATES void yield();
};

struct SAFECPP_SLOT Cell {
    char byte;
    const char* wrong(const Cell& other SAFECPP_VIEW) const {
        // expected-error@+1 {{returned view borrows from the receiver}}
        return inspect();
    }
    SAFECPP_VIEW const char* inspect() const;
    const char* get(const Cell& source SAFECPP_VIEW) const;
    const Cell* receiver_source(const Cell& source SAFECPP_VIEW) const {
        // expected-error@+1 {{returned view borrows from the receiver missing SAFECPP_VIEW}}
        return this;
    }
    const Cell& receiver_reference(const Cell& source SAFECPP_VIEW) const {
        // expected-error@+1 {{returned view borrows from the receiver missing SAFECPP_VIEW}}
        return *this;
    }
    SAFECPP_VIEW const Cell* receiver_source_valid() const { return this; }
    SAFECPP_VIEW const Cell& receiver_reference_valid() const { return *this; }
    SAFECPP_VIEW const Cell& self() const { return *this; }
};

struct SAFECPP_POOLED_OBJECT Session {
    char state;
    SAFECPP_INVALIDATES void retire();
    SAFECPP_INVALIDATES void operator()();
    SAFECPP_INVALIDATES Session& operator=(const Session& other);
};

struct SAFECPP_SLOT CallableCell {
    char byte;
    SAFECPP_VIEW const char* inspect() const;
    SAFECPP_INVALIDATES void operator()();
};

struct SAFECPP_SLOT PassiveCallableCell {
    char byte;
    SAFECPP_VIEW const char* inspect() const;
    void operator()();
};

void consume(Ticket<char>&&);
void replace(Cell& cell SAFECPP_INVALIDATES);
Cell default_shared;
const char* default_read(const Cell& source SAFECPP_VIEW = default_shared);
void reset(Cell& cell SAFECPP_INVALIDATES);
void replace_default(Cell& target SAFECPP_INVALIDATES = default_shared);
Cell& select(Cell& source SAFECPP_VIEW);
void close_conn(Session& other, Session& target SAFECPP_INVALIDATES);
void inspect_only(const char*);

// A shared declaration supplies the owner even when the body is in another TU.
const char* read_cell(const Cell& peer, const Cell* source SAFECPP_VIEW);
const char* read_cell(const Cell&, const Cell*);
const char& choose(const Cell& left SAFECPP_VIEW, const Cell& right SAFECPP_VIEW);

const char* checked(const Cell& first SAFECPP_VIEW, const Cell& second SAFECPP_VIEW, bool flag) {
    if (flag) return &first.byte;
    return second.inspect();
}

const char* wrong_source(const Cell& declared SAFECPP_VIEW, const Cell& other, bool flag) {
    const char* value = declared.inspect();
    if (flag) value = read_cell(declared, &other);
    // expected-error@+1 {{returned view borrows from parameter 'other' missing SAFECPP_VIEW}}
    return value;
}

const Cell& direct_declared(const Cell& declared SAFECPP_VIEW, const Cell& actual) {
    return declared;
}

const Cell& direct_actual(const Cell& declared SAFECPP_VIEW, const Cell& actual) {
    // expected-error@+1 {{returned view borrows from parameter 'actual' missing SAFECPP_VIEW}}
    return actual;
}

const Cell* direct_pointer(const Cell* declared SAFECPP_VIEW, const Cell* actual) {
    // expected-error@+1 {{returned view borrows from parameter 'actual' missing SAFECPP_VIEW}}
    return actual;
}

const Cell* direct_declared_pointer(const Cell* declared SAFECPP_VIEW, const Cell* actual) {
    return declared;
}

struct PointerHolder {
    Cell* pointer;
};

const Cell* unrelated_pointer_field(const Cell& declared SAFECPP_VIEW,
                                    const PointerHolder& holder) {
    return holder.pointer;
}

struct Aggregate {
    Cell cell;
};

const Cell& aggregate_actual(const Cell& declared SAFECPP_VIEW, const Aggregate& actual) {
    // expected-error@+1 {{returned view borrows from parameter 'actual' missing SAFECPP_VIEW}}
    return actual.cell;
}

const Cell& comma_actual(const Cell& declared SAFECPP_VIEW, const Cell& actual) {
    // expected-error@+1 {{returned view borrows from parameter 'actual' missing SAFECPP_VIEW}}
    return (static_cast<void>(declared), actual);
}

const Cell& assignment_actual(const Cell& declared SAFECPP_VIEW, const Cell& actual) {
    const Cell* pointer = nullptr;
    // expected-error@+1 {{returned view borrows from parameter 'actual' missing SAFECPP_VIEW}}
    return *(pointer = &actual);
}

const Cell& cast_actual(const Cell& declared SAFECPP_VIEW, const Cell& actual) {
    // expected-error@+1 {{returned view borrows from parameter 'actual' missing SAFECPP_VIEW}}
    return static_cast<const Cell&>(actual);
}

const char* wrapped_declared(const Cell& declared SAFECPP_VIEW) {
    return static_cast<const char*>(declared.inspect());
}

void omitted_default_view() {
    const char* bytes = default_read();
    inspect_only(bytes);
    reset(default_shared);
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    inspect_only(bytes);
}

void omitted_default_invalidation() {
    const char* bytes = default_shared.inspect();
    inspect_only(bytes);
    replace_default();
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    inspect_only(bytes);
}

void explicit_default_invalidation(Cell& other) {
    const char* bytes = default_shared.inspect();
    replace_default(other);
    inspect_only(bytes);
    replace_default(default_shared);
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    inspect_only(bytes);
}

void explicit_default_view(Cell& source, Cell& other) {
    const char* bytes = default_read(source);
    reset(other);
    inspect_only(bytes);
}

const char& wrong_field(const Cell& declared SAFECPP_VIEW, const Cell& other) {
    // expected-error@+1 {{returned view borrows from parameter 'other' missing SAFECPP_VIEW}}
    return other.byte;
}

const char* wrong_local(const Cell& declared SAFECPP_VIEW) {
    Cell local{};
    // expected-error@+1 {{returned view borrows from local resource 'local'}}
    return local.inspect();
}

void parameter_view(Cell& first, Cell& second) {
    const char* bytes = read_cell(first, &second);
    replace(first);
    inspect_only(bytes);
    replace(second);
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    inspect_only(bytes);
    inspect_only(read_cell(first, &second));
}

void replace_selected(Cell& cell) {
    const char* bytes = cell.inspect();
    replace(select(cell));
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    inspect_only(bytes);
}

void replace_selected_alias(Cell& cell) {
    Cell& alias = select(cell);
    const char* bytes = cell.inspect();
    replace(alias);
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    inspect_only(bytes);
}

void stale_bound_view(Cell& cell) {
    Cell& alias = select(cell);
    replace(cell);
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    inspect_only(alias.inspect());
}

struct SAFECPP_SLOT Bundle {
    Cell inner;
    Cell sibling;
    SAFECPP_VIEW const char* inspect() const;
};

void nested_direct_bound_rebind(Bundle& bundle) {
    Cell* selected = &bundle.sibling;
    const char* sibling_bytes = selected->inspect();
    const char* enclosing_bytes = bundle.inspect();
    selected = &select(bundle.inner);
    const char* inner_bytes = selected->inspect();
    replace(*selected);
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    inspect_only(inner_bytes);
    inspect_only(sibling_bytes);
    inspect_only(enclosing_bytes);
}

void pointer_borrowed_view_binding(Cell& cell) {
    Cell* selected = &select(cell);
    Cell* same = selected;
    const char* bytes = selected->inspect();
    replace(cell);
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    inspect_only(bytes);
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    inspect_only(selected->inspect());
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    inspect_only(same->inspect());
}

void conditional_reference_store(Bundle& bundle, bool choose_inner) {
    Cell& alias = choose_inner ? bundle.inner : bundle.sibling;
    const char* bytes = alias.inspect();
    replace(alias);
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    inspect_only(bytes);
    const char* alias_bytes = alias.inspect();
    inspect_only(alias_bytes);
}

void mixed_conditional_view(Cell& first, Cell& second, bool choose_first) {
    Cell& mixed = choose_first ? first : select(second);
    replace(first);
    inspect_only(mixed.inspect());
}

void unrelated_selected(Cell& first, Cell& second) {
    const char* bytes = first.inspect();
    replace(select(second));
    inspect_only(bytes);
}

char either_source(Cell& first, Cell& second) {
    const char& a = choose(first, second);
    const char& b = choose(second, first);
    replace(first);
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    inspect_only(&a);
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    return b;
}

struct Reader {
    const char* operator()(const Cell& peer, const Cell& source SAFECPP_VIEW) const;
};

void operator_view(Reader read, Cell& first, Cell& second) {
    const auto* bytes = read(first, second);
    replace(first);
    inspect_only(bytes);
    replace(second);
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    inspect_only(bytes);
}

void named_getter(Cell& first, Cell& second) {
    const auto* bytes = first.get(second);
    replace(first);
    inspect_only(bytes);
    replace(second);
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    inspect_only(bytes);
}

Session* session_from(Cell& source SAFECPP_VIEW);

void pooled_view(Cell& source) {
    Session* session = session_from(source);
    session->retire();
    Session* same = session_from(source);
    // expected-warning@+1 {{use of connection or pooled object after close/free}}
    same->state = 1;
    replace(source);
    Session* fresh = session_from(source);
    fresh->state = 2;
}

void pooled_direct_expression(Cell& source) {
    session_from(source)->retire();
    // expected-warning@+1 {{use of connection or pooled object after close/free}}
    session_from(source)->state = 6;
    Cell other{};
    session_from(other)->state = 7;
}

void pooled_composed_then_direct(Cell& cell) {
    auto* p = session_from(select(cell));
    p->retire();
    // expected-warning@+1 {{use of connection or pooled object after close/free}}
    session_from(cell)->state = 8;
    Cell other{};
    session_from(select(other))->state = 11;
    replace(cell);
    session_from(cell)->state = 9;
}

void pooled_direct_then_composed(Cell& cell) {
    session_from(cell)->retire();
    // expected-warning@+1 {{use of connection or pooled object after close/free}}
    session_from(select(cell))->state = 10;
}

void direct(Ticket<char>& ticket) {
    const auto* bytes = ticket.inspect();
    inspect_only(bytes);
    ticket.yield();
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    inspect_only(bytes);
}

void transfer(Ticket<char>& ticket) {
    const auto* bytes = ticket.inspect();
    consume(static_cast<Ticket<char>&&>(ticket));
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    inspect_only(bytes);
}

int specialized(Ticket<int>& ticket) {
    const auto* value = ticket.inspect();
    ticket.yield();
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    return *value;
}

void replace_if(Cell& cell, bool enabled) {
    if (enabled) replace(cell);
}

void forward(Cell& cell, Cell& other) {
    const auto* bytes = cell.inspect();
    replace_if(cell, false);
    replace(other);
    inspect_only(bytes);
    replace_if(cell, true);
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    inspect_only(bytes);
    inspect_only(cell.inspect());
}

void close_second(Session& target, Session& other) {
    close_conn(other, target);
}

void direct_selected(Session& first, Session& second) {
    close_conn(first, second);
    first.state = 1;
    // expected-warning@+1 {{use of connection or pooled object after close/free}}
    second.state = 2;
}

void selected(Session& first, Session& second) {
    close_second(second, first);
    first.state = 1;
    // expected-warning@+1 {{use of connection or pooled object after close/free}}
    second.state = 2;
}

void member(Session& session) {
    session.retire();
    // expected-warning@+1 {{use of connection or pooled object after close/free}}
    session.state = 3;
}

void pooled_assignment(Session& first, Session& second) {
    Session* same = &first;
    first = second;
    // expected-warning@+1 {{use of connection or pooled object after close/free}}
    same->state = 4;
}

void forward_operator_call(Session& session) {
    session();
}

void forward_operator(Session& session) {
    Session* same = &session;
    forward_operator_call(session);
    // expected-warning@+1 {{use of connection or pooled object after close/free}}
    same->state = 5;
}

void overloaded_operator_receiver(CallableCell& cell) {
    const char* bytes = cell.inspect();
    cell();
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    inspect_only(bytes);
}

void non_invalidating_operator_receiver(PassiveCallableCell& cell) {
    const char* bytes = cell.inspect();
    cell();
    inspect_only(bytes);
}

}  // namespace resource_tests
