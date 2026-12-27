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
};

struct Holder {
    const char* external;
};

struct PtrHolder {
    const Cell* external;
};

struct RefHolder {
    const Cell& external;
};

struct Box {
    Cell cell;
    Cell* link;
};

struct ViaPtr {
    Box* link;
};

struct SAFECPP_POOLED_OBJECT Session {
    char state;
    SAFECPP_INVALIDATES void retire();
    SAFECPP_INVALIDATES Session& operator=(const Session& other);
};

void consume(Ticket<char>&&);
void replace(Cell& cell SAFECPP_INVALIDATES);
Cell& select(Cell& source SAFECPP_VIEW);
void close_conn(Session& other, Session& target SAFECPP_INVALIDATES);
void inspect_only(const char*);
void touch(char);

// A shared declaration supplies the owner even when the body is in another TU.
const char* read_cell(const Cell& peer, const Cell* source SAFECPP_VIEW);
const char* read_cell(const Cell&, const Cell*);
const char& choose(const Cell& left SAFECPP_VIEW, const Cell& right SAFECPP_VIEW);

const char* checked(const Cell& first SAFECPP_VIEW, const Cell& second SAFECPP_VIEW, bool flag) {
    if (flag) return &first.byte;
    return second.inspect();
}

const Cell& direct_ref_valid(const Cell& source SAFECPP_VIEW) { return source; }

const Cell& direct_ref_undeclared(const Cell& declared SAFECPP_VIEW, const Cell& other) {
    // expected-error@+1 {{returned view borrows from parameter 'other' missing SAFECPP_VIEW}}
    return other;
}

const Cell* direct_ptr_valid(const Cell* source SAFECPP_VIEW) { return source; }

const Cell* direct_ptr_undeclared(const Cell* declared SAFECPP_VIEW, const Cell* other) {
    // expected-error@+1 {{returned view borrows from parameter 'other' missing SAFECPP_VIEW}}
    return other;
}

const void* direct_erased_undeclared(const Cell& declared SAFECPP_VIEW, const Cell& other) {
    // expected-error@+1 {{returned view borrows from parameter 'other' missing SAFECPP_VIEW}}
    return &other;
}

const void* direct_erased_declared(const Cell& declared SAFECPP_VIEW, const Cell& other) {
    return &declared;
}

const void* storage(const Cell& declared SAFECPP_VIEW, const Cell*& other) {
    return &other;
}

const Cell* direct_ptr_null(const Cell& source SAFECPP_VIEW) { return nullptr; }

const Cell* direct_local(const Cell& source SAFECPP_VIEW) {
    Cell local{};
    // expected-error@+2 {{returned view borrows from local resource 'local'}}
    // expected-warning@+1 {{address of stack memory associated with local variable 'local' returned}}
    return &local;
}

const Cell* direct_rebound(const Cell& source SAFECPP_VIEW) {
    Cell local{};
    const Cell* pointer = &local;
    pointer = nullptr;
    return pointer;
}

const char* unrelated_field(const Cell& declared SAFECPP_VIEW, const Holder& holder) {
    return holder.external;
}

const Cell& comma_resource(const Cell& declared SAFECPP_VIEW, const Cell& other) {
    // expected-error@+1 {{returned view borrows from parameter 'other' missing SAFECPP_VIEW}}
    return (touch(declared.byte), other);
}

const Cell& comma_declared(const Cell& declared SAFECPP_VIEW, const Cell& other) {
    return (static_cast<void>(other), declared);
}

const Cell* assign_undeclared(const Cell* declared SAFECPP_VIEW, const Cell* other) {
    const Cell* result = other;
    // expected-error@+1 {{returned view borrows from parameter 'other' missing SAFECPP_VIEW}}
    return result = other;
}

const Cell* assign_declared(const Cell* declared SAFECPP_VIEW, const Cell* other) {
    const Cell* result = other;
    return result = declared;
}

const Cell* add_undeclared(const Cell* declared SAFECPP_VIEW, const Cell* other, int offset) {
    // expected-error@+1 {{returned view borrows from parameter 'other' missing SAFECPP_VIEW}}
    return other + offset;
}

const Cell* zero_add_undeclared(const Cell* declared SAFECPP_VIEW, const Cell* other) {
    // expected-error@+1 {{returned view borrows from parameter 'other' missing SAFECPP_VIEW}}
    return 0 + other;
}

const Cell* sub_undeclared(const Cell* declared SAFECPP_VIEW, const Cell* other, int offset) {
    // expected-error@+1 {{returned view borrows from parameter 'other' missing SAFECPP_VIEW}}
    return other - offset;
}

const Cell* add_declared(const Cell* declared SAFECPP_VIEW, const Cell* other, int offset) {
    return declared + offset;
}

const Cell* offset_expression(const Cell* declared SAFECPP_VIEW, const Cell* other) {
    return declared + (other - other);
}

const Cell& subscript_undeclared(const Cell* declared SAFECPP_VIEW, const Cell* other) {
    // expected-error@+1 {{returned view borrows from parameter 'other' missing SAFECPP_VIEW}}
    return other[0];
}

const Cell& subscript_commuted(const Cell* declared SAFECPP_VIEW, const Cell* other) {
    // expected-error@+1 {{returned view borrows from parameter 'other' missing SAFECPP_VIEW}}
    return 0[other];
}

const Cell& subscript_declared(const Cell* declared SAFECPP_VIEW, const Cell* other) {
    return declared[0];
}

const Cell* unrelated_resource_field(const Cell& declared SAFECPP_VIEW,
                                     const PtrHolder& holder) {
    return holder.external;
}

const Cell& embedded_resource(const Cell& declared SAFECPP_VIEW, const Box& box) {
    // expected-error@+1 {{returned view borrows from parameter 'box' missing SAFECPP_VIEW}}
    return box.cell;
}

const Cell* embedded_resource_address(const Cell& declared SAFECPP_VIEW, const Box& box) {
    // expected-error@+1 {{returned view borrows from parameter 'box' missing SAFECPP_VIEW}}
    return &box.cell;
}

const Cell& unrelated_reference_field(const Cell& declared SAFECPP_VIEW,
                                      const RefHolder& holder) {
    return holder.external;
}

const Cell* nested_pointer_field(const Cell& declared SAFECPP_VIEW, const Box& box) {
    return box.link;
}

const Cell& nested_pointer_member(const Cell& declared SAFECPP_VIEW, const ViaPtr& box) {
    return box.link->cell;
}

const Cell& nested_pointer_member_deref(const Cell& declared SAFECPP_VIEW, const ViaPtr& box) {
    return (*box.link).cell;
}

const Cell& direct_box_pointer(const Cell& declared SAFECPP_VIEW, const Box* box) {
    // expected-error@+1 {{returned view borrows from parameter 'box' missing SAFECPP_VIEW}}
    return box->cell;
}

const Cell* pick(const Cell* origin SAFECPP_VIEW);

const Cell* wrapped_pick(const Cell* declared SAFECPP_VIEW, const Cell* other) {
    // expected-error@+1 {{returned view borrows from parameter 'other' missing SAFECPP_VIEW}}
    return pick(other);
}

const Cell* wrong_local_alias(const Cell& declared SAFECPP_VIEW, const Cell& other) {
    const Cell* alias = &other;
    // expected-error@+1 {{returned view borrows from parameter 'other' missing SAFECPP_VIEW}}
    return alias;
}

const Cell* wrong_conditional(const Cell& declared SAFECPP_VIEW, const Cell& other, bool flag) {
    // expected-error@+1 {{returned view borrows from parameter 'other' missing SAFECPP_VIEW}}
    return flag ? &other : &declared;
}

const char* wrong_source(const Cell& declared SAFECPP_VIEW, const Cell& other, bool flag) {
    const char* value = declared.inspect();
    if (flag) value = read_cell(declared, &other);
    // expected-error@+1 {{returned view borrows from parameter 'other' missing SAFECPP_VIEW}}
    return value;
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

struct SAFECPP_LEASE Callable {
    SAFECPP_VIEW const char* inspect() const;
    SAFECPP_INVALIDATES void operator()();
    SAFECPP_INVALIDATES void operator()(int value);
    void operator()(const char* value) const;
};

void operator_direct(Callable& cell) {
    const auto* bytes = cell.inspect();
    cell();
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    inspect_only(bytes);
}

void operator_explicit(Callable& cell) {
    const auto* bytes = cell.inspect();
    cell.operator()();
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    inspect_only(bytes);
}

void operator_with_argument(Callable& cell, int value) {
    const auto* bytes = cell.inspect();
    cell(value);
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    inspect_only(bytes);
}

void invoke_callable(Callable& cell) { cell(); }

void operator_forward(Callable& cell) {
    const auto* bytes = cell.inspect();
    invoke_callable(cell);
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    inspect_only(bytes);
}

void operator_noninvalidating(Callable& cell) {
    const auto* bytes = cell.inspect();
    cell(nullptr);
    inspect_only(bytes);
}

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

void pooled_assignment(Session& target, const Session& source) {
    target = source;
    // expected-warning@+1 {{use of connection or pooled object after close/free}}
    target.state = 4;
}

}  // namespace resource_tests
