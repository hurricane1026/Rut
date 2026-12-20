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
    SAFECPP_VIEW const char* inspect() const;
};

struct SAFECPP_POOLED_OBJECT Session {
    char state;
    SAFECPP_INVALIDATES void retire();
};

void consume(Ticket<char>&&);
void replace(Cell& cell SAFECPP_INVALIDATES);
void close_conn(Session& other, Session& target SAFECPP_INVALIDATES);
void inspect_only(const char*);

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

}  // namespace resource_tests
