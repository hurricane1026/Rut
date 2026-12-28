#include "safecpp/linear_type.h"

namespace contract_tests {

void read_now(const char* data SAFECPP_NOESCAPE);
void defer(const char* data SAFECPP_ASYNC_RETAINED);
void defer(const char*) {}  // Inherits retention from the first declaration.
void legacy(const char* data [[clang::annotate("rut.async_retained")]]);

void forward(const char* data SAFECPP_NOESCAPE) {
    read_now(data);
    // expected-error@+1 {{view escapes}}
    defer(data);
}

void lifetime() {
    char local[4]{};
    static char persistent[4]{};
    read_now(local);
    forward(local);
    defer(persistent);
    // expected-error@+1 {{asynchronous operation retains stack storage}}
    defer(local);
    // expected-error@+1 {{asynchronous operation retains stack storage}}
    legacy(local);
}

// expected-error@+1 {{cannot be both noescape and asynchronously retained}}
void conflict(const char* data SAFECPP_NOESCAPE SAFECPP_ASYNC_RETAINED);

// The first slot already has a retention contract. It cannot cover the second.
// expected-note@+1 {{first declaration is here}}
void publish(const char* first SAFECPP_ASYNC_RETAINED, const char* second);
// expected-error@+1 {{asynchronous retention must be declared on the first declaration}}
void publish(const char*, const char* second SAFECPP_ASYNC_RETAINED) {}

struct SAFECPP_SLOT Cell {};

// expected-note@+1 {{first declaration is here}}
const char* peek(const Cell&, const Cell&);
// expected-error@+1 {{resource contract must be declared on the first declaration}}
const char* peek(const Cell&, const Cell& source SAFECPP_VIEW);

// expected-note@+1 {{first declaration is here}}
void replace(Cell&);
// expected-error@+1 {{resource contract must be declared on the first declaration}}
void replace(Cell& target SAFECPP_INVALIDATES);

// expected-error@+1 {{view source must be a pointer or reference to a lease or slot}}
const char* copy(Cell source SAFECPP_VIEW);
// expected-error@+1 {{view requires a pointer or reference return type}}
char value(Cell& source SAFECPP_VIEW);

// expected-error@+1 {{resource contract requires an implicit receiver or an annotated parameter}}
SAFECPP_VIEW const char* misplaced(Cell&);

struct Queue {
    void push(const char* data SAFECPP_ASYNC_RETAINED);
};
void Queue::push(const char*) {}

struct SAFECPP_BORROW_OWNER Store {
    void reset() SAFECPP_UNBORROWED(this);
};

struct Item {
    char value;
};

template <typename T>
class SAFECPP_BORROW_GUARD ReadScope {
public:
    explicit ReadScope(Store& store) SAFECPP_BORROW_BEGIN(store);
    ~ReadScope() SAFECPP_BORROW_END;
    const T& operator*() const;
    const T* operator->() const;
};

using View = ReadScope<Item>;

char copy_value(Store& store) {
    char value;
    {
        View outer(store);
        {
            View inner(store);
            read_now(&inner->value);
        }
        value = (*outer).value;
#if __has_attribute(reentrant_capability)
        // expected-error@+1 {{cannot call function 'reset' while borrow 'store' is held}}
        store.reset();
#endif
    }
    store.reset();
    return value;
}

const char* retain_member(const View& view) {
    // expected-error@+1 {{borrowed view escapes}}
    return &view->value;
}

auto capture_guard(const View& view) {
    // expected-error@+1 {{borrowed view escapes}}
    return [&view] { return (*view).value; };
}

template <>
class ReadScope<char> {
public:
    const char& operator*() const;
};

const char& retain_specialization(const ReadScope<char>& view) {
    // expected-error@+1 {{borrowed view escapes}}
    return *view;
}

// Similar names and operators alone do not confer a scoped borrow.
struct Borrow {
    const char* operator->() const;
};
const char* ordinary_pointer(const Borrow& value) {
    return value.operator->();
}

// Multi-region invalidation & view-region redeclaration contract checks.
struct SAFECPP_SLOT RegionCell {
    SAFECPP_VIEW_REGION(head) const char* head() const;
    SAFECPP_INVALIDATES_REGION(head) SAFECPP_INVALIDATES_REGION(tail) void reorder_ok();
    // expected-note@+1 {{first declaration is here}}
    SAFECPP_INVALIDATES_REGION(head) void widen_bad();
    SAFECPP_INVALIDATES void narrow_ok();
};

SAFECPP_INVALIDATES_REGION(tail) SAFECPP_INVALIDATES_REGION(head) void RegionCell::reorder_ok() {}
// expected-error@+1 {{resource contract must be declared on the first declaration}}
SAFECPP_INVALIDATES_REGION(head) SAFECPP_INVALIDATES_REGION(tail) void RegionCell::widen_bad() {}
SAFECPP_INVALIDATES_REGION(head) void RegionCell::narrow_ok() {}

// Lambda escaping a noescape pointer parameter (both returned and stored closures).
auto bad_lambda_capture_noescape(const char* data SAFECPP_NOESCAPE) {
    // expected-error@+1 2 {{borrowed view escapes}}
    return [data] { return data[0]; };
}

void bad_lambda_stored_noescape(const char* data SAFECPP_NOESCAPE) {
    // expected-error@+1 {{borrowed view escapes}}
    auto fn = [data] { return data[0]; };
    (void)fn();
}

}  // namespace contract_tests
