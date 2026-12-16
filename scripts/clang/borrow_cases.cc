#include "rut/common/unique_ptr.h"

namespace rut::borrow_tests {

struct Entry {
    i64 value;
};
using Owner = BorrowablePtr<Entry>;

void valid(Owner& owner, Owner& other, bool early) {
    {
        const auto first = owner.borrow();
        {
            const auto second = owner.borrow();
            other->value = first->value;
            if (early) return;
            other->value = (*second).value;
        }
        other.reset();
    }
    owner->value = 1;
    other = owner.take();
    owner = Owner{};
    other.reset();
}

void conflicting_access(Owner& owner, bool branch) {
    const auto outer = owner.borrow();
    {
        const auto inner = owner.borrow();
        (void)inner->value;
    }
    // Losing the inner guard must not release the outer guard.
    if (branch) {
        // expected-error@+1 {{cannot call function 'reset' while borrow 'owner' is held}}
        owner.reset();
    }
    // expected-error@+1 {{cannot call function 'take' while borrow 'owner' is held}}
    (void)owner.take();
    // expected-error@+1 {{cannot call function 'get' while borrow 'owner' is held}}
    [[maybe_unused]] auto pointer = owner.get();
    // expected-error@+1 {{cannot call function 'operator->' while borrow 'owner' is held}}
    owner->value = 2;
    // expected-error@+1 {{cannot call function 'operator*' while borrow 'owner' is held}}
    (*owner).value = 3;
    // expected-error@+1 {{cannot call function 'operator=' while borrow 'owner' is held}}
    owner = Owner{};
    // expected-error@+1 {{cannot call function '~UniquePtr' while borrow 'owner' is held}}
    owner.~Owner();
}

void conflicting_move(Owner& owner, Owner& other) {
    const auto view = owner.borrow();
    // expected-error@+1 {{cannot call function 'UniquePtr' while borrow 'owner' is held}}
    Owner moved(static_cast<Owner&&>(owner));
    // expected-error@+1 {{cannot call function 'UniquePtr' while borrow 'owner' is held}}
    other = static_cast<Owner&&>(owner);
}

const Entry& escaping_reference(Owner& owner) {
    const auto view = owner.borrow();
    // expected-error@+1 {{reference to stack memory associated with local variable 'view'}}
    return *view;
}

}  // namespace rut::borrow_tests
