#include "rut/common/types.h"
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

void retain_pointer(const Entry*);
void read_pointer(const Entry* value [[clang::noescape]]);

const Entry& forward_view(const Entry& entry) {
    return entry;
}

void retain_reference(const Entry&);
void retain_scalar(const i64&);
void inspect(const Entry& value RUT_NOESCAPE) {
    const auto copy = value.value;
    (void)copy;
}

void forward_checked(const Entry& value RUT_NOESCAPE) {
    inspect(value);
    read_pointer(&value);
}

void bad_callee(const Entry& value RUT_NOESCAPE, const Entry*& output) {
    // escape-error@+1 {{rut::Borrow view escapes}}
    output = &value;
    // escape-error@+1 {{rut::Borrow view escapes}}
    static const auto* saved = &value.value;
    // escape-error@+1 {{rut::Borrow view escapes}}
    retain_reference(value);
}

const Entry& bad_return(const Entry& value RUT_NOESCAPE) {
    // escape-error@+1 {{rut::Borrow view escapes}}
    return value;
}

void bad_pointer(const Entry* value RUT_NOESCAPE, const Entry*& output) {
    // escape-error@+1 {{rut::Borrow view escapes}}
    output = &value[0];
}

struct Table {
    const Entry& at(i64) const;
    const Entry* data() const;
};

i64 read_elements(const Entry* entries RUT_NOESCAPE, const Table& table RUT_NOESCAPE) {
    const auto& item = entries[0];
    const auto& alias = item;
    inspect(alias);
    const auto& other = table.at(1);
    auto read = [&] { return other.value; };
    return alias.value + read();
}

void save_element(const Entry* entries RUT_NOESCAPE, const i64*& output) {
    const auto& item = entries[0];
    const auto& alias = item;
    // escape-error@+1 {{rut::Borrow view escapes}}
    output = &alias.value;
    // escape-error@+1 {{rut::Borrow view escapes}}
    retain_reference(entries[1]);
    // escape-error@+1 {{rut::Borrow view escapes}}
    static const auto& saved = entries[2];
}

auto capture_element(const Table& table RUT_NOESCAPE) {
    const auto& item = table.at(0);
    // escape-error@+1 {{rut::Borrow view escapes}}
    return [&item] { return item.value; };
}

const i64& return_element(const Table& table RUT_NOESCAPE) {
    const auto& item = table.data()[0];
    // escape-error@+1 {{rut::Borrow view escapes}}
    return item.value;
}

void forward_element(const Table& table RUT_NOESCAPE) {
    // escape-error@+1 {{rut::Borrow view escapes}}
    retain_reference(table.at(0));
}

using Entries = FixedVec<Entry, 2>;

void save_in_helper(const Entry& item, const Entry*& output) {
    // escape-error@+1 {{rut::Borrow view escapes}}
    output = &item;
}

void forward_in_helper(const Entry*& output, const Entry& item) {
    save_in_helper(item, output);
}

i64 read_in_helper(const Entry& item, bool again) {
    return again ? read_in_helper(item, false) : item.value;
}

void use_helpers(const Entries& entries RUT_NOESCAPE, const Entry*& output) {
    forward_in_helper(output, entries[0]);
    (void)read_in_helper(entries[1], true);
}

struct Scratch {
    const Entry* selected;
};

const Entry* return_field(const Entries& entries RUT_NOESCAPE) {
    Scratch local{};
    local.selected = &entries[0];
    // escape-error@+1 {{rut::Borrow view escapes}}
    return local.selected;
}

void forward_field(const Entries& entries RUT_NOESCAPE, const Entry*& output) {
    Scratch local{};
    auto& alias = local;
    alias.selected = &entries[0];
    const auto* selected = local.selected;
    // escape-error@+1 {{rut::Borrow view escapes}}
    output = selected;
}

i64 read_field(const Entries& entries RUT_NOESCAPE, const Entry* other) {
    Scratch local{}, unborrowed{other};
    local.selected = &entries[0];
    retain_pointer(unborrowed.selected);
    return local.selected->value;
}

Scratch return_scratch(const Entries& entries RUT_NOESCAPE) {
    Scratch local{};
    local.selected = &entries[0];
    // escape-error@+1 {{rut::Borrow view escapes}}
    return local;
}

auto capture_scratch(const Entries& entries RUT_NOESCAPE) {
    Scratch local{};
    local.selected = &entries[0];
    // escape-error@+1 {{rut::Borrow view escapes}}
    auto read = [local] { return local.selected->value; };
    // escape-error@+1 {{rut::Borrow view escapes}}
    return read;
}

const Entry* return_initialized_field(const Entries& entries RUT_NOESCAPE) {
    Scratch local{&entries[0]};
    // escape-error@+1 {{rut::Borrow view escapes}}
    return local.selected;
}

template <class T>
void save_pointer(const T* item, const T*& output) {
    // escape-error@+1 {{rut::Borrow view escapes}}
    output = item;
}

void use_template(const Entries& entries RUT_NOESCAPE, const Entry*& output) {
    save_pointer(&entries[0], output);
}

struct EntryRef {
    const Entry& item;
};

EntryRef wrap_index(const Entries& entries RUT_NOESCAPE) {
    // escape-error@+1 {{rut::Borrow view escapes}}
    return {entries[0]};
}

void save_index_member(const Entries& entries RUT_NOESCAPE) {
    struct Slot {
        const Entry* selected;
    };
    static Slot saved{};
    // escape-error@+1 {{rut::Borrow view escapes}}
    saved.selected = &entries[0];
    struct Copy {
        i64 value;
    };
    const Copy copy{entries[0].value};
    (void)copy;
}

const Entry* return_index(const Entries& entries RUT_NOESCAPE) {
    const Entry* selected = nullptr;
    selected = &entries[0];
    // escape-error@+1 {{rut::Borrow view escapes}}
    return selected;
}

void store_index(const Entries& entries RUT_NOESCAPE, const Entry*& output) {
    const auto& item = entries[0];
    inspect(item);
    // escape-error@+1 {{rut::Borrow view escapes}}
    output = &item;
    // escape-error@+1 {{rut::Borrow view escapes}}
    retain_reference(entries[1]);
}

auto capture_index(const Entries& entries RUT_NOESCAPE) {
    const auto& item = entries[0];
    // escape-error@+1 {{rut::Borrow view escapes}}
    return [&] { return item.value; };
}

void guard_element(BorrowablePtr<Entries>& owner) {
    const auto view = owner.borrow();
    inspect((*view)[0]);
    // escape-error@+1 {{rut::Borrow view escapes}}
    retain_reference((*view)[0]);
}

auto bad_capture(const Entry& value RUT_NOESCAPE) {
    auto callback = [&] { return value.value; };
    // escape-error@+1 {{rut::Borrow view escapes}}
    return callback;
}

i64 local_read(const Entry& value RUT_NOESCAPE) {
    auto callback = [&] { return value.value; };
    return callback();
}

template <typename F>
void invoke_checked(F fn, const Entry& value RUT_NOESCAPE) {
    // escape-error@+1 {{rut::Borrow view escapes}}
    fn(value);
}

void template_boundary(Owner& owner) {
    const auto view = owner.borrow();
    invoke_checked(retain_reference, *view);
}

i64 recurse(const Entry& value RUT_NOESCAPE) {
    auto read = [&](auto&& self RUT_NOESCAPE, bool again) -> i64 {
        return again ? self(self, false) : value.value;
    };
    return read(read, true);
}

void call_boundary(Owner& owner, void (*unknown)(const Entry&)) {
    const auto view = owner.borrow();
    forward_checked(*view);
    // escape-error@+1 {{rut::Borrow view escapes}}
    retain_reference(*view);
    // escape-error@+1 {{rut::Borrow view escapes}}
    retain_scalar(view->value);
    // escape-error@+1 {{rut::Borrow view escapes}}
    unknown(*view);
    struct SavedRef {
        explicit SavedRef(const Entry&);
    };
    // escape-error@+1 {{rut::Borrow view escapes}}
    SavedRef saved(*view);
}

void stored_views(Owner& owner, const i64*& output, bool choose) {
    const auto view = owner.borrow();
    // escape-error@+1 {{rut::Borrow view escapes}}
    const auto* pointer = &*view;
    // escape-error@+1 {{rut::Borrow view escapes}}
    const auto& alias = view->value;
    // escape-error@+1 {{rut::Borrow view escapes}}
    output = choose ? &view->value : nullptr;
    // escape-error@+1 {{rut::Borrow view escapes}}
    auto callback = [&view] { return view->value; };
    // escape-error@+1 {{rut::Borrow view escapes}}
    auto captured = [p = &*view] { return p->value; };
    struct Saved {
        const Entry* ptr;
    };
    // escape-error@+1 {{rut::Borrow view escapes}}
    Saved saved{view.operator->()};
    // escape-error@+1 {{rut::Borrow view escapes}}
    const auto* guard = &view;
    // escape-error@+1 {{rut::Borrow view escapes}}
    const auto& forwarded = forward_view(*view);
    struct PointerHolder {
        explicit PointerHolder(const Entry*);
    };
    // escape-error@+1 {{rut::Borrow view escapes}}
    PointerHolder holder(&*view);
    // escape-error@+1 {{rut::Borrow view escapes}}
    retain_pointer(&*view);
    read_pointer(&*view);
    const auto value = view->value;
    auto safe = [value] { return value; };
    (void)safe();
}

const Entry& escaping_reference(Owner& owner) {
    const auto view = owner.borrow();
    // expected-error@+2 {{reference to stack memory associated with local variable 'view'}}
    // escape-error@+1 {{rut::Borrow view escapes}}
    return *view;
}

}  // namespace rut::borrow_tests
