#include "safecpp/unique_ptr.h"

namespace safecpp {
template <typename T, i64 Cap>
struct FixedVec {
    T data[Cap]{};
    const T& operator[](i64 i) const { return data[i]; }
};
}  // namespace safecpp

namespace safecpp::borrow_tests {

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
void inspect(const Entry& value SAFECPP_NOESCAPE) {
    const auto copy = value.value;
    (void)copy;
}

void forward_checked(const Entry& value SAFECPP_NOESCAPE) {
    inspect(value);
    read_pointer(&value);
}

void bad_callee(const Entry& value SAFECPP_NOESCAPE, const Entry*& output) {
    // escape-error@+1 {{safecpp::Borrow view escapes}}
    output = &value;
    // escape-error@+1 {{safecpp::Borrow view escapes}}
    static const auto* saved = &value.value;
    // escape-error@+1 {{safecpp::Borrow view escapes}}
    retain_reference(value);
}

const Entry& bad_return(const Entry& value SAFECPP_NOESCAPE) {
    // escape-error@+1 {{safecpp::Borrow view escapes}}
    return value;
}

void bad_pointer(const Entry* value SAFECPP_NOESCAPE, const Entry*& output) {
    // escape-error@+1 {{safecpp::Borrow view escapes}}
    output = &value[0];
}

struct Table {
    const Entry& at(i64) const;
    const Entry* data() const;
};

i64 read_elements(const Entry* entries SAFECPP_NOESCAPE, const Table& table SAFECPP_NOESCAPE) {
    const auto& item = entries[0];
    const auto& alias = item;
    inspect(alias);
    const auto& other = table.at(1);
    auto read = [&] { return other.value; };
    return alias.value + read();
}

void save_element(const Entry* entries SAFECPP_NOESCAPE, const i64*& output) {
    const auto& item = entries[0];
    const auto& alias = item;
    // escape-error@+1 {{safecpp::Borrow view escapes}}
    output = &alias.value;
    // escape-error@+1 {{safecpp::Borrow view escapes}}
    retain_reference(entries[1]);
    // escape-error@+1 {{safecpp::Borrow view escapes}}
    static const auto& saved = entries[2];
}

auto capture_element(const Table& table SAFECPP_NOESCAPE) {
    const auto& item = table.at(0);
    // escape-error@+1 {{safecpp::Borrow view escapes}}
    return [&item] { return item.value; };
}

const i64& return_element(const Table& table SAFECPP_NOESCAPE) {
    const auto& item = table.data()[0];
    // escape-error@+1 {{safecpp::Borrow view escapes}}
    return item.value;
}

void forward_element(const Table& table SAFECPP_NOESCAPE) {
    // escape-error@+1 {{safecpp::Borrow view escapes}}
    retain_reference(table.at(0));
}

using Entries = FixedVec<Entry, 2>;

void save_in_helper(const Entry& item, const Entry*& output) {
    // escape-error@+1 {{safecpp::Borrow view escapes}}
    output = &item;
}

void forward_in_helper(const Entry*& output, const Entry& item) {
    save_in_helper(item, output);
}

i64 read_in_helper(const Entry& item, bool again) {
    return again ? read_in_helper(item, false) : item.value;
}

void use_helpers(const Entries& entries SAFECPP_NOESCAPE, const Entry*& output) {
    forward_in_helper(output, entries[0]);
    (void)read_in_helper(entries[1], true);
}

struct Scratch {
    const Entry* selected;
};

const Entry* return_field(const Entries& entries SAFECPP_NOESCAPE) {
    Scratch local{};
    local.selected = &entries[0];
    // escape-error@+1 {{safecpp::Borrow view escapes}}
    return local.selected;
}

void forward_field(const Entries& entries SAFECPP_NOESCAPE, const Entry*& output) {
    Scratch local{};
    auto& alias = local;
    alias.selected = &entries[0];
    const auto* selected = local.selected;
    // escape-error@+1 {{safecpp::Borrow view escapes}}
    output = selected;
}

i64 read_field(const Entries& entries SAFECPP_NOESCAPE, const Entry* other) {
    Scratch local{}, unborrowed{other};
    local.selected = &entries[0];
    retain_pointer(unborrowed.selected);
    return local.selected->value;
}

Scratch return_scratch(const Entries& entries SAFECPP_NOESCAPE) {
    Scratch local{};
    local.selected = &entries[0];
    // escape-error@+1 {{safecpp::Borrow view escapes}}
    return local;
}

auto capture_scratch(const Entries& entries SAFECPP_NOESCAPE) {
    Scratch local{};
    local.selected = &entries[0];
    // escape-error@+1 {{safecpp::Borrow view escapes}}
    auto read = [local] { return local.selected->value; };
    // escape-error@+1 {{safecpp::Borrow view escapes}}
    return read;
}

const Entry* return_initialized_field(const Entries& entries SAFECPP_NOESCAPE) {
    Scratch local{&entries[0]};
    // escape-error@+1 {{safecpp::Borrow view escapes}}
    return local.selected;
}

template <class T>
void save_pointer(const T* item, const T*& output) {
    // escape-error@+1 {{safecpp::Borrow view escapes}}
    output = item;
}

void use_template(const Entries& entries SAFECPP_NOESCAPE, const Entry*& output) {
    save_pointer(&entries[0], output);
}

const Entry* read_alias(const Entries& entries SAFECPP_NOESCAPE) {
    Scratch local{};
    auto* pointer = &local;
    auto* alias = pointer;
    local.selected = &entries[0];
    // escape-error@+1 {{safecpp::Borrow view escapes}}
    return alias->selected;
}

void read_reassigned(const Entries& entries SAFECPP_NOESCAPE, const Entry*& output, bool choose) {
    Scratch local{}, other{};
    Scratch* pointer = &other;
    local.selected = &entries[0];
    if (choose) pointer = &local;
    // escape-error@+1 {{safecpp::Borrow view escapes}}
    output = (*pointer).selected;
}

void retain_scratch(const Scratch*);

void forward_record_pointer(const Entries& entries SAFECPP_NOESCAPE, bool choose) {
    Scratch local{}, other{};
    auto* pointer = choose ? &local : &other;
    local.selected = &entries[0];
    // escape-error@+1 {{safecpp::Borrow view escapes}}
    retain_scratch(pointer);
    const auto& alias = *pointer;
    // escape-error@+1 {{safecpp::Borrow view escapes}}
    retain_pointer(alias.selected);
}

Scratch copy_pointee(const Entries& entries SAFECPP_NOESCAPE) {
    Scratch local{&entries[0]};
    const auto* pointer = &local;
    // escape-error@+1 {{safecpp::Borrow view escapes}}
    return *pointer;
}

auto capture_pointer(const Entries& entries SAFECPP_NOESCAPE) {
    Scratch local{};
    auto* pointer = &local;
    local.selected = &entries[0];
    // escape-error@+1 {{safecpp::Borrow view escapes}}
    return [pointer] { return pointer->selected->value; };
}

void loop_carry(const Entries& entries SAFECPP_NOESCAPE, const Entry*& output, i64 count) {
    Scratch local{};
    auto* pointer = &local;
    while (count > 0) {
        // escape-error@+1 {{safecpp::Borrow view escapes}}
        output = pointer->selected;
        local.selected = &entries[0];
        --count;
    }
}

const Entry* loop_chain(const Entries& entries SAFECPP_NOESCAPE, i64 count) {
    const Entry* first = nullptr;
    const Entry* second = nullptr;
    const Entry* third = nullptr;
    for (i64 i = 0; i < count; ++i) {
        third = second;
        second = first;
        first = &entries[0];
    }
    // escape-error@+1 {{safecpp::Borrow view escapes}}
    return third;
}

void nested_loop(const Entries& entries SAFECPP_NOESCAPE, const Entry*& output, i64 count) {
    Scratch first{}, second{};
    auto* current = &first;
    do {
        for (i64 i = 0; i < count; ++i) {
            // escape-error@+1 {{safecpp::Borrow view escapes}}
            output = current->selected;
        }
        second.selected = &entries[0];
        current = &second;
        --count;
    } while (count > 0);
}

i64 local_cycle(const Entries& entries SAFECPP_NOESCAPE, const Entry* other, i64 count) {
    Scratch local{}, unrelated{other};
    auto* first = &local;
    auto* second = first;
    local.selected = &entries[0];
    do {
        first = second;
        second = first;
        --count;
    } while (count > 0);
    const auto* independent = &unrelated;
    retain_pointer(independent->selected);
    return first->selected->value;
}

const Entry* offset_read(const Entries& entries SAFECPP_NOESCAPE, i64 index) {
    Scratch slots[2]{};
    slots[1].selected = &entries[0];
    const auto* base = &slots[0];
    const auto* cursor = index + base;
    // escape-error@+1 {{safecpp::Borrow view escapes}}
    return cursor->selected;
}

void offset_store(const Entries& entries SAFECPP_NOESCAPE, const Entry*& output) {
    Scratch slots[2]{};
    slots[0].selected = &entries[0];
    const auto* end = slots + 2;
    // escape-error@+1 {{safecpp::Borrow view escapes}}
    output = (end - 2)->selected;
    // escape-error@+1 {{safecpp::Borrow view escapes}}
    retain_pointer(end[-2].selected);
}

i64 offset_distance(const Entries& entries SAFECPP_NOESCAPE) {
    Scratch slots[2]{};
    slots[1].selected = &entries[0];
    auto* cursor = slots;
    ++cursor;
    return (cursor - slots) + cursor->selected->value;
}

struct Accessor {
    const Entry* selected;
    const Entry* get() const { return selected; }
    const Entry& at() const { return *get(); }
    const Entry* save(const Entry*& output) const {
        // escape-error@+1 {{safecpp::Borrow view escapes}}
        output = selected;
        return selected;
    }
};

const Entry* read_accessor(const Entries& entries SAFECPP_NOESCAPE) {
    Accessor local{&entries[0]};
    const auto* alias = &local;
    // escape-error@+1 {{safecpp::Borrow view escapes}}
    return alias->get();
}

void use_accessor(const Entries& entries SAFECPP_NOESCAPE, const Entry*& output) {
    Accessor local{&entries[0]};
    inspect(local.at());
    read_pointer(local.save(output));
    // escape-error@+1 {{safecpp::Borrow view escapes}}
    retain_reference(local.at());
}

struct Lookup {
    Entry item;
    i64 read_and_store(const Entry*& output) const {
        const auto* alias = &item;
        // escape-error@+1 {{safecpp::Borrow view escapes}}
        output = alias;
        return item.value;
    }
    const Entry& operator[](i64) const {
        // escape-error@+1 {{safecpp::Borrow view escapes}}
        static const auto* saved = &item;
        return item;
    }
    const Entry& read(const Entry*& output) const {
        // escape-error@+1 {{safecpp::Borrow view escapes}}
        output = &item;
        return item;
    }
};

i64 use_lookup(const Lookup& lookup SAFECPP_NOESCAPE, const Entry*& output) {
    return lookup.read(output).value + lookup.read_and_store(output) + lookup[0].value;
}

uintptr_t encode_address(const Entry& item SAFECPP_NOESCAPE) {
    // escape-error@+1 {{safecpp::Borrow view escapes}}
    return reinterpret_cast<uintptr_t>(&item);
}

uintptr_t bit_copy_address(const Entry& item SAFECPP_NOESCAPE) {
    // escape-error@+1 {{safecpp::Borrow view escapes}}
    return __builtin_bit_cast(uintptr_t, &item);
}

void encode_owner(Owner& owner) {
    const auto view = owner.borrow();
    // escape-error@+1 {{safecpp::Borrow view escapes}}
    const auto bits = reinterpret_cast<uintptr_t>(&*view);
    (void)bits;
}

void use_erased(const Entries& entries SAFECPP_NOESCAPE, const Entry*& output) {
    Scratch local{};
    void* opaque = &local;
    local.selected = &entries[0];
    const auto* restored = static_cast<const Scratch*>(opaque);
    read_pointer(restored->selected);
    // escape-error@+1 {{safecpp::Borrow view escapes}}
    output = restored->selected;
    // escape-error@+1 {{safecpp::Borrow view escapes}}
    retain_pointer(static_cast<const Scratch*>(opaque)->selected);
    // escape-error@+1 {{safecpp::Borrow view escapes}}
    const auto bits = reinterpret_cast<uintptr_t>(opaque);
    (void)bits;
}

void use_indirect(const Entries& entries SAFECPP_NOESCAPE, void (*unknown)(const void*)) {
    Scratch local{&entries[0]};
    // escape-error@+1 {{safecpp::Borrow view escapes}}
    unknown(&local);
    // escape-error@+1 {{safecpp::Borrow view escapes}}
    unknown(static_cast<const void*>(&local));
    // escape-error@+1 {{safecpp::Borrow view escapes}}
    const auto bits = reinterpret_cast<uintptr_t>(&local);
    (void)bits;
}

void fixed_callbacks(const Entry& item SAFECPP_NOESCAPE, void (*unknown)(const Entry&)) {
    const auto read = &inspect;
    const auto copy = read;
    read(item);
    (*copy)(item);
    const auto unchecked = &retain_reference;
    // escape-error@+1 {{safecpp::Borrow view escapes}}
    unchecked(item);
    const auto opaque = unknown;
    // escape-error@+1 {{safecpp::Borrow view escapes}}
    opaque(item);
    auto mutable_callback = &inspect;
    // escape-error@+1 {{safecpp::Borrow view escapes}}
    mutable_callback(item);
}

// Both failed submissions and cancellation races must use stable storage.
void submit_buffer(const u8* data SAFECPP_ASYNC_RETAINED);
void receive_buffer(u8* data SAFECPP_ASYNC_RETAINED);
void defer_callback(void (*callback)(void*), void* context SAFECPP_ASYNC_RETAINED);
void defer_entry(const Entry* value SAFECPP_ASYNC_RETAINED) {
    (void)value;
}

void async_storage(bool choose, u8* pool, void (*callback)(void*)) {
    static const u8 stable[] = {1, 2};
    u8 bytes[2]{};
    const auto* alias = bytes + 1;
    // escape-error@+1 {{asynchronous operation retains stack storage}}
    submit_buffer(alias);
    // escape-error@+1 {{asynchronous operation retains stack storage}}
    submit_buffer(choose ? stable : bytes);
    // escape-error@+1 {{asynchronous operation retains stack storage}}
    receive_buffer(&bytes[0]);
    Entry item{};
    // escape-error@+1 {{asynchronous operation retains stack storage}}
    defer_callback(callback, static_cast<void*>(&item));
    const auto send = &submit_buffer;
    // escape-error@+1 {{asynchronous operation retains stack storage}}
    send(bytes);
    u8* selected = pool;
    if (choose) selected = bytes;
    // escape-error@+1 {{asynchronous operation retains stack storage}}
    receive_buffer(selected);
    submit_buffer(stable);
    receive_buffer(pool);
    defer_callback(callback, pool);
}

struct AsyncQueue {
    void send(const u8* data SAFECPP_ASYNC_RETAINED);
    void cancel();
};

template <typename Queue>
void async_member(Queue& queue) {
    struct Frame {
        u8 data[2];
    };
    Frame frame{};
    // escape-error@+1 {{asynchronous operation retains stack storage}}
    queue.send(frame.data);
    queue.cancel();
}

void async_loop(AsyncQueue& queue, u8* pool, i64 count) {
    async_member(queue);
    u8 local{};
    while (count > 0) {
        // escape-error@+1 {{asynchronous operation retains stack storage}}
        queue.send(pool);
        pool = &local;
        --count;
    }
}

void async_borrows(const Entries& entries SAFECPP_NOESCAPE, Owner& owner) {
    // escape-error@+1 {{safecpp::Borrow view escapes}}
    defer_entry(&entries[0]);
    const auto view = owner.borrow();
    // escape-error@+1 {{safecpp::Borrow view escapes}}
    defer_entry(&*view);
}

struct EntryRef {
    const Entry& item;
};

EntryRef wrap_index(const Entries& entries SAFECPP_NOESCAPE) {
    // escape-error@+1 {{safecpp::Borrow view escapes}}
    return {entries[0]};
}

void save_index_member(const Entries& entries SAFECPP_NOESCAPE) {
    struct Slot {
        const Entry* selected;
    };
    static Slot saved{};
    // escape-error@+1 {{safecpp::Borrow view escapes}}
    saved.selected = &entries[0];
    struct Copy {
        i64 value;
    };
    const Copy copy{entries[0].value};
    (void)copy;
}

const Entry* return_index(const Entries& entries SAFECPP_NOESCAPE) {
    const Entry* selected = nullptr;
    selected = &entries[0];
    // escape-error@+1 {{safecpp::Borrow view escapes}}
    return selected;
}

void store_index(const Entries& entries SAFECPP_NOESCAPE, const Entry*& output) {
    const auto& item = entries[0];
    inspect(item);
    // escape-error@+1 {{safecpp::Borrow view escapes}}
    output = &item;
    // escape-error@+1 {{safecpp::Borrow view escapes}}
    retain_reference(entries[1]);
}

auto capture_index(const Entries& entries SAFECPP_NOESCAPE) {
    const auto& item = entries[0];
    // escape-error@+1 {{safecpp::Borrow view escapes}}
    return [&] { return item.value; };
}

void guard_element(BorrowablePtr<Entries>& owner) {
    const auto view = owner.borrow();
    inspect((*view)[0]);
    // escape-error@+1 {{safecpp::Borrow view escapes}}
    retain_reference((*view)[0]);
}

auto bad_capture(const Entry& value SAFECPP_NOESCAPE) {
    auto callback = [&] { return value.value; };
    // escape-error@+1 {{safecpp::Borrow view escapes}}
    return callback;
}

i64 local_read(const Entry& value SAFECPP_NOESCAPE) {
    auto callback = [&] { return value.value; };
    return callback();
}

template <typename F>
void invoke_checked(F fn, const Entry& value SAFECPP_NOESCAPE) {
    // escape-error@+1 {{safecpp::Borrow view escapes}}
    fn(value);
}

void template_boundary(Owner& owner) {
    const auto view = owner.borrow();
    invoke_checked(retain_reference, *view);
}

i64 recurse(const Entry& value SAFECPP_NOESCAPE) {
    auto read = [&](auto&& self SAFECPP_NOESCAPE, bool again) -> i64 {
        return again ? self(self, false) : value.value;
    };
    return read(read, true);
}

void call_boundary(Owner& owner, void (*unknown)(const Entry&)) {
    const auto view = owner.borrow();
    forward_checked(*view);
    // escape-error@+1 {{safecpp::Borrow view escapes}}
    retain_reference(*view);
    // escape-error@+1 {{safecpp::Borrow view escapes}}
    retain_scalar(view->value);
    // escape-error@+1 {{safecpp::Borrow view escapes}}
    unknown(*view);
    struct SavedRef {
        explicit SavedRef(const Entry&);
    };
    // escape-error@+1 {{safecpp::Borrow view escapes}}
    SavedRef saved(*view);
}

void stored_views(Owner& owner, const i64*& output, bool choose) {
    const auto view = owner.borrow();
    // escape-error@+1 {{safecpp::Borrow view escapes}}
    const auto* pointer = &*view;
    // escape-error@+1 {{safecpp::Borrow view escapes}}
    const auto& alias = view->value;
    // escape-error@+1 {{safecpp::Borrow view escapes}}
    output = choose ? &view->value : nullptr;
    // escape-error@+1 {{safecpp::Borrow view escapes}}
    auto callback = [&view] { return view->value; };
    // escape-error@+1 {{safecpp::Borrow view escapes}}
    auto captured = [p = &*view] { return p->value; };
    struct Saved {
        const Entry* ptr;
    };
    // escape-error@+1 {{safecpp::Borrow view escapes}}
    Saved saved{view.operator->()};
    // escape-error@+1 {{safecpp::Borrow view escapes}}
    const auto* guard = &view;
    // escape-error@+1 {{safecpp::Borrow view escapes}}
    const auto& forwarded = forward_view(*view);
    struct PointerHolder {
        explicit PointerHolder(const Entry*);
    };
    // escape-error@+1 {{safecpp::Borrow view escapes}}
    PointerHolder holder(&*view);
    // escape-error@+1 {{safecpp::Borrow view escapes}}
    retain_pointer(&*view);
    read_pointer(&*view);
    const auto value = view->value;
    auto safe = [value] { return value; };
    (void)safe();
}

const Entry& escaping_reference(Owner& owner) {
    const auto view = owner.borrow();
    // expected-error@+2 {{reference to stack memory associated with local variable 'view'}}
    // escape-error@+1 {{safecpp::Borrow view escapes}}
    return *view;
}

}  // namespace safecpp::borrow_tests
