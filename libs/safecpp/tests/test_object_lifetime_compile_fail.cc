#include "safecpp/object_lifetime.h"

struct NonTrivial {
    int x = 0;
    ~NonTrivial() {}
};

// Trivially copyable and trivially destructible, but NOT implicit-lifetime:
// non-aggregate with user-provided converting ctor, deleted copy/move ctors,
// and defaulted copy assignment.
struct NonAggCodex {
    int x;
    NonAggCodex(int v) : x(v) {}
    NonAggCodex(const NonAggCodex&) = delete;
    NonAggCodex(NonAggCodex&&) = delete;
    NonAggCodex& operator=(const NonAggCodex&) = default;
};

struct NonAggDelDtor {
    int x;
    NonAggDelDtor() = default;
    ~NonAggDelDtor() = delete;
};

struct UserDtorAgg {
    int x;
    ~UserDtorAgg() {}
};

struct NonAggUserDtor {
    int x;
    NonAggUserDtor() = default;
    ~NonAggUserDtor() {}
};

void reject_nontrivial_byte_ops(const safecpp::u8 (&buf)[sizeof(NonTrivial)], NonTrivial* out) {
    // expected-error@+1 {{no matching function for call to 'try_load_bytes'}}
    (void)safecpp::try_load_bytes<NonTrivial>(buf, out);
}

void reject_nontrivial_start_lifetime(void* storage, size_t len) {
    // expected-error@+1 {{no matching function for call to 'try_start_lifetime_as'}}
    (void)safecpp::try_start_lifetime_as<NonTrivial>(storage, len);
    // expected-error@+1 {{no matching function for call to 'try_start_lifetime_as'}}
    (void)safecpp::try_start_lifetime_as<NonAggCodex>(storage, len);
    // expected-error@+1 {{no matching function for call to 'try_start_lifetime_as'}}
    (void)safecpp::try_start_lifetime_as<NonAggDelDtor>(storage, len);
    // expected-error@+1 {{no matching function for call to 'try_start_lifetime_as'}}
    (void)safecpp::try_start_lifetime_as<UserDtorAgg>(storage, len);
    // expected-error@+1 {{no matching function for call to 'try_start_lifetime_as'}}
    (void)safecpp::try_start_lifetime_as<NonAggUserDtor>(storage, len);
}

void reject_const_start_lifetime(const void* storage, size_t len) {
    // expected-error@+1 {{call to deleted function 'try_start_lifetime_as'}}
    (void)safecpp::try_start_lifetime_as<int>(storage, len);
}

void accept_codex_byte_ops(const safecpp::u8 (&buf)[sizeof(NonAggCodex)], NonAggCodex* out) {
    (void)safecpp::try_load_bytes<NonAggCodex>(buf, out);
}

void reject_typed_slot_copy(safecpp::typed_slot<int>& a) {
    // expected-error@+1 {{call to deleted constructor}}
    safecpp::typed_slot<int> b(a);
    (void)b;
}
