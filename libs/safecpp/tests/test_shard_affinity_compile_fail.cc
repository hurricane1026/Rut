#include "safecpp/shard_affinity.h"

struct NonTrivialPayload {
    int x = 0;
    ~NonTrivialPayload() {}
};

struct DerivedLocal : safecpp::shard_local_tag {
    int x = 0;
};

void reject_non_transferable_messages() {
    // expected-error@+1 {{constraints not satisfied for class template 'shard_message'}}
    safecpp::shard_message<int*> ptr_msg;
    (void)ptr_msg;

    // expected-error@+1 {{constraints not satisfied for class template 'shard_message'}}
    safecpp::shard_message<const char*> cptr_msg;
    (void)cptr_msg;

    // expected-error@+1 {{constraints not satisfied for class template 'shard_message'}}
    safecpp::shard_message<int&> ref_msg;
    (void)ref_msg;

    // expected-error@+1 {{constraints not satisfied for class template 'shard_message'}}
    safecpp::shard_message<safecpp::shard_local<int>> local_msg;
    (void)local_msg;

    // expected-error@+1 {{constraints not satisfied for class template 'shard_message'}}
    safecpp::shard_message<DerivedLocal> derived_local_msg;
    (void)derived_local_msg;

    // expected-error@+1 {{constraints not satisfied for class template 'shard_message'}}
    safecpp::shard_message<NonTrivialPayload> nontrivial_msg;
    (void)nontrivial_msg;
}

void reject_shard_local_copy_and_move(safecpp::shard_local<int>& a) {
    // expected-error@+1 {{call to deleted constructor}}
    safecpp::shard_local<int> b(a);
    // expected-error@+1 {{call to deleted constructor}}
    safecpp::shard_local<int> c(static_cast<safecpp::shard_local<int>&&>(a));
    safecpp::shard_local<int> d(safecpp::shard_id::constant<1>(), 0);
    // expected-error@+1 {{overload resolution selected deleted operator '='}}
    d = a;
    // expected-error@+1 {{overload resolution selected deleted operator '='}}
    d = static_cast<safecpp::shard_local<int>&&>(a);
    (void)b;
    (void)c;
    (void)d;
}

void reject_invalid_shard_id_constant() {
    // expected-error@+1 {{calling a private constructor of class 'safecpp::shard_id'}}
    safecpp::shard_id forged(1, 0);
    (void)forged;
}
