#include "safecpp/semantic_int.h"

struct TokenA {};
struct TokenB {};
struct FlagsA {};

void reject_cross_unit_mix(safecpp::byte_count bytes,
                           safecpp::element_count<int> elems,
                           safecpp::byte_offset off1,
                           safecpp::byte_offset off2,
                           safecpp::monotonic_ns t1,
                           safecpp::monotonic_ns t2,
                           safecpp::realtime_ns rt,
                           safecpp::duration_ms d_ms,
                           safecpp::file_descriptor fd,
                           safecpp::opaque_token<TokenA> tok_a,
                           safecpp::opaque_token<TokenB> tok_b,
                           safecpp::flag_bits<FlagsA> flags) {
    // expected-error@+1 {{invalid operands to binary expression}}
    (void)(bytes + elems);
    // expected-error@+1 {{invalid operands to binary expression}}
    (void)(off1 + off2);
    // expected-error@+1 {{invalid operands to binary expression}}
    (void)(t1 + t2);
    safecpp::monotonic_ns out_t;
    // expected-error@+1 {{no viable conversion from 'duration<1000 * 1000 aka 1000000>' to 'duration<1>'}}
    (void)safecpp::monotonic_ns::try_advance(t1, d_ms, &out_t);
    // expected-error@+1 {{invalid operands to binary expression}}
    (void)(t1 == rt);
    // expected-error@+1 {{invalid operands to binary expression}}
    (void)(fd + 1);
    // expected-error@+1 {{invalid operands to binary expression}}
    (void)(tok_a == tok_b);
    // expected-error@+1 {{invalid operands to binary expression}}
    (void)(tok_a + tok_a);
    // expected-error@+1 {{invalid operands to binary expression}}
    (void)(flags + flags);
    // expected-error@+1 {{no viable conversion from 'safecpp::byte_count'}}
    long raw_bytes = bytes;
    (void)raw_bytes;
}
