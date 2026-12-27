#include "safecpp/sensitive_context.h"

struct AuthTag {};
struct CookieTag {};

void log_raw(const char*);
void log_bytes(const safecpp::u8*);
void take_auth(safecpp::sensitive_value<AuthTag>);

void reject_implicit_raw_exposure(safecpp::sensitive_value<AuthTag> auth,
                                  safecpp::sensitive_value<CookieTag> cookie) {
    // expected-error@+1 {{no matching function for call to 'log_raw'}}
    log_raw(auth);
    // expected-error@+1 {{no matching function for call to 'log_bytes'}}
    log_bytes(auth);
    // expected-error@+1 {{no matching function for call to 'take_auth'}}
    take_auth(cookie);
}

void reject_secret_buffer_copy_and_move(safecpp::secret_buffer<16>& a) {
    // expected-error@+1 {{call to deleted constructor}}
    safecpp::secret_buffer<16> b(a);
    // expected-error@+1 {{call to deleted constructor}}
    safecpp::secret_buffer<16> c(static_cast<safecpp::secret_buffer<16>&&>(a));
    safecpp::secret_buffer<16> d;
    // expected-error@+1 {{overload resolution selected deleted operator '='}}
    d = a;
    // expected-error@+1 {{overload resolution selected deleted operator '='}}
    d = static_cast<safecpp::secret_buffer<16>&&>(a);
    (void)b;
    (void)c;
    (void)d;
}

void reject_forged_digests_and_reuse_key() {
    // expected-error@+1 {{no matching constructor for initialization of 'safecpp::identity_digest'}}
    safecpp::identity_digest id(42);
    // expected-error@+1 {{no matching constructor for initialization of 'safecpp::policy_digest'}}
    safecpp::policy_digest pol(7);
    (void)id;
    (void)pol;
}
