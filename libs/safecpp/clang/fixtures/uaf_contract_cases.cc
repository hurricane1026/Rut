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

struct Queue {
    void push(const char* data SAFECPP_ASYNC_RETAINED);
};
void Queue::push(const char*) {}

}  // namespace contract_tests
