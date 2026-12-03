#include "rut/common/range_int.h"

using namespace rut;

void raw(unsigned length);  // expected-warning {{32-bit unsigned parameter requires a named ABI or protocol type}}
void spelled(unsigned int);  // expected-warning {{32-bit unsigned parameter requires a named ABI or protocol type}}

using Narrow = unsigned;  // expected-warning {{type source introduces an unmarked 32-bit unsigned parameter}}
typedef Narrow Hidden;  // expected-warning {{type source introduces an unmarked 32-bit unsigned parameter}}
void split(
    const Hidden*
        capacity);  // expected-warning {{32-bit unsigned parameter requires a named ABI or protocol type}}
void output(unsigned&);  // expected-warning {{32-bit unsigned parameter requires a named ABI or protocol type}}
void array(unsigned slots[]);  // expected-warning {{32-bit unsigned parameter requires a named ABI or protocol type}}

using Callback = void (*)(unsigned bound);  // expected-warning {{32-bit unsigned parameter requires a named ABI or protocol type}}

#define WIDTH_ARGUMENT unsigned n  // expected-warning {{type source introduces an unmarked 32-bit unsigned parameter}}
void macro_argument(WIDTH_ARGUMENT);  // expected-warning {{32-bit unsigned parameter requires a named ABI or protocol type}}

#define TWO_ARGUMENTS unsigned left, unsigned right  // expected-warning 2 {{type source introduces an unmarked 32-bit unsigned parameter}}
void macro_two(TWO_ARGUMENTS);  // expected-warning 2 {{32-bit unsigned parameter requires a named ABI or protocol type}}

#define TWO_FUNCTIONS void first_macro(unsigned a); void second_macro(unsigned b);  // expected-warning 2 {{type source introduces an unmarked 32-bit unsigned parameter}}
TWO_FUNCTIONS  // expected-warning 2 {{32-bit unsigned parameter requires a named ABI or protocol type}}

enum class Tag : unsigned { A };
void ordinary(i64 length, range_int<0, 256> count, Tag tag, bool flag, char32_t code_point);
void rejected_overload(unsigned value) = delete;

using PduField = unsigned;  // RUT_32BIT: PROTOCOL field in the sample packet.
using WireField = PduField;
void wire(WireField, PduField*, const PduField&);

// expected-warning@+1 {{type source introduces an unmarked 32-bit unsigned parameter}}
using OsCount = unsigned;  // RUT_32BIT: ABI
void no_reason(OsCount);  // expected-warning {{32-bit unsigned parameter requires a named ABI or protocol type}}
// expected-warning@+1 {{type source introduces an unmarked 32-bit unsigned parameter}}
using Fake = unsigned;  // RUT_32BIT: PROJECT an internal convenience.
void no_boundary(Fake);  // expected-warning {{32-bit unsigned parameter requires a named ABI or protocol type}}

template <typename T>
void generic(T value) {}
void use_generic() { generic(unsigned{0}); }
