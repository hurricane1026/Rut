#include "rut/common/range_int.h"

using namespace rut;

void raw(u32 length);  // expected-warning {{32-bit unsigned parameter requires a named ABI or protocol type}}
void spelled(unsigned int);  // expected-warning {{32-bit unsigned parameter requires a named ABI or protocol type}}

using Narrow = u32;
typedef Narrow Hidden;
void split(
    const Hidden*
        capacity);  // expected-warning {{32-bit unsigned parameter requires a named ABI or protocol type}}
void output(u32&);  // expected-warning {{32-bit unsigned parameter requires a named ABI or protocol type}}
void array(u32 slots[]);  // expected-warning {{32-bit unsigned parameter requires a named ABI or protocol type}}

using Callback = void (*)(u32 bound);  // expected-warning {{32-bit unsigned parameter requires a named ABI or protocol type}}

#define WIDTH_ARGUMENT u32 n
void macro_argument(WIDTH_ARGUMENT);  // expected-warning {{32-bit unsigned parameter requires a named ABI or protocol type}}

enum class Tag : u32 { A };
void ordinary(i64 length, range_int<0, 256> count, Tag tag, bool flag);

using PduField = u32;  // RUT_32BIT: PROTOCOL field in the sample packet.
using WireField = PduField;
void wire(WireField, PduField*, const PduField&);

using OsCount = u32;  // RUT_32BIT: ABI
void no_reason(OsCount);  // expected-warning {{32-bit unsigned parameter requires a named ABI or protocol type}}
using Fake = u32;  // RUT_32BIT: PROJECT an internal convenience.
void no_boundary(Fake);  // expected-warning {{32-bit unsigned parameter requires a named ABI or protocol type}}

template <typename T>
void generic(T value) {}
void use_generic() { generic(u32{0}); }
