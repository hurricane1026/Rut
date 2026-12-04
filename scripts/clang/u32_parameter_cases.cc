#include "rut/common/range_int.h"
#include <atomic>

using namespace rut;

// expected-warning@+1 {{32-bit unsigned parameter requires a named ABI or protocol type}}
void raw(unsigned length);
// expected-warning@+1 {{32-bit unsigned parameter requires a named ABI or protocol type}}
void spelled(unsigned int);

// expected-warning@+1 {{type source introduces an unmarked 32-bit unsigned parameter}}
using Narrow = unsigned;
// expected-warning@+1 {{type source introduces an unmarked 32-bit unsigned parameter}}
typedef Narrow Hidden;
void split(
    const Hidden*
        // expected-warning@+1 {{32-bit unsigned parameter requires a named ABI or protocol type}}
        capacity);
// expected-warning@+1 {{32-bit unsigned parameter requires a named ABI or protocol type}}
void output(unsigned&);
// expected-warning@+1 {{32-bit unsigned parameter requires a named ABI or protocol type}}
void array(unsigned slots[]);

// expected-warning@+1 {{32-bit unsigned parameter requires a named ABI or protocol type}}
using Callback = void (*)(unsigned bound);

// expected-warning@+1 {{type source introduces an unmarked 32-bit unsigned parameter}}
#define WIDTH_ARGUMENT unsigned n
// expected-warning@+1 {{32-bit unsigned parameter requires a named ABI or protocol type}}
void macro_argument(WIDTH_ARGUMENT);

// expected-warning@+1 2 {{type source introduces an unmarked 32-bit unsigned parameter}}
#define TWO_ARGUMENTS unsigned left, unsigned right
// expected-warning@+1 2 {{32-bit unsigned parameter requires a named ABI or protocol type}}
void macro_two(TWO_ARGUMENTS);

// expected-warning@+3 {{type source introduces an unmarked 32-bit unsigned parameter}}
// expected-warning@+3 {{type source introduces an unmarked 32-bit unsigned parameter}}
#define TWO_FUNCTIONS             \
    void first_macro(unsigned a); \
    void second_macro(unsigned b);
// expected-warning@+1 2 {{32-bit unsigned parameter requires a named ABI or protocol type}}
TWO_FUNCTIONS

enum class Tag : unsigned { A };
void ordinary(i64 length, range_int<0, 256> count, Tag tag, bool flag, char32_t code_point);
void rejected_overload(unsigned value) = delete;

using PduField = unsigned;  // RUT_32BIT: PROTOCOL field in the sample packet.
using WireField = PduField;
void wire(WireField, PduField*, const PduField&);

template <typename T>
using CallbackTemplate = void (*)(T);
// expected-warning@+1 {{32-bit unsigned parameter requires a named ABI or protocol type}}
using NarrowCallback = CallbackTemplate<unsigned>;
// expected-warning@+1 {{32-bit unsigned parameter requires a named ABI or protocol type}}
void register_callback(CallbackTemplate<unsigned>);
using PlatformCallback = CallbackTemplate<PduField>;
using SignedCallback = CallbackTemplate<i64>;

template <typename T>
using NestedCallback = void (*)(void (*)(T), T);
// expected-warning@+1 2 {{32-bit unsigned parameter requires a named ABI or protocol type}}
using TwoNarrowParameters = NestedCallback<unsigned>;
using TwoNamedParameters = NestedCallback<WireField>;

template <typename T>
// expected-warning@+1 {{32-bit unsigned parameter requires a named ABI or protocol type}}
using FixedWidthCallback = void (*)(unsigned, T);
using OneReportedDeclaration = FixedWidthCallback<i64>;

template <typename T>
struct CallbackOwner {
    using Fn = void (*)(T*, void (*)(T));
    // expected-warning@+1 {{32-bit unsigned parameter requires a named ABI or protocol type}}
    using Mixed = void (*)(unsigned, T);
};
// expected-warning@+1 2 {{32-bit unsigned parameter requires a named ABI or protocol type}}
using NarrowMember = CallbackOwner<unsigned>::Fn;
using ProtocolMember = CallbackOwner<WireField>::Fn;
// expected-warning@+1 {{32-bit unsigned parameter requires a named ABI or protocol type}}
using NarrowMixed = CallbackOwner<unsigned>::Mixed;
using ProtocolMixed = CallbackOwner<WireField>::Mixed;

template <typename T = unsigned>
struct RawDefaultCallback {
    using Fn = void (*)(T);
};
template <typename T = PduField>
struct ProtocolDefaultCallback {
    using Fn = void (*)(T);
};
// expected-warning@+1 {{32-bit unsigned parameter requires a named ABI or protocol type}}
using NarrowDefault = RawDefaultCallback<>::Fn;
using ProtocolDefault = ProtocolDefaultCallback<>::Fn;

template <typename... Args>
struct VariadicCallbackOwner {
    using Fn = void (*)(Args...);
};
// expected-warning@+1 {{32-bit unsigned parameter requires a named ABI or protocol type}}
using OneNarrowPackMember = VariadicCallbackOwner<WireField, unsigned, i64>::Fn;
using ProtocolPackMember = VariadicCallbackOwner<WireField, PduField, i64>::Fn;

// expected-warning@+1 {{type source introduces an unmarked 32-bit integer field}}
using HiddenCounter = unsigned;
using PlatformField = int;  // RUT_32BIT: ABI sample native structure.
struct Storage {
    // expected-warning@+1 {{32-bit integer field requires a named ABI or protocol type}}
    HiddenCounter counter;
    // expected-warning@+1 {{32-bit integer field requires a named ABI or protocol type}}
    int capacity;
    // expected-warning@+1 {{32-bit integer field requires a named ABI or protocol type}}
    unsigned* offsets;
    // expected-warning@+1 {{32-bit integer field requires a named ABI or protocol type}}
    unsigned lengths[2];
    // expected-warning@+1 {{32-bit integer field requires a named ABI or protocol type}}
    static constexpr HiddenCounter max_entries = 4;
    PlatformField socket;
    PduField wire_code;
    i64 length;
    Tag status;
    bool valid;
};

template <typename T>
struct ParameterizedStorage {
    T capacity;
    static constexpr T max_entries{};
};
ParameterizedStorage<WireField> protocol_storage;
// expected-warning@+1 2 {{32-bit integer field requires a named ABI or protocol type}}
ParameterizedStorage<unsigned> narrow_storage;
ParameterizedStorage<i64> signed_storage;

// expected-warning@+1 {{type source introduces an unmarked 32-bit integer field}}
using AtomicCount = unsigned;
struct AtomicStorage {
    // expected-warning@+1 {{32-bit integer field requires a named ABI or protocol type}}
    std::atomic<AtomicCount> count;
    // expected-warning@+1 {{32-bit integer field requires a named ABI or protocol type}}
    std::atomic<int> errors[2];
    // expected-warning@+1 {{32-bit integer field requires a named ABI or protocol type}}
    inline static std::atomic inferred{1u};
    std::atomic<PlatformField> os_result;
    std::atomic<WireField> wire_value;
    std::atomic<i64> length;
    std::atomic<bool> ready;
};

template <typename T>
struct AtomicOwner {
    std::atomic<T> value;
};
AtomicOwner<WireField> protocol_atomic;
// expected-warning@+1 {{32-bit integer field requires a named ABI or protocol type}}
AtomicOwner<unsigned> narrow_atomic;

// expected-warning@+1 {{type source introduces an unmarked 32-bit unsigned parameter}}
using OsCount = unsigned;  // RUT_32BIT: ABI
// expected-warning@+1 {{32-bit unsigned parameter requires a named ABI or protocol type}}
void no_reason(OsCount);
// expected-warning@+1 {{type source introduces an unmarked 32-bit unsigned parameter}}
using Fake = unsigned;  // RUT_32BIT: PROJECT an internal convenience.
// expected-warning@+1 {{32-bit unsigned parameter requires a named ABI or protocol type}}
void no_boundary(Fake);

template <typename T>
void generic(T value) {}
void use_generic() {
    generic(unsigned{0});
}

template <typename T, bool>
struct PartialStorage;
template <typename T>
struct PartialStorage<T*, true> {
    T value;
    using Callback = void (*)(T);
};
// expected-warning@+2 {{type source introduces an unmarked 32-bit integer field}}
// expected-warning@+1 {{type source introduces an unmarked 32-bit unsigned parameter}}
using PartialRaw = unsigned;
// expected-warning@+1 {{32-bit integer field requires a named ABI or protocol type}}
PartialStorage<PartialRaw*, true> partial_raw;
PartialStorage<PduField*, true> partial_wire;
PartialStorage<WireField*, true> partial_wire_alias;
using WirePointer = WireField*;
PartialStorage<WirePointer, true> partial_wire_pointer;
using MisleadingPointer = unsigned*;  // RUT_32BIT: ABI pointer is not a width alias.
// expected-warning@+1 {{32-bit integer field requires a named ABI or protocol type}}
PartialStorage<MisleadingPointer, true> partial_raw_pointer;
PartialStorage<i64*, true> partial_signed;
// expected-warning@+2 {{32-bit integer field requires a named ABI or protocol type}}
// expected-warning@+1 {{32-bit unsigned parameter requires a named ABI or protocol type}}
using PartialRawCallback = PartialStorage<PartialRaw*, true>::Callback;
using PartialWireCallback = PartialStorage<WireField*, true>::Callback;

template <typename T, bool>
struct NestedPointerPartial;
template <typename T>
struct NestedPointerPartial<T**, true> {
    T value;
    using Callback = void (*)(T);
};
// expected-warning@+1 {{32-bit integer field requires a named ABI or protocol type}}
NestedPointerPartial<unsigned**, true> nested_raw;
NestedPointerPartial<WireField**, true> nested_wire;
using WirePointerPointer = WireField**;
NestedPointerPartial<WirePointerPointer, true> nested_wire_alias;
// expected-warning@+2 {{32-bit integer field requires a named ABI or protocol type}}
// expected-warning@+1 {{32-bit unsigned parameter requires a named ABI or protocol type}}
using NestedRawCallback = NestedPointerPartial<unsigned**, true>::Callback;
using NestedWireCallback = NestedPointerPartial<WireField**, true>::Callback;

template <typename T, bool>
struct DirectPartial;
template <typename T>
struct DirectPartial<T, true> {
    T value;
};
// expected-warning@+1 {{32-bit integer field requires a named ABI or protocol type}}
DirectPartial<unsigned, true> direct_raw;
DirectPartial<WireField, true> direct_wire;

template <typename T, bool>
struct QualifiedPartial;
template <typename T>
struct QualifiedPartial<const T*, true> {
    T value;
};
QualifiedPartial<const WireField*, true> qualified_wire;
QualifiedPartial<const unsigned*, true> qualified_raw;

template <typename T, typename U>
struct AmbiguousPartial;
template <typename T>
struct AmbiguousPartial<T*, T*> {
    T value;
};
AmbiguousPartial<WireField*, unsigned*> ambiguous_aliases;
