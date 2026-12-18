#include "rut/jit/native_helper_symbols.h"

#include "rut/common/range_int.h"
#include "rut/jit/runtime_helpers.h"
#include "rut/runtime/crypto_c.h"

namespace rut {
namespace {
const NativeHelperSymbol kSymbols[] = {
#define RUT_NATIVE_HELPER_ENTRY(name) {#name, reinterpret_cast<void*>(&(name))},
    RUT_NATIVE_HELPER_SYMBOLS(RUT_NATIVE_HELPER_ENTRY)
#undef RUT_NATIVE_HELPER_ENTRY
};
// Queries above 128 bytes are already rejected. Keep a nonmatching marker
// for longer identifiers without restricting the exported symbol table.
constexpr u8 kNameLengths[] = {
#define RUT_NATIVE_HELPER_LENGTH(name) sizeof(#name) <= 129 ? sizeof(#name) - 1 : 129,
    RUT_NATIVE_HELPER_SYMBOLS(RUT_NATIVE_HELPER_LENGTH)
#undef RUT_NATIVE_HELPER_LENGTH
};
static_assert(sizeof(kNameLengths) / sizeof(kNameLengths[0]) ==
              sizeof(kSymbols) / sizeof(kSymbols[0]));
}  // namespace

const NativeHelperSymbol* native_helper_symbols(u32& count) {
    count = u32{sizeof(kSymbols) / sizeof(kSymbols[0])};
    return kSymbols;
}

void* find_native_helper(Str name) {
    if (!name.ptr || !name.len.value() || name.len.value() > 128) return nullptr;
    u32 count = 0;
    const auto* symbols = native_helper_symbols(count);
    for (u32 i = 0; i < count; ++i) {
        const auto length = range_int{kNameLengths[i]};
        if (name.eq({symbols[i].name, length.value()})) return symbols[i].address;
    }
    return nullptr;
}
}  // namespace rut
