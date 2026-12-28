set(source "${CMAKE_CURRENT_BINARY_DIR}/object_lifetime_codegen.cc")
file(WRITE "${source}" [=[
#include "safecpp/object_lifetime.h"

struct PacketHeader {
    safecpp::u64 id;
    safecpp::u32 len;
    safecpp::u32 flags;
};

extern "C" safecpp::u64 load_id(const safecpp::u8 (&buf)[sizeof(PacketHeader)]) noexcept {
    PacketHeader hdr = safecpp::load_exact_bytes<PacketHeader>(buf);
    return hdr.id + hdr.len;
}

extern "C" void store_hdr(safecpp::u8 (&buf)[sizeof(PacketHeader)], PacketHeader hdr) noexcept {
    safecpp::store_exact_bytes<PacketHeader>(buf, hdr);
}

extern "C" safecpp::u64 start_and_read(void* storage, size_t n) noexcept {
    PacketHeader* hdr = safecpp::try_start_lifetime_as<PacketHeader>(storage, n);
    if (hdr == nullptr) return 0;
    return hdr->id;
}

extern "C" safecpp::u64 slot_roundtrip(safecpp::u64 x) noexcept {
    safecpp::typed_slot<safecpp::u64> slot;
    if (!slot.try_emplace(x + 1)) return 0;
    const safecpp::u64* p = slot.try_get();
    safecpp::u64 out = p ? *p : 0;
    (void)slot.try_destroy();
    return out;
}
]=])

execute_process(
    COMMAND "${COMPILER}" -std=c++23 -O2 -fno-exceptions -fno-rtti
            -I "${INCLUDE_DIR}" -S -emit-llvm "${source}" -o -
    OUTPUT_VARIABLE ir
    COMMAND_ERROR_IS_FATAL ANY
)
foreach(sym IN ITEMS "@malloc" "@free" "@_Znw" "@_Zdl" "@__cxa_" "@memcpy" "@memmove")
    if(ir MATCHES "${sym}")
        message(FATAL_ERROR "Unexpected call ${sym} in object_lifetime -O2 IR")
    endif()
endforeach()
if(NOT ir MATCHES "define.*@load_id")
    message(FATAL_ERROR "Expected @load_id definition in object_lifetime IR")
endif()
