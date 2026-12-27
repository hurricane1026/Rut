# Compile exactly the same source path in both modes. This keeps source
# locations and file names identical even on targets that record them.
set(source "${CMAKE_CURRENT_BINARY_DIR}/initialized_memory_codegen.cc")
file(WRITE "${source}" [=[
#include "safecpp/initialized_memory.h"
#include <algorithm>
#include <array>
#include <span>
#include <cstring>
#ifdef PLAIN
#undef SAFECPP_TRACK_INIT
#undef SAFECPP_READS
#undef SAFECPP_WRITER
#undef SAFECPP_WRITES_RETURN
#undef SAFECPP_INITIALIZED
#define SAFECPP_WRITER(slot)
#define SAFECPP_WRITES_RETURN
#define SAFECPP_INITIALIZED
#define SAFECPP_TRACK_INIT
#define SAFECPP_READS
#endif
void send_bytes(const unsigned char* p SAFECPP_READS, int size);
void encode(unsigned char x, bool flag) {
    SAFECPP_TRACK_INIT unsigned char bytes[1024];
    bytes[0] = x;
    if (flag) bytes[1] = 42;
    else bytes[1] = 7;
    send_bytes(bytes, 2);
}
void encode_span(unsigned char tag) {
    SAFECPP_TRACK_INIT unsigned char bytes[16];
    auto header = std::span{bytes}.subspan<2, 2>();
    header[0] = tag;
    bytes[3] = 1;
    send_bytes(header.data(), header.size());
}
void fill(unsigned char n, unsigned char x) {
    SAFECPP_TRACK_INIT unsigned char bytes[256];
    for (unsigned i = 0; i < n; ++i) bytes[i] = x;
    send_bytes(bytes, n);
    for (unsigned i = 0; i < sizeof(bytes); ++i) bytes[i] = 7;
    send_bytes(bytes, sizeof(bytes));
}
void copy_prefix(size_t n) {
    SAFECPP_TRACK_INIT unsigned char source[128], target[128];
    if (n > sizeof(source) - 1) return;
    std::memset(source, 7, n);
    std::memcpy(target, source, n);
    auto tail = std::span{target}.subspan<1>();
    std::memmove(tail.data(), target, n);
    send_bytes(tail.data(), n);
}
void refill(unsigned char tag) {
    SAFECPP_TRACK_INIT unsigned char bytes[4]{};
    send_bytes(bytes, 4);
#ifndef PLAIN
    SAFECPP_RESET_INIT(bytes);
#endif
    SAFECPP_TRACK_INIT std::array<unsigned char, 4> tmp;
    std::fill_n(tmp.begin(), 4, tag);
    std::copy_n(tmp.begin(), 4, bytes);
    send_bytes(bytes, 4);
}
using Writer = int (*)(void*, void*, size_t);
int receive(void* dst SAFECPP_WRITES_RETURN, size_t cap);
void callback(Writer fn SAFECPP_WRITER(1), void* ctx) {
    SAFECPP_TRACK_INIT unsigned char buf[64];
    auto n = fn(ctx, buf, sizeof buf);
    if (n >= 0) send_bytes(buf, n);
    auto m = receive(buf, sizeof buf);
    if (m >= 0) send_bytes(buf, m);
}
void completion(const unsigned char* data SAFECPP_INITIALIZED, int n) {
    if (n <= 0) return;
    std::span<const unsigned char> input(data, n);
    send_bytes(input.data(), n);
}
]=])

foreach(opt IN ITEMS -O0 -O2 -O3)
    foreach(mode IN ITEMS PLAIN NORMAL)
        execute_process(
            COMMAND "${COMPILER}" -std=c++23 "${opt}" "-D${mode}" -I "${INCLUDE_DIR}"
                    -S "${source}" -o -
            OUTPUT_VARIABLE asm_${mode}
            COMMAND_ERROR_IS_FATAL ANY
        )
    endforeach()
    if(NOT asm_PLAIN STREQUAL asm_NORMAL OR asm_NORMAL STREQUAL "")
        message(FATAL_ERROR "Initialization annotations changed assembly at ${opt}")
    endif()
endforeach()
