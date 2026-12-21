// Standalone zero-libstdc++ probe for rutlang-ai/simdjson (safecpp fork).
// Links with -nostdlib++ and NO C++ runtime stubs (no operator new/delete,
// no std::__throw_*, no __cxa_pure_virtual).
#include "simdjson.h"
#ifdef SIMDJSON_THREADS_ENABLED
#error "allocator probe requires simdjson's non-threaded profile"
#endif

#include <cstdio>
#include <cstdlib>

namespace {
alignas(64) unsigned char storage[256 * 1024];
size_t used = 0;
unsigned calls = 0;
unsigned active = 0;
unsigned fail_at = 0;
}  // namespace

extern "C" void* simdjson_rut_allocate(size_t bytes, size_t alignment) noexcept {
    if (++calls == fail_at) return nullptr;
    const size_t mask = alignment - 1;
    const size_t offset = (used + mask) & ~mask;
    if (offset > sizeof(storage) || bytes > sizeof(storage) - offset) return nullptr;
    used = offset + bytes;
    ++active;
    return storage + offset;
}

extern "C" void simdjson_rut_deallocate(void* p) noexcept {
    if (p) --active;
}

int main() {
    unsigned allocation_count = 0;
    {
        simdjson::ondemand::parser parser;
        if (parser.allocate(8192, 64)) return 1;
        allocation_count = calls;
        alignas(64) char input[128] = "{\"x\":42}";
        for (unsigned i = 0; i < 10000; ++i) {
            simdjson::ondemand::document doc;
            uint64_t value = 0;
            if (parser.iterate(input, 8, sizeof(input)).get(doc)) return 2;
            if (doc["x"].get_uint64().get(value) || value != 42) return 3;
        }
        if (calls != allocation_count) return 4;
    }
    if (active) return 5;
    for (unsigned failure = 1; failure <= allocation_count; ++failure) {
        used = 0;
        calls = 0;
        active = 0;
        fail_at = failure;
        {
            simdjson::ondemand::parser parser;
            const auto error = parser.allocate(8192, 64);
            if (error != simdjson::MEMALLOC) {
                std::fprintf(stderr, "failure=%u calls=%u\n", failure, calls);
                return 6;
            }
            // Recovery on the same parser must work after allocation failure.
            fail_at = 0;
            if (parser.allocate(8192, 64)) return 7;
        }
        if (active) return 8;
    }
    std::printf("PASS: %u allocator failure points; 10000 parses without allocation\n",
                allocation_count);
    return 0;
}
