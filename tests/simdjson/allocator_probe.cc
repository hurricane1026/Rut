// Standalone zero-libstdc++ probe for rutlang-ai/simdjson (safecpp fork).
// Links with -nostdlib++ and NO C++ runtime stubs (no operator new/delete,
// no std::__throw_*, no __cxa_pure_virtual).
#include "safecpp/checked_arithmetic.h"
#include "safecpp/checked_index_range.h"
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
    if (!safecpp::try_add_to(&calls, 1u) || calls == fail_at) return nullptr;
    size_t mask = 0, rounded = 0;
    if (safecpp::sub_overflow(alignment, 1u, &mask) || (alignment & mask) != 0 ||
        safecpp::add_overflow(used, mask, &rounded))
        return nullptr;
    const size_t offset = rounded & ~mask;
    size_t end = 0;
    if (safecpp::add_overflow(offset, bytes, &end) || end > sizeof(storage) ||
        !safecpp::try_add_to(&active, 1u))
        return nullptr;
    used = end;
    return storage + offset;
}

extern "C" void simdjson_rut_deallocate(void* p) noexcept {
    if (p && !safecpp::try_subtract_from(&active, 1u)) std::abort();
}

int main() {
    unsigned allocation_count = 0;
    {
        simdjson::ondemand::parser parser;
        if (parser.allocate(8192, 64)) return 1;
        allocation_count = calls;
        alignas(64) char input[128] = "{\"x\":42}";
        for ([[maybe_unused]] const auto i :
             ::safecpp::checked_index_range<10000>::constant<10000>()) {
            simdjson::ondemand::document doc;
            uint64_t value = 0;
            if (parser.iterate(input, 8, sizeof(input)).get(doc)) return 2;
            if (doc["x"].get_uint64().get(value) || value != 42) return 3;
        }
        if (calls != allocation_count) return 4;
    }
    if (active) return 5;
    for (safecpp::range_int<0, 4294967296LL> failure; failure < allocation_count;) {
        ++failure;
        used = 0;
        calls = 0;
        active = 0;
        fail_at = failure.to<unsigned>();
        {
            simdjson::ondemand::parser parser;
            const auto error = parser.allocate(8192, 64);
            if (error != simdjson::MEMALLOC) {
                std::fprintf(stderr, "failure=%u calls=%u\n", failure.to<unsigned>(), calls);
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
