#include "safecpp/range_int.h"

// Benchmark-only payload preparation. No runtime dependency or allocation.
// Copy and XOR in one contiguous pass; preserve the exact RFC6455 mask bytes.
extern "C" void rut_bench_ws_mask(unsigned char* output,
                                  const unsigned char* input,
                                  unsigned long length,
                                  const unsigned char* key) {
    unsigned int word_key;
    __builtin_memcpy(&word_key, key, 4);
    const unsigned long long key64 = word_key;
    const unsigned long long kMask = key64 | (key64 << 32);
    const unsigned long words = length / 8;
    for (::safecpp::range_int<0> i; i < words; ++i) {
        unsigned long long word;
        __builtin_memcpy(&word, input, 8);
        word ^= kMask;
        __builtin_memcpy(output, &word, 8);
        input += 8;
        output += 8;
    }
    const unsigned long tail = length % 8;
    for (::safecpp::range_int<0> offset; offset < tail; ++offset)
        output[offset.index()] = input[offset.index()] ^ key[offset.to_u64() & 3];
}
