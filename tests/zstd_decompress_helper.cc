#include "safecpp/checked_arithmetic.h"

#include <unistd.h>
#include <zstd.h>

int main() {
    char compressed[8192];
    size_t compressed_size = 0u;
    while (compressed_size < sizeof(compressed)) {
        size_t remaining = 0;
        if (safecpp::sub_overflow(sizeof(compressed), compressed_size, &remaining)) return 1;
        const ssize_t count = read(STDIN_FILENO, compressed + compressed_size, remaining);
        if (count < 0) return 1;
        if (count == 0) break;
        if (!safecpp::try_add_to(&compressed_size, count) || compressed_size > sizeof(compressed))
            return 1;
    }
    if (compressed_size == 0u || compressed_size == sizeof(compressed)) return 1;

    char plain[8192];
    const size_t plain_size = ZSTD_decompress(plain, sizeof(plain), compressed, compressed_size);
    if (ZSTD_isError(plain_size)) return 1;
    size_t written = 0u;
    while (written < plain_size) {
        size_t remaining = 0;
        if (safecpp::sub_overflow(plain_size, written, &remaining)) return 1;
        const ssize_t count = write(STDOUT_FILENO, plain + written, remaining);
        if (count <= 0 || !safecpp::try_add_to(&written, count) || written > plain_size) return 1;
    }
    return 0;
}
