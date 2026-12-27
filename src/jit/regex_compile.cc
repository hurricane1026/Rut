#include "rut/common/range_int.h"
#include "rut/jit/runtime_helpers.h"
#include "rut/runtime/mapped_array.h"
#include "safecpp/cstring_view.h"

#include <hs.h>
#include <stdio.h>
#include <string.h>

using namespace rut;
namespace {
thread_local char t_regex_compile_error[256] = "";
static void set_regex_compile_error(SAFECPP_NUL_TERMINATED const char* msg) {
    if (!msg) msg = "regex compilation failed";
    snprintf(t_regex_compile_error, sizeof(t_regex_compile_error), "%s", msg);
}

}  // namespace

[[nodiscard]] void* rut_helper_regex_compile(const char* pattern, i64 pattern_len) {
    t_regex_compile_error[0] = '\0';
    range_int<0, __int128_t{UINT32_MAX} - 6> checked_length;
    if (!checked_length.try_set(pattern_len) || !pattern) {
        set_regex_compile_error("missing regex pattern");
        return nullptr;
    }
    // `checked_length` proves this conversion and the seven-byte wrapper
    // addition remain within the fixed external regex input bound.
    constexpr auto kPrefix = range_constant<4>();
    const auto suffix = checked_length + kPrefix;
    const auto kSize = checked_length + range_constant<7>();
    char local[1031];
    char* nul_pattern = local;
    MappedArray<char> large;
    if (kSize > sizeof(local)) {
        if (!large.init(kSize.to<decltype(large.size())>())) {
            set_regex_compile_error("out of memory while preparing regex pattern");
            return nullptr;
        }
        nul_pattern = large.data();
    }
    nul_pattern[0] = '^';
    nul_pattern[1] = '(';
    nul_pattern[2] = '?';
    nul_pattern[3] = ':';
    memcpy(nul_pattern + kPrefix.index(), pattern, checked_length.to_u64());
    nul_pattern[suffix.index()] = ')';
    nul_pattern[(suffix + range_constant<1>()).index()] = '$';
    nul_pattern[(suffix + range_constant<2>()).index()] = '\0';

    hs_database_t* db = nullptr;
    hs_compile_error_t* compile_error = nullptr;
    hs_error_t rc =
        hs_compile(nul_pattern, HS_FLAG_SINGLEMATCH, HS_MODE_BLOCK, nullptr, &db, &compile_error);
    if (rc != 0 || !db) {
        set_regex_compile_error(compile_error ? compile_error->message : nullptr);
        if (compile_error) hs_free_compile_error(compile_error);
        return nullptr;
    }
    void* handle = rut_helper_regex_adopt(db);
    if (!handle) set_regex_compile_error("cannot allocate regex handle");
    return handle;
}

[[nodiscard]] const char* rut_helper_regex_last_compile_error() {
    return t_regex_compile_error[0] ? t_regex_compile_error : nullptr;
}
