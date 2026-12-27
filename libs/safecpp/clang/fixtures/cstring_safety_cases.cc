#include "safecpp/cstring_view.h"

#include <array>
#include <stdio.h>
#include <span>
#include <string>
#include <string_view>
#include <typeinfo>

extern "C" {
using size_t = __SIZE_TYPE__;
size_t strlen(const char*);
int strcmp(const char*, const char*);
char* strchr(const char*, int);
char* strrchr(const char*, int);
char* strstr(const char*, const char*);
char* strcpy(char*, const char*);
char* strcat(char*, const char*);
char* strncpy(char*, const char*, size_t);
char* strncat(char*, const char*, size_t);
size_t strlcpy(char*, const char*, size_t);
size_t strlcat(char*, const char*, size_t);
long strtol(const char*, char**, int);
double strtod(const char*, char**);
int sprintf(char*, const char*, ...);
int snprintf(char*, size_t, const char*, ...);
int vsnprintf(char*, size_t, const char*, __builtin_va_list);
int printf(const char*, ...);
int vprintf(const char*, __builtin_va_list);
int vfprintf(FILE*, const char*, __builtin_va_list);
int vdprintf(int, const char*, __builtin_va_list);
void vsyslog(int, const char*, __builtin_va_list);
void* memcpy(void*, const void*, size_t);
void* memset(void*, int, size_t);
void bzero(void*, size_t);
}

namespace cstring_cases {

// --- 1. Non-NUL byte slices & unproven raw char* passed to C-string functions ---

size_t bad_asn1_u8_cast_to_strlen(const unsigned char* asn1_bytes) {
    // expected-warning@+1 {{[cstring] non-NUL-terminated raw byte pointer cast to char* without guaranteed NUL termination passed to C-string function 'strlen'}}
    return strlen(reinterpret_cast<const char*>(asn1_bytes));
}

size_t bad_string_view_data_strlen(std::string_view sv) {
    // expected-warning@+1 {{[cstring] non-NUL-terminated view 'std::basic_string_view::data()' passed to C-string function 'strlen'}}
    return strlen(sv.data());
}

int bad_span_data_strcmp(std::span<const char> sp) {
    // expected-warning@+1 {{[cstring] non-NUL-terminated view 'std::span::data()' passed to C-string function 'strcmp'}}
    return strcmp(sp.data(), "ok");
}

size_t bad_std_array_data_strlen(const std::array<char, 8>& arr) {
    // expected-warning@+1 {{[cstring] non-NUL-terminated view 'std::array::data()' passed to C-string function 'strlen'}}
    return strlen(arr.data());
}

size_t bad_annotated_non_nul_param(const char* raw SAFECPP_NON_NUL_BYTES) {
    // expected-warning@+1 {{[cstring] non-NUL-terminated SAFECPP_NON_NUL_BYTES buffer 'raw' passed to C-string function 'strlen'}}
    return strlen(raw);
}

// Strict whitelist mode: unannotated raw const char* params, struct fields, and
// external function returns are rejected unless proven NUL-terminated.
size_t bad_unannotated_raw_param(const char* raw_unknown) {
    // expected-warning@+1 {{[cstring] buffer 'raw_unknown' without proven NUL termination passed to C-string function 'strlen'}}
    return strlen(raw_unknown);
}

struct WireSlice {
    const char* ptr;
    size_t len;
};

size_t bad_unannotated_struct_field(WireSlice s) {
    // expected-warning@+1 {{[cstring] pointer without proven NUL termination passed to C-string function 'strlen'}}
    return strlen(s.ptr);
}

const char* get_external_bytes();

size_t bad_unannotated_external_return() {
    // expected-warning@+1 {{[cstring] pointer without proven NUL termination passed to C-string function 'strlen'}}
    return strlen(get_external_bytes());
}

size_t bad_local_alias_of_string_view(std::string_view sv) {
    const char* p = sv.data();
    // expected-warning@+1 {{[cstring] buffer 'p' without proven NUL termination passed to C-string function 'strlen'}}
    return strlen(p);
}

int bad_unbounded_percent_s_on_string_view(char* out, size_t cap, std::string_view sv) {
    // expected-warning@+1 {{[cstring] non-NUL-terminated view 'std::basic_string_view::data()' passed to unbounded '%s' in 'snprintf'}}
    return snprintf(out, cap, "%s", sv.data());
}

int bad_positional_unbounded_percent_s(std::string_view sv) {
    // expected-warning@+1 {{[cstring] non-NUL-terminated view 'std::basic_string_view::data()' passed to unbounded '%s' in 'printf'}}
    return printf("%1$s", sv.data());
}

// Safe proven NUL-terminated usages must stay silent.
static const char kStaticTag[] = "safecpp";

size_t good_nul_terminated_sources(safecpp::c_string_view csv,
                                   const std::string& s,
                                   const char* trusted SAFECPP_NUL_TERMINATED,
                                   std::string_view sv,
                                   bool flag) {
    char out[32]{};
    const int lim = sv.size() < sizeof(out) ? static_cast<int>(sv.size())
                                            : static_cast<int>(sizeof(out) - 1);
    (void)snprintf(out, sizeof(out), "%.*s", lim, sv.data());
    size_t blen = 0;
    (void)safecpp::bounded_strlen(sv.data(), sv.size(), &blen);
    const char* chosen = flag ? trusted : "fallback";
    return strlen("literal") + strlen(kStaticTag) + strlen(csv.c_str()) + strlen(s.c_str()) +
           strlen(s.data()) + strlen(trusted) + strlen(chosen) + strlen(out) + blen;
}

// --- 2. CFG MUST-analysis, pointer-alias overwrites, and mutable escapes ---

size_t bad_memcpy_no_nul(const char* src) {
    char buf[16];
    memcpy(buf, src, 16);
    // expected-warning@+1 {{[cstring] buffer 'buf' without proven NUL termination passed to C-string function 'strlen'}}
    return strlen(buf);
}

size_t bad_strncpy_no_nul(const char* src) {
    char buf[16];
    strncpy(buf, src, sizeof(buf));
    // expected-warning@+1 {{[cstring] buffer 'buf' without proven NUL termination passed to C-string function 'strlen'}}
    return strlen(buf);
}

size_t bad_branch_missing_nul(bool flag, const char* src) {
    char buf[16]{};
    if (flag) {
        memcpy(buf, src, 16);
    } else {
        buf[0] = '\0';
    }
    // expected-warning@+1 {{[cstring] buffer 'buf' without proven NUL termination passed to C-string function 'strlen'}}
    return strlen(buf);
}

size_t bad_zero_length_memset_still_unterminated() {
    char buf[16];
    memset(buf, 0, (0));
    // expected-warning@+1 {{[cstring] buffer 'buf' without proven NUL termination passed to C-string function 'strlen'}}
    return strlen(buf);
}

size_t bad_alias_memcpy_overwrites_nul(const char* src) {
    char buf[8] = "hi";
    char* p = buf;
    memcpy(p, src, sizeof(buf));
    // expected-warning@+1 {{[cstring] buffer 'buf' without proven NUL termination passed to C-string function 'strlen'}}
    return strlen(buf);
}

size_t bad_base_overwrite_invalidates_alias(const char* src) {
    char buf[8] = "hi";
    const char* q = buf;
    memcpy(buf, src, sizeof(buf));
    // expected-warning@+1 {{[cstring] buffer 'q' without proven NUL termination passed to C-string function 'strlen'}}
    return strlen(q);
}

void external_fill_raw(char* dst, size_t n);

size_t bad_mutable_escape_overwrites_nul() {
    char buf[8] = "hi";
    external_fill_raw(buf, sizeof(buf));
    // expected-warning@+1 {{[cstring] buffer 'buf' without proven NUL termination passed to C-string function 'strlen'}}
    return strlen(buf);
}

size_t bad_full_non_nul_init_list() {
    char buf[4] = {'a', 'b', 'c', 'd'};
    // expected-warning@+1 {{[cstring] buffer 'buf' without proven NUL termination passed to C-string function 'strlen'}}
    return strlen(buf);
}

size_t bad_overwrite_tail_nul() {
    char buf[4] = "abc";
    buf[3] = 'x';
    // expected-warning@+1 {{[cstring] buffer 'buf' without proven NUL termination passed to C-string function 'strlen'}}
    return strlen(buf);
}

size_t bad_snprintf_runtime_size_might_be_zero(size_t n, int v) {
    char buf[16];
    (void)snprintf(buf, n, "%d", v);
    // expected-warning@+1 {{[cstring] buffer 'buf' without proven NUL termination passed to C-string function 'strlen'}}
    return strlen(buf);
}

size_t bad_pointer_advance_invalidates_nul(size_t off) {
    const char* p = "hi";
    p += off;
    // expected-warning@+1 {{[cstring] buffer 'p' without proven NUL termination passed to C-string function 'strlen'}}
    return strlen(p);
}

size_t good_init_lists_and_interior_write() {
    char a[4] = {'a', 'b', 'c', '\0'};
    char b[4] = {'a', 'b'};
    char c[8]{};
    c[0] = 'x';
    return strlen(a) + strlen(b) + strlen(c);
}

size_t good_strncpy_with_explicit_nul(const char* src) {
    char buf[16];
    strncpy(buf, src, sizeof(buf));
    buf[sizeof(buf) - 1] = '\0';
    return strlen(buf);
}

size_t good_memset_and_snprintf(int v) {
    char buf[16];
    memset(buf, 0, sizeof(buf));
    size_t a = strlen(buf);
    char buf2[16];
    (void)snprintf(buf2, sizeof(buf2), "%d", v);
    return a + strlen(buf2);
}

// --- 3. Off-by-one bugs (Nginx CVE-2021-23017 class, array OOB, <= loops) ---

void bad_nginx_dns_pointer_le_end() {
    char buf[16]{};
    char* end = buf + sizeof(buf);
    char* p = buf;
    // expected-warning@+1 {{[cstring] pointer bound check '<=' against one-past-the-end pointer permits off-by-one access; use '<'}}
    while (p <= end) {
        *p++ = '.';
    }
}

void bad_pointer_le_addr_of_end() {
    char buf[16]{};
    char* end = &buf[sizeof(buf)];
    char* p = buf;
    // expected-warning@+1 {{[cstring] pointer bound check '<=' against one-past-the-end pointer permits off-by-one access; use '<'}}
    if (p <= end) {
        *p = '.';
    }
}

void bad_index_loop_le_size() {
    char buf[16]{};
    // expected-warning@+1 {{[cstring] loop condition '<=' permits off-by-one index on array of size 16; use '<'}}
    for (size_t i = 0; i <= sizeof(buf); ++i) {
        buf[i] = 'x';
    }
}

void bad_const_oob_nul_write() {
    char buf[16]{};
    // expected-warning@+1 {{[cstring] array index 16 is out of bounds for array of size 16 (off-by-one)}}
    buf[sizeof(buf)] = '\0';
}

void good_strict_pointer_and_index_loops() {
    char buf[16]{};
    char* end = &buf[sizeof(buf)];
    char* p = buf;
    while (p < end) {
        *p++ = '.';
    }
    for (size_t i = 0; i < sizeof(buf); ++i) {
        buf[i] = 'a';
    }
}

// --- 4. strncat off-by-one, sizeof(ptr), += snprintf, unbounded APIs, non-literal fmt ---

void bad_strncat_full_sizeof(const char* src) {
    char buf[16] = "hi";
    // expected-warning@+1 {{[cstring] strncat size argument does not reserve space for the trailing NUL terminator (off-by-one)}}
    strncat(buf, src, sizeof(buf));
}

void bad_strncat_missing_minus_one(const char* src) {
    char buf[16] = "hi";
    // expected-warning@+1 {{[cstring] strncat size omits '- 1' for the trailing NUL terminator (off-by-one)}}
    strncat(buf, src, sizeof(buf) - strlen(buf));
}

void good_strncat_reserving_nul(const char* src) {
    char buf[16] = "hi";
    strncat(buf, src, sizeof(buf) - strlen(buf) - 1);
}

void bad_sizeof_pointer_capacity(char* dst) {
    // expected-warning@+1 {{[cstring] sizeof pointer passed as buffer capacity to 'snprintf'}}
    (void)snprintf(dst, sizeof(dst), "%d", 42);
}

void bad_unchecked_snprintf_accumulate() {
    char buf[32]{};
    size_t pos = 0;
    // expected-warning@+1 {{[cstring] unchecked accumulation of 'snprintf' return value can overflow on truncation or negative error}}
    pos += static_cast<size_t>(snprintf(buf + pos, sizeof(buf) - pos, "%d", 7));
    (void)pos;
}

void bad_unbounded_and_nonliteral_fmt(const char* src, const char* user_fmt) {
    char buf[32]{};
    // expected-warning@+1 {{[cstring] unbounded C-string function 'strcpy' risks buffer overflow}}
    strcpy(buf, src);
    // expected-warning@+1 {{[cstring] unbounded C-string function 'strcat' risks buffer overflow}}
    strcat(buf, src);
    // expected-warning@+1 {{[cstring] unbounded C-string function 'sprintf' risks buffer overflow}}
    sprintf(buf, "%s", "ok");
    // expected-warning@+1 {{[cstring] non-literal format string passed to 'printf'}}
    printf(user_fmt);
    // expected-warning@+1 {{[cstring] non-literal format string passed to 'snprintf'}}
    (void)snprintf(buf, sizeof(buf), user_fmt);
}

void good_conditional_literal_fmt_and_unevaluated(bool flag, std::string_view sv) {
    printf(flag ? "yes" : "no");
    using T = decltype(strlen(sv.data()));
    (void)sizeof(T);
    if constexpr (false) {
        char dead[4]{};
        dead[4] = '\0';
        strcpy(dead, "abc");
    }
}

// --- 5. va_list formatting functions (format/capacity checked, va_list not indexed as %s) ---

size_t good_va_list_literal_percent_s(FILE* stream, int fd, int prio, __builtin_va_list args) {
    char buf[32];
    (void)vprintf("%s", args);
    (void)vfprintf(stream, "%s", args);
    (void)vdprintf(fd, "%s", args);
    vsyslog(prio, "%s", args);
    (void)vsnprintf(buf, sizeof(buf), "%s", args);
    return strlen(buf);
}

void bad_va_list_format_and_capacity(char* dst, FILE* stream, int fd, int prio,
                                     const char* user_fmt, __builtin_va_list args) {
    char buf[32]{};
    // expected-warning@+1 {{[cstring] non-literal format string passed to 'vprintf'}}
    (void)vprintf(user_fmt, args);
    // expected-warning@+1 {{[cstring] non-literal format string passed to 'vfprintf'}}
    (void)vfprintf(stream, user_fmt, args);
    // expected-warning@+1 {{[cstring] non-literal format string passed to 'vdprintf'}}
    (void)vdprintf(fd, user_fmt, args);
    // expected-warning@+1 {{[cstring] non-literal format string passed to 'vsyslog'}}
    vsyslog(prio, user_fmt, args);
    // expected-warning@+1 {{[cstring] non-literal format string passed to 'vsnprintf'}}
    (void)vsnprintf(buf, sizeof(buf), user_fmt, args);
    // expected-warning@+1 {{[cstring] sizeof pointer passed as buffer capacity to 'vsnprintf'}}
    (void)vsnprintf(dst, sizeof(dst), "%s", args);
    size_t pos = 0;
    // expected-warning@+1 {{[cstring] unchecked accumulation of 'vsnprintf' return value can overflow on truncation or negative error}}
    pos += static_cast<size_t>(vsnprintf(buf + pos, sizeof(buf) - pos, "%s", args));
    (void)pos;
}

// --- 6. Named/conditional format expressions, strlcpy/strlcat, and fortified *_chk layout ---

void bad_resolved_format_expressions(bool flag, const char* raw) {
    char buf[32]{};
    constexpr char fmt[] = "%s";
    // expected-warning@+1 {{[cstring] buffer 'raw' without proven NUL termination passed to unbounded '%s' in 'printf'}}
    (void)printf(fmt, raw);
    const char* const pfmt = "%s";
    // expected-warning@+1 {{[cstring] buffer 'raw' without proven NUL termination passed to unbounded '%s' in 'snprintf'}}
    (void)snprintf(buf, sizeof(buf), pfmt, raw);
    // expected-warning@+1 {{[cstring] buffer 'raw' without proven NUL termination passed to unbounded '%s' in 'printf'}}
    (void)printf(flag ? "%s" : "%.4s", raw);
}

void good_resolved_format_expressions(bool flag, safecpp::c_string_view sv) {
    char buf[32]{};
    constexpr char fmt[] = "%s";
    (void)printf(fmt, sv.c_str());
    const char* const pfmt = "%s";
    (void)snprintf(buf, sizeof(buf), pfmt, "ok");
    (void)printf(flag ? "%s" : "%.4s", "ok");
}

size_t bad_strlcat_does_not_prove_unterminated() {
    char unterminated[8];
    (void)strlcat(unterminated, "x", sizeof(unterminated));
    // expected-warning@+1 {{[cstring] buffer 'unterminated' without proven NUL termination passed to C-string function 'strlen'}}
    return strlen(unterminated);
}

size_t good_strlcat_preserves_and_strlcpy_establishes() {
    char terminated[8] = "hi";
    (void)strlcat(terminated, "x", sizeof(terminated));
    char fresh[8];
    (void)strlcpy(fresh, "x", sizeof(fresh));
    return strlen(terminated) + strlen(fresh);
}

size_t good_fortified_snprintf_chk(__builtin_va_list args, safecpp::c_string_view sv) {
    char buf[32];
    char vbuf[32];
    (void)__builtin___snprintf_chk(buf, sizeof(buf), 0, sizeof(buf), "%s", sv.c_str());
    (void)__builtin___vsnprintf_chk(vbuf, sizeof(vbuf), 0, sizeof(vbuf), "%s", args);
    return strlen(buf) + strlen(vbuf);
}

void bad_fortified_snprintf_chk(const char* raw, const char* user_fmt, __builtin_va_list args) {
    char buf[32]{};
    // expected-warning@+1 {{[cstring] buffer 'raw' without proven NUL termination passed to unbounded '%s' in '__builtin___snprintf_chk'}}
    (void)__builtin___snprintf_chk(buf, sizeof(buf), 0, sizeof(buf), "%s", raw);
    // expected-warning@+1 {{[cstring] non-literal format string passed to '__builtin___snprintf_chk'}}
    (void)__builtin___snprintf_chk(buf, sizeof(buf), 0, sizeof(buf), user_fmt, "ok");
    // expected-warning@+1 {{[cstring] non-literal format string passed to '__builtin___vsnprintf_chk'}}
    (void)__builtin___vsnprintf_chk(buf, sizeof(buf), 0, sizeof(buf), user_fmt, args);
    // expected-warning@+2 {{[cstring] unbounded C-string function '__builtin___sprintf_chk' risks buffer overflow}}
    // expected-warning@+1 {{[cstring] non-literal format string passed to '__builtin___sprintf_chk'}}
    (void)__builtin___sprintf_chk(buf, 0, sizeof(buf), user_fmt, "ok");
    // expected-warning@+2 {{[cstring] unbounded C-string function '__builtin___vsprintf_chk' risks buffer overflow}}
    // expected-warning@+1 {{[cstring] non-literal format string passed to '__builtin___vsprintf_chk'}}
    (void)__builtin___vsprintf_chk(buf, 0, sizeof(buf), user_fmt, args);
}

// --- 7. %n arg counting, %.*s nonnegative precision, and pointer-address escape ---

void test_percent_n_arg_counting(const char* raw) {
    int count = 0;
    (void)printf("%n%s", &count, "ok");
    // expected-warning@+1 {{[cstring] buffer 'raw' without proven NUL termination passed to unbounded '%s' in 'printf'}}
    (void)printf("%n%s", &count, raw);
}

void test_dynamic_precision_nonnegative(int n, unsigned char u8_len, std::string_view sv,
                                        const char* raw) {
    char out[32]{};
    // Positive: proven nonnegative precision or proven NUL-terminated string.
    (void)printf("%.*s", 4, sv.data());
    (void)printf("%.*s", n >= 0 ? n : 0, sv.data());
    (void)printf("%.*s", static_cast<int>(u8_len), sv.data());
    (void)printf("%.*s", n, "ok");

    // Negative: negative, unvalidated, narrowing, or positional dynamic precision.
    // expected-warning@+1 {{[cstring] non-NUL-terminated view 'std::basic_string_view::data()' passed to '%.*s' in 'printf' with precision not proven nonnegative}}
    (void)printf("%.*s", -1, sv.data());
    // expected-warning@+1 {{[cstring] buffer 'raw' without proven NUL termination passed to '%.*s' in 'printf' with precision not proven nonnegative}}
    (void)printf("%.*s", n, raw);
    // expected-warning@+1 {{[cstring] non-NUL-terminated view 'std::basic_string_view::data()' passed to '%.*s' in 'snprintf' with precision not proven nonnegative}}
    (void)snprintf(out, sizeof(out), "%.*s", static_cast<int>(sv.size()), sv.data());
    // expected-warning@+1 {{[cstring] buffer 'raw' without proven NUL termination passed to '%.*s' in 'printf' with precision not proven nonnegative}}
    (void)printf("%2$.*1$s", n, raw);
}

void replace(const char** out);
void replace_void(void* out);
void replace_ref(const char*& out);
void inspect_const(const char* const* p);

size_t bad_pointer_address_escape_pp() {
    const char* p = "ok";
    replace(&p);
    // expected-warning@+1 {{[cstring] buffer 'p' without proven NUL termination passed to C-string function 'strlen'}}
    return strlen(p);
}

size_t bad_pointer_address_escape_void() {
    const char* p = "ok";
    replace_void(&p);
    // expected-warning@+1 {{[cstring] buffer 'p' without proven NUL termination passed to C-string function 'strlen'}}
    return strlen(p);
}

size_t bad_pointer_ref_escape() {
    const char* p = "ok";
    replace_ref(p);
    // expected-warning@+1 {{[cstring] buffer 'p' without proven NUL termination passed to C-string function 'strlen'}}
    return strlen(p);
}

size_t bad_pointer_indirect_overwrite(const char* raw) {
    const char* p = "ok";
    const char** pp = &p;
    *pp = raw;
    // expected-warning@+1 {{[cstring] buffer 'p' without proven NUL termination passed to C-string function 'strlen'}}
    return strlen(p);
}

size_t good_pointer_const_inspect() {
    const char* p = "ok";
    inspect_const(&p);
    return strlen(p);
}

size_t bad_raw_write_overwrites_pointer_slot(const char* raw) {
    const char* p1 = "ok";
    memcpy(&p1, &raw, sizeof(p1));
    // expected-warning@+1 {{[cstring] buffer 'p1' without proven NUL termination passed to C-string function 'strlen'}}
    size_t a = strlen(p1);
    const char* p2 = "ok";
    memset(&p2, 0, sizeof(p2));
    // expected-warning@+1 {{[cstring] buffer 'p2' without proven NUL termination passed to C-string function 'strlen'}}
    size_t b = strlen(p2);
    const char* p3 = "ok";
    bzero(&p3, sizeof(p3));
    // expected-warning@+1 {{[cstring] buffer 'p3' without proven NUL termination passed to C-string function 'strlen'}}
    return a + b + strlen(p3);
}

void bad_raw_write_overwrites_nonneg_int(const void* src, const char* raw) {
    int n1 = 4;
    memcpy(&n1, src, sizeof(n1));
    // expected-warning@+1 {{[cstring] buffer 'raw' without proven NUL termination passed to '%.*s' in 'printf' with precision not proven nonnegative}}
    (void)printf("%.*s", n1, raw);
    int n2 = 4;
    memset(&n2, 0xff, sizeof(n2));
    // expected-warning@+1 {{[cstring] buffer 'raw' without proven NUL termination passed to '%.*s' in 'printf' with precision not proven nonnegative}}
    (void)printf("%.*s", n2, raw);
}

struct Counter {
    unsigned next_u();
    int next_i();
};

void bad_non_const_member_clamp(Counter& c, const char* raw) {
    // expected-warning@+1 {{[cstring] buffer 'raw' without proven NUL termination passed to '%.*s' in 'printf' with precision not proven nonnegative}}
    (void)printf("%.*s", c.next_u() < 10 ? static_cast<int>(c.next_u()) : 0, raw);
    // expected-warning@+1 {{[cstring] buffer 'raw' without proven NUL termination passed to '%.*s' in 'printf' with precision not proven nonnegative}}
    (void)printf("%.*s", c.next_i() >= 0 ? c.next_i() : 0, raw);
}

// --- 8. CFG non-replay on conditional arms & compound/inc/dec char mutations ---

size_t good_conditional_read_and_mutate_true_arm(bool flag) {
    char buf[8] = "ok";
    return flag ? strlen(buf) : (external_fill_raw(buf, sizeof(buf)), size_t{0});
}

size_t good_conditional_read_and_mutate_false_arm(bool flag) {
    char buf[8] = "ok";
    return flag ? (external_fill_raw(buf, sizeof(buf)), size_t{0}) : strlen(buf);
}

size_t good_conditional_nested_read(bool flag) {
    char buf[8] = "ok";
    return flag ? (1 + strlen(buf)) : (external_fill_raw(buf, sizeof(buf)), size_t{0});
}

size_t bad_read_after_conditional_mutate_join(bool flag) {
    char buf[8] = "ok";
    (void)(flag ? 0 : (external_fill_raw(buf, sizeof(buf)), 1));
    // expected-warning@+1 {{[cstring] buffer 'buf' without proven NUL termination passed to C-string function 'strlen'}}
    return strlen(buf);
}

size_t bad_compound_assign_tail_nul() {
    char buf[4] = "abc";
    buf[3] += 1;
    // expected-warning@+1 {{[cstring] buffer 'buf' without proven NUL termination passed to C-string function 'strlen'}}
    return strlen(buf);
}

size_t bad_preinc_tail_nul() {
    char buf[4] = "abc";
    ++buf[3];
    // expected-warning@+1 {{[cstring] buffer 'buf' without proven NUL termination passed to C-string function 'strlen'}}
    return strlen(buf);
}

size_t bad_deref_postinc_tail_nul() {
    char buf[4] = "abc";
    char* p = buf + 3;
    (*p)++;
    // expected-warning@+1 {{[cstring] buffer 'buf' without proven NUL termination passed to C-string function 'strlen'}}
    return strlen(buf);
}

size_t bad_alias_subscript_or_assign_tail_nul() {
    char buf[4] = "abc";
    char* p = buf;
    p[3] |= 1;
    // expected-warning@+1 {{[cstring] buffer 'buf' without proven NUL termination passed to C-string function 'strlen'}}
    return strlen(buf);
}

size_t bad_deref_pp_preinc() {
    const char* p = "ok";
    const char** pp = &p;
    ++(*pp);
    // expected-warning@+1 {{[cstring] buffer 'p' without proven NUL termination passed to C-string function 'strlen'}}
    return strlen(p);
}

size_t good_compound_and_inc_interior_with_tail_nul() {
    char buf[8]{};
    buf[0] += 1;
    ++buf[1];
    return strlen(buf);
}

// --- 9. Adjusted subscript bases, self-referential alias updates, and conditional aliases ---

size_t bad_adjusted_subscript_base_assign() {
    char buf[4] = "abc";
    (buf + 3)[0] = 'x';
    // expected-warning@+1 {{[cstring] buffer 'buf' without proven NUL termination passed to C-string function 'strlen'}}
    return strlen(buf);
}

size_t bad_adjusted_subscript_base_compound() {
    char buf[4] = "abc";
    (buf + 3)[0] += 1;
    // expected-warning@+1 {{[cstring] buffer 'buf' without proven NUL termination passed to C-string function 'strlen'}}
    return strlen(buf);
}

size_t bad_adjusted_subscript_base_preinc() {
    char buf[4] = "abc";
    ++(buf + 3)[0];
    // expected-warning@+1 {{[cstring] buffer 'buf' without proven NUL termination passed to C-string function 'strlen'}}
    return strlen(buf);
}

size_t bad_adjusted_subscript_addr_of_elem() {
    char buf[4] = "abc";
    (&buf[3])[0] = 'x';
    // expected-warning@+1 {{[cstring] buffer 'buf' without proven NUL termination passed to C-string function 'strlen'}}
    return strlen(buf);
}

size_t bad_cursor_self_assign_keeps_alias(const char* src) {
    char buf[8] = "hi";
    char* p = buf;
    p = p + 1;
    memcpy(p, src, 7);
    // expected-warning@+1 {{[cstring] buffer 'buf' without proven NUL termination passed to C-string function 'strlen'}}
    return strlen(buf);
}

size_t bad_pp_self_assign_keeps_alias(const char* raw) {
    const char* s = "ok";
    const char** pp = &s;
    pp = pp + 0;
    *pp = raw;
    // expected-warning@+1 {{[cstring] buffer 's' without proven NUL termination passed to C-string function 'strlen'}}
    return strlen(s);
}

size_t bad_conditional_alias_var(bool flag) {
    char a[8] = "ok";
    char b[8] = "ok";
    char* p = flag ? a : b;
    external_fill_raw(p, 8);
    // expected-warning@+2 {{[cstring] buffer 'a' without proven NUL termination passed to C-string function 'strlen'}}
    // expected-warning@+1 {{[cstring] buffer 'b' without proven NUL termination passed to C-string function 'strlen'}}
    return strlen(a) + strlen(b);
}

size_t bad_conditional_alias_direct_call(bool flag) {
    char a[8] = "ok";
    char b[8] = "ok";
    external_fill_raw(flag ? a : b, 8);
    // expected-warning@+2 {{[cstring] buffer 'a' without proven NUL termination passed to C-string function 'strlen'}}
    // expected-warning@+1 {{[cstring] buffer 'b' without proven NUL termination passed to C-string function 'strlen'}}
    return strlen(a) + strlen(b);
}

size_t bad_conditional_ptr_addr_escape(bool flag) {
    const char* p1 = "ok";
    const char* p2 = "ok";
    replace(flag ? &p1 : &p2);
    // expected-warning@+2 {{[cstring] buffer 'p1' without proven NUL termination passed to C-string function 'strlen'}}
    // expected-warning@+1 {{[cstring] buffer 'p2' without proven NUL termination passed to C-string function 'strlen'}}
    return strlen(p1) + strlen(p2);
}

size_t bad_conditional_ptr_ref_escape(bool flag) {
    const char* p1 = "ok";
    const char* p2 = "ok";
    replace_ref(flag ? p1 : p2);
    // expected-warning@+2 {{[cstring] buffer 'p1' without proven NUL termination passed to C-string function 'strlen'}}
    // expected-warning@+1 {{[cstring] buffer 'p2' without proven NUL termination passed to C-string function 'strlen'}}
    return strlen(p1) + strlen(p2);
}

size_t bad_adjusted_offset_proven_nul() {
    char buf[4] = "abc";
    // expected-warning@+1 {{[cstring] pointer without proven NUL termination passed to C-string function 'strlen'}}
    size_t a = strlen((buf + 3) + 1);
    // expected-warning@+1 {{[cstring] pointer without proven NUL termination passed to C-string function 'strlen'}}
    size_t b = strlen(&((buf + 3)[1]));
    return a + b;
}

// --- 10. Narrowing signed casts of unsigned ints, variadic output args, and %n invalidation ---

void bad_and_good_unsigned_cast_nonnegative(unsigned char u8_len, unsigned short u16_len,
                                            std::string_view sv, const char* raw) {
    // Positive: strictly wider signed destination preserves full unsigned range.
    (void)printf("%.*s", static_cast<short>(u8_len), sv.data());
    (void)printf("%.*s", static_cast<int>(u16_len), sv.data());

    // Negative: narrowing or equal-width signed destination can become negative.
    // expected-warning@+1 {{[cstring] buffer 'raw' without proven NUL termination passed to '%.*s' in 'printf' with precision not proven nonnegative}}
    (void)printf("%.*s", static_cast<signed char>(u16_len), raw);
    int n = static_cast<signed char>(u16_len);
    // expected-warning@+1 {{[cstring] buffer 'raw' without proven NUL termination passed to '%.*s' in 'printf' with precision not proven nonnegative}}
    (void)printf("%.*s", n, raw);
    // expected-warning@+1 {{[cstring] buffer 'raw' without proven NUL termination passed to '%.*s' in 'printf' with precision not proven nonnegative}}
    (void)printf("%.*s", static_cast<signed char>(u8_len), raw);
    // expected-warning@+1 {{[cstring] buffer 'raw' without proven NUL termination passed to '%.*s' in 'printf' with precision not proven nonnegative}}
    (void)printf("%.*s", static_cast<short>(u16_len), raw);
}

void variadic_sink(int tag, ...);

size_t bad_scanf_variadic_overwrite() {
    char buf[4] = "abc";
    (void)scanf("%4c", buf);
    // expected-warning@+1 {{[cstring] buffer 'buf' without proven NUL termination passed to C-string function 'strlen'}}
    return strlen(buf);
}

size_t bad_variadic_pointer_and_int_escape(const char* raw) {
    const char* p = "ok";
    variadic_sink(1, &p);
    // expected-warning@+1 {{[cstring] buffer 'p' without proven NUL termination passed to C-string function 'strlen'}}
    size_t a = strlen(p);
    int n = 4;
    variadic_sink(1, &n);
    // expected-warning@+1 {{[cstring] buffer 'raw' without proven NUL termination passed to '%.*s' in 'printf' with precision not proven nonnegative}}
    (void)printf("%.*s", n, raw);
    return a;
}

void bad_percent_n_invalidates_nonneg_int(const char* raw) {
    int n = 4;
    (void)printf("hi%n", &n);
    // expected-warning@+1 {{[cstring] buffer 'raw' without proven NUL termination passed to '%.*s' in 'printf' with precision not proven nonnegative}}
    (void)printf("%.*s", n, raw);
}

size_t good_printf_does_not_invalidate_char_array() {
    char buf[8] = "ok";
    (void)printf("%s", buf);
    return strlen(buf);
}

void good_percent_s_before_percent_n_same_call(std::string_view sv, const char* raw) {
    int n = 4;
    (void)printf("%.*s%n", n, sv.data(), &n);  // clean: n read by value before %n writes &n
    // expected-warning@+1 {{[cstring] buffer 'raw' without proven NUL termination passed to '%.*s' in 'printf' with precision not proven nonnegative}}
    (void)printf("%.*s", n, raw);  // warns: n was invalidated by %n above
}

// --- 11. Local reference aliases, guarded <= loops, and namespace-scope initializers ---

size_t bad_ref_alias_subscript() {
    char buf[4] = "abc";
    char (&alias)[4] = buf;
    alias[3] = 'x';
    // expected-warning@+1 {{[cstring] buffer 'buf' without proven NUL termination passed to C-string function 'strlen'}}
    return strlen(buf);
}

size_t bad_ref_alias_call() {
    char buf[4] = "abc";
    char (&alias)[4] = buf;
    external_fill_raw(alias, 4);
    // expected-warning@+1 {{[cstring] buffer 'buf' without proven NUL termination passed to C-string function 'strlen'}}
    return strlen(buf);
}

size_t bad_char_elem_ref_assign() {
    char buf[4] = "abc";
    char& ch = buf[3];
    ch = 'x';
    // expected-warning@+1 {{[cstring] buffer 'buf' without proven NUL termination passed to C-string function 'strlen'}}
    return strlen(buf);
}

size_t bad_ptr_ref_alias_assign_and_escape(const char* raw) {
    const char* p1 = "ok";
    const char*& pref1 = p1;
    pref1 = raw;
    // expected-warning@+1 {{[cstring] buffer 'p1' without proven NUL termination passed to C-string function 'strlen'}}
    size_t a = strlen(p1);
    const char* p2 = "ok";
    const char*& pref2 = p2;
    replace(&pref2);
    // expected-warning@+1 {{[cstring] buffer 'p2' without proven NUL termination passed to C-string function 'strlen'}}
    return a + strlen(p2);
}

void bad_int_ref_alias_assign(const char* raw) {
    int n = 4;
    int& nref = n;
    nref = -1;
    // expected-warning@+1 {{[cstring] buffer 'raw' without proven NUL termination passed to '%.*s' in 'printf' with precision not proven nonnegative}}
    (void)printf("%.*s", n, raw);
}

void good_guarded_le_loops() {
    char buf[4]{};
    for (unsigned i = 0; i <= 4; ++i) {
        if (i < 4) buf[i] = 'x';
    }
    for (unsigned i = 0; i <= 4; ++i) {
        if (i == 4) break;
        buf[i] = 'y';
    }
    for (unsigned i = 0; i <= 4; ++i) {
        if (i < 4 && buf[i] == 'a') break;
    }
    char* end = buf + sizeof(buf);
    char* p = buf;
    while (p <= end) {
        if (p == end) break;
        *p++ = '.';
    }
    p = buf;
    while (p <= end) {
        if (p < end) *p = ',';
        ++p;
    }
}

extern const char* g_raw_init;
// expected-warning@+1 {{[cstring] buffer 'g_raw_init' without proven NUL termination passed to C-string function 'strlen'}}
const size_t g_bad_strlen = strlen(g_raw_init);
char g_init_buf[8]{};
// expected-warning@+1 {{[cstring] unbounded C-string function 'strcpy' risks buffer overflow}}
char* g_bad_strcpy = strcpy(g_init_buf, g_raw_init);
const size_t g_good_strlen = strlen("literal") + strlen(kStaticTag);

void bad_insufficient_loop_guards() {
    char buf[4]{};
    // expected-warning@+1 {{[cstring] loop condition '<=' permits off-by-one index on array of size 4; use '<'}}
    for (unsigned i = 0; i <= 5; ++i) {
        if (i < 5) buf[i] = 'x';
    }
    // expected-warning@+1 {{[cstring] loop condition '<=' permits off-by-one index on array of size 4; use '<'}}
    for (unsigned i = 0; i <= 5; ++i) {
        if (i == 5) break;
        buf[i] = 'x';
    }
}

size_t good_pointer_ref_rebind_keeps_backing_array() {
    char buf[8] = "ok";
    char* p = buf;
    char*& pref = p;
    pref = nullptr;
    char* q = buf;
    char*& qref = q;
    ++qref;
    return strlen(buf);
}

// --- 12. Constructor invalidation, indirect pointer alias replacement, and %n-before-%s ---

struct FillBuf {
    explicit FillBuf(char* p);
};

struct FillRef {
    explicit FillRef(char (&b)[4]);
};

struct ReplacePtr {
    explicit ReplacePtr(const char** out);
};

struct ReadBuf {
    explicit ReadBuf(const char* p);
};

size_t bad_and_good_ctor_mutable_args() {
    char b1[4] = "abc";
    FillBuf fb(b1);
    // expected-warning@+1 {{[cstring] buffer 'b1' without proven NUL termination passed to C-string function 'strlen'}}
    size_t r1 = strlen(b1);

    char b2[4] = "abc";
    (void)FillRef(b2);
    // expected-warning@+1 {{[cstring] buffer 'b2' without proven NUL termination passed to C-string function 'strlen'}}
    size_t r2 = strlen(b2);

    const char* p = "ok";
    ReplacePtr rp(&p);
    // expected-warning@+1 {{[cstring] buffer 'p' without proven NUL termination passed to C-string function 'strlen'}}
    size_t r3 = strlen(p);

    char b3[4] = "abc";
    ReadBuf rb(b3);
    return r1 + r2 + r3 + strlen(b3);
}

size_t bad_indirect_pointer_assign_propagates_alias(bool flag) {
    char b1[4] = "abc";
    char* p1 = nullptr;
    char** pp1 = &p1;
    *pp1 = b1;
    p1[3] = 'x';
    // expected-warning@+1 {{[cstring] buffer 'b1' without proven NUL termination passed to C-string function 'strlen'}}
    size_t r1 = strlen(b1);

    char b2[4] = "abc";
    char* p2 = nullptr;
    char** pp2 = &p2;
    pp2[0] = b2;
    p2[3] = 'x';
    // expected-warning@+1 {{[cstring] buffer 'b2' without proven NUL termination passed to C-string function 'strlen'}}
    size_t r2 = strlen(b2);

    char b3[4] = "abc";
    char* p3 = nullptr;
    char*& pref3 = p3;
    pref3 = b3;
    p3[3] = 'x';
    // expected-warning@+1 {{[cstring] buffer 'b3' without proven NUL termination passed to C-string function 'strlen'}}
    size_t r3 = strlen(b3);

    char a[4] = "abc";
    char b[4] = "abc";
    char* pa = a;
    char* pb = nullptr;
    char** ppa = flag ? &pa : &pb;
    *ppa = b;
    pa[3] = 'x';
    // expected-warning@+2 {{[cstring] buffer 'a' without proven NUL termination passed to C-string function 'strlen'}}
    // expected-warning@+1 {{[cstring] buffer 'b' without proven NUL termination passed to C-string function 'strlen'}}
    return r1 + r2 + r3 + strlen(a) + strlen(b);
}

size_t bad_percent_n_before_percent_s_same_call() {
    char buf1[4] = "abc";
    // expected-warning@+1 {{[cstring] buffer 'buf1' without proven NUL termination passed to unbounded '%s' in 'printf'}}
    (void)printf("x%hhn%s", reinterpret_cast<signed char*>(&buf1[3]), buf1);
    char buf2[4] = "abc";
    (void)printf("x%hhn", reinterpret_cast<signed char*>(&buf2[3]));
    // expected-warning@+1 {{[cstring] buffer 'buf2' without proven NUL termination passed to C-string function 'strlen'}}
    return strlen(buf2);
}

// --- 13. Lambda mutable capture invalidation, search-return aliases, and %ls ---

template <typename F>
void invoke_any(const F& fn) {
    fn();
}

size_t bad_and_good_lambda_captures(const char* raw) {
    char b1[4] = "abc";
    auto mutate = [&] { b1[3] = 'x'; };
    mutate();
    // expected-warning@+1 {{[cstring] buffer 'b1' without proven NUL termination passed to C-string function 'strlen'}}
    size_t r1 = strlen(b1);

    char b2[4] = "abc";
    [&] { b2[3] = 'x'; }();
    // expected-warning@+1 {{[cstring] buffer 'b2' without proven NUL termination passed to C-string function 'strlen'}}
    size_t r2 = strlen(b2);

    char b3[4] = "abc";
    auto m = [p = b3] { p[3] = 'x'; };
    m();
    // expected-warning@+1 {{[cstring] buffer 'b3' without proven NUL termination passed to C-string function 'strlen'}}
    size_t r3 = strlen(b3);

    const char* p = "ok";
    auto f = [&] { p = raw; };
    f();
    // expected-warning@+1 {{[cstring] buffer 'p' without proven NUL termination passed to C-string function 'strlen'}}
    size_t r4 = strlen(p);

    char b4[4] = "abc";
    invoke_any([&] { b4[3] = 'x'; });
    // expected-warning@+1 {{[cstring] buffer 'b4' without proven NUL termination passed to C-string function 'strlen'}}
    size_t r5 = strlen(b4);

    char b5[4] = "abc";
    auto unused = [&] { b5[3] = 'x'; };
    (void)unused;

    char b6[4] = "abc";
    auto mutate_ref = [&] { b6[3] = 'x'; };
    const auto& ref_lam = mutate_ref;
    ref_lam();
    // expected-warning@+1 {{[cstring] buffer 'b6' without proven NUL termination passed to C-string function 'strlen'}}
    size_t r6 = strlen(b6);

    char b7[4] = "abc";
    auto m_copy = [&] { b7[3] = 'x'; };
    auto copy = m_copy;
    (void)copy;
    return r1 + r2 + r3 + r4 + r5 + r6 + strlen(b5) + strlen(b7);
}

size_t bad_string_search_return_aliases() {
    char b1[4] = "abc";
    char* tail = strchr(b1, '\0');
    *tail = 'x';
    // expected-warning@+1 {{[cstring] buffer 'b1' without proven NUL termination passed to C-string function 'strlen'}}
    size_t r1 = strlen(b1);

    char b2[4] = "abc";
    char* hit = strstr(b2, "c");
    hit[1] = 'x';
    // expected-warning@+1 {{[cstring] buffer 'b2' without proven NUL termination passed to C-string function 'strlen'}}
    size_t r2 = strlen(b2);

    char b3[4] = "abc";
    char* last = strrchr(b3, '\0');
    *last = 'x';
    // expected-warning@+1 {{[cstring] buffer 'b3' without proven NUL termination passed to C-string function 'strlen'}}
    return r1 + r2 + strlen(b3);
}

void test_wide_percent_ls_and_alignment(const char* raw) {
    wchar_t wbuf[] = L"ok";
    (void)printf("%ls", wbuf);
    (void)printf("%ls%s", wbuf, "ok");
    // expected-warning@+1 {{[cstring] buffer 'raw' without proven NUL termination passed to unbounded '%s' in 'printf'}}
    (void)printf("%ls%s", wbuf, raw);
}

// --- 14. Unevaluated operands in StmtFlow (typeid, sizeof, noexcept, decltype) ---

struct PolyTypeidBase {
    virtual ~PolyTypeidBase() = default;
};

PolyTypeidBase* get_poly_ptr(size_t);

const std::type_info& g_good_typeid = typeid(strlen(g_raw_init));
const bool g_good_noexcept = noexcept(strlen(g_raw_init));

const std::type_info& good_unevaluated_operands(const char* raw) {
    (void)sizeof(strlen(raw));
    (void)noexcept(strlen(raw));
    decltype(strlen(raw)) sz = 0;
    (void)sz;
    return typeid(strlen(raw));
}

const std::type_info& bad_evaluated_polymorphic_typeid(const char* raw) {
    // expected-warning@+2 {{expression with side effects will be evaluated despite being used as an operand to 'typeid'}}
    // expected-warning@+1 {{[cstring] buffer 'raw' without proven NUL termination passed to C-string function 'strlen'}}
    return typeid(*get_poly_ptr(strlen(raw)));
}

// --- 15. Member and non-member operator call parameter offsets ---

struct MemberMutateOp {
    void operator()(char* p, int);
};

struct MemberReadOp {
    void operator()(const char* p, int) const;
};

struct MemberVariadicOp {
    void operator()(int, ...);
};

struct MemberFirstConstSecondMutOp {
    void operator()(const char* p, char* out) const;
};

struct MemberStaticOp {
    static void operator()(char* p, int);
};

struct MemberExplicitThisOp {
    void operator()(this MemberExplicitThisOp, char* p, int);
};

struct OpTag {};
void operator+(OpTag, char* p);
void operator-(OpTag, const char* p);

size_t test_operator_call_param_offsets() {
    char b1[4] = "abc";
    MemberMutateOp{}(b1, 0);
    // expected-warning@+1 {{[cstring] buffer 'b1' without proven NUL termination passed to C-string function 'strlen'}}
    size_t r1 = strlen(b1);

    char b2[4] = "abc";
    MemberReadOp{}(b2, 0);
    size_t r2 = strlen(b2);

    char b3[4] = "abc";
    MemberVariadicOp{}(0, b3);
    // expected-warning@+1 {{[cstring] buffer 'b3' without proven NUL termination passed to C-string function 'strlen'}}
    size_t r3 = strlen(b3);

    char b4[4] = "abc";
    char b5[4] = "abc";
    MemberFirstConstSecondMutOp{}(b4, b5);
    size_t r4 = strlen(b4);
    // expected-warning@+1 {{[cstring] buffer 'b5' without proven NUL termination passed to C-string function 'strlen'}}
    size_t r5 = strlen(b5);

    char b6[4] = "abc";
    MemberStaticOp{}(b6, 0);
    // expected-warning@+1 {{[cstring] buffer 'b6' without proven NUL termination passed to C-string function 'strlen'}}
    size_t r6 = strlen(b6);

    char b7[4] = "abc";
    OpTag{} + b7;
    // expected-warning@+1 {{[cstring] buffer 'b7' without proven NUL termination passed to C-string function 'strlen'}}
    size_t r7 = strlen(b7);

    char b8[4] = "abc";
    OpTag{} - b8;
    size_t r8 = strlen(b8);

    char b9[4] = "abc";
    MemberStaticOp::operator()(b9, 0);
    // expected-warning@+1 {{[cstring] buffer 'b9' without proven NUL termination passed to C-string function 'strlen'}}
    size_t r9 = strlen(b9);

    char b10[4] = "abc";
    MemberExplicitThisOp{}(b10, 0);
    // expected-warning@+1 {{[cstring] buffer 'b10' without proven NUL termination passed to C-string function 'strlen'}}
    return r1 + r2 + r3 + r4 + r5 + r6 + r7 + r8 + r9 + strlen(b10);
}

// --- 16. Dereferenced pointer-to-pointer aliases and strto* endptr propagation ---

size_t bad_deref_pp_backing_aliases() {
    char b1[4] = "abc";
    char* p1 = b1;
    char** pp1 = &p1;
    char* q1 = *pp1;
    q1[3] = 'x';
    // expected-warning@+1 {{[cstring] buffer 'b1' without proven NUL termination passed to C-string function 'strlen'}}
    size_t r1 = strlen(b1);

    char b2[4] = "abc";
    char* p2 = b2;
    char** pp2 = &p2;
    char* q2 = pp2[0];
    q2[3] = 'x';
    // expected-warning@+1 {{[cstring] buffer 'b2' without proven NUL termination passed to C-string function 'strlen'}}
    size_t r2 = strlen(b2);

    char b3[4] = "abc";
    char* p3 = b3;
    char** pp3 = &p3;
    (*pp3)[3] = 'x';
    // expected-warning@+1 {{[cstring] buffer 'b3' without proven NUL termination passed to C-string function 'strlen'}}
    size_t r3 = strlen(b3);

    char b4[4] = "abc";
    char* p4 = b4;
    char** pp4 = &p4;
    pp4[0][3] = 'x';
    // expected-warning@+1 {{[cstring] buffer 'b4' without proven NUL termination passed to C-string function 'strlen'}}
    return r1 + r2 + r3 + strlen(b4);
}

size_t test_strto_endptr_aliases() {
    char b1[4] = "123";
    char* end1 = nullptr;
    (void)strtol(b1, &end1, 10);
    *end1 = 'x';
    // expected-warning@+1 {{[cstring] buffer 'b1' without proven NUL termination passed to C-string function 'strlen'}}
    size_t r1 = strlen(b1);

    char b2[4] = "1.5";
    char* end2 = nullptr;
    char** pp2 = &end2;
    (void)strtod(b2, pp2);
    *end2 = 'x';
    // expected-warning@+1 {{[cstring] buffer 'b2' without proven NUL termination passed to C-string function 'strlen'}}
    size_t r2 = strlen(b2);

    char b3[4] = "123";
    char* end3 = b3;
    (void)strtol(end3, &end3, 10);
    *end3 = 'x';
    // expected-warning@+1 {{[cstring] buffer 'b3' without proven NUL termination passed to C-string function 'strlen'}}
    size_t r3 = strlen(b3);

    char b4[4] = "123";
    (void)strtol(b4, nullptr, 10);
    return r1 + r2 + r3 + strlen(b4);
}

// --- 17. Live pointer-reference aliases and rebound captured pointer slots ---

void mutate_char_pp(char**);

size_t test_live_pointer_ref_aliases() {
    char b1[4] = "abc";
    char* p1 = nullptr;
    char*& ref1 = p1;
    p1 = b1;
    ref1[3] = 'x';
    // expected-warning@+1 {{[cstring] buffer 'b1' without proven NUL termination passed to C-string function 'strlen'}}
    size_t r1 = strlen(b1);

    char b2[4] = "abc";
    char* p2 = nullptr;
    char* const& cref2 = p2;
    p2 = b2;
    cref2[3] = 'x';
    // expected-warning@+1 {{[cstring] buffer 'b2' without proven NUL termination passed to C-string function 'strlen'}}
    size_t r2 = strlen(b2);

    char old_buf[4] = "abc";
    char new_buf[4] = "def";
    char* p3 = old_buf;
    char*& ref3 = p3;
    p3 = new_buf;
    ref3[3] = 'x';
    // expected-warning@+1 {{[cstring] buffer 'new_buf' without proven NUL termination passed to C-string function 'strlen'}}
    size_t r3 = strlen(old_buf) + strlen(new_buf);
    return r1 + r2 + r3;
}

size_t test_rebound_captured_and_escaped_ptr_slots() {
    char b1[4] = "abc";
    char* p1 = nullptr;
    auto mutate = [&p1] { p1[3] = 'x'; };
    p1 = b1;
    mutate();
    // expected-warning@+1 {{[cstring] buffer 'b1' without proven NUL termination passed to C-string function 'strlen'}}
    size_t r1 = strlen(b1);

    char b2[4] = "abc";
    char* p2 = nullptr;
    char** pp2 = &p2;
    auto m2 = [pp2] { (*pp2)[3] = 'x'; };
    p2 = b2;
    m2();
    // expected-warning@+1 {{[cstring] buffer 'b2' without proven NUL termination passed to C-string function 'strlen'}}
    size_t r2 = strlen(b2);

    char b3[4] = "abc";
    char* p3 = nullptr;
    char* const& cref3 = p3;
    auto m3 = [&] { cref3[3] = 'x'; };
    p3 = b3;
    m3();
    // expected-warning@+1 {{[cstring] buffer 'b3' without proven NUL termination passed to C-string function 'strlen'}}
    size_t r3 = strlen(b3);

    char b4[4] = "abc";
    char* p4 = b4;
    mutate_char_pp(&p4);
    // expected-warning@+1 {{[cstring] buffer 'b4' without proven NUL termination passed to C-string function 'strlen'}}
    size_t r4 = strlen(b4);

    char b5[4] = "abc";
    char* p5 = b5;
    char** pp5 = &p5;
    char**& ppref5 = pp5;
    mutate_char_pp(ppref5);
    // expected-warning@+1 {{[cstring] buffer 'b5' without proven NUL termination passed to C-string function 'strlen'}}
    size_t r5 = strlen(b5);

    char b6[4] = "abc";
    char* p6 = b6;
    char** pp6 = &p6;
    char** const& cppref6 = pp6;
    mutate_char_pp(cppref6);
    // expected-warning@+1 {{[cstring] buffer 'b6' without proven NUL termination passed to C-string function 'strlen'}}
    return r1 + r2 + r3 + r4 + r5 + strlen(b6);
}

}  // namespace cstring_cases
