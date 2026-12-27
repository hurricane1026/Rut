#include "safecpp/bounded_io.h"
#include "safecpp/cstring_view.h"

using namespace safecpp;

void reject_unchecked_cstring_nodiscard(const char* buf, size_t cap, size_t* out_len) {
    // expected-error@+1 {{ignoring return value}}
    bounded_strlen(buf, cap, out_len);
    // expected-error@+1 {{ignoring return value}}
    contains_nul_byte(buf, cap);
    // expected-error@+1 {{ignoring return value}}
    contains_crlf_or_nul(buf, cap);

    char out[8]{};
    bounded_cstring_writer w(out);
    // expected-error@+1 {{ignoring return value}}
    w.try_push_char('a');
    // expected-error@+1 {{ignoring return value}}
    w.try_append_chars("bc", 2);
}

void reject_writer_copy(bounded_cstring_writer& w) {
    // expected-error@+1 {{call to deleted constructor}}
    bounded_cstring_writer copy(w);
    (void)copy;
}

void reject_private_c_string_view_ctor(const char* p) {
    // expected-error@+1 {{calling a private constructor of class 'safecpp::c_string_view'}}
    c_string_view forged(p, 4);
    (void)forged;
}

void reject_unterminated_literal_array() {
    static constexpr char non_nul[2] = {'a', 'b'};
    // expected-error@+1 {{call to consteval function 'safecpp::c_string_view::from_literal<2UL>' is not a constant expression}}
    (void)c_string_view::from_literal(non_nul);

    static constexpr char non_nul_single[1] = {'x'};
    // expected-error@+1 {{call to consteval function 'safecpp::c_string_view::from_literal<1UL>' is not a constant expression}}
    (void)c_string_view::from_literal(non_nul_single);
}

void reject_unchecked_tlv_methods(const u8 (&in)[16], u8 (&out)[16]) {
    bounded_reader r(in);
    bounded_writer w(out);
    u8 b = 0;
    u16 v16 = 0;
    u32 v32 = 0;
    u64 v64 = 0;
    bounded_reader sub;
    // expected-error@+1 {{ignoring return value}}
    r.try_read_u8(&b);
    // expected-error@+1 {{ignoring return value}}
    r.try_read_be16(&v16);
    // expected-error@+1 {{ignoring return value}}
    r.try_read_be32(&v32);
    // expected-error@+1 {{ignoring return value}}
    r.try_read_be64(&v64);
    // expected-error@+1 {{ignoring return value}}
    r.try_skip(1);
    // expected-error@+1 {{ignoring return value}}
    r.try_sub_reader(2, &sub);
    // expected-error@+1 {{ignoring return value}}
    w.try_write_u8(1);
}
