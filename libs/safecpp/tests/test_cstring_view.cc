#include "safecpp/bounded_io.h"
#include "safecpp/cstring_view.h"

#include <stdio.h>
#include <string.h>

using namespace safecpp;

#define CHECK(cond)                                                          \
    do {                                                                     \
        if (!(cond)) {                                                       \
            ::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
            return 1;                                                        \
        }                                                                    \
    } while (0)

// Compile-time checks (C++20/23)
constexpr c_string_view kLit = c_string_view::from_literal("hello");
static constexpr char kNulArray[4] = {'a', 'b', 'c', '\0'};
constexpr c_string_view kFromArray = c_string_view::from_literal(kNulArray);
static constexpr char kEmbeddedLit[] = "a\0b";
constexpr c_string_view kEmbedded = c_string_view::from_literal(kEmbeddedLit);
static_assert(kLit.size() == 5);
static_assert(kFromArray.size() == 3);
static_assert(kFromArray.equals(c_string_view::from_literal("abc")));
static_assert(kEmbedded.size() == 1);
static_assert(kEmbedded.equals(c_string_view::from_literal("a")));
static_assert(c_string_view::from_literal("").empty());
static_assert(!kLit.empty());
static_assert(kLit.equals(c_string_view::from_literal("hello")));
static_assert(!kLit.equals(c_string_view::from_literal("world")));
static_assert(c_string_view::empty_view().empty());
static_assert(contains_nul_byte("a\0b", 3));
static_assert(!contains_nul_byte("abc", 3));
static_assert(contains_crlf_or_nul("hdr\r\n", 5));
static_assert(!contains_crlf_or_nul("hdr-ok", 6));

// Safe DNS-style wire label decoder (prevents Nginx CVE-2021-23017 off-by-one)
static bool decode_dns_name(const u8* packet, size_t packet_len, char* dst, size_t dst_cap) {
    if (packet == nullptr) return false;
    bounded_cstring_writer out(dst, dst_cap);
    if (!out.is_valid()) return false;

    // Wrap packet bytes using bounded_reader over a copy or sub-slice check.
    size_t pos = 0;
    bool first = true;
    while (pos < packet_len) {
        const u8 label_len = packet[pos++];
        if (label_len == 0) return true;
        if (label_len > packet_len - pos) return false;
        if (!first && !out.try_push_char('.')) return false;
        first = false;
        if (!out.try_append_bytes(packet + pos, label_len)) return false;
        pos += label_len;
    }
    return false;
}

int main() {
    // 1. bounded_strlen & c_string_view (curl CVE-2024-7264 defense)
    {
        const char non_nul[4] = {'2', '0', '2', '6'};
        size_t len = 99;
        CHECK(!bounded_strlen(non_nul, sizeof(non_nul), &len));
        CHECK(len == 99);
        CHECK(!bounded_strlen(nullptr, 4, &len));
        CHECK(!bounded_strlen(non_nul, 4, nullptr));

        c_string_view view;
        CHECK(!c_string_view::try_from_array(non_nul, &view));

        const char ok_buf[6] = {'a', 'b', 'c', '\0', 'x', 'y'};
        CHECK(c_string_view::try_from_array(ok_buf, &view));
        CHECK(view.size() == 3);
        CHECK(::strcmp(view.c_str(), "abc") == 0);

        // try_from_buffer_exact rejects embedded NUL (Nginx CVE-2013-4547 defense)
        const char embedded[6] = {'/', 'a', '\0', 'b', 'c', '\0'};
        CHECK(!c_string_view::try_from_buffer_exact(embedded, sizeof(embedded), &view));
        const char exact_ok[4] = {'/', 'o', 'k', '\0'};
        CHECK(c_string_view::try_from_buffer_exact(exact_ok, sizeof(exact_ok), &view));
        CHECK(view.size() == 3);
    }

    // 2. bounded_cstring_writer (Nginx CVE-2021-23017 off-by-one defense)
    {
        char buf[6]{'Z', 'Z', 'Z', 'Z', 'Z', 'Z'};
        bounded_cstring_writer w(buf);
        CHECK(w.is_valid());
        CHECK(w.capacity() == 5);
        CHECK(w.remaining() == 5);
        CHECK(w.size() == 0);
        CHECK(buf[0] == '\0');

        CHECK(w.try_append_cstr(c_string_view::from_literal("ab")));
        CHECK(w.try_push_char('.'));
        CHECK(w.try_append_chars("cd", 2));
        CHECK(w.size() == 5);
        CHECK(w.remaining() == 0);
        CHECK(::strcmp(w.c_str(), "ab.cd") == 0);
        CHECK(buf[5] == '\0');

        // Off-by-one write must fail closed without corrupting NUL terminator!
        CHECK(!w.try_push_char('!'));
        CHECK(!w.try_append_chars("x", 1));
        CHECK(buf[5] == '\0');
        CHECK(w.view().equals(c_string_view::from_literal("ab.cd")));

        // Embedded NUL rejection leaves buffer untouched.
        w.clear();
        CHECK(w.size() == 0);
        CHECK(w.try_append_chars("ok", 2));
        const char bad_src[3] = {'a', '\0', 'b'};
        CHECK(!w.try_append_chars(bad_src, 3));
        CHECK(!w.try_push_char('\0'));
        CHECK(w.view().equals(c_string_view::from_literal("ok")));

        // Null / zero-capacity writer fails closed cleanly.
        bounded_cstring_writer bad_w(nullptr, 8);
        CHECK(!bad_w.is_valid());
        CHECK(!bad_w.try_push_char('a'));
        CHECK(bad_w.view().empty());
        bounded_cstring_writer zero_w(buf, 0);
        CHECK(!zero_w.is_valid());
        CHECK(!zero_w.try_push_char('a'));
    }

    // 3. DNS label decoding exact boundary vs 1-byte overflow
    {
        const u8 pkt[] = {3, 'w', 'w', 'w', 3, 'r', 'u', 't', 0};
        char exact[8]{};   // "www.rut" = 7 chars + 1 NUL = 8 bytes
        char too_small[7]{};
        CHECK(decode_dns_name(pkt, sizeof(pkt), exact, sizeof(exact)));
        CHECK(::strcmp(exact, "www.rut") == 0);
        CHECK(!decode_dns_name(pkt, sizeof(pkt), too_small, sizeof(too_small)));
    }

    // 4. bounded_io TLV cursor extensions (try_read_u8/be16/be32/be64, try_skip, try_sub_reader)
    {
        const u8 wire[] = {
            0x01,                                            // u8 type = 1
            0x00, 0x06,                                      // be16 len = 6
            0xDE, 0xAD, 0xBE, 0xEF,                          // be32 payload
            0xAA, 0xBB,                                      // 2 trailing bytes inside TLV
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,  // be64 footer
        };
        bounded_reader r(wire);
        u8 tag = 0;
        u16 len = 0;
        CHECK(r.try_read_u8(&tag) && tag == 0x01);
        CHECK(r.try_read_be16(&len) && len == 6);

        // Self-aliasing try_sub_reader must fail closed.
        CHECK(!r.try_sub_reader(len, &r));
        bounded_reader sub;
        CHECK(r.try_sub_reader(len, &sub));
        CHECK(sub.remaining() == 6);
        u32 magic = 0;
        CHECK(sub.try_read_be32(&magic) && magic == 0xDEADBEEFu);
        CHECK(sub.try_skip(2));
        CHECK(sub.remaining() == 0);
        // Sub-reader cannot read 1 byte past TLV boundary into outer footer!
        u8 oob = 0;
        CHECK(!sub.try_read_u8(&oob));

        u64 footer = 0;
        CHECK(r.try_read_be64(&footer) && footer == 0x0102030405060708ull);
        CHECK(r.remaining() == 0);
        CHECK(!r.try_skip(1));

        u8 out_wire[4]{};
        bounded_writer w(out_wire);
        CHECK(w.try_write_u8(0x11));
        CHECK(w.try_write_u8(0x22));
        CHECK(w.try_skip(2));
        CHECK(!w.try_write_u8(0x33));
        CHECK(out_wire[0] == 0x11 && out_wire[1] == 0x22);
    }

    // 5. Control / CRLF / NUL validators
    {
        const u8 clean[] = {'/', 'a', 'p', 'i', '/', 'v', '1'};
        const u8 bad_ctl[] = {'/', 'a', 0x7f, 'b'};
        const u8 bad_crlf[] = {'a', '\n', 'b'};
        CHECK(!contains_ctl_or_nul(clean, sizeof(clean)));
        CHECK(contains_ctl_or_nul(bad_ctl, sizeof(bad_ctl)));
        CHECK(contains_crlf_or_nul(bad_crlf, sizeof(bad_crlf)));
    }

    return 0;
}
