#include "rut/runtime/tls_preread.h"
#include "test.h"

#include <string.h>
using namespace rut;

static const u8 hello[] = {22,  3,   1,   0,   67,  1,   0,   0,   63, 3,  3, 0, 0,  0,   0,    0,
                           0,   0,   0,   0,   0,   0,   0,   0,   0,  0,  0, 0, 0,  0,   0,    0,
                           0,   0,   0,   0,   0,   0,   0,   0,   0,  0,  0, 0, 0,  2,   0x13, 1,
                           1,   0,   0,   20,  0,   0,   0,   16,  0,  14, 0, 0, 11, 'E', 'x',  'a',
                           'm', 'p', 'l', 'e', '.', 'c', 'o', 'm', 23, 3,  3, 0, 1,  0};

TEST(tls_preread, normalize) {
    char name[254]{};
    CHECK(tls_preread_normalize_name({"ExAmPlE.com", 11}, name));
    CHECK_EQ(strcmp(name, "example.com"), 0);
    CHECK_FALSE(tls_preread_normalize_name({"example.com.", 12}, name));
    CHECK_FALSE(tls_preread_normalize_name({"bad..host", 9}, name));
    CHECK_FALSE(tls_preread_normalize_name({"bad\0host", 8}, name));
    CHECK_FALSE(tls_preread_normalize_name({"-bad.example", 12}, name));
}

TEST(tls_preread, bytewise_and_tail) {
    u8 scratch[kTlsPrereadLimit]{};
    char name[254]{};
    TlsPrereadState state;
    range_int<0, sizeof(hello)> n;
    do {
        const auto result = tls_preread(state, hello, n.value(), scratch, sizeof(scratch), name);
        if (n.value() < 72)
            CHECK(result == TlsPrereadResult::NeedMore);
        else {
            CHECK(result == TlsPrereadResult::Found);
            CHECK_EQ(strcmp(name, "example.com"), 0);
            break;
        }
    } while (n.try_set((n + range_constant<1>()).value()));
    CHECK_EQ(state.consumed, 72);
}
TEST(tls_preread, split_records_and_malformed) {
    u8 split[77]{};
    const u8 first[] = {22, 3, 1, 0, 2};
    const u8 second[] = {22, 3, 3, 0, 65};
    memcpy(split, first, sizeof(first));
    memcpy(split + 5, hello + 5, 2);
    memcpy(split + 7, second, sizeof(second));
    memcpy(split + 12, hello + 7, 65);
    u8 scratch[kTlsPrereadLimit]{};
    char name[254]{};
    TlsPrereadState state;
    CHECK(tls_preread(state, split, 7, scratch, sizeof(scratch), name) ==
          TlsPrereadResult::NeedMore);
    CHECK_EQ(state.consumed, 7);
    CHECK(tls_preread(state, split, sizeof(split), scratch, sizeof(scratch), name) ==
          TlsPrereadResult::Found);
    CHECK_EQ(strcmp(name, "example.com"), 0);
    u8 bad[sizeof(hello)];
    memcpy(bad, hello, sizeof(bad));
    bad[0] = 23;
    state = {};
    CHECK(tls_preread(state, bad, sizeof(bad), scratch, sizeof(scratch), name) ==
          TlsPrereadResult::Reject);
    memcpy(bad, hello, sizeof(bad));
    bad[61] = 0;
    state = {};
    CHECK(tls_preread(state, bad, sizeof(bad), scratch, sizeof(scratch), name) ==
          TlsPrereadResult::Reject);
    memcpy(bad, hello, sizeof(bad));
    bad[55] = 17;
    state = {};
    CHECK(tls_preread(state, bad, sizeof(bad), scratch, sizeof(scratch), name) ==
          TlsPrereadResult::Reject);
}
TEST(tls_preread, extensions_and_duplicate_sni) {
    u8 wire[92]{};
    u8 scratch[kTlsPrereadLimit]{};
    char name[254]{};
    memcpy(wire, hello, 72);
    wire[4] = 71;
    wire[8] = 67;
    wire[51] = 24;
    wire[72] = 0x12;
    wire[73] = 0x34;
    wire[74] = 0;
    wire[75] = 0;
    TlsPrereadState state;
    CHECK(tls_preread(state, wire, 76, scratch, sizeof(scratch), name) == TlsPrereadResult::Found);
    CHECK_EQ(strcmp(name, "example.com"), 0);
    memcpy(wire, hello, 72);
    memcpy(wire + 72, hello + 52, 20);
    wire[4] = 87;
    wire[8] = 83;
    wire[51] = 40;
    state = {};
    CHECK(tls_preread(state, wire, sizeof(wire), scratch, sizeof(scratch), name) ==
          TlsPrereadResult::Reject);
    memcpy(wire, hello, 72);
    wire[65] = 0;
    state = {};
    CHECK(tls_preread(state, wire, 72, scratch, sizeof(scratch), name) == TlsPrereadResult::Reject);
}

TEST(tls_preread, exact_wire_limit_and_incomplete_record_budget) {
    u8 wire[kTlsPrereadLimit]{};
    u8 scratch[kTlsPrereadLimit]{};
    char name[254]{};
    memcpy(wire, hello, 72);
    wire[3] = 0x3f;
    wire[4] = 0xfb;
    wire[7] = 0x3f;
    wire[8] = 0xf7;
    wire[50] = 0x3f;
    wire[51] = 0xcc;
    wire[72] = 0x12;
    wire[73] = 0x34;
    wire[74] = 0x3f;
    wire[75] = 0xb4;
    TlsPrereadState state;
    CHECK(tls_preread(state, wire, 16383, scratch, sizeof(scratch), name) ==
          TlsPrereadResult::NeedMore);
    CHECK(tls_preread(state, wire, sizeof(wire), scratch, sizeof(scratch), name) ==
          TlsPrereadResult::Found);
    CHECK_EQ(state.consumed, kTlsPrereadLimit);
    CHECK_EQ(strcmp(name, "example.com"), 0);
    wire[4] = 0xfc;
    state = {};
    CHECK(tls_preread(state, wire, 5, scratch, sizeof(scratch), name) == TlsPrereadResult::Reject);
    const u8 impossible[] = {22, 3, 3, 0, 4, 1, 0, 0x3f, 0xf8};
    state = {};
    CHECK(tls_preread(state, impossible, sizeof(impossible), scratch, sizeof(scratch), name) ==
          TlsPrereadResult::Reject);
}

int main(int argc, char** argv) {
    return rut::test::run_all(argc, argv);
}
