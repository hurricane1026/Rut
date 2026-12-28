#include "rut/jit/native_helper_symbols.h"
#include "rut/jit/runtime_helpers.h"
#include "rut/runtime/connection.h"
#include "rut/runtime/jwe_binding.h"
#include "rut/runtime/slice_pool.h"
#include "test.h"

#include <string.h>

using namespace rut;
namespace {
constexpr char kCompact[] =
    "eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIn0..AAECAwQFBgcICQoL."
    "PCClbqfH-DnrKO__xJsdT_4.XtZlqpvG3GR9Dwn-LOm-vA";
constexpr char kEmpty[] =
    "eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIn0..DA0ODxAREhMUFRYX..NrSete004ormCLko4Mh23Q";
constexpr char kPlain[] = "{\"sub\":\"fixture\"}";
}  // namespace

TEST(jwe_helper, optional_bytes_and_native_registration) {
    CHECK(find_native_helper(Str{"rut_helper_jwe_decrypt_dir_a256gcm",
                                 sizeof("rut_helper_jwe_decrypt_dir_a256gcm") - 1}) ==
          reinterpret_cast<void*>(&rut_helper_jwe_decrypt_dir_a256gcm));
    u8 has = 9;
    const char* ptr = "old";
    i64 len = 9;
    rut_helper_jwe_decrypt_dir_a256gcm(nullptr, kCompact, sizeof(kCompact) - 1, &has, &ptr, &len);
    CHECK_EQ(has, 0);
    CHECK(ptr == nullptr);
    CHECK_EQ(len, 0);
    ConnectionBase conn{};
    rut_helper_jwe_decrypt_dir_a256gcm(&conn, kCompact, sizeof(kCompact) - 1, &has, &ptr, &len);
    CHECK_EQ(has, 0);
    SlicePool pool;
    REQUIRE(pool.init(4, 0).has_value());
    conn.json_arena.backend.pool = &pool;
    CHECK(conn.json_arena.current == nullptr);
    rut_helper_jwe_decrypt_dir_a256gcm(&conn, kCompact, sizeof(kCompact) - 1, &has, &ptr, &len);
    CHECK_EQ(has, 0);
    CHECK(conn.json_arena.current == nullptr);
    char key[32];
    for (auto i = range_int<0, 32>::constant<0>();;) {
        key[i.index()] = i.to<char>();
        if (!i.try_set((i + range_constant<1>()).value())) break;
    }
    {
        JweThreadBinding binding;
        REQUIRE(binding.bind({key, 32}));
        rut_helper_jwe_decrypt_dir_a256gcm(&conn, "bad", 3, &has, &ptr, &len);
        CHECK_EQ(has, 0);
        CHECK(conn.json_arena.current == nullptr);
        rut_helper_jwe_decrypt_dir_a256gcm(&conn, kEmpty, sizeof(kEmpty) - 1, &has, &ptr, &len);
        CHECK_EQ(has, 1);
        CHECK_EQ(len, 0);
        CHECK(conn.json_arena.current == nullptr);
        rut_helper_jwe_decrypt_dir_a256gcm(&conn, kCompact, sizeof(kCompact) - 1, &has, &ptr, &len);
        REQUIRE_EQ(has, 1);
        constexpr i64 kPlainLen = sizeof(kPlain) - 1;
        REQUIRE_EQ(len, kPlainLen);
        CHECK_EQ(memcmp(ptr, kPlain, sizeof(kPlain) - 1), 0);
        CHECK(conn.json_arena.current != nullptr);
        CHECK(conn.json_arena.backend.sensitive);
        rut_helper_jwe_decrypt_dir_a256gcm(&conn, "bad", 3, &has, &ptr, &len);
        CHECK_EQ(has, 0);
        CHECK(ptr == nullptr);
        CHECK_EQ(len, 0);
        rut_helper_jwe_decrypt_dir_a256gcm(&conn, kEmpty, sizeof(kEmpty) - 1, &has, &ptr, &len);
        CHECK_EQ(has, 1);
        CHECK_EQ(len, 0);
    }
    rut_helper_jwe_decrypt_dir_a256gcm(&conn, kCompact, sizeof(kCompact) - 1, &has, &ptr, &len);
    CHECK_EQ(has, 0);
    conn.json_arena.destroy();
    pool.destroy();
}
int main(int argc, char** argv) {
    return rut::test::run_all(argc, argv);
}
