#include "rut/runtime/jwe_binding.h"
#include "rut/runtime/slice_pool.h"
#include "test.h"

#include <pthread.h>
#include <string.h>

using namespace rut;
namespace {
constexpr char kCompact[] =
    "eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIn0..AAECAwQFBgcICQoL."
    "PCClbqfH-DnrKO__xJsdT_4.XtZlqpvG3GR9Dwn-LOm-vA";
constexpr char kEmpty[] =
    "eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIn0..DA0ODxAREhMUFRYX..NrSete004ormCLko4Mh23Q";
constexpr char kPlain[] = "{\"sub\":\"fixture\"}";
void make_key(char (&key)[32]) {
    for (auto i = range_int<0, 32>::constant<0>();;) {
        key[i.index()] = static_cast<char>(i.value());
        if (!i.try_set((i + range_constant<1>()).value())) break;
    }
}
struct ThreadResult {
    bool correct_key;
    bool ok;
};
void* thread_main(void* arg) {
    auto& result = *static_cast<ThreadResult*>(arg);
    char key[32];
    make_key(key);
    if (!result.correct_key) key[0] = 99;
    SlicePool pool;
    if (!pool.init(4, 0).has_value()) return nullptr;
    SliceArena arena;
    if (!arena.init(&pool).has_value()) {
        pool.destroy();
        return nullptr;
    }
    {
        JweThreadBinding binding;
        Str out{};
        result.ok =
            binding.bind({key, 32}) &&
            (open_shard_jwe({kCompact, sizeof(kCompact) - 1}, arena, &out) == result.correct_key);
        if (result.correct_key)
            result.ok = result.ok && out.len == sizeof(kPlain) - 1 &&
                        memcmp(out.ptr, kPlain, sizeof(kPlain) - 1) == 0;
    }
    arena.destroy();
    pool.destroy();
    return nullptr;
}
}  // namespace

TEST(jwe_binding, nested_lifetime_and_failures) {
    char key[32];
    make_key(key);
    SlicePool pool;
    REQUIRE(pool.init(4, 0).has_value());
    SliceArena arena;
    REQUIRE(arena.init(&pool).has_value());
    Str out{"x", 1};
    CHECK_FALSE(open_shard_jwe({kCompact, sizeof(kCompact) - 1}, arena, &out));
    CHECK_EQ(out.len, 0);
    {
        JweThreadBinding outer;
        REQUIRE(outer.bind({key, 32}));
        CHECK_FALSE(outer.bind({key, 32}));
        SliceArena uninitialized;
        CHECK_FALSE(open_shard_jwe({kCompact, sizeof(kCompact) - 1}, uninitialized, &out));
        CHECK_EQ(out.len, 0);
        CHECK_FALSE(open_shard_jwe({kCompact, sizeof(kCompact) - 1}, arena, nullptr));
        Str overlapping{kCompact, sizeof(kCompact) - 1};
        const Str original = overlapping;
        CHECK_FALSE(
            open_shard_jwe({reinterpret_cast<const char*>(&overlapping), sizeof(overlapping)},
                           arena,
                           &overlapping));
        CHECK(overlapping.ptr == original.ptr);
        CHECK_EQ(overlapping.len.value(), original.len.value());
        {
            JweThreadBinding inner;
            CHECK_FALSE(inner.bind({key, 32}));
        }
        REQUIRE(open_shard_jwe({kCompact, sizeof(kCompact) - 1}, arena, &out));
        CHECK_EQ(out.len, sizeof(kPlain) - 1);
        CHECK_EQ(memcmp(out.ptr, kPlain, sizeof(kPlain) - 1), 0);
        CHECK(arena.backend.sensitive);
        CHECK_FALSE(open_shard_jwe({"bad", 3}, arena, &out));
        CHECK_EQ(out.len, 0);
        CHECK(arena.backend.sensitive);
        REQUIRE(open_shard_jwe({kEmpty, sizeof(kEmpty) - 1}, arena, &out));
        CHECK_EQ(out.len, 0);
    }
    CHECK_FALSE(open_shard_jwe({kCompact, sizeof(kCompact) - 1}, arena, &out));
    {
        JweThreadBinding rebound;
        REQUIRE(rebound.bind({key, 32}));
        REQUIRE(open_shard_jwe({kCompact, sizeof(kCompact) - 1}, arena, &out));
    }
    arena.destroy();
    pool.destroy();
}

TEST(jwe_binding, thread_isolation) {
    ThreadResult first{true, false};
    ThreadResult second{false, false};
    pthread_t a, b;
    REQUIRE_EQ(pthread_create(&a, nullptr, thread_main, &first), 0);
    REQUIRE_EQ(pthread_create(&b, nullptr, thread_main, &second), 0);
    REQUIRE_EQ(pthread_join(a, nullptr), 0);
    REQUIRE_EQ(pthread_join(b, nullptr), 0);
    CHECK(first.ok);
    CHECK(second.ok);
}

int main(int argc, char** argv) {
    return rut::test::run_all(argc, argv);
}
