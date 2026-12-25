#include "rut/runtime/arena.h"
#include "rut/runtime/jwe_dir.h"
#include "rut/runtime/slice_pool.h"
#include "test.h"

#include <openssl/crypto.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>

using namespace rut;
#ifdef RUT_JWE_WRAP_ALLOC
extern "C" void* __real_malloc(size_t);
extern "C" void* __real_calloc(size_t, size_t);
extern "C" void* __real_realloc(void*, size_t);
static thread_local bool audit = false;
static thread_local unsigned heap_calls = 0;
extern "C" void* __wrap_malloc(size_t n) {
    if (audit) test::add_test_count(heap_calls);
    return __real_malloc(n);
}
extern "C" void* __wrap_calloc(size_t n, size_t s) {
    if (audit) test::add_test_count(heap_calls);
    return __real_calloc(n, s);
}
extern "C" void* __wrap_realloc(void* p, size_t n) {
    if (audit) test::add_test_count(heap_calls);
    return __real_realloc(p, n);
}
#endif
namespace {
thread_local bool tracking = false;
thread_local unsigned allocations = 0;
void* counted_malloc(size_t n, const char*, int) {
    if (tracking) test::add_test_count(allocations);
    return malloc(n);
}
void* counted_realloc(void* p, size_t n, const char*, int) {
    if (tracking) test::add_test_count(allocations);
    return realloc(p, n);
}
void counted_free(void* p, const char*, int) {
    free(p);
}
constexpr char kCompact[] =
    "eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIn0..AAECAwQFBgcICQoL."
    "PCClbqfH-DnrKO__xJsdT_4.XtZlqpvG3GR9Dwn-LOm-vA";
constexpr char kEmpty[] =
    "eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIn0..DA0ODxAREhMUFRYX..NrSete004ormCLko4Mh23Q";
constexpr char kPlain[] = "{\"sub\":\"fixture\"}";
}  // namespace

TEST(jwe_dir, independent_compact_vector_and_failure_atomicity) {
    char raw[32];
    for (auto i = range_int<0, 32>::constant<0>();;) {
        raw[i.index()] = static_cast<char>(i.value());
        if (!i.try_set((i + range_constant<1>()).value())) break;
    }
    JweDirKey key;
    REQUIRE(key.init({raw, 32}));
    char output[128];
    memset(output, 'x', sizeof(output));
    i64 length = -1;
    REQUIRE(key.open_compact({kCompact, sizeof(kCompact) - 1}, output, sizeof(output), &length));
    REQUIRE_EQ(length, sizeof(kPlain) - 1);
    CHECK_EQ(memcmp(output, kPlain, sizeof(kPlain) - 1), 0);
    char bad[sizeof(kCompact)];
    memcpy(bad, kCompact, sizeof(bad));
    bad[sizeof(bad) - 2] = bad[sizeof(bad) - 2] == 'A' ? 'B' : 'A';
    memset(output, 'x', sizeof(output));
    length = -1;
    CHECK_FALSE(key.open_compact({bad, sizeof(bad) - 1}, output, sizeof(output), &length));
    CHECK_EQ(length, 0);
    for (char byte : output) CHECK_EQ(byte, 'x');
    CHECK_FALSE(key.open_compact({kCompact, sizeof(kCompact) - 1}, output, 1, &length));
    CHECK_EQ(length, 0);
    REQUIRE(key.open_compact({kCompact, sizeof(kCompact) - 1}, output, sizeof(output), &length));
    REQUIRE(key.open_compact({kEmpty, sizeof(kEmpty) - 1}, output, sizeof(output), &length));
    CHECK_EQ(length, 0);
    CHECK_FALSE(key.open_compact({kCompact, sizeof(kCompact) - 1}, output, -1, &length));
    CHECK_FALSE(
        key.open_compact({kCompact, sizeof(kCompact) - 1}, output, sizeof(output), nullptr));
    char alias[sizeof(kCompact)];
    memcpy(alias, kCompact, sizeof(alias));
    CHECK_FALSE(key.open_compact({alias, sizeof(alias) - 1}, alias, sizeof(alias), &length));
    key.clear();
    CHECK_FALSE(
        key.open_compact({kCompact, sizeof(kCompact) - 1}, output, sizeof(output), &length));
}

TEST(jwe_dir, initialized_opens_do_not_allocate_via_crypto_hooks) {
    char raw[32];
    for (auto i = range_int<0, 32>::constant<0>();;) {
        raw[i.index()] = static_cast<char>(i.value());
        if (!i.try_set((i + range_constant<1>()).value())) break;
    }
    JweDirKey key;
    REQUIRE(key.init({raw, 32}));
    char wrong[32];
    memcpy(wrong, raw, sizeof(wrong));
    wrong[0] = 99;
    JweDirKey wrong_key;
    REQUIRE(wrong_key.init({wrong, 32}));
    char output[128];
    i64 length = 0;
    allocations = 0;
    tracking = true;
#ifdef RUT_JWE_WRAP_ALLOC
    heap_calls = 0;
    audit = true;
#endif
    const bool bad =
        wrong_key.open_compact({kCompact, sizeof(kCompact) - 1}, output, sizeof(output), &length);
    const bool ok =
        key.open_compact({kCompact, sizeof(kCompact) - 1}, output, sizeof(output), &length);
#ifdef RUT_JWE_WRAP_ALLOC
    audit = false;
    CHECK_EQ(heap_calls, 0u);
#endif
    tracking = false;
    CHECK_FALSE(bad);
    CHECK(ok);
    CHECK_EQ(allocations, 0u);
}

namespace {
struct ThreadResult {
    bool ok = false;
    unsigned allocations = 0;
    unsigned heap = 0;
};
void* thread_check(void* arg) {
    auto& result = *static_cast<ThreadResult*>(arg);
    char raw[32];
    for (auto i = range_int<0, 32>::constant<0>();;) {
        raw[i.index()] = static_cast<char>(i.value());
        if (!i.try_set((i + range_constant<1>()).value())) break;
    }
    JweDirKey key;
    if (!key.init({raw, 32})) return nullptr;
    char wrong[32];
    memcpy(wrong, raw, sizeof(wrong));
    wrong[0] = 99;
    JweDirKey wrong_key;
    if (!wrong_key.init({wrong, 32})) return nullptr;
    char output[128];
    i64 length = 0;
    allocations = 0;
    tracking = true;
#ifdef RUT_JWE_WRAP_ALLOC
    heap_calls = 0;
    audit = true;
#endif
    bool ok = true;
    for (auto i = range_int<0, 16>::constant<0>();;) {
        const bool invalid = wrong_key.open_compact(
            {kCompact, sizeof(kCompact) - 1}, output, sizeof(output), &length);
        const bool valid =
            key.open_compact({kCompact, sizeof(kCompact) - 1}, output, sizeof(output), &length);
        ok = ok && !invalid && valid && length == sizeof(kPlain) - 1;
        if (!i.try_set((i + range_constant<1>()).value())) break;
    }
#ifdef RUT_JWE_WRAP_ALLOC
    audit = false;
    result.heap = heap_calls;
#endif
    tracking = false;
    result.allocations = allocations;
    result.ok = ok;
    return nullptr;
}
}  // namespace
TEST(jwe_dir, independent_thread_mixed_calls_do_not_allocate) {
    ThreadResult result;
    pthread_t thread;
    REQUIRE_EQ(pthread_create(&thread, nullptr, thread_check, &result), 0);
    REQUIRE_EQ(pthread_join(thread, nullptr), 0);
    CHECK(result.ok);
    CHECK_EQ(result.allocations, 0u);
    CHECK_EQ(result.heap, 0u);
}

TEST(jwe_dir, arena_publication_and_failure) {
    SlicePool pool;
    REQUIRE(pool.init(4, 0).has_value());
    SliceArena arena;
    REQUIRE(arena.init(&pool).has_value());
    char raw[32];
    for (auto i = range_int<0, 32>::constant<0>();;) {
        raw[i.index()] = static_cast<char>(i.value());
        if (!i.try_set((i + range_constant<1>()).value())) break;
    }
    JweDirKey key;
    REQUIRE(key.init({raw, 32}));
    const auto before = arena.space_used();
    Str result{};
    CHECK_FALSE(key.open_in_arena({"bad", 3}, arena, &result));
    CHECK_EQ(arena.space_used(), before);
    CHECK_EQ(result.len, 0);
    REQUIRE(key.open_in_arena({kCompact, sizeof(kCompact) - 1}, arena, &result));
    CHECK_EQ(result.len, sizeof(kPlain) - 1);
    CHECK_EQ(memcmp(result.ptr, kPlain, sizeof(kPlain) - 1), 0);
    CHECK(arena.backend.sensitive);
    arena.reset();
    REQUIRE(key.open_in_arena({kEmpty, sizeof(kEmpty) - 1}, arena, &result));
    CHECK_EQ(result.len, 0);
    arena.destroy();
    pool.destroy();
}

TEST(jwe_dir, arena_budget_and_sensitive_failure) {
    SlicePool pool;
    REQUIRE(pool.init(80, 0).has_value());
    SliceArena arena;
    REQUIRE(arena.init(&pool).has_value());
    char raw[32];
    for (auto i = range_int<0, 32>::constant<0>();;) {
        raw[i.index()] = static_cast<char>(i.value());
        if (!i.try_set((i + range_constant<1>()).value())) break;
    }
    JweDirKey key;
    REQUIRE(key.init({raw, 32}));
    Str result{};
    REQUIRE(key.open_in_arena({kCompact, sizeof(kCompact) - 1}, arena, &result));
    auto* plaintext = result.ptr;
    CHECK_FALSE(key.open_in_arena({"bad", 3}, arena, &result));
    CHECK(arena.backend.sensitive);
    arena.reset();
    for (auto i = range_int<0, 17>::constant<0>();;) {
        CHECK_EQ(plaintext[i.index()], 0);
        if (!i.try_set((i + range_constant<1>()).value())) break;
    }
    for (auto i = range_int<0, 31>::constant<0>();;) {
        REQUIRE(arena.alloc(8192) != nullptr);
        if (!i.try_set((i + range_constant<1>()).value())) break;
    }
    REQUIRE(arena.alloc(8168) != nullptr);
    CHECK_EQ(arena.space_used(), 262120u);
    REQUIRE(key.open_in_arena({kCompact, sizeof(kCompact) - 1}, arena, &result));
    CHECK_EQ(arena.space_used(), 262144u);
    CHECK_FALSE(key.open_in_arena({kCompact, sizeof(kCompact) - 1}, arena, &result));
    CHECK_EQ(result.len, 0);
    arena.destroy();
    pool.destroy();
}

TEST(jwe_dir, exhausted_pool_does_not_publish) {
    SlicePool pool;
    REQUIRE(pool.init(1, 0).has_value());
    SliceArena arena;
    REQUIRE(arena.init(&pool).has_value());
    REQUIRE(arena.alloc(arena.current->capacity()) != nullptr);
    char raw[32];
    for (auto i = range_int<0, 32>::constant<0>();;) {
        raw[i.index()] = static_cast<char>(i.value());
        if (!i.try_set((i + range_constant<1>()).value())) break;
    }
    JweDirKey key;
    REQUIRE(key.init({raw, 32}));
    Str result{};
    const auto before = arena.space_used();
    CHECK_FALSE(key.open_in_arena({kCompact, sizeof(kCompact) - 1}, arena, &result));
    CHECK_EQ(result.len, 0);
    CHECK_EQ(arena.space_used(), before);
    arena.destroy();
    pool.destroy();
}

int main(int argc, char** argv) {
    if (!CRYPTO_set_mem_functions(counted_malloc, counted_realloc, counted_free)) return 2;
    return rut::test::run_all(argc, argv);
}
