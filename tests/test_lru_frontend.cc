#include "rut/compiler/analyze.h"
#include "rut/compiler/lexer.h"
#include "rut/compiler/parser.h"
#include "test.h"

using namespace rut;

TEST(lru_frontend, duration_upper_bound_and_collision_orders) {
    const char* valid = R"rut(
let c = LRU<str, str>(capacity: 1, ttl: 4294967295ms)
route GET "/" { return 200 }
)rut";
    auto tokens = lex({valid, __builtin_strlen(valid)});
    REQUIRE(tokens);
    auto ast = parse_file(tokens.value());
    REQUIRE(ast);
    auto hir = analyze_file(*ast.value());
    REQUIRE(hir);
    REQUIRE_EQ(hir.value()->lrus.len, 1u);
    CHECK_EQ(hir.value()->lrus[0].ttl_us, 4294967295000LL);

    const char* overflow = R"rut(
let c = LRU<str, str>(capacity: 1, ttl: 4294967296ms)
route GET "/" { return 200 }
)rut";
    auto overflow_tokens = lex({overflow, __builtin_strlen(overflow)});
    REQUIRE(overflow_tokens);
    CHECK_FALSE(parse_file(overflow_tokens.value()));

    const char* duplicate[] = {
        R"rut(let c = Hash<str, i64>(capacity: 1)
let c = LRU<str, str>(capacity: 1, ttl: 1s)
route GET "/" { return 200 })rut",
        R"rut(let c = LRU<str, str>(capacity: 1, ttl: 1s)
let c = Hash<str, i64>(capacity: 1)
route GET "/" { return 200 })rut",
    };
    for (const char* source : duplicate) {
        auto duplicate_tokens = lex({source, __builtin_strlen(source)});
        REQUIRE(duplicate_tokens);
        auto duplicate_ast = parse_file(duplicate_tokens.value());
        REQUIRE(duplicate_ast);
        auto duplicate_hir = analyze_file(*duplicate_ast.value());
        CHECK_FALSE(duplicate_hir);
        CHECK(duplicate_hir.error().detail.len.value() != 0);
    }
}

int main(int argc, char** argv) {
    return rut::test::run_all(argc, argv);
}
