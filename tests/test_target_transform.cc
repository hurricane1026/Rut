#include "route_config_fixture.h"
#include "rut/common/checked_index_range.h"
#include "rut/common/forward_target.h"
#include "rut/compiler/rir.h"
#include "rut/runtime/compile_to_config.h"
#include "rut/runtime/route_table.h"
#include "safecpp/checked_index_range.h"
#include "test.h"

using namespace rut;

namespace {

ForwardTargetTransformSpec transform(Str strip, Str replace) {
    return {strip, replace};
}

TEST(target_transform, cache_descriptor_bounds_are_transactional) {
    RouteConfig config{};
    const char name[] = "1234567890123456789012345678901";
    CHECK_FALSE(config.add_cache_instance(name, -1, 1));
    CHECK_FALSE(config.add_cache_instance(name, 32, 1));
    CHECK_FALSE(config.add_cache_instance(name, 1, -1));
    CHECK_FALSE(config.add_cache_instance(name, 1, 0));
    CHECK_FALSE(config.add_cache_instance(name, 1, (1LL << 22) + 1));
    CHECK_FALSE(config.add_cache_instance(nullptr, 1, 1));
    CHECK_EQ(config.cache_instance_count, 0u);
    REQUIRE(config.add_cache_instance(name, 31, 1LL << 22));
    CHECK_EQ(config.cache_instances[0].name_len, 31u);
    CHECK_EQ(config.cache_instances[0].capacity, 1u << 22);
    CHECK_FALSE(config.add_cache_instance(name, 31, 1));
    CHECK_EQ(config.cache_instance_count, 1u);
    REQUIRE(config.add_cache_instance(nullptr, 0, 1));
    CHECK_FALSE(config.add_cache_instance(nullptr, 0, 1));
}

TEST(target_transform, retained_body_bridge_supports_workload_fixture_sizes) {
    static char body_64k[64 * 1024];
    static char body_1m[1024 * 1024];
    for (char& byte : body_64k) byte = 'a';
    for (char& byte : body_1m) byte = 'b';
    rir::Module mod{};
    mod.response_body_count = 2;
    mod.response_bodies[0] = {body_64k, sizeof(body_64k)};
    mod.response_bodies[1] = {body_1m, sizeof(body_1m)};

    RouteConfig owned{};
    CHECK_FALSE(populate_route_config(owned, mod));
    CHECK_EQ(owned.response_body_count, 0u);

    RouteConfig retained{};
    REQUIRE(populate_route_config_with_retained_body_views(retained, mod));
    REQUIRE_EQ(retained.response_body_count, 2u);
    CHECK_EQ(retained.body_pool_used, 0u);
    CHECK_EQ(retained.response_bodies[0].data, body_64k);
    CHECK_EQ(retained.response_bodies[0].len, sizeof(body_64k));
    CHECK_EQ(retained.response_bodies[1].data, body_1m);
    CHECK_EQ(retained.response_bodies[1].len, sizeof(body_1m));
    CHECK_EQ(retained.response_bodies[1].data[sizeof(body_1m) - 1], 'b');
}

void make_short_transform(char (&strip)[8], char (&replace)[8], u32 n) {
    const char hex[] = "0123456789abcdef";
    strip[0] = '/';
    strip[1] = 'a';
    strip[2] = hex[n];
    strip[3] = '/';
    replace[0] = '/';
    replace[1] = 'b';
    replace[2] = hex[n];
    replace[3] = '/';
}

void make_full_transform(char (&strip)[129], char (&replace)[129], u32 n) {
    strip[0] = '/';
    replace[0] = '/';
    strip[127] = '/';
    replace[127] = '/';
    for (::safecpp::range_int<1, 128> i; i < 127; ++i) {
        strip[i.index()] = 'a';
        replace[i.index()] = 'b';
    }
    strip[1] = test::checked_test_sum<char>('a', n);
    replace[1] = test::checked_test_sum<char>('A', n);
}

void make_full_query_transform(char (&strip)[129], char (&replace)[129], u32 n) {
    strip[0] = '/';
    strip[127] = '/';
    for (::safecpp::range_int<1, 128> i; i < 127; ++i) strip[i.index()] = 'a';
    strip[1] = test::checked_test_sum<char>('a', n);

    replace[0] = '/';
    replace[1] = '?';
    for (::safecpp::range_int<2, 129> i; i < 128; ++i) replace[i.index()] = 'b';
    replace[2] = test::checked_test_sum<char>('A', n);
}

}  // namespace

TEST(target_transform, forward_target_hex_validation_exhaustive) {
    char target[] = {'/', '%', 0, 0};
    const auto kIsHex = [](u8 value) {
        return (value >= '0' && value <= '9') || (value >= 'a' && value <= 'f') ||
               (value >= 'A' && value <= 'F');
    };
    for (const auto high : ::safecpp::checked_index_range<256>::constant<256>()) {
        range_int<0, 256> high_value;
        REQUIRE(high_value.try_set(high.to<unsigned>()));
        const u8 kHigh = high_value.to<u8>();
        for (const auto low : ::safecpp::checked_index_range<256>::constant<256>()) {
            range_int<0, 256> low_value;
            REQUIRE(low_value.try_set(low.to<unsigned>()));
            const u8 kLow = low_value.to<u8>();
            __builtin_memcpy(target + 2, &kHigh, 1);
            __builtin_memcpy(target + 3, &kLow, 1);
            CHECK_EQ(forward_target_valid({target, 4}), kIsHex(kHigh) && kIsHex(kLow));
        }
    }
}

TEST(target_transform, populate_copies_owned_metadata_and_ids) {
    char strip[] = "/api/";
    char replace[] = "/v1/";
    rir::Module mod{};
    mod.target_transform_count = 1;
    mod.target_transforms[0] = transform({strip, 5}, {replace, 4});

    RouteConfig cfg{};
    REQUIRE(populate_route_config(cfg, mod));
    REQUIRE_EQ(cfg.target_transform_count, 1u);
    CHECK_EQ(cfg.target_transform_bytes_used, 9u);
    CHECK(cfg.target_transform_id_is_valid(1));
    CHECK_FALSE(cfg.target_transform_id_is_valid(0));
    CHECK_FALSE(cfg.target_transform_id_is_valid(2));
    CHECK_FALSE(cfg.target_transform_id_is_valid(kInvalidForwardTargetTransformId));
    CHECK(cfg.target_transforms[0].strip_prefix.ptr != strip);
    CHECK(cfg.target_transforms[0].replace_prefix.ptr != replace);

    strip[1] = 'x';
    replace[1] = 'x';
    CHECK(cfg.target_transforms[0].strip_prefix.eq({"/api/", 5}));
    CHECK(cfg.target_transforms[0].replace_prefix.eq({"/v1/", 4}));
}

TEST(target_transform, duplicate_add_is_stable_and_does_not_consume_storage) {
    char strip[] = "/api/";
    char replace[] = "/v1/";
    char other_strip[] = "/other/";
    char other_replace[] = "/v2/";
    RouteConfig cfg{};
    const auto spec = transform({strip, 5}, {replace, 4});
    REQUIRE_EQ(cfg.add_target_transform(spec), 1u);
    const u32 bytes = cfg.target_transform_bytes_used;
    REQUIRE_EQ(cfg.add_target_transform(transform({"/api/", 5}, {"/v1/", 4})), 1u);
    CHECK_EQ(cfg.target_transform_count, 1u);
    CHECK_EQ(cfg.target_transform_bytes_used, bytes);
    REQUIRE_EQ(cfg.add_target_transform(transform({other_strip, 7}, {other_replace, 4})), 2u);
    CHECK_EQ(cfg.target_transform_count, 2u);
    CHECK_EQ(cfg.target_transform_bytes_used, test::checked_test_sum(bytes, 11u));
}

TEST(target_transform, query_bearing_populate_owns_and_duplicate_add_reuses_storage) {
    char strip[] = "/api/";
    char replace[] = "/v1/?fixed=1";
    rir::Module mod{};
    mod.target_transform_count = 1;
    mod.target_transforms[0] = transform({strip, 5}, {replace, 12});

    test::RouteConfigFixture populated_owner;
    REQUIRE(populated_owner.config != nullptr);
    RouteConfig& populated = *populated_owner.config;
    REQUIRE(populate_route_config(populated, mod));
    REQUIRE_EQ(populated.target_transform_count, 1u);
    REQUIRE_EQ(populated.target_transform_bytes_used, 17u);
    CHECK(populated.target_transforms[0].strip_prefix.ptr != strip);
    CHECK(populated.target_transforms[0].replace_prefix.ptr != replace);
    strip[1] = 'x';
    replace[1] = 'x';
    CHECK(populated.target_transforms[0].strip_prefix.eq({"/api/", 5}));
    CHECK(populated.target_transforms[0].replace_prefix.eq({"/v1/?fixed=1", 12}));

    test::RouteConfigFixture deduplicated_owner;
    REQUIRE(deduplicated_owner.config != nullptr);
    RouteConfig& deduplicated = *deduplicated_owner.config;
    REQUIRE_EQ(deduplicated.add_target_transform(transform({"/api/", 5}, {"/v1/?fixed=1", 12})),
               1u);
    const u32 bytes = deduplicated.target_transform_bytes_used;
    REQUIRE_EQ(deduplicated.add_target_transform(transform({"/api/", 5}, {"/v1/?fixed=1", 12})),
               1u);
    CHECK_EQ(deduplicated.target_transform_count, 1u);
    CHECK_EQ(deduplicated.target_transform_bytes_used, bytes);

    char empty_query_replace[] = "/v1/?";
    test::RouteConfigFixture empty_query_owner;
    REQUIRE(empty_query_owner.config != nullptr);
    RouteConfig& empty_query = *empty_query_owner.config;
    REQUIRE_EQ(empty_query.add_target_transform(transform({"/api/", 5}, {empty_query_replace, 5})),
               1u);
    empty_query_replace[4] = 'x';
    REQUIRE_EQ(empty_query.add_target_transform(transform({"/api/", 5}, {"/v1/?", 5})), 1u);
    CHECK_EQ(empty_query.target_transform_count, 1u);
    CHECK_EQ(empty_query.target_transform_bytes_used, 10u);
    CHECK(empty_query.target_transforms[0].replace_prefix.eq({"/v1/?", 5}));
}

TEST(target_transform, replacement_prefix_static_query_grammar_is_bounded_and_fail_closed) {
    const char minimum[] = "/?a";
    const char allowlist[] = "/v1/?AZaz09._~-=&";
    char maximum[128];
    maximum[0] = '/';
    maximum[1] = '?';
    for (::safecpp::range_int<2, __int128_t{sizeof(maximum)} + 1> i; i < sizeof(maximum); ++i)
        maximum[i.index()] = 'a';
    char overlong[129];
    overlong[0] = '/';
    overlong[1] = '?';
    for (::safecpp::range_int<2, __int128_t{sizeof(overlong)} + 1> i; i < sizeof(overlong); ++i)
        overlong[i.index()] = 'a';
    char terminal_maximum[128];
    terminal_maximum[0] = '/';
    for (::safecpp::range_int<1, UINT32_MAX + 1LL> i; i < sizeof(terminal_maximum) - 2; ++i)
        terminal_maximum[i.index()] = 'a';
    terminal_maximum[126] = '/';
    terminal_maximum[127] = '?';
    char terminal_overlong[129];
    terminal_overlong[0] = '/';
    for (::safecpp::range_int<1, UINT32_MAX + 1LL> i; i < sizeof(terminal_overlong) - 2; ++i)
        terminal_overlong[i.index()] = 'a';
    terminal_overlong[127] = '/';
    terminal_overlong[128] = '?';

    CHECK(forward_target_transform_replacement_prefix({"/?", 2}));
    CHECK(forward_target_transform_replacement_prefix({"/v1/?", 5}));
    CHECK(forward_target_transform_replacement_prefix({minimum, sizeof(minimum) - 1}));
    CHECK(forward_target_transform_replacement_prefix({"/?=", 3}));
    CHECK(forward_target_transform_replacement_prefix({"/?&", 3}));
    CHECK(forward_target_transform_replacement_prefix({"/?=&", 4}));
    CHECK(forward_target_transform_replacement_prefix({"/?&=", 4}));
    CHECK(forward_target_transform_replacement_prefix({"/?a=", 4}));
    CHECK(forward_target_transform_replacement_prefix({"/?a&", 4}));
    CHECK(forward_target_transform_replacement_prefix({allowlist, sizeof(allowlist) - 1}));
    CHECK(forward_target_transform_replacement_prefix({maximum, sizeof(maximum)}));
    CHECK_FALSE(forward_target_transform_replacement_prefix({overlong, sizeof(overlong)}));
    CHECK(
        forward_target_transform_replacement_prefix({terminal_maximum, sizeof(terminal_maximum)}));
    CHECK_FALSE(forward_target_transform_replacement_prefix(
        {terminal_overlong, sizeof(terminal_overlong)}));
    CHECK_FALSE(forward_target_transform_clean_prefix({"/?", 2}));
    CHECK_FALSE(forward_target_transform_spec_valid(transform({"/?", 2}, {"/", 1})));
    CHECK_FALSE(forward_target_transform_replacement_prefix({"/?a?b", 5}));
    CHECK_FALSE(forward_target_transform_replacement_prefix({nullptr, 0}));
    CHECK_FALSE(forward_target_transform_replacement_prefix({"", 0}));

    // Each case mutates only the one-byte accepted static query in `/?a`, making every
    // forbidden category independently necessary to the allowlist check.
    const char fragment[] = {'/', '?', '#'};
    const char percent[] = {'/', '?', '%'};
    const char dollar[] = {'/', '?', '$'};
    const char single_quote[] = {'/', '?', '\''};
    const char double_quote[] = {'/', '?', '"'};
    const char backslash[] = {'/', '?', '\\'};
    const char space[] = {'/', '?', ' '};
    const char tab[] = {'/', '?', '\t'};
    const char control[] = {'/', '?', '\0'};
    const char del[] = {'/', '?', static_cast<char>(0x7f)};
    const char non_ascii[] = {'/', '?', static_cast<char>(0x80)};
    const Str forbidden[] = {{fragment, 3},
                             {percent, 3},
                             {dollar, 3},
                             {single_quote, 3},
                             {double_quote, 3},
                             {backslash, 3},
                             {space, 3},
                             {tab, 3},
                             {control, 3},
                             {del, 3},
                             {non_ascii, 3}};
    for (Str value : forbidden) CHECK_FALSE(forward_target_transform_replacement_prefix(value));
}

TEST(target_transform, clean_path_compatibility_and_query_prefix_punctuation_are_explicit) {
    const char dollar[] = {'/', '$', '/'};
    const char quotes_and_backslash[] = {'/', '\'', '"', '\\', '/'};
    const char high_byte[] = {'/', static_cast<char>(0x80), '/'};
    const Str historical[] = {
        {dollar, sizeof(dollar)},
        {quotes_and_backslash, sizeof(quotes_and_backslash)},
        {high_byte, sizeof(high_byte)},
    };
    for (Str value : historical) {
        CHECK(forward_target_transform_clean_prefix(value));
        CHECK(forward_target_transform_replacement_prefix(value));
    }

    const char query_bearing[] = {
        '/', '$', '\'', '"', '\\', static_cast<char>(0x80), '/', '?', 'q'};
    CHECK(forward_target_transform_clean_prefix({query_bearing, 7}));
    CHECK(forward_target_transform_replacement_prefix({query_bearing, sizeof(query_bearing)}));
    CHECK_FALSE(forward_target_transform_clean_prefix({query_bearing, sizeof(query_bearing)}));
    CHECK_FALSE(forward_target_transform_spec_valid(
        transform({query_bearing, sizeof(query_bearing)}, {"/", 1})));
}

TEST(target_transform, zero_entries_preserve_empty_config) {
    rir::Module mod{};
    RouteConfig cfg{};
    REQUIRE(populate_route_config(cfg, mod));
    CHECK_EQ(cfg.target_transform_count, 0u);
    CHECK_EQ(cfg.target_transform_bytes_used, 0u);
    CHECK_FALSE(cfg.target_transform_id_is_valid(0));
    CHECK_FALSE(cfg.target_transform_id_is_valid(1));
}

TEST(target_transform, rejects_invalid_literals_fail_closed) {
    char no_leading[] = "api/";
    char no_trailing[] = "/api";
    char repeated[] = "/a//";
    char dot[] = "/./";
    char dotdot[] = "/a/../";
    char query[] = "/a?/";
    char fragment[] = "/a#/";
    char percent[] = "/a%/";
    char space[] = "/a b/";
    char control[] = {'/', 'a', '\n', '/'};
    const ForwardTargetTransformSpec invalid[] = {
        transform({no_leading, 4}, {"/ok/", 4}),
        transform({no_trailing, 4}, {"/ok/", 4}),
        transform({repeated, 4}, {"/ok/", 4}),
        transform({dot, 3}, {"/ok/", 4}),
        transform({dotdot, 6}, {"/ok/", 4}),
        transform({query, 4}, {"/ok/", 4}),
        transform({fragment, 4}, {"/ok/", 4}),
        transform({percent, 4}, {"/ok/", 4}),
        transform({space, 5}, {"/ok/", 4}),
        transform({control, 4}, {"/ok/", 4}),
        transform({nullptr, 0}, {"/ok/", 4}),
    };

    RouteConfig cfg{};
    for (const auto& spec : invalid) CHECK_EQ(cfg.add_target_transform(spec), 0u);
    CHECK_EQ(cfg.target_transform_count, 0u);
    CHECK_EQ(cfg.target_transform_bytes_used, 0u);
}

TEST(target_transform, count_and_aggregate_caps_are_bounded) {
    char strips[kMaxForwardTargetTransforms][8];
    char replaces[kMaxForwardTargetTransforms][8];
    RouteConfig count_cfg{};
    for (::safecpp::range_int<0, __int128_t{kMaxForwardTargetTransforms} + 1> i;
         i < kMaxForwardTargetTransforms;
         ++i) {
        make_short_transform(strips[i.index()], replaces[i.index()], i.to<unsigned>());
        REQUIRE_EQ(count_cfg.add_target_transform(
                       transform({strips[i.index()], 4}, {replaces[i.index()], 4})),
                   (range_int{i.to<unsigned>()} + range_constant<1>()).value());
    }
    CHECK_EQ(count_cfg.target_transform_count, kMaxForwardTargetTransforms);
    char extra_strip[] = "/extra/";
    char extra_replace[] = "/extra/";
    CHECK_EQ(count_cfg.add_target_transform(transform({extra_strip, 7}, {extra_replace, 7})), 0u);

    char full_strips[9][129];
    char full_replaces[9][129];
    ForwardTargetTransformSpec exact[kMaxForwardTargetTransforms];
    for (const auto i : ::safecpp::checked_index_range<9>::constant<9>()) {
        make_full_transform(full_strips[i.index()], full_replaces[i.index()], i.to<unsigned>());
        exact[i.index()] =
            transform({full_strips[i.index()], 128}, {full_replaces[i.index()], 128});
    }
    CHECK(forward_target_transform_table_valid(exact, 8));
    CHECK_FALSE(forward_target_transform_table_valid(exact, 9));

    RouteConfig aggregate_cfg{};
    for (const auto i : checked_index_range<8>::constant<8>())
        REQUIRE_EQ(aggregate_cfg.add_target_transform(i.at(exact)),
                   (i + range_constant<1>()).value());
    CHECK_EQ(aggregate_cfg.target_transform_bytes_used, kForwardTargetTransformBytes);
    CHECK_EQ(aggregate_cfg.add_target_transform(exact[8]), 0u);
}

TEST(target_transform, query_bearing_table_and_aggregate_caps_are_bounded) {
    char strips[9][129];
    char replaces[9][129];
    ForwardTargetTransformSpec specs[9];
    for (const auto i : ::safecpp::checked_index_range<9>::constant<9>()) {
        make_full_query_transform(strips[i.index()], replaces[i.index()], i.to<unsigned>());
        specs[i.index()] = transform({strips[i.index()], 128}, {replaces[i.index()], 128});
    }
    CHECK(forward_target_transform_table_valid(specs, 8));
    CHECK_FALSE(forward_target_transform_table_valid(specs, 9));

    RouteConfig cfg{};
    for (const auto i : checked_index_range<8>::constant<8>())
        REQUIRE_EQ(cfg.add_target_transform(i.at(specs)), (i + range_constant<1>()).value());
    CHECK_EQ(cfg.target_transform_count, 8u);
    CHECK_EQ(cfg.target_transform_bytes_used, kForwardTargetTransformBytes);
    CHECK_EQ(cfg.add_target_transform(specs[8]), 0u);
}

TEST(target_transform, adjacent_aggregate_overflow_is_rejected_atomically) {
    char strips[9][129];
    char replaces[9][129];
    ForwardTargetTransformSpec specs[9];
    for (const auto i : ::safecpp::checked_index_range<8>::constant<8>()) {
        make_full_transform(strips[i.index()], replaces[i.index()], i.to<unsigned>());
        specs[i.index()] = transform({strips[i.index()], 128}, {replaces[i.index()], 128});
    }
    // Reduce one valid prefix by one byte, then append the valid one-byte
    // prefixes. The complete table is exactly 2049 bytes, adjacent to the
    // accepted 2048-byte boundary.
    strips[0][126] = '/';
    REQUIRE(specs[0].strip_prefix.try_set_len(127));
    strips[8][0] = '/';
    replaces[8][0] = '/';
    specs[8] = transform({strips[8], 1}, {replaces[8], 1});
    for (const auto& spec : specs) CHECK(forward_target_transform_spec_valid(spec));
    CHECK_FALSE(forward_target_transform_table_valid(specs, 9));

    rir::Module mod{};
    mod.target_transform_count = 9;
    for (const auto i : ::safecpp::checked_index_range<9>::constant<9>())
        mod.target_transforms[i.index()] = specs[i.index()];
    RouteConfig cfg{};
    CHECK_FALSE(populate_route_config(cfg, mod));
    CHECK_EQ(cfg.target_transform_count, 0u);
    CHECK_EQ(cfg.target_transform_bytes_used, 0u);
}

TEST(target_transform, populate_validation_is_atomic) {
    char good_strip[] = "/good/";
    char good_replace[] = "/new/";
    char bad_strip[] = "/bad";
    char bad_replace[] = "/new/";
    rir::Module mod{};
    mod.target_transform_count = 2;
    mod.target_transforms[0] = transform({good_strip, 6}, {good_replace, 5});
    mod.target_transforms[1] = transform({bad_strip, 4}, {bad_replace, 5});

    RouteConfig cfg{};
    CHECK_FALSE(populate_route_config(cfg, mod));
    CHECK_EQ(cfg.target_transform_count, 0u);
    CHECK_EQ(cfg.target_transform_bytes_used, 0u);
}

TEST(target_transform, query_forgeries_fail_closed_at_table_and_config_boundaries) {
    char query_strip[] = "/api/?fixed=1";
    char invalid_query[] = "/v1/?bad#";
    const auto strip_forgery = transform({query_strip, 13}, {"/", 1});
    const auto replacement_forgery = transform({"/api/", 5}, {invalid_query, 9});
    CHECK_FALSE(forward_target_transform_spec_valid(strip_forgery));
    CHECK_FALSE(forward_target_transform_spec_valid(replacement_forgery));
    CHECK_FALSE(forward_target_transform_table_valid(&strip_forgery, 1));
    CHECK_FALSE(forward_target_transform_table_valid(&replacement_forgery, 1));

    RouteConfig direct{};
    CHECK_EQ(direct.add_target_transform(strip_forgery), 0u);
    CHECK_EQ(direct.add_target_transform(replacement_forgery), 0u);
    CHECK_EQ(direct.target_transform_count, 0u);
    CHECK_EQ(direct.target_transform_bytes_used, 0u);

    for (const auto& forgery : {strip_forgery, replacement_forgery}) {
        rir::Module mod{};
        mod.target_transform_count = 1;
        mod.target_transforms[0] = forgery;
        RouteConfig populated{};
        CHECK_FALSE(populate_route_config(populated, mod));
        CHECK_EQ(populated.target_transform_count, 0u);
        CHECK_EQ(populated.target_transform_bytes_used, 0u);
    }
}

TEST(target_transform, later_cache_failure_does_not_publish_metadata) {
    char strip[] = "/api/";
    char replace[] = "/v1/";
    rir::Module mod{};
    mod.target_transform_count = 1;
    mod.target_transforms[0] = transform({strip, 5}, {replace, 4});
    mod.cache_instance_count = 1;
    mod.cache_instances[0].name = {nullptr, 1};

    RouteConfig cfg{};
    CHECK_FALSE(populate_route_config(cfg, mod));
    CHECK_EQ(cfg.target_transform_count, 0u);
    CHECK_EQ(cfg.target_transform_bytes_used, 0u);
}

TEST(target_transform, populate_rejects_duplicate_module_ids_atomically) {
    char strip[] = "/api/";
    char replace[] = "/v1/";
    rir::Module mod{};
    mod.target_transform_count = 2;
    mod.target_transforms[0] = transform({strip, 5}, {replace, 4});
    mod.target_transforms[1] = transform({strip, 5}, {replace, 4});
    RouteConfig cfg{};
    CHECK_FALSE(populate_route_config(cfg, mod));
    CHECK_EQ(cfg.target_transform_count, 0u);
    CHECK_EQ(cfg.target_transform_bytes_used, 0u);
}

int main(int argc, char** argv) {
    return rut::test::run_all(argc, argv);
}

TEST(forward_target, validates_origin_form_without_changing_uri_spelling) {
    const char* valid[] = {"/", "/users/7", "/x%2Fy?q=1&q=2", "/%75sers", "/a/../b"};
    for (const char* value : valid)
        CHECK(forward_target_valid({value, static_cast<u32>(strlen(value))}));
    const char* invalid[] = {"",
                             "relative",
                             "https://example.com/x",
                             "//x#fragment",
                             "/x y",
                             "/x\r\nInjected: yes",
                             "/%",
                             "/%2",
                             "/%xy"};
    for (const char* value : invalid)
        CHECK_FALSE(forward_target_valid({value, static_cast<u32>(strlen(value))}));
    const char embedded_nul[] = {'/', 'x', 0, 'y'};
    CHECK_FALSE(forward_target_valid({embedded_nul, sizeof(embedded_nul)}));
    CHECK_FALSE(forward_target_valid({nullptr, 1}));
}

TEST(forward_target, normalized_path_and_query_vectors_are_idempotent_and_inplace_safe) {
    struct Vector {
        const char* input;
        const char* output;
    };
    const Vector kVectors[] = {
        {"/api//users", "/api/users"},
        {"/api/%75sers", "/api/users"},
        {"/api/../admin", "/admin"},
        {"/a/./b/../c/", "/a/c/"},
        {"/a/%2e%2e/b", "/b"},
        {"/../../admin", "/admin"},
        {"/a/.", "/a/"},
        {"/a/..", "/"},
        {"//", "/"},
        {"/%2f/%7e/%25", "/%2F/~/%25"},
        {"/a//b?x=%2f&x=1", "/a/b?x=%2f&x=1"},
    };
    for (const auto& vector : kVectors) {
        char output[256];
        i64 length = 0;
        const Str kInput{vector.input, static_cast<u32>(strlen(vector.input))};
        const Str kExpected{vector.output, static_cast<u32>(strlen(vector.output))};
        REQUIRE(normalize_forward_target(kInput, output, sizeof(output), &length));
        CHECK((Str{output, length}.eq(kExpected)));
        i64 again = 0;
        REQUIRE(normalize_forward_target({output, length}, output, sizeof(output), &again));
        CHECK((Str{output, again}.eq(kExpected)));
        memcpy(output, kInput.ptr, kInput.len.value());
        REQUIRE(normalize_forward_target(
            {output, kInput.len.value()}, output, sizeof(output), &length));
        CHECK((Str{output, length}.eq(kExpected)));
    }
}

TEST(forward_target, every_percent_byte_has_exact_normalized_spelling_and_alias_behavior) {
    static constexpr char kLower[] = "0123456789abcdef";
    static constexpr char kUpper[] = "0123456789ABCDEF";
    static constexpr char kUnreserved[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~";
    range_int<0, 256> byte;
    do {
        const auto high = byte.divided_by<16>();
        const auto low = bounded_remainder<16>(byte.to_u64());
        const char input[]{'/', '%', high.at(kLower), low.at(kLower)};
        char expected[]{'/', '%', high.at(kUpper), low.at(kUpper)};
        range_int<1, 5> expected_length = range_constant<4>();
        for (char unreserved : kUnreserved) {
            if (unreserved != '\0' && byte == byte_value(unreserved)) {
                expected[1] = unreserved;
                expected_length = range_constant<2>();
                break;
            }
        }
        if (byte == byte_value('.')) expected_length = range_constant<1>();
        char output[sizeof(input)]{};
        i64 length = 0;
        REQUIRE(normalize_forward_target({input, sizeof(input)}, output, sizeof(output), &length));
        CHECK((Str{output, length}.eq(Str{expected, expected_length})));
        char in_place[sizeof(input)];
        __builtin_memcpy(in_place, input, sizeof(input));
        REQUIRE(normalize_forward_target(
            {in_place, sizeof(in_place)}, in_place, sizeof(in_place), &length));
        CHECK((Str{in_place, length}.eq(Str{expected, expected_length})));
    } while (byte.try_set((byte + range_constant<1>()).value()));
}

TEST(forward_target, full_capacity_compaction_preserves_opaque_query_inplace) {
    constexpr char kPrefix[] = "/a/%2e%2e/b?keep=%2f&encoded=%41&pad=";
    char input[kMaxForwardTargetBytes];
    __builtin_memset(input, 'q', sizeof(input));
    __builtin_memcpy(input, kPrefix, sizeof(kPrefix) - 1);
    range_int<1, kMaxForwardTargetBytes + 1> query_begin;
    REQUIRE(query_begin.try_set(__builtin_strchr(kPrefix, '?') - kPrefix));
    const auto query_length = range_constant<kMaxForwardTargetBytes>() - query_begin;
    const auto expected_length = range_constant<2>() + query_length;
    char output[kMaxForwardTargetBytes];
    i64 length = 0;
    REQUIRE(normalize_forward_target({input, sizeof(input)}, output, sizeof(output), &length));
    CHECK_EQ(length, expected_length.value());
    CHECK((Str{output, 2}.eq(Str{"/b", 2})));
    CHECK((Str{output + 2, query_length}.eq(Str{input + query_begin.index(), query_length})));
    REQUIRE(normalize_forward_target({input, sizeof(input)}, input, sizeof(input), &length));
    CHECK_EQ(length, expected_length.value());
    CHECK((Str{input, length}.eq(Str{output, length})));
}

TEST(forward_target, normalization_rejects_invalid_input_and_insufficient_capacity_atomically) {
    char output[16] = "unchanged";
    i64 length = 99;
    CHECK_FALSE(normalize_forward_target({"/bad%", 5}, output, sizeof(output), &length));
    CHECK_EQ(length, 0u);
    CHECK_STREQ(output, "unchanged");
    CHECK_FALSE(normalize_forward_target({"/long/path", 10}, output, 2, &length));
    CHECK_STREQ(output, "unchanged");
}

TEST(target_transform,
     explicit_general_profiles_keep_modes_distinct_and_validate_canonical_prefixes) {
    const ForwardTargetTransformSpec kRaw{
        {"/catalog", 8}, {"/", 1}, ForwardTargetTransformMode::RawPrefix};
    CHECK(forward_target_transform_spec_valid(kRaw));
    auto normalized = kRaw;
    normalized.mode = ForwardTargetTransformMode::NormalizedPrefix;
    CHECK(forward_target_transform_spec_valid(normalized));
    RouteConfig config{};
    CHECK_EQ(config.add_target_transform(kRaw), 1u);
    CHECK_EQ(config.add_target_transform(normalized), 2u);
    CHECK_EQ(config.add_target_transform(kRaw), 1u);
    CHECK(config.target_transforms[0].mode == ForwardTargetTransformMode::RawPrefix);
    CHECK(config.target_transforms[1].mode == ForwardTargetTransformMode::NormalizedPrefix);
    normalized.strip_prefix = {"/a/../b", 7};
    CHECK_FALSE(forward_target_transform_spec_valid(normalized));
    normalized.mode = static_cast<ForwardTargetTransformMode>(255);
    CHECK_FALSE(forward_target_transform_spec_valid(normalized));
}

TEST(target_transform, wide_capacity_preserves_i64_and_negative_rejects) {
    const i64 capacities[] = {4294967296L, INT64_MAX};
    for (i64 capacity : capacities) {
        char output[16]{};
        i64 length = 99;
        REQUIRE(normalize_forward_target(lit_str("/a/../b"), output, capacity, &length));
        CHECK((Str{output, length}.eq(lit_str("/b"))));
    }
    char output[] = {'z', 'z', 'z', 'z'};
    i64 length = 99;
    CHECK_FALSE(normalize_forward_target(lit_str("/"), output, -1, &length));
    CHECK_EQ(length, 0);
    for (char byte : output) CHECK_EQ(byte, 'z');
}

TEST(route_descriptors, full_tables_and_invalid_counts_preserve_existing_entries) {
    RouteConfig config{};
    using NativeRequestLength = u32;  // RUT_32BIT: ABI jit::HandlerFn request-length parameter.
    const auto handler =
        +[](void*, jit::HandlerCtx*, const u8*, NativeRequestLength, void*) -> u64 { return 0; };
    char name[] = "a";
    range_int<0, RouteConfig::kMaxTimers> timer;
    while (true) {
        name[0] = (timer + range_constant<'a'>()).to<char>();
        REQUIRE(config.add_timer(name, 1, 1, handler));
        if (!timer.try_set((timer + range_constant<1>()).value())) break;
    }
    const i64 generation = config.timer_generation;
    CHECK_FALSE(config.add_timer("extra", 5, 1, handler));
    CHECK_EQ(config.timer_count, RouteConfig::kMaxTimers);
    CHECK_EQ(config.timer_generation, generation);
    CHECK_EQ(config.timers[0].name[0], 'a');
    CHECK_EQ(config.timers[RouteConfig::kMaxTimers - 1].name[0], 'p');
    config.timer_count = UINT32_MAX;
    CHECK_FALSE(config.add_timer("extra", 5, 1, handler));
    CHECK_EQ(config.timer_count, UINT32_MAX);
    CHECK_EQ(config.timer_generation, generation);

    range_int<0, RouteConfig::kMaxCacheInstances> cache;
    while (true) {
        name[0] = (cache + range_constant<'a'>()).to<char>();
        REQUIRE(config.add_cache_instance(name, 1, 1));
        if (!cache.try_set((cache + range_constant<1>()).value())) break;
    }
    CHECK_FALSE(config.add_cache_instance("extra", 5, 2));
    CHECK_EQ(config.cache_instance_count, RouteConfig::kMaxCacheInstances);
    config.cache_instance_count = UINT32_MAX;
    CHECK_FALSE(config.add_cache_instance("extra", 5, 2));
    CHECK_EQ(config.cache_instance_count, UINT32_MAX);
    CHECK_EQ(config.cache_instances[0].name[0], 'a');
    CHECK_EQ(config.cache_instances[RouteConfig::kMaxCacheInstances - 1].capacity, 1u);
}

TEST(route_descriptors, backend_append_retains_other_weights_and_rejects_invalid_count) {
    UpstreamTarget target{};
    range_int<0, UpstreamTarget::kMaxBackends> slot;
    while (true) {
        REQUIRE(target.add_addr(0x7f000001, 80));
        CHECK_EQ(slot.at(target.weights), 1u);
        slot.at(target.weights) = 7;
        if (!slot.try_set((slot + range_constant<1>()).value())) break;
    }
    CHECK_FALSE(target.add_addr(0, 81));
    CHECK_EQ(target.addr_count, UpstreamTarget::kMaxBackends);
    target.addr_count = UINT32_MAX;
    CHECK_FALSE(target.add_addr(0, 81));
    CHECK_EQ(target.addr_count, UINT32_MAX);
    for (const auto& address : target.addrs) {
        CHECK_EQ(address.sin_addr.s_addr, htonl(0x7f000001));
        CHECK_EQ(address.sin_port, htons(80));
    }
    for (u16 weight : target.weights) CHECK_EQ(weight, 7u);
}

TEST(route_byte_pools, body_terminal_slot_empty_endpoint_and_forward_overlap) {
    RouteConfig config{};
    config.body_pool[0] = 'a';
    config.body_pool[1] = 'b';
    config.body_pool[2] = 'c';
    config.body_pool[3] = 'd';
    config.body_pool_used = 1;
    REQUIRE_EQ(config.add_response_body(config.body_pool, 3), 1u);
    CHECK_EQ(config.body_pool_used, 4u);
    CHECK((Str{config.body_pool, 4}.eq(lit_str("aaaa"))));
    config.body_pool_used = RouteConfig::kResponseBodyPoolBytes;
    config.response_body_count = RouteConfig::kMaxResponseBodies - 1;
    REQUIRE_EQ(config.add_response_body(nullptr, 0), RouteConfig::kMaxResponseBodies);
    CHECK_EQ(config.response_bodies[RouteConfig::kMaxResponseBodies - 1].data,
             config.body_pool + RouteConfig::kResponseBodyPoolBytes);
    CHECK_EQ(config.add_response_body(nullptr, 0), 0u);
    CHECK_EQ(config.add_response_body_view(nullptr, 0), 0u);
    CHECK_EQ(config.body_pool_used, RouteConfig::kResponseBodyPoolBytes);
    config.response_body_count = UINT32_MAX;
    CHECK_EQ(config.add_response_body(nullptr, 0), 0u);
    CHECK_EQ(config.add_response_body_view(nullptr, 0), 0u);
    CHECK_EQ(config.response_body_count, UINT32_MAX);
}

TEST(route_byte_pools, transform_endpoints_preflight_both_strings) {
    RouteConfig config{};
    config.target_transform_bytes_used = kForwardTargetTransformBytes - 1;
    config.target_transform_bytes[kForwardTargetTransformBytes - 1] = 'z';
    const auto spec = transform(lit_str("/"), lit_str("/"));
    CHECK_EQ(config.add_target_transform(spec), 0u);
    CHECK_EQ(config.target_transform_count, 0u);
    CHECK_EQ(config.target_transform_bytes_used, kForwardTargetTransformBytes - 1);
    CHECK_EQ(config.target_transform_bytes[kForwardTargetTransformBytes - 1], 'z');
    config.target_transform_bytes_used = kForwardTargetTransformBytes - 2;
    REQUIRE_EQ(config.add_target_transform(spec), 1u);
    CHECK_EQ(config.target_transform_bytes_used, kForwardTargetTransformBytes);
    CHECK_EQ(config.add_target_transform(spec), 1u);
    CHECK_EQ(config.target_transform_count, 1u);
    CHECK_EQ(config.add_target_transform(transform(lit_str("/a/"), lit_str("/b/"))), 0u);
    CHECK_EQ(config.target_transform_count, 1u);
}

TEST(policy_byte_plans, every_family_preflights_last_field_and_keeps_full_pool_duplicates) {
    RouteConfig config{};
    StrictLocalResponsePolicySpec local{};
    local.version = StrictLocalResponseVersion::Http11;
    local.status_code = 400;
    local.date = StrictLocalResponseDate::Current;
    local.connection = StrictLocalResponseConnection::Request;
    local.head_mode = StrictLocalResponseHeadMode::Reject;
    local.reason = lit_str("R");
    local.content_type = lit_str("text/plain");
    local.server = lit_str("S");
    local.body = lit_str("b");
    config.strict_local_response_bytes_used = RouteConfig::kStrictLocalResponseBytesPoolBytes - 12;
    config.strict_local_response_bytes[RouteConfig::kStrictLocalResponseBytesPoolBytes - 12] = 'z';
    CHECK_EQ(config.add_strict_local_response_policy(local), 0u);
    CHECK_EQ(config.strict_local_response_policy_count, 0u);
    CHECK_EQ(
        config.strict_local_response_bytes[RouteConfig::kStrictLocalResponseBytesPoolBytes - 12],
        'z');
    config.strict_local_response_bytes_used = RouteConfig::kStrictLocalResponseBytesPoolBytes - 13;
    REQUIRE_EQ(config.add_strict_local_response_policy(local), 1u);
    CHECK_EQ(config.strict_local_response_bytes_used,
             RouteConfig::kStrictLocalResponseBytesPoolBytes);
    CHECK_EQ(config.add_strict_local_response_policy(local), 1u);

    ForwardFailurePolicySpec failure{};
    failure.version = ForwardFailurePolicyVersion::Http11;
    failure.status_code = 502;
    failure.date = ForwardFailurePolicyDate::Current;
    failure.connection = ForwardFailurePolicyConnection::Request;
    failure.reason = local.reason;
    failure.content_type = local.content_type;
    failure.server = local.server;
    failure.body = local.body;
    config.failure_policy_bytes_used = RouteConfig::kFailurePolicyBytesPoolBytes - 12;
    config.failure_policy_bytes[RouteConfig::kFailurePolicyBytesPoolBytes - 12] = 'z';
    CHECK_EQ(config.add_failure_policy(failure), 0u);
    CHECK_EQ(config.failure_policy_count, 0u);
    CHECK_EQ(config.failure_policy_bytes[RouteConfig::kFailurePolicyBytesPoolBytes - 12], 'z');
    config.failure_policy_bytes_used = RouteConfig::kFailurePolicyBytesPoolBytes - 13;
    REQUIRE_EQ(config.add_failure_policy(failure), 1u);
    CHECK_EQ(config.failure_policy_bytes_used, RouteConfig::kFailurePolicyBytesPoolBytes);
    CHECK_EQ(config.add_failure_policy(failure), 1u);

    RedirectPolicySpec redirect{};
    redirect.scheme = RedirectPolicyScheme::Http;
    redirect.authority = RedirectPolicyAuthority::RequestHost;
    redirect.port = RedirectPolicyPort::ActualListener;
    redirect.path = RedirectPolicyPath::Static;
    redirect.query = RedirectPolicyQuery::PreserveRaw;
    redirect.date = RedirectPolicyDate::Current;
    redirect.connection = RedirectPolicyConnection::Close;
    redirect.header_order = RedirectPolicyHeaderOrder::LocationThenConnection;
    redirect.status_code = 302;
    redirect.reason = local.reason;
    redirect.server = local.server;
    redirect.content_type = local.content_type;
    redirect.target_path = lit_str("/");
    redirect.body = local.body;
    config.redirect_policy_bytes_used = RouteConfig::kRedirectPolicyBytesPoolBytes - 13;
    config.redirect_policy_bytes[RouteConfig::kRedirectPolicyBytesPoolBytes - 13] = 'z';
    CHECK_EQ(config.add_redirect_policy(redirect), 0u);
    CHECK_EQ(config.redirect_policy_count, 0u);
    CHECK_EQ(config.redirect_policy_bytes[RouteConfig::kRedirectPolicyBytesPoolBytes - 13], 'z');
    config.redirect_policy_bytes_used = RouteConfig::kRedirectPolicyBytesPoolBytes - 14;
    REQUIRE_EQ(config.add_redirect_policy(redirect), 1u);
    CHECK_EQ(config.redirect_policy_bytes_used, RouteConfig::kRedirectPolicyBytesPoolBytes);
    CHECK_EQ(config.add_redirect_policy(redirect), 1u);
}

TEST(response_policy_counts, active_fields_preflight_and_unused_slots_stay_unchanged) {
    RouteConfig config{};
    ForwardResponsePolicySpec policy{};
    policy.version = ResponsePolicyVersion::Http11;
    policy.framing = ResponsePolicyFraming::ContentLength;
    policy.connection = ResponsePolicyConnection::Request;
    policy.date = ResponsePolicyDate::Current;
    policy.server = lit_str("S");
    const char names[] = "abcdefgh";
    range_int<0, kMaxResponsePolicyHideHeaders> index;
    while (true) {
        index.at(policy.hide_headers) = {names + index.index(), 1};
        if (!index.try_set((index + range_constant<1>()).value())) break;
    }
    const u8 counts[] = {0, 2, 8};
    for (u8 hidden : counts) {
        policy.hide_header_count = hidden;
        const auto bytes = range_int{hidden} + range_constant<1>();
        config.response_policy_count = 0;
        config.response_policies[0].hide_headers[7] = lit_str("untouched");
        config.response_policy_bytes_used = ::rut::test::checked_test_difference<unsigned int>(
            RouteConfig::kResponsePolicyBytesPoolBytes, hidden);
        __builtin_memset(
            config.response_policy_bytes + RouteConfig::kResponsePolicyBytesPoolBytes - 9, 'z', 9);
        CHECK_EQ(config.add_response_policy(policy), 0u);
        CHECK_EQ(config.response_policy_count, 0u);
        CHECK((Str{config.response_policy_bytes + RouteConfig::kResponsePolicyBytesPoolBytes - 9, 9}
                   .eq(lit_str("zzzzzzzzz"))));
        config.response_policy_bytes_used =
            (range_constant<RouteConfig::kResponsePolicyBytesPoolBytes>() - bytes)
                .to<decltype(config.response_policy_bytes_used)>();
        REQUIRE_EQ(config.add_response_policy(policy), 1u);
        CHECK_EQ(config.response_policy_bytes_used, RouteConfig::kResponsePolicyBytesPoolBytes);
        CHECK_EQ(config.add_response_policy(policy), 1u);
        if (hidden != 8)
            CHECK(config.response_policies[0].hide_headers[7].eq(lit_str("untouched")));
        config.response_policy_count = UINT32_MAX;
        CHECK_EQ(config.add_response_policy(policy), 0u);
        CHECK_EQ(config.response_policy_count, UINT32_MAX);
    }
}

TEST(response_policy_counts, bundle_terminal_slot_deduplicates_and_refuses_corrupt_count) {
    RouteConfig config{};
    range_int<0, RouteConfig::kMaxForwardPolicyBundles> slot;
    while (true) {
        const auto next = slot + range_constant<1>();
        REQUIRE_EQ(
            config.add_policy_bundle(0, 0, 0, next.to<u8>(), ForwardResponseBufferingMode::None),
            next.to<u16>());
        if (!slot.try_set(next.value())) break;
    }
    CHECK_EQ(config.policy_bundle_count, RouteConfig::kMaxForwardPolicyBundles);
    CHECK_EQ(config.add_policy_bundle(0, 0, 0, 1, ForwardResponseBufferingMode::None), 1u);
    CHECK_EQ(config.add_policy_bundle(0, 0, 0, 17, ForwardResponseBufferingMode::None), 0u);
    config.policy_bundle_count = UINT32_MAX;
    CHECK_EQ(config.add_policy_bundle(0, 0, 0, 1, ForwardResponseBufferingMode::None), 0u);
    CHECK_EQ(config.policy_bundle_count, UINT32_MAX);
}

TEST(selector_table_counts, redirect_install_is_atomic_and_fills_terminal_pool) {
    RouteConfig config{};
    RedirectPolicySpec rows[kMaxRedirectPolicies]{};
    char paths[kMaxRedirectPolicies][2]{};
    char body[1024];
    for (char& c : body) c = 'x';
    range_int<0, kMaxRedirectPolicies> index;
    while (true) {
        auto& row = index.at(rows);
        row.scheme = RedirectPolicyScheme::Http;
        row.authority = RedirectPolicyAuthority::RequestHost;
        row.port = RedirectPolicyPort::ActualListener;
        row.path = RedirectPolicyPath::Static;
        row.query = RedirectPolicyQuery::PreserveRaw;
        row.date = RedirectPolicyDate::Current;
        row.connection = RedirectPolicyConnection::Close;
        row.header_order = RedirectPolicyHeaderOrder::LocationThenConnection;
        row.status_code = 302;
        row.reason = lit_str("R");
        row.server = lit_str("S");
        row.content_type = lit_str("text/plain");
        auto& path = index.at(paths);
        path[0] = '/';
        path[1] = (index + range_constant<'a'>()).to<char>();
        row.target_path = {path, 2};
        row.body = {body, sizeof(body)};
        if (!index.try_set((index + range_constant<1>()).value())) break;
    }
    char expected[RouteConfig::kRedirectPolicyBytesPoolBytes];
    __builtin_memset(expected, 'z', sizeof(expected));
    __builtin_memcpy(config.redirect_policy_bytes, expected, sizeof(expected));
    CHECK_FALSE(config.add_redirect_policy_table(rows, kMaxRedirectPolicies));
    CHECK_EQ(config.redirect_policy_count, 0u);
    CHECK_EQ(config.redirect_policy_bytes_used, 0u);
    CHECK_EQ(__builtin_memcmp(config.redirect_policy_bytes, expected, sizeof(expected)), 0);
    for (auto& row : rows) row.body = {body, 1010};
    REQUIRE(config.add_redirect_policy_table(rows, kMaxRedirectPolicies));
    CHECK_EQ(config.redirect_policy_count, kMaxRedirectPolicies);
    CHECK_EQ(config.redirect_policy_bytes_used, RouteConfig::kRedirectPolicyBytesPoolBytes);
    paths[kMaxRedirectPolicies - 1][1] = 'z';
    CHECK(config.redirect_policies[kMaxRedirectPolicies - 1].target_path.eq(lit_str("/p")));
    CHECK_FALSE(config.add_redirect_policy_table(nullptr, 0));
    CHECK_EQ(config.redirect_policy_count, kMaxRedirectPolicies);
}

TEST(selector_table_counts, exact_append_copies_full_path_and_retains_remapping_checks) {
    RouteConfig config{};
    StrictLocalResponsePolicySpec policy{};
    policy.version = StrictLocalResponseVersion::Http11;
    policy.status_code = 400;
    policy.date = StrictLocalResponseDate::Current;
    policy.connection = StrictLocalResponseConnection::Request;
    policy.head_mode = StrictLocalResponseHeadMode::Reject;
    policy.reason = lit_str("R");
    policy.server = lit_str("S");
    policy.content_type = lit_str("text/plain");
    policy.body = lit_str("b");
    REQUIRE_EQ(config.add_strict_local_response_policy(policy), 1u);
    ExactStrictLocalResponseBinding source{};
    source.path[0] = '/';
    source.path[1] = 'a';
    source.path_len = 2;
    source.method = kRouteMethodGet;
    source.policy_id = 77;
    __builtin_memset(config.exact_strict_local_response_bindings[0].path, 'z', sizeof(source.path));
    REQUIRE(config.append_exact_strict_local_response_binding(source, 1));
    CHECK_EQ(config.exact_strict_local_response_binding_count, 1u);
    CHECK_EQ(config.exact_strict_local_response_bindings[0].policy_id, 1u);
    CHECK(exact_strict_local_response_binding_shape_valid(
        config.exact_strict_local_response_bindings[0]));
    CHECK_FALSE(config.append_exact_strict_local_response_binding(source, 1));
    source.method = kRouteMethodHead;
    CHECK_FALSE(config.append_exact_strict_local_response_binding(source, 1));
    source.method = kRouteMethodGet;
    config.exact_strict_local_response_binding_count = UINT32_MAX;
    CHECK_FALSE(config.append_exact_strict_local_response_binding(source, 1));
    CHECK_EQ(config.exact_strict_local_response_binding_count, UINT32_MAX);
}

TEST(route_registration_ranges, every_route_kind_publishes_only_within_terminal_slot) {
    using NativeRequestLength = u32;  // RUT_32BIT: ABI jit::HandlerFn request-length parameter.
    const auto handler =
        +[](void*, jit::HandlerCtx*, const u8*, NativeRequestLength, void*) -> u64 { return 0; };
    const u8 kinds[] = {0, 1, 2};
    const char hex[] = "0123456789abcdef";
    for (u8 kind : kinds) {
        auto config_ptr = make_mapped<RouteConfig>();
        REQUIRE(config_ptr);
        RouteConfig& config = *config_ptr;
        config.upstream_count = 1;
        auto append = [&](const char* path) {
            if (kind == 0) return config.add_proxy(path, 'G', 0);
            if (kind == 1) return config.add_static(path, 'G', 200);
            return config.add_jit_handler(path, 'G', handler, false, ForwardPreflightMode::None, 0);
        };
        range_int<0, RouteConfig::kMaxRoutes> index;
        while (true) {
            char path[] = {'/',
                           bounded_remainder<16>(index.divided_by<256>().to_u64()).at(hex),
                           bounded_remainder<16>(index.divided_by<16>().to_u64()).at(hex),
                           bounded_remainder<16>(index.to_u64()).at(hex),
                           '\0'};
            REQUIRE(append(path));
            CHECK_EQ(config.route_count, (index + range_constant<1>()).value());
            if (!index.try_set((index + range_constant<1>()).value())) break;
        }
        CHECK_FALSE(append("/extra"));
        CHECK_EQ(config.route_count, RouteConfig::kMaxRoutes);
        CHECK_EQ(config.match(reinterpret_cast<const u8*>("/3ff"), 4, kRouteMethodGet),
                 &config.routes[RouteConfig::kMaxRoutes - 1]);
        config.route_count = UINT32_MAX;
        CHECK_FALSE(append("/extra"));
        CHECK_EQ(config.route_count, UINT32_MAX);
    }
}

TEST(route_registration_ranges, path_terminal_and_parameter_limit_keep_dispatch_semantics) {
    RouteConfig config{};
    REQUIRE(config.use_segment_trie());
    char path[RouteEntry::kMaxPathLen + 1];
    for (char& c : path) c = 'a';
    path[0] = '/';
    path[RouteEntry::kMaxPathLen - 1] = '\0';
    REQUIRE(config.add_static(path, 'G', 200));
    CHECK_EQ(config.routes[0].path_len, RouteEntry::kMaxPathLen - 1);
    path[RouteEntry::kMaxPathLen - 1] = 'a';
    path[RouteEntry::kMaxPathLen] = '\0';
    CHECK_FALSE(config.add_static(path, 'G', 200));
    CHECK_EQ(config.route_count, 1u);
    char params[(kMaxRouteParams + 1) * 3 + 1]{};
    range_int<0, kMaxRouteParams + 1> i;
    while (true) {
        const auto offset = i.scaled_by<3>();
        offset.at(params) = '/';
        (offset + range_constant<1>()).at(params) = ':';
        (offset + range_constant<2>()).at(params) = (i + range_constant<'a'>()).to<char>();
        if (!i.try_set((i + range_constant<1>()).value())) break;
    }
    params[kMaxRouteParams * 3] = '\0';
    REQUIRE(config.add_static(params, 'G', 201));
    params[kMaxRouteParams * 3] = '/';
    CHECK_FALSE(config.add_static(params, 'G', 202));
    CHECK_EQ(config.route_count, 2u);
    RouteConfig art{};
    CHECK_FALSE(art.add_static("/:a", 'G', 200));
    CHECK_EQ(art.route_count, 0u);
}

TEST(route_table_final_counters, cache_gauge_preflights_transition_without_partial_ttl_write) {
    RouteConfig config{};
    REQUIRE(config.add_static("/", 'G', 200));
    REQUIRE(config.set_route_http_cache(0, 1));
    CHECK_EQ(config.http_cache_route_count, 1u);
    REQUIRE(config.set_route_http_cache(0, 2));
    CHECK_EQ(config.http_cache_route_count, 1u);
    REQUIRE(config.set_route_http_cache(0, 0));
    CHECK_EQ(config.http_cache_route_count, 0u);
    REQUIRE(config.set_route_http_cache(0, 0));
    config.routes[0].http_cache_ttl = 1;
    CHECK_FALSE(config.set_route_http_cache(0, 0));
    CHECK_EQ(config.routes[0].http_cache_ttl, 1u);
    CHECK_EQ(config.http_cache_route_count, 0u);
    config.http_cache_route_count = UINT32_MAX;
    CHECK_FALSE(config.set_route_http_cache(0, 2));
    CHECK_EQ(config.routes[0].http_cache_ttl, 1u);
    CHECK_EQ(config.http_cache_route_count, UINT32_MAX);
    config.http_cache_route_count = 1;
    config.routes[0].http_cache_ttl = 0;
    CHECK_FALSE(config.set_route_http_cache(0, 2));
    CHECK_EQ(config.routes[0].http_cache_ttl, 0u);
    config.route_count = UINT32_MAX;
    CHECK_FALSE(config.set_route_http_cache(0, 0));
    CHECK_EQ(config.http_cache_route_count, 1u);
}

TEST(route_table_final_counters, host_scopes_reuse_full_table_and_refuse_corrupt_count) {
    rut::test::RouteConfigFixture fixture;
    REQUIRE(fixture.config != nullptr);
    auto& config = *fixture.config;
    auto make_host = [](char (&buf)[13],
                        range_int<0, __int128_t{RouteConfig::kMaxHostScopes} + 1> idx) {
        __builtin_memcpy(buf, "h000.example", 13);
        const auto hundreds = idx.divided_by<100>();
        const auto tens = bounded_remainder<10>(idx.divided_by<10>().to_u64());
        const auto ones = bounded_remainder<10>(idx.to_u64());
        buf[1] = (range_constant<'0'>() + hundreds).to<char>();
        buf[2] = (range_constant<'0'>() + tens).to<char>();
        buf[3] = (range_constant<'0'>() + ones).to<char>();
    };
    char host[13]{};
    RouteEntry entry{};
    entry.path[0] = '/';
    entry.path_len = 1;
    entry.method = kRouteMethodGet;
    for (range_int<0, __int128_t{RouteConfig::kMaxHostScopes} + 1> i;
         i < RouteConfig::kMaxHostScopes;
         ++i) {
        make_host(host, i);
        __builtin_memcpy(entry.host, host, 13);
        entry.host_len = 12;
        REQUIRE(config.populate_dispatch_state(entry));
    }
    CHECK_EQ(config.host_scope_count, RouteConfig::kMaxHostScopes);
    // Reusing an existing scope succeeds when the host-scope table is full.
    __builtin_memcpy(entry.path, "/existing", 10);
    entry.path_len = 9;
    REQUIRE(config.populate_dispatch_state(entry));
    CHECK_EQ(config.host_scope_count, RouteConfig::kMaxHostScopes);
    // A 129th distinct host scope fails closed.
    range_int<0, __int128_t{RouteConfig::kMaxHostScopes} + 1> overflow_idx;
    REQUIRE(overflow_idx.try_set(RouteConfig::kMaxHostScopes));
    make_host(host, overflow_idx);
    __builtin_memcpy(entry.host, host, 13);
    entry.host_len = 12;
    __builtin_memcpy(entry.path, "/new", 5);
    entry.path_len = 4;
    CHECK_FALSE(config.populate_dispatch_state(entry));
    CHECK_EQ(config.host_scope_count, RouteConfig::kMaxHostScopes);
    config.host_scope_count = UINT32_MAX;
    CHECK_FALSE(config.populate_dispatch_state(entry));
    CHECK_EQ(config.host_scope_count, UINT32_MAX);
}

TEST(route_table_final_counters, register_and_match_128_host_scopes_reject_129th) {
    using NativeRequestLength = u32;  // RUT_32BIT: ABI jit::HandlerFn request-length parameter.
    const auto handler =
        +[](void*, jit::HandlerCtx*, const u8*, NativeRequestLength, void*) -> u64 { return 0; };
    rut::test::RouteConfigFixture fixture;
    REQUIRE(fixture.config != nullptr);
    auto& config = *fixture.config;
    auto make_host = [](char (&buf)[13],
                        range_int<0, __int128_t{RouteConfig::kMaxHostScopes} + 1> idx) {
        __builtin_memcpy(buf, "h000.example", 13);
        const auto hundreds = idx.divided_by<100>();
        const auto tens = bounded_remainder<10>(idx.divided_by<10>().to_u64());
        const auto ones = bounded_remainder<10>(idx.to_u64());
        buf[1] = (range_constant<'0'>() + hundreds).to<char>();
        buf[2] = (range_constant<'0'>() + tens).to<char>();
        buf[3] = (range_constant<'0'>() + ones).to<char>();
    };
    char host[13]{};
    for (range_int<0, __int128_t{RouteConfig::kMaxHostScopes} + 1> i;
         i < RouteConfig::kMaxHostScopes;
         ++i) {
        make_host(host, i);
        REQUIRE(config.add_jit_handler(
            "/", kRouteMethodGet, handler, false, ForwardPreflightMode::None, 0, {host, 12}));
    }
    CHECK_EQ(config.host_scope_count, 128u);
    CHECK_EQ(config.route_count, 128u);
    for (range_int<0, __int128_t{RouteConfig::kMaxHostScopes} + 1> i;
         i < RouteConfig::kMaxHostScopes;
         ++i) {
        make_host(host, i);
        const RouteEntry* matched =
            config.match_canonical({"/", 1}, kRouteMethodGet, nullptr, nullptr, 0, {host, 12});
        REQUIRE(matched != nullptr);
        CHECK_EQ(matched, &config.routes[i.index()]);
    }
    range_int<0, __int128_t{RouteConfig::kMaxHostScopes} + 1> overflow_idx;
    REQUIRE(overflow_idx.try_set(RouteConfig::kMaxHostScopes));
    make_host(host, overflow_idx);
    CHECK_FALSE(config.add_jit_handler(
        "/", kRouteMethodGet, handler, false, ForwardPreflightMode::None, 0, {host, 12}));
    CHECK_EQ(config.host_scope_count, 128u);
    CHECK_EQ(config.route_count, 128u);
}

TEST(route_table_final_counters, failed_host_route_keeps_created_scope_without_route_publication) {
    RouteConfig config{};
    REQUIRE(config.use_segment_trie());
    RouteEntry route{};
    route.path[0] = '/';
    route.path_len = 1;
    __builtin_memcpy(route.host, "a.example", 9);
    route.host_len = 9;
    route.method = kRouteMethodInvalid;
    CHECK_FALSE(config.populate_dispatch_state(route));
    CHECK_EQ(config.host_scope_count, 1u);
    CHECK_EQ(config.route_count, 0u);
}
