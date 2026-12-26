#include "rut/runtime/rate_limit_enforce.h"
#include "safecpp/checked_index_range.h"
#include "test.h"

#include <string.h>

using namespace rut;
static u64 checked_rate_limit_key(u64 id,
                                  const RateLimitKeyComponent* comps,
                                  i64 count,
                                  const RateLimitKeyInput& in) {
    u64 out = 0;
    if (!try_rate_limit_key(id, comps, count, in, &out)) {
        rut::test::report_external_failure(__FILE__, __LINE__, "try_rate_limit_key");
        return 0;
    }
    return out;
}

static constexpr u64 kTestRateLimitIds[kMaxRateLimitRules] = {1, 2, 3, 4};

TEST(rate_limit_key_ranges, preserves_field_selection_and_empty_value_identity) {
    const char request[] =
        "GET /?k=one&k=two#fragment HTTP/1.1\r\n"
        "X-Ab: \t value \t\r\nAuthorization: A\r\nAuthorization: B\r\n"
        "Cookie: noeq; k = one \t; empty= ; other=x\r\nCookie: k=two\r\n\r\n";
    RateLimitKeyInput input{};
    input.req_buf = request;
    input.req_header_end = (range_constant<sizeof(request)>() - range_constant<1>()).value();
    CHECK(rl_detail::header_value(input, "x-ab", 4).eq(Str{"value", 5}));
    CHECK_EQ(rl_detail::header_value(input, "Authorization", 13).ptr, nullptr);
    CHECK(rl_detail::query_value(input, "k", 1).eq(Str{"one", 3}));
    CHECK(rl_detail::cookie_value(input, "k", 1).eq(Str{" one", 4}));
    const auto empty = rl_detail::cookie_value(input, "empty", 5);
    CHECK(empty.ptr != nullptr);
    CHECK_EQ(empty.len.value(), 0);
}

TEST(rate_limit_key_ranges, every_truncation_returns_views_inside_admitted_input) {
    const char request[] =
        "GET /?k=one&other=two HTTP/1.1\r\nX: value\r\nCookie: k=one; b=two\r\n\r\n";
    RateLimitKeyInput input{};
    input.req_buf = request;
    range_int<0, sizeof(request)> length;
    do {
        input.req_header_end = length.value();
        const Str values[]{rl_detail::header_value(input, "X", 1),
                           rl_detail::query_value(input, "k", 1),
                           rl_detail::cookie_value(input, "k", 1)};
        for (const auto value : values) {
            if (!value.ptr) {
                CHECK_EQ(value.len.value(), 0);
            } else {
                CHECK(value.ptr >= request);
                CHECK(value.ptr <= request + length.index());
                CHECK(value.len.value() <= request + length.index() - value.ptr);
            }
        }
    } while (length.try_set((length + range_constant<1>()).value()));
}

TEST(rate_limit_key_ranges, terminal_positions_and_fnv_vectors_keep_full_domains) {
    rl_detail::RequestLength end;
    REQUIRE(end.try_set(UINT32_MAX));
    rl_detail::RequestLength predecessor;
    REQUIRE(predecessor.try_set((end - range_constant<1>()).value()));
    CHECK_EQ(rl_detail::advance_byte(predecessor).value(), end.value());
    const rl_detail::HeaderPosition terminal = end + range_constant<2>();
    CHECK_EQ(terminal.value(), (range_constant<UINT32_MAX>() + range_constant<2>()).value());
    u64 hash = 0;
    REQUIRE(rl_detail::try_mix(14695981039346656037ull, "hello", 5, &hash));
    CHECK_EQ(hash, 0xa430d84680aabd0bull);
    REQUIRE(rl_detail::try_mix(UINT64_MAX, nullptr, 0, &hash));
    CHECK_EQ(hash, UINT64_MAX);
    CHECK_EQ(rl_detail::try_mix(1, "x", -1, &hash), false);
    CHECK_EQ(hash, UINT64_MAX);
}

TEST(rate_limit_enforce, missing_global_rejects_before_consuming_shard_budget) {
    RateLimiter shard{};
    RateLimitRuleSet rules{};
    REQUIRE_EQ(rules.add_rule(1, 60), 0);
    REQUIRE_EQ(rules.add_rule(1, 60, 1, RateLimitScope::Global), 1);
    RateLimitKeyInput input{};
    input.peer_addr = 1;
    CHECK(rate_limit_exceeded_with_limiters(shard, nullptr, rules, kTestRateLimitIds, input, 1000));
    // The failed configuration must not spend an earlier shard rule's budget.
    rules.count = 1;
    CHECK(
        !rate_limit_exceeded_with_limiters(shard, nullptr, rules, kTestRateLimitIds, input, 1000));
    CHECK(rate_limit_exceeded_with_limiters(shard, nullptr, rules, kTestRateLimitIds, input, 1000));
}

TEST(rate_limit_enforce, wide_signed_configuration_is_validated_without_u32_truncation) {
    static_assert(rate_limit_emit_interval_us(INT64_MAX, 1) == 1);
    static_assert(rate_limit_emit_interval_us(INT64_MAX, INT64_MAX) == 1'000'000);
    CHECK(rate_limit_params_representable(INT64_MAX, INT64_MAX, 1));
    CHECK(!rate_limit_params_representable(1, INT64_MAX, 1));
    CHECK(!rate_limit_params_representable(5, 1, INT64_MAX));
    CHECK(!rate_limit_params_representable(-1, 1, 1));
    CHECK(!rate_limit_params_representable(1, -1, 1));
    CHECK(!rate_limit_params_representable(1, 1, -1));

    RateLimitRuleSet rules{};
    REQUIRE_EQ(rules.add_rule(INT64_MAX, INT64_MAX, 1), 0);
    CHECK_EQ(rules.rules[0].max, INT64_MAX);
    CHECK_EQ(rules.rules[0].window_sec, INT64_MAX);
    CHECK_EQ(rules.rules[0].emit_interval_us, 1'000'000ull);
    CHECK_EQ(rules.add_rule(-1, 1, 1), -1);
}

TEST(rate_limit_enforce, malformed_key_metadata_fails_closed_without_writing_output) {
    RateLimitKeyComponent component{};
    component.kind = RateLimitKeyKind::Header;
    component.name_len = 1;
    component.name[0] = 'x';
    u64 output = 0xfeedfaceull;
    CHECK_FALSE(try_rate_limit_key(1, &component, 5, RateLimitKeyInput{}, &output));
    CHECK_EQ(output, 0xfeedfaceull);
    component.kind = RateLimitKeyKind::Header;
    component.name_len = 255;
    CHECK_FALSE(try_rate_limit_key(1, &component, 1, RateLimitKeyInput{}, &output));
    CHECK_EQ(output, 0xfeedfaceull);
    CHECK_FALSE(try_rate_limit_key(1, &component, 1, RateLimitKeyInput{}, nullptr));
    RateLimitKeyComponent param{};
    param.kind = RateLimitKeyKind::Param;
    param.name_len = 1;
    param.name[0] = 'p';
    output = 0;
    CHECK(try_rate_limit_key(1, &param, 1, RateLimitKeyInput{}, &output));
    const u64 missing_param_key = output;
    RateLimitKeyInput malformed_params{};
    malformed_params.param_count = 1;
    CHECK_FALSE(try_rate_limit_key(1, &param, 1, malformed_params, &output));
    CHECK_EQ(output, missing_param_key);
    malformed_params.param_count = 17;
    RouteParam route_params[1]{};
    malformed_params.params = route_params;
    CHECK_FALSE(try_rate_limit_key(1, &param, 1, malformed_params, &output));
    CHECK_EQ(output, missing_param_key);
    malformed_params.param_count = 1;
    route_params[0].name_len = -1;
    CHECK_FALSE(try_rate_limit_key(1, &param, 1, malformed_params, &output));
    route_params[0].name_len = 0;
    route_params[0].value_len = -1;
    CHECK_FALSE(try_rate_limit_key(1, &param, 1, malformed_params, &output));
    CHECK_EQ(output, missing_param_key);
}

TEST(rate_limit_enforce, signed_extractor_spans_preserve_values_and_guards) {
    using namespace rl_detail;
    static constexpr char request[] =
        "GET /p?uid=42&empty=#fragment HTTP/1.1\r\n"
        "X-Key:  abc  \r\nCookie: sid=xyz; uid=42\r\n\r\n";
    RateLimitKeyInput in{};
    in.req_buf = request;
    in.req_header_end = sizeof(request) - 1;
    CHECK(request_target(in).eq(Str{"/p?uid=42&empty=#fragment", 25}));
    CHECK(header_value(in, "x-key", 5).eq(Str{"abc", 3}));
    CHECK(query_value(in, "uid", 3).eq(Str{"42", 2}));
    CHECK(query_value(in, "empty", 5).empty());
    CHECK(query_value(in, "empty", 5).ptr != nullptr);
    CHECK(query_value(in, "absent", 6).ptr == nullptr);
    CHECK(cookie_value(in, "sid", 3).eq(Str{"xyz", 3}));
    RateLimitKeyInput fallback{};
    fallback.path = "/p?uid=42";
    fallback.path_len = 9;
    CHECK(query_value(fallback, "uid", 3).empty());
    fallback.path_is_trusted = true;
    CHECK(query_value(fallback, "uid", 3).eq(Str{"42", 2}));
    RateLimitKeyComponent query{};
    query.kind = RateLimitKeyKind::Query;
    REQUIRE(query.set_name("uid", 3));
    u64 raw_key = 0;
    u64 fallback_key = 0;
    REQUIRE(try_rate_limit_key(9, &query, 1, in, &raw_key));
    REQUIRE(try_rate_limit_key(9, &query, 1, fallback, &fallback_key));
    CHECK_EQ(raw_key, fallback_key);
    fallback.path_len = i64{UINT32_MAX} + 1;
    CHECK_FALSE(try_rate_limit_key(9, &query, 1, fallback, &fallback_key));
    in.req_header_end = i64{UINT32_MAX} + 1;
    CHECK_FALSE(try_rate_limit_key(9, &query, 1, in, &raw_key));
}

TEST(rate_limit_enforce, key_hash_boundaries_fail_closed_and_exact_four_succeeds) {
    u64 out = 0xabcdef;
    CHECK_FALSE(rl_detail::try_mix(1, nullptr, 1, &out));
    CHECK_EQ(out, 0xabcdef);
    CHECK_FALSE(rl_detail::try_mix(1, nullptr, -1, &out));
    CHECK_EQ(out, 0xabcdef);
    RateLimitKeyComponent components[4]{};
    for (const auto i : ::safecpp::checked_index_range<4>::constant<4>())
        components[i.index()].kind = RateLimitKeyKind::Ip;
    CHECK(try_rate_limit_key(1, components, 4, RateLimitKeyInput{}, &out));
    const u64 exact = out;
    CHECK_FALSE(try_rate_limit_key(1, components, -1, RateLimitKeyInput{}, &out));
    CHECK_EQ(out, exact);
    CHECK_FALSE(try_rate_limit_key(1, nullptr, INT64_MAX, RateLimitKeyInput{}, &out));
    CHECK_EQ(out, exact);
}

TEST(rate_limit_enforce, malformed_key_metadata_denies_before_limiter_mutation) {
    RateLimitRuleSet rules{};
    REQUIRE_EQ(rules.add_rule(1, 1, 1), 0);
    rules.rules[0].key.comps[0].kind = RateLimitKeyKind::Header;
    rules.rules[0].key.comps[0].name_len = 255;
    rules.rules[0].key.count = 1;
    RateLimiter limiter{};
    const u64 ids[] = {1};
    const auto decision =
        rate_limit_decision_with_limiters(limiter, nullptr, rules, ids, RateLimitKeyInput{}, 1000);
    CHECK_FALSE(decision.allowed);
    CHECK_FALSE(decision.retry_known);
    CHECK_EQ(decision.reject_reason, RateLimitRejectReason::MissingSemanticId);
    CHECK_EQ(limiter.slots[0].key, 0u);
    CHECK_EQ(limiter.slots[0].tat, 0u);
    CHECK(limiter.allow_key(1, 1, 0, 1000));
}

TEST(rate_limit_enforce, missing_global_member_fails_closed) {
    struct Loop {
        RateLimiter rate_limiter{};
    } loop;
    RateLimitRuleSet rules{};
    REQUIRE_EQ(rules.add_rule(1, 60, 1, RateLimitScope::Global), 0);
    RateLimitKeyInput input{};
    CHECK(rate_limit_exceeded(&loop, rules, kTestRateLimitIds, input, 1000));
    const auto decision = rate_limit_decision_with_limiters(
        loop.rate_limiter, nullptr, rules, kTestRateLimitIds, input, 1000);
    CHECK(!decision.allowed);
    CHECK(!decision.retry_known);
    CHECK_EQ(decision.reject_reason, RateLimitRejectReason::MissingGlobal);
}

TEST(rate_limit_enforce, null_global_pointer_fails_closed) {
    struct Loop {
        RateLimiter rate_limiter{};
        GlobalRateLimiter* global_rl = nullptr;
    } loop;
    RateLimitRuleSet rules{};
    REQUIRE_EQ(rules.add_rule(1, 60, 1, RateLimitScope::Global), 0);
    RateLimitKeyInput input{};
    CHECK(rate_limit_exceeded(&loop, rules, kTestRateLimitIds, input, 1000));
}

TEST(rate_limit_enforce, disabled_global_does_not_require_shared_limiter) {
    RateLimiter shard{};
    RateLimitRuleSet rules{};
    REQUIRE_EQ(rules.add_rule(0, 60, 1, RateLimitScope::Global), 0);
    RateLimitKeyInput input{};
    CHECK(
        !rate_limit_exceeded_with_limiters(shard, nullptr, rules, kTestRateLimitIds, input, 1000));
    REQUIRE_EQ(rules.add_rule(1, 60), 1);
    CHECK(
        !rate_limit_exceeded_with_limiters(shard, nullptr, rules, kTestRateLimitIds, input, 1000));
    CHECK(rate_limit_exceeded_with_limiters(shard, nullptr, rules, kTestRateLimitIds, input, 1000));
}

TEST(rate_limit_enforce, shared_budget_is_used_across_shards) {
    RateLimiter first{};
    RateLimiter second{};
    GlobalRateLimiter global{};
    global.reset();
    RateLimitRuleSet rules{};
    REQUIRE_EQ(rules.add_rule(1, 60, 1, RateLimitScope::Global), 0);
    RateLimitKeyInput input{};
    CHECK(
        !rate_limit_exceeded_with_limiters(first, &global, rules, kTestRateLimitIds, input, 1000));
    CHECK(
        rate_limit_exceeded_with_limiters(second, &global, rules, kTestRateLimitIds, input, 1000));
    CHECK(!rate_limit_exceeded_with_limiters(
        second, &global, rules, kTestRateLimitIds, input, 60001000));
}

TEST(rate_limit_enforce, no_rules_does_not_require_shared_limiter) {
    RateLimiter shard{};
    RateLimitRuleSet rules{};
    RateLimitKeyInput input{};
    CHECK(
        !rate_limit_exceeded_with_limiters(shard, nullptr, rules, kTestRateLimitIds, input, 1000));
}

TEST(rate_limit_enforce, rejecting_rule_still_meters_later_rule_in_each_scope) {
    const RateLimitScope scopes[] = {RateLimitScope::Shard, RateLimitScope::Global};
    for (auto first_scope : scopes) {
        for (auto second_scope : scopes) {
            RateLimiter shard{};
            GlobalRateLimiter global{};
            global.reset();
            RateLimitRuleSet rules{};
            REQUIRE_EQ(rules.add_rule(1, 60, 1, first_scope), 0);
            REQUIRE_EQ(rules.add_rule(1, 60, 1, second_scope), 1);
            RateLimitKeyInput input{};
            input.peer_addr = 1;
            // Exhaust only the first rule, leaving the second rule fresh.
            rules.count = 1;
            REQUIRE(!rate_limit_exceeded_with_limiters(
                shard, &global, rules, kTestRateLimitIds, input, 1000));
            rules.count = 2;
            CHECK(rate_limit_exceeded_with_limiters(
                shard, &global, rules, kTestRateLimitIds, input, 1000));
            // The rejected request must still have consumed the second rule.
            rules.rules[0].emit_interval_us = 0;
            CHECK(rate_limit_exceeded_with_limiters(
                shard, &global, rules, kTestRateLimitIds, input, 1000));
            // Rejections do not create debt or extend either GCRA recovery time.
            rules.rules[0].emit_interval_us = 60000000;
            for ([[maybe_unused]] const auto i : ::safecpp::checked_index_range<3>::constant<3>())
                CHECK(rate_limit_exceeded_with_limiters(
                    shard, &global, rules, kTestRateLimitIds, input, 1005));
            CHECK(!rate_limit_exceeded_with_limiters(
                shard, &global, rules, kTestRateLimitIds, input, 60001000));
        }
    }
}

TEST(rate_limit_enforce, detailed_decision_counts_active_rules_by_scope_and_reason) {
    RateLimiter shard{};
    GlobalRateLimiter global{};
    global.reset();
    RateLimitRuleSet rules{};
    REQUIRE_EQ(rules.add_rule(1, 60, 1, RateLimitScope::Shard), 0);
    REQUIRE_EQ(rules.add_rule(1, 60, 1, RateLimitScope::Global), 1);
    RateLimitKeyInput input{};
    input.peer_addr = 1;
    const u64 ids[] = {1, 2, 0, 0};

    auto accepted = rate_limit_decision_with_limiters(shard, &global, rules, ids, input, 1000);
    CHECK(accepted.allowed);
    CHECK_EQ(accepted.rules_evaluated_by_scope[0], 1u);
    CHECK_EQ(accepted.rules_evaluated_by_scope[1], 1u);
    CHECK_EQ(accepted.rules_rejected_by_scope_reason[0][0], 0u);
    CHECK_EQ(accepted.rules_rejected_by_scope_reason[1][0], 0u);

    auto rejected = rate_limit_decision_with_limiters(shard, &global, rules, ids, input, 1000);
    CHECK(!rejected.allowed);
    CHECK_EQ(rejected.rules_evaluated_by_scope[0], 1u);
    CHECK_EQ(rejected.rules_evaluated_by_scope[1], 1u);
    CHECK_EQ(rejected.rules_rejected_by_scope_reason[0][0], 1u);
    CHECK_EQ(rejected.rules_rejected_by_scope_reason[1][0], 1u);

    const auto preflight =
        rate_limit_decision_with_limiters(shard, nullptr, rules, ids, input, 1000);
    CHECK(!preflight.allowed);
    CHECK_EQ(preflight.rules_evaluated_by_scope[0], 0u);
    CHECK_EQ(preflight.rules_evaluated_by_scope[1], 0u);
    CHECK_EQ(preflight.rules_rejected_by_scope_reason[0][0], 0u);
    CHECK_EQ(preflight.rules_rejected_by_scope_reason[1][0], 0u);

    const auto missing_id = rate_limit_decision_with_limiters(
        shard, &global, rules, static_cast<const u64*>(nullptr), input, 1000);
    CHECK(!missing_id.allowed);
    CHECK_EQ(missing_id.rules_evaluated_by_scope[0], 0u);
    CHECK_EQ(missing_id.rules_evaluated_by_scope[1], 0u);

    RateLimitRuleSet disabled{};
    REQUIRE_EQ(disabled.add_rule(0, 60, 1, RateLimitScope::Global), 0);
    const auto disabled_decision =
        rate_limit_decision_with_limiters(shard, nullptr, disabled, ids, input, 1000);
    CHECK(disabled_decision.allowed);
    CHECK_EQ(disabled_decision.rules_evaluated_by_scope[0], 0u);
    CHECK_EQ(disabled_decision.rules_evaluated_by_scope[1], 0u);
}

TEST(rate_limit_enforce, later_rejection_does_not_refund_earlier_rule) {
    const RateLimitScope scopes[] = {RateLimitScope::Shard, RateLimitScope::Global};
    for (auto first_scope : scopes) {
        for (auto second_scope : scopes) {
            RateLimiter shard{};
            GlobalRateLimiter global{};
            global.reset();
            RateLimitRuleSet rules{};
            REQUIRE_EQ(rules.add_rule(1, 60, 1, first_scope), 0);
            REQUIRE_EQ(rules.add_rule(1, 60, 1, second_scope), 1);
            RateLimitKeyInput input{};
            input.peer_addr = 1;
            rules.rules[0].emit_interval_us = 0;
            REQUIRE(!rate_limit_exceeded_with_limiters(
                shard, &global, rules, kTestRateLimitIds, input, 1000));
            rules.rules[0].emit_interval_us = 60000000;
            CHECK(rate_limit_exceeded_with_limiters(
                shard, &global, rules, kTestRateLimitIds, input, 1000));
            rules.rules[1].emit_interval_us = 0;
            CHECK(rate_limit_exceeded_with_limiters(
                shard, &global, rules, kTestRateLimitIds, input, 1000));
        }
    }
}

TEST(rate_limit_enforce, first_rejection_still_meters_every_tail_of_four_rule_stack) {
    RateLimiter shard{};
    GlobalRateLimiter global{};
    global.reset();
    RateLimitRuleSet rules{};
    for (::safecpp::range_int<0, __int128_t{kMaxRateLimitRules} + 1> i; i < kMaxRateLimitRules;
         ++i) {
        REQUIRE_EQ(rules.add_rule(1,
                                  60,
                                  1,
                                  ::safecpp::remainder_const<2u>(i.to<unsigned>())
                                      ? RateLimitScope::Global
                                      : RateLimitScope::Shard),
                   ::rut::test::checked_test_integer<int>(i.to<unsigned>()));
    }
    RateLimitKeyInput input{};
    input.peer_addr = 1;
    rules.count = 1;
    REQUIRE(
        !rate_limit_exceeded_with_limiters(shard, &global, rules, kTestRateLimitIds, input, 1000));
    rules.count = kMaxRateLimitRules;
    CHECK(rate_limit_exceeded_with_limiters(shard, &global, rules, kTestRateLimitIds, input, 1000));
    for (auto& rule : rules.rules) rule.emit_interval_us = 0;
    for (::safecpp::range_int<1, __int128_t{kMaxRateLimitRules} + 1> i; i < kMaxRateLimitRules;
         ++i) {
        rules.rules[i.index()].emit_interval_us = 60000000;
        CHECK(rate_limit_exceeded_with_limiters(
            shard, &global, rules, kTestRateLimitIds, input, 1000));
        rules.rules[i.index()].emit_interval_us = 0;
    }
}

TEST(rate_limit_enforce, shard_buckets_are_isolated_per_loop_instance) {
    struct Loop {
        RateLimiter rate_limiter{};
    } first, second;
    RateLimitRuleSet rules{};
    REQUIRE_EQ(rules.add_rule(1, 60, 1), 0);
    RateLimitKeyInput input{};
    input.peer_addr = 1;

    // Both loops run on this test thread; their shard buckets must still be
    // independent because state belongs to each loop instance.
    CHECK(!rate_limit_exceeded(&first, rules, kTestRateLimitIds, input, 1000));
    CHECK(rate_limit_exceeded(&first, rules, kTestRateLimitIds, input, 1000));
    CHECK(!rate_limit_exceeded(&second, rules, kTestRateLimitIds, input, 1000));
    CHECK(rate_limit_exceeded(&second, rules, kTestRateLimitIds, input, 1000));
}

TEST(rate_limit_enforce, missing_semantic_id_fails_closed_without_spending) {
    RateLimiter shard{};
    GlobalRateLimiter global{};
    global.reset();
    RateLimitRuleSet rules{};
    REQUIRE_EQ(rules.add_rule(1, 60), 0);
    REQUIRE_EQ(rules.add_rule(1, 60, 1, RateLimitScope::Global), 1);
    const u64 missing_ids[] = {0x12345678, 0, 0, 0};
    RateLimitKeyInput input{};
    CHECK(rate_limit_exceeded_with_limiters(shard, &global, rules, missing_ids, input, 1000));
    // The later missing global ID must not spend the earlier shard rule.
    rules.count = 1;
    CHECK(!rate_limit_exceeded_with_limiters(shard, &global, rules, missing_ids, input, 1000));
    CHECK(rate_limit_exceeded_with_limiters(shard, &global, rules, missing_ids, input, 1000));
}

TEST(rate_limit_arithmetic, full_u64_tolerance_is_exact_and_refusal_is_atomic) {
    PositiveRateLimitValue capacity = range_constant<2>();
    u64 tolerance = 31;
    REQUIRE(rate_limit_tolerance_us(capacity, UINT64_MAX, &tolerance));
    CHECK_EQ(tolerance, UINT64_MAX);
    REQUIRE(capacity.try_set(3));
    CHECK_EQ(rate_limit_tolerance_us(capacity, UINT64_MAX, &tolerance), false);
    CHECK_EQ(tolerance, UINT64_MAX);
    REQUIRE(capacity.try_set(1));
    REQUIRE(rate_limit_tolerance_us(capacity, UINT64_MAX, &tolerance));
    CHECK_EQ(tolerance, 0u);
    RateLimitRuleSet rules{};
    REQUIRE_EQ(rules.add_rule(1, 18446744073709LL, 2), 0);
    constexpr u64 kEmit = UINT64_MAX - UINT64_MAX % 1000000;
    CHECK_EQ(rules.rules[0].emit_interval_us, kEmit);
    CHECK_EQ(rules.rules[0].tau_us, kEmit);
    CHECK_EQ(rules.add_rule(1, 18446744073709LL, 3), -1);
    CHECK_EQ(rules.count, 1u);
}

TEST(rate_limit_arithmetic, rejects_unrepresentable_tau_atomically) {
    RateLimitRuleSet rules{};
    REQUIRE_EQ(rules.add_rule(7, 1, 3), 0);
    const RateLimitRule saved = rules.rules[0];
    CHECK_EQ(rules.add_rule(1, 4293934841u, 4297u), -1);
    CHECK_EQ(rules.count, 1u);
    CHECK_EQ(rules.rules[0].max, saved.max);
    CHECK_EQ(rules.rules[0].emit_interval_us, saved.emit_interval_us);
    CHECK_EQ(rules.rules[0].tau_us, saved.tau_us);
}

TEST(rate_limit_arithmetic, disabled_interval_is_safe) {
    static_assert(rate_limit_emit_interval_us(1, UINT32_MAX) == 4294967295000000ull);
    static_assert(rate_limit_emit_interval_us(UINT32_MAX, UINT32_MAX) == 1000000ull);
    static_assert(rate_limit_emit_interval_us(UINT32_MAX, 1) == 1);
    CHECK_EQ(rate_limit_emit_interval_us(0, 60), 0ull);
    CHECK_EQ(rate_limit_emit_interval_us(10, 0), 0ull);
    CHECK_EQ(rate_limit_emit_interval_us(-1, 60), 0ull);
    CHECK_EQ(rate_limit_emit_interval_us(10, INT64_MIN), 0ull);
    constexpr auto kOne = PositiveRateLimitValue::constant<1>();
    static_assert(rate_limit_emit_interval_us(kOne, kOne) == 1'000'000);
    RateLimitRuleSet disabled{};
    REQUIRE_EQ(disabled.add_rule(0, 60, 4), 0);
    CHECK_EQ(disabled.rules[0].emit_interval_us, 0ull);
    CHECK_EQ(disabled.rules[0].tau_us, 0ull);
}

TEST(rate_limit_arithmetic, emission_interval_uses_ceil) {
    RateLimitRuleSet rules{};
    REQUIRE_EQ(rules.add_rule(3, 1, 1), 0);
    CHECK_EQ(rules.rules[0].emit_interval_us, 333334ull);
    RateLimiter limiter{};
    const u64 key = 0x1234;
    CHECK(limiter.allow_key(key, rules.rules[0].emit_interval_us, rules.rules[0].tau_us, 1000));
    CHECK(!limiter.allow_key(key, rules.rules[0].emit_interval_us, rules.rules[0].tau_us, 333333));
    CHECK(limiter.allow_key(key, rules.rules[0].emit_interval_us, rules.rules[0].tau_us, 334334));
}

TEST(rate_limit_arithmetic, configured_burst_sets_capacity_and_tolerance) {
    RateLimitRuleSet rules{};
    REQUIRE_EQ(rules.add_rule(3, 1, 2), 0);
    const RateLimitRule& rule = rules.rules[0];
    CHECK_EQ(rule.burst, 2u);
    CHECK_EQ(rule.emit_interval_us, 333334ull);
    CHECK_EQ(rule.tau_us, 333334ull);

    RateLimiter limiter{};
    const u64 key = 0x2345;
    CHECK(limiter.allow_key(key, rule.emit_interval_us, rule.tau_us, 1000));
    CHECK(limiter.allow_key(key, rule.emit_interval_us, rule.tau_us, 1000));
    CHECK(!limiter.allow_key(key, rule.emit_interval_us, rule.tau_us, 1000));
    CHECK(limiter.allow_key(key, rule.emit_interval_us, rule.tau_us, 334334));
}

TEST(rate_limit_arithmetic, conformance_and_state_update_are_overflow_safe) {
    constexpr u64 kMax = 0xffffffffffffffffull;
    constexpr u64 kKey = 0x5678;
    RateLimiter shard{};
    GlobalRateLimiter global{};
    global.reset();
    CHECK(shard.allow_key(kKey, 1, 0, kMax - 6));
    CHECK(shard.allow_key(kKey, 1, kMax - 20, kMax - 10));
    CHECK(global.allow_key(kKey, 1, 0, kMax - 6));
    CHECK(global.allow_key(kKey, 1, kMax - 20, kMax - 10));
    CHECK(!shard.allow_key(0x9abc, 10, 0, kMax - 5));
    CHECK(!global.allow_key(0x9abc, 10, 0, kMax - 5));
}

TEST(rate_limit_decision, reports_wait_reason_and_unknown_fail_closed) {
    RateLimiter shard{};
    RateLimitRuleSet rules{};
    REQUIRE_EQ(rules.add_rule(1, 60, 1), 0);
    RateLimitKeyInput input{};
    const auto accepted =
        rate_limit_decision_with_limiters(shard, nullptr, rules, kTestRateLimitIds, input, 1000);
    CHECK(accepted.allowed);
    CHECK(accepted.retry_known);
    CHECK_EQ(accepted.next_wait_us, 60'000'000ull);
    const auto rejected =
        rate_limit_decision_with_limiters(shard, nullptr, rules, kTestRateLimitIds, input, 1000);
    CHECK(!rejected.allowed);
    CHECK(rejected.retry_known);
    CHECK_EQ(rejected.reject_reason, RateLimitRejectReason::Budget);
    CHECK_EQ(rejected.next_wait_us, 60'000'000ull);

    const u64 missing[] = {0, 0, 0, 0};
    const auto missing_id =
        rate_limit_decision_with_limiters(shard, nullptr, rules, missing, input, 1000);
    CHECK(!missing_id.allowed);
    CHECK(!missing_id.retry_known);
    CHECK_EQ(missing_id.reject_reason, RateLimitRejectReason::MissingSemanticId);
}

TEST(rate_limit_decision, finite_collision_wait_and_overflow_unknown) {
    RateLimiter shard{};
    REQUIRE(shard.allow_key(1, 10, 20, 1000));
    const auto collision = shard.allow_key_detailed(131, 10, 20, 1000);
    CHECK(!collision.allowed);
    CHECK(collision.retry_known);
    CHECK_EQ(collision.reject_reason, RateLimitRejectReason::ShardCollision);
    CHECK_EQ(collision.next_wait_us, 10ull);

    constexpr u64 kMax = 0xffffffffffffffffull;
    RateLimiter overflow{};
    REQUIRE(overflow.allow_key(kTestRateLimitIds[0], 1, 0, kMax - 1));
    const auto result = overflow.allow_key_detailed(kTestRateLimitIds[0], 10, 0, kMax);
    CHECK(!result.allowed);
    CHECK(!result.retry_known);
    CHECK_EQ(result.reject_reason, RateLimitRejectReason::StateOverflow);
}

TEST(rate_limit_decision, overflow_does_not_publish_a_new_arrival_time) {
    RateLimiter shard{};
    GlobalRateLimiter global{};
    global.reset();
    auto check = [&](auto& limiter) {
        constexpr u64 kNow = UINT64_MAX - 6;
        REQUIRE(limiter.allow_key(1, 1, 0, kNow - 1));
        const auto rejected = limiter.allow_key_detailed(1, 7, 0, kNow);
        CHECK(!rejected.allowed);
        CHECK(!rejected.retry_known);
        CHECK_EQ(rejected.reject_reason, RateLimitRejectReason::StateOverflow);
        CHECK_EQ(rejected.next_wait_us, 0u);
        const auto before_arrival = limiter.allow_key_detailed(1, 1, 0, kNow - 1);
        CHECK(!before_arrival.allowed);
        CHECK_EQ(before_arrival.reject_reason, RateLimitRejectReason::Budget);
        CHECK_EQ(before_arrival.next_wait_us, 1u);
        const auto accepted = limiter.allow_key_detailed(1, 6, 0, kNow);
        CHECK(accepted.allowed);
        CHECK_EQ(accepted.next_wait_us, 6u);
    };
    check(shard);
    check(global);
}

TEST(rate_limit_decision, stacked_post_charge_wait_dominates_global_rejection) {
    RateLimiter shard{};
    GlobalRateLimiter global{};
    global.reset();
    RateLimitRuleSet rules{};
    REQUIRE_EQ(rules.add_rule(1, 60, 1, RateLimitScope::Shard), 0);
    REQUIRE_EQ(rules.add_rule(60, 60, 1, RateLimitScope::Global), 1);
    RateLimitKeyInput input{};
    // Consume only the short global budget first. The shard rule remains fresh.
    const u64 global_key = checked_rate_limit_key(
        kTestRateLimitIds[1], rules.rules[1].key.comps, rules.rules[1].key.count, input);
    REQUIRE(global.allow_key(global_key, 1'000'000, 0, 1000));
    const auto decision =
        rate_limit_decision_with_limiters(shard, &global, rules, kTestRateLimitIds, input, 1000);
    CHECK(!decision.allowed);
    CHECK(decision.retry_known);
    CHECK_EQ(decision.reject_reason, RateLimitRejectReason::Budget);
    // The accepted shard rule's 60-second post-charge wait dominates the
    // rejected global rule's one-second recovery wait.
    CHECK_EQ(decision.next_wait_us, 60'000'000ull);
}

TEST(rate_limit_decision, retry_after_uses_integer_second_ceiling) {
    struct Holder {
        char before;
        char value[20];
        char after;
    } holder{'L', {}, 'R'};
    char* value = holder.value;
    const u32 n = rate_limit_retry_after_value(1'000'001, value);
    CHECK_EQ(n, 1u);
    CHECK_EQ(value[0], '2');
    CHECK_EQ(rate_limit_retry_after_value(0, value), 1u);
    CHECK_EQ(value[0], '0');
    memset(value, 0x5a, sizeof(holder.value));
    const auto max_length = rate_limit_retry_after_value(UINT64_MAX, value);
    CHECK_EQ(max_length, 14u);
    CHECK_EQ(memcmp(value, "18446744073710", max_length), 0);
    range_int<0, sizeof(holder.value) + 1> tail;
    REQUIRE(tail.try_set(max_length));
    while (tail.value() < sizeof(holder.value)) {
        CHECK_EQ(value[tail.index()], 0x5a);
        const auto next = tail + range_constant<1>();
        if (next.value() == sizeof(holder.value)) break;
        REQUIRE(tail.try_set(next.value()));
    }
    CHECK_EQ(holder.before, 'L');
    CHECK_EQ(holder.after, 'R');
}

int main(int argc, char** argv) {
    return rut::test::run_all(argc, argv);
}

TEST(rate_limit_spec, bounded_append_preserves_full_and_invalid_lists) {
    RateLimitKeySpec key{};
    for (::safecpp::range_int<0, __int128_t{kMaxRateLimitKeyComponents} + 1> i;
         i < kMaxRateLimitKeyComponents;
         ++i)
        REQUIRE(key.add(RateLimitKeyKind::Header, "x", 1));
    CHECK_EQ(key.count, kMaxRateLimitKeyComponents);
    CHECK(!key.add(RateLimitKeyKind::Ip, nullptr, 0));
    CHECK_EQ(key.count, kMaxRateLimitKeyComponents);
    key.count = 255;
    CHECK(!key.add(RateLimitKeyKind::Header, "x", 1));
    CHECK_EQ(key.count, 255);
    CHECK_EQ(key.comps[0].name[0], 'x');

    RateLimitRuleSet rules{};
    for (::safecpp::range_int<0, __int128_t{kMaxRateLimitRules} + 1> i; i < kMaxRateLimitRules;
         ++i) {
        REQUIRE_EQ(rules.add_rule(3, 1, 2), i.to<::safecpp::u8>());
        rules.rules[i.index()].key = key;
    }
    CHECK_EQ(rules.add_rule(7, 1, 3), -1);
    CHECK_EQ(rules.count, kMaxRateLimitRules);
    CHECK_EQ(rules.rules[0].max, 3);
    CHECK_EQ(rules.rules[0].key.count, 255);
    rules.count = 255;
    CHECK_EQ(rules.add_rule(7, 1, 3), -1);
    CHECK_EQ(rules.count, 255);
    CHECK_EQ(rules.rules[3].max, 3);
}

TEST(rate_limit_spec, request_buffer_scan_checks_lengths_before_indexing) {
    RateLimitRuleSet rules{};
    CHECK(!rate_limit_needs_req_buf(rules));
    rules.count = 255;
    CHECK(rate_limit_needs_req_buf(rules));
    rules.count = 1;
    rules.rules[0].key.count = 255;
    CHECK(rate_limit_needs_req_buf(rules));
    rules.rules[0].key.count = 0;
    CHECK(!rate_limit_needs_req_buf(rules));
    for (auto& rule : rules.rules) {
        rule.key.count = kMaxRateLimitKeyComponents;
        for (auto& component : rule.key.comps) component.kind = RateLimitKeyKind::Query;
    }
    rules.count = kMaxRateLimitRules;
    CHECK(!rate_limit_needs_req_buf(rules));
    rules.rules[3].key.comps[3].kind = RateLimitKeyKind::Cookie;
    CHECK(rate_limit_needs_req_buf(rules));
}
