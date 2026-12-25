#include "rut/common/mapped_unique.h"
#include "rut/common/rate_limit_key_spec.h"
#include "rut/common/ws_message.h"
#include "rut/compiler/ast.h"
#include "rut/compiler/call_liveness.h"
#include "rut/compiler/rir.h"
#include "rut/compiler/rir_builder.h"
#include "rut/compiler/rir_printer.h"
#include "rut/compiler/verifier.h"
#include "safecpp/checked_index_range.h"
#include "test.h"
#include <string>
#include <string_view>

using namespace rut;
using namespace rut::rir;

TEST(RirRateLimit, WideRuleFieldsRemainSigned64ThroughRuleSet) {
    RateLimitRuleSet rules{};
    REQUIRE_EQ(rules.add_rule(4294967296, 4294967296, 4294967296), 0);
    CHECK_EQ(rules.rules[0].max, 4294967296);
    CHECK_EQ(rules.rules[0].window_sec, 4294967296);
    CHECK_EQ(rules.rules[0].burst, 4294967296);
    CHECK_EQ(rules.rules[0].emit_interval_us, 1000000u);
}
// ── Helpers ─────────────────────────────────────────────────────────

static Str lit(const char* s) {
    return {s, __builtin_strlen(s)};
}

static size_t instruction_fixture_index(const Block& block, size_t from_end) {
    size_t index = 0;
    if (sub_overflow(block.inst_count, from_end, &index)) test::test_arithmetic_failure();
    return index;
}

static bool fixture_contains(Str output, Str needle) {
    if (needle.empty()) return true;
    if (output.empty() || output.ptr == nullptr || needle.ptr == nullptr) return false;
    const std::string_view text(output.ptr, output.len.to_u64());
    const std::string_view match(needle.ptr, needle.len.to_u64());
    return text.find(match) != std::string_view::npos;
}

// Unwrap Expected in tests: check success then extract value.
// __extension__ suppresses -Wgnu-statement-expression-from-macro-expansion.
#define V(expr)                                                \
    __extension__({                                            \
        auto&& _v_result = (expr);                             \
        REQUIRE(static_cast<bool>(_v_result));                 \
        static_cast<decltype(_v_result)&&>(_v_result).value(); \
    })

// For void Expected results.
#define VOK(expr) REQUIRE(static_cast<bool>(expr))

// MmapArena-backed module initialization.
struct TestContext {
    MmapArena arena;
    Module mod;

    bool init() {
        if (!arena.init(4096)) return false;
        mod.name = lit("test.rut");
        mod.arena = &arena;

        static constexpr u32 kMaxFuncs = 8;
        mod.functions = arena.alloc_array<Function>(kMaxFuncs);
        if (!mod.functions) {
            arena.destroy();
            return false;
        }
        mod.func_count = 0;
        mod.func_cap = kMaxFuncs;
        static constexpr u32 kMaxStructs = 64;
        mod.struct_defs = arena.alloc_array<StructDef*>(kMaxStructs);
        if (!mod.struct_defs) {
            arena.destroy();
            return false;
        }
        mod.struct_count = 0;
        mod.struct_cap = kMaxStructs;
        return true;
    }

    void destroy() { arena.destroy(); }
};

TEST(RirVerifier, Fnv32AndFnv64VerifyOperandAndResultTypes) {
    for (const auto op : ::safecpp::checked_index_range<2>::constant<2>()) {
        TestContext tc;
        REQUIRE(tc.init());
        Builder b;
        b.init(&tc.mod);
        auto* fn = V(b.create_function(lit("fnv"), lit("/"), 'G'));
        auto entry = V(b.create_block(fn, lit("entry")));
        b.set_insert_point(fn, entry);
        auto text = V(b.emit_const_str(lit("foobar")));
        auto num = V(b.emit_const_i32(7));
        CHECK_FALSE(b.emit_fnv32(num).has_value());
        CHECK_FALSE(b.emit_fnv64(num).has_value());
        if (op.value() == 0)
            V(b.emit_fnv32(text));
        else
            V(b.emit_fnv64(text));
        VOK(b.emit_ret_status(200));
        REQUIRE(verify_function(fn).ok);

        auto& inst = fn->entry()->insts[2];
        const auto saved = inst;
        for (const auto forgery : ::safecpp::checked_index_range<4>::constant<4>()) {
            inst = saved;
            if (forgery.value() == 0) inst.operand_count = 0;
            if (forgery.value() == 1) inst.operands[0] = num;
            if (forgery.value() == 2) inst.operands[0] = kNoValue;
            if (forgery.value() == 3) inst.result = text;
            CHECK_FALSE(verify_function(fn).ok);
        }
        inst = saved;
        CHECK(verify_function(fn).ok);
        tc.destroy();
    }
}

TEST(RirVerifier, InternalHttpRaceRequiresExactAggregateResumeShape) {
    TestContext ctx;
    REQUIRE(ctx.init());
    Builder b;
    b.init(&ctx.mod);
    auto* fn = V(b.create_function(lit("race"), lit("/race"), 'G'));
    auto entry = V(b.create_block(fn, lit("entry")));
    auto resume = V(b.create_block(fn, lit("resume")));
    auto arm0 = V(b.create_block(fn, lit("arm0")));
    auto arm1 = V(b.create_block(fn, lit("arm1")));
    auto* str = V(b.make_type(TypeKind::Str));
    auto* i32_ty = V(b.make_type(TypeKind::I32));
    auto* opt_str = V(b.make_type(TypeKind::Optional, str));
    FieldDef fields[3] = {
        {lit("outcome"), i32_ty}, {lit("winner"), i32_ty}, {lit("reply"), opt_str}};
    auto* sd = V(b.create_struct(lit("HttpRace"), fields, 3));
    auto* aggregate = V(b.make_type(TypeKind::Struct, nullptr, sd));
    fn->yield_count = 1;
    fn->yield_payload = ctx.arena.alloc_array<decltype(+*fn->yield_payload)>(1);
    fn->yield_kinds = ctx.arena.alloc_array<u8>(1);
    fn->yield_arm_masks = ctx.arena.alloc_array<u8>(1);
    REQUIRE(fn->yield_payload && fn->yield_kinds && fn->yield_arm_masks);
    fn->yield_payload[0] = 0;
    fn->yield_kinds[0] = 0xff;
    fn->yield_arm_masks[0] = 0;
    fn->has_explicit_resume_blocks = true;
    fn->resume_blocks[0] = entry.id;
    fn->resume_blocks[1] = resume.id;

    b.set_insert_point(fn, entry);
    auto p0 = V(b.emit_const_str(
        lit(R"({"address":"127.0.0.1","serverName":"localhost","caFile":"/ca.pem","path":"/"})")));
    auto r0 = V(b.emit_const_str(lit("{}")));
    auto t0 = V(b.emit_const_i32(100));
    auto p1 = V(b.emit_const_str(
        lit(R"({"address":"127.0.0.1","serverName":"localhost","caFile":"/ca.pem","path":"/"})")));
    auto r1 = V(b.emit_const_str(lit("{}")));
    auto t1 = V(b.emit_const_i32(100));
    ValueId args[6] = {p0, r0, t0, p1, r1, t1};
    auto race = V(b.emit_yield_http_race(aggregate, args, 6, 0xff, 0, 1));
    b.set_insert_point(fn, resume);
    auto outcome = V(b.emit_struct_field(race, lit("outcome"), i32_ty));
    auto winner = V(b.emit_struct_field(race, lit("winner"), i32_ty));
    V(b.emit_struct_field(race, lit("reply"), opt_str));
    auto zero = V(b.emit_const_i32(0));
    auto winner_zero = V(b.emit_cmp(Opcode::CmpEq, winner, zero));
    VOK(b.emit_br(winner_zero, arm0, arm1));
    b.set_insert_point(fn, arm0);
    VOK(b.emit_ret_status(204));
    b.set_insert_point(fn, arm1);
    VOK(b.emit_ret_status(503));

    CHECK(verify_function(fn).ok);
    VerifyOptions disabled{};
    disabled.allow_unlowered_http_race = false;
    CHECK_FALSE(verify_function(fn, 0, disabled).ok);
    VerifyOptions internal{};
    internal.allow_unlowered_http_race = true;
    const auto checked = verify_function(fn, 0, internal);
    CHECK(checked.ok);
    CHECK_EQ(checked.summary.reachable_block_count, 4u);

    auto& entry_block = fn->blocks[entry.id];
    auto& resume_block = fn->blocks[resume.id];
    auto& race_inst = entry_block.insts[instruction_fixture_index(entry_block, 1u)];
    auto expect_internal = [&](VerifyIssueCode code) {
        const auto result = verify_function(fn, 0, internal);
        CHECK_FALSE(result.ok);
        CHECK_EQ(result.issue.code, code);
    };
    const auto saved_race = race_inst;
    race_inst.operands[0] = {test::checked_test_sum(fn->value_count, 1u)};
    expect_internal(VerifyIssueCode::UnsupportedYieldTerminator);
    race_inst = saved_race;
    const Type* saved_operand_type = fn->values[p0.id].type;
    fn->values[p0.id].type = i32_ty;
    expect_internal(VerifyIssueCode::UnsupportedYieldTerminator);
    fn->values[p0.id].type = saved_operand_type;
    Type forged_str{TypeKind::Str, i32_ty, nullptr};
    fn->values[p0.id].type = &forged_str;
    expect_internal(VerifyIssueCode::UnsupportedYieldTerminator);
    fn->values[p0.id].type = saved_operand_type;
    const Value saved_input_def = fn->values[p0.id];
    fn->values[p0.id].def_inst = instruction_fixture_index(entry_block, 1u);
    expect_internal(VerifyIssueCode::UnsupportedYieldTerminator);
    fn->values[p0.id] = saved_input_def;
    const Value saved_result_def = fn->values[race.id];
    fn->values[race.id].def_inst = instruction_fixture_index(entry_block, 2u);
    expect_internal(VerifyIssueCode::YieldMetadataMismatch);
    fn->values[race.id] = saved_result_def;
    const Type* saved_reply_type = sd->fields()[2].type;
    sd->fields()[2].type = nullptr;
    expect_internal(VerifyIssueCode::UnsupportedYieldTerminator);
    sd->fields()[2].type = saved_reply_type;
    const Type* saved_field_type = resume_block.insts[0].imm.struct_ref.type;
    resume_block.insts[0].imm.struct_ref.type = nullptr;
    expect_internal(VerifyIssueCode::YieldMetadataMismatch);
    resume_block.insts[0].imm.struct_ref.type = saved_field_type;
    race_inst.imm.i64_val = 1LL << 48;
    expect_internal(VerifyIssueCode::UnsupportedYieldTerminator);
    race_inst = saved_race;
    race_inst.operand_count = 3;
    race_inst.imm.i64_val = 60001LL | (1LL << 32);
    expect_internal(VerifyIssueCode::UnsupportedYieldTerminator);
    race_inst = saved_race;
    race_inst.imm.i64_val = 1LL | (2LL << 24) | (1LL << 32);
    expect_internal(VerifyIssueCode::UnsupportedYieldTerminator);
    race_inst = saved_race;
    const auto timer_kind = jit::YieldKind::Timer;
    static_assert(sizeof(timer_kind) == sizeof(fn->yield_kinds[0]));
    __builtin_memcpy(&fn->yield_kinds[0], &timer_kind, sizeof(fn->yield_kinds[0]));
    expect_internal(VerifyIssueCode::YieldMetadataMismatch);
    fn->yield_kinds[0] = 0xff;
    race_inst.imm.i64_val = (0xffLL << 24) | (2LL << 32);
    expect_internal(VerifyIssueCode::InvalidYieldNextState);
    race_inst = saved_race;
    const auto saved_resume = fn->resume_blocks[1];
    fn->resume_blocks[1] = entry.id;
    expect_internal(VerifyIssueCode::YieldMetadataMismatch);
    fn->resume_blocks[1] = saved_resume;
    const Str saved_field_name = resume_block.insts[1].imm.struct_ref.name;
    resume_block.insts[1].imm.struct_ref.name = lit("outcome");
    expect_internal(VerifyIssueCode::YieldMetadataMismatch);
    resume_block.insts[1].imm.struct_ref.name = saved_field_name;
    const auto saved_terminal_operands = resume_block.insts[5].operand_count;
    const ValueId saved_terminal_operand = resume_block.insts[5].operands[0];
    resume_block.insts[5].operand_count = 1;
    resume_block.insts[5].operands[0] = race;
    expect_internal(VerifyIssueCode::YieldMetadataMismatch);
    resume_block.insts[5].operand_count = saved_terminal_operands;
    resume_block.insts[5].operands[0] = saved_terminal_operand;
    CHECK(verify_function(fn, 0, internal).ok);
    const auto saved_terminal = resume_block.insts[5];
    resume_block.insts[5].op = Opcode::Jmp;
    resume_block.insts[5].imm.block_targets[0] = resume;
    expect_internal(VerifyIssueCode::UnreachableBlock);
    resume_block.insts[5] = saved_terminal;
    CHECK(verify_function(fn, 0, internal).ok);
    ctx.destroy();
}

TEST(RirLiveness, CompactWordBoundaries) {
    for (u32 candidate_count : {63u, 64u, 65u}) {
        TestContext ctx;
        REQUIRE(ctx.init());
        checked_index_range<65> candidate_range;
        REQUIRE(checked_index_range<65>::try_make(candidate_count, &candidate_range));

        Function fn{};
        fn.blocks = ctx.arena.alloc_array<Block>(2);
        fn.block_count = 2;
        fn.block_cap = 2;
        fn.values = ctx.arena.alloc_array<Value>(candidate_count);
        fn.value_count = candidate_count;
        fn.value_cap = candidate_count;
        REQUIRE(fn.blocks && fn.values);
        const auto entry_capacity = test::checked_test_sum(candidate_count, 1u);
        const auto call_capacity = test::checked_test_sum(candidate_count, 2u);
        fn.blocks[0] = {BlockId{0}, lit("entry"), nullptr, entry_capacity, entry_capacity};
        fn.blocks[1] = {BlockId{1}, lit("call"), nullptr, call_capacity, call_capacity};
        fn.blocks[0].insts = ctx.arena.alloc_array<Instruction>(entry_capacity);
        fn.blocks[1].insts = ctx.arena.alloc_array<Instruction>(call_capacity);
        REQUIRE(fn.blocks[0].insts && fn.blocks[1].insts);

        for (const auto i : candidate_range) {
            auto& definition = fn.blocks[0].insts[i.index()];
            definition = {};
            definition.op = Opcode::ConstI32;
            definition.result = ValueId{i.to<decltype(ValueId::id)>()};
            fn.values[i.index()] = {nullptr, BlockId{0}, i.to<decltype(Value::def_inst)>()};
        }
        auto& jump = fn.blocks[0].insts[candidate_count];
        jump = {};
        jump.op = Opcode::Jmp;
        jump.result = kNoValue;
        jump.imm.block_targets[0] = BlockId{1};

        auto& call = fn.blocks[1].insts[0];
        call = {};
        call.op = Opcode::JsonOp;
        call.result = kNoValue;
        call.imm.i32_val = i32(json::Op::HttpCall);
        for (const auto i : candidate_range) {
            auto& use = fn.blocks[1].insts[(i + range_constant<1>()).index()];
            use = {};
            use.op = Opcode::ReqSetHeader;
            use.result = kNoValue;
            use.operand_count = 1;
            use.operands[0] = ValueId{i.to<decltype(ValueId::id)>()};
        }
        auto& ret = fn.blocks[1].insts[entry_capacity];
        ret = {};
        ret.op = Opcode::RetStatus;
        ret.result = kNoValue;

        u32 saved[65]{};
        REQUIRE(rir::call_live_values(fn, ctx.arena, saved));
        for (const auto i : candidate_range) CHECK_EQ(saved[i.index()], 1u);
        ctx.destroy();
    }
}

TEST(RirLiveness, BranchBuildsBothSuccessorEdges) {
    TestContext ctx;
    REQUIRE(ctx.init());

    Function fn{};
    fn.block_count = 3;
    fn.block_cap = 3;
    fn.blocks = ctx.arena.alloc_array<Block>(3);
    REQUIRE(fn.blocks);
    for (const auto i : checked_index_range<3>::constant<3>()) {
        fn.blocks[i.index()] = {BlockId{i.to<decltype(BlockId::id)>()},
                                lit("branch"),
                                ctx.arena.alloc_array<Instruction>(1),
                                1,
                                1};
        REQUIRE(fn.blocks[i.index()].insts);
        fn.blocks[i.index()].insts[0] = {};
        fn.blocks[i.index()].insts[0].result = kNoValue;
    }
    fn.blocks[0].insts[0].op = Opcode::Br;
    fn.blocks[0].insts[0].imm.block_targets[0] = BlockId{1};
    fn.blocks[0].insts[0].imm.block_targets[1] = BlockId{2};
    fn.blocks[1].insts[0].op = Opcode::RetStatus;
    fn.blocks[2].insts[0].op = Opcode::RetStatus;

    call_liveness_detail::Region regions[3]{};
    call_liveness_detail::Region* work[3]{};
    REQUIRE(call_liveness_detail::build_regions(fn, regions, work));
    CHECK_EQ(regions[0].successors[0], &regions[1]);
    CHECK_EQ(regions[0].successors[1], &regions[2]);
    REQUIRE(regions[1].predecessors);
    REQUIRE(regions[2].predecessors);
    CHECK_EQ(regions[1].predecessors->source, &regions[0]);
    CHECK_EQ(regions[2].predecessors->source, &regions[0]);
    ctx.destroy();
}

// ── Type System Tests ───────────────────────────────────────────────

TEST(RirTypes, PrimitiveTypes) {
    TestContext ctx;
    REQUIRE(ctx.init());

    Builder b;
    b.init(&ctx.mod);

    auto* t_bool = V(b.make_type(TypeKind::Bool));
    auto* t_str = V(b.make_type(TypeKind::Str));
    auto* t_i32 = V(b.make_type(TypeKind::I32));

    CHECK_EQ(static_cast<u8>(t_bool->kind), static_cast<u8>(TypeKind::Bool));
    CHECK_EQ(static_cast<u8>(t_str->kind), static_cast<u8>(TypeKind::Str));
    CHECK_EQ(static_cast<u8>(t_i32->kind), static_cast<u8>(TypeKind::I32));
    CHECK(t_bool->inner == nullptr);

    ctx.destroy();
}

TEST(RirTypes, OptionalType) {
    TestContext ctx;
    REQUIRE(ctx.init());

    Builder b;
    b.init(&ctx.mod);

    auto* t_str = V(b.make_type(TypeKind::Str));
    auto* t_opt_str = V(b.make_type(TypeKind::Optional, t_str));

    CHECK_EQ(static_cast<u8>(t_opt_str->kind), static_cast<u8>(TypeKind::Optional));
    CHECK(t_opt_str->inner == t_str);
    CHECK_EQ(static_cast<u8>(t_opt_str->inner->kind), static_cast<u8>(TypeKind::Str));

    ctx.destroy();
}

TEST(RirTypes, StructType) {
    TestContext ctx;
    REQUIRE(ctx.init());

    Builder b;
    b.init(&ctx.mod);

    auto* t_str = V(b.make_type(TypeKind::Str));
    FieldDef fields[2] = {{lit("id"), t_str}, {lit("role"), t_str}};
    auto* sd = V(b.create_struct(lit("User"), fields, 2));

    CHECK(sd->name.eq(lit("User")));
    CHECK_EQ(sd->field_count, 2u);
    CHECK(sd->fields()[0].name.eq(lit("id")));
    CHECK(sd->fields()[1].name.eq(lit("role")));

    ctx.destroy();
}

// ── Builder Tests ───────────────────────────────────────────────────

TEST(RirBuilder, CreateFunctionAndBlocks) {
    TestContext ctx;
    REQUIRE(ctx.init());

    Builder b;
    b.init(&ctx.mod);

    auto* fn = V(b.create_function(lit("handle_get_users_id"), lit("/users/:id"), 1));
    CHECK(fn->name.eq(lit("handle_get_users_id")));
    CHECK_EQ(ctx.mod.func_count, 1u);

    auto entry = V(b.create_block(fn, lit("entry")));
    auto blk1 = V(b.create_block(fn, lit("block_check")));

    CHECK_EQ(entry.id, 0u);
    CHECK_EQ(blk1.id, 1u);
    CHECK_EQ(fn->block_count, 2u);

    ctx.destroy();
}

TEST(RirBuilder, ConstantInstructions) {
    TestContext ctx;
    REQUIRE(ctx.init());

    Builder b;
    b.init(&ctx.mod);

    auto* fn = V(b.create_function(lit("test_fn"), lit("/test"), 1));
    auto entry = V(b.create_block(fn, lit("entry")));
    b.set_insert_point(fn, entry);

    auto v0 = V(b.emit_const_str(lit("hello"), {1, 0}));
    auto v1 = V(b.emit_const_i32(42, {2, 0}));
    auto v2 = V(b.emit_const_bool(true, {3, 0}));
    auto v3 = V(b.emit_const_duration(300, {4, 0}));

    CHECK_EQ(v0.id, 0u);
    CHECK_EQ(v1.id, 1u);
    CHECK_EQ(v2.id, 2u);
    CHECK_EQ(v3.id, 3u);

    CHECK_EQ(fn->value_count, 4u);
    CHECK_EQ(fn->entry()->inst_count, 4u);

    auto& inst0 = fn->entry()->insts[0];
    CHECK_EQ(static_cast<u8>(inst0.op), static_cast<u8>(Opcode::ConstStr));
    CHECK(inst0.imm.str_val.eq(lit("hello")));
    CHECK_EQ(inst0.loc.line, 1u);

    auto& inst1 = fn->entry()->insts[1];
    CHECK_EQ(inst1.imm.i32_val, 42);

    ctx.destroy();
}

TEST(RirBuilder, RequestAccess) {
    TestContext ctx;
    REQUIRE(ctx.init());

    Builder b;
    b.init(&ctx.mod);

    auto* fn = V(b.create_function(lit("test_fn"), lit("/test"), 1));
    auto entry = V(b.create_block(fn, lit("entry")));
    b.set_insert_point(fn, entry);

    auto v_hdr = V(b.emit_req_header(lit("Authorization"), {1, 0}));
    auto v_param = V(b.emit_req_param(lit("id"), {2, 0}));
    auto v_method = V(b.emit_req_method({3, 0}));

    CHECK_EQ(static_cast<u8>(fn->values[v_hdr.id].type->kind), static_cast<u8>(TypeKind::Optional));
    CHECK_EQ(static_cast<u8>(fn->values[v_hdr.id].type->inner->kind),
             static_cast<u8>(TypeKind::Str));
    CHECK_EQ(static_cast<u8>(fn->values[v_param.id].type->kind), static_cast<u8>(TypeKind::Str));
    CHECK_EQ(static_cast<u8>(fn->values[v_method.id].type->kind),
             static_cast<u8>(TypeKind::Method));

    ctx.destroy();
}

TEST(RirBuilder, InitClearsCachedCacheGetOptionalType) {
    TestContext first;
    TestContext second;
    REQUIRE(first.init());
    REQUIRE(second.init());

    Builder b;
    b.init(&first.mod);
    auto* first_fn = V(b.create_function(lit("first"), lit("/first"), 1));
    auto first_entry = V(b.create_block(first_fn, lit("entry")));
    b.set_insert_point(first_fn, first_entry);
    auto first_get = V(b.emit_cache_get(0, V(b.emit_req_remote_addr())));
    const Type* first_type = first_fn->values[first_get.id].type;

    b.init(&second.mod);
    auto* second_fn = V(b.create_function(lit("second"), lit("/second"), 1));
    auto second_entry = V(b.create_block(second_fn, lit("entry")));
    b.set_insert_point(second_fn, second_entry);
    auto second_get = V(b.emit_cache_get(0, V(b.emit_req_remote_addr())));
    const Type* second_type = second_fn->values[second_get.id].type;

    CHECK(first_type != second_type);
    CHECK_EQ(static_cast<u8>(second_type->kind), static_cast<u8>(TypeKind::Optional));
    CHECK_EQ(static_cast<u8>(second_type->inner->kind), static_cast<u8>(TypeKind::I64));

    first.destroy();
    second.destroy();
}

TEST(RirBuilder, BinaryOperations) {
    TestContext ctx;
    REQUIRE(ctx.init());

    Builder b;
    b.init(&ctx.mod);

    auto* fn = V(b.create_function(lit("test_fn"), lit("/test"), 1));
    auto entry = V(b.create_block(fn, lit("entry")));
    b.set_insert_point(fn, entry);

    auto v0 = V(b.emit_const_str(lit("Bearer ")));
    auto v1_opt = V(b.emit_req_header(lit("Authorization")));
    auto* t_s = V(b.make_type(TypeKind::Str));
    auto v1 = V(b.emit_opt_unwrap(v1_opt, t_s));
    auto v2 = V(b.emit_str_has_prefix(v1, v0));

    CHECK_EQ(static_cast<u8>(fn->values[v2.id].type->kind), static_cast<u8>(TypeKind::Bool));

    // Insts: const.str, req.header, opt.unwrap, str.has_prefix
    auto& inst = fn->entry()->insts[3];
    CHECK_EQ(inst.operand_count, 2u);
    CHECK_EQ(inst.operands[0].id, v1.id);
    CHECK_EQ(inst.operands[1].id, v0.id);

    ctx.destroy();
}

TEST(RirBuilder, Terminators) {
    TestContext ctx;
    REQUIRE(ctx.init());

    Builder b;
    b.init(&ctx.mod);

    auto* fn = V(b.create_function(lit("test_fn"), lit("/test"), 1));
    auto entry = V(b.create_block(fn, lit("entry")));
    auto then_blk = V(b.create_block(fn, lit("then")));
    auto else_blk = V(b.create_block(fn, lit("else")));

    b.set_insert_point(fn, entry);
    auto cond = V(b.emit_const_bool(true));
    VOK(b.emit_br(cond, then_blk, else_blk));

    b.set_insert_point(fn, then_blk);
    VOK(b.emit_ret_status(200));

    b.set_insert_point(fn, else_blk);
    VOK(b.emit_ret_status(404));

    auto* term = fn->entry()->terminator();
    REQUIRE(term != nullptr);
    CHECK_EQ(static_cast<u8>(term->op), static_cast<u8>(Opcode::Br));
    CHECK(term->is_terminator());
    CHECK_EQ(term->imm.block_targets[0].id, then_blk.id);
    CHECK_EQ(term->imm.block_targets[1].id, else_blk.id);

    ctx.destroy();
}

TEST(RirBuilder, RetStatusPacksOnlyTheThreeLowFields) {
    TestContext ctx;
    REQUIRE(ctx.init());

    Builder b;
    b.init(&ctx.mod);
    auto* fn = V(b.create_function(lit("test_fn"), lit("/test"), 1));
    auto entry = V(b.create_block(fn, lit("entry")));
    b.set_insert_point(fn, entry);
    VOK(b.emit_ret_status(0x12345, {}, 0xffff, 0xffff));

    auto* term = fn->entry()->terminator();
    REQUIRE(term != nullptr);
    CHECK_EQ(term->imm.i64_val, 0x0000ffffffff2345LL);

    ctx.destroy();
}

TEST(RirBuilder, YieldCountsStates) {
    TestContext ctx;
    REQUIRE(ctx.init());

    Builder b;
    b.init(&ctx.mod);

    auto* fn = V(b.create_function(lit("test_fn"), lit("/test"), 1));
    auto entry = V(b.create_block(fn, lit("entry")));
    b.set_insert_point(fn, entry);

    CHECK_EQ(fn->yield_count, 0u);

    V(b.emit_yield_http_get(lit("http://auth/verify"), kNoValue));
    CHECK_EQ(fn->yield_count, 1u);

    ctx.destroy();
}

TEST(RirBuilder, VariadicStrInterpolate) {
    TestContext ctx;
    REQUIRE(ctx.init());

    Builder b;
    b.init(&ctx.mod);

    auto* fn = V(b.create_function(lit("test_fn"), lit("/test"), 1));
    auto entry = V(b.create_block(fn, lit("entry")));
    b.set_insert_point(fn, entry);

    ValueId parts[5];
    parts[0] = V(b.emit_const_str(lit("GET")));
    parts[1] = V(b.emit_const_str(lit(" ")));
    parts[2] = V(b.emit_const_str(lit("/users")));
    parts[3] = V(b.emit_const_str(lit(" ")));
    parts[4] = V(b.emit_const_str(lit("HTTP/1.1")));

    auto result = V(b.emit_str_interpolate(parts, 5));
    CHECK(result != kNoValue);

    auto& inst = fn->entry()->insts[5];
    CHECK_EQ(inst.operand_count, 5u);
    CHECK_EQ(inst.operand(0).id, parts[0].id);
    CHECK_EQ(inst.operand(1).id, parts[1].id);
    CHECK_EQ(inst.operand(2).id, parts[2].id);
    CHECK_EQ(inst.operand(3).id, parts[3].id);
    CHECK_EQ(inst.operand(4).id, parts[4].id);

    ctx.destroy();
}

// ── Integration Test: simplified DESIGN.md auth example ─────────────
// Based on §11.2.3 but simplified: omits block_check_exp/
// block_reject_401_expired, and models claims as Optional(str)
// rather than Optional(Struct(Claims)). Tests the builder's ability
// to construct a realistic multi-block handler, not exact fidelity.

TEST(RirIntegration, AuthHandlerFromDesignDoc) {
    TestContext ctx;
    REQUIRE(ctx.init());

    Builder b;
    b.init(&ctx.mod);

    auto* fn = V(b.create_function(lit("handle_get_users_id"), lit("/users/:id"), 1));

    auto entry = V(b.create_block(fn, lit("entry")));
    auto blk_check_prefix = V(b.create_block(fn, lit("block_check_prefix")));
    auto blk_decode_jwt = V(b.create_block(fn, lit("block_decode_jwt")));
    auto blk_check_role = V(b.create_block(fn, lit("block_check_role")));
    auto blk_auth_ok = V(b.create_block(fn, lit("block_auth_ok")));
    auto blk_proxy = V(b.create_block(fn, lit("block_proxy")));
    auto blk_reject_401 = V(b.create_block(fn, lit("block_reject_401")));
    auto blk_reject_403 = V(b.create_block(fn, lit("block_reject_403")));
    auto blk_reject_429 = V(b.create_block(fn, lit("block_reject_429")));

    // entry
    b.set_insert_point(fn, entry);
    auto token = V(b.emit_req_header(lit("Authorization"), {42, 0}));
    auto is_nil = V(b.emit_opt_is_nil(token, {42, 0}));
    VOK(b.emit_br(is_nil, blk_reject_401, blk_check_prefix, {42, 0}));

    // block_check_prefix — unwrap Optional(str) before string ops
    b.set_insert_point(fn, blk_check_prefix);
    auto* t_str_early = V(b.make_type(TypeKind::Str));
    auto token_str = V(b.emit_opt_unwrap(token, t_str_early, {43, 0}));
    auto bearer = V(b.emit_const_str(lit("Bearer ")));
    auto has_pfx = V(b.emit_str_has_prefix(token_str, bearer, {43, 0}));
    VOK(b.emit_br(has_pfx, blk_decode_jwt, blk_reject_401, {43, 0}));

    // block_decode_jwt
    b.set_insert_point(fn, blk_decode_jwt);
    auto* t_str = V(b.make_type(TypeKind::Str));
    // For this IR test, model decoded JWT claims via the X-Claims request header,
    // treated as Optional(Str) rather than invoking a dedicated jwt_decode built-in.
    auto claims = V(b.emit_req_header(lit("X-Claims"), {45, 0}));
    auto claims_nil = V(b.emit_opt_is_nil(claims, {45, 0}));
    VOK(b.emit_br(claims_nil, blk_reject_401, blk_check_role, {45, 0}));

    // block_check_role — unwrap Optional(Str), compare to expected role
    b.set_insert_point(fn, blk_check_role);
    auto role = V(b.emit_opt_unwrap(claims, t_str, {46, 0}));
    auto role_lit = V(b.emit_const_str(lit("user"), {46, 0}));
    auto role_ok = V(b.emit_cmp(Opcode::CmpEq, role, role_lit, {46, 0}));
    VOK(b.emit_br(role_ok, blk_auth_ok, blk_reject_403, {46, 0}));

    // block_auth_ok — in real code would extract Claims.sub; simplified for test
    b.set_insert_point(fn, blk_auth_ok);
    auto sub = V(b.emit_const_str(lit("user-123")));
    VOK(b.emit_req_set_header(lit("X-User-ID"), sub));
    auto remote_addr = V(b.emit_req_remote_addr());
    auto* t_i64 = V(b.make_type(TypeKind::I64));
    auto prev_opt = V(b.emit_cache_get(0, remote_addr));
    auto prev = V(b.emit_opt_unwrap(prev_opt, t_i64));
    auto next = V(b.emit_arith(Opcode::Add, prev, V(b.emit_const_i64(1))));
    (void)V(b.emit_cache_set(0, remote_addr, next));
    auto limit = V(b.emit_const_i64(100));
    auto over = V(b.emit_cmp(Opcode::CmpGt, next, limit));
    VOK(b.emit_br(over, blk_reject_429, blk_proxy));

    // block_proxy
    b.set_insert_point(fn, blk_proxy);
    auto id = V(b.emit_req_param(lit("id")));
    VOK(b.emit_req_set_header(lit("X-User-ID"), id));
    auto upstream = V(b.emit_const_i32(0));  // upstream id 0
    VOK(b.emit_ret_forward(upstream));

    // Rejection blocks.
    b.set_insert_point(fn, blk_reject_401);
    VOK(b.emit_ret_status(401));
    b.set_insert_point(fn, blk_reject_403);
    VOK(b.emit_ret_status(403));
    b.set_insert_point(fn, blk_reject_429);
    VOK(b.emit_ret_status(429));

    // Verify structure.
    CHECK_EQ(fn->block_count, 9u);
    CHECK_EQ(fn->yield_count, 0u);
    CHECK_EQ(fn->entry()->inst_count, 3u);
    auto* term = fn->entry()->terminator();
    CHECK(term->is_terminator());
    CHECK_EQ(static_cast<u8>(term->op), static_cast<u8>(Opcode::Br));
    CHECK_EQ(fn->blocks[blk_reject_401.id].inst_count, 1u);
    CHECK_EQ(fn->blocks[blk_reject_403.id].inst_count, 1u);
    CHECK_EQ(fn->blocks[blk_reject_429.id].inst_count, 1u);

    char print_buf[4096];
    PrintBuf pb;
    pb.init(print_buf, sizeof(print_buf), -1);
    print_function(pb, *fn);

    ctx.destroy();
}

// ── Printer Tests ───────────────────────────────────────────────────

TEST(RirPrinter, DecimalScratchBoundariesAndOutputOverflow) {
    char output[128]{};
    PrintBuf printer;
    printer.init(output, sizeof(output), -1);
    printer.put_u32(UINT32_MAX);
    printer.put(' ');
    printer.put_i32(INT32_MIN);
    printer.put(' ');
    printer.put_i64(INT64_MIN);
    printer.put(' ');
    printer.put_i64(INT64_MAX);
    printer.put(' ');
    printer.put_i64(0);
    REQUIRE_FALSE(printer.overflow);
    CHECK((Str{output, printer.len})
              .eq(lit_str("4294967295 -2147483648 -9223372036854775808 9223372036854775807 0")));
    char small[4] = {'z', 'z', 'z', 'z'};
    printer.init(small, 3, -1);
    printer.put_i64(INT64_MIN);
    CHECK(printer.overflow);
    CHECK_EQ(printer.len, 3u);
    CHECK((Str{small, printer.len}).eq(lit_str("-92")));
    CHECK_EQ(small[3], 'z');

    char text[8]{};
    printer.init(text, sizeof(text), -1);
    printer.put_str(nullptr, -1);
    printer.put_str(nullptr, 0);
    printer.put_str("first", 5);
    CHECK_FALSE(printer.overflow);
    CHECK((Str{text, printer.len}).eq(lit_str("first")));
}

TEST(RirPrinter, WideIntegerRangePrintsExactLimits) {
    constexpr __int128 kMin = canonical_int_min(IntStorage::Int);
    constexpr __int128 kMax = canonical_int_max(IntStorage::Int);
    Type type{TypeKind::Int, nullptr, nullptr, make_int_range(kMin, kMax, IntStorage::Int), true};
    char output[128]{};
    PrintBuf printer;
    printer.init(output, sizeof(output), -1);
    print_type(printer, &type);
    CHECK(
        (Str{output, printer.len}.eq(lit_str("int<-170141183460469231731687303715884105728..."
                                             "170141183460469231731687303715884105727>"))));
    CHECK_FALSE(printer.overflow);
}

TEST(RirPrinter, OpcodeNames) {
    char buf_data[256];
    PrintBuf buf;
    buf.init(buf_data, sizeof(buf_data), -1);

    print_opcode(buf, Opcode::ReqHeader);
    CHECK_EQ(buf.len, 10u);
    Str got0 = {buf.data, buf.len};
    CHECK(got0.eq(lit("req.header")));

    buf.len = 0;
    print_opcode(buf, Opcode::CmpEq);
    Str got1 = {buf.data, buf.len};
    CHECK(got1.eq(lit("cmp.eq")));

    buf.len = 0;
    print_opcode(buf, Opcode::Fnv32);
    Str got_fnv32 = {buf.data, buf.len};
    CHECK(got_fnv32.eq(lit("hash.fnv32")));

    buf.len = 0;
    print_opcode(buf, Opcode::Fnv64);
    Str got_fnv64 = {buf.data, buf.len};
    CHECK(got_fnv64.eq(lit("hash.fnv64")));

    buf.len = 0;
    print_opcode(buf, Opcode::ReqSetTargetTransform);
    Str got_transform = {buf.data, buf.len};
    CHECK(got_transform.eq(lit("req.set_target_transform")));

    buf.len = 0;
    print_opcode(buf, Opcode::YieldHttpGet);
    Str got2 = {buf.data, buf.len};
    CHECK(got2.eq(lit("yield.http_get")));
}

TEST(RirPrinter, FnvInstructionsPrintUnaryOperand) {
    TestContext ctx;
    REQUIRE(ctx.init());
    Builder b;
    b.init(&ctx.mod);
    auto* fn = V(b.create_function(lit("fnv_print"), lit("/"), 'G'));
    auto entry = V(b.create_block(fn, lit("entry")));
    b.set_insert_point(fn, entry);
    auto text = V(b.emit_const_str(lit("foobar")));
    auto hash = V(b.emit_fnv32(text));
    VOK(b.emit_ret_status(hash));
    REQUIRE(verify_function(fn).ok);

    char output[256];
    PrintBuf buf{};
    buf.init(output, sizeof(output), -1);
    print_instruction(buf, fn->entry()->insts[1], *fn);
    const std::string printed(output, buf.len);
    CHECK(printed.find("hash.fnv32") != std::string::npos);
    CHECK(printed.find("%0") != std::string::npos);
    ctx.destroy();
}

TEST(RirPrinter, TargetTransformInstructionPrintsImmediateInFunction) {
    TestContext ctx;
    REQUIRE(ctx.init());
    Builder b;
    b.init(&ctx.mod);
    auto* fn = V(b.create_function(lit("target_transform"), lit("/api"), 'G'));
    auto entry = V(b.create_block(fn, lit("entry")));
    b.set_insert_point(fn, entry);
    VOK(b.emit_req_set_target_transform(1));

    char print_data[512];
    PrintBuf pb;
    pb.init(print_data, sizeof(print_data), -1);
    print_function(pb, *fn);
    Str output{pb.data, pb.len};
    const Str expected = lit("req.set_target_transform 1");
    bool found = false;
    found = fixture_contains(output, expected);
    CHECK(found);

    // A directly forged negative immediate must remain visible in complete
    // function output instead of being treated as an absent transform.
    fn->entry()->insts[0].imm.i32_val = -1;
    pb.len = 0;
    print_function(pb, *fn);
    output = {pb.data, pb.len};
    const Str forged = lit("req.set_target_transform -1");
    found = false;
    found = fixture_contains(output, forged);
    CHECK(found);
    ctx.destroy();
}

TEST(RirRedirect, BuilderVerifierAndPrinterRejectInvalidIds) {
    TestContext ctx;
    REQUIRE(ctx.init());
    Builder b;
    b.init(&ctx.mod);
    auto* fn = V(b.create_function(lit("redirect"), lit("/api"), 0));
    auto entry = V(b.create_block(fn, lit("entry")));
    b.set_insert_point(fn, entry);
    CHECK_FALSE(static_cast<bool>(b.emit_ret_redirect(0)));
    VOK(b.emit_ret_redirect(65535));
    auto verify = verify_function(fn);
    REQUIRE(verify.ok);
    CHECK_EQ(fn->entry()->terminator()->op, Opcode::RetRedirect);
    CHECK_EQ(fn->entry()->terminator()->imm.i32_val, 65535);

    char data[512];
    PrintBuf pb;
    pb.init(data, sizeof(data), -1);
    print_function(pb, *fn);
    const Str output{pb.data, pb.len};
    const Str expected = lit("ret.redirect 65535");
    bool found = false;
    found = fixture_contains(output, expected);
    CHECK(found);

    fn->entry()->insts[instruction_fixture_index(*fn->entry(), 1u)].imm.i32_val = 0;
    verify = verify_function(fn);
    CHECK_FALSE(verify.ok);
    CHECK_EQ(verify.issue.code, VerifyIssueCode::InvalidRedirectPolicyId);
    fn->entry()->insts[instruction_fixture_index(*fn->entry(), 1u)].imm.i32_val = -1;
    verify = verify_function(fn);
    CHECK_FALSE(verify.ok);
    CHECK_EQ(verify.issue.code, VerifyIssueCode::InvalidRedirectPolicyId);
    ctx.destroy();
}

TEST(RirPrinter, TypeNames) {
    TestContext ctx;
    REQUIRE(ctx.init());

    Builder b;
    b.init(&ctx.mod);

    char buf_data[256];
    PrintBuf buf;
    buf.init(buf_data, sizeof(buf_data), -1);

    auto* t_str = V(b.make_type(TypeKind::Str));
    print_type(buf, t_str);
    Str got_str = {buf.data, buf.len};
    CHECK(got_str.eq(lit("str")));

    buf.len = 0;
    auto* t_opt = V(b.make_type(TypeKind::Optional, t_str));
    print_type(buf, t_opt);
    Str got_opt = {buf.data, buf.len};
    CHECK(got_opt.eq(lit("Optional(str)")));

    ctx.destroy();
}

TEST(RirBuilder, InstructionIsTerminator) {
    Instruction inst{};

    inst.op = Opcode::ConstI32;
    CHECK(!inst.is_terminator());
    CHECK(!inst.is_yield());

    inst.op = Opcode::Br;
    CHECK(inst.is_terminator());
    CHECK(!inst.is_yield());

    inst.op = Opcode::YieldHttpGet;
    CHECK(inst.is_terminator());
    CHECK(inst.is_yield());
}

TEST(RirVerifier, AcceptsReturnAndBranchRouteGraph) {
    TestContext ctx;
    REQUIRE(ctx.init());

    Builder b;
    b.init(&ctx.mod);

    auto* fn = V(b.create_function(lit("test_fn"), lit("/test"), 1));
    auto entry = V(b.create_block(fn, lit("entry")));
    auto ok = V(b.create_block(fn, lit("ok")));
    auto reject = V(b.create_block(fn, lit("reject")));

    b.set_insert_point(fn, entry);
    auto cond = V(b.emit_const_bool(true));
    VOK(b.emit_br(cond, ok, reject));

    b.set_insert_point(fn, ok);
    VOK(b.emit_ret_status(204));

    b.set_insert_point(fn, reject);
    VOK(b.emit_ret_status(403));

    auto result = verify_function(fn);
    REQUIRE(result.ok);
    CHECK_EQ(result.summary.block_count, 3u);
    CHECK_EQ(result.summary.reachable_block_count, 3u);
    CHECK_EQ(result.summary.terminal_block_count, 2u);
    CHECK_EQ(result.summary.branch_edge_count, 2u);
    CHECK_EQ(result.summary.yield_count, 0u);

    ctx.destroy();
}

TEST(RirVerifier, RejectsMissingTerminator) {
    TestContext ctx;
    REQUIRE(ctx.init());

    Builder b;
    b.init(&ctx.mod);

    auto* fn = V(b.create_function(lit("test_fn"), lit("/test"), 1));
    auto entry = V(b.create_block(fn, lit("entry")));
    b.set_insert_point(fn, entry);
    V(b.emit_const_i32(1));

    auto result = verify_function(fn);
    REQUIRE(!result.ok);
    CHECK_EQ(static_cast<u8>(result.issue.code),
             static_cast<u8>(VerifyIssueCode::MissingTerminator));
    CHECK_EQ(result.issue.block_index, entry.id);

    ctx.destroy();
}

TEST(RirVerifier, RejectsInvalidBranchTarget) {
    TestContext ctx;
    REQUIRE(ctx.init());

    Builder b;
    b.init(&ctx.mod);

    auto* fn = V(b.create_function(lit("test_fn"), lit("/test"), 1));
    auto entry = V(b.create_block(fn, lit("entry")));
    auto ok = V(b.create_block(fn, lit("ok")));
    auto reject = V(b.create_block(fn, lit("reject")));

    b.set_insert_point(fn, entry);
    auto cond = V(b.emit_const_bool(true));
    VOK(b.emit_br(cond, ok, reject));
    fn->blocks[entry.id].insts[1].imm.block_targets[1] = BlockId{99};

    b.set_insert_point(fn, ok);
    VOK(b.emit_ret_status(204));

    b.set_insert_point(fn, reject);
    VOK(b.emit_ret_status(403));

    auto result = verify_function(fn);
    REQUIRE(!result.ok);
    CHECK_EQ(static_cast<u8>(result.issue.code),
             static_cast<u8>(VerifyIssueCode::InvalidBranchTarget));
    CHECK_EQ(result.issue.block_index, entry.id);
    CHECK_EQ(result.issue.target_index, 99u);

    ctx.destroy();
}

TEST(RirVerifier, RejectsYieldCountMismatch) {
    TestContext ctx;
    REQUIRE(ctx.init());

    Builder b;
    b.init(&ctx.mod);

    auto* fn = V(b.create_function(lit("test_fn"), lit("/test"), 1));
    auto entry = V(b.create_block(fn, lit("entry")));
    u32 payloads[2] = {50, 100};
    u8 kinds[2] = {static_cast<u8>(jit::YieldKind::Timer), static_cast<u8>(jit::YieldKind::Timer)};
    VOK(b.set_yield_payload(fn, payloads, 2, kinds));

    b.set_insert_point(fn, entry);
    VOK(b.emit_yield_event(static_cast<u8>(jit::YieldKind::Timer), 50, 1));

    auto result = verify_function(fn);
    REQUIRE(!result.ok);
    CHECK_EQ(static_cast<u8>(result.issue.code),
             static_cast<u8>(VerifyIssueCode::YieldCountMismatch));
    CHECK_EQ(result.issue.inst_index, 1u);
    CHECK_EQ(result.issue.target_index, 2u);

    ctx.destroy();
}

TEST(RirVerifier, RejectsMissingYieldArmMaskMetadata) {
    TestContext ctx;
    REQUIRE(ctx.init());

    Builder b;
    b.init(&ctx.mod);

    auto* fn = V(b.create_function(lit("test_fn"), lit("/test"), 1));
    auto entry = V(b.create_block(fn, lit("entry")));
    auto resume = V(b.create_block(fn, lit("resume")));

    u32 payloads[1] = {50};
    u8 kinds[1] = {static_cast<u8>(jit::YieldKind::Timer)};
    VOK(b.set_yield_payload(fn, payloads, 1, kinds));
    fn->yield_arm_masks = nullptr;
    BlockId resume_blocks[2] = {entry, resume};
    VOK(b.set_explicit_resume_blocks(fn, resume_blocks, 2));

    b.set_insert_point(fn, entry);
    VOK(b.emit_yield_event(static_cast<u8>(jit::YieldKind::Timer), 50, 1));

    b.set_insert_point(fn, resume);
    VOK(b.emit_ret_status(204));

    auto result = verify_function(fn);
    REQUIRE(!result.ok);
    CHECK_EQ(static_cast<u8>(result.issue.code),
             static_cast<u8>(VerifyIssueCode::MissingYieldMetadata));

    ctx.destroy();
}

TEST(RirVerifier, RejectsNonLoweredYieldTerminator) {
    TestContext ctx;
    REQUIRE(ctx.init());

    Builder b;
    b.init(&ctx.mod);

    auto* fn = V(b.create_function(lit("test_fn"), lit("/test"), 1));
    auto entry = V(b.create_block(fn, lit("entry")));

    b.set_insert_point(fn, entry);
    V(b.emit_yield_http_get(lit("http://auth/verify"), kNoValue));

    u32 payloads[1] = {0};
    u8 kinds[1] = {static_cast<u8>(jit::YieldKind::HttpGet)};
    VOK(b.set_yield_payload(fn, payloads, 1, kinds));

    auto result = verify_function(fn);
    REQUIRE(!result.ok);
    CHECK_EQ(static_cast<u8>(result.issue.code),
             static_cast<u8>(VerifyIssueCode::UnsupportedYieldTerminator));
    CHECK_EQ(result.issue.block_index, entry.id);
    CHECK_EQ(result.issue.target_index, static_cast<u32>(Opcode::YieldHttpGet));

    ctx.destroy();
}

TEST(RirVerifier, TreatsExplicitYieldResumeBlockAsReachable) {
    TestContext ctx;
    REQUIRE(ctx.init());

    Builder b;
    b.init(&ctx.mod);

    auto* fn = V(b.create_function(lit("test_fn"), lit("/test"), 1));
    auto entry = V(b.create_block(fn, lit("entry")));
    auto resume = V(b.create_block(fn, lit("resume")));

    u32 payloads[1] = {50};
    u8 kinds[1] = {static_cast<u8>(jit::YieldKind::Timer)};
    VOK(b.set_yield_payload(fn, payloads, 1, kinds));
    BlockId resume_blocks[2] = {entry, resume};
    VOK(b.set_explicit_resume_blocks(fn, resume_blocks, 2));

    b.set_insert_point(fn, entry);
    VOK(b.emit_yield_event(static_cast<u8>(jit::YieldKind::Timer), 50, 1));

    b.set_insert_point(fn, resume);
    VOK(b.emit_ret_status(204));

    auto result = verify_function(fn);
    REQUIRE(result.ok);
    CHECK_EQ(result.summary.reachable_block_count, 2u);
    CHECK_EQ(result.summary.branch_edge_count, 1u);

    ctx.destroy();
}

TEST(RirVerifier, AcceptsExplicitStateZeroPreludeThatReachesEntry) {
    TestContext ctx;
    REQUIRE(ctx.init());

    Builder b;
    b.init(&ctx.mod);

    auto* fn = V(b.create_function(lit("test_fn"), lit("/test"), 1));
    auto entry = V(b.create_block(fn, lit("entry")));
    auto prelude = V(b.create_block(fn, lit("prelude")));
    auto resume = V(b.create_block(fn, lit("resume")));

    u32 payloads[1] = {50};
    u8 kinds[1] = {static_cast<u8>(jit::YieldKind::Timer)};
    VOK(b.set_yield_payload(fn, payloads, 1, kinds));
    BlockId resume_blocks[2] = {prelude, resume};
    VOK(b.set_explicit_resume_blocks(fn, resume_blocks, 2));

    b.set_insert_point(fn, prelude);
    VOK(b.emit_jmp(entry));

    b.set_insert_point(fn, entry);
    VOK(b.emit_yield_event(static_cast<u8>(jit::YieldKind::Timer), 50, 1));

    b.set_insert_point(fn, resume);
    VOK(b.emit_ret_status(204));

    auto result = verify_function(fn);
    REQUIRE(result.ok);
    CHECK_EQ(result.summary.reachable_block_count, 3u);
    CHECK_EQ(result.summary.branch_edge_count, 2u);

    ctx.destroy();
}

TEST(RirVerifier, RejectsExplicitResumeStateZeroThatSkipsEntry) {
    TestContext ctx;
    REQUIRE(ctx.init());

    Builder b;
    b.init(&ctx.mod);

    auto* fn = V(b.create_function(lit("test_fn"), lit("/test"), 1));
    auto entry = V(b.create_block(fn, lit("entry")));
    auto resume = V(b.create_block(fn, lit("resume")));

    u32 payloads[1] = {50};
    u8 kinds[1] = {static_cast<u8>(jit::YieldKind::Timer)};
    VOK(b.set_yield_payload(fn, payloads, 1, kinds));
    BlockId resume_blocks[2] = {entry, resume};
    VOK(b.set_explicit_resume_blocks(fn, resume_blocks, 2));
    fn->resume_blocks[0] = resume.id;

    b.set_insert_point(fn, entry);
    VOK(b.emit_yield_event(static_cast<u8>(jit::YieldKind::Timer), 50, 1));

    b.set_insert_point(fn, resume);
    VOK(b.emit_ret_status(204));

    auto result = verify_function(fn);
    REQUIRE(!result.ok);
    CHECK_EQ(static_cast<u8>(result.issue.code),
             static_cast<u8>(VerifyIssueCode::UnreachableBlock));
    CHECK_EQ(result.issue.block_index, entry.id);

    ctx.destroy();
}

TEST(RirVerifier, RejectsNonExplicitStateZeroThatSkipsEntry) {
    TestContext ctx;
    REQUIRE(ctx.init());

    Builder b;
    b.init(&ctx.mod);

    auto* fn = V(b.create_function(lit("test_fn"), lit("/test"), 1));
    auto entry = V(b.create_block(fn, lit("entry")));
    auto stale_entry = V(b.create_block(fn, lit("stale_entry")));
    auto terminal = V(b.create_block(fn, lit("terminal")));

    u32 payloads[1] = {50};
    u8 kinds[1] = {static_cast<u8>(jit::YieldKind::Timer)};
    VOK(b.set_yield_payload(fn, payloads, 1, kinds));
    VOK(b.set_state_zero_entry_resume(fn, terminal, stale_entry));

    b.set_insert_point(fn, entry);
    VOK(b.emit_yield_event(static_cast<u8>(jit::YieldKind::Timer), 50, 1));

    b.set_insert_point(fn, stale_entry);
    VOK(b.emit_ret_status(202));

    b.set_insert_point(fn, terminal);
    VOK(b.emit_ret_status(204));

    auto result = verify_function(fn);
    REQUIRE(!result.ok);
    CHECK_EQ(static_cast<u8>(result.issue.code),
             static_cast<u8>(VerifyIssueCode::UnreachableBlock));
    CHECK_EQ(result.issue.block_index, entry.id);

    ctx.destroy();
}

TEST(RirVerifier, RejectsYieldWithoutResumeMapping) {
    TestContext ctx;
    REQUIRE(ctx.init());

    Builder b;
    b.init(&ctx.mod);

    auto* fn = V(b.create_function(lit("test_fn"), lit("/test"), 1));
    auto entry = V(b.create_block(fn, lit("entry")));

    u32 payloads[1] = {50};
    u8 kinds[1] = {static_cast<u8>(jit::YieldKind::Timer)};
    VOK(b.set_yield_payload(fn, payloads, 1, kinds));

    b.set_insert_point(fn, entry);
    VOK(b.emit_yield_event(static_cast<u8>(jit::YieldKind::Timer), 50, 1));

    auto result = verify_function(fn);
    REQUIRE(!result.ok);
    CHECK_EQ(static_cast<u8>(result.issue.code),
             static_cast<u8>(VerifyIssueCode::MissingYieldResumeMapping));

    ctx.destroy();
}

TEST(RirVerifier, RejectsInvalidYieldNextState) {
    TestContext ctx;
    REQUIRE(ctx.init());

    Builder b;
    b.init(&ctx.mod);

    auto* fn = V(b.create_function(lit("test_fn"), lit("/test"), 1));
    auto entry = V(b.create_block(fn, lit("entry")));
    auto resume = V(b.create_block(fn, lit("resume")));

    u32 payloads[1] = {50};
    u8 kinds[1] = {static_cast<u8>(jit::YieldKind::Timer)};
    VOK(b.set_yield_payload(fn, payloads, 1, kinds));
    BlockId resume_blocks[2] = {entry, resume};
    VOK(b.set_explicit_resume_blocks(fn, resume_blocks, 2));

    b.set_insert_point(fn, entry);
    VOK(b.emit_yield_event(static_cast<u8>(jit::YieldKind::Timer), 50, 1));
    fn->blocks[entry.id].insts[0].imm.i64_val =
        (static_cast<i64>(jit::YieldKind::Timer) << 48) | (static_cast<i64>(2) << 32) | 50;

    b.set_insert_point(fn, resume);
    VOK(b.emit_ret_status(204));

    auto result = verify_function(fn);
    REQUIRE(!result.ok);
    CHECK_EQ(static_cast<u8>(result.issue.code),
             static_cast<u8>(VerifyIssueCode::InvalidYieldNextState));
    CHECK_EQ(result.issue.target_index, 2u);

    ctx.destroy();
}

TEST(RirVerifier, RejectsInvalidEncodedYieldKind) {
    TestContext ctx;
    REQUIRE(ctx.init());

    Builder b;
    b.init(&ctx.mod);

    auto* fn = V(b.create_function(lit("test_fn"), lit("/test"), 1));
    auto entry = V(b.create_block(fn, lit("entry")));
    auto resume = V(b.create_block(fn, lit("resume")));

    u32 payloads[1] = {50};
    u8 kinds[1] = {static_cast<u8>(jit::YieldKind::Timer)};
    VOK(b.set_yield_payload(fn, payloads, 1, kinds));
    BlockId resume_blocks[2] = {entry, resume};
    VOK(b.set_explicit_resume_blocks(fn, resume_blocks, 2));

    b.set_insert_point(fn, entry);
    VOK(b.emit_yield_event(static_cast<u8>(jit::YieldKind::Timer), 50, 1));
    fn->blocks[entry.id].insts[0].imm.i64_val = (i64{99} << 48) | (i64{1} << 32) | 50;

    b.set_insert_point(fn, resume);
    VOK(b.emit_ret_status(204));

    auto result = verify_function(fn);
    REQUIRE(!result.ok);
    CHECK_EQ(static_cast<u8>(result.issue.code),
             static_cast<u8>(VerifyIssueCode::InvalidYieldKind));
    CHECK_EQ(result.issue.target_index, 99u);

    ctx.destroy();
}

TEST(RirVerifier, RejectsUnsupportedLoweredYieldKind) {
    TestContext ctx;
    REQUIRE(ctx.init());

    Builder b;
    b.init(&ctx.mod);

    auto* fn = V(b.create_function(lit("test_fn"), lit("/test"), 1));
    auto entry = V(b.create_block(fn, lit("entry")));
    auto resume = V(b.create_block(fn, lit("resume")));

    u32 payloads[1] = {50};
    u8 kinds[1] = {static_cast<u8>(jit::YieldKind::HttpPost)};
    VOK(b.set_yield_payload(fn, payloads, 1, kinds));
    BlockId resume_blocks[2] = {entry, resume};
    VOK(b.set_explicit_resume_blocks(fn, resume_blocks, 2));

    b.set_insert_point(fn, entry);
    VOK(b.emit_yield_event(static_cast<u8>(jit::YieldKind::HttpPost), 50, 1));

    b.set_insert_point(fn, resume);
    VOK(b.emit_ret_status(204));

    auto result = verify_function(fn);
    REQUIRE(!result.ok);
    CHECK_EQ(static_cast<u8>(result.issue.code),
             static_cast<u8>(VerifyIssueCode::InvalidYieldKind));
    CHECK_EQ(result.issue.target_index, static_cast<u32>(jit::YieldKind::HttpPost));

    ctx.destroy();
}

TEST(RirVerifier, SupportsRuntimeDownstreamSendYield) {
    TestContext ctx;
    REQUIRE(ctx.init());

    Builder b;
    b.init(&ctx.mod);

    auto* fn = V(b.create_function(lit("test_fn"), lit("/test"), 1));
    auto entry = V(b.create_block(fn, lit("entry")));
    auto resume = V(b.create_block(fn, lit("resume")));

    u32 payloads[1] = {0};
    u8 kinds[1] = {static_cast<u8>(jit::YieldKind::Send)};
    VOK(b.set_yield_payload(fn, payloads, 1, kinds));
    BlockId resume_blocks[2] = {entry, resume};
    VOK(b.set_explicit_resume_blocks(fn, resume_blocks, 2));

    b.set_insert_point(fn, entry);
    VOK(b.emit_yield_event(static_cast<u8>(jit::YieldKind::Send), 0, 1));

    b.set_insert_point(fn, resume);
    VOK(b.emit_ret_status(204));

    auto result = verify_function(fn);
    REQUIRE(result.ok);

    ctx.destroy();
}

TEST(RirVerifier, RejectsUpstreamConnectYieldWithoutTargetPayload) {
    TestContext ctx;
    REQUIRE(ctx.init());

    Builder b;
    b.init(&ctx.mod);

    auto* fn = V(b.create_function(lit("test_fn"), lit("/test"), 1));
    auto entry = V(b.create_block(fn, lit("entry")));
    auto resume = V(b.create_block(fn, lit("resume")));

    u32 payloads[1] = {0};
    u8 kinds[1] = {static_cast<u8>(jit::YieldKind::UpstreamConnect)};
    VOK(b.set_yield_payload(fn, payloads, 1, kinds));
    BlockId resume_blocks[2] = {entry, resume};
    VOK(b.set_explicit_resume_blocks(fn, resume_blocks, 2));

    b.set_insert_point(fn, entry);
    VOK(b.emit_yield_event(static_cast<u8>(jit::YieldKind::UpstreamConnect), 0, 1));

    b.set_insert_point(fn, resume);
    VOK(b.emit_ret_status(204));

    auto result = verify_function(fn);
    REQUIRE(!result.ok);
    CHECK_EQ(static_cast<u8>(result.issue.code),
             static_cast<u8>(VerifyIssueCode::InvalidYieldRuntimeProtocol));
    CHECK_EQ(result.issue.target_index, static_cast<u32>(jit::YieldKind::UpstreamConnect));
    CHECK_EQ(result.issue.detail_index, 0u);

    ctx.destroy();
}

TEST(RirVerifier, RejectsUpstreamIoYieldWithoutTargetPayload) {
    const jit::YieldKind kinds[] = {jit::YieldKind::UpstreamRecv, jit::YieldKind::UpstreamSend};

    for (jit::YieldKind yield_kind : kinds) {
        TestContext ctx;
        REQUIRE(ctx.init());

        Builder b;
        b.init(&ctx.mod);

        auto* fn = V(b.create_function(lit("test_fn"), lit("/test"), 1));
        auto entry = V(b.create_block(fn, lit("entry")));
        auto resume = V(b.create_block(fn, lit("resume")));

        u32 payloads[1] = {0};
        u8 encoded_kinds[1] = {static_cast<u8>(yield_kind)};
        VOK(b.set_yield_payload(fn, payloads, 1, encoded_kinds));
        BlockId resume_blocks[2] = {entry, resume};
        VOK(b.set_explicit_resume_blocks(fn, resume_blocks, 2));

        b.set_insert_point(fn, entry);
        VOK(b.emit_yield_event(static_cast<u8>(yield_kind), 0, 1));

        b.set_insert_point(fn, resume);
        VOK(b.emit_ret_status(204));

        auto result = verify_function(fn);
        REQUIRE(!result.ok);
        CHECK_EQ(static_cast<u8>(result.issue.code),
                 static_cast<u8>(VerifyIssueCode::InvalidYieldRuntimeProtocol));
        CHECK_EQ(result.issue.target_index, static_cast<u32>(yield_kind));
        CHECK_EQ(result.issue.detail_index, 0u);

        ctx.destroy();
    }
}

TEST(RirVerifier, RuntimeProtocolModelClassifiesSchedulableUpstreamYield) {
    auto check =
        VerifyRuntimeProtocolModel::check_yield(static_cast<u8>(jit::YieldKind::UpstreamRecv), 2);
    REQUIRE(check.ok);
    CHECK_EQ(static_cast<u8>(check.reason), static_cast<u8>(VerifyRuntimeProtocolReason::Ok));
    CHECK_EQ(static_cast<u8>(check.pending_op),
             static_cast<u8>(VerifyRuntimePendingOp::UpstreamRecv));
    CHECK_EQ(static_cast<u8>(check.callback_slot),
             static_cast<u8>(VerifyRuntimeCallbackSlot::UpstreamRecv));
}

TEST(RirVerifier, RuntimeProtocolModelMapsConnectToUpstreamSendSlot) {
    auto check = VerifyRuntimeProtocolModel::check_yield(
        static_cast<u8>(jit::YieldKind::UpstreamConnect), 1);
    REQUIRE(check.ok);
    CHECK_EQ(static_cast<u8>(check.pending_op),
             static_cast<u8>(VerifyRuntimePendingOp::UpstreamConnect));
    CHECK_EQ(static_cast<u8>(check.callback_slot),
             static_cast<u8>(VerifyRuntimeCallbackSlot::UpstreamSend));
}

TEST(RirVerifier, RuntimeProtocolModelAddsFailureTransitionForUpstreamYield) {
    auto check = VerifyRuntimeProtocolModel::check_yield(
        static_cast<u8>(jit::YieldKind::UpstreamConnect), 1);
    REQUIRE(check.ok);
    CHECK(check.submit_transition);
    CHECK(check.completion_transition);
    CHECK(check.fail_closed_transition);
    CHECK_EQ(static_cast<u8>(check.pending_op),
             static_cast<u8>(VerifyRuntimePendingOp::UpstreamConnect));
    CHECK_EQ(static_cast<u8>(check.callback_slot),
             static_cast<u8>(VerifyRuntimeCallbackSlot::UpstreamSend));
}

TEST(RirVerifier, RuntimeProtocolModelMarksTimerSchedulingFailureClosed) {
    auto check =
        VerifyRuntimeProtocolModel::check_yield(static_cast<u8>(jit::YieldKind::Timer), 50);
    REQUIRE(check.ok);
    CHECK(check.submit_transition);
    CHECK(check.completion_transition);
    CHECK(check.fail_closed_transition);
    CHECK_EQ(check.submit_transition_count, 1u);
    CHECK_EQ(check.completion_transition_count, 1u);
    CHECK_EQ(check.fail_closed_transition_count, 1u);
    CHECK_EQ(static_cast<u8>(check.pending_op), static_cast<u8>(VerifyRuntimePendingOp::Timer));
    CHECK_EQ(static_cast<u8>(check.callback_slot),
             static_cast<u8>(VerifyRuntimeCallbackSlot::HandlerTimer));
}

TEST(RirVerifier, RuntimeProtocolModelCountsTimedAnyTimerAndRecvTransitions) {
    auto check = VerifyRuntimeProtocolModel::check_yield(static_cast<u8>(jit::YieldKind::Any), 25);
    REQUIRE(check.ok);
    CHECK(check.submit_transition);
    CHECK(check.completion_transition);
    CHECK(check.fail_closed_transition);
    CHECK_EQ(check.submit_transition_count, 2u);
    CHECK_EQ(check.completion_transition_count, 2u);
    CHECK_EQ(check.fail_closed_transition_count, 2u);
    CHECK_EQ(static_cast<u8>(check.pending_op),
             static_cast<u8>(VerifyRuntimePendingOp::DownstreamRecv));
    CHECK_EQ(static_cast<u8>(check.callback_slot),
             static_cast<u8>(VerifyRuntimeCallbackSlot::DownstreamRecv));
    CHECK_EQ(static_cast<u8>(check.secondary_pending_op),
             static_cast<u8>(VerifyRuntimePendingOp::Timer));
    CHECK_EQ(static_cast<u8>(check.secondary_callback_slot),
             static_cast<u8>(VerifyRuntimeCallbackSlot::HandlerTimer));
}

TEST(RirVerifier, RuntimeProtocolModelReportsDownstreamSendYield) {
    auto check = VerifyRuntimeProtocolModel::check_yield(static_cast<u8>(jit::YieldKind::Send), 0);
    REQUIRE(check.ok);
    CHECK_EQ(static_cast<u8>(check.reason), static_cast<u8>(VerifyRuntimeProtocolReason::Ok));
    CHECK_EQ(static_cast<u8>(check.pending_op),
             static_cast<u8>(VerifyRuntimePendingOp::DownstreamSend));
    CHECK_EQ(static_cast<u8>(check.callback_slot),
             static_cast<u8>(VerifyRuntimeCallbackSlot::DownstreamSend));
    CHECK(check.submit_transition);
    CHECK(check.completion_transition);
    CHECK(check.fail_closed_transition);
}

TEST(RirVerifier, RuntimeCallbackSlotMasksRemainDistinct) {
    CHECK_EQ(verify_runtime_callback_slot_mask(VerifyRuntimeCallbackSlot::HandlerTimer),
             static_cast<u8>(1u << 0));
    CHECK_EQ(verify_runtime_callback_slot_mask(VerifyRuntimeCallbackSlot::DownstreamRecv),
             static_cast<u8>(1u << 1));
    CHECK_EQ(verify_runtime_callback_slot_mask(VerifyRuntimeCallbackSlot::DownstreamSend),
             static_cast<u8>(1u << 2));
    CHECK_EQ(verify_runtime_callback_slot_mask(VerifyRuntimeCallbackSlot::UpstreamRecv),
             static_cast<u8>(1u << 3));
    CHECK_EQ(verify_runtime_callback_slot_mask(VerifyRuntimeCallbackSlot::UpstreamSend),
             static_cast<u8>(1u << 4));
    CHECK_EQ(verify_runtime_callback_slot_mask(VerifyRuntimeCallbackSlot::DownstreamSend) &
                 verify_runtime_callback_slot_mask(VerifyRuntimeCallbackSlot::UpstreamRecv),
             0u);
}

TEST(RirVerifier, HandlerAutomatonSummarizesTimerYieldAndTerminal) {
    TestContext ctx;
    REQUIRE(ctx.init());

    Builder b;
    b.init(&ctx.mod);

    auto* fn = V(b.create_function(lit("test_fn"), lit("/test"), 1));
    auto entry = V(b.create_block(fn, lit("entry")));
    auto resume = V(b.create_block(fn, lit("resume")));

    u32 payloads[1] = {50};
    u8 kinds[1] = {static_cast<u8>(jit::YieldKind::Timer)};
    VOK(b.set_yield_payload(fn, payloads, 1, kinds));
    BlockId resume_blocks[2] = {entry, resume};
    VOK(b.set_explicit_resume_blocks(fn, resume_blocks, 2));

    b.set_insert_point(fn, entry);
    VOK(b.emit_yield_event(static_cast<u8>(jit::YieldKind::Timer), 50, 1));

    b.set_insert_point(fn, resume);
    VOK(b.emit_ret_status(204));

    auto result = verify_function(fn);
    REQUIRE(result.ok);

    VerifyHandlerAutomaton automaton{};
    REQUIRE(build_verify_handler_automaton(fn, automaton));
    CHECK_EQ(automaton.node_count, 2u);
    CHECK_EQ(automaton.yield_count, 1u);
    CHECK_EQ(automaton.terminal_count, 1u);
    CHECK_EQ(automaton.edge_count, 1u);
    CHECK_EQ(automaton.runtime_submit_count, 1u);
    CHECK_EQ(automaton.runtime_completion_count, 1u);
    CHECK_EQ(automaton.runtime_fail_closed_count, 1u);
    CHECK_EQ(static_cast<u8>(automaton.nodes[entry.id].kind),
             static_cast<u8>(VerifyHandlerNodeKind::Yield));
    CHECK_EQ(automaton.nodes[entry.id].target_count, 1u);
    CHECK_EQ(automaton.nodes[entry.id].targets[0], resume.id);
    CHECK_EQ(automaton.nodes[entry.id].yield_kind, static_cast<u8>(jit::YieldKind::Timer));
    CHECK_EQ(automaton.nodes[entry.id].yield_payload, 50u);
    CHECK_EQ(automaton.nodes[entry.id].next_state, 1u);
    auto check = verify_handler_automaton(automaton);
    REQUIRE(check.ok);

    ctx.destroy();
}

TEST(RirVerifier, HandlerAutomatonSummarizesTimedAnyAsTimerAndRecv) {
    TestContext ctx;
    REQUIRE(ctx.init());

    Builder b;
    b.init(&ctx.mod);

    auto* fn = V(b.create_function(lit("test_fn"), lit("/test"), 1));
    auto entry = V(b.create_block(fn, lit("entry")));
    auto resume = V(b.create_block(fn, lit("resume")));

    u32 payloads[1] = {25};
    u8 kinds[1] = {static_cast<u8>(jit::YieldKind::Any)};
    VOK(b.set_yield_payload(fn, payloads, 1, kinds));
    BlockId resume_blocks[2] = {entry, resume};
    VOK(b.set_explicit_resume_blocks(fn, resume_blocks, 2));

    b.set_insert_point(fn, entry);
    VOK(b.emit_yield_event(static_cast<u8>(jit::YieldKind::Any), 25, 1));

    b.set_insert_point(fn, resume);
    VOK(b.emit_ret_status(204));

    auto result = verify_function(fn);
    REQUIRE(result.ok);

    VerifyHandlerAutomaton automaton{};
    REQUIRE(build_verify_handler_automaton(fn, automaton));
    CHECK_EQ(automaton.node_count, 2u);
    CHECK_EQ(automaton.yield_count, 1u);
    CHECK_EQ(automaton.terminal_count, 1u);
    CHECK_EQ(automaton.edge_count, 1u);
    CHECK_EQ(automaton.runtime_submit_count, 2u);
    CHECK_EQ(automaton.runtime_completion_count, 2u);
    CHECK_EQ(automaton.runtime_fail_closed_count, 2u);
    CHECK_EQ(static_cast<u8>(automaton.nodes[entry.id].runtime.pending_op),
             static_cast<u8>(VerifyRuntimePendingOp::DownstreamRecv));
    CHECK_EQ(static_cast<u8>(automaton.nodes[entry.id].runtime.callback_slot),
             static_cast<u8>(VerifyRuntimeCallbackSlot::DownstreamRecv));
    CHECK_EQ(static_cast<u8>(automaton.nodes[entry.id].runtime.secondary_pending_op),
             static_cast<u8>(VerifyRuntimePendingOp::Timer));
    CHECK_EQ(static_cast<u8>(automaton.nodes[entry.id].runtime.secondary_callback_slot),
             static_cast<u8>(VerifyRuntimeCallbackSlot::HandlerTimer));
    CHECK_EQ(automaton.nodes[entry.id].wait_arm_mask,
             static_cast<u8>(kWaitEventArmRecv | kWaitEventArmTimer));
    auto runtime_check = verify_handler_runtime_states(automaton);
    REQUIRE(runtime_check.ok);
    CHECK_EQ(runtime_check.runtime_state_count, 2u);
    CHECK_EQ(runtime_check.runtime_transition_count, 5u);

    // Swapping the callbacks preserves both masks but sends each completion
    // to the wrong owner.
    auto& runtime = automaton.nodes[entry.id].runtime;
    runtime.callback_slot = VerifyRuntimeCallbackSlot::HandlerTimer;
    runtime.secondary_callback_slot = VerifyRuntimeCallbackSlot::DownstreamRecv;
    runtime_check = verify_handler_runtime_states(automaton);
    CHECK_FALSE(runtime_check.ok);
    CHECK(runtime_check.issue.code == VerifyHandlerCheckIssueCode::CallbackSlotMismatch);

    ctx.destroy();
}

TEST(RirVerifier, RuntimeStateCheckerRejectsAnyWithMissingDeclaredArm) {
    TestContext ctx;
    REQUIRE(ctx.init());

    Builder b;
    b.init(&ctx.mod);

    auto* fn = V(b.create_function(lit("test_fn"), lit("/test"), 1));
    auto entry = V(b.create_block(fn, lit("entry")));
    auto resume = V(b.create_block(fn, lit("resume")));

    u32 payloads[1] = {25};
    u8 kinds[1] = {static_cast<u8>(jit::YieldKind::Any)};
    u8 arm_masks[1] = {kWaitEventArmTimer};
    VOK(b.set_yield_payload(fn, payloads, 1, kinds, arm_masks));
    BlockId resume_blocks[2] = {entry, resume};
    VOK(b.set_explicit_resume_blocks(fn, resume_blocks, 2));

    b.set_insert_point(fn, entry);
    VOK(b.emit_yield_event(static_cast<u8>(jit::YieldKind::Any), 25, 1));

    b.set_insert_point(fn, resume);
    VOK(b.emit_ret_status(204));

    auto result = verify_function(fn);
    REQUIRE(!result.ok);
    CHECK_EQ(static_cast<u8>(result.issue.code),
             static_cast<u8>(VerifyIssueCode::InvalidRuntimeStateModel));
    CHECK_EQ(result.issue.block_index, entry.id);
    CHECK_EQ(result.issue.target_index, static_cast<u32>(kWaitEventArmTimer));

    VerifyHandlerAutomaton automaton{};
    REQUIRE(build_verify_handler_automaton(fn, automaton));
    auto runtime_check = verify_handler_runtime_states(automaton);
    REQUIRE(!runtime_check.ok);
    CHECK_EQ(static_cast<u8>(runtime_check.issue.code),
             static_cast<u8>(VerifyHandlerCheckIssueCode::WaitArmMaskMismatch));

    ctx.destroy();
}

TEST(RirVerifier, HandlerAutomatonRejectsNonYieldingControlCycle) {
    TestContext ctx;
    REQUIRE(ctx.init());

    Builder b;
    b.init(&ctx.mod);

    auto* fn = V(b.create_function(lit("test_fn"), lit("/test"), 0));
    auto entry = V(b.create_block(fn, lit("entry")));

    b.set_insert_point(fn, entry);
    VOK(b.emit_jmp(entry));

    auto result = verify_function(fn);
    REQUIRE(!result.ok);
    CHECK_EQ(static_cast<u8>(result.issue.code),
             static_cast<u8>(VerifyIssueCode::NonYieldingControlCycle));
    CHECK_EQ(result.issue.block_index, entry.id);
    CHECK_EQ(result.issue.target_index, entry.id);

    VerifyHandlerAutomaton automaton{};
    REQUIRE(build_verify_handler_automaton(fn, automaton));
    CHECK_EQ(automaton.node_count, 1u);
    CHECK_EQ(static_cast<u8>(automaton.nodes[entry.id].kind),
             static_cast<u8>(VerifyHandlerNodeKind::Jump));
    CHECK_EQ(automaton.nodes[entry.id].target_count, 1u);
    CHECK_EQ(automaton.nodes[entry.id].targets[0], entry.id);

    auto check = verify_handler_automaton(automaton);
    REQUIRE(!check.ok);
    CHECK_EQ(static_cast<u8>(check.issue.code),
             static_cast<u8>(VerifyHandlerCheckIssueCode::NonYieldingCycle));
    CHECK_EQ(check.issue.node_index, entry.id);
    CHECK_EQ(check.issue.target_index, entry.id);

    ctx.destroy();
}

TEST(RirVerifier, AcceptsVerifiedBoundedLoopAndRejectsUnboundedOrOverCap) {
    TestContext ctx;
    REQUIRE(ctx.init());

    // Valid bounded loop: iter = Phi(0, Add(iter, 1)), CmpLt(iter, 1024).
    {
        Builder b;
        b.init(&ctx.mod);
        auto* fn = V(b.create_function(lit("bounded_loop"), lit("/loop"), 0));
        auto entry = V(b.create_block(fn, lit("entry")));
        auto header = V(b.create_block(fn, lit("header")));
        auto latch = V(b.create_block(fn, lit("latch")));
        auto exit_blk = V(b.create_block(fn, lit("exit")));

        b.set_insert_point(fn, entry);
        auto zero = V(b.emit_const_i32(0));
        auto one = V(b.emit_const_i32(1));
        auto bound = V(b.emit_const_i32(range_constant<kMaxVerifiedLoopBound>()
                                            .to<decltype(Instruction::Immediate{}.i32_val)>()));
        VOK(b.emit_jmp(header));

        b.set_insert_point(fn, header);
        auto iter = V(b.emit_phi(zero, entry, zero, latch));
        auto cond = V(b.emit_cmp(Opcode::CmpLt, iter, bound));
        VOK(b.emit_br(cond, latch, exit_blk));

        b.set_insert_point(fn, latch);
        auto next = V(b.emit_arith(Opcode::Add, iter, one));
        fn->blocks[header.id].insts[0].operands[1] = next;
        VOK(b.emit_jmp(header));

        b.set_insert_point(fn, exit_blk);
        VOK(b.emit_ret_status(200));

        auto result = verify_function(fn);
        CHECK(result.ok);
    }

    // Bound > kMaxVerifiedLoopBound must be rejected as NonYieldingControlCycle.
    {
        Builder b;
        b.init(&ctx.mod);
        auto* fn = V(b.create_function(lit("overcap_loop"), lit("/over"), 0));
        auto entry = V(b.create_block(fn, lit("entry")));
        auto header = V(b.create_block(fn, lit("header")));
        auto latch = V(b.create_block(fn, lit("latch")));
        auto exit_blk = V(b.create_block(fn, lit("exit")));

        b.set_insert_point(fn, entry);
        auto zero = V(b.emit_const_i32(0));
        auto one = V(b.emit_const_i32(1));
        auto bound = V(b.emit_const_i32(range_constant<kMaxVerifiedLoopBound + 1>()
                                            .to<decltype(Instruction::Immediate{}.i32_val)>()));
        VOK(b.emit_jmp(header));

        b.set_insert_point(fn, header);
        auto iter = V(b.emit_phi(zero, entry, zero, latch));
        auto cond = V(b.emit_cmp(Opcode::CmpLt, iter, bound));
        VOK(b.emit_br(cond, latch, exit_blk));

        b.set_insert_point(fn, latch);
        auto next = V(b.emit_arith(Opcode::Add, iter, one));
        fn->blocks[header.id].insts[0].operands[1] = next;
        VOK(b.emit_jmp(header));

        b.set_insert_point(fn, exit_blk);
        VOK(b.emit_ret_status(200));

        auto result = verify_function(fn);
        REQUIRE(!result.ok);
        CHECK_EQ(result.issue.code, VerifyIssueCode::NonYieldingControlCycle);
    }

    ctx.destroy();
}

TEST(RirVerifier, RejectsYieldingCycleEvenWithOptionalTerminalExit) {
    TestContext ctx;
    REQUIRE(ctx.init());
    Builder b;
    b.init(&ctx.mod);
    auto* fn = V(b.create_function(lit("test_fn"), lit("/test"), 1));
    auto entry = V(b.create_block(fn, lit("entry")));
    auto resume = V(b.create_block(fn, lit("resume")));
    auto done = V(b.create_block(fn, lit("done")));
    u32 payloads[] = {25};
    u8 kinds[] = {static_cast<u8>(jit::YieldKind::Timer)};
    VOK(b.set_yield_payload(fn, payloads, 1, kinds));
    BlockId resumes[] = {entry, resume};
    VOK(b.set_explicit_resume_blocks(fn, resumes, 2));
    b.set_insert_point(fn, entry);
    VOK(b.emit_yield_event(kinds[0], 25, 1));
    b.set_insert_point(fn, resume);
    auto condition = V(b.emit_const_bool(true));
    VOK(b.emit_br(condition, entry, done));
    b.set_insert_point(fn, done);
    VOK(b.emit_ret_status(204));
    const auto checked = verify_function(fn);
    CHECK_FALSE(checked.ok);
    CHECK_EQ(checked.issue.code, VerifyIssueCode::HandlerLivelock);
    CHECK(checked.issue.trace_count >= 3);
    CHECK(checked.issue.cycle_start < checked.issue.trace_count);
    char buffer[512]{};
    PrintBuf text{};
    text.init(buffer, sizeof(buffer), -1);
    format_verify_result(text, checked);
    CHECK(std::string(buffer, text.len).find("cycle:") != std::string::npos);
    ctx.destroy();
}

TEST(RirVerifier, ConcurrentSearchLimitIsNotVerificationSuccess) {
    TestContext ctx;
    REQUIRE(ctx.init());
    Builder b;
    b.init(&ctx.mod);
    auto* fn = V(b.create_function(lit("test_fn"), lit("/test"), 1));
    auto entry = V(b.create_block(fn, lit("entry")));
    auto resume = V(b.create_block(fn, lit("resume")));
    u32 payloads[] = {25};
    u8 kinds[] = {static_cast<u8>(jit::YieldKind::Timer)};
    VOK(b.set_yield_payload(fn, payloads, 1, kinds));
    BlockId resumes[] = {entry, resume};
    VOK(b.set_explicit_resume_blocks(fn, resumes, 2));
    b.set_insert_point(fn, entry);
    VOK(b.emit_yield_event(kinds[0], 25, 1));
    b.set_insert_point(fn, resume);
    VOK(b.emit_ret_status(204));
    VerifyOptions options{};
    options.concurrency_limits.states = 1;
    CHECK_EQ(verify_function(fn, 0, options).issue.code,
             VerifyIssueCode::ConcurrentVerificationLimit);
    // Enough states for the route, but not for the completion/cancel model.
    options.concurrency_limits.states = 3;
    CHECK_EQ(verify_function(fn, 0, options).issue.code,
             VerifyIssueCode::ConcurrentVerificationLimit);
    CHECK(verify_function(fn).ok);
    ctx.destroy();
}

TEST(RirVerifier, PeerContractDetectsReceiveBeforeSendInGeneratedHandler) {
    for (const auto recv_first : ::safecpp::checked_index_range<2>::constant<2>()) {
        TestContext ctx;
        REQUIRE(ctx.init());
        Builder b;
        b.init(&ctx.mod);
        auto* fn = V(b.create_function(lit("exchange"), lit("/exchange"), 1));
        BlockId blocks[] = {V(b.create_block(fn, lit("connect"))),
                            V(b.create_block(fn, lit("first"))),
                            V(b.create_block(fn, lit("second"))),
                            V(b.create_block(fn, lit("done")))};
        u32 payloads[] = {1, 1, 1};
        u8 kinds[] = {static_cast<u8>(jit::YieldKind::UpstreamConnect),
                      std::to_underlying(recv_first.to<unsigned>() ? jit::YieldKind::UpstreamRecv
                                                                   : jit::YieldKind::UpstreamSend),
                      std::to_underlying(recv_first.to<unsigned>() ? jit::YieldKind::UpstreamSend
                                                                   : jit::YieldKind::UpstreamRecv)};
        VOK(b.set_yield_payload(fn, payloads, 3, kinds));
        VOK(b.set_explicit_resume_blocks(fn, blocks, 4));
        for (const auto i : ::safecpp::checked_index_range<3>::constant<3>()) {
            b.set_insert_point(fn, blocks[i.index()]);
            VOK(b.emit_yield_event(
                kinds[i.index()], 1, test::checked_test_sum<u16>(i.to<unsigned>(), 1u)));
        }
        b.set_insert_point(fn, blocks[3]);
        VOK(b.emit_ret_status(204));

        // The server produces a reply only after seeing a submitted send.
        // Its two actions run independently of handler resume scheduling.
        verify::Action peer_actions[2]{};
        peer_actions[0].from = 0;
        peer_actions[0].to = 1;
        peer_actions[0].guard_set = 1;
        peer_actions[0].clear = 1;
        peer_actions[0].set = 2;
        peer_actions[1].from = 1;
        peer_actions[1].to = 2;
        peer_actions[1].guard_clear = 2;
        verify::Model peer{};
        peer.actor_count = 1;
        peer.actors[0] = {3, 0, 2};
        peer.actions = peer_actions;
        peer.action_count = 2;
        peer.terminal_clear = 3;
        VerifyPeerBinding bindings[] = {{blocks[0].id, 0, 0, 0},
                                        {blocks[recv_first.to<unsigned>() ? 2 : 1].id, 1, 0, 0},
                                        {blocks[recv_first.to<unsigned>() ? 1 : 2].id, 0, 2, 2}};
        VerifyPeerEnvironment environment{0, &peer, bindings, 3};
        VerifyOptions options{};
        options.environment = &environment;
        const auto result = verify_function(fn, 0, options);
        if (recv_first.to<unsigned>()) {
            CHECK_FALSE(result.ok);
            CHECK_EQ(result.issue.code, VerifyIssueCode::HandlerDeadlock);
            CHECK_EQ(result.issue.block_index, blocks[1].id);
            CHECK(result.issue.trace_is_protocol);
        } else {
            CHECK(result.ok);
        }
        // No peer behavior is guessed when a contract is absent.
        CHECK(verify_function(fn).ok);
        bindings[1].block_index = bindings[0].block_index;
        CHECK_EQ(verify_function(fn, 0, options).issue.code,
                 VerifyIssueCode::ConcurrentProtocolFailure);
        ctx.destroy();
    }
}

TEST(RirVerifier, PeerContractTimedAnyUsesAlternativeCompletionsAndExactArms) {
    TestContext ctx;
    REQUIRE(ctx.init());
    Builder b;
    b.init(&ctx.mod);
    auto* fn = V(b.create_function(lit("race"), lit("/race"), 1));
    BlockId blocks[] = {V(b.create_block(fn, lit("wait"))), V(b.create_block(fn, lit("done")))};
    u32 payloads[] = {25};
    u8 kinds[] = {static_cast<u8>(jit::YieldKind::Any)};
    VOK(b.set_yield_payload(fn, payloads, 1, kinds));
    VOK(b.set_explicit_resume_blocks(fn, blocks, 2));
    b.set_insert_point(fn, blocks[0]);
    VOK(b.emit_yield_event(kinds[0], 25, 1));
    b.set_insert_point(fn, blocks[1]);
    VOK(b.emit_ret_status(204));

    verify::Action timer{};
    timer.to = 1;
    timer.set = 2;
    verify::Model peer{};
    peer.actor_count = 1;
    peer.actors[0] = {2, 0, 1};
    peer.actions = &timer;
    peer.action_count = 1;
    peer.terminal_clear = 2;
    VerifyPeerBinding binding{};
    binding.block_index = blocks[0].id;
    binding.arm_count = 2;
    binding.arms[0] = {kWaitEventArmRecv, 1, 1};
    binding.arms[1] = {kWaitEventArmTimer, 2, 2};
    VerifyPeerEnvironment environment{0, &peer, &binding, 1};
    VerifyOptions options{};
    options.environment = &environment;
    // Receive can never complete. Timer alone must release the OR wait.
    CHECK(verify_function(fn, 0, options).ok);
    binding.arms[1].completion_set = 4;
    CHECK_EQ(verify_function(fn, 0, options).issue.code, VerifyIssueCode::HandlerDeadlock);
    binding.arms[1].completion_set = 2;
    binding.submit_require_set = 8;
    CHECK_EQ(verify_function(fn, 0, options).issue.code,
             VerifyIssueCode::ConcurrentProtocolFailure);
    binding.submit_require_set = 0;
    const u8 malformed_masks[] = {0, kWaitEventArmRecv, kWaitEventArmUpstreamRecv};
    for (u8 malformed : malformed_masks) {
        binding.arms[1].arm_mask = malformed;
        CHECK_EQ(verify_function(fn, 0, options).issue.code,
                 VerifyIssueCode::ConcurrentProtocolFailure);
    }
    binding.arms[1].arm_mask = kWaitEventArmTimer;
    binding.completion_set = 1;
    CHECK_EQ(verify_function(fn, 0, options).issue.code,
             VerifyIssueCode::ConcurrentProtocolFailure);
    binding.completion_set = 0;
    binding.arm_count = 0;  // no legacy AND interpretation of a multi-arm wait
    CHECK_EQ(verify_function(fn, 0, options).issue.code,
             VerifyIssueCode::ConcurrentProtocolFailure);
    environment.binding_count = 0;
    CHECK_EQ(verify_function(fn, 0, options).issue.code,
             VerifyIssueCode::ConcurrentProtocolFailure);
    environment.require_all_yields_bound = false;
    peer.terminal_clear = 0;
    CHECK(verify_function(fn, 0, options).ok);
    ctx.destroy();
}

TEST(RirVerifier, HandlerAutomatonSummarizesUpstreamFailurePath) {
    TestContext ctx;
    REQUIRE(ctx.init());

    Builder b;
    b.init(&ctx.mod);

    auto* fn = V(b.create_function(lit("test_fn"), lit("/test"), 1));
    auto entry = V(b.create_block(fn, lit("entry")));
    auto resume = V(b.create_block(fn, lit("resume")));

    u32 payloads[1] = {1};
    u8 kinds[1] = {static_cast<u8>(jit::YieldKind::UpstreamConnect)};
    VOK(b.set_yield_payload(fn, payloads, 1, kinds));
    BlockId resume_blocks[2] = {entry, resume};
    VOK(b.set_explicit_resume_blocks(fn, resume_blocks, 2));

    b.set_insert_point(fn, entry);
    VOK(b.emit_yield_event(static_cast<u8>(jit::YieldKind::UpstreamConnect), 1, 1));

    b.set_insert_point(fn, resume);
    VOK(b.emit_ret_status(204));

    auto result = verify_function(fn);
    REQUIRE(result.ok);

    VerifyHandlerAutomaton automaton{};
    REQUIRE(build_verify_handler_automaton(fn, automaton));
    CHECK_EQ(automaton.node_count, 2u);
    CHECK_EQ(automaton.yield_count, 1u);
    CHECK_EQ(automaton.terminal_count, 1u);
    CHECK_EQ(automaton.edge_count, 1u);
    CHECK_EQ(automaton.runtime_submit_count, 1u);
    CHECK_EQ(automaton.runtime_completion_count, 1u);
    CHECK_EQ(automaton.runtime_fail_closed_count, 1u);
    CHECK_EQ(static_cast<u8>(automaton.nodes[entry.id].runtime.pending_op),
             static_cast<u8>(VerifyRuntimePendingOp::UpstreamConnect));
    CHECK_EQ(static_cast<u8>(automaton.nodes[entry.id].runtime.callback_slot),
             static_cast<u8>(VerifyRuntimeCallbackSlot::UpstreamSend));

    ctx.destroy();
}

TEST(RirVerifier, RejectsYieldTerminatorMetadataMismatch) {
    TestContext ctx;
    REQUIRE(ctx.init());

    Builder b;
    b.init(&ctx.mod);

    auto* fn = V(b.create_function(lit("test_fn"), lit("/test"), 1));
    auto entry = V(b.create_block(fn, lit("entry")));
    auto resume = V(b.create_block(fn, lit("resume")));

    u32 payloads[1] = {50};
    u8 kinds[1] = {static_cast<u8>(jit::YieldKind::Timer)};
    VOK(b.set_yield_payload(fn, payloads, 1, kinds));
    BlockId resume_blocks[2] = {entry, resume};
    VOK(b.set_explicit_resume_blocks(fn, resume_blocks, 2));

    b.set_insert_point(fn, entry);
    VOK(b.emit_yield_event(static_cast<u8>(jit::YieldKind::Timer), 75, 1));

    b.set_insert_point(fn, resume);
    VOK(b.emit_ret_status(204));

    auto result = verify_function(fn);
    REQUIRE(!result.ok);
    CHECK_EQ(static_cast<u8>(result.issue.code),
             static_cast<u8>(VerifyIssueCode::YieldMetadataMismatch));
    CHECK_EQ(result.issue.target_index, 1u);

    ctx.destroy();
}

TEST(RirVerifier, RejectsDuplicateYieldNextState) {
    TestContext ctx;
    REQUIRE(ctx.init());

    Builder b;
    b.init(&ctx.mod);

    auto* fn = V(b.create_function(lit("test_fn"), lit("/test"), 1));
    auto entry = V(b.create_block(fn, lit("entry")));
    auto resume1 = V(b.create_block(fn, lit("resume1")));
    auto resume2 = V(b.create_block(fn, lit("resume2")));

    u32 payloads[2] = {50, 100};
    u8 kinds[2] = {static_cast<u8>(jit::YieldKind::Timer), static_cast<u8>(jit::YieldKind::Timer)};
    VOK(b.set_yield_payload(fn, payloads, 2, kinds));
    BlockId resume_blocks[3] = {entry, resume1, resume2};
    VOK(b.set_explicit_resume_blocks(fn, resume_blocks, 3));

    b.set_insert_point(fn, entry);
    VOK(b.emit_yield_event(static_cast<u8>(jit::YieldKind::Timer), 50, 1));

    b.set_insert_point(fn, resume1);
    VOK(b.emit_yield_event(static_cast<u8>(jit::YieldKind::Timer), 100, 2));
    fn->blocks[resume1.id].insts[0].imm.i64_val =
        (static_cast<i64>(jit::YieldKind::Timer) << 48) | (static_cast<i64>(1) << 32) | 100;

    b.set_insert_point(fn, resume2);
    VOK(b.emit_ret_status(204));

    auto result = verify_function(fn);
    REQUIRE(!result.ok);
    CHECK_EQ(static_cast<u8>(result.issue.code),
             static_cast<u8>(VerifyIssueCode::DuplicateYieldNextState));
    CHECK_EQ(result.issue.block_index, resume1.id);
    CHECK_EQ(result.issue.target_index, 1u);

    ctx.destroy();
}

TEST(RirVerifier, RejectsDeadYieldMetadataMismatchWhenReachabilityRelaxed) {
    TestContext ctx;
    REQUIRE(ctx.init());

    Builder b;
    b.init(&ctx.mod);

    auto* fn = V(b.create_function(lit("test_fn"), lit("/test"), 1));
    auto entry = V(b.create_block(fn, lit("entry")));
    auto dead_yield = V(b.create_block(fn, lit("dead_yield")));
    auto resume = V(b.create_block(fn, lit("resume")));

    u32 payloads[1] = {50};
    u8 kinds[1] = {static_cast<u8>(jit::YieldKind::Timer)};
    VOK(b.set_yield_payload(fn, payloads, 1, kinds));
    BlockId resume_blocks[2] = {entry, resume};
    VOK(b.set_explicit_resume_blocks(fn, resume_blocks, 2));

    b.set_insert_point(fn, entry);
    VOK(b.emit_ret_status(204));

    b.set_insert_point(fn, dead_yield);
    VOK(b.emit_yield_event(static_cast<u8>(jit::YieldKind::Timer), 99, 1));

    b.set_insert_point(fn, resume);
    VOK(b.emit_ret_status(204));

    VerifyOptions relaxed{};
    relaxed.require_all_blocks_reachable = false;
    auto result = verify_function(fn, 0, relaxed);
    REQUIRE(!result.ok);
    CHECK_EQ(static_cast<u8>(result.issue.code),
             static_cast<u8>(VerifyIssueCode::YieldMetadataMismatch));
    CHECK_EQ(result.issue.block_index, dead_yield.id);
    CHECK_EQ(result.issue.target_index, 1u);

    ctx.destroy();
}

TEST(RirVerifier, RejectsUnreachableBlockByDefault) {
    TestContext ctx;
    REQUIRE(ctx.init());

    Builder b;
    b.init(&ctx.mod);

    auto* fn = V(b.create_function(lit("test_fn"), lit("/test"), 1));
    auto entry = V(b.create_block(fn, lit("entry")));
    auto dead = V(b.create_block(fn, lit("dead")));

    b.set_insert_point(fn, entry);
    VOK(b.emit_ret_status(204));
    b.set_insert_point(fn, dead);
    VOK(b.emit_ret_status(500));

    auto result = verify_function(fn);
    REQUIRE(!result.ok);
    CHECK_EQ(static_cast<u8>(result.issue.code),
             static_cast<u8>(VerifyIssueCode::UnreachableBlock));
    CHECK_EQ(result.issue.block_index, dead.id);

    VerifyOptions relaxed{};
    relaxed.require_all_blocks_reachable = false;
    auto relaxed_result = verify_function(fn, 0, relaxed);
    REQUIRE(relaxed_result.ok);
    CHECK_EQ(relaxed_result.summary.reachable_block_count, 1u);

    ctx.destroy();
}

TEST(RirBuilder, ValueIdSentinel) {
    CHECK_EQ(kNoValue.id, 0xFFFFFFFFu);
    ValueId v{0};
    CHECK(v != kNoValue);
    ValueId v2{0};
    CHECK(v == v2);
}

TEST(RirBuilder, OptionalOps) {
    TestContext ctx;
    REQUIRE(ctx.init());

    Builder b;
    b.init(&ctx.mod);

    auto* fn = V(b.create_function(lit("test_fn"), lit("/test"), 1));
    auto entry = V(b.create_block(fn, lit("entry")));
    b.set_insert_point(fn, entry);

    auto hdr = V(b.emit_req_header(lit("X-Token")));
    auto is_nil = V(b.emit_opt_is_nil(hdr));

    CHECK_EQ(static_cast<u8>(fn->values[is_nil.id].type->kind), static_cast<u8>(TypeKind::Bool));

    auto* t_str = V(b.make_type(TypeKind::Str));
    auto unwrapped = V(b.emit_opt_unwrap(hdr, t_str));
    CHECK_EQ(static_cast<u8>(fn->values[unwrapped.id].type->kind), static_cast<u8>(TypeKind::Str));

    ctx.destroy();
}

TEST(RirBuilder, DomainOps) {
    TestContext ctx;
    REQUIRE(ctx.init());

    Builder b;
    b.init(&ctx.mod);

    auto* fn = V(b.create_function(lit("test_fn"), lit("/test"), 1));
    auto entry = V(b.create_block(fn, lit("entry")));
    b.set_insert_point(fn, entry);

    auto now = V(b.emit_time_now_micros());
    CHECK_EQ(static_cast<u8>(fn->values[now.id].type->kind), static_cast<u8>(TypeKind::I64));

    auto prev = V(b.emit_time_now_micros());
    auto diff = V(b.emit_arith(Opcode::Sub, now, prev));
    CHECK_EQ(static_cast<u8>(fn->values[diff.id].type->kind), static_cast<u8>(TypeKind::I64));
    auto biggest = V(b.emit_arith(Opcode::MaxInt, now, prev));
    CHECK_EQ(static_cast<u8>(fn->values[biggest.id].type->kind), static_cast<u8>(TypeKind::I64));

    auto ip = V(b.emit_req_remote_addr());
    auto in_cidr = V(b.emit_ip_in_cidr(ip, lit("10.0.0.0/8")));
    CHECK_EQ(static_cast<u8>(fn->values[in_cidr.id].type->kind), static_cast<u8>(TypeKind::Bool));

    ctx.destroy();
}

// ── Overflow tests ──────────────────────────────────────────────────

TEST(RirBuilder, InstructionOverflow) {
    TestContext ctx;
    REQUIRE(ctx.init());

    Builder b;
    b.init(&ctx.mod);

    auto* fn = V(b.create_function(lit("big_fn"), lit("/big"), 1));
    auto entry = V(b.create_block(fn, lit("entry")));
    b.set_insert_point(fn, entry);

    for (const auto i : ::safecpp::checked_index_range<40>::constant<40>()) {
        auto vid = V(b.emit_const_i32(::rut::test::checked_test_integer<int>(i.to<unsigned>())));
        CHECK(vid != kNoValue);
    }

    CHECK_EQ(fn->value_count, 40u);
    CHECK_EQ(fn->entry()->inst_count, 40u);

    decltype(ValueId::id) last_index = 0;
    REQUIRE(!sub_overflow(fn->value_count, 1u, &last_index));
    ValueId last = {last_index};
    CHECK_EQ(fn->entry()->insts[39].result, last);
    CHECK_EQ(fn->entry()->insts[39].imm.i32_val, 39);

    ctx.destroy();
}

TEST(RirBuilder, ValueOverflow) {
    TestContext ctx;
    REQUIRE(ctx.init());

    Builder b;
    b.init(&ctx.mod);

    auto* fn = V(b.create_function(lit("huge_fn"), lit("/huge"), 1));

    const char* labels[] = {
        "blk_0", "blk_1", "blk_2", "blk_3", "blk_4", "blk_5", "blk_6", "blk_7", "blk_8"};
    for (const auto blk_idx : ::safecpp::checked_index_range<9>::constant<9>()) {
        auto bid = V(b.create_block(fn, lit(labels[blk_idx.index()])));
        b.set_insert_point(fn, bid);

        for (const auto i : ::safecpp::checked_index_range<32>::constant<32>()) {
            auto vid = V(b.emit_const_i32(test::checked_test_sum(
                test::checked_test_product<i64>(blk_idx.to<unsigned>(), 32), i.to<unsigned>())));
            CHECK(vid != kNoValue);
        }
    }

    CHECK_EQ(fn->value_count, 288u);
    CHECK(fn->values[257].type != nullptr);

    ctx.destroy();
}

// ── Yield tests ─────────────────────────────────────────────────────

TEST(RirBuilder, YieldHttpGetNoHeaders) {
    TestContext ctx;
    REQUIRE(ctx.init());

    Builder b;
    b.init(&ctx.mod);

    auto* fn = V(b.create_function(lit("test_fn"), lit("/test"), 1));
    auto entry = V(b.create_block(fn, lit("entry")));
    b.set_insert_point(fn, entry);

    auto vid = V(b.emit_yield_http_get(lit("http://auth/verify"), kNoValue));
    CHECK(vid != kNoValue);
    CHECK_EQ(fn->yield_count, 1u);

    auto& inst = fn->entry()->insts[0];
    CHECK_EQ(static_cast<u8>(inst.op), static_cast<u8>(Opcode::YieldHttpGet));
    CHECK_EQ(inst.operand_count, 0u);

    char print_data[512];
    PrintBuf pb;
    pb.init(print_data, sizeof(print_data), -1);
    print_instruction(pb, inst, *fn);

    Str output = {pb.data, pb.len};
    bool found_bogus = false;
    Str bogus = lit("%4294967295");
    found_bogus = fixture_contains(output, bogus);
    CHECK(!found_bogus);

    ctx.destroy();
}

TEST(RirBuilder, YieldHttpGetWithHeaders) {
    TestContext ctx;
    REQUIRE(ctx.init());

    Builder b;
    b.init(&ctx.mod);

    auto* fn = V(b.create_function(lit("test_fn"), lit("/test"), 1));
    auto entry = V(b.create_block(fn, lit("entry")));
    b.set_insert_point(fn, entry);

    auto headers = V(b.emit_const_str(lit("Bearer xyz")));
    auto vid = V(b.emit_yield_http_get(lit("http://auth/verify"), headers));
    CHECK(vid != kNoValue);

    auto& inst = fn->entry()->insts[1];
    CHECK_EQ(inst.operand_count, 1u);
    CHECK_EQ(inst.operands[0].id, headers.id);

    ctx.destroy();
}

TEST(RirModule, MultipleFunctions) {
    TestContext ctx;
    REQUIRE(ctx.init());

    Builder b;
    b.init(&ctx.mod);

    auto* fn1 = V(b.create_function(lit("handle_get_users"), lit("/users"), 1));
    auto* fn2 = V(b.create_function(lit("handle_post_orders"), lit("/orders"), 2));

    CHECK_EQ(ctx.mod.func_count, 2u);
    CHECK(fn1->name.eq(lit("handle_get_users")));
    CHECK(fn2->name.eq(lit("handle_post_orders")));

    auto e1 = V(b.create_block(fn1, lit("entry")));
    auto e2 = V(b.create_block(fn2, lit("entry")));
    CHECK_EQ(e1.id, 0u);
    CHECK_EQ(e2.id, 0u);

    ctx.destroy();
}

TEST(RirBuilder, ResponseHeaderOperandsRequireStringShapes) {
    TestContext ctx;
    REQUIRE(ctx.init());

    Builder b;
    b.init(&ctx.mod);
    auto* fn = V(b.create_function(lit("response_headers"), lit("/x"), 1));
    auto entry = V(b.create_block(fn, lit("entry")));
    b.set_insert_point(fn, entry);

    auto integer = V(b.emit_const_i32(42));
    CHECK_FALSE(static_cast<bool>(b.emit_resp_set_header(lit("X-Test"), integer)));
    CHECK_FALSE(static_cast<bool>(b.emit_resp_add_header(lit("X-Test"), integer)));
    CHECK_FALSE(static_cast<bool>(b.emit_resp_header(lit("X-Test"), integer)));

    auto string = V(b.emit_const_str(lit("value")));
    auto optional_string = V(b.emit_opt_wrap(string));
    VOK(b.emit_resp_set_header(lit("X-Test"), string));
    VOK(b.emit_resp_set_header(lit("X-Test"), optional_string));
    auto optional_integer = V(b.emit_opt_wrap(integer));
    CHECK_FALSE(static_cast<bool>(b.emit_resp_set_header(lit("X-Test"), optional_integer)));
    CHECK_FALSE(static_cast<bool>(b.emit_resp_add_header(lit("X-Test"), optional_string)));
    VOK(b.emit_resp_add_header(lit("X-Test"), string));
    (void)V(b.emit_resp_header(lit("X-Test"), optional_string));

    ctx.destroy();
}

TEST(RirVerifier, StrictLocalResponseRejectsForgedCountsIdsMappingsAndPolicies) {
    static constexpr char kReason[] = "Bad Request";
    static constexpr char kType[] = "text/plain";
    static constexpr char kServer[] = "rut";
    static constexpr char kBody[] = "x";
    StrictLocalResponsePolicySpec policy{};
    policy.version = StrictLocalResponseVersion::Http11;
    policy.status_code = 400;
    policy.date = StrictLocalResponseDate::Current;
    policy.connection = StrictLocalResponseConnection::Request;
    policy.head_mode = StrictLocalResponseHeadMode::Reject;
    policy.reason = {kReason, sizeof(kReason) - 1};
    policy.content_type = {kType, sizeof(kType) - 1};
    policy.server = {kServer, sizeof(kServer) - 1};
    policy.body = {kBody, sizeof(kBody) - 1};

    Module mod{};
    mod.strict_local_response_policies[0] = policy;
    mod.strict_local_response_policy_count = 1;
    mod.unmatched_policy_ids[kRouteMethodOptions] = 1;
    CHECK(verify_module(mod).ok);

    mod.unmatched_policy_ids[kRouteMethodOptions] = 0;
    CHECK_EQ(verify_module(mod).issue.code, VerifyIssueCode::InvalidUnmatchedPolicyId);
    mod.strict_local_response_policy_count = 0;
    mod.unmatched_policy_ids[kRouteMethodOptions] = 1;
    CHECK_EQ(verify_module(mod).issue.code, VerifyIssueCode::InvalidUnmatchedPolicyId);
    mod.strict_local_response_policy_count = 1;
    mod.unmatched_policy_ids[kRouteMethodOptions] = 2;
    CHECK_EQ(verify_module(mod).issue.code, VerifyIssueCode::InvalidUnmatchedPolicyId);
    mod.unmatched_policy_ids[kRouteMethodOptions] = 1;
    mod.unmatched_policy_ids[kRouteMethodConnect] = 1;
    CHECK_EQ(verify_module(mod).issue.code, VerifyIssueCode::InvalidUnmatchedPolicyId);
    mod.unmatched_policy_ids[kRouteMethodConnect] = 0;
    mod.strict_local_response_policies[0].status_code = 399;
    CHECK_EQ(verify_module(mod).issue.code, VerifyIssueCode::InvalidUnmatchedPolicyId);
    mod.strict_local_response_policies[0] = policy;
    mod.strict_local_response_policies[0].head_mode = StrictLocalResponseHeadMode::Reject;
    mod.unmatched_policy_ids[kRouteMethodOptions] = 0;
    mod.unmatched_policy_ids[kRouteMethodHead] = 1;
    CHECK_EQ(verify_module(mod).issue.code, VerifyIssueCode::InvalidUnmatchedPolicyId);
    mod.unmatched_policy_ids[kRouteMethodHead] = 0;
    mod.strict_local_response_policy_count = kMaxStrictLocalResponsePolicies + 1;
    CHECK_EQ(verify_module(mod).issue.code, VerifyIssueCode::InvalidUnmatchedPolicyId);

    auto check_bad_policy = [&](const StrictLocalResponsePolicySpec& forged) {
        Module candidate{};
        candidate.strict_local_response_policies[0] = forged;
        candidate.strict_local_response_policy_count = 1;
        candidate.unmatched_policy_ids[kRouteMethodOptions] = 1;
        CHECK_EQ(verify_module(candidate).issue.code, VerifyIssueCode::InvalidUnmatchedPolicyId);
    };
    StrictLocalResponsePolicySpec forged = policy;
    forged.reason = {nullptr, 1};
    check_bad_policy(forged);
    forged = policy;
    forged.content_type = {nullptr, 1};
    check_bad_policy(forged);
    forged = policy;
    forged.server = {nullptr, 1};
    check_bad_policy(forged);
    forged = policy;
    forged.body = {nullptr, 1};
    check_bad_policy(forged);
    forged = policy;
    REQUIRE(forged.reason.try_set_len(kMaxStrictLocalResponseReasonLen + 1));
    check_bad_policy(forged);
    forged = policy;
    REQUIRE(forged.content_type.try_set_len(kMaxStrictLocalResponseContentTypeLen + 1));
    check_bad_policy(forged);
    forged = policy;
    REQUIRE(forged.server.try_set_len(kMaxStrictLocalResponseServerLen + 1));
    check_bad_policy(forged);
    forged = policy;
    REQUIRE(forged.body.try_set_len(kMaxStrictLocalResponseBodyLen + 1));
    check_bad_policy(forged);
    forged = policy;
    forged.version = static_cast<StrictLocalResponseVersion>(255);
    check_bad_policy(forged);
    forged = policy;
    forged.date = static_cast<StrictLocalResponseDate>(255);
    check_bad_policy(forged);
    forged = policy;
    forged.connection = static_cast<StrictLocalResponseConnection>(255);
    check_bad_policy(forged);
    forged = policy;
    forged.head_mode = static_cast<StrictLocalResponseHeadMode>(255);
    check_bad_policy(forged);

    {
        Module multi_mod{};
        multi_mod.strict_local_response_policies[0] = policy;
        multi_mod.strict_local_response_policies[1] = policy;
        multi_mod.strict_local_response_policy_count = 2;
        multi_mod.unmatched_policy_ids[kRouteMethodOptions] = 1;
        CHECK_EQ(verify_module(multi_mod).issue.code, VerifyIssueCode::InvalidUnmatchedPolicyId);
    }

    std::string body(kMaxStrictLocalResponseBodyLen, 'x');
    {
        Module body_mod{};
        body_mod.strict_local_response_policies[0] = policy;
        body_mod.strict_local_response_policies[1] = policy;
        body_mod.strict_local_response_policies[0].body = {body.data(),
                                                           static_cast<u32>(body.size())};
        body_mod.strict_local_response_policies[1].body = {body.data(),
                                                           static_cast<u32>(body.size())};
        body_mod.strict_local_response_policy_count = 2;
        body_mod.unmatched_policy_ids[kRouteMethodOptions] = 1;
        body_mod.unmatched_policy_ids[kRouteMethodConnect] = 2;
        CHECK_EQ(verify_module(body_mod).issue.code, VerifyIssueCode::InvalidUnmatchedPolicyId);
    }
}

TEST(RirVerifier, ExactStrictLocalResponseRejectsForgedInventory) {
    StrictLocalResponsePolicySpec policy{};
    policy.version = StrictLocalResponseVersion::Http11;
    policy.status_code = 400;
    policy.date = StrictLocalResponseDate::Current;
    policy.connection = StrictLocalResponseConnection::Request;
    policy.head_mode = StrictLocalResponseHeadMode::Reject;
    policy.reason = {"Bad Request", 11};
    policy.content_type = {"text/plain", 10};
    policy.server = {"rut", 3};
    policy.body = {"x", 1};
    auto valid_module = [&]() {
        Module mod{};
        mod.strict_local_response_policies[0] = policy;
        mod.strict_local_response_policy_count = 1;
        auto& binding = mod.exact_strict_local_response_bindings[0];
        const Str path{"/static", 7};
        const auto bytes = path.len.to_u64();
        if (bytes > sizeof(binding.path)) test::test_arithmetic_failure();
        __builtin_memcpy(binding.path, path.ptr, bytes);
        CHECK(path.len.to(&binding.path_len));
        binding.method = kRouteMethodGet;
        binding.policy_id = 1;
        mod.exact_strict_local_response_binding_count = 1;
        return mod;
    };
    auto rejects = [&](const Module& candidate) {
        CHECK_EQ(verify_module(candidate).issue.code,
                 VerifyIssueCode::InvalidExactStrictLocalResponseBinding);
    };
    REQUIRE(verify_module(valid_module()).ok);

    Module mod = valid_module();
    mod.exact_strict_local_response_binding_count = kMaxExactStrictLocalResponseBindings + 1;
    rejects(mod);
    mod = valid_module();
    mod.exact_strict_local_response_bindings[0].path[0] = 'x';
    rejects(mod);
    mod = valid_module();
    mod.exact_strict_local_response_bindings[0].path[2] = '?';
    rejects(mod);
    mod = valid_module();
    mod.exact_strict_local_response_bindings[0].path_len = 0;
    rejects(mod);
    mod = valid_module();
    mod.exact_strict_local_response_bindings[0].method = kStrictLocalResponseMethodSlots;
    rejects(mod);
    mod = valid_module();
    mod.exact_strict_local_response_bindings[0].policy_id = 0;
    rejects(mod);
    mod = valid_module();
    mod.exact_strict_local_response_bindings[0].path_view = static_cast<ExactPathView>(255);
    rejects(mod);
    mod = valid_module();
    mod.exact_strict_local_response_bindings[0].reserved1 = 1;
    rejects(mod);
    mod = valid_module();
    mod.exact_strict_local_response_bindings[0].path[8] = 'x';
    rejects(mod);
    mod = valid_module();
    mod.exact_strict_local_response_binding_count = 0;
    rejects(mod);

    mod = valid_module();
    mod.strict_local_response_policies[1] = policy;
    mod.strict_local_response_policy_count = 2;
    mod.exact_strict_local_response_bindings[1] = mod.exact_strict_local_response_bindings[0];
    mod.exact_strict_local_response_bindings[1].policy_id = 2;
    mod.exact_strict_local_response_binding_count = 2;
    rejects(mod);
    mod.exact_strict_local_response_bindings[1].path[6] = 'x';
    REQUIRE(verify_module(mod).ok);
    mod.unmatched_policy_ids[kRouteMethodOptions] = 2;
    rejects(mod);

    mod = valid_module();
    mod.strict_local_response_policies[1] = policy;
    mod.strict_local_response_policy_count = 2;
    mod.exact_strict_local_response_bindings[1] = mod.exact_strict_local_response_bindings[0];
    mod.exact_strict_local_response_bindings[1].path_view = ExactPathView::SlashNormalized;
    mod.exact_strict_local_response_bindings[1].policy_id = 2;
    mod.exact_strict_local_response_binding_count = 2;
    REQUIRE(verify_module(mod).ok);

    Module non_fixed = mod;
    non_fixed.exact_strict_local_response_bindings[1].path[2] = '/';
    non_fixed.exact_strict_local_response_bindings[1].path[3] = '/';
    rejects(non_fixed);
    non_fixed = mod;
    non_fixed.exact_strict_local_response_bindings[1].path[1] = '/';
    rejects(non_fixed);
    non_fixed = mod;
    for (::safecpp::range_int<1, UINT32_MAX + 1LL> i;
         i < sizeof(non_fixed.exact_strict_local_response_bindings[1].path);
         ++i)
        non_fixed.exact_strict_local_response_bindings[1].path[i.index()] = 0;
    non_fixed.exact_strict_local_response_bindings[1].path_len = 1;
    rejects(non_fixed);

    mod.strict_local_response_policies[2] = policy;
    mod.strict_local_response_policy_count = 3;
    mod.exact_strict_local_response_bindings[2] = mod.exact_strict_local_response_bindings[1];
    mod.exact_strict_local_response_bindings[2].policy_id = 3;
    mod.exact_strict_local_response_binding_count = 3;
    rejects(mod);
}

TEST(RirVerifier, PreRouteRejectsAnyBadIdsHeadModeAndCrossTableReuseBeforeIndexing) {
    StrictLocalResponsePolicySpec policy{};
    policy.version = StrictLocalResponseVersion::Http11;
    policy.status_code = 400;
    policy.date = StrictLocalResponseDate::Current;
    policy.connection = StrictLocalResponseConnection::Request;
    policy.head_mode = StrictLocalResponseHeadMode::Reject;
    policy.reason = {"Bad Request", 11};
    policy.content_type = {"text/plain", 10};
    policy.server = {"rut", 3};
    policy.body = {"x", 1};
    auto valid = [&]() {
        Module mod{};
        mod.strict_local_response_policies[0] = policy;
        mod.strict_local_response_policy_count = 1;
        mod.pre_route_policy_ids[kRouteMethodTrace] = 1;
        return mod;
    };
    REQUIRE(verify_module(valid()).ok);
    auto rejects_id = [&](auto forge) {
        Module mod = valid();
        forge(mod);
        CHECK_EQ(verify_module(mod).issue.code, VerifyIssueCode::InvalidPreRoutePolicyId);
    };
    rejects_id([](Module& mod) { mod.pre_route_policy_ids[kRouteMethodAny] = 1; });
    rejects_id([](Module& mod) { mod.pre_route_policy_ids[kRouteMethodTrace] = 2; });
    rejects_id([](Module& mod) { mod.strict_local_response_policy_count = 0; });
    rejects_id([](Module& mod) { mod.pre_route_policy_ids[kRouteMethodOptions] = 1; });
    rejects_id([](Module& mod) {
        mod.pre_route_policy_ids[kRouteMethodTrace] = 0;
        mod.pre_route_policy_ids[kRouteMethodHead] = 1;
    });
    rejects_id([](Module& mod) {
        mod.strict_local_response_policy_count = kMaxStrictLocalResponsePolicies + 1;
    });

    Module cross = valid();
    cross.unmatched_policy_ids[kRouteMethodOptions] = 1;
    CHECK_EQ(verify_module(cross).issue.code,
             VerifyIssueCode::InvalidExactStrictLocalResponseBinding);
}

TEST(RirVerifier, StrictLocalResponseRepresentation200RejectsEveryForgedProfileField) {
    static constexpr char kBody[] = "successor-static";
    StrictLocalResponsePolicySpec policy{};
    policy.version = StrictLocalResponseVersion::Http11;
    policy.status_code = 200;
    policy.date = StrictLocalResponseDate::Current;
    policy.connection = StrictLocalResponseConnection::Request;
    policy.head_mode = StrictLocalResponseHeadMode::SuppressBody;
    policy.reason = {"OK", 2};
    policy.content_type = {"text/plain", 10};
    policy.server = {"nginx/1.29.7", 12};
    policy.body = {kBody, sizeof(kBody) - 1};

    auto module_with = [](const StrictLocalResponsePolicySpec& candidate) {
        Module mod{};
        mod.strict_local_response_policies[0] = candidate;
        mod.strict_local_response_policy_count = 1;
        mod.unmatched_policy_ids[kRouteMethodAny] = 1;
        return mod;
    };
    REQUIRE(verify_module(module_with(policy)).ok);
    auto rejects = [&](const StrictLocalResponsePolicySpec& forged) {
        CHECK_EQ(verify_module(module_with(forged)).issue.code,
                 VerifyIssueCode::InvalidUnmatchedPolicyId);
    };

    for (const u16 status : {199u, 201u, 204u, 205u, 206u, 304u}) {
        auto forged = policy;
        forged.status_code = status;
        rejects(forged);
    }
    auto forged = policy;
    forged.reason = {"Created", 7};
    rejects(forged);
    forged = policy;
    forged.content_type = {"text/html", 9};
    rejects(forged);
    forged = policy;
    forged.head_mode = StrictLocalResponseHeadMode::Reject;
    rejects(forged);
    forged = policy;
    forged.body = {kBody, 0};
    rejects(forged);
    std::string oversized(kMaxStrictLocalResponseBodyLen + 1, 'x');
    forged = policy;
    forged.body = {oversized.data(), static_cast<u32>(oversized.size())};
    rejects(forged);
}

TEST(RirVerifier, NoContent204PublicAndInternalVerificationRequireExactTuple) {
    char empty_anchor = 0;
    StrictLocalResponsePolicySpec policy{};
    policy.version = StrictLocalResponseVersion::Http11;
    policy.status_code = 204;
    policy.date = StrictLocalResponseDate::Current;
    policy.connection = StrictLocalResponseConnection::Request;
    policy.head_mode = StrictLocalResponseHeadMode::SuppressBody;
    policy.reason = {"No Content", 10};
    policy.content_type = {&empty_anchor, 0};
    policy.server = {"nginx/1.29.7", 12};
    policy.body = {nullptr, 0};

    auto module_with = [](const StrictLocalResponsePolicySpec& candidate) {
        Module mod{};
        mod.strict_local_response_policies[0] = candidate;
        mod.strict_local_response_policy_count = 1;
        mod.unmatched_policy_ids[kRouteMethodAny] = 1;
        return mod;
    };
    CHECK(verify_module(module_with(policy)).ok);
    REQUIRE(verify_module_for_internal_propagation(module_with(policy)).ok);
    policy.content_type = {nullptr, 0};
    policy.body = {&empty_anchor, 0};
    REQUIRE(verify_module(module_with(policy)).ok);
    REQUIRE(verify_module_for_internal_propagation(module_with(policy)).ok);

    auto rejects = [&](const StrictLocalResponsePolicySpec& forged) {
        CHECK_FALSE(verify_module(module_with(forged)).ok);
        CHECK_FALSE(verify_module_for_internal_propagation(module_with(forged)).ok);
    };
    auto forged = policy;
    forged.version = StrictLocalResponseVersion::Invalid;
    rejects(forged);
    forged = policy;
    forged.status_code = 205;
    rejects(forged);
    forged = policy;
    forged.date = StrictLocalResponseDate::Invalid;
    rejects(forged);
    forged = policy;
    forged.connection = StrictLocalResponseConnection::Invalid;
    rejects(forged);
    forged = policy;
    forged.head_mode = StrictLocalResponseHeadMode::Reject;
    rejects(forged);
    forged = policy;
    forged.reason = {"No content", 10};
    rejects(forged);
    forged = policy;
    forged.content_type = {"x", 1};
    rejects(forged);
    forged = policy;
    forged.server = {nullptr, 1};
    rejects(forged);
    forged = policy;
    forged.body = {nullptr, 1};
    rejects(forged);
    forged = policy;
    forged.reserved0 = 1;
    rejects(forged);
    forged = policy;
    forged.header_order = StrictLocalResponseHeaderOrder::DateServerLength;
    rejects(forged);

    auto bad_id = module_with(policy);
    bad_id.unmatched_policy_ids[kRouteMethodAny] = 2;
    CHECK_FALSE(verify_module(bad_id).ok);
    CHECK_FALSE(verify_module_for_internal_propagation(bad_id).ok);
    auto bad_count = module_with(policy);
    bad_count.strict_local_response_policy_count = kMaxStrictLocalResponsePolicies + 1;
    CHECK_FALSE(verify_module(bad_count).ok);
    CHECK_FALSE(verify_module_for_internal_propagation(bad_count).ok);
    auto bad_reference = module_with(policy);
    bad_reference.unmatched_policy_ids[kRouteMethodGet] = 1;
    CHECK_FALSE(verify_module(bad_reference).ok);
    CHECK_FALSE(verify_module_for_internal_propagation(bad_reference).ok);
}

TEST(RirPrinter, StrictLocalResponseForgedMetadataPrintsOneSafeMarker) {
    static constexpr char kReason[] = "Bad Request";
    static constexpr char kType[] = "text/plain";
    static constexpr char kServer[] = "rut";
    static constexpr char kBody[] = "x";
    StrictLocalResponsePolicySpec policy{};
    policy.version = StrictLocalResponseVersion::Http11;
    policy.status_code = 400;
    policy.date = StrictLocalResponseDate::Current;
    policy.connection = StrictLocalResponseConnection::Request;
    policy.head_mode = StrictLocalResponseHeadMode::Reject;
    policy.reason = {kReason, sizeof(kReason) - 1};
    policy.content_type = {kType, sizeof(kType) - 1};
    policy.server = {kServer, sizeof(kServer) - 1};
    policy.body = {kBody, sizeof(kBody) - 1};

    auto check_marker = [&](const Module& mod) {
        char data[256];
        PrintBuf buf;
        buf.init(data, sizeof(data), -1);
        print_module(buf, mod);
        CHECK_FALSE(buf.overflow);
        const Str printed{buf.data, buf.len};
        CHECK(printed.eq(lit("strict_local_response_table: <invalid>\n")));
    };
    auto valid_module = [&]() {
        Module mod{};
        mod.strict_local_response_policies[0] = policy;
        mod.strict_local_response_policy_count = 1;
        mod.unmatched_policy_ids[kRouteMethodOptions] = 1;
        return mod;
    };

    Module mod = valid_module();
    mod.strict_local_response_policy_count = kMaxStrictLocalResponsePolicies + 1;
    check_marker(mod);
    mod = valid_module();
    mod.strict_local_response_policies[0].reason = {nullptr, 1};
    check_marker(mod);
    mod = valid_module();
    mod.strict_local_response_policies[0].content_type = {nullptr, 1};
    check_marker(mod);
    mod = valid_module();
    mod.strict_local_response_policies[0].server = {nullptr, 1};
    check_marker(mod);
    mod = valid_module();
    mod.strict_local_response_policies[0].body = {nullptr, 1};
    check_marker(mod);
    mod = valid_module();
    mod.strict_local_response_policies[0].head_mode = static_cast<StrictLocalResponseHeadMode>(255);
    check_marker(mod);
    mod = valid_module();
    REQUIRE(mod.strict_local_response_policies[0].reason.try_set_len(
        kMaxStrictLocalResponseReasonLen + 1));
    check_marker(mod);
    auto empty_forgery = rut::make_mapped<Module>();
    empty_forgery->unmatched_policy_ids[kRouteMethodOptions] = 1;
    check_marker(*empty_forgery);
    empty_forgery = rut::make_mapped<Module>();
    empty_forgery->exact_strict_local_response_bindings[3].reserved1 = 1;
    check_marker(*empty_forgery);
    empty_forgery = rut::make_mapped<Module>();
    empty_forgery->exact_strict_local_response_bindings[3].path_view =
        static_cast<ExactPathView>(255);
    check_marker(*empty_forgery);
    empty_forgery = rut::make_mapped<Module>();
    empty_forgery->pre_route_policy_ids[kRouteMethodAny] = 0xffffu;
    check_marker(*empty_forgery);
    empty_forgery = rut::make_mapped<Module>();
    empty_forgery->pre_route_policy_ids[kRouteMethodTrace] = 0xffffu;
    check_marker(*empty_forgery);
}

// Codex round-3 review: a synthesized policy and an Envoy-layout policy with
// otherwise identical values must produce distinguishable RIR output, since
// they generate different header casing, ordering, and connection headers at
// runtime (build_strict_local_response_bytes,
// include/rut/runtime/callbacks_impl.h).
TEST(RirPrinter, StrictLocalResponsePrintsHeaderOrder) {
    static constexpr char kReason[] = "Bad Request";
    static constexpr char kType[] = "text/plain";
    static constexpr char kServer[] = "rut";
    static constexpr char kBody[] = "x";
    StrictLocalResponsePolicySpec policy{};
    policy.version = StrictLocalResponseVersion::Http11;
    policy.status_code = 400;
    policy.date = StrictLocalResponseDate::Current;
    policy.connection = StrictLocalResponseConnection::Request;
    policy.head_mode = StrictLocalResponseHeadMode::Reject;
    policy.reason = {kReason, sizeof(kReason) - 1};
    policy.content_type = {kType, sizeof(kType) - 1};
    policy.server = {kServer, sizeof(kServer) - 1};
    policy.body = {kBody, sizeof(kBody) - 1};

    Module mod{};
    mod.strict_local_response_policies[0] = policy;
    mod.strict_local_response_policies[0].header_order =
        StrictLocalResponseHeaderOrder::Synthesized;
    mod.strict_local_response_policies[1] = policy;
    mod.strict_local_response_policies[1].header_order =
        StrictLocalResponseHeaderOrder::LengthTypeDateServer;
    mod.strict_local_response_policy_count = 2;
    mod.unmatched_policy_ids[kRouteMethodGet] = 1;
    mod.unmatched_policy_ids[kRouteMethodPost] = 2;
    REQUIRE(verify_module(mod).ok);

    char data[1024];
    PrintBuf buf;
    buf.init(data, sizeof(data), -1);
    print_module(buf, mod);
    CHECK_FALSE(buf.overflow);
    const Str output{buf.data, buf.len};

    auto contains = [&](const char* needle) {
        const Str expected = lit(needle);
        return fixture_contains(output, expected);
    };
    CHECK(
        contains("local_response#1: version=HTTP/1.1, status=400, reason=\"Bad Request\", "
                 "server=\"rut\", content_type=\"text/plain\", date=current, "
                 "connection=request, head_mode=reject, header_order=synthesized"));
    CHECK(
        contains("local_response#2: version=HTTP/1.1, status=400, reason=\"Bad Request\", "
                 "server=\"rut\", content_type=\"text/plain\", date=current, "
                 "connection=request, head_mode=reject, header_order=length_type_date_server"));
}

// Codex round-4 review: prepare_response_read_deadline_preflight_for_mode
// (include/rut/runtime/callbacks_impl.h) hard-requires the default failure
// policy's status to be 502 and closes the downstream connection on
// mismatch, so a policy bundle pairing the Envoy 503/length_type_date_server
// failure policy with a nonzero response_read_timeout_seconds must never
// verify -- the three-layer guard from the round-3 review (analyze.cc,
// compile_to_config.h, route_table.h) already rejects this combination, but
// verify_module (the fourth layer a hand-built or non-analyze-produced RIR
// module goes through) did not, so a module could verify and even codegen
// successfully only to be refused later by populate_verified_route_config.
TEST(RirVerifier, PolicyBundleRejects503LengthTypeDateServerWithResponseReadTimeout) {
    ForwardFailurePolicySpec failure_503{};
    failure_503.version = ForwardFailurePolicyVersion::Http11;
    failure_503.status_code = 503;
    failure_503.date = ForwardFailurePolicyDate::Current;
    failure_503.connection = ForwardFailurePolicyConnection::Request;
    failure_503.head_mode = FailurePolicyHeadMode::Reject;
    failure_503.header_order = FailurePolicyHeaderOrder::LengthTypeDateServer;
    failure_503.reason = {"Service Unavailable", 19};
    failure_503.content_type = {"text/plain", 10};
    failure_503.server = {"envoy", 5};
    failure_503.body = {"connect failure", 15};

    auto module_with = [&](u8 response_read_timeout_seconds) {
        Module mod{};
        mod.failure_policies[0] = failure_503;
        mod.failure_policy_count = 1;
        mod.policy_bundles[0] = {
            0, 1, 0, response_read_timeout_seconds, ForwardResponseBufferingMode::None};
        mod.policy_bundle_count = 1;
        return mod;
    };

    // Ordinary connect-failure-only usage (no read timeout) is unaffected --
    // this is the feature the 503 layout exists for.
    REQUIRE(verify_module(module_with(0)).ok);

    // The offending combination must fail verification with the same
    // InvalidForwardPreflight diagnostic the other three layers use.
    const auto verified = verify_module(module_with(5));
    CHECK_FALSE(verified.ok);
    CHECK_EQ(verified.issue.code, VerifyIssueCode::InvalidForwardPreflight);
}

// Codex round-11 review: the failure-policy printer covered only head_mode,
// so a synthesized 502 and a LengthTypeDateServer 503 with the same
// head_mode printed identical RIR even though they serialize different
// statuses, casing, ordering, and bodies at runtime
// (build_bounded_local_response_bytes, include/rut/runtime/callbacks_impl.h).
TEST(RirPrinter, FailurePolicyPrintsHeaderOrder) {
    ForwardFailurePolicySpec failure_502{};
    failure_502.version = ForwardFailurePolicyVersion::Http11;
    failure_502.status_code = 502;
    failure_502.date = ForwardFailurePolicyDate::Current;
    failure_502.connection = ForwardFailurePolicyConnection::Request;
    failure_502.head_mode = FailurePolicyHeadMode::Reject;
    failure_502.header_order = FailurePolicyHeaderOrder::Synthesized;
    failure_502.reason = {"Bad Gateway", 11};
    failure_502.content_type = {"text/plain", 10};
    failure_502.server = {"rut", 3};
    failure_502.body = {"upstream error", 14};

    ForwardFailurePolicySpec failure_503{};
    failure_503.version = ForwardFailurePolicyVersion::Http11;
    failure_503.status_code = 503;
    failure_503.date = ForwardFailurePolicyDate::Current;
    failure_503.connection = ForwardFailurePolicyConnection::Request;
    failure_503.head_mode = FailurePolicyHeadMode::Reject;
    failure_503.header_order = FailurePolicyHeaderOrder::LengthTypeDateServer;
    failure_503.reason = {"Service Unavailable", 19};
    failure_503.content_type = {"text/plain", 10};
    failure_503.server = {"envoy", 5};
    failure_503.body = {"connect failure", 15};

    Module mod{};
    mod.failure_policies[0] = failure_502;
    mod.failure_policies[1] = failure_503;
    mod.failure_policy_count = 2;
    mod.policy_bundles[0] = {0, 1, 0, 0, ForwardResponseBufferingMode::None};
    mod.policy_bundles[1] = {0, 2, 0, 0, ForwardResponseBufferingMode::None};
    mod.policy_bundle_count = 2;
    REQUIRE(verify_module(mod).ok);

    char data[1024];
    PrintBuf buf;
    buf.init(data, sizeof(data), -1);
    print_module(buf, mod);
    CHECK_FALSE(buf.overflow);
    const Str output{buf.data, buf.len};

    auto contains = [&](const char* needle) {
        const Str expected = lit(needle);
        return fixture_contains(output, expected);
    };
    CHECK(
        contains("failure_policy#1: version=HTTP/1.1, status=502, reason=\"Bad Gateway\", "
                 "server=\"rut\", content_type=\"text/plain\", date=current, "
                 "connection=request, head_mode=reject, header_order=synthesized"));
    CHECK(
        contains("failure_policy#2: version=HTTP/1.1, status=503, reason=\"Service Unavailable\", "
                 "server=\"envoy\", content_type=\"text/plain\", date=current, "
                 "connection=request, head_mode=reject, header_order=length_type_date_server"));
}

// Codex round-13 review: a hand-built or verifier-rejected module can carry a
// forged failure-policy table (an out-of-range count, or a non-owning string
// view like `reason = {nullptr, 1}`); print_module must never dereference
// those views, and instead prints one safe `<invalid>` marker, mirroring
// StrictLocalResponseForgedMetadataPrintsOneSafeMarker above.
TEST(RirPrinter, FailurePolicyForgedMetadataPrintsOneSafeMarker) {
    ForwardFailurePolicySpec policy{};
    policy.version = ForwardFailurePolicyVersion::Http11;
    policy.status_code = 502;
    policy.date = ForwardFailurePolicyDate::Current;
    policy.connection = ForwardFailurePolicyConnection::Request;
    policy.head_mode = FailurePolicyHeadMode::Reject;
    policy.header_order = FailurePolicyHeaderOrder::Synthesized;
    policy.reason = {"Bad Gateway", 11};
    policy.content_type = {"text/plain", 10};
    policy.server = {"rut", 3};
    policy.body = {"upstream error", 14};

    auto check_marker = [&](const Module& mod) {
        char data[256];
        PrintBuf buf;
        buf.init(data, sizeof(data), -1);
        print_module(buf, mod);
        CHECK_FALSE(buf.overflow);
        const Str printed{buf.data, buf.len};
        CHECK(printed.eq(lit("failure_policy_table: <invalid>\n")));
    };
    auto valid_module = [&]() {
        Module mod{};
        mod.failure_policies[0] = policy;
        mod.failure_policy_count = 1;
        return mod;
    };

    Module mod = valid_module();
    mod.failure_policy_count = kMaxForwardFailurePolicies + 1;
    check_marker(mod);
    mod = valid_module();
    mod.failure_policies[0].reason = {nullptr, 1};
    check_marker(mod);
}

TEST(rir, header_count_is_i32_and_preserves_validated_field_name) {
    TestContext tc;
    REQUIRE(tc.init());
    Builder b;
    b.init(&tc.mod);
    auto* fn = V(b.create_function(lit("count"), lit("/"), 'G'));
    auto entry = V(b.create_block(fn, lit("entry")));
    b.set_insert_point(fn, entry);
    auto value = V(b.emit_req_header_count(lit("Authorization")));
    CHECK(fn->values[value.id].type->kind == TypeKind::I32);
    CHECK(!b.emit_req_header_count(lit("")));
    CHECK(!b.emit_req_header_count(lit("Bad Name")));
    VOK(b.emit_ret_status(204));
    CHECK(verify_module(tc.mod).ok);
    char data[1024];
    PrintBuf buf;
    buf.init(data, sizeof(data), -1);
    print_module(buf, tc.mod);
    CHECK(!buf.overflow);
    CHECK(std::string(buf.data, buf.len).find("req.header_count \"Authorization\"") !=
          std::string::npos);
    tc.destroy();
}

int main(int argc, char** argv) {
    return rut::test::run_all(argc, argv);
}

TEST(RirBuilder, StandardWebhookFiveOperands) {
    TestContext ctx;
    REQUIRE(ctx.init());
    Builder b;
    b.init(&ctx.mod);
    auto* fn = V(b.create_function(lit("webhook"), lit("/"), 1));
    auto entry = V(b.create_block(fn, lit("entry")));
    b.set_insert_point(fn, entry);
    ValueId args[5];
    const char* inputs[] = {"id", "1", "signature", "body", "key"};
    for (const auto i : ::safecpp::checked_index_range<5>::constant<5>())
        args[i.index()] = V(b.emit_const_str(lit(inputs[i.index()])));
    auto result = V(b.emit_standard_webhook_valid(args[0], args[1], args[2], args[3], args[4]));
    CHECK(fn->values[result.id].type->kind == TypeKind::Bool);
    const auto& inst = fn->entry()->insts[5];
    CHECK(inst.op == Opcode::StandardWebhookValid);
    CHECK_EQ(inst.operand_count, 5u);
    for (const auto i : ::safecpp::checked_index_range<5>::constant<5>())
        CHECK_EQ(inst.operand(i.to<unsigned>()).id, args[i.index()].id);
    auto integer = V(b.emit_const_i32(1));
    CHECK(!b.emit_standard_webhook_valid(args[0], args[1], args[2], args[3], integer));
    VOK(b.emit_ret_status(204));
    char print_buf[4096];
    PrintBuf pb;
    pb.init(print_buf, sizeof(print_buf), -1);
    print_function(pb, *fn);
    CHECK(std::string(print_buf, pb.len).find("auth.standard_webhook_valid") != std::string::npos);
    ctx.destroy();
}

TEST(RirVerifier, WebSocketMessageFieldsCheckIdentityArityAndResultType) {
    TestContext ctx;
    REQUIRE(ctx.init());
    Builder b;
    b.init(&ctx.mod);
    auto* fn = V(b.create_function(lit("message_inputs"), lit("/"), 1));
    auto entry = V(b.create_block(fn, lit("entry")));
    b.set_insert_point(fn, entry);
    CHECK_FALSE(b.emit_ws_message_field(static_cast<WsMessageFieldId>(255)));
    for (::safecpp::range_int<0> field; ws_message_field_valid(field.value()); ++field)
        V(b.emit_ws_message_field(
            WsMessageFieldId{::rut::test::checked_test_integer<u8>(field.value())}));
    VOK(b.emit_ret_status(200));
    REQUIRE(verify_function(fn).ok);
    Instruction& op = fn->entry()->insts[0];
    const ValueId kResult = op.result;
    op.imm.i32_val = -1;
    CHECK(verify_function(fn).issue.code == VerifyIssueCode::InvalidWsMessageField);
    op.imm.i32_val = static_cast<i32>(WsMessageFieldId::Payload);
    op.operand_count = 1;
    CHECK(verify_function(fn).issue.code == VerifyIssueCode::InvalidWsMessageField);
    op.operand_count = 0;
    op.result = fn->entry()->insts[1].result;
    CHECK(verify_function(fn).issue.code == VerifyIssueCode::InvalidWsMessageField);
    op.result = kResult;
    CHECK(verify_function(fn).ok);
    char output[2048];
    PrintBuf print;
    print.init(output, sizeof(output), -1);
    print_function(print, *fn);
    CHECK(std::string(output, print.len).find("ws.message.field 0") != std::string::npos);
    ctx.destroy();
}

TEST(RirVerifier, StrLengthChecksCarrierArityAndResultType) {
    TestContext ctx;
    REQUIRE(ctx.init());
    Builder b;
    b.init(&ctx.mod);
    auto* fn = V(b.create_function(lit("bytes_count"), lit("/"), 1));
    auto entry = V(b.create_block(fn, lit("entry")));
    b.set_insert_point(fn, entry);
    auto bytes = V(b.emit_const_str({"\0\xff", 2}));
    auto wrong = V(b.emit_const_i32(1));
    CHECK_FALSE(b.emit_str_length(wrong));
    auto result = V(b.emit_str_length(bytes));
    VOK(b.emit_ret_status(204));
    REQUIRE(verify_function(fn).ok);
    Instruction* op = nullptr;
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < fn->entry()->inst_count; ++i)
        if (fn->entry()->insts[i.index()].op == Opcode::StrLength)
            op = &fn->entry()->insts[i.index()];
    REQUIRE(op);
    for (u32 count : {0u, 2u}) {
        op->operand_count = count;
        auto checked = verify_function(fn);
        CHECK_FALSE(checked.ok);
        CHECK(checked.issue.code == VerifyIssueCode::InvalidStrLength);
    }
    op->operand_count = 1;
    op->operands[0] = wrong;
    CHECK(verify_function(fn).issue.code == VerifyIssueCode::InvalidStrLength);
    op->operands[0] = bytes;
    op->result = bytes;
    CHECK(verify_function(fn).issue.code == VerifyIssueCode::InvalidStrLength);
    op->result = result;
    CHECK(verify_function(fn).ok);
    char output[1024];
    PrintBuf print;
    print.init(output, sizeof(output), -1);
    print_function(print, *fn);
    CHECK(std::string(output, print.len).find("str.length") != std::string::npos);
    ctx.destroy();
}

TEST(RirVerifier, JwtClaimsLifetimeChecksArityAndTypes) {
    TestContext ctx;
    REQUIRE(ctx.init());
    Builder b;
    b.init(&ctx.mod);
    auto* fn = V(b.create_function(lit("jwt_lifetime"), lit("/jwt"), 1));
    auto entry = V(b.create_block(fn, lit("entry")));
    b.set_insert_point(fn, entry);
    auto claims = V(b.emit_const_str(lit("{}")));
    auto issuer = V(b.emit_const_str(lit("issuer")));
    auto audience = V(b.emit_const_str(lit("audience")));
    auto age = V(b.emit_const_i64(300));
    auto lifetime = V(b.emit_const_i64(3600));
    auto result = V(b.emit_jwt_claims_valid_with_lifetime(claims, issuer, audience, age, lifetime));
    VOK(b.emit_ret_status(204));
    REQUIRE(verify_function(fn).ok);
    Instruction* op = nullptr;
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < fn->entry()->inst_count; ++i) {
        if (fn->entry()->insts[i.index()].op == Opcode::JwtClaimsValidWithLifetime)
            op = &fn->entry()->insts[i.index()];
    }
    REQUIRE(op != nullptr);
    const u32 original_count = op->operand_count;
    op->operand_count = 4;
    auto verify = verify_function(fn);
    CHECK_FALSE(verify.ok);
    CHECK_EQ(verify.issue.code, VerifyIssueCode::InvalidJwtClaimsLifetime);
    op->operand_count = original_count;

    ValueId* original_extra = op->extra_operands;
    op->extra_operands = nullptr;
    verify = verify_function(fn);
    CHECK_FALSE(verify.ok);
    CHECK_EQ(verify.issue.code, VerifyIssueCode::InvalidJwtClaimsLifetime);
    op->extra_operands = original_extra;

    op->extra_operands[0] = claims;
    verify = verify_function(fn);
    CHECK_FALSE(verify.ok);
    CHECK_EQ(verify.issue.code, VerifyIssueCode::InvalidJwtClaimsLifetime);
    op->extra_operands[0] = age;

    op->result = age;
    verify = verify_function(fn);
    CHECK_FALSE(verify.ok);
    CHECK_EQ(verify.issue.code, VerifyIssueCode::InvalidJwtClaimsLifetime);
    op->result = result;
    CHECK(verify_function(fn).ok);
    ctx.destroy();
}

TEST(RirBuilder, JwtIssueHs256FiveOperandsUseOverflowStorageAndPrintSafely) {
    TestContext ctx;
    REQUIRE(ctx.init());
    Builder b;
    b.init(&ctx.mod);
    auto* fn = V(b.create_function(lit("jwt_issue"), lit("/"), 1));
    auto entry = V(b.create_block(fn, lit("entry")));
    b.set_insert_point(fn, entry);
    ValueId args[5];
    for (const auto i : ::safecpp::checked_index_range<4>::constant<4>())
        args[i.index()] = V(b.emit_const_str(lit("value")));
    args[4] = V(b.emit_const_i32(60));
    auto result =
        V(b.emit_json(static_cast<u32>(json::Op::JwtIssueHs256), TypeKind::Str, true, args, 5));
    CHECK(fn->values[result.id].type->kind == TypeKind::Optional);
    const auto& inst = fn->entry()->insts[5];
    CHECK_EQ(inst.operand_count, 5u);
    for (const auto i : ::safecpp::checked_index_range<5>::constant<5>())
        CHECK_EQ(inst.operand(i.to<unsigned>()).id, args[i.index()].id);
    CHECK_FALSE(
        b.emit_json(static_cast<u32>(json::Op::JwtIssueHs256), TypeKind::Str, true, args, 4));
    CHECK_FALSE(
        b.emit_json(static_cast<u32>(json::Op::JwtIssueHs256), TypeKind::Str, true, nullptr, 5));
    auto wrong = V(b.emit_const_i32(1));
    args[0] = wrong;
    CHECK_FALSE(
        b.emit_json(static_cast<u32>(json::Op::JwtIssueHs256), TypeKind::Str, true, args, 5));
    VOK(b.emit_ret_status(204));
    char print_buf[4096];
    PrintBuf pb;
    pb.init(print_buf, sizeof(print_buf), -1);
    print_function(pb, *fn);
    CHECK(std::string(print_buf, pb.len).find("json.op") != std::string::npos);
    CHECK(std::string(print_buf, pb.len).find("%4") != std::string::npos);
    ctx.destroy();
}

TEST(RirBuilder, JwtIssueHs256WithIdUsesSixOperandsAndValidatesTypes) {
    TestContext ctx;
    REQUIRE(ctx.init());
    Builder b;
    b.init(&ctx.mod);
    auto* fn = V(b.create_function(lit("jwt_issue_with_id"), lit("/"), 1));
    auto entry = V(b.create_block(fn, lit("entry")));
    b.set_insert_point(fn, entry);
    ValueId args[6];
    for (const auto i : ::safecpp::checked_index_range<5>::constant<5>())
        args[i.index()] = V(b.emit_const_str(lit("value")));
    args[5] = V(b.emit_const_i32(60));
    auto result = V(
        b.emit_json(static_cast<u32>(json::Op::JwtIssueHs256WithId), TypeKind::Str, true, args, 6));
    CHECK(fn->values[result.id].type->kind == TypeKind::Optional);
    const auto& inst = fn->entry()->insts[6];
    CHECK_EQ(inst.operand_count, 6u);
    for (const auto i : ::safecpp::checked_index_range<6>::constant<6>())
        CHECK_EQ(inst.operand(i.to<unsigned>()).id, args[i.index()].id);
    CHECK_FALSE(
        b.emit_json(static_cast<u32>(json::Op::JwtIssueHs256WithId), TypeKind::Str, true, args, 5));
    CHECK_FALSE(b.emit_json(
        static_cast<u32>(json::Op::JwtIssueHs256WithId), TypeKind::Str, true, nullptr, 6));
    const ValueId saved_id = args[3];
    args[3] = args[5];
    CHECK_FALSE(
        b.emit_json(static_cast<u32>(json::Op::JwtIssueHs256WithId), TypeKind::Str, true, args, 6));
    args[3] = saved_id;
    VOK(b.emit_ret_status(204));
    ctx.destroy();
}

TEST(RirBuilder, JwtIssueHs256WithIdAndScopeUsesSevenOperandsAndValidatesTypes) {
    TestContext ctx;
    REQUIRE(ctx.init());
    Builder b;
    b.init(&ctx.mod);
    auto* fn = V(b.create_function(lit("jwt_issue_with_id_and_scope"), lit("/"), 1));
    auto entry = V(b.create_block(fn, lit("entry")));
    b.set_insert_point(fn, entry);
    ValueId args[7];
    for (const auto i : ::safecpp::checked_index_range<6>::constant<6>())
        args[i.index()] = V(b.emit_const_str(lit("value")));
    args[6] = V(b.emit_const_i32(60));
    auto result = V(b.emit_json(
        static_cast<u32>(json::Op::JwtIssueHs256WithIdAndScope), TypeKind::Str, true, args, 7));
    CHECK(fn->values[result.id].type->kind == TypeKind::Optional);
    const auto& inst = fn->entry()->insts[7];
    CHECK_EQ(inst.operand_count, 7u);
    for (const auto i : ::safecpp::checked_index_range<7>::constant<7>())
        CHECK_EQ(inst.operand(i.to<unsigned>()).id, args[i.index()].id);
    CHECK_FALSE(b.emit_json(
        static_cast<u32>(json::Op::JwtIssueHs256WithIdAndScope), TypeKind::Str, true, args, 6));
    CHECK_FALSE(b.emit_json(
        static_cast<u32>(json::Op::JwtIssueHs256WithIdAndScope), TypeKind::Str, true, nullptr, 7));
    const ValueId saved_scope = args[4];
    args[4] = args[6];
    CHECK_FALSE(b.emit_json(
        static_cast<u32>(json::Op::JwtIssueHs256WithIdAndScope), TypeKind::Str, true, args, 7));
    args[4] = saved_scope;
    VOK(b.emit_ret_status(204));
    ctx.destroy();
}

TEST(RirBuilder, PhiValidatesEdgesTypesAndIncomingDominance) {
    TestContext tc;
    REQUIRE(tc.init());
    Builder b;
    b.init(&tc.mod);
    auto* fn = V(b.create_function(lit("branches"), lit("/"), 'G'));
    const auto entry = V(b.create_block(fn, lit("entry")));
    const auto merge = V(b.create_block(fn, lit("merge")));
    const auto left = V(b.create_block(fn, lit("left")));
    const auto right = V(b.create_block(fn, lit("right")));
    b.set_insert_point(fn, entry);
    auto condition = V(b.emit_const_bool(true));
    auto shared = V(b.emit_const_i32(203));
    VOK(b.emit_br(condition, left, right));
    b.set_insert_point(fn, left);
    auto first = V(b.emit_const_i32(201));
    VOK(b.emit_jmp(merge));
    b.set_insert_point(fn, right);
    auto second = V(b.emit_const_i32(202));
    VOK(b.emit_jmp(merge));
    b.set_insert_point(fn, merge);
    CHECK_FALSE(b.emit_phi(first, left, condition, right));
    CHECK_FALSE(b.emit_phi(first, left, second, left));
    CHECK_FALSE(b.emit_phi(first, merge, second, right));
    CHECK_FALSE(b.emit_phi(first, left, kNoValue, right));
    auto selected = V(b.emit_phi(first, left, second, right));
    VOK(b.emit_ret_status(selected));
    REQUIRE(verify_function(fn).ok);
    auto& phi = fn->blocks[merge.id].insts[0];
    char text[256];
    PrintBuf buf{};
    buf.init(text, sizeof(text), -1);
    print_instruction(buf, phi, *fn);
    CHECK(std::string(text, buf.len).find("phi") != std::string::npos);
    phi.operands[0] = shared;
    CHECK(verify_function(fn).ok);
    phi.operands[0] = first;
    phi.operand_count = 3;
    CHECK(verify_function(fn).issue.code == VerifyIssueCode::InvalidPhi);
    phi.operand_count = 2;
    phi.imm.block_targets[1] = left;
    CHECK(verify_function(fn).issue.code == VerifyIssueCode::InvalidPhi);
    phi.imm.block_targets[1] = right;
    phi.operands[1] = first;
    CHECK(verify_function(fn).issue.code == VerifyIssueCode::InvalidPhi);
    phi.operands[1] = second;
    const Type* saved = fn->values[second.id].type;
    fn->values[second.id].type = V(b.make_type(TypeKind::Bool));
    CHECK(verify_function(fn).issue.code == VerifyIssueCode::InvalidPhi);
    fn->values[second.id].type = saved;
    REQUIRE(verify_function(fn).ok);
    // A third predecessor cannot be omitted from a two-input merge.
    auto extra = V(b.create_block(fn, lit("extra")));
    b.set_insert_point(fn, extra);
    VOK(b.emit_jmp(merge));
    CHECK(verify_function(fn).issue.code == VerifyIssueCode::InvalidPhi);
    tc.destroy();
}

TEST(RirVerifier, PhiCollectsBothBranchEdges) {
    TestContext ctx;
    REQUIRE(ctx.init());
    Builder b;
    b.init(&ctx.mod);
    auto* fn = V(b.create_function(lit("branch_phi"), lit("/"), 1));
    const auto entry = V(b.create_block(fn, lit("entry")));
    const auto left = V(b.create_block(fn, lit("left")));
    const auto merge = V(b.create_block(fn, lit("merge")));

    b.set_insert_point(fn, entry);
    const auto condition = V(b.emit_const_bool(true));
    const auto shared = V(b.emit_const_i32(200));
    VOK(b.emit_br(condition, left, merge));
    b.set_insert_point(fn, left);
    const auto second = V(b.emit_const_i32(201));
    VOK(b.emit_jmp(merge));
    b.set_insert_point(fn, merge);
    const auto selected = V(b.emit_phi(shared, entry, second, left));
    VOK(b.emit_ret_status(selected));

    REQUIRE(verify_function(fn).ok);
    ctx.destroy();
}

TEST(RirVerifier, WebSocketOutputChecksCarrierOpcodeArityAndResultType) {
    TestContext ctx;
    REQUIRE(ctx.init());
    Builder b;
    b.init(&ctx.mod);
    auto* fn = V(b.create_function(lit("output"), lit("/"), 1));
    auto entry = V(b.create_block(fn, lit("entry")));
    b.set_insert_point(fn, entry);
    auto payload = V(b.emit_const_str(lit("payload")));
    auto code = V(b.emit_const_i32(1000));
    CHECK_FALSE(b.emit_ws_forward(code, 1));
    CHECK_FALSE(b.emit_ws_forward(payload, 9));
    CHECK_FALSE(b.emit_ws_close(payload, payload));
    CHECK_FALSE(b.emit_ws_close(code, code));
    auto forward = V(b.emit_ws_forward(payload, 2));
    auto close = V(b.emit_ws_close(code, payload));
    VOK(b.emit_ret_status(200));
    REQUIRE(verify_function(fn).ok);
    Instruction& output = fn->entry()->insts[2];
    const Instruction saved = output;
    for (const auto mode : ::safecpp::checked_index_range<5>::constant<5>()) {
        output = saved;
        if (mode.to<unsigned>() == 0) output.imm.i32_val = 3;
        if (mode.to<unsigned>() == 1) output.operand_count = 0;
        if (mode.to<unsigned>() == 2) output.operands[0] = code;
        if (mode.to<unsigned>() == 3) output.result = payload;
        if (mode.to<unsigned>() == 4) output.extra_operands = &code;
        CHECK(verify_function(fn).issue.code == VerifyIssueCode::InvalidWsOutput);
    }
    output = saved;
    Instruction& closing = fn->entry()->insts[3];
    closing.operands[1] = code;
    CHECK(verify_function(fn).issue.code == VerifyIssueCode::InvalidWsOutput);
    closing.operands[1] = payload;
    REQUIRE(verify_function(fn).ok);
    CHECK(fn->values[forward.id].type->kind == TypeKind::I32);
    CHECK(fn->values[close.id].type->kind == TypeKind::I32);
    char output_text[2048];
    PrintBuf print;
    print.init(output_text, sizeof(output_text), -1);
    print_function(print, *fn);
    CHECK(std::string(output_text, print.len).find("ws.forward 2, %0") != std::string::npos);
    CHECK(std::string(output_text, print.len).find("ws.close %1, %0") != std::string::npos);
    ctx.destroy();
}

TEST(RirVerifier, StringOperationsRejectForgedCarriersArityAndPredicateIds) {
    TestContext tc;
    REQUIRE(tc.init());
    Builder b;
    b.init(&tc.mod);
    auto* fn = V(b.create_function(lit("strings"), lit("/"), 1));
    auto entry = V(b.create_block(fn, lit("entry")));
    b.set_insert_point(fn, entry);
    auto text = V(b.emit_const_str(lit("text")));
    auto number = V(b.emit_const_i32(1));
    CHECK_FALSE(b.emit_str_predicate(text, number, 0));
    CHECK_FALSE(b.emit_str_predicate(number, text, 0));
    CHECK_FALSE(b.emit_str_predicate(text, text, 4));
    ValueId parts[65];
    for (auto& part : parts) part = text;
    CHECK_FALSE(b.emit_str_interpolate(parts, 0));
    CHECK_FALSE(b.emit_str_interpolate(parts, 65));
    CHECK_FALSE(b.emit_str_interpolate(nullptr, 2));
    parts[0] = number;
    CHECK_FALSE(b.emit_str_interpolate(parts, 2));
    parts[0] = text;
    V(b.emit_str_predicate(text, text, 3));
    V(b.emit_str_interpolate(parts, 2));
    V(b.emit_str_interpolate(parts, 64));
    VOK(b.emit_ret_status(200));
    REQUIRE(verify_function(fn).ok);
    for (u32 index : {2u, 3u, 4u}) {
        auto& instruction = fn->entry()->insts[index];
        const Instruction saved = instruction;
        for (const auto mode : ::safecpp::checked_index_range<6>::constant<6>()) {
            instruction = saved;
            if (mode.to<unsigned>() == 0) instruction.operand_count = 0;
            if (mode.to<unsigned>() == 1) instruction.operand_count = 65;
            if (mode.to<unsigned>() == 2) instruction.operands[0] = number;
            if (mode.to<unsigned>() == 3) instruction.result = number;
            if (mode.to<unsigned>() == 4) {
                if (index == 2)
                    instruction.imm.i32_val = 4;
                else if (index == 3)
                    instruction.operands[1] = kNoValue;
                else
                    instruction.extra_operands = nullptr;
            }
            if (mode.to<unsigned>() == 5) {
                if (index == 4)
                    instruction.extra_operands[0] = number;
                else
                    instruction.extra_operands = &number;
            }
            CHECK(verify_function(fn).issue.code == VerifyIssueCode::InvalidStringOperation);
            if (mode.to<unsigned>() == 5 && index == 4) instruction.extra_operands[0] = text;
        }
        instruction = saved;
        REQUIRE(verify_function(fn).ok);
    }
    tc.destroy();
}

TEST(RirVerifier, StringTrimRequiresTwoUnwrappedStrings) {
    TestContext ctx;
    REQUIRE(ctx.init());
    Builder b;
    b.init(&ctx.mod);
    auto* fn = V(b.create_function(lit("trim"), lit("/"), 'G'));
    auto entry = V(b.create_block(fn, lit("entry")));
    b.set_insert_point(fn, entry);
    const auto text = V(b.emit_const_str(lit("token")));
    const auto number = V(b.emit_const_i32(1));
    CHECK_FALSE(b.emit_str_trim_prefix(number, text));
    CHECK_FALSE(b.emit_str_trim_suffix(text, number));
    V(b.emit_str_trim_prefix(text, text));
    V(b.emit_str_trim_suffix(text, text));
    VOK(b.emit_ret_status(204));
    REQUIRE(verify_function(fn).ok);
    for (u32 index : {2u, 3u}) {
        auto& inst = fn->entry()->insts[index];
        const Instruction saved = inst;
        for (const auto mode : ::safecpp::checked_index_range<4>::constant<4>()) {
            inst = saved;
            if (mode.to<unsigned>() == 0) inst.operand_count = 1;
            if (mode.to<unsigned>() == 1) inst.operands[0] = number;
            if (mode.to<unsigned>() == 2) inst.operands[1] = number;
            if (mode.to<unsigned>() == 3) inst.result = number;
            CHECK_FALSE(verify_function(fn).ok);
        }
        inst = saved;
    }
    CHECK(verify_function(fn).ok);
    ctx.destroy();
}
TEST(RirVerifier, RequestQueryAllRejectsForgedNamesAndCarriers) {
    TestContext tc;
    REQUIRE(tc.init());
    Builder b;
    b.init(&tc.mod);
    auto* fn = V(b.create_function(lit("query_all"), lit("/"), 'G'));
    auto entry = V(b.create_block(fn, lit("entry")));
    b.set_insert_point(fn, entry);
    for (const char* name : {"", "a&b", "a=b", "a#b", "a b", "a\n"})
        CHECK_FALSE(b.emit_req_query_all(lit(name)));
    V(b.emit_req_query_all(lit("a?b+%20")));
    auto number = V(b.emit_const_i32(0));
    VOK(b.emit_ret_status(204));
    REQUIRE(verify_function(fn).ok);
    auto& inst = fn->entry()->insts[0];
    REQUIRE_EQ(inst.op, Opcode::ReqQueryAll);
    const auto original = inst;
    for (const char* name : {"", "a&b", "a=b", "a#b", "a b"}) {
        inst.imm.str_val = lit(name);
        CHECK_FALSE(verify_function(fn).ok);
    }
    inst = original;
    inst.operand_count = 1;
    inst.operands[0] = number;
    CHECK_FALSE(verify_function(fn).ok);
    inst = original;
    inst.result = number;
    CHECK_FALSE(verify_function(fn).ok);
    inst = original;
    CHECK(verify_function(fn).ok);
    tc.destroy();
}

TEST(RirVerifier, IpParseRequiresAStringAndOptionalIpCarrier) {
    TestContext tc;
    REQUIRE(tc.init());
    Builder b;
    b.init(&tc.mod);
    auto* fn = V(b.create_function(lit("ip_parse"), lit("/"), 'P'));
    auto entry = V(b.create_block(fn, lit("entry")));
    b.set_insert_point(fn, entry);
    const auto text = V(b.emit_const_str(lit("1.2.3.4")));
    const auto number = V(b.emit_const_i32(1));
    CHECK_FALSE(b.emit_ip_parse(number));
    V(b.emit_ip_parse(text));
    VOK(b.emit_ret_status(204));
    REQUIRE(verify_function(fn).ok);
    auto& inst = fn->entry()->insts[2];
    const auto saved = inst;
    for (const auto mode : ::safecpp::checked_index_range<4>::constant<4>()) {
        inst = saved;
        if (mode.to<unsigned>() == 0) inst.operand_count = 0;
        if (mode.to<unsigned>() == 1) inst.operands[0] = number;
        if (mode.to<unsigned>() == 2) inst.result = number;
        if (mode.to<unsigned>() == 3) inst.operands[0] = kNoValue;
        CHECK_FALSE(verify_function(fn).ok);
    }
    inst = saved;
    CHECK(verify_function(fn).ok);
    tc.destroy();
}

TEST(RirVerifier, IpInCidrRequiresIpAndCidrCarrier) {
    TestContext tc;
    REQUIRE(tc.init());
    Builder b;
    b.init(&tc.mod);
    auto* fn = V(b.create_function(lit("ip_in_cidr"), lit("/"), 'P'));
    auto entry = V(b.create_block(fn, lit("entry")));
    b.set_insert_point(fn, entry);
    const auto ip = V(b.emit_req_remote_addr());
    const auto cidr = V(b.emit_const_str(lit("10.0.0.0/8")));
    const auto number = V(b.emit_const_i32(1));
    CHECK_FALSE(b.emit_ip_in_cidr(number, cidr));
    CHECK_FALSE(b.emit_ip_in_cidr(ip, number));
    V(b.emit_ip_in_cidr(ip, cidr));
    VOK(b.emit_ret_status(204));
    REQUIRE(verify_function(fn).ok);
    auto& inst = fn->entry()->insts[3];
    const auto saved = inst;
    for (const auto mode : ::safecpp::checked_index_range<4>::constant<4>()) {
        inst = saved;
        if (mode.to<unsigned>() == 0) inst.operand_count = 0;
        if (mode.to<unsigned>() == 1) inst.operands[0] = number;
        if (mode.to<unsigned>() == 2) inst.operands[1] = number;
        if (mode.to<unsigned>() == 3) inst.result = number;
        CHECK_FALSE(verify_function(fn).ok);
    }
    inst = saved;
    CHECK(verify_function(fn).ok);
    tc.destroy();
}

TEST(RirVerifier, TimeNowUnixRequiresOptionalI64CarrierAndZeroOperands) {
    TestContext tc;
    REQUIRE(tc.init());
    Builder b;
    b.init(&tc.mod);
    auto* fn = V(b.create_function(lit("time_unix"), lit("/"), 'P'));
    auto entry = V(b.create_block(fn, lit("entry")));
    b.set_insert_point(fn, entry);
    V(b.emit_time_now_unix());
    const auto number = V(b.emit_const_i32(1));
    VOK(b.emit_ret_status(204));
    REQUIRE(verify_function(fn).ok);
    auto& inst = fn->entry()->insts[0];
    const auto saved = inst;
    for (const auto mode : ::safecpp::checked_index_range<3>::constant<3>()) {
        inst = saved;
        if (mode.value() == 0) inst.operand_count = 1;
        if (mode.value() == 1) inst.result = number;
        if (mode.value() == 2) inst.result = kNoValue;
        CHECK_FALSE(verify_function(fn).ok);
    }
    inst = saved;
    CHECK(verify_function(fn).ok);
    tc.destroy();
}

TEST(RirVerifier, RandomBytesRequiresI32CountAndOptionalStrCarrier) {
    TestContext tc;
    REQUIRE(tc.init());
    Builder b;
    b.init(&tc.mod);
    auto* fn = V(b.create_function(lit("rand_bytes"), lit("/"), 'P'));
    auto entry = V(b.create_block(fn, lit("entry")));
    b.set_insert_point(fn, entry);
    const auto count = V(b.emit_const_i32(32));
    const auto str_val = V(b.emit_const_str(lit("x")));
    CHECK_FALSE(b.emit_random_bytes(str_val));
    V(b.emit_random_bytes(count));
    VOK(b.emit_ret_status(204));
    REQUIRE(verify_function(fn).ok);
    auto& inst = fn->entry()->insts[2];
    const auto saved = inst;
    for (const auto mode : ::safecpp::checked_index_range<4>::constant<4>()) {
        inst = saved;
        if (mode.value() == 0) inst.operand_count = 0;
        if (mode.value() == 1) inst.operands[0] = str_val;
        if (mode.value() == 2) inst.result = count;
        if (mode.value() == 3) inst.operands[0] = kNoValue;
        CHECK_FALSE(verify_function(fn).ok);
    }
    inst = saved;
    CHECK(verify_function(fn).ok);
    tc.destroy();
}

TEST(RirVerifier, StringSplitRejectsForgedOperandAndResultCarriers) {
    TestContext tc;
    REQUIRE(tc.init());
    Builder b;
    b.init(&tc.mod);
    auto* fn = V(b.create_function(lit("split"), lit("/"), 'P'));
    auto entry = V(b.create_block(fn, lit("entry")));
    b.set_insert_point(fn, entry);
    auto text = V(b.emit_const_str(lit("a,b")));
    auto number = V(b.emit_const_i32(0));
    CHECK_FALSE(b.emit_str_split(number, text));
    CHECK_FALSE(b.emit_str_split(text, number));
    V(b.emit_str_split(text, text));
    VOK(b.emit_ret_status(204));
    REQUIRE(verify_function(fn).ok);
    auto& inst = fn->entry()->insts[2];
    REQUIRE_EQ(inst.op, Opcode::StrSplit);
    const auto original = inst;
    for (const auto mode : ::safecpp::checked_index_range<6>::constant<6>()) {
        inst = original;
        if (mode.to<unsigned>() == 0) inst.operand_count = 1;
        if (mode.to<unsigned>() == 1) inst.operand_count = 3;
        if (mode.to<unsigned>() == 2) inst.operands[0] = number;
        if (mode.to<unsigned>() == 3) inst.operands[1] = number;
        if (mode.to<unsigned>() == 4) inst.result = number;
        if (mode.to<unsigned>() == 5) inst.operands[1] = kNoValue;
        CHECK_FALSE(verify_function(fn).ok);
    }
    inst = original;
    CHECK(verify_function(fn).ok);
    const auto* saved_type = fn->values[inst.result.id].type;
    fn->values[inst.result.id].type = saved_type->inner;
    CHECK_FALSE(verify_function(fn).ok);
    auto* integer = V(b.make_type(TypeKind::I32));
    auto* wrong_array = V(b.make_type(TypeKind::Array, integer));
    auto* wrong_result = V(b.make_type(TypeKind::Optional, wrong_array));
    fn->values[inst.result.id].type = wrong_result;
    CHECK_FALSE(verify_function(fn).ok);
    fn->values[inst.result.id].type = const_cast<Type*>(saved_type);
    const auto* saved_operand = fn->values[text.id].type;
    auto* optional_text = V(b.make_type(TypeKind::Optional, const_cast<Type*>(saved_operand)));
    fn->values[text.id].type = optional_text;
    CHECK_FALSE(verify_function(fn).ok);
    fn->values[text.id].type = const_cast<Type*>(saved_operand);
    CHECK(verify_function(fn).ok);
    tc.destroy();
}

TEST(RirVerifier, StringCoreRejectsForgedShapesAndModes) {
    for (const auto op : ::safecpp::checked_index_range<3>::constant<3>()) {
        TestContext tc;
        REQUIRE(tc.init());
        Builder b;
        b.init(&tc.mod);
        auto* fn = V(b.create_function(lit("strings"), lit("/"), 'P'));
        auto entry = V(b.create_block(fn, lit("entry")));
        b.set_insert_point(fn, entry);
        auto text = V(b.emit_const_str(lit("text")));
        auto number = V(b.emit_const_i32(0));
        CHECK_FALSE(b.emit_str_transform(number, text, text, 0));
        CHECK_FALSE(b.emit_str_transform(text, number, text, 1));
        CHECK_FALSE(b.emit_str_transform(text, text, number, 2));
        CHECK_FALSE(b.emit_str_transform(text, text, text, 3));
        CHECK_FALSE(b.emit_str_regex_replace(number, text, lit("a")));
        CHECK_FALSE(b.emit_str_regex_replace(text, number, lit("a")));
        CHECK_FALSE(b.emit_str_regex_replace(text, text, {}));
        CHECK_FALSE(b.emit_str_trim_ascii(number));
        if (op.to<unsigned>() == 0) V(b.emit_str_trim_ascii(text));
        if (op.to<unsigned>() == 1) V(b.emit_str_transform(text, text, text, 2));
        if (op.to<unsigned>() == 2) V(b.emit_str_regex_replace(text, text, lit("a")));
        VOK(b.emit_ret_status(204));
        REQUIRE(verify_function(fn).ok);
        auto& inst = fn->entry()->insts[2];
        const auto saved = inst;
        for (const auto forgery : ::safecpp::checked_index_range<6>::constant<6>()) {
            inst = saved;
            if (forgery.to<unsigned>() == 0) inst.operand_count = 0;
            if (forgery.to<unsigned>() == 1) inst.operands[0] = number;
            if (forgery.to<unsigned>() == 2) inst.operands[0] = kNoValue;
            if (forgery.to<unsigned>() == 3) inst.result = number;
            if (forgery.to<unsigned>() == 4) inst.extra_operands = inst.operands;
            if (forgery.to<unsigned>() == 5) {
                if (op.to<unsigned>() == 0) inst.operand_count = 2;
                if (op.to<unsigned>() == 1) inst.imm.i32_val = 3;
                if (op.to<unsigned>() == 2) inst.imm.str_val = {};
            }
            CHECK_FALSE(verify_function(fn).ok);
        }
        inst = saved;
        CHECK(verify_function(fn).ok);
        tc.destroy();
    }
}

TEST(RirBuilder, RequestIndexedReadValidatesNamesAndIndexTypes) {
    TestContext tc;
    REQUIRE(tc.init());
    Builder b;
    b.init(&tc.mod);
    auto* fn = V(b.create_function(lit("req_indexed"), lit("/"), 'G'));
    auto entry = V(b.create_block(fn, lit("entry")));
    b.set_insert_point(fn, entry);
    auto idx32 = b.emit_const_i32(0);
    auto idx64 = b.emit_const_i64(1);
    auto bad_idx = b.emit_const_bool(true);
    REQUIRE(idx32.has_value());
    REQUIRE(idx64.has_value());
    REQUIRE(bad_idx.has_value());

    CHECK_FALSE(b.emit_req_header_at(lit(""), idx32.value()).has_value());
    CHECK_FALSE(b.emit_req_header_at(lit("Bad Name"), idx32.value()).has_value());
    CHECK_FALSE(b.emit_req_header_at(lit("X-Tag"), bad_idx.value()).has_value());
    CHECK_FALSE(b.emit_req_query_count(lit("")).has_value());
    CHECK_FALSE(b.emit_req_query_at(lit(""), idx32.value()).has_value());
    CHECK_FALSE(b.emit_req_query_at(lit("tag"), bad_idx.value()).has_value());

    auto h_at = b.emit_req_header_at(lit("X-Tag"), idx32.value());
    auto q_cnt = b.emit_req_query_count(lit("tag"));
    auto q_at = b.emit_req_query_at(lit("tag"), idx64.value());
    REQUIRE(h_at.has_value());
    REQUIRE(q_cnt.has_value());
    REQUIRE(q_at.has_value());
    CHECK(b.emit_ret_status(200).has_value());
    CHECK(verify_function(fn).ok);
    tc.destroy();
}

TEST(RirBuilder, RangeTypeCanonicalDedupAndInvalidRangeRejection) {
    TestContext tc;
    REQUIRE(tc.init());
    Builder b;
    b.init(&tc.mod);

    const IntStorage kAllStorages[] = {
        IntStorage::I8,
        IntStorage::U8,
        IntStorage::I16,
        IntStorage::U16,
        IntStorage::I32,
        IntStorage::U32,
        IntStorage::I64,
        IntStorage::U64,
        IntStorage::Int,
    };
    for (const IntStorage s : kAllStorages) {
        const Type* singleton = V(b.make_type(storage_type_kind<TypeKind>(s)));
        const Type* from_range = V(b.make_range_type(canonical_int_range(s)));
        CHECK_EQ(from_range, singleton);
        CHECK_FALSE(from_range->has_int_range);
    }

    const IntRange http_status = make_int_range(100, 599, IntStorage::U16);
    const Type* r1 = V(b.make_range_type(http_status));
    const Type* r2 = V(b.make_range_type(make_int_range(100, 599, IntStorage::U16)));
    CHECK_EQ(r1, r2);
    CHECK(r1->has_int_range);
    CHECK_EQ(r1->kind, TypeKind::U16);

    const Type* u8_1_10 = V(b.make_range_type(make_int_range(1, 10, IntStorage::U8)));
    const Type* u32_1_10 = V(b.make_range_type(make_int_range(1, 10, IntStorage::U32)));
    CHECK(u8_1_10 != u32_1_10);
    CHECK_FALSE(Builder::types_equal(u8_1_10, u32_1_10));
    const Type* u8_from_range = V(b.make_range_type(canonical_int_range(IntStorage::U8)));
    const Type* u8_singleton = V(b.make_type(TypeKind::U8));
    CHECK(Builder::types_equal(u8_from_range, u8_singleton));

    // Invalid ranges rejected by Builder::make_range_type
    CHECK_FALSE(b.make_range_type(make_int_range(10, 5, IntStorage::U8)).has_value());
    CHECK_FALSE(b.make_range_type(make_int_range(-1, 10, IntStorage::U8)).has_value());
    CHECK_FALSE(b.make_range_type(make_int_range(0, 256, IntStorage::U8)).has_value());
    CHECK_FALSE(b.make_range_type(make_int_range(-129, 0, IntStorage::I8)).has_value());
    CHECK_FALSE(b.make_range_type(make_int_range(0, 128, IntStorage::I8)).has_value());

    tc.destroy();
}

TEST(RirVerifier, RangeTypesArithPhiSelectAndTryIntegerCast) {
    TestContext tc;
    REQUIRE(tc.init());
    Builder b;
    b.init(&tc.mod);

    const IntRange status_range = make_int_range(100, 599, IntStorage::U16);
    const IntRange wider_range = make_int_range(100, 600, IntStorage::U16);
    const IntRange pinned_u32 = make_int_range(100, 599, IntStorage::U32);
    const Type* status_ty = V(b.make_range_type(status_range));
    const Type* wider_ty = V(b.make_range_type(wider_range));
    const Type* pinned_ty = V(b.make_range_type(pinned_u32));
    const Type* u16_ty = V(b.make_type(TypeKind::U16));
    const Type* bool_ty = V(b.make_type(TypeKind::Bool));

    auto* fn = V(b.create_function(lit("range_ops"), lit("/"), 'G'));
    auto entry = V(b.create_block(fn, lit("entry")));
    auto left = V(b.create_block(fn, lit("left")));
    auto right = V(b.create_block(fn, lit("right")));
    auto merge = V(b.create_block(fn, lit("merge")));

    b.set_insert_point(fn, entry);
    CHECK_FALSE(b.emit_integer(status_range, 99, {}).has_value());
    CHECK_FALSE(b.emit_integer(status_range, 600, {}).has_value());
    const auto c200 = V(b.emit_integer(status_range, 200, {}));
    const auto c100 = V(b.emit_integer(status_range, 100, {}));
    const auto cond = V(b.emit_const_bool(true));
    const auto raw_u16 = V(b.emit_integer(canonical_int_range(IntStorage::U16), 250, {}));
    const auto wide_128 = V(b.emit_integer(canonical_int_range(IntStorage::Int), 7, {}));

    // Disallowed wrapping & bitwise on narrowed ranges / 128-bit int
    CHECK_FALSE(b.emit_arith(Opcode::Add, c200, c100, {}, false, false, true).has_value());
    CHECK_FALSE(b.emit_bit(Opcode::BitAnd, c200, c100).has_value());
    CHECK_FALSE(b.emit_bit(Opcode::BitAnd, wide_128, wide_128).has_value());

    const auto sum = V(b.emit_arith(Opcode::Add, c200, c100, {}, true, false, false));
    const auto sel_ok = V(b.emit_select(cond, c200, sum));
    const auto try_cast = V(b.emit_try_integer_cast(status_range, raw_u16));
    [[maybe_unused]] const auto c250_pinned = V(b.emit_integer_cast(pinned_u32, c200, {}));

    // TryIntegerCast rejects non-integer input
    CHECK_FALSE(b.emit_try_integer_cast(status_range, cond).has_value());
    CHECK_FALSE(
        b.emit_try_integer_cast(make_int_range(10, 5, IntStorage::U8), raw_u16).has_value());

    VOK(b.emit_br(cond, left, right));

    b.set_insert_point(fn, left);
    VOK(b.emit_jmp(merge));

    b.set_insert_point(fn, right);
    const auto c204 = V(b.emit_integer(status_range, 204, {}));
    const auto c_wider = V(b.emit_integer(wider_range, 204, {}));
    VOK(b.emit_jmp(merge));

    b.set_insert_point(fn, merge);
    CHECK_FALSE(b.emit_phi(sel_ok, left, c_wider, right).has_value());
    [[maybe_unused]] const auto phi = V(b.emit_phi(sel_ok, left, c204, right));
    VOK(b.emit_ret_status(200));

    REQUIRE(verify_function(fn).ok);

    // Printer prints <min...max> range types cleanly
    char print_mem[16384];
    PrintBuf buf{};
    buf.init(print_mem, sizeof(print_mem), -1);
    print_module(buf, tc.mod);
    std::string printed(buf.data, buf.len);
    CHECK(printed.find("<100...599>") != std::string::npos);

    // 1. Invalid IntRange on Type rejected by verifier
    Type bad_inverted{
        TypeKind::U16, nullptr, nullptr, make_int_range(599, 100, IntStorage::U16), true};
    Type bad_oob{TypeKind::U8, nullptr, nullptr, make_int_range(0, 300, IntStorage::U8), true};
    Type bad_storage_mismatch{
        TypeKind::U16, nullptr, nullptr, make_int_range(100, 599, IntStorage::U32), true};
    Type bad_bool_range{TypeKind::Bool, nullptr, nullptr, status_range, true};
    for (const Type* bad_ty : {&bad_inverted, &bad_oob, &bad_storage_mismatch, &bad_bool_range}) {
        const Type* saved_ty = fn->values[c200.id].type;
        fn->values[c200.id].type = bad_ty;
        CHECK_FALSE(verify_function(fn).ok);
        fn->values[c200.id].type = saved_ty;
    }
    REQUIRE(verify_function(fn).ok);

    // 2. ConstInteger out-of-range value rejected
    auto& const_inst = fn->blocks[entry.id].insts[0];
    const auto saved_const = const_inst;
    const_inst.imm.wide_val.set(99);
    CHECK_FALSE(verify_function(fn).ok);
    const_inst = saved_const;
    REQUIRE(verify_function(fn).ok);

    // 3. Phi range mismatch rejected
    for (const Type* mismatched : {wider_ty, pinned_ty, u16_ty}) {
        const Type* saved = fn->values[c204.id].type;
        fn->values[c204.id].type = mismatched;
        CHECK_FALSE(verify_function(fn).ok);
        fn->values[c204.id].type = saved;
    }
    REQUIRE(verify_function(fn).ok);

    // 4. Select range mismatch rejected
    for (const Type* mismatched : {wider_ty, pinned_ty, u16_ty}) {
        const Type* saved = fn->values[sum.id].type;
        fn->values[sum.id].type = mismatched;
        CHECK_FALSE(verify_function(fn).ok);
        fn->values[sum.id].type = saved;
    }
    REQUIRE(verify_function(fn).ok);

    // 5. Forged TryIntegerCast rejected
    const auto try_inst_idx = fn->values[try_cast.id].def_inst;
    auto& try_inst = fn->blocks[entry.id].insts[try_inst_idx];
    const auto saved_try_inst = try_inst;
    const Type* saved_try_res_ty = fn->values[try_cast.id].type;
    // Non-optional result
    fn->values[try_cast.id].type = status_ty;
    CHECK_FALSE(verify_function(fn).ok);
    // Optional with has_int_range = true
    Type bad_opt_flag{
        TypeKind::Optional, const_cast<Type*>(status_ty), nullptr, status_range, true};
    fn->values[try_cast.id].type = &bad_opt_flag;
    CHECK_FALSE(verify_function(fn).ok);
    // Optional(Bool)
    fn->values[try_cast.id].type = V(b.make_type(TypeKind::Optional, bool_ty));
    CHECK_FALSE(verify_function(fn).ok);
    // Optional(invalid IntRange)
    fn->values[try_cast.id].type = V(b.make_type(TypeKind::Optional, &bad_inverted));
    CHECK_FALSE(verify_function(fn).ok);
    fn->values[try_cast.id].type = saved_try_res_ty;
    // Non-integer operand
    try_inst.operands[0] = cond;
    CHECK_FALSE(verify_function(fn).ok);
    try_inst = saved_try_inst;
    CHECK(verify_function(fn).ok);

    tc.destroy();
}

TEST(RirVerifier, Phase2IntervalFlagsAndInvariants) {
    TestContext tc;
    REQUIRE(tc.init());
    Builder b;
    b.init(&tc.mod);

    const IntRange status_range = make_int_range(100, 599, IntStorage::U16);
    const Type* i32_ty = V(b.make_type(TypeKind::I32));
    const Type* int_ty = V(b.make_type(TypeKind::Int));
    const Type* status_ty = V(b.make_range_type(status_range));

    auto* fn = V(b.create_function(lit("phase2_flags"), lit("/"), 'G'));
    auto entry = V(b.create_block(fn, lit("entry")));
    b.set_insert_point(fn, entry);

    const auto raw_i32 = V(b.emit_const_i32(250));
    const auto c10 = V(b.emit_integer(canonical_int_range(IntStorage::Int), 10, {}));
    const auto c20 = V(b.emit_integer(canonical_int_range(IntStorage::Int), 20, {}));

    // Valid Phase 2 flag emissions
    [[maybe_unused]] const auto safe_cast = V(b.emit_integer_cast(status_range, raw_i32, {}, true));
    const auto try_skip_lo = V(b.emit_try_integer_cast(status_range, raw_i32, {}, true, false));
    [[maybe_unused]] const auto try_skip_hi =
        V(b.emit_try_integer_cast(status_range, raw_i32, {}, false, true));
    [[maybe_unused]] const auto try_skip_both =
        V(b.emit_try_integer_cast(status_range, raw_i32, {}, true, true));
    const auto add_i64 = V(b.emit_arith(Opcode::Add, c10, c20, {}, false, true, false, true));
    const auto min_int = V(b.emit_arith(Opcode::MinInt, c10, c20, {}, false, false, false, false));
    const auto bit_and = V(b.emit_bit(Opcode::BitAnd, raw_i32, raw_i32));
    const auto checked_add =
        V(b.emit_arith(Opcode::Add, raw_i32, raw_i32, {}, true, false, false, false));
    const auto overflow_flag = V(b.emit_arithmetic_overflow(checked_add));

    // Builder rejects compute_in_i64 on non-Int or wrapping
    CHECK_FALSE(
        b.emit_arith(Opcode::Add, raw_i32, raw_i32, {}, false, true, false, true).has_value());
    CHECK_FALSE(b.emit_arith(Opcode::Add, c10, c20, {}, false, true, true, true).has_value());

    VOK(b.emit_ret_status(200));
    REQUIRE(verify_function(fn).ok);

    // Printer emits Phase 2 flags
    char print_mem[16384];
    PrintBuf buf{};
    buf.init(print_mem, sizeof(print_mem), -1);
    print_module(buf, tc.mod);
    const std::string printed(buf.data, buf.len);
    CHECK(printed.find("[safe]") != std::string::npos);
    CHECK(printed.find("[skip_lower]") != std::string::npos);
    CHECK(printed.find("[skip_upper]") != std::string::npos);
    CHECK(printed.find("[i64]") != std::string::npos);

    // Verifier rejects forged flags on invalid instructions
    auto& safe_cast_inst = fn->blocks[entry.id].insts[fn->values[safe_cast.id].def_inst];
    safe_cast_inst.skip_lower_bound_check = true;
    CHECK_FALSE(verify_function(fn).ok);
    safe_cast_inst.skip_lower_bound_check = false;
    safe_cast_inst.compute_in_i64 = true;
    CHECK_FALSE(verify_function(fn).ok);
    safe_cast_inst.compute_in_i64 = false;
    REQUIRE(verify_function(fn).ok);

    auto& try_inst = fn->blocks[entry.id].insts[fn->values[try_skip_lo.id].def_inst];
    try_inst.proven_safe_arithmetic = true;
    CHECK_FALSE(verify_function(fn).ok);
    try_inst.proven_safe_arithmetic = false;
    try_inst.compute_in_i64 = true;
    CHECK_FALSE(verify_function(fn).ok);
    try_inst.compute_in_i64 = false;
    REQUIRE(verify_function(fn).ok);

    auto& add_i64_inst = fn->blocks[entry.id].insts[fn->values[add_i64.id].def_inst];
    const auto saved_add_i64 = add_i64_inst;
    add_i64_inst.proven_safe_arithmetic = false;
    CHECK_FALSE(verify_function(fn).ok);
    add_i64_inst = saved_add_i64;
    add_i64_inst.checked_arithmetic_result = true;
    CHECK_FALSE(verify_function(fn).ok);
    add_i64_inst = saved_add_i64;
    add_i64_inst.wrapping_arithmetic = true;
    CHECK_FALSE(verify_function(fn).ok);
    add_i64_inst = saved_add_i64;
    fn->values[add_i64.id].type = i32_ty;
    CHECK_FALSE(verify_function(fn).ok);
    fn->values[add_i64.id].type = status_ty;
    CHECK_FALSE(verify_function(fn).ok);
    fn->values[add_i64.id].type = int_ty;
    REQUIRE(verify_function(fn).ok);

    auto& min_inst = fn->blocks[entry.id].insts[fn->values[min_int.id].def_inst];
    min_inst.compute_in_i64 = true;
    CHECK_FALSE(verify_function(fn).ok);
    min_inst.compute_in_i64 = false;
    min_inst.proven_safe_arithmetic = true;
    CHECK_FALSE(verify_function(fn).ok);
    min_inst.proven_safe_arithmetic = false;

    auto& bit_inst = fn->blocks[entry.id].insts[fn->values[bit_and.id].def_inst];
    bit_inst.proven_safe_arithmetic = true;
    CHECK_FALSE(verify_function(fn).ok);
    bit_inst.proven_safe_arithmetic = false;

    auto& ov_inst = fn->blocks[entry.id].insts[fn->values[overflow_flag.id].def_inst];
    ov_inst.proven_safe_arithmetic = true;
    CHECK_FALSE(verify_function(fn).ok);
    ov_inst.proven_safe_arithmetic = false;

    auto& const_inst = fn->blocks[entry.id].insts[fn->values[c10.id].def_inst];
    const_inst.proven_safe_arithmetic = true;
    CHECK_FALSE(verify_function(fn).ok);
    const_inst.proven_safe_arithmetic = false;
    const_inst.skip_upper_bound_check = true;
    CHECK_FALSE(verify_function(fn).ok);
    const_inst.skip_upper_bound_check = false;

    CHECK(verify_function(fn).ok);
    tc.destroy();
}

TEST(RirBuilder, ModuleAppendLimitsAndOomKeepCounts) {
    TestContext ctx;
    REQUIRE(ctx.init());
    Builder b;
    b.init(&ctx.mod);
    const auto used = ctx.arena.space_used();
    ctx.mod.struct_count = ctx.mod.struct_cap;
    CHECK_FALSE(b.create_struct(lit("full"), nullptr, 0).has_value());
    ctx.mod.func_count = ctx.mod.func_cap;
    CHECK_FALSE(b.create_function(lit("full"), lit("/"), 1).has_value());
    CHECK_EQ(ctx.arena.space_used(), used);
    ctx.mod.struct_cap = UINT32_MAX;
    ctx.mod.struct_count = UINT32_MAX;
    ctx.mod.func_cap = UINT32_MAX;
    ctx.mod.func_count = UINT32_MAX;
    CHECK_FALSE(b.create_struct(lit("full"), nullptr, 0).has_value());
    CHECK_FALSE(b.create_function(lit("full"), lit("/"), 1).has_value());
    CHECK_EQ(ctx.arena.space_used(), used);
    ctx.mod.struct_count = 0;
    ctx.mod.func_count = 0;
    auto* current = ctx.arena.current;
    ctx.arena.current = nullptr;
    CHECK_FALSE(b.create_struct(lit("oom"), nullptr, 0).has_value());
    CHECK_FALSE(b.create_function(lit("oom"), lit("/"), 1).has_value());
    CHECK_EQ(ctx.mod.struct_count, 0u);
    CHECK_EQ(ctx.mod.func_count, 0u);
    ctx.arena.current = current;
    ctx.destroy();
}

TEST(RirBuilder, BlockGrowthKeepsInsertionPointAndInstructionData) {
    TestContext ctx;
    REQUIRE(ctx.init());
    Builder b;
    b.init(&ctx.mod);
    auto* fn = V(b.create_function(lit("growth"), lit("/"), 1));
    auto entry = V(b.create_block(fn, lit("entry")));
    b.set_insert_point(fn, entry);
    auto first = V(b.emit_const_i32(17));
    auto* old_blocks = fn->blocks;
    for ([[maybe_unused]] const auto i : ::safecpp::checked_index_range<32>::constant<32>())
        V(b.create_block(fn, lit("extra")));
    CHECK(fn->blocks != old_blocks);
    CHECK(b.cur_block == &fn->blocks[entry.id]);
    CHECK_EQ(fn->block_count, 33u);
    CHECK_EQ(fn->block_cap, 64u);
    V(b.emit_const_i32(23));
    CHECK_EQ(fn->blocks[entry.id].inst_count, 2u);
    CHECK_EQ(fn->values[first.id].def_block, entry);
    CHECK_EQ(fn->blocks[entry.id].insts[0].imm.i32_val, 17);
    CHECK_EQ(fn->blocks[entry.id].insts[1].imm.i32_val, 23);
    ctx.destroy();
}

TEST(RirBuilder, GrowthRejectsInvalidCapacitiesAndCountsBeforeAllocation) {
    using NativeCount = decltype(Function::value_count);
    const NativeCount invalid_caps[] = {0, Builder::kMaxCap + 1, UINT32_MAX};
    for (const auto kind : ::safecpp::checked_index_range<3>::constant<3>()) {
        for (const auto scenario : ::safecpp::checked_index_range<5>::constant<5>()) {
            TestContext ctx;
            REQUIRE(ctx.init());
            Builder b;
            b.init(&ctx.mod);
            auto* fn = V(b.create_function(lit("growth"), lit("/"), 1));
            auto entry = V(b.create_block(fn, lit("entry")));
            b.set_insert_point(fn, entry);
            auto& cap = kind.value() == 0   ? fn->value_cap
                        : kind.value() == 1 ? b.cur_block->inst_cap
                                            : fn->block_cap;
            auto& count = kind.value() == 0   ? fn->value_count
                          : kind.value() == 1 ? b.cur_block->inst_count
                                              : fn->block_count;
            cap = scenario.value() < 3 ? invalid_caps[scenario.index()] : 1;
            count = scenario.value() == 3 ? 2 : 0;
            auto* values = fn->values;
            auto* insts = b.cur_block->insts;
            auto* blocks = fn->blocks;
            const auto used = ctx.arena.space_used();
            auto* current = ctx.arena.current;
            if (scenario.value() == 4) ctx.arena.current = nullptr;
            auto result = kind.value() == 0   ? b.grow_values(fn)
                          : kind.value() == 1 ? b.grow_insts(b.cur_block)
                                              : b.grow_blocks(fn);
            CHECK_FALSE(result.has_value());
            CHECK(result.error() ==
                  (scenario.value() == 4 ? RirError::OutOfMemory : RirError::CapacityFull));
            CHECK_EQ(cap, scenario.value() < 3 ? invalid_caps[scenario.index()] : 1u);
            CHECK_EQ(count, scenario.value() == 3 ? 2u : 0u);
            CHECK(fn->values == values);
            CHECK(b.cur_block->insts == insts);
            CHECK(fn->blocks == blocks);
            ctx.arena.current = current;
            CHECK_EQ(ctx.arena.space_used(), used);
            ctx.destroy();
        }
    }
}

TEST(RirBuilder, RollbackAdmitsPositiveNativeCountsIncludingMax) {
    using NativeCount = decltype(Function::value_count);
    const NativeCount counts[] = {0, 1, 2, UINT32_MAX};
    Function fn{};
    Block block{};
    Builder b{};
    b.cur_func = &fn;
    b.cur_block = &block;
    for (auto count : counts) {
        fn.value_count = count;
        block.inst_count = count;
        b.rollback_emit({nullptr, {0}});
        CHECK_EQ(fn.value_count,
                 count ? ::rut::test::checked_test_difference<unsigned int>(count, 1) : 0);
        CHECK_EQ(block.inst_count,
                 count ? ::rut::test::checked_test_difference<unsigned int>(count, 1) : 0);
        fn.value_count = count;
        b.rollback_emit({nullptr, kNoValue});
        CHECK_EQ(fn.value_count, count);
    }
}

TEST(RirBuilder, StructOperandsKeepInlineAndSpillOrder) {
    TestContext ctx;
    REQUIRE(ctx.init());
    Builder b;
    b.init(&ctx.mod);
    auto* fn = V(b.create_function(lit("struct"), lit("/"), 1));
    auto entry = V(b.create_block(fn, lit("entry")));
    b.set_insert_point(fn, entry);
    auto* type = V(b.make_type(TypeKind::I32));
    FieldDef fields[8]{};
    ValueId values[8]{};
    for (const auto i : ::safecpp::checked_index_range<8>::constant<8>()) {
        fields[i.index()] = {lit("field"), type};
        range_int<0, 8> value;
        REQUIRE(value.try_set(i.value()));
        values[i.index()] = V(b.emit_const_i32(value.to<decltype(Instruction{}.imm.i32_val)>()));
    }
    for (::safecpp::range_int<0, 10> count; count <= 8; ++count) {
        auto* sd = V(b.create_struct(lit("shape"), fields, count.to<unsigned>()));
        auto value = V(b.emit_struct_create(sd, values, count.to<unsigned>()));
        auto& inst = b.cur_block->insts[fn->values[value.id].def_inst];
        CHECK_EQ(inst.operand_count, count);
        CHECK_EQ(sd->field_count, count);
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < count.value(); ++i)
            CHECK_EQ(inst.operand(i.to<unsigned>()), values[i.index()]);
    }
    Instruction failed{};
    failed.operand_count = 7;
    auto* current = ctx.arena.current;
    ctx.arena.current = nullptr;
    CHECK_FALSE(b.set_operands(&failed, values, 8).has_value());
    CHECK_EQ(failed.operand_count, 7u);
    CHECK(failed.extra_operands == nullptr);
    ctx.arena.current = current;
    ctx.destroy();
}

TEST(RirBuilder, ResponseInterningKeepsFullTableDedupAndRefusesCorruptCounts) {
    TestContext ctx;
    REQUIRE(ctx.init());
    Builder b;
    b.init(&ctx.mod);
    struct Pair {
        Str key;
        Str value;
    };
    Pair pairs[Module::kMaxHeaderPoolEntries]{};
    for (auto& pair : pairs) pair = {lit("x"), lit("value")};
    CHECK_EQ(b.intern_response_headers(pairs, Module::kMaxHeaderPoolEntries), 1u);
    CHECK_EQ(ctx.mod.header_pool_used, Module::kMaxHeaderPoolEntries);
    CHECK_EQ(ctx.mod.header_sets[0].count, Module::kMaxHeaderPoolEntries);
    CHECK_EQ(b.intern_response_headers(pairs, Module::kMaxHeaderPoolEntries), 1u);
    CHECK_EQ(b.intern_response_headers(pairs, 1), 0u);
    CHECK_EQ(ctx.mod.header_set_count, 1u);
    ctx.mod.header_pool_used = UINT32_MAX;
    CHECK_EQ(b.intern_response_headers(pairs, 1), 0u);
    ctx.mod.header_pool_used = Module::kMaxHeaderPoolEntries;
    ctx.mod.header_sets[0] = {Module::kMaxHeaderPoolEntries, 1};
    CHECK_EQ(b.intern_response_headers(pairs, 1), 0u);
    ctx.mod.header_set_count = UINT32_MAX;
    CHECK_EQ(b.intern_response_headers(pairs, 1), 0u);
    for (auto& body : ctx.mod.response_bodies) body = lit("duplicate");
    ctx.mod.response_body_count = Module::kMaxResponseBodies;
    CHECK_EQ(b.intern_response_body(lit("duplicate")), 1u);
    CHECK_EQ(b.intern_response_body(lit("new")), 0u);
    ctx.mod.response_body_count = UINT32_MAX;
    CHECK_EQ(b.intern_response_body(lit("duplicate")), 0u);
    ctx.destroy();
}

TEST(RirBuilder, YieldCountExhaustionRefusesBeforeEmit) {
    TestContext ctx;
    REQUIRE(ctx.init());
    Builder b;
    b.init(&ctx.mod);
    auto* fn = V(b.create_function(lit("yield"), lit("/"), 1));
    auto entry = V(b.create_block(fn, lit("entry")));
    b.set_insert_point(fn, entry);
    fn->yield_count = UINT32_MAX - 1;
    V(b.emit_yield_http_get(lit("/"), kNoValue));
    CHECK_EQ(fn->yield_count, UINT32_MAX);
    const auto values = fn->value_count;
    const auto insts = b.cur_block->inst_count;
    const auto used = ctx.arena.space_used();
    CHECK_FALSE(b.emit_yield_http_get(lit("/"), kNoValue).has_value());
    CHECK_EQ(fn->value_count, values);
    CHECK_EQ(b.cur_block->inst_count, insts);
    CHECK_EQ(ctx.arena.space_used(), used);
    ctx.destroy();
}

TEST(RirBuilder, HttpRaceTimerBoundsKeepPackedFieldsDisjoint) {
    TestContext ctx;
    REQUIRE(ctx.init());
    Builder b;
    b.init(&ctx.mod);
    auto* fn = V(b.create_function(lit("race"), lit("/"), 1));
    auto entry = V(b.create_block(fn, lit("entry")));
    b.set_insert_point(fn, entry);
    auto* type = V(b.make_type(TypeKind::I64));
    auto v = V(b.emit_const_i32(1));
    ValueId values[3] = {v, v, v};
    fn->yield_count = UINT16_MAX;
    const i64 invalid[] = {INT64_MIN, -1, 0, 60001, INT64_MAX};
    const auto before = b.cur_block->inst_count;
    for (auto ms : invalid)
        CHECK_FALSE(b.emit_yield_http_race(type, values, 3, 1, ms, UINT16_MAX).has_value());
    CHECK_EQ(b.cur_block->inst_count, before);
    auto result = V(b.emit_yield_http_race(type, values, 3, 1, 60000, UINT16_MAX));
    const auto bits = b.cur_block->insts[fn->values[result.id].def_inst].imm.i64_val;
    CHECK_EQ(bits, (i64{UINT16_MAX} << 32) + (i64{1} << 24) + 60000);
    ctx.destroy();
}

TEST(RirVerifier, HandlerBuilderFillsMaximumBranchCapacity) {
    VerifyHandlerAutomaton automaton{};
    automaton.node_count = VerifyHandlerAutomaton::kMaxNodes;
    for (auto& node : automaton.nodes) {
        node.kind = VerifyHandlerNodeKind::Branch;
        node.target_count = 2;
        node.targets[0] = 0;
        node.targets[1] = VerifyHandlerAutomaton::kMaxNodes - 1;
    }
    VerifyHandlerProtocolModel protocol;
    REQUIRE(build_handler_protocol_model(
                automaton, VerifyHandlerAutomaton::kMaxNodes - 1, nullptr, protocol)
                .ok);
    CHECK_EQ(protocol.model.action_count, VerifyHandlerAutomaton::kMaxNodes * 2);
    CHECK_EQ(protocol.model.actor_count, 1u);
    CHECK_EQ(protocol.model.actors[0].initial, VerifyHandlerAutomaton::kMaxNodes - 1);
    CHECK_EQ(protocol.model.actors[0].terminal, VerifyHandlerAutomaton::kMaxNodes);
    CHECK_EQ(protocol.model.actors[0].location_count, VerifyHandlerAutomaton::kMaxNodes + 1);
    CHECK_EQ(protocol.model.actions[0].from, 0u);
    CHECK_EQ(protocol.model.actions[1].to, VerifyHandlerAutomaton::kMaxNodes - 1);
    CHECK_EQ(protocol.model.actions[VerifyHandlerAutomaton::kMaxNodes * 2 - 2].from,
             VerifyHandlerAutomaton::kMaxNodes - 1);
    CHECK_EQ(protocol.model.actions[VerifyHandlerAutomaton::kMaxNodes * 2 - 1].to,
             VerifyHandlerAutomaton::kMaxNodes - 1);
}

TEST(RirVerifier, HandlerBuilderPreservesMaximumPeerActorRebaseAndFailureOwnership) {
    VerifyHandlerAutomaton automaton{};
    automaton.node_count = 2;
    automaton.nodes[0].kind = VerifyHandlerNodeKind::Yield;
    automaton.nodes[0].target_count = 1;
    automaton.nodes[0].targets[0] = 1;
    automaton.nodes[0].wait_arm_mask = kWaitEventArmRecv | kWaitEventArmTimer;
    verify::Action actions[7]{};
    verify::Model peer{};
    peer.actor_count = 7;
    peer.actions = actions;
    peer.action_count = 7;
    verify::Invariant invariant{};
    peer.invariants = &invariant;
    peer.invariant_count = 1;
    for (range_int<0, 7> actor;;) {
        actor.at(peer.actors) = {2, 0, 1};
        actor.at(actions).actor = actor.to<decltype(verify::Action::actor)>();
        actor.at(actions).to = 1;
        if (!actor.try_set((actor + range_constant<1>()).value())) break;
    }
    VerifyPeerBinding binding{};
    binding.block_index = 0;
    binding.arm_count = 2;
    binding.arms[0] = {kWaitEventArmRecv, 1, 1};
    binding.arms[1] = {kWaitEventArmTimer, 2, 2};
    VerifyPeerEnvironment environment{0, &peer, &binding, 1};
    VerifyHandlerProtocolModel protocol;
    REQUIRE(build_handler_protocol_model(automaton, 0, &environment, protocol).ok);
    CHECK_EQ(protocol.model.actor_count, 8u);
    CHECK_EQ(protocol.model.action_count, 11u);
    CHECK_EQ(protocol.model.actors[0].terminal, 3u);
    CHECK(protocol.model.invariants == &invariant);
    CHECK_EQ(protocol.model.invariant_count, 1u);
    for (range_int<0, 7> actor;;) {
        CHECK_EQ(protocol.model.actions[actor.index()].actor,
                 (actor + range_constant<1>()).to<decltype(verify::Action::actor)>());
        CHECK_EQ(actor.at(actions).actor, actor.to<decltype(verify::Action::actor)>());
        if (!actor.try_set((actor + range_constant<1>()).value())) break;
    }
    CHECK_EQ(protocol.model.actions[7].from, 0u);
    CHECK_EQ(protocol.model.actions[7].to, 2u);
    CHECK_EQ(protocol.model.actions[8].from, 2u);
    CHECK_EQ(protocol.model.actions[8].guard_set, 1u);
    CHECK_EQ(protocol.model.actions[9].guard_set, 2u);
    CHECK_EQ(protocol.model.actions[10].to, 3u);
    CHECK_EQ(build_handler_protocol_model(automaton, UINT32_MAX, &environment, protocol).issue.code,
             VerifyIssueCode::InvalidHandlerAutomaton);
    CHECK_EQ(protocol.model.actor_count, 0u);
    CHECK(protocol.model.actions == nullptr);
    CHECK(protocol.arena.current == nullptr);
    environment.model = nullptr;
    CHECK_EQ(build_handler_protocol_model(automaton, 0, &environment, protocol).issue.code,
             VerifyIssueCode::ConcurrentProtocolFailure);
    CHECK_EQ(protocol.model.actor_count, 0u);
    CHECK(protocol.model.actions == nullptr);
    CHECK(protocol.arena.current != nullptr);
}

TEST(RirVerifier, HandlerFailureTraceKeepsCycleAndTruncationBoundaries) {
    const i64 lengths[] = {5, 40};
    for (auto size : lengths) {
        range_int<1, 41> length;
        REQUIRE(length.try_set(size));
        const auto last = length - range_constant<1>();
        VerifyHandlerAutomaton automaton{};
        automaton.node_count = length.to<decltype(automaton.node_count)>();
        for (range_int<0, 40> i; i < length.value();) {
            auto& node = i.at(automaton.nodes);
            node.kind =
                i == last.value() ? VerifyHandlerNodeKind::Yield : VerifyHandlerNodeKind::Jump;
            node.target_count = 1;
            node.targets[0] = i == last.value()
                                  ? last.to<decltype(BlockId::id)>()
                                  : (i + range_constant<1>()).to<decltype(BlockId::id)>();
            node.wait_arm_mask = kWaitEventArmTimer;
            if (!i.try_set((i + range_constant<1>()).value())) break;
        }
        const auto result =
            verify_handler_concurrency(automaton, 0, 17, {}, {50, 50, 1000}, nullptr);
        CHECK_FALSE(result.ok);
        CHECK_EQ(result.issue.code, VerifyIssueCode::HandlerLivelock);
        CHECK_EQ(result.issue.function_index, 17u);
        CHECK_EQ(result.issue.block_index, last.to<decltype(result.issue.block_index)>());
        CHECK_EQ(result.issue.trace_count,
                 (length + range_constant<1>())
                     .min(range_constant<VerifyIssue::kMaxTrace>())
                     .to<decltype(result.issue.trace_count)>());
        CHECK_EQ(result.issue.trace_truncated, size == 40);
        CHECK_EQ(result.issue.cycle_start,
                 size == 40 ? 255 : last.to<decltype(result.issue.cycle_start)>());
        for (range_int<0, VerifyIssue::kMaxTrace> i; i < result.issue.trace_count;) {
            CHECK_EQ(i.at(result.issue.trace),
                     i.min(last).to<decltype(VerifyIssue::block_index)>());
            CHECK_EQ(i.at(result.issue.trace_actors), 0u);
            if (!i.try_set((i + range_constant<1>()).value())) break;
        }
    }
}

TEST(RirVerifier, AutomatonWalkRetainsFullCapacityAndRejectsForgedBounds) {
    VerifyHandlerAutomaton automaton{};
    automaton.node_count = VerifyHandlerAutomaton::kMaxNodes;
    for (range_int<0, VerifyHandlerAutomaton::kMaxNodes> i;;) {
        auto& node = i.at(automaton.nodes);
        if (i < VerifyHandlerAutomaton::kMaxNodes - 1) {
            node.kind = VerifyHandlerNodeKind::Jump;
            node.target_count = 1;
            node.targets[0] = (i + range_constant<1>()).to<decltype(BlockId::id)>();
        }
        if (!i.try_set((i + range_constant<1>()).value())) break;
    }
    REQUIRE(verify_handler_automaton(automaton).ok);
    auto& last = automaton.nodes[VerifyHandlerAutomaton::kMaxNodes - 1];
    last.kind = VerifyHandlerNodeKind::Jump;
    last.target_count = 1;
    last.targets[0] = 0;
    automaton.nodes[0].is_bounded_loop_header = true;
    automaton.nodes[0].bounded_loop_latch = VerifyHandlerAutomaton::kMaxNodes - 1;
    automaton.nodes[0].bounded_loop_exit = -1;
    auto result = verify_handler_automaton(automaton);
    CHECK_FALSE(result.ok);
    CHECK(result.issue.code == VerifyHandlerCheckIssueCode::NonYieldingCycle);
    automaton.nodes[0].target_count = 3;
    result = verify_handler_automaton(automaton);
    CHECK_FALSE(result.ok);
    CHECK(result.issue.code == VerifyHandlerCheckIssueCode::InvalidTarget);
    CHECK_EQ(result.issue.target_index, 3u);
    automaton.node_count = UINT32_MAX;
    CHECK_FALSE(verify_handler_automaton(automaton).ok);
    CHECK_FALSE(verify_handler_runtime_states(automaton).ok);
}

TEST(RirVerifier, RuntimeWalkAcceptsFullByteTransitionCountsAndPreservesFailureCounts) {
    VerifyHandlerAutomaton automaton{};
    automaton.node_count = VerifyHandlerAutomaton::kMaxNodes;
    for (auto& node : automaton.nodes) {
        node.kind = VerifyHandlerNodeKind::Yield;
        node.wait_arm_mask = kWaitEventArmTimer;
        node.runtime = VerifyRuntimeProtocolModel::check_yield(u8(jit::YieldKind::Timer), 1);
        node.runtime.submit_transition_count = UINT8_MAX;
        node.runtime.completion_transition_count = UINT8_MAX;
        node.runtime.fail_closed_transition_count = UINT8_MAX;
    }
    auto result = verify_handler_runtime_states(automaton);
    REQUIRE(result.ok);
    CHECK_EQ(result.runtime_state_count, 2 * VerifyHandlerAutomaton::kMaxNodes);
    CHECK_EQ(result.runtime_transition_count,
             VerifyHandlerAutomaton::kMaxNodes * (1 + 2 * UINT8_MAX));
    automaton.nodes[0].runtime.ok = false;
    result = verify_handler_runtime_states(automaton);
    CHECK_FALSE(result.ok);
    CHECK_EQ(result.runtime_state_count, 2u);
    CHECK_EQ(result.runtime_transition_count, 1u);
}

TEST(RirVerifier, AutomatonBuilderRetainsMaximumCountsAndChecksResumeStorage) {
    TestContext ctx;
    REQUIRE(ctx.init());
    Function fn{};
    fn.block_count = VerifyHandlerAutomaton::kMaxNodes;
    fn.blocks = ctx.arena.alloc_array<Block>(VerifyHandlerAutomaton::kMaxNodes);
    REQUIRE(fn.blocks != nullptr);
    Instruction term{};
    term.op = Opcode::Br;
    for (range_int<0, VerifyHandlerAutomaton::kMaxNodes> i;;) {
        fn.blocks[i.index()] = Block{};
        fn.blocks[i.index()].insts = &term;
        fn.blocks[i.index()].inst_count = 1;
        if (!i.try_set((i + range_constant<1>()).value())) break;
    }
    VerifyHandlerAutomaton automaton{};
    REQUIRE(build_verify_handler_automaton(&fn, automaton));
    CHECK_EQ(automaton.node_count, VerifyHandlerAutomaton::kMaxNodes);
    CHECK_EQ(automaton.edge_count, 2 * VerifyHandlerAutomaton::kMaxNodes);
    term.op = Opcode::YieldTimer;
    term.imm.i64_val = (i64{u8(jit::YieldKind::Any)} << 48) | 25;
    REQUIRE(build_verify_handler_automaton(&fn, automaton));
    CHECK_EQ(automaton.yield_count, VerifyHandlerAutomaton::kMaxNodes);
    CHECK_EQ(automaton.runtime_submit_count, 2 * VerifyHandlerAutomaton::kMaxNodes);
    CHECK_EQ(automaton.runtime_completion_count, 2 * VerifyHandlerAutomaton::kMaxNodes);
    CHECK_EQ(automaton.runtime_fail_closed_count, 2 * VerifyHandlerAutomaton::kMaxNodes);
    fn.block_count = 1;
    fn.has_explicit_resume_blocks = true;
    fn.yield_count = Function::kMaxResumeBlocks;
    term.imm.i64_val =
        (i64{u8(jit::YieldKind::Timer)} << 48) | (i64{Function::kMaxResumeBlocks} << 32) | 1;
    CHECK_FALSE(build_verify_handler_automaton(&fn, automaton));
    term.imm.i64_val = (i64{u8(jit::YieldKind::Timer)} << 48) | 1;
    REQUIRE(build_verify_handler_automaton(&fn, automaton));
    CHECK_EQ(automaton.nodes[0].targets[0], fn.resume_blocks[0]);
    ctx.destroy();
}

TEST(RirVerifier, PhiDepthPreservesNegativeDomainAndRejectsExhaustedDepth) {
    Type scalar{TypeKind::I64, nullptr, nullptr};
    Type optional{TypeKind::Optional, &scalar, nullptr};
    CHECK(verify_phi_types_equal(&scalar, &scalar, INT64_MIN));
    CHECK(verify_phi_types_equal(&optional, &optional, INT64_MIN));
    CHECK(verify_phi_types_equal(&scalar, &scalar, 64));
    CHECK_FALSE(verify_phi_types_equal(&optional, &optional, 64));
    CHECK_FALSE(verify_phi_types_equal(&scalar, &scalar, 65));
    Function fn{};
    fn.block_count = UINT32_MAX;
    CHECK(verify_phi_dominates(fn, {0}, {1}));
    CHECK(verify_phi_dominates(fn, {1}, {1}));
    CHECK_FALSE(verify_phi_dominates(fn, {1}, {2}));
}

TEST(RirVerifier, FunctionReachabilityRetainsMaximumQueueAndEdgeCounts) {
    TestContext ctx;
    REQUIRE(ctx.init());
    Function fn{};
    fn.block_count = VerifyHandlerAutomaton::kMaxNodes;
    fn.blocks = ctx.arena.alloc_array<Block>(VerifyHandlerAutomaton::kMaxNodes);
    auto* terms = ctx.arena.alloc_array<Instruction>(VerifyHandlerAutomaton::kMaxNodes);
    REQUIRE(fn.blocks && terms);
    for (range_int<0, VerifyHandlerAutomaton::kMaxNodes> i;;) {
        auto& block = fn.blocks[i.index()];
        block = Block{};
        block.id = {i.to<decltype(BlockId::id)>()};
        block.insts = &terms[i.index()];
        block.inst_count = 1;
        auto& term = terms[i.index()];
        term = Instruction{};
        term.op = Opcode::RetStatus;
        if (i < VerifyHandlerAutomaton::kMaxNodes - 1) {
            term.op = Opcode::Br;
            term.imm.block_targets[0] = {(i + range_constant<1>()).to<decltype(BlockId::id)>()};
            term.imm.block_targets[1] = {VerifyHandlerAutomaton::kMaxNodes - 1};
        }
        if (!i.try_set((i + range_constant<1>()).value())) break;
    }
    auto result = verify_function(&fn);
    REQUIRE(result.ok);
    CHECK_EQ(result.summary.block_count, VerifyHandlerAutomaton::kMaxNodes);
    CHECK_EQ(result.summary.reachable_block_count, VerifyHandlerAutomaton::kMaxNodes);
    CHECK_EQ(result.summary.branch_edge_count, 2 * (VerifyHandlerAutomaton::kMaxNodes - 1));
    CHECK_EQ(result.summary.terminal_block_count, 1u);
    fn.has_explicit_resume_blocks = true;
    fn.resume_blocks[0] = VerifyHandlerAutomaton::kMaxNodes - 1;
    VerifyOptions permissive{};
    permissive.require_all_blocks_reachable = false;
    result = verify_function(&fn, 0, permissive);
    REQUIRE(result.ok);
    CHECK_EQ(result.summary.reachable_block_count, 1u);
    CHECK_EQ(result.summary.branch_edge_count, 0u);
    result = verify_function(&fn);
    CHECK_FALSE(result.ok);
    CHECK(result.issue.code == VerifyIssueCode::UnreachableBlock);
    CHECK_EQ(result.issue.block_index, 0u);
    CHECK_EQ(result.summary.reachable_block_count, 1u);
    for (range_int<0, 3> i;;) {
        ctx.mod.functions[i.index()] = fn;
        ctx.mod.functions[i.index()].has_explicit_resume_blocks = false;
        if (!i.try_set((i + range_constant<1>()).value())) break;
    }
    ctx.mod.func_count = 3;
    result = verify_module(ctx.mod);
    REQUIRE(result.ok);
    CHECK_EQ(result.summary.function_count, 3u);
    CHECK_EQ(result.summary.block_count, 3 * VerifyHandlerAutomaton::kMaxNodes);
    CHECK_EQ(result.summary.reachable_block_count, 3 * VerifyHandlerAutomaton::kMaxNodes);
    CHECK_EQ(result.summary.terminal_block_count, 3u);
    CHECK_EQ(result.summary.branch_edge_count, 6 * (VerifyHandlerAutomaton::kMaxNodes - 1));
    ctx.destroy();
}

TEST(RirVerifier, FunctionWalkPreservesPartialSummaryAndTerminatorErrorOrder) {
    Instruction terms[2]{};
    terms[0].op = Opcode::RetStatus;
    terms[1].op = Opcode::Br;
    terms[1].imm.block_targets[0] = {2};
    Block blocks[2]{};
    blocks[0].id = {0};
    blocks[0].insts = &terms[0];
    blocks[0].inst_count = 1;
    blocks[1].id = {1};
    blocks[1].insts = &terms[1];
    blocks[1].inst_count = 1;
    Function fn{};
    fn.blocks = blocks;
    fn.block_count = 2;
    auto result = verify_function(&fn, 17);
    CHECK_FALSE(result.ok);
    CHECK(result.issue.code == VerifyIssueCode::InvalidBranchTarget);
    CHECK_EQ(result.issue.function_index, 17u);
    CHECK_EQ(result.issue.block_index, 1u);
    CHECK_EQ(result.issue.inst_index, 0u);
    CHECK_EQ(result.summary.block_count, 2u);
    CHECK_EQ(result.summary.terminal_block_count, 1u);
    CHECK_EQ(result.summary.reachable_block_count, 0u);
    blocks[0].inst_count = 2;
    result = verify_function(&fn, 17);
    CHECK_FALSE(result.ok);
    CHECK(result.issue.code == VerifyIssueCode::TerminatorBeforeEnd);
    CHECK_EQ(result.issue.block_index, 0u);
    CHECK_EQ(result.issue.inst_index, 0u);
    CHECK_EQ(result.summary.terminal_block_count, 0u);
}

TEST(RirVerifier, InternalRaceSsaAndCycleWalkRetainMaximumBlockDomain) {
    TestContext ctx;
    REQUIRE(ctx.init());
    Builder b;
    b.init(&ctx.mod);
    auto* fn = V(b.create_function(lit("race_chain"), lit("/race-chain"), 'G'));
    const auto entry = V(b.create_block(fn, lit("entry")));
    const auto call = V(b.create_block(fn, lit("call")));
    const auto resume = V(b.create_block(fn, lit("resume")));
    const auto success = V(b.create_block(fn, lit("success")));
    const auto failure = V(b.create_block(fn, lit("failure")));
    FixedVec<BlockId, VerifyHandlerAutomaton::kMaxNodes - 5> chain;
    for (range_int<0, VerifyHandlerAutomaton::kMaxNodes - 5> i;;) {
        REQUIRE(chain.push(V(b.create_block(fn, lit("chain")))));
        if (!i.try_set((i + range_constant<1>()).value())) break;
    }
    auto* string = V(b.make_type(TypeKind::Str));
    auto* integer = V(b.make_type(TypeKind::I32));
    auto* optional_string = V(b.make_type(TypeKind::Optional, string));
    FieldDef fields[3] = {
        {lit("outcome"), integer}, {lit("winner"), integer}, {lit("reply"), optional_string}};
    auto* structure = V(b.create_struct(lit("HttpRace"), fields, 3));
    auto* aggregate = V(b.make_type(TypeKind::Struct, nullptr, structure));
    fn->yield_count = 1;
    fn->yield_payload = ctx.arena.alloc_array<decltype(+*fn->yield_payload)>(1);
    fn->yield_kinds = ctx.arena.alloc_array<u8>(1);
    fn->yield_arm_masks = ctx.arena.alloc_array<u8>(1);
    REQUIRE(fn->yield_payload && fn->yield_kinds && fn->yield_arm_masks);
    fn->yield_payload[0] = 0;
    fn->yield_kinds[0] = 0xff;
    fn->yield_arm_masks[0] = 0;
    fn->has_explicit_resume_blocks = true;
    fn->resume_blocks[0] = entry.id;
    fn->resume_blocks[1] = resume.id;
    b.set_insert_point(fn, entry);
    const auto policy = V(b.emit_const_str(
        lit(R"({"address":"127.0.0.1","serverName":"localhost","caFile":"/ca.pem","path":"/"})")));
    const auto request = V(b.emit_const_str(lit("{}")));
    const auto timeout = V(b.emit_const_i32(100));
    VOK(b.emit_jmp(call));
    b.set_insert_point(fn, call);
    ValueId arguments[6] = {policy, request, timeout, policy, request, timeout};
    const auto race = V(b.emit_yield_http_race(aggregate, arguments, 6, 0xff, 0, 1));
    b.set_insert_point(fn, resume);
    V(b.emit_struct_field(race, lit("outcome"), integer));
    V(b.emit_struct_field(race, lit("winner"), integer));
    V(b.emit_struct_field(race, lit("reply"), optional_string));
    const auto condition = V(b.emit_const_bool(true));
    VOK(b.emit_br(condition, success, chain.data[0]));
    b.set_insert_point(fn, success);
    VOK(b.emit_ret_status(204));
    b.set_insert_point(fn, failure);
    VOK(b.emit_ret_status(503));
    for (range_int<0, VerifyHandlerAutomaton::kMaxNodes - 5> i;;) {
        b.set_insert_point(fn, i.at(chain.data));
        const auto next = i + range_constant<1>();
        const auto target = next < chain.len ? chain.data[next.index()] : failure;
        VOK(b.emit_br(condition, target, failure));
        if (!i.try_set(next.value())) break;
    }
    auto result = verify_function(fn);
    REQUIRE(result.ok);
    CHECK_EQ(result.summary.block_count, VerifyHandlerAutomaton::kMaxNodes);
    CHECK_EQ(result.summary.reachable_block_count, VerifyHandlerAutomaton::kMaxNodes);
    CHECK_EQ(result.summary.branch_edge_count, 2 * (VerifyHandlerAutomaton::kMaxNodes - 3));
    CHECK_EQ(result.summary.yield_count, 1u);
    auto& last = fn->blocks[VerifyHandlerAutomaton::kMaxNodes - 1].insts[0];
    last.imm.block_targets[0] = resume;
    result = verify_function(fn);
    CHECK_FALSE(result.ok);
    CHECK(result.issue.code == VerifyIssueCode::NonYieldingControlCycle);
    last.imm.block_targets[0] = call;
    result = verify_function(fn);
    CHECK_FALSE(result.ok);
    CHECK(result.issue.code == VerifyIssueCode::YieldMetadataMismatch);
    ctx.destroy();
}

TEST(RirVerifier, PersistentScalarSlotWidthConsistencyAndOverlap) {
    // 1. Valid: two adjacent compact 1-slot Int locals + one at the final slot.
    {
        TestContext ctx;
        REQUIRE(ctx.init());
        Builder b;
        b.init(&ctx.mod);
        auto* fn = V(b.create_function(lit("compact_ok"), lit("/ok"), 1));
        auto entry = V(b.create_block(fn, lit("entry")));
        b.set_insert_point(fn, entry);
        auto v0 = V(b.emit_integer(TypeKind::Int, __int128{42}, {}));
        auto v1 = V(b.emit_integer(TypeKind::Int, __int128{-7}, {}));
        VOK(b.emit_ctx_store_scalar(kPersistentLocalSlotBase, v0, {}, true));
        VOK(b.emit_ctx_store_scalar(kPersistentLocalSlotBase + 1, v1, {}, true));
        VOK(b.emit_ctx_store_scalar(kMaxJitHandlerSlots - 1, v0, {}, true));
        V(b.emit_ctx_load_scalar(kPersistentLocalSlotBase, TypeKind::Int, {}, true));
        V(b.emit_ctx_load_scalar(kPersistentLocalSlotBase + 1, TypeKind::Int, {}, true));
        V(b.emit_ctx_load_scalar(kMaxJitHandlerSlots - 1, TypeKind::Int, {}, true));
        VOK(b.emit_ret_status(200));
        CHECK(verify_function(fn).ok);
        ctx.destroy();
    }

    // 2. Reject: width mismatch on the same slot (1-slot store vs 2-slot load).
    {
        TestContext ctx;
        REQUIRE(ctx.init());
        Builder b;
        b.init(&ctx.mod);
        auto* fn = V(b.create_function(lit("mismatch"), lit("/mismatch"), 1));
        auto entry = V(b.create_block(fn, lit("entry")));
        b.set_insert_point(fn, entry);
        auto v0 = V(b.emit_integer(TypeKind::Int, __int128{42}, {}));
        VOK(b.emit_ctx_store_scalar(kPersistentLocalSlotBase, v0, {}, true));
        V(b.emit_ctx_load_scalar(kPersistentLocalSlotBase, TypeKind::Int, {}, false));
        VOK(b.emit_ret_status(200));
        auto res = verify_function(fn);
        CHECK_FALSE(res.ok);
        CHECK(res.issue.code == VerifyIssueCode::InvalidCacheNotification);
        ctx.destroy();
    }

    // 3. Reject: 2-slot Int at slot N overlaps 1-slot scalar at slot N+1.
    {
        TestContext ctx;
        REQUIRE(ctx.init());
        Builder b;
        b.init(&ctx.mod);
        auto* fn = V(b.create_function(lit("overlap"), lit("/overlap"), 1));
        auto entry = V(b.create_block(fn, lit("entry")));
        b.set_insert_point(fn, entry);
        auto v0 = V(b.emit_integer(TypeKind::Int, __int128{42}, {}));
        auto v1 = V(b.emit_const_i64(7));
        VOK(b.emit_ctx_store_scalar(kPersistentLocalSlotBase, v0, {}, false));
        VOK(b.emit_ctx_store_scalar(kPersistentLocalSlotBase + 1, v1, {}, false));
        VOK(b.emit_ret_status(200));
        auto res = verify_function(fn);
        CHECK_FALSE(res.ok);
        CHECK(res.issue.code == VerifyIssueCode::InvalidCacheNotification);
        ctx.destroy();
    }

    // 4. Reject: compact_i64_slot set on non-Int scalar (builder & verifier).
    {
        TestContext ctx;
        REQUIRE(ctx.init());
        Builder b;
        b.init(&ctx.mod);
        auto* fn = V(b.create_function(lit("bad_flag"), lit("/bad"), 1));
        auto entry = V(b.create_block(fn, lit("entry")));
        b.set_insert_point(fn, entry);
        auto v0 = V(b.emit_const_i64(7));
        CHECK_FALSE(b.emit_ctx_store_scalar(kPersistentLocalSlotBase, v0, {}, true).has_value());
        VOK(b.emit_ctx_store_scalar(kPersistentLocalSlotBase, v0, {}, false));
        fn->blocks[0].insts[1].compact_i64_slot = true;
        VOK(b.emit_ret_status(200));
        auto res = verify_function(fn);
        CHECK_FALSE(res.ok);
        CHECK(res.issue.code == VerifyIssueCode::InvalidCacheNotification);
        ctx.destroy();
    }

    // 5. Reject malformed storage pointers without crashing.
    {
        Function fn{};
        fn.block_count = 1;
        fn.blocks = nullptr;
        CHECK_FALSE(valid_persistent_scalar_slots(fn));

        Block blk{};
        blk.inst_count = 1;
        blk.insts = nullptr;
        fn.blocks = &blk;
        CHECK_FALSE(valid_persistent_scalar_slots(fn));
    }
}
