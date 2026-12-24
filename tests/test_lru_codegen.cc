#include "rut/compiler/rir_builder.h"
#include "rut/compiler/verifier.h"
#include "rut/jit/codegen.h"
#include "rut/runtime/arena.h"
#include "test.h"

#include <llvm-c/Core.h>

using namespace rut;
using namespace rut::rir;

TEST(lru_codegen, rejects_malformed_operations_before_llvm) {
    MmapArena arena;
    REQUIRE(arena.init(4096));
    Module module{};
    module.name = lit_str("lru_test");
    module.arena = &arena;
    module.functions = arena.alloc_array<Function>(1);
    REQUIRE(module.functions);
    module.func_cap = 1;
    module.lru_instance_count = 1;
    module.lru_instances[0] = {lit_str("cache"), 2, 100, 8, 8};
    Builder builder;
    builder.init(&module);
    auto fn_result = builder.create_function(lit_str("lru"), lit_str("/"), 'G');
    REQUIRE(fn_result);
    Function* fn = fn_result.value();
    auto block_result = builder.create_block(fn, lit_str("entry"));
    REQUIRE(block_result);
    builder.set_insert_point(fn, block_result.value());
    auto key = builder.emit_const_str(lit_str("a"));
    REQUIRE(key);
    auto number = builder.emit_const_i32(1);
    REQUIRE(number);
    auto value = builder.emit_lru(Opcode::LruGet, 0, key.value(), kNoValue);
    REQUIRE(value);
    auto set = builder.emit_lru(Opcode::LruSet, 0, key.value(), key.value());
    REQUIRE(set);
    REQUIRE(builder.emit_ret_status(200));
    auto& op = fn->entry()->insts[2];
    REQUIRE(verify_module(module).ok);
    auto valid = jit::codegen(module);
    REQUIRE(valid.ok);
    LLVMDisposeModule(valid.mod);
    LLVMContextDispose(valid.ctx);
    const auto saved = op;
    op.operand_count = 0;
    CHECK_FALSE(jit::codegen(module).ok);
    op = saved;
    op.operands[0] = kNoValue;
    CHECK_FALSE(jit::codegen(module).ok);
    op = saved;
    op.operands[0] = number.value();
    CHECK_FALSE(jit::codegen(module).ok);
    op = saved;
    const Type* original_type = fn->values[value.value().id].type;
    fn->values[value.value().id].type = fn->values[number.value().id].type;
    CHECK_FALSE(jit::codegen(module).ok);
    fn->values[value.value().id].type = original_type;
    auto& set_op = fn->entry()->insts[3];
    const auto saved_set = set_op;
    set_op.operands[1] = number.value();
    CHECK_FALSE(jit::codegen(module).ok);
    set_op = saved_set;
    fn->is_timer = true;
    CHECK_FALSE(jit::codegen(module).ok);
    fn->is_timer = false;
    fn->yield_count = 1;
    CHECK_FALSE(jit::codegen(module).ok);
    fn->yield_count = 0;
    auto* context = LLVMContextCreate();
    CHECK_FALSE(jit::codegen_ws_body(module, context).ok);
    LLVMContextDispose(context);
    arena.destroy();
}

int main(int argc, char** argv) {
    return rut::test::run_all(argc, argv);
}
