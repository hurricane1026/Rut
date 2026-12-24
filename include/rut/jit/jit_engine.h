#pragma once

#include "rut/common/linear_type.h"
#include "rut/common/types.h"
#include "rut/jit/regex_owner.h"
#include "rut/runtime/mapped_array.h"

#include <pthread.h>

// Forward-declare LLVM C API opaque types to avoid pulling LLVM headers
// into runtime code. The actual LLVM headers are only included in
// jit_engine.cc and codegen.cc.
using LLVMOrcLLJITRef = struct LLVMOrcOpaqueLLJIT*;
using LLVMModuleRef = struct LLVMOpaqueModule*;
using LLVMContextRef = struct LLVMOpaqueContext*;

namespace rut::jit {

// IR optimization level applied to each handler module before LLJIT does
// final codegen. O0 skips the mid-level pipeline entirely (fastest
// compile / startup, least optimized code); O1..O3 run `default<O1..O3>`.
// Higher levels trade longer startup compile time for faster handlers.
enum class OptLevel : u8 {
    O0 = 0,
    O1 = 1,
    O2 = 2,
    O3 = 3,
};

bool copy_native_module(LLVMModuleRef source, LLVMModuleRef& copy, LLVMContextRef& context);
void dispose_module(LLVMModuleRef mod, LLVMContextRef ctx);

bool emit_native_object(LLVMModuleRef mod, const char* output, OptLevel level);

// ── JIT Engine ─────────────────────────────────────────────────────
// Wraps LLVM ORC LLJIT via the C API. Compiles LLVM IR modules to
// native code and resolves symbols (including runtime helpers).
//
// Thread safety:
//   - init() / shutdown() on main thread only
//   - compile() is serialized by JitEngine; lookup() uses LLJIT's internal locks
//   - JIT'd function pointers are plain C calls, no LLVM dependency
//
// Lifetime:
//   - One JitEngine per process (not per shard)
//   - Shard threads never touch JitEngine — only call JIT'd fn ptrs

struct JitEngine {
    LLVMOrcLLJITRef lljit = nullptr;

    // Orphaned LLVMContextRefs from compile(). LLVM < 19 can't wrap an
    // existing context into a ThreadSafeContext, so the module's context
    // must be freed separately after LLJIT destroys the module.
    static constexpr u32 kMaxContexts = 64;
    LLVMContextRef contexts[kMaxContexts];
    u32 ctx_count = 0;

    pthread_mutex_t compile_mutex = PTHREAD_MUTEX_INITIALIZER;

    // Slots keep compiled databases alive until LLVM stops referencing them.
    struct RegexSlot {
        char symbol[96]{};

        [[nodiscard]] RegexHandle* database() const& noexcept RUT_LIFETIMEBOUND {
            return db_.get();
        }
        [[nodiscard]] RegexHandle* database() const&& = delete;

    private:
        friend struct JitEngine;
        RegexOwner db_;
    };

    JitEngine() = default;
    JitEngine(const JitEngine&) = delete;
    [[nodiscard]] JitEngine& operator=(const JitEngine&) = delete;
    ~JitEngine();

    [[nodiscard]] i64 regex_slot_count() const noexcept { return regex_slot_count_; }
    [[nodiscard]] const RegexSlot* regex_slot(i64 index) const& noexcept RUT_LIFETIMEBOUND;
    [[nodiscard]] const RegexSlot* regex_slot(i64 index) const&& = delete;

    // IR optimization level for compile(). Set before calling compile();
    // defaults to O2. See OptLevel.
    OptLevel opt_level = OptLevel::O2;

    [[nodiscard]] bool init(bool unoptimized_codegen = false);

    // Compile an LLVM IR module to native code.
    // Always takes ownership of both mod and ctx regardless of return value.
    bool compile(LLVMModuleRef mod, LLVMContextRef ctx);
    [[nodiscard]] RegexSlot* alloc_regex_slot();
    [[nodiscard]] bool prepare_regex_symbols(LLVMModuleRef mod, i64* out_start_count);
    void rollback_regex_symbols(i64 start_count);

    void* lookup(const char* name);
    void shutdown();

private:
    // The first two chunks hold 16 slots each, then sizes double.
    // Keep the existing maximum of 2^31 slots without relocating any chunk.
    static constexpr i64 kInitialRegexSlots = 16;
    static constexpr i64 kRegexChunks = 28;
    static constexpr u64 kRegexScale = UINT64_C(1) << range_constant<kRegexChunks - 1>().to_u64();
    static constexpr i64 kMaxRegexSlots = kInitialRegexSlots * kRegexScale;

    struct RegexSlotLocation {
        range_int<0, kRegexChunks> chunk;
        range_int<0, kMaxRegexSlots> offset;
        range_int<kInitialRegexSlots, kMaxRegexSlots> chunk_size;
    };
    [[nodiscard]] static RegexSlotLocation locate_regex_slot(i64 index) noexcept;

    MappedArray<RegexSlot> regex_chunks_[kRegexChunks];
    i64 regex_slot_count_ = 0;
};

}  // namespace rut::jit
