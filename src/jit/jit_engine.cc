#include "rut/jit/jit_engine.h"

#include "rut/common/range_int.h"
#include "rut/jit/native_helper_symbols.h"
#include "rut/jit/runtime_helpers.h"
#include "rut/platform/write.h"
#include "rut/runtime/crypto_c.h"
#include "safecpp/checked_index_range.h"
#include "safecpp/cstring_view.h"

#include <llvm-c/Analysis.h>
#include <llvm-c/BitReader.h>
#include <llvm-c/BitWriter.h>
#include <llvm-c/Core.h>
#include <llvm-c/Error.h>
#include <llvm-c/LLJIT.h>
#include <llvm-c/Orc.h>
#include <llvm-c/Target.h>
#include <llvm-c/TargetMachine.h>
#include <llvm-c/Transforms/PassBuilder.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

namespace rut::jit {

// ── Error logging (no stdlib) ──────────────────────────────────────

static void log_error(const char* prefix, LLVMErrorRef err) {
    platform::write_diagnostic(prefix);
    if (err) {
        char* msg = LLVMGetErrorMessage(err);
        platform::write_diagnostic(": ");
        platform::write_diagnostic(msg);
        LLVMDisposeErrorMessage(msg);
    }
    platform::write_diagnostic("\n");
}

// ── Runtime Helper Symbol Table ────────────────────────────────────

struct HelperEntry {
    const char* name;
    void* addr;
};

// Null-terminated table of runtime helper symbols.
static const HelperEntry kHelpers[] = {
#define RUT_NATIVE_HELPER_ENTRY(name) {#name, reinterpret_cast<void*>(&(name))},
    RUT_NATIVE_HELPER_SYMBOLS(RUT_NATIVE_HELPER_ENTRY)
#undef RUT_NATIVE_HELPER_ENTRY
        {nullptr, nullptr},
};

// ── JitEngine ──────────────────────────────────────────────────────

[[nodiscard]] bool JitEngine::init(bool unoptimized_codegen) {
    if (lljit) return false;
    // Initialize native target (required before creating LLJIT).
    if (LLVMInitializeNativeTarget()) return false;
    LLVMInitializeNativeAsmPrinter();
    ctx_count = 0;

    LLVMOrcLLJITBuilderRef builder = nullptr;
    if (unoptimized_codegen) {
        char* triple = LLVMGetDefaultTargetTriple();
        LLVMTargetRef target = nullptr;
        char* error = nullptr;
        if (LLVMGetTargetFromTriple(triple, &target, &error)) {
            if (error) LLVMDisposeMessage(error);
            LLVMDisposeMessage(triple);
            return false;
        }
        char* cpu = LLVMGetHostCPUName();
        char* features = LLVMGetHostCPUFeatures();
        auto machine = LLVMCreateTargetMachine(target,
                                               triple,
                                               cpu,
                                               features,
                                               LLVMCodeGenLevelNone,
                                               LLVMRelocPIC,
                                               LLVMCodeModelJITDefault);
        LLVMDisposeMessage(cpu);
        LLVMDisposeMessage(features);
        LLVMDisposeMessage(triple);
        if (!machine) return false;
        builder = LLVMOrcCreateLLJITBuilder();
        LLVMOrcLLJITBuilderSetJITTargetMachineBuilder(
            builder, LLVMOrcJITTargetMachineBuilderCreateFromTargetMachine(machine));
    }
    LLVMErrorRef err = LLVMOrcCreateLLJIT(&lljit, builder);
    if (err) {
        log_error("jit: LLJIT creation failed", err);
        return false;
    }

    // Pre-register all runtime helper symbols as absolute addresses.
    // MangleAndIntern produces correctly mangled names for the target.
    LLVMOrcJITDylibRef main_jd = LLVMOrcLLJITGetMainJITDylib(lljit);

    // Derive the registration buffer from the table (excluding its sentinel),
    // so adding a helper cannot overflow or invalidate a separate magic cap.
    static constexpr u32 count = sizeof(kHelpers) / sizeof(kHelpers[0]) - 1;
    LLVMOrcCSymbolMapPair pairs[count];
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < count; ++i) {
        pairs[i.index()].Name = LLVMOrcLLJITMangleAndIntern(lljit, kHelpers[i.index()].name);
        pairs[i.index()].Sym.Address =
            reinterpret_cast<LLVMOrcExecutorAddress>(kHelpers[i.index()].addr);
        pairs[i.index()].Sym.Flags.GenericFlags = LLVMJITSymbolGenericFlagsExported;
        pairs[i.index()].Sym.Flags.TargetFlags = 0;
    }

    // LLVMOrcAbsoluteSymbols takes ownership of the Name fields in pairs.
    // Do NOT release them after this call.
    LLVMOrcMaterializationUnitRef mu = LLVMOrcAbsoluteSymbols(pairs, count);
    err = LLVMOrcJITDylibDefine(main_jd, mu);
    if (err) {
        log_error("jit: helper registration failed", err);
        // On failure, ownership of mu stays with us.
        LLVMOrcDisposeMaterializationUnit(mu);
        LLVMOrcDisposeLLJIT(lljit);
        lljit = nullptr;
        return false;
    }

    return true;
}

static bool name_has_prefix(const char* name, size_t name_len, const char* prefix) {
    range_int<0, kI64ExclusiveEnd> i;
    while (prefix[i.index()]) {
        if (i.to_u64() >= name_len || name[i.index()] != prefix[i.index()]) return false;
        ++i;
    }
    return true;
}

static bool extract_regex_pattern(LLVMValueRef global, const char** out_ptr, u32* out_len) {
    LLVMValueRef init = LLVMGetInitializer(global);
    if (!init || !LLVMIsAConstantDataSequential(init) || !LLVMIsConstantString(init)) return false;
    size_t len = 0;
    const char* bytes = LLVMGetAsString(init, &len);
    if (!bytes) return false;
    // Only one optional NUL can be removed before the native-u32 boundary.
    range_int<0, __int128_t{UINT32_MAX} + 2> count;
    if (!count.try_set(len)) return false;
    range_int<1, __int128_t{UINT32_MAX} + 2> nonempty;
    if (nonempty.try_set(count.value()) && bytes[(nonempty - range_constant<1>()).index()] == '\0')
        count = nonempty - range_constant<1>();
    range_int<0, __int128_t{UINT32_MAX} + 1> length;
    if (!length.try_set(count.value())) return false;
    *out_ptr = bytes;
    return length.to(out_len);
}

JitEngine::~JitEngine() {
    shutdown();
}

JitEngine::RegexSlotLocation JitEngine::locate_regex_slot(i64 index) noexcept {
    range_int<0, kMaxRegexSlots> offset;
    if (!offset.try_set(index)) RUT_TRAP("Regex slot index out of range");
    range_int<kInitialRegexSlots, kMaxRegexSlots> size = range_constant<kInitialRegexSlots>();
    range_int<0, kRegexChunks> chunk;
    while (offset.value() >= size.value()) {
        if (!offset.try_set((offset - size).value())) RUT_TRAP("Invalid regex slot offset");
        if (chunk > 0 && !size.try_set(size.scaled_by<2>().value()))
            RUT_TRAP("Invalid regex chunk size");
        if (!chunk.try_set((chunk + range_constant<1>()).value()))
            RUT_TRAP("Regex chunk index out of range");
    }
    return {chunk, offset, size};
}

const JitEngine::RegexSlot* JitEngine::regex_slot(i64 index) const& noexcept {
    if (index < 0 || index >= regex_slot_count_) return nullptr;
    const auto location = locate_regex_slot(index);
    const auto& chunk = regex_chunks_[location.chunk.index()];
    return &chunk[location.offset.to<decltype(chunk.size())>()];
}

JitEngine::RegexSlot* JitEngine::alloc_regex_slot() {
    range_int<0, kMaxRegexSlots> slot;
    if (!slot.try_set(regex_slot_count_)) return nullptr;

    const auto location = locate_regex_slot(regex_slot_count_);
    auto& chunk = regex_chunks_[location.chunk.index()];
    if (!chunk.initialized() && !chunk.init_lazy(location.chunk_size.to<decltype(chunk.size())>()))
        return nullptr;
    chunk.construct_to((location.offset + range_constant<1>()).to<decltype(chunk.size())>());
    regex_slot_count_ = (slot + range_constant<1>()).value();
    return &chunk[location.offset.to<decltype(chunk.size())>()];
}

void JitEngine::rollback_regex_symbols(i64 start_count) {
    if (start_count < 0 || start_count > regex_slot_count_) return;
    range_int<1, kMaxRegexSlots + 1> count;
    while (count.try_set(regex_slot_count_) && count > start_count) {
        regex_slot_count_ = (count - range_constant<1>()).value();
        const auto location = locate_regex_slot(regex_slot_count_);
        auto& chunk = regex_chunks_[location.chunk.index()];
        auto& slot = chunk[location.offset.to<decltype(chunk.size())>()];
        slot.db_.reset();
        slot.symbol[0] = '\0';
    }
}

struct CompileLockGuard {
    pthread_mutex_t* mutex;
    explicit CompileLockGuard(pthread_mutex_t* m) : mutex(m) { pthread_mutex_lock(mutex); }
    ~CompileLockGuard() { pthread_mutex_unlock(mutex); }
};

[[nodiscard]] bool JitEngine::prepare_regex_symbols(LLVMModuleRef mod, i64* out_start_count) {
    static constexpr const char* kNormalPatternPrefix = "__rut_regex_pattern_";
    static constexpr const char* kNormalDbPrefix = "__rut_regex_db_";
    *out_start_count = regex_slot_count_;

    for (LLVMValueRef global = LLVMGetFirstGlobal(mod); global;
         global = LLVMGetNextGlobal(global)) {
        size_t name_len = 0;
        const char* name = LLVMGetValueName2(global, &name_len);
        const bool capture = name_has_prefix(name, name_len, "__rut_capture_pattern_");
        const char* kPatternPrefix = capture ? "__rut_capture_pattern_" : kNormalPatternPrefix;
        const char* kDbPrefix = capture ? "__rut_regex_db_capture_" : kNormalDbPrefix;
        if (!name_has_prefix(name, name_len, kPatternPrefix)) continue;

        const char* pattern = nullptr;
        u32 pattern_len = 0;
        if (!extract_regex_pattern(global, &pattern, &pattern_len)) {
            log_error("jit: unable to read regex pattern global", nullptr);
            return false;
        }

        RegexSlot* slot = alloc_regex_slot();
        if (!slot) {
            log_error("jit: regex slot allocation failed", nullptr);
            return false;
        }

        const size_t pattern_prefix_len = strlen(kPatternPrefix);
        range_int<0, sizeof(slot->symbol)> suffix_size;
        const auto admit_suffix = [&] [[nodiscard]] () {
            size_t suffix_len;
            return !sub_overflow(name_len, pattern_prefix_len, &suffix_len) &&
                   suffix_size.try_set(suffix_len);
        };
        range_int<0, sizeof(slot->symbol)> db_prefix_size;
        range_int<0, sizeof(slot->symbol)> terminator;
        if (!admit_suffix() || !db_prefix_size.try_set(strlen(kDbPrefix)) ||
            !terminator.try_set((db_prefix_size + suffix_size).value())) {
            log_error("jit: regex symbol name too long", nullptr);
            return false;
        }
        memcpy(slot->symbol, kDbPrefix, db_prefix_size.to_u64());
        memcpy(
            slot->symbol + db_prefix_size.index(), name + pattern_prefix_len, suffix_size.to_u64());
        terminator.at(slot->symbol) = '\0';

        LLVMValueRef db_global = LLVMGetNamedGlobal(mod, slot->symbol);
        if (!db_global) {
            log_error("jit: regex db global missing", nullptr);
            return false;
        }

        void* database = capture ? rut_helper_regex_capture_compile(pattern, pattern_len)
                                 : rut_helper_regex_compile(pattern, pattern_len);
        if (!database) {
            const char* regex_error = rut_helper_regex_last_compile_error();
            ::safecpp::c_string_view symbol_view =
                ::safecpp::c_string_view::from_literal("<unknown>");
            if (!::safecpp::c_string_view::try_from_array(slot->symbol, &symbol_view))
                symbol_view = ::safecpp::c_string_view::from_literal("<unknown>");
            ::safecpp::c_string_view err_view =
                ::safecpp::c_string_view::from_literal("unknown error");
            if (!regex_error ||
                !::safecpp::c_string_view::try_from_buffer(regex_error, 256, &err_view))
                err_view = ::safecpp::c_string_view::from_literal("unknown error");
            int pattern_prec = range_int{pattern_len}.min(range_constant<0x7fffffff>()).to<int>();
            if (pattern_prec < 0) pattern_prec = 0;
            char msg[384];
            snprintf(msg,
                     sizeof(msg),
                     "jit: regex compilation failed for %s pattern `%.*s`: %s",
                     symbol_view.c_str(),
                     pattern_prec >= 0 ? pattern_prec : 0,
                     pattern,
                     err_view.c_str());
            log_error(msg, nullptr);
            return false;
        }

        slot->db_ = decltype(slot->db_)::adopt(reinterpret_cast<RegexHandle*>(database));
        LLVMContextRef llvm_ctx = LLVMGetModuleContext(mod);
        LLVMTypeRef i64_ty = LLVMInt64TypeInContext(llvm_ctx);
        LLVMTypeRef ptr_ty = LLVMPointerTypeInContext(llvm_ctx, 0);
        LLVMValueRef db_addr = LLVMConstIntToPtr(
            LLVMConstInt(i64_ty, reinterpret_cast<uintptr_t>(slot->database()), 0), ptr_ty);
        LLVMSetInitializer(db_global, db_addr);
        LLVMSetGlobalConstant(db_global, 1);
        LLVMSetLinkage(db_global, LLVMPrivateLinkage);
    }

    return true;
}

// Run the mid-level (new pass manager) optimization pipeline on the
// handler module before it is handed to LLJIT.
//
// Why this is needed: LLJIT's default compile layer only runs the
// backend (instruction selection / scheduling / register allocation).
// It does NOT run the IR-level optimizer, so the codegen output — which
// is fairly direct, mostly unoptimized IR — would otherwise reach the
// backend as-is. Running `default<O2>` here gives mem2reg/SROA/
// instcombine/GVN/DCE/etc., and lets the regex DB pointer constants
// baked in by prepare_regex_symbols() constant-propagate. User functions
// are already inlined at the RIR stage, so this mainly cleans up the
// per-handler IR; runtime helpers remain out-of-line external calls
// (inlining those would need LTO with the runtime bitcode).
//
// The TargetMachine is built for the host CPU/features so the cost model
// matches the code LLJIT will actually emit. It is used only for the IR
// passes here — LLJIT does the final codegen with its own target.
//
// Best-effort: a pipeline failure logs and leaves the (already verified,
// still valid) module unoptimized rather than failing the whole compile.
static const char* opt_pipeline(OptLevel level) {
    switch (level) {
        case OptLevel::O0:
            return nullptr;  // skip the mid-level pipeline entirely
        case OptLevel::O1:
            return "default<O1>";
        case OptLevel::O2:
            return "default<O2>";
        case OptLevel::O3:
            return "default<O3>";
    }
    return "default<O2>";
}

static void optimize_module(const char* triple, LLVMModuleRef mod, OptLevel level) {
    const char* pipeline = opt_pipeline(level);
    if (!pipeline) return;  // O0: nothing to run
    if (!triple) return;

    LLVMTargetRef target = nullptr;
    char* err_msg = nullptr;
    if (LLVMGetTargetFromTriple(triple, &target, &err_msg)) {
        log_error("jit: opt pipeline target lookup failed", nullptr);
        if (err_msg) LLVMDisposeMessage(err_msg);
        return;
    }

    char* cpu = LLVMGetHostCPUName();
    char* features = LLVMGetHostCPUFeatures();
    LLVMTargetMachineRef tm = LLVMCreateTargetMachine(target,
                                                      triple,
                                                      cpu ? cpu : "",
                                                      features ? features : "",
                                                      LLVMCodeGenLevelDefault,
                                                      LLVMRelocDefault,
                                                      LLVMCodeModelJITDefault);
    if (cpu) LLVMDisposeMessage(cpu);
    if (features) LLVMDisposeMessage(features);
    if (!tm) {
        log_error("jit: opt pipeline target machine creation failed", nullptr);
        return;
    }

    LLVMPassBuilderOptionsRef opts = LLVMCreatePassBuilderOptions();
    LLVMErrorRef perr = LLVMRunPasses(mod, pipeline, tm, opts);
    LLVMDisposePassBuilderOptions(opts);
    LLVMDisposeTargetMachine(tm);
    if (perr) {
        // log_error consumes the error via LLVMGetErrorMessage.
        log_error("jit: optimization pipeline failed (continuing unoptimized)", perr);
    }
}

void dispose_module(LLVMModuleRef mod, LLVMContextRef ctx) {
    if (mod) LLVMDisposeModule(mod);
    if (ctx) LLVMContextDispose(ctx);
}

bool copy_native_module(LLVMModuleRef source, LLVMModuleRef& copy, LLVMContextRef& context) {
    auto bitcode = LLVMWriteBitcodeToMemoryBuffer(source);
    context = LLVMContextCreate();
    bool ok = bitcode && context && !LLVMParseBitcodeInContext2(context, bitcode, &copy);
    if (bitcode) LLVMDisposeMemoryBuffer(bitcode);
    if (!ok) {
        dispose_module(copy, context);
        copy = nullptr;
        context = nullptr;
    }
    return ok;
}

bool emit_native_object(LLVMModuleRef mod, const char* output, OptLevel level) {
    LLVMInitializeNativeTarget();
    LLVMInitializeNativeAsmPrinter();
    char* triple = LLVMGetDefaultTargetTriple();
    LLVMTargetRef target = nullptr;
    char* error = nullptr;
    if (LLVMGetTargetFromTriple(triple, &target, &error)) {
        if (error) LLVMDisposeMessage(error);
        LLVMDisposeMessage(triple);
        return false;
    }
    char* cpu = LLVMGetHostCPUName();
    char* features = LLVMGetHostCPUFeatures();
    const auto codegen_level =
        level == OptLevel::O0 ? LLVMCodeGenLevelNone : LLVMCodeGenLevelDefault;
    auto tm = LLVMCreateTargetMachine(
        target, triple, cpu, features, codegen_level, LLVMRelocPIC, LLVMCodeModelSmall);
    LLVMDisposeMessage(cpu);
    LLVMDisposeMessage(features);
    if (!tm) {
        LLVMDisposeMessage(triple);
        return false;
    }
    LLVMSetTarget(mod, triple);
    auto layout = LLVMCreateTargetDataLayout(tm);
    char* layout_str = LLVMCopyStringRepOfTargetData(layout);
    LLVMSetDataLayout(mod, layout_str);
    LLVMDisposeMessage(layout_str);
    LLVMDisposeTargetData(layout);
    optimize_module(triple, mod, level);
    LLVMDisposeMessage(triple);
    bool ok =
        !LLVMTargetMachineEmitToFile(tm, mod, const_cast<char*>(output), LLVMObjectFile, &error);
    if (error) {
        platform::write_diagnostic(error);
        LLVMDisposeMessage(error);
    }
    LLVMDisposeTargetMachine(tm);
    return ok;
}

bool JitEngine::compile(LLVMModuleRef mod, LLVMContextRef ctx) {
    // Always takes ownership of mod and ctx regardless of return value.
    if (!lljit) {
        LLVMDisposeModule(mod);
        LLVMContextDispose(ctx);
        return false;
    }
    CompileLockGuard compile_guard(&compile_mutex);

    // Set the module's data layout and target triple from LLJIT.
    const char* dl = LLVMOrcLLJITGetDataLayoutStr(lljit);
    if (dl) LLVMSetDataLayout(mod, dl);
    const char* triple = LLVMOrcLLJITGetTripleString(lljit);
    if (triple) LLVMSetTarget(mod, triple);

    char* verify_msg = nullptr;
    const bool verify_failed = LLVMVerifyModule(mod, LLVMReturnStatusAction, &verify_msg) != 0;
    // LLVM may populate OutMessage even when verification succeeds (observed as a
    // 1-byte empty strdup on LLVM 22), so it must always be disposed when set.
    if (verify_failed && verify_msg) {
        platform::write_diagnostic("jit: module verification failed: ");
        platform::write_diagnostic(verify_msg);
        platform::write_diagnostic("\n");
    }
    if (verify_msg) LLVMDisposeMessage(verify_msg);
    if (verify_failed) {
        LLVMDisposeModule(mod);
        LLVMContextDispose(ctx);
        return false;
    }

    i64 regex_start_count = 0;
    if (!prepare_regex_symbols(mod, &regex_start_count)) {
        rollback_regex_symbols(regex_start_count);
        LLVMDisposeModule(mod);
        LLVMContextDispose(ctx);
        return false;
    }

    // Run the IR optimization pipeline now that the data layout, target
    // triple, and regex DB constants are all in place. Best-effort.
    optimize_module(triple, mod, opt_level);

    // Wrap module into a ThreadSafeModule for submission to LLJIT.
    // We create a fresh ThreadSafeContext as the lock wrapper. Its internal
    // context differs from the module's context, but LLJIT only uses it
    // for synchronization — the module's own context is used for compilation.
    // The module's original LLVMContext (ctx) is tracked for cleanup in
    // shutdown() after LLJIT has destroyed the module.
    LLVMOrcThreadSafeContextRef tsctx = LLVMOrcCreateNewThreadSafeContext();
    LLVMOrcThreadSafeModuleRef tsm = LLVMOrcCreateNewThreadSafeModule(mod, tsctx);
    LLVMOrcDisposeThreadSafeContext(tsctx);

    // Submit to the main JITDylib. On success, LLJIT owns tsm.
    // We defer tracking `ctx` until *after* the module is accepted: on failure
    // we dispose ctx here rather than letting a failed compile consume a slot
    // in `contexts[]` (and eventually exhaust kMaxContexts).
    LLVMOrcJITDylibRef main_jd = LLVMOrcLLJITGetMainJITDylib(lljit);
    LLVMOrcResourceTrackerRef module_rt = LLVMOrcJITDylibCreateResourceTracker(main_jd);
    LLVMErrorRef err = LLVMOrcLLJITAddLLVMIRModuleWithRT(lljit, module_rt, tsm);
    if (err) {
        log_error("jit: module compilation failed", err);
        rollback_regex_symbols(regex_start_count);
        // On failure, ownership of tsm stays with us; disposing tsm also
        // disposes the inner module. We still own `ctx` (module's original
        // context) — dispose it here to match the verification-failure path.
        LLVMOrcDisposeThreadSafeModule(tsm);
        LLVMContextDispose(ctx);
        LLVMOrcReleaseResourceTracker(module_rt);
        return false;
    }

    LLVMOrcReleaseResourceTracker(module_rt);

    // Track the orphaned context for cleanup in shutdown(), after LLJIT
    // has accepted the module.
    range_int<0, kMaxContexts> context_slot;
    if (context_slot.try_set(ctx_count)) {
        ctx_count = (context_slot + range_constant<1>()).to<decltype(ctx_count)>();
        context_slot.at(contexts) = ctx;
    }

    return true;
}

void* JitEngine::lookup(const char* name) {
    if (!lljit) return nullptr;

    LLVMOrcExecutorAddress addr = 0;
    LLVMErrorRef err = LLVMOrcLLJITLookup(lljit, &addr, name);
    if (err) {
        log_error("jit: symbol lookup failed", err);
        return nullptr;
    }

    // Cast via uintptr_t. The NOLINT suppresses performance-no-int-to-ptr
    // which is unavoidable here — the LLVM C API returns addresses as u64.
    return reinterpret_cast<void*>(  // NOLINT(performance-no-int-to-ptr)
        uintptr_t{addr});
}

void JitEngine::shutdown() {
    // Dispose LLJIT first — this destroys all compiled modules.
    if (lljit) {
        LLVMErrorRef err = LLVMOrcDisposeLLJIT(lljit);
        if (err) {
            log_error("jit: LLJIT disposal failed", err);
        }
        lljit = nullptr;
    }
    // Now safe to dispose orphaned contexts (modules that referenced
    // them have been destroyed by LLJIT above).
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < ctx_count; ++i) {
        LLVMContextDispose(contexts[i.index()]);
    }
    ctx_count = 0;

    for (auto& chunk : regex_chunks_) chunk.destroy();
    regex_slot_count_ = 0;
}

}  // namespace rut::jit
