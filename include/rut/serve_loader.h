#pragma once

// Compiler/harness bridge: compile a `.rut` source file end to end and
// produce a verified RouteConfig. Production invokes this in rut-compile;
// the serving process uses native_program.h and never owns this structure.
//
// This is the seam that connects the three otherwise-separate halves of
// the project — the frontend (lex/parse/analyze), the JIT backend
// (RIR → LLVM → native), and the runtime (shards reading RouteConfig).
// Before this, the only place that wired them together end to end was
// the offline simulate harness (src/sim/), so the production `rut`
// binary could not actually run a user program.
//
// Lifetime contract: a LoadedProgram OWNS everything the running server
// transitively depends on:
//   - the JIT engine (it owns the native handler code the routes call),
//   - the lowered RIR arena (route patterns / response bodies live here),
//   - the source mmap (AST/RIR Str values may point back into it).
// It must therefore outlive every shard. Destroy it only after all
// shards have joined.
//
// Everything here runs once at startup on the main thread. It is NOT a
// hot path, so unlike the runtime it is free to use the compiler's
// heap-allocating frontend APIs.

#include "rut/common/access_log_sink.h"
#include "rut/common/ebpf_plan.h"
#include "rut/compiler/diagnostic.h"
#include "rut/compiler/lower_rir.h"
#include "rut/jit/jit_engine.h"
#include "rut/runtime/listener.h"
#include "rut/runtime/route_table.h"

namespace rut {

// The pipeline stage a load failed at. Lex..Lower carry a Diagnostic
// (with source span); Verify owns a formatted counterexample in detail_buf.
// Codegen..Register do not carry frontend diagnostics (the JIT/bridge report
// success/failure as a bool), so format_load_error falls back to a
// static stage description for those.
enum class LoadStage : u8 {
    Read,
    Lex,
    Parse,
    Analyze,
    BuildMir,
    Lower,
    Verify,
    Codegen,
    JitCompile,
    Register,
};

struct LoadError {
    LoadStage stage = LoadStage::Read;
    bool has_diag = false;  // true iff `diag` was populated by the frontend
    bool has_verification_failure = false;
    bool source_limit_exceeded = false;
    bool routes_only_rejected = false;
    Diagnostic diag{};
    // Owns the bytes of `diag.detail`. The frontend's Diagnostic::detail can
    // point into analyzer-owned storage (e.g. imported-file source) that is
    // freed when load_rut_program returns, so the loader copies the detail
    // here and repoints diag.detail at this buffer for stable later reads.
    static constexpr u32 kMaxDetail = 256;
    char detail_buf[kMaxDetail] = {};
};

struct LoadedProgram {
    // Source file kept mapped for the whole process: AST/RIR string
    // views may reference these bytes.
    void* src_map = nullptr;
    u64 src_map_len = 0;

    FrontendRirModule rir;  // owns the lowered module + its arena
    jit::JitEngine engine;  // owns the native handler code
    bool jit_inited = false;
    LLVMContextRef native_context = nullptr;
    LLVMModuleRef native_module = nullptr;  // optional relocatable artifact, compiler process only
    // Immutable process-start listener metadata copied out of HIR before the
    // temporary frontend modules are released. It is intentionally separate
    // from RouteConfig, which participates in route hot reload.
    bool has_listener = false;
    ListenerSpec listener{};
    // Owned but intentionally inert until the startup sink and reliable publisher increments.
    AccessLogSinkSpec access_log{};
    bool has_ebpf_plan = false;
    ebpf::Plan ebpf_plan{};
    Rs256Policies rs256;
    Es256Policies es256;
    RouteConfig config;  // what the shards read (1.28 MB — heap/BSS only)

    void destroy();
};

// Compile `path` end to end into `out`. On success returns true and
// `out.config` is ready to hand to shards. On failure returns false,
// fills `err`, and leaves `out` safe to destroy(). Fail-closed: a
// program that does not fully compile, JIT, and register yields no
// partial config.
//
// `opt` selects the JIT IR optimization level (higher = faster handlers,
// slower startup compile). `max_source_bytes` bounds the root source plus
// every imported module read during analysis. Only the native artifact producer
// may set both final flags: its unresolved DNS configuration is not publishable
// until the gateway parent has resolved it.
[[nodiscard]] bool load_rut_program(const char* path,
                                    LoadedProgram& out,
                                    LoadError& err,
                                    jit::OptLevel opt = jit::OptLevel::O2,
                                    u64 max_source_bytes = ~u64{0},
                                    bool retain_native_module = false,
                                    bool allow_unresolved_native_dns = false,
                                    bool routes_only = false);

bool write_native_program(LoadedProgram& program, const char* output);

// Publish the program's Cache descriptors as part of installing its
// RouteConfig. Compilation alone never mutates the live Cache registry;
// callers must invoke this at the config activation boundary. The current
// server calls it before spawning shards. A future live-reload owner must
// pair it with the RouteConfig swap and retain the old program until its RCU
// grace period ends.
void activate_rut_program(const LoadedProgram& program);

// Render a one-line, human-readable description of a load failure into
// `buf` (NUL-terminated, no allocation). Returns bytes written
// excluding the terminator.
u32 format_load_error(const LoadError& err, char* buf, u32 buf_size);

}  // namespace rut
