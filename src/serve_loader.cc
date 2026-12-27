#include "rut/serve_loader.h"

#include "rut/common/checked_index_range.h"
#include "rut/common/range_int.h"
#include "rut/common/types.h"
#include "rut/common/ws_message.h"
#include "rut/compiler/analyze.h"
#include "rut/compiler/ast.h"
#include "rut/compiler/diagnostic.h"
#include "rut/compiler/hir.h"
#include "rut/compiler/lexer.h"
#include "rut/compiler/mir.h"
#include "rut/compiler/mir_build.h"
#include "rut/compiler/parser.h"
#include "rut/jit/codegen.h"
#include "rut/runtime/cache_table.h"
#include "rut/runtime/compile_to_config.h"
#include "rut/runtime/json.h"
#include "rut/runtime/response_body_files.h"
#include "safecpp/checked_index_range.h"
#if RUT_ENABLE_WEBSOCKET
#include "rut/runtime/slice_pool.h"  // SlicePool::kSliceSize (terminate cap)
#include "rut/runtime/ws_frame.h"    // kWsMaxHeaderSize
#include "rut/runtime/ws_handshake.h"
#include "rut/runtime/ws_terminate.h"  // WsMessageHandlerFn
#endif

#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

namespace rut {

namespace {

// Give each large response body a sealed memfd copy so the runtime can
// sendfile() it: the socket then takes page-cache pages instead of a
// user-space copy per response. Best effort — a body without a file keeps
// the ordinary memory send.
}  // namespace

void LoadedProgram::destroy() {
    cache_registry_unpublish_if_owner(this);
    [[maybe_unused]] const bool hash_unpublished = hash_registry_unpublish_if_owner(this);
    [[maybe_unused]] const bool gauge_unpublished = gauge_registry_unpublish_if_owner(this);
    [[maybe_unused]] const bool set_unpublished = cidr_set_registry_unpublish_if_owner(this);
    jit::dispose_module(native_module, native_context);
    native_module = nullptr;
    native_context = nullptr;
    if (jit_inited) {
        engine.shutdown();
        jit_inited = false;
    }
    rs256.destroy();
    es256.destroy();
    rir.destroy();
    if (src_map) {
        munmap(src_map, src_map_len);
        src_map = nullptr;
        src_map_len = 0;
    }
    close_response_body_files(config);
    config.~RouteConfig();
    new (&config) RouteConfig();
    has_listener = false;
    listener = ListenerSpec{};
    access_log = AccessLogSinkSpec{};
    has_ebpf_plan = false;
    ebpf_plan = ebpf::Plan{};
}

namespace {

// mmap the source file read-only for the process lifetime. Stored in
// LoadedProgram so any Str that points back into the source stays valid
// while the server runs. A zero-length file maps to {"", 0} and is a
// valid (route-less) program.
[[nodiscard]] bool map_source(const char* path,
                              LoadedProgram& out,
                              bool routes_only,
                              bool* profile_rejected) {
    const int kFd = ::open(path, O_RDONLY);
    if (kFd < 0) return false;

    struct stat st;
    if (fstat(kFd, &st) < 0) {
        ::close(kFd);
        return false;
    }
    range_int<0, __int128_t{UINT32_MAX} + 1> source_size;
    if (!source_size.try_set(st.st_size)) {
        ::close(kFd);
        return false;
    }
    if (routes_only && (source_size.value() == 0 || source_size.value() > 65536)) {
        ::close(kFd);
        if (profile_rejected) *profile_rejected = true;
        return false;
    }
    if (source_size.value() == 0) {
        ::close(kFd);
        return true;  // src_map stays null; lex() sees an empty Str
    }

    void* m = mmap(nullptr, source_size.to_u64(), PROT_READ, MAP_PRIVATE, kFd, 0);
    ::close(kFd);
    if (m == MAP_FAILED) return false;

    out.src_map = m;
    out.src_map_len = source_size.to_u64();
    return true;
}

// Owns the mapped intermediate IR (AST/HIR/MIR) and frees it when
// load_rut_program returns. These must outlive jit::codegen(): lowering
// can leave RIR Str immediates (ConstStr, header/query names, regex
// patterns) as views into HirModule::owned_strings — notably the bytes of
// imported `.rut` files — and codegen only copies those into LLVM globals.
// Freeing earlier would JIT from dangling pointers. Frees in reverse
// construction order on scope exit (covers every return path).
struct HeapIR {
    MappedUnique<AstFile> ast;
    MappedUnique<HirModule> hir;
    MappedUnique<MirModule> mir;
};

// Record a frontend diagnostic, copying its detail bytes into the
// LoadError. The Diagnostic's detail Str may view into analyzer-owned
// storage (e.g. imported-file source) that is freed once load_rut_program
// returns; copy it now, while that storage is still alive, so
// format_load_error reads stable memory later.
void set_load_diag(LoadError& err, const Diagnostic& diag) {
    err.has_diag = true;
    err.diag = diag;
    const auto end = diag.detail.len.min(range_constant<LoadError::kMaxDetail - 1>());
    checked_index_range<LoadError::kMaxDetail - 1> slots;
    if (!decltype(slots)::try_make(end.value(), &slots))
        RUT_TRAP("Diagnostic detail length invariant violated");
    for (const auto slot : slots) {
        slot.at(err.detail_buf) = diag.detail.ptr ? diag.detail.ptr[slot.index()] : '\0';
    }
    end.at(err.detail_buf) = '\0';
    err.diag.detail = Str{err.detail_buf, end};
}

bool copy_access_log_sink(const HirModule& hir, Str source, AccessLogSinkSpec& out) {
    out = AccessLogSinkSpec{};
    if (!hir.has_access_log) return true;

    const HirAccessLogDecl& decl = hir.access_log;
    const auto contains = [](Span outer, Span inner) {
        return outer.start <= inner.start && inner.start <= inner.end && inner.end <= outer.end;
    };
    const auto path_start = range_int{decl.path_span.start};
    const auto path_slot = path_start.min(range_constant<UINT32_MAX - 1>());
    const auto token_end = range_int{decl.path_token_span.end};
    range_int<0, UINT32_MAX> open_quote, close_quote;
    constexpr auto one = range_constant<1>();
    if (source.ptr == nullptr || decl.path.ptr == nullptr ||
        range_int{decl.span.end}.to<i64>() > source.len.value() ||
        !open_quote.try_set(decl.path_token_span.start) ||
        !close_quote.try_set(decl.path_span.end) || close_quote < path_start.value() ||
        close_quote > source.len.value() || token_end - open_quote < 2 ||
        token_end > source.len.value() || close_quote - path_start != decl.path.len.value() ||
        open_quote + one != path_start.value() || close_quote + one != token_end.value() ||
        !contains(decl.span, decl.path_field_span) ||
        !contains(decl.path_field_span, decl.path_token_span) ||
        !contains(decl.span, decl.format_field_span) ||
        !contains(decl.format_field_span, decl.format_value_span) ||
        !contains(decl.span, decl.publication_field_span) ||
        !contains(decl.publication_field_span, decl.publication_value_span) ||
        decl.path.ptr != source.ptr + path_slot.index() || source.ptr[open_quote.index()] != '"' ||
        source.ptr[close_quote.index()] != '"' ||
        (decl.format != AccessLogFormatProfile::DownstreamRequestBytesLine &&
         decl.format != AccessLogFormatProfile::DownstreamHost) ||
        decl.publication != AccessLogPublicationProfile::LiveEachRecord ||
        !access_log_sink_path_valid(decl.path))
        return false;

    AccessLogSinkSpec candidate{};
    candidate.present = true;
    candidate.format = decl.format;
    candidate.publication = decl.publication;
    range_int<0, sizeof(candidate.path)> terminator;
    if (!terminator.try_set(decl.path.len.value())) return false;
    candidate.path_len = terminator.to<decltype(candidate.path_len)>();
    detail::copy_config_text(candidate.path, decl.path.ptr, terminator);
    if (!access_log_sink_spec_valid(candidate)) return false;
    out = candidate;
    return true;
}

}  // namespace

[[nodiscard]] bool load_rut_program(const char* path,
                                    LoadedProgram& out,
                                    LoadError& err,
                                    jit::OptLevel opt,
                                    u64 max_source_bytes,
                                    bool retain_native_module,
                                    bool allow_unresolved_native_dns,
                                    bool routes_only) {
    err = LoadError{};
    out.has_listener = false;
    out.listener = ListenerSpec{};
    out.access_log = AccessLogSinkSpec{};

    err.stage = LoadStage::Read;
    if (!map_source(path, out, routes_only, &err.routes_only_rejected)) return false;

    // A zero-byte program leaves src_map null (nothing to unmap). lex()
    // forms its EOF token at source.ptr + source.len, so hand it a
    // non-null base even when len == 0 to avoid null-pointer arithmetic.
    const char* src_base = out.src_map ? static_cast<const char*>(out.src_map) : "";
    const Str kSource{src_base, out.src_map_len};
    SourceBudget source_budget{max_source_bytes, out.src_map_len, false};
    if (source_budget.used_bytes > source_budget.max_bytes) {
        err.source_limit_exceeded = true;
        return false;
    }

    // ── Frontend: source text → RIR module ──────────────────────────
    // parse_file/analyze_file/build_mir each heap-allocate their result
    // (frontend convention). `ir` keeps them alive until this function
    // returns — past jit::codegen() — because lowered RIR Str immediates
    // may still view into HIR-owned bytes (e.g. imported files). The
    // source mmap and the lowered RIR stay alive in `out` for the run.
    HeapIR ir;

    // The ~160 KiB token buffer lives in mmap-backed storage that is unmapped
    // once parsing is done, so it neither sits in this frame nor stays
    // mapped while analyze_file recurses through nested imports.
    {
        MappedArray<LexedTokens> token_storage;
        err.stage = LoadStage::Lex;
        auto lexed = lex_mapped(kSource, token_storage);
        if (!lexed) {
            set_load_diag(err, lexed.error());
            return false;
        }

        err.stage = LoadStage::Parse;
        auto ast = parse_file(*lexed.value());
        if (!ast) {
            set_load_diag(err, ast.error());
            return false;
        }
        ir.ast = ast.value().take();
    }

    if (routes_only) {
        checked_index_range<AstFile::kMaxItemsCap> items;
        bool valid = ir.ast->items.len != 0 && decltype(items)::try_make(ir.ast->items.len, &items);
        for (const auto i : items) {
            if (!valid) break;
            const auto& item = ir.ast->items[i.index()];
            if (item.kind != AstItemKind::Route || item.route.decorators.len ||
                item.route.chains.len || item.route.statements.len != 1 ||
                !item.route.statements[0]) {
                valid = false;
                break;
            }
            const auto& stmt = *item.route.statements[0];
            valid = stmt.kind == AstStmtKind::ReturnStatus && stmt.status_code >= 200 &&
                    stmt.status_code <= 599 && !stmt.returns_response_local &&
                    stmt.response_body_local.len.value() == 0 && !stmt.workload_body_bytes &&
                    !stmt.response_headers.len && !stmt.has_redirect_policy &&
                    (!stmt.has_response_body ||
                     (stmt.status_code == 200 && stmt.response_body.len.value() > 0 &&
                      stmt.response_body.len.value() <= 4096));
        }
        if (!valid) {
            err.routes_only_rejected = true;
            return false;
        }
    }

    err.stage = LoadStage::Analyze;
    // Pass the program path so relative `import "..."` resolves against it,
    // matching the frontend's import-aware analysis path. Without a path the
    // analyzer skips imports entirely.
    i64 path_len = 0;
    for (::safecpp::range_int<0> i; i < INT64_MAX; ++i) {
        if (!path[i.index()]) {
            path_len = i.value();
            break;
        }
    }
    auto hir = analyze_file(*ir.ast, Str{path, path_len}, &source_budget);
    if (!hir) {
        err.source_limit_exceeded = source_budget.exceeded;
        set_load_diag(err, hir.error());
        return false;
    }
    ir.hir = hir.value().take();
#if RUT_ENABLE_WEBSOCKET
    // Admission is already lowered through the ordinary HTTP handler. Keep
    // the ownership invariant at publication, without excluding its effects,
    // guard values, scheduling or registered route metadata.
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < ir.hir->routes.len; ++i) {
        const HirRoute& route = ir.hir->routes[i.index()];
        if (!route.is_ws_terminate) continue;
        if (route.is_ws_callback || route.control.kind != HirControlKind::Direct ||
            route.control.direct_term.kind != HirTerminatorKind::ForwardUpstream ||
            route.control.direct_term.upstream_index != route.ws_handler.upstream_index)
            return false;
    }
#endif
    AccessLogSinkSpec loaded_access_log{};
    if (!copy_access_log_sink(*ir.hir, kSource, loaded_access_log)) return false;
    if (ir.hir->has_listener) {
        out.has_listener = true;
        out.listener.address = ir.hir->listener.address;
        out.listener.transport = ListenerTransport::Cleartext;
        out.listener.port = ir.hir->listener.port;
        out.listener.ipv4_host = ir.hir->listener.ipv4_host;
    }

    err.stage = LoadStage::BuildMir;
    auto mir = build_mir(*ir.hir);
    if (!mir) {
        set_load_diag(err, mir.error());
        return false;
    }
    ir.mir = mir.value().take();

    err.stage = LoadStage::Lower;
    auto lowered = lower_to_rir(*ir.mir, out.rir);
    if (!lowered) {
        set_load_diag(err, lowered.error());
        return false;
    }
    // RetRedirect carries a table ID in the terminator itself.  Reject a
    // forged/mismatched reference before handing the module to codegen or
    // beginning config publication.
    if (!redirect_references_valid(out.rir.module)) return false;

    // ── Backend: RIR → LLVM IR → native code ────────────────────────
    err.stage = LoadStage::Codegen;
    rir::VerifyResult verification{};
    auto cg = jit::codegen(out.rir.module, &verification);
    if (!cg.ok) {
        if (!verification.ok) {
            err.stage = LoadStage::Verify;
            err.has_verification_failure = true;
            rir::PrintBuf message{};
            message.init(err.detail_buf, sizeof(err.detail_buf) - 1, -1);
            rir::format_verify_result(message, verification);
            if (message.overflow && message.len >= 3) {
                range_int<3, sizeof(err.detail_buf)> end;
                if (end.try_set(message.len)) {
                    err.detail_buf[(end - range_constant<3>()).index()] = '.';
                    err.detail_buf[(end - range_constant<2>()).index()] = '.';
                    err.detail_buf[(end - range_constant<1>()).index()] = '.';
                }
            }
            err.detail_buf[message.len] = '\0';
        }
        return false;
    }

#if RUT_ENABLE_WEBSOCKET
    // Emit a message handler into the SAME module for each terminate route, before compile() takes
    // ownership of cg.mod. Symbols ws_handler_<n>, dense in HIR order. Each handler checks its
    // message.len guards then returns the default verdict.
    {
        using HirRouteCount = range_int<0, HirModule::kMaxRoutes + HirModule::kMaxTimers + 1>;
        using HirRouteSlot = range_int<0, HirModule::kMaxRoutes + HirModule::kMaxTimers>;
        HirRouteCount ws_n;
        for (HirRouteCount i; i < ir.hir->routes.len; ++i) {
            HirRouteSlot route_slot;
            if (!route_slot.try_set(i.value())) {
                jit::dispose_module(cg.mod, cg.ctx);
                return false;
            }
            const auto& terminate_route = route_slot.at(ir.hir->routes.data);
            const HirWsHandler& h = terminate_route.ws_handler;
            if (!terminate_route.is_ws_terminate) continue;
            const auto kEmitCallback = [&](u32 root, WsCallbackPhase phase) -> bool {
                const HirRoute& source_route = route_slot.at(ir.hir->routes.data);
                if (root >= source_route.exprs.len) {
                    jit::dispose_module(cg.mod, cg.ctx);
                    return false;
                }
                auto callback = make_mapped<HirRoute>();
                if (!callback) {
                    jit::dispose_module(cg.mod, cg.ctx);
                    return false;
                }
                callback->path = source_route.path;
                callback->method = source_route.method;
                callback->is_ws_callback = true;
                callback->ws_callback_phase = phase;
                callback->span = h.span;
                HirLocal result{};
                result.type = HirTypeKind::I32;
                result.ref_index = 0;
                result.is_runtime_synthetic = true;
                result.span = h.span;
                result.init = source_route.exprs[root];
                if (!callback->locals.push(result)) {
                    jit::dispose_module(cg.mod, cg.ctx);
                    return false;
                }
                callback->control.kind = HirControlKind::Direct;
                callback->control.direct_term.kind = HirTerminatorKind::ReturnStatus;
                callback->control.direct_term.source_kind = HirTerminatorSourceKind::LocalRef;
                callback->control.direct_term.local_ref_index = 0;
                callback->control.direct_term.span = h.span;
                err.stage = LoadStage::BuildMir;
                auto built = build_mir_route(*ir.hir, *callback);
                if (!built) {
                    set_load_diag(err, built.error());
                    jit::dispose_module(cg.mod, cg.ctx);
                    return false;
                }
                auto callback_owner = built.value().into_borrowable();
                const auto kCallbackMir = callback_owner.borrow();
                FrontendRirModule callback_rir{};
                err.stage = LoadStage::Lower;
                auto lowered_callback = lower_to_rir(*kCallbackMir, callback_rir);
                if (!lowered_callback) {
                    set_load_diag(err, lowered_callback.error());
                    callback_rir.destroy();
                    jit::dispose_module(cg.mod, cg.ctx);
                    return false;
                }
                err.stage = LoadStage::Codegen;
                const bool kEmitted = jit::emit_ws_body(cg.mod,
                                                        cg.ctx,
                                                        callback_rir.module,
                                                        ws_n.to<decltype(ir.hir->routes.len)>(),
                                                        phase);
                callback_rir.destroy();
                if (!kEmitted) {
                    jit::dispose_module(cg.mod, cg.ctx);
                    return false;
                }
                return true;
            };
            if (h.open_body_expr != 0xffffffffu &&
                !kEmitCallback(h.open_body_expr, WsCallbackPhase::Open))
                return false;
            if (h.close_body_expr != 0xffffffffu &&
                !kEmitCallback(h.close_body_expr, WsCallbackPhase::Close))
                return false;
            if (h.general_body_expr != 0xffffffffu) {
                if (!kEmitCallback(h.general_body_expr, WsCallbackPhase::Message)) return false;
                ++ws_n;
                continue;
            }
            static_assert(HirWsHandler::kMaxConditionNodes == jit::WsLenGuardSpec::kMaxConditions);
            static_assert(HirWsHandler::kMaxLenGuards == jit::WsLenGuardSpec::kMaxGuards);
            jit::WsLenGuardSpec guards[HirWsHandler::kMaxConditionNodes];
            for (::safecpp::range_int<0, UINT32_MAX + 1LL> g; g < h.len_guards.len; ++g) {
                guards[g.index()].accessor = std::to_underlying(h.len_guards[g.index()].accessor);
                guards[g.index()].cmp = std::to_underlying(h.len_guards[g.index()].cmp);
                guards[g.index()].bound = h.len_guards[g.index()].bound;
                guards[g.index()].verdict = std::to_underlying(h.len_guards[g.index()].verdict);
                guards[g.index()].pattern = h.len_guards[g.index()].pattern.ptr;
                if (!h.len_guards[g.index()].pattern.len.to(&guards[g.index()].pattern_len)) {
                    jit::dispose_module(cg.mod, cg.ctx);
                    return false;
                }
                guards[g.index()].value = h.len_guards[g.index()].value.ptr;
                if (!h.len_guards[g.index()].value.len.to(&guards[g.index()].value_len)) {
                    jit::dispose_module(cg.mod, cg.ctx);
                    return false;
                }
                guards[g.index()].int_bound = h.len_guards[g.index()].int_bound;
                guards[g.index()].negate = h.len_guards[g.index()].negate ? 1u : 0u;
                guards[g.index()].lhs = h.len_guards[g.index()].lhs;
                guards[g.index()].rhs = h.len_guards[g.index()].rhs;
                guards[g.index()].is_operand = h.len_guards[g.index()].is_operand;
                guards[g.index()].pass_target = h.len_guards[g.index()].pass_target;
                guards[g.index()].fail_target = h.len_guards[g.index()].fail_target;
            }
            if (!jit::emit_ws_handler(cg.mod,
                                      cg.ctx,
                                      h.has_forward_payload
                                          ? std::to_underlying(WsFrameAction::ForwardText)
                                          : std::to_underlying(h.default_verdict),
                                      guards,
                                      h.len_guards.len,
                                      ws_n.to<decltype(ir.hir->routes.len)>())) {
                jit::dispose_module(cg.mod, cg.ctx);
                return false;
            }
            ws_n++;
        }
    }
#endif

    if (retain_native_module) {
        // A separate context keeps the artifact valid even when compile()
        // rejects the original module and disposes its context.
        if (!jit::copy_native_module(cg.mod, out.native_module, out.native_context)) {
            jit::dispose_module(cg.mod, cg.ctx);
            return false;
        }
    }

    err.stage = LoadStage::JitCompile;
    if (!out.engine.init(retain_native_module || opt == jit::OptLevel::O0)) {
        jit::dispose_module(cg.mod, cg.ctx);
        return false;
    }
    out.jit_inited = true;
    // rut-compile retains the original LLVM module and optimizes it again
    // when emitting the native artifact. Keep this validation JIT compile
    // at O0 in that path; the requested optimization level is still applied
    // to the retained module below. This avoids running the same O2 pipeline
    // twice during compiler startup.
    out.engine.opt_level = retain_native_module ? jit::OptLevel::O0 : opt;
    // compile() takes ownership of cg.mod and cg.ctx unconditionally.
    if (!out.engine.compile(cg.mod, cg.ctx)) return false;
    out.engine.opt_level = opt;

    // ── Bridge: declarative content + route handler registration ────
    // Order matters: populate_route_config fills upstreams / response
    // bodies / header sets (which RetStatus packs 1-based indices into
    // at compile time), and requires an empty route table.
    // register_jit_routes then resolves each handler symbol and adds
    // the routes. Both fail closed.
    err.stage = LoadStage::Register;
    if (allow_unresolved_native_dns && retain_native_module) {
        if (!populate_route_config_for_native_artifact(out.config, out.rir.module)) return false;
    } else if (!populate_route_config_with_retained_body_views(out.config, out.rir.module)) {
        return false;
    }
    if (!out.rs256.load(out.config.rs256_configurations, out.config.rs256_configuration_count))
        return false;
    out.config.rs256 = &out.rs256;
    if (!out.es256.load(out.config.es256_configurations, out.config.es256_configuration_count))
        return false;
    out.config.es256 = &out.es256;
    // After the transactional populate: a failed populate restores a byte
    // snapshot, which would leak files created inside it.
    attach_response_body_files(out.config);
    if (!register_jit_routes(out.config, out.rir.module, out.engine)) return false;

#if RUT_ENABLE_WEBSOCKET
    // Attach each terminate message handler to its registered HTTP JIT route. HIR and RIR keep
    // declaration order after timer routes are filtered, so this ordinal names the same route
    // slot created by register_jit_routes.
    {
        constexpr i64 kWsDefaultMaxMessageSize = kWsTerminateMessageCapacity;
        using HirRouteCount = range_int<0, HirModule::kMaxRoutes + HirModule::kMaxTimers + 1>;
        using HirRouteSlot = range_int<0, HirModule::kMaxRoutes + HirModule::kMaxTimers>;
        HirRouteCount ws_n;
        HirRouteCount http_route_ordinal;
        for (HirRouteCount i; i < ir.hir->routes.len; ++i) {
            HirRouteSlot route_slot;
            if (!route_slot.try_set(i.value())) return false;
            const auto& route = route_slot.at(ir.hir->routes.data);
            if (route.is_timer) continue;
            if (!route.is_ws_terminate) {
                http_route_ordinal++;
                continue;
            }
            char sym[64];
            jit::format_ws_handler_symbol(
                ws_n.to<decltype(ir.hir->routes.len)>(), sym, sizeof(sym));
            auto* addr = out.engine.lookup(sym);
            if (!addr) return false;
            auto handler = reinterpret_cast<WsMessageHandlerFn>(addr);
            range_int<0, RouteConfig::kMaxRoutes> config_route_slot;
            if (!config_route_slot.try_set(http_route_ordinal.value()) ||
                config_route_slot >= out.config.route_count)
                return false;
            char path[RouteEntry::kMaxPathLen];
            range_int<0, sizeof(path)> path_end;
            if (!path_end.try_set(route.path.len.value())) return false;
            detail::copy_config_text(path, route.path.ptr, path_end);
            const i64 max_msg = route.ws_handler.max_message_size != 0
                                    ? route.ws_handler.max_message_size
                                    : kWsDefaultMaxMessageSize;
            if (!ws_valid_message_capacity(max_msg)) return false;
            range_int<0> max_message_size;
            if (!max_message_size.try_set(max_msg)) return false;
            auto copy_terminated = [&](Str value, Str& result) {
                range_int<0, UINT32_MAX> length;
                if (!length.try_set(value.len.value())) return false;
                auto* bytes = out.rir.arena.alloc_array<char>(length + range_constant<1>());
                if (!bytes) return false;
                if (length.value() != 0) {
                    constexpr auto kOne = range_constant<1>();
                    const auto last = length - kOne;
                    range_int<0, UINT32_MAX - 1> slot;
                    do {
                        bytes[slot.index()] = value.ptr[slot.index()];
                    } while (slot.try_set_at_most(slot + kOne, last));
                }
                bytes[length.index()] = '\0';
                result = {bytes, length.value()};
                return true;
            };
            auto retain_forward_text = [&](u32 index, Str& result, bool binary) {
                if (index >= route.exprs.len) return false;
                const auto& expr = route.exprs[index];
                if (expr.kind != HirExprKind::StrLit ||
                    expr.str_value.len.value() > range_int{max_msg}.to<i64>() ||
                    expr.str_value.len.value() > kWsMaxMessageCapacity ||
                    (binary ? (!expr.str_value.ptr && expr.str_value.len.value() != 0)
                            : !ws_valid_text_payload(expr.str_value)))
                    return false;
                return copy_terminated(expr.str_value, result);
            };
            auto retain_rewrite = [&](const HirWsTextRewrite& source, WsTextRewrite& result) {
                switch (source.source) {
                    case HirWsTextSource::Dynamic:
                        result.source = WsTextSource::Dynamic;
                        return source.prefix_expr == 0xffffffffu &&
                               source.suffix_expr == 0xffffffffu && !source.source_path.ptr &&
                               !source.source_path.len.value() &&
                               ws_valid_text_rewrite(result, max_message_size.to_u64());
                    case HirWsTextSource::Literal:
                        result.source = WsTextSource::Literal;
                        if (source.source_path.ptr || source.source_path.len.value() != 0)
                            return false;
                        break;
                    case HirWsTextSource::LiteralBinary:
                        result.source = WsTextSource::LiteralBinary;
                        if (source.source_path.ptr || source.source_path.len.value() != 0)
                            return false;
                        break;
                    case HirWsTextSource::MessageBytes:
                        result.source = WsTextSource::MessageBytes;
                        if (source.source_path.ptr || source.source_path.len.value() != 0)
                            return false;
                        break;
                    case HirWsTextSource::MessageText:
                        result.source = WsTextSource::MessageText;
                        if (source.source_path.ptr || source.source_path.len.value() != 0)
                            return false;
                        break;
                    case HirWsTextSource::JsonString:
                    case HirWsTextSource::JsonNumberText: {
                        result.source = source.source == HirWsTextSource::JsonString
                                            ? WsTextSource::JsonString
                                            : WsTextSource::JsonNumberText;
                        if (source.source_path.len.value() > json::kMaxBytes ||
                            (!source.source_path.ptr && source.source_path.len.value()))
                            return false;
                        if (!copy_terminated(source.source_path, result.source_path)) return false;
                        break;
                    }
                    case HirWsTextSource::JsonStringify: {
                        result.source = WsTextSource::JsonStringify;
                        if (source.source_path.len.value() > json::kMaxBytes ||
                            (!source.source_path.ptr && source.source_path.len.value()))
                            return false;
                        if (!copy_terminated(source.source_path, result.source_path)) return false;
                        break;
                    }
                    default:
                        return false;
                }
                const bool kBinary = source.source == HirWsTextSource::LiteralBinary;
                return retain_forward_text(source.prefix_expr, result.prefix, kBinary) &&
                       retain_forward_text(source.suffix_expr, result.suffix, kBinary) &&
                       ws_valid_text_rewrite(result, max_message_size.to_u64());
            };
            WsTextRewrite forward_text{};
            if (route.ws_handler.has_forward_payload &&
                !retain_rewrite(route.ws_handler.forward_payload, forward_text))
                return false;
            static_assert(HirWsHandler::kMaxLenGuards == kWsMaxForwardTexts);
            static_assert(std::to_underlying(WsVerdict::ForwardTextPolicy0) ==
                          std::to_underlying(WsFrameAction::ForwardTextPolicy0));
            static_assert(std::to_underlying(WsVerdict::ForwardTextPolicy3) ==
                          std::to_underlying(WsFrameAction::ForwardTextPolicy3));
            WsTextRewrite forward_texts[kWsMaxForwardTexts]{};
            const u32 forward_text_count = route.ws_handler.forward_payloads.len;
            for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < forward_text_count; ++i)
                if (!retain_rewrite(route.ws_handler.forward_payloads[i.index()],
                                    forward_texts[i.index()]))
                    return false;
            auto retain_close_reason = [&](u32 index, Str& result) {
                result = {};
                if (index == 0xffffffffu) return true;
                if (index >= route.exprs.len) return false;
                const auto& expr = route.exprs[index];
                if (expr.kind != HirExprKind::StrLit || !ws_valid_close_reason(expr.str_value))
                    return false;
                return copy_terminated(expr.str_value, result);
            };
            Str subprotocol{};
            if (route.ws_handler.subprotocol.len.value() != 0) {
                const Str kSource = route.ws_handler.subprotocol;
                if (kSource.len.value() > range_constant<SlicePool::kSliceSize>().value() ||
                    !ws_valid_subprotocol(kSource))
                    return false;
                if (!copy_terminated(kSource, subprotocol)) return false;
            }
            Str close_reason{};
            if (!retain_close_reason(route.ws_handler.close_reason_expr, close_reason))
                return false;
            static_assert(HirWsHandler::kMaxLenGuards == kWsMaxClosePolicies);
            static_assert(std::to_underlying(WsVerdict::ClosePolicy0) ==
                          std::to_underlying(WsFrameAction::ClosePolicy0));
            static_assert(std::to_underlying(WsVerdict::ClosePolicy3) ==
                          std::to_underlying(WsFrameAction::ClosePolicy3));
            WsClosePolicy close_policies[kWsMaxClosePolicies]{};
            const u32 policy_count = route.ws_handler.close_policies.len;
            for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < policy_count; ++i) {
                close_policies[i.index()].code = route.ws_handler.close_policies[i.index()].code;
                if (!retain_close_reason(route.ws_handler.close_policies[i.index()].reason_expr,
                                         close_policies[i.index()].reason))
                    return false;
            }
            range_int<0, 65536> upstream_index;
            if (!upstream_index.try_set(route.ws_handler.upstream_index)) return false;
            if (!out.config.attach_ws_terminate_to_jit(
                    config_route_slot.to<decltype(out.config.route_count)>(),
                    path,
                    route.method,
                    upstream_index.to<u16>(),
                    handler,
                    max_msg,
                    route.ws_handler.close_code,
                    forward_text,
                    close_reason,
                    close_policies,
                    policy_count,
                    forward_texts,
                    forward_text_count,
                    subprotocol))
                return false;
            auto& attached = config_route_slot.at(out.config.routes);
            if (route.ws_handler.open_body_expr != 0xffffffffu) {
                jit::format_ws_callback_symbol(ws_n.to<decltype(ir.hir->routes.len)>(),
                                               WsCallbackPhase::Open,
                                               sym,
                                               sizeof(sym));
                attached.ws_open_handler =
                    reinterpret_cast<WsMessageHandlerFn>(out.engine.lookup(sym));
                if (!attached.ws_open_handler) return false;
            }
            if (route.ws_handler.close_body_expr != 0xffffffffu) {
                jit::format_ws_callback_symbol(ws_n.to<decltype(ir.hir->routes.len)>(),
                                               WsCallbackPhase::Close,
                                               sym,
                                               sizeof(sym));
                attached.ws_close_handler =
                    reinterpret_cast<WsMessageHandlerFn>(out.engine.lookup(sym));
                if (!attached.ws_close_handler) return false;
            }
            ws_n++;
            http_route_ordinal++;
        }
        if (http_route_ordinal != out.config.route_count) return false;
    }
#endif

    out.access_log = loaded_access_log;
    return true;
}

void activate_rut_program(const LoadedProgram& program) {
    // Activation is deliberately separate from compilation. A replacement
    // program may be prepared while the old RouteConfig is still serving;
    // publishing here lets the owner pair descriptor publication with the
    // config installation instead of mutating live Cache semantics merely
    // because load_rut_program() succeeded.
    cache_registry_publish_config(program.config, &program);
    hash_registry_publish_config(program.config, &program);
    gauge_registry_publish_config(program.config, &program);
    cidr_set_registry_publish_config(program.config, &program);
}

namespace {

using FormatPos = range_int<0, __int128_t{UINT32_MAX} + 1>;

void append_char(char* buf, FormatPos limit, FormatPos* pos, char c) {
    range_int<0, UINT32_MAX> index;
    if (!index.try_set(pos->value())) return;
    const auto next = index + range_constant<1>();
    if (next < limit.value()) {
        *pos = next;
        buf[index.index()] = c;
    }
}

void append(char* buf, FormatPos limit, FormatPos* pos, const char* s) {
    while (*s) append_char(buf, limit, pos, *s++);
}

void append_number(char* buf, FormatPos limit, FormatPos* pos, u64 value) {
    char tmp[20];
    range_int<0, 21> n = range_constant<20>();
    do {
        range_int<0, sizeof(tmp)> slot;
        if (!slot.try_set((n - range_constant<1>()).value())) return;
        n = slot;
        slot.at(tmp) = (range_constant<'0'>() + bounded_remainder<10>(value)).to<char>();
        value = bounded_quotient<10>(value).to_u64();
    } while (value > 0);
    range_int<0, sizeof(tmp)> digit;
    if (!digit.try_set(n.value())) return;
    do {
        append_char(buf, limit, pos, digit.at(tmp));
    } while (digit.try_set((digit + range_constant<1>()).value()));
}

const char* stage_str(LoadStage stage) {
    switch (stage) {
        case LoadStage::Read:
            return "read source file";
        case LoadStage::Lex:
            return "lex";
        case LoadStage::Parse:
            return "parse";
        case LoadStage::Analyze:
            return "type check";
        case LoadStage::BuildMir:
            return "build MIR";
        case LoadStage::Lower:
            return "lower to RIR";
        case LoadStage::Verify:
            return "state-machine verification";
        case LoadStage::Codegen:
            return "codegen (LLVM IR)";
        case LoadStage::JitCompile:
            return "JIT compile";
        case LoadStage::Register:
            return "register routes";
    }
    return "unknown";
}

const char* frontend_error_str(FrontendError code) {
    switch (code) {
        case FrontendError::UnexpectedChar:
            return "unexpected character";
        case FrontendError::UnterminatedString:
            return "unterminated string";
        case FrontendError::InvalidInteger:
            return "invalid integer";
        case FrontendError::UnexpectedToken:
            return "unexpected token";
        case FrontendError::UnexpectedEof:
            return "unexpected end of file";
        case FrontendError::TooManyTokens:
            return "too many tokens";
        case FrontendError::TooManyItems:
            return "too many items";
        case FrontendError::InvalidStatusCode:
            return "invalid status code";
        case FrontendError::DuplicateUpstream:
            return "duplicate upstream";
        case FrontendError::UnknownUpstream:
            return "unknown upstream";
        case FrontendError::OutOfMemory:
            return "out of memory";
        case FrontendError::InvalidRegex:
            return "invalid regex";
        case FrontendError::UnsupportedSyntax:
            return "unsupported syntax";
    }
    return "error";
}

}  // namespace

u32 format_load_error(const LoadError& err, char* buf, u32 buf_size) {
    FormatPos pos{};
    const FormatPos limit{buf_size};
    if (buf_size == 0) return 0;

    append(buf, limit, &pos, stage_str(err.stage));
    append(buf, limit, &pos, " failed");

    if (err.routes_only_rejected) {
        append(buf, limit, &pos, ": routes-only profile rejected source");
    } else if (err.has_verification_failure) {
        append(buf, limit, &pos, ": ");
        append(buf, limit, &pos, err.detail_buf);
    } else if (err.has_diag) {
        append(buf, limit, &pos, ": ");
        append(buf, limit, &pos, frontend_error_str(err.diag.code));
        if (err.diag.span.line > 0) {
            append(buf, limit, &pos, " at line ");
            append_number(buf, limit, &pos, err.diag.span.line);
            append(buf, limit, &pos, " col ");
            append_number(buf, limit, &pos, err.diag.span.col);
        }
        if (err.diag.detail.len.value() > 0 && err.diag.detail.ptr) {
            append(buf, limit, &pos, " (");
            for (::safecpp::range_int<0> i; i < err.diag.detail.len.value(); ++i) {
                append_char(buf, limit, &pos, err.diag.detail.ptr[i.index()]);
            }
            append_char(buf, limit, &pos, ')');
        }
    }

    range_int<0, UINT32_MAX> terminator;
    if (terminator.try_set(pos.value())) buf[terminator.index()] = '\0';
    return pos.to<decltype(buf_size)>();
}

}  // namespace rut
