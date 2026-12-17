#include "rut/native_artifact.h"

#include "rut/common/byte_span.h"
#include "rut/common/checked_arithmetic.h"
#include "rut/common/checked_index_range.h"
#include "rut/common/range_int.h"
#include "rut/jit/codegen.h"
#include "rut/jit/runtime_helpers.h"
#include "rut/serve_loader.h"

#include <errno.h>
#include <fcntl.h>
#include <llvm-c/Core.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>
#ifdef __linux__
#include <sys/prctl.h>
#endif

namespace rut {
bool write_native_program(LoadedProgram& p, const char* output) {
    if (!p.native_module) return false;
    MmapArena arena;
    if (!arena.init(4096)) return false;
    struct Cleanup {
        MmapArena& a;
        ~Cleanup() { a.destroy(); }
    } cleanup{arena};
    auto& c = p.config;
    checked_index_range<RouteConfig::kMaxUpstreams> upstream_slots;
    if (!decltype(upstream_slots)::try_make(c.upstream_count, &upstream_slots)) return false;
    for (const auto slot : upstream_slots)
        if (!slot.at(c.upstreams).failover_valid()) return false;
    // Route relocations are measured from config byte zero.
    if (reinterpret_cast<const void*>(&c) != static_cast<const void*>(c.routes)) return false;
    checked_index_range<RouteConfig::kMaxRoutes> route_slots;
    checked_index_range<RouteConfig::kMaxResponsePolicies> response_policy_slots;
    checked_index_range<RouteConfig::kMaxTimers> timer_slots;
    checked_index_range<RouteConfig::kMaxResponseBodies> response_body_slots;
    if (!decltype(route_slots)::try_make(c.route_count, &route_slots) ||
        !decltype(response_policy_slots)::try_make(c.response_policy_count,
                                                   &response_policy_slots) ||
        !decltype(timer_slots)::try_make(c.timer_count, &timer_slots) ||
        !decltype(response_body_slots)::try_make(c.response_body_count, &response_body_slots) ||
        c.header_pool_used > RouteConfig::kMaxHeaderPoolEntries ||
        c.failure_policy_count > kMaxForwardFailurePolicies ||
        c.target_transform_count > kMaxForwardTargetTransforms ||
        c.redirect_policy_count > RouteConfig::kMaxRedirectPolicies ||
        c.strict_local_response_policy_count > RouteConfig::kMaxStrictLocalResponsePolicies ||
        c.rs256_configuration_count > Rs256Policies::kMaxPolicies ||
        c.es256_configuration_count > Es256Policies::kMaxPolicies)
        return false;
    for (const auto slot : response_policy_slots)
        if (slot.at(c.response_policies).hide_header_count > kMaxResponsePolicyHideHeaders)
            return false;

    using ArtifactBytes = range_int<0, __int128_t{UINT32_MAX} + 1>;
    using ArtifactSlot = range_int<0, UINT32_MAX>;
    ArtifactBytes views;
    ArtifactBytes string_bytes;
    constexpr auto kConfigBytes =
        range_constant<sizeof(c)>().to<decltype(native::Header::config_size)>();
    auto internal = [&](const char* ptr, u32 len) {
        native::ArtifactConfigOffset offset;
        return byte_span_offset_within(&c, kConfigBytes, ptr, len, &offset);
    };
    if (!native::visit_views(c, [&](const char* ptr, i64 length) {
            ArtifactBytes checked;
            if (!checked.try_set(length)) return false;
            const u32 len = checked.to<u32>();
            if (!ptr) return len == 0;
            if (!views.try_set((views + range_constant<1>()).value())) return false;
            return internal(ptr, len) ||
                   string_bytes.try_set((string_bytes + checked + range_constant<1>()).value());
        }))
        return false;

    constexpr auto kMaxSymbols = range_constant<RouteConfig::kMaxRoutes>().scaled_by<4>() +
                                 range_constant<RouteConfig::kMaxTimers>();
    range_int<0, kMaxSymbols.value() + 1> counted_symbols = timer_slots.size();
    for (const auto slot : route_slots) {
        const auto& route = slot.at(c.routes);
        const auto route_symbols = range_int{u8{route.fn != nullptr}} +
                                   range_int{u8{route.ws_frame_handler != nullptr}} +
                                   range_int{u8{route.ws_open_handler != nullptr}} +
                                   range_int{u8{route.ws_close_handler != nullptr}};
        if (!counted_symbols.try_set((counted_symbols + route_symbols).value())) return false;
    }

    range_int<0, __int128_t{UINT32_MAX} + 1> regex_count_checked;
    if (!regex_count_checked.try_set(p.engine.regex_slot_count())) return false;
    const u32 regex_count = regex_count_checked.to<u32>();
    constexpr auto kArtifactRegexCap =
        range_constant<UINT32_MAX>().divided_by<sizeof(native::Regex)>();
    checked_index_range<kArtifactRegexCap.value()> regex_slots;
    if (!decltype(regex_slots)::try_make(regex_count, &regex_slots)) return false;
    using EbpfPlanSize = decltype(native::Header::ebpf_plan_size);
    const auto kEbpfBytes =
        p.has_ebpf_plan ? range_constant<sizeof(ebpf::Plan)>().to<EbpfPlanSize>() : EbpfPlanSize{0};
    constexpr auto header_extent = range_constant<sizeof(native::Header)>();
    const auto route_extent = route_slots.size().scaled_by<sizeof(RouteEntry)>();
    constexpr i64 kMaxMetadataSectionBytes = sizeof(c) - sizeof(c.routes) -
                                             sizeof(c.backend_selection) - sizeof(c.trie) -
                                             sizeof(c.art_state) - sizeof(c.host_scopes);
    range_int<0, __int128_t{kMaxMetadataSectionBytes} + 1> metadata_extent;
    if (!metadata_extent.try_set(native::metadata_size(c))) return false;
    const auto aligned_metadata_extent = align_up<8>(metadata_extent);
    // The checked fixed artifact extent bounds the entire relocation table.
    constexpr auto kArtifactRelocationCap =
        range_constant<UINT32_MAX>().divided_by<sizeof(native::Relocation)>();
    const auto reloc_extent = views.scaled_by<sizeof(native::Relocation)>();
    const auto symbol_extent = counted_symbols.scaled_by<sizeof(native::Symbol)>();
    const auto regex_extent = regex_slots.size().scaled_by<sizeof(native::Regex)>();
    const auto ebpf_extent = range_int{kEbpfBytes};
    const auto fixed_extent = header_extent + route_extent + aligned_metadata_extent +
                              reloc_extent + symbol_extent + regex_extent + ebpf_extent +
                              string_bytes;
    ArtifactBytes blob_size;
    if (!blob_size.try_set(fixed_extent.value())) return false;
    const auto regex_budget = range_constant<UINT32_MAX>() - blob_size;
    for (const auto slot : regex_slots) {
        const auto* regex = p.engine.regex_slot(slot.index());
        if (!regex || !regex->database()) return false;
    }

    struct Database {
        char* data;
        u64 size;
        bool mapped;
    };
    auto* databases = arena.alloc_array<Database>(regex_slots.size());
    if (regex_count && !databases) return false;
    struct DatabaseCleanup {
        Database* databases;
        decltype(regex_slots) slots;
        ~DatabaseCleanup() {
            // A failed serializer can still leave bytes in its slot.
            for (const auto slot : slots) {
                const auto& database = databases[slot.index()];
                rut_helper_regex_serialized_free(database.data, database.size, database.mapped);
            }
        }
    } database_cleanup{databases, regex_slots};
    ArtifactBytes regex_bytes;
    for (const auto slot : regex_slots) {
        auto& database = databases[slot.index()];
        auto* handle = p.engine.regex_slot(slot.index())->database();
        if (!rut_helper_regex_serialize(handle, &database.data, &database.size, &database.mapped))
            return false;
        ArtifactBytes size;
        if (!size.try_set(database.size) ||
            !regex_bytes.try_set_at_most(regex_bytes + size, regex_budget))
            return false;
    }
    if (!blob_size.try_set((blob_size + regex_bytes).value())) return false;
    const auto view_count = views.to<decltype(native::Header::relocation_count)>();
    const auto symbol_count = counted_symbols.to<decltype(native::Header::symbol_count)>();
    const u64 size = blob_size.to_u64();
    auto* bytes = reinterpret_cast<u8*>(arena.alloc(blob_size));
    if (!bytes) return false;
    memset(bytes, 0, size);
    const auto reserve = [](ArtifactBytes& cursor, ArtifactBytes limit, auto extent) {
        return cursor.try_set_at_most(cursor + extent, limit);
    };
    ArtifactBytes pos;
    const auto take_section = [&](auto extent) -> u8* {
        const auto start = pos;
        if (!reserve(pos, blob_size, extent)) return nullptr;
        ArtifactSlot origin;
        return origin.try_set(start.value()) ? bytes + origin.index() : bytes + start.index();
    };
    auto* h = reinterpret_cast<native::Header*>(take_section(header_extent));
    if (!h) return false;
    *h = {native::kMagic,
          native::kVersion,
          sizeof(c),
          size,
          metadata_extent.to<native::ArtifactMetadataSize>(),
          c.route_count,
          view_count,
          symbol_count,
          regex_count,
          kEbpfBytes,
          c.dispatch_kind(),
          p.has_listener,
          p.listener,
          p.access_log};
    auto* routes = take_section(route_extent);
    if (!routes) return false;
    memcpy(routes, c.routes, route_extent.to_u64());
    auto* metadata = take_section(aligned_metadata_extent);
    if (!metadata) return false;
    range_int<0, sizeof(c)> metadata_origin;
    if (!metadata_origin.try_set(native::metadata_offset(c))) return false;
    memcpy(metadata, reinterpret_cast<u8*>(&c) + metadata_origin.index(), h->metadata_size);
    auto* relocs = reinterpret_cast<native::Relocation*>(take_section(reloc_extent));
    if (!relocs) return false;
    auto* symbols = reinterpret_cast<native::Symbol*>(take_section(symbol_extent));
    if (!symbols) return false;
    auto* regexes = reinterpret_cast<native::Regex*>(take_section(regex_extent));
    if (!regexes) return false;
    if (kEbpfBytes) {
        auto* plan = take_section(ebpf_extent);
        if (!plan) return false;
        memcpy(plan, &p.ebpf_plan, ebpf_extent.to_u64());
    }
    ArtifactBytes string_pos = pos;
    if (!reserve(pos, blob_size, string_bytes)) return false;
    const auto string_end = pos;
    ArtifactBytes regex_pos = pos;
    if (!reserve(pos, blob_size, regex_bytes) || pos != blob_size.value()) return false;
    const auto regex_end = pos;
    auto field = [&](const void* ptr) {
        decltype(relocs->field) offset;
        if (!byte_span_offset_within(
                &c, kConfigBytes, ptr, native::ArtifactConfigOffset{0}, &offset))
            return decltype(offset){0};
        return offset;
    };
    auto field_address =
        [&](native::ArtifactConfigOffset offset, auto width, bool metadata_only) -> u8* {
        static_assert(decltype(width){}.value() > 0);
        const auto absolute = range_int{offset};
        if (!metadata_only && absolute < route_extent.value()) {
            using RouteSectionSlot = range_int<0, sizeof(c.routes)>;
            RouteSectionSlot slot;
            if (!slot.try_set_at_most(absolute, route_extent - width)) return nullptr;
            return routes + slot.index();
        }
        range_int<0, __int128_t{sizeof(c)} + 1> relative;
        if (!relative.try_set((absolute - metadata_origin).value())) return nullptr;
        using MetadataSectionSlot = range_int<0, kMaxMetadataSectionBytes>;
        MetadataSectionSlot slot;
        if (!slot.try_set_at_most(relative, metadata_extent - width)) return nullptr;
        return metadata + slot.index();
    };
    auto clear_field = [&](native::ArtifactConfigOffset offset) {
        constexpr auto width = range_constant<sizeof(void*)>();
        auto* destination = field_address(offset, width, /*metadata_only=*/false);
        if (!destination) return false;
        memset(destination, 0, width.to_u64());
        return true;
    };
    ArtifactBytes r;
    if (!native::visit_views(c, [&](const char* const& ptr, i64 length) {
            ArtifactBytes checked;
            if (!checked.try_set(length)) return false;
            const u32 len = checked.to<u32>();
            if (!ptr) return true;
            range_int<0, kArtifactRelocationCap.value()> index;
            if (!index.try_set(r.value()) || !r.try_set_at_most(index + range_constant<1>(), views))
                return false;
            const auto offset = field(reinterpret_cast<const void*>(&ptr));
            const bool in_config = internal(ptr, len);
            const auto start = string_pos;
            if (!in_config && !reserve(string_pos, string_end, checked + range_constant<1>()))
                return false;
            auto& fix = relocs[index.index()];
            fix.field = offset;
            if (in_config)
                fix.config_offset = field(ptr);
            else {
                ArtifactSlot destination;
                if (!destination.try_set(start.value())) return false;
                fix.blob_offset = start.to_u64();
                // The reserved final byte stays zero from the blob initialization.
                if (len != 0) memcpy(bytes + destination.index(), ptr, len);
            }
            return clear_field(fix.field);
        }))
        return false;
    const auto& module = p.rir.module;
    checked_index_range<UINT32_MAX> function_slots;
    if (module.func_count > module.func_cap || (module.func_count != 0 && !module.functions) ||
        !decltype(function_slots)::try_make(module.func_count, &function_slots))
        return false;
    decltype(counted_symbols) s;
    auto add_symbol = [&](const void* slot, const char* name) {
        range_int<0, kMaxSymbols.value()> index;
        if (!index.try_set(s.value()) ||
            !s.try_set_at_most(index + range_constant<1>(), counted_symbols))
            return false;
        auto& sym = symbols[index.index()];
        sym.field = field(slot);
        snprintf(sym.name, sizeof(sym.name), "%s", name);
        return clear_field(sym.field);
    };
    decltype(route_slots)::count_type ws_ordinal;
    for (const auto slot : route_slots) {
        const auto& route = slot.at(c.routes);
        if (route.fn) {
            bool found = false;
            for (const auto function_slot : function_slots) {
                char name[256];
                jit::format_handler_symbol(
                    module.functions[function_slot.index()].name, name, sizeof(name));
                if (p.engine.lookup(name) == reinterpret_cast<void*>(route.fn)) {
                    if (!add_symbol(reinterpret_cast<const void*>(&route.fn), name)) return false;
                    found = true;
                    break;
                }
            }
            if (!found) return false;
        }
        if (route.ws_frame_handler) {
            char name[64];
            // WS handlers are emitted in dense HIR order and attached to routes in that order.
            const auto id = ws_ordinal.to<native::ArtifactRouteCount>();
            jit::format_ws_handler_symbol(id, name, sizeof(name));
            if (!add_symbol(reinterpret_cast<const void*>(&route.ws_frame_handler), name))
                return false;
            if (route.ws_open_handler) {
                jit::format_ws_callback_symbol(id, WsCallbackPhase::Open, name, sizeof(name));
                if (!add_symbol(reinterpret_cast<const void*>(&route.ws_open_handler), name))
                    return false;
            }
            if (route.ws_close_handler) {
                jit::format_ws_callback_symbol(id, WsCallbackPhase::Close, name, sizeof(name));
                if (!add_symbol(reinterpret_cast<const void*>(&route.ws_close_handler), name))
                    return false;
            }
            if (!ws_ordinal.try_set_at_most(ws_ordinal + range_constant<1>(), route_slots.size()))
                return false;
        }
    }
    for (const auto slot : timer_slots) {
        const auto& timer = slot.at(c.timers);
        bool found = false;
        for (const auto function_slot : function_slots) {
            char name[256];
            jit::format_handler_symbol(
                module.functions[function_slot.index()].name, name, sizeof(name));
            if (p.engine.lookup(name) == reinterpret_cast<void*>(timer.fn)) {
                if (!add_symbol(reinterpret_cast<const void*>(&timer.fn), name)) return false;
                found = true;
                break;
            }
        }
        if (!found) return false;
    }
    // File descriptors are process local; the serving loader recreates them.
    for (const auto slot : response_body_slots) {
        const decltype(RouteConfig::ResponseBody::file_ref) zero = 0;
        constexpr auto width = range_constant<sizeof(zero)>();
        auto* destination = field_address(
            field(&slot.at(c.response_bodies).file_ref), width, /*metadata_only=*/true);
        if (!destination) return false;
        memcpy(destination, &zero, width.to_u64());
    }
    for (const auto slot : regex_slots) {
        const auto& database = databases[slot.index()];
        ArtifactBytes database_size;
        if (!database_size.try_set(database.size)) return false;
        const auto start = regex_pos;
        if (!reserve(regex_pos, regex_end, database_size)) return false;
        auto& regex = regexes[slot.index()];
        snprintf(
            regex.symbol, sizeof(regex.symbol), "%s", p.engine.regex_slot(slot.index())->symbol);
        regex.database_offset = start.to_u64();
        regex.database_size = database_size.to<decltype(regex.database_size)>();
        if (database_size != 0) {
            ArtifactSlot destination;
            if (!destination.try_set(start.value())) return false;
            memcpy(bytes + destination.index(), database.data, database_size.to_u64());
        }
        auto db = LLVMGetNamedGlobal(p.native_module, regex.symbol);
        if (!db) return false;
        LLVMSetInitializer(db, LLVMConstNull(LLVMGlobalGetValueType(db)));
        LLVMSetGlobalConstant(db, 0);
    }
    if (r != views.value() || s != counted_symbols.value() || string_pos != string_end.value() ||
        regex_pos != regex_end.value())
        return false;
    auto ctx = LLVMGetModuleContext(p.native_module);
    auto data = LLVMConstStringInContext(
        ctx, reinterpret_cast<const char*>(bytes), blob_size.to<unsigned int>(), 1);
    auto global = LLVMAddGlobal(p.native_module, LLVMTypeOf(data), "rut_native_config");
    LLVMSetInitializer(global, data);
    LLVMSetGlobalConstant(global, 1);
    LLVMSetAlignment(global, alignof(native::Header));
    auto size_global =
        LLVMAddGlobal(p.native_module, LLVMInt64TypeInContext(ctx), "rut_native_config_size");
    LLVMSetInitializer(size_global, LLVMConstInt(LLVMInt64TypeInContext(ctx), size, 0));
    LLVMSetGlobalConstant(size_global, 1);
    char object[4096];
    if (snprintf(object, sizeof(object), "%s.o", output) >=
        range_constant<sizeof(object)>().value())
        return false;
    struct ObjectCleanup {
        const char* path;
        ~ObjectCleanup() { unlink(path); }
    } object_cleanup{object};
    if (!jit::emit_native_object(p.native_module, object, p.engine.opt_level)) return false;
#ifdef __linux__
    const pid_t parent_pid = getpid();
#endif
    pid_t child = fork();
    if (child == 0) {
#ifdef __linux__
        if (prctl(PR_SET_PDEATHSIG, SIGKILL) != 0 || getppid() != parent_pid) _exit(127);
#endif
        if (dup2(STDERR_FILENO, STDOUT_FILENO) < 0) {
            if (errno != EBADF) _exit(127);
            const int null_fd = open("/dev/null", O_WRONLY | O_CLOEXEC);
            if (null_fd < 0 || dup2(null_fd, STDOUT_FILENO) < 0) _exit(127);
            if (null_fd != STDOUT_FILENO) close(null_fd);
        }
#ifdef __APPLE__
        execl(RUT_NATIVE_LINKER,
              RUT_NATIVE_LINKER,
              "-B",
              RUT_NATIVE_LINKER_DIR,
              "-dynamiclib",
              "-Wl,-undefined,dynamic_lookup",
              object,
              "-o",
              output,
              nullptr);
#else
        execl(RUT_NATIVE_LINKER,
              RUT_NATIVE_LINKER,
              "-B",
              RUT_NATIVE_LINKER_DIR,
              "-shared",
              "-nostdlib",
              "-Wl,-z,now",
              object,
              "-o",
              output,
              nullptr);
#endif
        _exit(127);
    }
    int status = 0;
    bool ok = false;
    if (child > 0) {
        pid_t waited;
        do {
            waited = waitpid(child, &status, 0);
        } while (waited < 0 && errno == EINTR);
        ok = waited == child && WIFEXITED(status) && WEXITSTATUS(status) == 0;
    }
    return ok;
}
}  // namespace rut
