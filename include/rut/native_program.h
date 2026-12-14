#pragma once

#include "rut/common/access_log_sink.h"
#include "rut/common/ebpf_plan.h"
#include "rut/runtime/arena.h"
#include "rut/runtime/listener.h"
#include "rut/runtime/route_table.h"

namespace rut {
// Owns native code and configuration until every shard has joined.
struct NativeProgram {
    Rs256Policies rs256;
    JwePolicies jwe;
    Es256Policies es256;
    RouteConfig config;
    u64 dns_expires[RouteConfig::kMaxUpstreams]{};
    bool has_listener = false;
    ListenerSpec listener{};
    AccessLogSinkSpec access_log{};
    bool has_ebpf_plan = false;
    ebpf::Plan ebpf_plan{};
    void* library = nullptr;
    i32 artifact_fd = -1;  // sealed, anonymous artifact; retained for unique dlopen identity
    void** regex_handles = nullptr;
    u32 regex_count = 0;
    MmapArena arena;
    void destroy();
};
// A program loaded with request_ebpf_plan=true is diagnostic-only. It has no
// activated JWE sidecar; callers must not publish its RouteConfig for serving.
// The CLI prints/exports the plan, destroys the program and exits.
bool load_native_program(const char* source,
                         NativeProgram& out,
                         char* error,
                         u32 error_size,
                         u8 opt = 2,
                         bool request_ebpf_plan = false,
                         u32 upstream_dns_server = 0,
                         u16 upstream_dns_port = 53);
// Diagnostic/export only; these APIs do not attach programs to business sockets.
bool write_ebpf_plan_json(const NativeProgram& program, int fd);
bool export_ebpf_bytecode(const NativeProgram& program,
                          const char* prefix,
                          char* error,
                          u32 error_size);
void activate_native_program(const NativeProgram& program);
}  // namespace rut
