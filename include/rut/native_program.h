#pragma once

#include "rut/common/access_log_sink.h"
#include "rut/common/ebpf_plan.h"
#include "rut/jit/regex_owner.h"
#include "rut/runtime/dns.h"
#include "rut/runtime/listener.h"
#include "rut/runtime/mapped_array.h"
#include "rut/runtime/route_table.h"

namespace rut {
// Owns native code and configuration until every shard has joined.
struct NativeProgram {
    Rs256Policies rs256;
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
    MappedArray<RegexOwner> regex_handles;
    void destroy();
};
[[nodiscard]] bool load_native_program(const char* source,
                                       NativeProgram& out,
                                       char* error,
                                       i64 error_size,
                                       u8 opt = 2,
                                       bool request_ebpf_plan = false,
                                       DnsServerIpv4 upstream_dns_server = 0,
                                       u16 upstream_dns_port = 53,
                                       bool routes_only = false);
[[nodiscard]] bool load_native_program_from_bytes(const u8* artifact_bytes,
                                                  i64 artifact_len,
                                                  NativeProgram& out,
                                                  char* error,
                                                  i64 error_size,
                                                  DnsServerIpv4 upstream_dns_server = 0,
                                                  u16 upstream_dns_port = 53,
                                                  bool routes_only = false);
// Diagnostic/export only; these APIs do not attach programs to business sockets.
bool write_ebpf_plan_json(const NativeProgram& program, int fd);
bool export_ebpf_bytecode(const NativeProgram& program,
                          const char* prefix,
                          char* error,
                          u32 error_size);
struct NativeProgramRegistrySnapshot {
    u64 cache_births[RouteConfig::kMaxCacheInstances]{};
    u64 hash_births[RouteConfig::kMaxHashInstances]{};
    u64 gauge_births[RouteConfig::kMaxGaugeInstances]{};
    u64 set_births[RouteConfig::kMaxSetInstances]{};
};
void activate_native_program(const NativeProgram& program);
[[nodiscard]] bool native_program_registries_compatible(const NativeProgram& active,
                                                        const NativeProgram& candidate);
[[nodiscard]] NativeProgramRegistrySnapshot snapshot_native_program_registries();
void restore_native_program_registries(const NativeProgram& program,
                                       const NativeProgramRegistrySnapshot& snapshot);
}  // namespace rut
