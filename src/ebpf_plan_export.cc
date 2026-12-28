#include "rut/common/ebpf_bytecode.h"
#include "rut/common/ebpf_plan.h"
#include "rut/common/range_int.h"
#include "rut/common/types.h"
#include "rut/native_program.h"
#include "rut/runtime/format_integer.h"
#include "safecpp/checked_index_range.h"
#include "safecpp/cstring_view.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

namespace rut {
namespace {
struct Writer {
    int fd;
    bool ok = true;
    void bytes(const char* data, size_t length) {
        StrLength remaining;
        if (!remaining.try_set(length)) {
            ok = false;
            return;
        }
        while (ok && remaining != 0) {
            const ssize_t kN = write(fd, data, remaining.to_u64());
            if (kN < 0 && errno == EINTR) continue;
            range_int<1> written;
            if (!written.try_set(kN) || written > remaining.value()) {
                ok = false;
                return;
            }
            data += written.index();
            remaining = (remaining - written).max(range_constant<0>());
        }
    }
    void text(SAFECPP_NUL_TERMINATED const char* data) { bytes(data, strlen(data)); }
    void number(u64 value) {
        char data[kFormatIntegerBufferSize];
        const Str formatted = format_unsigned_integer(value, data);
        range_int<1, kFormatIntegerBufferSize + 1> length;
        if (!length.try_set(formatted.len.value())) {
            ok = false;
            return;
        }
        bytes(formatted.ptr, length.to_u64());
    }
    void string(const char* data, i64 length) {
        text("\"");
        constexpr char kHex[] = "0123456789abcdef";
        for (::safecpp::range_int<0> i; i < length; ++i) {
            const u8 kByte = byte_value(data[i.index()]);
            if (kByte == '"' || kByte == '\\') {
                text("\\");
                bytes(data + i.value(), 1);
            } else if (kByte < 32) {
                const char kEscaped[] = {
                    '\\', 'u', '0', '0', kHex[shift_right_bits<4u>(kByte)], kHex[kByte & 15u]};
                bytes(kEscaped, sizeof(kEscaped));
            } else
                bytes(data + i.value(), 1);
        }
        text("\"");
    }
};
}  // namespace
bool write_ebpf_plan_json(const NativeProgram& program, int fd) {
    if (!program.has_ebpf_plan) return false;
    const auto& plan = program.ebpf_plan;
    Writer writer{fd};
    writer.text("{\"version\":");
    writer.number(plan.version);
    writer.text(
        ",\"scope\":\"body-only\",\"routing\":\"userspace\",\"headers\":\"userspace\","
        "\"active_routes\":0,\"runtime_handoff\":\"unavailable\",\"candidate_count\":");
    writer.number(plan.candidate_count);
    writer.text(",\"bytecode\":{\"parser_bytes\":");
    writer.number(
        range_int{plan.parser_instructions}.scaled_by<sizeof(ebpf::Instruction)>().to_u64());
    writer.text(",\"verdict_bytes\":");
    writer.number(
        range_int{plan.verdict_instructions}.scaled_by<sizeof(ebpf::Instruction)>().to_u64());
    writer.text(
        ",\"frame_bytes\":4096,\"relocations\":{\"front_port_instruction\":3,"
        "\"budget_map_instruction\":6,\"socket_map_instruction\":22}},"
        "\"capabilities\":{\"program_type\":14,\"attach_types\":[4,5],"
        "\"map_types\":[15,2],\"helpers\":[1,52]},\"handoff\":{\"mode\":\"packet-verdict\","
        "\"verdict_bytes\":");
    writer.number(
        range_int{plan.handoff.verdict_count}.scaled_by<sizeof(ebpf::Instruction)>().to_u64());
    writer.text(",\"commit_bytes\":");
    writer.number(
        range_int{plan.handoff.commit_count}.scaled_by<sizeof(ebpf::Instruction)>().to_u64());
    writer.text(",\"relocations\":{\"verdict_state_map\":");
    writer.number(plan.handoff.verdict_state_map);
    writer.text(",\"verdict_target_map\":");
    writer.number(plan.handoff.verdict_target_map);
    writer.text(",\"verdict_ring_map\":");
    writer.number(plan.handoff.verdict_ring_map);
    writer.text(",\"commit_command_map\":");
    writer.number(plan.handoff.commit_command_map);
    writer.text(",\"commit_state_map\":");
    writer.number(plan.handoff.commit_state_map);
    writer.text(
        "},\"program_types\":[14,1],\"attach_types\":[38],"
        "\"map_types\":[18,1,2,27],\"helpers\":[1,46,72,130]},\"routes\":[");
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < plan.route_count; ++i) {
        if (i.to<unsigned>()) writer.text(",");
        const auto& entry = program.config.routes[i.index()];
        const auto& route = plan.routes[i.index()];
        writer.text("{\"route_id\":");
        writer.number(i.to<unsigned>());
        writer.text(",\"method\":");
        writer.number(entry.method);
        writer.text(",\"path\":");
        writer.string(entry.path, entry.path_len);
        writer.text(",\"decision\":");
        writer.text(route.decision == ebpf::Decision::BodyCandidate ? "\"body-candidate\""
                                                                    : "\"userspace\"");
        writer.text(",\"reason\":");
        SAFECPP_NUL_TERMINATED const char* reason = ebpf::reason_name(route.reason);
        StrLength reason_len;
        if (!reason_len.try_set(strlen(reason))) reason_len = {};
        writer.string(reason, reason_len.value());
        if (route.decision == ebpf::Decision::BodyCandidate) {
            writer.text(",\"upstream_id\":");
            writer.number(route.upstream_id);
            writer.text(",\"request_policy_id\":");
            writer.number(route.request_policy_id);
            writer.text(",\"response_policy_id\":");
            writer.number(route.response_policy_id);
        }
        writer.text("}");
    }
    writer.text("]}\n");
    return writer.ok;
}
bool export_ebpf_bytecode(const NativeProgram& program,
                          const char* prefix,
                          char* error,
                          u32 error_size) {
    if (!error || !error_size) return false;
    error[0] = '\0';
    if (!program.has_ebpf_plan || !program.ebpf_plan.candidate_count) {
        snprintf(error, error_size, "no eBPF body candidate; use --ebpf-plan for route reasons");
        return false;
    }
    if (!prefix || !*prefix) {
        snprintf(error, error_size, "empty eBPF output prefix");
        return false;
    }
    struct Outputs {
        char paths[5][4096]{};
        bool created[5]{};
        bool committed = false;
        ~Outputs() {
            if (!committed)
                for (const auto i : ::safecpp::checked_index_range<5>::constant<5>())
                    if (created[i.index()]) unlink(paths[i.index()]);
        }
    } outputs;
    static constexpr safecpp::c_string_view kSuffixes[] = {
        safecpp::c_string_view::from_literal("parser.bpf"),
        safecpp::c_string_view::from_literal("verdict.bpf"),
        safecpp::c_string_view::from_literal("packet-verdict.bpf"),
        safecpp::c_string_view::from_literal("handoff-commit.bpf"),
        safecpp::c_string_view::from_literal("json")};
    safecpp::c_string_view prefix_view;
    if (!safecpp::c_string_view::try_from_buffer(prefix, sizeof(outputs.paths[0]), &prefix_view)) {
        snprintf(error, error_size, "eBPF output path too long");
        return false;
    }
    const auto& code = program.ebpf_plan.bytecode;
    const auto& handoff = program.ebpf_plan.handoff;
    constexpr i64 kInstructionBytes = sizeof(ebpf::Instruction);
    range_int<0, sizeof(handoff.verdict) / kInstructionBytes + 1> verdict_count;
    range_int<0, sizeof(handoff.commit) / kInstructionBytes + 1> commit_count;
    if (!verdict_count.try_set(handoff.verdict_count) ||
        !commit_count.try_set(handoff.commit_count)) {
        snprintf(error, error_size, "eBPF output bytecode exceeds its storage");
        return false;
    }
    const void* const kData[] = {code.parser, code.verdict, handoff.verdict, handoff.commit};
    const u64 kLengths[] = {sizeof(code.parser),
                            sizeof(code.verdict),
                            verdict_count.scaled_by<kInstructionBytes>().to_u64(),
                            commit_count.scaled_by<kInstructionBytes>().to_u64()};
    for (const auto i : ::safecpp::checked_index_range<5>::constant<5>()) {
        const int kLength = snprintf(outputs.paths[i.index()],
                                     sizeof(outputs.paths[i.index()]),
                                     "%s.%s",
                                     prefix_view.c_str(),
                                     kSuffixes[i.index()].c_str());
        range_int<0, sizeof(outputs.paths[0])> path_length;
        if (!path_length.try_set(kLength)) {
            snprintf(error, error_size, "eBPF output path too long");
            return false;
        }
        const int kFd =
            open(outputs.paths[i.index()], O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
        if (kFd < 0) {
            SAFECPP_NUL_TERMINATED const char* const kErr = strerror(errno);
            snprintf(error, error_size, "cannot create eBPF output: %s", kErr);
            return false;
        }
        outputs.created[i.index()] = true;
        bool ok;
        if (i.to<unsigned>() == 4)
            ok = write_ebpf_plan_json(program, kFd);
        else {
            Writer writer{kFd};
            char bytes[sizeof(handoff.verdict)];
            static_assert(sizeof(code.parser) <= sizeof(bytes) &&
                          sizeof(code.verdict) <= sizeof(bytes) &&
                          sizeof(handoff.commit) <= sizeof(bytes));
            if (kLengths[i.index()] > sizeof(bytes)) {
                writer.ok = false;
            } else {
                __builtin_memcpy(bytes, kData[i.index()], kLengths[i.index()]);
                writer.bytes(bytes, kLengths[i.index()]);
            }
            ok = writer.ok;
        }
        if (close(kFd) != 0) ok = false;
        if (!ok) {
            snprintf(error, error_size, "cannot write eBPF output");
            return false;
        }
    }
    outputs.committed = true;
    return true;
}
}  // namespace rut
