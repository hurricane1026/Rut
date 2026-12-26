#pragma once

#include "rut/common/checked_arithmetic.h"
#include "rut/common/ebpf_handoff_bytecode.h"
#include "rut/common/range_int.h"

#include <errno.h>
#include <limits.h>
#include <linux/bpf.h>
#include <linux/sockios.h>
#include <netinet/in.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <unistd.h>

namespace rut {
// Shard-owned cold loader/control operations. No LLVM/libbpf or heap allocation.
struct EbpfHandoffKernel {
    using MapType = bpf_map_type;        // RUT_32BIT: ABI Linux BPF_MAP_CREATE map_type selector.
    using ProgramType = bpf_prog_type;   // RUT_32BIT: ABI Linux BPF_PROG_LOAD prog_type selector.
    using AttachType = bpf_attach_type;  // RUT_32BIT: ABI Linux bpf_attr attach type selector.
    using MapKeySize =
        decltype(bpf_attr::key_size);  // RUT_32BIT: ABI Linux bpf_attr key_size field.
    using MapValueSize =
        decltype(bpf_attr::value_size);  // RUT_32BIT: ABI Linux bpf_attr value_size field.
    using MapEntries =
        decltype(bpf_attr::max_entries);  // RUT_32BIT: ABI Linux bpf_attr max_entries field.
    using InstructionCount =
        decltype(bpf_attr::insn_cnt);  // RUT_32BIT: ABI Linux bpf_attr insn_cnt field.
    using SocketMapValue = __u32;      // RUT_32BIT: ABI Linux sockhash value holding a socket fd.
    enum Fd : u8 { Source, Target, State, Command, Parser, Verdict, Commit, Ring, Count };
    enum class Result : u8 { Committed, Retry, Error };
    int fds[Count] = {-1, -1, -1, -1, -1, -1, -1, -1};
    u64* consumer = nullptr;
    u64* producer = nullptr;
    u32 page_size = 0;
    u32 ring_size = 0;
    char verifier[16384]{};
    EbpfHandoffKernel() = default;
    EbpfHandoffKernel(const EbpfHandoffKernel&) = delete;
    EbpfHandoffKernel& operator=(const EbpfHandoffKernel&) = delete;
    ~EbpfHandoffKernel() { destroy(); }
    static int call(int command, union bpf_attr& attr) {
        range_int<INT_MIN, __int128_t{INT_MAX} + 1> result;
        if (!result.try_set(syscall(SYS_bpf, command, &attr, sizeof(attr)))) {
            errno = EOVERFLOW;
            return -1;
        }
        return result.to<int>();
    }
    void destroy() {
        if (consumer != nullptr) munmap(consumer, page_size);
        if (producer != nullptr)
            munmap(producer, (range_int{page_size} + range_int{ring_size}.scaled_by<2>()).to_u64());
        consumer = producer = nullptr;
        for (int& fd : fds) {
            if (fd >= 0) close(fd);
            fd = -1;
        }
    }
    // Single shard consumer. Notifications announce verdict completion only;
    // they do not prove that the target's TCP output backlog has drained.
    [[nodiscard]] bool next_notification(ebpf::HandoffNotification& out) {
        if (consumer == nullptr || producer == nullptr) return false;
        range_int<8, __int128_t{UINT32_MAX} + 1> ring_bytes;
        if (!ring_bytes.try_set(ring_size)) return false;
        const auto mask = (ring_bytes - range_constant<1>()).to_u64();
        const auto payload_limit = ring_bytes - range_constant<8>();
        u64* position = consumer;
        const u64* published = producer;
        u64 offset = __atomic_load_n(position, __ATOMIC_RELAXED);
        const u64 kEnd = __atomic_load_n(published, __ATOMIC_ACQUIRE);
        auto* data = reinterpret_cast<u8*>(producer) + page_size;
        using RecordWord = u32;  // RUT_32BIT: ABI Linux ring-buffer record length and flags.
        while (offset < kEnd) {
            auto* record = reinterpret_cast<RecordWord*>(data + (offset & mask));
            const u32 kLength = __atomic_load_n(record, __ATOMIC_ACQUIRE);
            if (kLength & (1u << 31u)) return false;
            const u32 kPayload = kLength & ((1u << 30u) - 1u);
            // The map/program are private to this shard; malformed records are
            // an invariant failure and must not let the consumer overrun them.
            const auto payload = range_int{kPayload};
            if (payload > payload_limit.value()) return false;
            const auto record_size = align_up<8>(payload + range_constant<8>());
            auto next = offset;
            if (!try_add_to(&next, record_size.to_u64()) || next > kEnd) return false;
            const bool kValid = !(kLength & (1u << 30u)) && kPayload == sizeof(out);
            if (kValid) __builtin_memcpy(&out, record + 2, sizeof(out));
            offset = next;
            __atomic_store_n(position, offset, __ATOMIC_RELEASE);
            if (kValid) return true;
        }
        return false;
    }
    static bool update(int map, const void* key, const void* value, u64 flags = BPF_ANY) {
        range_int<0, __int128_t{UINT32_MAX} + 1> fd;
        if (!fd.try_set(map)) {
            errno = EBADF;
            return false;
        }
        union bpf_attr attr{};
        attr.map_fd = fd.to<decltype(attr.map_fd)>();
        attr.key = reinterpret_cast<uintptr_t>(key);
        attr.value = reinterpret_cast<uintptr_t>(value);
        attr.flags = flags;
        return call(BPF_MAP_UPDATE_ELEM, attr) == 0;
    }
    static bool remove(int map, const void* key) {
        range_int<0, __int128_t{UINT32_MAX} + 1> fd;
        if (!fd.try_set(map)) {
            errno = EBADF;
            return false;
        }
        union bpf_attr attr{};
        attr.map_fd = fd.to<decltype(attr.map_fd)>();
        attr.key = reinterpret_cast<uintptr_t>(key);
        return call(BPF_MAP_DELETE_ELEM, attr) == 0;
    }
    static bool remove_if_present(int map, const void* key) {
        return remove(map, key) || errno == ENOENT;
    }
    static bool cookie(int fd, u64& out) {
        socklen_t length = sizeof(out);
        return getsockopt(fd, SOL_SOCKET, SO_COOKIE, &out, &length) == 0 && length == sizeof(out);
    }
    static bool output_progress(int fd, u64& out) {
        // Read ACKed bytes first, then the TCP send queue (write_seq - snd_una).
        // ACKs between the two calls only make this underestimate accepted
        // bytes. This is a TCP-sequence ordering barrier, not a peer-ACK wait.
        struct Info {
            u8 prefix[120];
            u64 bytes_acked;
        } info{};
        static_assert(offsetof(Info, bytes_acked) == 120);
        socklen_t length = sizeof(info);
        constexpr int kTcpInfo = 11;
        if (getsockopt(fd, IPPROTO_TCP, kTcpInfo, &info, &length) != 0) return false;
        if (length < sizeof(info) || (info.prefix[0] != 1 && info.prefix[0] != 8)) {
            errno = EOPNOTSUPP;
            return false;
        }
        int queued = 0;
        if (ioctl(fd, SIOCOUTQ, &queued) != 0 || queued < 0) return false;
        out = wrap_seq<ProtocolSeqTag>(info.bytes_acked)
                  .next(range_int{queued}.max(range_constant<0>()).to_u64())
                  .raw();
        return true;
    }
    [[nodiscard]] int map(MapType type,
                          MapKeySize key_size,
                          MapValueSize value_size,
                          MapEntries entries) {
        union bpf_attr attr{};
        attr.map_type = type;
        attr.key_size = key_size;
        attr.value_size = value_size;
        attr.max_entries = entries;
        return call(BPF_MAP_CREATE, attr);
    }
    [[nodiscard]] int load(ebpf::Instruction* code,
                           InstructionCount count,
                           ProgramType type,
                           AttachType attach) {
        constexpr char kLicense[] = "GPL";
        union bpf_attr attr{};
        attr.prog_type = type;
        attr.expected_attach_type = attach;
        attr.insn_cnt = count;
        attr.insns = reinterpret_cast<uintptr_t>(code);
        attr.license = reinterpret_cast<uintptr_t>(kLicense);
        attr.log_buf = reinterpret_cast<uintptr_t>(verifier);
        attr.log_size = sizeof(verifier);
        attr.log_level = 1;
        return call(BPF_PROG_LOAD, attr);
    }
    [[nodiscard]] bool attach(int program, AttachType type) {
        range_int<0, __int128_t{UINT32_MAX} + 1> target_fd, program_fd;
        if (!target_fd.try_set(fds[Source]) || !program_fd.try_set(program)) {
            errno = EBADF;
            return false;
        }
        union bpf_attr attr{};
        attr.target_fd = target_fd.to<decltype(attr.target_fd)>();
        attr.attach_bpf_fd = program_fd.to<decltype(attr.attach_bpf_fd)>();
        attr.attach_type = type;
        return call(BPF_PROG_ATTACH, attr) == 0;
    }
    [[nodiscard]] const char* init(i64 entries = 1024,
                                   bool packet_verdict = false,
                                   const ebpf::HandoffCode* emitted = nullptr,
                                   bool tunnel = false) {
        static_assert(BPF_FUNC_get_socket_cookie == 46);
        static_assert(BPF_FUNC_sk_redirect_hash == 72);
        static_assert(BPF_FUNC_ringbuf_output == 130);
        static_assert(BPF_SK_SKB_VERDICT == 38);
        static_assert(sizeof(bpf_insn) == sizeof(ebpf::Instruction));
        if (tunnel && !packet_verdict) {
            errno = EINVAL;
            return "tunnel_attach_type";
        }
        MapEntries map_entries = 0;
        if (!range_int{entries}.try_to_unsigned(&map_entries)) {
            errno = EINVAL;
            return "source_map";
        }
        fds[Source] = map(BPF_MAP_TYPE_SOCKHASH, sizeof(u64), sizeof(SocketMapValue), map_entries);
        if (fds[Source] < 0) return "source_map";
        fds[Target] = map(BPF_MAP_TYPE_SOCKHASH, sizeof(u64), sizeof(SocketMapValue), map_entries);
        if (fds[Target] < 0) return "target_map";
        fds[State] = map(BPF_MAP_TYPE_HASH, sizeof(u64), sizeof(ebpf::HandoffState), map_entries);
        if (fds[State] < 0) return "state_map";
        fds[Command] = map(BPF_MAP_TYPE_ARRAY, sizeof(u32), sizeof(ebpf::HandoffCommand), 1);
        if (fds[Command] < 0) return "command_map";
        if (packet_verdict && !tunnel) {
            const long kPage = sysconf(_SC_PAGESIZE);
            range_int<1, __int128_t{UINT32_MAX} + 1> page_bytes;
            range_int<0, (1LL << 25) + 1> ring_entries;
            if (!page_bytes.try_set(kPage) || !ring_entries.try_set(entries)) {
                errno = EINVAL;
                return "ring_size";
            }
            page_size = page_bytes.to<decltype(page_size)>();
            ring_size = page_size;
            const auto requested_bytes = ring_entries.scaled_by<32>();
            while (range_int{ring_size} < requested_bytes.value()) {
                if (!range_int{ring_size}.scaled_by<2>().to(&ring_size)) {
                    errno = EINVAL;
                    return "ring_size";
                }
            }
            fds[Ring] = map(BPF_MAP_TYPE_RINGBUF, 0, 0, ring_size);
            if (fds[Ring] < 0) return "ring_map";
            void* mapped_consumer =
                mmap(nullptr, page_size, PROT_READ | PROT_WRITE, MAP_SHARED, fds[Ring], 0);
            if (mapped_consumer == MAP_FAILED) return "ring_consumer";
            consumer = reinterpret_cast<u64*>(mapped_consumer);
            void* mapped_producer =
                mmap(nullptr,
                     (range_int{page_size} + range_int{ring_size}.scaled_by<2>()).to_u64(),
                     PROT_READ,
                     MAP_SHARED,
                     fds[Ring],
                     page_size);
            if (mapped_producer == MAP_FAILED) return "ring_producer";
            producer = reinterpret_cast<u64*>(mapped_producer);
        }
        ebpf::HandoffCode code{};
        if (tunnel)
            ebpf::emit_tunnel_bytecode(code);
        else if (packet_verdict)
            ebpf::emit_packet_handoff_bytecode(code);
        else
            ebpf::emit_handoff_bytecode(code);
        if (emitted) {
            if (!packet_verdict || __builtin_memcmp(emitted, &code, sizeof(code)) != 0) {
                errno = EINVAL;
                return "instruction_template";
            }
            code = *emitted;
        }
        code.parser[code.parser_state_map].immediate = fds[State];
        code.verdict[code.verdict_state_map].immediate = fds[State];
        code.verdict[code.verdict_target_map].immediate = fds[Target];
        if (packet_verdict && !tunnel) code.verdict[code.verdict_ring_map].immediate = fds[Ring];
        code.commit[code.commit_state_map].immediate = fds[State];
        code.commit[code.commit_command_map].immediate = fds[Command];
        if (!packet_verdict) {
            fds[Parser] = load(
                code.parser, code.parser_count, BPF_PROG_TYPE_SK_SKB, BPF_SK_SKB_STREAM_PARSER);
            if (fds[Parser] < 0) return "parser_load";
        }
        const auto kAttach = packet_verdict ? BPF_SK_SKB_VERDICT : BPF_SK_SKB_STREAM_VERDICT;
        fds[Verdict] = load(code.verdict, code.verdict_count, BPF_PROG_TYPE_SK_SKB, kAttach);
        if (fds[Verdict] < 0) return "verdict_load";
        if (!tunnel)
            fds[Commit] = load(code.commit,
                               code.commit_count,
                               BPF_PROG_TYPE_SOCKET_FILTER,
                               static_cast<bpf_attach_type>(0));
        if (!tunnel && fds[Commit] < 0) return "commit_load";
        if (!packet_verdict && !attach(fds[Parser], BPF_SK_SKB_STREAM_PARSER))
            return "parser_attach";
        if (!attach(fds[Verdict], kAttach)) return "verdict_attach";
        return nullptr;
    }
    // Call before an HTTP request can cause any upstream response. The target
    // map has no receive programs; only the source inherits parser/verdict.
    [[nodiscard]] bool enroll(int source,
                              int target,
                              u64* source_cookie,
                              u64* target_cookie,
                              i64 connection_id = 0,
                              i64 generation = 0) {
        ebpf::HandoffState state{};
        if (!source_cookie || !target_cookie ||
            !range_int{connection_id}.to(&state.connection_id) ||
            !range_int{generation}.to(&state.generation)) {
            errno = EINVAL;
            return false;
        }
        if (!cookie(source, *source_cookie) || !cookie(target, *target_cookie)) return false;
        state.target_cookie = *target_cookie;
        range_int<0, __int128_t{UINT32_MAX} + 1> target_fd, source_fd;
        if (!target_fd.try_set(target) || !source_fd.try_set(source)) {
            errno = EBADF;
            return false;
        }
        const SocketMapValue kTarget = target_fd.to<SocketMapValue>();
        const SocketMapValue kSource = source_fd.to<SocketMapValue>();
        if (!update(fds[Target], target_cookie, &kTarget, BPF_NOEXIST)) return false;
        if (!update(fds[State], source_cookie, &state, BPF_NOEXIST)) {
            remove(fds[Target], target_cookie);
            return false;
        }
        if (!update(fds[Source], source_cookie, &kSource, BPF_NOEXIST)) {
            remove(fds[State], source_cookie);
            remove(fds[Target], target_cookie);
            return false;
        }
        return true;
    }
    bool inspect(u64 source_cookie, ebpf::HandoffState& out) const {
        range_int<0, __int128_t{UINT32_MAX} + 1> state_fd;
        if (!state_fd.try_set(fds[State])) {
            errno = EBADF;
            return false;
        }
        union bpf_attr attr{};
        attr.map_fd = state_fd.to<decltype(attr.map_fd)>();
        attr.key = reinterpret_cast<uintptr_t>(&source_cookie);
        attr.value = reinterpret_cast<uintptr_t>(&out);
        return call(BPF_MAP_LOOKUP_ELEM, attr) == 0;
    }
    [[nodiscard]] Result commit(u64 source_cookie, i64 copied_and_sent, i64 remaining) {
        range_int<0, 1LL << 32> copied_bytes;
        range_int<1, ebpf::kHandoffBudgetMask + 1LL> budget;
        if (!copied_bytes.try_set(copied_and_sent) || !budget.try_set(remaining))
            return Result::Error;
        ebpf::HandoffState state{};
        if (!inspect(source_cookie, state) || state.failed) return Result::Error;
        const u64 kPhase = shift_right_bits<32>(state.control);
        const u64 kPassedBytes = state.control & ((1ULL << 32u) - 1);
        if ((kPhase != 0 && kPhase != ebpf::kHandoffOwned) || kPassedBytes != copied_bytes.to_u64())
            return Result::Retry;
        const ebpf::HandoffCommand kCommand{
            source_cookie,
            state.control,
            shift_left_bits<32>(ebpf::kHandoffOwned | budget.to_u64()) | copied_bytes.to_u64()};
        return run_command(kCommand);
    }
    [[nodiscard]] Result publish_limit(u64 source_cookie, i64 absolute_end) {
        range_int<1, 1LL << 32> limit;
        if (!limit.try_set(absolute_end)) return Result::Error;
        const ebpf::HandoffCommand kCommand{source_cookie, ~u64{0}, limit.to_u64()};
        return run_command(kCommand);
    }
    Result run_command(const ebpf::HandoffCommand& command) {
        constexpr u32 kKey = 0;
        if (!update(fds[Command], &kKey, &command)) return Result::Error;
        // The packet is a test-run carrier only; the control program reads the
        // shard-private command map and changes state through one atomic CAS.
        const u8 kPacket[64]{};
        range_int<0, __int128_t{UINT32_MAX} + 1> commit_fd;
        if (!commit_fd.try_set(fds[Commit])) return Result::Error;
        union bpf_attr attr{};
        attr.test.prog_fd = commit_fd.to<decltype(attr.test.prog_fd)>();
        attr.test.data_size_in = sizeof(kPacket);
        attr.test.data_in = reinterpret_cast<uintptr_t>(kPacket);
        attr.test.repeat = 1;
        if (call(BPF_PROG_TEST_RUN, attr) != 0) return Result::Error;
        return attr.test.retval ? Result::Committed : Result::Retry;
    }
    bool retire(u64 source_cookie, u64 target_cookie) {
        // Caller closes the flow on failure; never retry by copying a flow after
        // ownership may have committed. Map deletion does not drain TX backlog.
        // TCP teardown can already unlink a socket from its SOCKHASH. Repeated
        // cleanup is safe; unrelated errors still fail rather than hiding leaks.
        bool ok = remove_if_present(fds[Source], &source_cookie);
        ok = remove_if_present(fds[State], &source_cookie) && ok;
        ok = remove_if_present(fds[Target], &target_cookie) && ok;
        return ok;
    }
};
}  // namespace rut
