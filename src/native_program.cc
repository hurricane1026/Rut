#include "rut/common/byte_span.h"
#include "rut/common/checked_arithmetic.h"
#include "rut/common/range_int.h"
#include "rut/common/types.h"
#include "rut/common/upstream_health.h"
#include "rut/jit/runtime_helpers.h"
#include "rut/native_artifact.h"
#include "rut/runtime/access_log.h"
#include "rut/runtime/cache_table.h"
#include "rut/runtime/cidr_set.h"
#include "rut/runtime/dns.h"
#include "rut/runtime/ebpf_plan.h"
#include "rut/runtime/gauge_table.h"
#include "rut/runtime/hash_table.h"
#include "rut/runtime/response_body_files.h"
#include "rut/runtime/slice_pool.h"
#include "rut/runtime/timer_wheel.h"
#include "rut/runtime/ws_handshake.h"
#include "rut/runtime/ws_terminate.h"
#include "safecpp/checked_index_range.h"
#include "safecpp/cstring_view.h"

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>
#ifdef __linux__
#include <linux/memfd.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#endif
#ifdef __APPLE__
#include <mach-o/dyld.h>
#endif

namespace rut {
namespace {
volatile sig_atomic_t g_startup_cancelled = 0;
void startup_cancel_handler(int) {
    g_startup_cancelled = 1;
}

void child_write_all(int fd, const char* bytes, i64 length) {
    if (length <= 0) return;
    range_int<0> remaining;
    if (!remaining.try_set(length)) return;
    while (remaining.value() > 0) {
        const ssize_t kWritten = write(fd, bytes, remaining.to_u64());
        if (kWritten < 0 && errno == EINTR) continue;
        if (kWritten <= 0) return;
        range_int<0> written;
        if (!written.try_set(kWritten) || written.value() > remaining.value()) return;
        bytes += written.index();
        if (!remaining.try_set((remaining - written).value())) return;
    }
}

void child_setup_failure(const char* stage, int error_number) {
    static constexpr char kPrefix[] = "rut-compile child setup failed: ";
    static constexpr char kErrno[] = " errno=";
    static constexpr char kNewline[] = "\n";
    char digits[10];
    range_int<0, sizeof(digits) + 1> digit_count;
    range_int<0, INT_MAX + 1LL> value;
    if (!value.try_set(error_number < 0 ? 0 : error_number)) return;
    do {
        range_int<0, sizeof(digits)> digit_slot;
        if (!digit_slot.try_set(digit_count.value())) return;
        digits[digit_slot.index()] =
            (range_constant<'0'>() + bounded_remainder<10>(value.to_u64())).to<char>();
        const auto quotient = value.divided_by<10>();
        if (!value.try_set(quotient.value())) return;
        const auto next_count = digit_count + range_constant<1>();
        if (!digit_count.try_set(next_count.value())) return;
    } while (value != 0);

    range_int<0, INT64_MAX> stage_length;
    range_int<0, INT64_MAX> stage_index;
    for (;;) {
        if (!stage[stage_index.index()]) {
            stage_length = stage_index;
            break;
        }
        const auto next = stage_index + range_constant<1>();
        if (!stage_index.try_set(next.value())) return;
    }
    child_write_all(STDERR_FILENO, kPrefix, range_constant<sizeof(kPrefix) - 1>().value());
    child_write_all(STDERR_FILENO, stage, stage_length.value());
    child_write_all(STDERR_FILENO, kErrno, range_constant<sizeof(kErrno) - 1>().value());
    while (digit_count != 0) {
        range_int<0, sizeof(digits)> digit_slot;
        if (!digit_slot.try_set((digit_count - range_constant<1>()).value())) return;
        if (!digit_count.try_set(digit_slot.value())) return;
        const char kDigit = digits[digit_slot.index()];
        child_write_all(STDERR_FILENO, &kDigit, 1);
    }
    child_write_all(STDERR_FILENO, kNewline, range_constant<sizeof(kNewline) - 1>().value());
}

[[nodiscard]] constexpr bool wait_status_signaled(int status) {
    const auto sig =
        bounded_remainder<128>((range_int{status} + range_constant<0x100000000LL>()).to_u64());
    return sig != 0 && sig != 0x7f;
}

void format_producer_failure(char* message,
                             u32 message_size,
                             SAFECPP_NUL_TERMINATED const char* stage,
                             bool status_observed_before_cleanup,
                             int status_before_cleanup,
                             bool cleanup_attempted) {
    if (status_observed_before_cleanup && WIFEXITED(status_before_cleanup)) {
        snprintf(message,
                 message_size,
                 "rut-compile failed during %s: exit code %d",
                 stage,
                 WEXITSTATUS(status_before_cleanup));
    } else if (status_observed_before_cleanup && wait_status_signaled(status_before_cleanup)) {
        snprintf(message,
                 message_size,
                 "rut-compile failed during %s: signal %d",
                 stage,
                 WTERMSIG(status_before_cleanup));
    } else if (cleanup_attempted) {
        snprintf(message,
                 message_size,
                 "rut-compile failed during %s: status unavailable before cleanup; SIGKILL "
                 "cleanup attempted; post-cleanup status unavailable",
                 stage);
    } else {
        snprintf(
            message, message_size, "rut-compile failed during %s: wait status unavailable", stage);
    }
}

struct StartupSignalScope {
    struct sigaction old_int{};
    struct sigaction old_term{};
    bool int_installed = false;
    bool term_installed = false;
    sigset_t old_mask{};
    bool mask_saved = false;
    struct sigaction old_chld{};
    bool chld_installed = false;
    bool ready_state = false;
    StartupSignalScope() {
        sigset_t blocked{};
        sigemptyset(&blocked);
        sigaddset(&blocked, SIGINT);
        sigaddset(&blocked, SIGTERM);
        if (sigprocmask(SIG_BLOCK, &blocked, &old_mask) == 0) mask_saved = true;
        g_startup_cancelled = 0;
        struct sigaction action{};
        action.sa_handler = startup_cancel_handler;
        sigemptyset(&action.sa_mask);
        if (sigaction(SIGINT, &action, &old_int) == 0) {
            int_installed = true;
        }
        if (int_installed && sigaction(SIGTERM, &action, &old_term) == 0) {
            term_installed = true;
        } else if (int_installed) {
            sigaction(SIGINT, &old_int, nullptr);
            int_installed = false;
        }
        struct sigaction chld_default{};
        chld_default.sa_handler = SIG_DFL;
        sigemptyset(&chld_default.sa_mask);
        if (sigaction(SIGCHLD, &chld_default, &old_chld) == 0) chld_installed = true;
        ready_state = mask_saved && int_installed && term_installed && chld_installed;
        if (mask_saved) sigprocmask(SIG_SETMASK, &old_mask, nullptr);
    }
    bool ready() const { return ready_state; }
    bool finish() {
        if (!int_installed && !term_installed && !chld_installed) return g_startup_cancelled != 0;
        if (mask_saved) {
            sigset_t blocked{};
            sigemptyset(&blocked);
            sigaddset(&blocked, SIGINT);
            sigaddset(&blocked, SIGTERM);
            sigprocmask(SIG_BLOCK, &blocked, nullptr);
        }
        if (term_installed) sigaction(SIGTERM, &old_term, nullptr);
        if (int_installed) {
            sigaction(SIGINT, &old_int, nullptr);
        }
        if (chld_installed) sigaction(SIGCHLD, &old_chld, nullptr);
        const bool cancelled = g_startup_cancelled != 0;
        int_installed = false;
        term_installed = false;
        chld_installed = false;
        ready_state = false;
        if (mask_saved) sigprocmask(SIG_SETMASK, &old_mask, nullptr);
        g_startup_cancelled = 0;
        return cancelled;
    }
    ~StartupSignalScope() { finish(); }
};

#ifdef __linux__
int create_artifact_memfd() {
    // MFD_EXEC is required by kernels that enforce W^X for anonymous files.
    // Older kernels reject the new flag, but their memfds are executable by
    // default, so retain that compatibility path.
    unsigned int flags = MFD_CLOEXEC | MFD_ALLOW_SEALING;
    constexpr unsigned kMfdExec = 0x0010U;
#ifdef MFD_EXEC
    static_assert(MFD_EXEC == kMfdExec);
#endif
    int fd = -1;
    if (range_int{syscall(SYS_memfd_create, "rut-program", flags | kMfdExec)}.to(&fd) && fd >= 0)
        return fd;
    if (errno != EINVAL && errno != ENOSYS && errno != EOPNOTSUPP) return -1;
    if (!range_int{syscall(SYS_memfd_create, "rut-program", flags)}.to(&fd)) return -1;
    return fd;
}
#endif

using ExecutablePathCap = u32;  // RUT_32BIT: ABI _NSGetExecutablePath buffer size.

[[nodiscard]] bool compiler_path(char* path, ExecutablePathCap cap) {
    range_int<1, __int128_t{UINT32_MAX} + 1> capacity;
    if (!capacity.try_set(cap)) return false;
#ifdef __linux__
    const auto room = capacity - range_constant<1>();
    const ssize_t n = readlink("/proc/self/exe", path, room.to_u64());
    range_int<1, __int128_t{UINT32_MAX} + 1> copied;
    if (!copied.try_set(n) || copied >= room.value()) return false;
    path[copied.index()] = '\0';
#elif defined(__APPLE__)
    if (_NSGetExecutablePath(path, &cap) != 0) return false;
#else
    return false;
#endif
    safecpp::c_string_view path_view;
    if (!safecpp::c_string_view::try_from_buffer(path, capacity.to_u64(), &path_view)) return false;
    const char* slash = strrchr(path_view.c_str(), '/');
    if (!slash) return false;
    uintptr_t slash_offset = 0;
    if (sub_overflow(
            reinterpret_cast<uintptr_t>(slash), reinterpret_cast<uintptr_t>(path), &slash_offset))
        return false;
    range_int<0, __int128_t{UINT32_MAX}> slash_pos;
    if (!slash_pos.try_set(slash_offset)) return false;
    const auto checked_prefix = slash_pos + range_constant<1>();
    if ((checked_prefix + range_constant<sizeof("rut-compile")>()).to_u64() > cap) return false;
    memcpy(path + checked_prefix.index(), "rut-compile", sizeof("rut-compile"));
    return true;
}
}  // namespace

void NativeProgram::destroy() {
    cache_registry_unpublish_if_owner(this);
    [[maybe_unused]] const bool hash_unpublished = hash_registry_unpublish_if_owner(this);
    [[maybe_unused]] const bool gauge_unpublished = gauge_registry_unpublish_if_owner(this);
    [[maybe_unused]] const bool set_unpublished = cidr_set_registry_unpublish_if_owner(this);
    regex_handles.destroy();
    close_response_body_files(config);
    if (library) dlclose(library);
    library = nullptr;
    if (artifact_fd >= 0) close(artifact_fd);
    artifact_fd = -1;
    rs256.destroy();
    es256.destroy();
    config.~RouteConfig();
    ::new (&config) RouteConfig();
    has_listener = false;
    listener = {};
    access_log = {};
    has_ebpf_plan = false;
    ebpf_plan = ebpf::Plan{};
}

namespace {
[[nodiscard]] bool load_native_program_impl(const char* source,
                                            const u8* raw_bytes,
                                            i64 raw_len,
                                            NativeProgram& out,
                                            char* error,
                                            i64 error_size,
                                            u8 opt,
                                            bool request_ebpf_plan,
                                            DnsServerIpv4 upstream_dns_server,
                                            u16 upstream_dns_port,
                                            bool routes_only) {
    range_int<1> checked_error_size;
    if (!error || !checked_error_size.try_set(error_size)) return false;
    error[0] = '\0';
    auto fail = [&](const char* message) {
        snprintf(error, checked_error_size.to_u64(), "%s", message);
        out.destroy();
        return false;
    };
    if (out.library || out.config.route_count || out.regex_handles.initialized()) {
        snprintf(
            error, checked_error_size.to_u64(), "native program destination is already populated");
        return false;
    }
    out.config.http_cache_identity = http_cache_config_identity();
    out.config.http_cache_route_count = 0;
    char artifact[4096]{};
#ifndef __linux__
    struct TempCleanup {
        const char* path;
        ~TempCleanup() {
            if (path && path[0] != '\0') unlink(path);
        }
    } temp{artifact};
#endif
    if (raw_bytes != nullptr) {
        constexpr i64 kStreamHeaderSize = range_constant<sizeof(native::StreamHeader)>().value();
        range_int<kStreamHeaderSize + 4, (1ULL << 30u) + kStreamHeaderSize + 1> checked_raw_len;
        if (!checked_raw_len.try_set(raw_len)) return fail("invalid native program artifact size");
        native::StreamHeader stream{};
        memcpy(&stream, raw_bytes, sizeof(stream));
        if (stream.magic != native::kMagic || stream.version != native::kVersion ||
            memcmp(stream.build_id, native::kBuildId, sizeof(stream.build_id)) != 0)
            return fail("rut and rut-compile build mismatch");
        range_int<4, (1ULL << 30u) + 1> artifact_size;
        if (!artifact_size.try_set(stream.artifact_size))
            return fail("invalid compiler artifact size");
        if ((range_constant<kStreamHeaderSize>() + artifact_size).value() !=
            checked_raw_len.value())
            return fail("invalid compiler artifact framing");
        const u8* const elf_bytes = raw_bytes + kStreamHeaderSize;
#ifdef __linux__
        if (elf_bytes[0] != 0x7fu || elf_bytes[1] != 'E' || elf_bytes[2] != 'L' ||
            elf_bytes[3] != 'F')
            return fail("invalid ELF native program artifact");
        out.artifact_fd = create_artifact_memfd();
        if (out.artifact_fd < 0) return fail("cannot allocate anonymous compiler artifact");
        snprintf(artifact, sizeof(artifact), "/proc/self/fd/%d", out.artifact_fd);
#else
        strcpy(artifact, "/tmp/rut-program-XXXXXX");
        out.artifact_fd = mkstemp(artifact);
        if (out.artifact_fd < 0) return fail("cannot allocate compiler artifact");
        fcntl(out.artifact_fd, F_SETFD, FD_CLOEXEC);
#endif
        range_int<0, (1ULL << 30u) + 1> written_total{};
        while (written_total.value() < artifact_size.value()) {
            const auto room = (artifact_size - written_total).max(range_constant<0>());
            const ssize_t n =
                write(out.artifact_fd, elf_bytes + written_total.index(), room.to_u64());
            if (n < 0 && errno == EINTR) continue;
            range_int<1, (1ULL << 30u) + 1> chunk;
            if (!chunk.try_set(n) || chunk.value() > room.value() ||
                !written_total.try_set((written_total + chunk).value()))
                return fail("cannot write native program artifact");
        }
#ifdef __linux__
        if (fcntl(out.artifact_fd,
                  F_ADD_SEALS,
                  F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE | F_SEAL_SEAL) != 0)
            return fail("cannot seal compiler artifact");
#endif
    } else {
        StartupSignalScope startup_signals;
        if (!startup_signals.ready()) return fail("cannot install startup signal handlers");
#if !RUT_ENABLE_EBPF
        if (request_ebpf_plan) return fail("eBPF plans require RUT_ENABLE_EBPF=ON");
#endif
        if (routes_only && request_ebpf_plan) return fail("routes-only conflicts with eBPF plans");
        range_int<0, 4> checked_opt;
        if (!checked_opt.try_set(opt)) return fail("invalid optimization level");
        char compiler[4096];
        if (!compiler_path(compiler, sizeof(compiler)))
            return fail("cannot locate sibling rut-compile");
        int channel[2];
        if (pipe(channel) != 0) return fail("cannot create compiler output pipe");
        // Startup precedes shard threads. CLOEXEC prevents the linker and compiler
        // from accidentally keeping the consumer end open.
        fcntl(channel[0], F_SETFD, FD_CLOEXEC);
        fcntl(channel[1], F_SETFD, FD_CLOEXEC);
        char level[] = {(range_constant<'0'>() + checked_opt).to<char>(), '\0'};
        const pid_t parent_pid = getpid();
        pid_t child = fork();
        if (child == 0) {
            close(channel[0]);
            if (setpgid(0, 0) != 0) {
                const int kErrorNumber = errno;
                child_setup_failure("setpgid", kErrorNumber);
                _exit(127);
            }
            struct sigaction default_action{};
            default_action.sa_handler = SIG_DFL;
            sigemptyset(&default_action.sa_mask);
            sigaction(SIGINT, &default_action, nullptr);
            sigaction(SIGTERM, &default_action, nullptr);
#ifdef __linux__
            // The compiler must never survive a killed or cancelled server
            // startup. Check the parent PID after arming the signal to close the
            // fork/parent-death race.
            if (prctl(PR_SET_PDEATHSIG, SIGKILL) != 0) {
                const int kErrorNumber = errno;
                child_setup_failure("prctl-pdeathsig", kErrorNumber);
                _exit(127);
            }
            if (getppid() != parent_pid) {
                child_setup_failure("parent-changed", 0);
                _exit(127);
            }
#endif
            if (dup2(channel[1], STDOUT_FILENO) < 0) {
                const int kErrorNumber = errno;
                child_setup_failure("dup2-stdout", kErrorNumber);
                _exit(127);
            }
            const int kDescriptorFlags = fcntl(STDOUT_FILENO, F_GETFD);
            if (kDescriptorFlags < 0) {
                const int kErrorNumber = errno;
                child_setup_failure("fcntl-getfd", kErrorNumber);
                _exit(127);
            }
            range_int<0, INT_MAX + 1LL> descriptor_flags;
            if (!descriptor_flags.try_set(kDescriptorFlags)) {
                child_setup_failure("fcntl-getfd", EINVAL);
                _exit(127);
            }
            range_int<0, INT_MAX + 1LL> next_flags;
            if (!next_flags.try_set(descriptor_flags.to_u64() &
                                    ~range_constant<FD_CLOEXEC>().to_u64()) ||
                fcntl(STDOUT_FILENO, F_SETFD, next_flags.to<int>()) != 0) {
                const int kErrorNumber = errno;
                child_setup_failure("fcntl-setfd", kErrorNumber);
                _exit(127);
            }
            if (channel[1] != STDOUT_FILENO) close(channel[1]);
            if (request_ebpf_plan)
                execl(compiler, compiler, source, level, "--ebpf-plan", nullptr);
            else if (routes_only)
                execl(compiler, compiler, source, level, "--routes-only", nullptr);
            else
                execl(compiler, compiler, source, level, nullptr);
            const int kErrorNumber = errno;
            child_setup_failure("exec-rut-compile", kErrorNumber);
            _exit(127);
        }
        close(channel[1]);
        if (child < 0) {
            close(channel[0]);
            return fail("cannot start rut-compile");
        }
        if (setpgid(child, child) != 0) {
            const int kErrorNumber = errno;
            bool child_group_ready = kErrorNumber == ESRCH;
            // The child establishes its group before exec, but this call races that
            // setup and exit. A permission error alone cannot distinguish a group
            // already established by the child from a real isolation failure.
            if (kErrorNumber == EACCES || kErrorNumber == EPERM) {
                const pid_t kGroup = getpgid(child);
                child_group_ready = kGroup == child || (kGroup < 0 && errno == ESRCH);
            }
            if (!child_group_ready) {
                char message[96];
                snprintf(message,
                         sizeof(message),
                         "cannot isolate compiler process (errno=%d)",
                         kErrorNumber);
                kill(child, SIGKILL);
                while (waitpid(child, nullptr, 0) < 0 && errno == EINTR) {
                }
                close(channel[0]);
                return fail(message);
            }
        }
        struct Child {
            using ChildPid = pid_t;  // RUT_32BIT: ABI POSIX waitpid/kill process ID.
            using ChannelFd = int;   // RUT_32BIT: ABI POSIX pipe file descriptor.
            using WaitStatus = int;  // RUT_32BIT: ABI POSIX waitpid status word.
            ChildPid pid;
            ChannelFd fd;
            WaitStatus status = 0;
            bool reaped = false;
            bool status_observed = false;
            [[nodiscard]] bool wait() {
                close(fd);
                fd = -1;
                for (;;) {
                    if (g_startup_cancelled) {
                        cancel();
                        return false;
                    }
                    const pid_t kChildResult = waitpid(pid, &status, WNOHANG);
                    if (kChildResult == pid) {
                        reaped = true;
                        status_observed = true;
                        return WIFEXITED(status) && WEXITSTATUS(status) == 0;
                    }
                    if (kChildResult < 0 && errno != EINTR) return false;
                    poll(nullptr, 0, 10);
                }
            }
            void cancel() {
                if (!reaped) {
                    range_int<1, INT_MAX + 1LL> process;
                    if (!process.try_set(pid)) RUT_TRAP("compiler child PID is not positive");
                    const auto group = range_constant<0>() - process;
                    if (kill(group.to<pid_t>(), SIGKILL) != 0) kill(pid, SIGKILL);
                }
                while (!reaped) {
                    pid_t result = waitpid(pid, &status, WNOHANG);
                    if (result == pid) {
                        reaped = true;
                        status_observed = true;
                        break;
                    }
                    if (result < 0 && errno == ECHILD) {
                        reaped = true;
                        break;
                    }
                    if (result < 0 && errno != EINTR) break;
                    poll(nullptr, 0, 10);
                }
            }
            ~Child() {
                if (fd >= 0) close(fd);
                if (!reaped) cancel();
            }
        } producer{child, channel[0]};
        using TransferBytes = range_int<0, 65537>;
        static_assert(sizeof(native::StreamHeader) <= 65536);
        auto read_all = [&](void* data, TransferBytes size) {
            auto* ptr = reinterpret_cast<u8*>(data);
            while (size != 0) {
                if (g_startup_cancelled) return false;
                struct pollfd wait_fd{producer.fd, POLLIN, 0};
                int ready = poll(&wait_fd, 1, 50);
                if (ready < 0 && errno == EINTR) continue;
                if (ready == 0) continue;
                if (ready < 0) return false;
                const ssize_t n = read(producer.fd, ptr, size.to_u64());
                if (n < 0 && errno == EINTR) {
                    if (g_startup_cancelled) return false;
                    continue;
                }
                range_int<1, 65537> received;
                if (!received.try_set(n) || received > size.value()) return false;
                ptr += received.index();
                size = (size - received).max(range_constant<0>());
            }
            return true;
        };
        native::StreamHeader stream{};
        if (!read_all(&stream, range_constant<sizeof(stream)>())) {
            producer.cancel();
            const bool kCleanupStatusObserved = producer.status_observed;
            const int kCleanupStatus = producer.status;
            if (g_startup_cancelled) return fail("startup cancelled");
            char message[128];
            if (kCleanupStatusObserved && WIFEXITED(kCleanupStatus)) {
                snprintf(
                    message,
                    sizeof(message),
                    "rut-compile failed during header: no status before cleanup; status observed "
                    "during SIGKILL cleanup: exit code %d",
                    WEXITSTATUS(kCleanupStatus));
            } else if (kCleanupStatusObserved && wait_status_signaled(kCleanupStatus)) {
                snprintf(
                    message,
                    sizeof(message),
                    "rut-compile failed during header: no status before cleanup; status observed "
                    "during SIGKILL cleanup: signal %d",
                    WTERMSIG(kCleanupStatus));
            } else {
                format_producer_failure(message, sizeof(message), "header", false, 0, true);
            }
            return fail(message);
        }
        if (stream.magic != native::kMagic || stream.version != native::kVersion ||
            memcmp(stream.build_id, native::kBuildId, sizeof(stream.build_id)) != 0)
            return fail("rut and rut-compile build mismatch");
        range_int<1, (1ULL << 30u) + 1> artifact_size;
        if (!artifact_size.try_set(stream.artifact_size))
            return fail("invalid compiler artifact size");
#ifdef __linux__
        out.artifact_fd = create_artifact_memfd();
        if (out.artifact_fd < 0) return fail("cannot allocate anonymous compiler artifact");
        snprintf(artifact, sizeof(artifact), "/proc/self/fd/%d", out.artifact_fd);
#else
        strcpy(artifact, "/tmp/rut-program-XXXXXX");
        out.artifact_fd = mkstemp(artifact);
        if (out.artifact_fd < 0) return fail("cannot allocate compiler artifact");
        fcntl(out.artifact_fd, F_SETFD, FD_CLOEXEC);
#endif
        // Drain while the producer runs: waiting first deadlocks once the pipe fills.
        u8 buffer[65536];
        range_int<0, (1ULL << 30u) + 1> remaining = artifact_size;
        while (remaining != 0) {
            const auto n = remaining.min(range_constant<sizeof(buffer)>());
            if (!read_all(buffer, n))
                return fail(g_startup_cancelled ? "startup cancelled"
                                                : "truncated compiler artifact");
            TransferBytes pos;
            while (pos < n.value()) {
                const auto room = (n - pos).max(range_constant<0>());
                const ssize_t written = write(out.artifact_fd, buffer + pos.index(), room.to_u64());
                if (written < 0 && errno == EINTR) {
                    if (g_startup_cancelled) return fail("startup cancelled");
                    continue;
                }
                range_int<1, sizeof(buffer) + 1> sent;
                if (!sent.try_set(written) || sent > room.value() ||
                    !pos.try_set((pos + sent).value()))
                    return fail("cannot receive compiler artifact");
            }
            remaining = (remaining - n).max(range_constant<0>());
        }
        u8 extra;
        ssize_t tail = -1;
        for (;;) {
            if (g_startup_cancelled) {
                producer.cancel();
                return fail("startup cancelled");
            }
            struct pollfd wait_fd{producer.fd, POLLIN, 0};
            int ready = poll(&wait_fd, 1, 50);
            if (ready < 0 && errno == EINTR) continue;
            if (ready == 0) continue;
            if (ready < 0) {
                producer.cancel();
                return fail("cannot read compiler artifact");
            }
            tail = read(producer.fd, &extra, 1);
            if (tail < 0 && errno == EINTR) continue;
            break;
        }
        if (tail != 0) return fail("invalid compiler artifact framing");
        if (g_startup_cancelled) {
            producer.cancel();
            return fail("startup cancelled");
        }
        const bool producer_ok = producer.wait();
        const bool startup_cancelled = startup_signals.finish();
        if (startup_cancelled) return fail("startup cancelled");
        if (!producer_ok) {
            char message[128];
            format_producer_failure(
                message, sizeof(message), "tail", producer.status_observed, producer.status, false);
            return fail(message);
        }
#ifdef __linux__
        if (fcntl(out.artifact_fd,
                  F_ADD_SEALS,
                  F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE | F_SEAL_SEAL) != 0)
            return fail("cannot seal compiler artifact");
#endif
    }
    out.library = dlopen(artifact, RTLD_NOW | RTLD_LOCAL);
    if (!out.library) return fail(dlerror());
    auto* bytes = static_cast<const u8*>(dlsym(out.library, "rut_native_config"));
    auto* size = static_cast<const u64*>(dlsym(out.library, "rut_native_config_size"));
    if (!bytes || !size || *size < sizeof(native::Header))
        return fail("missing native configuration");
    const auto& h = *reinterpret_cast<const native::Header*>(bytes);
    auto& c = out.config;
    range_int<0, RouteConfig::kMaxRoutes + 1> route_count;
    if (h.magic != native::kMagic || h.version != native::kVersion || h.config_size != sizeof(c) ||
        h.size != *size || h.metadata_size != native::metadata_size(c) ||
        !route_count.try_set(h.route_count) ||
        (h.dispatch != RouteConfig::DispatchKind::ArtJit &&
         h.dispatch != RouteConfig::DispatchKind::SegmentTrie))
        return fail("native configuration ABI mismatch");
    if (h.ebpf_plan_size != (request_ebpf_plan ? sizeof(ebpf::Plan) : 0))
        return fail("native eBPF plan framing mismatch");
    // Every fixed framing component is bounded by its record count. The blob
    // size remains full-u64; only this finite fixed-prefix cursor is narrowed.
    constexpr auto kMaxFraming =
        range_constant<sizeof(native::Header)>() +
        range_constant<RouteConfig::kMaxRoutes>().scaled_by<sizeof(RouteEntry)>() +
        align_up<8>(range_constant<UINT32_MAX>()) +
        range_constant<UINT32_MAX>()
            .scaled_by<sizeof(native::Relocation) + sizeof(native::Symbol) +
                       sizeof(native::Regex)>() +
        range_constant<UINT32_MAX>();
    range_int<0, kMaxFraming.value() + 1> pos = range_constant<sizeof(h)>();
    auto take = [&](auto n) -> const u8* {
        const auto next = pos + n;
        if (next.to_u64() > h.size) return nullptr;
        decltype(pos) admitted;
        if (!admitted.try_set(next.value())) return nullptr;
        const u8* result = bytes + pos.index();
        pos = admitted;
        return result;
    };
    const auto routes_size = range_constant<sizeof(RouteEntry)>() * route_count;
    const u8* routes = take(routes_size);
    const u8* metadata = take(align_up<8>(range_int{h.metadata_size}));
    const u8* reloc_data =
        take(range_int{h.relocation_count}.scaled_by<sizeof(native::Relocation)>());
    const u8* symbol_data = take(range_int{h.symbol_count}.scaled_by<sizeof(native::Symbol)>());
    const u8* regex_data = take(range_int{h.regex_count}.scaled_by<sizeof(native::Regex)>());
    const u8* ebpf_data = take(range_int{h.ebpf_plan_size});
    if (!routes || !metadata || !reloc_data || !symbol_data || !regex_data || !ebpf_data)
        return fail("truncated native configuration");
    // Validate raw signed lengths before copying bytes into live Str objects.
    // Every serialized slot is checked, including unused fixed-capacity slots;
    // pointer relocation and ownership remain validated by the normal loader.
    const auto visit_route_slots = [&](auto visit) {
        for (::safecpp::range_int<0> i; i < route_count.value(); ++i)
            if (!native::visit_all_route_string_slots(c.routes[i.index()], visit)) return false;
        return true;
    };
    if (!native::validate_raw_string_slots(
            c.routes, routes_size.to_u64(), routes, visit_route_slots) ||
        !native::validate_raw_string_slots(
            reinterpret_cast<u8*>(&c) + native::metadata_offset(c),
            h.metadata_size,
            metadata,
            [&](auto visit) { return native::visit_all_metadata_string_slots(c, visit); }))
        return fail("invalid native string length");
    void* const route_destination = c.routes;
    memcpy(route_destination, routes, routes_size.to_u64());
    for (::safecpp::range_int<0> i; i < route_count.value(); ++i) {
        const auto& route = c.routes[i.index()];
        if (route.ws_terminate && !ws_valid_message_capacity(route.ws_max_message_size))
            return fail("invalid native WebSocket message limit");
    }
    memcpy(reinterpret_cast<u8*>(&c) + native::metadata_offset(c), metadata, h.metadata_size);
    if (c.upstream_count > c.kMaxUpstreams || c.timer_count > c.kMaxTimers ||
        c.cache_instance_count > c.kMaxCacheInstances ||
        range_int{c.hash_instance_count}.value() >
            range_constant<RouteConfig::kMaxHashInstances>().value() ||
        range_int{c.gauge_instance_count}.value() >
            range_constant<RouteConfig::kMaxGaugeInstances>().value() ||
        range_int{c.set_instance_count}.value() >
            range_constant<RouteConfig::kMaxSetInstances>().value() ||
        c.response_body_count > c.kMaxResponseBodies ||
        c.header_pool_used > c.kMaxHeaderPoolEntries ||
        c.response_policy_count > c.kMaxResponsePolicies ||
        c.failure_policy_count > kMaxForwardFailurePolicies ||
        c.policy_bundle_count > c.kMaxForwardPolicyBundles ||
        c.target_transform_count > kMaxForwardTargetTransforms ||
        c.redirect_policy_count > c.kMaxRedirectPolicies ||
        c.strict_local_response_policy_count > c.kMaxStrictLocalResponsePolicies)
        return fail("invalid native configuration counts");
    if (c.upstream_count != 0 && !c.prepare_backend_selection())
        return fail("cannot allocate native backend selection state");
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < c.timer_count; ++i)
        if (c.timers[i.index()].interval_ms == 0 && c.timers[i.index()].one_shot)
            return fail("invalid native one-shot timer interval");
    if (!c.refresh_timer_generation()) return fail("native timer generation exhausted");
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < c.upstream_count; ++i) {
        const auto& target = c.upstreams[i.index()];
        safecpp::c_string_view dns_host_view;
        if (!safecpp::c_string_view::try_from_array(target.dns_host, &dns_host_view))
            return fail("invalid native upstream DNS name");
        range_int<0, sizeof(target.dns_host)> dns_size;
        if (!dns_size.try_set(dns_host_view.size()))
            return fail("invalid native upstream DNS name");
        if (!dns_host_view.empty()) {
            char normalized[254]{};
            static_assert(sizeof(target.dns_host) <= sizeof(normalized));
            memcpy(normalized, target.dns_host, (dns_size + range_constant<1>()).to_u64());
            safecpp::c_string_view normalized_view;
            if (!dns_hostname(normalized) ||
                !safecpp::c_string_view::try_from_array(normalized, &normalized_view) ||
                !normalized_view.equals(dns_host_view) || target.dns_port == 0 ||
                target.addr_count != 0 || !target.failover_mask.empty())
                return fail("invalid native upstream DNS target");
        } else if (target.dns_port != 0 || target.addr_count == 0 ||
                   target.addr_count > UpstreamTarget::kMaxBackends) {
            return fail("invalid native upstream backend count");
        }
        if (target.connect_timeout_seconds >= TimerWheel::kSlots)
            return fail("invalid native upstream connect timeout");
        if (target.connect_attempts == 0 || target.connect_attempts > 8)
            return fail("invalid native upstream connect attempts");
        if (!target.failover_valid()) return fail("invalid native upstream failover");
        if (target.minimum_healthy_weight_percent > 100)
            return fail("invalid native upstream healthy weight percent");
        if (target.response_body_idle_timeout_seconds >= TimerWheel::kSlots)
            return fail("invalid native upstream response body idle timeout");
        if (target.write_timeout_seconds >= TimerWheel::kSlots)
            return fail("invalid native upstream write timeout");
        if (target.response_header_timeout_seconds >= TimerWheel::kSlots)
            return fail("invalid native upstream response header timeout");
        if (!target.passive_health.valid() || (target.passive_health.enabled && target.http2))
            return fail("invalid native upstream passive health policy");
        if (!target.hc_headers.valid() ||
            (target.hc_headers.count &&
             (!target.hc_enabled || target.hc_type == ActiveHealthType::Tcp)))
            return fail("invalid native upstream health headers");
        if (target.hc_https_sni_len >= sizeof(target.hc_https_sni) ||
            (target.hc_https_sni_len &&
             (!target.hc_enabled || !target.tls.enabled || target.http2 ||
              target.hc_type != ActiveHealthType::Http ||
              target.hc_https_sni[target.hc_https_sni_len] != 0 ||
              !valid_probe_tls_name({target.hc_https_sni, target.hc_https_sni_len}))))
            return fail("invalid native upstream health TLS identity");
        if (target.hc_host_len >= sizeof(target.hc_host) ||
            (target.hc_host_len &&
             (!target.hc_enabled ||
              !active_health_host_valid({target.hc_host, target.hc_host_len}) ||
              target.hc_type == ActiveHealthType::Tcp)))
            return fail("invalid native upstream health host");
        if (!target.hc_healthy_statuses.valid() || !target.hc_unhealthy_statuses.valid() ||
            (!target.hc_enabled &&
             (!target.hc_healthy_statuses.empty() || !target.hc_unhealthy_statuses.empty())))
            return fail("invalid native upstream health statuses");
        if (target.hc_require_initial_success > 1 ||
            (target.hc_require_initial_success && !target.hc_enabled))
            return fail("invalid native upstream initial readiness");
        if (target.hc_concurrency > 8 || (!target.hc_enabled && target.hc_concurrency != 0))
            return fail("invalid native upstream health concurrency");
        if (!target.hc_enabled && target.hc_unhealthy_interval_ms != 0)
            return fail("invalid native upstream unhealthy interval");
        if (target.hc_enabled && !target.hc_thresholds.valid())
            return fail("invalid native upstream health thresholds");
        if (target.hc_enabled && (target.hc_path_len >= sizeof(target.hc_path) ||
                                  !valid_active_health_check(target.hc_type,
                                                             target.hc_path,
                                                             target.hc_path_len,
                                                             target.hc_interval_ms,
                                                             target.hc_expected_status,
                                                             target.hc_thresholds,
                                                             target.hc_timeout_ms,
                                                             target.hc_healthy_statuses,
                                                             target.hc_unhealthy_interval_ms,
                                                             target.passive_health.enabled,
                                                             target.hc_require_initial_success,
                                                             target.hc_unhealthy_statuses) ||
                                  (target.http2 && target.hc_type != ActiveHealthType::Tcp)))
            return fail("invalid native upstream health check");
    }
    // The artifact has no live compiler addresses. Restore only declared byte
    // views and native symbols, then reconstruct indices against the new owner.
    const auto* relocs = reinterpret_cast<const native::Relocation*>(reloc_data);
    const auto* symbols = reinterpret_cast<const native::Symbol*>(symbol_data);
    auto field_valid = [&](u32 field) {
        return field <= sizeof(c) - sizeof(void*) &&
               ((range_int{field} + range_constant<sizeof(void*)>()).to_u64() <=
                    routes_size.to_u64() ||
                (field >= native::metadata_offset(c) &&
                 (range_int{field} + range_constant<sizeof(void*)>()).to_u64() <=
                     (range_int{native::metadata_offset(c)} + range_int{h.metadata_size})
                         .to_u64()));
    };
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < h.relocation_count; ++i) {
        const auto& r = relocs[i.index()];
        if (!field_valid(r.field) ||
            (r.blob_offset ? r.blob_offset >= h.size : r.config_offset >= sizeof(c)))
            return fail("invalid native relocation");
        const void* ptr =
            r.blob_offset ? bytes + r.blob_offset : reinterpret_cast<u8*>(&c) + r.config_offset;
        memcpy(
            reinterpret_cast<u8*>(&c) + r.field, reinterpret_cast<const void*>(&ptr), sizeof(ptr));
    }
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < h.symbol_count; ++i) {
        const auto& s = symbols[i.index()];
        if (!field_valid(s.field) || !memchr(s.name, '\0', sizeof(s.name)))
            return fail("invalid native symbol");
        void* fn = dlsym(out.library, s.name);
        if (!fn) return fail("missing native handler symbol");
        memcpy(reinterpret_cast<u8*>(&c) + s.field, reinterpret_cast<const void*>(&fn), sizeof(fn));
    }
    for (::safecpp::range_int<0> i; i < route_count.value(); ++i) {
        const auto& route = c.routes[i.index()];
        if (!forward_post_to_put_route_valid(route))
            return fail("invalid native method rewrite route");
        if (!route.ws_terminate) {
            if (route.ws_open_handler || route.ws_close_handler)
                return fail("invalid native WebSocket lifecycle route");
            continue;
        }
        if (route.ws_subprotocol.len.value() > range_constant<SlicePool::kSliceSize>().value() ||
            (route.ws_subprotocol.len.value() != 0 && !ws_valid_subprotocol(route.ws_subprotocol)))
            return fail("invalid native WebSocket subprotocol");
        if (route.ws_frame_handler == nullptr ||
            (route.action != RouteAction::Proxy && route.action != RouteAction::JitHandler) ||
            route.upstream_id >= c.upstream_count ||
            (route.action == RouteAction::JitHandler && route.fn == nullptr))
            return fail("invalid native WebSocket route");
    }
    if (h.regex_count && !out.regex_handles.init(h.regex_count))
        return fail("cannot allocate regex handles");
    const auto* regexes = reinterpret_cast<const native::Regex*>(regex_data);
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < h.regex_count; ++i) {
        const auto& r = regexes[i.index()];
        const auto database_offset = r.database_offset;
        const auto blob_size = h.size;
        decltype(h.size) remaining = 0;
        if (!memchr(r.symbol, '\0', sizeof(r.symbol)) || database_offset >= blob_size ||
            !try_difference(blob_size, database_offset, &remaining) || r.database_size > remaining)
            return fail("invalid native regex record");
        auto** slot = static_cast<void**>(dlsym(out.library, r.symbol));
        if (!slot) return fail("missing native regex slot");
        void* handle = rut_helper_regex_deserialize(
            reinterpret_cast<const char*>(bytes + r.database_offset), r.database_size);
        if (!handle) return fail("cannot initialize native regex");
        out.regex_handles.data()[i.index()] =
            RegexOwner::adopt(reinterpret_cast<RegexHandle*>(handle));
        // The native module borrows the handle until every shard has joined.
        *slot = out.regex_handles.data()[i.index()].get();
    }
    if (h.dispatch == RouteConfig::DispatchKind::SegmentTrie) c.use_segment_trie();
    range_int<0, RouteConfig::kMaxRoutes + 1> cache_routes;
    for (range_int<0, RouteConfig::kMaxRoutes + 1> i; i < route_count.value(); i++) {
        const auto& r = c.routes[i.index()];
        if (r.http_cache_ttl) {
            ++cache_routes;
            c.http_cache_route_count = cache_routes.to<decltype(c.http_cache_route_count)>();
        }
        if (range_int{r.http_cache_ttl}.value() > HttpCache::kMaxTtl ||
            (r.http_cache_ttl && r.method != kRouteMethodGet))
            return fail("invalid native HTTP cache policy");
        if (!r.compress.valid()) return fail("invalid native HTTP compress policy");
        if (r.path_len >= RouteEntry::kMaxPathLen || r.path[r.path_len] != '\0' ||
            !RouteConfig::is_routable_path(r.path) || !c.populate_dispatch_state(r))
            return fail("cannot rebuild native route index");
        c.route_count = (i + range_constant<1>()).to<decltype(c.route_count)>();
    }
    if (!c.jwe_metadata_valid()) return fail("invalid native JWE metadata");
    if (!c.strict_local_response_table_is_valid()) return fail("invalid native response metadata");
    if (h.ebpf_plan_size) {
        memcpy(&out.ebpf_plan, ebpf_data, sizeof(out.ebpf_plan));
        if (!validate_ebpf_plan(out.ebpf_plan, c)) return fail("invalid native eBPF plan");
        if (h.has_listener && h.listener.transport == ListenerTransport::Tls &&
            out.ebpf_plan.candidate_count)
            return fail("TLS cannot use sockmap body plans");
        out.has_ebpf_plan = true;
    }
    if (c.rs256_configuration_count > Rs256Policies::kMaxPolicies ||
        c.rs256_configuration_bytes_used > sizeof(c.rs256_configuration_bytes))
        return fail("invalid native RS256 configuration counts");
    // Only owned configuration byte views may reach the public-key parser.
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < c.rs256_configuration_count; ++i) {
        const auto text = c.rs256_configurations[i.index()];
        if (!byte_span_within(c.rs256_configuration_bytes,
                              c.rs256_configuration_bytes_used,
                              text.ptr,
                              text.len.value()))
            return fail("invalid native RS256 configuration view");
    }
    if (!out.rs256.load(c.rs256_configurations, c.rs256_configuration_count))
        return fail("cannot initialize native RS256 policies");
    c.rs256 = &out.rs256;
    if (c.es256_configuration_count > Es256Policies::kMaxPolicies ||
        c.es256_configuration_bytes_used > sizeof(c.es256_configuration_bytes))
        return fail("invalid native ES256 configuration counts");
    // Only owned configuration byte views may reach the public-key parser.
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < c.es256_configuration_count; ++i) {
        const auto text = c.es256_configurations[i.index()];
        if (!byte_span_within(c.es256_configuration_bytes,
                              c.es256_configuration_bytes_used,
                              text.ptr,
                              text.len.value()))
            return fail("invalid native ES256 configuration view");
    }
    if (!out.es256.load(c.es256_configurations, c.es256_configuration_count))
        return fail("cannot initialize native ES256 policies");
    c.es256 = &out.es256;
    if (routes_only) {
        if (h.has_listener || h.access_log.present || h.ebpf_plan_size || h.regex_count ||
            !c.route_count || c.upstream_count || c.timer_count || c.cache_instance_count ||
            c.hash_instance_count || c.gauge_instance_count || c.set_instance_count ||
            c.http_cache_route_count || c.rs256_configuration_count ||
            c.es256_configuration_count || c.firewall_allow_count || c.firewall_deny_count ||
            c.firewall_allow_cidr_count || c.firewall_deny_cidr_count ||
            c.firewall_allow_range_count || c.firewall_deny_range_count ||
            c.firewall_allow_port_count || c.firewall_deny_port_count ||
            !c.firewall_default_allow || c.header_pool_used || c.has_pre_route_metadata() ||
            c.has_unmatched_metadata() || c.response_header_set_count || c.response_policy_count ||
            c.failure_policy_count || c.policy_bundle_count || c.target_transform_count ||
            c.redirect_policy_count || c.strict_local_response_policy_count ||
            c.exact_strict_local_response_binding_count)
            return fail("invalid routes-only native metadata");
        checked_index_range<RouteConfig::kMaxRoutes> routes;
        checked_index_range<RouteConfig::kMaxResponseBodies> bodies;
        if (!decltype(routes)::try_make(c.route_count, &routes) ||
            !decltype(bodies)::try_make(c.response_body_count, &bodies))
            return fail("invalid routes-only native counts");
        for (const auto i : routes) {
            const auto& route = i.at(c.routes);
            if (route.action != RouteAction::JitHandler || !route.fn || route.needs_jwe ||
                route.forward_post_to_put || route.needs_password_gateway || route.needs_req_body ||
                route.h2_buffer_forward_body || route.rate_limit.count || route.throttle_down_bps ||
                route.request_body_limit || route.http_cache_ttl || route.compress.enabled() ||
                route.ws_terminate || route.ws_frame_handler || route.ws_open_handler ||
                route.ws_close_handler ||
                route.forward_preflight_mode != ForwardPreflightMode::None)
                return fail("invalid routes-only native route");
        }
        for (const auto i : bodies) {
            const auto& body = i.at(c.response_bodies);
            if (!body.data || !body.len || body.len > 4096 || body.file_ref)
                return fail("invalid routes-only native body");
        }
    }
    // Resolve only in the gateway parent, before any listener or shard exists.
    // The compiler producer and offline eBPF export must never query DNS.
    bool needs_dns = false;
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < c.upstream_count; ++i)
        needs_dns |= c.upstreams[i.index()].dns_host[0] != 0;
    if (needs_dns && request_ebpf_plan)
        return fail("upstream DNS is unavailable in offline eBPF plans");
    if (needs_dns) {
        DnsResolver resolver;
        resolver.init();
        const u64 deadline =
            (bounded_quotient<1000>(monotonic_us()) + range_int<3000, 3001>{}).to_u64();
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < c.upstream_count; ++i) {
            auto& target = c.upstreams[i.index()];
            if (!target.dns_host[0]) continue;
            DnsQuery query;
            u64 expires = 0;
            int status = 0;
            while (!g_startup_cancelled && status == 0) {
                const u64 now = divide_const<1000>(monotonic_us());
                if (now >= deadline) break;
                status = resolver.resolve(query,
                                          target.dns_host,
                                          upstream_dns_server,
                                          upstream_dns_port,
                                          1,
                                          now,
                                          &expires);
                if (status != 0) break;
                if (query.fd >= 0) {
                    const short events = (query.phase == 3 || query.phase == 6) ? POLLIN : POLLOUT;
                    pollfd ready{query.fd, events, 0};
                    if (poll(&ready, 1, 10) < 0 && errno != EINTR) break;
                }
            }
            query.close();
            if (status != 1 || query.result.overflow || query.result.count == 0 ||
                query.result.count > kMaxDnsAddresses) {
                safecpp::c_string_view dns_host_view;
                if (!safecpp::c_string_view::try_from_array(target.dns_host, &dns_host_view))
                    dns_host_view = safecpp::c_string_view::from_literal("<invalid>");
                snprintf(error,
                         checked_error_size.to_u64(),
                         "cannot resolve upstream DNS name: %s",
                         dns_host_view.c_str());
                out.destroy();
                return false;
            }
            out.dns_expires[i.index()] = expires;
            for (::safecpp::range_int<0, UINT32_MAX + 1LL> j; j < query.result.count; ++j)
                if (!target.add_addr(ntohl(query.result.addresses[j.index()]), target.dns_port))
                    return fail("cannot materialize upstream DNS targets");
            if (!target.failover_valid()) return fail("invalid resolved upstream targets");
        }
    }
    attach_response_body_files(c);
    out.has_listener = h.has_listener;
    out.listener = h.listener;
    out.access_log = h.access_log;
    return true;
}
}  // namespace

[[nodiscard]] bool load_native_program(const char* source,
                                       NativeProgram& out,
                                       char* error,
                                       i64 error_size,
                                       u8 opt,
                                       bool request_ebpf_plan,
                                       DnsServerIpv4 upstream_dns_server,
                                       u16 upstream_dns_port,
                                       bool routes_only) {
    return load_native_program_impl(source,
                                    nullptr,
                                    0,
                                    out,
                                    error,
                                    error_size,
                                    opt,
                                    request_ebpf_plan,
                                    upstream_dns_server,
                                    upstream_dns_port,
                                    routes_only);
}

[[nodiscard]] bool load_native_program_from_bytes(const u8* artifact_bytes,
                                                  i64 artifact_len,
                                                  NativeProgram& out,
                                                  char* error,
                                                  i64 error_size,
                                                  DnsServerIpv4 upstream_dns_server,
                                                  u16 upstream_dns_port,
                                                  bool routes_only) {
    if (artifact_bytes == nullptr) {
        range_int<1> checked_error_size;
        if (error != nullptr && checked_error_size.try_set(error_size)) {
            snprintf(error, checked_error_size.to_u64(), "null native program artifact");
        }
        return false;
    }
    return load_native_program_impl(nullptr,
                                    artifact_bytes,
                                    artifact_len,
                                    out,
                                    error,
                                    error_size,
                                    0,
                                    false,
                                    upstream_dns_server,
                                    upstream_dns_port,
                                    routes_only);
}

namespace {
void publish_native_program_registries(const NativeProgram& p,
                                       const NativeProgramRegistrySnapshot* snapshot) {
    i64 caps[RouteConfig::kMaxCacheInstances]{};
    u64 ids[RouteConfig::kMaxCacheInstances]{};
    for (::safecpp::range_int<0> i; i < range_int{p.config.cache_instance_count}.value(); ++i) {
        const auto& e = p.config.cache_instances[i.index()];
        caps[i.index()] = e.capacity;
        ids[i.index()] = cache_instance_identity(e.name, e.name_len);
    }
    cache_registry_publish(caps,
                           ids,
                           p.config.cache_instance_count,
                           &p,
                           snapshot != nullptr ? snapshot->cache_births : nullptr);
    using HashCount = range_int<0, RouteConfig::kMaxHashInstances + 1>;
    using HashSlot = range_int<0, RouteConfig::kMaxHashInstances>;
    i64 hcaps[RouteConfig::kMaxHashInstances]{};
    u64 hids[RouteConfig::kMaxHashInstances]{};
    HashKeyKind hkinds[RouteConfig::kMaxHashInstances]{};
    i64 hmax_kbs[RouteConfig::kMaxHashInstances]{};
    if (p.config.hash_instance_count < 0) return;
    HashCount hash_count;
    if (!hash_count.try_set(p.config.hash_instance_count))
        hash_count = range_constant<RouteConfig::kMaxHashInstances>();
    for (HashCount i; i < hash_count.value(); ++i) {
        HashSlot slot;
        if (!slot.try_set(i.value())) break;
        const auto& e = slot.at(p.config.hash_instances);
        slot.at(hcaps) = e.capacity;
        const HashKeyKind kind = hash_key_kind_from_u8(e.key_kind);
        slot.at(hkinds) = kind;
        slot.at(hids) = hash_instance_identity(e.name, e.name_len, kind);
        slot.at(hmax_kbs) = e.max_key_bytes;
    }
    hash_registry_publish(hcaps,
                          hids,
                          hkinds,
                          hmax_kbs,
                          hash_count.value(),
                          &p,
                          snapshot != nullptr ? snapshot->hash_births : nullptr);
    range_int<0, RouteConfig::kMaxGaugeInstances + 1> gauge_count;
    if (!gauge_count.try_set(p.config.gauge_instance_count)) return;
    i64 gcaps[RouteConfig::kMaxGaugeInstances]{};
    u64 gids[RouteConfig::kMaxGaugeInstances]{};
    for (range_int<0, RouteConfig::kMaxGaugeInstances + 1> i; i.value() < gauge_count.value();
         ++i) {
        range_int<0, RouteConfig::kMaxGaugeInstances> slot;
        if (!slot.try_set(i.value())) break;
        const auto& e = slot.at(p.config.gauge_instances);
        slot.at(gcaps) = e.capacity;
        slot.at(gids) = gauge_instance_identity(e.name, e.name_len);
    }
    gauge_registry_publish(gcaps,
                           gids,
                           gauge_count.value(),
                           &p,
                           snapshot != nullptr ? snapshot->gauge_births : nullptr);
    i64 scaps[RouteConfig::kMaxSetInstances]{};
    u64 sids[RouteConfig::kMaxSetInstances]{};
    CidrSetKind skinds[RouteConfig::kMaxSetInstances]{};
    range_int<0, RouteConfig::kMaxSetInstances + 1> set_count;
    if (!set_count.try_set(p.config.set_instance_count)) return;
    for (range_int<0, RouteConfig::kMaxSetInstances + 1> i; i < set_count.value(); ++i) {
        range_int<0, RouteConfig::kMaxSetInstances> slot;
        if (!slot.try_set(i.value())) break;
        const auto& e = slot.at(p.config.set_instances);
        slot.at(scaps) = e.capacity;
        slot.at(sids) = cidr_set_instance_identity(e.name, e.name_len);
        slot.at(skinds) = cidr_set_kind_from_u8(e.kind);
    }
    cidr_set_registry_publish(scaps,
                              sids,
                              skinds,
                              set_count.value(),
                              &p,
                              snapshot != nullptr ? snapshot->set_births : nullptr);
}
}  // namespace

void activate_native_program(const NativeProgram& p) {
    publish_native_program_registries(p, nullptr);
}

[[nodiscard]] bool native_program_registries_compatible(const NativeProgram& active,
                                                        const NativeProgram& candidate) {
    const RouteConfig& a = active.config;
    const RouteConfig& b = candidate.config;

    if (range_int{a.cache_instance_count}.value() != range_int{b.cache_instance_count}.value())
        return false;
    checked_index_range<RouteConfig::kMaxCacheInstances> cache_slots{};
    if (!decltype(cache_slots)::try_make(range_int{a.cache_instance_count}.value(), &cache_slots))
        return false;
    for (const auto idx : cache_slots) {
        const auto& ea = idx.at(a.cache_instances);
        const auto& eb = idx.at(b.cache_instances);
        range_int<0, sizeof(ea.name) + 1> name_len{};
        if (range_int{ea.name_len}.value() != range_int{eb.name_len}.value() ||
            !name_len.try_set(range_int{ea.name_len}.value()) ||
            range_int{ea.capacity}.value() != range_int{eb.capacity}.value() ||
            (name_len.value() > 0 && memcmp(ea.name, eb.name, name_len.to_u64()) != 0))
            return false;
    }

    if (range_int{a.hash_instance_count}.value() != range_int{b.hash_instance_count}.value())
        return false;
    checked_index_range<RouteConfig::kMaxHashInstances> hash_slots{};
    if (!decltype(hash_slots)::try_make(range_int{a.hash_instance_count}.value(), &hash_slots))
        return false;
    for (const auto idx : hash_slots) {
        const auto& ea = idx.at(a.hash_instances);
        const auto& eb = idx.at(b.hash_instances);
        range_int<0, sizeof(ea.name) + 1> name_len{};
        if (range_int{ea.name_len}.value() != range_int{eb.name_len}.value() ||
            !name_len.try_set(range_int{ea.name_len}.value()) ||
            range_int{ea.capacity}.value() != range_int{eb.capacity}.value() ||
            range_int{ea.max_key_bytes}.value() != range_int{eb.max_key_bytes}.value() ||
            ea.key_kind != eb.key_kind ||
            (name_len.value() > 0 && memcmp(ea.name, eb.name, name_len.to_u64()) != 0))
            return false;
    }

    if (range_int{a.gauge_instance_count}.value() != range_int{b.gauge_instance_count}.value())
        return false;
    checked_index_range<RouteConfig::kMaxGaugeInstances> gauge_slots{};
    if (!decltype(gauge_slots)::try_make(range_int{a.gauge_instance_count}.value(), &gauge_slots))
        return false;
    for (const auto idx : gauge_slots) {
        const auto& ea = idx.at(a.gauge_instances);
        const auto& eb = idx.at(b.gauge_instances);
        range_int<0, sizeof(ea.name) + 1> name_len{};
        if (range_int{ea.name_len}.value() != range_int{eb.name_len}.value() ||
            !name_len.try_set(range_int{ea.name_len}.value()) ||
            range_int{ea.capacity}.value() != range_int{eb.capacity}.value() ||
            (name_len.value() > 0 && memcmp(ea.name, eb.name, name_len.to_u64()) != 0))
            return false;
    }

    if (range_int{a.set_instance_count}.value() != range_int{b.set_instance_count}.value())
        return false;
    checked_index_range<RouteConfig::kMaxSetInstances> set_slots{};
    if (!decltype(set_slots)::try_make(range_int{a.set_instance_count}.value(), &set_slots))
        return false;
    for (const auto idx : set_slots) {
        const auto& ea = idx.at(a.set_instances);
        const auto& eb = idx.at(b.set_instances);
        range_int<0, sizeof(ea.name) + 1> name_len{};
        if (range_int{ea.name_len}.value() != range_int{eb.name_len}.value() ||
            !name_len.try_set(range_int{ea.name_len}.value()) ||
            range_int{ea.capacity}.value() != range_int{eb.capacity}.value() ||
            ea.kind != eb.kind ||
            (name_len.value() > 0 && memcmp(ea.name, eb.name, name_len.to_u64()) != 0))
            return false;
    }

    return true;
}

[[nodiscard]] NativeProgramRegistrySnapshot snapshot_native_program_registries() {
    NativeProgramRegistrySnapshot snap{};
    {
        auto& reg = cache_registry();
        cache_registry_lock_writer(reg);
        for (const auto idx : checked_index_range<RouteConfig::kMaxCacheInstances>::constant<
                 RouteConfig::kMaxCacheInstances>()) {
            idx.at(snap.cache_births) =
                range_int{idx.at(reg.birth_generations).load(std::memory_order_relaxed)}.to_u64();
        }
        cache_registry_unlock_writer(reg);
    }
    {
        auto& reg = hash_registry();
        hash_registry_lock_writer(reg);
        for (const auto idx : checked_index_range<RouteConfig::kMaxHashInstances>::constant<
                 RouteConfig::kMaxHashInstances>()) {
            idx.at(snap.hash_births) =
                idx.at(reg.birth_generations).load(std::memory_order_relaxed);
        }
        hash_registry_unlock_writer(reg);
    }
    {
        auto& reg = gauge_registry();
        gauge_registry_lock_writer(reg);
        for (const auto idx : checked_index_range<RouteConfig::kMaxGaugeInstances>::constant<
                 RouteConfig::kMaxGaugeInstances>()) {
            idx.at(snap.gauge_births) =
                idx.at(reg.birth_generations).load(std::memory_order_relaxed);
        }
        gauge_registry_unlock_writer(reg);
    }
    {
        auto& reg = cidr_set_registry();
        cidr_set_registry_lock_writer(reg);
        for (const auto idx : checked_index_range<RouteConfig::kMaxSetInstances>::constant<
                 RouteConfig::kMaxSetInstances>()) {
            idx.at(snap.set_births) = idx.at(reg.birth_generations).load(std::memory_order_relaxed);
        }
        cidr_set_registry_unlock_writer(reg);
    }
    return snap;
}

void restore_native_program_registries(const NativeProgram& p,
                                       const NativeProgramRegistrySnapshot& snapshot) {
    publish_native_program_registries(p, &snapshot);
}
}  // namespace rut
