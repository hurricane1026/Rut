#include "posix.h"
#include "rut/common/checked_index_range.h"
#include "rut/runtime/access_log_startup.h"
#include "test.h"
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

#ifdef RUT_ACCESS_LOG_STARTUP_SOURCE_PROCESS_TEST
#include <cstring>
#include <functional>
#include <thread>
#endif

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

using namespace rut;

namespace {

AccessLogSinkSpec source_spec(const std::string& path) {
    AccessLogSinkSpec spec{};
    spec.present = true;
    spec.format = AccessLogFormatProfile::DownstreamRequestBytesLine;
    spec.publication = AccessLogPublicationProfile::LiveEachRecord;
    spec.path_len = static_cast<u16>(path.size());
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < spec.path_len; ++i)
        spec.path[i.index()] = path[i.index()];
    spec.path[spec.path_len] = '\0';
    return spec;
}

std::string make_temp_dir(const char* pattern) {
    char path[128]{};
    u32 i = 0;
    for (; pattern[i] != '\0'; test::add_test_count(i)) path[i] = pattern[i];
    path[i] = '\0';
    char* created = mkdtemp(path);
    return created == nullptr ? std::string{} : std::string(created);
}

bool write_file(const std::string& path, const std::string& bytes, mode_t mode = 0600) {
    const i32 fd = open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode);
    if (fd < 0) return false;
    u32 written = 0;
    while (written < bytes.size()) {
        const ssize_t n = write(fd,
                                bytes.data() + written,
                                test::checked_test_difference<size_t>(bytes.size(), written));
        if (n <= 0) {
            close(fd);
            return false;
        }
        test::add_test_count(written, n);
    }
    return close(fd) == 0;
}

std::string read_file(const std::string& path) {
    std::ifstream input(path, std::ios::binary);
    return std::string(std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>());
}

i32 open_fd_count() {
#ifdef __APPLE__
    DIR* dir = opendir("/dev/fd");
#else
    DIR* dir = opendir("/proc/self/fd");
#endif
    if (dir == nullptr) return -1;
    i32 count = 0;
    while (dirent* entry = readdir(dir)) {
        if (entry->d_name[0] == '.' &&
            (entry->d_name[1] == '\0' || (entry->d_name[1] == '.' && entry->d_name[2] == '\0')))
            continue;
        test::add_test_count(count);
    }
    closedir(dir);
    return count;
}

}  // namespace

TEST(access_log_startup, resolution_preserves_legacy_absence_semantics) {
    AccessLogStartupInputs inputs{};
    inputs.cli_level = 3;
    auto disabled = resolve_access_log_startup(inputs);
    REQUIRE(disabled);
    CHECK(disabled->mode == AccessLogStartupMode::Disabled);
    CHECK_EQ(disabled->legacy_path, nullptr);

    inputs.cli_compression_present = true;
    inputs.cli_compression = true;
    inputs.cli_level_present = true;
    inputs.environment_compression_present = true;
    auto still_disabled = resolve_access_log_startup(inputs);
    REQUIRE(still_disabled);
    CHECK(still_disabled->mode == AccessLogStartupMode::Disabled);
    CHECK_EQ(still_disabled->legacy_path, nullptr);

    char path[] = "/tmp/legacy-access.log";
    inputs.cli_path_present = true;
    inputs.cli_path = path;
    inputs.cli_compression = true;
    inputs.cli_level = 4;
    auto legacy = resolve_access_log_startup(inputs);
    REQUIRE(legacy);
    CHECK(legacy->mode == AccessLogStartupMode::LegacyCli);
    CHECK_EQ(legacy->legacy_path, path);
    CHECK(legacy->legacy_compression);
    CHECK_FALSE(legacy->legacy_path_only);
    CHECK_EQ(legacy->legacy_level, 4);
    CHECK_FALSE(legacy->source_live.present);
}

TEST(access_log_startup, path_only_requires_legacy_log) {
    AccessLogStartupInputs inputs{};
    inputs.cli_path_only = true;
    auto absent = resolve_access_log_startup(inputs);
    REQUIRE_FALSE(absent);
    CHECK(absent.error() == AccessLogStartupResolutionError::CliPathOnlyRequiresLegacyLog);

    inputs.cli_path_present = true;
    inputs.cli_path = "/tmp/legacy-access.log";
    auto legacy = resolve_access_log_startup(inputs);
    REQUIRE(legacy);
    CHECK(legacy->mode == AccessLogStartupMode::LegacyCli);
    CHECK(legacy->legacy_path_only);

    inputs.cli_path_present = false;
    inputs.cli_path = nullptr;
    inputs.source = source_spec("/tmp/source-access.log");
    auto conflict = resolve_access_log_startup(inputs);
    REQUIRE_FALSE(conflict);
    CHECK(conflict.error() == AccessLogStartupResolutionError::ConflictingCliPathOnly);
}

TEST(access_log_startup, source_resolution_is_owned_and_every_explicit_control_conflicts) {
    AccessLogStartupInputs inputs{};
    inputs.source = source_spec("/tmp/source-access.log");
    inputs.cli_level = 3;
    auto source = resolve_access_log_startup(inputs);
    REQUIRE(source);
    CHECK(source->mode == AccessLogStartupMode::SourceLive);
    CHECK(access_log_sink_spec_valid(source->source_live));
    CHECK_EQ(std::string(source->source_live.path, source->source_live.path_len),
             "/tmp/source-access.log");
    inputs.source.path[5] = 'X';
    CHECK_EQ(std::string(source->source_live.path, source->source_live.path_len),
             "/tmp/source-access.log");

    inputs.source = source_spec("/tmp/source-access.log");
    inputs.cli_path_present = true;
    inputs.cli_path = inputs.source.path;
    auto equal_path = resolve_access_log_startup(inputs);
    REQUIRE_FALSE(equal_path);
    CHECK(equal_path.error() == AccessLogStartupResolutionError::ConflictingCliPath);

    inputs.cli_path_present = false;
    inputs.cli_path = nullptr;
    inputs.cli_compression_present = true;
    inputs.cli_compression = false;
    auto default_compression = resolve_access_log_startup(inputs);
    REQUIRE_FALSE(default_compression);
    CHECK(default_compression.error() ==
          AccessLogStartupResolutionError::ConflictingCliCompression);

    inputs.cli_compression_present = false;
    inputs.cli_level_present = true;
    inputs.cli_level = 3;
    auto default_level = resolve_access_log_startup(inputs);
    REQUIRE_FALSE(default_level);
    CHECK(default_level.error() == AccessLogStartupResolutionError::ConflictingCliLevel);

    inputs.cli_level_present = false;
    inputs.environment_compression_present = true;
    auto environment = resolve_access_log_startup(inputs);
    REQUIRE_FALSE(environment);
    CHECK(environment.error() ==
          AccessLogStartupResolutionError::ConflictingEnvironmentCompression);
}

TEST(access_log_startup, forged_absent_and_present_source_specs_fail_closed) {
    AccessLogStartupInputs inputs{};
    inputs.source.path[255] = 'x';
    auto forged_absent = resolve_access_log_startup(inputs);
    REQUIRE_FALSE(forged_absent);
    CHECK(forged_absent.error() == AccessLogStartupResolutionError::InvalidSourceSpec);

    inputs.source = source_spec("/tmp/source-access.log");
    inputs.source.format = AccessLogFormatProfile::None;
    auto forged_format = resolve_access_log_startup(inputs);
    REQUIRE_FALSE(forged_format);
    CHECK(forged_format.error() == AccessLogStartupResolutionError::InvalidSourceSpec);

    inputs.source = source_spec("/tmp/source-access.log");
    inputs.source.publication = static_cast<AccessLogPublicationProfile>(255u);
    auto forged_publication = resolve_access_log_startup(inputs);
    REQUIRE_FALSE(forged_publication);
    CHECK(forged_publication.error() == AccessLogStartupResolutionError::InvalidSourceSpec);

    inputs.source = source_spec("/tmp/source-access.log");
    inputs.source.path[::rut::test::checked_test_sum<unsigned int>(inputs.source.path_len, 1u)] =
        'x';
    auto forged_tail = resolve_access_log_startup(inputs);
    REQUIRE_FALSE(forged_tail);
    CHECK(forged_tail.error() == AccessLogStartupResolutionError::InvalidSourceSpec);

    inputs = AccessLogStartupInputs{};
    inputs.cli_path_present = true;
    auto missing_cli_pointer = resolve_access_log_startup(inputs);
    REQUIRE_FALSE(missing_cli_pointer);
    CHECK(missing_cli_pointer.error() == AccessLogStartupResolutionError::InvalidCliPath);
}

TEST(access_log_startup, source_opener_creates_appends_and_owns_exact_descriptor_flags) {
    const std::string dir = make_temp_dir("/tmp/rut-access-log-startup-open-XXXXXX");
    REQUIRE_FALSE(dir.empty());
    const std::string path = dir + "/access.log";
    REQUIRE(write_file(path, "seed"));
    const i32 before = open_fd_count();
    REQUIRE_GE(before, 0);

    auto opened = open_source_access_log(source_spec(path));
    REQUIRE(opened);
    REQUIRE(opened->get() >= 0);
    const i32 descriptor_flags = fcntl(opened->get(), F_GETFD);
    const i32 status_flags = fcntl(opened->get(), F_GETFL);
    REQUIRE_GE(descriptor_flags, 0);
    REQUIRE_GE(status_flags, 0);
    CHECK((descriptor_flags & FD_CLOEXEC) != 0);
    CHECK_EQ(status_flags & O_ACCMODE, O_WRONLY);
    CHECK((status_flags & O_APPEND) != 0);
    CHECK((status_flags & O_NONBLOCK) != 0);
    REQUIRE_EQ(write(opened->get(), "-next", 5), 5);

    SourceAccessLogFd moved(static_cast<SourceAccessLogFd&&>(opened.value()));
    CHECK_EQ(opened->get(), -1);
    REQUIRE(moved.get() >= 0);
    moved.reset();
    CHECK_EQ(moved.get(), -1);
    CHECK_EQ(read_file(path), "seed-next");
    CHECK_EQ(open_fd_count(), before);

    const std::string created_path = dir + "/created.log";
    const mode_t current_umask = umask(0);
    umask(current_umask);
    auto created = open_source_access_log(source_spec(created_path));
    REQUIRE(created);
    struct stat created_status{};
    REQUIRE_EQ(fstat(created->get(), &created_status), 0);
    CHECK_EQ(created_status.st_mode & 0777u, 0644u & ~current_umask);
    created->reset();
    CHECK_EQ(open_fd_count(), before);
    std::filesystem::remove_all(dir);
}

TEST(access_log_startup, source_opener_rejects_non_regular_and_path_failures_without_fd_leaks) {
    const std::string dir = make_temp_dir("/tmp/rut-access-log-startup-reject-XXXXXX");
    REQUIRE_FALSE(dir.empty());
    const i32 baseline = open_fd_count();
    REQUIRE_GE(baseline, 0);
    const auto check_open_failure = [&](const std::string& path) {
        auto result = open_source_access_log(source_spec(path));
        REQUIRE_FALSE(result);
        CHECK(result.error().kind == SourceAccessLogOpenErrorKind::OpenFailed);
        CHECK_GT(result.error().system_error, 0);
        CHECK_EQ(open_fd_count(), baseline);
    };

    const std::string regular = dir + "/regular.log";
    REQUIRE(write_file(regular, "retained"));
    const std::string symlink_path = dir + "/final-link.log";
    REQUIRE_EQ(symlink(regular.c_str(), symlink_path.c_str()), 0);
    check_open_failure(symlink_path);
    CHECK_EQ(read_file(regular), "retained");

    const std::string fifo_path = dir + "/sink.fifo";
    REQUIRE_EQ(mkfifo(fifo_path.c_str(), 0600), 0);
    check_open_failure(fifo_path);
    check_open_failure(dir);
    check_open_failure(dir + "/missing/access.log");

    auto device = open_source_access_log(source_spec("/dev/null"));
    REQUIRE_FALSE(device);
    CHECK(device.error().kind == SourceAccessLogOpenErrorKind::NotRegularFile);
    CHECK_EQ(device.error().system_error, 0);
    CHECK_EQ(open_fd_count(), baseline);

    if (geteuid() != 0) {
        const std::string denied = dir + "/denied.log";
        REQUIRE(write_file(denied, "kept"));
        REQUIRE_EQ(chmod(denied.c_str(), 0000), 0);
        check_open_failure(denied);
        REQUIRE_EQ(chmod(denied.c_str(), 0600), 0);
        CHECK_EQ(read_file(denied), "kept");
    }

    AccessLogSinkSpec invalid = source_spec(regular);
    invalid.path[::rut::test::checked_test_sum<unsigned int>(invalid.path_len, 1u)] = 'x';
    auto invalid_result = open_source_access_log(invalid);
    REQUIRE_FALSE(invalid_result);
    CHECK(invalid_result.error().kind == SourceAccessLogOpenErrorKind::InvalidSpec);
    CHECK_EQ(invalid_result.error().system_error, 0);
    CHECK_EQ(open_fd_count(), baseline);
    std::filesystem::remove_all(dir);
}

#ifdef RUT_ACCESS_LOG_STARTUP_PROCESS_TEST
namespace {

struct ProcessResult {
    i32 status = 0;
    std::string output;
    bool status_valid = false;
    bool forced_kill = false;
    bool shutdown_signal_sent = false;
};

bool exited_one(const ProcessResult& result) {
    const bool ok = result.status_valid && !result.forced_kill && WIFEXITED(result.status) &&
                    WEXITSTATUS(result.status) == 1;
    if (!ok) {
        // Make the next failure self-describing: which way the status disagreed.
        fprintf(stderr,
                "    exited_one: status_valid=%d forced_kill=%d exited=%d code=%d "
                "signaled=%d signal=%d output=[%s]\n",
                result.status_valid ? 1 : 0,
                result.forced_kill ? 1 : 0,
                WIFEXITED(result.status) ? 1 : 0,
                WIFEXITED(result.status) ? WEXITSTATUS(result.status) : -1,
                test::is_signaled_wait_status(result.status) ? 1 : 0,
                test::is_signaled_wait_status(result.status) ? WTERMSIG(result.status) : 0,
                result.output.c_str());
    }
    return ok;
}

#ifdef RUT_ACCESS_LOG_STARTUP_SOURCE_PROCESS_TEST
i64 monotonic_ns();

struct ProxyBackendResult {
    std::string request;
    u32 accepts = 0u;
    u32 sends = 0u;
    bool timed_out = false;
    i64 accepted_at_ns = 0;  // monotonic; 0 = never accepted
};

// Where a loopback client transaction stopped, so a failure names its stage.
struct LoopbackTrace {
    i32 connect_errno = 0;  // 0 = connected (or never tried when !attempted)
    bool attempted = false;
    bool connected = false;
    bool request_written = false;
    bool eof = false;
    i32 read_errno = 0;
    u32 idle_polls = 0u;
};

bool write_all(i32 fd, const char* bytes, size_t length) {
    size_t written = 0u;
    while (written < length) {
        const ssize_t n =
            write(fd, bytes + written, test::checked_test_difference<size_t>(length, written));
        if (n > 0) {
            test::add_test_count(written, test::checked_test_integer<size_t>(n));
            continue;
        }
        if (n < 0 && errno == EINTR) continue;
        return false;
    }
    return true;
}

i32 bind_loopback_listener(u16 first_port, u16 last_port, u16& port) {
    for (auto candidate = ::rut::checked_loop_start<UINT32_MAX + 1LL>(first_port);
         candidate <= last_port;
         ++candidate) {
        const i32 fd = rut::test::cloexec_socket(AF_INET, SOCK_STREAM, 0);
        if (fd < 0) return -1;
        struct sockaddr_in address{};
        address.sin_family = AF_INET;
        address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        address.sin_port = htons(::rut::test::checked_test_integer<u16>(candidate.to<unsigned>()));
        if (bind(fd, reinterpret_cast<const struct sockaddr*>(&address), sizeof(address)) == 0 &&
            listen(fd, 4) == 0) {
            port = ::rut::test::checked_test_integer<u16>(candidate.to<unsigned>());
            return fd;
        }
        close(fd);
    }
    return -1;
}

void record_one_proxy_request(i32 listener, ProxyBackendResult& result, u32 accept_timeout_ms) {
    static constexpr char kResponse[] =
        "HTTP/1.1 204 No Content\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
    struct pollfd ready{listener, POLLIN, 0};
    if (poll(&ready, 1, static_cast<i32>(accept_timeout_ms)) <= 0) {
        result.timed_out = true;
        close(listener);
        return;
    }
    const i32 client = rut::test::cloexec_accept(listener);
    if (client < 0) {
        result.timed_out = true;
        close(listener);
        return;
    }
    test::add_test_count(result.accepts);
    result.accepted_at_ns = monotonic_ns();
    char bytes[512];
    for ([[maybe_unused]] const auto attempt : ::safecpp::checked_index_range<50>::constant<50>()) {
        struct pollfd input{client, POLLIN, 0};
        const i32 polled = poll(&input, 1, 100);
        if (polled < 0 && errno == EINTR) continue;
        if (polled <= 0) continue;
        const ssize_t n = read(client, bytes, sizeof(bytes));
        if (n > 0) {
            result.request.append(bytes, static_cast<size_t>(n));
            if (result.request.find("\r\n\r\n") != std::string::npos) break;
            continue;
        }
        break;
    }
    if (result.request.find("\r\n\r\n") == std::string::npos) result.timed_out = true;
    if (write_all(client, kResponse, sizeof(kResponse) - 1u)) test::add_test_count(result.sends);
    close(client);
    struct pollfd retry{listener, POLLIN, 0};
    if (poll(&retry, 1, 300) > 0) {
        const i32 extra = rut::test::cloexec_accept(listener);
        if (extra >= 0) {
            test::add_test_count(result.accepts);
            close(extra);
        }
    }
    close(listener);
}

bool transact_loopback(u16 port,
                       const char* request,
                       size_t request_length,
                       std::string& response,
                       LoopbackTrace& trace) {
    trace.attempted = true;
    const i32 fd = rut::test::cloexec_socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        trace.connect_errno = errno;
        return false;
    }
    struct sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    address.sin_port = htons(port);
    if (connect(fd, reinterpret_cast<const struct sockaddr*>(&address), sizeof(address)) != 0) {
        trace.connect_errno = errno;
        close(fd);
        return false;
    }
    trace.connected = true;
    if (!write_all(fd, request, request_length)) {
        trace.read_errno = errno;
        close(fd);
        return false;
    }
    trace.request_written = true;
    if (shutdown(fd, SHUT_WR) != 0) {
        trace.read_errno = errno;
        close(fd);
        return false;
    }
    char bytes[512];
    for ([[maybe_unused]] const auto attempt : ::safecpp::checked_index_range<50>::constant<50>()) {
        struct pollfd ready{fd, POLLIN | POLLHUP, 0};
        const i32 polled = poll(&ready, 1, 100);
        if (polled < 0 && errno == EINTR) continue;
        if (polled <= 0) {
            test::add_test_count(trace.idle_polls);
            continue;
        }
        const ssize_t n = read(fd, bytes, sizeof(bytes));
        if (n > 0) {
            response.append(bytes, static_cast<size_t>(n));
            continue;
        }
        if (n == 0) {
            trace.eof = true;
            close(fd);
            return true;
        }
        if (errno == EINTR) continue;
        trace.read_errno = errno;
        break;
    }
    close(fd);
    return false;
}
#endif

i64 monotonic_ns() {
    struct timespec now{};
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) return 0;
    const auto seconds = test::checked_test_product<i64>(now.tv_sec, 1'000'000'000LL);
    return test::checked_test_sum(seconds, now.tv_nsec);
}

// Milliseconds to wait in one poll step: at most 100, 0 once the deadline has passed.
i32 poll_wait_ms(i64 deadline_ns) {
    const i64 remaining_ns = test::checked_test_difference<i64>(deadline_ns, monotonic_ns());
    if (remaining_ns <= 0) return 0;
    if (remaining_ns >= 100'000'000LL) return 100;
    return test::checked_test_sum<int>(
        test::checked_test_integer<int>(divide_const<1'000'000LL>(remaining_ns)), 1);
}

ProcessResult run_rut(const std::vector<std::string>& args,
                      bool enable_env_compression = false,
                      bool terminate_after_listening = false) {
    i32 output_pipe[2];
    if (pipe(output_pipe) != 0) return {};
    const pid_t child = fork();
    if (child == 0) {
        close(output_pipe[0]);
        if (dup2(output_pipe[1], STDOUT_FILENO) < 0 || dup2(output_pipe[1], STDERR_FILENO) < 0)
            _exit(126);
        close(output_pipe[1]);
        if (enable_env_compression)
            setenv("RUE_ACCESS_LOG_COMPRESS", "1", 1);
        else
            unsetenv("RUE_ACCESS_LOG_COMPRESS");
        std::vector<char*> argv;
        argv.reserve(test::checked_test_sum<size_t>(args.size(), 1u));
        for (const std::string& arg : args) argv.push_back(const_cast<char*>(arg.c_str()));
        argv.push_back(nullptr);
        execv(argv[0], argv.data());
        _exit(127);
    }
    if (child < 0) {
        close(output_pipe[0]);
        close(output_pipe[1]);
        return {};
    }
    close(output_pipe[1]);
    ProcessResult result{};
    const i32 old_flags = fcntl(output_pipe[0], F_GETFL);
    const bool output_nonblocking =
        old_flags >= 0 && fcntl(output_pipe[0], F_SETFL, old_flags | O_NONBLOCK) == 0;
    char bytes[1024];
    bool reaped = false;
    bool termination_sent = false;
    bool output_eof = false;
    // The budget is wall-clock time, never a count of wakeups. Output EOF (POLLHUP)
    // arrives when the kernel closes the child's descriptors during exit, which can
    // precede the child becoming reapable; once EOF is seen, poll(2) on the pipe
    // returns immediately, so a wakeup-count budget could be spent in microseconds
    // and SIGKILL a child that was already exiting 1.
    const i64 deadline_ns = test::checked_test_sum<long long>(monotonic_ns(), 5'000'000'000LL);
    while (output_nonblocking && !reaped) {
        const i32 wait_ms = poll_wait_ms(deadline_ns);
        if (wait_ms <= 0) break;
        struct pollfd ready{output_pipe[0], POLLIN | POLLHUP, 0};
        const int polled =
            output_eof ? poll(nullptr, 0, wait_ms < 5 ? wait_ms : 5) : poll(&ready, 1, wait_ms);
        if (polled < 0 && errno != EINTR) break;
        for (;;) {
            const ssize_t n = read(output_pipe[0], bytes, sizeof(bytes));
            if (n > 0) {
                result.output.append(bytes, static_cast<size_t>(n));
                continue;
            }
            if (n == 0) output_eof = true;
            if (n < 0 && errno == EINTR) continue;
            break;
        }
        if (terminate_after_listening && !termination_sent &&
            result.output.find("Listening on") != std::string::npos) {
            if (kill(child, SIGTERM) == 0) {
                result.shutdown_signal_sent = true;
                termination_sent = true;
            }
        }
        const pid_t waited = waitpid(child, &result.status, WNOHANG);
        reaped = waited == child;
        if (reaped) result.status_valid = true;
        if (waited < 0 && errno != EINTR) break;
    }
    if (!reaped) {
        result.forced_kill = true;
        (void)kill(child, SIGKILL);
        pid_t waited;
        do {
            waited = waitpid(child, &result.status, 0);
        } while (waited < 0 && errno == EINTR);
        reaped = waited == child;
        if (reaped) result.status_valid = true;
    }
    for (;;) {
        const ssize_t n = read(output_pipe[0], bytes, sizeof(bytes));
        if (n > 0) {
            result.output.append(bytes, static_cast<size_t>(n));
            continue;
        }
        if (n < 0 && errno == EINTR) continue;
        break;
    }
    close(output_pipe[0]);
    return result;
}

#ifdef RUT_ACCESS_LOG_STARTUP_SOURCE_PROCESS_TEST
struct SourceLiveProxyResult {
    ProcessResult process;
    ProxyBackendResult backend;
    std::string response;
    bool request_completed = false;
    bool backend_started = false;
    bool backend_joined = false;
    bool backend_joined_live = false;
    bool sink_prefixes_valid = true;
    bool sink_observed_live = false;
    // Failure diagnostics: wall-clock milestones relative to fork(), the client's
    // stage, loopback rechecks after a failed transaction, and the sink as it
    // stood when the transaction ended (captured after every transaction).
    LoopbackTrace client;
    u16 port = 0u;
    i64 forked_at_ns = 0;
    i64 listening_seen_ns = 0;
    i64 transact_done_ns = 0;
    bool rechecked = false;
    i32 recheck_connect_errno = 0;  // 0 = some listener completed a fresh handshake
    i32 specific_bind_errno = 0;    // 0 = 127.0.0.1:<port> bind (SO_REUSEADDR) succeeded
    bool sink_captured = false;
    std::string sink_after_transact;
};

i64 ms_since(i64 origin_ns, i64 at_ns) {
    return at_ns == 0
               ? -1
               : divide_const<1'000'000LL>(test::checked_test_difference<i64>(at_ns, origin_ns));
}

// Reachability recheck, run while the child is still alive: one fresh loopback
// connect to `port`. ECONNREFUSED proves nothing listens on 127.0.0.1:<port>
// (e.g. the harness took the wrong port). Success proves only that SOME listener
// completed the handshake -- not that it is rut's: on macOS a specific-address
// listener on 127.0.0.1:<port> takes precedence over rut's wildcard one.
// The connect is non-blocking and bounded by the harness deadline or 500 ms,
// whichever comes first; running out of time reports ETIMEDOUT.
i32 recheck_loopback_reachable(u16 port, i64 deadline_ns) {
    const i32 fd = rut::test::cloexec_socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return errno;
    const i32 flags = fcntl(fd, F_GETFL);
    if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) != 0) {
        const i32 error = errno;
        close(fd);
        return error;
    }
    struct sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    address.sin_port = htons(port);
    i32 result = 0;
    if (connect(fd, reinterpret_cast<const struct sockaddr*>(&address), sizeof(address)) != 0) {
        result = errno;
        if (result == EINPROGRESS || result == EINTR) {
            const i64 cap_ns = test::checked_test_sum<long long>(monotonic_ns(), 500'000'000LL);
            const i64 until_ns = deadline_ns < cap_ns ? deadline_ns : cap_ns;
            result = ETIMEDOUT;
            for (;;) {
                const i64 remaining_ns =
                    test::checked_test_difference<i64>(until_ns, monotonic_ns());
                if (remaining_ns <= 0) break;
                struct pollfd ready{fd, POLLOUT, 0};
                const int polled = poll(
                    &ready,
                    1,
                    test::checked_test_sum<int>(
                        test::checked_test_integer<int>(divide_const<1'000'000LL>(remaining_ns)),
                        1));
                if (polled < 0 && errno == EINTR) continue;
                if (polled < 0) {
                    result = errno;
                    break;
                }
                if (polled == 0) continue;
                i32 error = 0;
                socklen_t length = sizeof(error);
                result = getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &length) == 0 ? error : errno;
                break;
            }
        }
    }
    close(fd);
    return result;
}

// Ownership hint: bind (never listen) a probe to 127.0.0.1:<port> with
// SO_REUSEADDR and no SO_REUSEPORT, then close it at once. Under BSD/macOS
// rules a wildcard socket on the port does not block this bind, but an
// unconnected socket bound to exactly 127.0.0.1:<port> -- such as a shadowing
// listener -- does, so EADDRINUSE there flags a specific-address owner and
// success rules one out. On Linux a listening wildcard socket blocks the bind
// by itself, so EADDRINUSE carries no ownership information there. bind(2) on
// a local address never waits, so this probe cannot block.
i32 probe_specific_loopback_bind(u16 port) {
    const i32 fd = rut::test::cloexec_socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return errno;
    const i32 one = 1;
    if (setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one)) != 0) {
        const i32 error = errno;
        close(fd);
        return error;
    }
    struct sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    address.sin_port = htons(port);
    const i32 result =
        bind(fd, reinterpret_cast<const struct sockaddr*>(&address), sizeof(address)) == 0 ? 0
                                                                                           : errno;
    close(fd);
    return result;
}

#ifdef __APPLE__
constexpr const char* kSpecificBindMeaning =
    "EADDRINUSE=a socket is bound to exactly 127.0.0.1:<port> (possible shadow); "
    "0=no such socket";
#else
constexpr const char* kSpecificBindMeaning =
    "not an ownership signal on Linux (a wildcard listener alone yields EADDRINUSE)";
#endif

void report_source_live_failure(const SourceLiveProxyResult& result) {
    const i64 origin = result.forked_at_ns;
    (void)fprintf(stderr,
                  "    source-live diagnostics: port=%u listening_ms=%lld transact_done_ms=%lld "
                  "backend_accept_ms=%lld\n"
                  "      client: attempted=%d connected=%d connect_errno=%d written=%d eof=%d "
                  "read_errno=%d idle_polls=%u response_bytes=%zu\n"
                  "      backend: started=%d joined=%d accepts=%u sends=%u timed_out=%d "
                  "request_bytes=%zu\n"
                  "      process: shutdown_sent=%d forced_kill=%d status_valid=%d status=0x%x\n"
                  "      recheck (reachability only, not ownership): done=%d connect_errno=%d\n"
                  "      specific-address bind 127.0.0.1:<port>: errno=%d (%s)\n"
                  "      sink when transaction ended=%s%s%s\n"
                  "      rut output=[%s]\n",
                  static_cast<unsigned>(result.port),
                  static_cast<long long>(ms_since(origin, result.listening_seen_ns)),
                  static_cast<long long>(ms_since(origin, result.transact_done_ns)),
                  static_cast<long long>(ms_since(origin, result.backend.accepted_at_ns)),
                  result.client.attempted ? 1 : 0,
                  result.client.connected ? 1 : 0,
                  result.client.connect_errno,
                  result.client.request_written ? 1 : 0,
                  result.client.eof ? 1 : 0,
                  result.client.read_errno,
                  result.client.idle_polls,
                  result.response.size(),
                  result.backend_started ? 1 : 0,
                  result.backend_joined ? 1 : 0,
                  result.backend.accepts,
                  result.backend.sends,
                  result.backend.timed_out ? 1 : 0,
                  result.backend.request.size(),
                  result.process.shutdown_signal_sent ? 1 : 0,
                  result.process.forced_kill ? 1 : 0,
                  result.process.status_valid ? 1 : 0,
                  static_cast<unsigned>(result.process.status),
                  result.rechecked ? 1 : 0,
                  result.recheck_connect_errno,
                  result.specific_bind_errno,
                  result.rechecked ? kSpecificBindMeaning : "not probed",
                  result.sink_captured ? "[" : "",
                  result.sink_captured ? result.sink_after_transact.c_str() : "not captured",
                  result.sink_captured ? "]" : "",
                  result.process.output.c_str());
}

enum class SourceLiveProxyMode : u8 {
    Success,
    FileSizeWriteFatal,
};

// The readiness line is not written atomically: rut's main.cc writes the marker,
// then the port one digit per write(2), then " with N shard(s)". A pipe read can
// therefore end mid-number ("Listening on port 3" of 36875). Accept the port only
// once the digit run is terminated by the " with " that follows it; until then the
// line is incomplete and the caller must keep reading.
u16 listening_port(const std::string& output) {
    static constexpr char kMarker[] = "Listening on port ";
    static constexpr char kTerminator[] = " with ";
    const size_t marker = output.find(kMarker);
    if (marker == std::string::npos) return 0u;
    auto cursor = ::rut::checked_loop_start(test::checked_test_difference<size_t>(
        test::checked_test_sum<size_t>(marker, sizeof(kMarker)), 1u));
    u32 value = 0u;
    u32 digits = 0u;
    while (cursor < output.size() && output[cursor.index()] >= '0' &&
           output[cursor.index()] <= '9') {
        test::add_test_count(digits);
        if (digits > 5u) return 0u;
        value =
            test::checked_test_sum(test::checked_test_product(value, 10u),
                                   test::checked_test_difference<u8>(output[cursor.index()], '0'));
        cursor++;
    }
    if (digits == 0u || value == 0u || value > 65535u) return 0u;
    if (output.compare(cursor.to_u64(), sizeof(kTerminator) - 1u, kTerminator) != 0) return 0u;
    return static_cast<u16>(value);
}

bool is_prefix_of(const std::string& value, const char* expected) {
    const size_t expected_length = std::strlen(expected);
    return value.size() <= expected_length &&
           std::memcmp(value.data(), expected, value.size()) == 0;
}

SourceLiveProxyResult run_source_live_proxy(const std::vector<std::string>& args,
                                            const std::string& sink,
                                            i32 backend_listener,
                                            const char* request,
                                            size_t request_length,
                                            SourceLiveProxyMode mode = SourceLiveProxyMode::Success,
                                            u32 child_pre_exec_delay_ms = 0u,
                                            u32 backend_accept_timeout_ms = 5000u) {
    SourceLiveProxyResult result{};
    i32 output_pipe[2];
    if (pipe(output_pipe) != 0) {
        close(backend_listener);
        return result;
    }
    // The child may consume its controlled pre-exec delay while the parent is
    // descheduled immediately after fork. Anchor elapsed readiness diagnostics
    // before fork so the parent's scheduling gap cannot make that healthy delay
    // appear shorter than it was.
    result.forked_at_ns = monotonic_ns();
    const pid_t child = fork();
    if (child == 0) {
        close(output_pipe[0]);
        if (dup2(output_pipe[1], STDOUT_FILENO) < 0 || dup2(output_pipe[1], STDERR_FILENO) < 0)
            _exit(126);
        close(output_pipe[1]);
        unsetenv("RUE_ACCESS_LOG_COMPRESS");
        if (mode == SourceLiveProxyMode::FileSizeWriteFatal) {
            if (signal(SIGXFSZ, SIG_IGN) == SIG_ERR) _exit(124);
        }
        if (child_pre_exec_delay_ms != 0u)
            (void)poll(nullptr, 0, static_cast<i32>(child_pre_exec_delay_ms));
        std::vector<char*> argv;
        argv.reserve(test::checked_test_sum<size_t>(args.size(), 1u));
        for (const std::string& arg : args) argv.push_back(const_cast<char*>(arg.c_str()));
        argv.push_back(nullptr);
        execv(argv[0], argv.data());
        _exit(127);
    }
    if (child < 0) {
        close(output_pipe[0]);
        close(output_pipe[1]);
        close(backend_listener);
        return result;
    }
    close(output_pipe[1]);
    std::thread backend;
    bool backend_listener_owned = true;
    const i32 old_flags = fcntl(output_pipe[0], F_GETFL);
    const bool output_nonblocking =
        old_flags >= 0 && fcntl(output_pipe[0], F_SETFL, old_flags | O_NONBLOCK) == 0;

    char bytes[1024];
    bool reaped = false;
    bool transaction_attempted = false;
    bool backend_joined = false;
    bool termination_sent = false;
    bool output_eof = false;
    // Wall-clock budget; see run_rut for why a wakeup-count budget is unsound.
    const i64 deadline_ns = test::checked_test_sum<long long>(monotonic_ns(), 8'000'000'000LL);
    while (output_nonblocking && !reaped) {
        const i32 wait_ms = poll_wait_ms(deadline_ns);
        if (wait_ms <= 0) break;
        bool backend_joined_this_iteration = false;
        struct pollfd ready{output_pipe[0], POLLIN | POLLHUP, 0};
        const int polled =
            output_eof ? poll(nullptr, 0, wait_ms < 5 ? wait_ms : 5) : poll(&ready, 1, wait_ms);
        if (polled < 0 && errno != EINTR) break;
        for (;;) {
            const ssize_t n = read(output_pipe[0], bytes, sizeof(bytes));
            if (n > 0) {
                result.process.output.append(bytes, static_cast<size_t>(n));
                continue;
            }
            if (n == 0) output_eof = true;
            if (n < 0 && errno == EINTR) continue;
            break;
        }
        const u16 port = listening_port(result.process.output);
        if (!transaction_attempted && port != 0u) {
            transaction_attempted = true;
            result.port = port;
            result.listening_seen_ns = monotonic_ns();
#ifdef __linux__
            if (mode == SourceLiveProxyMode::FileSizeWriteFatal) {
                // Limit log writes after compilation and artifact reception.
                // The fault targets the live publisher, not compiler output.
                const struct rlimit file_size_limit{3u, 3u};
                if (prlimit(child, RLIMIT_FSIZE, &file_size_limit, nullptr) != 0) {
                    perror("inject live-publisher file size limit");
                    break;
                }
            }
#endif
            // Anchor the backend accept budget at listener readiness. Starting
            // the worker immediately after fork lets JIT startup consume its
            // timeout before rut has opened the frontend or begun forwarding.
            backend = std::thread(record_one_proxy_request,
                                  backend_listener,
                                  std::ref(result.backend),
                                  backend_accept_timeout_ms);
            result.backend_started = true;
            backend_listener_owned = false;
            result.request_completed =
                transact_loopback(port, request, request_length, result.response, result.client);
            result.transact_done_ns = monotonic_ns();
            // A regular file in the test's private mkdtemp dir (the loop below
            // already reads it every iteration), so this read cannot block.
            result.sink_after_transact = read_file(sink);
            result.sink_captured = true;
            if (!result.request_completed) {
                result.rechecked = true;
                result.recheck_connect_errno = recheck_loopback_reachable(port, deadline_ns);
                result.specific_bind_errno = probe_specific_loopback_bind(port);
            }
        }
        if (transaction_attempted && result.backend_started && !backend_joined) {
            backend.join();
            backend_joined = true;
            result.backend_joined = true;
            backend_joined_this_iteration = true;
        }
        pid_t waited;
        do {
            waited = waitpid(child, &result.process.status, WNOHANG);
        } while (waited < 0 && errno == EINTR);
        const bool child_observed_live = waited == 0;
        reaped = waited == child;
        if (reaped) result.process.status_valid = true;
        if (backend_joined_this_iteration) result.backend_joined_live = child_observed_live;
        if (transaction_attempted) {
            const std::string current = read_file(sink);
            if (!is_prefix_of(current, "102\n")) result.sink_prefixes_valid = false;
            if (mode == SourceLiveProxyMode::Success && !termination_sent && current == "102\n" &&
                backend_joined && result.backend.accepts == 1u && result.backend.sends == 1u &&
                child_observed_live) {
                result.sink_observed_live = true;
                if (kill(child, SIGTERM) == 0) {
                    result.process.shutdown_signal_sent = true;
                    termination_sent = true;
                }
            }
        }
        if (waited < 0 && errno != ECHILD) break;
    }
    if (result.backend_started && !backend_joined) {
        backend.join();
        backend_joined = true;
        result.backend_joined = true;
    }
    if (backend_listener_owned) close(backend_listener);
    if (!reaped) {
        result.process.forced_kill = true;
        (void)kill(child, SIGKILL);
        pid_t waited;
        do {
            waited = waitpid(child, &result.process.status, 0);
        } while (waited < 0 && errno == EINTR);
        reaped = waited == child;
        if (reaped) result.process.status_valid = true;
    }
    for (;;) {
        const ssize_t n = read(output_pipe[0], bytes, sizeof(bytes));
        if (n > 0) {
            result.process.output.append(bytes, static_cast<size_t>(n));
            continue;
        }
        if (n < 0 && errno == EINTR) continue;
        break;
    }
    close(output_pipe[0]);
    return result;
}

u32 count_occurrences(const std::string& text, const std::string& needle) {
    if (needle.empty()) return 0u;
    u32 count = 0u;
    rut::range_int<0, rut::kI64ExclusiveEnd> offset;
    for (;;) {
        const size_t found = text.find(needle, offset.index());
        if (found == std::string::npos) return count;
        if (!offset.try_set(found)) test::test_arithmetic_failure();
        test::add_test_count(count);
        const size_t next = test::checked_test_sum<size_t>(offset.index(), needle.size());
        if (!offset.try_set(next)) test::test_arithmetic_failure();
    }
}

std::string source_with_sink(const std::string& sink, const char* listener = "") {
    return "accessLog { path: \"" + sink +
           "\", format: downstreamRequestBytes, publication: live }\n" + listener +
           "route GET \"/\" { return 204 }\n";
}

std::string source_live_proxy(const std::string& sink, u16 backend_port) {
    return "accessLog { path: \"" + sink +
           "\", format: downstreamRequestBytes, publication: live }\n"
           "listen :0\n"
           "upstream backend at \"127.0.0.1:" +
           std::to_string(backend_port) +
           "\"\n"
           "route \"/\" {\n"
           "  return forward(backend, load_balance: .roundRobin, request_policy: { version: "
           ".http11, "
           "host: .upstream, connection: .omit, strip_headers: "
           "[.connection, .keepAlive, .te, .expect, .upgrade] })\n"
           "}\n";
}
#endif

}  // namespace

TEST(access_log_startup, process_helper_waits_for_exit_after_output_eof) {
    // A child's output reaches EOF before the child is reapable: the kernel closes its
    // descriptors on the way out. Widen that window deterministically; the helper must
    // report the real exit status instead of spending its budget and SIGKILLing.
    ProcessResult result =
        run_rut({"/bin/sh", "-c", "echo before-close; exec >&- 2>&-; sleep 0.2; exit 1"});
    REQUIRE(exited_one(result));
    CHECK_FALSE(result.forced_kill);
    CHECK(result.output.find("before-close") != std::string::npos);
}

#ifdef RUT_ACCESS_LOG_STARTUP_SOURCE_PROCESS_TEST
TEST(access_log_startup, listening_port_waits_for_the_complete_readiness_line) {
    // Every prefix a pipe read can deliver of the digit-by-digit readiness write.
    const std::string line = "Backend: kqueue\nListening on port 36875 with 1 shard(s)\n";
    const size_t digits_end = line.find(" with ");
    for (::safecpp::range_int<0> cut; cut < line.size(); ++cut) {
        const u16 port = listening_port(line.substr(0u, cut.to_u64()));
        if (cut < test::checked_test_sum<size_t>(digits_end, 6u)) {
            CHECK_EQ(port, 0u);
        } else {
            CHECK_EQ(port, 36875u);
        }
    }
    CHECK_EQ(listening_port(line), 36875u);
    CHECK_EQ(listening_port("Listening on port 3"), 0u);
    CHECK_EQ(listening_port("Listening on port 0 with 1 shard(s)\n"), 0u);
    CHECK_EQ(listening_port("Listening on port 65536 with 1 shard(s)\n"), 0u);
    CHECK_EQ(listening_port("Listening on port 123456 with 1 shard(s)\n"), 0u);
}

TEST(access_log_startup, public_main_source_live_backend_budget_starts_after_readiness) {
    const std::string dir = make_temp_dir("/tmp/rut-access-log-startup-main-XXXXXX");
    REQUIRE_FALSE(dir.empty());
    const std::string program = dir + "/app.rut";
    const std::string sink = dir + "/source.log";
    u16 backend_port = 0u;
    const i32 backend_listener = bind_loopback_listener(1024u, 9999u, backend_port);
    REQUIRE(backend_listener >= 0);
    REQUIRE_GE(backend_port, 1024u);
    REQUIRE_LE(backend_port, 9999u);
    REQUIRE(write_file(program, source_live_proxy(sink, backend_port)));

    static constexpr char kClientRequest[] =
        "GET /ledger?q=raw HTTP/1.1\r\n"
        "Host: client.example.with.a.long.name\r\n"
        "Connection: close\r\n"
        "X-Test: keep\r\n"
        "\r\n";
    static constexpr char kBackendResponse[] =
        "HTTP/1.1 204 No Content\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
    static_assert(sizeof(kClientRequest) - 1u == 102u);
    const std::string expected_backend =
        "GET /ledger?q=raw HTTP/1.1\r\nHost: 127.0.0.1:" + std::to_string(backend_port) +
        "\r\nX-Test: keep\r\n\r\n";
    REQUIRE_EQ(expected_backend.size(), 66u);
    REQUIRE_NE(sizeof(kClientRequest) - 1u, expected_backend.size());

    SourceLiveProxyResult live = run_source_live_proxy(
        {RUT_SERVER_BINARY, program, "--shards", "1", "--no-pin", "--drain", "0"},
        sink,
        backend_listener,
        kClientRequest,
        sizeof(kClientRequest) - 1u,
        SourceLiveProxyMode::Success,
        500u,  // Controlled pre-exec delay exceeds the backend's accept budget.
        300u);
    if (!live.request_completed || !live.sink_observed_live || live.process.forced_kill)
        report_source_live_failure(live);
    CHECK(live.request_completed);
    CHECK(live.backend_started);
    CHECK(live.backend_joined);
    CHECK(live.backend_joined_live);
    CHECK(live.sink_prefixes_valid);
    CHECK(live.sink_observed_live);
    CHECK_FALSE(live.backend.timed_out);
    CHECK_EQ(live.backend.accepts, 1u);
    CHECK_GE(live.backend.accepted_at_ns, live.listening_seen_ns);
    CHECK_GE(ms_since(live.forked_at_ns, live.listening_seen_ns), 450LL);
    CHECK_EQ(live.backend.sends, 1u);
    CHECK_EQ(live.backend.request, expected_backend);
    CHECK_EQ(live.response, kBackendResponse);
    CHECK(live.process.output.find("Listening on") != std::string::npos);
    CHECK(live.process.output.find("Fatal SourceLive") == std::string::npos);
    CHECK(live.process.output.find("falling back") == std::string::npos);
    CHECK(live.process.shutdown_signal_sent);
    CHECK_FALSE(live.process.forced_kill);
    REQUIRE(live.process.status_valid);
    REQUIRE(WIFEXITED(live.process.status));
    CHECK_EQ(WEXITSTATUS(live.process.status), 0);
    CHECK_EQ(read_file(sink), "102\n");
    struct stat status{};
    REQUIRE_EQ(stat(sink.c_str(), &status), 0);
    CHECK(S_ISREG(status.st_mode));
    CHECK_EQ(status.st_size, 4);

    std::filesystem::remove_all(dir);
}

TEST(access_log_startup, public_main_source_live_write_fatal_exits_without_retry_or_shutdown) {
#ifndef __linux__
    SKIP("post-compilation file-size fault injection requires Linux prlimit");
#endif
    const std::string dir = make_temp_dir("/tmp/rut-access-log-startup-write-fatal-XXXXXX");
    REQUIRE_FALSE(dir.empty());
    const std::string program = dir + "/app.rut";
    const std::string sink = dir + "/source.log";
    u16 backend_port = 0u;
    const i32 backend_listener = bind_loopback_listener(1024u, 9999u, backend_port);
    REQUIRE(backend_listener >= 0);
    REQUIRE_GE(backend_port, 1024u);
    REQUIRE_LE(backend_port, 9999u);
    REQUIRE(write_file(program, source_live_proxy(sink, backend_port)));

    static constexpr char kClientRequest[] =
        "GET /ledger?q=raw HTTP/1.1\r\n"
        "Host: client.example.with.a.long.name\r\n"
        "Connection: close\r\n"
        "X-Test: keep\r\n"
        "\r\n";
    static constexpr char kBackendResponse[] =
        "HTTP/1.1 204 No Content\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
    static_assert(sizeof(kClientRequest) - 1u == 102u);
    const std::string expected_backend =
        "GET /ledger?q=raw HTTP/1.1\r\nHost: 127.0.0.1:" + std::to_string(backend_port) +
        "\r\nX-Test: keep\r\n\r\n";
    REQUIRE_EQ(expected_backend.size(), 66u);
    REQUIRE_NE(sizeof(kClientRequest) - 1u, expected_backend.size());

    SourceLiveProxyResult fatal = run_source_live_proxy(
        {RUT_SERVER_BINARY, program, "--shards", "1", "--no-pin", "--drain", "0"},
        sink,
        backend_listener,
        kClientRequest,
        sizeof(kClientRequest) - 1u,
        SourceLiveProxyMode::FileSizeWriteFatal);
    CHECK(fatal.request_completed);
    CHECK(fatal.backend_started);
    CHECK(fatal.backend_joined);
    CHECK(fatal.sink_prefixes_valid);
    CHECK_FALSE(fatal.backend.timed_out);
    CHECK_EQ(fatal.backend.accepts, 1u);
    CHECK_GE(fatal.backend.accepted_at_ns, fatal.listening_seen_ns);
    CHECK_EQ(fatal.backend.sends, 1u);
    CHECK_EQ(fatal.backend.request, expected_backend);
    CHECK_EQ(fatal.response, kBackendResponse);
    CHECK_EQ(read_file(sink), "102");
    struct stat status{};
    REQUIRE_EQ(stat(sink.c_str(), &status), 0);
    CHECK(S_ISREG(status.st_mode));
    CHECK_EQ(status.st_size, 3);

    const std::string diagnostic =
        "Fatal SourceLive access log failure (kind=Write, ring=0, errno=" + std::to_string(EFBIG) +
        ")";
    CHECK_EQ(count_occurrences(fatal.process.output, diagnostic), 1u);
    CHECK_EQ(count_occurrences(fatal.process.output, "Fatal SourceLive access log failure"), 1u);
    CHECK(fatal.process.output.find("Fatal I/O backend failure") == std::string::npos);
    CHECK_EQ(count_occurrences(fatal.process.output, "Backend:"), 1u);
    CHECK(fatal.process.output.find("Listening on") != std::string::npos);
    CHECK(fatal.process.output.find("falling back") == std::string::npos);
    CHECK(fatal.process.output.find("Shutdown complete.") == std::string::npos);
    CHECK_FALSE(fatal.process.shutdown_signal_sent);
    CHECK_FALSE(fatal.process.forced_kill);
    REQUIRE(fatal.process.status_valid);
    REQUIRE(WIFEXITED(fatal.process.status));
    CHECK_NE(WEXITSTATUS(fatal.process.status), 124);
    CHECK_NE(WEXITSTATUS(fatal.process.status), 125);
    CHECK_EQ(WEXITSTATUS(fatal.process.status), 1);

    std::filesystem::remove_all(dir);
}

TEST(access_log_startup, public_main_source_live_open_failure_stays_before_listening) {
    const std::string dir = make_temp_dir("/tmp/rut-access-log-startup-open-fail-XXXXXX");
    REQUIRE_FALSE(dir.empty());
    const std::string program = dir + "/app.rut";

    const std::string missing_sink = dir + "/missing/source.log";
    REQUIRE(write_file(program, source_with_sink(missing_sink)));
    ProcessResult result =
        run_rut({RUT_SERVER_BINARY, program, "--shards", "1", "--no-pin", "--drain", "0"});
    REQUIRE(exited_one(result));
    CHECK(result.output.find("Failed to open source accessLog:") != std::string::npos);
    CHECK(result.output.find("open failed") != std::string::npos);
    CHECK(result.output.find("Listening on") == std::string::npos);
    std::filesystem::remove_all(dir);
}

TEST(access_log_startup, public_main_conflicts_before_creating_any_source_sink) {
    const std::string dir = make_temp_dir("/tmp/rut-access-log-startup-conflict-XXXXXX");
    REQUIRE_FALSE(dir.empty());
    const std::string program = dir + "/app.rut";
    struct Conflict {
        std::vector<std::string> options;
        const char* diagnostic;
        bool environment = false;
    };
    const Conflict conflicts[] = {
        {{"--access-log", "SAME"}, "Conflicting source accessLog and --access-log", false},
        {{"--access-log-compress"},
         "Conflicting source accessLog and --access-log-compress",
         false},
        {{"--access-log-level", "3"}, "Conflicting source accessLog and --access-log-level", false},
        {{}, "Conflicting source accessLog and RUE_ACCESS_LOG_COMPRESS=1", true},
    };
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < sizeof(conflicts) / sizeof(conflicts[0]);
         ++i) {
        const std::string sink = dir + "/source-" + std::to_string(i.to<unsigned>()) + ".log";
        REQUIRE(write_file(program, source_with_sink(sink)));
        std::vector<std::string> command = {
            RUT_SERVER_BINARY, program, "--shards", "1", "--no-pin", "--drain", "0"};
        for (const std::string& option : conflicts[i.index()].options)
            command.push_back(option == "SAME" ? sink : option);
        ProcessResult result = run_rut(command, conflicts[i.index()].environment);
        REQUIRE(exited_one(result));
        CHECK(result.output.find(conflicts[i.index()].diagnostic) != std::string::npos);
        CHECK(result.output.find("Listening on") == std::string::npos);
        CHECK_FALSE(std::filesystem::exists(sink));
    }
    std::filesystem::remove_all(dir);
}

TEST(access_log_startup, public_main_access_log_level_bounds_decimal_prefix) {
    const std::string dir = make_temp_dir("/tmp/rut-access-log-level-XXXXXX");
    REQUIRE_FALSE(dir.empty());
    const std::string program = dir + "/app.rut";
    const std::string sink = dir + "/source.log";
    REQUIRE(write_file(program, source_with_sink(sink, "listen 127.0.0.1:0\n")));
    const auto run_level = [&](const char* value) {
        std::vector<std::string> command = {RUT_SERVER_BINARY,
                                            program,
                                            "--shards",
                                            "1",
                                            "--no-pin",
                                            "--drain",
                                            "0",
                                            "--access-log-level"};
        if (value != nullptr) command.push_back(value);
        return run_rut(command, false, true);
    };

    for (const char* value : {"0", "2147483647", "2147483647suffix9"}) {
        const ProcessResult result = run_level(value);
        REQUIRE(exited_one(result));
        CHECK_MSG(result.output.find("Conflicting source accessLog and --access-log-level\n") !=
                      std::string::npos,
                  result.output.c_str());
        CHECK(result.output.find("Listening on") == std::string::npos);
        CHECK_FALSE(std::filesystem::exists(sink));
    }

    struct InvalidLevel {
        const char* value;
        const char* diagnostic;
    };
    constexpr char kOverflow[] = "--access-log-level must be at most 2147483647\n";
    const InvalidLevel invalid[] = {
        {"2147483648", kOverflow},
        {"9999999999999999999999999999999999999999999999999999999999999999", kOverflow},
        {"not-numeric", "--access-log-level requires a numeric argument\n"},
        {nullptr, "--access-log-level requires an argument\n"},
    };
    for (const auto& level : invalid) {
        const ProcessResult result = run_level(level.value);
        REQUIRE(exited_one(result));
        CHECK_EQ(result.output, level.diagnostic);
        CHECK_FALSE(std::filesystem::exists(sink));
    }
    std::filesystem::remove_all(dir);
}
#endif

TEST(access_log_startup, public_main_source_absence_keeps_legacy_cli_startup_path) {
    const std::string dir = make_temp_dir("/tmp/rut-access-log-startup-legacy-XXXXXX");
    REQUIRE_FALSE(dir.empty());
    i32 occupied_8080 = rut::test::cloexec_socket(AF_INET, SOCK_STREAM, 0);
    REQUIRE(occupied_8080 >= 0);
    struct sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_ANY);
    address.sin_port = htons(8080u);
    const i32 bind_result =
        bind(occupied_8080, reinterpret_cast<const struct sockaddr*>(&address), sizeof(address));
    if (bind_result == 0) {
        const i32 listen_result = listen(occupied_8080, 1);
        if (listen_result != 0) {
            close(occupied_8080);
            occupied_8080 = -1;
        }
        REQUIRE_EQ(listen_result, 0);
    } else {
        REQUIRE_EQ(errno, EADDRINUSE);
        close(occupied_8080);
        occupied_8080 = -1;
    }
    const std::string sink = dir + "/legacy.log";
    ProcessResult result = run_rut({RUT_SERVER_BINARY,
                                    "0",
                                    "--shards",
                                    "1",
                                    "--no-pin",
                                    "--drain",
                                    "0",
                                    "--access-log",
                                    sink,
                                    "--access-log-level",
                                    "3"},
                                   false,
                                   true);
    if (occupied_8080 >= 0) close(occupied_8080);
    CHECK(result.output.find("Listening on") != std::string::npos);
    CHECK(result.output.find("source accessLog") == std::string::npos);
    CHECK(result.output.find("Failed to open access log") == std::string::npos);
    struct stat status{};
    REQUIRE_EQ(stat(sink.c_str(), &status), 0);
    CHECK(S_ISREG(status.st_mode));
    CHECK(result.shutdown_signal_sent);
    CHECK_FALSE(result.forced_kill);
    REQUIRE(result.status_valid);
    CHECK(WIFEXITED(result.status));
    if (WIFEXITED(result.status)) CHECK_EQ(WEXITSTATUS(result.status), 0);
    std::filesystem::remove_all(dir);
}
#endif

int main(int argc, char** argv) {
    return rut::test::run_all(argc, argv);
}
