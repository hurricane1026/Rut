// Envoy oracle-recording and Envoy-vs-generated-RUT pair differential harness
// (envoy-pr-plan.md, PR 2 and PR 6).
//
// The oracle mode never asserts RUT behavior: no RUT/converter/runtime code
// is invoked there at all. It drives the pinned Envoy image against a small
// recording upstream over loopback, records the exact bytes observed on the
// wire, and writes them as a ready-to-commit C++ header
// (tests/fixtures/envoy_oracle_milestone_s.inc once the lead commits the CI
// artifact). Only two invariants are asserted for real (see
// `assert_get_smoke` / `assert_connect_failure`); everything else is
// recorded evidence for PRs 3-6, not a behavioral claim.
//
// The pair mode (PR 6) DOES exercise RUT: it converts the same milestone-S
// bootstrap with `rut-envoy-convert` and runs the generated `.rut` source
// through the real `rut` binary, on the same listener/upstream ports Envoy
// just used, against the same recording upstream and client case table.
// Upstream and downstream bytes are compared exactly (only a synthesized
// `date:` header value is normalized before the downstream comparison).
//
// Modes:
//   --self-test [rut] [rut-envoy-convert]
//                                    Exercises the pieces that need no
//                                    docker: the recording upstream against
//                                    the raw client on loopback, and the
//                                    transcript writer's escaping. When both
//                                    binary paths are given, also runs the
//                                    asserted cases through the real `rut`
//                                    binary (converted from the milestone-S
//                                    bootstrap) and compares them against the
//                                    committed Envoy oracle fixture
//                                    (date-normalized) -- this is the
//                                    strongest local evidence for the pair
//                                    logic below, since it needs no docker.
//                                    Without the binaries, that pass is
//                                    skipped with a printed note, not a
//                                    failure.
//   --oracle-milestone-s <out-path> Runs the milestone-S bootstrap through
//                                    the pinned Envoy image (docker
//                                    required); writes the transcript to
//                                    <out-path>. Exits 77 (SKIP) when docker
//                                    or the pinned image is unavailable,
//                                    unless RUT_ENVOY_DIFFERENTIAL_REQUIRED=1
//                                    is set, in which case it exits 1.
//   --pair-milestone-s <rut> <rut-envoy-convert> [<out.inc>]
//                                    Runs the milestone-S bootstrap through
//                                    the pinned Envoy image, then converts it
//                                    and runs the result through `rut`, both
//                                    on the same ports against the same
//                                    recording upstream; compares every case
//                                    byte for byte (date-normalized
//                                    downstream only). Same docker
//                                    prerequisites/skip contract as
//                                    --oracle-milestone-s. Exits 1 if any
//                                    `asserted` case mismatches; record-only
//                                    cases are printed but never affect the
//                                    exit code. <out.inc> is optional; when
//                                    given, both sides' bytes are written
//                                    there as a transcript header.
//
// This file is intentionally independent of tests/test_nginx_differential.cc
// (do not copy it): the scope here is much smaller (one bootstrap shape, a
// small fixed case table) and does not need that file's much larger
// process-launch self-check infrastructure.

#include "../testing/test.h"
#include "rut/common/checked_index_range.h"
#include "safecpp/checked_arithmetic.h"
#include <algorithm>
#include <atomic>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <climits>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <fstream>
#include <functional>
#include <iostream>
#include <map>
#include <mutex>
#include <sstream>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include <arpa/inet.h>
#include <dirent.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef RUT_PINNED_ENVOY_IMAGE
#error "RUT_PINNED_ENVOY_IMAGE must be provided by the build system"
#endif

// The committed Envoy-only oracle transcript (PR 2). Used only by the
// `--self-test` RUT pass (PR 6) to compare the real `rut` binary's output
// against recorded Envoy bytes without needing docker.
#include "fixtures/envoy_oracle_milestone_s.inc"

namespace {

int64_t deadline_after_ms(int64_t timeout);

constexpr const char* kEnvoyImage = RUT_PINNED_ENVOY_IMAGE;
constexpr int kClientTimeoutMs = 3000;
// How many times to retry Envoy's own listener port after a bind collision
// (see launch_envoy_with_port_retry()): that port cannot be pre-bound from
// this process (Envoy binds it itself inside the container), so this harness
// can only probe-allocate it and race everyone else for it.
constexpr int kMaxListenPortAttempts = 3;
// Bounded grace window used to catch bytes a peer sends after this harness
// considers a response's own framing already complete: a HEAD body sent in
// a later TCP segment (RFC 9110 §9.3.2 forbids one), or -- round-6 review,
// "Check persistent responses for trailing wire bytes" -- erroneous bytes
// sent right after a Content-Length-framed body on a persistent (non-close)
// response, which a caller relying on that framing to demarcate the
// response would otherwise never see. Short relative to kClientTimeoutMs:
// it only needs to observe bytes the peer was about to send anyway, not to
// wait out a legitimately silent peer.
constexpr int kTrailingBytesGraceMs = 200;

// ── Small process helpers ──────────────────────────────────────────────

// Builds a null-terminated argv suitable for execvp() from `args`. The
// returned pointers alias `args`' own storage, so `args` must outlive the
// result and must not be mutated afterward (reallocation would invalidate
// every c_str() pointer already copied out).
//
// Callers must call this *before* fork(): std::vector/std::string
// construction is ordinary heap allocation, which is not async-signal-safe.
// If another thread held the allocator lock at the instant of fork(), a
// child that then allocated could hang forever (round-3 review, "Build the
// Docker argv before entering the fork child"). Every fork() below builds
// its argv first and only touches async-signal-safe calls (open/dup2/close/
// execvp/_exit) once inside the child.
std::vector<char*> build_argv(const std::vector<std::string>& args) {
    std::vector<char*> argv;
    argv.reserve(rut::test::checked_test_sum<size_t>(args.size(), 1u));
    for (const auto& a : args) argv.push_back(const_cast<char*>(a.c_str()));
    argv.push_back(nullptr);
    return argv;
}

// Runs `argv` to completion (or until `timeout_ms` elapses, in which case the
// child is SIGKILLed), discarding its stdio. Returns the exit code, or -1 if
// the process could not be spawned, was killed, or did not exit normally.
int run_and_wait(const std::vector<std::string>& argv, int timeout_ms) {
    const std::vector<char*> args = build_argv(argv);
    const pid_t child = fork();
    if (child < 0) return -1;
    if (child == 0) {
        const int null_fd = open("/dev/null", O_RDWR);
        if (null_fd >= 0) {
            dup2(null_fd, STDIN_FILENO);
            dup2(null_fd, STDOUT_FILENO);
            dup2(null_fd, STDERR_FILENO);
            if (null_fd > STDERR_FILENO) close(null_fd);
        }
        execvp(args[0], args.data());
        _exit(127);
    }
    const int64_t deadline_ms = deadline_after_ms(timeout_ms);
    int status = 0;
    for (;;) {
        const pid_t waited = waitpid(child, &status, WNOHANG);
        if (waited == child) return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
        if (waited < 0 && errno == EINTR) continue;
        if (waited < 0) return -1;
        const int64_t now_ms =
            static_cast<int64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
                                     std::chrono::steady_clock::now().time_since_epoch())
                                     .count());
        if (now_ms >= deadline_ms) {
            kill(child, SIGKILL);
            while (waitpid(child, &status, 0) < 0 && errno == EINTR) {
            }
            return -1;
        }
        struct timespec ts{0, 5'000'000};
        nanosleep(&ts, nullptr);
    }
}

// Like run_and_wait(), but captures the child's combined stdout+stderr into
// `*output` instead of discarding it, and writes the exit code into
// `*exit_code`. Sweep-3 review, "Preserve cleanup state when docker rm
// fails": distinguishing "container already gone" from a genuine removal
// failure requires reading docker's own error text (e.g. "No such
// container"), which run_and_wait()'s `/dev/null` redirect throws away
// entirely. Drains the pipe via poll() (never a blocking read) so an
// unresponsive child that never closes its output cannot hang this call
// past `timeout_ms`, matching run_and_wait()'s own timeout contract.
// Returns false (leaving `*output`/`*exit_code` unspecified) on a
// fork/pipe failure or if the child had to be SIGKILLed after
// `timeout_ms`; true otherwise, including when the child exited nonzero
// (`*exit_code` reports that).
bool run_and_capture(const std::vector<std::string>& argv,
                     int timeout_ms,
                     std::string* output,
                     int* exit_code) {
    int pipe_fds[2];
    if (pipe(pipe_fds) != 0) return false;
    const std::vector<char*> args = build_argv(argv);
    const pid_t child = fork();
    if (child < 0) {
        close(pipe_fds[0]);
        close(pipe_fds[1]);
        return false;
    }
    if (child == 0) {
        close(pipe_fds[0]);
        dup2(pipe_fds[1], STDOUT_FILENO);
        dup2(pipe_fds[1], STDERR_FILENO);
        if (pipe_fds[1] > STDERR_FILENO) close(pipe_fds[1]);
        const int null_fd = open("/dev/null", O_RDONLY);
        if (null_fd >= 0) {
            dup2(null_fd, STDIN_FILENO);
            if (null_fd > STDERR_FILENO) close(null_fd);
        }
        execvp(args[0], args.data());
        _exit(127);
    }
    close(pipe_fds[1]);
    output->clear();
    const int64_t deadline_ms = deadline_after_ms(timeout_ms);
    char buf[4096];
    bool child_reaped = false;
    int status = 0;
    for (;;) {
        pollfd pfd{pipe_fds[0], POLLIN, 0};
        if (poll(&pfd, 1, 20) > 0 && (pfd.revents & (POLLIN | POLLHUP)) != 0) {
            const ssize_t n = read(pipe_fds[0], buf, sizeof(buf));
            if (n > 0) output->append(buf, static_cast<size_t>(n));
        }
        if (!child_reaped) {
            const pid_t waited = waitpid(child, &status, WNOHANG);
            if (waited == child) {
                child_reaped = true;
            } else if (waited < 0 && errno != EINTR) {
                // Sweep-14 review, "Reject capture when waitpid did not
                // reap the child": no status was ever written here (most
                // commonly ECHILD -- this process has SIGCHLD set to
                // SIG_IGN, or otherwise auto-reaps children -- but any
                // other non-retryable waitpid() failure is just as
                // untrustworthy). `status` stays zero-initialized, which
                // WIFEXITED(0)/WEXITSTATUS(0) below decode indistinguishably
                // from a genuine clean exit 0; treat this as a capture
                // failure instead of fabricating a successful exit code.
                // docker_rm_force() depends on this: a false "exit 0" here
                // would report a failed `docker rm -f` as successful,
                // clear EnvoyInstance::launched, and leave a surviving
                // host-network container/listener never retried for
                // cleanup.
                close(pipe_fds[0]);
                return false;
            }
        }
        if (child_reaped) break;
        const int64_t now_ms =
            static_cast<int64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
                                     std::chrono::steady_clock::now().time_since_epoch())
                                     .count());
        if (now_ms >= deadline_ms) {
            kill(child, SIGKILL);
            while (waitpid(child, &status, 0) < 0 && errno == EINTR) {
            }
            close(pipe_fds[0]);
            return false;
        }
    }
    // The child has exited (its copy of the pipe's write end is closed by
    // the kernel), so a blocking drain here is guaranteed to hit EOF
    // promptly rather than hang.
    for (;;) {
        const ssize_t n = read(pipe_fds[0], buf, sizeof(buf));
        if (n > 0) {
            output->append(buf, static_cast<size_t>(n));
            continue;
        }
        break;
    }
    close(pipe_fds[0]);
    *exit_code = WIFEXITED(status) ? WEXITSTATUS(status) : -1;
    return true;
}

// Sweep-3 review, "Stub Docker in the always-on self-test": every docker
// invocation this harness's cleanup paths make goes through this indirection
// instead of a literal "docker" argv[0], so a self-test can point
// RUT_ENVOY_DOCKER_BIN at an injected stub (e.g. `/bin/true`, or a small
// counting/behavior script) instead of ever invoking the real Docker CLI --
// AGENTS.md's "tests must not depend on the host having Docker installed"
// contract for the always-on `--self-test` suite. Unset or empty: the real
// "docker" (resolved via PATH, exactly as before). Never used for `docker
// run` (EnvoyInstance::launch()): no self-test calls launch() itself, only
// stop(), so only cleanup needs to be interceptable.
std::string docker_binary() {
    const char* override_bin = getenv("RUT_ENVOY_DOCKER_BIN");
    return (override_bin != nullptr && override_bin[0] != '\0') ? override_bin : "docker";
}

bool command_on_path(const char* name) {
    const char* path_env = getenv("PATH");
    if (path_env == nullptr) return false;
    std::string path(path_env);
    size_t start = 0;
    while (start <= path.size()) {
        const size_t colon = path.find(':', start);
        const std::string dir = path.substr(
            start,
            colon == std::string::npos ? colon
                                       : rut::test::checked_test_difference<size_t>(colon, start));
        if (!dir.empty()) {
            const std::string candidate = dir + "/" + name;
            if (access(candidate.c_str(), X_OK) == 0) return true;
        }
        if (colon == std::string::npos) break;
        start = rut::test::checked_test_sum<size_t>(colon, 1u);
    }
    return false;
}

int missing_prerequisite(const std::string& message) {
    std::cerr << "SKIP: " << message << "\n";
    const char* required = getenv("RUT_ENVOY_DIFFERENTIAL_REQUIRED");
    return (required != nullptr && std::string(required) == "1") ? 1 : 77;
}

// Removes whatever transcript a previous run left at `path`, before this
// run's own prerequisite checks or validation get a chance to fail (round-19
// review, "Remove stale transcript artifacts before validation"): both
// write_transcript() and write_pair_transcript() already refuse to overwrite
// their destination with ambiguous evidence, which is correct, but that same
// early return previously left an OLD transcript from a prior, unrelated run
// sitting at that path. Since CI uploads this path with `if: always()`, a
// failed run in a reused workspace could publish a stale success transcript
// as though it belonged to the current failure. A missing file is not an
// error (there was nothing stale to begin with). Any OTHER removal failure
// -- e.g. a reused self-hosted workspace where the existing file is owned by
// a different user and this process lacks permission to unlink it -- is
// fatal (round-20 review, "Abort when a stale transcript cannot be
// removed"): merely warning and continuing left that exact old file sitting
// at `path` for a subsequent prerequisite or validation failure to leave in
// place, recreating the stale-success-artifact problem this cleanup exists
// to prevent. Returns empty on success (including "nothing to remove"),
// else a human-readable reason including the errno text.
std::string remove_stale_transcript(const std::string& path) {
    if (unlink(path.c_str()) != 0 && errno != ENOENT) {
        return "could not remove stale transcript at " + path + ": " + strerror(errno);
    }
    return "";
}

// Checks the three prerequisites named in envoy-pr-plan.md PR 2: docker on
// PATH, `docker info` succeeding within 10s, and the pinned image already
// present locally (`docker image inspect`, never a pull). Returns empty on
// success, else a human-readable reason suitable for `missing_prerequisite`.
std::string check_docker_prerequisites() {
    if (!command_on_path("docker")) return "docker not found on PATH";
    if (run_and_wait({"docker", "info"}, 10'000) != 0)
        return "docker info did not succeed within 10s (is the daemon running?)";
    if (run_and_wait({"docker", "image", "inspect", kEnvoyImage}, 10'000) != 0)
        return std::string("pinned Envoy image ") + kEnvoyImage +
               " is not present locally (docker image inspect failed); this test never pulls";
    return "";
}

// ── Sockets ─────────────────────────────────────────────────────────────

bool allocate_loopback_port(uint16_t* port) {
    const int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return false;
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    bool ok = bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0;
    if (ok) {
        socklen_t len = sizeof(addr);
        ok = getsockname(fd, reinterpret_cast<sockaddr*>(&addr), &len) == 0;
        if (ok) *port = ntohs(addr.sin_port);
    }
    close(fd);
    return ok;
}

// A loopback port that has been allocated by binding and *listening* on it,
// rather than probe-binding and closing (see allocate_loopback_port() above).
// The caller owns `fd` and must either hand it to a consumer that adopts it
// (RecordingUpstream::adopt()) or close() it directly.
struct BoundPort {
    int fd = -1;
    uint16_t port = 0;
};

// Allocates an ephemeral loopback port and leaves it bound and listening, so
// the port stays reserved until the caller's eventual consumer takes over the
// socket. Plain allocate_loopback_port() closes its probe socket immediately
// after learning the port number, which leaves a window where another
// process on the same host can grab that port before this harness's own
// consumer gets around to binding it (round-6 review, "Keep allocated ports
// reserved until their consumers bind"). Used for the recording upstream,
// whose listening socket this process itself owns end to end; Envoy's own
// listener port cannot use this (Envoy binds it inside the container), so
// that one still goes through the probe-and-retry path in
// launch_envoy_with_port_retry().
bool allocate_bound_loopback_port(BoundPort* out) {
    const int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return false;
    const int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    if (bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
        close(fd);
        return false;
    }
    if (listen(fd, 16) != 0) {
        close(fd);
        return false;
    }
    socklen_t len = sizeof(addr);
    if (getsockname(fd, reinterpret_cast<sockaddr*>(&addr), &len) != 0) {
        close(fd);
        return false;
    }
    out->fd = fd;
    out->port = ntohs(addr.sin_port);
    return true;
}

// Allocates an ephemeral loopback port and leaves it bound but deliberately
// *not* listening, so the port stays reserved for the caller without ever
// accepting a connection. Used for the connect_failure case's "closed"
// upstream port: like allocate_bound_loopback_port() above, this exists so
// the port stays reserved end to end instead of going through
// allocate_loopback_port()'s probe-and-immediately-close pattern, which
// leaves a window where another host process can bind and listen on the
// port before Envoy's connect attempt (round-7 review, "Keep the
// connect-failure port reserved"). A bound, non-listening TCP socket still
// answers connect() with RST/ECONNREFUSED on Linux -- the same "connection
// refused" semantics as a port nothing has ever bound -- so holding this
// reservation does not change the bytes Envoy observes, and therefore does
// not change the oracle fixture's recorded connect_failure body (98-byte
// "upstream connect error or disconnect/reset before headers. reset reason:
// remote connection failure"). The caller owns `fd` and must close() it once
// the connect-failure exchange is done.
bool allocate_reserved_closed_port(BoundPort* out) {
    const int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return false;
    // Deliberately no SO_REUSEADDR: on Linux, when SO_REUSEADDR is set on
    // *this* socket, a second, unrelated socket that also sets SO_REUSEADDR
    // can bind (and even listen()) on the exact same address:port pair while
    // this one is still alive and unconnected -- verified empirically on
    // this host, and exactly the hijack this function exists to prevent.
    // Leaving SO_REUSEADDR unset here is what makes the reservation
    // exclusive: a later bind() to this port from any other socket fails
    // with EADDRINUSE for as long as `fd` stays open.
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    if (bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
        close(fd);
        return false;
    }
    // Deliberately no listen(): a backlog-less bound socket rejects every
    // connect() attempt instead of accepting it.
    socklen_t len = sizeof(addr);
    if (getsockname(fd, reinterpret_cast<sockaddr*>(&addr), &len) != 0) {
        close(fd);
        return false;
    }
    out->fd = fd;
    out->port = ntohs(addr.sin_port);
    return true;
}

// Core of allocate_distinct_ports(), parameterized on the port source so
// self_test_allocate_distinct_ports_exhaustion() can force the "every
// attempt collides" path deterministically (round-9 review, "Return failure
// when no distinct port was found") without needing to actually exhaust real
// ephemeral ports. Tracks whether *each* output got assigned and fails the
// whole call the moment one output's 32 attempts all collide with an
// already-seen port -- previously the loop just fell through to the next
// output, leaving that output's pointee at its caller-supplied initial value
// (zero-initialized in the current caller) while still returning success.
bool allocate_distinct_ports_with(const std::vector<uint16_t*>& outs,
                                  const std::function<bool(uint16_t*)>& allocate_one) {
    std::vector<uint16_t> seen;
    for (uint16_t* out : outs) {
        bool assigned = false;
        for ([[maybe_unused]] const auto attempt :
             ::safecpp::checked_index_range<32>::constant<32>()) {
            uint16_t candidate = 0;
            if (!allocate_one(&candidate)) return false;
            if (std::find(seen.begin(), seen.end(), candidate) == seen.end()) {
                seen.push_back(candidate);
                *out = candidate;
                assigned = true;
                break;
            }
        }
        if (!assigned) return false;
    }
    return true;
}

bool allocate_distinct_ports(const std::vector<uint16_t*>& outs) {
    return allocate_distinct_ports_with(outs, allocate_loopback_port);
}

int connect_with_timeout(uint16_t port, int timeout_ms) {
    const int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    const int flags = fcntl(fd, F_GETFL, 0);
    fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(port);
    const int rc = connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr));
    if (rc == 0) {
        fcntl(fd, F_SETFL, flags);
        return fd;
    }
    if (errno != EINPROGRESS) {
        close(fd);
        return -1;
    }
    pollfd pfd{fd, POLLOUT, 0};
    if (poll(&pfd, 1, timeout_ms) <= 0) {
        close(fd);
        return -1;
    }
    int err = 0;
    socklen_t err_len = sizeof(err);
    if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &err_len) != 0 || err != 0) {
        close(fd);
        return -1;
    }
    fcntl(fd, F_SETFL, flags);
    return fd;
}

bool tcp_port_open(uint16_t port) {
    const int fd = connect_with_timeout(port, 200);
    if (fd < 0) return false;
    close(fd);
    return true;
}

bool send_all(int fd, const std::string& data) {
    size_t offset = 0;
    while (offset < data.size()) {
        const ssize_t n = send(fd,
                               data.data() + offset,
                               rut::test::checked_test_difference<size_t>(data.size(), offset),
                               MSG_NOSIGNAL);
        if (n > 0) {
            rut::test::add_test_count(offset, n);
            continue;
        }
        if (n < 0 && errno == EINTR) continue;
        return false;
    }
    return true;
}

int64_t now_ms() {
    return static_cast<int64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
                                    std::chrono::steady_clock::now().time_since_epoch())
                                    .count());
}

int64_t deadline_after_ms(int64_t timeout) {
    const int64_t now = now_ms();
    int64_t deadline = 0;
    return safecpp::add_overflow(now, timeout, &deadline) ? now : deadline;
}

int64_t remaining_until_ms(int64_t deadline) {
    int64_t remaining = 0;
    if (safecpp::sub_overflow(deadline, now_ms(), &remaining)) return 0;
    return remaining;
}

int poll_timeout_ms(int64_t remaining, int cap = INT_MAX) {
    int timeout = 0;
    const auto bounded = std::clamp<int64_t>(remaining, 0, cap);
    return safecpp::add_overflow(bounded, 0, &timeout) ? cap : timeout;
}

// Case-insensitive search for a header named `name` inside the CRLF-joined
// header block `headers` (no leading request/status line, no trailing blank
// line). Returns the OWS-trimmed value of the first match, or empty+false.
bool find_header(const std::string& headers, const std::string& name, std::string* value) {
    size_t start = 0;
    while (start < headers.size()) {
        size_t line_end = headers.find("\r\n", start);
        if (line_end == std::string::npos) line_end = headers.size();
        const std::string line =
            headers.substr(start, rut::test::checked_test_difference<size_t>(line_end, start));
        const size_t colon = line.find(':');
        if (colon != std::string::npos) {
            std::string key = line.substr(0, colon);
            if (key.size() == name.size() &&
                std::equal(key.begin(), key.end(), name.begin(), [](char a, char b) {
                    return std::tolower(static_cast<unsigned char>(a)) ==
                           std::tolower(static_cast<unsigned char>(b));
                })) {
                std::string v = line.substr(::rut::test::checked_test_sum<unsigned long>(colon, 1));
                size_t a = v.find_first_not_of(" \t");
                size_t b = v.find_last_not_of(" \t");
                *value = a == std::string::npos
                             ? ""
                             : v.substr(a,
                                        rut::test::checked_test_sum<size_t>(
                                            rut::test::checked_test_difference<size_t>(b, a), 1u));
                return true;
            }
        }
        if (line_end == headers.size()) break;
        start = rut::test::checked_test_sum<size_t>(line_end, 2u);
    }
    return false;
}

bool starts_with(const std::string& s, const std::string& prefix) {
    return s.size() >= prefix.size() && s.compare(0, prefix.size(), prefix) == 0;
}

bool ends_with(const std::string& s, const std::string& suffix) {
    return s.size() >= suffix.size() &&
           s.compare(rut::test::checked_test_difference<size_t>(s.size(), suffix.size()),
                     suffix.size(),
                     suffix) == 0;
}

bool header_equals_ci(const std::string& raw, const std::string& name, const std::string& expect) {
    const size_t header_end = raw.find("\r\n\r\n");
    const std::string headers = header_end == std::string::npos ? raw : raw.substr(0, header_end);
    std::string value;
    if (!find_header(headers, name, &value)) return false;
    return value == expect;
}

// Result of read_http_message(): the bytes captured so far, and whether the
// message's framing (headers, plus body if any) actually completed within
// the deadline. `complete == false` means the caller observed a partial
// exchange (timeout or premature EOF mid-frame) and must not treat `bytes`
// as a trustworthy recording (round-3 review, "Reject partial exchanges
// before writing the oracle transcript").
struct ReadResult {
    std::string bytes;
    bool complete = false;
    // Why `complete` is false, when the reader can say something more
    // specific than "partial read/timeout" (round-7 review, "Reject EOF on
    // responses advertised as persistent"): a persistence mismatch is
    // reported here so callers print it distinctly instead of folding it
    // into the generic partial-exchange message. Empty otherwise.
    std::string reason;
};

// The `ReadResult::reason` for a peer that closed a connection whose
// response did not advertise `Connection: close`.
constexpr char kPersistenceMismatchReason[] =
    "persistence mismatch: peer closed the connection after a response that did not "
    "advertise Connection: close";

// Sweep-13 review, "Stop patching individual branches": every prior sweep on
// this file's response-length framing (sweep-12 and earlier) fixed one
// branch of read_http_message() at a time -- the HEAD branch, the
// Content-Length branch, the fallback branch -- each with its own
// hand-written copy of the same "does this message even have a body"
// question. That let the SAME bug class (bytes already buffered with the
// headers being silently dropped) recur three times in three different
// shapes across three sweeps. Pulled out into one place instead: the body
// framing decision RFC 9112 §6.3 makes, in the exact order that section
// lists it.
enum class BodyFraming : std::uint8_t {
    // RFC 9112 §6.3 point 1: no body is EVER permitted here, regardless of
    // any Content-Length/Transfer-Encoding header present -- any response
    // to a HEAD request, or one whose status is 1xx/204/304.
    kNoBody,
    // RFC 9112 §6.3 point 3 (this harness implements no chunked-transfer
    // decoding, so ANY Transfer-Encoding value is unacceptable to it) /
    // point 6 (any Transfer-Encoding at all takes priority over
    // Content-Length): framing is indeterminate to this reader; fail
    // closed rather than guess wrong and desync a persistent connection's
    // framing for whatever follows.
    kUnsupportedTransferEncoding,
    // RFC 9112 §6.3 point 6: an exact byte count from a valid
    // Content-Length header.
    kContentLength,
    // RFC 9112 §6.3 point 7: a RESPONSE with neither header is framed by
    // the eventual connection close, regardless of whether `Connection:
    // close` was actually advertised -- read until EOF or the deadline.
    kUntilClose,
};

struct BodyFramingDecision {
    BodyFraming kind;
    // Valid only when `kind == BodyFraming::kContentLength`.
    size_t content_length = 0;
};

// The RFC 9112 §6.3 decision itself, as a pure function of the message's
// shape -- no I/O, directly table-tested by
// self_test_body_framing_decision_table() below against every row the
// section describes, including the request row (point 8: "there is no
// content") that read_http_message() below never itself exercises (it only
// ever reads responses), so this function's own correctness there is
// otherwise unverified.
//
// `is_response`: true for a response (may be close-delimited, point 7);
// false for a request (point 8: neither header present means a
// zero-length body, never close-delimited -- a request has no "eventual
// connection close" framing of its own).
// `forbids_body`: true when the message's own type/status never permits a
// body no matter what the headers say (point 1).
// `has_content_length`/`content_length`: the parsed Content-Length header,
// if the message carries a syntactically valid one.
// `has_transfer_encoding`: whether a Transfer-Encoding header is present
// at all, valid or not -- this reader accepts none of them.
BodyFramingDecision decide_body_framing(bool is_response,
                                        bool forbids_body,
                                        bool has_content_length,
                                        size_t content_length,
                                        bool has_transfer_encoding) {
    if (forbids_body) return {BodyFraming::kNoBody, 0};
    if (has_transfer_encoding) return {BodyFraming::kUnsupportedTransferEncoding, 0};
    if (has_content_length) return {BodyFraming::kContentLength, content_length};
    if (is_response) return {BodyFraming::kUntilClose, 0};
    return {BodyFraming::kNoBody, 0};
}

// Parses the numeric status code from a response's status line (the first
// line of `headers`, e.g. "HTTP/1.1 204 No Content"). Returns -1 when the
// line is not shaped like `<token> <3-digit-code> ...` -- decide_body_
// framing()'s caller then simply does not treat the response as
// status-forbidden, which is the safe default for a malformed line another
// check elsewhere is responsible for rejecting.
int fixture_decimal(const char* text, size_t width) {
    int value = 0;
    for (const char* end = text + width; text != end; ++text) {
        int digit = 0;
        if (safecpp::sub_overflow(*text, '0', &digit) || digit < 0 || digit > 9 ||
            safecpp::mul_overflow(value, 10, &value) || !safecpp::try_add_to(&value, digit))
            return -1;
    }
    return value;
}

int parse_response_status_code(const std::string& headers) {
    const size_t line_end = headers.find("\r\n");
    const std::string status_line =
        line_end == std::string::npos ? headers : headers.substr(0, line_end);
    const size_t sp1 = status_line.find(' ');
    if (sp1 == std::string::npos ||
        status_line.size() < rut::test::checked_test_sum<size_t>(sp1, 4u))
        return -1;
    return fixture_decimal(status_line.data() + sp1 + 1, 3);
}

// Reads one complete HTTP/1.x message (a response; see decide_body_framing()
// for the request-side rule this reader itself never exercises) from `fd`:
// headers up to the blank line, then a body framed exactly as decide_body_
// framing() decides from those headers plus this response's own head_
// request/status-code context. Bounded by `timeout_ms` total. Always
// returns whatever was captured, even on a partial read, but `complete` is
// false whenever the framing did not finish, OR whenever a body-forbidden
// message received body bytes anyway -- whether they were already sitting
// in `buf` from the same read as the headers, or arrived later during a
// bounded grace window (record-only cases must check it; see ReadResult).
//
// `client_requested_close` says whether the REQUEST this response answers
// carried `Connection: close`: RFC 9112 §9.6 obliges the server to close
// after its final response to such a request whether or not the response
// echoes the option, so an EOF then is expected, not a persistence mismatch.
ReadResult read_http_message(int fd,
                             bool head_request,
                             int timeout_ms,
                             bool client_requested_close = false) {
    std::string buf;
    const int64_t deadline = deadline_after_ms(timeout_ms);
    char chunk[4096];
    size_t header_end = std::string::npos;
    for (;;) {
        header_end = buf.find("\r\n\r\n");
        if (header_end != std::string::npos) break;
        const int64_t remaining = remaining_until_ms(deadline);
        if (remaining <= 0) return {buf, false, {}};
        pollfd pfd{fd, POLLIN, 0};
        if (poll(&pfd, 1, poll_timeout_ms(remaining)) <= 0) return {buf, false, {}};
        const ssize_t n = recv(fd, chunk, sizeof(chunk), 0);
        if (n <= 0) return {buf, false, {}};
        buf.append(chunk, rut::test::checked_test_integer<size_t>(n));
    }
    const std::string headers = buf.substr(0, header_end);
    std::string cl_value;
    std::string connection_value;
    std::string te_value;
    const bool has_cl = find_header(headers, "Content-Length", &cl_value);
    const bool has_te = find_header(headers, "Transfer-Encoding", &te_value);
    find_header(headers, "Connection", &connection_value);
    std::transform(connection_value.begin(),
                   connection_value.end(),
                   connection_value.begin(),
                   [](unsigned char c) { return std::tolower(c); });
    const bool advertises_close =
        connection_value.find("close") != std::string::npos || client_requested_close;
    size_t content_length = 0;
    if (has_cl) {
        char* end = nullptr;
        const long want = strtol(cl_value.c_str(), &end, 10);
        content_length = want > 0 ? static_cast<size_t>(want) : 0u;
    }
    const int status_code = parse_response_status_code(headers);
    // RFC 9112 §6.3 point 1: a HEAD response, or one whose status is
    // 1xx/204/304, never has a body -- independent of head_request for the
    // status-code half, since a non-HEAD request can still receive one of
    // these.
    const bool forbids_body = head_request || status_code == 204 || status_code == 304 ||
                              (status_code >= 100 && status_code < 200);
    const BodyFramingDecision decision =
        decide_body_framing(/*is_response=*/true, forbids_body, has_cl, content_length, has_te);

    if (decision.kind == BodyFraming::kUnsupportedTransferEncoding) {
        // RFC 9112 §6.3 point 3/point 6: a Transfer-Encoding this reader
        // cannot decode (it implements no chunked-transfer support at all)
        // makes the message's framing indeterminate to it; guessing wrong
        // (e.g. treating the encoded bytes as a literal body) could
        // silently desync a persistent connection's framing for whatever
        // request/response follows, so this fails closed instead.
        return {buf, false, {}};
    }

    if (decision.kind == BodyFraming::kNoBody) {
        // RFC 9112 §6.3 point 1: no body is EVER permitted here. Sweep-13
        // review, "Reject delayed body bytes in HEAD responses" (the same
        // rule now applies uniformly to every no-body status, not just
        // HEAD): ANY byte beyond the header terminator is a framing
        // violation, whether it was already sitting in `buf` from the same
        // read as the headers (sweep-12 review) or arrives later during
        // this grace window -- return incomplete the instant either is
        // observed, rather than merely capturing it and still reporting
        // complete=true.
        if (buf.size() > rut::test::checked_test_sum<size_t>(header_end, 4u))
            return {buf, false, {}};
        const int64_t grace_deadline = deadline_after_ms(kTrailingBytesGraceMs);
        for (;;) {
            const int64_t remaining = remaining_until_ms(grace_deadline);
            if (remaining <= 0) break;
            pollfd pfd{fd, POLLIN, 0};
            const int pr = poll(&pfd, 1, poll_timeout_ms(remaining));
            if (pr < 0) {
                if (errno == EINTR) continue;
                break;
            }
            if (pr == 0) break;
            const ssize_t n = recv(fd, chunk, sizeof(chunk), 0);
            // A retryable error (EINTR/EAGAIN/EWOULDBLOCK, a spurious
            // wakeup) just waits out the rest of the grace window. An
            // orderly EOF (n == 0) or a non-retryable negative recv() (most
            // notably ECONNRESET) is fine only when the response advertised
            // `Connection: close`; otherwise the peer closed a connection
            // it declared persistent (round-7/round-8 reviews). Any actual
            // byte (n > 0) is a body-forbidden violation, full stop.
            if (n > 0) return {buf, false, {}};
            if (n == 0) {
                if (!advertises_close) return {buf, false, kPersistenceMismatchReason};
                break;
            }
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
            if (!advertises_close) return {buf, false, kPersistenceMismatchReason};
            break;
        }
        return {buf, true, {}};
    }

    if (decision.kind == BodyFraming::kContentLength) {
        const size_t body_start = rut::test::checked_test_sum<size_t>(header_end, 4u);
        size_t total = 0;
        if (safecpp::add_overflow(body_start, decision.content_length, &total))
            return {buf, false, {}};
        while (buf.size() < total) {
            const int64_t remaining = remaining_until_ms(deadline);
            if (remaining <= 0) return {buf, false, {}};
            pollfd pfd{fd, POLLIN, 0};
            if (poll(&pfd, 1, poll_timeout_ms(remaining)) <= 0) return {buf, false, {}};
            const ssize_t n = recv(fd, chunk, sizeof(chunk), 0);
            if (n <= 0) return {buf, false, {}};
            buf.append(chunk, static_cast<size_t>(n));
        }
        // Sweep-12 review, "Reject already-buffered bytes beyond
        // Content-Length": when the peer sends the headers, the declared
        // body, and trailing bytes all in one TCP read (or they simply
        // accumulate across reads before this loop's next size check),
        // `buf.size()` can already be greater than `total` the instant this
        // loop exits -- before either branch below's own grace-window poll
        // ever runs. Neither poll would then see any NEW data (nothing more
        // is coming over the wire), so without this check both branches
        // would report the exchange complete despite the peer having sent
        // unsolicited trailing bytes, silently accepting them exactly as if
        // they had never been sent. Treat this identically to the SAME
        // violation those grace windows already detect for bytes that
        // arrive in a LATER read.
        if (buf.size() > total) return {buf, false, {}};
        if (advertises_close) {
            // A Content-Length-framed response can declare `connection:
            // close` (e.g. get_client_close) without the peer actually
            // closing the socket afterwards -- the body alone completing is
            // not proof of that. Require the same bounded EOF this function
            // already requires for close-delimited (no Content-Length)
            // framing below, so a peer that advertises close but stays open
            // is reported as an incomplete/broken exchange, not silently
            // accepted as complete (round-4 review).
            const int64_t remaining = remaining_until_ms(deadline);
            if (remaining <= 0) return {buf, false, {}};
            pollfd pfd{fd, POLLIN, 0};
            if (poll(&pfd, 1, poll_timeout_ms(remaining)) <= 0) return {buf, false, {}};
            const ssize_t n = recv(fd, chunk, sizeof(chunk), 0);
            if (n != 0) return {buf, false, {}};
            return {buf, true, {}};
        }
        // Persistent (keep-alive) framing: round-6 review, "Check
        // persistent responses for trailing wire bytes". The advertised
        // Content-Length body completing is not proof the peer sent nothing
        // more: for an asserted persistent case (post_fixed, trace, ...)
        // this harness closes its own socket immediately after this call
        // returns, so any erroneous bytes the peer appended in a later TCP
        // segment would otherwise never be observed by anything, letting a
        // caller compare captured bytes that equal the oracle/other side
        // even though the wire itself carried unsolicited trailing data.
        // Use a short bounded grace window (not the full remaining
        // deadline): a well-behaved persistent peer says nothing more until
        // the next request, so waiting out the whole per-case timeout here
        // would slow down every persistent case for no reason. Actual bytes
        // (n > 0) are a violation, and so is an EOF (n == 0): the response
        // did not advertise `Connection: close`, so a peer that closes here
        // anyway broke the persistence it declared -- for an asserted
        // keep-alive case (post_fixed, trace, options_star, ...) that is a
        // real behavioral difference, and it must fail the case distinctly
        // even when both sides' bytes are otherwise identical (round-7
        // review, "Reject EOF on responses advertised as persistent"). Only
        // a timeout (nothing arrived at all) is fine. A non-retryable
        // negative recv() (most notably ECONNRESET from an abortive close)
        // is treated exactly like that EOF: `poll()` reporting the fd
        // readable and `recv()` then failing instead of returning 0 is still
        // the peer tearing the connection down instead of leaving it open as
        // its response promised, and the old code let it fall through to the
        // "nothing arrived" success path unexamined (round-8 review, "Reject
        // resets during the persistent-response grace check"). A retryable
        // error (EINTR/EAGAIN/EWOULDBLOCK) just waits out the rest of the
        // grace window.
        const int64_t grace_deadline = deadline_after_ms(kTrailingBytesGraceMs);
        for (;;) {
            const int64_t grace_remaining = remaining_until_ms(grace_deadline);
            if (grace_remaining <= 0) return {buf, true, {}};
            pollfd pfd{fd, POLLIN, 0};
            const int pr = poll(&pfd, 1, poll_timeout_ms(grace_remaining));
            if (pr < 0) {
                if (errno == EINTR) continue;
                return {buf, true, {}};
            }
            if (pr == 0) return {buf, true, {}};
            const ssize_t n = recv(fd, chunk, sizeof(chunk), 0);
            if (n > 0) {
                buf.append(chunk, static_cast<size_t>(n));
                return {buf, false, {}};
            }
            if (n == 0) return {buf, false, kPersistenceMismatchReason};
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
            return {buf, false, kPersistenceMismatchReason};
        }
    }

    // BodyFraming::kUntilClose: RFC 9112 §6.3 point 7, a response with
    // neither Content-Length nor Transfer-Encoding is framed by the
    // eventual connection close REGARDLESS of whether `Connection: close`
    // was actually advertised (sweep-13 review, "Read implicitly
    // close-delimited response bodies to EOF" -- the old code only read to
    // EOF when `advertises_close` was true, and otherwise declared the
    // message complete at the header terminator, silently dropping every
    // later body byte reaching a truncated capture into pair/oracle
    // comparisons). Always read until EOF or the overall deadline; hitting
    // the deadline without ever observing EOF is incomplete, never a
    // success -- there is no other terminator for this framing.
    for (;;) {
        const int64_t remaining = remaining_until_ms(deadline);
        if (remaining <= 0) return {buf, false, {}};
        pollfd pfd{fd, POLLIN, 0};
        const int pr = poll(&pfd, 1, poll_timeout_ms(remaining));
        if (pr <= 0) return {buf, false, {}};
        const ssize_t n = recv(fd, chunk, sizeof(chunk), 0);
        // EOF (n == 0) is the expected terminator for close-delimited
        // framing, i.e. completion, not a partial read. Any other failure
        // (n < 0) is a real partial exchange.
        if (n == 0) return {buf, true, {}};
        if (n < 0) return {buf, false, {}};
        buf.append(chunk, static_cast<size_t>(n));
    }
}

ReadResult read_http_message_streaming(int fd,
                                       bool head_request,
                                       int timeout_ms,
                                       bool client_requested_close = false);

// ── Listener ownership probe ────────────────────────────────────────────

// The asterisk-form request-target `*` (RFC 9112 §3.2.4) never matches the
// milestone-S bootstrap's "/" prefix route (a leading "*" is not a leading
// "/"), so Envoy's router finds no route for it and answers with a local
// 404 -- confirmed by the oracle recording itself:
// tests/fixtures/envoy_oracle_milestone_s.inc's own `options_star` case
// records exactly this (`// options_star: upstream not contacted`, and a
// downstream reply of "HTTP/1.1 404 Not Found" + "server: envoy" +
// "content-length: 0", i.e. an empty body). kOwnershipProbeRequest reuses
// that exact request shape so probe_confirms_envoy_ownership() can require
// the exact recorded reply shape to tell "this is the Envoy container this
// harness launched" apart from "some unrelated process happens to be
// listening on this port" (round-8 review, "Verify listener ownership
// instead of timing process liveness") -- all without touching
// kBootstrapTemplate (below) or the "backend" cluster/recording upstream at
// all: this is exactly the milestone-S bootstrap already used for every
// other case, unmodified, so the oracle transcript and #700's pair-mode
// conversion still see the identical bootstrap Envoy served.
constexpr char kOwnershipProbeRequest[] =
    "OPTIONS * HTTP/1.1\r\nHost: rut-ownership-probe.internal\r\n\r\n";
// The request-target the probe above sends, i.e. RecordingUpstream::path_key()'s
// key for it -- used only to assert the recording upstream never saw it (see
// run_oracle_milestone_s()); the probe itself never contacts any upstream,
// since asterisk-form requests never match kBootstrapTemplate's "/" route.
constexpr char kOwnershipProbeTarget[] = "*";

// Sends kOwnershipProbeRequest on `port` and checks the response against
// exactly what the milestone-S bootstrap's router-not-found local reply
// always answers for it (see kOwnershipProbeRequest's comment): a 404
// status line, Envoy's "server: envoy" header, and an empty body. A foreign
// listener will fail to complete this exchange, answer a different status,
// lack the "server: envoy" header, or return a non-empty body; any of those
// means ownership is not confirmed.
bool probe_confirms_envoy_ownership(uint16_t port, int timeout_ms, std::string* error) {
    const int fd = connect_with_timeout(port, timeout_ms);
    if (fd < 0) {
        *error = "ownership probe: could not connect";
        return false;
    }
    if (!send_all(fd, kOwnershipProbeRequest)) {
        close(fd);
        *error = "ownership probe: could not send probe request";
        return false;
    }
    const ReadResult read = read_http_message(fd, /*head_request=*/false, timeout_ms);
    close(fd);
    if (!read.complete) {
        *error = "ownership probe: response did not complete";
        return false;
    }
    if (!starts_with(read.bytes, "HTTP/1.1 404")) {
        *error =
            "ownership probe: expected a 404 status line for the asterisk-form request, got a "
            "different response";
        return false;
    }
    if (!header_equals_ci(read.bytes, "server", "envoy")) {
        *error = "ownership probe: response is missing Envoy's \"server: envoy\" header";
        return false;
    }
    const size_t header_end = read.bytes.find("\r\n\r\n");
    const std::string body =
        header_end == std::string::npos
            ? std::string()
            : read.bytes.substr(rut::test::checked_test_sum<size_t>(header_end, 4u));
    if (!body.empty()) {
        *error = "ownership probe: expected an empty body for the router-not-found local reply";
        return false;
    }
    return true;
}

// ── Transcript escaping (self-contained; see --self-test) ─────────────

// Escapes the interior of one wire "line" for a C++ string-literal body.
// Every `\xHH` is immediately followed by a closing+reopening quote pair
// (written here as the two characters '"' '"'), so a following byte that
// happens to render as a hex digit (e.g. printable 'a'-'f'/'0'-'9') can never
// be absorbed into the escape by the compiler's greedy \x lexing.
std::string escape_wire_bytes(const std::string& bytes) {
    std::string out;
    for (unsigned char c : bytes) {
        switch (c) {
            case '\\':
                out += "\\\\";
                break;
            case '"':
                out += "\\\"";
                break;
            case '\r':
                out += "\\r";
                break;
            case '\n':
                out += "\\n";
                break;
            case '\t':
                out += "\\t";
                break;
            default:
                if (c >= 0x20 && c < 0x7f) {
                    out += static_cast<char>(c);
                } else {
                    char esc[8];
                    snprintf(esc, sizeof(esc), "\\x%02x\"\"", c);
                    out += esc;
                }
        }
    }
    return out;
}

// Wraps `bytes` as a sequence of adjacent quoted literals, one per wire line
// (split just after each "\r\n"), matching the style already used for
// multi-line wire fixtures elsewhere in tests/ (e.g. test_nginx_differential
// .cc's kRequest). A trailing empty piece (buffer ends exactly on "\r\n") is
// dropped; an entirely empty buffer renders as a bare `""`.
std::string wrap_wire_literal(const std::string& bytes) {
    if (bytes.empty()) return "\"\"";
    std::vector<std::string> pieces;
    size_t start = 0;
    for (;;) {
        const size_t crlf = bytes.find("\r\n", start);
        if (crlf == std::string::npos) {
            pieces.push_back(bytes.substr(start));
            break;
        }
        const size_t end = rut::test::checked_test_sum<size_t>(crlf, 2u);
        pieces.push_back(
            bytes.substr(start, rut::test::checked_test_difference<size_t>(end, start)));
        start = end;
    }
    if (!pieces.empty() && pieces.back().empty()) pieces.pop_back();
    std::ostringstream out;
    for (::safecpp::range_int<0> i; i < pieces.size(); ++i) {
        if (i != 0) out << "\n    ";
        out << '"' << escape_wire_bytes(pieces[i.index()]) << '"';
    }
    return out.str();
}

// Decodes a wrapped literal produced by `wrap_wire_literal`/`escape_wire_bytes`
// back to raw bytes, using the same greedy hex-digit lexing a real C++
// compiler uses for `\xHH...`. This is the harness's "compile-check by
// re-parsing": if the writer ever stopped splitting after `\xHH`, a byte that
// looks like a following hex digit would be silently absorbed here exactly as
// it would by a real compiler, and the round-trip in --self-test would fail.
bool decode_wire_literal(const std::string& wrapped, std::string* out) {
    out->clear();
    size_t i = 0;
    auto is_hex = [](char c) {
        return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
    };
    auto hex_val = [](char c) -> int {
        if (c >= '0' && c <= '9') return ::rut::test::checked_test_difference<int>(c, '0');
        if (c >= 'a' && c <= 'f')
            return ::rut::test::checked_test_sum<int>(
                ::rut::test::checked_test_difference<int>(c, 'a'), 10);
        return ::rut::test::checked_test_sum<int>(::rut::test::checked_test_difference<int>(c, 'A'),
                                                  10);
    };
    while (i < wrapped.size()) {
        if (wrapped[i] != '"') return false;
        rut::test::add_test_count(i);
        while (i < wrapped.size() && wrapped[i] != '"') {
            if (wrapped[i] == '\\') {
                rut::test::add_test_count(i);
                if (i >= wrapped.size()) return false;
                const char e = wrapped[i];
                if (e == '\\' || e == '"') {
                    out->push_back(e);
                    rut::test::add_test_count(i);
                } else if (e == 'r') {
                    out->push_back('\r');
                    rut::test::add_test_count(i);
                } else if (e == 'n') {
                    out->push_back('\n');
                    rut::test::add_test_count(i);
                } else if (e == 't') {
                    out->push_back('\t');
                    rut::test::add_test_count(i);
                } else if (e == 'x') {
                    rut::test::add_test_count(i);
                    if (i >= wrapped.size() || !is_hex(wrapped[i])) return false;
                    unsigned char value = 0;
                    while (i < wrapped.size() && is_hex(wrapped[i])) {
                        if (safecpp::mul_overflow(value, 16u, &value) ||
                            !safecpp::try_add_to(&value, hex_val(wrapped[i])))
                            return false;
                        rut::test::add_test_count(i);
                    }
                    out->append(reinterpret_cast<const char*>(&value), 1);
                } else {
                    return false;
                }
            } else {
                out->push_back(wrapped[i]);
                rut::test::add_test_count(i);
            }
        }
        if (i >= wrapped.size() || wrapped[i] != '"') return false;
        rut::test::add_test_count(i);
        while (i < wrapped.size() && (wrapped[i] == ' ' || wrapped[i] == '\n' ||
                                      wrapped[i] == '\t' || wrapped[i] == '\r'))
            rut::test::add_test_count(i);
    }
    return true;
}

// ── Recording upstream ──────────────────────────────────────────────────

// One-thread accept loop that records the raw bytes of every request it
// receives, keyed by request-target path (query string stripped), and
// replies from a fixed table (falling back to a default reply). Connections
// are kept open across requests (Envoy pools upstream connections); a
// request headers block naming `Connection: close` closes after replying.
class RecordingUpstream {
public:
    // Adopts an already-bound, already-listening socket, typically the `fd`
    // out of allocate_bound_loopback_port(): binding a fresh socket to a port
    // number learned earlier (the old start(uint16_t port) behavior) leaves a
    // window where another process can take that port first (round-6 review,
    // "Keep allocated ports reserved until their consumers bind"). Takes
    // ownership of `listen_fd` on success; on failure the caller still owns
    // it and must close it.
    bool adopt(int listen_fd) {
        if (listen_fd < 0) return false;
        // Sweep-6 review, "Synchronize the final idle snapshot with the
        // accept loop": wait_idle() below needs to call accept() itself,
        // repeatedly, until it is PROVEN empty (EAGAIN) rather than merely
        // observed empty at one instant -- which requires the listener
        // itself to be non-blocking, so that call never blocks waiting for
        // a connection that may never come. This also makes accept_loop()'s
        // own accept() call (already only reached after poll() confirms
        // readability) safe against a spurious wakeup or a race with
        // wait_idle() draining the same backlog.
        const int flags = fcntl(listen_fd, F_GETFL, 0);
        if (flags >= 0) fcntl(listen_fd, F_SETFL, flags | O_NONBLOCK);
        listen_fd_ = listen_fd;
        stopping_.store(false);
        accept_thread_ = std::thread([this] { accept_loop(); });
        return true;
    }

    struct SegmentedReply {
        std::vector<std::string> segments;
        bool close_after = false;
        int delay_ms = 0;
        bool reset_without_reply = false;
    };

    void set_reply(const std::string& path, const std::string& reply_bytes) {
        std::lock_guard<std::mutex> lock(mu_);
        replies_[path] = reply_bytes;
        segmented_replies_.erase(path);
    }

    void set_reply_segments(const std::string& path,
                            std::vector<std::string> segments,
                            bool close_after = false,
                            int delay_ms = 0) {
        std::lock_guard<std::mutex> lock(mu_);
        SegmentedReply sr;
        sr.segments = std::move(segments);
        sr.close_after = close_after;
        sr.delay_ms = delay_ms;
        sr.reset_without_reply = false;
        segmented_replies_[path] = std::move(sr);
    }

    void set_reset_path(const std::string& path) {
        std::lock_guard<std::mutex> lock(mu_);
        SegmentedReply sr;
        sr.close_after = true;
        sr.reset_without_reply = true;
        segmented_replies_[path] = std::move(sr);
    }

    void set_default_reply(const std::string& reply_bytes) {
        std::lock_guard<std::mutex> lock(mu_);
        default_reply_ = reply_bytes;
    }

    std::vector<std::string> requests_for(const std::string& path) {
        std::lock_guard<std::mutex> lock(mu_);
        const auto it = requests_by_path_.find(path);
        return it == requests_by_path_.end() ? std::vector<std::string>{} : it->second;
    }

    // Full accounting of every request this upstream has recorded, keyed by
    // path, since start()/clear_requests(). fill_upstream_bytes() below only
    // ever queries the paths a case expects; a request landing on any other
    // path (a spurious or misrouted side-effecting request) would otherwise
    // never be looked up at all and so could never fail the harness. This
    // lets a caller reconcile the complete observed set against the complete
    // expected set instead.
    std::map<std::string, std::vector<std::string>> all_requests() {
        std::lock_guard<std::mutex> lock(mu_);
        return requests_by_path_;
    }

    // Discards every recorded request without stopping the accept loop or
    // dropping pooled connections. `--pair-milestone-s` (PR 6) uses this to
    // reuse one live upstream across the Envoy and RUT phases -- same
    // ports, same reply table -- while still being able to attribute each
    // phase's recorded bytes unambiguously (`requests_for(...).front()`).
    void clear_requests() {
        std::lock_guard<std::mutex> lock(mu_);
        requests_by_path_.clear();
    }

    // Waits until this upstream is fully idle: no connection outstanding
    // in the kernel accept backlog, and no accepted connection still being
    // handled (`active_fds_` empty, i.e. every one has been fully read,
    // parsed, recorded, and closed) -- or `timeout_ms` elapses, whichever
    // comes first. Returns whether it actually went idle (false on
    // timeout). Only ever called after the proxy process under test has
    // already been stopped and reaped (every call site does this first),
    // so no NEW connection can arrive once this starts.
    //
    // Sweep-6 review, "Synchronize the final idle snapshot with the accept
    // loop" (P1): every prior version of this function (round-19 through
    // sweep-3) SAMPLED some combination of poll()-on-the-listener /
    // accepted_pending_ / active_fds_ / accept_epoch_ at a moment in time,
    // sometimes requiring the same sample twice in a row for "stability".
    // No amount of sampling -- however many times, however carefully
    // ordered against a second independent thread -- can fully close a
    // race against that thread: there is always, in principle, a gap
    // between two samples in which the OTHER thread could act unobserved.
    // This version closes the gap by construction instead of narrowing it:
    // wait_idle() itself TAKES OVER accepting, under `conn_mu_`, so there
    // is no other thread left to race against for the single instant that
    // matters.
    //
    //   1. Acquire `conn_mu_` and set `draining_ = true`. accept_loop()
    //      checks `draining_` under the SAME mutex right after every
    //      poll() wake (see accept_loop() below) and, if set, skips
    //      calling accept() entirely and loops back to polling -- it never
    //      touches the backlog while `draining_` is true.
    //   2. Still holding that SAME lock (no other thread can observe or
    //      act on the backlog in between), repeatedly call non-blocking
    //      accept() on the listener until it fails (EAGAIN/EWOULDBLOCK),
    //      registering and starting a handler thread for every connection
    //      found exactly as accept_loop() would. `adopt()` puts the
    //      listener into non-blocking mode specifically so this call can
    //      never block waiting for a connection that may never come.
    //   3. Sweep-8 review, "Re-drain connections that arrive after the
    //      first EAGAIN" (P1): a single EAGAIN is NOT yet proof the
    //      backlog is empty for good. The proxy under test can complete
    //      connect()+send()+exit while its final segment is still "in
    //      flight" below the socket layer -- even over loopback, a
    //      just-sent segment's delivery into the listening socket's accept
    //      queue is a real (if microsecond-scale) kernel scheduling event,
    //      not instantaneous with the sending process's exit -- so that
    //      connection can still land in the backlog a short moment AFTER
    //      this call's first EAGAIN. Closing this needs an actual quiet
    //      window, not a single sample: after draining whatever is
    //      immediately available, poll() the listener (still holding
    //      `conn_mu_`) for up to `kQuietWindowMs`; any arrival during that
    //      window is drained immediately and the window restarts, and only
    //      a FULL window elapsing with nothing arriving is treated as
    //      proof. `kQuietWindowMs` (100ms) is two orders of magnitude
    //      larger than loopback's actual delivery latency for an
    //      already-sent segment (microseconds), so this adds negligible
    //      time to the common (nothing pending) case while giving a
    //      genuinely in-flight connection ample room to appear. The whole
    //      loop remains bounded by `timeout_ms` like the rest of this
    //      function: a pathological stream of arrivals cannot make this
    //      spin forever.
    //   4. Sweep-15 review, "Re-drain the backlog after active handlers
    //      finish" (P1): steps 1-3 above prove the BACKLOG quiet for one
    //      instant, but a handler started during step 2 can still be
    //      running when step 3 finishes. Release `conn_mu_` and wait
    //      (bounded by the remainder of `timeout_ms`) for every such
    //      handler to finish and remove itself from `active_fds_` --
    //      handle_connection()'s finish_connection() needs this same lock
    //      briefly to do that, so it cannot be held here too. But nothing
    //      in this function is polling the listener DURING that wait
    //      either, and `draining_` being true only stops accept_loop()
    //      from taking a connection -- it does not stop one from landing
    //      in the kernel backlog in the first place. A connection that
    //      arrives in that window is invisible to everyone until this
    //      function looks again, so if any handler was still active at the
    //      end of step 3, steps 1-3 must run AGAIN after it finishes,
    //      before this call may trust anything: only an iteration whose
    //      OWN step 3 already found `active_fds_` empty (no handler left to
    //      wait for at all, so step 4 needs no wait and nothing had a
    //      chance to sneak in) counts as proof the whole thing is quiet.
    //   5. Clear `draining_` before returning (success or timeout), so
    //      accept_loop() resumes accepting for whatever phase comes next.
    bool wait_idle(int timeout_ms) {
        constexpr int kQuietWindowMs = 100;
        const int64_t deadline = deadline_after_ms(timeout_ms);
        {
            std::lock_guard<std::mutex> lock(conn_mu_);
            draining_ = true;
        }
        bool proven_idle = false;
        for (;;) {
            // Steps 1-3: drain the backlog and require a full quiet window
            // with nothing arriving, entirely under conn_mu_ (unchanged
            // from the pre-sweep-15 version -- this alone already proves
            // the BACKLOG quiet for this one instant; see step 4's comment
            // above for why that is not yet the whole proof).
            //
            // Sweep-9 review, "Fail when the quiet-window deadline
            // expires": only a poll() that actually waited out the FULL
            // `kQuietWindowMs` and still saw nothing counts as proof the
            // backlog is empty. If repeated arrivals keep resetting the
            // window until less than `kQuietWindowMs` remains before
            // `deadline`, the final poll() below is deliberately shortened
            // to whatever time is left (so it can still opportunistically
            // catch and drain a very-late arrival), but its own timeout
            // must NOT be mistaken for a completed quiet window: nothing
            // observed a stable empty interval in that case, so this call
            // must report failure (`false`) rather than let a caller
            // snapshot/clear its evidence believing the backlog was proven
            // quiet. `backlog_proven_empty` tracks this distinction
            // explicitly instead of inferring it from the final result.
            bool backlog_proven_empty = false;
            // Whether `active_fds_` was ALSO already empty at the exact
            // moment step 3 finished proving the backlog quiet -- i.e.
            // step 4 below would need no wait at all this iteration. Only
            // this combination is the fixpoint the sweep-15 review
            // requires.
            bool active_empty_when_proven = false;
            {
                std::lock_guard<std::mutex> lock(conn_mu_);
                const int fd = listen_fd_;
                if (fd < 0) {
                    backlog_proven_empty = true;  // nothing to drain at all
                } else {
                    for (;;) {
                        for (;;) {
                            const int accepted_fd = accept(fd, nullptr, nullptr);
                            if (accepted_fd < 0) break;  // EAGAIN/EWOULDBLOCK
                            active_fds_.push_back(accepted_fd);
                            conn_threads_.emplace_back(
                                &RecordingUpstream::handle_connection, this, accepted_fd);
                        }
                        const int64_t remaining_ms = remaining_until_ms(deadline);
                        if (remaining_ms <= 0) break;  // overall deadline reached: no proof
                        const bool full_window_available = remaining_ms >= kQuietWindowMs;
                        const int wait_ms = poll_timeout_ms(remaining_ms, kQuietWindowMs);
                        // Sweep-9 follow-up review, "Make the
                        // relentless-arrival idle self-test deterministic":
                        // test-only, always unset in production. Runs
                        // synchronously, on this same thread, immediately
                        // before the poll() call below -- never as a race
                        // against it. A test that needs poll() to reliably
                        // see the listener readable (so a full quiet window
                        // can never complete) uses this to perform a real
                        // loopback connect() here: connect() only returns
                        // once the local TCP handshake has completed, which
                        // -- for loopback, within the same kernel -- has
                        // already queued the connection in this listener's
                        // accept backlog by the time control returns here,
                        // before poll() is ever called. This makes the
                        // resulting test deterministic against wall-clock
                        // scheduling, unlike timing a background thread's
                        // arrivals against this loop's real-time poll()
                        // windows. Also used (sweep-15 review) to inject an
                        // arrival while a handler is still active, after
                        // the first quiet window, so a self-test can drive
                        // this function's re-drain fixpoint directly.
                        if (test_before_quiet_window_poll_hook_)
                            test_before_quiet_window_poll_hook_();
                        pollfd pfd{fd, POLLIN, 0};
                        const int pr = poll(&pfd, 1, wait_ms);
                        if (pr <= 0 || (pfd.revents & POLLIN) == 0) {
                            // Nothing arrived during this wait. Only a FULL
                            // quiet window's worth of silence is proof; a
                            // deadline-shortened wait proves nothing,
                            // however it turned out.
                            if (full_window_available) backlog_proven_empty = true;
                            break;
                        }
                        // Something arrived during the quiet window: loop
                        // back to drain it and restart the window.
                    }
                }
                if (backlog_proven_empty) active_empty_when_proven = active_fds_.empty();
            }
            if (!backlog_proven_empty) break;  // overall deadline reached: give up
            if (active_empty_when_proven) {
                proven_idle = true;
                break;
            }
            // Step 4: at least one handler was still active the instant
            // the backlog was proven quiet above. Wait for it (and any
            // other already-active handler) to finish, WITHOUT holding
            // conn_mu_ so it can. Nothing can be ADDED to `active_fds_`
            // while this waits -- accept_loop() is still blocked by
            // `draining_` -- but something CAN land in the kernel backlog
            // unseen, which is exactly why this iteration cannot be
            // trusted as proof and must loop back to steps 1-3 afterward.
            //
            // Sweep-15 follow-up, "Make the re-drain fixpoint directly
            // testable": test-only, always unset in production. Runs
            // synchronously, on this same thread, exactly once per
            // fixpoint iteration, right as this wait begins -- the precise
            // instant the sweep-15 review describes ("a handler is still
            // active, after the first quiet window"). A test uses this to
            // inject a new connection (which lands in the backlog,
            // invisible to accept_loop() while draining_ is true and to
            // the phase-1 pass that just finished) and/or unblock the
            // still-active handler this wait is about to wait for, with
            // the same causal guarantee as test_before_quiet_window_poll_
            // hook_: both actions happen here, before this loop's own
            // first active_fds_ check, so there is no race to win.
            if (test_before_active_handler_wait_hook_) test_before_active_handler_wait_hook_();
            bool handlers_drained = false;
            for (;;) {
                {
                    std::lock_guard<std::mutex> lock(conn_mu_);
                    if (active_fds_.empty()) {
                        handlers_drained = true;
                        break;
                    }
                }
                if (now_ms() >= deadline) break;
                struct timespec ts{0, 5'000'000};
                nanosleep(&ts, nullptr);
            }
            if (!handlers_drained) break;  // deadline reached waiting for a handler: give up
            // Loop back to steps 1-3 for another fixpoint iteration: a
            // connection may have arrived in the backlog while the wait
            // above ran, and only a fresh, full quiet window can rule that
            // out.
        }
        {
            std::lock_guard<std::mutex> lock(conn_mu_);
            draining_ = false;
        }
        return proven_idle;
    }

    // Test-only hook for self_test_wait_idle_drains_backlog_itself(): when
    // nonzero, accept_loop() sleeps this many milliseconds before it ever
    // enters its polling loop, "holding off" the accept thread entirely so
    // a test can queue connections in the kernel backlog and call
    // wait_idle() while nothing but wait_idle() itself could possibly
    // notice or act on them. Always 0 in production use.
    void set_test_accept_loop_hold_ms(int ms) { test_accept_loop_hold_ms_ = ms; }

    // Test-only hook for self_test_wait_idle_fails_on_relentless_arrivals():
    // see wait_idle()'s call site comment. Always unset (empty) in
    // production use.
    void set_test_before_quiet_window_poll_hook(std::function<void()> hook) {
        test_before_quiet_window_poll_hook_ = std::move(hook);
    }

    // Test-only hook for self_test_wait_idle_redrains_after_active_handler():
    // see wait_idle()'s step-4 call site comment. Always unset (empty) in
    // production use.
    void set_test_before_active_handler_wait_hook(std::function<void()> hook) {
        test_before_active_handler_wait_hook_ = std::move(hook);
    }

    // Idempotent: safe to call more than once (the destructor calls it again
    // after an explicit stop()).
    void stop() {
        stopping_.store(true);
        // accept_loop() reads listen_fd_ on every iteration
        // (accept(listen_fd_, ...)) with no synchronization, so this thread
        // must not write to listen_fd_ while that thread could still be
        // running: doing so is a data race (UB, and ThreadSanitizer flags it
        // under --self-test; round-3 review, "Stop racing on the listener
        // descriptor"). shutdown()+close() unblock a thread parked in
        // accept() without changing the value of listen_fd_ itself, so they
        // are safe to call before join(); the assignment to -1 is deferred
        // until the accept thread has actually joined.
        if (listen_fd_ >= 0) {
            shutdown(listen_fd_, SHUT_RDWR);
            close(listen_fd_);
        }
        if (accept_thread_.joinable()) accept_thread_.join();
        listen_fd_ = -1;
        // Unblock every still-running handler (each is parked in poll()/recv()
        // on its own fd) and join it before this object's mutex and maps go
        // away underneath it. Only shutdown() here, never close(): each
        // handler thread closes its own fd exactly once via finish_connection,
        // so a stale/reused fd number is never touched from this thread.
        std::vector<std::thread> threads_to_join;
        {
            std::lock_guard<std::mutex> lock(conn_mu_);
            for (const int fd : active_fds_) shutdown(fd, SHUT_RDWR);
            active_fds_.clear();
            threads_to_join.swap(conn_threads_);
        }
        for (std::thread& t : threads_to_join) {
            if (t.joinable()) t.join();
        }
    }

    ~RecordingUpstream() { stop(); }

private:
    // Removes fd from the active-connection bookkeeping and closes it. Called
    // exactly once per connection, from that connection's own handler thread,
    // regardless of which return path in handle_connection triggered it (see
    // ConnGuard below).
    void finish_connection(int fd) {
        {
            std::lock_guard<std::mutex> lock(conn_mu_);
            active_fds_.erase(std::remove(active_fds_.begin(), active_fds_.end(), fd),
                              active_fds_.end());
        }
        close(fd);
    }

    // Sweep-6 review, "Synchronize the final idle snapshot with the accept
    // loop": checks `draining_` under `conn_mu_` right after every poll()
    // wake, before ever calling accept(). While `draining_` is true,
    // wait_idle() owns the backlog -- this loop must not race it, so it
    // simply loops back to polling. The listener is non-blocking (set by
    // adopt()), so accept() here (only reached once poll() has already
    // confirmed readability, and `draining_` is false) either returns a
    // connection or fails immediately (a spurious wakeup or a benign race
    // with wait_idle() clearing `draining_` between this thread's poll()
    // and its accept()) -- either way this thread never blocks.
    void accept_loop() {
        // Test-only; see set_test_accept_loop_hold_ms()'s comment. Always
        // 0 in production, so this is a no-op there.
        if (test_accept_loop_hold_ms_ > 0) {
            struct timespec ts{
                ::safecpp::divide_const<1000>(test_accept_loop_hold_ms_),
                ::rut::test::checked_test_product<long>(
                    ::safecpp::remainder_const<1000>(test_accept_loop_hold_ms_), 1'000'000)};
            nanosleep(&ts, nullptr);
        }
        while (!stopping_.load()) {
            pollfd pfd{listen_fd_, POLLIN, 0};
            const int pr = poll(&pfd, 1, -1);
            if (pr <= 0 || (pfd.revents & POLLIN) == 0) {
                if (stopping_.load()) return;
                continue;
            }
            std::lock_guard<std::mutex> lock(conn_mu_);
            if (draining_) {
                // wait_idle() owns accepting right now; don't race it.
                continue;
            }
            const int fd = accept(listen_fd_, nullptr, nullptr);
            if (fd < 0) {
                if (stopping_.load()) return;
                continue;
            }
            active_fds_.push_back(fd);
            conn_threads_.emplace_back(&RecordingUpstream::handle_connection, this, fd);
        }
    }

    static std::string path_key(const std::string& target) {
        const size_t q = target.find('?');
        return q == std::string::npos ? target : target.substr(0, q);
    }

    // Guarantees finish_connection(fd) runs exactly once, on whichever return
    // path handle_connection takes (including the ones taken when stop()
    // shuts the fd down from another thread), without editing every return
    // site.
    struct ConnGuard {
        RecordingUpstream* self;
        int fd;
        ~ConnGuard() { self->finish_connection(fd); }
    };

    void handle_connection(int fd) {
        ConnGuard guard{this, fd};
        std::string buf;
        char chunk[4096];
        for (;;) {
            size_t header_end;
            for (;;) {
                header_end = buf.find("\r\n\r\n");
                if (header_end != std::string::npos) break;
                pollfd pfd{fd, POLLIN, 0};
                if (poll(&pfd, 1, 5000) <= 0) {
                    return;
                }
                const ssize_t n = recv(fd, chunk, sizeof(chunk), 0);
                if (n <= 0) {
                    return;
                }
                buf.append(chunk, static_cast<size_t>(n));
            }
            const std::string headers = buf.substr(0, header_end);
            std::string cl_value;
            const bool has_cl = find_header(headers, "Content-Length", &cl_value);
            const size_t body_start = rut::test::checked_test_sum<size_t>(header_end, 4u);
            size_t total = body_start;
            if (has_cl) {
                char* end = nullptr;
                const long want = strtol(cl_value.c_str(), &end, 10);
                if (want > 0 && !safecpp::try_add_to(&total, want)) return;
            }
            while (buf.size() < total) {
                pollfd pfd{fd, POLLIN, 0};
                if (poll(&pfd, 1, 5000) <= 0) {
                    return;
                }
                const ssize_t n = recv(fd, chunk, sizeof(chunk), 0);
                if (n <= 0) {
                    return;
                }
                buf.append(chunk, static_cast<size_t>(n));
            }
            const std::string request_raw = buf.substr(0, total);
            const size_t line_end = headers.find("\r\n");
            const std::string request_line =
                line_end == std::string::npos ? headers : headers.substr(0, line_end);
            const size_t sp1 = request_line.find(' ');
            const size_t sp2 =
                sp1 == std::string::npos
                    ? std::string::npos
                    : request_line.find(' ', ::rut::test::checked_test_sum<unsigned long>(sp1, 1));
            const std::string target =
                (sp1 == std::string::npos || sp2 == std::string::npos)
                    ? std::string{}
                    : request_line.substr(rut::test::checked_test_sum<size_t>(sp1, 1u),
                                          rut::test::checked_test_difference<size_t>(
                                              sp2, rut::test::checked_test_sum<size_t>(sp1, 1u)));
            const std::string key = path_key(target);
            std::string reply;
            bool has_segmented = false;
            SegmentedReply segmented;
            {
                std::lock_guard<std::mutex> lock(mu_);
                requests_by_path_[key].push_back(request_raw);
                const auto seg_it = segmented_replies_.find(key);
                if (seg_it != segmented_replies_.end()) {
                    has_segmented = true;
                    segmented = seg_it->second;
                } else {
                    const auto it = replies_.find(key);
                    reply = it == replies_.end() ? default_reply_ : it->second;
                }
            }
            if (has_segmented) {
                if (segmented.reset_without_reply) {
                    struct linger lg{1, 0};
                    setsockopt(fd, SOL_SOCKET, SO_LINGER, &lg, sizeof(lg));
                    return;
                }
                for (::safecpp::range_int<0> seg_idx; seg_idx < segmented.segments.size();
                     ++seg_idx) {
                    if (seg_idx.value() > 0 && segmented.delay_ms > 0) {
                        long ns = 0;
                        const long clamped_ms = std::min(segmented.delay_ms, 500);
                        if (!safecpp::mul_overflow(clamped_ms, 1'000'000L, &ns)) {
                            struct timespec ts{0, ns};
                            nanosleep(&ts, nullptr);
                        }
                    }
                    if (!send_all(fd, segmented.segments[seg_idx.index()])) return;
                }
                if (segmented.close_after) return;
            } else {
                if (!send_all(fd, reply)) {
                    return;
                }
            }
            std::string connection_value;
            find_header(headers, "Connection", &connection_value);
            std::transform(connection_value.begin(),
                           connection_value.end(),
                           connection_value.begin(),
                           [](unsigned char c) { return std::tolower(c); });
            buf.erase(0, total);
            if (connection_value.find("close") != std::string::npos) {
                return;
            }
        }
    }

    int listen_fd_ = -1;
    std::atomic<bool> stopping_{false};
    std::thread accept_thread_;
    std::mutex mu_;
    std::map<std::string, std::vector<std::string>> requests_by_path_;
    std::map<std::string, std::string> replies_;
    std::map<std::string, SegmentedReply> segmented_replies_;
    // Bookkeeping for connections currently inside handle_connection, so
    // stop() can unblock and join every one of them instead of only the
    // accept thread (see stop()/finish_connection()/ConnGuard above).
    std::mutex conn_mu_;
    std::vector<int> active_fds_;
    std::vector<std::thread> conn_threads_;
    // Set by wait_idle() (under conn_mu_) for the duration of its call:
    // while true, accept_loop() must not call accept() at all -- wait_idle()
    // itself owns accepting the backlog. See wait_idle()'s sweep-6 review
    // comment.
    bool draining_ = false;
    // Test-only; see set_test_accept_loop_hold_ms()'s comment.
    int test_accept_loop_hold_ms_ = 0;
    // Test-only; see set_test_before_quiet_window_poll_hook()'s comment.
    std::function<void()> test_before_quiet_window_poll_hook_;
    // Test-only; see set_test_before_active_handler_wait_hook()'s comment.
    std::function<void()> test_before_active_handler_wait_hook_;
    std::string default_reply_ =
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 5\r\n\r\nhello";
};

// ── Envoy process management ────────────────────────────────────────────

// Counts real `docker rm -f` invocations from EnvoyInstance::stop() (and
// nowhere else), so self_test_envoy_instance_skips_docker_when_unlaunched()
// can assert that an EnvoyInstance which never called launch() invokes
// docker zero times, without needing a stubbed docker binary on PATH
// (round-15 review, "Skip Docker teardown for instances that were never
// launched").
int g_docker_rm_invocations = 0;

// How long docker_rm_force() keeps re-running `docker rm -f` after a
// nonzero exit that does not say "No such container" before giving up. A
// test hook: the always-on self-tests shrink it so their stubbed
// "daemon unavailable" cases fail fast, and the race case below proves the
// retry itself. Real teardown keeps the default.
int g_docker_rm_confirm_window_ms = 5000;

// Runs `docker rm -f <name>` (via docker_binary(), so a self-test can
// redirect this away from the real Docker CLI) and decides whether it is
// now safe to consider the container gone. Sweep-3 review, "Preserve
// cleanup state when docker rm fails": a nonzero exit here does not always
// mean the container is still there -- `docker rm -f` on a container that
// is already gone (e.g. `docker run --rm` already cleaned it up, or a
// previous call's teardown already removed it) also exits nonzero, with
// "No such container" in its output.
//
// A nonzero exit can also be transient. EnvoyInstance::stop() sends the
// docker-run client SIGTERM and then calls this; Envoy exits within
// milliseconds, at which point the daemon's own `--rm` auto-removal of the
// container is under way, and a `docker rm -f` that lands inside that
// window is refused with "removal of container ... is already in
// progress" (CI hit this on otherwise green runs). The container is being
// removed, not left behind, so this does not match on that message text
// (which belongs to the daemon and may change) but instead re-runs
// `docker rm -f` every 200 ms until it confirms removal -- exit 0 or "No
// such container" -- or `g_docker_rm_confirm_window_ms` elapses. Any
// failure that persists for the whole window (the daemon unavailable, a
// lost connection, the CLI missing) genuinely leaves the container behind,
// so counts as failure here: the caller must keep `launched` set so the
// next stop() call (or the destructor's automatic one) retries, rather
// than silently abandoning a live container and the host-network listener
// it holds. A capture that could not reap the CLI's status is never
// retried (see run_and_capture()). Always increments
// `g_docker_rm_invocations` exactly once per call, regardless of outcome
// or how many times the CLI ran (self-tests assert on this counter). On
// failure, `*detail` (when given) receives the last CLI output and exit
// status so the FAIL message says what docker actually reported.
bool docker_rm_force(const std::string& name, std::string* detail = nullptr) {
    rut::test::add_test_count(g_docker_rm_invocations);
    const int64_t deadline = deadline_after_ms(g_docker_rm_confirm_window_ms);
    for (;;) {
        std::string output;
        int exit_code = -1;
        if (!run_and_capture({docker_binary(), "rm", "-f", name}, 10'000, &output, &exit_code)) {
            if (detail != nullptr) *detail = "docker rm -f could not be run or reaped";
            return false;
        }
        if (exit_code == 0) return true;
        if (output.find("No such container") != std::string::npos) return true;
        if (now_ms() >= deadline) {
            if (detail != nullptr) {
                while (!output.empty() && (output.back() == '\n' || output.back() == '\r')) {
                    output.pop_back();
                }
                *detail = "docker rm -f exited " + std::to_string(exit_code) + ": " + output;
            }
            return false;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(200));
    }
}

pid_t wait_child_exit(pid_t pid, siginfo_t& status, int options) {
    id_t child = 0;
    if (pid <= 0 || safecpp::add_overflow(pid, 0, &child)) {
        errno = EINVAL;
        return -1;
    }
    status = {};
    return waitid(P_PID, child, &status, WEXITED | options) == 0 ? status.si_pid : -1;
}

std::string describe_wait_status(const siginfo_t& status) {
    if (status.si_code == CLD_EXITED) return "exited " + std::to_string(status.si_status);
    if (status.si_code == CLD_KILLED || status.si_code == CLD_DUMPED)
        return "killed by signal " + std::to_string(status.si_status);
    return "unknown wait status";
}

struct EnvoyInstance {
    pid_t pid = -1;
    std::string name;
    std::string log_path;
    // Set once launch() actually forks a docker child; guards stop()'s
    // `docker rm -f` call so instances that never launched (every dummy-
    // child self-test case wraps a plain forked process, never a real
    // docker container) don't invoke docker at all. Cleared right after
    // stop() runs the docker teardown once, so a redundant later stop()
    // call (an explicit one followed by the destructor's automatic one)
    // never re-invokes it either.
    bool launched = false;
    // Set by stop() when the docker-run child had already exited on its own
    // -- Envoy crashed, or the container otherwise died -- before this call
    // ever signaled it. Mirrors `RutInstance::exited_unexpectedly` (round-6
    // review, "Reject unexpected Envoy exits during pair runs"): a caller
    // that sees this after a run must treat the whole result as a failure,
    // since byte comparisons collected up to that point prove nothing about
    // an Envoy that has since died.
    bool exited_unexpectedly = false;
    std::string unexpected_exit_description;
    // Set by stop() specifically when docker_rm_force() failed to confirm
    // the container's removal (as opposed to `exited_unexpectedly`, which
    // is also set when the docker-run CLIENT process itself merely exited
    // before this call signaled it -- an entirely expected, retry-worthy
    // condition for e.g. a bind collision, orthogonal to whether the
    // container was actually removed). A caller retrying a failed launch
    // attempt (launch_envoy_with_port_retry()) must check THIS field, not
    // just stop()'s return value or `exited_unexpectedly`, before reusing
    // `name`/`pid` for a new attempt: sweep-6 review, "Abort retries when
    // failed Envoy cleanup remains pending".
    bool docker_cleanup_failed = false;
    // What docker_rm_force() last reported when it failed; appended to the
    // "docker rm -f failed to remove the container" descriptions so a CI
    // log shows the daemon's actual error instead of only the conclusion.
    std::string docker_rm_failure;

    bool remove_container() {
        docker_rm_failure.clear();
        return docker_rm_force(name, &docker_rm_failure);
    }

    std::string cleanup_failure_description() const {
        std::string description =
            "docker rm -f failed to remove the container; it may still be running";
        if (!docker_rm_failure.empty()) description += " (" + docker_rm_failure + ")";
        return description;
    }

    bool launch(const std::string& bootstrap_path, uint16_t /*listen_port*/) {
        // docker run --pull=never --rm --network host --name <name>
        //   -e ENVOY_UID=0
        //   -v <bootstrap>:/etc/envoy/rut-bootstrap.json:ro,z
        //   <image> -c /etc/envoy/rut-bootstrap.json
        //   --concurrency 1 --disable-hot-restart --log-level info
        //
        // --log-level is "info", not the quieter "warn" used before the
        // round-9 review: wait_ready_and_confirm_ownership()'s launch-
        // specific ownership evidence (envoy_log_confirms_listener()) keys
        // off Envoy's `starting main dispatch loop` line, which Envoy logs
        // at ENVOY_LOG(info, ...) (source/server/server.cc,
        // InstanceBase::run()); at "warn" that line is filtered out and
        // ownership could never be confirmed against a real container. This
        // does not touch the bootstrap JSON itself (still byte-identical to
        // what pair mode and the oracle use) or the recorded wire bytes of
        // any case, only Envoy's own stderr verbosity.
        //
        // VERIFY (envoy-pr-plan.md PR2): the official image's
        // distribution/docker/docker-entrypoint.sh (checked at tag
        // v1.39.1) does:
        //   if [ "${1#-}" != "$1" ]; then set -- envoy "$@"; fi
        //   ...
        //   if [ "$ENVOY_UID" != "0" ] && [ "$USERID" = 0 ]; then
        //       ...su-exec envoy...
        //   else exec "$@"; fi
        // Our first argument is "-c", which starts with '-', so the
        // entrypoint prepends "envoy" for us; passing ENVOY_UID=0 takes
        // the `else exec "$@"` branch directly (no usermod/su-exec
        // re-exec), running as the image's default root user. Both
        // match this command exactly as planned; no deviation found.
        //
        // Built before fork(): see build_argv()'s comment (round-3 review,
        // "Build the Docker argv before entering the fork child"). The
        // accept thread inside `RecordingUpstream` (already running by the
        // time run_oracle_milestone_s() reaches this call) is exactly the
        // kind of concurrent thread that makes post-fork allocation unsafe.
        std::vector<std::string> argv = {
            "docker",        "run",       "--pull=never",
            "--rm",          "--network", "host",
            "--name",        name,        "-e",
            "ENVOY_UID=0",   "-v",        bootstrap_path + ":/etc/envoy/rut-bootstrap.json:ro,z",
            kEnvoyImage,     "-c",        "/etc/envoy/rut-bootstrap.json",
            "--concurrency", "1",         "--disable-hot-restart",
            "--log-level",   "info"};
        const std::vector<char*> args = build_argv(argv);
        pid = fork();
        if (pid < 0) return false;
        // From here a docker child was (or is being) created under `name`,
        // so stop() must run `docker rm -f` for it even if this process
        // itself never reaches "starting main dispatch loop".
        launched = true;
        if (pid == 0) {
            const int log_fd = open(log_path.c_str(), O_CREAT | O_TRUNC | O_WRONLY, 0644);
            if (log_fd >= 0) {
                dup2(log_fd, STDOUT_FILENO);
                dup2(log_fd, STDERR_FILENO);
                if (log_fd > STDERR_FILENO) close(log_fd);
            }
            execvp(args[0], args.data());
            _exit(127);
        }
        return true;
    }

    // Returns false iff the docker-run child ended other than because of the
    // teardown this call performed: it had already exited by itself before
    // this call sent it any signal or ran `docker rm -f`, or the status
    // finally reaped is not one that teardown can produce -- an unexpected
    // exit (Envoy crash or otherwise) that `exited_unexpectedly` /
    // `unexpected_exit_description` describe. Returns true when there was
    // nothing to stop, or when the child ended because of the teardown this
    // call performed (round-6 review, "Reject unexpected Envoy exits during
    // pair runs"; round-7 review, "Verify the Envoy status reaped after
    // teardown"; mirrors `RutInstance::stop()`'s precheck and reaped-status
    // check). Docker teardown itself is skipped entirely for an instance
    // that never actually launched a container (round-15 review, "Skip
    // Docker teardown for instances that were never launched"): self-test
    // EnvoyInstance objects wrap dummy forked processes without ever
    // calling launch(), so `name` is empty and no container was ever
    // created. Running `docker rm -f` for those anyway wastes up to this
    // call's 10s timeout each -- four times in --self-test -- and, if a
    // Docker CLI or daemon is present but unresponsive, pushes the whole
    // self-test toward CTest's 60s limit for no benefit. `launched` is
    // cleared right after so a later, redundant stop() call (an explicit
    // one followed by the destructor's automatic one) never re-invokes it
    // either.
    bool stop() {
        // Reflects only THIS call's outcome, not a stale value from an
        // earlier stop() call on the same instance.
        docker_cleanup_failed = false;
        if (pid <= 0) {
            // Sweep-2 review, "Clean up containers after readiness reaps
            // docker": `pid <= 0` does NOT necessarily mean there was never
            // anything to clean up. wait_ready_process() and both loops in
            // wait_ready_and_confirm_ownership() reap this instance's
            // docker-run child themselves the moment they observe it exit
            // early, clearing `pid` to -1 right there -- long before
            // launch_envoy_with_port_retry()'s own cleanup calls stop().
            // `docker run --rm` normally removes the container when its
            // client exits, but not always (the Docker CLI itself crashing,
            // or losing its daemon connection, can leave the container --
            // and the host-network listener it holds -- running). Skipping
            // `docker rm -f` here on `pid <= 0` alone would leave that
            // container behind to contaminate a retry or a later test.
            // `launched` is the only reliable signal for "was a container
            // actually created": it is set the moment launch() forks the
            // docker-run child (before this instance's `pid` can ever be
            // reaped by anyone), and stays true regardless of who reaps
            // `pid` or when. Every dummy-child self-test instance never
            // calls launch() at all, so `launched` stays false there and
            // this remains a no-op for them (round-15 review, "Skip Docker
            // teardown for instances that were never launched").
            if (launched) {
                // Sweep-3 review, "Preserve cleanup state when docker rm
                // fails": only clear `launched` -- and only report success
                // -- once docker_rm_force() confirms the container is
                // actually gone. A failed removal leaves `launched` set so
                // a later stop() call (or the destructor's automatic one)
                // retries, instead of silently abandoning a live container.
                if (remove_container()) {
                    launched = false;
                } else {
                    exited_unexpectedly = true;
                    docker_cleanup_failed = true;
                    unexpected_exit_description = cleanup_failure_description();
                    return false;
                }
            }
            return true;
        }
        siginfo_t status{};
        // Check before signaling/removing the container: if the child is
        // already a zombie here, it exited on its own, not because we asked
        // it to.
        const pid_t precheck = wait_child_exit(pid, status, WNOHANG);
        if (precheck == pid) {
            exited_unexpectedly = true;
            unexpected_exit_description = describe_wait_status(status);
            pid = -1;
            // `docker run --rm` normally removes the container on exit, but
            // a crash mid-startup can leave it behind; still attempt cleanup.
            // Sweep-3 review, "Preserve cleanup state when docker rm
            // fails": only clear `launched` once removal is confirmed;
            // this branch already returns false for the process's own
            // unexpected exit regardless, but `launched` must stay true on
            // a failed removal so a later stop() call retries.
            if (launched) {
                if (remove_container()) {
                    launched = false;
                } else {
                    docker_cleanup_failed = true;
                    // launch_envoy_with_port_retry() reports this description
                    // when it refuses to retry over a failed cleanup, so the
                    // daemon's error must not be lost behind the exit status.
                    unexpected_exit_description += "; " + cleanup_failure_description();
                }
            }
            return false;
        }
        if (precheck < 0 && errno == ECHILD) {
            // Round-11 review, "Handle ECHILD before signaling the stored
            // PID": `pid` is no longer a child of this process -- already
            // reaped by another caller before this call ever ran, or (worse)
            // recycled by the OS for an unrelated live process since. Either
            // way, treat it exactly like the "already exited" precheck just
            // above and return before ever reaching kill() below: mirrors
            // the identical fix in `RutInstance::stop()` (same file).
            // Signaling a live-but-unrelated process because its PID number
            // happens to match a stale value here would be far worse than
            // skipping a signal this call was never going to be able to
            // deliver to the intended process anyway.
            exited_unexpectedly = true;
            unexpected_exit_description =
                "already reaped or no longer a child process (ECHILD) before this call could "
                "signal it";
            pid = -1;
            // Sweep-3 review, "Preserve cleanup state when docker rm
            // fails": only clear `launched` once removal is confirmed;
            // this branch already returns false for the process's own
            // unexpected exit regardless, but `launched` must stay true on
            // a failed removal so a later stop() call retries.
            if (launched) {
                if (remove_container()) {
                    launched = false;
                } else {
                    docker_cleanup_failed = true;
                    // launch_envoy_with_port_retry() reports this description
                    // when it refuses to retry over a failed cleanup, so the
                    // daemon's error must not be lost behind the exit status.
                    unexpected_exit_description += "; " + cleanup_failure_description();
                }
            }
            return false;
        }
        // Round-10 review, "Do not infer SIGTERM delivery from kill
        // success": mirrors the identical fix in `RutInstance::stop()`
        // (same file) -- kill(pid, SIGTERM) succeeding does not prove `pid`
        // was alive when the signal arrived, since POSIX kill() also
        // succeeds against an unreaped zombie. waitid(WNOHANG | WNOWAIT)
        // reports an already-exited (zombie) docker-run client WITHOUT
        // consuming its wait status, so it can still be reaped normally
        // afterward; `si_pid` must be zeroed first since waitid() returns 0
        // with an unspecified `siginfo_t` when WNOHANG finds no match, not
        // just when it finds one. If the child is already a zombie right
        // here, it did not die from a signal this call sent -- do not
        // signal it, reap it directly, and report the unexpected early
        // exit (still attempting `docker rm -f` cleanup, same as the
        // precheck branch above).
        //
        // The remaining window -- the child exiting between this waitid()
        // check and the kill() call right below -- cannot be closed this
        // way (see `RutInstance::stop()`'s identical note for why), and is
        // bounded the same way: the pair harness's transcript-completeness
        // checks require every asserted case's exchange to have already
        // completed before stop() is ever called.
        siginfo_t zombie_info{};
        if (wait_child_exit(pid, zombie_info, WNOHANG | WNOWAIT) == pid) {
            siginfo_t reap_status{};
            pid_t reap_waited;
            while ((reap_waited = wait_child_exit(pid, reap_status, 0)) < 0 && errno == EINTR) {
            }
            exited_unexpectedly = true;
            // Sweep-14 review, "Reject capture when waitpid did not reap the
            // child": this branch already unconditionally reports an
            // unexpected exit regardless of what `reap_status` holds, so the
            // verdict here was never wrong -- but waitid() just above only
            // confirms a reapable zombie WITHOUT actually consuming it
            // (WNOWAIT), and if this blocking waitpid() somehow still fails
            // (e.g. ECHILD, in the vanishingly unlikely event something else
            // reaped it in between), `reap_status` stays zero-initialized,
            // which describe_wait_status() would print as a fabricated
            // "exited 0" instead of admitting nothing was actually reaped.
            unexpected_exit_description = reap_waited == pid
                                              ? describe_wait_status(reap_status)
                                              : "no child status could be reaped (waitid "
                                                "failed, e.g. ECHILD)";
            pid = -1;
            // Sweep-3 review, "Preserve cleanup state when docker rm
            // fails": only clear `launched` once removal is confirmed;
            // this branch already returns false for the process's own
            // unexpected exit regardless, but `launched` must stay true on
            // a failed removal so a later stop() call retries.
            if (launched) {
                if (remove_container()) {
                    launched = false;
                } else {
                    docker_cleanup_failed = true;
                    // launch_envoy_with_port_retry() reports this description
                    // when it refuses to retry over a failed cleanup, so the
                    // daemon's error must not be lost behind the exit status.
                    unexpected_exit_description += "; " + cleanup_failure_description();
                }
            }
            return false;
        }
        const bool term_sent = kill(pid, SIGTERM) == 0;
        // Sweep-3 review, "Preserve cleanup state when docker rm fails":
        // unlike the branches above (which already return false for the
        // process's own unexpected exit regardless of this outcome), this
        // is the clean-teardown path -- a failed removal here must be the
        // ONLY reason this call reports failure, since it is the only
        // signal a caller has that the container may still be running.
        // Sets the member `docker_cleanup_failed` (not a local), so
        // launch_envoy_with_port_retry() can distinguish this from the
        // process's own unexpected exit (sweep-6 review, "Abort retries
        // when failed Envoy cleanup remains pending").
        if (launched) {
            if (remove_container()) {
                launched = false;
            } else {
                docker_cleanup_failed = true;
            }
        }
        const int64_t deadline = deadline_after_ms(5000);
        bool escalated = false;
        // Sweep-13 review, "Reject teardown when no child status was
        // reaped": mirrors the identical fix in `RutInstance::stop()` (same
        // file) -- `status` was zero-initialized above and is otherwise
        // never written except by a successful reap, so the pre-existing
        // ECHILD branch just below has no child status. Require an
        // actual reap before classifying the exit as clean.
        bool reaped = false;
        for (;;) {
            const pid_t waited = wait_child_exit(pid, status, WNOHANG);
            if (waited == pid) {
                reaped = true;
                break;
            }
            if (waited < 0 && errno == ECHILD) {
                // Already reaped by someone else (e.g. a caller that
                // explicitly waitpid()'d this pid before dropping the
                // EnvoyInstance), or -- the case this review adds -- this
                // process has SIGCHLD set to SIG_IGN (or otherwise auto-
                // reaps children), so the kernel reaped `pid` out from under
                // this very call the instant it exited in response to the
                // SIGTERM above (round-9 review, "Treat ECHILD as an
                // already-stopped child"). Without `reaped` staying false
                // here, a stale/reaped pid would otherwise be misread as a
                // clean exit 0 instead of failing closed.
                break;
            }
            if (now_ms() >= deadline) {
                kill(pid, SIGKILL);
                escalated = true;
                pid_t reap_waited;
                while ((reap_waited = wait_child_exit(pid, status, 0)) < 0 && errno == EINTR) {
                }
                reaped = (reap_waited == pid);
                break;
            }
            struct timespec ts{0, 10'000'000};
            nanosleep(&ts, nullptr);
        }
        pid = -1;
        // The precheck above only catches a child that had ALREADY exited
        // before this call signaled it; a child that died in the window
        // between that precheck and the `kill`/`docker rm -f` above was
        // reaped by the loop just like an intentional teardown would be (a
        // zombie still accepts, and silently no-ops, a kill()). Verify the
        // reaped status is one the teardown THIS call performed can
        // actually produce. The child is the attached `docker run` client,
        // whose own exit status is the container's (Envoy's) exit code, or
        // death by our SIGKILL when this call escalated:
        //   - exit 0: Envoy handled the SIGTERM the docker client proxied
        //     to it (`--sig-proxy` is on by default without a TTY) and
        //     shut down normally;
        //   - exit 143 (128 + SIGTERM): the proxied SIGTERM reached the
        //     container before Envoy had installed its handler (early
        //     startup), so the kernel default terminated it;
        //   - exit 137 (128 + SIGKILL): `docker rm -f` won the race with the
        //     proxied SIGTERM and force-killed the container;
        //   - killed by SIGKILL: only when this call escalated (the docker
        //     client itself did not exit within the grace period).
        // Anything else -- a crash signal reported as exit 134/139, any
        // other nonzero exit, a signal death this call did not send, a
        // SIGTERM-shaped status when the SIGTERM was never delivered, or no
        // status reaped at all -- is unexpected, however it was (or was
        // not) reaped.
        const bool clean =
            reaped &&
            (escalated
                 ? (status.si_code == CLD_KILLED && status.si_status == SIGKILL)
                 : (status.si_code == CLD_EXITED &&
                    (status.si_status == 128 + SIGKILL ||
                     (term_sent && (status.si_status == 0 || status.si_status == 128 + SIGTERM)))));
        if (!clean) {
            exited_unexpectedly = true;
            unexpected_exit_description =
                reaped ? describe_wait_status(status)
                       : "no child status could be reaped (waitid failed, e.g. ECHILD)";
            // Both failed: the removal above and the teardown reap. The
            // caller's abort-retry report uses this description, so docker's
            // error must survive alongside the child status.
            if (docker_cleanup_failed)
                unexpected_exit_description += "; " + cleanup_failure_description();
            return false;
        }
        if (docker_cleanup_failed) {
            // Sweep-3 review, "Preserve cleanup state when docker rm
            // fails": the process itself shut down cleanly, but the
            // container removal did not -- the only signal a caller has
            // that it (and the host-network listener it holds) may still
            // be running.
            exited_unexpectedly = true;
            unexpected_exit_description = cleanup_failure_description();
            return false;
        }
        return true;
    }

    ~EnvoyInstance() { stop(); }
};

void dump_log(const std::string& path) {
    std::ifstream in(path);
    if (!in) return;
    std::cerr << "---- envoy log (" << path << ") ----\n" << in.rdbuf() << "\n---- end log ----\n";
}

std::string read_file_contents(const std::string& path) {
    std::ifstream in(path);
    if (!in) return std::string();
    std::stringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

// Pure, self-test-friendly ownership evidence check: does `contents` (the
// captured stdout+stderr of an Envoy child) prove that *this specific
// process* finished startup owning its listeners?
//
// A generic protocol-level reply (probe_confirms_envoy_ownership()) cannot
// rule out a foreign Envoy-like process answering on the same port while our
// own launched container is still starting or has already lost the bind
// race (round-9 review, "Use a launch-specific listener ownership
// challenge"): any Envoy that happens to be listening produces the same
// 404/"server: envoy"/empty-body reply for the probe's asterisk-form
// request. What is launch-specific is the *process itself*: Envoy logs
// `starting main dispatch loop` (source/server/server.cc,
// InstanceBase::run(), `ENVOY_LOG(info, "starting main dispatch loop")`,
// verified against the v1.39.1 tag) right before it enters its blocking
// event loop, and it only reaches that point after every configured
// listener has already been added and successfully bound -- a bind failure
// during config application aborts startup before run() is ever called. So
// this exact line appearing in *our* launched child's own log is
// launch-specific evidence that our child (not some other process) owns the
// listener, regardless of what any other process on the port answers.
//
// A bind collision is reported separately, as an "address already in use"
// message (see log_indicates_address_in_use()); if that appears anywhere in
// the log, ownership is never confirmed by this function even if a startup
// line also appears (defensive -- the two should never coexist for the same
// listener in practice).
bool envoy_log_confirms_listener(const std::string& contents) {
    std::string lower = contents;
    std::transform(lower.begin(), lower.end(), lower.begin(), [](unsigned char c) {
        return static_cast<char>(std::tolower(c));
    });
    if (lower.find("address already in use") != std::string::npos ||
        lower.find("address in use") != std::string::npos) {
        return false;
    }
    return contents.find("starting main dispatch loop") != std::string::npos;
}

// Listener-count defense for the Envoy side of the differential harness.
// Protocol and log probes cannot distinguish identical configurations when
// same-UID sockets share a port. RUT's --shards 1 now binds exclusively.
//
// Counts how many rows of a /proc/net/tcp- or /proc/net/tcp6-style table are
// in the LISTEN state (`st` field "0A", i.e. decimal 10), bound to `port`,
// owned by `uid`, AND bound to an address that can actually receive this
// harness's IPv4 loopback client traffic (round-16 review, "Count only
// listeners that can receive the IPv4 traffic"): an unrelated IPv6-only
// listener on the same numeric port (e.g. something else on `::1`) can
// never collide with, or steal traffic from, the proxy's IPv4 endpoint, so
// counting it would make this falsely detect a reuseport collision that was
// never a real one. Eligible addresses are the IPv4 wildcard (`0.0.0.0`,
// hex "00000000") or the exact loopback address (`127.0.0.1`, hex
// "0100007F") in a /proc/net/tcp-style (8 hex digit) row, and the IPv6
// wildcard (`::`, all zero) or the IPv4-mapped loopback address
// (`::ffff:127.0.0.1`) in a /proc/net/tcp6-style (32 hex digit) row -- both
// of those genuinely receive IPv4 traffic on a dual-stack socket. An
// IPv6-only address (e.g. `::1`) is deliberately excluded.
//
// The `::` wildcard row is still ambiguous on its own, though (round-18
// review, "Exclude IPv6-only wildcard sockets from the ownership count"):
// /proc/net/tcp6 does not expose `IPV6_V6ONLY`, so a foreign `::` listener
// with that socket option set (or `net.ipv6.bindv6only=1` host-wide) is
// IPv6-only in practice but indistinguishable from a real dual-stack one by
// address alone. The `uid` column (the 8th whitespace-separated field) at
// least rules out a FOREIGN process's listener: a SO_REUSEPORT co-owner of
// OUR launched process's port must run as the same uid we do, so only
// same-uid rows are counted; a foreign-uid `::` (or any other) row can
// never be a same-UID co-owner and is excluded regardless of its address.
// Residual gap, left as documented rather than fixed (no further signal is
// available from this table): a same-uid IPv6-only `::` listener on the
// same port -- e.g. another of THIS harness's own processes, coincidentally
// racing the same port with `IPV6_V6ONLY` set -- still counts, since
// /proc/net/tcp6 cannot tell it apart from a real dual-stack one.
//
// Each row is a DISTINCT socket with its own inode column (the last field),
// so more than one ELIGIBLE row for the same port means more than one live
// listener holds it right now, whether or not they are in the same
// SO_REUSEPORT group. Takes the table's TEXT, not a path, so it is
// exercisable directly with synthetic tables, independent of the real
// /proc filesystem.
int count_listeners_on_port(const std::string& tcp_table, uint16_t port, uid_t uid) {
    char port_hex[8];
    std::snprintf(port_hex, sizeof(port_hex), "%04X", port);
    const std::string uid_str = std::to_string(uid);
    // /proc/net/tcp: 8 hex digits (32-bit IPv4 address).
    static const char* const kIpv4Eligible[] = {"00000000", "0100007F"};
    // /proc/net/tcp6: 32 hex digits (128-bit IPv6 address), the wildcard
    // `::` and the IPv4-mapped `::ffff:127.0.0.1` (verified against a live
    // /proc/net/tcp6 loopback listener).
    static const char* const kIpv6Eligible[] = {"00000000000000000000000000000000",
                                                "0000000000000000FFFF00000100007F"};
    int count = 0;
    std::istringstream lines(tcp_table);
    std::string line;
    bool skipped_header = false;
    while (std::getline(lines, line)) {
        if (!skipped_header) {
            skipped_header = true;
            continue;
        }
        std::istringstream fields(line);
        std::string sl, local_address, rem_address, st, tx_rx, tr_tm, retrnsmt, row_uid;
        if (!(fields >> sl >> local_address >> rem_address >> st >> tx_rx >> tr_tm >> retrnsmt >>
              row_uid))
            continue;
        if (st != "0A") continue;
        if (row_uid != uid_str) continue;
        const size_t colon = local_address.rfind(':');
        if (colon == std::string::npos) continue;
        std::string local_port =
            local_address.substr(::rut::test::checked_test_sum<unsigned long>(colon, 1));
        std::string local_addr = local_address.substr(0, colon);
        std::transform(
            local_port.begin(), local_port.end(), local_port.begin(), [](unsigned char c) {
                return static_cast<char>(std::toupper(c));
            });
        std::transform(
            local_addr.begin(), local_addr.end(), local_addr.begin(), [](unsigned char c) {
                return static_cast<char>(std::toupper(c));
            });
        if (local_port != port_hex) continue;
        const char* const* eligible = nullptr;
        size_t eligible_count = 0;
        if (local_addr.size() == 8) {
            eligible = kIpv4Eligible;
            eligible_count = sizeof(kIpv4Eligible) / sizeof(kIpv4Eligible[0]);
        } else if (local_addr.size() == 32) {
            eligible = kIpv6Eligible;
            eligible_count = sizeof(kIpv6Eligible) / sizeof(kIpv6Eligible[0]);
        } else {
            continue;
        }
        for (::safecpp::range_int<0> i; i < eligible_count; ++i) {
            if (local_addr == eligible[i.index()]) {
                rut::test::add_test_count(count);
                break;
            }
        }
    }
    return count;
}

// Live counterpart: sums count_listeners_on_port() over the real
// /proc/net/tcp and /proc/net/tcp6 tables (a dual-stack socket appears in
// exactly one of the two, never both, so this never double-counts a single
// listener), restricted to `uid`. Either table being missing or unreadable
// (no /proc, a restrictive sandbox) contributes 0 rather than failing
// outright -- every caller only ever treats a count ABOVE the one listener
// it expects as a signal, so undercounting here can only make the check
// silently pass, never falsely trigger a retry.
//
// Round-19 review, "Count Envoy listeners using the container's UID": `uid`
// is the uid of the process a caller is actually checking for, NOT
// necessarily this harness's own getuid() -- EnvoyInstance::launch() runs
// the Envoy container with `ENVOY_UID=0` regardless of which uid this
// harness itself runs as (`--network host` means the container's listener
// is directly visible in the HOST's /proc/net/tcp[6], attributed to uid 0),
// so a caller checking an Envoy listener must pass `kEnvoyContainerUid`
// (below), while one checking a `rut` listener (a plain host process, not a
// container) passes `getuid()`.
int count_listeners_on_port(uint16_t port, uid_t uid) {
    return rut::test::checked_test_sum<int>(
        count_listeners_on_port(read_file_contents("/proc/net/tcp"), port, uid),
        count_listeners_on_port(read_file_contents("/proc/net/tcp6"), port, uid));
}

// The uid EnvoyInstance::launch() always runs the container as, regardless
// of this harness process's own uid (see the comment above).
constexpr uid_t kEnvoyContainerUid = 0;

// Polls `port` until a TCP connect succeeds, failing early (without waiting
// out `timeout_ms`) if `proc`'s child has already exited -- shared by the
// Envoy and RUT readiness waits below (PR 6 adds the RUT side; `EnvoyInstance`
// already carried this exact loop for PR 2, inlined here so both instance
// types share one implementation).
template <typename ProcessInstance>
bool wait_ready_process(uint16_t port,
                        ProcessInstance& proc,
                        int timeout_ms,
                        const char* exited_early_message,
                        const char* timed_out_message,
                        std::string* error) {
    const int64_t deadline = deadline_after_ms(timeout_ms);
    while (now_ms() < deadline) {
        if (proc.pid > 0) {
            int status = 0;
            const pid_t waited = waitpid(proc.pid, &status, WNOHANG);
            if (waited == proc.pid) {
                proc.pid = -1;
                *error = exited_early_message;
                return false;
            }
        }
        if (tcp_port_open(port)) return true;
        struct timespec ts{0, 50'000'000};
        nanosleep(&ts, nullptr);
    }
    *error = timed_out_message;
    return false;
}

bool wait_ready(uint16_t port, EnvoyInstance& envoy, int timeout_ms, std::string* error) {
    return wait_ready_process(port,
                              envoy,
                              timeout_ms,
                              "docker run exited before Envoy became ready",
                              "timed out waiting for Envoy to accept connections",
                              error);
}

// wait_ready() only proves that *some* process is now accepting connections
// on `port`; it does not prove that process is the Envoy container this
// harness just launched. When another process wins the bind race for a
// probe-allocated listener port, that foreign socket can already be open
// (satisfying tcp_port_open()) before Envoy's own doomed bind attempt inside
// the container finishes failing and the docker child exits to report the
// collision, so wait_ready() can return true for an unrelated listener and
// bypass launch_envoy_with_port_retry()'s EADDRINUSE-retry branch entirely
// (round-7 review, "readiness may observe a foreign listener").
//
// A fixed grace period on its own is not enough to rule that out (round-8
// review, "Verify listener ownership instead of timing process liveness"):
// a cold or loaded `docker run` can take longer than any fixed grace period
// to reach Envoy's own failed bind and exit, so the foreign listener's
// process being merely *alive* through the grace period proves nothing
// about who owns `port`. The liveness recheck below stays as a cheap first
// step (a child that has already exited certainly never owned the port),
// but real confirmation comes from the protocol: probe_confirms_envoy_
// ownership() is retried until it succeeds, the tracked child exits, or the
// overall readiness deadline passes. A foreign listener that answers
// differently (or not at all) never confirms, and a child that exits while
// probing is caught immediately instead of waiting out the full deadline.
bool wait_ready_and_confirm_ownership(uint16_t port,
                                      EnvoyInstance& envoy,
                                      int timeout_ms,
                                      int grace_ms,
                                      std::string* error,
                                      bool* reuseport_collision = nullptr) {
    const int64_t deadline = deadline_after_ms(timeout_ms);
    if (!wait_ready(port, envoy, timeout_ms, error)) return false;

    // Cheap first step: a child that already exited never owned `port`.
    struct timespec grace{::safecpp::divide_const<1000>(grace_ms),
                          ::rut::test::checked_test_product<long>(
                              ::safecpp::remainder_const<1000>(grace_ms), 1'000'000)};
    nanosleep(&grace, nullptr);
    if (envoy.pid > 0) {
        int status = 0;
        const pid_t waited = waitpid(envoy.pid, &status, WNOHANG);
        if (waited == envoy.pid) {
            envoy.pid = -1;
            *error =
                "docker run exited shortly after the listener port opened; a different "
                "process likely won the bind race";
            return false;
        }
    }

    // Real confirmation: the protocol-level probe, retried within the
    // overall readiness deadline. The probe alone is not launch-specific --
    // any Envoy-like process answering on `port` produces the same reply
    // (round-9 review, "Use a launch-specific listener ownership
    // challenge") -- so a probe success is only provisional until this
    // launched child's own captured log also reports having finished
    // startup as the owner of its listeners (envoy_log_confirms_listener()).
    // A foreign listener that happens to answer like Envoy therefore still
    // fails here, because nothing ever writes that line into *our* child's
    // log file.
    std::string probe_error;
    for (;;) {
        if (envoy.pid > 0) {
            int status = 0;
            const pid_t waited = waitpid(envoy.pid, &status, WNOHANG);
            if (waited == envoy.pid) {
                envoy.pid = -1;
                *error = "docker run exited while confirming listener ownership";
                return false;
            }
        }
        if (probe_confirms_envoy_ownership(port, 1000, &probe_error) &&
            envoy_log_confirms_listener(read_file_contents(envoy.log_path))) {
            // Round-12 review, "Detect concurrent SO_REUSEPORT owners before
            // accepting readiness": both the protocol probe and the log
            // confirmation just above can be satisfied identically by a
            // second, real listener sharing this exact port -- see
            // count_listeners_on_port()'s comment. Exactly one LISTEN row
            // for `port` is the healthy case (this launch's own listener);
            // more than one means a co-owner exists right now. Checked
            // against `kEnvoyContainerUid`, not this harness's own uid
            // (round-19 review, "Count Envoy listeners using the
            // container's UID"): EnvoyInstance::launch() always runs the
            // container as uid 0.
            if (count_listeners_on_port(port, kEnvoyContainerUid) > 1) {
                if (reuseport_collision != nullptr) *reuseport_collision = true;
                *error = "more than one LISTEN socket is bound to port " + std::to_string(port) +
                         " (a concurrent process shares it, e.g. via SO_REUSEPORT); a different "
                         "process likely raced this port";
                return false;
            }
            return true;
        }
        if (now_ms() >= deadline) {
            *error =
                "timed out confirming listener ownership (protocol probe and/or launch-specific "
                "log evidence never both succeeded): " +
                probe_error;
            return false;
        }
        struct timespec retry_ts{0, 50'000'000};
        nanosleep(&retry_ts, nullptr);
    }
}

// Polls until `port` stops accepting connections (or `timeout_ms` elapses),
// returning the final observation either way. Used between the Envoy and RUT
// phases of `--pair-milestone-s`: both sides listen on the SAME port in
// sequence, so the harness must see Envoy's listener actually go away before
// starting `rut` on it.
bool wait_port_closed(uint16_t port, int timeout_ms) {
    const int64_t deadline = deadline_after_ms(timeout_ms);
    do {
        if (!tcp_port_open(port)) return true;
        struct timespec ts{0, 50'000'000};
        nanosleep(&ts, nullptr);
    } while (now_ms() < deadline);
    return !tcp_port_open(port);
}

// ── RUT process management (PR 6) ───────────────────────────────────────

// Launches the real `rut` binary (built by this repo, not a container) on
// the listener/upstream ports baked into `rut_source_path` by
// `rut-envoy-convert`. Mirrors `EnvoyInstance` above: fork/exec, redirect
// stdio to a log file, SIGTERM-then-SIGKILL teardown with reaping.
struct RutInstance {
    pid_t pid = -1;
    std::string log_path;
    // Set by stop() when the child had already exited on its own -- a crash
    // or unexpected exit, not our SIGTERM/SIGKILL -- before this call sent
    // it any signal. A caller that sees this after a run must treat the
    // whole result as a failure: byte comparisons collected up to that point
    // prove nothing about a binary that has since crashed.
    bool exited_unexpectedly = false;
    std::string unexpected_exit_description;

    bool launch(const std::string& rut_binary,
                const std::string& rut_source_path,
                const std::string& backend = "") {
        // rut <source.rut> --shards 1 --no-pin --drain 0 [--backend <backend>]
        //
        // No CLI port override is passed: the listener port comes from
        // the `listen :<port>` line `rut-envoy-convert` already baked
        // into `rut_source_path` from the SAME bootstrap Envoy is (or
        // was) serving (envoy-pr-plan.md PR 6: "pass only what is
        // required"). `--drain 0` skips the graceful drain window on
        // SIGTERM: this harness always stops `rut` with no in-flight
        // connections, so the only effect of a nonzero drain here is
        // teardown latency (tests/test_nginx_differential.cc uses the
        // same flag for the same reason).
        //
        // Built before fork(): see build_argv()'s comment (round-3 review,
        // "Build the Docker argv before entering the fork child"). The
        // recording upstream's accept thread and the Envoy/RUT readiness
        // polling loop already running by the time callers reach this are
        // exactly the kind of concurrent activity that makes post-fork
        // allocation unsafe.
        std::vector<std::string> argv = {
            rut_binary, rut_source_path, "--shards", "1", "--no-pin", "--drain", "0"};
        if (!backend.empty()) {
            argv.push_back("--backend");
            argv.push_back(backend);
        }
        const std::vector<char*> args = build_argv(argv);
        pid = fork();
        if (pid < 0) return false;
        if (pid == 0) {
            const int log_fd = open(log_path.c_str(), O_CREAT | O_TRUNC | O_WRONLY, 0644);
            if (log_fd >= 0) {
                dup2(log_fd, STDOUT_FILENO);
                dup2(log_fd, STDERR_FILENO);
                if (log_fd > STDERR_FILENO) close(log_fd);
            }
            execv(args[0], args.data());
            _exit(127);
        }
        return true;
    }

    // Returns false iff the child had already exited by itself before this
    // call sent it any signal -- an unexpected exit (crash or otherwise)
    // that `exited_unexpectedly` / `unexpected_exit_description` describe.
    // Returns true when there was nothing to stop, or when the child ended
    // because of the SIGTERM/SIGKILL sent here (an intentional teardown).
    bool stop() {
        if (pid <= 0) return true;
        siginfo_t status{};
        // Check before signaling: if the child is already a zombie here, it
        // exited on its own, not because we asked it to.
        const pid_t precheck = wait_child_exit(pid, status, WNOHANG);
        if (precheck == pid) {
            exited_unexpectedly = true;
            unexpected_exit_description = describe_wait_status(status);
            pid = -1;
            return false;
        }
        if (precheck < 0 && errno == ECHILD) {
            // Round-11 review, "Handle ECHILD before signaling the stored
            // PID": mirrors the identical fix in `EnvoyInstance::stop()`
            // (same file) -- `pid` is no longer a child of this process,
            // already reaped by another caller before this call ever ran,
            // or (worse) recycled by the OS for an unrelated live process
            // since. Return before ever reaching kill() below rather than
            // risk signaling an unrelated process because its PID number
            // happens to match a stale value here.
            exited_unexpectedly = true;
            unexpected_exit_description =
                "already reaped or no longer a child process (ECHILD) before this call could "
                "signal it";
            pid = -1;
            return false;
        }
        // Round-10 review, "Do not infer SIGTERM delivery from kill
        // success": kill(pid, SIGTERM) succeeding does not prove `pid` was
        // alive when the signal arrived -- POSIX kill() also succeeds
        // against an unreaped zombie (verified: a zombie still accepts a
        // signal with rc==0, it just has no effect), so a child that exited
        // on its own in the gap between the precheck above and the kill()
        // call below would still make kill() "succeed" and the reap loop
        // below still observe a clean-looking exit 0, exactly the false
        // "clean teardown" round-9's `term_sent` check was meant to catch.
        // Narrow the gap as far as the kernel allows: waitid(WNOHANG |
        // WNOWAIT) reports an already-exited (zombie) child WITHOUT
        // consuming its wait status, so a positive result here can still be
        // reaped normally afterward. If `pid` is already a zombie at this
        // exact point, it did not die because of a signal this call sent
        // (nothing has been sent yet) -- do not signal it at all, reap it
        // directly, and report the unexpected early exit. `si_pid` must be
        // zeroed first: waitid() returns 0 with an unspecified/unset
        // `siginfo_t` when WNOHANG finds nothing, not just when it finds a
        // match (verified: `si_pid` reads 0 in the no-match case).
        //
        // The remaining window cannot be closed this way: a child that
        // exits between this waitid() check and the kill(pid, SIGTERM) call
        // two lines below is indistinguishable from one that was already a
        // zombie right up until that instant, because POSIX gives no way to
        // learn a process's exit status ahead of actually reaping it, and
        // reaping it here would remove the evidence the reap loop below
        // needs to classify how it ended. This is documented and left as a
        // residual TOCTOU rather than "fixed": its worst-case effect (an
        // unexpected RUT exit in that instant being misreported as clean)
        // is independently bounded by two things a mid-teardown crash would
        // almost always also disturb -- rut_log_confirms_listener()'s
        // launch-time evidence has nothing to do with shutdown and would not
        // catch it, but the pair harness's transcript-completeness checks
        // (validate_pair_results()/fill_upstream_bytes()) require every
        // asserted case's exchange to have already completed before stop()
        // is ever called, so a `rut` that crashes in this exact instant, as
        // opposed to sometime during the run, has no in-flight evidence left
        // to corrupt.
        siginfo_t zombie_info{};
        if (wait_child_exit(pid, zombie_info, WNOHANG | WNOWAIT) == pid) {
            siginfo_t reap_status{};
            pid_t reap_waited;
            while ((reap_waited = wait_child_exit(pid, reap_status, 0)) < 0 && errno == EINTR) {
            }
            exited_unexpectedly = true;
            // Sweep-14 review, "Reject capture when waitpid did not reap the
            // child": this branch already unconditionally reports an
            // unexpected exit regardless of what `reap_status` holds, so the
            // verdict here was never wrong -- but waitid() just above only
            // confirms a reapable zombie WITHOUT actually consuming it
            // (WNOWAIT), and if this blocking waitpid() somehow still fails
            // (e.g. ECHILD, in the vanishingly unlikely event something else
            // reaped it in between), `reap_status` stays zero-initialized,
            // which describe_wait_status() would print as a fabricated
            // "exited 0" instead of admitting nothing was actually reaped.
            unexpected_exit_description = reap_waited == pid
                                              ? describe_wait_status(reap_status)
                                              : "no child status could be reaped (waitid "
                                                "failed, e.g. ECHILD)";
            pid = -1;
            return false;
        }
        // Round-9 review, "Require SIGTERM delivery before accepting a clean
        // RUT exit": record whether the signal actually reached a still-
        // extant process. kill() fails with ESRCH once `pid` has already
        // been reaped out from under this call (nothing but this function
        // ever reaps it, but the precheck above cannot rule out every gap,
        // e.g. if some future caller reaps it independently); a reaped
        // exit-0-shaped status that this call never actually delivered a
        // signal for must not be trusted as an intentional teardown,
        // mirroring EnvoyInstance::stop()'s `term_sent`.
        const bool term_sent = kill(pid, SIGTERM) == 0;
        const int64_t deadline = deadline_after_ms(5000);
        bool escalated = false;
        // Sweep-13 review, "Reject teardown when no child status was
        // reaped": tracks whether a waitid() call in this loop actually
        // reaped `status`, as opposed to merely exiting the loop. `status`
        // was zero-initialized above and is otherwise never written except
        // by a successful reap; without this, a `waited < 0` failure (most
        // commonly ECHILD when this process has inherited SIGCHLD as
        // SIG_IGN, or otherwise has children auto-reaped, so the kernel
        // reaps `pid` out from under every waitpid() call here the instant
        // it exits) fell through to the `clean` check below with `status`
        // still zero -- and WIFEXITED(0)/WEXITSTATUS(0) decode a
        // zero-initialized status as "exited 0" indistinguishably from a
        // real one, so a child that actually crashed, or never even
        // received the SIGTERM this call thinks it sent, could still be
        // reported as a clean teardown.
        bool reaped = false;
        for (;;) {
            const pid_t waited = wait_child_exit(pid, status, WNOHANG);
            if (waited == pid) {
                reaped = true;
                break;
            }
            if (waited < 0 && errno != EINTR) {
                // No status was ever reaped here (see the comment above);
                // `reaped` stays false and `status` must not be trusted.
                break;
            }
            if (now_ms() >= deadline) {
                kill(pid, SIGKILL);
                escalated = true;
                pid_t reap_waited;
                while ((reap_waited = wait_child_exit(pid, status, 0)) < 0 && errno == EINTR) {
                }
                reaped = (reap_waited == pid);
                break;
            }
            struct timespec ts{0, 10'000'000};
            nanosleep(&ts, nullptr);
        }
        pid = -1;
        // Round-6 review, "Verify the status reaped after signaling RUT":
        // the precheck above only catches a child that had ALREADY exited
        // before stop() sent it any signal. A child that dies during the
        // TOCTOU window between that precheck and `kill(pid, SIGTERM)` right
        // above is a still-open gap: a zombie process still accepts (and
        // silently no-ops) a kill(), so the `waitpid(..., WNOHANG)` loop
        // just reaped above would otherwise be trusted as evidence of a
        // clean, intentional teardown regardless of what actually killed the
        // child. Verify the reaped status matches the teardown THIS call
        // actually performed: rut blocks SIGTERM/SIGINT and exits via a
        // normal `return` from `main` once it observes one (src/main.cc,
        // `sigwait`/`sigtimedwait` loop), so a SIGTERM that sufficed must
        // produce a plain exit 0; a SIGTERM that did not (this call
        // escalated to SIGKILL) must produce death by exactly that signal.
        // Anything else -- a crash signal, a nonzero exit, escaping SIGKILL,
        // a plain exit 0 this call never actually signaled (`term_sent`
        // false), or no status reaped at all -- is unexpected, however it
        // was (or was not) reaped.
        const bool clean =
            reaped &&
            (escalated ? (status.si_code == CLD_KILLED && status.si_status == SIGKILL)
                       : (term_sent && status.si_code == CLD_EXITED && status.si_status == 0));
        if (!clean) {
            exited_unexpectedly = true;
            unexpected_exit_description =
                reaped ? describe_wait_status(status)
                       : "no child status could be reaped (waitid failed, e.g. ECHILD)";
            return false;
        }
        return true;
    }

    ~RutInstance() { stop(); }
};

bool wait_ready(uint16_t port, RutInstance& rut, int timeout_ms, std::string* error) {
    return wait_ready_process(port,
                              rut,
                              timeout_ms,
                              "rut exited before it became ready",
                              "timed out waiting for rut to accept connections",
                              error);
}

void dump_rut_log(const std::string& path) {
    std::ifstream in(path);
    if (!in) return;
    std::cerr << "---- rut log (" << path << ") ----\n" << in.rdbuf() << "\n---- end log ----\n";
}

// ── Converter invocation (PR 6) ──────────────────────────────────────────

// Runs `rut-envoy-convert --format bootstrap-json <bootstrap_path>`,
// redirecting stdout to `out_rut_path` and capturing stderr into
// `*stderr_out`. Returns true only on exit 0 with a stderr that is empty or
// consists solely of `warning:` lines (the converter warns, per the #692
// review, that Rut does not enforce the cluster's connect_timeout; any other
// stderr text is a conversion failure). Both --self-test's RUT pass and
// --pair-milestone-s rely on this; the caller prints `*stderr_out` on
// failure.
bool converter_stderr_is_warnings_only(const std::string& text) {
    size_t pos = 0;
    while (pos < text.size()) {
        const size_t end = text.find('\n', pos);
        const std::string line = text.substr(
            pos,
            end == std::string::npos ? std::string::npos
                                     : rut::test::checked_test_difference<size_t>(end, pos));
        if (!line.empty() && line.rfind("warning: ", 0) != 0) return false;
        if (end == std::string::npos) break;
        pos = rut::test::checked_test_sum<size_t>(end, 1u);
    }
    return true;
}

bool run_converter_to_file(const std::string& converter_binary,
                           const std::string& bootstrap_path,
                           const std::string& out_rut_path,
                           std::string* stderr_out) {
    const std::string stderr_path = out_rut_path + ".stderr";
    // Built before fork(): see build_argv()'s comment (round-3 review,
    // "Build the Docker argv before entering the fork child").
    std::vector<std::string> argv = {
        converter_binary, "--format", "bootstrap-json", bootstrap_path};
    const std::vector<char*> args = build_argv(argv);
    const pid_t child = fork();
    if (child < 0) return false;
    if (child == 0) {
        const int out_fd = open(out_rut_path.c_str(), O_CREAT | O_TRUNC | O_WRONLY, 0644);
        const int err_fd = open(stderr_path.c_str(), O_CREAT | O_TRUNC | O_WRONLY, 0644);
        if (out_fd >= 0) dup2(out_fd, STDOUT_FILENO);
        if (err_fd >= 0) dup2(err_fd, STDERR_FILENO);
        if (out_fd > STDERR_FILENO) close(out_fd);
        if (err_fd > STDERR_FILENO) close(err_fd);
        execv(args[0], args.data());
        _exit(127);
    }
    int status = 0;
    const int64_t deadline_ms = deadline_after_ms(10'000);
    for (;;) {
        const pid_t waited = waitpid(child, &status, WNOHANG);
        if (waited == child) break;
        if (waited < 0 && errno == EINTR) continue;
        if (waited < 0) {
            unlink(stderr_path.c_str());
            return false;
        }
        if (now_ms() >= deadline_ms) {
            kill(child, SIGKILL);
            while (waitpid(child, &status, 0) < 0 && errno == EINTR) {
            }
            unlink(stderr_path.c_str());
            return false;
        }
        struct timespec ts{0, 5'000'000};
        nanosleep(&ts, nullptr);
    }
    {
        std::ifstream in(stderr_path);
        if (in) {
            std::ostringstream ss;
            ss << in.rdbuf();
            *stderr_out = ss.str();
        }
    }
    unlink(stderr_path.c_str());
    return WIFEXITED(status) && WEXITSTATUS(status) == 0 &&
           converter_stderr_is_warnings_only(*stderr_out);
}

// ── Bootstrap template ──────────────────────────────────────────────────

// The milestone-S bootstrap (docs/envoy-converter.md, "milestone-S";
// tests/test_envoy_convert.cc's `milestone_s_json`), with the listener and
// upstream endpoint ports left as placeholders so this harness can bind
// loopback ephemeral ports per run. This is also the exact bootstrap #700's
// pair mode feeds to `rut-envoy-convert`, whose converter on this branch's
// ancestry does not lower direct_response routes or multi-route lists --
// so, unlike an earlier version of the ownership probe above, this bootstrap
// is never modified to support it (round-8 review, "adding a
// direct_response route ... changes the milestone-S bootstrap itself").
const char kBootstrapTemplate[] = R"json({
"static_resources": {
"listeners": [{
"name": "ingress",
"address": {"socket_address": {"address": "0.0.0.0", "port_value": %LISTEN_PORT%}},
"filter_chains": [{"filters": [{
"name": "envoy.filters.network.http_connection_manager",
"typed_config": {
"@type": "type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager",
"stat_prefix": "ingress",
"codec_type": "HTTP1",
"generate_request_id": false,
"route_config": {"name": "local", "virtual_hosts": [{
"name": "all",
"domains": ["*"],
"routes": [{"match": {"prefix": "/"}, "route": {"cluster": "backend", "timeout": "0s"}}]
}]},
"http_filters": [{"name": "envoy.filters.http.router",
"typed_config": {"@type": "type.googleapis.com/envoy.extensions.filters.http.router.v3.Router", "suppress_envoy_headers": true}}]
}}]}]
}],
"clusters": [{
"name": "backend",
"type": "STATIC",
"connect_timeout": "5s",
"load_assignment": {"cluster_name": "backend", "endpoints": [{"lb_endpoints": [{
"endpoint": {"address": {"socket_address": {"address": "127.0.0.1", "port_value": %UPSTREAM_PORT%}}}
}]}]}
}]
}
})json";

void replace_all(std::string* text, const std::string& from, const std::string& to) {
    size_t pos = 0;
    while ((pos = text->find(from, pos)) != std::string::npos) {
        text->replace(pos, from.size(), to);
        rut::test::add_test_count(pos, to.size());
    }
}

std::string render_bootstrap(uint16_t listen_port,
                             uint16_t upstream_port,
                             const std::string& bootstrap_template = kBootstrapTemplate) {
    std::string text = bootstrap_template;
    replace_all(&text, "%LISTEN_PORT%", std::to_string(listen_port));
    replace_all(&text, "%UPSTREAM_PORT%", std::to_string(upstream_port));
    return text;
}

bool write_file_mode(const std::string& path, const std::string& contents, mode_t mode) {
    const int fd = open(path.c_str(), O_CREAT | O_TRUNC | O_WRONLY, mode);
    if (fd < 0) return false;
    size_t offset = 0;
    bool wrote_ok = true;
    while (offset < contents.size()) {
        const ssize_t n =
            write(fd,
                  contents.data() + offset,
                  rut::test::checked_test_difference<size_t>(contents.size(), offset));
        if (n > 0) {
            rut::test::add_test_count(offset, n);
            continue;
        }
        if (n < 0 && errno == EINTR) continue;
        wrote_ok = false;
        break;
    }
    close(fd);
    return wrote_ok;
}

std::string make_temp_dir(const char* prefix) {
    std::string pattern = std::string("/tmp/") + prefix + "-XXXXXX";
    std::vector<char> buf(pattern.begin(), pattern.end());
    buf.push_back('\0');
    if (mkdtemp(buf.data()) == nullptr) return {};
    return std::string(buf.data());
}

// Recursively removes `path` (best-effort; errors are ignored since this is
// only ever cleanup, with no good way to surface a failure). Every directory
// this harness creates via make_temp_dir()/TempDir is flat -- at most a
// handful of regular files (bootstrap.json, envoy-attemptN.log,
// transcript.inc) directly inside it -- but this recurses anyway so it stays
// correct if that ever changes.
void remove_dir_recursive(const std::string& path) {
    DIR* dir = opendir(path.c_str());
    if (dir != nullptr) {
        struct dirent* entry = nullptr;
        while ((entry = readdir(dir)) != nullptr) {
            const std::string name = entry->d_name;
            if (name == "." || name == "..") continue;
            std::string child = path;
            child += "/";
            child += name;
            struct stat st{};
            if (lstat(child.c_str(), &st) != 0) continue;
            if (S_ISDIR(st.st_mode)) {
                remove_dir_recursive(child);
            } else {
                unlink(child.c_str());
            }
        }
        closedir(dir);
    }
    rmdir(path.c_str());
}

// Process-local record of every directory a TempDir below has ever created,
// in creation order. Round-18 review, "Scope leak cleanup to directories
// created by this process": a self-test checking "did TempDir clean up
// after itself" used to diff /tmp against a shared naming prefix, which
// misattributes another CONCURRENT `test_envoy_differential --self-test`
// invocation's own (still very much alive) directories as leaks belonging
// to THIS process, and then deletes them out from under it. Recording the
// exact paths this process itself created -- and checking only those --
// makes the leak check immune to whatever else is happening in the shared
// /tmp at the same time.
std::mutex g_temp_dir_registry_mu;
std::vector<std::string> g_temp_dir_registry;

// Whether RUT_ENVOY_KEEP_TMP=1 diagnostics mode is active in the current
// environment. A free function (rather than a TempDir-private static) so
// self_test_no_binary_self_test_leaves_no_temp_dirs() below can honor the
// exact same setting TempDir itself checks (round-21 review, "Honor
// RUT_ENVOY_KEEP_TMP in the leak self-test").
bool rut_envoy_keep_tmp_enabled() {
    const char* v = getenv("RUT_ENVOY_KEEP_TMP");
    return v != nullptr && std::string(v) == "1";
}

// RAII owner of a make_temp_dir() directory: removes it (and everything the
// harness wrote inside it) on destruction, unless RUT_ENVOY_KEEP_TMP=1 is
// set in the environment to keep it around for diagnostics (round-15
// review, "Remove temporary harness directories after each run") -- every
// make_temp_dir() call site previously leaked its directory forever, so
// long-lived or repeated local/CI runs accumulated /tmp/rut-envoy-* entries
// without bound.
class TempDir {
public:
    explicit TempDir(const char* prefix) : path_(make_temp_dir(prefix)) {
        if (!path_.empty()) {
            std::lock_guard<std::mutex> lock(g_temp_dir_registry_mu);
            g_temp_dir_registry.push_back(path_);
        }
    }

    TempDir(const TempDir&) = delete;
    TempDir& operator=(const TempDir&) = delete;
    TempDir(TempDir&&) = delete;
    TempDir& operator=(TempDir&&) = delete;

    ~TempDir() {
        if (path_.empty() || rut_envoy_keep_tmp_enabled()) return;
        remove_dir_recursive(path_);
    }

    const std::string& path() const { return path_; }
    bool empty() const { return path_.empty(); }

private:
    std::string path_;
};

// ── Case table ───────────────────────────────────────────────────────────

struct CaseSpec {
    const char* name;
    std::string client_bytes;
    bool is_head;
    std::string upstream_path;   // key for the recording upstream's reply table
    std::string upstream_reply;  // exact bytes the recording upstream sends back
};

constexpr char kHost[] = "Host: client.example\r\n";

std::vector<CaseSpec> run1_cases() {
    const std::string smoke_reply =
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 5\r\n"
        "X-Upstream-Case: Yes\r\n\r\nhello";
    std::vector<CaseSpec> cases;
    cases.push_back({"get_smoke",
                     "GET /smoke?q=1 HTTP/1.1\r\nHost: client.example\r\nUser-Agent: rut-diff/1\r\n"
                     "X-Mixed-Case: Value\r\nAccept: */*\r\n\r\n",
                     false,
                     "/smoke",
                     smoke_reply});
    cases.push_back({"get_upstream_date_server",
                     "GET /date HTTP/1.1\r\nHost: client.example\r\nUser-Agent: rut-diff/1\r\n"
                     "X-Mixed-Case: Value\r\nAccept: */*\r\n\r\n",
                     false,
                     "/date",
                     "HTTP/1.1 200 Fine\r\nX-First: 1\r\nDate: Mon, 01 Jan 2024 00:00:00 GMT\r\n"
                     "Server: origin/1.0\r\nContent-Length: 2\r\n\r\nok"});
    cases.push_back({"get_client_close",
                     "GET /close HTTP/1.1\r\nHost: client.example\r\nUser-Agent: rut-diff/1\r\n"
                     "X-Mixed-Case: Value\r\nAccept: */*\r\nConnection: close\r\n\r\n",
                     false,
                     "/close",
                     smoke_reply});
    cases.push_back({"get_hop_by_hop",
                     "GET /hop HTTP/1.1\r\nHost: client.example\r\nUser-Agent: rut-diff/1\r\n"
                     "X-Mixed-Case: Value\r\nAccept: */*\r\n"
                     "Connection: keep-alive, X-Drop-Me\r\nKeep-Alive: timeout=5\r\n"
                     "Proxy-Connection: keep-alive\r\nTE: trailers\r\nX-Drop-Me: 1\r\n"
                     "X-Forwarded-Proto: https\r\n\r\n",
                     false,
                     "/hop",
                     smoke_reply});
    cases.push_back({"head_smoke",
                     std::string("HEAD /head HTTP/1.1\r\n") + kHost + "\r\n",
                     true,
                     "/head",
                     "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n"});
    cases.push_back(
        {"post_fixed",
         std::string("POST /upload HTTP/1.1\r\n") + kHost + "Content-Length: 4\r\n\r\nabcd",
         false,
         "/upload",
         "HTTP/1.1 201 Created\r\nContent-Length: 0\r\n\r\n"});
    cases.push_back({"trace",
                     std::string("TRACE /trace HTTP/1.1\r\n") + kHost + "\r\n",
                     false,
                     "/trace",
                     "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"});
    cases.push_back({"options_star",
                     std::string("OPTIONS * HTTP/1.1\r\n") + kHost + "\r\n",
                     false,
                     "*",
                     smoke_reply});
    cases.push_back({"connect_authority",
                     "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n",
                     false,
                     "example.com:443",
                     smoke_reply});
    // Record-only (not in kAssertedCaseNames) on this branch: a client-forged
    // `X-Envoy-Internal: true` and an `X-Forwarded-Client-Cert` header must
    // never reach the upstream. Envoy removes both unconditionally for this
    // milestone config (`ConnectionManagerUtility::mutateRequestHeaders`:
    // `removeEnvoyInternalRequest()` with `internal_request` always false,
    // and `forward_client_cert_details` defaulting to SANITIZE), so its
    // recorded upstream bytes are the assertion the pair comparison checks
    // RUT against. PR #696's round-7 fix strips both on the RUT side; until
    // it cascades to this branch RUT still forwards them, so these two are
    // expected to MISMATCH on upstream bytes and stay record-only rather than
    // asserted (promote once a pinned-Envoy CI run shows them equal).
    cases.push_back({"get_forged_envoy_internal",
                     "GET /internal HTTP/1.1\r\nHost: client.example\r\nUser-Agent: rut-diff/1\r\n"
                     "X-Envoy-Internal: true\r\nAccept: */*\r\n\r\n",
                     false,
                     "/internal",
                     smoke_reply});
    cases.push_back({"get_forged_xfcc",
                     "GET /xfcc HTTP/1.1\r\nHost: client.example\r\nUser-Agent: rut-diff/1\r\n"
                     "X-Forwarded-Client-Cert: Hash=deadbeef;Subject=\"CN=forged\"\r\n"
                     "Accept: */*\r\n\r\n",
                     false,
                     "/xfcc",
                     smoke_reply});
    // Record-only (not in kAssertedCaseNames), alongside the two forged-header
    // cases above: a client-supplied `X-Envoy-External-Address: 10.0.0.1`.
    // PR #696 round-8 (fix ID4) makes RUT strip this header unconditionally
    // before forwarding. Codex's review there claimed Envoy strips a
    // client-supplied value here too, but a worker who checked Envoy
    // v1.39.1's `ConnectionManagerUtility::mutateRequestHeaders()` for this
    // milestone's exact shape (`use_remote_address: false`) found Envoy does
    // NOT remove a client-supplied value in that configuration -- contradicting
    // the Codex claim. This case exists to record what the pinned Envoy
    // image's recorded upstream bytes actually show, which will settle the
    // disagreement once a pinned-Envoy CI run captures it; until then it
    // stays record-only and is expected to diverge (RUT strips the header,
    // while Envoy's recorded behavior may forward it unchanged). The matrix
    // row on PR #696 documents RUT's stripping as intentional Rut-side
    // hardening regardless of how this case's evidence settles.
    cases.push_back({"get_forged_envoy_external_address",
                     "GET /external-address HTTP/1.1\r\nHost: client.example\r\n"
                     "User-Agent: rut-diff/1\r\nX-Envoy-External-Address: 10.0.0.1\r\n"
                     "Accept: */*\r\n\r\n",
                     false,
                     "/external-address",
                     smoke_reply});
    // E1 HTTP/1.1 streaming & differential parity cases (asserted against
    // pinned Envoy v1.39.1 in --pair-milestone-s).
    cases.push_back({"e1_204_no_cl",
                     std::string("GET /e1/204-nocl HTTP/1.1\r\n") + kHost + "\r\n",
                     false,
                     "/e1/204-nocl",
                     "HTTP/1.1 204 Empty\r\nX-Tag: 204\r\n\r\n"});
    cases.push_back({"e1_204_cl_zero_stripped",
                     std::string("GET /e1/204-cl0 HTTP/1.1\r\n") + kHost + "\r\n",
                     false,
                     "/e1/204-cl0",
                     "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nX-Zero: 1\r\n\r\n"});
    cases.push_back({"e1_205_cl_zero",
                     std::string("GET /e1/205-cl0 HTTP/1.1\r\n") + kHost + "\r\n",
                     false,
                     "/e1/205-cl0",
                     "HTTP/1.1 205 Reset Content\r\nContent-Length: 0\r\n\r\n"});
    cases.push_back({"e1_304_no_cl",
                     std::string("GET /e1/304-nocl HTTP/1.1\r\n") + kHost + "\r\n",
                     false,
                     "/e1/304-nocl",
                     "HTTP/1.1 304 Cached\r\nETag: \"abc\"\r\n\r\n"});
    cases.push_back({"e1_304_with_metadata_cl",
                     std::string("GET /e1/304-cl HTTP/1.1\r\n") + kHost + "\r\n",
                     false,
                     "/e1/304-cl",
                     "HTTP/1.1 304 Not Modified\r\nETag: \"abc\"\r\nContent-Length: 128\r\n\r\n"});
    cases.push_back({"e1_chunked_single_coalesced",
                     std::string("GET /e1/chunked-single HTTP/1.1\r\n") + kHost + "\r\n",
                     false,
                     "/e1/chunked-single",
                     "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
                     "Transfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n"});
    cases.push_back({"e1_chunked_empty_body",
                     std::string("GET /e1/chunked-empty HTTP/1.1\r\n") + kHost + "\r\n",
                     false,
                     "/e1/chunked-empty",
                     "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"});
    cases.push_back(
        {"e1_chunked_client_close",
         std::string("GET /e1/chunked-close HTTP/1.1\r\n") + kHost + "Connection: close\r\n\r\n",
         false,
         "/e1/chunked-close",
         "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nhi\r\n0\r\n\r\n"});
    cases.push_back({"e1_interim_100_coalesced",
                     std::string("GET /e1/100-coalesced HTTP/1.1\r\n") + kHost + "\r\n",
                     false,
                     "/e1/100-coalesced",
                     "HTTP/1.1 100 Continue\r\n\r\n"
                     "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"});
    cases.push_back({"e1_resp_ows_trimmed",
                     std::string("GET /e1/ows HTTP/1.1\r\n") + kHost + "\r\n",
                     false,
                     "/e1/ows",
                     "HTTP/1.1 200 OK\r\nX-Padded: \t val \t \r\nContent-Length: 1\r\n\r\nx"});
    cases.push_back({"e1_resp_duplicate_custom_headers",
                     std::string("GET /e1/dup-custom HTTP/1.1\r\n") + kHost + "\r\n",
                     false,
                     "/e1/dup-custom",
                     "HTTP/1.1 200 OK\r\nSet-Cookie: a=1\r\nSet-Cookie: b=2\r\n"
                     "X-Multi: 1\r\nX-Multi: 2\r\nContent-Length: 2\r\n\r\nok"});
    cases.push_back({"e1_resp_hop_by_hop_stripped",
                     std::string("GET /e1/resp-hop HTTP/1.1\r\n") + kHost + "\r\n",
                     false,
                     "/e1/resp-hop",
                     "HTTP/1.1 200 OK\r\nConnection: keep-alive\r\nKeep-Alive: timeout=5\r\n"
                     "Proxy-Connection: keep-alive\r\nUpgrade: h2c\r\nX-Keep: yes\r\n"
                     "Content-Length: 2\r\n\r\nok"});
    cases.push_back({"e1_resp_server_overwrite_and_dedup",
                     std::string("GET /e1/server-dup HTTP/1.1\r\n") + kHost + "\r\n",
                     false,
                     "/e1/server-dup",
                     "HTTP/1.1 200 OK\r\nServer: origin-a\r\nX-Mid: 1\r\nServer: origin-b\r\n"
                     "Content-Length: 2\r\n\r\nok"});
    cases.push_back({"e1_resp_empty_reason",
                     std::string("GET /e1/empty-reason HTTP/1.1\r\n") + kHost + "\r\n",
                     false,
                     "/e1/empty-reason",
                     "HTTP/1.1 200 \r\nContent-Length: 2\r\n\r\nok"});
    cases.push_back({"e1_resp_te_and_trailer_headers",
                     std::string("GET /e1/te-trailer HTTP/1.1\r\n") + kHost + "\r\n",
                     false,
                     "/e1/te-trailer",
                     "HTTP/1.1 200 OK\r\nTrailer: X-Checksum\r\nContent-Length: 2\r\n"
                     "TE: trailers\r\n\r\nhi"});
    cases.push_back({"e1_resp_canonical_status_202",
                     std::string("GET /e1/status-202 HTTP/1.1\r\n") + kHost + "\r\n",
                     false,
                     "/e1/status-202",
                     "HTTP/1.1 202 Custom\r\nContent-Length: 2\r\n\r\nok"});
    cases.push_back({"e1_resp_canonical_status_422",
                     std::string("GET /e1/status-422 HTTP/1.1\r\n") + kHost + "\r\n",
                     false,
                     "/e1/status-422",
                     "HTTP/1.1 422 Custom Reason\r\nContent-Length: 3\r\n\r\nerr"});
    cases.push_back({"e1_resp_canonical_status_504",
                     std::string("GET /e1/status-504 HTTP/1.1\r\n") + kHost + "\r\n",
                     false,
                     "/e1/status-504",
                     "HTTP/1.1 504 Slow\r\nContent-Length: 4\r\n\r\nlate"});
    {
        std::string req_96 = std::string("GET /e1/req-96-headers HTTP/1.1\r\n") + kHost;
        for (const auto i : ::safecpp::checked_index_range<95>::constant<95>()) {
            req_96 += "X-Req-H" + std::to_string(i.to_u64()) + ": v\r\n";
        }
        req_96 += "\r\n";
        cases.push_back({"e1_req_96_headers",
                         req_96,
                         false,
                         "/e1/req-96-headers",
                         "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"});
    }
    {
        std::string resp_96 = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n";
        for (const auto i : ::safecpp::checked_index_range<95>::constant<95>()) {
            resp_96 += "X-Resp-H" + std::to_string(i.to_u64()) + ": v\r\n";
        }
        resp_96 += "\r\nok";
        cases.push_back({"e1_resp_96_headers",
                         std::string("GET /e1/resp-96-headers HTTP/1.1\r\n") + kHost + "\r\n",
                         false,
                         "/e1/resp-96-headers",
                         resp_96});
    }
    // Record-only E1 cases (capture pinned Envoy v1.39.1 behavior without
    // assuming enable_trailers or early-hints forwarding defaults).
    cases.push_back({"e1_chunked_with_trailers_coalesced",
                     std::string("GET /e1/chunked-trailers HTTP/1.1\r\n") + kHost + "\r\n",
                     false,
                     "/e1/chunked-trailers",
                     "HTTP/1.1 200 OK\r\nTrailer: X-Checksum\r\nTransfer-Encoding: chunked\r\n\r\n"
                     "4\r\ndata\r\n0\r\nx-checksum: deadbeef\r\n\r\n"});
    cases.push_back({"e1_interim_103_early_hints",
                     std::string("GET /e1/103-hints HTTP/1.1\r\n") + kHost + "\r\n",
                     false,
                     "/e1/103-hints",
                     "HTTP/1.1 103 Early Hints\r\nLink: </app.css>; rel=preload\r\n\r\n"
                     "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nhi!"});
    return cases;
}

// The run-2 case (PR 2's second Envoy instance, pointed at a closed port):
// `get_smoke`'s exact client bytes, renamed. Shared by oracle, pair and
// self-test modes so the client bytes for this case can never drift from the
// ones actually recorded in the oracle fixture's `kEnvoyOracle_connect_failure_*`.
CaseSpec connect_failure_case() {
    CaseSpec spec = run1_cases().front();  // get_smoke
    spec.name = "connect_failure";
    return spec;
}

// The six cases envoy-pr-plan.md PR 6 requires byte-for-byte agreement on.
// Shared by --pair-milestone-s (which also runs the four record-only cases)
// and --self-test's RUT pass (which only needs the asserted cases against
// the committed oracle).
// get_hop_by_hop, trace and options_star were record-only until CI run
// 36069445967 showed their Envoy and RUT bytes equal; connect_authority stays
// record-only because Envoy closes that connection and Rut does not.
constexpr const char* kAssertedCaseNames[] = {"get_smoke",
                                              "get_upstream_date_server",
                                              "get_client_close",
                                              "head_smoke",
                                              "post_fixed",
                                              "connect_failure",
                                              "get_hop_by_hop",
                                              "trace",
                                              "options_star",
                                              "e1_204_no_cl",
                                              "e1_204_cl_zero_stripped",
                                              "e1_205_cl_zero",
                                              "e1_304_no_cl",
                                              "e1_304_with_metadata_cl",
                                              "e1_chunked_single_coalesced",
                                              "e1_chunked_empty_body",
                                              "e1_chunked_client_close",
                                              "e1_interim_100_coalesced",
                                              "e1_resp_ows_trimmed",
                                              "e1_resp_duplicate_custom_headers",
                                              "e1_resp_hop_by_hop_stripped",
                                              "e1_resp_server_overwrite_and_dedup",
                                              "e1_resp_empty_reason",
                                              "e1_resp_te_and_trailer_headers",
                                              "e1_resp_canonical_status_202",
                                              "e1_resp_canonical_status_422",
                                              "e1_resp_canonical_status_504",
                                              "e1_req_96_headers",
                                              "e1_resp_96_headers"};

bool is_asserted_case(const std::string& name) {
    for (const char* asserted : kAssertedCaseNames)
        if (name == asserted) return true;
    return false;
}

// Case names whose whole point is unreachable-upstream behavior, not
// forwarding: `options_star` (Envoy answers the control `OPTIONS *` request
// with a local 404, never routing it -- docs/envoy-compatibility.md, "Local
// replies (404 for OPTIONS * and authority-form CONNECT)") and
// `connect_failure` (the upstream port is deliberately closed to exercise
// the connect-failure local reply), and `connect_authority` (authority-form
// CONNECT hits the same unmatched-route local 404 as `options_star`; the
// committed oracle's `kEnvoyOracle_connect_authority_upstream` is empty --
// "upstream not contacted" -- so a correct run contacts the upstream zero
// times, and classifying it as a forwarding case would make every run of
// this record-only case a "forwarding not exercised" mismatch, which could
// never demonstrate parity once its downstream persistence difference is
// fixed; round-7 review, "Exempt authority-form CONNECT from forwarding
// checks"). Every other case exists specifically to exercise forwarding, so
// `compare_pair_case` below requires actual upstream contact for them
// (round-6 review, "Require expected upstream contact for forwarded cases").
// Moved above fill_upstream_bytes() (round-10 review, "Attribute stray
// traffic without blaming local asserted cases"): these locally-handled
// cases have `upstream_contact_count == 0` BY DESIGN, so fill_upstream_
// bytes()'s stray-traffic attribution must not treat their zero count as
// suspicious the way it does for a case that is actually supposed to
// forward.
bool case_expects_upstream_forward(const std::string& name) {
    return name != "options_star" && name != "connect_failure" && name != "connect_authority";
}

// Splits `cases` into the subset the CLI's exit-code contract requires exact
// evidence for (`is_asserted_case()`) and everything else (record-only:
// evidence is recorded, but per the CLI contract must never gate PASS/FAIL).
// Callers run each half against the SAME live proxy instance but in
// temporally separate windows, clearing the recording upstream's log
// between them (round-11 review, "Attribute duplicate contacts to the
// originating case"): a record-only request misrouted onto -- or otherwise
// colliding with -- an asserted case's own expected upstream path would
// previously inflate that asserted case's contact count into a false
// "duplicate", failing the run despite the record-only contract. Running
// the two halves in isolation means neither half's traffic is ever present
// in the log when the other half's evidence is attributed, so a
// record-only misroute can only ever land on record-only evidence.
void split_asserted_and_record_only(const std::vector<CaseSpec>& cases,
                                    std::vector<CaseSpec>* asserted,
                                    std::vector<CaseSpec>* record_only) {
    for (const auto& spec : cases) {
        (is_asserted_case(spec.name) ? *asserted : *record_only).push_back(spec);
    }
}

// ── Case results & transcript ────────────────────────────────────────────

// Why a record-only CaseResult's evidence was flagged `upstream_ambiguous`.
// Sweep-1 review, "Report the actual record-only ambiguity": `
// upstream_ambiguous` alone cannot distinguish a proxy crash from a
// reuseport collision from a duplicate upstream contact, so
// write_transcript()/write_pair_transcript() previously printed the SAME
// hard-coded "stray traffic on another path" explanation for every one of
// them -- fabricating a cause that, for e.g. a genuine proxy crash, never
// actually happened. Every call site that marks a result ambiguous now goes
// through mark_upstream_ambiguous() below with the specific reason that
// applied there.
enum class AmbiguityReason : std::uint8_t {
    kNone,
    // fill_upstream_bytes(): the recording upstream observed more than one
    // request for this case's own expected path.
    kDuplicateUpstreamContact,
    // fill_upstream_bytes(): unattributed traffic landed on some OTHER path
    // while this case's own path saw none, and elimination made this case
    // the most plausible source.
    kStrayUpstreamTraffic,
    // require_upstream_idle_for_asserted_batch()'s record-only counterpart:
    // the recording upstream did not report idle within its deadline: a
    // handler thread may still have been draining traffic.
    kUpstreamIdleTimeout,
    // note_record_only_phase_crash(): the proxy under test exited
    // unexpectedly during or after this record-only batch.
    kProxyCrash,
    // check_no_reuseport_collision_after_batch(): a concurrent process
    // shared this batch's listener port via SO_REUSEPORT.
    kReuseportCollision,
    // fill_upstream_bytes(): unattributed traffic landed on some OTHER path
    // while every case in this (record-only) batch already shows its own
    // expected contact (or is exempt via case_expects_upstream_forward()),
    // so elimination could not identify which case, if any, is the source
    // (sweep-12 review, "Mark unattributed record-only traffic ambiguous").
    kUnattributedStrayTraffic,
};

// Human-readable explanation of `reason`, for the "// NOTE: ... (<reason>)"
// lines write_transcript()/write_pair_transcript() emit. Empty for kNone
// (nothing to explain).
std::string describe_ambiguity_reason(AmbiguityReason reason) {
    switch (reason) {
        case AmbiguityReason::kDuplicateUpstreamContact:
            return "upstream was contacted more than once for this case's own path";
        case AmbiguityReason::kStrayUpstreamTraffic:
            return "upstream recorded unattributed traffic on another path while this case's "
                   "own path saw none";
        case AmbiguityReason::kUpstreamIdleTimeout:
            return "the upstream did not report idle before the next phase started; a handler "
                   "thread may still have been draining traffic";
        case AmbiguityReason::kProxyCrash:
            return "the proxy exited unexpectedly during or after this record-only batch";
        case AmbiguityReason::kReuseportCollision:
            return "a concurrent process shared this batch's listener port via SO_REUSEPORT";
        case AmbiguityReason::kUnattributedStrayTraffic:
            return "upstream recorded unattributed traffic on another path and elimination could "
                   "not identify which case, if any, is the source";
        case AmbiguityReason::kNone:
            break;
    }
    return "";
}

struct CaseResult {
    std::string name;
    std::string client_bytes;
    // Whether the downstream exchange (client request + Envoy's response)
    // actually finished framing within the deadline; see ReadResult. Never
    // trust downstream_bytes when this is false.
    bool exchange_complete = false;
    // `ReadResult::reason` for the downstream read, when it had one (e.g. a
    // persistence mismatch); empty for a plain partial read/timeout.
    std::string exchange_failure_reason;
    bool upstream_contacted = false;
    // How many times the recording upstream observed a request for this
    // case's path. Expected to be 0 (never contacted) or 1; more than one is
    // treated as corrupt evidence (an unexpected retry/duplicate), not a
    // single trustworthy recording (round-3 review, "Reject partial
    // exchanges before writing the oracle transcript").
    int upstream_contact_count = 0;
    // Set (via mark_upstream_ambiguous() below) when this case's own
    // upstream evidence is unreliable but the case is record-only, so the
    // CLI contract ("record-only cases never affect the exit code") keeps
    // the anomaly from being fatal (round-9 review, "Keep record-only
    // upstream duplicates/misroutes out of acceptance"). write_pair_
    // transcript()/write_transcript() flag it with a NOTE naming
    // `upstream_ambiguous_reason` instead of presenting the bytes as
    // trustworthy evidence.
    bool upstream_ambiguous = false;
    AmbiguityReason upstream_ambiguous_reason = AmbiguityReason::kNone;
    std::string upstream_bytes;  // first observed request, if any
    std::string downstream_bytes;
};

// Flags `result` ambiguous with `reason`, the way every ambiguity call site
// below must (sweep-1 review, "Report the actual record-only ambiguity"),
// rather than setting the bare `upstream_ambiguous` bool directly. The first
// reason recorded for a given result wins and is never overwritten: within
// one record-only batch, an earlier-detected anomaly (e.g. a reuseport
// collision, checked immediately after the batch runs) is generally the
// root cause of a later one (e.g. fill_upstream_bytes() then also seeing
// stray traffic), so preferring it is more informative than the last write
// clobbering it.
void mark_upstream_ambiguous(CaseResult* result, AmbiguityReason reason) {
    if (result->upstream_ambiguous) return;
    result->upstream_ambiguous = true;
    result->upstream_ambiguous_reason = reason;
}

bool run_client_case(uint16_t listen_port, const CaseSpec& spec, CaseResult* result) {
    result->name = spec.name;
    result->client_bytes = spec.client_bytes;
    const int fd = connect_with_timeout(listen_port, kClientTimeoutMs);
    if (fd < 0) return false;
    const bool sent = send_all(fd, spec.client_bytes);
    if (sent) {
        // Whether this case's own request asked for close (get_client_close):
        // the reader then expects the EOF instead of reporting it as a
        // persistence mismatch.
        std::string request_connection;
        const size_t request_line_end = spec.client_bytes.find("\r\n");
        const size_t request_head_end = spec.client_bytes.find("\r\n\r\n");
        if (request_line_end != std::string::npos && request_head_end != std::string::npos &&
            request_head_end > request_line_end) {
            const size_t start = rut::test::checked_test_sum<size_t>(request_line_end, 2u);
            find_header(
                spec.client_bytes.substr(
                    start, rut::test::checked_test_difference<size_t>(request_head_end, start)),
                "Connection",
                &request_connection);
        }
        std::transform(request_connection.begin(),
                       request_connection.end(),
                       request_connection.begin(),
                       [](unsigned char c) { return std::tolower(c); });
        const bool client_requested_close = request_connection.find("close") != std::string::npos;
        const ReadResult read =
            read_http_message_streaming(fd, spec.is_head, kClientTimeoutMs, client_requested_close);
        result->downstream_bytes = read.bytes;
        result->exchange_complete = read.complete;
        result->exchange_failure_reason = read.reason;
    }
    close(fd);
    return sent && result->exchange_complete;
}

// Renders why `r`'s downstream exchange did not complete, for every message
// that reports one: the specific `ReadResult::reason` when the reader had
// one, else the generic partial read/timeout wording.
std::string describe_incomplete_exchange(const CaseResult& r) {
    return r.exchange_failure_reason.empty() ? std::string("partial read/timeout")
                                             : r.exchange_failure_reason;
}

// Runs every case in `cases` against an already-listening `listen_port`, in
// order, returning one `CaseResult` per case (populated with client/
// downstream bytes only -- see `fill_upstream_bytes` for the upstream side).
// Shared by --pair-milestone-s (Envoy and RUT phases) and --self-test's RUT
// pass; --oracle-milestone-s keeps its own inline loop (PR 2, unchanged).
std::vector<CaseResult> run_case_batch(uint16_t listen_port, const std::vector<CaseSpec>& cases) {
    std::vector<CaseResult> results;
    results.reserve(cases.size());
    for (const auto& spec : cases) {
        CaseResult r;
        if (!run_client_case(listen_port, spec, &r))
            std::cerr << "WARN: case " << spec.name << " exchange did not complete cleanly ("
                      << describe_incomplete_exchange(r) << ")\n";
        results.push_back(std::move(r));
    }
    return results;
}

// Fills in `upstream_contacted`/`upstream_contact_count`/`upstream_bytes` on
// each result in `results` from what `upstream` actually recorded for that
// case's path, matching cases by name against `cases` to find each one's
// `upstream_path`. A case's path recording more than one request -- a
// retried, replayed or otherwise duplicated upstream request (which could
// repeat a side effect in production, e.g. the fixed-length POST) -- is
// ambiguous evidence for THAT case; `upstream_contact_count` is always
// recorded (even for an ambiguous case) so the same at-most-once-contact
// rule `validate_results`/`validate_pair_results` enforce again at
// transcript-write time (round-3 review) still catches a duplicate that
// reaches a transcript writer some other way.
//
// The per-case lookups above only ever query the expected `upstream_path`
// for each case in `cases`, so a request that lands on any other path --
// a spurious or misrouted side-effecting request that was never supposed
// to reach the upstream at all -- would never be queried and every
// asserted comparison above could still pass (round-4 review). Guard
// against that separately: every path `upstream` has ever recorded a
// request for must be one of `cases`' own expected `upstream_path`s.
//
// Since round-11 review's batch isolation, `cases` here is always PURELY
// the asserted batch or PURELY the record-only batch, never mixed (see
// split_asserted_and_record_only()). That makes the anomaly's fatal/NOTE
// classification a property of the WHOLE BATCH, not of any individual
// case's own contact count: for a pure-asserted batch, unlisted traffic can
// only have come from one of this batch's own (asserted) cases and must
// fail the run, even when every case ALSO already recorded its own expected
// contact -- an extra request is still a real, potentially side-effecting
// anomaly (round-15 review, "Reject unlisted traffic even after expected
// contacts succeed"): the old per-case "attribute to whichever case never
// saw ITS OWN contact" elimination logic silently skipped every case once
// they had all been contacted, hiding exactly this. For a pure-record-only
// batch, the CLI contract promises record-only cases never affect the exit
// code (round-9 review, "Keep record-only upstream duplicates/misroutes out
// of acceptance"), so it stays a NOTE regardless; the elimination-based
// attribution (whichever record-only case(s) never saw their own expected
// contact -- the most plausible source) is still applied there, for the
// transcript's benefit, marking `upstream_ambiguous` on eligible cases only
// (case_expects_upstream_forward(): `options_star`/`connect_failure`/
// `connect_authority` have `upstream_contact_count == 0` BY DESIGN and are
// never a plausible source, round-10 review).
//
// The per-case duplicate check above is likewise only ever fatal for an
// asserted case (`is_asserted_case()`), which -- now that batches are pure
// -- means fatal exactly when the whole batch is the asserted one.
bool fill_upstream_bytes(std::vector<CaseResult>* results,
                         const std::vector<CaseSpec>& cases,
                         RecordingUpstream& upstream) {
    bool ok = true;
    for (auto& r : *results) {
        const auto it = std::find_if(
            cases.begin(), cases.end(), [&](const CaseSpec& s) { return r.name == s.name; });
        if (it == cases.end()) continue;
        const auto observed = upstream.requests_for(it->upstream_path);
        r.upstream_contact_count = static_cast<int>(observed.size());
        if (observed.empty()) continue;
        if (observed.size() > 1) {
            const bool asserted = is_asserted_case(r.name);
            std::cerr << (asserted ? "FAIL: " : "NOTE: ") << "upstream recorded " << observed.size()
                      << " requests for case " << r.name << " (path \"" << it->upstream_path
                      << "\"), expected exactly one\n";
            if (asserted) {
                ok = false;
            } else {
                mark_upstream_ambiguous(&r, AmbiguityReason::kDuplicateUpstreamContact);
                // Sweep-12 review, "Do not label duplicate upstream contacts
                // as uncontacted": contact plainly occurred --
                // `upstream_contact_count` above already reflects it -- even
                // though which of the N observed requests is authoritative
                // is ambiguous. Leaving `upstream_contacted`/
                // `upstream_bytes` at their zero-value defaults made both
                // transcript writers additionally print "upstream not
                // contacted" right next to this NOTE, and discarded the very
                // request bytes the differential exists to preserve. Surface
                // the first observed request as evidence; the NOTE above and
                // the `upstream_ambiguous` flag already tell readers not to
                // trust it as uniquely authoritative.
                r.upstream_contacted = true;
                r.upstream_bytes = observed.front();
            }
            continue;
        }
        r.upstream_contacted = true;
        r.upstream_bytes = observed.front();
    }
    // A batch is either purely asserted or purely record-only (see the
    // comment above); an empty batch has nothing to attribute anomalies to
    // and is conservatively treated as non-fatal.
    const bool batch_is_asserted =
        !cases.empty() && std::all_of(cases.begin(), cases.end(), [](const CaseSpec& s) {
            return is_asserted_case(s.name);
        });
    for (const auto& [path, reqs] : upstream.all_requests()) {
        const bool expected = std::any_of(
            cases.begin(), cases.end(), [&](const CaseSpec& s) { return s.upstream_path == path; });
        if (expected) continue;
        std::cerr << (batch_is_asserted ? "FAIL: " : "NOTE: ") << "upstream recorded "
                  << reqs.size() << " request(s) for path \"" << path
                  << "\", which is not any case's expected upstream_path\n";
        if (batch_is_asserted) {
            ok = false;
            continue;
        }
        bool attributed = false;
        for (auto& r : *results) {
            const auto it = std::find_if(
                cases.begin(), cases.end(), [&](const CaseSpec& s) { return r.name == s.name; });
            if (it == cases.end() || r.upstream_contact_count != 0) continue;
            // A case that never expects to forward at all (options_star,
            // connect_failure, connect_authority) has zero contact by
            // design; it is never a plausible source of stray traffic.
            if (!case_expects_upstream_forward(r.name)) continue;
            mark_upstream_ambiguous(&r, AmbiguityReason::kStrayUpstreamTraffic);
            attributed = true;
        }
        // Sweep-12 review, "Mark unattributed record-only traffic
        // ambiguous": every case in this record-only batch already recorded
        // its own expected contact (or is exempt via
        // case_expects_upstream_forward()), so the elimination loop above
        // found no zero-contact case to pin this path's stray request on.
        // The batch stays non-gating either way (record-only cases never
        // affect the exit code), but leaving every result's
        // `upstream_ambiguous` flag unset let a MATCH still print and both
        // transcript writers emit clean-looking rows despite the NOTE above
        // having just reported traffic that neither side's evidence can
        // vouch for. mark_upstream_ambiguous()'s first-reason-wins rule
        // means this never overwrites a more specific reason (e.g.
        // kDuplicateUpstreamContact) a case already carries.
        if (!attributed) {
            for (auto& r : *results) {
                mark_upstream_ambiguous(&r, AmbiguityReason::kUnattributedStrayTraffic);
            }
        }
    }
    return ok;
}

// Round-18 review, "Keep exclusive ownership for the whole RUT phase": the
// readiness-time ownership check (wait_ready_and_confirm_ownership()) only
// proves exclusivity at the instant it ran; another same-UID process can
// join `port`'s SO_REUSEPORT group at any point afterward and remain there
// while the case batch's connections are made, letting the kernel
// distribute evidence to the foreign configuration even though readiness
// passed. Re-checks the SAME listener count immediately after the batch
// that used `port` completes -- before the instance under test is stopped,
// while it is still the one being measured -- so a co-owner that joined
// mid-phase and is STILL THERE when the batch ends is still caught.
//
// Sweep-4 review, "Enforce listener exclusivity throughout each batch":
// declined as a harness-only fix -- this endpoint-sampling approach
// (readiness-time + this post-batch check) cannot, even in principle,
// catch a co-owner that both joins AND leaves entirely within one batch's
// duration: no observation point exists (short of continuous, unbroken
// monitoring for the whole batch, which the kernel gives no primitive to
// do atomically from outside the process that owns the socket) at which
// such a co-owner would ever appear in `count_listeners_on_port()`'s
// snapshot. Single-shard RUT prevents that race with an exclusive bind;
// this sampling helper remains for the Envoy side.
std::string check_no_reuseport_collision_after_batch(uint16_t port, uid_t uid) {
    const int count = count_listeners_on_port(port, uid);
    if (count > 1) {
        return "more than one LISTEN socket is bound to port " + std::to_string(port) +
               " after the case batch completed (" + std::to_string(count) +
               " listeners) -- a concurrent process joined its SO_REUSEPORT group during the "
               "batch; this batch's evidence cannot be trusted";
    }
    return "";
}

// Round-20 review, "Reject asserted evidence when upstream quiescence times
// out" (P1): every asserted-phase call site across all three production
// paths (oracle, pair Envoy, pair RUT) used to call
// `upstream.wait_idle(timeout_ms)` and then proceed straight to
// fill_upstream_bytes() regardless of the return value. Stopping the proxy
// only guarantees ITS OWN process exited; if a handler thread is still
// draining a delayed/duplicate/unlisted request when the deadline expires,
// fill_upstream_bytes() (and the clear_requests() that follows once this
// batch's evidence is captured) can run before that request is ever
// recorded, silently omitting it from asserted evidence that is supposed to
// gate the run's exit code. `phase_label` names the phase in the error
// message (e.g. "oracle asserted", "pair Envoy asserted").
bool require_upstream_idle_for_asserted_batch(RecordingUpstream& upstream,
                                              int timeout_ms,
                                              const char* phase_label,
                                              std::string* error) {
    if (upstream.wait_idle(timeout_ms)) return true;
    *error = std::string("upstream did not go idle within ") + std::to_string(timeout_ms) +
             "ms after stopping the " + phase_label +
             " instance -- a handler thread may still be draining a delayed, duplicate, or "
             "unlisted request; refusing to trust this asserted batch's evidence";
    return false;
}

// Record-only counterpart: the CLI contract already promises record-only
// cases never gate the exit code (see every other record-only anomaly in
// this harness -- a reuseport collision, a proxy crash, a duplicate
// contact), so the same upstream-quiescence timeout here is downgraded to a
// NOTE and flags every result in this batch `upstream_ambiguous`, rather
// than failing the run. Returns whether the wait timed out, so a caller that
// is about to reuse this SAME RecordingUpstream for a later phase (rather
// than stop()ping it, whose hard join would already guarantee quiescence)
// can decide whether it needs quiesce_after_record_only_idle_timeout()
// below (round-21 review, "Isolate the next phase after a record-only idle
// timeout").
bool note_upstream_idle_timeout_for_record_only_batch(RecordingUpstream& upstream,
                                                      int timeout_ms,
                                                      const char* phase_label,
                                                      std::vector<CaseResult>* results) {
    if (upstream.wait_idle(timeout_ms)) return false;
    std::cerr << "NOTE: upstream did not go idle within " << timeout_ms << "ms after stopping the "
              << phase_label
              << " instance; a handler thread may still be draining traffic, so this "
                 "record-only batch's evidence is marked ambiguous\n";
    for (auto& r : *results) mark_upstream_ambiguous(&r, AmbiguityReason::kUpstreamIdleTimeout);
    return true;
}

// Round-21 review, "Isolate the next phase after a record-only idle
// timeout": note_upstream_idle_timeout_for_record_only_batch() above only
// marks the record-only batch's OWN results ambiguous -- it says nothing
// about whether the stalled handler thread it detected is still running by
// the time the caller goes on to clear_requests() and reuse the SAME
// RecordingUpstream for the NEXT phase. Most record-only call sites in this
// harness stop() this upstream immediately afterward (whose hard join of
// every handler thread already guarantees quiescence before anything else
// could reuse it), but run_pair_milestone_s()'s pair-Envoy-record-only phase
// does not: it keeps the same upstream running for the RUT-asserted phase
// that follows. Without this guard, a handler that only finishes draining
// after the original (soft) deadline could record its delayed request AFTER
// clear_requests() runs, during the asserted phase -- turning a
// non-gating record-only anomaly into a spurious duplicate/unlisted
// ASSERTED request that fails the whole run, exactly the isolation the
// record-only/asserted split exists to guarantee.
//
// Call only when the soft wait above already timed out. Blocks (bounded,
// well past the original deadline) for the stalled handler(s) to actually
// finish before the caller is allowed to proceed. If they are STILL not
// idle after that -- a genuinely stuck thread, not merely one slow to
// notice EOF -- returns a fatal reason: proceeding to the next phase with a
// live handler thread whose eventual write time is unbounded is not a risk
// this isolation can responsibly downgrade to a NOTE. Returns empty on
// success (the hard join caught up).
std::string quiesce_after_record_only_idle_timeout(RecordingUpstream& upstream,
                                                   int hard_timeout_ms,
                                                   const char* phase_label) {
    if (upstream.wait_idle(hard_timeout_ms)) return "";
    return "upstream still has a handler thread active " + std::to_string(hard_timeout_ms) +
           "ms after the " + phase_label +
           " batch's own quiescence timeout already elapsed -- refusing to start the next "
           "phase against the same recording upstream while a record-only-batch handler "
           "could still record a delayed request into it";
}

// Refuses evidence that would make write_transcript() emit a fixture
// claiming bytes for an exchange that never actually completed, or claiming
// a single upstream request when the recording upstream in fact observed
// more than one (round-3 review, "Reject partial exchanges before writing
// the oracle transcript"). Returns empty on success, else a human-readable
// reason.
//
// Record-only rows are exempt (round-19 review, "Exempt oracle record-only
// rows from fatal validation"), mirroring validate_pair_results()'s
// asserted-aware exemption: --oracle-milestone-s's isolated record-only
// Envoy instance already funnels a crash, incomplete exchange, or duplicate
// upstream contact into a non-fatal NOTE (see the record-only phase's
// `upstream_ambiguous` handling), but this function used to apply the same
// strict rule to every row regardless of `is_asserted_case()`, so that NOTE
// still made write_transcript() refuse the whole run. Only asserted rows'
// bytes gate the oracle CLI's exit code, so only they need the strict
// "never record ambiguous evidence" rule below.
//
// Sweep-6 review, "Require exact upstream counts for asserted oracle rows"
// (P1): rejecting only counts ABOVE one let a forwarding case (e.g.
// `get_upstream_date_server`) reach here with ZERO upstream contacts (a
// complete local error response counted as trustworthy evidence of
// forwarding that never actually happened) or a locally handled case
// (`options_star`/`connect_failure`/`connect_authority`) reach here having
// unexpectedly forwarded exactly once -- neither `assert_get_smoke()` nor
// `assert_connect_failure()` covers those other asserted rows, so the
// oracle CLI could exit 0 and publish evidence that never actually
// exercised (or wrongly exercised) forwarding. Mirrors compare_pair_case()'s
// identical `case_expects_upstream_forward()`-gated exact-count check.
std::string validate_results(const std::vector<CaseResult>& results) {
    for (const auto& r : results) {
        if (!is_asserted_case(r.name)) continue;
        if (!r.exchange_complete) {
            return "case \"" + r.name + "\": downstream exchange did not complete (" +
                   describe_incomplete_exchange(r) + "); refusing to record it as evidence";
        }
        if (case_expects_upstream_forward(r.name)) {
            if (r.upstream_contact_count != 1) {
                return "case \"" + r.name + "\": upstream was contacted " +
                       std::to_string(r.upstream_contact_count) +
                       " times (expected exactly 1 for a forwarding case); refusing to record "
                       "unverified evidence";
            }
        } else if (r.upstream_contact_count != 0) {
            return "case \"" + r.name + "\": upstream was contacted " +
                   std::to_string(r.upstream_contact_count) +
                   " times (expected exactly 0 for a locally handled case); refusing to record "
                   "unverified evidence";
        }
    }
    return "";
}

// True iff `value` has the exact 29-byte RFC 1123 (IMF-fixdate, RFC 9110
// §5.6.7) shape every synthesized HTTP Date must have -- `Sun, 06 Nov 1994
// 08:49:37 GMT` -- with in-range day/hour/minute/second fields, AND names an
// actual calendar date: the day is valid for that month and year (Gregorian
// leap years: divisible by 4, except century years unless also divisible by
// 400), and the weekday token matches the one that date actually falls on
// (Sakamoto's algorithm). Round-7 review only range-checked each field
// independently, which still accepted an impossible date like `Sun, 31 Feb
// 2026 12:00:00 GMT`: if Envoy emits a valid synthesized Date while RUT
// emits one shaped like that, normalize_date_for_compare() below would
// replace both with the same placeholder and let an asserted pair case
// match despite RUT's Date being malformed (round-13 review, "Validate
// calendar dates before normalization"). Same check
// tests/test_nginx_differential.cc's normalize_date() applies before it
// mutates a Date, so the placeholder substitution below can only ever hide
// the unavoidable timestamp difference, never a malformed value.
//
// Seconds are capped at 59, not 60: this project has no citation that Envoy
// (or `rut`) ever synthesizes a leap-second `:60` Date, so treating it as
// valid would only widen what counts as "well-formed" without evidence.
bool is_rfc1123_http_date(const std::string& value) {
    if (value.size() != 29) return false;
    const char* date = value.data();
    const auto find_token_index =
        [](const char* v, const char* const* tokens, size_t count) -> int {
        for (::safecpp::range_int<0> i; i < count; ++i)
            if (memcmp(v, tokens[i.index()], 3) == 0)
                return ::rut::test::checked_test_integer<int>(i.to_u64());
        return -1;
    };
    // Index 0 = Mon .. 6 = Sun (ISO weekday order), matched against the
    // computed weekday below (see the Sakamoto/kWeekdays remark further
    // down for the index translation between the two).
    static const char* const kWeekdays[] = {"Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"};
    static const char* const kMonths[] = {
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"};
    const int weekday_index =
        find_token_index(date, kWeekdays, sizeof(kWeekdays) / sizeof(kWeekdays[0]));
    const int month_index =
        find_token_index(date + 8, kMonths, sizeof(kMonths) / sizeof(kMonths[0]));
    if (weekday_index < 0 || date[3] != ',' || date[4] != ' ' || date[7] != ' ' ||
        month_index < 0 || date[11] != ' ' || date[16] != ' ' || date[19] != ':' ||
        date[22] != ':' || date[25] != ' ' || memcmp(date + 26, "GMT", 3) != 0)
        return false;
    const int day = fixture_decimal(date + 5, 2);
    const int year = fixture_decimal(date + 12, 4);
    const int hour = fixture_decimal(date + 17, 2);
    const int minute = fixture_decimal(date + 20, 2);
    const int second = fixture_decimal(date + 23, 2);
    if (year < 0 || hour < 0 || hour > 23 || minute < 0 || minute > 59 || second < 0 || second > 59)
        return false;

    // Day-of-month must be valid for THIS month and year, not just <= 31.
    static const int kDaysInMonth[] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
    const bool leap_year =
        (::safecpp::remainder_const<4>(year) == 0 && ::safecpp::remainder_const<100>(year) != 0) ||
        (::safecpp::remainder_const<400>(year) == 0);
    const int days_in_month = (month_index == 1 && leap_year) ? 29 : kDaysInMonth[month_index];
    if (day < 1 || day > days_in_month) return false;

    // Sakamoto's algorithm: the weekday for a Gregorian calendar date, as
    // 0 = Sunday .. 6 = Saturday.
    static const int kSakamotoMonthTable[] = {0, 3, 2, 5, 0, 3, 5, 1, 4, 6, 2, 4};
    const int adjusted_year =
        rut::test::checked_test_difference<int>(year, month_index < 2 ? 1 : 0);
    int weekday = adjusted_year;
    rut::test::add_test_count(weekday, ::safecpp::divide_const<4>(adjusted_year));
    rut::test::subtract_test_count(weekday, ::safecpp::divide_const<100>(adjusted_year));
    rut::test::add_test_count(weekday, ::safecpp::divide_const<400>(adjusted_year));
    rut::test::add_test_count(weekday, kSakamotoMonthTable[month_index]);
    rut::test::add_test_count(weekday, day);
    const int sakamoto_weekday = ::safecpp::remainder_const<7>(weekday);
    // Translate Sakamoto's 0=Sunday..6=Saturday into kWeekdays' 0=Mon..6=Sun
    // indexing: Sunday (0) maps to kWeekdays' last slot (6), Monday (1) to
    // kWeekdays' first slot (0), and so on.
    const int computed_weekday_index =
        ::safecpp::remainder_const<7>(rut::test::checked_test_sum<int>(sakamoto_weekday, 6));
    if (computed_weekday_index != weekday_index) return false;

    return true;
}

// How far a synthesized Date may drift from the real clock and still be
// accepted as "current" (sweep-13 review, "Validate synthesized Date values
// before normalizing them"). Generous enough to absorb clock skew and this
// harness's own bounded per-case latencies, while still catching the actual
// bug class: a hard-coded or otherwise stuck synthesized value, which is
// wrong by orders of magnitude more than this.
constexpr int kDateStalenessToleranceSeconds = 300;

// True iff `value` -- already confirmed RFC 1123-shaped and calendar-valid
// by is_rfc1123_http_date() -- names a moment within `tolerance_seconds` of
// `now` (both UTC/GMT, matching HTTP Date's own timezone). Round-7 review's
// is_rfc1123_http_date() alone only confirmed the value was SHAPED like a
// real date; it accepted a syntactically valid but arbitrarily wrong one
// just as happily as a genuinely live "now" value, so normalize_date_for_
// compare() below would replace both a live Envoy Date and a hard-coded,
// decades-stale RUT Date with the same placeholder and report a match
// (sweep-13 review) even though a real client received a stale timestamp.
bool rfc1123_http_date_is_current(const std::string& value, time_t now, int tolerance_seconds) {
    // Re-parses the same fixed-offset fields is_rfc1123_http_date() already
    // validated the shape of; this function is only ever called after that
    // check has passed, so no re-validation of weekday/day-of-month
    // correctness is needed here.
    const char* date = value.data();
    static const char* const kMonths[] = {
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"};
    int month_index = -1;
    for (const auto i : ::safecpp::checked_index_range<12>::constant<12>()) {
        if (memcmp(date + 8, kMonths[i.index()], 3) == 0) {
            month_index = ::rut::test::checked_test_integer<int>(i.to_u64());
            break;
        }
    }
    if (month_index < 0) return false;
    struct tm parsed{};
    parsed.tm_mday = fixture_decimal(date + 5, 2);
    parsed.tm_mon = month_index;
    parsed.tm_year = rut::test::checked_test_difference<int>(fixture_decimal(date + 12, 4), 1900);
    parsed.tm_hour = fixture_decimal(date + 17, 2);
    parsed.tm_min = fixture_decimal(date + 20, 2);
    parsed.tm_sec = fixture_decimal(date + 23, 2);
    const time_t parsed_time = timegm(&parsed);
    if (parsed_time == static_cast<time_t>(-1)) return false;
    int64_t difference = 0;
    int64_t lower = 0;
    return !safecpp::sub_overflow(parsed_time, now, &difference) &&
           !safecpp::sub_overflow(0, tolerance_seconds, &lower) && difference >= lower &&
           difference <= tolerance_seconds;
}

// Formats `t` (interpreted as UTC/GMT) in the exact 29-byte RFC 1123 shape
// is_rfc1123_http_date() requires, independent of the process locale (unlike
// strftime's %a/%b, which are locale-dependent). Used to build self-test
// fixtures relative to the real clock instead of arbitrary fixed dates that
// would otherwise fail the new staleness check above regardless of the
// property actually under test.
std::string format_rfc1123_http_date(time_t t) {
    struct tm tm_buf{};
    gmtime_r(&t, &tm_buf);
    static const char* const kWeekdays[] = {"Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"};
    static const char* const kMonths[] = {
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"};
    char buf[30];
    std::snprintf(buf,
                  sizeof(buf),
                  "%s, %02d %s %04d %02d:%02d:%02d GMT",
                  kWeekdays[tm_buf.tm_wday],
                  tm_buf.tm_mday,
                  kMonths[tm_buf.tm_mon],
                  rut::test::checked_test_sum<int>(tm_buf.tm_year, 1900),
                  tm_buf.tm_hour,
                  tm_buf.tm_min,
                  tm_buf.tm_sec);
    return std::string(buf);
}

// Returns `raw` with its `date:` header value replaced by a fixed
// placeholder, UNLESS that value is exactly `preserved_date` (the literal
// the recording upstream sent for `get_upstream_date_server`, which Envoy
// and RUT must both preserve unchanged -- normalizing it away would hide a
// real bug). Every other case's `date` is synthesized to "now" by whichever
// side produced it, so those are always normalized before a byte comparison.
// `preserved_date` is empty for every other case, which never matches a
// real Date value and so always normalizes.
//
// A synthesized value is only replaced when it passes is_rfc1123_http_date();
// a malformed one (`date: garbage`) is left verbatim in the returned bytes
// and `*dates_valid` is cleared, so the caller fails the case instead of
// letting the placeholder erase a real regression (round-7 review). Every
// well-formed (or absent) Date leaves `*dates_valid` untouched.
//
// `require_current` (sweep-13 review, "Validate synthesized Date values
// before normalizing them"): when true (the default -- every LIVE value a
// proxy synthesizes during this run, on either side of a pair comparison,
// or RUT's own live value in an oracle comparison), the value must also
// pass rfc1123_http_date_is_current() against `now`/`tolerance_seconds`, or
// it is treated exactly like a malformed one. Pass false only for a FROZEN,
// previously-recorded reference value that was never live during this run
// -- namely the oracle fixture's own recorded Date in compare_case_against_
// oracle(): that value was genuinely "now" at record time, not at compare
// time, so requiring it to also be close to the CURRENT clock would fail
// every oracle comparison as soon as the recording aged past the tolerance
// window, which is not the bug this review describes.
std::string normalize_date_for_compare(const std::string& raw,
                                       const std::string& preserved_date,
                                       bool* dates_valid,
                                       bool require_current = true,
                                       time_t now = time(nullptr),
                                       int tolerance_seconds = kDateStalenessToleranceSeconds) {
    const size_t header_end = raw.find("\r\n\r\n");
    if (header_end == std::string::npos) return raw;
    const std::string head = raw.substr(0, header_end);
    const std::string rest = raw.substr(header_end);  // "\r\n\r\n" + body
    std::vector<std::string> lines;
    size_t start = 0;
    for (;;) {
        const size_t nl = head.find("\r\n", start);
        if (nl == std::string::npos) {
            lines.push_back(head.substr(start));
            break;
        }
        lines.push_back(head.substr(start, rut::test::checked_test_difference<size_t>(nl, start)));
        start = rut::test::checked_test_sum<size_t>(nl, 2u);
    }
    for (auto& line : lines) {
        const size_t colon = line.find(':');
        if (colon == std::string::npos) continue;
        const std::string key = line.substr(0, colon);
        constexpr char kDate[] = "date";
        if (key.size() != 4 || !std::equal(key.begin(), key.end(), kDate, [](char a, char b) {
                return std::tolower(static_cast<unsigned char>(a)) == b;
            }))
            continue;
        std::string value = line.substr(::rut::test::checked_test_sum<unsigned long>(colon, 1));
        const size_t a = value.find_first_not_of(" \t");
        const size_t b = value.find_last_not_of(" \t");
        const std::string trimmed =
            a == std::string::npos
                ? ""
                : value.substr(a,
                               rut::test::checked_test_sum<size_t>(
                                   rut::test::checked_test_difference<size_t>(b, a), 1u));
        // Sweep-6 review, "Reject an empty synthesized Date value":
        // `preserved_date` is empty for every case except
        // `get_upstream_date_server` (see this function's comment), so an
        // empty/whitespace-only `date:` value used to equal it by
        // coincidence and skip is_rfc1123_http_date() entirely -- exactly
        // the malformed value this check exists to catch, silently let
        // through by matching a "preserved" value that was never actually
        // present. Only take the preserved-as-is branch when
        // `preserved_date` itself is non-empty (i.e. this really is
        // `get_upstream_date_server`).
        if (!preserved_date.empty()) {
            if (trimmed == preserved_date) continue;  // exact match: leave untouched
            // Sweep-14 review, "Require the upstream Date to remain
            // preserved": get_upstream_date_server's whole point is that
            // Envoy/RUT must forward this header completely unchanged.
            // Previously, any OTHER value fell through to the generic
            // synthesized-date check below and was normalized away
            // whenever it happened to also be a well-formed, current RFC
            // 1123 date -- so if both Envoy and RUT incorrectly replaced
            // the preserved Date with their own freshly synthesized
            // values, both became the same placeholder and the case
            // reported MATCH, defeating the explicit preservation
            // invariant. Treat any non-matching value here exactly like a
            // malformed one instead: fail the case, never normalize it.
            *dates_valid = false;
            continue;
        }
        if (!is_rfc1123_http_date(trimmed) ||
            (require_current && !rfc1123_http_date_is_current(trimmed, now, tolerance_seconds))) {
            *dates_valid = false;
            continue;  // leave the malformed/stale value visible in the output
        }
        // Replace only the value bytes, keeping the exact prefix (the
        // whitespace between ':' and the value, which may differ between
        // implementations) and any trailing whitespace intact, so this
        // never hides a real formatting difference elsewhere on the line.
        {
            const std::string prefix = a == std::string::npos ? value : value.substr(0, a);
            const std::string suffix =
                a == std::string::npos ? ""
                                       : value.substr(rut::test::checked_test_sum<size_t>(b, 1u));
            std::string new_line =
                line.substr(0, ::rut::test::checked_test_sum<unsigned long>(colon, 1));
            new_line += prefix;
            new_line += "<normalized-date>";
            new_line += suffix;
            line = std::move(new_line);
        }
    }
    std::string out;
    for (::safecpp::range_int<0> i; i < lines.size(); ++i) {
        if (i != 0) out += "\r\n";
        out += lines[i.index()];
    }
    out += rest;
    return out;
}

bool write_transcript(const std::string& path, const std::vector<CaseResult>& results) {
    const std::string validation_error = validate_results(results);
    if (!validation_error.empty()) {
        std::cerr << "FAIL: refusing to write oracle transcript: " << validation_error << "\n";
        return false;
    }
    std::ofstream out(path, std::ios::trunc);
    if (!out) return false;
    time_t now = time(nullptr);
    char date_buf[64];
    struct tm tm_buf{};
    gmtime_r(&now, &tm_buf);
    strftime(date_buf, sizeof(date_buf), "%Y-%m-%dT%H:%M:%SZ", &tm_buf);
    out << "#pragma once\n\n";
    out << "// Envoy oracle transcript recorded against " << kEnvoyImage << " (" << date_buf
        << ").\n";
    out << "// Generated by tests/test_envoy_differential.cc --oracle-milestone-s; do not\n";
    out << "// hand-edit. See docs/envoy-converter.md \"Test layers\" and\n";
    out << "// envoy-pr-plan.md PR 2.\n\n";
    for (const auto& r : results) {
        // Round-21 review, "Preserve ambiguity metadata in oracle
        // transcripts": validate_results() above only enforces its strict
        // evidentiary rule for asserted rows (round-19 review), so a
        // record-only row can reach here with an incomplete exchange, a
        // duplicated upstream contact, or fill_upstream_bytes()'s
        // `upstream_ambiguous` flag (unattributed traffic elsewhere) --
        // exactly the anomalies stderr already reports as a NOTE when they
        // happen. Without writing that same NOTE into the artifact itself,
        // the standalone oracle transcript this function produces looked
        // identical for a clean record-only row and an ambiguous one; a
        // reviewer (or a future test) reading only the .inc file could not
        // tell the two apart. Mirrors write_pair_transcript()'s identical
        // per-row NOTE annotations for its own record-only rows.
        if (!is_asserted_case(r.name)) {
            if (!r.exchange_complete)
                out << "// NOTE: " << r.name << ": downstream exchange did not complete ("
                    << describe_incomplete_exchange(r) << ")\n";
            if (r.upstream_contact_count > 1)
                out << "// NOTE: " << r.name << ": upstream was contacted "
                    << r.upstream_contact_count << " times (ambiguous evidence)\n";
            if (r.upstream_ambiguous)
                out << "// NOTE: " << r.name << ": "
                    << describe_ambiguity_reason(r.upstream_ambiguous_reason)
                    << " (ambiguous evidence)\n";
        }
        out << "static constexpr char kEnvoyOracle_" << r.name << "_client[] =\n    "
            << wrap_wire_literal(r.client_bytes) << ";\n";
        if (!r.upstream_contacted) out << "// " << r.name << ": upstream not contacted\n";
        out << "static constexpr char kEnvoyOracle_" << r.name << "_upstream[] =\n    "
            << wrap_wire_literal(r.upstream_bytes) << ";\n";
        out << "static constexpr char kEnvoyOracle_" << r.name << "_downstream[] =\n    "
            << wrap_wire_literal(r.downstream_bytes) << ";\n\n";
    }
    // Explicitly flush and close before checking the stream's state (round-15
    // review, "Check transcript close errors before reporting success"):
    // `return static_cast<bool>(out)` here previously ran *before* the
    // stream's destructor performed its implicit final flush/close, so a
    // write failure that only surfaces at that point (e.g. the destination
    // filesystem filling up right as the last, still-buffered bytes are
    // written out) was never observed -- the small transcripts this function
    // writes usually fit entirely in ofstream's internal buffer until close,
    // so nothing had actually failed yet by the time the old check ran. The
    // caller could be told the transcript was written successfully while a
    // truncated (or empty) file was left on disk.
    out.flush();
    out.close();
    if (!out.good()) {
        // Sweep-13 review, "Remove failed transcript files before artifact
        // upload": both this oracle transcript and write_pair_transcript()'s
        // pair transcript are uploaded with `if: always()` in
        // .github/workflows/ci.yml, so any post-open() failure here --
        // a failed write, flush, fsync, or close (e.g. ENOSPC or a
        // filesystem quota) -- would otherwise leave a partially-written,
        // truncated .inc file sitting at `path` for that upload to publish
        // as if it were complete evidence. Unlink it instead. Best-effort:
        // unlink()'s own result is not checked -- there is nothing further
        // this function can do about a filesystem that also refuses to
        // remove the file it could not finish writing, and the caller
        // already treats this return as a hard failure regardless.
        unlink(path.c_str());
        return false;
    }
    return true;
}

// One case's paired Envoy/RUT observation (--pair-milestone-s, PR 6).
struct PairCaseResult {
    std::string name;
    bool asserted = false;
    CaseResult envoy;
    CaseResult rut;
};

// Applies validate_results()'s evidentiary rule (complete exchange, upstream
// contacted at most once) to BOTH sides of every ASSERTED pair case, so
// write_pair_transcript refuses ambiguous evidence exactly like
// write_transcript does (round-3 review, applied uniformly to the pair
// harness too). Returns empty on success, else a human-readable reason
// naming which side failed.
//
// Record-only rows are deliberately exempt (round-8 review, "Keep
// record-only transcript failures out of acceptance"): the CLI contract
// promises record-only cases never affect the run's exit code (see
// run_pair_milestone_s()'s `any_asserted_mismatch`), but every
// --pair-milestone-s invocation that CI runs also writes a transcript, and
// this validation used to apply uniformly to every row regardless of
// `asserted`. An incomplete or ambiguous record-only observation -- exactly
// the kind of real divergence this record-only harness exists to surface,
// not evidence backing a PASS/FAIL decision -- would make write_pair_transcript()
// fail and turn that observation into a hard CI failure anyway. Only rows
// whose bytes actually gate acceptance need the strict "never write
// ambiguous evidence" rule below.
std::string validate_pair_results(const std::vector<PairCaseResult>& results) {
    for (const auto& r : results) {
        if (!r.asserted) continue;
        const std::pair<const char*, const CaseResult*> sides[] = {{"envoy", &r.envoy},
                                                                   {"rut", &r.rut}};
        for (const auto& side : sides) {
            const std::string label = "case \"" + r.name + "\" (" + side.first + ")";
            if (!side.second->exchange_complete) {
                return label + ": downstream exchange did not complete (" +
                       describe_incomplete_exchange(*side.second) +
                       "); refusing to record it as evidence";
            }
            if (side.second->upstream_contact_count > 1) {
                return label + ": upstream was contacted " +
                       std::to_string(side.second->upstream_contact_count) +
                       " times (expected at most 1); refusing to record ambiguous evidence";
            }
        }
    }
    return "";
}

// Writes both sides' bytes for every pair case as a transcript header, in
// the same one-literal-per-wire-line style as `write_transcript`. This is
// the "<out.inc>" CI artifact evidence for PR 6: unlike the oracle
// transcript, each case here carries two upstream and two downstream
// literals (`_envoy_*` / `_rut_*`) so a reviewer can diff them directly.
bool write_pair_transcript(const std::string& path, const std::vector<PairCaseResult>& results) {
    const std::string validation_error = validate_pair_results(results);
    if (!validation_error.empty()) {
        std::cerr << "FAIL: refusing to write pair transcript: " << validation_error << "\n";
        return false;
    }
    std::ofstream out(path, std::ios::trunc);
    if (!out) return false;
    time_t now = time(nullptr);
    char date_buf[64];
    struct tm tm_buf{};
    gmtime_r(&now, &tm_buf);
    strftime(date_buf, sizeof(date_buf), "%Y-%m-%dT%H:%M:%SZ", &tm_buf);
    out << "#pragma once\n\n";
    out << "// Envoy-vs-generated-RUT pair transcript recorded against " << kEnvoyImage << " ("
        << date_buf << ").\n";
    out << "// Generated by tests/test_envoy_differential.cc --pair-milestone-s; do not\n";
    out << "// hand-edit. See docs/envoy-compatibility.md and envoy-pr-plan.md PR 6.\n\n";
    for (const auto& r : results) {
        // Sweep-8 review, "Treat ambiguous record-only evidence as
        // non-matching": the row header itself must say AMBIGUOUS, not
        // just "(record-only)", when either side is unreliable -- mirrors
        // compare_pair_case()'s stderr output, and does not require a
        // reader to notice the per-side NOTE lines below to realize this
        // row's bytes are not confirmed parity.
        const bool ambiguous =
            !r.asserted && (r.envoy.upstream_ambiguous || r.rut.upstream_ambiguous);
        out << "// " << r.name
            << (r.asserted ? " (asserted)"
                           : (ambiguous ? " (record-only, AMBIGUOUS)" : " (record-only)"))
            << "\n";
        // Record-only rows skip validate_pair_results()'s strict evidentiary
        // rule above, so an incomplete exchange or an ambiguous (>1) upstream
        // contact can reach here; flag it with a NOTE instead of silently
        // presenting the raw bytes as if they were as trustworthy as an
        // asserted row's (round-8 review, "Keep record-only transcript
        // failures out of acceptance").
        if (!r.asserted) {
            if (!r.envoy.exchange_complete)
                out << "// NOTE: " << r.name << " (envoy): downstream exchange did not complete ("
                    << describe_incomplete_exchange(r.envoy) << ")\n";
            if (!r.rut.exchange_complete)
                out << "// NOTE: " << r.name << " (rut): downstream exchange did not complete ("
                    << describe_incomplete_exchange(r.rut) << ")\n";
            if (r.envoy.upstream_contact_count > 1)
                out << "// NOTE: " << r.name << " (envoy): upstream was contacted "
                    << r.envoy.upstream_contact_count << " times (ambiguous evidence)\n";
            if (r.rut.upstream_contact_count > 1)
                out << "// NOTE: " << r.name << " (rut): upstream was contacted "
                    << r.rut.upstream_contact_count << " times (ambiguous evidence)\n";
            // Sweep-1 review, "Report the actual record-only ambiguity":
            // `upstream_ambiguous` is set by several distinct call sites
            // (a proxy crash, a reuseport collision, an upstream-idle
            // timeout, a duplicate contact, or genuinely unattributed
            // traffic elsewhere), so print the specific
            // `upstream_ambiguous_reason` each carries rather than a single
            // hard-coded explanation that may not describe what actually
            // happened.
            if (r.envoy.upstream_ambiguous)
                out << "// NOTE: " << r.name
                    << " (envoy): " << describe_ambiguity_reason(r.envoy.upstream_ambiguous_reason)
                    << " (ambiguous evidence)\n";
            if (r.rut.upstream_ambiguous)
                out << "// NOTE: " << r.name
                    << " (rut): " << describe_ambiguity_reason(r.rut.upstream_ambiguous_reason)
                    << " (ambiguous evidence)\n";
        }
        out << "static constexpr char kEnvoyVsRut_" << r.name << "_client[] =\n    "
            << wrap_wire_literal(r.envoy.client_bytes) << ";\n";
        if (!r.envoy.upstream_contacted)
            out << "// " << r.name << ": envoy upstream not contacted\n";
        out << "static constexpr char kEnvoyVsRut_" << r.name << "_envoy_upstream[] =\n    "
            << wrap_wire_literal(r.envoy.upstream_bytes) << ";\n";
        out << "static constexpr char kEnvoyVsRut_" << r.name << "_envoy_downstream[] =\n    "
            << wrap_wire_literal(r.envoy.downstream_bytes) << ";\n";
        if (!r.rut.upstream_contacted) out << "// " << r.name << ": rut upstream not contacted\n";
        out << "static constexpr char kEnvoyVsRut_" << r.name << "_rut_upstream[] =\n    "
            << wrap_wire_literal(r.rut.upstream_bytes) << ";\n";
        out << "static constexpr char kEnvoyVsRut_" << r.name << "_rut_downstream[] =\n    "
            << wrap_wire_literal(r.rut.downstream_bytes) << ";\n\n";
    }
    // Explicitly flush and close before checking the stream's state, exactly
    // like write_transcript() (round-16 review, "Flush the pair transcript
    // before reporting success"): `return static_cast<bool>(out)` here ran
    // *before* the stream's destructor performed its implicit final
    // flush/close, so a deferred write error (ENOSPC, a quota, or another
    // failure that only surfaces at that final flush) was never observed --
    // the caller could be told the pair transcript -- the CI artifact for
    // PR 6 -- was written successfully while a truncated or empty file was
    // left on disk.
    out.flush();
    out.close();
    if (!out.good()) {
        // Sweep-13 review, "Remove failed transcript files before artifact
        // upload": see write_transcript()'s identical fix (same file) --
        // this pair transcript is uploaded with `if: always()` too, so a
        // truncated file left behind after any post-open() failure here
        // could be published as if it were complete evidence. Best-effort,
        // same as there.
        unlink(path.c_str());
        return false;
    }
    return true;
}

int count_header(const std::string& raw, const std::string& name) {
    const size_t header_end = raw.find("\r\n\r\n");
    std::string headers = header_end == std::string::npos ? raw : raw.substr(0, header_end);
    int count = 0;
    size_t start = 0;
    while (start < headers.size()) {
        size_t line_end = headers.find("\r\n", start);
        if (line_end == std::string::npos) line_end = headers.size();
        const std::string line =
            headers.substr(start, rut::test::checked_test_difference<size_t>(line_end, start));
        const size_t colon = line.find(':');
        if (colon != std::string::npos) {
            std::string key = line.substr(0, colon);
            if (key.size() == name.size() &&
                std::equal(key.begin(), key.end(), name.begin(), [](char a, char b) {
                    return std::tolower(static_cast<unsigned char>(a)) ==
                           std::tolower(static_cast<unsigned char>(b));
                }))
                rut::test::add_test_count(count);
        }
        if (line_end == headers.size()) break;
        start = rut::test::checked_test_sum<size_t>(line_end, 2u);
    }
    return count;
}

const CaseResult* find_case(const std::vector<CaseResult>& results, const std::string& name) {
    for (const auto& r : results)
        if (r.name == name) return &r;
    return nullptr;
}

bool assert_get_smoke(const std::vector<CaseResult>& results) {
    const CaseResult* c = find_case(results, "get_smoke");
    if (c == nullptr) {
        std::cerr << "FAIL [get_smoke]: case missing\n";
        return false;
    }
    bool ok = true;
    if (!starts_with(c->downstream_bytes, "HTTP/1.1 200 ")) {
        std::cerr << "FAIL [get_smoke]: downstream does not start with \"HTTP/1.1 200 \"\n";
        ok = false;
    }
    if (!ends_with(c->downstream_bytes, "hello")) {
        std::cerr << "FAIL [get_smoke]: downstream does not end with \"hello\"\n";
        ok = false;
    }
    if (!c->upstream_contacted) {
        std::cerr << "FAIL [get_smoke]: upstream was not contacted\n";
        ok = false;
    } else {
        const size_t line_end = c->upstream_bytes.find("\r\n");
        const std::string request_line = line_end == std::string::npos
                                             ? c->upstream_bytes
                                             : c->upstream_bytes.substr(0, line_end);
        if (request_line != "GET /smoke?q=1 HTTP/1.1") {
            std::cerr << "FAIL [get_smoke]: upstream request line was \"" << request_line
                      << "\", expected \"GET /smoke?q=1 HTTP/1.1\"\n";
            ok = false;
        }
        if (count_header(c->upstream_bytes, "host") != 1 ||
            !header_equals_ci(c->upstream_bytes, "host", "client.example")) {
            std::cerr << "FAIL [get_smoke]: upstream did not have exactly one host header equal "
                         "to \"client.example\"\n";
            ok = false;
        }
    }
    if (!header_equals_ci(c->downstream_bytes, "server", "envoy")) {
        std::cerr << "FAIL [get_smoke]: downstream server header was not \"envoy\"\n";
        ok = false;
    }
    return ok;
}

bool assert_connect_failure(const std::vector<CaseResult>& results) {
    const CaseResult* c = find_case(results, "connect_failure");
    if (c == nullptr) {
        std::cerr << "FAIL [connect_failure]: case missing\n";
        return false;
    }
    if (!starts_with(c->downstream_bytes, "HTTP/1.1 503 ")) {
        std::cerr << "FAIL [connect_failure]: downstream does not start with \"HTTP/1.1 503 \"\n";
        return false;
    }
    return true;
}

// ── --oracle-milestone-s ─────────────────────────────────────────────────

int container_name_suffix_counter = 0;

std::string make_container_name(const char* label) {
    const int suffix = container_name_suffix_counter;
    rut::test::add_test_count(container_name_suffix_counter);
    return std::string("rut-envoy-oracle-") + std::to_string(getpid()) + "-" + label + "-" +
           std::to_string(suffix);
}

// Case-insensitive scan of an Envoy log for a bind-collision message (Envoy
// logs `Address already in use` when its own listen() call races another
// process for the port), used by launch_envoy_with_port_retry() to tell a
// genuine startup failure apart from a port collision worth retrying.
bool log_indicates_address_in_use(const std::string& path) {
    std::ifstream in(path);
    if (!in) return false;
    std::stringstream ss;
    ss << in.rdbuf();
    std::string contents = ss.str();
    std::transform(contents.begin(), contents.end(), contents.begin(), [](unsigned char c) {
        return static_cast<char>(std::tolower(c));
    });
    return contents.find("address already in use") != std::string::npos ||
           contents.find("address in use") != std::string::npos;
}

// Launches `envoy` against a bootstrap rendered from `*listen_port` and
// `other_port` (the upstream port for run 1, the deliberately-closed port for
// run 2), and waits for it to accept connections.
//
// Envoy binds `*listen_port` itself inside the container, so unlike the
// recording upstream's port (reserved end to end via
// allocate_bound_loopback_port()/RecordingUpstream::adopt()), this harness
// can only probe-allocate the number and hand it to Envoy, leaving a window
// for another process to take it first. When that happens,
// wait_ready_and_confirm_ownership() fails (either because Envoy's own log
// names the collision immediately, or, if a foreign listener was briefly
// mistaken for readiness, because the docker child exits during the
// post-readiness grace period) and this function retries on a freshly
// allocated port, up to kMaxListenPortAttempts attempts total (round-6
// review, "detect a collision ... retry with a fresh port ... print that it
// retried, and never record a failed attempt as evidence"; round-7 review,
// "readiness may observe a foreign listener"). A failed attempt's container
// is torn down before either retrying or returning, so nothing from it
// survives to be mistaken for evidence; only a `true` return leaves
// `envoy`/`*listen_port` describing a live, ready Envoy instance confirmed
// to still own the port.
bool launch_envoy_with_port_retry(const std::string& dir,
                                  const char* label,
                                  uint16_t* listen_port,
                                  uint16_t other_port,
                                  EnvoyInstance* envoy,
                                  std::string* error,
                                  const std::string& bootstrap_template = kBootstrapTemplate) {
    const std::string bootstrap_path = dir + "/bootstrap.json";
    for (::safecpp::range_int<1, __int128_t{kMaxListenPortAttempts} + 2> attempt;
         attempt <= kMaxListenPortAttempts;
         ++attempt) {
        if (!write_file_mode(bootstrap_path,
                             render_bootstrap(*listen_port, other_port, bootstrap_template),
                             0644)) {
            *error = "could not write bootstrap.json";
            return false;
        }
        envoy->name = make_container_name(label);
        envoy->log_path = dir + "/envoy-attempt" + std::to_string(attempt.to<int>()) + ".log";
        if (!envoy->launch(bootstrap_path, *listen_port)) {
            *error = "could not fork/exec docker run";
            return false;
        }
        bool reuseport_collision = false;
        if (wait_ready_and_confirm_ownership(
                *listen_port, *envoy, 15'000, 300, error, &reuseport_collision)) {
            return true;
        }

        // Round-12 review, "Detect concurrent SO_REUSEPORT owners before
        // accepting readiness": a co-owner detected by
        // count_listeners_on_port() never leaves Envoy's own log naming an
        // address-in-use collision (its bind() genuinely succeeded), so
        // that signal alone is folded into `collided` here to take the
        // same retry-on-a-fresh-port path as a real bind collision.
        const bool collided = reuseport_collision || log_indicates_address_in_use(envoy->log_path);
        // Sweep-6 review, "Abort retries when failed Envoy cleanup remains
        // pending": stop()'s result alone conflates two different failures
        // -- the docker-run CLIENT process merely exiting early (entirely
        // expected for a real bind collision, and already handled by the
        // `collided` retry below) versus docker_rm_force() actually
        // failing to confirm the CONTAINER's removal (sweep-3 review,
        // "Preserve cleanup state when docker rm fails" -- stop()
        // deliberately leaves `launched` true and `name` naming the
        // still-possibly-live container in that case). Checking
        // `envoy->docker_cleanup_failed` specifically, rather than
        // `!envoy->stop()`, means a benign early-exit-during-collision
        // still retries as before, while an unconfirmed removal aborts:
        // otherwise the next loop iteration would overwrite both
        // `envoy->name` and `envoy->pid` for a brand-new attempt,
        // permanently losing the only handle this process ever had on the
        // old container -- nothing would ever retry removing it again,
        // leaving a stray host-network container and listener behind to
        // contaminate later attempts or tests.
        envoy->stop();
        if (envoy->docker_cleanup_failed) {
            *error = "could not confirm cleanup of a failed Envoy launch attempt (" +
                     envoy->unexpected_exit_description +
                     "); refusing to retry with a new container while the old one may still "
                     "exist";
            return false;
        }
        if (!collided || attempt == kMaxListenPortAttempts) return false;

        uint16_t fresh_port = 0;
        if (!allocate_loopback_port(&fresh_port)) {
            *error = "could not allocate a replacement loopback port after a bind collision";
            return false;
        }
        std::cerr << "RETRY: Envoy listener port " << *listen_port
                  << " lost a bind race to another process (attempt " << attempt.to<int>() << "/"
                  << kMaxListenPortAttempts << "); retrying on port " << fresh_port << "\n";
        *listen_port = fresh_port;
    }
    return false;
}

// Scan of rut's own stderr log for its listen/bind failure message
// (src/main.cc's run_shards(): `write_str("Failed to create listen socket
// for shard "); ...; write_error("", lfd_result.error())`, where
// write_error() renders `Error::code` -- the raw errno
// (include/rut/runtime/error.h's `from_errno`) -- as `errno=<N>`; the
// `create_listen_socket`/`bind_listener_shard` path that produces it,
// include/rut/runtime/socket.h and listener_context.h, reports EADDRINUSE
// verbatim from a failed bind()). Matches on that literal errno value rather
// than a platform-specific strerror string, the same way
// log_indicates_address_in_use() matches Envoy's own log text, so this only
// fires for the one errno a bind()/listen() collision actually produces,
// never for an unrelated startup failure that happens to also name "listen
// socket".
bool rut_log_indicates_address_in_use(const std::string& path) {
    std::ifstream in(path);
    if (!in) return false;
    std::stringstream ss;
    ss << in.rdbuf();
    const std::string contents = ss.str();
    return contents.find("Failed to create listen socket") != std::string::npos &&
           contents.find(std::string("errno=") + std::to_string(EADDRINUSE)) != std::string::npos;
}

// The exact bytes of an OPTIONS * request: both Envoy and every generated
// rut config answer this locally with a 404, never routing it to an
// upstream (docs/envoy-compatibility.md, "Local replies (404 for OPTIONS *
// and authority-form CONNECT)"), and the committed oracle fixture pins the
// exact downstream bytes for it (kEnvoyOracle_options_star_downstream in
// fixtures/envoy_oracle_milestone_s.inc: status 404, `server: envoy` --
// the converter mirrors Envoy's own default server_name byte for byte).
// Used below as the RUT-ownership readiness probe: a request no bootstrap
// this harness ever generates can route anywhere, so a correct answer can
// never come from an upstream having been contacted.
constexpr char kReadinessProbeRequest[] = "OPTIONS * HTTP/1.1\r\nHost: client.example\r\n\r\n";

// Reads just the status line and header block of one HTTP/1.x response from
// `fd`, bounded by `timeout_ms`. Unlike read_http_message() above, this
// never reads a body and applies none of that function's persistence/framing
// checks: it exists only to let the readiness probe below inspect a status
// code and a header, and the caller tears the connection down the instant
// the header block is captured (or the read fails) either way.
bool read_response_head(int fd, int timeout_ms, std::string* out) {
    std::string buf;
    const int64_t deadline = deadline_after_ms(timeout_ms);
    char chunk[4096];
    for (;;) {
        const size_t header_end = buf.find("\r\n\r\n");
        if (header_end != std::string::npos) {
            *out = buf.substr(0, header_end);
            return true;
        }
        const int64_t remaining = remaining_until_ms(deadline);
        if (remaining <= 0) return false;
        pollfd pfd{fd, POLLIN, 0};
        if (poll(&pfd, 1, poll_timeout_ms(remaining)) <= 0) return false;
        const ssize_t n = recv(fd, chunk, sizeof(chunk), 0);
        if (n <= 0) return false;
        buf.append(chunk, static_cast<size_t>(n));
    }
}

// Round-9 review, "Do not accept a RUT-like response as proof of
// ownership": rut_probe_confirms_ownership()'s HTTP-level probe alone cannot
// tell a genuine `rut` process apart from ANOTHER generated-rut process that
// happens to win the same probe-allocated port -- every generated rut
// config answers `kReadinessProbeRequest` with the exact same 404 +
// `server: envoy` bytes, so a foreign one still between its own failed
// bind() and exit can be mistaken for confirmed ownership. Close the gap
// with process-side evidence, the same way PR #694 closed it for Envoy
// (`log_indicates_address_in_use()`/its RUT counterpart just above): require
// rut's own captured stdout/stderr to show it actually completed its
// post-bind startup for THIS port (src/main.cc's `write_str("Listening on
// port "); write_u32(port); write_str(" with ");` line -- confirmed exact
// text) and never logged the bind-failure text
// `rut_log_indicates_address_in_use()` matches. A pure function taking the
// log's contents (not a path) so it can be exercised directly with literal
// strings, independent of any real file or process.
bool rut_log_confirms_listener(const std::string& log_contents, uint16_t port) {
    if (log_contents.find("Failed to create listen socket") != std::string::npos &&
        log_contents.find(std::string("errno=") + std::to_string(EADDRINUSE)) !=
            std::string::npos) {
        return false;
    }
    return log_contents.find(std::string("Listening on port ") + std::to_string(port) + " with") !=
           std::string::npos;
}

// wait_ready()/tcp_port_open() only prove that *some* process is now
// accepting connections on `port` -- the same limitation
// wait_ready_and_confirm_ownership() (EnvoyInstance overload, above) exists
// to close for Envoy's docker child. Unlike that child, though, a foreign
// process racing rut for a probe-allocated port has no reason to ever exit
// on its own once rut's own bind() attempt fails with EADDRINUSE: rut fails
// closed and exits, but nothing makes the FOREIGN listener go away, so the
// short "did the tracked child die during a grace period" check that works
// for Envoy's docker child cannot catch this case here -- a long-lived
// foreign listener would pass an alive-only check forever. Prove ownership
// instead by holding a real HTTP/1.1 conversation: `rut`, unlike an
// arbitrary foreign listener, answers `kReadinessProbeRequest` with a
// specific 404 (`server: envoy`) and never forwards it anywhere, so a
// correct answer can only come from the generated rut config itself
// (round-8 review, "Verify RUT owns the port before declaring readiness") --
// AND, since another generated rut process can answer identically (round-9
// review above), confirms `rut.log_path` shows the tracked child itself
// completed startup on this exact port via rut_log_confirms_listener(). A
// probe reply that matches but whose log does not (yet) confirm ownership
// falls through and retries, rather than being trusted alone: the log may
// simply not have flushed yet, or it may belong to a different, still-dying
// foreign process. Retries the whole connect+probe+alive-check cycle --
// rechecking the tracked child is still alive on every iteration, not just
// once -- until either it succeeds or `deadline_ms` (wall clock) runs out:
// rut can accept a TCP connection slightly before its own request-handling
// loop is ready to answer one.
bool rut_probe_confirms_ownership(uint16_t port, RutInstance& rut, int64_t deadline_ms) {
    while (now_ms() < deadline_ms) {
        if (rut.pid > 0) {
            int status = 0;
            const pid_t waited = waitpid(rut.pid, &status, WNOHANG);
            if (waited == rut.pid) {
                rut.pid = -1;
                return false;
            }
        }
        const int budget_ms = poll_timeout_ms(remaining_until_ms(deadline_ms), 1000);
        if (budget_ms > 0) {
            const int fd = connect_with_timeout(port, budget_ms);
            if (fd >= 0) {
                std::string head;
                const bool answered = send_all(fd, kReadinessProbeRequest) &&
                                      read_response_head(fd, budget_ms, &head);
                close(fd);
                if (answered && starts_with(head, "HTTP/1.1 404 ") &&
                    header_equals_ci(head, "server", "envoy")) {
                    std::ifstream log_in(rut.log_path);
                    std::stringstream log_ss;
                    log_ss << log_in.rdbuf();
                    if (rut_log_confirms_listener(log_ss.str(), port)) return true;
                }
            }
        }
        struct timespec ts{0, 20'000'000};
        nanosleep(&ts, nullptr);
    }
    return false;
}

// RUT counterpart to wait_ready_and_confirm_ownership(EnvoyInstance&, ...)
// above: wait_ready() alone can be fooled by a foreign listener that already
// owns the probe-allocated port (see rut_probe_confirms_ownership()'s
// comment for why the Envoy-side grace-period trick does not transfer), so
// launch_rut_with_port_retry() below must not treat plain TCP acceptance as
// readiness. `confirm_ms` bounds the probe phase separately from
// `timeout_ms` (which wait_ready() may already have spent waiting for the
// initial TCP accept).
bool wait_ready_and_confirm_ownership(
    uint16_t port, RutInstance& rut, int timeout_ms, int confirm_ms, std::string* error) {
    if (!wait_ready(port, rut, timeout_ms, error)) return false;
    if (!rut_probe_confirms_ownership(port, rut, deadline_after_ms(confirm_ms))) {
        *error =
            "did not observe rut's own HTTP local reply (404, server: envoy) on the listener "
            "port before the deadline; a different process likely won the bind race, or rut "
            "exited while this harness was confirming ownership";
        return false;
    }
    // --shards 1 binds exclusively; another process cannot join the listener.
    return true;
}

// RUT-side counterpart to launch_envoy_with_port_retry(), used everywhere
// this file launches `rut` against a converted milestone-S bootstrap
// (--pair-milestone-s and --self-test's RUT pass): renders a bootstrap for
// `*listen_port`/`other_port`, converts it with `converter_binary`, and
// launches `rut_binary` against the result, waiting for it to accept
// connections. RUT binds `*listen_port` itself (the port is baked into the
// generated .rut source by rut-envoy-convert, same as Envoy binding the port
// baked into its own bootstrap JSON), so like Envoy's listener port this one
// can only be probe-allocated by this harness, leaving the same bind-race
// window; when rut's own stderr names the collision
// (rut_log_indicates_address_in_use()), this retries on a freshly allocated
// port, up to kMaxListenPortAttempts attempts total -- the same "detect a
// collision ... retry with a fresh port ... print that it retried, and never
// record a failed attempt as evidence" contract as
// launch_envoy_with_port_retry() (round-6 review on PR #694, mirrored here
// for RUT). A failed attempt's process and converted source are torn down /
// left unreferenced before either retrying or returning, so nothing from it
// survives to be mistaken for evidence; only a `true` return leaves
// `rut`/`*listen_port`/`*rut_source_path` describing a live, ready `rut`
// instance backed by the bootstrap that produced it.
bool launch_rut_with_port_retry(const std::string& dir,
                                const std::string& rut_binary,
                                const std::string& converter_binary,
                                uint16_t* listen_port,
                                uint16_t other_port,
                                std::string* rut_source_path,
                                RutInstance* rut,
                                std::string* error,
                                const std::string& bootstrap_template = kBootstrapTemplate,
                                const std::string& native_source = "",
                                const std::string& backend = "") {
    const std::string bootstrap_path = dir + "/bootstrap-rut.json";
    for (::safecpp::range_int<1, __int128_t{kMaxListenPortAttempts} + 2> attempt;
         attempt <= kMaxListenPortAttempts;
         ++attempt) {
        if (!write_file_mode(bootstrap_path,
                             render_bootstrap(*listen_port, other_port, bootstrap_template),
                             0644)) {
            *error = "could not write bootstrap.json";
            return false;
        }
        *rut_source_path = dir + "/out-attempt" + std::to_string(attempt.to<int>()) + ".rut";
        std::string convert_stderr;
        bool source_ok = false;
        if (native_source.empty()) {
            source_ok = run_converter_to_file(
                converter_binary, bootstrap_path, *rut_source_path, &convert_stderr);
        } else {
            std::string source = native_source;
            replace_all(&source, "%LISTEN_PORT%", std::to_string(*listen_port));
            source_ok = write_file_mode(*rut_source_path, source, 0644);
        }
        if (!source_ok) {
            *error = native_source.empty()
                         ? "rut-envoy-convert did not exit 0 with warnings-only stderr"
                         : "could not write native Rut source";
            if (!convert_stderr.empty()) *error += "; stderr: " + convert_stderr;
            return false;
        }
        rut->log_path = dir + "/rut-attempt" + std::to_string(attempt.to<int>()) + ".log";
        if (!rut->launch(rut_binary, *rut_source_path, backend)) {
            *error = "could not fork/exec rut";
            return false;
        }
        if (wait_ready_and_confirm_ownership(*listen_port, *rut, 15'000, 5'000, error)) return true;

        // Exclusive listening turns both early and late competing binds into
        // EADDRINUSE; retry only when this child's log confirms that failure.
        const bool collided = rut_log_indicates_address_in_use(rut->log_path);
        rut->stop();
        if (!collided || attempt == kMaxListenPortAttempts) return false;

        uint16_t fresh_port = 0;
        if (!allocate_loopback_port(&fresh_port)) {
            *error = "could not allocate a replacement loopback port after a bind collision";
            return false;
        }
        std::cerr << "RETRY: rut listener port " << *listen_port
                  << " lost a bind race to another process (attempt " << attempt.to<int>() << "/"
                  << kMaxListenPortAttempts << "); retrying on port " << fresh_port << "\n";
        *listen_port = fresh_port;
    }
    return false;
}

// Round-12 review, "Prevent record-only crashes from failing pair mode":
// classifies a proxy `stop()` failure observed by a record-only-only
// instance in either run_oracle_milestone_s() or run_pair_milestone_s() --
// called ONLY after that phase's asserted instance already ran to
// completion, was stopped, and had its own upstream evidence captured and
// validated -- as a non-fatal NOTE rather than a hard failure. A proxy
// crash that happened during (or before) the asserted batch is already
// caught independently: the affected asserted case's own exchange would be
// incomplete, which (in pair mode) compare_pair_case()'s `both_complete`
// check turns into an asserted MISMATCH regardless of this function. So a
// `stop()` failure reaching here can only mean the proxy died during or
// after the record-only batch, which the CLI contract says must never gate
// acceptance -- note it and mark every record-only result ambiguous
// instead.
void note_record_only_phase_crash(const char* proxy_label,
                                  const std::string& unexpected_exit_description,
                                  std::vector<CaseResult>* record_only_results) {
    std::cerr << "NOTE: " << proxy_label
              << " exited unexpectedly during or after the record-only batch ("
              << unexpected_exit_description
              << "); asserted evidence was already captured, so this does not fail the run\n";
    for (auto& r : *record_only_results) mark_upstream_ambiguous(&r, AmbiguityReason::kProxyCrash);
}

// Sweep-11 review, "Fail record-only phases when Docker cleanup fails":
// classifies a failed EnvoyInstance::stop() from a record-only-only
// instance (the same "unambiguously attributable to this instance" call
// site note_record_only_phase_crash() itself documents) into exactly one
// of two outcomes, instead of treating every false return the same way:
//   - `docker_cleanup_failed`: docker_rm_force() could not confirm the
//     container was actually removed. This is fatal, even though
//     record-only phases otherwise never gate the exit code, because
//     letting the run continue (or pass) risks leaving a live container
//     -- and the host-network listener it holds -- running, with nothing
//     but the destructor's own unchecked retry to (maybe) clean it up
//     later. With a reuse-port collision already in play, the very next
//     step in both call sites either skips the port-closure check
//     entirely or moves pair mode to a fresh port, so a leaked container
//     here would otherwise go completely unnoticed.
//   - anything else (an ordinary process crash): unchanged -- the
//     existing non-gating NOTE via note_record_only_phase_crash().
// Returns empty when handled non-fatally (the NOTE was already emitted);
// otherwise returns a message the caller must report as FAIL and return 1
// for, after its own upstream.stop() cleanup.
std::string classify_record_only_envoy_stop_failure(const EnvoyInstance& envoy_record_only,
                                                    std::vector<CaseResult>* record_only_results) {
    if (envoy_record_only.docker_cleanup_failed) {
        return envoy_record_only.unexpected_exit_description;
    }
    note_record_only_phase_crash(
        "envoy", envoy_record_only.unexpected_exit_description, record_only_results);
    return "";
}

int run_oracle_milestone_s(const std::string& output_path) {
    const std::string stale_transcript_error = remove_stale_transcript(output_path);
    if (!stale_transcript_error.empty()) {
        std::cerr << "FAIL: " << stale_transcript_error << "\n";
        return 1;
    }
    const std::string missing = check_docker_prerequisites();
    if (!missing.empty()) return missing_prerequisite(missing);

    // The recording upstream's port is reserved end to end: this process
    // binds and listens on it right here and keeps that same socket alive
    // until RecordingUpstream::adopt() takes it over, so no other process can
    // ever grab it out from under us (round-6 review, "Keep allocated ports
    // reserved until their consumers bind"). Envoy's two listener ports can
    // only be probe-allocated (Envoy binds its own port inside the
    // container), so they still go through allocate_distinct_ports() below.
    // The connect_failure case's "closed" port is likewise reserved end to
    // end via allocate_reserved_closed_port(): it stays bound but
    // non-listening (never probed-and-released) so no other host process can
    // claim it before run 2's connect attempt (round-7 review, "Keep the
    // connect-failure port reserved").
    BoundPort upstream_bound;
    if (!allocate_bound_loopback_port(&upstream_bound)) {
        std::cerr << "FAIL: could not allocate loopback port for the recording upstream\n";
        return 1;
    }
    const uint16_t upstream_port1 = upstream_bound.port;

    BoundPort closed_reserved;
    if (!allocate_reserved_closed_port(&closed_reserved)) {
        std::cerr << "FAIL: could not allocate the connect_failure case's closed port\n";
        close(upstream_bound.fd);
        return 1;
    }
    const uint16_t closed_port = closed_reserved.port;

    uint16_t listen_port1 = 0, listen_port2 = 0;
    if (!allocate_distinct_ports({&listen_port1, &listen_port2})) {
        std::cerr << "FAIL: could not allocate loopback ports\n";
        close(upstream_bound.fd);
        close(closed_reserved.fd);
        return 1;
    }

    std::vector<CaseResult> results;

    // ---- Run 1: live recording upstream ----
    {
        TempDir dir("rut-envoy-oracle");
        if (dir.empty()) {
            std::cerr << "FAIL: could not create temp directory\n";
            return 1;
        }
        RecordingUpstream upstream;
        for (const auto& spec : run1_cases())
            upstream.set_reply(spec.upstream_path, spec.upstream_reply);
        if (!upstream.adopt(upstream_bound.fd)) {
            std::cerr << "FAIL: could not start recording upstream\n";
            close(upstream_bound.fd);
            return 1;
        }

        const auto cases = run1_cases();
        std::vector<CaseSpec> asserted_cases, record_only_cases;
        split_asserted_and_record_only(cases, &asserted_cases, &record_only_cases);

        auto run_and_collect = [&](const std::vector<CaseSpec>& subset) {
            std::vector<CaseResult> local;
            local.reserve(subset.size());
            for (const auto& spec : subset) {
                CaseResult r;
                if (!run_client_case(listen_port1, spec, &r))
                    std::cerr << "WARN: case " << spec.name
                              << " exchange did not complete cleanly ("
                              << describe_incomplete_exchange(r) << ")\n";
                local.push_back(std::move(r));
            }
            return local;
        };

        // Round-11 review, "Attribute duplicate contacts to the originating
        // case": run the asserted cases to completion and attribute their
        // upstream evidence before the record-only cases run. Round-15/
        // round-16 review, "Stop Envoy before snapshotting oracle upstream
        // traffic": the asserted and record-only batches now each get their
        // OWN Envoy instance (mirroring run_pair_milestone_s()), and each
        // instance is stopped and validated BEFORE its upstream evidence is
        // inspected, not after -- a delayed duplicate or unlisted request
        // Envoy emits during its own shutdown/cleanup (after the client
        // already got its response) would otherwise arrive on the wire
        // after the snapshot and be silently discarded by clear_requests()
        // below. Round-18 review, "Reject unlisted upstream traffic in
        // oracle mode": both batches now reconcile upstream.all_requests()
        // via fill_upstream_bytes() (shared with run_pair_milestone_s())
        // instead of only ever querying each case's own declared path, so
        // an extra request to a path nothing declared is no longer invisible
        // to write_transcript(). Round-18 review, "Wait for upstream
        // handlers before inspecting asserted traffic": stopping the proxy
        // does not synchronize with the upstream's own independent
        // connection-handler threads, so both batches also wait for
        // RecordingUpstream::wait_idle() before calling fill_upstream_bytes().
        EnvoyInstance envoy_asserted;
        std::string ready_error;
        if (!launch_envoy_with_port_retry(dir.path(),
                                          "run1-asserted",
                                          &listen_port1,
                                          upstream_port1,
                                          &envoy_asserted,
                                          &ready_error)) {
            std::cerr << "FAIL: " << ready_error << "\n";
            dump_log(envoy_asserted.log_path);
            upstream.stop();
            return 1;
        }

        // launch_envoy_with_port_retry() above already ran the ownership
        // probe (wait_ready_and_confirm_ownership()) against this same live
        // recording upstream; confirm it never actually reached it (round-8
        // review, "the recording upstream must not be contacted by the
        // probe"), before any of run1_cases()'s own evidence -- including
        // the later options_star case, which shares this same request
        // target and is likewise never contacted -- is collected below.
        if (!upstream.requests_for(kOwnershipProbeTarget).empty()) {
            std::cerr << "FAIL: the listener-ownership probe contacted the recording upstream; "
                         "the asterisk-form request must be answered by Envoy's own "
                         "router-not-found local reply, never routed to a cluster\n";
            envoy_asserted.stop();
            upstream.stop();
            return 1;
        }

        auto asserted_results = run_and_collect(asserted_cases);
        // Round-18 review, "Keep exclusive ownership for the whole RUT
        // phase": re-check listener ownership right after the batch, before
        // this instance is stopped -- see check_no_reuseport_collision_
        // after_batch()'s comment for why the readiness-time check alone
        // isn't enough.
        const std::string asserted_reuseport_error =
            check_no_reuseport_collision_after_batch(listen_port1, kEnvoyContainerUid);
        if (!asserted_reuseport_error.empty()) {
            std::cerr << "FAIL: " << asserted_reuseport_error << "\n";
            envoy_asserted.stop();
            upstream.stop();
            return 1;
        }
        if (!envoy_asserted.stop()) {
            std::cerr << "FAIL: envoy exited unexpectedly before teardown ("
                      << envoy_asserted.unexpected_exit_description << ")\n";
            dump_log(envoy_asserted.log_path);
            upstream.stop();
            return 1;
        }
        // Round-20 review, "Reject asserted evidence when upstream
        // quiescence times out": a timeout here must fail this asserted
        // batch, not be silently ignored.
        std::string idle_timeout_error;
        if (!require_upstream_idle_for_asserted_batch(
                upstream, 2000, "oracle asserted", &idle_timeout_error)) {
            std::cerr << "FAIL: " << idle_timeout_error << "\n";
            upstream.stop();
            return 1;
        }
        if (!fill_upstream_bytes(&asserted_results, asserted_cases, upstream)) {
            upstream.stop();
            return 1;
        }
        if (!wait_port_closed(listen_port1, 5000)) {
            std::cerr << "FAIL: listener port " << listen_port1
                      << " did not become free after stopping the asserted-batch Envoy instance\n";
            upstream.stop();
            return 1;
        }
        upstream.clear_requests();

        // Record-only cases run against a SEPARATE instance, launched only
        // after the asserted instance's own evidence is already safely
        // captured -- see split_asserted_and_record_only()'s comment for
        // why isolation matters, and note_record_only_phase_crash()'s for
        // why this instance's own teardown failure is a NOTE, not fatal.
        EnvoyInstance envoy_record_only;
        if (!launch_envoy_with_port_retry(dir.path(),
                                          "run1-record-only",
                                          &listen_port1,
                                          upstream_port1,
                                          &envoy_record_only,
                                          &ready_error)) {
            std::cerr << "FAIL: " << ready_error << "\n";
            dump_log(envoy_record_only.log_path);
            upstream.stop();
            return 1;
        }
        auto record_only_results = run_and_collect(record_only_cases);
        // Never fatal here: a reuseport collision or teardown crash during
        // the record-only batch must not gate acceptance, only note the
        // ambiguity (round-9/round-12/round-18 review). The CHECK itself
        // must still run before stop() below (checking after would be
        // pointless -- the port may already be free once the process under
        // test is gone), but sweep-3 review, "Preserve crashes alongside
        // reuse-port ambiguity": applying its mark_upstream_ambiguous()
        // call is deferred until AFTER the crash check just below, so a
        // same-batch crash (recorded first) is never masked by a
        // coincident reuseport collision -- mirrors the identical crash-
        // vs-idle-timeout fix (round-21/sweep-2 review) for the same
        // first-reason-wins reason.
        const std::string record_only_reuseport_error =
            check_no_reuseport_collision_after_batch(listen_port1, kEnvoyContainerUid);
        if (!record_only_reuseport_error.empty()) {
            std::cerr << "NOTE: " << record_only_reuseport_error << "\n";
        }
        if (!envoy_record_only.stop()) {
            dump_log(envoy_record_only.log_path);
            const std::string fatal_error =
                classify_record_only_envoy_stop_failure(envoy_record_only, &record_only_results);
            if (!fatal_error.empty()) {
                std::cerr << "FAIL: " << fatal_error << "\n";
                upstream.stop();
                return 1;
            }
        }
        if (!record_only_reuseport_error.empty()) {
            for (auto& r : record_only_results)
                mark_upstream_ambiguous(&r, AmbiguityReason::kReuseportCollision);
        }
        // Round-20 review, "Reject asserted evidence when upstream
        // quiescence times out": record-only phases downgrade the same
        // timeout to a NOTE instead of failing the run.
        note_upstream_idle_timeout_for_record_only_batch(
            upstream, 2000, "oracle record-only", &record_only_results);
        fill_upstream_bytes(&record_only_results, record_only_cases, upstream);
        // Round-19 review, "Keep record-only co-owners from failing pair
        // mode": a persistent SO_REUSEPORT co-owner (already classified as
        // a non-fatal NOTE above) necessarily keeps `listen_port1`
        // connectable even after this instance stops, so waiting for it to
        // close would time out and turn that NOTE into a fatal failure
        // anyway. Nothing else in oracle mode reuses `listen_port1`
        // afterward, so skip the wait entirely rather than needing a fresh
        // port.
        if (record_only_reuseport_error.empty() && !wait_port_closed(listen_port1, 5000)) {
            std::cerr << "FAIL: listener port " << listen_port1
                      << " did not become free after stopping the record-only-batch Envoy "
                         "instance\n";
            upstream.stop();
            return 1;
        }
        upstream.stop();

        results.insert(results.end(),
                       std::make_move_iterator(asserted_results.begin()),
                       std::make_move_iterator(asserted_results.end()));
        results.insert(results.end(),
                       std::make_move_iterator(record_only_results.begin()),
                       std::make_move_iterator(record_only_results.end()));
    }

    // ---- Run 2: connect_failure against a closed upstream port ----
    {
        TempDir dir("rut-envoy-oracle2");
        if (dir.empty()) {
            std::cerr << "FAIL: could not create temp directory\n";
            close(closed_reserved.fd);
            return 1;
        }
        EnvoyInstance envoy;
        std::string ready_error;
        if (!launch_envoy_with_port_retry(
                dir.path(), "run2", &listen_port2, closed_port, &envoy, &ready_error)) {
            std::cerr << "FAIL: " << ready_error << "\n";
            dump_log(envoy.log_path);
            close(closed_reserved.fd);
            return 1;
        }
        CaseSpec spec = run1_cases().front();  // get_smoke's exact client bytes
        CaseResult r;
        if (!run_client_case(listen_port2, spec, &r))
            std::cerr << "WARN: case connect_failure exchange did not complete cleanly ("
                      << describe_incomplete_exchange(r) << ")\n";
        // The connect-failure exchange is now complete; only past this point
        // is it safe to release the reservation on `closed_port` (round-7
        // review, "Keep the connect-failure port reserved").
        close(closed_reserved.fd);
        r.name = "connect_failure";  // run_client_case sets this from `spec` ("get_smoke");
                                     // override after the call, not before.
        r.upstream_contacted = false;
        results.push_back(std::move(r));
        // Round-19 review, "Recheck listener ownership after the
        // connect-failure case": `connect_failure` is asserted (see
        // kAssertedCaseNames), so a co-owner that joined `listen_port2`'s
        // SO_REUSEPORT group during this exchange -- and could have answered
        // it instead of the Envoy instance under test -- must fail this run
        // exactly like every run-1 asserted batch's post-batch check does.
        const std::string run2_reuseport_error =
            check_no_reuseport_collision_after_batch(listen_port2, kEnvoyContainerUid);
        if (!run2_reuseport_error.empty()) {
            std::cerr << "FAIL: " << run2_reuseport_error << "\n";
            envoy.stop();
            return 1;
        }
        if (!envoy.stop()) {
            std::cerr << "FAIL: envoy exited unexpectedly before teardown ("
                      << envoy.unexpected_exit_description << ")\n";
            dump_log(envoy.log_path);
            return 1;
        }
    }

    if (!write_transcript(output_path, results)) {
        std::cerr << "FAIL: could not write transcript to " << output_path << "\n";
        return 1;
    }
    std::cerr << "wrote transcript to " << output_path << "\n";

    const bool smoke_ok = assert_get_smoke(results);
    const bool connect_failure_ok = assert_connect_failure(results);
    return (smoke_ok && connect_failure_ok) ? 0 : 1;
}

// ── --pair-milestone-s (PR 6) ────────────────────────────────────────────

// Compares one pair case's Envoy and RUT observations, printing
// MATCH/MISMATCH with escaped literals for either mismatching side. Returns
// true iff both sides produced a complete exchange (see
// `CaseResult::exchange_complete`), both upstream and downstream bytes agree
// (downstream compared after `normalize_date_for_compare`, everything else
// byte for byte), AND -- for every case except the two named in
// `case_expects_upstream_forward` -- both sides actually contacted the
// upstream exactly once. Two exchanges that both failed identically (e.g. a
// connection refused on both sides yielding two empty buffers, or the
// recording upstream itself becoming unavailable and both proxies answering
// with matching, fully framed local error responses) must never report
// MATCH: that would let the harness pass without ever exercising forwarding
// at all.
bool compare_pair_case(const PairCaseResult& c) {
    const std::string preserved_date =
        c.name == "get_upstream_date_server" ? "Mon, 01 Jan 2024 00:00:00 GMT" : std::string();
    bool envoy_dates_valid = true;
    bool rut_dates_valid = true;
    const std::string envoy_down =
        normalize_date_for_compare(c.envoy.downstream_bytes, preserved_date, &envoy_dates_valid);
    const std::string rut_down =
        normalize_date_for_compare(c.rut.downstream_bytes, preserved_date, &rut_dates_valid);
    const bool both_complete = c.envoy.exchange_complete && c.rut.exchange_complete;
    const bool dates_valid = envoy_dates_valid && rut_dates_valid;
    const bool upstream_match = c.envoy.upstream_contacted == c.rut.upstream_contacted &&
                                c.envoy.upstream_bytes == c.rut.upstream_bytes;
    const bool expects_forward = case_expects_upstream_forward(c.name);
    // A forwarding case must show exactly one contact on both sides; an
    // exempt case (options_star, connect_failure, connect_authority) must
    // show exactly ZERO -- not merely "don't care" -- so that if both
    // proxies unexpectedly forwarded one of these (e.g. `options_star`
    // routed to an upstream that happens to answer identically on both
    // sides) the mismatch in what was supposed to stay local is still
    // caught instead of silently reported as MATCH (round-8 review,
    // "Require zero contacts for locally handled cases").
    const bool forwarding_exercised =
        expects_forward
            ? (c.envoy.upstream_contact_count == 1 && c.rut.upstream_contact_count == 1)
            : (c.envoy.upstream_contact_count == 0 && c.rut.upstream_contact_count == 0);
    const bool downstream_match = envoy_down == rut_down;
    const bool match =
        both_complete && dates_valid && upstream_match && forwarding_exercised && downstream_match;
    // Sweep-8 review, "Treat ambiguous record-only evidence as
    // non-matching": `upstream_ambiguous` (a proxy crash, a reuseport
    // collision, an upstream-idle timeout, a duplicate contact, or stray
    // traffic elsewhere -- see AmbiguityReason) means the harness itself
    // does not trust this side's evidence, regardless of what `match`
    // above computed from the captured bytes/counts: they can still
    // happen to agree by coincidence. Printing MATCH for evidence the
    // harness explicitly considers unreliable would mislead differential-
    // run triage into treating it as confirmed parity. Record-only rows
    // never gate the exit code either way (`c.asserted` is untouched
    // here), so this only changes what gets displayed/recorded, never
    // acceptance.
    const bool ambiguous = c.envoy.upstream_ambiguous || c.rut.upstream_ambiguous;
    if (ambiguous) {
        std::string reasons;
        if (c.envoy.upstream_ambiguous) {
            reasons += "envoy: " + describe_ambiguity_reason(c.envoy.upstream_ambiguous_reason);
        }
        if (c.rut.upstream_ambiguous) {
            if (!reasons.empty()) reasons += "; ";
            reasons += "rut: " + describe_ambiguity_reason(c.rut.upstream_ambiguous_reason);
        }
        std::cerr << "AMBIGUOUS[" << c.name << "]"
                  << (c.asserted ? " (asserted)" : " (record-only)") << " (" << reasons << ")\n";
    } else {
        std::cerr << (match ? "MATCH    [" : "MISMATCH [") << c.name << "]"
                  << (c.asserted ? " (asserted)" : " (record-only)") << "\n";
    }
    if (!both_complete) {
        std::cerr << "  incomplete exchange: envoy="
                  << (c.envoy.exchange_complete
                          ? "yes"
                          : "no (" + describe_incomplete_exchange(c.envoy) + ")")
                  << " rut="
                  << (c.rut.exchange_complete ? "yes"
                                              : "no (" + describe_incomplete_exchange(c.rut) + ")")
                  << "\n";
    }
    if (!dates_valid) {
        std::cerr << "  malformed synthesized Date (not a 29-byte RFC 1123 value): envoy="
                  << (envoy_dates_valid ? "ok" : "invalid")
                  << " rut=" << (rut_dates_valid ? "ok" : "invalid") << "\n";
    }
    if (!upstream_match) {
        std::cerr << "  upstream envoy: \"" << escape_wire_bytes(c.envoy.upstream_bytes) << "\"\n";
        std::cerr << "  upstream rut:   \"" << escape_wire_bytes(c.rut.upstream_bytes) << "\"\n";
    }
    if (!forwarding_exercised) {
        std::cerr << "  forwarding not exercised: envoy upstream_contact_count="
                  << c.envoy.upstream_contact_count
                  << " rut upstream_contact_count=" << c.rut.upstream_contact_count
                  << (expects_forward ? " (expected exactly 1 on each side)\n"
                                      : " (expected exactly 0 on each side; this case is exempt "
                                        "from forwarding)\n");
    }
    if (!downstream_match) {
        std::cerr << "  downstream envoy: \"" << escape_wire_bytes(envoy_down) << "\"\n";
        std::cerr << "  downstream rut:   \"" << escape_wire_bytes(rut_down) << "\"\n";
    }
    return match;
}

int run_pair_milestone_s(const std::string& rut_binary,
                         const std::string& converter_binary,
                         const std::string& transcript_path) {
    const std::string stale_transcript_error = remove_stale_transcript(transcript_path);
    if (!stale_transcript_error.empty()) {
        std::cerr << "FAIL: " << stale_transcript_error << "\n";
        return 1;
    }
    const std::string missing = check_docker_prerequisites();
    if (!missing.empty()) return missing_prerequisite(missing);

    // The recording upstream's port is reserved end to end, the same way
    // run_oracle_milestone_s() reserves it (round-6 review, "Keep allocated
    // ports reserved until their consumers bind"): this process binds and
    // listens on it right here and keeps that same socket alive until
    // RecordingUpstream::adopt() takes it over below, so no other process can
    // ever grab it out from under us. Envoy's two listener ports can only be
    // probe-allocated (Envoy binds its own port inside the container), so
    // they still go through allocate_distinct_ports() below; probe
    // allocation naturally never returns a still-bound port. The
    // connect_failure case's "closed" port is likewise reserved end to end
    // via allocate_reserved_closed_port(), exactly as run_oracle_milestone_s()
    // does: it stays bound but non-listening (never probed-and-released) so
    // no other host process can claim it before either side's run-2 connect
    // attempt (round-7 review, "Keep the connect-failure port reserved").
    BoundPort upstream_bound;
    if (!allocate_bound_loopback_port(&upstream_bound)) {
        std::cerr << "FAIL: could not allocate loopback port for the recording upstream\n";
        return 1;
    }
    const uint16_t upstream_port1 = upstream_bound.port;

    BoundPort closed_reserved;
    if (!allocate_reserved_closed_port(&closed_reserved)) {
        std::cerr << "FAIL: could not allocate the connect_failure case's closed port\n";
        close(upstream_bound.fd);
        return 1;
    }
    // The reservation must outlive BOTH sides' run-2 connect attempts, and
    // this function has many early-return failure paths between here and
    // there; release it from a guard rather than at every one of them (run 2
    // below also releases it explicitly once its exchanges are done).
    struct ClosedPortReservation {
        int fd;
        ~ClosedPortReservation() {
            if (fd >= 0) close(fd);
        }
        void release() {
            if (fd >= 0) close(fd);
            fd = -1;
        }
    } closed_reservation{closed_reserved.fd};
    const uint16_t closed_port = closed_reserved.port;

    uint16_t listen_port1 = 0, listen_port2 = 0;
    if (!allocate_distinct_ports({&listen_port1, &listen_port2})) {
        std::cerr << "FAIL: could not allocate loopback ports\n";
        close(upstream_bound.fd);
        return 1;
    }

    std::vector<PairCaseResult> comparisons;

    // ---- Run 1: live recording upstream, Envoy then RUT, same ports ----
    {
        TempDir dir("rut-envoy-pair");
        if (dir.empty()) {
            std::cerr << "FAIL: could not create temp directory\n";
            return 1;
        }
        RecordingUpstream upstream;
        const auto cases = run1_cases();
        std::vector<CaseSpec> asserted_cases, record_only_cases;
        split_asserted_and_record_only(cases, &asserted_cases, &record_only_cases);
        for (const auto& spec : cases) upstream.set_reply(spec.upstream_path, spec.upstream_reply);
        if (!upstream.adopt(upstream_bound.fd)) {
            std::cerr << "FAIL: could not start recording upstream\n";
            return 1;
        }

        // Envoy first, through the same bind-collision retry oracle mode
        // uses: Envoy binds `listen_port1` itself inside the container, so
        // another process can take the probe-allocated number first;
        // launch_envoy_with_port_retry() renders the bootstrap, detects the
        // collision in Envoy's log, re-renders on a fresh port and retries,
        // updating `listen_port1` so the RUT launch below (which re-renders
        // and re-converts from the same variable) and wait_port_closed()
        // follow it (round-7 review, "Route pair-mode Envoy starts through
        // the retry helper").
        //
        // Round-15 review, "Isolate record-only cases before ignoring proxy
        // crashes": the asserted and record-only batches now each get their
        // OWN Envoy instance (and, below, their own RUT instance), launched
        // and torn down in full before the next one starts. A single shared
        // instance's stop() failure, observed only after BOTH batches had
        // run, could not be safely attributed to either one -- a crash
        // actually triggered by an asserted request (e.g. during connection
        // cleanup, after its response was already captured) could be
        // wrongly downgraded to a non-fatal record-only NOTE just because it
        // was only OBSERVED after the record-only batch ran. A dedicated
        // instance per batch means whichever instance's stop() fails can
        // only ever have seen that batch's own traffic, so the asserted
        // instance's stop() failure stays fatal and the record-only
        // instance's stays a NOTE.
        std::string ready_error;
        EnvoyInstance envoy_asserted;
        if (!launch_envoy_with_port_retry(dir.path(),
                                          "pair-run1-asserted",
                                          &listen_port1,
                                          upstream_port1,
                                          &envoy_asserted,
                                          &ready_error)) {
            std::cerr << "FAIL: " << ready_error << "\n";
            dump_log(envoy_asserted.log_path);
            upstream.stop();
            return 1;
        }
        // Round-11 review, "Attribute duplicate contacts to the originating
        // case": run the asserted cases against this Envoy instance first
        // and attribute their upstream evidence while the log holds only
        // their own traffic; the record-only cases run against a separate
        // instance below, after this one is fully stopped and validated, on
        // a freshly-cleared log -- see split_asserted_and_record_only()'s
        // comment for why. Applied identically to the RUT phase below.
        //
        // Round-16 review, "Snapshot upstream traffic after stopping the
        // asserted proxy": stop and validate the asserted-phase instance
        // BEFORE inspecting the recording upstream's log, not after -- a
        // delayed duplicate or unlisted request Envoy emits during its own
        // shutdown/cleanup (after the client already got its response)
        // would otherwise arrive on the wire after this snapshot and be
        // silently discarded by the clear_requests() below.
        auto envoy_asserted_results = run_case_batch(listen_port1, asserted_cases);
        // Round-18 review, "Keep exclusive ownership for the whole RUT
        // phase": re-check listener ownership right after the batch, before
        // this instance is stopped.
        const std::string envoy_asserted_reuseport_error =
            check_no_reuseport_collision_after_batch(listen_port1, kEnvoyContainerUid);
        if (!envoy_asserted_reuseport_error.empty()) {
            std::cerr << "FAIL: " << envoy_asserted_reuseport_error << "\n";
            envoy_asserted.stop();
            upstream.stop();
            return 1;
        }
        if (!envoy_asserted.stop()) {
            std::cerr << "FAIL: envoy exited unexpectedly before teardown ("
                      << envoy_asserted.unexpected_exit_description << ")\n";
            dump_log(envoy_asserted.log_path);
            upstream.stop();
            return 1;
        }
        // Round-18 review, "Wait for upstream handlers before inspecting
        // asserted traffic": stopping the proxy does not synchronize with
        // the upstream's own independent connection-handler threads.
        // Round-20 review, "Reject asserted evidence when upstream
        // quiescence times out": a timeout here must fail this asserted
        // batch, not be silently ignored.
        std::string envoy_idle_timeout_error;
        if (!require_upstream_idle_for_asserted_batch(
                upstream, 2000, "pair Envoy asserted", &envoy_idle_timeout_error)) {
            std::cerr << "FAIL: " << envoy_idle_timeout_error << "\n";
            upstream.stop();
            return 1;
        }
        if (!fill_upstream_bytes(&envoy_asserted_results, asserted_cases, upstream)) {
            upstream.stop();
            return 1;
        }
        if (!wait_port_closed(listen_port1, 5000)) {
            std::cerr << "FAIL: listener port " << listen_port1
                      << " did not become free after stopping the asserted-batch Envoy instance\n";
            upstream.stop();
            return 1;
        }
        upstream.clear_requests();

        EnvoyInstance envoy_record_only;
        if (!launch_envoy_with_port_retry(dir.path(),
                                          "pair-run1-record-only",
                                          &listen_port1,
                                          upstream_port1,
                                          &envoy_record_only,
                                          &ready_error)) {
            std::cerr << "FAIL: " << ready_error << "\n";
            dump_log(envoy_record_only.log_path);
            upstream.stop();
            return 1;
        }
        auto envoy_record_only_results = run_case_batch(listen_port1, record_only_cases);
        // Never fatal here: none of `record_only_cases` is an asserted case,
        // so fill_upstream_bytes() cannot return false for this call (see
        // its "Either anomaly ... is only made fatal ... for an asserted
        // case" comment) -- the return value needs no check. A reuseport
        // collision during this batch is likewise only ever a NOTE
        // (round-18 review). The CHECK itself must still run before stop()
        // below, but sweep-3 review, "Preserve crashes alongside reuse-port
        // ambiguity": applying its mark_upstream_ambiguous() call is
        // deferred until AFTER the crash check just below, so a same-batch
        // crash is never masked by a coincident reuseport collision.
        const std::string envoy_record_only_reuseport_error =
            check_no_reuseport_collision_after_batch(listen_port1, kEnvoyContainerUid);
        if (!envoy_record_only_reuseport_error.empty()) {
            std::cerr << "NOTE: " << envoy_record_only_reuseport_error << "\n";
        }
        // This instance only ever ran the record-only batch, so a stop()
        // failure here is unambiguously attributable to it (round-12/
        // round-15 review). Round-18 review, "Stop record-only proxies
        // before snapshotting traffic": stop (and wait for the upstream to
        // drain) BEFORE inspecting its evidence, same as the asserted batch
        // above.
        if (!envoy_record_only.stop()) {
            dump_log(envoy_record_only.log_path);
            const std::string fatal_error = classify_record_only_envoy_stop_failure(
                envoy_record_only, &envoy_record_only_results);
            if (!fatal_error.empty()) {
                std::cerr << "FAIL: " << fatal_error << "\n";
                upstream.stop();
                return 1;
            }
        }
        if (!envoy_record_only_reuseport_error.empty()) {
            for (auto& r : envoy_record_only_results)
                mark_upstream_ambiguous(&r, AmbiguityReason::kReuseportCollision);
        }
        // Round-20 review, "Reject asserted evidence when upstream
        // quiescence times out": record-only phases downgrade the same
        // timeout to a NOTE instead of failing the run.
        const bool envoy_record_only_idle_timed_out =
            note_upstream_idle_timeout_for_record_only_batch(
                upstream, 2000, "pair Envoy record-only", &envoy_record_only_results);
        fill_upstream_bytes(&envoy_record_only_results, record_only_cases, upstream);
        // Round-21 review, "Isolate the next phase after a record-only idle
        // timeout": unlike every other record-only call site, this upstream
        // is NOT stop()ped here -- it stays running for the RUT-asserted
        // phase below, so a handler thread the soft wait above already gave
        // up on must be hard-joined before clear_requests() runs, or its
        // eventual delayed request could land in the asserted phase's own
        // evidence.
        if (envoy_record_only_idle_timed_out) {
            const std::string quiesce_error =
                quiesce_after_record_only_idle_timeout(upstream, 8000, "pair Envoy record-only");
            if (!quiesce_error.empty()) {
                std::cerr << "FAIL: " << quiesce_error << "\n";
                upstream.stop();
                return 1;
            }
        }
        // Round-19 review, "Keep record-only co-owners from failing pair
        // mode": a persistent SO_REUSEPORT co-owner (already classified as
        // a non-fatal NOTE above) necessarily keeps `listen_port1`
        // connectable even after OUR OWN instance stops, so waiting for it
        // to close here would time out and turn that NOTE into a fatal
        // failure anyway. Skip the wait and recover with a freshly
        // allocated port for the RUT phase below instead of ever making
        // this record-only-only anomaly gate acceptance.
        if (!envoy_record_only_reuseport_error.empty()) {
            uint16_t fresh_port = 0;
            if (!allocate_loopback_port(&fresh_port)) {
                std::cerr << "FAIL: could not allocate a replacement loopback port after a "
                             "record-only SO_REUSEPORT collision\n";
                upstream.stop();
                return 1;
            }
            std::cerr << "NOTE: moving off listener port " << listen_port1 << " to port "
                      << fresh_port
                      << " for the RUT phase after a record-only-batch SO_REUSEPORT collision\n";
            listen_port1 = fresh_port;
        } else if (!wait_port_closed(listen_port1, 5000)) {
            std::cerr << "FAIL: listener port " << listen_port1
                      << " did not become free after stopping the record-only-batch Envoy "
                         "instance\n";
            upstream.stop();
            return 1;
        }
        upstream.clear_requests();
        auto envoy_results = std::move(envoy_asserted_results);
        envoy_results.insert(envoy_results.end(),
                             std::make_move_iterator(envoy_record_only_results.begin()),
                             std::make_move_iterator(envoy_record_only_results.end()));

        // Then RUT, on the same ports, against the same (now-cleared)
        // recording upstream. RUT's listener port has the same bind-race
        // exposure Envoy's did just above (this process can only
        // probe-allocate it, since RUT itself owns the eventual bind() --
        // launch_rut_with_port_retry() re-renders/re-converts the bootstrap
        // on a fresh port and retries, same contract as
        // launch_envoy_with_port_retry(), and never leaves a failed
        // attempt's process or log to be mistaken for evidence. Same
        // per-batch instance isolation as the Envoy phase above (round-15
        // review).
        RutInstance rut_asserted;
        std::string rut_source_path;
        std::string rut_ready_error;
        if (!launch_rut_with_port_retry(dir.path(),
                                        rut_binary,
                                        converter_binary,
                                        &listen_port1,
                                        upstream_port1,
                                        &rut_source_path,
                                        &rut_asserted,
                                        &rut_ready_error)) {
            std::cerr << "FAIL: " << rut_ready_error << "\n";
            dump_rut_log(rut_asserted.log_path);
            upstream.stop();
            return 1;
        }
        // Round-16 review, "Snapshot upstream traffic after stopping the
        // asserted proxy": same reasoning as the Envoy phase above -- stop
        // and validate the asserted-phase RUT instance before inspecting
        // the recording upstream's log.
        auto rut_asserted_results = run_case_batch(listen_port1, asserted_cases);
        if (!rut_asserted.stop()) {
            std::cerr << "FAIL: rut exited unexpectedly before teardown ("
                      << rut_asserted.unexpected_exit_description << ")\n";
            dump_rut_log(rut_asserted.log_path);
            upstream.stop();
            return 1;
        }
        // Round-20 review, "Reject asserted evidence when upstream
        // quiescence times out": a timeout here must fail this asserted
        // batch, not be silently ignored.
        std::string rut_idle_timeout_error;
        if (!require_upstream_idle_for_asserted_batch(
                upstream, 2000, "pair RUT asserted", &rut_idle_timeout_error)) {
            std::cerr << "FAIL: " << rut_idle_timeout_error << "\n";
            upstream.stop();
            return 1;
        }
        if (!fill_upstream_bytes(&rut_asserted_results, asserted_cases, upstream)) {
            upstream.stop();
            return 1;
        }
        if (!wait_port_closed(listen_port1, 5000)) {
            std::cerr << "FAIL: listener port " << listen_port1
                      << " did not become free after stopping the asserted-batch RUT instance\n";
            upstream.stop();
            return 1;
        }
        upstream.clear_requests();

        RutInstance rut_record_only;
        std::string rut_record_only_source_path;
        std::string rut_record_only_ready_error;
        if (!launch_rut_with_port_retry(dir.path(),
                                        rut_binary,
                                        converter_binary,
                                        &listen_port1,
                                        upstream_port1,
                                        &rut_record_only_source_path,
                                        &rut_record_only,
                                        &rut_record_only_ready_error)) {
            std::cerr << "FAIL: " << rut_record_only_ready_error << "\n";
            dump_rut_log(rut_record_only.log_path);
            upstream.stop();
            return 1;
        }
        auto rut_record_only_results = run_case_batch(listen_port1, record_only_cases);
        // This instance only ever ran the record-only batch, so a stop()
        // failure here is unambiguously attributable to it (round-12/
        // round-15 review). Round-18 review, "Stop record-only proxies
        // before snapshotting traffic": stop (and wait for the upstream to
        // drain) BEFORE inspecting its evidence, same as the Envoy phase
        // above. Sweep-2 review, "Record the RUT crash before later
        // ambiguity checks": note_record_only_phase_crash() must run
        // immediately after this failed stop() -- BEFORE the upstream-idle
        // and fill_upstream_bytes() checks below, which can themselves call
        // mark_upstream_ambiguous() -- because mark_upstream_ambiguous()'s
        // first-reason-wins rule means whichever check runs first locks in
        // the reason a reader sees. Recording the crash last here (as this
        // used to) let a coincident secondary symptom (an idle timeout, a
        // duplicate, or stray traffic caused by the same crash) win instead,
        // silently dropping the actual root cause from the transcript; the
        // Envoy phase above never had this bug because it always recorded
        // the crash right after stop().
        if (!rut_record_only.stop()) {
            dump_rut_log(rut_record_only.log_path);
            note_record_only_phase_crash(
                "rut", rut_record_only.unexpected_exit_description, &rut_record_only_results);
        }
        // Round-20 review, "Reject asserted evidence when upstream
        // quiescence times out": record-only phases downgrade the same
        // timeout to a NOTE instead of failing the run.
        note_upstream_idle_timeout_for_record_only_batch(
            upstream, 2000, "pair RUT record-only", &rut_record_only_results);
        fill_upstream_bytes(&rut_record_only_results, record_only_cases, upstream);
        upstream.stop();
        auto rut_results = std::move(rut_asserted_results);
        rut_results.insert(rut_results.end(),
                           std::make_move_iterator(rut_record_only_results.begin()),
                           std::make_move_iterator(rut_record_only_results.end()));

        for (const auto& spec : cases) {
            PairCaseResult c;
            c.name = spec.name;
            c.asserted = is_asserted_case(spec.name);
            if (const auto* e = find_case(envoy_results, spec.name)) c.envoy = *e;
            if (const auto* r = find_case(rut_results, spec.name)) c.rut = *r;
            comparisons.push_back(std::move(c));
        }
    }

    // ---- Run 2: connect_failure against a closed upstream port ----
    {
        TempDir dir("rut-envoy-pair2");
        if (dir.empty()) {
            std::cerr << "FAIL: could not create temp directory\n";
            return 1;
        }
        const CaseSpec spec = connect_failure_case();

        // Same bind-collision retry as run 1 (round-7 review); a retry moves
        // `listen_port2`, which the RUT launch below then follows.
        EnvoyInstance envoy;
        std::string ready_error;
        if (!launch_envoy_with_port_retry(
                dir.path(), "pair-run2", &listen_port2, closed_port, &envoy, &ready_error)) {
            std::cerr << "FAIL: " << ready_error << "\n";
            dump_log(envoy.log_path);
            return 1;
        }
        PairCaseResult c;
        c.name = "connect_failure";
        c.asserted = true;
        if (!run_client_case(listen_port2, spec, &c.envoy))
            std::cerr << "WARN: case connect_failure (envoy) exchange did not complete cleanly ("
                      << describe_incomplete_exchange(c.envoy) << ")\n";
        c.envoy.name = "connect_failure";
        // Round-19 review, "Recheck listener ownership after the
        // connect-failure case": `connect_failure` is asserted, so a
        // co-owner that joined `listen_port2`'s SO_REUSEPORT group during
        // this exchange must fail the run, exactly like every run-1
        // asserted batch's post-batch check does.
        const std::string envoy_run2_reuseport_error =
            check_no_reuseport_collision_after_batch(listen_port2, kEnvoyContainerUid);
        if (!envoy_run2_reuseport_error.empty()) {
            std::cerr << "FAIL: " << envoy_run2_reuseport_error << "\n";
            envoy.stop();
            return 1;
        }
        if (!envoy.stop()) {
            std::cerr << "FAIL: envoy exited unexpectedly before teardown ("
                      << envoy.unexpected_exit_description << ")\n";
            dump_log(envoy.log_path);
            return 1;
        }
        if (!wait_port_closed(listen_port2, 5000)) {
            std::cerr << "FAIL: listener port " << listen_port2
                      << " did not become free after stopping Envoy\n";
            return 1;
        }

        RutInstance rut;
        std::string rut_source_path;
        std::string rut_ready_error;
        if (!launch_rut_with_port_retry(dir.path(),
                                        rut_binary,
                                        converter_binary,
                                        &listen_port2,
                                        closed_port,
                                        &rut_source_path,
                                        &rut,
                                        &rut_ready_error)) {
            std::cerr << "FAIL: " << rut_ready_error << "\n";
            dump_rut_log(rut.log_path);
            return 1;
        }
        if (!run_client_case(listen_port2, spec, &c.rut))
            std::cerr << "WARN: case connect_failure (rut) exchange did not complete cleanly ("
                      << describe_incomplete_exchange(c.rut) << ")\n";
        c.rut.name = "connect_failure";
        if (!rut.stop()) {
            std::cerr << "FAIL: rut exited unexpectedly before teardown ("
                      << rut.unexpected_exit_description << ")\n";
            dump_rut_log(rut.log_path);
            return 1;
        }

        // Both sides' connect-failure exchanges are now complete; only past
        // this point is it safe to release the reservation on `closed_port`
        // (round-7 review, "Keep the connect-failure port reserved").
        closed_reservation.release();

        comparisons.push_back(std::move(c));
    }

    bool any_asserted_mismatch = false;
    for (const auto& c : comparisons) {
        if (!compare_pair_case(c) && c.asserted) any_asserted_mismatch = true;
    }

    if (!transcript_path.empty()) {
        if (!write_pair_transcript(transcript_path, comparisons)) {
            std::cerr << "FAIL: could not write pair transcript to " << transcript_path << "\n";
            return 1;
        }
        std::cerr << "wrote pair transcript to " << transcript_path << "\n";
    }

    return any_asserted_mismatch ? 1 : 0;
}

// ── --self-test ───────────────────────────────────────────────────────

// Round-20 review, "Abort when a stale transcript cannot be removed": a
// non-ENOENT unlink() failure must be reported as a fatal error (with the
// errno text) rather than merely warned and ignored, so a stale artifact
// from a previous run can never survive to be re-uploaded by a subsequent
// failure. The failure case is exercised by revoking write permission on
// the file's CONTAINING directory (unlink() needs that, not permission on
// the file itself), which deterministically produces EACCES regardless of
// the target file's own mode -- skipped when running as root, since root
// bypasses that permission check entirely and the test could not
// distinguish a real fix from a silently-passing no-op.
bool self_test_remove_stale_transcript() {
    bool ok = true;

    // Missing file: success, empty error.
    {
        TempDir dir("rut-envoy-selftest-stale-transcript");
        if (dir.empty()) {
            std::cerr << "FAIL [self-test remove stale transcript]: could not create temp dir\n";
            return false;
        }
        const std::string missing_path = dir.path() + "/does-not-exist.inc";
        const std::string error = remove_stale_transcript(missing_path);
        if (!error.empty()) {
            std::cerr << "FAIL [self-test remove stale transcript]: a missing file must not be "
                         "an error, got: \""
                      << error << "\"\n";
            ok = false;
        }
    }

    // Existing, removable file: success, and the file is actually gone.
    {
        TempDir dir("rut-envoy-selftest-stale-transcript");
        if (dir.empty()) {
            std::cerr << "FAIL [self-test remove stale transcript]: could not create temp dir\n";
            return false;
        }
        const std::string path = dir.path() + "/stale.inc";
        if (!write_file_mode(path, "stale contents", 0644)) {
            std::cerr << "FAIL [self-test remove stale transcript]: could not create the stale "
                         "file\n";
            return false;
        }
        const std::string error = remove_stale_transcript(path);
        if (!error.empty()) {
            std::cerr << "FAIL [self-test remove stale transcript]: rejected an ordinary "
                         "removable file, got: \""
                      << error << "\"\n";
            ok = false;
        }
        struct stat st{};
        if (stat(path.c_str(), &st) == 0) {
            std::cerr << "FAIL [self-test remove stale transcript]: the file was still present "
                         "after a reported success\n";
            ok = false;
        }
    }

    // Non-ENOENT failure: fatal, with the errno text.
    if (getuid() != 0) {
        TempDir dir("rut-envoy-selftest-stale-transcript");
        if (dir.empty()) {
            std::cerr << "FAIL [self-test remove stale transcript]: could not create temp dir\n";
            return false;
        }
        const std::string path = dir.path() + "/undeletable.inc";
        if (!write_file_mode(path, "stale contents", 0644)) {
            std::cerr << "FAIL [self-test remove stale transcript]: could not create the "
                         "undeletable file\n";
            return false;
        }
        if (chmod(dir.path().c_str(), 0555) != 0) {
            std::cerr << "FAIL [self-test remove stale transcript]: could not revoke the temp "
                         "dir's write permission\n";
            return false;
        }
        const std::string error = remove_stale_transcript(path);
        // Restore write permission unconditionally, before any FAIL return
        // below, so TempDir's own destructor can still clean this up.
        chmod(dir.path().c_str(), 0755);
        if (error.empty()) {
            std::cerr << "FAIL [self-test remove stale transcript]: expected a fatal error for "
                         "an unremovable file, got success\n";
            ok = false;
        } else if (error.find(path) == std::string::npos) {
            std::cerr << "FAIL [self-test remove stale transcript]: expected the error to name "
                         "the path, got: \""
                      << error << "\"\n";
            ok = false;
        }
    }

    if (ok) std::cerr << "PASS [self-test remove stale transcript]\n";
    return ok;
}

bool self_test_escaping() {
    std::string sample = "before\r\n\"\\";
    sample.push_back('\x00');
    sample.push_back('\x7f');
    sample.push_back('\xff');
    sample += "AfterA1b2\r\n";
    const std::string wrapped = wrap_wire_literal(sample);
    std::string decoded;
    if (!decode_wire_literal(wrapped, &decoded)) {
        std::cerr << "FAIL [self-test escaping]: wrapped literal did not re-parse: " << wrapped
                  << "\n";
        return false;
    }
    if (decoded != sample) {
        std::cerr << "FAIL [self-test escaping]: round-trip mismatch (sizes " << decoded.size()
                  << " vs " << sample.size() << ")\n";
        return false;
    }
    // Empty buffer renders as a bare `""` and round-trips to empty.
    std::string empty_decoded;
    if (!decode_wire_literal(wrap_wire_literal(""), &empty_decoded) || !empty_decoded.empty()) {
        std::cerr << "FAIL [self-test escaping]: empty-buffer round trip failed\n";
        return false;
    }
    std::cerr << "PASS [self-test escaping]\n";
    return true;
}

bool self_test_recording_upstream() {
    // Round-6 review, "Keep allocated ports reserved until their consumers
    // bind": the upstream's port must come from allocate_bound_loopback_port()
    // (bound and listening from the moment it's allocated) rather than
    // probe-and-close, and RecordingUpstream must adopt that live fd instead
    // of binding a fresh socket of its own.
    BoundPort bound;
    if (!allocate_bound_loopback_port(&bound)) {
        std::cerr << "FAIL [self-test upstream]: could not allocate a loopback port\n";
        return false;
    }
    const uint16_t port = bound.port;

    // While the first port is still held open (and not yet adopted into a
    // RecordingUpstream), a second allocation must come back with a
    // different port: proof that holding the listening socket open actually
    // reserves the port against a racing allocator, unlike a probe-bind that
    // has already closed by the time its caller gets around to using the
    // port number.
    uint16_t second_port = 0;
    if (!allocate_loopback_port(&second_port)) {
        std::cerr << "FAIL [self-test upstream]: could not allocate a second loopback port\n";
        close(bound.fd);
        return false;
    }
    if (second_port == port) {
        std::cerr << "FAIL [self-test upstream]: second allocation collided with the "
                     "still-live first port\n";
        close(bound.fd);
        return false;
    }

    RecordingUpstream server;
    server.set_reply("/x", "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi");
    server.set_reply("/head", "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n");
    if (!server.adopt(bound.fd)) {
        std::cerr << "FAIL [self-test upstream]: could not adopt the bound listening socket\n";
        close(bound.fd);
        return false;
    }

    bool ok = true;

    // Content-Length-framed GET, then a second request on the same
    // connection (keep-alive), then a Connection: close request.
    {
        const int fd = connect_with_timeout(port, kClientTimeoutMs);
        if (fd < 0) {
            std::cerr << "FAIL [self-test upstream]: could not connect\n";
            server.stop();
            return false;
        }
        const std::string req1 = "GET /x HTTP/1.1\r\nHost: t.example\r\n\r\n";
        if (!send_all(fd, req1)) ok = false;
        const ReadResult resp1 = read_http_message(fd, /*head_request=*/false, kClientTimeoutMs);
        if (!resp1.complete || resp1.bytes != "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi") {
            std::cerr << "FAIL [self-test upstream]: unexpected reply 1: " << resp1.bytes
                      << " (complete=" << resp1.complete << ")\n";
            ok = false;
        }
        const std::string req2 =
            "POST /x HTTP/1.1\r\nHost: t.example\r\nContent-Length: 3\r\n\r\nabc";
        if (!send_all(fd, req2)) ok = false;
        const ReadResult resp2 = read_http_message(fd, /*head_request=*/false, kClientTimeoutMs);
        if (!resp2.complete || resp2.bytes != "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi") {
            std::cerr << "FAIL [self-test upstream]: unexpected reply 2: " << resp2.bytes
                      << " (complete=" << resp2.complete << ")\n";
            ok = false;
        }
        const std::string req3 =
            "HEAD /head HTTP/1.1\r\nHost: t.example\r\nConnection: close\r\n\r\n";
        if (!send_all(fd, req3)) ok = false;
        const ReadResult resp3 = read_http_message(
            fd, /*head_request=*/true, kClientTimeoutMs, /*client_requested_close=*/true);
        if (!resp3.complete || resp3.bytes != "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n") {
            std::cerr << "FAIL [self-test upstream]: unexpected HEAD reply: " << resp3.bytes
                      << " (complete=" << resp3.complete << ")\n";
            ok = false;
        }
        // The server must have closed after Connection: close: further reads hit EOF.
        char probe;
        const ssize_t n = recv(fd, &probe, 1, 0);
        if (n != 0) {
            std::cerr << "FAIL [self-test upstream]: server did not close after "
                         "Connection: close\n";
            ok = false;
        }
        close(fd);
        const auto recorded = server.requests_for("/x");
        if (recorded.size() != 2 || recorded[0] != req1 || recorded[1] != req2) {
            std::cerr << "FAIL [self-test upstream]: recorded /x requests did not match "
                         "byte-for-byte\n";
            ok = false;
        }
        const auto recorded_head = server.requests_for("/head");
        if (recorded_head.size() != 1 || recorded_head[0] != req3) {
            std::cerr << "FAIL [self-test upstream]: recorded /head request did not match\n";
            ok = false;
        }
    }

    server.stop();
    if (ok) std::cerr << "PASS [self-test upstream]\n";
    return ok;
}

// Round-19 review, "Synchronize the accept queue before declaring the
// upstream idle" (P1): reproduces the exact race the review describes --
// a connection already fully queued in the listening socket's kernel accept
// backlog, with nothing having called accept() on it yet -- deterministically,
// with no timing dependency: connect and send a full request to the bound
// socket BEFORE RecordingUpstream::adopt() ever starts the accept_loop()
// thread, so the connection is queued (a TCP listen backlog is filled by the
// kernel independent of the accepting THREAD's existence) well before there
// is any thread to accept it. wait_idle() must not report idle -- and must
// not let the caller observe an empty requests_for() -- until accept_loop()
// has actually caught up and recorded it; the old (pre-fix)
// `active_fds_.empty()`-only check would return true immediately here,
// since accept_loop() may not have run its first iteration at all yet.
bool self_test_wait_idle_synchronizes_with_pending_accept() {
    BoundPort bound;
    if (!allocate_bound_loopback_port(&bound)) {
        std::cerr << "FAIL [self-test wait_idle pending accept]: could not allocate a loopback "
                     "port\n";
        return false;
    }
    const uint16_t port = bound.port;

    const int fd = connect_with_timeout(port, kClientTimeoutMs);
    if (fd < 0) {
        std::cerr << "FAIL [self-test wait_idle pending accept]: could not connect before "
                     "adopt()\n";
        close(bound.fd);
        return false;
    }
    const std::string req = "GET /queued HTTP/1.1\r\nHost: t.example\r\nConnection: close\r\n\r\n";
    if (!send_all(fd, req)) {
        std::cerr << "FAIL [self-test wait_idle pending accept]: could not send the queued "
                     "request\n";
        close(fd);
        close(bound.fd);
        return false;
    }

    RecordingUpstream upstream;
    upstream.set_default_reply(
        "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\nhi");
    // adopt() only NOW starts the accept_loop() thread; the connection above
    // has been sitting in the kernel's backlog, fully queued and unaccepted,
    // this whole time.
    if (!upstream.adopt(bound.fd)) {
        std::cerr << "FAIL [self-test wait_idle pending accept]: could not adopt the listener\n";
        close(fd);
        return false;
    }

    bool ok = true;
    const bool went_idle = upstream.wait_idle(2000);
    if (!went_idle) {
        std::cerr << "FAIL [self-test wait_idle pending accept]: wait_idle() timed out instead "
                     "of observing the already-queued connection\n";
        ok = false;
    }
    if (upstream.requests_for("/queued").empty()) {
        std::cerr << "FAIL [self-test wait_idle pending accept]: the connection queued before "
                     "adopt() was never recorded despite wait_idle() reporting idle\n";
        ok = false;
    }
    read_http_message(fd, /*head_request=*/false, kClientTimeoutMs);
    close(fd);
    upstream.stop();
    if (ok) std::cerr << "PASS [self-test wait_idle pending accept]\n";
    return ok;
}

// Sweep-6 review, "Synchronize the final idle snapshot with the accept
// loop" (P1): the definitive regression test for the new design --
// connections queued in the kernel accept backlog while the accept thread
// is deliberately held off entirely (set_test_accept_loop_hold_ms(),
// simulating it never having reacted at all, the most adversarial version
// of "held off") must still all be recorded by wait_idle() itself, since
// accept_loop() never gets a chance to help. This is only possible because
// wait_idle() now drains the backlog under conn_mu_ itself rather than
// waiting for (or sampling) accept_loop()'s own progress.
bool self_test_wait_idle_drains_backlog_itself() {
    BoundPort bound;
    if (!allocate_bound_loopback_port(&bound)) {
        std::cerr << "FAIL [self-test wait_idle drains backlog]: could not allocate a loopback "
                     "port\n";
        return false;
    }
    const uint16_t port = bound.port;

    RecordingUpstream upstream;
    upstream.set_default_reply(
        "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\nhi");
    // Held off for the whole duration of this test: long enough that the
    // accept thread cannot possibly react to anything below before
    // wait_idle() itself has already drained the backlog and returned.
    constexpr int kHoldMs = 2000;
    upstream.set_test_accept_loop_hold_ms(kHoldMs);
    if (!upstream.adopt(bound.fd)) {
        std::cerr << "FAIL [self-test wait_idle drains backlog]: could not adopt the listener\n";
        return false;
    }

    // Queue several connections -- the kernel's listen backlog fills them
    // independently of any accepting thread's existence -- each sending a
    // full request before wait_idle() is ever called.
    constexpr int kConnectionCount = 3;
    std::vector<int> fds;
    for (::safecpp::range_int<0, __int128_t{kConnectionCount} + 1> i; i < kConnectionCount; ++i) {
        const int fd = connect_with_timeout(port, kClientTimeoutMs);
        if (fd < 0) {
            std::cerr << "FAIL [self-test wait_idle drains backlog]: could not connect (#"
                      << i.to<int>() << ")\n";
            upstream.stop();
            return false;
        }
        const std::string req = "GET /drain-" + std::to_string(i.to<int>()) +
                                " HTTP/1.1\r\nHost: t.example\r\nConnection: close\r\n\r\n";
        if (!send_all(fd, req)) {
            std::cerr << "FAIL [self-test wait_idle drains backlog]: could not send request (#"
                      << i.to<int>() << ")\n";
            close(fd);
            upstream.stop();
            return false;
        }
        fds.push_back(fd);
    }

    bool ok = true;
    // wait_idle() must find and register every one of these itself: the
    // accept thread is still asleep (kHoldMs has not elapsed) for the
    // entire duration of this call.
    const bool went_idle = upstream.wait_idle(1500);
    if (!went_idle) {
        std::cerr << "FAIL [self-test wait_idle drains backlog]: wait_idle() timed out instead "
                     "of draining the backlog itself\n";
        ok = false;
    }
    for (::safecpp::range_int<0, __int128_t{kConnectionCount} + 1> i; i < kConnectionCount; ++i) {
        const std::string path = "/drain-" + std::to_string(i.to<int>());
        if (upstream.requests_for(path).empty()) {
            std::cerr << "FAIL [self-test wait_idle drains backlog]: " << path
                      << " was never recorded despite wait_idle() reporting idle, with the "
                         "accept thread still held off\n";
            ok = false;
        }
    }

    for (const int fd : fds) {
        read_http_message(fd, /*head_request=*/false, kClientTimeoutMs);
        close(fd);
    }
    upstream.stop();
    if (ok) std::cerr << "PASS [self-test wait_idle drains backlog]\n";
    return ok;
}

// Sweep-8 review, "Re-drain connections that arrive after the first
// EAGAIN" (P1): a single EAGAIN from wait_idle()'s initial drain is not
// proof the backlog is empty for good -- a connection can land in the
// listener's accept queue a short moment later (loopback delivery of an
// already-sent segment is microsecond-scale, but not instantaneous with
// the sending process's exit). Reproduces exactly that: nothing is queued
// when wait_idle() starts (so its very first accept() call gets EAGAIN
// immediately), then a background thread connects and sends a request 30ms
// later -- squarely inside the 100ms quiet window -- and the connection
// must still be recorded before wait_idle() returns.
bool self_test_wait_idle_redrains_after_eagain() {
    BoundPort bound;
    if (!allocate_bound_loopback_port(&bound)) {
        std::cerr << "FAIL [self-test wait_idle redrains after eagain]: could not allocate a "
                     "loopback port\n";
        return false;
    }
    const uint16_t port = bound.port;

    RecordingUpstream upstream;
    upstream.set_default_reply(
        "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\nhi");
    if (!upstream.adopt(bound.fd)) {
        std::cerr
            << "FAIL [self-test wait_idle redrains after eagain]: could not adopt the listener\n";
        return false;
    }

    // Nothing is queued yet: wait_idle()'s first accept() call below gets
    // EAGAIN immediately. This thread then connects and sends a request
    // 30ms later, landing well inside the 100ms quiet window wait_idle()
    // must hold open after that first EAGAIN.
    std::atomic<bool> delayed_send_ok{false};
    std::thread delayed_connect([port, &delayed_send_ok] {
        struct timespec delay{0, 30'000'000};
        nanosleep(&delay, nullptr);
        const int fd = connect_with_timeout(port, kClientTimeoutMs);
        if (fd < 0) return;
        const std::string req =
            "GET /post-eagain HTTP/1.1\r\nHost: t.example\r\nConnection: close\r\n\r\n";
        if (send_all(fd, req)) {
            read_http_message(fd, /*head_request=*/false, kClientTimeoutMs);
            delayed_send_ok.store(true);
        }
        close(fd);
    });

    bool ok = true;
    const bool went_idle = upstream.wait_idle(2000);
    delayed_connect.join();
    if (!delayed_send_ok.load()) {
        std::cerr << "FAIL [self-test wait_idle redrains after eagain]: the delayed connection "
                     "attempt itself failed, so this test did not exercise the intended race\n";
        ok = false;
    }
    if (!went_idle) {
        std::cerr << "FAIL [self-test wait_idle redrains after eagain]: wait_idle() timed out\n";
        ok = false;
    }
    if (upstream.requests_for("/post-eagain").empty()) {
        std::cerr << "FAIL [self-test wait_idle redrains after eagain]: the connection that "
                     "arrived 30ms after the first EAGAIN was never recorded despite wait_idle() "
                     "reporting idle\n";
        ok = false;
    }

    upstream.stop();
    if (ok) std::cerr << "PASS [self-test wait_idle redrains after eagain]\n";
    return ok;
}

// Sweep-15 review, "Re-drain the backlog after active handlers finish"
// (P1): reproduces the exact race the review describes -- a connection
// arrives in the listen backlog AFTER wait_idle()'s first full quiet
// window completes, while a DIFFERENT handler (already active before
// wait_idle() was even called) is still being waited for in step 4.
// Before this fix, wait_idle() observed active_fds_ finally go empty (once
// that first handler finished) and returned success immediately without
// ever looking at the backlog again, silently losing the connection this
// test injects. Uses set_test_before_active_handler_wait_hook(), which
// fires exactly once per fixpoint iteration, synchronously on wait_idle()'s
// own thread, right as step 4 begins waiting for a still-active handler --
// the precise instant the review's bug window opens. From there this test
// (a) opens a second, new connection (causally guaranteed, by the loopback
// connect(), to land in the backlog before this hook returns -- invisible
// to accept_loop() while draining_ is true, and to the phase-1 pass that
// already finished this iteration), then (b) closes the pre-established
// persistent connection so its handler unblocks and step 4 can make
// progress. Both actions run synchronously, before step 4's own first
// active_fds_ check, so there is no race to win either way -- purely
// causal, like set_test_before_quiet_window_poll_hook_'s existing use.
bool self_test_wait_idle_redrains_after_active_handler() {
    BoundPort bound;
    if (!allocate_bound_loopback_port(&bound)) {
        std::cerr << "FAIL [self-test wait_idle redrains after active handler]: could not "
                     "allocate a loopback port\n";
        return false;
    }
    const uint16_t port = bound.port;

    RecordingUpstream upstream;
    // The persistent connection's reply does NOT advertise `Connection:
    // close`, so handle_connection() loops back into its own poll() to
    // wait for a next request instead of returning -- exactly the "still
    // active" handler this bug needs, already active before wait_idle() is
    // ever called.
    upstream.set_reply("/persistent", "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi");
    upstream.set_reply("/delayed",
                       "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\nhi");
    if (!upstream.adopt(bound.fd)) {
        std::cerr << "FAIL [self-test wait_idle redrains after active handler]: could not adopt "
                     "the listener\n";
        return false;
    }

    const int persistent_fd = connect_with_timeout(port, kClientTimeoutMs);
    if (persistent_fd < 0) {
        std::cerr
            << "FAIL [self-test wait_idle redrains after active handler]: could not connect the "
               "persistent connection\n";
        upstream.stop();
        return false;
    }
    const std::string persistent_req = "GET /persistent HTTP/1.1\r\nHost: t.example\r\n\r\n";
    if (!send_all(persistent_fd, persistent_req)) {
        std::cerr << "FAIL [self-test wait_idle redrains after active handler]: could not send "
                     "the persistent connection's request\n";
        close(persistent_fd);
        upstream.stop();
        return false;
    }
    const ReadResult persistent_resp =
        read_http_message(persistent_fd, /*head_request=*/false, kClientTimeoutMs);
    if (!persistent_resp.complete) {
        std::cerr << "FAIL [self-test wait_idle redrains after active handler]: the persistent "
                     "connection's first exchange did not complete\n";
        close(persistent_fd);
        upstream.stop();
        return false;
    }
    // handle_connection() has now replied and looped back to wait for a
    // next request on this same connection: it is active, but otherwise
    // idle -- exactly the pre-existing state wait_idle() must still be
    // waiting on when the review's bug window opens.

    int hook_calls = 0;
    int delayed_fd = -1;
    upstream.set_test_before_active_handler_wait_hook(
        [port, persistent_fd, &hook_calls, &delayed_fd] {
            rut::test::add_test_count(hook_calls);
            if (hook_calls != 1) return;  // only the first time step 4 is entered
            delayed_fd = connect_with_timeout(port, kClientTimeoutMs);
            if (delayed_fd >= 0) {
                const std::string req =
                    "GET /delayed HTTP/1.1\r\nHost: t.example\r\nConnection: close\r\n\r\n";
                // Fire-and-forget: do NOT wait for a reply here. Nothing
                // will accept this connection until wait_idle() (whose own
                // thread is running this hook right now) loops back to
                // phase 1 below; blocking this hook for a reply would
                // deadlock wait_idle() against itself.
                send_all(delayed_fd, req);
            }
            // Unblocks the persistent handler's poll(): its recv() then
            // sees EOF and returns, letting step 4 make progress.
            close(persistent_fd);
        });

    bool ok = true;
    const bool went_idle = upstream.wait_idle(2000);
    if (!went_idle) {
        std::cerr
            << "FAIL [self-test wait_idle redrains after active handler]: wait_idle() timed out\n";
        ok = false;
    }
    if (hook_calls < 1) {
        std::cerr << "FAIL [self-test wait_idle redrains after active handler]: the "
                     "active-handler-wait hook never ran, so this test did not exercise step 4 "
                     "at all\n";
        ok = false;
    }
    if (upstream.requests_for("/delayed").empty()) {
        std::cerr << "FAIL [self-test wait_idle redrains after active handler]: the connection "
                     "injected while the persistent handler was still active was never recorded "
                     "despite wait_idle() reporting idle\n";
        ok = false;
    }
    if (delayed_fd >= 0) {
        read_http_message(delayed_fd, /*head_request=*/false, kClientTimeoutMs);
        close(delayed_fd);
    }

    upstream.stop();
    if (ok) std::cerr << "PASS [self-test wait_idle redrains after active handler]\n";
    return ok;
}

// Sweep-9 follow-up review, "Make the relentless-arrival idle self-test
// deterministic": the original version of this test raced a background
// thread's wall-clock-timed arrivals (one every 20ms) against wait_idle()'s
// own 100ms poll() windows -- correct in expectation, but still
// fundamentally timing-dependent: a single scheduling gap over 100ms
// between arrivals (entirely possible on a loaded host, e.g. under CPU
// hogs pinned to the same cores) lets a real quiet window complete and
// fails the test, which the strict flake policy does not allow no matter
// how unlikely. This version instead uses
// set_test_before_quiet_window_poll_hook() to inject the "arrival"
// synchronously, on wait_idle()'s OWN thread, immediately before every
// poll() call: a real loopback connect() only returns once the local TCP
// handshake has completed, and for loopback that handshake is handled
// entirely within this same kernel, so the connection is already sitting
// in the listener's accept backlog by the time control returns from the
// hook -- before poll() is ever called. This is a causal guarantee, not a
// race against elapsed time: it holds regardless of how fast or slow the
// host's scheduler happens to be, so CPU contention can only change how
// long this test takes, never whether it passes.
bool self_test_wait_idle_fails_on_relentless_arrivals() {
    BoundPort bound;
    if (!allocate_bound_loopback_port(&bound)) {
        std::cerr << "FAIL [self-test wait_idle relentless arrivals]: could not allocate a "
                     "loopback port\n";
        return false;
    }
    const uint16_t port = bound.port;

    RecordingUpstream upstream;
    upstream.set_default_reply(
        "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\nhi");
    if (!upstream.adopt(bound.fd)) {
        std::cerr << "FAIL [self-test wait_idle relentless arrivals]: could not adopt the "
                     "listener\n";
        return false;
    }

    // Sweep-12 review, "Bound the connection injection loop": the previous
    // version of this hook connected (and, via wait_idle()'s own accept
    // loop, started a brand-new handler thread for) a fresh socket on
    // EVERY poll() iteration with no throttling at all. Because each
    // iteration completes almost instantly on a fast host -- poll() sees
    // the just-connected socket ready immediately, so no real wall-clock
    // time passes between iterations -- that spun the loop roughly 1,800
    // times in the 400ms timeout on a fast machine. wait_idle() holds
    // conn_mu_ for its ENTIRE call, so every one of those handler threads
    // blocks in finish_connection() waiting for that lock until wait_idle()
    // returns; a fast host (or one with a low process/thread-count ulimit)
    // could exhaust the process's thread budget and make std::thread's
    // constructor throw std::system_error, aborting the whole self-test
    // binary instead of deterministically exercising the timeout path.
    //
    // Fix: sleep a small, fixed duration before each injected connect().
    // This is NOT a race against wait_idle()'s own poll() -- the sleep and
    // the connect() both run synchronously, on wait_idle()'s own thread,
    // strictly before poll() is ever called, so by the time poll() runs
    // the connection is unconditionally already sitting in the accept
    // backlog: the exact same causal guarantee as before. The sleep only
    // slows down how many iterations fit inside the timeout, bounding the
    // connection/thread count to a small, host-speed-independent constant
    // (~kWaitIdleTimeoutMs / kInjectionSleepMs, comfortably under 100) in
    // place of an unbounded, host-speed-dependent one. A sleep that runs
    // longer than requested under load only makes the loop reach the
    // overall deadline sooner in iteration count (never in wall time) --
    // it can never let a full quiet window complete, since accept()/
    // connect() ordering is unaffected either way.
    constexpr int kInjectionSleepMs = 5;
    int hook_calls = 0;
    upstream.set_test_before_quiet_window_poll_hook([port, &hook_calls] {
        rut::test::add_test_count(hook_calls);
        struct timespec delay{0, static_cast<long>(kInjectionSleepMs) * 1'000'000};
        nanosleep(&delay, nullptr);
        const int fd = connect_with_timeout(port, kClientTimeoutMs);
        if (fd >= 0) close(fd);
    });

    bool ok = true;
    constexpr int kWaitIdleTimeoutMs = 400;
    const int64_t start = now_ms();
    const bool went_idle = upstream.wait_idle(kWaitIdleTimeoutMs);
    int64_t elapsed = 0;
    if (safecpp::sub_overflow(now_ms(), start, &elapsed)) return false;

    if (went_idle) {
        std::cerr << "FAIL [self-test wait_idle relentless arrivals]: wait_idle() reported idle "
                     "despite a connection injected immediately before every poll() call, which "
                     "must always keep the listener readable\n";
        ok = false;
    }
    // Should take roughly the full timeout: the hook keeps the listener
    // readable on every iteration, so only the overall deadline -- never a
    // completed quiet window -- can end this call.
    if (elapsed < kWaitIdleTimeoutMs - 50) {
        std::cerr << "FAIL [self-test wait_idle relentless arrivals]: wait_idle() returned after "
                     "only "
                  << elapsed << "ms, well before its " << kWaitIdleTimeoutMs << "ms timeout\n";
        ok = false;
    }
    if (hook_calls < 2) {
        std::cerr << "FAIL [self-test wait_idle relentless arrivals]: the poll hook ran fewer "
                     "than twice, so this test did not exercise the intended loop\n";
        ok = false;
    }

    upstream.stop();
    if (ok) std::cerr << "PASS [self-test wait_idle relentless arrivals]\n";
    return ok;
}

// Round-20 review, "Reject asserted evidence when upstream quiescence times
// out" (P1): simulates a stalled handler thread by sending a request WITHOUT
// "Connection: close" and never disconnecting -- handle_connection() then
// stays parked in its own poll() indefinitely (up to its own 5s per-read
// timeout), exactly the "handler still draining" scenario the review
// describes, without needing any harness-specific stall hook. Confirms
// require_upstream_idle_for_asserted_batch() reports the resulting
// wait_idle() timeout as fatal with a clear message (the guard now applied
// at every asserted production call site: oracle, pair Envoy, pair RUT),
// and that note_upstream_idle_timeout_for_record_only_batch() downgrades
// the identical timeout to a non-fatal NOTE that only flags results
// ambiguous, matching every other record-only anomaly in this harness.
bool self_test_require_upstream_idle_for_asserted_batch() {
    BoundPort bound;
    if (!allocate_bound_loopback_port(&bound)) {
        std::cerr << "FAIL [self-test require upstream idle]: could not allocate a loopback "
                     "port\n";
        return false;
    }
    const uint16_t port = bound.port;

    RecordingUpstream upstream;
    upstream.set_default_reply(
        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi");  // no "Connection: close"
    if (!upstream.adopt(bound.fd)) {
        std::cerr << "FAIL [self-test require upstream idle]: could not adopt the listener\n";
        return false;
    }

    const int fd = connect_with_timeout(port, kClientTimeoutMs);
    if (fd < 0) {
        std::cerr << "FAIL [self-test require upstream idle]: could not connect\n";
        upstream.stop();
        return false;
    }
    // No "Connection: close": the reply above keeps this connection pooled,
    // so handle_connection() loops back into its own poll() waiting for a
    // request that will never come -- a genuinely stalled handler thread,
    // still present in active_fds_, for as long as this fd stays open.
    const std::string req = "GET /stalled HTTP/1.1\r\nHost: t.example\r\n\r\n";
    if (!send_all(fd, req)) {
        std::cerr << "FAIL [self-test require upstream idle]: could not send the request\n";
        close(fd);
        upstream.stop();
        return false;
    }
    // Let the handler thread actually pick up and record the request before
    // the timed checks below, so a real handler exists to stall on.
    for (::safecpp::range_int<0, 201> i; i < 200 && upstream.requests_for("/stalled").empty();
         ++i) {
        struct timespec ts{0, 5'000'000};
        nanosleep(&ts, nullptr);
    }

    bool ok = true;
    if (upstream.requests_for("/stalled").empty()) {
        std::cerr << "FAIL [self-test require upstream idle]: the stalled request was never "
                     "recorded, so this test cannot exercise a real stalled handler\n";
        ok = false;
    }

    std::string asserted_error;
    if (require_upstream_idle_for_asserted_batch(
            upstream, 300, "self-test asserted", &asserted_error)) {
        std::cerr << "FAIL [self-test require upstream idle]: require_upstream_idle_for_"
                     "asserted_batch() reported success despite a handler thread still stalled "
                     "on an open connection\n";
        ok = false;
    }
    if (asserted_error.empty() || asserted_error.find("self-test asserted") == std::string::npos) {
        std::cerr << "FAIL [self-test require upstream idle]: expected a clear error message "
                     "naming the phase, got: \""
                  << asserted_error << "\"\n";
        ok = false;
    }

    std::vector<CaseResult> record_only_results(1);
    note_upstream_idle_timeout_for_record_only_batch(
        upstream, 300, "self-test record-only", &record_only_results);
    if (!record_only_results[0].upstream_ambiguous) {
        std::cerr << "FAIL [self-test require upstream idle]: note_upstream_idle_timeout_for_"
                     "record_only_batch() did not flag the result ambiguous despite the same "
                     "stalled handler\n";
        ok = false;
    }

    close(fd);
    upstream.stop();
    if (ok) std::cerr << "PASS [self-test require upstream idle]\n";
    return ok;
}

// Round-21 review, "Isolate the next phase after a record-only idle
// timeout": simulates the exact hazard the review describes using the same
// stalled-handler technique as self_test_require_upstream_idle_for_
// asserted_batch() above -- a connection kept open past the record-only
// batch's own soft wait_idle() deadline -- but goes one step further: while
// quiesce_after_record_only_idle_timeout() is hard-waiting, a background
// thread sends a SECOND ("delayed duplicate") request on the SAME
// connection before finally closing it, reproducing the scenario where a
// record-only handler only finishes draining a late request well after its
// own phase's deadline. Confirms the hard join blocks until that delayed
// request is actually recorded (proving it can never race past a
// quiesce_after_record_only_idle_timeout() success), and that a
// clear_requests() immediately afterward -- standing in for the next
// (asserted) phase's own setup -- leaves nothing behind for a
// subsequently-simulated asserted request to ever see.
bool self_test_quiesce_after_record_only_idle_timeout() {
    BoundPort bound;
    if (!allocate_bound_loopback_port(&bound)) {
        std::cerr << "FAIL [self-test quiesce record-only]: could not allocate a loopback port\n";
        return false;
    }
    const uint16_t port = bound.port;

    RecordingUpstream upstream;
    upstream.set_default_reply(
        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi");  // no "Connection: close"
    if (!upstream.adopt(bound.fd)) {
        std::cerr << "FAIL [self-test quiesce record-only]: could not adopt the listener\n";
        return false;
    }

    const int fd = connect_with_timeout(port, kClientTimeoutMs);
    if (fd < 0) {
        std::cerr << "FAIL [self-test quiesce record-only]: could not connect\n";
        upstream.stop();
        return false;
    }
    const std::string first_req = "GET /record-only-stalled HTTP/1.1\r\nHost: t.example\r\n\r\n";
    if (!send_all(fd, first_req)) {
        std::cerr << "FAIL [self-test quiesce record-only]: could not send the first request\n";
        close(fd);
        upstream.stop();
        return false;
    }
    for (::safecpp::range_int<0, 201> i;
         i < 200 && upstream.requests_for("/record-only-stalled").empty();
         ++i) {
        struct timespec ts{0, 5'000'000};
        nanosleep(&ts, nullptr);
    }

    bool ok = true;
    if (upstream.requests_for("/record-only-stalled").empty()) {
        std::cerr << "FAIL [self-test quiesce record-only]: the first request was never "
                     "recorded, so this test cannot exercise a real stalled handler\n";
        ok = false;
    }

    std::vector<CaseResult> record_only_results(1);
    const bool timed_out = note_upstream_idle_timeout_for_record_only_batch(
        upstream, 200, "self-test record-only", &record_only_results);
    if (!timed_out) {
        std::cerr << "FAIL [self-test quiesce record-only]: expected the soft wait to time out "
                     "given the still-open, still-stalled connection\n";
        ok = false;
    }

    // While the hard join below is waiting, deliver a "delayed duplicate"
    // request on the same connection, then close it -- the handler thread
    // must record this before quiesce_after_record_only_idle_timeout()
    // reports success.
    std::thread deliver_delayed_duplicate([fd] {
        struct timespec delay{0, 150'000'000};
        nanosleep(&delay, nullptr);
        send_all(fd, "GET /record-only-delayed-duplicate HTTP/1.1\r\nHost: t.example\r\n\r\n");
        struct timespec settle{0, 50'000'000};
        nanosleep(&settle, nullptr);
        close(fd);
    });
    const std::string quiesce_error =
        quiesce_after_record_only_idle_timeout(upstream, 3000, "self-test record-only");
    deliver_delayed_duplicate.join();
    if (!quiesce_error.empty()) {
        std::cerr << "FAIL [self-test quiesce record-only]: expected the hard join to catch up "
                     "once the delayed duplicate was delivered and the connection closed, got: "
                  << quiesce_error << "\n";
        ok = false;
    }
    if (upstream.requests_for("/record-only-delayed-duplicate").empty()) {
        std::cerr << "FAIL [self-test quiesce record-only]: quiesce_after_record_only_idle_"
                     "timeout() returned success before the delayed duplicate was actually "
                     "recorded\n";
        ok = false;
    }

    // Simulate the next (asserted) phase's own setup: nothing recorded
    // above may survive into it.
    upstream.clear_requests();
    if (!upstream.requests_for("/record-only-stalled").empty() ||
        !upstream.requests_for("/record-only-delayed-duplicate").empty()) {
        std::cerr << "FAIL [self-test quiesce record-only]: record-only traffic bled past "
                     "clear_requests() into the simulated next phase\n";
        ok = false;
    }

    upstream.stop();
    if (ok) std::cerr << "PASS [self-test quiesce record-only]\n";
    return ok;
}

// Sweep-2 review, "Record the RUT crash before later ambiguity checks":
// reproduces a record-only phase where the proxy crashed AND its upstream
// coincidentally also never went idle (plausible together: a proxy that
// dies mid-request can easily leave a handler thread stalled on a
// half-written connection). Calls note_record_only_phase_crash() and
// note_upstream_idle_timeout_for_record_only_batch() in the exact order
// run_pair_milestone_s()'s RUT record-only phase now uses (crash first),
// and confirms the crash reason wins over the coincident secondary symptom
// -- mark_upstream_ambiguous()'s first-reason-wins rule means whichever
// check runs first is what a reader of the transcript sees -- and that
// write_transcript() names the crash, never the secondary symptom.
bool self_test_record_only_crash_reason_precedence() {
    BoundPort bound;
    if (!allocate_bound_loopback_port(&bound)) {
        std::cerr << "FAIL [self-test crash reason precedence]: could not allocate a loopback "
                     "port\n";
        return false;
    }
    RecordingUpstream upstream;
    upstream.set_default_reply(
        "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\nhi");
    if (!upstream.adopt(bound.fd)) {
        std::cerr << "FAIL [self-test crash reason precedence]: could not adopt the listener\n";
        return false;
    }

    // A connection kept open (no request sent) so wait_idle() below
    // genuinely cannot reach zero active handlers within its short soft
    // timeout, reproducing the coincident "upstream also times out"
    // scenario from the review deterministically rather than racily.
    const int fd = connect_with_timeout(bound.port, kClientTimeoutMs);
    if (fd < 0) {
        std::cerr << "FAIL [self-test crash reason precedence]: could not connect\n";
        upstream.stop();
        return false;
    }

    std::vector<CaseResult> results(1);
    results[0].name = "connect_authority";  // a real record-only case name

    // Exact production order (see run_pair_milestone_s()'s RUT record-only
    // phase): the crash is recorded FIRST...
    note_record_only_phase_crash("rut", "killed by signal 11", &results);
    // ...then the coincident secondary symptom is checked. Nothing ever
    // accepts the connection above (it just sits in the kernel backlog, or
    // gets accepted and then blocks waiting for a request that never
    // comes), so this soft wait reliably times out.
    const bool timed_out = note_upstream_idle_timeout_for_record_only_batch(
        upstream, 200, "self-test rut record-only", &results);

    bool ok = true;
    if (!timed_out) {
        std::cerr << "FAIL [self-test crash reason precedence]: expected the still-open "
                     "connection to make the soft wait time out\n";
        ok = false;
    }
    if (results[0].upstream_ambiguous_reason != AmbiguityReason::kProxyCrash) {
        std::cerr << "FAIL [self-test crash reason precedence]: the crash reason was overwritten "
                     "by the coincident idle timeout instead of winning as the first-recorded "
                     "reason\n";
        ok = false;
    }

    TempDir dir("rut-envoy-selftest-crash-precedence");
    if (dir.empty()) {
        std::cerr << "FAIL [self-test crash reason precedence]: could not create temp dir\n";
        ok = false;
    } else {
        const std::string out_path = dir.path() + "/transcript.inc";
        results[0].client_bytes = "GET / HTTP/1.1\r\n\r\n";
        results[0].exchange_complete = true;
        results[0].downstream_bytes = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n";
        if (!write_transcript(out_path, results)) {
            std::cerr << "FAIL [self-test crash reason precedence]: write_transcript rejected a "
                         "record-only row\n";
            ok = false;
        } else {
            std::ifstream in(out_path);
            std::stringstream ss;
            ss << in.rdbuf();
            const std::string content = ss.str();
            if (content.find(describe_ambiguity_reason(AmbiguityReason::kProxyCrash)) ==
                std::string::npos) {
                std::cerr << "FAIL [self-test crash reason precedence]: transcript did not name "
                             "the crash\n";
                ok = false;
            }
            if (content.find(describe_ambiguity_reason(AmbiguityReason::kUpstreamIdleTimeout)) !=
                std::string::npos) {
                std::cerr << "FAIL [self-test crash reason precedence]: transcript named the "
                             "coincident idle timeout instead of the actual crash\n";
                ok = false;
            }
        }
    }

    close(fd);
    upstream.stop();
    if (ok) std::cerr << "PASS [self-test crash reason precedence]\n";
    return ok;
}

// Sweep-3 review, "Preserve crashes alongside reuse-port ambiguity":
// reproduces a record-only phase where the proxy crashed AND a reuse-port
// collision was also detected in the same batch. Calls
// note_record_only_phase_crash() and the reuseport-collision
// mark_upstream_ambiguous() call in the exact order every record-only phase
// (oracle, pair Envoy, pair RUT) now uses -- the collision CHECK runs
// before stop(), but its MARK is applied only after the crash check -- and
// confirms the crash reason wins, and that write_transcript() names the
// crash, never the coincident reuseport collision.
bool self_test_record_only_crash_reason_precedence_over_reuseport() {
    std::vector<CaseResult> results(1);
    results[0].name = "connect_authority";  // a real record-only case name

    // Exact production order: crash recorded first...
    note_record_only_phase_crash("envoy", "killed by signal 11", &results);
    // ...then the coincident reuseport-collision mark.
    for (auto& r : results) mark_upstream_ambiguous(&r, AmbiguityReason::kReuseportCollision);

    bool ok = true;
    if (results[0].upstream_ambiguous_reason != AmbiguityReason::kProxyCrash) {
        std::cerr << "FAIL [self-test crash reason precedence over reuseport]: the crash reason "
                     "was overwritten by the coincident reuseport collision instead of winning "
                     "as the first-recorded reason\n";
        ok = false;
    }

    TempDir dir("rut-envoy-selftest-crash-reuseport-precedence");
    if (dir.empty()) {
        std::cerr << "FAIL [self-test crash reason precedence over reuseport]: could not create "
                     "temp dir\n";
        ok = false;
    } else {
        const std::string out_path = dir.path() + "/transcript.inc";
        results[0].client_bytes = "GET / HTTP/1.1\r\n\r\n";
        results[0].exchange_complete = true;
        results[0].downstream_bytes = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n";
        if (!write_transcript(out_path, results)) {
            std::cerr << "FAIL [self-test crash reason precedence over reuseport]: "
                         "write_transcript rejected a record-only row\n";
            ok = false;
        } else {
            std::ifstream in(out_path);
            std::stringstream ss;
            ss << in.rdbuf();
            const std::string content = ss.str();
            if (content.find(describe_ambiguity_reason(AmbiguityReason::kProxyCrash)) ==
                std::string::npos) {
                std::cerr << "FAIL [self-test crash reason precedence over reuseport]: "
                             "transcript did not name the crash\n";
                ok = false;
            }
            if (content.find(describe_ambiguity_reason(AmbiguityReason::kReuseportCollision)) !=
                std::string::npos) {
                std::cerr << "FAIL [self-test crash reason precedence over reuseport]: "
                             "transcript named the coincident reuseport collision instead of the "
                             "actual crash\n";
                ok = false;
            }
        }
    }

    if (ok) std::cerr << "PASS [self-test crash reason precedence over reuseport]\n";
    return ok;
}

// Sweep-13 review, "Remove failed transcript files before artifact upload":
// forces a real write() failure on a REAL regular file (so unlink() can be
// observed afterward, unlike /dev/full's write()-always-fails-with-ENOSPC
// character device, which the review also names as an example mechanism but
// which is not a path this test could assert anything got removed FROM) by
// lowering this process's RLIMIT_FSIZE to a handful of bytes -- far below
// either transcript's real content size -- immediately before the write.
// SIGXFSZ's default disposition would otherwise terminate this process the
// instant that limit is exceeded; ignored here (and restored, along with
// the rlimit itself, unconditionally before returning) so the kernel
// reports it as an ordinary EFBIG-failed write() instead, exactly the class
// of post-open() failure (write/flush/fsync/close) the review describes.
bool self_test_transcript_write_failure_unlinks_destination() {
    bool ok = true;
    TempDir dir("rut-diff-selftest-transcript-write-failure");
    if (dir.empty()) {
        std::cerr << "FAIL [self-test transcript write failure]: could not create temp dir\n";
        return false;
    }
    struct sigaction old_xfsz{};
    struct sigaction ignore_xfsz{};
    ignore_xfsz.sa_handler = SIG_IGN;
    sigemptyset(&ignore_xfsz.sa_mask);
    ignore_xfsz.sa_flags = 0;
    if (sigaction(SIGXFSZ, &ignore_xfsz, &old_xfsz) != 0) {
        std::cerr << "FAIL [self-test transcript write failure]: could not ignore SIGXFSZ\n";
        return false;
    }
    struct rlimit old_limit{};
    getrlimit(RLIMIT_FSIZE, &old_limit);
    struct rlimit tiny_limit = old_limit;
    tiny_limit.rlim_cur = 16;  // every transcript this test writes is far bigger
    const bool limit_set = setrlimit(RLIMIT_FSIZE, &tiny_limit) == 0;
    const auto restore = [&] {
        if (limit_set) setrlimit(RLIMIT_FSIZE, &old_limit);
        sigaction(SIGXFSZ, &old_xfsz, nullptr);
    };
    if (!limit_set) {
        std::cerr << "FAIL [self-test transcript write failure]: could not set RLIMIT_FSIZE\n";
        restore();
        return false;
    }

    // write_transcript(): one real, valid asserted CaseResult -- its
    // rendered content alone is already far larger than the 16-byte limit.
    {
        const std::string path = dir.path() + "/oracle.inc";
        CaseResult r;
        r.name = "get_smoke";
        r.exchange_complete = true;
        r.upstream_contacted = true;
        r.upstream_contact_count = 1;
        r.client_bytes = "GET /smoke HTTP/1.1\r\n\r\n";
        r.upstream_bytes = "GET /smoke HTTP/1.1\r\n\r\n";
        r.downstream_bytes = "HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n";
        if (write_transcript(path, {r})) {
            std::cerr << "FAIL [self-test transcript write failure]: write_transcript reported "
                         "success despite exceeding RLIMIT_FSIZE\n";
            ok = false;
        }
        struct stat st{};
        if (stat(path.c_str(), &st) == 0) {
            std::cerr << "FAIL [self-test transcript write failure]: write_transcript left a "
                         "truncated file behind at "
                      << path << "\n";
            ok = false;
        }
    }
    // write_pair_transcript(): same shape, one real asserted PairCaseResult.
    {
        const std::string path = dir.path() + "/pair.inc";
        PairCaseResult c;
        c.name = "get_smoke";
        c.asserted = true;
        c.envoy.exchange_complete = c.rut.exchange_complete = true;
        c.envoy.upstream_contacted = c.rut.upstream_contacted = true;
        c.envoy.upstream_contact_count = c.rut.upstream_contact_count = 1;
        c.envoy.client_bytes = c.rut.client_bytes = "GET /smoke HTTP/1.1\r\n\r\n";
        c.envoy.upstream_bytes = c.rut.upstream_bytes = "GET /smoke HTTP/1.1\r\n\r\n";
        c.envoy.downstream_bytes = c.rut.downstream_bytes =
            "HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n";
        if (write_pair_transcript(path, {c})) {
            std::cerr << "FAIL [self-test transcript write failure]: write_pair_transcript "
                         "reported success despite exceeding RLIMIT_FSIZE\n";
            ok = false;
        }
        struct stat st{};
        if (stat(path.c_str(), &st) == 0) {
            std::cerr << "FAIL [self-test transcript write failure]: write_pair_transcript left a "
                         "truncated file behind at "
                      << path << "\n";
            ok = false;
        }
    }
    restore();
    if (ok) std::cerr << "PASS [self-test transcript write failure]\n";
    return ok;
}

// Covers round-3 review thread P1 ("Reject partial exchanges before writing
// the oracle transcript"): read_http_message() must report an incomplete
// frame as incomplete rather than silently returning whatever partial bytes
// it captured, and write_transcript()/write_pair_transcript() must refuse to
// write anything (no output file at all) when any case -- or, for the pair
// transcript, either side of any case -- is incomplete or the upstream was
// contacted more than once.
bool self_test_partial_exchange_rejection() {
    bool ok = true;

    // read_http_message(): a Content-Length body that never fully arrives
    // (the peer sends a short prefix and closes) must come back incomplete.
    //
    // Uses allocate_bound_loopback_port() (round-12 review, "Keep the
    // partial-exchange listener bound across allocation"): plain
    // allocate_loopback_port() closes its probe socket before this test's
    // own listen_fd gets a chance to bind, leaving a window where another
    // process on the host can grab the port first -- the same race
    // round-6's review fixed for the recording upstream. Adopting the
    // already-bound-and-listening fd here closes that window the same way.
    {
        BoundPort bound;
        if (!allocate_bound_loopback_port(&bound)) {
            std::cerr << "FAIL [self-test partial]: could not allocate a loopback port\n";
            return false;
        }
        const uint16_t port = bound.port;
        const int listen_fd = bound.fd;
        std::thread server([listen_fd] {
            const int fd = accept(listen_fd, nullptr, nullptr);
            if (fd < 0) return;
            // Advertises a 10-byte body but sends only 3 bytes, then closes:
            // a connection that dies mid-frame.
            send_all(fd, "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc");
            close(fd);
        });
        const int fd = connect_with_timeout(port, kClientTimeoutMs);
        if (fd < 0) {
            std::cerr << "FAIL [self-test partial]: could not connect to fake server\n";
            ok = false;
        } else {
            const ReadResult read = read_http_message(fd, /*head_request=*/false, 500);
            if (read.complete) {
                std::cerr << "FAIL [self-test partial]: truncated Content-Length body was "
                             "reported complete\n";
                ok = false;
            }
            if (read.bytes.find("abc") == std::string::npos) {
                std::cerr << "FAIL [self-test partial]: partial bytes were not captured\n";
                ok = false;
            }
            close(fd);
        }
        // Unconditionally unblock the fake server's accept() before joining
        // (round-15 review, "Unblock the fake server before joining on
        // connect failure"): if connect_with_timeout() above failed (e.g.
        // transient descriptor exhaustion), nothing ever connected, so the
        // server thread is still parked in accept() and this join() would
        // otherwise hang until CTest's 60s timeout. shutdown() on a Linux
        // listening socket reliably makes a blocked accept() return an
        // error, so doing this before join() -- for both the success and
        // failure paths -- makes the fake listener joinable no matter what
        // happened above.
        shutdown(listen_fd, SHUT_RDWR);
        server.join();
        close(listen_fd);
    }

    // write_transcript(): must reject an incomplete exchange and a
    // duplicated upstream contact, in both cases without creating the
    // output file, and must accept a fully valid run.
    {
        TempDir dir("rut-envoy-selftest");
        if (dir.empty()) {
            std::cerr << "FAIL [self-test partial]: could not create temp dir\n";
            return false;
        }
        const std::string out_path = dir.path() + "/transcript.inc";

        // Round-19 review, "Exempt oracle record-only rows from fatal
        // validation": validate_results() now only enforces this rule for
        // asserted cases (is_asserted_case()), so these must be named after
        // a real asserted case (kAssertedCaseNames) to actually exercise the
        // strict path -- an arbitrary made-up name like the old
        // "bad_incomplete"/"bad_duplicate" would now be silently treated as
        // record-only and skipped, defeating the test.
        CaseResult incomplete;
        incomplete.name = "get_smoke";
        incomplete.client_bytes = "GET / HTTP/1.1\r\n\r\n";
        incomplete.exchange_complete = false;
        incomplete.upstream_contacted = true;
        incomplete.upstream_contact_count = 1;
        incomplete.upstream_bytes = "GET / HTTP/1.1\r\n\r\n";
        incomplete.downstream_bytes = "HTTP/1.1 200 O";
        if (write_transcript(out_path, {incomplete})) {
            std::cerr << "FAIL [self-test partial]: write_transcript accepted an incomplete "
                         "exchange\n";
            ok = false;
        }
        struct stat st{};
        if (stat(out_path.c_str(), &st) == 0) {
            std::cerr << "FAIL [self-test partial]: write_transcript left a file behind for a "
                         "rejected incomplete-exchange run\n";
            ok = false;
        }

        CaseResult duplicated;
        duplicated.name = "head_smoke";
        duplicated.client_bytes = "GET / HTTP/1.1\r\n\r\n";
        duplicated.exchange_complete = true;
        duplicated.upstream_contacted = true;
        duplicated.upstream_contact_count = 2;
        duplicated.upstream_bytes = "GET / HTTP/1.1\r\n\r\n";
        duplicated.downstream_bytes = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
        if (write_transcript(out_path, {duplicated})) {
            std::cerr << "FAIL [self-test partial]: write_transcript accepted a duplicated "
                         "upstream contact\n";
            ok = false;
        }
        if (stat(out_path.c_str(), &st) == 0) {
            std::cerr << "FAIL [self-test partial]: write_transcript left a file behind for a "
                         "rejected duplicate-contact run\n";
            ok = false;
        }

        // Sweep-6 review, "Require exact upstream counts for asserted
        // oracle rows": a forwarding asserted case with ZERO upstream
        // contacts (e.g. a complete but entirely local error response)
        // must be rejected just as fatally as a duplicate -- validate_
        // results() previously only rejected counts ABOVE one.
        CaseResult zero_contact_forwarding;
        zero_contact_forwarding.name = "get_smoke";  // case_expects_upstream_forward() == true
        zero_contact_forwarding.client_bytes = "GET / HTTP/1.1\r\n\r\n";
        zero_contact_forwarding.exchange_complete = true;
        zero_contact_forwarding.upstream_contacted = false;
        zero_contact_forwarding.upstream_contact_count = 0;
        zero_contact_forwarding.downstream_bytes = "HTTP/1.1 502 Bad Gateway\r\n\r\n";
        if (write_transcript(out_path, {zero_contact_forwarding})) {
            std::cerr << "FAIL [self-test partial]: write_transcript accepted a forwarding "
                         "asserted case with zero upstream contacts\n";
            ok = false;
        }
        if (stat(out_path.c_str(), &st) == 0) {
            std::cerr << "FAIL [self-test partial]: write_transcript left a file behind for a "
                         "rejected zero-contact forwarding-case run\n";
            ok = false;
        }

        // The opposite violation: a locally handled asserted case
        // (case_expects_upstream_forward() == false) that unexpectedly
        // forwarded exactly once.
        CaseResult unexpected_forward;
        unexpected_forward.name = "options_star";
        unexpected_forward.client_bytes = "OPTIONS * HTTP/1.1\r\n\r\n";
        unexpected_forward.exchange_complete = true;
        unexpected_forward.upstream_contacted = true;
        unexpected_forward.upstream_contact_count = 1;
        unexpected_forward.upstream_bytes = "OPTIONS * HTTP/1.1\r\n\r\n";
        unexpected_forward.downstream_bytes = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n";
        if (write_transcript(out_path, {unexpected_forward})) {
            std::cerr << "FAIL [self-test partial]: write_transcript accepted a locally handled "
                         "asserted case that unexpectedly forwarded\n";
            ok = false;
        }
        if (stat(out_path.c_str(), &st) == 0) {
            std::cerr << "FAIL [self-test partial]: write_transcript left a file behind for a "
                         "rejected unexpected-forward run\n";
            ok = false;
        }

        // Record-only rows (not in kAssertedCaseNames) must NOT be subject
        // to the same fatal rule -- the whole point of round-19's exemption
        // -- so an incomplete/ambiguous record-only row must still let
        // write_transcript succeed.
        CaseResult record_only_incomplete;
        record_only_incomplete.name = "connect_authority";
        record_only_incomplete.client_bytes = "GET / HTTP/1.1\r\n\r\n";
        record_only_incomplete.exchange_complete = false;
        record_only_incomplete.upstream_contacted = false;
        record_only_incomplete.upstream_contact_count = 0;
        record_only_incomplete.downstream_bytes = "HTTP/1.1 404 N";
        if (!write_transcript(out_path, {record_only_incomplete})) {
            std::cerr << "FAIL [self-test partial]: write_transcript rejected a record-only "
                         "row with an incomplete exchange (record-only rows must never fail the "
                         "oracle run)\n";
            ok = false;
        } else {
            // Round-21 review, "Preserve ambiguity metadata in oracle
            // transcripts": the artifact itself, not just stderr, must flag
            // this row so a reader of only the .inc file cannot mistake its
            // bytes for clean evidence.
            std::ifstream in(out_path);
            std::stringstream ss;
            ss << in.rdbuf();
            if (ss.str().find("// NOTE: connect_authority: downstream exchange did not "
                              "complete") == std::string::npos) {
                std::cerr << "FAIL [self-test partial]: write_transcript did not flag the "
                             "incomplete record-only row with a NOTE in the artifact\n";
                ok = false;
            }
        }

        CaseResult record_only_ambiguous;
        record_only_ambiguous.name = "connect_authority";
        record_only_ambiguous.client_bytes = "GET / HTTP/1.1\r\n\r\n";
        record_only_ambiguous.exchange_complete = true;
        record_only_ambiguous.downstream_bytes =
            "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n";
        record_only_ambiguous.upstream_contacted = false;
        record_only_ambiguous.upstream_contact_count = 0;
        record_only_ambiguous.upstream_ambiguous = true;
        record_only_ambiguous.upstream_ambiguous_reason = AmbiguityReason::kStrayUpstreamTraffic;
        if (!write_transcript(out_path, {record_only_ambiguous})) {
            std::cerr << "FAIL [self-test partial]: write_transcript rejected a record-only row "
                         "flagged upstream_ambiguous by fill_upstream_bytes()\n";
            ok = false;
        } else {
            std::ifstream in(out_path);
            std::stringstream ss;
            ss << in.rdbuf();
            if (ss.str().find("// NOTE: connect_authority: upstream recorded unattributed "
                              "traffic") == std::string::npos) {
                std::cerr << "FAIL [self-test partial]: write_transcript did not flag the "
                             "upstream_ambiguous record-only row with a NOTE in the artifact\n";
                ok = false;
            }
        }

        CaseResult good;
        good.name = "get_smoke";
        good.client_bytes = "GET / HTTP/1.1\r\n\r\n";
        good.exchange_complete = true;
        good.upstream_contacted = true;
        good.upstream_contact_count = 1;
        good.upstream_bytes = "GET / HTTP/1.1\r\n\r\n";
        good.downstream_bytes = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
        if (!write_transcript(out_path, {good})) {
            std::cerr << "FAIL [self-test partial]: write_transcript rejected a fully valid run\n";
            ok = false;
        }

        // Round-15 review, "Check transcript close errors before reporting
        // success": a write failure that only surfaces at the final,
        // implicit flush/close must not be reported as success. Forced
        // deterministically with RLIMIT_FSIZE=0 (SIGXFSZ ignored so the
        // failing write() returns EFBIG instead of killing the process):
        // open() itself still succeeds (RLIMIT_FSIZE only affects write()),
        // and this transcript is small enough to stay entirely inside
        // ofstream's internal buffer until close(), so nothing fails until
        // that single final flush -- exactly the case the old
        // `return static_cast<bool>(out)` (checked before the destructor's
        // implicit close) could miss.
        {
            const std::string over_limit_path = dir.path() + "/transcript_over_limit.inc";
            struct rlimit original_limit{};
            if (getrlimit(RLIMIT_FSIZE, &original_limit) != 0) {
                std::cerr << "FAIL [self-test partial]: could not read RLIMIT_FSIZE\n";
                ok = false;
            } else {
                void (*old_handler)(int) = signal(SIGXFSZ, SIG_IGN);
                struct rlimit tiny_limit{0, original_limit.rlim_max};
                if (setrlimit(RLIMIT_FSIZE, &tiny_limit) != 0) {
                    std::cerr << "FAIL [self-test partial]: could not set RLIMIT_FSIZE\n";
                    ok = false;
                } else {
                    if (write_transcript(over_limit_path, {good})) {
                        std::cerr << "FAIL [self-test partial]: write_transcript reported "
                                     "success despite the final flush exceeding RLIMIT_FSIZE\n";
                        ok = false;
                    }
                    setrlimit(RLIMIT_FSIZE, &original_limit);
                }
                signal(SIGXFSZ, old_handler);
            }
        }

        // write_pair_transcript(): the same rule applies to EITHER side of a
        // pair case (round-3 review, applied uniformly via
        // validate_pair_results() so the pair transcript can't smuggle in
        // evidence write_transcript would have refused).
        const std::string pair_out_path = dir.path() + "/pair_transcript.inc";

        PairCaseResult incomplete_pair;
        incomplete_pair.name = "bad_incomplete_pair";
        incomplete_pair.asserted = true;
        incomplete_pair.envoy = good;
        incomplete_pair.rut = good;
        incomplete_pair.rut.exchange_complete = false;
        if (write_pair_transcript(pair_out_path, {incomplete_pair})) {
            std::cerr << "FAIL [self-test partial]: write_pair_transcript accepted an "
                         "incomplete rut exchange\n";
            ok = false;
        }
        if (stat(pair_out_path.c_str(), &st) == 0) {
            std::cerr << "FAIL [self-test partial]: write_pair_transcript left a file behind "
                         "for a rejected incomplete-exchange run\n";
            ok = false;
        }

        PairCaseResult duplicated_pair;
        duplicated_pair.name = "bad_duplicate_pair";
        duplicated_pair.asserted = true;
        duplicated_pair.envoy = good;
        duplicated_pair.envoy.upstream_contact_count = 2;
        duplicated_pair.rut = good;
        if (write_pair_transcript(pair_out_path, {duplicated_pair})) {
            std::cerr << "FAIL [self-test partial]: write_pair_transcript accepted a "
                         "duplicated envoy upstream contact\n";
            ok = false;
        }
        if (stat(pair_out_path.c_str(), &st) == 0) {
            std::cerr << "FAIL [self-test partial]: write_pair_transcript left a file behind "
                         "for a rejected duplicate-contact run\n";
            ok = false;
        }

        PairCaseResult good_pair;
        good_pair.name = "ok_pair";
        good_pair.asserted = true;
        good_pair.envoy = good;
        good_pair.rut = good;
        if (!write_pair_transcript(pair_out_path, {good_pair})) {
            std::cerr << "FAIL [self-test partial]: write_pair_transcript rejected a fully "
                         "valid run\n";
            ok = false;
        }

        // Round-16 review, "Flush the pair transcript before reporting
        // success": the identical RLIMIT_FSIZE-forced deferred-write-failure
        // check as write_transcript()'s above (round-15 review), applied to
        // write_pair_transcript().
        {
            const std::string pair_over_limit_path = dir.path() + "/pair_transcript_over_limit.inc";
            struct rlimit original_limit{};
            if (getrlimit(RLIMIT_FSIZE, &original_limit) != 0) {
                std::cerr << "FAIL [self-test partial]: could not read RLIMIT_FSIZE (pair)\n";
                ok = false;
            } else {
                void (*old_handler)(int) = signal(SIGXFSZ, SIG_IGN);
                struct rlimit tiny_limit{0, original_limit.rlim_max};
                if (setrlimit(RLIMIT_FSIZE, &tiny_limit) != 0) {
                    std::cerr << "FAIL [self-test partial]: could not set RLIMIT_FSIZE (pair)\n";
                    ok = false;
                } else {
                    if (write_pair_transcript(pair_over_limit_path, {good_pair})) {
                        std::cerr << "FAIL [self-test partial]: write_pair_transcript reported "
                                     "success despite the final flush exceeding RLIMIT_FSIZE\n";
                        ok = false;
                    }
                    setrlimit(RLIMIT_FSIZE, &original_limit);
                }
                signal(SIGXFSZ, old_handler);
            }
        }

        // Round-8 review, "Keep record-only transcript failures out of
        // acceptance": a record-only row's incomplete exchange must NOT make
        // write_pair_transcript() fail the way an asserted row's does above,
        // and the incompleteness must still show up in the output as a NOTE
        // rather than being silently hidden.
        PairCaseResult incomplete_record_only;
        incomplete_record_only.name = "connect_authority";
        incomplete_record_only.asserted = false;
        incomplete_record_only.envoy = good;
        incomplete_record_only.rut = good;
        incomplete_record_only.rut.exchange_complete = false;
        if (!write_pair_transcript(pair_out_path, {incomplete_record_only})) {
            std::cerr << "FAIL [self-test partial]: write_pair_transcript rejected a record-only "
                         "row with an incomplete exchange (record-only rows must never fail the "
                         "run)\n";
            ok = false;
        } else {
            std::ifstream in(pair_out_path);
            std::stringstream ss;
            ss << in.rdbuf();
            if (ss.str().find("NOTE: connect_authority (rut): downstream exchange did not "
                              "complete") == std::string::npos) {
                std::cerr << "FAIL [self-test partial]: write_pair_transcript did not flag the "
                             "incomplete record-only row with a NOTE\n";
                ok = false;
            }
        }
    }

    if (ok) std::cerr << "PASS [self-test partial exchange rejection]\n";
    return ok;
}

// Sweep-1 review, "Report the actual record-only ambiguity": every distinct
// AmbiguityReason must produce its OWN specific "// NOTE: ... (<reason>)"
// text in both the oracle and pair transcripts -- never the single
// previously-hard-coded "unattributed traffic on another path" explanation
// this writer used to print regardless of what actually made the evidence
// ambiguous (a proxy crash, a reuseport collision, an upstream-idle
// timeout, or a duplicate contact all looked identical to a reader of only
// the .inc file). For every reason other than the one whose own text
// happens to be the substring under test, also asserts that OTHER reason's
// text is absent, so this test cannot pass merely because one fixed string
// happens to appear regardless of which reason was actually recorded.
bool self_test_ambiguity_reason_note_text() {
    bool ok = true;
    TempDir dir("rut-envoy-selftest-ambiguity-reason");
    if (dir.empty()) {
        std::cerr << "FAIL [self-test ambiguity reason]: could not create temp dir\n";
        return false;
    }
    const std::string out_path = dir.path() + "/transcript.inc";
    const std::string pair_out_path = dir.path() + "/pair_transcript.inc";

    const AmbiguityReason all_reasons[] = {
        AmbiguityReason::kDuplicateUpstreamContact,
        AmbiguityReason::kStrayUpstreamTraffic,
        AmbiguityReason::kUpstreamIdleTimeout,
        AmbiguityReason::kProxyCrash,
        AmbiguityReason::kReuseportCollision,
        AmbiguityReason::kUnattributedStrayTraffic,
    };

    for (const AmbiguityReason reason : all_reasons) {
        const std::string expected = describe_ambiguity_reason(reason);
        if (expected.empty()) {
            std::cerr << "FAIL [self-test ambiguity reason]: describe_ambiguity_reason() "
                         "returned an empty string for a non-kNone reason\n";
            ok = false;
            continue;
        }

        CaseResult row;
        row.name = "connect_authority";  // a real record-only case name
        row.client_bytes = "GET / HTTP/1.1\r\n\r\n";
        row.exchange_complete = true;
        row.downstream_bytes = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n";
        row.upstream_contacted = false;
        row.upstream_contact_count = 0;
        row.upstream_ambiguous = true;
        row.upstream_ambiguous_reason = reason;

        if (!write_transcript(out_path, {row})) {
            std::cerr << "FAIL [self-test ambiguity reason]: write_transcript rejected a "
                         "record-only row\n";
            ok = false;
            continue;
        }
        std::ifstream in(out_path);
        std::stringstream ss;
        ss << in.rdbuf();
        const std::string content = ss.str();
        if (content.find(expected) == std::string::npos) {
            std::cerr << "FAIL [self-test ambiguity reason]: oracle transcript did not contain "
                         "the expected reason text \""
                      << expected << "\"; got:\n"
                      << content << "\n";
            ok = false;
        }
        for (const AmbiguityReason other : all_reasons) {
            if (other == reason) continue;
            const std::string other_text = describe_ambiguity_reason(other);
            if (content.find(other_text) != std::string::npos) {
                std::cerr << "FAIL [self-test ambiguity reason]: oracle transcript for reason \""
                          << expected << "\" also contained an unrelated reason's text \""
                          << other_text << "\"\n";
                ok = false;
            }
        }

        PairCaseResult pair_row;
        pair_row.name = "connect_authority";
        pair_row.asserted = false;
        pair_row.envoy = row;
        pair_row.rut = row;
        pair_row.rut.upstream_ambiguous = false;
        pair_row.rut.upstream_ambiguous_reason = AmbiguityReason::kNone;
        if (!write_pair_transcript(pair_out_path, {pair_row})) {
            std::cerr << "FAIL [self-test ambiguity reason]: write_pair_transcript rejected a "
                         "record-only row\n";
            ok = false;
            continue;
        }
        std::ifstream pair_in(pair_out_path);
        std::stringstream pair_ss;
        pair_ss << pair_in.rdbuf();
        const std::string pair_content = pair_ss.str();
        if (pair_content.find("(envoy): " + expected) == std::string::npos) {
            std::cerr << "FAIL [self-test ambiguity reason]: pair transcript did not contain "
                         "the expected reason text for the envoy side: \""
                      << expected << "\"; got:\n"
                      << pair_content << "\n";
            ok = false;
        }
        if (pair_content.find("(rut): ") != std::string::npos) {
            std::cerr << "FAIL [self-test ambiguity reason]: pair transcript flagged the rut "
                         "side ambiguous despite it not being marked so\n";
            ok = false;
        }
    }

    if (ok) std::cerr << "PASS [self-test ambiguity reason note text]\n";
    return ok;
}

// Covers round-15 review thread P2 ("Unblock the fake server before joining
// on connect failure" / "generally make the fake listener joinable without
// hanging"): directly exercises the shutdown()-before-join() pattern against
// a thread parked in accept() that nothing ever connects to -- the exact
// situation self_test_partial_exchange_rejection()'s connect-failure branch
// used to leave unresolved. The accept() thread is detached (not joined)
// so this self-test cannot itself hang forever if the pattern regresses;
// instead it polls a bounded deadline and reports a clear failure.
bool self_test_fake_listener_unblocks_on_shutdown() {
    BoundPort bound;
    if (!allocate_bound_loopback_port(&bound)) {
        std::cerr << "FAIL [self-test fake listener unblock]: could not allocate a loopback port\n";
        return false;
    }
    const int listen_fd = bound.fd;
    auto accept_returned = std::make_shared<std::atomic<bool>>(false);
    std::thread server([listen_fd, accept_returned] {
        accept(listen_fd, nullptr, nullptr);
        accept_returned->store(true);
    });
    server.detach();

    // Give the thread a moment to actually enter accept() before trying to
    // unblock it.
    struct timespec ts{0, 50'000'000};
    nanosleep(&ts, nullptr);
    shutdown(listen_fd, SHUT_RDWR);

    bool ok = true;
    const int64_t deadline = deadline_after_ms(2000);
    while (!accept_returned->load()) {
        if (now_ms() >= deadline) {
            std::cerr << "FAIL [self-test fake listener unblock]: accept() did not unblock "
                         "within 2s of shutdown()\n";
            ok = false;
            break;
        }
        struct timespec poll_ts{0, 10'000'000};
        nanosleep(&poll_ts, nullptr);
    }
    close(listen_fd);
    if (ok) std::cerr << "PASS [self-test fake listener unblock]\n";
    return ok;
}

// Covers round-3 review thread P2 ("Build the Docker argv before entering
// the fork child"): build_argv() must produce a correctly null-terminated
// argv that aliases its input, and the prebuild-then-fork pattern it enables
// (used by run_and_wait()/EnvoyInstance::launch()/RutInstance::launch()/
// run_converter_to_file()) must actually work end-to-end.
bool self_test_argv_builder() {
    bool ok = true;
    const std::vector<std::string> input = {"printf", "one", "two"};
    const std::vector<char*> argv = build_argv(input);
    if (argv.size() != rut::test::checked_test_sum<size_t>(input.size(), 1u)) {
        std::cerr << "FAIL [self-test argv builder]: expected "
                  << (rut::test::checked_test_sum<size_t>(input.size(), 1u)) << " entries, got "
                  << argv.size() << "\n";
        ok = false;
    } else {
        if (argv.back() != nullptr) {
            std::cerr << "FAIL [self-test argv builder]: argv is not null-terminated\n";
            ok = false;
        }
        for (::safecpp::range_int<0> i; i < input.size(); ++i) {
            if (argv[i.index()] == nullptr || input[i.index()] != argv[i.index()]) {
                std::cerr << "FAIL [self-test argv builder]: argv[" << i.to_u64()
                          << "] does not alias the source string\n";
                ok = false;
            }
        }
    }
    // Exercise the whole prebuild-then-fork path end to end: a real
    // fork+exec using an argv built entirely before fork(), with only
    // async-signal-safe work in the child.
    if (run_and_wait({"true"}, 2000) != 0) {
        std::cerr << "FAIL [self-test argv builder]: run_and_wait({\"true\"}) did not exit 0\n";
        ok = false;
    }
    if (run_and_wait({"false"}, 2000) != 1) {
        std::cerr << "FAIL [self-test argv builder]: run_and_wait({\"false\"}) did not exit 1\n";
        ok = false;
    }
    if (ok) std::cerr << "PASS [self-test argv builder]\n";
    return ok;
}

// Covers round-9 review thread P3 ("Return failure when no distinct port was
// found"): if every one of an output's 32 allocation attempts collides with
// an already-seen port, allocate_distinct_ports() must fail the whole call
// instead of silently leaving that output unassigned and still reporting
// success. Forces the exhaustion path deterministically via
// allocate_distinct_ports_with()'s injectable port source (a fixed port
// repeated forever), rather than trying to actually exhaust real ephemeral
// ports.
bool self_test_allocate_distinct_ports_exhaustion() {
    bool ok = true;

    // A source that always returns the same port can never produce a second
    // distinct value, so the second output's 32 attempts must all collide.
    {
        uint16_t out1 = 0, out2 = 0;
        const bool result = allocate_distinct_ports_with({&out1, &out2}, [](uint16_t* port) {
            *port = 4242;
            return true;
        });
        if (result) {
            std::cerr << "FAIL [self-test allocate distinct ports exhaustion]: expected failure "
                         "when every candidate collides, got success\n";
            ok = false;
        }
    }

    // A source that fails outright must also fail the call (pre-existing
    // behavior, checked here for completeness alongside the exhaustion
    // path).
    {
        uint16_t out1 = 0;
        const bool result = allocate_distinct_ports_with({&out1}, [](uint16_t*) { return false; });
        if (result) {
            std::cerr << "FAIL [self-test allocate distinct ports exhaustion]: expected failure "
                         "when the port source fails, got success\n";
            ok = false;
        }
    }

    // Sanity check: a source that always produces a fresh distinct port
    // still succeeds and assigns every output.
    {
        uint16_t out1 = 0, out2 = 0;
        uint16_t next = 100;
        const bool result = allocate_distinct_ports_with({&out1, &out2}, [&next](uint16_t* port) {
            *port = next;
            return safecpp::try_add_to(&next, 1u);
        });
        if (!result || out1 != 100 || out2 != 101) {
            std::cerr << "FAIL [self-test allocate distinct ports exhaustion]: expected success "
                         "with distinct assigned ports 100/101, got result="
                      << result << " out1=" << out1 << " out2=" << out2 << "\n";
            ok = false;
        }
    }

    if (ok) std::cerr << "PASS [self-test allocate distinct ports exhaustion]\n";
    return ok;
}

// A minimal stand-in for a foreign listener, used only by
// self_test_wait_ready_ownership() below: it adopts an already-bound,
// already-listening socket and answers every connection made to it with a
// fixed canned reply, so the test can exercise probe_confirms_envoy_
// ownership()'s two outcomes (a matching reply vs. a non-matching one)
// without a real Envoy.
//
// Deliberately does NOT close an accepted connection right after replying:
// neither the canned reply nor the probe's request carries `Connection:
// close`, so a real HTTP/1.1 peer -- including the real Envoy this fake
// stands in for -- leaves it open. read_http_message()'s persistence checks
// (round-6/7/8 reviews on this file: reject trailing bytes, an EOF, or a
// reset on a response that never advertised close) correctly tell such an
// early close apart from a well-behaved persistent peer; closing immediately
// here would make every probe against this fake look like exactly the kind
// of broken persistence those checks exist to catch, rather than the
// well-formed-vs-malformed-reply distinction this fake is actually for.
// Every accepted connection is instead tracked and closed from stop().
class FakeReplyListener {
public:
    bool adopt(int listen_fd, std::string reply) {
        if (listen_fd < 0) return false;
        listen_fd_ = listen_fd;
        reply_ = std::move(reply);
        stopping_.store(false);
        thread_ = std::thread([this] { run(); });
        return true;
    }

    void stop() {
        stopping_.store(true);
        if (listen_fd_ >= 0) {
            shutdown(listen_fd_, SHUT_RDWR);
            close(listen_fd_);
        }
        if (thread_.joinable()) thread_.join();
        listen_fd_ = -1;
        std::vector<int> fds;
        {
            std::lock_guard<std::mutex> lock(mu_);
            fds.swap(accepted_fds_);
        }
        for (const int fd : fds) close(fd);
    }

    ~FakeReplyListener() { stop(); }

private:
    void run() {
        while (!stopping_.load()) {
            const int fd = accept(listen_fd_, nullptr, nullptr);
            if (fd < 0) {
                if (stopping_.load()) return;
                continue;
            }
            // Best-effort drain of whatever the probe sent, so its send()
            // never blocks on a full socket buffer while nobody reads; the
            // canned reply below does not depend on the request bytes.
            char discard[1024];
            pollfd pfd{fd, POLLIN, 0};
            if (poll(&pfd, 1, 50) > 0) recv(fd, discard, sizeof(discard), MSG_DONTWAIT);
            send_all(fd, reply_);
            std::lock_guard<std::mutex> lock(mu_);
            accepted_fds_.push_back(fd);
        }
    }

    int listen_fd_ = -1;
    std::mutex mu_;
    std::vector<int> accepted_fds_;
    std::string reply_;
    std::atomic<bool> stopping_{false};
    std::thread thread_;
};

// Covers round-7 review thread P2 ("Verify the opened port belongs to the
// launched Envoy") and round-8 review thread P2 ("Verify listener ownership
// instead of timing process liveness"): wait_ready() alone proves only that
// *some* process is accepting connections on the port, not that it is the
// Envoy this harness launched, and a fixed grace period on the tracked
// child's liveness cannot rule that out either -- a foreign listener whose
// owning process is not the tracked docker child at all stays alive
// indefinitely, so "child is still alive" is not evidence of ownership
// (this is exactly what the previous version of this self-test got wrong:
// it treated a still-foreign-held listener as confirmed ownership solely
// because its dummy child remained alive, without ever checking what that
// listener actually answered). wait_ready_and_confirm_ownership() must
// instead settle it with a protocol-level probe. This test simulates the
// race directly (no docker needed): FakeReplyListener stands in for a
// foreign process's listener (answering either like Envoy or not), and a
// forked child stands in for the docker run process.
bool self_test_wait_ready_ownership() {
    bool ok = true;

    // Case 1 (negative): the "docker child" dies shortly after the foreign
    // listener is already open (which never answers anything), so ownership
    // must NOT be confirmed -- caught by the cheap liveness recheck before
    // any probe is even attempted.
    {
        BoundPort foreign;
        if (!allocate_bound_loopback_port(&foreign)) {
            std::cerr
                << "FAIL [self-test wait_ready ownership]: could not allocate a loopback port\n";
            return false;
        }
        const pid_t child = fork();
        if (child < 0) {
            std::cerr << "FAIL [self-test wait_ready ownership]: fork failed\n";
            close(foreign.fd);
            return false;
        }
        if (child == 0) {
            struct timespec ts{0, 150'000'000};
            nanosleep(&ts, nullptr);
            _exit(1);
        }
        EnvoyInstance envoy;
        envoy.pid = child;
        std::string error;
        const bool confirmed =
            wait_ready_and_confirm_ownership(foreign.port, envoy, 2000, 400, &error);
        if (confirmed) {
            std::cerr << "FAIL [self-test wait_ready ownership]: confirmed ownership of a port "
                         "a foreign listener holds while the tracked child exited\n";
            ok = false;
        }
        if (error.empty()) {
            std::cerr << "FAIL [self-test wait_ready ownership]: expected a non-empty error on "
                         "case 1 (child exits)\n";
            ok = false;
        }
        if (envoy.pid != -1) {
            std::cerr << "FAIL [self-test wait_ready ownership]: envoy.pid was not cleared after "
                         "detecting exit\n";
            ok = false;
        }
        int status = 0;
        while (waitpid(child, &status, 0) < 0 && errno == EINTR) {
        }
        close(foreign.fd);
    }

    // Case 2 (negative): the tracked child stays alive for the entire probe
    // window, but the listener it "owns" answers with a non-Envoy response
    // (no "server: envoy" header, wrong status). Ownership must NOT be
    // confirmed, and -- unlike case 1 -- envoy.pid must still be set,
    // proving the rejection came from the protocol probe rather than from
    // the child having exited.
    {
        BoundPort foreign;
        if (!allocate_bound_loopback_port(&foreign)) {
            std::cerr
                << "FAIL [self-test wait_ready ownership]: could not allocate a loopback port\n";
            return false;
        }
        FakeReplyListener listener;
        if (!listener.adopt(foreign.fd, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi")) {
            std::cerr << "FAIL [self-test wait_ready ownership]: could not adopt the foreign "
                         "listener socket\n";
            close(foreign.fd);
            return false;
        }
        const pid_t child = fork();
        if (child < 0) {
            std::cerr << "FAIL [self-test wait_ready ownership]: fork failed\n";
            listener.stop();
            return false;
        }
        if (child == 0) {
            struct timespec ts{5, 0};
            nanosleep(&ts, nullptr);
            _exit(0);
        }
        EnvoyInstance envoy;
        envoy.pid = child;
        std::string error;
        const bool confirmed =
            wait_ready_and_confirm_ownership(foreign.port, envoy, 1200, 100, &error);
        if (confirmed) {
            std::cerr << "FAIL [self-test wait_ready ownership]: confirmed ownership of a "
                         "foreign listener that answered a non-Envoy response\n";
            ok = false;
        }
        if (error.empty()) {
            std::cerr << "FAIL [self-test wait_ready ownership]: expected a non-empty error on "
                         "case 2 (non-Envoy response)\n";
            ok = false;
        }
        if (envoy.pid != child) {
            std::cerr << "FAIL [self-test wait_ready ownership]: case 2 cleared envoy.pid, but "
                         "the tracked child never exited -- rejection must come from the probe, "
                         "not from process liveness\n";
            ok = false;
        }
        kill(child, SIGKILL);
        int status = 0;
        while (waitpid(child, &status, 0) < 0 && errno == EINTR) {
        }
        // Reaped explicitly above; clear envoy.pid so ~EnvoyInstance()'s
        // stop() below doesn't wait out its 5s deadline on an already-reaped
        // (or worse, recycled) pid (round-9 review, "Treat ECHILD as an
        // already-stopped child").
        envoy.pid = -1;
        listener.stop();
    }

    // Case 3 (negative -- round-9 review, "Use a launch-specific listener
    // ownership challenge"): the tracked child stays alive, and a *foreign*
    // listener answers exactly like the milestone-S bootstrap's real
    // router-not-found local reply for an asterisk-form request does (404,
    // "server: envoy", empty body -- see tests/fixtures/
    // envoy_oracle_milestone_s.inc's own `options_star` case). Before the
    // round-9 fix this alone was accepted as confirmed ownership; now the
    // protocol reply matching is not enough, because envoy.log_path (this
    // process's own captured log, checked by envoy_log_confirms_listener())
    // never gets Envoy's `starting main dispatch loop` line -- nothing ever
    // wrote to that path. Ownership must NOT be confirmed, and envoy.pid
    // must still be set (rejection comes from the log check outliving the
    // protocol probe, not from the child having exited).
    {
        BoundPort foreign;
        if (!allocate_bound_loopback_port(&foreign)) {
            std::cerr
                << "FAIL [self-test wait_ready ownership]: could not allocate a loopback port\n";
            return false;
        }
        const std::string envoy_like_reply =
            "HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\nserver: envoy\r\n\r\n";
        FakeReplyListener listener;
        if (!listener.adopt(foreign.fd, envoy_like_reply)) {
            std::cerr << "FAIL [self-test wait_ready ownership]: could not adopt the foreign "
                         "listener socket\n";
            close(foreign.fd);
            return false;
        }
        const pid_t child = fork();
        if (child < 0) {
            std::cerr << "FAIL [self-test wait_ready ownership]: fork failed\n";
            listener.stop();
            return false;
        }
        if (child == 0) {
            struct timespec ts{5, 0};
            nanosleep(&ts, nullptr);
            _exit(0);
        }
        EnvoyInstance envoy;
        envoy.pid = child;
        envoy.log_path = "/nonexistent/rut-envoy-selftest-case3.log";
        std::string error;
        const bool confirmed =
            wait_ready_and_confirm_ownership(foreign.port, envoy, 1200, 100, &error);
        if (confirmed) {
            std::cerr << "FAIL [self-test wait_ready ownership]: confirmed ownership of a "
                         "foreign listener that merely answered like Envoy, with no "
                         "launch-specific log evidence\n";
            ok = false;
        }
        if (error.empty()) {
            std::cerr << "FAIL [self-test wait_ready ownership]: expected a non-empty error on "
                         "case 3 (matching reply, no log evidence)\n";
            ok = false;
        }
        if (envoy.pid != child) {
            std::cerr << "FAIL [self-test wait_ready ownership]: case 3 cleared envoy.pid, but "
                         "the tracked child never exited -- rejection must come from the log "
                         "check, not from process liveness\n";
            ok = false;
        }
        kill(child, SIGKILL);
        int status = 0;
        while (waitpid(child, &status, 0) < 0 && errno == EINTR) {
        }
        // See case 2's comment: clear envoy.pid after an explicit reap.
        envoy.pid = -1;
        listener.stop();
    }

    // Case 4 (positive): same matching protocol reply as case 3, but this
    // time envoy.log_path names a real file containing Envoy's post-bind
    // startup line (as the launched child's own captured stdout+stderr
    // would after a real bind succeeds). Ownership must be confirmed.
    {
        BoundPort foreign;
        if (!allocate_bound_loopback_port(&foreign)) {
            std::cerr
                << "FAIL [self-test wait_ready ownership]: could not allocate a loopback port\n";
            return false;
        }
        const std::string envoy_like_reply =
            "HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\nserver: envoy\r\n\r\n";
        FakeReplyListener listener;
        if (!listener.adopt(foreign.fd, envoy_like_reply)) {
            std::cerr << "FAIL [self-test wait_ready ownership]: could not adopt the foreign "
                         "listener socket\n";
            close(foreign.fd);
            return false;
        }
        TempDir dir("rut-envoy-selftest-case4");
        if (dir.empty()) {
            std::cerr << "FAIL [self-test wait_ready ownership]: could not create temp dir for "
                         "case 4's fake log\n";
            listener.stop();
            return false;
        }
        const std::string log_path = dir.path() + "/envoy.log";
        if (!write_file_mode(log_path,
                             "[info] initializing epoch 0\n[info] starting main dispatch loop\n",
                             0644)) {
            std::cerr << "FAIL [self-test wait_ready ownership]: could not write case 4's fake "
                         "log\n";
            listener.stop();
            return false;
        }
        const pid_t child = fork();
        if (child < 0) {
            std::cerr << "FAIL [self-test wait_ready ownership]: fork failed\n";
            listener.stop();
            return false;
        }
        if (child == 0) {
            struct timespec ts{5, 0};
            nanosleep(&ts, nullptr);
            _exit(0);
        }
        EnvoyInstance envoy;
        envoy.pid = child;
        envoy.log_path = log_path;
        std::string error;
        const bool confirmed =
            wait_ready_and_confirm_ownership(foreign.port, envoy, 2000, 200, &error);
        if (!confirmed) {
            std::cerr << "FAIL [self-test wait_ready ownership]: did not confirm ownership for a "
                         "listener answering like Envoy with launch-specific log evidence "
                         "present: "
                      << error << "\n";
            ok = false;
        }
        kill(child, SIGKILL);
        int status = 0;
        while (waitpid(child, &status, 0) < 0 && errno == EINTR) {
        }
        // See case 2's comment: clear envoy.pid after an explicit reap.
        envoy.pid = -1;
        listener.stop();
    }

    if (ok) std::cerr << "PASS [self-test wait_ready ownership]\n";
    return ok;
}

// Covers round-9 review thread P2 ("Use a launch-specific listener
// ownership challenge"): envoy_log_confirms_listener() is the small pure
// function the log-based ownership check reduces to, exercised directly
// here with three literal strings so its logic is verified independent of
// any process/log-file plumbing.
bool self_test_envoy_log_confirms_listener() {
    bool ok = true;

    if (!envoy_log_confirms_listener("[info] starting main dispatch loop\n")) {
        std::cerr << "FAIL [self-test envoy log confirms listener]: startup line present should "
                     "confirm\n";
        ok = false;
    }

    if (envoy_log_confirms_listener("[critical] Address already in use: bind: [::]:10000\n")) {
        std::cerr << "FAIL [self-test envoy log confirms listener]: address-in-use present "
                     "should never confirm\n";
        ok = false;
    }

    if (envoy_log_confirms_listener("[info] loading 1 listener(s)\n")) {
        std::cerr << "FAIL [self-test envoy log confirms listener]: neither line present should "
                     "never confirm\n";
        ok = false;
    }

    if (ok) std::cerr << "PASS [self-test envoy log confirms listener]\n";
    return ok;
}

// Covers round-15 review thread P2 ("Remove temporary harness directories
// after each run"): TempDir must remove its directory (and everything
// written inside it) once it goes out of scope, but must instead preserve it
// when RUT_ENVOY_KEEP_TMP=1 is set, for diagnostics.
bool self_test_temp_dir_cleanup() {
    bool ok = true;

    // Sweep-1 review, "Isolate the cleanup test from the KEEP_TMP setting":
    // RUT_ENVOY_KEEP_TMP is an advertised diagnostic knob a caller may
    // already have set (e.g. to run --self-test itself with cleanup
    // disabled), so this self-test must not assume it starts unset -- doing
    // so made the "removed on scope exit" case below spuriously fail
    // whenever the caller had it set -- and must restore whatever the
    // caller had afterward instead of unconditionally clearing it. This
    // restoration must happen on EVERY exit path, not just the normal one:
    // self_test_leak_check_honors_keep_tmp() and self_test_no_binary_self_
    // test_leaves_no_temp_dirs() (round-21 review, "Honor RUT_ENVOY_KEEP_TMP
    // in the leak self-test"), which run right after this self-test, both
    // decide their own behavior from the ambient RUT_ENVOY_KEEP_TMP setting
    // via rut_envoy_keep_tmp_enabled(), so a real diagnostic invocation of
    // this whole binary (RUT_ENVOY_KEEP_TMP=1 in the caller's environment)
    // must see that same "1" again once this function returns, however it
    // returns.
    const char* original_keep_tmp_env = getenv("RUT_ENVOY_KEEP_TMP");
    const bool had_original_keep_tmp = original_keep_tmp_env != nullptr;
    const std::string original_keep_tmp = had_original_keep_tmp ? original_keep_tmp_env : "";
    auto restore_keep_tmp = [&] {
        if (had_original_keep_tmp) {
            setenv("RUT_ENVOY_KEEP_TMP", original_keep_tmp.c_str(), 1);
        } else {
            unsetenv("RUT_ENVOY_KEEP_TMP");
        }
    };

    // Default: removed on scope exit. Explicitly cleared (regardless of the
    // caller's setting) so this case is actually exercised.
    unsetenv("RUT_ENVOY_KEEP_TMP");
    std::string removed_path;
    {
        TempDir dir("rut-envoy-selftest-cleanup");
        if (dir.empty()) {
            std::cerr << "FAIL [self-test temp dir cleanup]: could not create temp dir\n";
            restore_keep_tmp();
            return false;
        }
        removed_path = dir.path();
        if (!write_file_mode(removed_path + "/marker", "x", 0644)) {
            std::cerr << "FAIL [self-test temp dir cleanup]: could not write inside temp dir\n";
            ok = false;
        }
    }
    struct stat st{};
    if (stat(removed_path.c_str(), &st) == 0) {
        std::cerr << "FAIL [self-test temp dir cleanup]: " << removed_path
                  << " still exists after its TempDir went out of scope\n";
        ok = false;
    }

    // RUT_ENVOY_KEEP_TMP=1: preserved on scope exit.
    std::string kept_path;
    setenv("RUT_ENVOY_KEEP_TMP", "1", 1);
    {
        TempDir dir("rut-envoy-selftest-keep");
        if (dir.empty()) {
            std::cerr
                << "FAIL [self-test temp dir cleanup]: could not create temp dir (keep case)\n";
            restore_keep_tmp();
            return false;
        }
        kept_path = dir.path();
    }
    restore_keep_tmp();
    if (stat(kept_path.c_str(), &st) != 0) {
        std::cerr << "FAIL [self-test temp dir cleanup]: RUT_ENVOY_KEEP_TMP=1 did not preserve "
                  << kept_path << "\n";
        ok = false;
    } else {
        remove_dir_recursive(kept_path);  // clean up manually; this run kept it deliberately
    }

    if (ok) std::cerr << "PASS [self-test temp dir cleanup]\n";
    return ok;
}

// Sweep-3 review, "Stub Docker in the always-on self-test": writes a tiny
// shell script to `path`, made executable, that prints `stderr_text` (if
// non-empty) to its stderr and exits with `exit_code` -- standing in for
// the real Docker CLI so self-tests never invoke it. Returns whether the
// script was written successfully.
bool write_docker_stub(const std::string& path, int exit_code, const std::string& stderr_text) {
    std::string script = "#!/bin/sh\n";
    if (!stderr_text.empty()) {
        script += "echo '" + stderr_text + "' >&2\n";
    }
    script += "exit " + std::to_string(exit_code) + "\n";
    return write_file_mode(path, script, 0755);
}

// RAII: points RUT_ENVOY_DOCKER_BIN at `path` for the lifetime of this
// object, restoring whatever the ambient value actually was (present or
// not) on destruction -- the same save/restore discipline as
// self_test_temp_dir_cleanup()'s `restore_keep_tmp()`, for the same reason
// (another self-test, or a real caller, must never see this test's
// override leak past it). Sweep-3 review, "Stub Docker in the always-on
// self-test": every self-test that exercises EnvoyInstance::stop() with
// `launched = true` must hold one of these for its whole duration, so it
// is never able to invoke the real Docker CLI (AGENTS.md: the always-on
// `--self-test` suite must not depend on Docker being installed, let alone
// mutate a real host's containers).
struct ScopedDockerBinOverride {
    bool had_original;
    std::string original_value;
    explicit ScopedDockerBinOverride(const std::string& path) {
        const char* original = getenv("RUT_ENVOY_DOCKER_BIN");
        had_original = original != nullptr;
        if (had_original) original_value = original;
        setenv("RUT_ENVOY_DOCKER_BIN", path.c_str(), 1);
    }
    ScopedDockerBinOverride(const ScopedDockerBinOverride&) = delete;
    ScopedDockerBinOverride& operator=(const ScopedDockerBinOverride&) = delete;
    ~ScopedDockerBinOverride() {
        if (had_original) {
            setenv("RUT_ENVOY_DOCKER_BIN", original_value.c_str(), 1);
        } else {
            unsetenv("RUT_ENVOY_DOCKER_BIN");
        }
    }
};

// RAII: shrinks docker_rm_force()'s confirmation window for one self-test
// and restores the default afterwards, so a stubbed docker that keeps
// failing does not hold the always-on suite for the full window, and the
// race self-test below can bound its own wait.
struct ScopedDockerRmConfirmWindow {
    int saved;
    explicit ScopedDockerRmConfirmWindow(int window_ms) : saved(g_docker_rm_confirm_window_ms) {
        g_docker_rm_confirm_window_ms = window_ms;
    }
    ~ScopedDockerRmConfirmWindow() { g_docker_rm_confirm_window_ms = saved; }
};

// Covers round-15 review thread P2 ("Skip Docker teardown for instances
// that were never launched"): constructing and destroying an EnvoyInstance
// that never called launch() -- exactly what every dummy-child self-test
// case above does -- must never invoke `docker rm -f`, checked via
// g_docker_rm_invocations rather than a stubbed docker binary. Also checks
// that an unlaunched instance wrapping a real (dummy) pid still reaps it,
// so the docker-skip guard doesn't accidentally skip process cleanup too.
// `launched` stays false throughout, so this never actually invokes
// docker_binary() regardless -- no stub needed -- but sweep-3's
// ScopedDockerBinOverride is still held defensively, in case a future edit
// ever makes that stop being true.
bool self_test_envoy_instance_skips_docker_when_unlaunched() {
    ScopedDockerBinOverride docker_override("/bin/false");
    const int before = g_docker_rm_invocations;
    {
        EnvoyInstance envoy;  // name/log_path left empty; launch() never called
    }
    if (g_docker_rm_invocations != before) {
        std::cerr << "FAIL [self-test envoy instance skips docker]: destroying a never-launched "
                     "EnvoyInstance with no pid invoked docker rm -f\n";
        return false;
    }

    const pid_t child = fork();
    if (child < 0) {
        std::cerr << "FAIL [self-test envoy instance skips docker]: fork failed\n";
        return false;
    }
    if (child == 0) {
        _exit(0);
    }
    {
        EnvoyInstance envoy;
        envoy.pid = child;
    }
    if (g_docker_rm_invocations != before) {
        std::cerr << "FAIL [self-test envoy instance skips docker]: destroying a never-launched "
                     "EnvoyInstance wrapping a dummy pid invoked docker rm -f\n";
        return false;
    }
    // The dummy child must still have been reaped despite skipping docker
    // teardown: waitpid() for an already-reaped child returns -1/ECHILD.
    int status = 0;
    const pid_t waited = waitpid(child, &status, WNOHANG);
    if (waited != -1 || errno != ECHILD) {
        std::cerr << "FAIL [self-test envoy instance skips docker]: dummy child was not reaped "
                     "by EnvoyInstance::stop()\n";
        return false;
    }

    std::cerr << "PASS [self-test envoy instance skips docker]\n";
    return true;
}

// Sweep-2 review, "Clean up containers after readiness reaps docker":
// wait_ready_process() and both loops in wait_ready_and_confirm_ownership()
// reap this instance's docker-run child and clear `pid` to -1 themselves
// the moment they observe it exit early, well before launch_envoy_with_
// port_retry()'s own cleanup ever calls stop(). Simulates exactly that --
// a fork()ed dummy child already reaped, with `pid` cleared to -1, on an
// instance whose `launched` is still true -- and confirms stop() still
// runs `docker rm -f` (via g_docker_rm_invocations) instead of returning
// early just because `pid <= 0`, which would otherwise leave a container
// behind to contaminate a retry or a later test.
//
// Sweep-3 review, "Stub Docker in the always-on self-test": `launched` IS
// true here, so this exercises the real docker_rm_force() call path -- the
// exact scenario that previously invoked the real Docker CLI's `docker rm
// -f rut-envoy-selftest-reaped-docker` from an ordinary `--self-test` run,
// forcibly deleting any unrelated container that happened to have that
// name and adding a full cleanup timeout on a host with an installed but
// unresponsive daemon. RUT_ENVOY_DOCKER_BIN now points this at a stub that
// exits 0 immediately, so this test still verifies the SAME contract
// (exactly one invocation via g_docker_rm_invocations, `launched` cleared,
// stop() reports success) without ever touching the real Docker CLI.
bool self_test_envoy_instance_cleans_up_after_readiness_reaps_docker() {
    TempDir dir("rut-envoy-selftest-docker-stub");
    if (dir.empty()) {
        std::cerr << "FAIL [self-test envoy instance cleans up reaped docker]: could not create "
                     "temp dir\n";
        return false;
    }
    const std::string stub_path = dir.path() + "/docker";
    if (!write_docker_stub(stub_path, /*exit_code=*/0, /*stderr_text=*/"")) {
        std::cerr << "FAIL [self-test envoy instance cleans up reaped docker]: could not write "
                     "the docker stub\n";
        return false;
    }
    ScopedDockerBinOverride docker_override(stub_path);

    const pid_t child = fork();
    if (child < 0) {
        std::cerr << "FAIL [self-test envoy instance cleans up reaped docker]: fork failed\n";
        return false;
    }
    if (child == 0) {
        _exit(0);
    }
    // Reap it here, exactly like wait_ready_process()/wait_ready_and_
    // confirm_ownership() would upon observing an early exit, before stop()
    // is ever called.
    int status = 0;
    while (waitpid(child, &status, 0) < 0 && errno == EINTR) {
    }

    EnvoyInstance envoy;
    envoy.name = "rut-envoy-selftest-reaped-docker";
    envoy.launched = true;  // launch() forked a docker-run child (simulated)
    envoy.pid = -1;         // ...but a readiness loop already reaped and cleared it

    const int before = g_docker_rm_invocations;
    const bool stopped = envoy.stop();
    const int after = g_docker_rm_invocations;

    bool ok = true;
    if (after != rut::test::checked_test_sum<int>(before, 1)) {
        std::cerr << "FAIL [self-test envoy instance cleans up reaped docker]: expected exactly "
                     "one docker rm -f invocation, got "
                  << rut::test::checked_test_difference<int>(after, before) << "\n";
        ok = false;
    }
    if (envoy.launched) {
        std::cerr << "FAIL [self-test envoy instance cleans up reaped docker]: launched was not "
                     "cleared after teardown\n";
        ok = false;
    }
    if (!stopped) {
        std::cerr << "FAIL [self-test envoy instance cleans up reaped docker]: stop() reported "
                     "failure for an instance with no live pid left to signal\n";
        ok = false;
    }

    if (ok) std::cerr << "PASS [self-test envoy instance cleans up reaped docker]\n";
    return ok;
}

// Sweep-3 review, "Preserve cleanup state when docker rm fails": exercises
// docker_rm_force()'s three possible outcomes via a stubbed
// RUT_ENVOY_DOCKER_BIN (never the real Docker CLI), each against a fresh
// EnvoyInstance with `launched = true` and an already-reaped `pid = -1`
// (the same reaped-by-readiness scenario self_test_envoy_instance_cleans_
// up_after_readiness_reaps_docker() above covers for the success case):
//   - exit 0 ("removed cleanly"): `launched` cleared, stop() reports
//     success.
//   - exit 1 with "No such container" in stderr (the container was
//     already gone, e.g. `docker run --rm` beat this call to it):
//     `launched` cleared, stop() STILL reports success -- there is
//     nothing left to retry.
//   - exit 1 with unrelated stderr (the daemon is unavailable, the CLI
//     itself is broken, etc.): `launched` stays TRUE so a later stop()
//     call (or the destructor's automatic one) retries, and stop()
//     reports failure -- the one signal a caller has that the container
//     may still be running.
// Every case increments g_docker_rm_invocations exactly once.
bool self_test_docker_rm_failure_preserves_launched() {
    bool ok = true;
    ScopedDockerRmConfirmWindow confirm_window(300);
    TempDir dir("rut-envoy-selftest-docker-rm-outcomes");
    if (dir.empty()) {
        std::cerr << "FAIL [self-test docker rm outcomes]: could not create temp dir\n";
        return false;
    }

    struct Case {
        const char* label;
        int exit_code;
        const char* stderr_text;
        bool expect_launched_cleared;
        bool expect_stop_success;
    };
    const Case cases[] = {
        {"success", 0, "", true, true},
        {"already gone", 1, "Error: No such container: rut-envoy-selftest-docker-rm", true, true},
        {"daemon unavailable", 1, "Cannot connect to the Docker daemon", false, false},
    };

    for (const Case& c : cases) {
        const std::string stub_path = dir.path() + "/docker-" + std::string(c.label);
        std::string sanitized_path = stub_path;
        std::replace(sanitized_path.begin(), sanitized_path.end(), ' ', '-');
        if (!write_docker_stub(sanitized_path, c.exit_code, c.stderr_text)) {
            std::cerr << "FAIL [self-test docker rm outcomes]: could not write the docker stub "
                         "for case \""
                      << c.label << "\"\n";
            ok = false;
            continue;
        }
        ScopedDockerBinOverride docker_override(sanitized_path);

        const pid_t child = fork();
        if (child < 0) {
            std::cerr << "FAIL [self-test docker rm outcomes]: fork failed for case \"" << c.label
                      << "\"\n";
            ok = false;
            continue;
        }
        if (child == 0) {
            _exit(0);
        }
        int status = 0;
        while (waitpid(child, &status, 0) < 0 && errno == EINTR) {
        }

        EnvoyInstance envoy;
        envoy.name = "rut-envoy-selftest-docker-rm";
        envoy.launched = true;
        envoy.pid = -1;

        const int before = g_docker_rm_invocations;
        const bool stopped = envoy.stop();
        const int after = g_docker_rm_invocations;

        if (after != rut::test::checked_test_sum<int>(before, 1)) {
            std::cerr << "FAIL [self-test docker rm outcomes]: case \"" << c.label
                      << "\" expected exactly one docker rm -f invocation, got "
                      << rut::test::checked_test_difference<int>(after, before) << "\n";
            ok = false;
        }
        if (envoy.launched != !c.expect_launched_cleared) {
            std::cerr << "FAIL [self-test docker rm outcomes]: case \"" << c.label
                      << "\" left launched=" << envoy.launched << ", expected "
                      << !c.expect_launched_cleared << "\n";
            ok = false;
        }
        if (stopped != c.expect_stop_success) {
            std::cerr << "FAIL [self-test docker rm outcomes]: case \"" << c.label
                      << "\" stop() returned " << stopped << ", expected " << c.expect_stop_success
                      << "\n";
            ok = false;
        }
    }

    if (ok) std::cerr << "PASS [self-test docker rm outcomes]\n";
    return ok;
}

// docker_rm_force() must ride out `docker run --rm`'s own auto-removal
// racing its `docker rm -f` (see its comment): a stubbed docker that
// refuses the first two removals with the daemon's "removal ... is already
// in progress" conflict and only then reports "No such container" must
// still count as a confirmed removal -- `launched` cleared, stop()
// reporting success, one docker_rm_force() invocation on the counter even
// though the CLI ran three times. The counterpart, a failure that never
// clears, is self_test_docker_rm_failure_preserves_launched()'s "daemon
// unavailable" case. The stub counts its calls in a file next to itself.
bool self_test_docker_rm_rides_out_autoremove_race() {
    bool ok = true;
    ScopedDockerRmConfirmWindow confirm_window(5000);
    TempDir dir("rut-envoy-selftest-docker-rm-race");
    if (dir.empty()) {
        std::cerr << "FAIL [self-test docker rm autoremove race]: could not create temp dir\n";
        return false;
    }
    const std::string stub_path = dir.path() + "/docker";
    const std::string calls_path = dir.path() + "/calls";
    const std::string script =
        "#!/bin/sh\n"
        "calls=$(cat '" +
        calls_path +
        "' 2>/dev/null || echo 0)\n"
        "calls=$((calls + 1))\n"
        "echo \"$calls\" > '" +
        calls_path +
        "'\n"
        "if [ \"$calls\" -lt 3 ]; then\n"
        "  echo 'Error response from daemon: removal of container abc123 is already in "
        "progress' >&2\n"
        "  exit 1\n"
        "fi\n"
        "echo 'Error response from daemon: No such container: rut-envoy-selftest-docker-rm-race' "
        ">&2\n"
        "exit 1\n";
    if (!write_file_mode(stub_path, script, 0755)) {
        std::cerr << "FAIL [self-test docker rm autoremove race]: could not write the docker "
                     "stub\n";
        return false;
    }
    ScopedDockerBinOverride docker_override(stub_path);

    EnvoyInstance envoy;
    envoy.name = "rut-envoy-selftest-docker-rm-race";
    envoy.launched = true;
    envoy.pid = -1;  // already reaped, exactly like a readiness-loop reap

    const int before = g_docker_rm_invocations;
    const bool stopped = envoy.stop();
    const int after = g_docker_rm_invocations;

    if (after != rut::test::checked_test_sum<int>(before, 1)) {
        std::cerr << "FAIL [self-test docker rm autoremove race]: expected exactly one "
                     "docker_rm_force invocation, got "
                  << rut::test::checked_test_difference<int>(after, before) << "\n";
        ok = false;
    }
    std::ifstream calls_in(calls_path);
    int calls = 0;
    calls_in >> calls;
    if (calls != 3) {
        std::cerr << "FAIL [self-test docker rm autoremove race]: expected the docker CLI to run "
                     "3 times (two refusals, then gone), got "
                  << calls << "\n";
        ok = false;
    }
    if (!stopped) {
        std::cerr << "FAIL [self-test docker rm autoremove race]: stop() reported failure ("
                  << envoy.unexpected_exit_description << ") although removal was confirmed\n";
        ok = false;
    }
    if (envoy.launched) {
        std::cerr << "FAIL [self-test docker rm autoremove race]: launched stayed set after a "
                     "confirmed removal\n";
        ok = false;
    }
    if (envoy.docker_cleanup_failed) {
        std::cerr << "FAIL [self-test docker rm autoremove race]: docker_cleanup_failed was set "
                     "after a confirmed removal\n";
        ok = false;
    }

    if (ok) std::cerr << "PASS [self-test docker rm autoremove race]\n";
    return ok;
}

// Sweep-6 review, "Abort retries when failed Envoy cleanup remains
// pending": launch_envoy_with_port_retry() must check EnvoyInstance::
// docker_cleanup_failed specifically -- not just stop()'s bool return,
// which is ALSO false for the docker-run client process's own early exit,
// an entirely benign and retry-worthy condition for a real bind collision
// -- before ever reusing `name`/`pid` for a new attempt. Exercises
// EnvoyInstance::stop() directly, via a stubbed RUT_ENVOY_DOCKER_BIN,
// covering both outcomes launch_envoy_with_port_retry() must tell apart:
//   - a genuine cleanup failure (docker rm -f fails for a reason other
//     than "already gone"): docker_cleanup_failed must be true, and
//     `name`/`pid` -- the only handle on the still-possibly-live
//     container -- must remain exactly as stop() left them, proving
//     nothing already raced ahead to reuse them.
//   - a benign early exit during a bind collision (the docker-run client
//     already exited on its own before stop() could signal it, but
//     removal itself succeeds): stop() still reports failure (for the
//     process's own unexpected exit), but docker_cleanup_failed must stay
//     FALSE -- proving the retry-worthy collision path this fix must not
//     break is unaffected.
bool self_test_docker_cleanup_failure_blocks_retry() {
    bool ok = true;
    ScopedDockerRmConfirmWindow confirm_window(300);
    TempDir dir("rut-envoy-selftest-cleanup-blocks-retry");
    if (dir.empty()) {
        std::cerr << "FAIL [self-test docker cleanup blocks retry]: could not create temp dir\n";
        return false;
    }

    // Case 1: genuine cleanup failure -- the scenario this fix exists for.
    {
        const std::string stub_path = dir.path() + "/docker-fail";
        if (!write_docker_stub(stub_path, 1, "Cannot connect to the Docker daemon")) {
            std::cerr << "FAIL [self-test docker cleanup blocks retry]: could not write the docker "
                         "stub\n";
            ok = false;
        } else {
            ScopedDockerBinOverride docker_override(stub_path);
            EnvoyInstance envoy;
            envoy.name = "rut-envoy-selftest-cleanup-blocks-retry-1";
            envoy.launched = true;
            envoy.pid = -1;  // already reaped, exactly like a readiness-loop reap
            const std::string name_before = envoy.name;
            const pid_t pid_before = envoy.pid;
            const bool stopped = envoy.stop();
            if (stopped) {
                std::cerr << "FAIL [self-test docker cleanup blocks retry]: stop() reported "
                             "success despite a failed removal\n";
                ok = false;
            }
            if (!envoy.docker_cleanup_failed) {
                std::cerr
                    << "FAIL [self-test docker cleanup blocks retry]: docker_cleanup_failed was "
                       "not set for a genuine removal failure\n";
                ok = false;
            }
            if (!envoy.launched) {
                std::cerr << "FAIL [self-test docker cleanup blocks retry]: launched was cleared "
                             "despite a failed removal\n";
                ok = false;
            }
            // The invariant launch_envoy_with_port_retry() relies on: when
            // docker_cleanup_failed is set, it must return before ever
            // reaching code that would overwrite name/pid for a new
            // attempt. Nothing in this test touches them after stop(), so
            // this also documents what "untouched" looks like.
            if (envoy.name != name_before || envoy.pid != pid_before) {
                std::cerr << "FAIL [self-test docker cleanup blocks retry]: name/pid changed "
                             "despite the cleanup failure that must block reuse\n";
                ok = false;
            }
        }
    }

    // Case 2: benign early exit, cleanup succeeds -- must NOT block retry,
    // even though stop() itself still reports failure.
    {
        const std::string stub_path = dir.path() + "/docker-ok";
        if (!write_docker_stub(stub_path, 0, "")) {
            std::cerr << "FAIL [self-test docker cleanup blocks retry]: could not write the "
                         "docker stub (ok case)\n";
            ok = false;
        } else {
            ScopedDockerBinOverride docker_override(stub_path);
            const pid_t child = fork();
            if (child < 0) {
                std::cerr << "FAIL [self-test docker cleanup blocks retry]: fork failed\n";
                ok = false;
            } else if (child == 0) {
                _exit(1);  // simulates Envoy exiting early after a bind collision
            } else {
                // Let the child actually exit before stop() runs, WITHOUT
                // reaping it ourselves: stop()'s own precheck must be the
                // one to observe it already exited.
                struct timespec settle{0, 50'000'000};
                nanosleep(&settle, nullptr);

                EnvoyInstance envoy;
                envoy.name = "rut-envoy-selftest-cleanup-blocks-retry-2";
                envoy.launched = true;
                envoy.pid = child;
                const bool stopped = envoy.stop();
                if (stopped) {
                    std::cerr << "FAIL [self-test docker cleanup blocks retry]: stop() reported "
                                 "success despite the docker-run client having already exited "
                                 "unexpectedly\n";
                    ok = false;
                }
                if (envoy.docker_cleanup_failed) {
                    std::cerr
                        << "FAIL [self-test docker cleanup blocks retry]: docker_cleanup_failed "
                           "was set despite a successful removal -- this would wrongly abort a "
                           "retry-worthy collision\n";
                    ok = false;
                }
                if (envoy.launched) {
                    std::cerr << "FAIL [self-test docker cleanup blocks retry]: launched was not "
                                 "cleared despite a successful removal\n";
                    ok = false;
                }
            }
        }
    }

    // Case 3: early exit AND a failed removal -- the description
    // launch_envoy_with_port_retry() reports when it refuses to retry must
    // carry docker's own error, not only the child's exit status. Driven
    // through both early-exit branches that reach it: the precheck reap
    // (an unreaped zombie) and ECHILD (already reaped by someone else).
    {
        const std::string stub_path = dir.path() + "/docker-fail-after-exit";
        if (!write_docker_stub(stub_path, 1, "Cannot connect to the Docker daemon")) {
            std::cerr << "FAIL [self-test docker cleanup blocks retry]: could not write the "
                         "docker stub (fail-after-exit case)\n";
            ok = false;
        } else {
            ScopedDockerBinOverride docker_override(stub_path);
            for (const bool reap_first : {false, true}) {
                const char* const branch = reap_first ? "ECHILD" : "precheck";
                const pid_t child = fork();
                if (child < 0) {
                    std::cerr << "FAIL [self-test docker cleanup blocks retry]: fork failed ("
                              << branch << " case)\n";
                    ok = false;
                    continue;
                }
                if (child == 0) _exit(1);
                if (reap_first) {
                    int status = 0;
                    while (waitpid(child, &status, 0) < 0 && errno == EINTR) {
                    }
                } else {
                    struct timespec settle{0, 50'000'000};
                    nanosleep(&settle, nullptr);
                }

                EnvoyInstance envoy;
                envoy.name = "rut-envoy-selftest-cleanup-blocks-retry-3";
                envoy.launched = true;
                envoy.pid = child;
                if (envoy.stop()) {
                    std::cerr << "FAIL [self-test docker cleanup blocks retry]: stop() reported "
                                 "success despite an early exit and a failed removal ("
                              << branch << " case)\n";
                    ok = false;
                }
                if (!envoy.docker_cleanup_failed) {
                    std::cerr << "FAIL [self-test docker cleanup blocks retry]: "
                                 "docker_cleanup_failed was not set for a removal that failed "
                                 "after an early exit ("
                              << branch << " case)\n";
                    ok = false;
                }
                const std::string& description = envoy.unexpected_exit_description;
                const bool has_exit =
                    description.find(reap_first ? "ECHILD" : "exited 1") != std::string::npos;
                const bool has_docker_error =
                    description.find("Cannot connect to the Docker daemon") != std::string::npos;
                if (!has_exit || !has_docker_error) {
                    std::cerr << "FAIL [self-test docker cleanup blocks retry]: the " << branch
                              << " description must name both the early exit and docker's "
                                 "removal error, got \""
                              << description << "\"\n";
                    ok = false;
                }
            }
        }
    }

    // Case 4: a failed removal AND an unexpected teardown status. The child is
    // alive when stop() runs, answers SIGTERM by exiting 3 (not a status the
    // clean-teardown check accepts), and the docker stub keeps failing: the
    // description must still carry docker's error next to "exited 3".
    {
        const std::string stub_path = dir.path() + "/docker-fail-during-teardown";
        if (!write_docker_stub(stub_path, 1, "Cannot connect to the Docker daemon")) {
            std::cerr << "FAIL [self-test docker cleanup blocks retry]: could not write the "
                         "docker stub (fail-during-teardown case)\n";
            ok = false;
        } else {
            ScopedDockerBinOverride docker_override(stub_path);
            // The handler is installed before fork() (and restored in the
            // parent right after) so the child inherits it: installing it in
            // the child would race stop()'s SIGTERM.
            struct sigaction exit_3{};
            exit_3.sa_handler = +[](int) { _exit(3); };
            struct sigaction saved_term{};
            sigaction(SIGTERM, &exit_3, &saved_term);
            const pid_t child = fork();
            if (child != 0) sigaction(SIGTERM, &saved_term, nullptr);
            if (child < 0) {
                std::cerr << "FAIL [self-test docker cleanup blocks retry]: fork failed "
                             "(teardown case)\n";
                ok = false;
            } else if (child == 0) {
                for (;;) pause();
            } else {
                EnvoyInstance envoy;
                envoy.name = "rut-envoy-selftest-cleanup-blocks-retry-4";
                envoy.launched = true;
                envoy.pid = child;
                if (envoy.stop()) {
                    std::cerr << "FAIL [self-test docker cleanup blocks retry]: stop() reported "
                                 "success despite an unexpected teardown status and a failed "
                                 "removal\n";
                    ok = false;
                }
                if (!envoy.docker_cleanup_failed) {
                    std::cerr << "FAIL [self-test docker cleanup blocks retry]: "
                                 "docker_cleanup_failed was not set for a removal that failed "
                                 "during teardown\n";
                    ok = false;
                }
                const std::string& description = envoy.unexpected_exit_description;
                const bool has_exit = description.find("exited 3") != std::string::npos;
                const bool has_docker_error =
                    description.find("Cannot connect to the Docker daemon") != std::string::npos;
                if (!has_exit || !has_docker_error) {
                    std::cerr << "FAIL [self-test docker cleanup blocks retry]: the teardown "
                                 "description must name both the unexpected status and docker's "
                                 "removal error, got \""
                              << description << "\"\n";
                    ok = false;
                }
            }
        }
    }

    if (ok) std::cerr << "PASS [self-test docker cleanup blocks retry]\n";
    return ok;
}

// Sweep-11 review, "Fail record-only phases when Docker cleanup fails":
// exercises classify_record_only_envoy_stop_failure() -- the shared
// decision both run_oracle_milestone_s()'s and run_pair_milestone_s()'s
// Envoy record-only phases now call after a failed stop() -- directly,
// against a REAL EnvoyInstance::stop() call using a stubbed
// RUT_ENVOY_DOCKER_BIN (never the real Docker CLI), covering both
// outcomes it must tell apart:
//   - `docker rm -f` fails for a reason other than "already gone": stop()
//     sets docker_cleanup_failed, and classify_record_only_envoy_stop_
//     failure() must return a non-empty (fatal) message -- matching
//     both call sites' contract of reporting FAIL and returning 1 --
//     WITHOUT marking any result ambiguous (it never reaches
//     note_record_only_phase_crash() in this branch).
//   - an ordinary record-only proxy crash (the docker-run client process
//     itself already exited, but removal succeeds): classify_record_
//     only_envoy_stop_failure() must return empty (non-fatal) and mark
//     every result ambiguous via note_record_only_phase_crash(), exactly
//     as before this review.
bool self_test_record_only_docker_cleanup_failure_fails_closed() {
    bool ok = true;
    ScopedDockerRmConfirmWindow confirm_window(300);
    TempDir dir("rut-envoy-selftest-record-only-docker-cleanup");
    if (dir.empty()) {
        std::cerr << "FAIL [self-test record-only docker cleanup fails closed]: could not create "
                     "temp dir\n";
        return false;
    }

    // Case 1: docker rm -f fails -- must fail closed.
    {
        const std::string stub_path = dir.path() + "/docker-fail";
        if (!write_docker_stub(stub_path, 1, "Cannot connect to the Docker daemon")) {
            std::cerr << "FAIL [self-test record-only docker cleanup fails closed]: could not "
                         "write the docker stub\n";
            ok = false;
        } else {
            ScopedDockerBinOverride docker_override(stub_path);
            EnvoyInstance envoy;
            envoy.name = "rut-envoy-selftest-record-only-docker-cleanup-1";
            envoy.launched = true;
            envoy.pid = -1;  // already reaped, exactly like a readiness-loop reap
            const bool stopped = envoy.stop();
            if (stopped || !envoy.docker_cleanup_failed) {
                std::cerr << "FAIL [self-test record-only docker cleanup fails closed]: stop() "
                             "did not report a docker cleanup failure as expected\n";
                ok = false;
            }
            std::vector<CaseResult> results(1);
            results[0].name = "connect_authority";
            const std::string fatal_error =
                classify_record_only_envoy_stop_failure(envoy, &results);
            if (fatal_error.empty()) {
                std::cerr << "FAIL [self-test record-only docker cleanup fails closed]: "
                             "classify_record_only_envoy_stop_failure() did not fail closed for a "
                             "docker cleanup failure\n";
                ok = false;
            }
            if (results[0].upstream_ambiguous) {
                std::cerr << "FAIL [self-test record-only docker cleanup fails closed]: a fatal "
                             "docker cleanup failure was also marked ambiguous, as if it were a "
                             "non-gating NOTE\n";
                ok = false;
            }
        }
    }

    // Case 2: an ordinary record-only proxy crash, cleanup succeeds --
    // must remain non-gating.
    {
        const std::string stub_path = dir.path() + "/docker-ok";
        if (!write_docker_stub(stub_path, 0, "")) {
            std::cerr << "FAIL [self-test record-only docker cleanup fails closed]: could not "
                         "write the docker stub (ok case)\n";
            ok = false;
        } else {
            ScopedDockerBinOverride docker_override(stub_path);
            const pid_t child = fork();
            if (child < 0) {
                std::cerr
                    << "FAIL [self-test record-only docker cleanup fails closed]: fork failed\n";
                ok = false;
            } else if (child == 0) {
                _exit(1);  // simulates the docker-run client exiting on its own
            } else {
                // Let the child actually exit before stop() runs, WITHOUT
                // reaping it ourselves: stop()'s own precheck must be the
                // one to observe it already exited (an ordinary crash, not
                // a cleanup failure).
                struct timespec settle{0, 50'000'000};
                nanosleep(&settle, nullptr);

                EnvoyInstance envoy;
                envoy.name = "rut-envoy-selftest-record-only-docker-cleanup-2";
                envoy.launched = true;
                envoy.pid = child;
                // stop() itself is expected to report failure here (the
                // process already exited unexpectedly), which is fine and
                // matches every other "ordinary crash" self-test in this
                // file; only docker_cleanup_failed specifically must stay
                // false, checked below.
                envoy.stop();
                if (envoy.docker_cleanup_failed) {
                    std::cerr << "FAIL [self-test record-only docker cleanup fails closed]: "
                                 "docker_cleanup_failed was set despite a successful removal\n";
                    ok = false;
                }
                std::vector<CaseResult> results(1);
                results[0].name = "connect_authority";
                const std::string fatal_error =
                    classify_record_only_envoy_stop_failure(envoy, &results);
                if (!fatal_error.empty()) {
                    std::cerr << "FAIL [self-test record-only docker cleanup fails closed]: "
                                 "classify_record_only_envoy_stop_failure() failed closed for an "
                                 "ordinary record-only crash, which must stay non-gating\n";
                    ok = false;
                }
                if (!results[0].upstream_ambiguous ||
                    results[0].upstream_ambiguous_reason != AmbiguityReason::kProxyCrash) {
                    std::cerr << "FAIL [self-test record-only docker cleanup fails closed]: "
                                 "an ordinary record-only crash was not marked ambiguous with "
                                 "kProxyCrash\n";
                    ok = false;
                }
            }
        }
    }

    if (ok) std::cerr << "PASS [self-test record-only docker cleanup fails closed]\n";
    return ok;
}

// RUT counterpart to self_test_wait_ready_ownership() above, covering
// round-8 review, "Verify RUT owns the port before declaring readiness": an
// alive-only check (the Envoy-side fix) is not enough for rut, because
// nothing forces a foreign listener that races rut for a port to ever exit
// on its own. Both cases here keep the tracked "rut" child alive for the
// WHOLE confirmation window -- an alive-only check would wrongly confirm
// ownership in the negative case below -- so only the protocol probe itself
// (rut_probe_confirms_ownership()) can tell the two apart.
bool self_test_rut_wait_ready_ownership() {
    bool ok = true;

    // Negative case: a foreign listener answers every request with a
    // well-formed but non-rut response (200, `Server: not-envoy`) while the
    // dummy child stays alive throughout. Ownership must NOT be confirmed:
    // an alive-only check would be fooled by exactly this shape.
    {
        BoundPort foreign;
        if (!allocate_bound_loopback_port(&foreign)) {
            std::cerr << "FAIL [self-test rut wait_ready ownership]: could not allocate a "
                         "loopback port\n";
            return false;
        }
        RecordingUpstream fake;
        fake.set_default_reply("HTTP/1.1 200 OK\r\nServer: not-envoy\r\nContent-Length: 0\r\n\r\n");
        if (!fake.adopt(foreign.fd)) {
            std::cerr << "FAIL [self-test rut wait_ready ownership]: could not start the fake "
                         "foreign listener\n";
            close(foreign.fd);
            return false;
        }
        const pid_t child = fork();
        if (child < 0) {
            std::cerr << "FAIL [self-test rut wait_ready ownership]: fork failed\n";
            ok = false;
        } else if (child == 0) {
            struct timespec ts{5, 0};
            nanosleep(&ts, nullptr);
            _exit(0);
        } else {
            RutInstance rut;
            rut.pid = child;
            std::string error;
            const bool confirmed =
                wait_ready_and_confirm_ownership(foreign.port, rut, 2000, 800, &error);
            if (confirmed) {
                std::cerr << "FAIL [self-test rut wait_ready ownership]: confirmed ownership of "
                             "a foreign listener answering a non-rut response while the tracked "
                             "child stayed alive\n";
                ok = false;
            }
            if (error.empty()) {
                std::cerr << "FAIL [self-test rut wait_ready ownership]: expected a non-empty "
                             "error on the negative case\n";
                ok = false;
            }
            kill(child, SIGKILL);
            int status = 0;
            while (waitpid(child, &status, 0) < 0 && errno == EINTR) {
            }
        }
        fake.stop();
    }

    // Round-9 review, "Do not accept a RUT-like response as proof of
    // ownership": a foreign listener that answers EXACTLY like a generated
    // rut config would (404, `server: envoy`) -- e.g. another generated rut
    // process that won the same probe-allocated port and is still between
    // its own failed bind() and exit -- must NOT confirm ownership on the
    // probe reply alone when the tracked child's own log never shows it
    // completed startup on this port. Distinguishes this case from the
    // positive case below purely by the log's contents, proving the
    // rejection comes from rut_log_confirms_listener(), not the probe.
    {
        BoundPort foreign;
        if (!allocate_bound_loopback_port(&foreign)) {
            std::cerr << "FAIL [self-test rut wait_ready ownership]: could not allocate a "
                         "loopback port\n";
            return false;
        }
        RecordingUpstream fake;
        fake.set_default_reply(
            "HTTP/1.1 404 Not Found\r\ndate: Thu, 24 Sep 2026 18:18:42 GMT\r\nserver: "
            "envoy\r\ncontent-length: 0\r\n\r\n");
        if (!fake.adopt(foreign.fd)) {
            std::cerr << "FAIL [self-test rut wait_ready ownership]: could not start the fake "
                         "RUT-like listener\n";
            close(foreign.fd);
            return false;
        }
        TempDir dir("rut-selftest-ownership-nolog");
        if (dir.empty()) {
            std::cerr << "FAIL [self-test rut wait_ready ownership]: could not create temp "
                         "directory\n";
            fake.stop();
            return false;
        }
        const std::string log_path = dir.path() + "/rut.log";
        // Deliberately never mentions "Listening on port" for this port: the
        // tracked "rut" child (the dummy fork below) never actually wrote
        // this log, standing in for a still-starting or foreign process
        // whose log gives no evidence of owning `foreign.port`.
        if (!write_file_mode(log_path, "rut: starting up\n", 0644)) {
            std::cerr << "FAIL [self-test rut wait_ready ownership]: could not write the fake log "
                         "file\n";
            fake.stop();
            return false;
        }
        const pid_t child = fork();
        if (child < 0) {
            std::cerr << "FAIL [self-test rut wait_ready ownership]: fork failed\n";
            ok = false;
        } else if (child == 0) {
            struct timespec ts{5, 0};
            nanosleep(&ts, nullptr);
            _exit(0);
        } else {
            RutInstance rut;
            rut.pid = child;
            rut.log_path = log_path;
            std::string error;
            const bool confirmed =
                wait_ready_and_confirm_ownership(foreign.port, rut, 2000, 800, &error);
            if (confirmed) {
                std::cerr << "FAIL [self-test rut wait_ready ownership]: confirmed ownership of a "
                             "RUT-like reply with no confirming startup log\n";
                ok = false;
            }
            if (error.empty()) {
                std::cerr << "FAIL [self-test rut wait_ready ownership]: expected a non-empty "
                             "error on the no-confirming-log case\n";
                ok = false;
            }
            kill(child, SIGKILL);
            int status = 0;
            while (waitpid(child, &status, 0) < 0 && errno == EINTR) {
            }
        }
        fake.stop();
    }

    // Positive case: the foreign listener answers exactly like a generated
    // rut config would (404, `server: envoy`) AND the tracked "rut" child's
    // log shows it completed startup on this exact port, so ownership must
    // be confirmed even though nothing here is a real `rut` process --
    // proving the probe checks the RESPONSE plus the log, not the process
    // identity.
    {
        BoundPort foreign;
        if (!allocate_bound_loopback_port(&foreign)) {
            std::cerr << "FAIL [self-test rut wait_ready ownership]: could not allocate a "
                         "loopback port\n";
            return false;
        }
        RecordingUpstream fake;
        fake.set_default_reply(
            "HTTP/1.1 404 Not Found\r\ndate: Thu, 24 Sep 2026 18:18:42 GMT\r\nserver: "
            "envoy\r\ncontent-length: 0\r\n\r\n");
        if (!fake.adopt(foreign.fd)) {
            std::cerr << "FAIL [self-test rut wait_ready ownership]: could not start the fake "
                         "positive listener\n";
            close(foreign.fd);
            return false;
        }
        TempDir dir("rut-selftest-ownership-log");
        if (dir.empty()) {
            std::cerr << "FAIL [self-test rut wait_ready ownership]: could not create temp "
                         "directory\n";
            fake.stop();
            return false;
        }
        const std::string log_path = dir.path() + "/rut.log";
        // The exact post-bind startup text src/main.cc writes
        // (write_str("Listening on port "); write_u32(port); write_str("
        // with "); write_u32(shard_count); write_str(" shard(s)\n");), for
        // this test's `foreign.port`.
        if (!write_file_mode(
                log_path,
                "Listening on port " + std::to_string(foreign.port) + " with 1 shard(s)\n",
                0644)) {
            std::cerr << "FAIL [self-test rut wait_ready ownership]: could not write the fake log "
                         "file\n";
            fake.stop();
            return false;
        }
        const pid_t child = fork();
        if (child < 0) {
            std::cerr << "FAIL [self-test rut wait_ready ownership]: fork failed\n";
            ok = false;
        } else if (child == 0) {
            struct timespec ts{5, 0};
            nanosleep(&ts, nullptr);
            _exit(0);
        } else {
            RutInstance rut;
            rut.pid = child;
            rut.log_path = log_path;
            std::string error;
            const bool confirmed =
                wait_ready_and_confirm_ownership(foreign.port, rut, 2000, 800, &error);
            if (!confirmed) {
                std::cerr << "FAIL [self-test rut wait_ready ownership]: did not confirm "
                             "ownership for a foreign listener answering exactly like rut would "
                             "with a confirming log: "
                          << error << "\n";
                ok = false;
            }
            if (fake.all_requests().count("*") == 0) {
                std::cerr << "FAIL [self-test rut wait_ready ownership]: the probe never reached "
                             "the fake listener at all\n";
                ok = false;
            }
            kill(child, SIGKILL);
            int status = 0;
            while (waitpid(child, &status, 0) < 0 && errno == EINTR) {
            }
        }
        fake.stop();
    }

    if (ok) std::cerr << "PASS [self-test rut wait_ready ownership]\n";
    return ok;
}

// Round-9 review, "Do not accept a RUT-like response as proof of
// ownership": exercises rut_log_confirms_listener() directly against three
// literal log shapes, independent of any real process, socket or file.
bool self_test_rut_log_confirms_listener() {
    bool ok = true;
    const uint16_t port = 54321;
    if (!rut_log_confirms_listener("Listening on port 54321 with 1 shard(s)\n", port)) {
        std::cerr << "FAIL [self-test rut log confirms listener]: rejected a log with the exact "
                     "startup line for this port\n";
        ok = false;
    }
    if (rut_log_confirms_listener("rut: starting up\n", port)) {
        std::cerr << "FAIL [self-test rut log confirms listener]: accepted a log missing the "
                     "startup line entirely\n";
        ok = false;
    }
    if (rut_log_confirms_listener(
            "Failed to create listen socket (errno=" + std::to_string(EADDRINUSE) +
                ", source=0)\nListening on port 54321 with 1 shard(s)\n",
            port)) {
        std::cerr << "FAIL [self-test rut log confirms listener]: accepted a log naming "
                     "EADDRINUSE even though the startup line was also present\n";
        ok = false;
    }
    if (ok) std::cerr << "PASS [self-test rut log confirms listener]\n";
    return ok;
}

// Round-12 review, "Detect concurrent SO_REUSEPORT owners before accepting
// readiness": exercises count_listeners_on_port(const std::string&,
// uint16_t) directly against synthetic /proc/net/tcp[6]-shaped tables,
// independent of the real /proc filesystem -- an empty table, a single
// LISTEN row, two LISTEN rows on the same port (the reuseport-group shape,
// alongside a non-LISTEN row and a different-port row that must not be
// counted), and a tcp6-shaped v4-mapped row.
bool self_test_count_listeners_on_port() {
    bool ok = true;
    constexpr uid_t kOurUid = 1000;
    constexpr uid_t kForeignUid = 0;
    const char* kHeader =
        "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  "
        "timeout inode\n";
    {
        const int count = count_listeners_on_port(std::string(kHeader), 0x1F90, kOurUid);
        if (count != 0) {
            std::cerr << "FAIL [self-test count listeners]: header-only table reported " << count
                      << ", expected 0\n";
            ok = false;
        }
    }
    {
        const std::string table =
            std::string(kHeader) +
            "   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000  "
            "      0 12345 1 0000000000000000 100 0 0 10 0\n";
        const int count = count_listeners_on_port(table, 0x1F90, kOurUid);
        if (count != 1) {
            std::cerr << "FAIL [self-test count listeners]: single-listener table reported "
                      << count << ", expected 1\n";
            ok = false;
        }
    }
    {
        // Row 0 and row 1: two LISTEN sockets sharing port 0x1F90 (the
        // reuseport-group shape). Row 2: an ESTABLISHED (st 01) row on the
        // same port, which must not count. Row 3: a LISTEN row on a
        // different port (0x2710), which must not count either.
        const std::string table =
            std::string(kHeader) +
            "   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000  "
            "      0 12345 1 0000000000000000 100 0 0 10 0\n"
            "   1: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000  "
            "      0 12346 1 0000000000000000 100 0 0 10 0\n"
            "   2: 0100007F:1F90 0200007F:1234 01 00000000:00000000 00:00000000 00000000  1000  "
            "      0 12347 1 0000000000000000 100 0 0 10 0\n"
            "   3: 0100007F:2710 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000  "
            "      0 12348 1 0000000000000000 100 0 0 10 0\n";
        const int count = count_listeners_on_port(table, 0x1F90, kOurUid);
        if (count != 2) {
            std::cerr << "FAIL [self-test count listeners]: two-owner table reported " << count
                      << ", expected 2\n";
            ok = false;
        }
    }
    const char* kHeader6 =
        "  sl  local_address                         remote_address                        st "
        "tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n";
    {
        // tcp6-shaped table with the IPv6 wildcard `::` -- a dual-stack bind
        // that CAN receive this harness's IPv4 loopback traffic, so it must
        // count.
        const std::string table6 =
            std::string(kHeader6) +
            "   0: 00000000000000000000000000000000:1F90 "
            "00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000  "
            "1000        0 12349 1 0000000000000000 100 0 0 10 0\n";
        const int count = count_listeners_on_port(table6, 0x1F90, kOurUid);
        if (count != 1) {
            std::cerr << "FAIL [self-test count listeners]: tcp6 wildcard (::) table reported "
                      << count << ", expected 1\n";
            ok = false;
        }
    }
    {
        // Round-16 review, "Count only listeners that can receive the IPv4
        // traffic": an IPv6-ONLY address like `::1` can never receive this
        // harness's IPv4 loopback client traffic, so an unrelated listener
        // bound there on the same numeric port must NOT count -- verified
        // against a live /proc/net/tcp6 loopback listener's actual encoding.
        const std::string table6 =
            std::string(kHeader6) +
            "   0: 00000000000000000000000001000000:1F90 "
            "00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000  "
            "1000        0 12350 1 0000000000000000 100 0 0 10 0\n";
        const int count = count_listeners_on_port(table6, 0x1F90, kOurUid);
        if (count != 0) {
            std::cerr << "FAIL [self-test count listeners]: tcp6 IPv6-only (::1) table reported "
                      << count << ", expected 0\n";
            ok = false;
        }
    }
    {
        // tcp6-shaped table with a genuine IPv4-mapped address
        // (::ffff:127.0.0.1) -- a dual-stack socket bound this way also
        // receives IPv4 loopback traffic, so it must count.
        const std::string table6 =
            std::string(kHeader6) +
            "   0: 0000000000000000FFFF00000100007F:1F90 "
            "00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000  "
            "1000        0 12351 1 0000000000000000 100 0 0 10 0\n";
        const int count = count_listeners_on_port(table6, 0x1F90, kOurUid);
        if (count != 1) {
            std::cerr << "FAIL [self-test count listeners]: tcp6 v4-mapped table reported " << count
                      << ", expected 1\n";
            ok = false;
        }
    }
    {
        // Round-18 review, "Exclude IPv6-only wildcard sockets from the
        // ownership count": a `::` row is address-ambiguous (could be a
        // real dual-stack bind, or an IPv6-only one with IPV6_V6ONLY set --
        // /proc/net/tcp6 cannot tell them apart), but a row owned by a
        // DIFFERENT uid can never be a same-UID SO_REUSEPORT co-owner of
        // our own launched process regardless of its address, so it must
        // not count.
        const std::string table6 =
            std::string(kHeader6) +
            "   0: 00000000000000000000000000000000:1F90 "
            "00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     "
            "0        0 12352 1 0000000000000000 100 0 0 10 0\n";
        const int count = count_listeners_on_port(table6, 0x1F90, kOurUid);
        if (count != 0) {
            std::cerr << "FAIL [self-test count listeners]: foreign-uid tcp6 wildcard (::) table "
                         "reported "
                      << count << ", expected 0\n";
            ok = false;
        }
        // Sanity check on the same row: counted when queried AS that
        // foreign uid, confirming the exclusion above is really about uid
        // and not some other accidental mismatch.
        const int count_as_foreign = count_listeners_on_port(table6, 0x1F90, kForeignUid);
        if (count_as_foreign != 1) {
            std::cerr << "FAIL [self-test count listeners]: the same row queried as its own uid "
                         "reported "
                      << count_as_foreign << ", expected 1\n";
            ok = false;
        }
    }
    if (ok) std::cerr << "PASS [self-test count listeners]\n";
    return ok;
}

// Live counterpart: opens two real SO_REUSEPORT listeners on the exact same
// loopback port -- precisely the shape a concurrent same-UID `rut` produces
// against a probe-allocated port (src/runtime/socket.cc:33-36) -- and
// confirms count_listeners_on_port(uint16_t) (the /proc/net/tcp[6] live
// reader) reports 2, not 1, for it.
bool self_test_count_listeners_on_port_live_reuseport() {
    const int fd1 = socket(AF_INET, SOCK_STREAM, 0);
    if (fd1 < 0) {
        std::cerr << "FAIL [self-test count listeners live]: could not create the first socket\n";
        return false;
    }
    const int one = 1;
    setsockopt(fd1, SOL_SOCKET, SO_REUSEPORT, &one, sizeof(one));
    setsockopt(fd1, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    sockaddr_in addr1{};
    addr1.sin_family = AF_INET;
    addr1.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr1.sin_port = 0;
    if (bind(fd1, reinterpret_cast<sockaddr*>(&addr1), sizeof(addr1)) != 0 ||
        listen(fd1, 16) != 0) {
        std::cerr << "FAIL [self-test count listeners live]: could not bind/listen the first "
                     "SO_REUSEPORT socket\n";
        close(fd1);
        return false;
    }
    socklen_t len1 = sizeof(addr1);
    if (getsockname(fd1, reinterpret_cast<sockaddr*>(&addr1), &len1) != 0) {
        std::cerr << "FAIL [self-test count listeners live]: getsockname failed\n";
        close(fd1);
        return false;
    }
    const uint16_t port = ntohs(addr1.sin_port);

    const int fd2 = socket(AF_INET, SOCK_STREAM, 0);
    if (fd2 < 0) {
        std::cerr << "FAIL [self-test count listeners live]: could not create the second socket\n";
        close(fd1);
        return false;
    }
    setsockopt(fd2, SOL_SOCKET, SO_REUSEPORT, &one, sizeof(one));
    setsockopt(fd2, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    sockaddr_in addr2{};
    addr2.sin_family = AF_INET;
    addr2.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr2.sin_port = htons(port);
    bool ok = true;
    if (bind(fd2, reinterpret_cast<sockaddr*>(&addr2), sizeof(addr2)) != 0 ||
        listen(fd2, 16) != 0) {
        std::cerr << "FAIL [self-test count listeners live]: could not bind/listen a second "
                     "SO_REUSEPORT socket on the same port -- SO_REUSEPORT may be unsupported "
                     "here\n";
        ok = false;
    } else {
        const int count = count_listeners_on_port(port, getuid());
        if (count != 2) {
            std::cerr << "FAIL [self-test count listeners live]: expected 2 live listeners on "
                         "port "
                      << port << ", got " << count << "\n";
            ok = false;
        }
    }
    close(fd1);
    close(fd2);
    if (ok) std::cerr << "PASS [self-test count listeners live]\n";
    return ok;
}

// Covers round-7 review thread P2 ("Keep the connect-failure port
// reserved"): allocate_reserved_closed_port() must hold the port so no other
// bind can claim it, while still producing "connection refused" semantics
// (RST/ECONNREFUSED) for a connect() attempt, matching the oracle's recorded
// connect_failure body.
bool self_test_reserved_closed_port() {
    bool ok = true;
    BoundPort closed;
    if (!allocate_reserved_closed_port(&closed)) {
        std::cerr << "FAIL [self-test reserved closed port]: allocation failed\n";
        return false;
    }

    // The port must stay held: a second socket cannot bind to it while the
    // reservation is live.
    {
        const int probe = socket(AF_INET, SOCK_STREAM, 0);
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = htons(closed.port);
        if (probe >= 0) {
            const int one = 1;
            setsockopt(probe, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
            if (bind(probe, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0) {
                std::cerr << "FAIL [self-test reserved closed port]: a second socket was able to "
                             "bind the reserved port\n";
                ok = false;
            }
            close(probe);
        }
    }

    // A connect() attempt must be refused immediately (RST/ECONNREFUSED),
    // never accepted, since nothing ever calls listen() on this socket.
    {
        const int fd = connect_with_timeout(closed.port, 1000);
        if (fd >= 0) {
            std::cerr << "FAIL [self-test reserved closed port]: connect() unexpectedly "
                         "succeeded against a bound-but-not-listening port\n";
            close(fd);
            ok = false;
        }
    }

    close(closed.fd);
    if (ok) std::cerr << "PASS [self-test reserved closed port]\n";
    return ok;
}

// ── Codex-review regression self-tests (no docker, no `rut` binary) ─────

// Exercises the exact `fill_upstream_bytes` path a retried/replayed
// upstream request would hit for an ASSERTED case: two requests recorded
// for one case's path must fail the harness, not silently compare only the
// first one. Uses "get_smoke" (a real entry in kAssertedCaseNames) so this
// exercises the asserted-is-fatal branch (round-9 review, "Keep record-only
// upstream duplicates out of acceptance" -- the record-only counterpart is
// self_test_duplicate_upstream_record_only_not_fatal() below).
bool self_test_duplicate_upstream_rejected() {
    BoundPort bound;
    if (!allocate_bound_loopback_port(&bound)) {
        std::cerr << "FAIL [self-test duplicate-upstream]: could not allocate a loopback port\n";
        return false;
    }
    const uint16_t port = bound.port;
    RecordingUpstream upstream;
    const std::string reply = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi";
    upstream.set_reply("/dup", reply);
    if (!upstream.adopt(bound.fd)) {
        std::cerr << "FAIL [self-test duplicate-upstream]: could not start upstream\n";
        return false;
    }
    bool ok = true;
    {
        // Two requests to the same path on one keep-alive connection stand
        // in for a retried or replayed upstream request.
        const int fd = connect_with_timeout(port, kClientTimeoutMs);
        if (fd < 0) {
            std::cerr << "FAIL [self-test duplicate-upstream]: could not connect\n";
            upstream.stop();
            return false;
        }
        const std::string req = "GET /dup HTTP/1.1\r\nHost: t.example\r\n\r\n";
        for ([[maybe_unused]] const auto i : ::safecpp::checked_index_range<2>::constant<2>()) {
            if (!send_all(fd, req) || read_http_message(fd, false, kClientTimeoutMs).bytes != reply)
                ok = false;
        }
        close(fd);
    }
    const std::vector<CaseSpec> cases = {{"get_smoke", "", false, "/dup", reply}};
    std::vector<CaseResult> results(1);
    results[0].name = "get_smoke";
    const bool fill_ok = fill_upstream_bytes(&results, cases, upstream);
    upstream.stop();
    if (fill_ok) {
        std::cerr << "FAIL [self-test duplicate-upstream]: fill_upstream_bytes accepted two "
                     "recorded requests for an asserted case\n";
        ok = false;
    }
    if (results[0].upstream_contacted) {
        std::cerr << "FAIL [self-test duplicate-upstream]: upstream_contacted was set true "
                     "despite the duplicate\n";
        ok = false;
    }
    if (ok) std::cerr << "PASS [self-test duplicate-upstream]\n";
    return ok;
}

// Round-9 review, "Keep record-only upstream duplicates out of acceptance":
// the exact same duplicate-contact shape as self_test_duplicate_upstream_
// rejected() above, but for a record-only case ("get_forged_xfcc", not in
// kAssertedCaseNames) -- fill_upstream_bytes() must NOT fail the batch for
// it (the CLI contract promises record-only cases never affect the exit
// code), but must still flag the case's own evidence as ambiguous rather
// than silently trusting the first observation.
//
// Sweep-12 review, "Do not label duplicate upstream contacts as
// uncontacted": contact plainly occurred here (`upstream_contact_count`
// records both requests), so `upstream_contacted` must now be true and
// `upstream_bytes` must hold the first observed request -- previously both
// stayed at their zero-value defaults, so both transcript writers printed
// "upstream not contacted" right alongside this duplicate-contact NOTE, a
// self-contradictory pair of claims, and discarded the very bytes the
// differential exists to preserve. The `upstream_ambiguous` flag (asserted
// below) is what tells a reader not to trust this evidence as uniquely
// authoritative -- it is not communicated by pretending no contact occurred.
bool self_test_duplicate_upstream_record_only_not_fatal() {
    BoundPort bound;
    if (!allocate_bound_loopback_port(&bound)) {
        std::cerr << "FAIL [self-test duplicate-upstream record-only]: could not allocate a "
                     "loopback port\n";
        return false;
    }
    const uint16_t port = bound.port;
    RecordingUpstream upstream;
    const std::string reply = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi";
    upstream.set_reply("/dup", reply);
    if (!upstream.adopt(bound.fd)) {
        std::cerr << "FAIL [self-test duplicate-upstream record-only]: could not start upstream\n";
        return false;
    }
    bool ok = true;
    {
        const int fd = connect_with_timeout(port, kClientTimeoutMs);
        if (fd < 0) {
            std::cerr << "FAIL [self-test duplicate-upstream record-only]: could not connect\n";
            upstream.stop();
            return false;
        }
        const std::string req = "GET /dup HTTP/1.1\r\nHost: t.example\r\n\r\n";
        for ([[maybe_unused]] const auto i : ::safecpp::checked_index_range<2>::constant<2>()) {
            if (!send_all(fd, req) || read_http_message(fd, false, kClientTimeoutMs).bytes != reply)
                ok = false;
        }
        close(fd);
    }
    const std::vector<CaseSpec> cases = {{"get_forged_xfcc", "", false, "/dup", reply}};
    std::vector<CaseResult> results(1);
    results[0].name = "get_forged_xfcc";
    const bool fill_ok = fill_upstream_bytes(&results, cases, upstream);
    upstream.stop();
    if (!fill_ok) {
        std::cerr << "FAIL [self-test duplicate-upstream record-only]: fill_upstream_bytes failed "
                     "the batch for a record-only case's duplicate\n";
        ok = false;
    }
    if (!results[0].upstream_contacted || results[0].upstream_bytes.empty()) {
        std::cerr << "FAIL [self-test duplicate-upstream record-only]: upstream_contacted/"
                     "upstream_bytes were not set even though contact plainly occurred (twice)\n";
        ok = false;
    }
    if (!results[0].upstream_ambiguous) {
        std::cerr << "FAIL [self-test duplicate-upstream record-only]: upstream_ambiguous was not "
                     "set for the record-only case's duplicate\n";
        ok = false;
    } else if (results[0].upstream_ambiguous_reason != AmbiguityReason::kDuplicateUpstreamContact) {
        std::cerr << "FAIL [self-test duplicate-upstream record-only]: upstream_ambiguous_reason "
                     "was not kDuplicateUpstreamContact\n";
        ok = false;
    }
    if (ok) std::cerr << "PASS [self-test duplicate-upstream record-only]\n";
    return ok;
}

// Round-4 review: a request landing on a path no case expects (a spurious
// or misrouted side-effecting request) must fail fill_upstream_bytes when it
// leaves an ASSERTED case's own expected path uncontacted, even though every
// per-case lookup it performs would still pass, because none of them ever
// query a path outside the case table. Uses "get_smoke" so this exercises
// the asserted-is-fatal branch (round-9 review, "Exempt record-only
// misroutes from pair acceptance" -- the record-only counterpart is
// self_test_unexpected_upstream_path_record_only_not_fatal() below).
bool self_test_unexpected_upstream_path_rejected() {
    BoundPort bound;
    if (!allocate_bound_loopback_port(&bound)) {
        std::cerr
            << "FAIL [self-test unexpected-upstream-path]: could not allocate a loopback port\n";
        return false;
    }
    const uint16_t port = bound.port;
    RecordingUpstream upstream;
    const std::string reply = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi";
    upstream.set_reply("/expected", reply);
    upstream.set_default_reply(reply);
    if (!upstream.adopt(bound.fd)) {
        std::cerr << "FAIL [self-test unexpected-upstream-path]: could not start upstream\n";
        return false;
    }
    bool ok = true;
    {
        const int fd = connect_with_timeout(port, kClientTimeoutMs);
        if (fd < 0) {
            std::cerr << "FAIL [self-test unexpected-upstream-path]: could not connect\n";
            upstream.stop();
            return false;
        }
        // The case table below only ever names "/expected". This request to
        // an unlisted path stands in for a spurious or misrouted request a
        // buggy proxy sent in addition to the expected one.
        const std::string req = "GET /unlisted HTTP/1.1\r\nHost: t.example\r\n\r\n";
        if (!send_all(fd, req) || read_http_message(fd, false, kClientTimeoutMs).bytes != reply)
            ok = false;
        close(fd);
    }
    const std::vector<CaseSpec> cases = {{"get_smoke", "", false, "/expected", reply}};
    std::vector<CaseResult> results(1);
    results[0].name = "get_smoke";
    const bool fill_ok = fill_upstream_bytes(&results, cases, upstream);
    upstream.stop();
    if (fill_ok) {
        std::cerr << "FAIL [self-test unexpected-upstream-path]: fill_upstream_bytes accepted a "
                     "request to a path no case expected, leaving an asserted case uncontacted\n";
        ok = false;
    }
    // The one case that was actually expected must still be reported
    // correctly: it saw zero requests, not the unlisted one.
    if (results[0].upstream_contacted || results[0].upstream_contact_count != 0) {
        std::cerr << "FAIL [self-test unexpected-upstream-path]: the expected case's own "
                     "accounting was disturbed by the unlisted request\n";
        ok = false;
    }
    if (ok) std::cerr << "PASS [self-test unexpected-upstream-path]\n";
    return ok;
}

// Round-9 review, "Exempt record-only misroutes from pair acceptance": the
// exact same unlisted-path shape as self_test_unexpected_upstream_path_
// rejected() above, but the one case in the table is record-only
// ("get_forged_xfcc") -- fill_upstream_bytes() must NOT fail the batch (the
// CLI contract promises record-only cases never affect the exit code), but
// must flag that case as ambiguous, since it is the only plausible source of
// the stray request.
bool self_test_unexpected_upstream_path_record_only_not_fatal() {
    BoundPort bound;
    if (!allocate_bound_loopback_port(&bound)) {
        std::cerr << "FAIL [self-test unexpected-upstream-path record-only]: could not allocate a "
                     "loopback port\n";
        return false;
    }
    const uint16_t port = bound.port;
    RecordingUpstream upstream;
    const std::string reply = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi";
    upstream.set_reply("/expected", reply);
    upstream.set_default_reply(reply);
    if (!upstream.adopt(bound.fd)) {
        std::cerr
            << "FAIL [self-test unexpected-upstream-path record-only]: could not start upstream\n";
        return false;
    }
    bool ok = true;
    {
        const int fd = connect_with_timeout(port, kClientTimeoutMs);
        if (fd < 0) {
            std::cerr << "FAIL [self-test unexpected-upstream-path record-only]: could not "
                         "connect\n";
            upstream.stop();
            return false;
        }
        const std::string req = "GET /unlisted HTTP/1.1\r\nHost: t.example\r\n\r\n";
        if (!send_all(fd, req) || read_http_message(fd, false, kClientTimeoutMs).bytes != reply)
            ok = false;
        close(fd);
    }
    const std::vector<CaseSpec> cases = {{"get_forged_xfcc", "", false, "/expected", reply}};
    std::vector<CaseResult> results(1);
    results[0].name = "get_forged_xfcc";
    const bool fill_ok = fill_upstream_bytes(&results, cases, upstream);
    upstream.stop();
    if (!fill_ok) {
        std::cerr << "FAIL [self-test unexpected-upstream-path record-only]: fill_upstream_bytes "
                     "failed the batch for a record-only case's misroute\n";
        ok = false;
    }
    if (results[0].upstream_contacted || results[0].upstream_contact_count != 0) {
        std::cerr << "FAIL [self-test unexpected-upstream-path record-only]: the record-only "
                     "case's own accounting was disturbed by the unlisted request\n";
        ok = false;
    }
    if (!results[0].upstream_ambiguous) {
        std::cerr << "FAIL [self-test unexpected-upstream-path record-only]: upstream_ambiguous "
                     "was not set for the record-only case\n";
        ok = false;
    }
    if (ok) std::cerr << "PASS [self-test unexpected-upstream-path record-only]\n";
    return ok;
}

// Round-10 review, "Attribute stray traffic without blaming local asserted
// cases": a real `run1_cases()` batch always contains asserted, locally-
// handled cases (`options_star`, `connect_failure`, `connect_authority`)
// whose `upstream_contact_count` is 0 BY DESIGN -- they never forward at
// all -- alongside record-only forwarding cases. Before the fix, the mere
// presence of such an asserted zero-contact case made ANY stray path in the
// same batch "attributable to an asserted case" (since the old check only
// asked "is this case asserted and at zero contact", never "does this case
// even expect to forward"), so a record-only case's own misroute could
// still fail the whole batch. This exercises exactly that combination:
// "options_star" (asserted, locally-handled, never contacted) sits in the
// same `cases` table as "get_forged_xfcc" (record-only, its own expected
// path also never contacted) while the actual stray request lands on an
// unlisted path -- fill_upstream_bytes() must not fail the batch, must
// leave "options_star" unmarked (it was never a plausible source), and must
// flag "get_forged_xfcc" as ambiguous (the only plausible source left).
bool self_test_unexpected_upstream_path_ignores_asserted_local_case() {
    BoundPort bound;
    if (!allocate_bound_loopback_port(&bound)) {
        std::cerr << "FAIL [self-test unexpected-upstream-path ignores local]: could not allocate "
                     "a loopback port\n";
        return false;
    }
    const uint16_t port = bound.port;
    RecordingUpstream upstream;
    const std::string reply = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi";
    upstream.set_default_reply(reply);
    if (!upstream.adopt(bound.fd)) {
        std::cerr << "FAIL [self-test unexpected-upstream-path ignores local]: could not start "
                     "upstream\n";
        return false;
    }
    bool ok = true;
    {
        const int fd = connect_with_timeout(port, kClientTimeoutMs);
        if (fd < 0) {
            std::cerr << "FAIL [self-test unexpected-upstream-path ignores local]: could not "
                         "connect\n";
            upstream.stop();
            return false;
        }
        // Neither "options_star"'s nor "get_forged_xfcc"'s expected path
        // below is ever hit; only this unlisted one is.
        const std::string req = "GET /unlisted HTTP/1.1\r\nHost: t.example\r\n\r\n";
        if (!send_all(fd, req) || read_http_message(fd, false, kClientTimeoutMs).bytes != reply)
            ok = false;
        close(fd);
    }
    const std::vector<CaseSpec> cases = {{"options_star", "", false, "*", reply},
                                         {"get_forged_xfcc", "", false, "/expected", reply}};
    std::vector<CaseResult> results(2);
    results[0].name = "options_star";
    results[1].name = "get_forged_xfcc";
    const bool fill_ok = fill_upstream_bytes(&results, cases, upstream);
    upstream.stop();
    if (!fill_ok) {
        std::cerr << "FAIL [self-test unexpected-upstream-path ignores local]: fill_upstream_bytes "
                     "failed the batch because an asserted, locally-handled zero-contact case sat "
                     "alongside the real (record-only) misroute\n";
        ok = false;
    }
    if (results[0].upstream_ambiguous) {
        std::cerr << "FAIL [self-test unexpected-upstream-path ignores local]: the asserted "
                     "locally-handled case (\"options_star\") was marked ambiguous even though it "
                     "never expects to forward and cannot be the source\n";
        ok = false;
    }
    if (!results[1].upstream_ambiguous) {
        std::cerr << "FAIL [self-test unexpected-upstream-path ignores local]: the record-only "
                     "forwarding case (\"get_forged_xfcc\") was not marked ambiguous\n";
        ok = false;
    }
    if (ok) std::cerr << "PASS [self-test unexpected-upstream-path ignores local]\n";
    return ok;
}

// Round-15 review, "Reject unlisted traffic even after expected contacts
// succeed" (P1): the exact gap the review describes -- an asserted case
// gets its OWN expected contact (so no case has upstream_contact_count == 0
// for the old elimination logic to "attribute" the extra traffic to), but
// the upstream ALSO recorded a second, unlisted request. Since
// fill_upstream_bytes() is only ever called with a batch that is purely
// asserted or purely record-only (round-11 review), unlisted traffic during
// a pure-asserted batch must fail regardless of whether every case already
// got its own contact.
bool self_test_unexpected_upstream_path_rejected_even_with_all_contacts() {
    BoundPort bound;
    if (!allocate_bound_loopback_port(&bound)) {
        std::cerr << "FAIL [self-test unexpected-upstream-path all-contacts]: could not allocate "
                     "a loopback port\n";
        return false;
    }
    const uint16_t port = bound.port;
    RecordingUpstream upstream;
    const std::string reply = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi";
    upstream.set_reply("/expected", reply);
    upstream.set_default_reply(reply);
    if (!upstream.adopt(bound.fd)) {
        std::cerr
            << "FAIL [self-test unexpected-upstream-path all-contacts]: could not start upstream\n";
        return false;
    }
    bool ok = true;
    {
        const int fd1 = connect_with_timeout(port, kClientTimeoutMs);
        if (fd1 < 0) {
            std::cerr << "FAIL [self-test unexpected-upstream-path all-contacts]: could not "
                         "connect (expected)\n";
            upstream.stop();
            return false;
        }
        const std::string req1 = "GET /expected HTTP/1.1\r\nHost: t.example\r\n\r\n";
        if (!send_all(fd1, req1) || read_http_message(fd1, false, kClientTimeoutMs).bytes != reply)
            ok = false;
        close(fd1);

        // The extra, unlisted request: sent AFTER the expected one succeeds,
        // so every case in `cases` below already has a nonzero contact
        // count by the time fill_upstream_bytes() looks at it.
        const int fd2 = connect_with_timeout(port, kClientTimeoutMs);
        if (fd2 < 0) {
            std::cerr << "FAIL [self-test unexpected-upstream-path all-contacts]: could not "
                         "connect (unlisted)\n";
            upstream.stop();
            return false;
        }
        const std::string req2 = "GET /unlisted HTTP/1.1\r\nHost: t.example\r\n\r\n";
        if (!send_all(fd2, req2) || read_http_message(fd2, false, kClientTimeoutMs).bytes != reply)
            ok = false;
        close(fd2);
    }
    const std::vector<CaseSpec> cases = {{"get_smoke", "", false, "/expected", reply}};
    std::vector<CaseResult> results(1);
    results[0].name = "get_smoke";
    const bool fill_ok = fill_upstream_bytes(&results, cases, upstream);
    upstream.stop();
    if (fill_ok) {
        std::cerr << "FAIL [self-test unexpected-upstream-path all-contacts]: fill_upstream_bytes "
                     "accepted an asserted batch with an extra unlisted request even though its "
                     "own expected contact also succeeded\n";
        ok = false;
    }
    if (!results[0].upstream_contacted || results[0].upstream_contact_count != 1) {
        std::cerr << "FAIL [self-test unexpected-upstream-path all-contacts]: the case's own "
                     "accounting was disturbed by the stray request\n";
        ok = false;
    }
    if (ok) std::cerr << "PASS [self-test unexpected-upstream-path all-contacts]\n";
    return ok;
}

// Round-18 review, "Reject unlisted upstream traffic in oracle mode" (P1):
// run_oracle_milestone_s() used to attribute upstream evidence with its own
// narrow accounting loop that only ever queried each declared case's own
// path, so an extra request to a path nothing declared -- while every
// declared case still shows its own expected count of one -- was invisible
// to it, and write_transcript() would happily publish that as a "clean"
// oracle transcript. Fixed by having oracle mode call the SAME
// fill_upstream_bytes() pair mode uses, which reconciles
// upstream.all_requests() against the declared paths. This drives that
// shared function with exactly the shape oracle mode's asserted batch uses
// -- one declared, real kAssertedCaseNames entry ("get_smoke") whose own
// expected contact succeeds, plus an extra request to an undeclared path --
// proving the exact gap the review describes is now rejected. (The same
// scenario is also exercised directly against fill_upstream_bytes() by
// self_test_unexpected_upstream_path_rejected_even_with_all_contacts()
// above; this test exists to document and pin oracle mode's own dependency
// on that fix, since run_oracle_milestone_s() itself needs docker and has
// no self-test entry point of its own.)
bool self_test_oracle_rejects_unlisted_upstream_traffic() {
    BoundPort bound;
    if (!allocate_bound_loopback_port(&bound)) {
        std::cerr
            << "FAIL [self-test oracle unlisted traffic]: could not allocate a loopback port\n";
        return false;
    }
    const uint16_t port = bound.port;
    RecordingUpstream upstream;
    const std::string reply = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi";
    upstream.set_reply("/smoke", reply);
    upstream.set_default_reply(reply);
    if (!upstream.adopt(bound.fd)) {
        std::cerr << "FAIL [self-test oracle unlisted traffic]: could not start upstream\n";
        return false;
    }
    bool ok = true;
    {
        const int fd1 = connect_with_timeout(port, kClientTimeoutMs);
        if (fd1 < 0) {
            std::cerr << "FAIL [self-test oracle unlisted traffic]: could not connect "
                         "(expected)\n";
            upstream.stop();
            return false;
        }
        const std::string req1 = "GET /smoke HTTP/1.1\r\nHost: t.example\r\n\r\n";
        if (!send_all(fd1, req1) || read_http_message(fd1, false, kClientTimeoutMs).bytes != reply)
            ok = false;
        close(fd1);

        // The extra, unlisted request an oracle-mode asserted Envoy might
        // emit -- to a path this batch's own case table never declared.
        const int fd2 = connect_with_timeout(port, kClientTimeoutMs);
        if (fd2 < 0) {
            std::cerr << "FAIL [self-test oracle unlisted traffic]: could not connect "
                         "(unlisted)\n";
            upstream.stop();
            return false;
        }
        const std::string req2 = "GET /unlisted-by-oracle HTTP/1.1\r\nHost: t.example\r\n\r\n";
        if (!send_all(fd2, req2) || read_http_message(fd2, false, kClientTimeoutMs).bytes != reply)
            ok = false;
        close(fd2);
    }
    // Exactly the shape run_oracle_milestone_s()'s asserted batch builds:
    // one declared case, named after a real kAssertedCaseNames entry so
    // fill_upstream_bytes() classifies this as a pure-asserted batch.
    const std::vector<CaseSpec> asserted_cases = {{"get_smoke", "", false, "/smoke", reply}};
    std::vector<CaseResult> results(1);
    results[0].name = "get_smoke";
    const bool fill_ok = fill_upstream_bytes(&results, asserted_cases, upstream);
    upstream.stop();
    if (fill_ok) {
        std::cerr << "FAIL [self-test oracle unlisted traffic]: fill_upstream_bytes accepted an "
                     "oracle-shaped asserted batch despite an extra request to an undeclared "
                     "path\n";
        ok = false;
    }
    if (ok) std::cerr << "PASS [self-test oracle unlisted traffic]\n";
    return ok;
}

// Round-15 review companion to the above: the identical shape, but the one
// case in the table is record-only ("get_forged_xfcc") -- fill_upstream_
// bytes() must NOT fail the batch (the CLI contract promises record-only
// cases never affect the exit code), even though the case's own expected
// contact also succeeded and there is nothing to attribute the extra
// traffic to.
//
// Sweep-12 review, "Mark unattributed record-only traffic ambiguous": this
// is exactly the scenario that review describes -- every case in the batch
// already shows a nonzero contact count, so the elimination loop in
// fill_upstream_bytes() has no zero-contact case left to pin the extra,
// unlisted request on. Before the fix, that meant the whole condition was
// treated as if nothing were wrong: the function returned success without
// setting `upstream_ambiguous` on anything, even though stderr had just
// logged the stray traffic as a NOTE -- letting a MATCH print and both
// transcript writers emit clean-looking rows for evidence that was, in
// fact, contaminated. This test now also asserts that flag and its reason.
bool self_test_unexpected_upstream_path_record_only_not_fatal_even_with_all_contacts() {
    BoundPort bound;
    if (!allocate_bound_loopback_port(&bound)) {
        std::cerr << "FAIL [self-test unexpected-upstream-path record-only all-contacts]: could "
                     "not allocate a loopback port\n";
        return false;
    }
    const uint16_t port = bound.port;
    RecordingUpstream upstream;
    const std::string reply = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi";
    upstream.set_reply("/expected", reply);
    upstream.set_default_reply(reply);
    if (!upstream.adopt(bound.fd)) {
        std::cerr << "FAIL [self-test unexpected-upstream-path record-only all-contacts]: could "
                     "not start upstream\n";
        return false;
    }
    bool ok = true;
    {
        const int fd1 = connect_with_timeout(port, kClientTimeoutMs);
        if (fd1 < 0) {
            std::cerr << "FAIL [self-test unexpected-upstream-path record-only all-contacts]: "
                         "could not connect (expected)\n";
            upstream.stop();
            return false;
        }
        const std::string req1 = "GET /expected HTTP/1.1\r\nHost: t.example\r\n\r\n";
        if (!send_all(fd1, req1) || read_http_message(fd1, false, kClientTimeoutMs).bytes != reply)
            ok = false;
        close(fd1);

        const int fd2 = connect_with_timeout(port, kClientTimeoutMs);
        if (fd2 < 0) {
            std::cerr << "FAIL [self-test unexpected-upstream-path record-only all-contacts]: "
                         "could not connect (unlisted)\n";
            upstream.stop();
            return false;
        }
        const std::string req2 = "GET /unlisted HTTP/1.1\r\nHost: t.example\r\n\r\n";
        if (!send_all(fd2, req2) || read_http_message(fd2, false, kClientTimeoutMs).bytes != reply)
            ok = false;
        close(fd2);
    }
    const std::vector<CaseSpec> cases = {{"get_forged_xfcc", "", false, "/expected", reply}};
    std::vector<CaseResult> results(1);
    results[0].name = "get_forged_xfcc";
    const bool fill_ok = fill_upstream_bytes(&results, cases, upstream);
    upstream.stop();
    if (!fill_ok) {
        std::cerr << "FAIL [self-test unexpected-upstream-path record-only all-contacts]: "
                     "fill_upstream_bytes failed a record-only batch over an unlisted request, "
                     "despite the CLI's record-only contract\n";
        ok = false;
    }
    if (!results[0].upstream_contacted || results[0].upstream_contact_count != 1) {
        std::cerr << "FAIL [self-test unexpected-upstream-path record-only all-contacts]: the "
                     "case's own accounting was disturbed by the stray request\n";
        ok = false;
    }
    if (!results[0].upstream_ambiguous) {
        std::cerr << "FAIL [self-test unexpected-upstream-path record-only all-contacts]: "
                     "upstream_ambiguous was not set even though elimination could not attribute "
                     "the stray traffic to any case\n";
        ok = false;
    } else if (results[0].upstream_ambiguous_reason != AmbiguityReason::kUnattributedStrayTraffic) {
        std::cerr << "FAIL [self-test unexpected-upstream-path record-only all-contacts]: "
                     "upstream_ambiguous_reason was not kUnattributedStrayTraffic\n";
        ok = false;
    }
    if (ok) std::cerr << "PASS [self-test unexpected-upstream-path record-only all-contacts]\n";
    return ok;
}

// Round-11 review, "Attribute duplicate contacts to the originating case":
// reproduces the exact scenario the review describes -- a record-only
// case's request misrouted onto an ASSERTED case's own listed path (e.g.
// "get_forged_xfcc" landing on "/smoke" instead of its own "/xfcc") -- and
// proves the fix keeps that misroute from ever being seen as a duplicate on
// get_smoke's own path: run_oracle_milestone_s()/run_pair_milestone_s() now
// run the asserted and record-only cases as two isolated batches against a
// freshly-cleared upstream log (split_asserted_and_record_only()), so
// fill_upstream_bytes() is called once per batch, never with both cases'
// specs and a combined log at the same time. This test drives
// fill_upstream_bytes() the same way those callers now do: once for the
// asserted batch, `clear_requests()`, then once for the record-only batch.
bool self_test_record_only_misroute_isolated_by_batch() {
    BoundPort bound;
    if (!allocate_bound_loopback_port(&bound)) {
        std::cerr << "FAIL [self-test record-only misroute isolated]: could not allocate a "
                     "loopback port\n";
        return false;
    }
    const uint16_t port = bound.port;
    RecordingUpstream upstream;
    const std::string reply = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi";
    upstream.set_reply("/smoke", reply);
    upstream.set_default_reply(reply);
    if (!upstream.adopt(bound.fd)) {
        std::cerr << "FAIL [self-test record-only misroute isolated]: could not start upstream\n";
        return false;
    }
    const std::vector<CaseSpec> asserted_cases = {{"get_smoke", "", false, "/smoke", reply}};
    const std::vector<CaseSpec> record_only_cases = {
        {"get_forged_xfcc", "", false, "/xfcc", reply}};
    bool ok = true;

    // Asserted batch: exactly one real request to get_smoke's own path.
    {
        const int fd = connect_with_timeout(port, kClientTimeoutMs);
        if (fd < 0) {
            std::cerr << "FAIL [self-test record-only misroute isolated]: could not connect (1)\n";
            upstream.stop();
            return false;
        }
        const std::string req = "GET /smoke HTTP/1.1\r\nHost: t.example\r\n\r\n";
        if (!send_all(fd, req) || read_http_message(fd, false, kClientTimeoutMs).bytes != reply)
            ok = false;
        close(fd);
    }
    std::vector<CaseResult> asserted_results(1);
    asserted_results[0].name = "get_smoke";
    const bool asserted_fill_ok = fill_upstream_bytes(&asserted_results, asserted_cases, upstream);
    upstream.clear_requests();

    // Record-only batch, against the freshly-cleared log: the forged case's
    // request is misrouted onto "/smoke" -- get_smoke's own path -- instead
    // of its own "/xfcc", standing in for the exact collision the review
    // describes.
    {
        const int fd = connect_with_timeout(port, kClientTimeoutMs);
        if (fd < 0) {
            std::cerr << "FAIL [self-test record-only misroute isolated]: could not connect (2)\n";
            upstream.stop();
            return false;
        }
        const std::string req = "GET /smoke HTTP/1.1\r\nHost: t.example\r\n\r\n";
        if (!send_all(fd, req) || read_http_message(fd, false, kClientTimeoutMs).bytes != reply)
            ok = false;
        close(fd);
    }
    std::vector<CaseResult> record_only_results(1);
    record_only_results[0].name = "get_forged_xfcc";
    const bool record_only_fill_ok =
        fill_upstream_bytes(&record_only_results, record_only_cases, upstream);
    upstream.stop();

    if (!asserted_fill_ok) {
        std::cerr << "FAIL [self-test record-only misroute isolated]: the asserted batch was "
                     "rejected even though its own log never saw the later misroute\n";
        ok = false;
    }
    if (!asserted_results[0].upstream_contacted ||
        asserted_results[0].upstream_contact_count != 1) {
        std::cerr << "FAIL [self-test record-only misroute isolated]: get_smoke's own evidence "
                     "was not exactly one contact\n";
        ok = false;
    }
    if (!record_only_fill_ok) {
        std::cerr << "FAIL [self-test record-only misroute isolated]: the record-only batch made "
                     "the run fail despite the CLI's record-only contract\n";
        ok = false;
    }
    if (!record_only_results[0].upstream_ambiguous) {
        std::cerr << "FAIL [self-test record-only misroute isolated]: the misrouted record-only "
                     "case was not marked ambiguous\n";
        ok = false;
    }
    if (ok) std::cerr << "PASS [self-test record-only misroute isolated]\n";
    return ok;
}

// Exercises the exact `RutInstance::stop()` path a crash before intentional
// teardown would hit: `/bin/true` stands in for a `rut` binary that exits on
// its own (no docker or real `rut` binary needed), and stop() must report
// that as an unexpected exit rather than a clean teardown.
bool self_test_rut_early_exit_detected() {
    RutInstance rut;
    rut.log_path = "/dev/null";
    if (!rut.launch("/bin/true", "unused.rut")) {
        std::cerr << "FAIL [self-test rut early exit]: could not fork/exec /bin/true\n";
        return false;
    }
    // Give the child time to exit on its own before stop() is asked to tear
    // it down.
    struct timespec ts{0, 200'000'000};
    nanosleep(&ts, nullptr);
    const bool stopped_cleanly = rut.stop();
    bool ok = true;
    if (stopped_cleanly) {
        std::cerr << "FAIL [self-test rut early exit]: stop() reported a clean teardown for a "
                     "process that had already exited on its own\n";
        ok = false;
    }
    if (!rut.exited_unexpectedly) {
        std::cerr << "FAIL [self-test rut early exit]: exited_unexpectedly was not set\n";
        ok = false;
    }
    if (ok) std::cerr << "PASS [self-test rut early exit]\n";
    return ok;
}

// Round-9 review, "Require SIGTERM delivery before accepting a clean RUT
// exit": simulates a child that is entirely gone by the time stop() tries to
// signal it -- reaping it directly here, standing in for "the child exited
// on its own and was collected before stop() got a chance to act". Before
// the round-11 fix below, this fell through the precheck (`waitpid()`
// returns `ECHILD`, not `pid`) all the way to `kill(pid, SIGTERM)`, which
// was then guaranteed to fail with ESRCH -- exercising the round-9
// `term_sent` check instead of the (then nonexistent) precheck-level ECHILD
// handling. Round-11 review, "Handle ECHILD before signaling the stored
// PID": the precheck itself now catches this case and returns before ever
// reaching kill(), so this test now exercises that earlier return instead;
// the observable outcome (`stopped_cleanly == false`,
// `exited_unexpectedly == true`) is unchanged, but self_test_stop_echild_
// precheck_no_signal() below is the one that actually proves no signal is
// sent, using a target pid that is still alive.
bool self_test_rut_stop_requires_delivered_signal() {
    RutInstance rut;
    rut.log_path = "/dev/null";
    if (!rut.launch("/bin/true", "unused.rut")) {
        std::cerr << "FAIL [self-test rut stop requires signal]: could not fork/exec /bin/true\n";
        return false;
    }
    // Reap the child ourselves: once reaped, `pid` no longer names any
    // process, so the precheck inside stop() (which calls waitpid() again)
    // finds nothing but `ECHILD`.
    int status = 0;
    const pid_t reaped = waitpid(rut.pid, &status, 0);
    if (reaped != rut.pid) {
        std::cerr << "FAIL [self-test rut stop requires signal]: could not reap /bin/true\n";
        return false;
    }
    const bool stopped_cleanly = rut.stop();
    bool ok = true;
    if (stopped_cleanly) {
        std::cerr << "FAIL [self-test rut stop requires signal]: stop() reported a clean "
                     "teardown despite never being able to deliver SIGTERM\n";
        ok = false;
    }
    if (!rut.exited_unexpectedly) {
        std::cerr << "FAIL [self-test rut stop requires signal]: exited_unexpectedly was not set\n";
        ok = false;
    }
    if (ok) std::cerr << "PASS [self-test rut stop requires signal]\n";
    return ok;
}

// Creates a process that is alive but is NOT this test process's own child:
// forks a middle process which itself forks `*sentinel_pid` (a long sleeper)
// and then exits immediately, so the sentinel is reparented away before this
// function returns (the middle process is reaped here, so it never lingers
// as a zombie). Because the sentinel was never this process's direct child,
// `waitpid(*sentinel_pid, ..., WNOHANG)` deterministically fails with
// `ECHILD` -- no TOCTOU timing window, no need to actually reap a real
// child and risk a race with the OS recycling its pid. This is what lets
// self_test_stop_echild_precheck_no_signal() below prove a live process was
// never signaled, rather than only checking stop()'s return flags (which
// can't by themselves distinguish "kill() was never attempted" from
// "kill() was attempted and happened to fail").
//
// Assumes this test process is not itself PID 1 / a child subreaper (true
// of every environment this suite runs in); under a subreaper the sentinel
// would be reparented to that subreaper instead of becoming un-waitable
// from here, which would invalidate the ECHILD assumption below.
bool make_orphan_sentinel(pid_t* sentinel_pid) {
    int fds[2];
    if (pipe(fds) != 0) return false;
    const pid_t mid = fork();
    if (mid < 0) {
        close(fds[0]);
        close(fds[1]);
        return false;
    }
    if (mid == 0) {
        close(fds[0]);
        const pid_t grand = fork();
        if (grand == 0) {
            close(fds[1]);
            struct timespec ts{20, 0};
            nanosleep(&ts, nullptr);
            _exit(0);
        }
        if (grand > 0) {
            ssize_t written = 0;
            while (written < static_cast<ssize_t>(sizeof(grand))) {
                const ssize_t n =
                    write(fds[1],
                          reinterpret_cast<const char*>(&grand) + written,
                          rut::test::checked_test_difference<size_t>(sizeof(grand), written));
                if (n <= 0) break;
                rut::test::add_test_count(written, n);
            }
        }
        close(fds[1]);
        _exit(0);
    }
    close(fds[1]);
    pid_t grand = -1;
    ssize_t total_read = 0;
    while (total_read < static_cast<ssize_t>(sizeof(grand))) {
        const ssize_t n =
            read(fds[0],
                 reinterpret_cast<char*>(&grand) + total_read,
                 rut::test::checked_test_difference<size_t>(sizeof(grand), total_read));
        if (n <= 0) break;
        rut::test::add_test_count(total_read, n);
    }
    close(fds[0]);
    int status = 0;
    while (waitpid(mid, &status, 0) < 0 && errno == EINTR) {
    }
    if (total_read != static_cast<ssize_t>(sizeof(grand)) || grand <= 0) return false;
    *sentinel_pid = grand;
    return true;
}

// Round-11 review, "Handle ECHILD before signaling the stored PID": proves
// that neither `EnvoyInstance::stop()` nor `RutInstance::stop()` ever
// signals `pid` once the initial precheck observes `ECHILD` -- the concrete
// risk the review raised is that a stale/recycled pid could otherwise be
// signaled and hit a completely unrelated live process. Using a real,
// currently-alive sentinel process that is not this test's own child (see
// make_orphan_sentinel() above) makes that concrete: if either stop()
// reached its kill() call, the sentinel -- having no SIGTERM handler --
// would die; this test asserts it is still alive afterward, not merely that
// stop() returned the expected flags.
bool self_test_stop_echild_precheck_no_signal() {
    pid_t sentinel = -1;
    if (!make_orphan_sentinel(&sentinel)) {
        std::cerr << "FAIL [self-test stop echild no-signal]: could not create an orphan "
                     "sentinel process\n";
        return false;
    }
    bool ok = true;
    {
        RutInstance rut;
        rut.pid = sentinel;
        rut.log_path = "/dev/null";
        const bool stopped_cleanly = rut.stop();
        if (stopped_cleanly) {
            std::cerr << "FAIL [self-test stop echild no-signal]: RutInstance::stop() reported "
                         "a clean teardown for an ECHILD precheck\n";
            ok = false;
        }
        if (!rut.exited_unexpectedly) {
            std::cerr << "FAIL [self-test stop echild no-signal]: RutInstance exited_unexpectedly "
                         "was not set\n";
            ok = false;
        }
        if (rut.pid != -1) {
            std::cerr << "FAIL [self-test stop echild no-signal]: RutInstance::stop() did not "
                         "clear pid\n";
            ok = false;
        }
        if (kill(sentinel, 0) != 0) {
            std::cerr << "FAIL [self-test stop echild no-signal]: sentinel process is no longer "
                         "alive after RutInstance::stop() -- a signal reached it\n";
            ok = false;
        }
    }
    {
        EnvoyInstance envoy;
        envoy.pid = sentinel;
        envoy.name = "rut-diff-selftest-echild-no-signal";
        envoy.log_path = "/dev/null";
        const bool stopped_cleanly = envoy.stop();
        if (stopped_cleanly) {
            std::cerr << "FAIL [self-test stop echild no-signal]: EnvoyInstance::stop() reported "
                         "a clean teardown for an ECHILD precheck\n";
            ok = false;
        }
        if (!envoy.exited_unexpectedly) {
            std::cerr << "FAIL [self-test stop echild no-signal]: EnvoyInstance "
                         "exited_unexpectedly was not set\n";
            ok = false;
        }
        if (envoy.pid != -1) {
            std::cerr << "FAIL [self-test stop echild no-signal]: EnvoyInstance::stop() did not "
                         "clear pid\n";
            ok = false;
        }
        if (kill(sentinel, 0) != 0) {
            std::cerr << "FAIL [self-test stop echild no-signal]: sentinel process is no longer "
                         "alive after EnvoyInstance::stop() -- a signal reached it\n";
            ok = false;
        }
    }
    // Best-effort cleanup: the sentinel was never this process's own child
    // (that is the whole point), so it cannot be waitpid()'d from here; its
    // eventual parent/reaper reaps it once SIGKILL takes effect.
    kill(sentinel, SIGKILL);
    if (ok) std::cerr << "PASS [self-test stop echild no-signal]\n";
    return ok;
}

// Round-6 review, "Verify the status reaped after signaling RUT": the
// precheck exercised above only catches a child that had already exited
// before stop() ever signaled it. This exercises the status-verification
// logic that guards the rest of stop()'s reap: a script that traps SIGTERM
// and exits 0 -- the exact shape rut's own graceful shutdown produces
// (src/main.cc blocks SIGTERM/SIGINT, drains, then returns 0) -- must be
// reported as a clean teardown, while one that traps SIGTERM but exits
// nonzero (it "handled" the signal, but not the way an intentional teardown
// of rut itself would) must not, even though waitpid() reaps a normal exit
// either way.
bool self_test_rut_stop_verifies_exit_status() {
    TempDir dir("rut-diff-selftest-stop");
    if (dir.empty()) {
        std::cerr << "FAIL [self-test rut stop status]: could not create temp directory\n";
        return false;
    }
    auto run_case = [&](const char* script_body, bool expect_clean, const char* label) {
        const std::string script = dir.path() + "/" + label + ".sh";
        if (!write_file_mode(script, script_body, 0755)) {
            std::cerr << "FAIL [self-test rut stop status]: could not write " << label << ".sh\n";
            return false;
        }
        RutInstance rut;
        rut.log_path = "/dev/null";
        if (!rut.launch(script, "unused.rut")) {
            std::cerr << "FAIL [self-test rut stop status]: could not fork/exec " << label
                      << ".sh\n";
            return false;
        }
        // Give the script time to install its trap before stop() sends
        // SIGTERM.
        struct timespec ts{0, 100'000'000};
        nanosleep(&ts, nullptr);
        const bool stopped_cleanly = rut.stop();
        bool ok = true;
        if (stopped_cleanly != expect_clean) {
            std::cerr << "FAIL [self-test rut stop status]: stop() for " << label << " returned "
                      << (stopped_cleanly ? "clean" : "unexpected") << ", expected "
                      << (expect_clean ? "clean" : "unexpected") << "\n";
            ok = false;
        }
        if (rut.exited_unexpectedly == expect_clean) {
            std::cerr << "FAIL [self-test rut stop status]: exited_unexpectedly for " << label
                      << " is " << (rut.exited_unexpectedly ? "true" : "false") << ", expected "
                      << (expect_clean ? "false" : "true") << "\n";
            ok = false;
        }
        return ok;
    };
    bool ok = true;
    ok &= run_case("#!/bin/sh\ntrap 'exit 0' TERM\nsleep 5\n", /*expect_clean=*/true, "clean");
    ok &= run_case("#!/bin/sh\ntrap 'exit 7' TERM\nsleep 5\n", /*expect_clean=*/false, "dirty");
    if (ok) std::cerr << "PASS [self-test rut stop status]\n";
    return ok;
}

// Sweep-13 review, "Reject teardown when no child status was reaped": forks
// (via RutInstance::launch(), same shape as self_test_rut_stop_verifies_
// exit_status() above) a script that exits cleanly (exit 0) the instant it
// receives SIGTERM -- but with SIGCHLD temporarily set to SIG_IGN for the
// duration of the stop() call, so the kernel auto-reaps the child the
// moment it exits, out from under every waitpid() call inside stop(). This
// is exactly the scenario the review describes ("this process inherits
// SIGCHLD as SIG_IGN, or otherwise has children auto-reaped"): the
// precheck sees the child alive, kill(SIGTERM) succeeds, and stop()'s own
// post-signal waitpid() calls can then never succeed at all for this pid --
// they fail with ECHILD forever after, no matter how long stop() polls.
// Before this fix, that fell through with `status` still zero-initialized,
// which WIFEXITED(0)/WEXITSTATUS(0) decode indistinguishably from a real
// clean exit 0 -- so RutInstance::stop() would incorrectly report success
// despite never actually confirming how (or whether) the child exited.
// SIGCHLD's disposition is restored unconditionally before returning, since
// every OTHER self-test in this binary depends on being able to reap its
// own children normally.
bool self_test_stop_rejects_unreaped_status_under_sigchld_ignore() {
    TempDir dir("rut-diff-selftest-stop-sigchld");
    if (dir.empty()) {
        std::cerr << "FAIL [self-test stop rejects unreaped status]: could not create temp "
                     "directory\n";
        return false;
    }
    const std::string script = dir.path() + "/term-ok.sh";
    if (!write_file_mode(script, "#!/bin/sh\ntrap 'exit 0' TERM\nsleep 5\n", 0755)) {
        std::cerr << "FAIL [self-test stop rejects unreaped status]: could not write script\n";
        return false;
    }
    struct sigaction old_action{};
    struct sigaction ignore_action{};
    ignore_action.sa_handler = SIG_IGN;
    sigemptyset(&ignore_action.sa_mask);
    ignore_action.sa_flags = 0;
    if (sigaction(SIGCHLD, &ignore_action, &old_action) != 0) {
        std::cerr << "FAIL [self-test stop rejects unreaped status]: could not install SIGCHLD "
                     "SIG_IGN\n";
        return false;
    }
    const auto restore = [&old_action] { sigaction(SIGCHLD, &old_action, nullptr); };

    RutInstance rut;
    rut.log_path = "/dev/null";
    if (!rut.launch(script, "unused.rut")) {
        std::cerr << "FAIL [self-test stop rejects unreaped status]: could not fork/exec\n";
        restore();
        return false;
    }
    // Give the script time to install its trap before stop() sends SIGTERM.
    struct timespec ts{0, 100'000'000};
    nanosleep(&ts, nullptr);
    const bool stopped = rut.stop();
    restore();
    bool ok = true;
    if (stopped) {
        std::cerr << "FAIL [self-test stop rejects unreaped status]: RutInstance::stop() "
                     "reported a clean teardown despite never reaping a status (SIGCHLD was "
                     "SIG_IGN)\n";
        ok = false;
    }
    if (!rut.exited_unexpectedly) {
        std::cerr << "FAIL [self-test stop rejects unreaped status]: exited_unexpectedly was not "
                     "set\n";
        ok = false;
    }
    if (ok) std::cerr << "PASS [self-test stop rejects unreaped status]\n";
    return ok;
}

// EnvoyInstance counterpart to self_test_stop_rejects_unreaped_status_under_
// sigchld_ignore() above: identical SIGCHLD=SIG_IGN scenario, reproduced
// against EnvoyInstance::stop()'s own post-signal reap loop (same bug
// pattern flagged by the sweep-13 review, fixed the same way). Reuses
// self_test_envoy_stop_verifies_exit_status()'s dummy-script-as-`docker
// run`-client shape below; `launched` stays false (this instance never
// calls EnvoyInstance::launch()), so no real `docker rm -f` is ever
// invoked.
bool self_test_envoy_stop_rejects_unreaped_status_under_sigchld_ignore() {
    TempDir dir("rut-diff-selftest-envoy-stop-sigchld");
    if (dir.empty()) {
        std::cerr << "FAIL [self-test envoy stop rejects unreaped status]: could not create temp "
                     "directory\n";
        return false;
    }
    const std::string script = dir.path() + "/term-ok.sh";
    if (!write_file_mode(script, "#!/bin/sh\ntrap 'exit 0' TERM\nsleep 5\n", 0755)) {
        std::cerr
            << "FAIL [self-test envoy stop rejects unreaped status]: could not write script\n";
        return false;
    }
    struct sigaction old_action{};
    struct sigaction ignore_action{};
    ignore_action.sa_handler = SIG_IGN;
    sigemptyset(&ignore_action.sa_mask);
    ignore_action.sa_flags = 0;
    if (sigaction(SIGCHLD, &ignore_action, &old_action) != 0) {
        std::cerr << "FAIL [self-test envoy stop rejects unreaped status]: could not install "
                     "SIGCHLD SIG_IGN\n";
        return false;
    }
    const auto restore = [&old_action] { sigaction(SIGCHLD, &old_action, nullptr); };

    EnvoyInstance envoy;
    envoy.name = "rut-diff-selftest-no-such-container-sigchld";
    envoy.log_path = "/dev/null";
    // Stand-in for EnvoyInstance::launch(): same fork/exec shape, argv built
    // before fork() (see self_test_envoy_stop_verifies_exit_status() above).
    std::vector<std::string> argv = {script};
    const std::vector<char*> args = build_argv(argv);
    envoy.pid = fork();
    if (envoy.pid < 0) {
        std::cerr << "FAIL [self-test envoy stop rejects unreaped status]: could not fork\n";
        restore();
        return false;
    }
    if (envoy.pid == 0) {
        const int null_fd = open("/dev/null", O_RDWR);
        if (null_fd >= 0) {
            dup2(null_fd, STDOUT_FILENO);
            dup2(null_fd, STDERR_FILENO);
            if (null_fd > STDERR_FILENO) close(null_fd);
        }
        execv(args[0], args.data());
        _exit(127);
    }
    struct timespec ts{0, 100'000'000};
    nanosleep(&ts, nullptr);
    const bool stopped = envoy.stop();
    restore();
    bool ok = true;
    if (stopped) {
        std::cerr << "FAIL [self-test envoy stop rejects unreaped status]: EnvoyInstance::stop() "
                     "reported a clean teardown despite never reaping a status (SIGCHLD was "
                     "SIG_IGN)\n";
        ok = false;
    }
    if (!envoy.exited_unexpectedly) {
        std::cerr << "FAIL [self-test envoy stop rejects unreaped status]: exited_unexpectedly was "
                     "not set\n";
        ok = false;
    }
    if (ok) std::cerr << "PASS [self-test envoy stop rejects unreaped status]\n";
    return ok;
}

// Sweep-14 review, "Reject capture when waitpid did not reap the child":
// run_and_capture()'s own polling loop had the identical bug the sweep-13
// *Instance::stop() fixes addressed -- a `waited < 0` (e.g. ECHILD, from
// SIGCHLD inherited as SIG_IGN or otherwise auto-reaped children) used to
// still set `child_reaped = true`, leaving `status` zero-initialized and
// WIFEXITED(0)/WEXITSTATUS(0) fabricating a successful exit code 0. Fresh
// evidence beyond the accepted teardown-status fix: docker_rm_force() calls
// run_and_capture() directly, so a failed `docker rm -f` was treated as
// successful, EnvoyInstance::stop() cleared `launched`, and a surviving
// host-network container/listener was never retried for cleanup. Installs
// SIGCHLD=SIG_IGN the same way sweep-13's SIGCHLD self-tests do (saved and
// unconditionally restored), and checks BOTH run_and_capture() directly and
// docker_rm_force() (via a stubbed docker binary that exits 0 -- would be
// wrongly trusted as "removed" if the underlying bug were still present).
bool self_test_capture_and_docker_rm_reject_unreaped_status_under_sigchld_ignore() {
    bool ok = true;
    struct sigaction old_action{};
    struct sigaction ignore_action{};
    ignore_action.sa_handler = SIG_IGN;
    sigemptyset(&ignore_action.sa_mask);
    ignore_action.sa_flags = 0;
    if (sigaction(SIGCHLD, &ignore_action, &old_action) != 0) {
        std::cerr << "FAIL [self-test capture/docker-rm reject unreaped status]: could not "
                     "install SIGCHLD SIG_IGN\n";
        return false;
    }
    const auto restore = [&old_action] { sigaction(SIGCHLD, &old_action, nullptr); };

    // run_and_capture() itself, directly: a trivial, fast, successful
    // child that -- under SIGCHLD=SIG_IGN -- the kernel auto-reaps before
    // this call's own waitpid() polling loop can ever observe it.
    {
        std::string output;
        int exit_code = -1;
        const bool captured = run_and_capture({"/bin/true"}, 3000, &output, &exit_code);
        if (captured) {
            std::cerr << "FAIL [self-test capture/docker-rm reject unreaped status]: "
                         "run_and_capture reported success despite never reaping a status "
                         "(SIGCHLD was SIG_IGN)\n";
            ok = false;
        }
    }

    // docker_rm_force(): a stubbed docker binary that exits 0 -- must still
    // report failure under the same SIGCHLD=SIG_IGN conditions, since
    // run_and_capture() (which it calls directly) can never succeed there.
    {
        TempDir dir("rut-diff-selftest-docker-rm-sigchld");
        if (dir.empty()) {
            std::cerr
                << "FAIL [self-test capture/docker-rm reject unreaped status]: could not create "
                   "temp dir\n";
            ok = false;
        } else {
            const std::string stub = dir.path() + "/docker.sh";
            if (!write_docker_stub(stub, /*exit_code=*/0, /*stderr_text=*/"")) {
                std::cerr << "FAIL [self-test capture/docker-rm reject unreaped status]: could "
                             "not write docker stub\n";
                ok = false;
            } else {
                ScopedDockerBinOverride override_bin(stub);
                if (docker_rm_force("rut-diff-selftest-no-such-container-sigchld")) {
                    std::cerr << "FAIL [self-test capture/docker-rm reject unreaped status]: "
                                 "docker_rm_force reported success despite never reaping a status "
                                 "(SIGCHLD was SIG_IGN)\n";
                    ok = false;
                }
            }
        }
    }

    restore();
    if (ok) std::cerr << "PASS [self-test capture/docker-rm reject unreaped status]\n";
    return ok;
}

// Exercises the exact `compare_pair_case` path two identically-failed
// exchanges would hit (e.g. a connection refused on both sides before a
// single byte crossed the wire, leaving two equal empty buffers): it must
// report a mismatch, not a match.
bool self_test_pair_both_failed_rejected() {
    PairCaseResult c;
    c.name = "both_failed";
    c.asserted = true;
    c.envoy.exchange_complete = false;
    c.rut.exchange_complete = false;
    const bool match = compare_pair_case(c);
    if (match) {
        std::cerr << "FAIL [self-test pair both-failed]: compare_pair_case matched two "
                     "incomplete exchanges\n";
        return false;
    }
    std::cerr << "PASS [self-test pair both-failed]\n";
    return true;
}

// Round-6 review, "Require expected upstream contact for forwarded cases":
// if the recording upstream becomes unavailable, both proxies can answer a
// forwarding case with matching, fully framed local error responses while
// `upstream_contacted`/bytes stay equal (both empty) -- `compare_pair_case`
// must not call that a MATCH for a case whose whole point is to exercise
// forwarding.
bool self_test_pair_unexercised_forwarding_rejected() {
    PairCaseResult c;
    c.name = "get_smoke";  // a forwarding case, not in the exempt list
    c.asserted = true;
    c.envoy.exchange_complete = true;
    c.rut.exchange_complete = true;
    c.envoy.downstream_bytes = c.rut.downstream_bytes = "HTTP/1.1 503 Service Unavailable\r\n\r\n";
    // Both sides agree upstream was never contacted -- exactly the
    // evidence-free shape that must not pass for a case expected to forward.
    c.envoy.upstream_contacted = c.rut.upstream_contacted = false;
    c.envoy.upstream_contact_count = c.rut.upstream_contact_count = 0;
    const bool match = compare_pair_case(c);
    if (match) {
        std::cerr << "FAIL [self-test pair unexercised forwarding]: compare_pair_case matched a "
                     "forwarding case with zero upstream contact on both sides\n";
        return false;
    }
    std::cerr << "PASS [self-test pair unexercised forwarding]\n";
    return true;
}

// Companion to the above: `options_star`, `connect_failure` and
// `connect_authority` are exempt from the forwarding-contact requirement
// (Envoy never routes any of them to the upstream by design; see
// case_expects_upstream_forward()), so the same zero-contact shape must
// still MATCH for them, proving the round-6 fix does not regress these
// cases (round-7 review added `connect_authority`, whose oracle records
// "upstream not contacted").
bool self_test_pair_exempt_cases_zero_contact_matches() {
    bool ok = true;
    for (const char* name : {"options_star", "connect_failure", "connect_authority"}) {
        PairCaseResult c;
        c.name = name;
        c.asserted = true;
        c.envoy.exchange_complete = true;
        c.rut.exchange_complete = true;
        c.envoy.downstream_bytes = c.rut.downstream_bytes = "HTTP/1.1 404 Not Found\r\n\r\n";
        c.envoy.upstream_contacted = c.rut.upstream_contacted = false;
        c.envoy.upstream_contact_count = c.rut.upstream_contact_count = 0;
        if (!compare_pair_case(c)) {
            std::cerr << "FAIL [self-test pair exempt zero-contact]: compare_pair_case rejected "
                      << name << " despite zero upstream contact, which is expected for it\n";
            ok = false;
        }
    }
    if (ok) std::cerr << "PASS [self-test pair exempt zero-contact]\n";
    return ok;
}

// Round-8 review, "Require zero contacts for locally handled cases":
// compare_pair_case() must require exactly ZERO upstream contacts for an
// exempt case, not just "don't require exactly one". Before that fix,
// `!expects_forward` alone made `forwarding_exercised` unconditionally true,
// so a case that is supposed to stay local (like `options_star`) but was
// unexpectedly forwarded by both proxies -- and happened to get back
// matching bytes from doing so -- would still report MATCH, hiding the fact
// that the documented local-404 behavior was no longer being exercised at
// all. Same byte-identical downstream shape as the zero-contact test above,
// but with both sides showing one contact each, must now MISMATCH.
bool self_test_pair_exempt_cases_nonzero_contact_rejected() {
    bool ok = true;
    for (const char* name : {"options_star", "connect_failure", "connect_authority"}) {
        PairCaseResult c;
        c.name = name;
        c.asserted = true;
        c.envoy.exchange_complete = true;
        c.rut.exchange_complete = true;
        c.envoy.downstream_bytes = c.rut.downstream_bytes = "HTTP/1.1 404 Not Found\r\n\r\n";
        c.envoy.upstream_bytes = c.rut.upstream_bytes = "GET / HTTP/1.1\r\n\r\n";
        c.envoy.upstream_contacted = c.rut.upstream_contacted = true;
        c.envoy.upstream_contact_count = c.rut.upstream_contact_count = 1;
        if (compare_pair_case(c)) {
            std::cerr << "FAIL [self-test pair exempt nonzero-contact]: compare_pair_case "
                         "matched "
                      << name << " despite both sides unexpectedly forwarding it to the upstream\n";
            ok = false;
        }
    }
    if (ok) std::cerr << "PASS [self-test pair exempt nonzero-contact]\n";
    return ok;
}

// ── --fake-proxy (round-18 review, "Avoid allocation in the post-fork fake
// proxy") ────────────────────────────────────────────────────────────────
//
// Several self-tests need a stand-in "proxy" process that answers one
// connection and then does something specific when signaled (crash on its
// own, crash only when SIGTERM arrives, or make a delayed request to an
// upstream first). The old implementation forked directly from the running
// self-test binary and kept running C++ in the child WITHOUT ever calling
// exec(): at that exact instant, `RecordingUpstream`'s own accept thread
// (or any other concurrently running thread) could hold the allocator or
// another libc lock, which fork() copies into the child in whatever state
// it was in -- there is no other thread left in the child to ever release
// it, so any subsequent allocation (a `std::string` temporary inside
// send_all(), for instance) can deadlock the child permanently. Signal
// handlers doing the same (allocating, or calling anything not
// async-signal-safe) have the identical problem independent of forking.
//
// This mode fixes both: launch_fake_proxy() below forks and IMMEDIATELY
// execs this same binary image (a fresh process, no inherited lock state
// whatsoever) into this mode, and this mode's own SIGTERM handler only ever
// performs the one async-signal-safe operation it needs -- writing a single
// byte to a self-pipe -- deferring all real work (connect()/send(),
// string construction, etc.) to the normal-context loop that notices the
// pipe became readable.
int g_fake_proxy_term_pipe[2] = {-1, -1};

void fake_proxy_term_handler(int /*signum*/) {
    const char byte = 0;
    const ssize_t ignored = write(g_fake_proxy_term_pipe[1], &byte, 1);
    (void)ignored;
}

// Whether the self-pipe was created and the SIGTERM handler installed by
// fake_proxy_install_term_handler() below; if pipe() itself failed (treated
// as extremely unlikely), fake_proxy_wait_for_term() falls back to a plain
// pause() loop with SIGTERM left at its default (terminate) disposition --
// the same fallback the original single-function version had.
bool g_fake_proxy_term_pipe_ready = false;

// Installs the self-pipe and SIGTERM handler. Round-19 review, "Install the
// fake proxy's SIGTERM handler before replying": this must run BEFORE
// run_fake_proxy() below accepts/answers its one connection, not only
// later from inside a wait-for-term call made after that reply. The parent
// test process can observe this proxy's reply (and the connection close
// that follows it) and call stop() -- sending SIGTERM -- essentially
// immediately afterward; installing the handler only after replying leaves
// a window where SIGTERM would still hit the default disposition
// (terminate this process outright) instead of the mode's intended
// exit(7)/delayed-request behavior, intermittently misclassifying an
// intentional teardown as a crash.
bool fake_proxy_install_term_handler() {
    if (pipe(g_fake_proxy_term_pipe) != 0) {
        g_fake_proxy_term_pipe_ready = false;
        return false;
    }
    signal(SIGTERM, fake_proxy_term_handler);
    g_fake_proxy_term_pipe_ready = true;
    return true;
}

// Blocks until SIGTERM arrives (via the self-pipe installed by
// fake_proxy_install_term_handler() above), or falls back to a plain
// pause() loop if that installation did not happen or failed.
void fake_proxy_wait_for_term() {
    if (!g_fake_proxy_term_pipe_ready) {
        for (;;) pause();
        return;
    }
    char byte;
    for (;;) {
        const ssize_t n = read(g_fake_proxy_term_pipe[0], &byte, 1);
        if (n > 0) return;
        if (n < 0 && errno == EINTR) continue;
        return;
    }
}

// argv layout: <argv0> --fake-proxy <listen_fd> <mode> [mode-specific args].
// `listen_fd` is an already-bound, already-listening socket the launching
// process created and left open across fork()+exec() (sockets are not
// close-on-exec by default), so this process never has to allocate or
// bind/listen anything itself before serving the one connection every mode
// needs.
//
// Modes:
//   exit-early             -- answer one connection, then _exit(1)
//                             immediately (stands in for a proxy that
//                             crashed on its own).
//   crash-on-term          -- answer one connection, then block until
//                             SIGTERM and _exit(7) (stands in for a proxy
//                             that crashes only when asked to shut down).
//   delayed-request <port> <path>
//                          -- answer one connection, then block until
//                             SIGTERM, make one GET <path> request to
//                             127.0.0.1:<port>, then _exit(1) (stands in
//                             for a proxy that emits a side-effecting
//                             request during its own teardown).
int run_fake_proxy(int argc, char** argv) {
    if (argc < 4) return 2;
    const int listen_fd = static_cast<int>(std::strtol(argv[2], nullptr, 10));
    const std::string mode = argv[3];
    // Install the SIGTERM handler BEFORE accepting/answering the connection
    // below for every mode that will later wait on it -- see
    // fake_proxy_install_term_handler()'s comment for why the ordering
    // matters. "exit-early" never waits on SIGTERM at all, so it has
    // nothing to install.
    if (mode == "crash-on-term" || mode == "delayed-request") {
        fake_proxy_install_term_handler();
    }
    const std::string reply = "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\nhi";
    const int fd = accept(listen_fd, nullptr, nullptr);
    if (fd >= 0) {
        char buf[512];
        const ssize_t ignored = recv(fd, buf, sizeof(buf), 0);
        (void)ignored;
        send_all(fd, reply);
        close(fd);
    }
    if (mode == "exit-early") {
        _exit(1);
    } else if (mode == "crash-on-term") {
        fake_proxy_wait_for_term();
        _exit(7);
    } else if (mode == "delayed-request") {
        if (argc < 6) return 2;
        const uint16_t upstream_port = static_cast<uint16_t>(std::strtol(argv[4], nullptr, 10));
        const std::string path = argv[5];
        fake_proxy_wait_for_term();
        const int ufd = connect_with_timeout(upstream_port, 1000);
        if (ufd >= 0) {
            send_all(ufd,
                     "GET " + path + " HTTP/1.1\r\nHost: t.example\r\nConnection: close\r\n\r\n");
            close(ufd);
        }
        _exit(1);
    }
    return 2;
}

// Launches a fake proxy (see the --fake-proxy mode above) as a genuinely
// fresh process image: forks, then execs this exact binary right away, so
// the child never runs arbitrary C++ code -- including allocating storage
// -- while still holding whatever locks the parent's OTHER threads (e.g.
// RecordingUpstream's accept thread) happened to hold at the instant of
// fork() (round-18 review, "Avoid allocation in the post-fork fake proxy").
// `mode_args` become the mode's own arguments after `mode`. `out_port`
// receives the loopback port test clients should connect to; `out_pid`
// receives the child's pid for a RutInstance/EnvoyInstance-style stop()
// call.
bool launch_fake_proxy(const std::string& mode,
                       const std::vector<std::string>& mode_args,
                       uint16_t* out_port,
                       pid_t* out_pid) {
    BoundPort bound;
    if (!allocate_bound_loopback_port(&bound)) return false;
    // Built before fork(), same discipline as every other fork() site in
    // this file (build_argv()'s own comment): argument construction is
    // ordinary heap allocation, unsafe to do for the first time inside a
    // child that has not yet exec'd.
    std::vector<std::string> argv = {
        "/proc/self/exe", "--fake-proxy", std::to_string(bound.fd), mode};
    argv.insert(argv.end(), mode_args.begin(), mode_args.end());
    const std::vector<char*> args = build_argv(argv);
    const pid_t pid = fork();
    if (pid < 0) {
        close(bound.fd);
        return false;
    }
    if (pid == 0) {
        execv("/proc/self/exe", args.data());
        _exit(127);
    }
    close(bound.fd);
    *out_port = bound.port;
    *out_pid = pid;
    return true;
}

// Round-12 review, "Prevent record-only crashes from failing pair mode": a
// fake proxy that serves exactly one connection (standing in for the single
// asserted case run against it below) and then exits on its own -- never
// accepting a second connection, standing in for a crash during or right
// after the asserted batch, before the record-only batch could complete --
// must not turn into a fatal run_pair_milestone_s() outcome. Unit-tests
// note_record_only_phase_crash() itself: given a `stop()` failure and a
// batch of record-only results, it must mark them ambiguous rather than
// the caller returning fatal. (Round-15 review moved run_pair_milestone_s()
// to a SEPARATE proxy instance per batch, so production no longer shares
// one instance across both the way this single fake proxy does; see
// self_test_pair_isolated_instances_crash_classification() below for that
// two-instance shape.)
bool self_test_pair_record_only_crash_is_a_note() {
    // Advertises `Connection: close`: the fake proxy below closes the
    // connection right after replying (standing in for its own exit), and
    // read_http_message() treats an EOF on a response that did NOT
    // advertise close as a persistence violation rather than completion.
    const std::string reply = "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\nhi";

    // Round-18 review, "Avoid allocation in the post-fork fake proxy":
    // launch_fake_proxy() forks+execs a fresh process image (--fake-proxy
    // exit-early) rather than running C++ in a plain forked child, so it
    // never risks deadlocking on a libc/allocator lock this process's other
    // threads (RecordingUpstream's accept thread, if one were running here)
    // held at the instant of fork(). "exit-early" serves exactly one
    // connection (the asserted case below), then exits without ever
    // accepting a second -- the record-only case's connection attempt finds
    // nothing listening, exactly like a crash that happened during or right
    // after the asserted batch.
    uint16_t port = 0;
    pid_t fake_proxy = -1;
    if (!launch_fake_proxy("exit-early", {}, &port, &fake_proxy)) {
        std::cerr << "FAIL [self-test pair record-only crash]: could not launch the fake proxy\n";
        return false;
    }

    RutInstance rut;
    rut.pid = fake_proxy;
    rut.log_path = "/dev/null";

    const std::vector<CaseSpec> asserted_cases = {
        {"get_smoke", "GET /smoke HTTP/1.1\r\nHost: t.example\r\n\r\n", false, "/smoke", reply}};
    const std::vector<CaseSpec> record_only_cases = {
        {"get_forged_xfcc",
         "GET /xfcc HTTP/1.1\r\nHost: t.example\r\n\r\n",
         false,
         "/xfcc",
         reply}};

    auto asserted_results = run_case_batch(port, asserted_cases);
    bool ok = true;
    if (asserted_results.size() != 1 || !asserted_results[0].exchange_complete) {
        std::cerr << "FAIL [self-test pair record-only crash]: the asserted case's own exchange "
                     "did not complete before the fake proxy exited\n";
        ok = false;
    }

    // By now the fake proxy has served its one connection and is exiting
    // (or has already exited); this stands in for the record-only batch
    // running against a proxy that died during or right after the asserted
    // batch.
    auto record_only_results = run_case_batch(port, record_only_cases);
    if (record_only_results.size() != 1) {
        std::cerr << "FAIL [self-test pair record-only crash]: expected exactly one record-only "
                     "result\n";
        ok = false;
    }

    const bool stopped_cleanly = rut.stop();
    if (stopped_cleanly) {
        std::cerr << "FAIL [self-test pair record-only crash]: stop() reported a clean teardown "
                     "for a proxy that exited on its own\n";
        ok = false;
    } else {
        note_record_only_phase_crash(
            "fake-proxy", rut.unexpected_exit_description, &record_only_results);
    }
    if (!record_only_results.empty() && !record_only_results[0].upstream_ambiguous) {
        std::cerr << "FAIL [self-test pair record-only crash]: the record-only case was not "
                     "marked ambiguous after the post-batch crash note\n";
        ok = false;
    }
    // The property under test is precisely that nothing above ever returns
    // (or would need to return) a fatal outcome for run_pair_milestone_s():
    // reaching this line at all, with `ok` still reflecting only the
    // evidence checks above, is the pass condition.
    if (ok) std::cerr << "PASS [self-test pair record-only crash]\n";
    return ok;
}

// Round-15 review, "Isolate record-only cases before ignoring proxy
// crashes": drives run_pair_milestone_s()'s per-batch instance isolation
// directly -- a dedicated fake instance for the asserted batch, stopped and
// validated BEFORE a second, separate fake instance is started for the
// record-only batch. Each instance crashes at CLEANUP (traps SIGTERM and
// exits 7, not a clean exit 0) rather than exiting on its own beforehand
// (that TOCTOU-precheck path is already covered by
// self_test_rut_stop_requires_delivered_signal() and friends), exercising
// stop()'s "a signal was delivered but the resulting exit status doesn't
// match an intentional teardown" branch specifically, in each phase.
//
// The asserted-phase instance's crash must be fatal on its own -- observing
// it can never be downgraded to a NOTE, and (in production) no record-only
// instance is ever launched after it. The record-only-phase instance is a
// wholly separate process that never saw the asserted batch's traffic, so
// its own crash at cleanup is unambiguously attributable to it and must be
// a NOTE, exactly like self_test_pair_record_only_crash_is_a_note() above
// -- but now via a dedicated instance rather than a shared one.
bool self_test_pair_isolated_instances_crash_classification() {
    bool ok = true;
    const std::string reply = "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\nhi";

    // Phase 1: the asserted-phase instance. Round-18 review, "Avoid
    // allocation in the post-fork fake proxy": launch_fake_proxy()'s
    // "crash-on-term" mode forks+execs a fresh process image rather than
    // running C++ (including a signal handler that used to call _exit()
    // directly from a plain forked child) without ever calling exec() --
    // this serves exactly one connection with a fixed reply, then blocks
    // until SIGTERM and exits 7 (not 0), standing in for a bug during
    // connection cleanup.
    uint16_t asserted_port = 0;
    pid_t asserted_pid = -1;
    if (!launch_fake_proxy("crash-on-term", {}, &asserted_port, &asserted_pid)) {
        std::cerr << "FAIL [self-test pair isolated crash classification]: could not create the "
                     "asserted-phase fake instance\n";
        return false;
    }
    RutInstance rut_asserted;
    rut_asserted.pid = asserted_pid;
    rut_asserted.log_path = "/dev/null";
    const std::vector<CaseSpec> asserted_cases = {
        {"get_smoke", "GET /smoke HTTP/1.1\r\nHost: t.example\r\n\r\n", false, "/smoke", reply}};
    auto asserted_results = run_case_batch(asserted_port, asserted_cases);
    if (asserted_results.size() != 1 || !asserted_results[0].exchange_complete) {
        std::cerr << "FAIL [self-test pair isolated crash classification]: the asserted case's "
                     "own exchange did not complete\n";
        ok = false;
    }
    const bool asserted_stopped_cleanly = rut_asserted.stop();
    if (asserted_stopped_cleanly) {
        std::cerr << "FAIL [self-test pair isolated crash classification]: stop() reported a "
                     "clean teardown for an asserted-phase instance that crashed at cleanup "
                     "(exit 7)\n";
        ok = false;
    }
    // Mirrors run_pair_milestone_s(): an asserted-phase stop() failure is
    // fatal by itself here -- no note_record_only_phase_crash() call, no
    // attribution needed.

    // Phase 2: a SEPARATE instance for the record-only batch -- independent
    // of phase 1 by construction, never conditioned on phase 1 succeeding.
    uint16_t record_only_port = 0;
    pid_t record_only_pid = -1;
    if (!launch_fake_proxy("crash-on-term", {}, &record_only_port, &record_only_pid)) {
        std::cerr << "FAIL [self-test pair isolated crash classification]: could not create the "
                     "record-only-phase fake instance\n";
        return false;
    }
    RutInstance rut_record_only;
    rut_record_only.pid = record_only_pid;
    rut_record_only.log_path = "/dev/null";
    const std::vector<CaseSpec> record_only_cases = {
        {"get_forged_xfcc",
         "GET /xfcc HTTP/1.1\r\nHost: t.example\r\n\r\n",
         false,
         "/xfcc",
         reply}};
    auto record_only_results = run_case_batch(record_only_port, record_only_cases);
    if (record_only_results.size() != 1 || !record_only_results[0].exchange_complete) {
        std::cerr << "FAIL [self-test pair isolated crash classification]: the record-only "
                     "case's own exchange did not complete\n";
        ok = false;
    }
    const bool record_only_stopped_cleanly = rut_record_only.stop();
    if (record_only_stopped_cleanly) {
        std::cerr << "FAIL [self-test pair isolated crash classification]: stop() reported a "
                     "clean teardown for a record-only-phase instance that crashed at cleanup "
                     "(exit 7)\n";
        ok = false;
    } else {
        note_record_only_phase_crash("fake-record-only-proxy",
                                     rut_record_only.unexpected_exit_description,
                                     &record_only_results);
    }
    if (!record_only_results.empty() && !record_only_results[0].upstream_ambiguous) {
        std::cerr << "FAIL [self-test pair isolated crash classification]: the record-only "
                     "instance's crash was not marked ambiguous\n";
        ok = false;
    }

    if (ok) std::cerr << "PASS [self-test pair isolated crash classification]\n";
    return ok;
}

// Round-16 review, "Snapshot upstream traffic after stopping the asserted
// proxy" (P1): reproduces the exact scenario the review describes -- an
// asserted request completes its own response normally (no upstream contact
// at all, in this test), but the proxy then emits a DELAYED, unlisted
// upstream request during its own SIGTERM teardown, after the client
// already has its answer. Drives fill_upstream_bytes() the same way the now
// -fixed run_pair_milestone_s()/run_oracle_milestone_s() do: stop() (and
// therefore wait out the delayed request) BEFORE inspecting the upstream's
// log, which must make it fatal for this pure-asserted batch. Round-18
// review, "Avoid allocation in the post-fork fake proxy" / "Wait for
// upstream handlers before inspecting asserted traffic": the fake proxy is
// launch_fake_proxy()'s "delayed-request" mode (a fresh exec'd process, no
// signal-handler allocation) and the manual 100ms grace sleep this test used
// to need is replaced by RecordingUpstream::wait_idle().
bool self_test_asserted_phase_delayed_teardown_request_is_fatal() {
    BoundPort upstream_bound;
    if (!allocate_bound_loopback_port(&upstream_bound)) {
        std::cerr << "FAIL [self-test asserted delayed teardown]: could not allocate the "
                     "upstream port\n";
        return false;
    }
    RecordingUpstream upstream;
    const std::string upstream_reply = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi";
    upstream.set_default_reply(upstream_reply);
    if (!upstream.adopt(upstream_bound.fd)) {
        std::cerr << "FAIL [self-test asserted delayed teardown]: could not start the recording "
                     "upstream\n";
        return false;
    }

    uint16_t proxy_port = 0;
    pid_t fake_proxy = -1;
    if (!launch_fake_proxy("delayed-request",
                           {std::to_string(upstream_bound.port), "/delayed-teardown-request"},
                           &proxy_port,
                           &fake_proxy)) {
        std::cerr << "FAIL [self-test asserted delayed teardown]: could not launch the fake "
                     "proxy\n";
        upstream.stop();
        return false;
    }

    RutInstance rut;
    rut.pid = fake_proxy;
    rut.log_path = "/dev/null";

    // Named after a real entry in kAssertedCaseNames (is_asserted_case()
    // matches by name, not by shape) so fill_upstream_bytes() correctly
    // classifies this as a pure-asserted batch.
    const std::vector<CaseSpec> asserted_cases = {
        {"get_smoke",
         "GET /client HTTP/1.1\r\nHost: t.example\r\n\r\n",
         false,
         "/never-contacted",
         upstream_reply}};
    auto asserted_results = run_case_batch(proxy_port, asserted_cases);
    bool ok = true;
    if (asserted_results.size() != 1 || !asserted_results[0].exchange_complete) {
        std::cerr << "FAIL [self-test asserted delayed teardown]: the asserted case's own "
                     "exchange did not complete\n";
        ok = false;
    }

    // Stop first -- this sends SIGTERM and blocks until the fake proxy has
    // fully exited, which only happens after its handler's delayed upstream
    // request has already completed -- THEN wait for the upstream's own
    // handler thread to finish recording it, THEN inspect the log: the
    // fixed ordering from the round-16/round-18 reviews.
    rut.stop();
    upstream.wait_idle(2000);

    const bool fill_ok = fill_upstream_bytes(&asserted_results, asserted_cases, upstream);
    upstream.stop();
    if (fill_ok) {
        std::cerr << "FAIL [self-test asserted delayed teardown]: fill_upstream_bytes accepted "
                     "an asserted batch despite a delayed, unlisted upstream request emitted "
                     "during the proxy's own SIGTERM teardown\n";
        ok = false;
    }
    if (ok) std::cerr << "PASS [self-test asserted delayed teardown]\n";
    return ok;
}

// Round-4 review: verifies the exact unblock mechanism
// self_test_head_body_detected()'s connect-failure branch relies on, so a
// client connect() failure (e.g. transient fd exhaustion) can never leave
// that self-test's server thread parked in accept() forever and hang
// server.join() (and so the whole self-test binary, until an external
// timeout kills it, instead of reporting the connect failure normally).
// shutdown()+close() on the listening socket -- never the reverse, see
// RecordingUpstream::stop() -- must make a thread blocked in accept() on
// that same fd return promptly.
bool self_test_accept_unblocks_on_shutdown_close() {
    uint16_t port = 0;
    if (!allocate_loopback_port(&port)) {
        std::cerr << "FAIL [self-test accept-unblock]: could not allocate a loopback port\n";
        return false;
    }
    int listen_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (listen_fd < 0) {
        std::cerr << "FAIL [self-test accept-unblock]: could not create listening socket\n";
        return false;
    }
    const int one = 1;
    setsockopt(listen_fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(port);
    if (bind(listen_fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0 ||
        listen(listen_fd, 1) != 0) {
        std::cerr << "FAIL [self-test accept-unblock]: could not bind/listen\n";
        close(listen_fd);
        return false;
    }
    std::atomic<bool> accept_returned{false};
    std::thread server([listen_fd, &accept_returned] {
        accept(listen_fd, nullptr, nullptr);
        accept_returned.store(true);
    });
    // Give the server thread time to actually enter the blocking accept()
    // call before unblocking it, matching the real connect-failure branch's
    // ordering (the thread starts before the connect attempt that may fail).
    struct timespec delay{0, 50'000'000};
    nanosleep(&delay, nullptr);
    shutdown(listen_fd, SHUT_RDWR);
    close(listen_fd);
    listen_fd = -1;
    server.join();
    const bool ok = accept_returned.load();
    if (!ok) {
        std::cerr << "FAIL [self-test accept-unblock]: accept() did not return after "
                     "shutdown()+close() on its own listening socket\n";
    } else {
        std::cerr << "PASS [self-test accept-unblock]\n";
    }
    return ok;
}

// Exercises the exact `read_http_message` HEAD path against a deliberately
// spec-violating peer that sends a body five milliseconds after the header
// terminator, in a separate TCP segment/`send()`: the bounded grace window
// must observe it rather than the exchange completing (and comparing equal
// to a body-less reference) before the body arrives.
//
// Sweep-13 review, "Reject delayed body bytes in HEAD responses": the grace
// window used to APPEND the violating bytes and still report complete=true,
// so a caller had to separately notice the extra bytes in `resp.bytes` to
// catch this (and a peer that then kept the connection open forever after
// sending them would never even get that far). Now the read is rejected as
// soon as the first byte (n > 0) is observed, so the assertion is on
// `resp.complete` alone -- the bytes are no longer captured at all.
bool self_test_head_body_detected() {
    uint16_t port = 0;
    if (!allocate_loopback_port(&port)) {
        std::cerr << "FAIL [self-test head body]: could not allocate a loopback port\n";
        return false;
    }
    int listen_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (listen_fd < 0) {
        std::cerr << "FAIL [self-test head body]: could not create listening socket\n";
        return false;
    }
    const int one = 1;
    setsockopt(listen_fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(port);
    if (bind(listen_fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0 ||
        listen(listen_fd, 1) != 0) {
        std::cerr << "FAIL [self-test head body]: could not bind/listen\n";
        close(listen_fd);
        return false;
    }
    std::thread server([listen_fd] {
        const int conn = accept(listen_fd, nullptr, nullptr);
        if (conn < 0) return;
        char buf[512];
        recv(conn, buf, sizeof(buf), 0);  // discard the request
        const std::string headers = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n";
        send(conn, headers.data(), headers.size(), 0);
        struct timespec delay{0, 20'000'000};
        nanosleep(&delay, nullptr);
        const std::string body = "oops!";
        send(conn, body.data(), body.size(), 0);
        close(conn);
    });
    bool ok = true;
    const int fd = connect_with_timeout(port, kClientTimeoutMs);
    if (fd < 0) {
        std::cerr << "FAIL [self-test head body]: could not connect\n";
        ok = false;
        // The server thread is parked in accept(listen_fd, ...) with no
        // client ever going to connect now. Unblock it the same way
        // RecordingUpstream::stop() does (shutdown() then close(), never the
        // reverse) before joining, or server.join() below hangs until an
        // external timeout kills the whole self-test binary instead of
        // reporting this failure normally (round-4 review). Null out
        // listen_fd so the shared cleanup below does not double-close it.
        shutdown(listen_fd, SHUT_RDWR);
        close(listen_fd);
        listen_fd = -1;
    } else {
        const std::string req = "HEAD /x HTTP/1.1\r\nHost: t.example\r\n\r\n";
        send_all(fd, req);
        const ReadResult resp = read_http_message(fd, /*head_request=*/true, kClientTimeoutMs);
        if (resp.complete) {
            std::cerr << "FAIL [self-test head body]: a HEAD body arriving during the grace "
                         "window was reported complete (accepted) instead of rejected\n";
            ok = false;
        }
        close(fd);
    }
    server.join();
    if (listen_fd >= 0) close(listen_fd);
    if (ok) std::cerr << "PASS [self-test head body]\n";
    return ok;
}

// Sweep-12 review, "Reject HEAD bodies already buffered with the headers":
// self_test_head_body_detected() above only exercises a body sent in a
// LATER TCP segment (a separate send() after a delay), which the grace
// window's own recv() calls do observe. This exercises the case that bug
// actually described -- the header terminator and the forbidden body
// arriving in the SAME write, so they are very likely already both sitting
// in `buf` by the time read_http_message()'s header-reading loop finds the
// blank line, before the grace window's poll() ever runs.
bool self_test_head_body_buffered_with_headers_rejected() {
    uint16_t port = 0;
    if (!allocate_loopback_port(&port)) {
        std::cerr << "FAIL [self-test head body buffered]: could not allocate a loopback port\n";
        return false;
    }
    int listen_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (listen_fd < 0) {
        std::cerr << "FAIL [self-test head body buffered]: could not create listening socket\n";
        return false;
    }
    const int one = 1;
    setsockopt(listen_fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(port);
    if (bind(listen_fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0 ||
        listen(listen_fd, 1) != 0) {
        std::cerr << "FAIL [self-test head body buffered]: could not bind/listen\n";
        close(listen_fd);
        return false;
    }
    std::thread server([listen_fd] {
        const int conn = accept(listen_fd, nullptr, nullptr);
        if (conn < 0) return;
        char buf[512];
        recv(conn, buf, sizeof(buf), 0);  // discard the request
        // Headers and the forbidden body in ONE send(): a single small
        // write over loopback is delivered as one TCP segment, so the
        // client's header-reading recv() captures both at once.
        const std::string reply = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\noops!";
        send(conn, reply.data(), reply.size(), 0);
        struct timespec settle{0, 100'000'000};
        nanosleep(&settle, nullptr);
        close(conn);
    });
    bool ok = true;
    const int fd = connect_with_timeout(port, kClientTimeoutMs);
    if (fd < 0) {
        std::cerr << "FAIL [self-test head body buffered]: could not connect\n";
        ok = false;
        shutdown(listen_fd, SHUT_RDWR);
        close(listen_fd);
        listen_fd = -1;
    } else {
        const std::string req = "HEAD /x HTTP/1.1\r\nHost: t.example\r\n\r\n";
        send_all(fd, req);
        const ReadResult resp = read_http_message(fd, /*head_request=*/true, kClientTimeoutMs);
        if (resp.complete) {
            std::cerr << "FAIL [self-test head body buffered]: a HEAD body already buffered "
                         "with the headers was reported complete (accepted) instead of "
                         "rejected\n";
            ok = false;
        }
        close(fd);
    }
    server.join();
    if (listen_fd >= 0) close(listen_fd);
    if (ok) std::cerr << "PASS [self-test head body buffered]\n";
    return ok;
}

// Round-8 review, "Reject resets during the persistent-response grace
// check", HEAD counterpart: read_http_message()'s HEAD branch has its own
// grace-window loop, separate from the Content-Length body one exercised by
// self_test_persistent_trailing_bytes_detected()'s kAbortiveReset case below.
// An abortive close (SO_LINGER{on, 0}, RST instead of FIN) there must be
// rejected identically to an orderly EOF: a HEAD response that did not
// advertise `Connection: close` still promised to stay open, and the old
// `if (n <= 0) break;` let a non-retryable negative recv() (ECONNRESET) fall
// through to a reported-complete result unexamined.
bool self_test_head_grace_reset_detected() {
    uint16_t port = 0;
    if (!allocate_loopback_port(&port)) {
        std::cerr << "FAIL [self-test head grace reset]: could not allocate a loopback port\n";
        return false;
    }
    int listen_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (listen_fd < 0) {
        std::cerr << "FAIL [self-test head grace reset]: could not create listening socket\n";
        return false;
    }
    const int one = 1;
    setsockopt(listen_fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(port);
    if (bind(listen_fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0 ||
        listen(listen_fd, 1) != 0) {
        std::cerr << "FAIL [self-test head grace reset]: could not bind/listen\n";
        close(listen_fd);
        return false;
    }
    std::thread server([listen_fd] {
        const int conn = accept(listen_fd, nullptr, nullptr);
        if (conn < 0) return;
        char buf[512];
        recv(conn, buf, sizeof(buf), 0);  // discard the request
        // No Content-Length, no Connection: close -- persistent framing.
        const std::string headers = "HTTP/1.1 200 OK\r\n\r\n";
        send(conn, headers.data(), headers.size(), 0);
        // SO_LINGER{on, 0}: close() below sends RST immediately instead of
        // the usual orderly FIN, so the client's recv() in the grace window
        // fails with ECONNRESET rather than returning 0.
        struct linger lin{1, 0};
        setsockopt(conn, SOL_SOCKET, SO_LINGER, &lin, sizeof(lin));
        close(conn);
    });
    bool ok = true;
    const int fd = connect_with_timeout(port, kClientTimeoutMs);
    if (fd < 0) {
        std::cerr << "FAIL [self-test head grace reset]: could not connect\n";
        ok = false;
        shutdown(listen_fd, SHUT_RDWR);
        close(listen_fd);
        listen_fd = -1;
    } else {
        const std::string req = "HEAD /x HTTP/1.1\r\nHost: t.example\r\n\r\n";
        send_all(fd, req);
        const ReadResult resp = read_http_message(fd, /*head_request=*/true, kClientTimeoutMs);
        if (resp.complete) {
            std::cerr << "FAIL [self-test head grace reset]: ECONNRESET after a HEAD response "
                         "that did not advertise Connection: close was reported complete\n";
            ok = false;
        } else if (resp.reason != kPersistenceMismatchReason) {
            std::cerr << "FAIL [self-test head grace reset]: ECONNRESET after a persistent HEAD "
                         "response was rejected without the persistence-mismatch reason (got \""
                      << resp.reason << "\")\n";
            ok = false;
        }
        close(fd);
    }
    server.join();
    if (listen_fd >= 0) close(listen_fd);
    if (ok) std::cerr << "PASS [self-test head grace reset]\n";
    return ok;
}

// Sweep-13 review, "Stop patching individual branches": table-tests
// decide_body_framing() directly (no sockets) against every row RFC 9112
// §6.3 describes, including the request row (point 8) read_http_message()
// itself never exercises, and the precedence rules between rows (point 1
// overrides everything; a Transfer-Encoding takes priority over
// Content-Length per point 6).
bool self_test_body_framing_decision_table() {
    bool ok = true;
    const auto check = [&](const char* label,
                           bool is_response,
                           bool forbids_body,
                           bool has_cl,
                           size_t cl,
                           bool has_te,
                           BodyFraming expected_kind,
                           size_t expected_length) {
        const BodyFramingDecision d =
            decide_body_framing(is_response, forbids_body, has_cl, cl, has_te);
        if (d.kind != expected_kind) {
            std::cerr << "FAIL [self-test body framing table]: " << label << ": expected kind "
                      << static_cast<int>(expected_kind) << ", got " << static_cast<int>(d.kind)
                      << "\n";
            ok = false;
            return;
        }
        if (d.kind == BodyFraming::kContentLength && d.content_length != expected_length) {
            std::cerr << "FAIL [self-test body framing table]: " << label
                      << ": expected content_length " << expected_length << ", got "
                      << d.content_length << "\n";
            ok = false;
        }
    };
    // Point 1: HEAD (forbids_body) always wins, regardless of any other
    // header -- including one with BOTH Content-Length and
    // Transfer-Encoding present, which would otherwise be ambiguous.
    check("HEAD, no other headers", true, true, false, 0, false, BodyFraming::kNoBody, 0);
    check("HEAD, with Content-Length", true, true, true, 5, false, BodyFraming::kNoBody, 0);
    check("HEAD, with Transfer-Encoding", true, true, false, 0, true, BodyFraming::kNoBody, 0);
    check("HEAD, with both CL and TE", true, true, true, 5, true, BodyFraming::kNoBody, 0);
    // Point 1: a non-HEAD response whose STATUS forbids a body (1xx, 204,
    // 304) -- modeled here the same way read_http_message() computes
    // `forbids_body` for those statuses, via the same flag.
    check("204, with Content-Length", true, true, true, 5, false, BodyFraming::kNoBody, 0);
    check("304, no other headers", true, true, false, 0, false, BodyFraming::kNoBody, 0);
    check("1xx, no other headers", true, true, false, 0, false, BodyFraming::kNoBody, 0);
    // Point 3/6: Transfer-Encoding takes priority over Content-Length when
    // the message is otherwise permitted a body.
    check("200, with Transfer-Encoding only",
          true,
          false,
          false,
          0,
          true,
          BodyFraming::kUnsupportedTransferEncoding,
          0);
    check("200, with both CL and TE",
          true,
          false,
          true,
          5,
          true,
          BodyFraming::kUnsupportedTransferEncoding,
          0);
    // Point 6: Content-Length alone gives an exact read.
    check("200, with Content-Length only",
          true,
          false,
          true,
          5,
          false,
          BodyFraming::kContentLength,
          5);
    check("request, with Content-Length",
          false,
          false,
          true,
          3,
          false,
          BodyFraming::kContentLength,
          3);
    // Point 7: a RESPONSE with neither header is close-delimited.
    check("200, with neither header", true, false, false, 0, false, BodyFraming::kUntilClose, 0);
    // Point 8: a REQUEST with neither header has a zero-length body -- never
    // close-delimited, unlike the response row directly above with the
    // exact same header shape.
    check("request, with neither header", false, false, false, 0, false, BodyFraming::kNoBody, 0);

    if (ok) std::cerr << "PASS [self-test body framing table]\n";
    return ok;
}

// Sweep-13 review, "Stop patching individual branches": read_http_message()
// now derives `forbids_body` from the response status line, not just
// `head_request`, so a 1xx/204/304 status on a GET (never a HEAD) must
// reject a body exactly like a HEAD response does -- both an already-
// buffered one (headers and the forbidden body delivered in the same
// write) and one that arrives later, during the grace window.
bool self_test_status_forbidden_body_rejected() {
    auto run_case = [](int status, const char* reason_phrase, bool buffered, const char* label) {
        uint16_t port = 0;
        if (!allocate_loopback_port(&port)) {
            std::cerr << "FAIL [self-test status forbidden body " << label
                      << "]: could not allocate a loopback port\n";
            return false;
        }
        int listen_fd = socket(AF_INET, SOCK_STREAM, 0);
        if (listen_fd < 0) {
            std::cerr << "FAIL [self-test status forbidden body " << label
                      << "]: could not create listening socket\n";
            return false;
        }
        const int one = 1;
        setsockopt(listen_fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = htons(port);
        if (bind(listen_fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0 ||
            listen(listen_fd, 1) != 0) {
            std::cerr << "FAIL [self-test status forbidden body " << label
                      << "]: could not bind/listen\n";
            close(listen_fd);
            return false;
        }
        std::thread server([listen_fd, status, reason_phrase, buffered] {
            const int conn = accept(listen_fd, nullptr, nullptr);
            if (conn < 0) return;
            char buf[512];
            recv(conn, buf, sizeof(buf), 0);  // discard the request
            std::string reply = "HTTP/1.1 " + std::to_string(status) + " " + reason_phrase +
                                "\r\nContent-Length: 5\r\n\r\n";
            if (buffered) {
                // Headers and the forbidden body in ONE send(): a single
                // small write over loopback is delivered as one TCP
                // segment, so the client's header-reading recv() captures
                // both at once.
                reply += "oops!";
                send(conn, reply.data(), reply.size(), 0);
            } else {
                send(conn, reply.data(), reply.size(), 0);
                struct timespec delay{0, 20'000'000};
                nanosleep(&delay, nullptr);
                const std::string body = "oops!";
                send(conn, body.data(), body.size(), 0);
            }
            struct timespec settle{0, 100'000'000};
            nanosleep(&settle, nullptr);
            close(conn);
        });
        bool ok = true;
        const int fd = connect_with_timeout(port, kClientTimeoutMs);
        if (fd < 0) {
            std::cerr << "FAIL [self-test status forbidden body " << label
                      << "]: could not connect\n";
            ok = false;
            shutdown(listen_fd, SHUT_RDWR);
            close(listen_fd);
            listen_fd = -1;
        } else {
            const std::string req = "GET /x HTTP/1.1\r\nHost: t.example\r\n\r\n";
            send_all(fd, req);
            const ReadResult resp = read_http_message(fd, /*head_request=*/false, kClientTimeoutMs);
            if (resp.complete) {
                std::cerr << "FAIL [self-test status forbidden body " << label << "]: a " << status
                          << " response's forbidden body (" << label
                          << ") was reported complete (accepted) instead of rejected\n";
                ok = false;
            }
            close(fd);
        }
        server.join();
        if (listen_fd >= 0) close(listen_fd);
        if (ok) std::cerr << "PASS [self-test status forbidden body " << label << "]\n";
        return ok;
    };
    bool ok = true;
    ok &= run_case(204, "No Content", /*buffered=*/true, "204 buffered");
    ok &= run_case(204, "No Content", /*buffered=*/false, "204 delayed");
    ok &= run_case(304, "Not Modified", /*buffered=*/true, "304 buffered");
    ok &= run_case(304, "Not Modified", /*buffered=*/false, "304 delayed");
    ok &= run_case(100, "Continue", /*buffered=*/true, "1xx buffered");
    ok &= run_case(100, "Continue", /*buffered=*/false, "1xx delayed");
    return ok;
}

// Sweep-13 review, thread PRRT_kwDORsELtc6mc6Il/mc6Ip's underlying framing
// rewrite: a Transfer-Encoding header (this reader implements no
// chunked-transfer decoding) must fail the exchange closed immediately,
// never fall through to Content-Length or close-delimited framing.
bool self_test_transfer_encoding_rejected() {
    uint16_t port = 0;
    if (!allocate_loopback_port(&port)) {
        std::cerr << "FAIL [self-test transfer-encoding rejected]: could not allocate a loopback "
                     "port\n";
        return false;
    }
    int listen_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (listen_fd < 0) {
        std::cerr << "FAIL [self-test transfer-encoding rejected]: could not create listening "
                     "socket\n";
        return false;
    }
    const int one = 1;
    setsockopt(listen_fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(port);
    if (bind(listen_fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0 ||
        listen(listen_fd, 1) != 0) {
        std::cerr << "FAIL [self-test transfer-encoding rejected]: could not bind/listen\n";
        close(listen_fd);
        return false;
    }
    std::thread server([listen_fd] {
        const int conn = accept(listen_fd, nullptr, nullptr);
        if (conn < 0) return;
        char buf[512];
        recv(conn, buf, sizeof(buf), 0);  // discard the request
        const std::string reply =
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
        send(conn, reply.data(), reply.size(), 0);
        struct timespec settle{0, 100'000'000};
        nanosleep(&settle, nullptr);
        close(conn);
    });
    bool ok = true;
    const int fd = connect_with_timeout(port, kClientTimeoutMs);
    if (fd < 0) {
        std::cerr << "FAIL [self-test transfer-encoding rejected]: could not connect\n";
        ok = false;
        shutdown(listen_fd, SHUT_RDWR);
        close(listen_fd);
        listen_fd = -1;
    } else {
        const std::string req = "GET /x HTTP/1.1\r\nHost: t.example\r\n\r\n";
        send_all(fd, req);
        const ReadResult resp = read_http_message(fd, /*head_request=*/false, kClientTimeoutMs);
        if (resp.complete) {
            std::cerr << "FAIL [self-test transfer-encoding rejected]: a Transfer-Encoding "
                         "response was reported complete (accepted) instead of failing closed\n";
            ok = false;
        }
        close(fd);
    }
    server.join();
    if (listen_fd >= 0) close(listen_fd);
    if (ok) std::cerr << "PASS [self-test transfer-encoding rejected]\n";
    return ok;
}

// Sweep-13 review, "Read implicitly close-delimited response bodies to
// EOF": a response with neither Content-Length nor Transfer-Encoding is
// close-delimited per RFC 9112 §6.3 point 7 EVEN WHEN it never advertised
// `Connection: close` -- the old code only read to EOF when it did, and
// otherwise declared the message complete (with an empty body) right at
// the header terminator, silently truncating every body byte that peer
// ever sent. Verifies both shapes: the body must be read in full up to the
// peer's own EOF, and hitting the overall deadline without ever seeing
// that EOF must be incomplete, not a false success.
bool self_test_implicit_close_delimited_reads_to_eof() {
    auto run_case = [](bool peer_closes, const char* label) {
        uint16_t port = 0;
        if (!allocate_loopback_port(&port)) {
            std::cerr << "FAIL [self-test implicit close-delimited " << label
                      << "]: could not allocate a loopback port\n";
            return false;
        }
        int listen_fd = socket(AF_INET, SOCK_STREAM, 0);
        if (listen_fd < 0) {
            std::cerr << "FAIL [self-test implicit close-delimited " << label
                      << "]: could not create listening socket\n";
            return false;
        }
        const int one = 1;
        setsockopt(listen_fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = htons(port);
        if (bind(listen_fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0 ||
            listen(listen_fd, 1) != 0) {
            std::cerr << "FAIL [self-test implicit close-delimited " << label
                      << "]: could not bind/listen\n";
            close(listen_fd);
            return false;
        }
        std::thread server([listen_fd, peer_closes] {
            const int conn = accept(listen_fd, nullptr, nullptr);
            if (conn < 0) return;
            char buf[512];
            recv(conn, buf, sizeof(buf), 0);  // discard the request
            // No Content-Length, no Transfer-Encoding, and deliberately no
            // `Connection: close` either -- the implicit case this review
            // fixes.
            const std::string reply = "HTTP/1.1 200 OK\r\n\r\nhello, implicitly close-delimited";
            send(conn, reply.data(), reply.size(), 0);
            if (peer_closes) close(conn);
            // else: leave the connection open past the caller's short
            // deadline, so it must observe a timeout, never a false EOF.
        });
        bool ok = true;
        const int fd = connect_with_timeout(port, kClientTimeoutMs);
        if (fd < 0) {
            std::cerr << "FAIL [self-test implicit close-delimited " << label
                      << "]: could not connect\n";
            ok = false;
            shutdown(listen_fd, SHUT_RDWR);
            close(listen_fd);
            listen_fd = -1;
        } else {
            const std::string req = "GET /x HTTP/1.1\r\nHost: t.example\r\n\r\n";
            send_all(fd, req);
            // A short timeout for the peer-never-closes case, so this test
            // does not wait out the full kClientTimeoutMs; the well-behaved
            // case completes almost immediately regardless.
            const ReadResult resp = read_http_message(fd, /*head_request=*/false, 300);
            if (peer_closes) {
                if (!resp.complete) {
                    std::cerr << "FAIL [self-test implicit close-delimited " << label
                              << "]: an implicitly close-delimited response was reported "
                                 "incomplete ("
                              << resp.reason << ")\n";
                    ok = false;
                } else if (!ends_with(resp.bytes, "hello, implicitly close-delimited")) {
                    std::cerr << "FAIL [self-test implicit close-delimited " << label
                              << "]: the body was truncated; got: \""
                              << escape_wire_bytes(resp.bytes) << "\"\n";
                    ok = false;
                }
            } else if (resp.complete) {
                std::cerr << "FAIL [self-test implicit close-delimited " << label
                          << "]: reported complete despite the peer never closing or sending "
                             "Content-Length\n";
                ok = false;
            }
            close(fd);
        }
        server.join();
        if (listen_fd >= 0) close(listen_fd);
        if (ok) std::cerr << "PASS [self-test implicit close-delimited " << label << "]\n";
        return ok;
    };
    bool ok = true;
    ok &= run_case(/*peer_closes=*/true, "peer closes");
    ok &= run_case(/*peer_closes=*/false, "peer never closes");
    return ok;
}

// Round-6 review, "Check persistent responses for trailing wire bytes": for
// a persistent (non-close) Content-Length-framed response, read_http_message
// used to return {buf, true} the instant the advertised body length was
// captured, with no check for the peer sending anything more -- unlike the
// `Connection: close` branch immediately above it, which already required a
// bounded EOF. Verifies both shapes directly: a persistent response
// followed by erroneous trailing bytes in a later TCP segment must now be
// reported incomplete, while an ordinary persistent response with no
// trailing bytes must still be reported complete (no regression on the
// common case every asserted persistent case, e.g. post_fixed/trace,
// depends on).
//
// Round-7 review, "Reject EOF on responses advertised as persistent": the
// same grace window used to accept an EOF too, so a proxy that closed every
// downstream connection while producing bytes identical to the other side
// would still pass. Now an EOF after a response that did not advertise
// `Connection: close` is reported incomplete with
// kPersistenceMismatchReason, while an EOF after one that did advertise
// close stays complete (get_client_close, connect_authority's Envoy side).
enum class PeerTail : uint8_t {
    kSettleThenClose,  // well-behaved persistent peer: quiet, closes later
    kTrailingGarbage,  // persistent peer appends bytes after the body
    kImmediateClose,   // persistent peer closes right after the body
    kAdvertisedClose,  // `Connection: close` response, then closes
    // Round-8 review, "Reject resets during the persistent-response grace
    // check": an abortive close (SO_LINGER{on, 0}, which makes the kernel
    // send RST instead of the usual FIN) makes the grace window's poll()
    // report the fd readable and recv() then fail with ECONNRESET, instead
    // of the orderly EOF (recv() == 0) kImmediateClose above exercises. Both
    // must be rejected identically: a response that did not advertise
    // `Connection: close` still promised to stay open.
    kAbortiveReset,
    // Sweep-12 review, "Reject already-buffered bytes beyond
    // Content-Length": kTrailingGarbage above sends the garbage in a
    // SEPARATE, delayed send() -- a LATER TCP segment, which the grace
    // window's own recv() calls do observe. This case instead sends the
    // headers, the declared body, AND the garbage all in one write, so
    // they are very likely already all sitting in `buf` by the time the
    // Content-Length while-loop above the grace window exits, before that
    // grace window's poll() ever runs.
    kTrailingGarbageBuffered,
};

bool self_test_persistent_trailing_bytes_detected() {
    auto run_case = [](PeerTail tail, const char* label) {
        uint16_t port = 0;
        if (!allocate_loopback_port(&port)) {
            std::cerr << "FAIL [self-test " << label << "]: could not allocate a loopback port\n";
            return false;
        }
        int listen_fd = socket(AF_INET, SOCK_STREAM, 0);
        if (listen_fd < 0) {
            std::cerr << "FAIL [self-test " << label << "]: could not create listening socket\n";
            return false;
        }
        const int one = 1;
        setsockopt(listen_fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = htons(port);
        if (bind(listen_fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0 ||
            listen(listen_fd, 1) != 0) {
            std::cerr << "FAIL [self-test " << label << "]: could not bind/listen\n";
            close(listen_fd);
            return false;
        }
        std::thread server([listen_fd, tail] {
            const int conn = accept(listen_fd, nullptr, nullptr);
            if (conn < 0) return;
            char buf[512];
            recv(conn, buf, sizeof(buf), 0);  // discard the request
            // No `Connection: close` (except kAdvertisedClose): persistent
            // framing, exactly the shape post_fixed/trace exercise.
            std::string resp =
                tail == PeerTail::kAdvertisedClose
                    ? "HTTP/1.1 201 Created\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                    : "HTTP/1.1 201 Created\r\nContent-Length: 2\r\n\r\nok";
            if (tail == PeerTail::kTrailingGarbageBuffered) {
                // Headers, declared body, AND garbage in ONE send(): a
                // single small write over loopback is delivered as one TCP
                // segment, so the client's Content-Length while-loop's
                // recv() captures all of it at once.
                resp += "oops!";
            }
            send(conn, resp.data(), resp.size(), 0);
            if (tail == PeerTail::kTrailingGarbage) {
                struct timespec delay{0, 20'000'000};
                nanosleep(&delay, nullptr);
                const std::string garbage = "oops!";
                send(conn, garbage.data(), garbage.size(), 0);
            }
            if (tail == PeerTail::kSettleThenClose || tail == PeerTail::kTrailingGarbage ||
                tail == PeerTail::kTrailingGarbageBuffered) {
                struct timespec settle{0, 250'000'000};
                nanosleep(&settle, nullptr);
            }
            if (tail == PeerTail::kAbortiveReset) {
                // SO_LINGER{on, 0}: close() below sends RST immediately
                // instead of the usual orderly FIN, so the client's recv()
                // in the grace window fails with ECONNRESET rather than
                // returning 0.
                struct linger lin{1, 0};
                setsockopt(conn, SOL_SOCKET, SO_LINGER, &lin, sizeof(lin));
            }
            close(conn);
        });
        bool ok = true;
        const int fd = connect_with_timeout(port, kClientTimeoutMs);
        if (fd < 0) {
            std::cerr << "FAIL [self-test " << label << "]: could not connect\n";
            ok = false;
            shutdown(listen_fd, SHUT_RDWR);
            close(listen_fd);
            listen_fd = -1;
        } else {
            const std::string req =
                "POST /x HTTP/1.1\r\nHost: t.example\r\nContent-Length: 0\r\n\r\n";
            send_all(fd, req);
            const ReadResult resp = read_http_message(fd, /*head_request=*/false, kClientTimeoutMs);
            switch (tail) {
                case PeerTail::kTrailingGarbage:
                    if (resp.complete) {
                        std::cerr << "FAIL [self-test " << label
                                  << "]: trailing bytes after a persistent response's declared "
                                     "Content-Length were not detected (reported complete)\n";
                        ok = false;
                    }
                    break;
                case PeerTail::kTrailingGarbageBuffered:
                    if (resp.complete) {
                        std::cerr << "FAIL [self-test " << label
                                  << "]: trailing bytes already buffered with a persistent "
                                     "response's declared Content-Length body were not detected "
                                     "(reported complete)\n";
                        ok = false;
                    }
                    break;
                case PeerTail::kSettleThenClose:
                    if (!resp.complete) {
                        std::cerr << "FAIL [self-test " << label
                                  << "]: an ordinary persistent response with no trailing "
                                     "bytes was reported incomplete ("
                                  << resp.reason << ")\n";
                        ok = false;
                    }
                    break;
                case PeerTail::kImmediateClose:
                    if (resp.complete) {
                        std::cerr << "FAIL [self-test " << label
                                  << "]: EOF after a response that did not advertise "
                                     "Connection: close was reported complete\n";
                        ok = false;
                    } else if (resp.reason != kPersistenceMismatchReason) {
                        std::cerr << "FAIL [self-test " << label
                                  << "]: EOF after a persistent response was rejected without "
                                     "the persistence-mismatch reason (got \""
                                  << resp.reason << "\")\n";
                        ok = false;
                    }
                    break;
                case PeerTail::kAbortiveReset:
                    if (resp.complete) {
                        std::cerr << "FAIL [self-test " << label
                                  << "]: ECONNRESET after a response that did not advertise "
                                     "Connection: close was reported complete\n";
                        ok = false;
                    } else if (resp.reason != kPersistenceMismatchReason) {
                        std::cerr << "FAIL [self-test " << label
                                  << "]: ECONNRESET after a persistent response was rejected "
                                     "without the persistence-mismatch reason (got \""
                                  << resp.reason << "\")\n";
                        ok = false;
                    }
                    break;
                case PeerTail::kAdvertisedClose:
                    if (!resp.complete) {
                        std::cerr << "FAIL [self-test " << label
                                  << "]: EOF after a response advertising Connection: close "
                                     "was reported incomplete ("
                                  << resp.reason << ")\n";
                        ok = false;
                    }
                    break;
            }
            close(fd);
        }
        server.join();
        if (listen_fd >= 0) close(listen_fd);
        if (ok) std::cerr << "PASS [self-test " << label << "]\n";
        return ok;
    };
    bool ok = true;
    ok &= run_case(PeerTail::kTrailingGarbage, "persistent trailing bytes detected");
    ok &= run_case(PeerTail::kTrailingGarbageBuffered,
                   "persistent trailing bytes buffered with body detected");
    ok &= run_case(PeerTail::kSettleThenClose, "persistent no trailing bytes");
    ok &= run_case(PeerTail::kImmediateClose, "persistent EOF is a persistence mismatch");
    ok &= run_case(PeerTail::kAdvertisedClose, "advertised close then EOF is complete");
    ok &= run_case(PeerTail::kAbortiveReset, "persistent ECONNRESET is a persistence mismatch");
    return ok;
}

// Envoy-side counterpart to self_test_rut_early_exit_detected() above,
// covering round-10 review, "Do not infer SIGTERM delivery from kill
// success" (the fix applies identically to EnvoyInstance::stop()): a
// docker-run child that has already exited on its own -- and is therefore
// an unreaped zombie -- by the time stop() is called must be reported as an
// unexpected exit, never a clean teardown. `/bin/true` stands in for the
// docker client (no docker binary needed; stop()'s `docker rm -f` side call
// simply fails fast and is ignored). This is caught by stop()'s very first
// precheck, same as the RUT counterpart; the round-10 waitid(WNOHANG |
// WNOWAIT) check added right before kill() sits just after it for the
// (unfalsifiable in a deterministic test) narrower window between the two.
bool self_test_envoy_early_exit_detected() {
    EnvoyInstance envoy;
    envoy.name = "rut-diff-selftest-envoy-early-exit";
    envoy.log_path = "/dev/null";
    const std::vector<std::string> argv = {"/bin/true"};
    const std::vector<char*> args = build_argv(argv);
    envoy.pid = fork();
    if (envoy.pid < 0) {
        std::cerr << "FAIL [self-test envoy early exit]: fork failed\n";
        return false;
    }
    if (envoy.pid == 0) {
        const int null_fd = open("/dev/null", O_RDWR);
        if (null_fd >= 0) {
            dup2(null_fd, STDOUT_FILENO);
            dup2(null_fd, STDERR_FILENO);
            if (null_fd > STDERR_FILENO) close(null_fd);
        }
        execv(args[0], args.data());
        _exit(127);
    }
    // Give the child time to exit on its own before stop() is asked to tear
    // it down.
    struct timespec ts{0, 200'000'000};
    nanosleep(&ts, nullptr);
    const bool stopped_cleanly = envoy.stop();
    bool ok = true;
    if (stopped_cleanly) {
        std::cerr << "FAIL [self-test envoy early exit]: stop() reported a clean teardown for a "
                     "process that had already exited on its own\n";
        ok = false;
    }
    if (!envoy.exited_unexpectedly) {
        std::cerr << "FAIL [self-test envoy early exit]: exited_unexpectedly was not set\n";
        ok = false;
    }
    if (ok) std::cerr << "PASS [self-test envoy early exit]\n";
    return ok;
}

// Round-7 review, "Verify the Envoy status reaped after teardown": the
// docker-run child's reaped status must match the teardown
// EnvoyInstance::stop() itself performed, exactly as
// self_test_rut_stop_verifies_exit_status() checks for RutInstance. No
// docker involved: the "docker run" child is a shell script standing in for
// the attached docker client, which exits with the container's exit code.
// stop()'s `docker rm -f <name>` side call simply fails fast (no such
// container, or no docker binary at all) and is ignored either way.
bool self_test_envoy_stop_verifies_exit_status() {
    TempDir dir("rut-diff-selftest-envoy-stop");
    if (dir.empty()) {
        std::cerr << "FAIL [self-test envoy stop status]: could not create temp directory\n";
        return false;
    }
    auto run_case = [&](const char* script_body, bool expect_clean, const char* label) {
        const std::string script = dir.path() + "/" + label + ".sh";
        if (!write_file_mode(script, script_body, 0755)) {
            std::cerr << "FAIL [self-test envoy stop status]: could not write " << label << ".sh\n";
            return false;
        }
        EnvoyInstance envoy;
        envoy.name = std::string("rut-diff-selftest-no-such-container-") + label;
        envoy.log_path = "/dev/null";
        // Stand-in for EnvoyInstance::launch(): same fork/exec shape, argv
        // built before fork().
        std::vector<std::string> argv = {script};
        const std::vector<char*> args = build_argv(argv);
        envoy.pid = fork();
        if (envoy.pid < 0) {
            std::cerr << "FAIL [self-test envoy stop status]: could not fork " << label << ".sh\n";
            return false;
        }
        if (envoy.pid == 0) {
            const int null_fd = open("/dev/null", O_RDWR);
            if (null_fd >= 0) {
                dup2(null_fd, STDOUT_FILENO);
                dup2(null_fd, STDERR_FILENO);
                if (null_fd > STDERR_FILENO) close(null_fd);
            }
            execv(args[0], args.data());
            _exit(127);
        }
        // Give the script time to install its trap before stop() sends
        // SIGTERM.
        struct timespec ts{0, 100'000'000};
        nanosleep(&ts, nullptr);
        const bool stopped_cleanly = envoy.stop();
        bool ok = true;
        if (stopped_cleanly != expect_clean) {
            std::cerr << "FAIL [self-test envoy stop status]: stop() for " << label << " returned "
                      << (stopped_cleanly ? "clean" : "unexpected") << ", expected "
                      << (expect_clean ? "clean" : "unexpected") << " ("
                      << envoy.unexpected_exit_description << ")\n";
            ok = false;
        }
        if (envoy.exited_unexpectedly == expect_clean) {
            std::cerr << "FAIL [self-test envoy stop status]: exited_unexpectedly for " << label
                      << " is " << (envoy.exited_unexpectedly ? "true" : "false") << ", expected "
                      << (expect_clean ? "false" : "true") << "\n";
            ok = false;
        }
        return ok;
    };
    bool ok = true;
    // Envoy honored the proxied SIGTERM: docker run exits 0.
    ok &= run_case("#!/bin/sh\ntrap 'exit 0' TERM\nsleep 5\n", /*expect_clean=*/true, "term-ok");
    // `docker rm -f` force-killed the container first: docker run exits 137.
    ok &= run_case(
        "#!/bin/sh\ntrap 'exit 137' TERM\nsleep 5\n", /*expect_clean=*/true, "rm-f-killed");
    // The container died of something else in the teardown window
    // (nonzero exit that no teardown step produces): unexpected.
    ok &= run_case("#!/bin/sh\ntrap 'exit 7' TERM\nsleep 5\n", /*expect_clean=*/false, "crashed");
    // A crash signal reported by docker run as 128 + SIGSEGV: unexpected.
    ok &=
        run_case("#!/bin/sh\ntrap 'exit 139' TERM\nsleep 5\n", /*expect_clean=*/false, "segv-exit");
    if (ok) std::cerr << "PASS [self-test envoy stop status]\n";
    return ok;
}

// Round-16 review, "Wrap the remaining self-test directories in TempDir":
// with every make_temp_dir() self-test call site now wrapped in TempDir
// (this round), re-running a fast, representative sample of the
// unconditional (no binary needed) self-tests that create one must leave no
// leftover directories behind. Calls them directly, in-process, rather than
// re-executing this binary's own --self-test pass as a nested subprocess:
// this file's self-test suite already runs close to
// test_envoy_differential_selftest's 90s CTest TIMEOUT (tests/CMakeLists.txt)
// on a loaded host, and a nested whole-suite re-run risked pushing it over
// (measured: re-running the FULL suite, including the slower ownership-probe
// self-tests below with their own multi-hundred-ms-to-2s per-case timeouts,
// pushed a single --self-test invocation from ~41s to ~76s on this
// project's dev host). self_test_wait_ready_ownership() and
// self_test_rut_wait_ready_ownership() also create a TempDir and are
// exercised unconditionally too, but are deliberately excluded from this
// sample for the same reason; TempDir's own cleanup mechanism (exercised
// here via every OTHER call site, and directly by
// self_test_temp_dir_cleanup()) does not vary by call site.
//
// Round-18 review, "Scope leak cleanup to directories created by this
// process": checks the exact paths this process's own TempDir instances
// recorded in g_temp_dir_registry during the sampled self-tests below,
// rather than diffing a shared naming prefix against the whole /tmp
// directory -- the latter misattributes (and, worse, deletes) another
// CONCURRENT `--self-test` invocation's own still-live directories if one
// happens to create an entry matching the same prefix while this check is
// running.
// Which of `created` (paths this process's own TempDir instances
// registered) are still present on disk right now, in creation order.
std::vector<std::string> find_present_temp_dirs(const std::vector<std::string>& created) {
    std::vector<std::string> present;
    struct stat st{};
    for (const auto& path : created) {
        if (stat(path.c_str(), &st) == 0) present.push_back(path);
    }
    return present;
}

// Decides whether `present` (the subset of a leak-check sample still on
// disk) represents a genuine leak, and whether it should be cleaned up here,
// given whether RUT_ENVOY_KEEP_TMP diagnostics are active. Extracted from
// self_test_no_binary_self_test_leaves_no_temp_dirs() below so
// self_test_leak_check_honors_keep_tmp() can exercise the decision directly,
// under both settings, without re-running every self-test the leak check
// itself samples.
//
// Round-21 review, "Honor RUT_ENVOY_KEEP_TMP in the leak self-test": when
// keep-tmp diagnostics are active, EVERY TempDir created during the sample
// -- not just the ones a test deliberately overrides locally, like
// self_test_temp_dir_cleanup()'s own keep-mode case -- is intentionally
// preserved, because TempDir's destructor honors the same ambient
// RUT_ENVOY_KEEP_TMP=1 setting this function checks. Reporting that
// intentional preservation as a leak, and then deleting it, previously made
// `--self-test` fail and silently discard the exact diagnostics
// RUT_ENVOY_KEEP_TMP=1 was set to keep.
struct LeakCheckOutcome {
    bool ok;
    std::vector<std::string> reported_leaked;
};
LeakCheckOutcome evaluate_temp_dir_leak_check(const std::vector<std::string>& present,
                                              bool keep_tmp_enabled) {
    if (keep_tmp_enabled || present.empty()) return {true, {}};
    // Best-effort cleanup of anything found leaked, so this check's own
    // failure doesn't also accumulate garbage across repeated runs.
    for (const auto& path : present) remove_dir_recursive(path);
    return {false, present};
}

bool self_test_no_binary_self_test_leaves_no_temp_dirs() {
    const size_t registry_begin = [] {
        std::lock_guard<std::mutex> lock(g_temp_dir_registry_mu);
        return g_temp_dir_registry.size();
    }();

    self_test_partial_exchange_rejection();
    self_test_rut_stop_verifies_exit_status();
    self_test_envoy_stop_verifies_exit_status();
    self_test_temp_dir_cleanup();

    std::vector<std::string> created;
    {
        std::lock_guard<std::mutex> lock(g_temp_dir_registry_mu);
        created.assign(g_temp_dir_registry.begin() + static_cast<ptrdiff_t>(registry_begin),
                       g_temp_dir_registry.end());
    }

    const std::vector<std::string> present = find_present_temp_dirs(created);
    if (rut_envoy_keep_tmp_enabled()) {
        std::cerr << "PASS [self-test no leaked temp dirs]: RUT_ENVOY_KEEP_TMP=1 is set; "
                     "skipping the leak assertion and preserving "
                  << present.size() << " sampled director" << (present.size() == 1 ? "y" : "ies")
                  << " for diagnostics\n";
        return true;
    }
    const LeakCheckOutcome outcome = evaluate_temp_dir_leak_check(present, false);

    if (!outcome.ok) {
        std::cerr << "FAIL [self-test no leaked temp dirs]: running the always-on, TempDir-using "
                     "self-tests left "
                  << outcome.reported_leaked.size() << " director"
                  << (outcome.reported_leaked.size() == 1 ? "y" : "ies")
                  << " behind that this process itself created:";
        for (const auto& path : outcome.reported_leaked) std::cerr << " " << path;
        std::cerr << "\n";
        return false;
    }
    std::cerr << "PASS [self-test no leaked temp dirs]\n";
    return true;
}

// Round-21 review, "Honor RUT_ENVOY_KEEP_TMP in the leak self-test":
// exercises evaluate_temp_dir_leak_check() directly under both settings,
// using a real directory this test creates and controls the lifetime of
// itself (bypassing TempDir, whose own destructor would otherwise remove or
// preserve it before this test could inspect the outcome).
bool self_test_leak_check_honors_keep_tmp() {
    bool ok = true;

    // keep_tmp_enabled=true: never a leak, never deleted.
    {
        const std::string path = make_temp_dir("rut-envoy-selftest-leak-check-keep");
        if (path.empty()) {
            std::cerr << "FAIL [self-test leak check keep-tmp]: could not create a temp dir\n";
            return false;
        }
        const LeakCheckOutcome outcome =
            evaluate_temp_dir_leak_check(find_present_temp_dirs({path}), /*keep_tmp_enabled=*/true);
        struct stat st{};
        if (!outcome.ok || !outcome.reported_leaked.empty()) {
            std::cerr << "FAIL [self-test leak check keep-tmp]: reported a leak while keep-tmp "
                         "diagnostics were active\n";
            ok = false;
        }
        if (stat(path.c_str(), &st) != 0) {
            std::cerr << "FAIL [self-test leak check keep-tmp]: " << path
                      << " was deleted despite keep-tmp diagnostics being active\n";
            ok = false;
        }
        remove_dir_recursive(path);  // clean up manually; this test kept it deliberately
    }

    // keep_tmp_enabled=false: a still-present path is a genuine leak, and is
    // cleaned up here.
    {
        const std::string path = make_temp_dir("rut-envoy-selftest-leak-check-default");
        if (path.empty()) {
            std::cerr << "FAIL [self-test leak check keep-tmp]: could not create a temp dir\n";
            return false;
        }
        const LeakCheckOutcome outcome = evaluate_temp_dir_leak_check(
            find_present_temp_dirs({path}), /*keep_tmp_enabled=*/false);
        struct stat st{};
        if (outcome.ok || outcome.reported_leaked != std::vector<std::string>{path}) {
            std::cerr << "FAIL [self-test leak check keep-tmp]: did not report " << path
                      << " as leaked outside keep-tmp diagnostics\n";
            ok = false;
        }
        if (stat(path.c_str(), &st) == 0) {
            std::cerr << "FAIL [self-test leak check keep-tmp]: " << path
                      << " was not cleaned up after being reported leaked\n";
            ok = false;
            remove_dir_recursive(path);
        }
    }

    if (ok) std::cerr << "PASS [self-test leak check keep-tmp]\n";
    return ok;
}

// ── --self-test RUT pass (PR 6) ─────────────────────────────────────────
//
// No docker needed: converts the milestone-S bootstrap, starts the real
// `rut` binary against the in-process recording upstream on ephemeral
// loopback ports, runs the asserted cases, and compares them against
// the committed Envoy oracle fixture (tests/fixtures/envoy_oracle_milestone_s.inc,
// date-normalized). This is the strongest local evidence for the pair logic
// above that this environment (no docker) can produce.

struct OracleCase {
    const char* name;
    const char* upstream;
    size_t upstream_len;
    const char* downstream;
    size_t downstream_len;
};

#define RUT_ORACLE_CASE(n)                              \
    OracleCase{#n,                                      \
               kEnvoyOracle_##n##_upstream,             \
               sizeof(kEnvoyOracle_##n##_upstream) - 1, \
               kEnvoyOracle_##n##_downstream,           \
               sizeof(kEnvoyOracle_##n##_downstream) - 1}

// One entry per name in `kAssertedCaseNames`, same order.
const OracleCase kAssertedOracleCases[] = {
    RUT_ORACLE_CASE(get_smoke),
    RUT_ORACLE_CASE(get_upstream_date_server),
    RUT_ORACLE_CASE(get_client_close),
    RUT_ORACLE_CASE(head_smoke),
    RUT_ORACLE_CASE(post_fixed),
    RUT_ORACLE_CASE(connect_failure),
    RUT_ORACLE_CASE(get_hop_by_hop),
    RUT_ORACLE_CASE(trace),
    RUT_ORACLE_CASE(options_star),
};

#undef RUT_ORACLE_CASE

// Compares one RUT-side result against its recorded Envoy oracle bytes
// (date-normalized on the downstream side only), printing PASS/FAIL with
// escaped literals on mismatch. Returns false only on an actual mismatch
// (a missing result is reported as a mismatch by the caller before this is
// reached).
bool compare_case_against_oracle(const CaseResult& result, const OracleCase& oracle) {
    const std::string oracle_upstream(oracle.upstream, oracle.upstream_len);
    const std::string oracle_downstream(oracle.downstream, oracle.downstream_len);
    const std::string preserved_date = std::string(oracle.name) == "get_upstream_date_server"
                                           ? "Mon, 01 Jan 2024 00:00:00 GMT"
                                           : std::string();
    bool rut_dates_valid = true;
    bool oracle_dates_valid = true;
    // `result.downstream_bytes` is LIVE -- rut synthesized it moments ago,
    // during this run -- so it is checked against the real clock
    // (require_current defaults to true). `oracle_downstream` is the
    // OPPOSITE: a value frozen at record time, replayed here from a fixture
    // that can be arbitrarily old; requiring it to also be close to the
    // CURRENT clock would fail every oracle comparison as soon as the
    // recording ages past the tolerance window (sweep-13 review, see
    // normalize_date_for_compare()'s `require_current` comment).
    const std::string rut_down =
        normalize_date_for_compare(result.downstream_bytes, preserved_date, &rut_dates_valid);
    const std::string oracle_down = normalize_date_for_compare(
        oracle_downstream, preserved_date, &oracle_dates_valid, /*require_current=*/false);
    const bool dates_valid = rut_dates_valid && oracle_dates_valid;
    const bool upstream_match = result.upstream_bytes == oracle_upstream;
    const bool downstream_match = rut_down == oracle_down;
    const bool match =
        result.exchange_complete && dates_valid && upstream_match && downstream_match;
    std::cerr << (match ? "PASS [self-test rut vs oracle: " : "FAIL [self-test rut vs oracle: ")
              << oracle.name << "]\n";
    if (!result.exchange_complete) {
        std::cerr << "  rut exchange did not complete (" << describe_incomplete_exchange(result)
                  << ")\n";
    }
    if (!dates_valid) {
        std::cerr << "  malformed synthesized Date (not a 29-byte RFC 1123 value): oracle="
                  << (oracle_dates_valid ? "ok" : "invalid")
                  << " rut=" << (rut_dates_valid ? "ok" : "invalid") << "\n";
    }
    if (!upstream_match) {
        std::cerr << "  upstream oracle: \"" << escape_wire_bytes(oracle_upstream) << "\"\n";
        std::cerr << "  upstream rut:    \"" << escape_wire_bytes(result.upstream_bytes) << "\"\n";
    }
    if (!downstream_match) {
        std::cerr << "  downstream oracle: \"" << escape_wire_bytes(oracle_down) << "\"\n";
        std::cerr << "  downstream rut:    \"" << escape_wire_bytes(rut_down) << "\"\n";
    }
    return match;
}

// Round-7 review, "Validate synthesized Date values before normalizing
// them": a `date:` value that is not a well-formed 29-byte RFC 1123 date
// must fail the comparison instead of being replaced by the placeholder
// (which would let `date: garbage` on both sides compare equal), while two
// well-formed but different synthesized dates still normalize to a MATCH and
// the preserved upstream date still passes through untouched.
bool self_test_malformed_date_rejected() {
    bool ok = true;
    // Sweep-13 review, "Validate synthesized Date values before normalizing
    // them": compare_pair_case() below now also requires a LIVE Date to be
    // close to the real clock (normalize_date_for_compare()'s
    // `require_current`, default true), so these fixtures must be
    // real-time-relative rather than arbitrary fixed literals like the
    // pre-sweep-13 "Tue, 01 Jan 2030 ..." -- which is a perfectly
    // well-formed RFC 1123 date (is_rfc1123_http_date() alone still accepts
    // it, exercised directly below), just not one anywhere near "now".
    const time_t self_test_now = time(nullptr);
    const std::string valid =
        format_rfc1123_http_date(rut::test::checked_test_sum<time_t>(self_test_now, 60));
    if (!is_rfc1123_http_date(valid)) {
        std::cerr << "FAIL [self-test malformed date]: a valid RFC 1123 date was rejected\n";
        ok = false;
    }
    if (!is_rfc1123_http_date("Tue, 01 Jan 2030 00:00:00 GMT")) {
        std::cerr << "FAIL [self-test malformed date]: is_rfc1123_http_date() itself must remain "
                     "a pure shape/calendar check, independent of staleness -- it rejected a "
                     "well-formed date far from \"now\"\n";
        ok = false;
    }
    // Round-13 review, "Validate calendar dates before normalization": Feb
    // 29 2028 is a real leap day (2028 % 4 == 0, % 100 != 0) that actually
    // falls on a Tuesday -- both the day-in-month and weekday computations
    // must accept it.
    if (!is_rfc1123_http_date("Tue, 29 Feb 2028 00:00:00 GMT")) {
        std::cerr << "FAIL [self-test malformed date]: a valid leap-day RFC 1123 date (Tue, 29 "
                     "Feb 2028) was rejected\n";
        ok = false;
    }
    for (const char* bad : {"garbage",
                            "",
                            "Xue, 01 Jan 2030 00:00:00 GMT",
                            "Tue; 01 Jan 2030 00:00:00 GMT",
                            "Tue, 00 Jan 2030 00:00:00 GMT",
                            "Tue, 01 Xxx 2030 00:00:00 GMT",
                            "Tue, 01 Jan 20X0 00:00:00 GMT",
                            "Tue, 01 Jan 2030 24:00:00 GMT",
                            "Tue, 01 Jan 2030 00:60:00 GMT",
                            "Tue, 01 Jan 2030 00:00:60 GMT",
                            "Tue, 01 Jan 2030 00:00:00 UTC",
                            "Tue, 01 Jan 2030 00:00:00 GMT ",
                            "<normalized-date>",
                            // Round-13 review, "Validate calendar dates before
                            // normalization": these all have a structurally well-formed
                            // 29-byte shape with every field independently in range, but name
                            // an impossible or mislabeled calendar date -- the exact gap a
                            // per-field-only check missed.
                            //
                            // February never has 31 days, in a leap year or not.
                            "Sun, 31 Feb 2026 12:00:00 GMT",
                            // 2026 is not a leap year (not divisible by 4), so Feb only has 28
                            // days; day 29 is invalid regardless of the weekday token.
                            "Mon, 29 Feb 2026 00:00:00 GMT",
                            // A real, validly-shaped date (Nov 6 1994, day-in-month and every
                            // field in range) that actually falls on a Sunday, mislabeled here
                            // as a Monday.
                            "Mon, 06 Nov 1994 08:49:37 GMT"}) {
        if (is_rfc1123_http_date(bad)) {
            std::cerr << "FAIL [self-test malformed date]: accepted \"" << bad << "\"\n";
            ok = false;
        }
    }

    auto make_pair =
        [](const char* name, const std::string& envoy_date, const std::string& rut_date) {
            PairCaseResult c;
            c.name = name;
            c.asserted = true;
            c.envoy.exchange_complete = c.rut.exchange_complete = true;
            c.envoy.upstream_contacted = c.rut.upstream_contacted = true;
            c.envoy.upstream_contact_count = c.rut.upstream_contact_count = 1;
            c.envoy.upstream_bytes = c.rut.upstream_bytes = "TRACE /trace HTTP/1.1\r\n\r\n";
            c.envoy.downstream_bytes =
                "HTTP/1.1 200 OK\r\ncontent-length: 0\r\ndate: " + envoy_date + "\r\n\r\n";
            c.rut.downstream_bytes =
                "HTTP/1.1 200 OK\r\ncontent-length: 0\r\ndate: " + rut_date + "\r\n\r\n";
            return c;
        };
    // Both sides malformed and byte-identical: must NOT match.
    if (compare_pair_case(make_pair("trace", "garbage", "garbage"))) {
        std::cerr << "FAIL [self-test malformed date]: compare_pair_case matched two identical "
                     "malformed Date values\n";
        ok = false;
    }
    // Only RUT malformed: must not match either.
    if (compare_pair_case(make_pair("trace", valid, "garbage"))) {
        std::cerr << "FAIL [self-test malformed date]: compare_pair_case matched a malformed RUT "
                     "Date against a valid Envoy one\n";
        ok = false;
    }
    // Two well-formed, different (but both current) synthesized dates: the
    // placeholder still hides the unavoidable timestamp difference.
    if (!compare_pair_case(make_pair(
            "trace",
            valid,
            format_rfc1123_http_date(rut::test::checked_test_sum<time_t>(self_test_now, 120))))) {
        std::cerr << "FAIL [self-test malformed date]: compare_pair_case rejected two valid, "
                     "differing synthesized Date values\n";
        ok = false;
    }
    // Sweep-6 review, "Reject an empty synthesized Date value": an
    // empty/whitespace-only `date:` value on a non-preserved case used to
    // equal `preserved_date` (also empty there) by coincidence and skip
    // is_rfc1123_http_date() entirely, so two sides both emitting this
    // malformed value previously matched. Must NOT match now.
    if (compare_pair_case(make_pair("trace", "", ""))) {
        std::cerr << "FAIL [self-test malformed date]: compare_pair_case matched two empty Date "
                     "values on a non-preserved case\n";
        ok = false;
    }
    if (compare_pair_case(make_pair("trace", "   ", "   "))) {
        std::cerr << "FAIL [self-test malformed date]: compare_pair_case matched two "
                     "whitespace-only Date values on a non-preserved case\n";
        ok = false;
    }
    // The preserved upstream date is exempt from validation-and-replacement
    // by name: it passes through verbatim on both sides and still matches.
    if (!compare_pair_case(make_pair("get_upstream_date_server",
                                     "Mon, 01 Jan 2024 00:00:00 GMT",
                                     "Mon, 01 Jan 2024 00:00:00 GMT"))) {
        std::cerr << "FAIL [self-test malformed date]: compare_pair_case rejected the preserved "
                     "upstream Date\n";
        ok = false;
    }
    // The oracle comparison path validates the same way.
    {
        CaseResult r;
        r.name = "trace";
        r.exchange_complete = true;
        r.upstream_bytes = "TRACE /trace HTTP/1.1\r\n\r\n";
        r.downstream_bytes = "HTTP/1.1 200 OK\r\ncontent-length: 0\r\ndate: garbage\r\n\r\n";
        const std::string oracle_down =
            "HTTP/1.1 200 OK\r\ncontent-length: 0\r\ndate: " + valid + "\r\n\r\n";
        const OracleCase oracle{"trace",
                                r.upstream_bytes.data(),
                                r.upstream_bytes.size(),
                                oracle_down.data(),
                                oracle_down.size()};
        if (compare_case_against_oracle(r, oracle)) {
            std::cerr << "FAIL [self-test malformed date]: compare_case_against_oracle accepted a "
                         "malformed RUT Date\n";
            ok = false;
        }
        r.downstream_bytes = "HTTP/1.1 200 OK\r\ncontent-length: 0\r\ndate: " + valid + "\r\n\r\n";
        if (!compare_case_against_oracle(r, oracle)) {
            std::cerr << "FAIL [self-test malformed date]: compare_case_against_oracle rejected a "
                         "valid RUT Date\n";
            ok = false;
        }
    }
    if (ok) std::cerr << "PASS [self-test malformed date]\n";
    return ok;
}

// Sweep-13 review, "Validate synthesized Date values before normalizing
// them": a `date:` value that is syntactically well-formed AND names a real
// calendar date (so is_rfc1123_http_date() alone accepts it) but is wildly
// far from the real clock -- a hard-coded past timestamp, a clock that
// never advanced, ... -- must still be rejected before normalize_date_for_
// compare() replaces it with the shared placeholder; otherwise a live,
// genuinely current Envoy Date and a frozen, wrong RUT Date would both
// collapse to the same placeholder and report a match even though a real
// client received a stale timestamp. "Sun, 06 Nov 1994 08:49:37 GMT" is the
// canonical IMF-fixdate example from RFC 9110 §5.6.7 itself -- a real,
// correctly-labeled historical date, decades stale relative to any current
// clock.
bool self_test_stale_synthesized_date_rejected() {
    bool ok = true;
    constexpr char kStaleDate[] = "Sun, 06 Nov 1994 08:49:37 GMT";
    if (!is_rfc1123_http_date(kStaleDate)) {
        std::cerr << "FAIL [self-test stale date]: the canonical RFC 9110 example date was "
                     "rejected by is_rfc1123_http_date() itself (it must remain purely a "
                     "shape/calendar check, independent of staleness)\n";
        ok = false;
    }
    const time_t now = time(nullptr);
    if (rfc1123_http_date_is_current(kStaleDate, now, kDateStalenessToleranceSeconds)) {
        std::cerr << "FAIL [self-test stale date]: rfc1123_http_date_is_current() accepted a "
                     "date decades outside the tolerance window\n";
        ok = false;
    }
    const std::string live_now = format_rfc1123_http_date(now);
    if (!rfc1123_http_date_is_current(live_now, now, kDateStalenessToleranceSeconds)) {
        std::cerr << "FAIL [self-test stale date]: rfc1123_http_date_is_current() rejected the "
                     "current time itself\n";
        ok = false;
    }

    // End to end, exactly the review's own bug scenario: a live, current
    // Envoy Date compared against RUT's hard-coded 1994 Date must NOT
    // match, even though both are well-formed RFC 1123 dates.
    PairCaseResult c;
    c.name = "trace";
    c.asserted = true;
    c.envoy.exchange_complete = c.rut.exchange_complete = true;
    c.envoy.upstream_contacted = c.rut.upstream_contacted = true;
    c.envoy.upstream_contact_count = c.rut.upstream_contact_count = 1;
    c.envoy.upstream_bytes = c.rut.upstream_bytes = "TRACE /trace HTTP/1.1\r\n\r\n";
    c.envoy.downstream_bytes =
        "HTTP/1.1 200 OK\r\ncontent-length: 0\r\ndate: " + live_now + "\r\n\r\n";
    c.rut.downstream_bytes =
        std::string("HTTP/1.1 200 OK\r\ncontent-length: 0\r\ndate: ") + kStaleDate + "\r\n\r\n";
    if (compare_pair_case(c)) {
        std::cerr << "FAIL [self-test stale date]: compare_pair_case matched a live, current "
                     "Envoy Date against RUT's hard-coded 1994 Date\n";
        ok = false;
    }

    // The oracle comparison path deliberately exempts the FROZEN recorded
    // oracle Date from this staleness check (only the LIVE rut Date must be
    // current): the oracle fixture's own Date is frozen at record time, not
    // synthesized live during this run, so requiring it to also be "close
    // to now" would break every oracle comparison the moment the recording
    // ages past the tolerance window.
    {
        CaseResult r;
        r.name = "trace";
        r.exchange_complete = true;
        r.upstream_bytes = "TRACE /trace HTTP/1.1\r\n\r\n";
        r.downstream_bytes =
            "HTTP/1.1 200 OK\r\ncontent-length: 0\r\ndate: " + live_now + "\r\n\r\n";
        const std::string oracle_down =
            std::string("HTTP/1.1 200 OK\r\ncontent-length: 0\r\ndate: ") + kStaleDate + "\r\n\r\n";
        const OracleCase oracle{"trace",
                                r.upstream_bytes.data(),
                                r.upstream_bytes.size(),
                                oracle_down.data(),
                                oracle_down.size()};
        if (!compare_case_against_oracle(r, oracle)) {
            std::cerr << "FAIL [self-test stale date]: compare_case_against_oracle rejected a "
                         "live, current rut Date against a frozen, decades-old recorded oracle "
                         "Date -- the oracle side must be exempt from the staleness check\n";
            ok = false;
        }
        // But a STALE rut Date compared against that same (exempt) frozen
        // oracle Date must still fail: staleness applies to the LIVE side.
        r.downstream_bytes =
            std::string("HTTP/1.1 200 OK\r\ncontent-length: 0\r\ndate: ") + kStaleDate + "\r\n\r\n";
        if (compare_case_against_oracle(r, oracle)) {
            std::cerr << "FAIL [self-test stale date]: compare_case_against_oracle accepted a "
                         "stale, hard-coded 1994 rut Date\n";
            ok = false;
        }
    }

    if (ok) std::cerr << "PASS [self-test stale date]\n";
    return ok;
}

// Sweep-14 review, "Require the upstream Date to remain preserved":
// get_upstream_date_server's whole point is that the recording upstream's
// literal Date value must reach the client completely unchanged -- Envoy
// and RUT are never supposed to touch it, unlike every other case's Date,
// which both sides ARE expected to synthesize fresh. Before this fix, a
// value other than the preserved literal fell through to the generic
// synthesized-date check and was normalized away whenever it happened to
// also be well-formed and current, so if BOTH sides incorrectly replaced
// the preserved Date with their own live values, both became the same
// <normalized-date> placeholder and the asserted pair still reported
// MATCH -- silently hiding the exact regression this case exists to catch.
bool self_test_preserved_upstream_date_enforced() {
    bool ok = true;
    constexpr char kPreserved[] = "Mon, 01 Jan 2024 00:00:00 GMT";
    const time_t now = time(nullptr);
    const std::string live_now = format_rfc1123_http_date(now);

    auto make_pair = [](const std::string& envoy_date, const std::string& rut_date) {
        PairCaseResult c;
        c.name = "get_upstream_date_server";
        c.asserted = true;
        c.envoy.exchange_complete = c.rut.exchange_complete = true;
        c.envoy.upstream_contacted = c.rut.upstream_contacted = true;
        c.envoy.upstream_contact_count = c.rut.upstream_contact_count = 1;
        c.envoy.upstream_bytes = c.rut.upstream_bytes = "GET /date HTTP/1.1\r\n\r\n";
        c.envoy.downstream_bytes =
            "HTTP/1.1 200 OK\r\ncontent-length: 0\r\ndate: " + envoy_date + "\r\n\r\n";
        c.rut.downstream_bytes =
            "HTTP/1.1 200 OK\r\ncontent-length: 0\r\ndate: " + rut_date + "\r\n\r\n";
        return c;
    };
    // Baseline: both sides forward the exact preserved literal -- must
    // still match (no regression on the common, correct case).
    if (!compare_pair_case(make_pair(kPreserved, kPreserved))) {
        std::cerr << "FAIL [self-test preserved upstream date]: compare_pair_case rejected both "
                     "sides correctly preserving the upstream Date\n";
        ok = false;
    }
    // The actual bug: BOTH sides replace the preserved Date with their own
    // live, current, well-formed values -- different from each other, but
    // each individually valid, exactly what previously normalized to the
    // same placeholder and reported a false MATCH.
    if (compare_pair_case(make_pair(
            live_now, format_rfc1123_http_date(rut::test::checked_test_sum<time_t>(now, 60))))) {
        std::cerr << "FAIL [self-test preserved upstream date]: compare_pair_case matched two "
                     "sides that both incorrectly replaced the preserved upstream Date with "
                     "fresh synthesized values\n";
        ok = false;
    }
    // Only one side replaces it: must not match either.
    if (compare_pair_case(make_pair(kPreserved, live_now))) {
        std::cerr << "FAIL [self-test preserved upstream date]: compare_pair_case matched when "
                     "only RUT replaced the preserved upstream Date\n";
        ok = false;
    }
    if (compare_pair_case(make_pair(live_now, kPreserved))) {
        std::cerr << "FAIL [self-test preserved upstream date]: compare_pair_case matched when "
                     "only Envoy replaced the preserved upstream Date\n";
        ok = false;
    }

    // The oracle comparison path enforces the same invariant.
    {
        CaseResult r;
        r.name = "get_upstream_date_server";
        r.exchange_complete = true;
        r.upstream_bytes = "GET /date HTTP/1.1\r\n\r\n";
        const std::string oracle_down =
            std::string("HTTP/1.1 200 OK\r\ncontent-length: 0\r\ndate: ") + kPreserved + "\r\n\r\n";
        const OracleCase oracle{"get_upstream_date_server",
                                r.upstream_bytes.data(),
                                r.upstream_bytes.size(),
                                oracle_down.data(),
                                oracle_down.size()};
        // RUT correctly preserves it: matches.
        r.downstream_bytes =
            std::string("HTTP/1.1 200 OK\r\ncontent-length: 0\r\ndate: ") + kPreserved + "\r\n\r\n";
        if (!compare_case_against_oracle(r, oracle)) {
            std::cerr << "FAIL [self-test preserved upstream date]: compare_case_against_oracle "
                         "rejected rut correctly preserving the upstream Date\n";
            ok = false;
        }
        // RUT replaces it with its own live, current, well-formed Date:
        // must fail, not normalize.
        r.downstream_bytes =
            "HTTP/1.1 200 OK\r\ncontent-length: 0\r\ndate: " + live_now + "\r\n\r\n";
        if (compare_case_against_oracle(r, oracle)) {
            std::cerr << "FAIL [self-test preserved upstream date]: compare_case_against_oracle "
                         "accepted rut replacing the preserved upstream Date with a fresh "
                         "synthesized value\n";
            ok = false;
        }
    }

    if (ok) std::cerr << "PASS [self-test preserved upstream date]\n";
    return ok;
}

// Sweep-8 review, "Treat ambiguous record-only evidence as non-matching":
// a record-only row marked upstream_ambiguous (a proxy crash, a reuseport
// collision, an upstream-idle timeout, a duplicate contact, or stray
// traffic) must never be displayed as MATCH just because its captured
// bytes and counts happen to agree -- the harness itself does not trust
// that evidence. Constructs exactly that: byte-identical, "matching"
// envoy/rut sides, with the envoy side flagged ambiguous, and confirms
// both compare_pair_case()'s stderr output and write_pair_transcript()'s
// row header say AMBIGUOUS instead of MATCH/"(record-only)".
bool self_test_compare_pair_case_flags_ambiguous_as_non_matching() {
    bool ok = true;

    PairCaseResult c;
    c.name = "connect_authority";  // a real record-only case name
    c.asserted = false;
    c.envoy.exchange_complete = true;
    c.rut.exchange_complete = true;
    c.envoy.upstream_contacted = false;
    c.rut.upstream_contacted = false;
    c.envoy.upstream_contact_count = 0;
    c.rut.upstream_contact_count = 0;
    c.envoy.downstream_bytes = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n";
    c.rut.downstream_bytes = c.envoy.downstream_bytes;  // byte-identical: match would be true
    c.envoy.upstream_ambiguous = true;
    c.envoy.upstream_ambiguous_reason = AmbiguityReason::kProxyCrash;

    std::ostringstream captured;
    std::streambuf* old_cerr_buf = std::cerr.rdbuf(captured.rdbuf());
    compare_pair_case(c);
    std::cerr.rdbuf(old_cerr_buf);

    const std::string output = captured.str();
    if (output.find("MATCH    [") != std::string::npos) {
        std::cerr << "FAIL [self-test compare pair case ambiguous]: printed MATCH for a row "
                     "marked upstream_ambiguous\n";
        ok = false;
    }
    if (output.find("AMBIGUOUS[connect_authority]") == std::string::npos) {
        std::cerr << "FAIL [self-test compare pair case ambiguous]: did not print AMBIGUOUS for "
                     "a row marked upstream_ambiguous; got:\n"
                  << output << "\n";
        ok = false;
    }
    if (output.find(describe_ambiguity_reason(AmbiguityReason::kProxyCrash)) == std::string::npos) {
        std::cerr << "FAIL [self-test compare pair case ambiguous]: AMBIGUOUS line did not name "
                     "the reason\n";
        ok = false;
    }

    TempDir dir("rut-envoy-selftest-ambiguous-transcript");
    if (dir.empty()) {
        std::cerr << "FAIL [self-test compare pair case ambiguous]: could not create temp dir\n";
        ok = false;
    } else {
        const std::string out_path = dir.path() + "/pair_transcript.inc";
        if (!write_pair_transcript(out_path, {c})) {
            std::cerr << "FAIL [self-test compare pair case ambiguous]: write_pair_transcript "
                         "rejected a record-only row\n";
            ok = false;
        } else {
            std::ifstream in(out_path);
            std::stringstream ss;
            ss << in.rdbuf();
            const std::string content = ss.str();
            if (content.find("// connect_authority (record-only, AMBIGUOUS)") ==
                std::string::npos) {
                std::cerr
                    << "FAIL [self-test compare pair case ambiguous]: transcript row header did "
                       "not say AMBIGUOUS; got:\n"
                    << content << "\n";
                ok = false;
            }
        }
    }

    if (ok) std::cerr << "PASS [self-test compare pair case ambiguous]\n";
    return ok;
}

// Round-6-review parity for RUT (PR #694 mirrored onto pair mode's RUT
// launch, launch_rut_with_port_retry() above): a genuine listener-port bind
// collision must be retried on a fresh port rather than reported as a
// failure. allocate_distinct_ports()/allocate_loopback_port() never hand out
// an already-bound port on their own, so nothing in the normal run exercises
// this path -- this test forces the collision deterministically by holding
// the first candidate port bound and listening (without SO_REUSEPORT) for
// the whole first attempt, exactly like another process racing this harness
// for the same ephemeral port would, then releases it once the race window
// (rut's own first bind() attempt) has passed. Needs the real
// `rut`/`rut-envoy-convert` binaries; skipped (not failed) without them,
// same contract as run_self_test_rut_pass() below.
bool self_test_rut_port_retry(const std::string& rut_binary, const std::string& converter_binary) {
    if (rut_binary.empty() || converter_binary.empty()) {
        std::cerr << "NOTE: --self-test rut port retry skipped (pass [rut-binary] "
                     "[rut-envoy-convert-binary] to run it)\n";
        return true;
    }
    TempDir dir("rut-envoy-portretry");
    if (dir.empty()) {
        std::cerr << "FAIL [self-test rut port retry]: could not create temp directory\n";
        return false;
    }
    uint16_t listen_port = 0, upstream_port = 0;
    if (!allocate_distinct_ports({&listen_port, &upstream_port})) {
        std::cerr << "FAIL [self-test rut port retry]: could not allocate loopback ports\n";
        return false;
    }
    const uint16_t first_candidate = listen_port;

    // Pre-bind the first candidate port live and hold it for the duration of
    // rut's exclusive first bind must fail while this socket reserves the
    // candidate port. Deliberately bind-only: leaving it out of LISTEN state
    // makes connect() fail instead of supplying misleading readiness evidence.
    const int held_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (held_fd < 0) {
        std::cerr << "FAIL [self-test rut port retry]: could not create a socket to hold the "
                     "candidate port\n";
        return false;
    }
    sockaddr_in held_addr{};
    held_addr.sin_family = AF_INET;
    held_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    held_addr.sin_port = htons(first_candidate);
    if (bind(held_fd, reinterpret_cast<sockaddr*>(&held_addr), sizeof(held_addr)) != 0) {
        std::cerr << "FAIL [self-test rut port retry]: could not pre-bind the candidate port\n";
        close(held_fd);
        return false;
    }

    RutInstance rut;
    std::string rut_source_path;
    std::string error;
    const bool launched = launch_rut_with_port_retry(dir.path(),
                                                     rut_binary,
                                                     converter_binary,
                                                     &listen_port,
                                                     upstream_port,
                                                     &rut_source_path,
                                                     &rut,
                                                     &error);
    // The race window is over the instant launch_rut_with_port_retry()
    // returns (success or not): release the held port either way.
    close(held_fd);

    bool ok = true;
    if (!launched) {
        std::cerr << "FAIL [self-test rut port retry]: " << error << "\n";
        dump_rut_log(rut.log_path);
        ok = false;
    } else if (listen_port == first_candidate) {
        std::cerr << "FAIL [self-test rut port retry]: rut bound the pre-held port "
                  << first_candidate << " instead of retrying on a fresh one\n";
        ok = false;
    } else {
        std::cerr << "PASS [self-test rut port retry]: retried " << first_candidate << " -> "
                  << listen_port << "\n";
    }
    rut.stop();
    return ok;
}

bool run_self_test_rut_pass(const std::string& rut_binary, const std::string& converter_binary) {
    bool ok = true;
    std::vector<CaseResult> results;  // indices align with kAssertedOracleCases

    // ---- Live recording upstream: every asserted case but connect_failure ----
    {
        TempDir dir("rut-envoy-selftest");
        if (dir.empty()) {
            std::cerr << "FAIL [self-test rut]: could not create temp directory\n";
            return false;
        }
        // Same end-to-end port reservation as run_oracle_milestone_s() /
        // run_pair_milestone_s(): the recording upstream binds and listens
        // right here (allocate_bound_loopback_port()), so no other process
        // can take it before RecordingUpstream::adopt() below takes over.
        BoundPort upstream_bound;
        if (!allocate_bound_loopback_port(&upstream_bound)) {
            std::cerr << "FAIL [self-test rut]: could not allocate a loopback port for the "
                         "recording upstream\n";
            return false;
        }
        const uint16_t upstream_port = upstream_bound.port;
        uint16_t listen_port = 0;
        if (!allocate_distinct_ports({&listen_port})) {
            std::cerr << "FAIL [self-test rut]: could not allocate loopback ports\n";
            close(upstream_bound.fd);
            return false;
        }

        RecordingUpstream upstream;
        const auto all_cases = run1_cases();
        for (const auto& spec : all_cases)
            upstream.set_reply(spec.upstream_path, spec.upstream_reply);
        if (!upstream.adopt(upstream_bound.fd)) {
            std::cerr << "FAIL [self-test rut]: could not start recording upstream\n";
            return false;
        }

        // RUT's own listener port, like Envoy's/RUT's elsewhere in this file,
        // can only be probe-allocated -- retry on a bind collision the same
        // way launch_rut_with_port_retry() does everywhere else.
        RutInstance rut;
        std::string rut_source_path;
        std::string ready_error;
        if (!launch_rut_with_port_retry(dir.path(),
                                        rut_binary,
                                        converter_binary,
                                        &listen_port,
                                        upstream_port,
                                        &rut_source_path,
                                        &rut,
                                        &ready_error)) {
            std::cerr << "FAIL [self-test rut]: " << ready_error << "\n";
            dump_rut_log(rut.log_path);
            upstream.stop();
            return false;
        }
        // The readiness probe launch_rut_with_port_retry() just ran
        // (wait_ready_and_confirm_ownership() -> rut_probe_confirms_ownership())
        // sends an `OPTIONS *` request, which every generated rut config
        // answers locally; it must never reach this live recording upstream
        // (round-8 review, "Verify RUT owns the port before declaring
        // readiness": "The probe must not contact the recording upstream").
        // Check this before running any case, while the upstream has
        // recorded nothing else yet.
        if (!upstream.all_requests().empty()) {
            std::cerr << "FAIL [self-test rut]: the readiness probe contacted the recording "
                         "upstream (expected zero requests before any case runs)\n";
            rut.stop();
            upstream.stop();
            return false;
        }
        std::vector<CaseSpec> live_asserted;
        for (const auto& spec : all_cases)
            if (is_asserted_case(spec.name)) live_asserted.push_back(spec);
        auto live_results = run_case_batch(listen_port, live_asserted);
        const bool rut_stopped_cleanly = rut.stop();
        // Round-19 review, "Wait for upstream quiescence in the RUT oracle
        // self-test": same reasoning as the production asserted phases --
        // stop() only guarantees RUT's own process exited, not that this
        // independent RecordingUpstream has finished recording whatever it
        // already received. Round-21 review, "Reject RUT self-test evidence
        // when upstream idle times out": this self-test asserts on
        // `live_results` exactly like a production asserted phase, so a
        // timeout here must fail it too, via the same fatal helper the
        // production paths use, rather than being silently ignored.
        std::string idle_timeout_error;
        const bool rut_upstream_idle = require_upstream_idle_for_asserted_batch(
            upstream, 2000, "self-test rut asserted", &idle_timeout_error);
        const bool rut_upstream_ok =
            rut_upstream_idle && fill_upstream_bytes(&live_results, live_asserted, upstream);
        upstream.stop();
        if (!rut_stopped_cleanly) {
            std::cerr << "FAIL [self-test rut]: rut exited unexpectedly before teardown ("
                      << rut.unexpected_exit_description << ")\n";
            dump_rut_log(rut.log_path);
            return false;
        }
        if (!rut_upstream_idle) {
            std::cerr << "FAIL [self-test rut]: " << idle_timeout_error << "\n";
            return false;
        }
        if (!rut_upstream_ok) return false;
        for (auto& r : live_results) results.push_back(std::move(r));
    }

    // ---- connect_failure: closed upstream port ----
    {
        TempDir dir("rut-envoy-selftest2");
        if (dir.empty()) {
            std::cerr << "FAIL [self-test rut]: could not create temp directory\n";
            return false;
        }
        uint16_t listen_port = 0;
        if (!allocate_distinct_ports({&listen_port})) {
            std::cerr << "FAIL [self-test rut]: could not allocate loopback ports\n";
            return false;
        }
        // The connect_failure case's "closed" port must stay reserved end to
        // end, exactly like run_pair_milestone_s()'s ClosedPortReservation:
        // allocate_distinct_ports() only probe-binds and immediately
        // releases each port, leaving a window for another process to bind
        // and listen on it before this exchange's connect() attempt below,
        // which would then hit an unrelated listener instead of exercising
        // connection refusal (round-8 review, "Reserve the self-test's
        // connect-failure port").
        BoundPort closed_reserved;
        if (!allocate_reserved_closed_port(&closed_reserved)) {
            std::cerr << "FAIL [self-test rut]: could not allocate the connect_failure case's "
                         "closed port\n";
            return false;
        }
        struct ClosedPortReservation {
            int fd;
            ~ClosedPortReservation() {
                if (fd >= 0) close(fd);
            }
            void release() {
                if (fd >= 0) close(fd);
                fd = -1;
            }
        } closed_reservation{closed_reserved.fd};
        const uint16_t closed_port = closed_reserved.port;
        const std::string bootstrap_path = dir.path() + "/bootstrap.json";
        if (!write_file_mode(bootstrap_path, render_bootstrap(listen_port, closed_port), 0644)) {
            std::cerr << "FAIL [self-test rut]: could not write bootstrap.json\n";
            return false;
        }
        RutInstance rut;
        std::string rut_source_path;
        std::string ready_error;
        if (!launch_rut_with_port_retry(dir.path(),
                                        rut_binary,
                                        converter_binary,
                                        &listen_port,
                                        closed_port,
                                        &rut_source_path,
                                        &rut,
                                        &ready_error)) {
            std::cerr << "FAIL [self-test rut]: " << ready_error << "\n";
            dump_rut_log(rut.log_path);
            return false;
        }
        CaseResult r;
        if (!run_client_case(listen_port, connect_failure_case(), &r))
            std::cerr << "WARN: case connect_failure exchange did not complete cleanly ("
                      << describe_incomplete_exchange(r) << ")\n";
        r.name = "connect_failure";
        // The connect_failure exchange above is done; safe to release now.
        closed_reservation.release();
        if (!rut.stop()) {
            std::cerr << "FAIL [self-test rut]: rut exited unexpectedly before teardown ("
                      << rut.unexpected_exit_description << ")\n";
            dump_rut_log(rut.log_path);
            return false;
        }
        results.push_back(std::move(r));
    }

    for (const auto& oracle : kAssertedOracleCases) {
        const CaseResult* result = find_case(results, oracle.name);
        if (result == nullptr) {
            std::cerr << "FAIL [self-test rut vs oracle: " << oracle.name << "]: case missing\n";
            ok = false;
            continue;
        }
        if (!compare_case_against_oracle(*result, oracle)) ok = false;
    }
    if (ok) std::cerr << "PASS [self-test rut vs oracle]\n";
    return ok;
}

// Parses a chunked transfer-encoding wire body (including optional trailers)
// starting at `body_offset` inside `buf`. Returns:
//   1  when the complete chunked body (ending with `0\r\n` + optional
//      trailers + `\r\n`) is present; sets `*body_end` to the offset just
//      past the terminating `\r\n`.
//   0  when more bytes are needed.
//  -1  on malformed chunk framing.
int scan_chunked_wire_complete(const std::string& buf, size_t body_offset, size_t* body_end) {
    size_t pos = body_offset;
    for (;;) {
        const size_t line_end = buf.find("\r\n", pos);
        if (line_end == std::string::npos) return 0;
        const size_t line_len = rut::test::checked_test_difference<size_t>(line_end, pos);
        std::string size_line = buf.substr(pos, line_len);
        const size_t semi = size_line.find(';');
        if (semi != std::string::npos) size_line = size_line.substr(0, semi);
        if (size_line.empty()) return -1;
        size_t chunk_size = 0;
        for (char c : size_line) {
            int raw_digit = 0;
            size_t digit = 0;
            if (c >= '0' && c <= '9') {
                if (safecpp::sub_overflow(c, '0', &raw_digit) || raw_digit < 0) return -1;
                digit = rut::test::checked_test_integer<size_t>(raw_digit);
            } else if (c >= 'a' && c <= 'f') {
                if (safecpp::sub_overflow(c, 'a', &raw_digit) || raw_digit < 0) return -1;
                digit = rut::test::checked_test_sum<size_t>(
                    rut::test::checked_test_integer<size_t>(raw_digit), 10u);
            } else if (c >= 'A' && c <= 'F') {
                if (safecpp::sub_overflow(c, 'A', &raw_digit) || raw_digit < 0) return -1;
                digit = rut::test::checked_test_sum<size_t>(
                    rut::test::checked_test_integer<size_t>(raw_digit), 10u);
            } else {
                return -1;
            }
            if (safecpp::mul_overflow(chunk_size, size_t{16}, &chunk_size) ||
                !safecpp::try_add_to(&chunk_size, digit))
                return -1;
        }
        pos = rut::test::checked_test_sum<size_t>(line_end, 2u);
        if (chunk_size == 0) {
            // Optional trailer headers terminated by an empty CRLF line.
            for (;;) {
                const size_t tr_end = buf.find("\r\n", pos);
                if (tr_end == std::string::npos) return 0;
                if (tr_end == pos) {
                    *body_end = rut::test::checked_test_sum<size_t>(tr_end, 2u);
                    return 1;
                }
                pos = rut::test::checked_test_sum<size_t>(tr_end, 2u);
            }
        }
        size_t next_pos = 0;
        if (safecpp::add_overflow(pos, chunk_size, &next_pos) ||
            safecpp::add_overflow(next_pos, size_t{2}, &next_pos))
            return -1;
        if (buf.size() < next_pos) return 0;
        const size_t cr_pos = rut::test::checked_test_difference<size_t>(next_pos, 2u);
        const size_t lf_pos = rut::test::checked_test_difference<size_t>(next_pos, 1u);
        if (buf[cr_pos] != '\r' || buf[lf_pos] != '\n') return -1;
        pos = next_pos;
    }
}

// Streaming-capable HTTP/1.1 response reader used by the E1 parity suite
// (supports 204/205/304, chunked transfer encoding with trailers, fixed
// Content-Length, and close-delimited responses while preserving the
// existing read_http_message() contract tested by unit self-tests).
ReadResult read_http_message_streaming(int fd,
                                       bool head_request,
                                       int timeout_ms,
                                       bool client_requested_close) {
    std::string buf;
    const int64_t deadline = deadline_after_ms(timeout_ms);
    char chunk[4096];
    size_t header_end = std::string::npos;
    for (;;) {
        header_end = buf.find("\r\n\r\n");
        if (header_end != std::string::npos) break;
        const int64_t remaining = remaining_until_ms(deadline);
        if (remaining <= 0) return {buf, false, {}};
        pollfd pfd{fd, POLLIN, 0};
        if (poll(&pfd, 1, poll_timeout_ms(remaining)) <= 0) return {buf, false, {}};
        const ssize_t n = recv(fd, chunk, sizeof(chunk), 0);
        if (n <= 0) return {buf, false, {}};
        buf.append(chunk, rut::test::checked_test_integer<size_t>(n));
    }
    const std::string headers = buf.substr(0, header_end);
    std::string cl_value;
    std::string connection_value;
    std::string te_value;
    const bool has_cl = find_header(headers, "Content-Length", &cl_value);
    const bool has_te = find_header(headers, "Transfer-Encoding", &te_value);
    find_header(headers, "Connection", &connection_value);
    std::transform(connection_value.begin(),
                   connection_value.end(),
                   connection_value.begin(),
                   [](unsigned char c) { return std::tolower(c); });
    std::transform(te_value.begin(), te_value.end(), te_value.begin(), [](unsigned char c) {
        return std::tolower(c);
    });
    const bool advertises_close =
        connection_value.find("close") != std::string::npos || client_requested_close;
    const int status_code = parse_response_status_code(headers);
    const size_t body_start = rut::test::checked_test_sum<size_t>(header_end, 4u);
    const bool no_body = head_request || status_code == 204 || status_code == 304 ||
                         (status_code >= 100 && status_code < 200);

    auto verify_post_body = [&](size_t expected_end) -> ReadResult {
        if (buf.size() > expected_end) return {buf, false, "trailing bytes after framed body"};
        if (advertises_close) {
            const int64_t remaining = remaining_until_ms(deadline);
            if (remaining <= 0) return {buf, false, "expected EOF after close"};
            pollfd pfd{fd, POLLIN, 0};
            if (poll(&pfd, 1, poll_timeout_ms(remaining)) <= 0)
                return {buf, false, "timeout waiting for close EOF"};
            const ssize_t n = recv(fd, chunk, sizeof(chunk), 0);
            if (n != 0) return {buf, false, "unexpected data instead of close EOF"};
            return {buf, true, {}};
        }
        const int64_t grace_deadline = deadline_after_ms(kTrailingBytesGraceMs);
        for (;;) {
            const int64_t grace_remaining = remaining_until_ms(grace_deadline);
            if (grace_remaining <= 0) return {buf, true, {}};
            pollfd pfd{fd, POLLIN, 0};
            const int pr = poll(&pfd, 1, poll_timeout_ms(grace_remaining));
            if (pr < 0) {
                if (errno == EINTR) continue;
                return {buf, true, {}};
            }
            if (pr == 0) return {buf, true, {}};
            const ssize_t n = recv(fd, chunk, sizeof(chunk), 0);
            if (n > 0) {
                buf.append(chunk, rut::test::checked_test_integer<size_t>(n));
                return {buf, false, "unexpected trailing bytes on keep-alive"};
            }
            if (n == 0) return {buf, false, kPersistenceMismatchReason};
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
            return {buf, false, kPersistenceMismatchReason};
        }
    };

    if (no_body) return verify_post_body(body_start);

    if (has_te) {
        if (te_value != "chunked") return {buf, false, "unsupported transfer-encoding"};
        for (;;) {
            size_t body_end = 0;
            const int st = scan_chunked_wire_complete(buf, body_start, &body_end);
            if (st < 0) return {buf, false, "malformed chunked response"};
            if (st > 0) return verify_post_body(body_end);
            const int64_t remaining = remaining_until_ms(deadline);
            if (remaining <= 0) return {buf, false, "timeout reading chunked body"};
            pollfd pfd{fd, POLLIN, 0};
            if (poll(&pfd, 1, poll_timeout_ms(remaining)) <= 0)
                return {buf, false, "poll timeout reading chunked body"};
            const ssize_t n = recv(fd, chunk, sizeof(chunk), 0);
            if (n <= 0) return {buf, false, "premature EOF reading chunked body"};
            buf.append(chunk, rut::test::checked_test_integer<size_t>(n));
        }
    }

    if (has_cl) {
        char* end = nullptr;
        const long want = strtol(cl_value.c_str(), &end, 10);
        const size_t content_length = want > 0 ? rut::test::checked_test_integer<size_t>(want) : 0u;
        size_t total = 0;
        if (safecpp::add_overflow(body_start, content_length, &total))
            return {buf, false, "content-length overflow"};
        while (buf.size() < total) {
            const int64_t remaining = remaining_until_ms(deadline);
            if (remaining <= 0) return {buf, false, {}};
            pollfd pfd{fd, POLLIN, 0};
            if (poll(&pfd, 1, poll_timeout_ms(remaining)) <= 0) return {buf, false, {}};
            const ssize_t n = recv(fd, chunk, sizeof(chunk), 0);
            if (n <= 0) return {buf, false, {}};
            buf.append(chunk, rut::test::checked_test_integer<size_t>(n));
        }
        return verify_post_body(total);
    }

    // Close-delimited: read until EOF.
    for (;;) {
        const int64_t remaining = remaining_until_ms(deadline);
        if (remaining <= 0) return {buf, false, "timeout waiting for close-delimited EOF"};
        pollfd pfd{fd, POLLIN, 0};
        if (poll(&pfd, 1, poll_timeout_ms(remaining)) <= 0)
            return {buf, false, "poll timeout waiting for close-delimited EOF"};
        const ssize_t n = recv(fd, chunk, sizeof(chunk), 0);
        if (n == 0) return {buf, true, {}};
        if (n < 0) {
            if (errno == EINTR) continue;
            return {buf, false, "recv error on close-delimited body"};
        }
        buf.append(chunk, rut::test::checked_test_integer<size_t>(n));
    }
}

struct E1ParityCase {
    const char* name;
    std::string client_bytes;
    bool is_head = false;
    bool client_close = false;
    std::string upstream_path;
    std::vector<std::string> upstream_segments;
    bool upstream_close_after = false;
    int upstream_delay_ms = 0;
    bool upstream_reset = false;
    bool expect_clean_eof_without_response = false;
    std::string expect_status_line;
    std::vector<std::string> expect_header_substrings;
    std::vector<std::string> forbid_header_substrings;
    std::string expect_body;
};

std::vector<E1ParityCase> e1_h1_parity_cases() {
    auto get_req = [](const std::string& path, const std::string& extra = "") {
        return "GET " + path + " HTTP/1.1\r\nHost: client.example\r\n" + extra + "\r\n";
    };
    std::vector<E1ParityCase> cases;

    // A. 204 / 205 / 304 bodyless responses (6 cases)
    cases.push_back({"e1_204_no_cl",
                     get_req("/e1/204-nocl"),
                     false,
                     false,
                     "/e1/204-nocl",
                     {"HTTP/1.1 204 Empty\r\nX-Tag: 204\r\n\r\n"},
                     false,
                     0,
                     false,
                     false,
                     "HTTP/1.1 204 No Content\r\n",
                     {"x-tag: 204\r\n", "server: envoy\r\n", "date: "},
                     {"content-length:", "connection: close"},
                     ""});
    cases.push_back({"e1_204_cl_zero_stripped",
                     get_req("/e1/204-cl0"),
                     false,
                     false,
                     "/e1/204-cl0",
                     {"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nX-Zero: 1\r\n\r\n"},
                     false,
                     0,
                     false,
                     false,
                     "HTTP/1.1 204 No Content\r\n",
                     {"x-zero: 1\r\n", "server: envoy\r\n"},
                     {"content-length:", "connection: close"},
                     ""});
    cases.push_back({"e1_205_no_cl",
                     get_req("/e1/205-nocl"),
                     false,
                     false,
                     "/e1/205-nocl",
                     {"HTTP/1.1 205 Reset\r\nX-Reset: 1\r\n\r\n"},
                     false,
                     0,
                     false,
                     false,
                     "HTTP/1.1 205 Reset Content\r\n",
                     {"x-reset: 1\r\n", "server: envoy\r\n", "content-length: 0\r\n"},
                     {"connection: close"},
                     ""});
    cases.push_back({"e1_205_cl_zero",
                     get_req("/e1/205-cl0"),
                     false,
                     false,
                     "/e1/205-cl0",
                     {"HTTP/1.1 205 Reset Content\r\nContent-Length: 0\r\n\r\n"},
                     false,
                     0,
                     false,
                     false,
                     "HTTP/1.1 205 Reset Content\r\n",
                     {"content-length: 0\r\n", "server: envoy\r\n"},
                     {"connection: close"},
                     ""});
    cases.push_back({"e1_304_no_cl",
                     get_req("/e1/304-nocl"),
                     false,
                     false,
                     "/e1/304-nocl",
                     {"HTTP/1.1 304 Cached\r\nETag: \"abc\"\r\n\r\n"},
                     false,
                     0,
                     false,
                     false,
                     "HTTP/1.1 304 Not Modified\r\n",
                     {"etag: \"abc\"\r\n", "server: envoy\r\n"},
                     {"connection: close"},
                     ""});
    cases.push_back({"e1_304_with_metadata_cl",
                     get_req("/e1/304-cl"),
                     false,
                     false,
                     "/e1/304-cl",
                     {"HTTP/1.1 304 Not Modified\r\nETag: \"abc\"\r\nContent-Length: 128\r\n\r\n"},
                     false,
                     0,
                     false,
                     false,
                     "HTTP/1.1 304 Not Modified\r\n",
                     {"etag: \"abc\"\r\n", "content-length: 128\r\n", "server: envoy\r\n"},
                     {"connection: close"},
                     ""});

    // B. Chunked streaming responses & response trailers (6 cases)
    cases.push_back(
        {"e1_chunked_single_coalesced",
         get_req("/e1/chunked-single"),
         false,
         false,
         "/e1/chunked-single",
         {"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
          "Transfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n"},
         false,
         0,
         false,
         false,
         "HTTP/1.1 200 OK\r\n",
         {"content-type: text/plain\r\n", "server: envoy\r\n", "transfer-encoding: chunked\r\n"},
         {"connection: close"},
         "5\r\nhello\r\n0\r\n\r\n"});
    cases.push_back({"e1_chunked_multi_segment_stream",
                     get_req("/e1/chunked-stream"),
                     false,
                     false,
                     "/e1/chunked-stream",
                     {"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
                      "Transfer-Encoding: chunked\r\n\r\n",
                      "6\r\nhello \r\n",
                      "5\r\nworld\r\n",
                      "0\r\n\r\n"},
                     false,
                     10,
                     false,
                     false,
                     "HTTP/1.1 200 OK\r\n",
                     {"content-type: text/plain\r\n", "transfer-encoding: chunked\r\n"},
                     {"connection: close"},
                     "6\r\nhello \r\n5\r\nworld\r\n0\r\n\r\n"});
    cases.push_back({"e1_chunked_empty_body",
                     get_req("/e1/chunked-empty"),
                     false,
                     false,
                     "/e1/chunked-empty",
                     {"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"},
                     false,
                     0,
                     false,
                     false,
                     "HTTP/1.1 200 OK\r\n",
                     {"transfer-encoding: chunked\r\n", "server: envoy\r\n"},
                     {"connection: close"},
                     "0\r\n\r\n"});
    cases.push_back({"e1_chunked_with_trailers_coalesced",
                     get_req("/e1/chunked-trailers"),
                     false,
                     false,
                     "/e1/chunked-trailers",
                     {"HTTP/1.1 200 OK\r\nTrailer: X-Checksum\r\nTransfer-Encoding: chunked\r\n\r\n"
                      "4\r\ndata\r\n0\r\nX-Checksum: deadbeef\r\n\r\n"},
                     false,
                     0,
                     false,
                     false,
                     "HTTP/1.1 200 OK\r\n",
                     {"trailer: X-Checksum\r\n", "transfer-encoding: chunked\r\n"},
                     {"connection: close"},
                     "4\r\ndata\r\n0\r\nX-Checksum: deadbeef\r\n\r\n"});
    cases.push_back({"e1_chunked_with_trailers_streamed",
                     get_req("/e1/chunked-trailers-stream"),
                     false,
                     false,
                     "/e1/chunked-trailers-stream",
                     {"HTTP/1.1 200 OK\r\nTrailer: X-Sig, X-Seq\r\n"
                      "Transfer-Encoding: chunked\r\n\r\n",
                      "3\r\nabc\r\n",
                      "0\r\nX-Sig: ok\r\nX-Seq: 2\r\n\r\n"},
                     false,
                     10,
                     false,
                     false,
                     "HTTP/1.1 200 OK\r\n",
                     {"trailer: X-Sig, X-Seq\r\n", "transfer-encoding: chunked\r\n"},
                     {"connection: close"},
                     "3\r\nabc\r\n0\r\nX-Sig: ok\r\nX-Seq: 2\r\n\r\n"});
    cases.push_back({"e1_chunked_client_close",
                     get_req("/e1/chunked-close", "Connection: close\r\n"),
                     false,
                     true,
                     "/e1/chunked-close",
                     {"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nhi\r\n0\r\n\r\n"},
                     false,
                     0,
                     false,
                     false,
                     "HTTP/1.1 200 OK\r\n",
                     {"transfer-encoding: chunked\r\n", "connection: close\r\n"},
                     {},
                     "2\r\nhi\r\n0\r\n\r\n"});

    // C. 1xx informational responses (4 cases)
    cases.push_back({"e1_interim_100_coalesced",
                     get_req("/e1/100-coalesced"),
                     false,
                     false,
                     "/e1/100-coalesced",
                     {"HTTP/1.1 100 Continue\r\n\r\n"
                      "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"},
                     false,
                     0,
                     false,
                     false,
                     "HTTP/1.1 200 OK\r\n",
                     {"content-length: 2\r\n", "server: envoy\r\n"},
                     {"100 Continue", "connection: close"},
                     "ok"});
    cases.push_back(
        {"e1_interim_100_separate_segment",
         get_req("/e1/100-split"),
         false,
         false,
         "/e1/100-split",
         {"HTTP/1.1 100 Continue\r\n\r\n", "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ndone"},
         false,
         10,
         false,
         false,
         "HTTP/1.1 200 OK\r\n",
         {"content-length: 4\r\n", "server: envoy\r\n"},
         {"100 Continue", "connection: close"},
         "done"});
    cases.push_back({"e1_interim_103_early_hints",
                     get_req("/e1/103-hints"),
                     false,
                     false,
                     "/e1/103-hints",
                     {"HTTP/1.1 103 Early Hints\r\nLink: </app.css>; rel=preload\r\n\r\n",
                      "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nhi!"},
                     false,
                     10,
                     false,
                     false,
                     "HTTP/1.1 200 OK\r\n",
                     {"content-length: 3\r\n", "server: envoy\r\n"},
                     {"103 Early Hints", "connection: close"},
                     "hi!"});
    cases.push_back({"e1_interim_102_then_chunked",
                     get_req("/e1/102-chunked"),
                     false,
                     false,
                     "/e1/102-chunked",
                     {"HTTP/1.1 102 Processing\r\n\r\n",
                      "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
                      "3\r\nyes\r\n0\r\n\r\n"},
                     false,
                     10,
                     false,
                     false,
                     "HTTP/1.1 200 OK\r\n",
                     {"transfer-encoding: chunked\r\n", "server: envoy\r\n"},
                     {"102 Processing", "connection: close"},
                     "3\r\nyes\r\n0\r\n\r\n"});

    // D. Close-delimited responses (2 cases)
    cases.push_back({"e1_close_delimited_body",
                     get_req("/e1/close-delimited"),
                     false,
                     false,
                     "/e1/close-delimited",
                     {"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nstreamed-until-eof"},
                     true,
                     0,
                     false,
                     false,
                     "HTTP/1.1 200 OK\r\n",
                     {"content-type: text/plain\r\n", "connection: close\r\n", "server: envoy\r\n"},
                     {"content-length:", "transfer-encoding:"},
                     "streamed-until-eof"});
    cases.push_back({"e1_close_delimited_multi_segment",
                     get_req("/e1/close-delimited-split"),
                     false,
                     false,
                     "/e1/close-delimited-split",
                     {"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n", "part1-", "part2"},
                     true,
                     10,
                     false,
                     false,
                     "HTTP/1.1 200 OK\r\n",
                     {"content-type: text/plain\r\n", "connection: close\r\n"},
                     {"content-length:", "transfer-encoding:"},
                     "part1-part2"});

    // E. Duplicate headers, OWS trimming, hop-by-hop stripping & canonical reasons (5 cases)
    cases.push_back({"e1_resp_ows_trimmed",
                     get_req("/e1/ows"),
                     false,
                     false,
                     "/e1/ows",
                     {"HTTP/1.1 200 OK\r\nX-Padded: \t val \t \r\nContent-Length: 1\r\n\r\nx"},
                     false,
                     0,
                     false,
                     false,
                     "HTTP/1.1 200 OK\r\n",
                     {"x-padded: val\r\n", "content-length: 1\r\n"},
                     {"x-padded: \t"},
                     "x"});
    cases.push_back({"e1_resp_duplicate_custom_headers",
                     get_req("/e1/dup-custom"),
                     false,
                     false,
                     "/e1/dup-custom",
                     {"HTTP/1.1 200 OK\r\nSet-Cookie: a=1\r\nSet-Cookie: b=2\r\n"
                      "X-Multi: 1\r\nX-Multi: 2\r\nContent-Length: 2\r\n\r\nok"},
                     false,
                     0,
                     false,
                     false,
                     "HTTP/1.1 200 OK\r\n",
                     {"set-cookie: a=1\r\nset-cookie: b=2\r\nx-multi: 1\r\nx-multi: 2\r\n"},
                     {},
                     "ok"});
    cases.push_back({"e1_resp_hop_by_hop_stripped",
                     get_req("/e1/resp-hop"),
                     false,
                     false,
                     "/e1/resp-hop",
                     {"HTTP/1.1 200 OK\r\nConnection: keep-alive\r\nKeep-Alive: timeout=5\r\n"
                      "Proxy-Connection: keep-alive\r\nUpgrade: h2c\r\nX-Keep: yes\r\n"
                      "Content-Length: 2\r\n\r\nok"},
                     false,
                     0,
                     false,
                     false,
                     "HTTP/1.1 200 OK\r\n",
                     {"x-keep: yes\r\n", "content-length: 2\r\n"},
                     {"keep-alive:", "proxy-connection:", "upgrade:", "connection:"},
                     "ok"});
    cases.push_back({"e1_resp_server_overwrite_and_dedup",
                     get_req("/e1/server-dup"),
                     false,
                     false,
                     "/e1/server-dup",
                     {"HTTP/1.1 200 OK\r\nServer: origin-a\r\nX-Mid: 1\r\nServer: origin-b\r\n"
                      "Content-Length: 2\r\n\r\nok"},
                     false,
                     0,
                     false,
                     false,
                     "HTTP/1.1 200 OK\r\n",
                     {"server: envoy\r\nx-mid: 1\r\n"},
                     {"origin-a", "origin-b"},
                     "ok"});
    cases.push_back({"e1_resp_canonical_status_422",
                     get_req("/e1/status-422"),
                     false,
                     false,
                     "/e1/status-422",
                     {"HTTP/1.1 422 Custom Reason\r\nContent-Length: 3\r\n\r\nerr"},
                     false,
                     0,
                     false,
                     false,
                     "HTTP/1.1 422 Unprocessable Entity\r\n",
                     {"content-length: 3\r\n", "server: envoy\r\n"},
                     {"Custom Reason"},
                     "err"});

    // F. Error status codes & fail-closed protocol violations (4 cases)
    cases.push_back({"e1_upstream_invalid_te_502",
                     get_req("/e1/bad-te"),
                     false,
                     false,
                     "/e1/bad-te",
                     {"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\nContent-Length: 2\r\n\r\nhi"},
                     false,
                     0,
                     false,
                     false,
                     "HTTP/1.1 502 Bad Gateway\r\n",
                     {"Connection: close\r\n"},
                     {},
                     "Bad Gateway"});
    cases.push_back({"e1_upstream_te_plus_cl_502",
                     get_req("/e1/te-cl"),
                     false,
                     false,
                     "/e1/te-cl",
                     {"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n"
                      "5\r\nhello\r\n0\r\n\r\n"},
                     false,
                     0,
                     false,
                     false,
                     "HTTP/1.1 502 Bad Gateway\r\n",
                     {"Connection: close\r\n"},
                     {},
                     "Bad Gateway"});
    cases.push_back({"e1_upstream_malformed_chunk_502",
                     get_req("/e1/bad-chunk"),
                     false,
                     false,
                     "/e1/bad-chunk",
                     {"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nZZZZ\r\nhello\r\n"},
                     false,
                     0,
                     false,
                     false,
                     "HTTP/1.1 502 Bad Gateway\r\n",
                     {"Connection: close\r\n"},
                     {},
                     "Bad Gateway"});
    cases.push_back({"e1_upstream_reset_before_headers",
                     get_req("/e1/reset"),
                     false,
                     false,
                     "/e1/reset",
                     {},
                     true,
                     0,
                     true,
                     true,
                     "",
                     {},
                     {},
                     ""});

    // G. >64 headers (96 headers, within Envoy's default 100-header cap and Rut's 128 cap)
    {
        std::string req_96 = "GET /e1/req-96-headers HTTP/1.1\r\nHost: 127.0.0.1\r\n";
        for (const auto i : ::safecpp::checked_index_range<95>::constant<95>()) {
            req_96 += "X-Req-H" + std::to_string(i.to_u64()) + ": v\r\n";
        }
        req_96 += "\r\n";
        cases.push_back({"e1_req_96_headers",
                         req_96,
                         false,
                         false,
                         "/e1/req-96-headers",
                         {"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"},
                         false,
                         0,
                         false,
                         false,
                         "HTTP/1.1 200 OK\r\n",
                         {"content-length: 2\r\n", "server: envoy\r\n"},
                         {},
                         "ok"});
    }
    {
        std::string resp_96 = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n";
        for (const auto i : ::safecpp::checked_index_range<95>::constant<95>()) {
            resp_96 += "X-Resp-H" + std::to_string(i.to_u64()) + ": v\r\n";
        }
        resp_96 += "\r\nok";
        cases.push_back({"e1_resp_96_headers",
                         get_req("/e1/resp-96-headers"),
                         false,
                         false,
                         "/e1/resp-96-headers",
                         {resp_96},
                         false,
                         0,
                         false,
                         false,
                         "HTTP/1.1 200 OK\r\n",
                         {"x-resp-h0: v\r\n",
                          "x-resp-h94: v\r\n",
                          "content-length: 2\r\n",
                          "server: envoy\r\n"},
                         {},
                         "ok"});
    }

    return cases;
}

bool run_e1_h1_parity_for_backend(const std::string& rut_binary,
                                  const std::string& converter_binary,
                                  const std::string& backend) {
    const std::string dir_prefix = "rut-e1-h1-" + backend;
    TempDir dir(dir_prefix.c_str());
    if (dir.empty()) {
        std::cerr << "FAIL [e1-h1-" << backend << "]: could not create temp directory\n";
        return false;
    }
    BoundPort upstream_bound;
    if (!allocate_bound_loopback_port(&upstream_bound)) {
        std::cerr << "FAIL [e1-h1-" << backend << "]: could not allocate upstream port\n";
        return false;
    }
    const uint16_t upstream_port = upstream_bound.port;
    uint16_t listen_port = 0;
    if (!allocate_distinct_ports({&listen_port})) {
        close(upstream_bound.fd);
        std::cerr << "FAIL [e1-h1-" << backend << "]: could not allocate listen port\n";
        return false;
    }

    RecordingUpstream upstream;
    const auto cases = e1_h1_parity_cases();
    for (const auto& c : cases) {
        if (c.upstream_reset) {
            upstream.set_reset_path(c.upstream_path);
        } else {
            upstream.set_reply_segments(
                c.upstream_path, c.upstream_segments, c.upstream_close_after, c.upstream_delay_ms);
        }
    }
    if (!upstream.adopt(upstream_bound.fd)) {
        close(upstream_bound.fd);
        std::cerr << "FAIL [e1-h1-" << backend << "]: could not start recording upstream\n";
        return false;
    }

    RutInstance rut;
    std::string rut_source_path;
    std::string ready_error;
    if (!launch_rut_with_port_retry(dir.path(),
                                    rut_binary,
                                    converter_binary,
                                    &listen_port,
                                    upstream_port,
                                    &rut_source_path,
                                    &rut,
                                    &ready_error,
                                    kBootstrapTemplate,
                                    "",
                                    backend)) {
        // On kernels where io_uring is disabled/restricted, skip io_uring
        // cleanly while still requiring epoll to pass.
        if (backend == "io_uring") {
            std::ifstream log_in(rut.log_path);
            std::stringstream ss;
            ss << log_in.rdbuf();
            const std::string log_text = ss.str();
            if (log_text.find("io_uring is unavailable") != std::string::npos ||
                log_text.find("io_uring startup initialization failed") != std::string::npos) {
                std::cerr << "NOTE [e1-h1-io_uring]: io_uring unavailable on this host, skipping\n";
                upstream.stop();
                return true;
            }
        }
        std::cerr << "FAIL [e1-h1-" << backend << "]: " << ready_error << "\n";
        dump_rut_log(rut.log_path);
        upstream.stop();
        return false;
    }

    bool ok = true;
    for (const auto& c : cases) {
        const int fd = connect_with_timeout(listen_port, kClientTimeoutMs);
        if (fd < 0) {
            std::cerr << "FAIL [e1-h1-" << backend << " " << c.name << "]: connect failed\n";
            ok = false;
            continue;
        }
        if (!send_all(fd, c.client_bytes)) {
            std::cerr << "FAIL [e1-h1-" << backend << " " << c.name << "]: send failed\n";
            close(fd);
            ok = false;
            continue;
        }
        if (c.expect_clean_eof_without_response) {
            const ReadResult rr =
                read_http_message_streaming(fd, c.is_head, kClientTimeoutMs, c.client_close);
            close(fd);
            if (rr.complete || !rr.bytes.empty()) {
                std::cerr << "FAIL [e1-h1-" << backend << " " << c.name
                          << "]: expected empty close on upstream reset, got: " << rr.bytes << "\n";
                ok = false;
            }
            continue;
        }
        const ReadResult rr =
            read_http_message_streaming(fd, c.is_head, kClientTimeoutMs, c.client_close);
        // For unlengthened 205 responses, verify that a standard RFC 9112
        // keep-alive client can immediately reuse the same socket for a
        // follow-up request without hanging for EOF.
        bool followup_ok = true;
        if (std::string(c.name) == "e1_205_no_cl" && rr.complete) {
            const std::string followup_req = "GET /e1/ows HTTP/1.1\r\nHost: client.example\r\n\r\n";
            if (!send_all(fd, followup_req)) {
                followup_ok = false;
            } else {
                const ReadResult followup_rr =
                    read_http_message_streaming(fd, false, kClientTimeoutMs, false);
                followup_ok = followup_rr.complete &&
                              followup_rr.bytes.find("HTTP/1.1 200 OK\r\n") == 0 &&
                              followup_rr.bytes.find("x-padded: val\r\n") != std::string::npos;
            }
            if (!followup_ok) {
                std::cerr << "FAIL [e1-h1-local-" << backend
                          << " e1_205_no_cl]: keep-alive reuse after 205 failed\n";
                ok = false;
            }
        }
        close(fd);
        if (!rr.complete) {
            std::cerr << "FAIL [e1-h1-" << backend << " " << c.name << "]: incomplete response ("
                      << rr.reason << "), bytes=" << rr.bytes << "\n";
            ok = false;
            continue;
        }
        const size_t hdr_end = rr.bytes.find("\r\n\r\n");
        if (hdr_end == std::string::npos) {
            std::cerr << "FAIL [e1-h1-" << backend << " " << c.name << "]: missing header end\n";
            ok = false;
            continue;
        }
        const std::string hdrs =
            rr.bytes.substr(0, rut::test::checked_test_sum<size_t>(hdr_end, 2u));
        const std::string body = rr.bytes.substr(rut::test::checked_test_sum<size_t>(hdr_end, 4u));
        bool case_ok = true;
        if (hdrs.find(c.expect_status_line) != 0) {
            std::cerr << "FAIL [e1-h1-" << backend << " " << c.name << "]: status line mismatch\n"
                      << "  got: " << hdrs << "\n";
            case_ok = false;
        }
        for (const auto& sub : c.expect_header_substrings) {
            if (hdrs.find(sub) == std::string::npos) {
                std::cerr << "FAIL [e1-h1-" << backend << " " << c.name
                          << "]: missing header substring '" << sub << "'\n"
                          << "  headers: " << hdrs << "\n";
                case_ok = false;
            }
        }
        for (const auto& sub : c.forbid_header_substrings) {
            if (hdrs.find(sub) != std::string::npos) {
                std::cerr << "FAIL [e1-h1-" << backend << " " << c.name
                          << "]: forbidden header substring '" << sub << "' present\n"
                          << "  headers: " << hdrs << "\n";
                case_ok = false;
            }
        }
        if (body != c.expect_body) {
            std::cerr << "FAIL [e1-h1-" << backend << " " << c.name << "]: body mismatch\n"
                      << "  expected(" << c.expect_body.size() << "): " << c.expect_body << "\n"
                      << "  got(" << body.size() << "): " << body << "\n";
            case_ok = false;
        }
        ok &= case_ok;
    }

    const bool rut_stopped = rut.stop();
    const bool idle = upstream.wait_idle(2000);
    upstream.stop();
    if (!rut_stopped) {
        std::cerr << "FAIL [e1-h1-" << backend << "]: rut exited unexpectedly ("
                  << rut.unexpected_exit_description << ")\n";
        dump_rut_log(rut.log_path);
        ok = false;
    }
    if (!idle) {
        std::cerr << "FAIL [e1-h1-" << backend << "]: upstream did not quiesce\n";
        ok = false;
    }
    if (ok) {
        std::cerr << "PASS [e1-h1-local-regression-" << backend << "] (" << cases.size()
                  << " Rut local cases)\n";
    }
    return ok;
}

bool run_e1_h1_parity_suite(const std::string& rut_binary, const std::string& converter_binary) {
    bool ok = true;
    ok &= run_e1_h1_parity_for_backend(rut_binary, converter_binary, "epoll");
    ok &= run_e1_h1_parity_for_backend(rut_binary, converter_binary, "io_uring");
    return ok;
}

int run_self_test(const std::string& rut_binary, const std::string& converter_binary) {
    bool ok = true;
    ok &= self_test_remove_stale_transcript();
    ok &= self_test_escaping();
    ok &= self_test_recording_upstream();
    ok &= self_test_wait_idle_synchronizes_with_pending_accept();
    ok &= self_test_wait_idle_drains_backlog_itself();
    ok &= self_test_wait_idle_redrains_after_eagain();
    ok &= self_test_wait_idle_redrains_after_active_handler();
    ok &= self_test_wait_idle_fails_on_relentless_arrivals();
    ok &= self_test_require_upstream_idle_for_asserted_batch();
    ok &= self_test_quiesce_after_record_only_idle_timeout();
    ok &= self_test_record_only_crash_reason_precedence();
    ok &= self_test_record_only_crash_reason_precedence_over_reuseport();
    ok &= self_test_transcript_write_failure_unlinks_destination();
    ok &= self_test_partial_exchange_rejection();
    ok &= self_test_ambiguity_reason_note_text();
    ok &= self_test_fake_listener_unblocks_on_shutdown();
    ok &= self_test_argv_builder();
    ok &= self_test_allocate_distinct_ports_exhaustion();
    ok &= self_test_envoy_log_confirms_listener();
    ok &= self_test_wait_ready_ownership();
    ok &= self_test_temp_dir_cleanup();
    ok &= self_test_leak_check_honors_keep_tmp();
    ok &= self_test_no_binary_self_test_leaves_no_temp_dirs();
    ok &= self_test_envoy_instance_skips_docker_when_unlaunched();
    ok &= self_test_envoy_instance_cleans_up_after_readiness_reaps_docker();
    ok &= self_test_docker_rm_failure_preserves_launched();
    ok &= self_test_docker_rm_rides_out_autoremove_race();
    ok &= self_test_docker_cleanup_failure_blocks_retry();
    ok &= self_test_record_only_docker_cleanup_failure_fails_closed();
    ok &= self_test_rut_wait_ready_ownership();
    ok &= self_test_rut_log_confirms_listener();
    ok &= self_test_count_listeners_on_port();
    ok &= self_test_count_listeners_on_port_live_reuseport();
    ok &= self_test_reserved_closed_port();
    ok &= self_test_duplicate_upstream_rejected();
    ok &= self_test_duplicate_upstream_record_only_not_fatal();
    ok &= self_test_unexpected_upstream_path_rejected();
    ok &= self_test_unexpected_upstream_path_record_only_not_fatal();
    ok &= self_test_unexpected_upstream_path_ignores_asserted_local_case();
    ok &= self_test_unexpected_upstream_path_rejected_even_with_all_contacts();
    ok &= self_test_oracle_rejects_unlisted_upstream_traffic();
    ok &= self_test_unexpected_upstream_path_record_only_not_fatal_even_with_all_contacts();
    ok &= self_test_record_only_misroute_isolated_by_batch();
    ok &= self_test_rut_early_exit_detected();
    ok &= self_test_rut_stop_requires_delivered_signal();
    ok &= self_test_rut_stop_verifies_exit_status();
    ok &= self_test_stop_rejects_unreaped_status_under_sigchld_ignore();
    ok &= self_test_stop_echild_precheck_no_signal();
    ok &= self_test_pair_both_failed_rejected();
    ok &= self_test_pair_unexercised_forwarding_rejected();
    ok &= self_test_pair_exempt_cases_zero_contact_matches();
    ok &= self_test_pair_exempt_cases_nonzero_contact_rejected();
    ok &= self_test_pair_record_only_crash_is_a_note();
    ok &= self_test_pair_isolated_instances_crash_classification();
    ok &= self_test_asserted_phase_delayed_teardown_request_is_fatal();
    ok &= self_test_accept_unblocks_on_shutdown_close();
    ok &= self_test_head_body_detected();
    ok &= self_test_head_body_buffered_with_headers_rejected();
    ok &= self_test_head_grace_reset_detected();
    ok &= self_test_body_framing_decision_table();
    ok &= self_test_status_forbidden_body_rejected();
    ok &= self_test_transfer_encoding_rejected();
    ok &= self_test_implicit_close_delimited_reads_to_eof();
    ok &= self_test_persistent_trailing_bytes_detected();
    ok &= self_test_envoy_early_exit_detected();
    ok &= self_test_envoy_stop_verifies_exit_status();
    ok &= self_test_envoy_stop_rejects_unreaped_status_under_sigchld_ignore();
    ok &= self_test_capture_and_docker_rm_reject_unreaped_status_under_sigchld_ignore();
    ok &= self_test_malformed_date_rejected();
    ok &= self_test_stale_synthesized_date_rejected();
    ok &= self_test_preserved_upstream_date_enforced();
    ok &= self_test_compare_pair_case_flags_ambiguous_as_non_matching();
    ok &= self_test_rut_port_retry(rut_binary, converter_binary);
    if (!rut_binary.empty() && !converter_binary.empty()) {
        ok &= run_self_test_rut_pass(rut_binary, converter_binary);
        ok &= run_e1_h1_parity_suite(rut_binary, converter_binary);
    } else {
        std::cerr << "NOTE: --self-test RUT pass skipped (pass [rut-binary] "
                     "[rut-envoy-convert-binary] to run it)\n";
    }
    return ok ? 0 : 1;
}

// Real process tests for native segment routing and helper-emitted ordered
// routing. Distinct live upstreams make a wrong route externally observable.
int run_route_boundaries(const std::string& rut_binary,
                         const std::string& converter_binary,
                         bool pair) {
    if (pair) {
        const std::string missing = check_docker_prerequisites();
        if (!missing.empty()) return missing_prerequisite(missing);
    }
    TempDir dir("rut-route-boundaries");
    uint16_t listen_port = 0;
    if (dir.empty() || !allocate_loopback_port(&listen_port)) return 1;
    std::string error, source_path;

    // Native DSL must retain segment-prefix semantics without a helper.
    if (!pair) {
        const std::string source =
            "listen 127.0.0.1:%LISTEN_PORT%\n"
            "route GET \"/\" { return 200 }\n"
            "route GET \"/api\" { return 201 }\n"
            "route GET \"/api/v1\" { return 202 }\n"
            // The shared launch helper probes OPTIONS * for this local reply.
            "unmatched { return local_response({ version: .http11, status: 404, "
            "reason: \"Not Found\", server: \"envoy\", date: .current, "
            "connection: .request, connection_header: .closeOnly, "
            "header_names: .lowercase, header_order: .dateServerLength, "
            "head_mode: .suppressBody, body: b\"\" }) }\n";
        RutInstance rut;
        if (!launch_rut_with_port_retry(dir.path(),
                                        rut_binary,
                                        converter_binary,
                                        &listen_port,
                                        1,
                                        &source_path,
                                        &rut,
                                        &error,
                                        kBootstrapTemplate,
                                        source)) {
            std::cerr << "FAIL native route launch: " << error << "\n";
            dump_log(rut.log_path);
            return 1;
        }
        bool ok = true;
        const std::pair<const char*, int> cases[] = {{"/", 200},
                                                     {"/api", 201},
                                                     {"/api/", 201},
                                                     {"/api/x", 201},
                                                     {"/apifoo", 200},
                                                     {"/api/v1", 202},
                                                     {"/api/v1x", 201},
                                                     {"/api/v1/x", 202},
                                                     {"/apifoo?q=1", 200}};
        for (const auto& c : cases) {
            CaseSpec spec{
                c.first,
                std::string("GET ") + c.first + " HTTP/1.1\r\nHost: client.example\r\n\r\n",
                false,
                "",
                ""};
            CaseResult result;
            bool matched =
                run_client_case(listen_port, spec, &result) &&
                result.downstream_bytes.rfind("HTTP/1.1 " + std::to_string(c.second) + " ", 0) == 0;
            std::cerr << (matched ? "MATCH native " : "FAIL native ") << c.first << "\n";
            ok &= matched;
        }
        ok &= rut.stop();
        if (!ok || !wait_port_closed(listen_port, 5000)) return 1;
    }

    RecordingUpstream upstreams[2];
    uint16_t upstream_ports[2]{};
    for (const auto i : ::safecpp::checked_index_range<2>::constant<2>()) {
        BoundPort bound;
        if (!allocate_bound_loopback_port(&bound)) return 1;
        upstream_ports[i.index()] = bound.port;
        if (!upstreams[i.index()].adopt(bound.fd)) {
            close(bound.fd);
            return 1;
        }
    }
    std::string bootstrap = kBootstrapTemplate;
    const std::string old_route =
        R"({"match": {"prefix": "/"}, "route": {"cluster": "backend", "timeout": "0s"}})";
    const std::string routes =
        R"({"match":{"path":"/api"},"route":{"cluster":"api","timeout":"0s"}},)"
        R"({"match":{"prefix":"/api/"},"route":{"cluster":"api","timeout":"0s"}},)"
        R"({"match":{"path":"/apix"},"route":{"cluster":"api","timeout":"0s"}},)" +
        old_route;
    replace_all(&bootstrap, old_route, routes);
    constexpr char clusters[] = "\"clusters\": [";
    const size_t cluster_offset = bootstrap.find(clusters);
    if (cluster_offset == std::string::npos) return 1;
    const size_t cluster_start =
        rut::test::checked_test_sum<size_t>(cluster_offset, sizeof(clusters) - 1);
    const std::string api_cluster =
        R"({"name":"api","type":"STATIC","connect_timeout":"5s","load_assignment":{"cluster_name":"api","endpoints":[{"lb_endpoints":[{"endpoint":{"address":{"socket_address":{"address":"127.0.0.1","port_value":)" +
        std::to_string(upstream_ports[1]) + R"(}}}}]}]}},)";
    bootstrap.insert(cluster_start, api_cluster);

    const std::pair<const char*, int> paths[] = {{"/", 0},
                                                 {"/api", 1},
                                                 {"/api/", 1},
                                                 {"/api/x", 1},
                                                 {"/apifoo", 0},
                                                 {"/apix", 1},
                                                 {"/apixyz", 0},
                                                 {"/api?q=1", 1}};
    std::vector<CaseSpec> cases;
    for (const auto& p : paths) {
        std::string path = p.first;
        path = path.substr(0, path.find('?'));
        for (const auto i : ::safecpp::checked_index_range<2>::constant<2>()) {
            upstreams[i.index()].set_reply(
                path, "HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\n" + std::to_string(i.to<int>()));
        }
        cases.push_back(
            {p.first,
             std::string("GET ") + p.first + " HTTP/1.1\r\nHost: client.example\r\n\r\n",
             false,
             path,
             ""});
    }
    std::vector<CaseResult> envoy_results;
    // Each side runs the identical case order. Compare complete per-upstream
    // request logs as well as downstream bytes; a shared wrong route cannot pass.
    std::map<std::string, std::vector<std::string>> envoy_requests[2];
    for (auto side = ::rut::checked_loop_start<INT32_MAX + 1LL>(pair ? 0 : 1); side < 2; ++side) {
        EnvoyInstance envoy;
        RutInstance rut;
        bool launched = side == 0 ? launch_envoy_with_port_retry(dir.path(),
                                                                 "route-boundaries",
                                                                 &listen_port,
                                                                 upstream_ports[0],
                                                                 &envoy,
                                                                 &error,
                                                                 bootstrap)
                                  : launch_rut_with_port_retry(dir.path(),
                                                               rut_binary,
                                                               converter_binary,
                                                               &listen_port,
                                                               upstream_ports[0],
                                                               &source_path,
                                                               &rut,
                                                               &error,
                                                               bootstrap);
        if (!launched) {
            std::cerr << "FAIL route launch: " << error << "\n";
            dump_log(side == 0 ? envoy.log_path : rut.log_path);
            return 1;
        }
        auto results = run_case_batch(listen_port, cases);
        bool ok = side != 0 ||
                  check_no_reuseport_collision_after_batch(listen_port, kEnvoyContainerUid).empty();
        ok &= side == 0 ? envoy.stop() : rut.stop();
        for (auto& upstream : upstreams) ok &= upstream.wait_idle(2000);
        if (!ok || !wait_port_closed(listen_port, 5000)) return 1;
        for (::safecpp::range_int<0> i; i < results.size(); ++i) {
            const auto& result = results[i.index()];
            const size_t end = result.downstream_bytes.find("\r\n\r\n");
            bool matched = result.exchange_complete && end != std::string::npos &&
                           result.downstream_bytes.rfind("HTTP/1.1 200 ", 0) == 0 &&
                           result.downstream_bytes.substr(rut::test::checked_test_sum<size_t>(
                               end, 4u)) == std::to_string(paths[i.index()].second);
            if (pair && side == 1) {
                bool envoy_date_valid = true, rut_date_valid = true;
                matched &= normalize_date_for_compare(
                               envoy_results[i.index()].downstream_bytes, "", &envoy_date_valid) ==
                           normalize_date_for_compare(result.downstream_bytes, "", &rut_date_valid);
                matched &= envoy_date_valid && rut_date_valid;
            }
            std::cerr << (matched ? "MATCH " : "FAIL ") << (side == 0 ? "Envoy " : "Rut ")
                      << paths[i.index()].first << "\n";
            ok &= matched;
        }
        for (const auto endpoint : ::safecpp::checked_index_range<2>::constant<2>()) {
            const auto requests = upstreams[endpoint.index()].all_requests();
            std::map<std::string, size_t> expected;
            for (::safecpp::range_int<0> i; i < cases.size(); ++i)
                if (paths[i.index()].second == endpoint.to<int>())
                    rut::test::add_test_count(expected[cases[i.index()].upstream_path]);
            ok &= requests.size() == expected.size();
            for (const auto& entry : expected) {
                auto found = requests.find(entry.first);
                ok &= found != requests.end() && found->second.size() == entry.second;
            }
            if (side == 0)
                envoy_requests[endpoint.index()] = requests;
            else if (pair)
                ok &= requests == envoy_requests[endpoint.index()];
            upstreams[endpoint.index()].clear_requests();
        }
        if (!ok) {
            std::cerr << "FAIL route boundary evidence\n";
            return 1;
        }
        if (side == 0) envoy_results = std::move(results);
    }
    return 0;
}

}  // namespace

int main(int argc, char** argv) {
    signal(SIGPIPE, SIG_IGN);
    if (argc >= 2 && std::string(argv[1]) == "--fake-proxy") {
        return run_fake_proxy(argc, argv);
    }
    if (argc >= 2 && std::string(argv[1]) == "--self-test") {
        const std::string rut_binary = argc >= 3 ? argv[2] : "";
        const std::string converter_binary = argc >= 4 ? argv[3] : "";
        return run_self_test(rut_binary, converter_binary);
    }
    if (argc >= 4 && std::string(argv[1]) == "--e1-h1-parity")
        return run_e1_h1_parity_suite(argv[2], argv[3]) ? 0 : 1;
    if (argc >= 4 && (std::string(argv[1]) == "--route-boundaries" ||
                      std::string(argv[1]) == "--pair-route-boundaries"))
        return run_route_boundaries(
            argv[2], argv[3], std::string(argv[1]) == "--pair-route-boundaries");
    if (argc >= 3 && std::string(argv[1]) == "--oracle-milestone-s")
        return run_oracle_milestone_s(argv[2]);
    if (argc >= 4 && std::string(argv[1]) == "--pair-milestone-s") {
        const std::string transcript_path = argc >= 5 ? argv[4] : "";
        return run_pair_milestone_s(argv[2], argv[3], transcript_path);
    }
    std::cerr << "usage: " << argv[0]
              << " --self-test [rut-binary] [rut-envoy-convert-binary] | "
                 "--route-boundaries <rut-binary> <rut-envoy-convert-binary> | "
                 "--pair-route-boundaries <rut-binary> <rut-envoy-convert-binary> | "
                 "--oracle-milestone-s <output-path> | "
                 "--pair-milestone-s <rut-binary> <rut-envoy-convert-binary> [<output-path>]\n";
    return 2;
}
