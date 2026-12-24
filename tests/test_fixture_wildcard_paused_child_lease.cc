#include "../testing/posix.h"
#include "../testing/test_buffer.h"
#include "fixture_wildcard_paused_child_lease.h"
#include <algorithm>
#include <cassert>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <vector>

#include <dirent.h>
#include <fcntl.h>
#include <poll.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <unistd.h>

namespace {

using rut::test::fixture_wildcard_paused_child_lease::Diagnostic;
using rut::test::fixture_wildcard_paused_child_lease::FailurePhase;
using rut::test::fixture_wildcard_paused_child_lease::HooksForTesting;
using rut::test::fixture_wildcard_paused_child_lease::PausedChildLease;
using rut::test::fixture_wildcard_paused_child_lease::SettlementReceipt;

using Clock = std::chrono::steady_clock;

Clock::time_point deadline(int milliseconds = 2000) {
    return Clock::now() + std::chrono::milliseconds(milliseconds);
}

std::vector<int> fd_snapshot() {
    std::vector<int> snapshot;
    DIR* directory = opendir("/proc/self/fd");
    if (directory == nullptr) return {};
    const int directory_fd = dirfd(directory);
    while (dirent* entry = readdir(directory)) {
        char* end = nullptr;
        const long value = std::strtol(entry->d_name, &end, 10);
        if (end != entry->d_name && *end == '\0' && value >= 0 && value != directory_fd)
            snapshot.push_back(static_cast<int>(value));
    }
    closedir(directory);
    std::sort(snapshot.begin(), snapshot.end());
    return snapshot;
}

std::vector<pid_t> child_snapshot() {
    std::vector<pid_t> snapshot;
    std::ifstream children("/proc/self/task/" + std::to_string(getpid()) + "/children");
    if (!children) return {};
    pid_t pid = 0;
    while (children >> pid) snapshot.push_back(pid);
    std::sort(snapshot.begin(), snapshot.end());
    return snapshot;
}

struct CloseHookState {
    int fail_fd = -1;
    int fail_call = 0;
    int calls = 0;
    bool fired = false;
};

int close_after_real_close(int fd, void* opaque) {
    auto* state = static_cast<CloseHookState*>(opaque);
    const int result = close(fd);
    if (result == 0 && state != nullptr) rut::test::add_test_count(state->calls);
    if (result == 0 && state != nullptr &&
        ((state->fail_fd >= 0 && fd == state->fail_fd) ||
         (state->fail_fd < 0 && state->fail_call > 0 && state->calls == state->fail_call)) &&
        !state->fired) {
        state->fired = true;
        errno = EINTR;
        return -1;
    }
    return result;
}

volatile sig_atomic_t signal_count = 0;
void count_signal(int) {
    sig_atomic_t next = 0;
    if (!safecpp::add_overflow(signal_count, 1, &next)) signal_count = next;
}

void check(bool value, const char* message) {
    if (!value) throw std::runtime_error(message);
}

void kill_by_pidfd(pid_t pid, const char* message) {
    const int pidfd = static_cast<int>(syscall(SYS_pidfd_open, pid, 0u));
    check(pidfd >= 0, message);
    check(syscall(SYS_pidfd_send_signal, pidfd, SIGKILL, nullptr, 0u) == 0, message);
    close(pidfd);
}

void canonical() {
    const auto baseline = fd_snapshot();
    const auto children = child_snapshot();
    PausedChildLease lease;
    Diagnostic diagnostic;
    check(PausedChildLease::create(deadline(), lease, diagnostic), "canonical create");
    check(lease.active() && lease.child_pid() > 0 && lease.observation_pidfd() >= 0,
          "canonical state");
    const auto settlement = lease.settlement_receipt();
    check(settlement != nullptr && settlement->sigkill_attempts == 0 && !settlement->sigkill_sent,
          "canonical default signal evidence");
    check(lease.validate_paused(deadline(), diagnostic), "canonical validation");
    check(lease.release(deadline(), diagnostic), "canonical release");
    check(settlement->sigkill_attempts == 0 && !settlement->sigkill_sent,
          "canonical release signal evidence");
    check(!lease.active() && lease.released(), "canonical settled");
    check(fd_snapshot() == baseline && child_snapshot() == children, "canonical residue");
    const auto settled_fds = fd_snapshot();
    const auto settled_children = child_snapshot();
    check(!lease.release(deadline(), diagnostic), "canonical double release accepted");
    check(diagnostic.phase == FailurePhase::Argument && diagnostic.error_number == EALREADY,
          "canonical double release diagnostic");
    check(fd_snapshot() == settled_fds && child_snapshot() == settled_children,
          "canonical double release residue");
}

void sibling_rejection() {
    int pipefd[2] = {-1, -1};
    check(pipe(pipefd) == 0, "sibling pipe");
    const pid_t sibling = fork();
    check(sibling >= 0, "sibling fork");
    if (sibling == 0) {
        close(pipefd[0]);
        pause();
        _exit(0);
    }
    close(pipefd[1]);
    PausedChildLease lease;
    Diagnostic diagnostic;
    check(!PausedChildLease::create(deadline(), lease, diagnostic), "sibling accepted");
    check(diagnostic.phase == FailurePhase::Children, "sibling diagnostic");
    kill_by_pidfd(sibling, "sibling kill");
    check(waitpid(sibling, nullptr, 0) == sibling, "sibling reap");
    close(pipefd[0]);
}

void sibling_after_ready() {
    PausedChildLease lease;
    Diagnostic diagnostic;
    check(PausedChildLease::create(deadline(), lease, diagnostic), "post sibling create");
    const pid_t sibling = fork();
    check(sibling >= 0, "post sibling fork");
    if (sibling == 0) pause();
    check(waitpid(lease.child_pid(), nullptr, WNOHANG) == 0, "leased child died on sibling");
    check(waitpid(sibling, nullptr, WNOHANG) == 0, "sibling died on creation");
    check(!lease.validate_paused(deadline(), diagnostic), "post sibling accepted");
    check(diagnostic.phase == FailurePhase::Children, "post sibling phase");
    check(waitpid(lease.child_pid(), nullptr, WNOHANG) == 0, "leased child died on rejection");
    check(waitpid(sibling, nullptr, WNOHANG) == 0, "sibling died on rejection");
    kill_by_pidfd(sibling, "post sibling kill");
    check(waitpid(sibling, nullptr, 0) == sibling, "post sibling reap");
    check(lease.validate_paused(deadline(), diagnostic), "post sibling recovery");
    check(lease.release(deadline(), diagnostic), "post sibling release");
}

void cloexec_and_independent_pidfd() {
    Diagnostic diagnostic;
    PausedChildLease lease;
    check(PausedChildLease::create(deadline(), lease, diagnostic), "mutation create");
    const int slot = lease.observation_pidfd();
    const int saved = dup(slot);
    check(saved >= 0, "mutation save");
    const int flags = fcntl(slot, F_GETFD);
    check(flags >= 0 && fcntl(slot, F_SETFD, flags & ~FD_CLOEXEC) == 0,
          "clear observation cloexec");
    check(!lease.cleanup(deadline(), diagnostic), "cleared cloexec accepted");
    check(lease.active(), "cleared cloexec lost authority");
    check(dup2(saved, slot) == slot && fcntl(slot, F_SETFD, FD_CLOEXEC) == 0,
          "restore observation cloexec");
    close(saved);
    const int original = dup(slot);
    check(original >= 0, "save original pidfd");
    const int independent = static_cast<int>(syscall(SYS_pidfd_open, lease.child_pid(), 0u));
    check(independent >= 0, "independent pidfd");
    const int replacement = dup(independent);
    check(replacement >= 0 && dup2(independent, slot) == slot, "replace independent pidfd");
    close(independent);
    check(!lease.cleanup(deadline(), diagnostic), "independent pidfd accepted");
    check(fcntl(slot, F_GETFD) >= 0, "independent pidfd was closed");
    check(dup2(original, slot) == slot, "restore independent replacement");
    check(fcntl(slot, F_SETFD, FD_CLOEXEC) == 0, "restore independent cloexec");
    close(original);
    close(replacement);
    check(lease.cleanup(deadline(), diagnostic), "independent recovery");
}

void destructor_preserves_replacement() {
    Diagnostic diagnostic;
    const auto baseline_fds = fd_snapshot();
    const auto baseline_children = child_snapshot();
    std::shared_ptr<const rut::test::fixture_wildcard_paused_child_lease::CleanupState> evidence;
    int replacement = -1;
    int slot = -1;
    pid_t leased_pid = -1;
    {
        PausedChildLease lease;
        check(PausedChildLease::create(deadline(), lease, diagnostic),
              "destructor replacement create");
        leased_pid = lease.child_pid();
        evidence = lease.cleanup_state();
        slot = lease.observation_pidfd();
        const int independent = static_cast<int>(syscall(SYS_pidfd_open, lease.child_pid(), 0u));
        check(independent >= 0, "destructor independent pidfd");
        replacement = dup(independent);
        check(replacement >= 0 && dup2(independent, slot) == slot,
              "destructor replace observation");
        close(independent);
    }
    check(evidence->attempted && !evidence->succeeded, "destructor replacement evidence");
    check(fcntl(slot, F_GETFD) >= 0 && fcntl(replacement, F_GETFD) >= 0,
          "destructor closed replacement");
    auto expected_fds = baseline_fds;
    expected_fds.push_back(slot);
    expected_fds.push_back(replacement);
    std::sort(expected_fds.begin(), expected_fds.end());
    check(fd_snapshot() == expected_fds, "destructor replacement fd residue");
    check(child_snapshot() == baseline_children, "destructor replacement child residue");
    errno = 0;
    check(waitpid(leased_pid, nullptr, WNOHANG) == -1 && errno == ECHILD,
          "destructor replacement child not reaped");
    close(slot);
    close(replacement);
    check(fd_snapshot() == baseline_fds, "destructor replacement cleanup residue");
}

void wait_for_pidfd_exit(int pidfd, const char* message) {
    pollfd dead{pidfd, POLLIN | POLLERR | POLLHUP, 0};
    check(poll(&dead, 1, 2000) == 1, message);
}

void release_retry_observation_mutation(bool replace_observation) {
    Diagnostic diagnostic;
    HooksForTesting hooks;
    hooks.post_release_delay_ms = 100;
    PausedChildLease lease;
    check(PausedChildLease::create_with_hooks_for_testing(deadline(), hooks, lease, diagnostic),
          "release retry mutation create");
    const int slot = lease.observation_pidfd();
    const int saved = fcntl(slot, F_DUPFD_CLOEXEC, 0);
    check(saved >= 0, "release retry mutation save");
    check(!lease.release(deadline(5), diagnostic), "release retry mutation initial accepted");
    check(diagnostic.phase == FailurePhase::Wait && diagnostic.error_number == ETIMEDOUT,
          "release retry mutation initial diagnostic");
    wait_for_pidfd_exit(saved, "release retry mutation child exit");

    int replacement = -1;
    if (replace_observation) {
        replacement = open("/dev/null", O_RDONLY | O_CLOEXEC);
        check(replacement >= 0 && dup2(replacement, slot) == slot &&
                  fcntl(slot, F_SETFD, FD_CLOEXEC) == 0,
              "release retry wrong observation");
    } else {
        const int flags = fcntl(slot, F_GETFD);
        check(flags >= 0 && fcntl(slot, F_SETFD, flags & ~FD_CLOEXEC) == 0,
              "release retry clear cloexec");
    }
    const auto mutated_fds = fd_snapshot();
    check(!lease.release(deadline(), diagnostic), "release retry mutation accepted");
    check(diagnostic.phase == FailurePhase::Pidfd && diagnostic.error_number == EINVAL,
          "release retry mutation diagnostic");
    check(lease.active() && !lease.released(), "release retry mutation mis-settled");
    check(fcntl(slot, F_GETFD) >= 0 && fd_snapshot() == mutated_fds,
          "release retry mutation closed descriptor");

    check(dup2(saved, slot) == slot && fcntl(slot, F_SETFD, FD_CLOEXEC) == 0,
          "release retry mutation restore");
    close(saved);
    if (replacement >= 0) close(replacement);
    check(lease.release(deadline(), diagnostic), "release retry mutation recovery");
}

void release_retry_expired_deadline() {
    Diagnostic diagnostic;
    HooksForTesting hooks;
    hooks.post_release_delay_ms = 100;
    PausedChildLease lease;
    check(PausedChildLease::create_with_hooks_for_testing(deadline(), hooks, lease, diagnostic),
          "release retry expired create");
    const int pidfd = fcntl(lease.observation_pidfd(), F_DUPFD_CLOEXEC, 0);
    check(pidfd >= 0, "release retry expired pidfd");
    check(!lease.release(deadline(5), diagnostic), "release retry expired initial accepted");
    check(diagnostic.phase == FailurePhase::Wait && diagnostic.error_number == ETIMEDOUT,
          "release retry expired initial diagnostic");
    wait_for_pidfd_exit(pidfd, "release retry expired child exit");
    const auto before_retry_fds = fd_snapshot();
    check(!lease.release(Clock::now() - std::chrono::milliseconds(1), diagnostic),
          "release retry expired accepted");
    check(diagnostic.phase == FailurePhase::Pidfd && diagnostic.error_number == ETIMEDOUT,
          "release retry expired diagnostic");
    check(lease.active() && !lease.released() && fd_snapshot() == before_retry_fds,
          "release retry expired mis-settled");
    close(pidfd);
    check(lease.release(deadline(), diagnostic), "release retry expired recovery");
}

void wrong_observation_recovery() {
    PausedChildLease lease;
    Diagnostic diagnostic;
    check(PausedChildLease::create(deadline(), lease, diagnostic), "wrong create");
    const int slot = lease.observation_pidfd();
    const int saved = dup(slot);
    check(saved >= 0, "save pidfd");
    const int nullfd = open("/dev/null", O_RDONLY | O_CLOEXEC);
    check(nullfd >= 0 && dup2(nullfd, slot) == slot, "replace pidfd");
    close(nullfd);
    check(!lease.cleanup(deadline(), diagnostic), "wrong pidfd cleanup accepted");
    check(lease.active(), "wrong pidfd lost authority");
    check(dup2(saved, slot) == slot, "restore pidfd");
    check(fcntl(slot, F_SETFD, FD_CLOEXEC) == 0, "restore cloexec");
    close(saved);
    check(lease.cleanup(deadline(), diagnostic), "restored cleanup");
}

void dead_child_reap() {
    PausedChildLease lease;
    Diagnostic diagnostic;
    check(PausedChildLease::create(deadline(), lease, diagnostic), "dead create");
    const int slot = lease.observation_pidfd();
    const int saved = dup(slot);
    check(saved >= 0, "dead save");
    check(syscall(SYS_pidfd_send_signal, saved, SIGKILL, nullptr, 0u) == 0, "dead signal");
    pollfd dead{saved, POLLIN | POLLERR | POLLHUP, 0};
    check(poll(&dead, 1, 2000) == 1, "dead wait");
    const int nullfd = open("/dev/null", O_RDONLY | O_CLOEXEC);
    check(nullfd >= 0 && dup2(nullfd, slot) == slot, "dead replace");
    close(nullfd);
    check(!lease.cleanup(deadline(), diagnostic), "dead wrong pidfd accepted");
    check(dup2(saved, slot) == slot, "dead restore");
    check(fcntl(slot, F_SETFD, FD_CLOEXEC) == 0, "dead restore cloexec");
    close(saved);
    check(lease.cleanup(deadline(), diagnostic), "dead reap retry");
}

void expired_and_destructor() {
    Diagnostic diagnostic;
    PausedChildLease lease;
    check(PausedChildLease::create(deadline(), lease, diagnostic), "expired create");
    check(!lease.release(Clock::now() - std::chrono::milliseconds(1), diagnostic),
          "expired release accepted");
    check(lease.release(deadline(), diagnostic), "release retry");
    PausedChildLease expired_cleanup;
    check(PausedChildLease::create(deadline(), expired_cleanup, diagnostic),
          "expired cleanup create");
    check(!expired_cleanup.cleanup(Clock::now() - std::chrono::milliseconds(1), diagnostic),
          "expired cleanup accepted");
    check(expired_cleanup.cleanup(deadline(), diagnostic), "expired cleanup recovery");
    std::shared_ptr<const rut::test::fixture_wildcard_paused_child_lease::CleanupState> evidence;
    const auto baseline_fds = fd_snapshot();
    const auto baseline_children = child_snapshot();
    pid_t leased_pid = -1;
    {
        PausedChildLease scoped;
        check(PausedChildLease::create(deadline(), scoped, diagnostic), "destructor create");
        leased_pid = scoped.child_pid();
        evidence = scoped.cleanup_state();
        check(!evidence->attempted && scoped.active(), "destructor pre-evidence");
    }
    check(evidence->attempted && !evidence->succeeded, "destructor evidence");
    check(fd_snapshot() == baseline_fds, "destructor fd residue");
    check(child_snapshot() == baseline_children, "destructor child residue");
    errno = 0;
    check(waitpid(leased_pid, nullptr, WNOHANG) == -1 && errno == ECHILD,
          "destructor child not reaped");
}

void cleanup_does_not_resignal_after_success() {
    const auto baseline_fds = fd_snapshot();
    const auto baseline_children = child_snapshot();
    HooksForTesting hooks;
    hooks.post_sigkill_delay_ms = 250;
    PausedChildLease lease;
    Diagnostic diagnostic;
    check(PausedChildLease::create_with_hooks_for_testing(deadline(), hooks, lease, diagnostic),
          "no-resignal create");
    const auto settlement = lease.settlement_receipt();
    check(settlement != nullptr, "no-resignal settlement");

    check(!lease.cleanup(deadline(200), diagnostic), "no-resignal first cleanup accepted");
    check(diagnostic.phase == FailurePhase::Wait && diagnostic.error_number == ETIMEDOUT,
          "no-resignal first cleanup diagnostic");
    check(lease.active() && settlement->sigkill_attempts == 1 && settlement->sigkill_sent &&
              !settlement->terminal && !settlement->reaped,
          "no-resignal first cleanup evidence");

    check(lease.cleanup(deadline(), diagnostic), "no-resignal retry cleanup");
    check(!lease.active() && settlement->sigkill_attempts == 1 && settlement->sigkill_sent &&
              settlement->terminal && settlement->reaped &&
              rut::test::is_signaled_wait_status(settlement->wait_status) &&
              WTERMSIG(settlement->wait_status) == SIGKILL,
          "no-resignal retry evidence");
    check(fd_snapshot() == baseline_fds && child_snapshot() == baseline_children,
          "no-resignal retry residue");
}

struct DestructorSettlementEvidence {
    std::uint32_t sigkill_attempts = 0;
    bool sigkill_sent = false;
    bool terminal = false;
    bool reaped = false;
    bool status_is_sigkill = false;
    bool no_residue = false;
    bool first_cleanup_timed_out = false;
};

bool write_destructor_evidence(int fd, const DestructorSettlementEvidence& evidence) {
    const auto* bytes = reinterpret_cast<const unsigned char*>(&evidence);
    std::size_t written = 0;
    while (written != sizeof(evidence)) {
        const ssize_t result =
            write(fd,
                  bytes + written,
                  rut::test::checked_test_difference<std::size_t>(sizeof(evidence), written));
        if (result > 0) {
            if (!safecpp::try_add_to(&written, result) || written > sizeof(evidence)) return false;
            continue;
        }
        if (result < 0 && errno == EINTR) continue;
        return false;
    }
    return true;
}

void destructor_does_not_resignal_after_success() {
    const auto baseline_fds = fd_snapshot();
    const auto baseline_children = child_snapshot();
    int evidence_pipe[2] = {-1, -1};
    check(pipe2(evidence_pipe, O_CLOEXEC) == 0, "destructor no-resignal pipe");
    const pid_t witness = fork();
    check(witness >= 0, "destructor no-resignal fork");
    if (witness == 0) {
        close(evidence_pipe[0]);
        const auto witness_fds = fd_snapshot();
        const auto witness_children = child_snapshot();
        Diagnostic diagnostic;
        std::shared_ptr<const SettlementReceipt> settlement;
        DestructorSettlementEvidence evidence;
        {
            HooksForTesting hooks;
            hooks.post_sigkill_delay_ms = 250;
            PausedChildLease lease;
            if (PausedChildLease::create_with_hooks_for_testing(
                    deadline(), hooks, lease, diagnostic)) {
                settlement = lease.settlement_receipt();
                evidence.first_cleanup_timed_out = !lease.cleanup(deadline(200), diagnostic) &&
                                                   diagnostic.phase == FailurePhase::Wait &&
                                                   diagnostic.error_number == ETIMEDOUT;
            }
        }
        if (settlement != nullptr) {
            evidence.sigkill_attempts = settlement->sigkill_attempts;
            evidence.sigkill_sent = settlement->sigkill_sent;
            evidence.terminal = settlement->terminal;
            evidence.reaped = settlement->reaped;
            evidence.status_is_sigkill =
                rut::test::is_signaled_wait_status(settlement->wait_status) &&
                WTERMSIG(settlement->wait_status) == SIGKILL;
        }
        evidence.no_residue = fd_snapshot() == witness_fds && child_snapshot() == witness_children;
        const bool wrote = write_destructor_evidence(evidence_pipe[1], evidence);
        close(evidence_pipe[1]);
        _exit(wrote ? 0 : 1);
    }
    close(evidence_pipe[1]);
    pollfd readable{evidence_pipe[0], POLLIN | POLLERR | POLLHUP, 0};
    const int ready = poll(&readable, 1, 5000);
    if (ready <= 0) kill_by_pidfd(witness, "destructor no-resignal timeout kill");
    DestructorSettlementEvidence evidence;
    ssize_t received = -1;
    if (ready == 1 && (readable.revents & POLLIN) != 0) {
        do {
            received = read(evidence_pipe[0], &evidence, sizeof(evidence));
        } while (received < 0 && errno == EINTR);
    }
    close(evidence_pipe[0]);
    int witness_status = 0;
    check(waitpid(witness, &witness_status, 0) == witness, "destructor no-resignal reap");
    check(ready == 1 && received == static_cast<ssize_t>(sizeof(evidence)) &&
              WIFEXITED(witness_status) && WEXITSTATUS(witness_status) == 0,
          "destructor no-resignal bounded witness");
    check(evidence.first_cleanup_timed_out && evidence.sigkill_attempts == 1 &&
              evidence.sigkill_sent && evidence.terminal && evidence.reaped &&
              evidence.status_is_sigkill && evidence.no_residue,
          "destructor no-resignal evidence");
    check(fd_snapshot() == baseline_fds && child_snapshot() == baseline_children,
          "destructor no-resignal parent residue");
}

int failing_pidfd(pid_t, unsigned int) {
    errno = ENOSYS;
    return -1;
}

void creation_failures() {
    Diagnostic diagnostic;
    PausedChildLease lease;
    const auto baseline_fds = fd_snapshot();
    const auto baseline_children = child_snapshot();
    HooksForTesting fork_hooks;
    fork_hooks.fail_fork = true;
    check(
        !PausedChildLease::create_with_hooks_for_testing(deadline(), fork_hooks, lease, diagnostic),
        "fork failure accepted");
    check(diagnostic.phase == FailurePhase::Fork, "fork failure phase");
    check(fd_snapshot() == baseline_fds && child_snapshot() == baseline_children,
          "fork failure residue");
    HooksForTesting pidfd_hooks;
    pidfd_hooks.pidfd_open = failing_pidfd;
    check(!PausedChildLease::create_with_hooks_for_testing(
              deadline(), pidfd_hooks, lease, diagnostic),
          "pidfd failure accepted");
    check(diagnostic.phase == FailurePhase::Pidfd, "pidfd failure phase");
    check(fd_snapshot() == baseline_fds && child_snapshot() == baseline_children,
          "pidfd failure residue");
}

void close_uncertainty() {
    Diagnostic diagnostic;
    PausedChildLease lease;
    check(PausedChildLease::create(deadline(), lease, diagnostic), "close uncertainty create");
    check(close(lease.observation_pidfd()) == 0, "close observation externally");
    check(!lease.cleanup(deadline(), diagnostic), "closed observation accepted");
    check(lease.cleanup_state()->attempted && !lease.cleanup_state()->succeeded,
          "cleanup uncertainty evidence");
}

void injected_close_uncertainty() {
    Diagnostic diagnostic;
    CloseHookState state;
    HooksForTesting hooks;
    hooks.close_fd = close_after_real_close;
    hooks.close_context = &state;
    state.fail_call = 2;  // ready close is call one; release writer is call two.
    PausedChildLease lease;
    check(PausedChildLease::create_with_hooks_for_testing(deadline(), hooks, lease, diagnostic),
          "release close hook create");
    check(!lease.release(deadline(), diagnostic), "release close uncertainty accepted");
    check(state.fired && !lease.cleanup_state()->succeeded, "release close hook evidence");

    CloseHookState pidfd_state;
    hooks.close_context = &pidfd_state;
    PausedChildLease pidfd_lease;
    check(
        PausedChildLease::create_with_hooks_for_testing(deadline(), hooks, pidfd_lease, diagnostic),
        "pidfd close hook create");
    pidfd_state.fail_fd = pidfd_lease.observation_pidfd();
    check(!pidfd_lease.cleanup(deadline(), diagnostic), "pidfd close uncertainty accepted");
    check(pidfd_state.fired, "pidfd close hook evidence");
}

void ready_close_uncertainty() {
    Diagnostic diagnostic;
    const auto baseline_fds = fd_snapshot();
    const auto baseline_children = child_snapshot();
    CloseHookState state;
    state.fail_call = 1;
    HooksForTesting hooks;
    hooks.close_fd = close_after_real_close;
    hooks.close_context = &state;
    PausedChildLease lease;
    check(!PausedChildLease::create_with_hooks_for_testing(deadline(), hooks, lease, diagnostic),
          "ready close uncertainty accepted");
    check(diagnostic.phase == FailurePhase::Close && state.fired,
          "ready close uncertainty evidence");
    check(baseline_fds == fd_snapshot() && baseline_children == child_snapshot(),
          "ready close residue");
}

void interrupted_waits() {
    struct sigaction action{};
    action.sa_handler = count_signal;
    sigemptyset(&action.sa_mask);
    check(sigaction(SIGALRM, &action, nullptr) == 0, "install alarm");
    itimerval timer{};
    timer.it_value.tv_usec = 1000;
    timer.it_interval.tv_usec = 1000;
    check(setitimer(ITIMER_REAL, &timer, nullptr) == 0, "start alarm");
    PausedChildLease lease;
    Diagnostic diagnostic;
    HooksForTesting hooks;
    hooks.child_delay_ms = 100;
    hooks.post_release_delay_ms = 100;
    check(PausedChildLease::create_with_hooks_for_testing(deadline(), hooks, lease, diagnostic),
          "eintr create");
    check(signal_count > 0, "no causal EINTR signal");
    const sig_atomic_t before_release = signal_count;
    check(lease.release(deadline(), diagnostic), "eintr release");
    check(signal_count > before_release, "no causal EINTR wait");
    timer = {};
    check(setitimer(ITIMER_REAL, &timer, nullptr) == 0, "stop alarm");
}

}  // namespace

int main() {
    try {
        canonical();
        sibling_rejection();
        sibling_after_ready();
        wrong_observation_recovery();
        cloexec_and_independent_pidfd();
        destructor_preserves_replacement();
        release_retry_observation_mutation(false);
        release_retry_observation_mutation(true);
        release_retry_expired_deadline();
        dead_child_reap();
        expired_and_destructor();
        cleanup_does_not_resignal_after_success();
        destructor_does_not_resignal_after_success();
        creation_failures();
        close_uncertainty();
        injected_close_uncertainty();
        ready_close_uncertainty();
        interrupted_waits();
        std::cout << "paused wildcard child lease tests passed\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
