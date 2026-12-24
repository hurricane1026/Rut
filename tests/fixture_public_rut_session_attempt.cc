#include "fixture_public_rut_session_attempt.h"

#include "../testing/posix.h"
#include "fixture_worker_protocol.h"
#include "rut/common/checked_arithmetic.h"
#include "safecpp/checked_index_range.h"
#include <cerrno>
#include <limits>

#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <sys/wait.h>
#include <unistd.h>
namespace rut::test::fixture_public_rut_session_attempt {
namespace {

using Clock = std::chrono::steady_clock;
int remaining_ms(Clock::time_point deadline) {
    const auto remaining =
        std::chrono::duration_cast<std::chrono::milliseconds>(deadline - Clock::now()).count();
    if (remaining <= 0) return 0;
    return remaining > 2147483647 ? 2147483647 : static_cast<int>(remaining);
}

int nonzero(int error_number, int fallback) {
    return error_number == 0 ? fallback : error_number;
}

bool same_source_identity(const source::SourceIdentity& first,
                          const source::SourceIdentity& second) {
    return first.device == second.device && first.inode == second.inode &&
           first.mode == second.mode && first.uid == second.uid && first.gid == second.gid &&
           first.size == second.size;
}

bool same_executable_identity(const executable::ExecutableIdentity& first,
                              const executable::ExecutableIdentity& second) {
    return first.device == second.device && first.inode == second.inode &&
           first.mode == second.mode && first.uid == second.uid && first.gid == second.gid &&
           first.size == second.size && first.mtime_seconds == second.mtime_seconds &&
           first.mtime_nanoseconds == second.mtime_nanoseconds &&
           first.ctime_seconds == second.ctime_seconds &&
           first.ctime_nanoseconds == second.ctime_nanoseconds;
}

}  // namespace

bool PublicRutAttemptLease::OwnedFd::close_owned() {
    if (value < 0) return true;
    const int detached = value;
    value = -1;
    errno = 0;
    return close_hook == nullptr ? close(detached) == 0 : close_hook(detached, context) == 0;
}

PublicRutAttemptLease::OwnedFd::~OwnedFd() {
    if (value >= 0) (void)close_owned();
}

PublicRutAttemptLease::PublicRutAttemptLease() : cleanup_(std::make_shared<CleanupState>()) {}

PublicRutAttemptLease::~PublicRutAttemptLease() {
    destructor_cleanup();
}

bool PublicRutAttemptLease::reject(Diagnostic& diagnostic, FailurePhase phase, int error_number) {
    diagnostic = {phase, nonzero(error_number, EIO)};
    if (state_ == State::Failed) retain_terminal_failure(diagnostic);
    return false;
}

void PublicRutAttemptLease::record_attempt(bool result, bool& attempted, bool& succeeded) {
    succeeded = attempted ? succeeded && result : result;
    attempted = true;
}

void PublicRutAttemptLease::retain_terminal_failure(const Diagnostic& diagnostic) {
    if (diagnostic.phase == FailurePhase::None) return;
    if (cleanup_->diagnostic.phase == FailurePhase::None) cleanup_->diagnostic = diagnostic;
}

bool PublicRutAttemptLease::owner_evidence_matches(source::WildcardAttemptSourceLease& source_owner,
                                                   executable::ExecutableLease& executable_owner,
                                                   Diagnostic& diagnostic) const {
    source::Diagnostic source_diagnostic;
    if (!source_owner.revalidate(source_diagnostic) || source_owner.path() != source_path_ ||
        !same_source_identity(source_owner.source_identity(), source_identity_)) {
        diagnostic = {FailurePhase::Source, nonzero(source_diagnostic.error_number, ESTALE)};
        return false;
    }
    executable::Diagnostic executable_diagnostic;
    if (!executable_owner.revalidate(executable_diagnostic) ||
        executable_owner.canonical_path() != executable_path_ ||
        !same_executable_identity(executable_owner.identity(), executable_identity_)) {
        diagnostic = {FailurePhase::Executable,
                      nonzero(executable_diagnostic.error_number, ESTALE)};
        return false;
    }
    return true;
}

bool PublicRutAttemptLease::prepare(source::WildcardAttemptSourceLease& source_owner,
                                    executable::ExecutableLease& executable_owner,
                                    std::span<const std::string_view> arguments,
                                    Clock::time_point deadline,
                                    const HooksForTesting& hooks,
                                    Diagnostic& diagnostic) {
    diagnostic = {};
    if (state_ != State::Empty || arguments.empty() ||
        arguments.size() > child::kMaxExecArgumentCount ||
        arguments.front() != executable_owner.canonical_path() || arguments.size() < 2u ||
        arguments[1] != source_owner.path() || Clock::now() >= deadline)
        return reject(diagnostic, FailurePhase::Argument, EINVAL);

    source_path_ = source_owner.path();
    source_identity_ = source_owner.source_identity();
    executable_path_ = executable_owner.canonical_path();
    executable_identity_ = executable_owner.identity();
    if (!owner_evidence_matches(source_owner, executable_owner, diagnostic)) return false;
    std::array<std::string, child::kMaxExecArgumentCount> owned_arguments{};
    expected_cmdline_.clear();
    for (::safecpp::range_int<0> index; index < arguments.size(); ++index) {
        owned_arguments[index.index()].assign(arguments[index.index()]);
        expected_cmdline_.append(arguments[index.index()]);
        expected_cmdline_.push_back('\0');
    }

    capture::Diagnostic capture_diagnostic;
    if (!capture::AnonymousLogCapture::create_with_hooks_for_testing(
            capture::kMaxCaptureBytes, hooks.capture, capture_, capture_diagnostic)) {
        state_ = State::Failed;
        return reject(diagnostic, FailurePhase::Capture, capture_diagnostic.error_number);
    }
    if (hooks.prepare_failure == PrepareFailurePoint::AfterCapture) {
        state_ = State::Failed;
        return reject(diagnostic, FailurePhase::Injected, EIO);
    }

    null_input_.close_hook = hooks.close_null_input;
    null_input_.context = hooks.null_context;
    null_input_.value = open("/dev/null", O_RDONLY | O_CLOEXEC);
    if (null_input_.value < 0) {
        state_ = State::Failed;
        return reject(diagnostic, FailurePhase::NullInput, errno);
    }
    if (hooks.prepare_failure == PrepareFailurePoint::AfterNullInput) {
        state_ = State::Failed;
        return reject(diagnostic, FailurePhase::Injected, EIO);
    }

    handoff::Diagnostic handoff_diagnostic;
    if (!handoff::ExecutableExecHandoffLease::create_with_hooks_for_testing(
            executable_owner, hooks.handoff, handoff_, handoff_diagnostic)) {
        state_ = State::Failed;
        return reject(diagnostic, FailurePhase::Handoff, handoff_diagnostic.error_number);
    }
    if (hooks.prepare_failure == PrepareFailurePoint::AfterHandoff) {
        state_ = State::Failed;
        return reject(diagnostic, FailurePhase::Injected, EIO);
    }

    std::array<std::string_view, child::kMaxExecArgumentCount> owned_views{};
    for (::safecpp::range_int<0> index; index < arguments.size(); ++index)
        owned_views[index.index()] = owned_arguments[index.index()];
    child::ChildDescriptorPlan plan;
    if (!handoff_.make_child_plan_with_arguments(
            null_input_.value,
            capture_.descriptor(),
            false,
            std::span<const std::string_view>(owned_views.data(), arguments.size()),
            plan,
            handoff_diagnostic)) {
        state_ = State::Failed;
        return reject(diagnostic, FailurePhase::Handoff, handoff_diagnostic.error_number);
    }
    if (hooks.prepare_failure == PrepareFailurePoint::AfterPlan) {
        state_ = State::Failed;
        return reject(diagnostic, FailurePhase::Injected, EIO);
    }

    child::Diagnostic child_diagnostic;
    if (!child::PausedChildLease::create_prepared_with_hooks_for_testing(
            deadline, plan, hooks.child, child_, child_diagnostic)) {
        state_ = State::Failed;
        return reject(diagnostic, FailurePhase::Child, child_diagnostic.error_number);
    }
    settlement_ = child_.settlement_receipt();
    state_ = State::Prepared;
    if (hooks.prepare_failure == PrepareFailurePoint::AfterChild) {
        state_ = State::Failed;
        return reject(diagnostic, FailurePhase::Injected, EIO);
    }
    return true;
}

bool PublicRutAttemptLease::exec_and_observe(source::WildcardAttemptSourceLease& source_owner,
                                             executable::ExecutableLease& executable_owner,
                                             Clock::time_point deadline,
                                             Diagnostic& diagnostic) {
    diagnostic = {};
    if (state_ != State::Prepared) return reject(diagnostic, FailurePhase::Argument, EALREADY);
    if (!owner_evidence_matches(source_owner, executable_owner, diagnostic)) return false;
    handoff::Diagnostic handoff_diagnostic;
    const bool observed = handoff_.release_and_observe(
        executable_owner, child_, deadline, observation_, handoff_diagnostic);
    if (!observed) {
        state_ = State::Failed;
        return reject(diagnostic, FailurePhase::Exec, handoff_diagnostic.error_number);
    }
    state_ = State::ExecReleased;
    if (observation_.outcome == handoff::ExecOutcome::ExecObservedLive) {
        state_ = State::ExecObservedLive;
        return true;
    }
    if (observation_.outcome == handoff::ExecOutcome::EarlyDeath) {
        state_ = State::EarlyDeath;
        return true;
    }
    state_ = State::Failed;
    return reject(diagnostic, FailurePhase::Exec, nonzero(observation_.error_number, EPROTO));
}

bool PublicRutAttemptLease::snapshot_capture(std::string& bytes, Diagnostic& diagnostic) const {
    diagnostic = {};
    if (state_ == State::Empty || state_ == State::EvidenceClosed || !capture_.active()) {
        diagnostic = {FailurePhase::Argument, EALREADY};
        return false;
    }
    capture::Diagnostic capture_diagnostic;
    if (!capture_.snapshot(bytes, capture_diagnostic)) {
        diagnostic = {FailurePhase::Snapshot, nonzero(capture_diagnostic.error_number, EIO)};
        return false;
    }
    return true;
}

bool PublicRutAttemptLease::settle_after_reap(State success_state, Diagnostic& diagnostic) {
    bool success = true;
    handoff::Diagnostic handoff_diagnostic;
    if (handoff_.active()) {
        const bool closed = handoff_.close(handoff_diagnostic);
        record_attempt(closed, cleanup_->handoff_attempted, cleanup_->handoff_closed);
        success = closed && success;
        if (!closed)
            diagnostic = {FailurePhase::Handoff, nonzero(handoff_diagnostic.error_number, EIO)};
    }
    if (null_input_.value >= 0) {
        const bool closed = null_input_.close_owned();
        record_attempt(closed, cleanup_->null_attempted, cleanup_->null_closed);
        success = closed && success;
        if (!closed && diagnostic.phase == FailurePhase::None)
            diagnostic = {FailurePhase::NullInput, nonzero(errno, EIO)};
    }
    capture::Diagnostic capture_diagnostic;
    if (capture_.active() && !capture_.settled()) {
        const bool settled = capture_.settle(capture_diagnostic);
        record_attempt(settled, cleanup_->capture_settle_attempted, cleanup_->capture_settled);
        success = settled && success;
        if (!settled && diagnostic.phase == FailurePhase::None)
            diagnostic = {FailurePhase::Capture, nonzero(capture_diagnostic.error_number, EIO)};
    }
    if (capture_.settled()) {
        capture::Diagnostic snapshot_diagnostic;
        const bool snapshotted = capture_.snapshot(sealed_capture_bytes_, snapshot_diagnostic);
        success = snapshotted && success;
        if (!snapshotted && diagnostic.phase == FailurePhase::None)
            diagnostic = {FailurePhase::Snapshot, nonzero(snapshot_diagnostic.error_number, EIO)};
    }
    state_ = success ? success_state : State::Failed;
    if (!success) retain_terminal_failure(diagnostic);
    return success;
}

bool PublicRutAttemptLease::settle_natural(int expected_exit,
                                           Clock::time_point deadline,
                                           Diagnostic& diagnostic) {
    diagnostic = {};
    if ((state_ != State::ExecObservedLive && state_ != State::EarlyDeath) || expected_exit < 0 ||
        expected_exit > 255)
        return reject(diagnostic, FailurePhase::Argument, EINVAL);
    for (;;) {
        const int timeout = remaining_ms(deadline);
        if (timeout <= 0) return reject(diagnostic, FailurePhase::Wait, ETIMEDOUT);
        pollfd descriptor{child_.observation_pidfd(), POLLIN | POLLERR | POLLHUP, 0};
        int result;
        do {
            result = poll(&descriptor, 1, timeout);
        } while (result < 0 && errno == EINTR);
        if (result == 0) return reject(diagnostic, FailurePhase::Wait, ETIMEDOUT);
        if (result < 0) return reject(diagnostic, FailurePhase::Wait, nonzero(errno, EIO));
        if ((descriptor.revents & (POLLIN | POLLERR | POLLHUP)) != 0) break;
    }
    state_ = State::NaturalTerminalObserved;
    child::Diagnostic child_diagnostic;
    const bool child_settled = child_.cleanup(deadline, child_diagnostic);
    record_attempt(child_settled, cleanup_->child_attempted, cleanup_->child_settled);
    const bool exact = child_settled && settlement_ && settlement_->terminal &&
                       settlement_->reaped && settlement_->error_number == 0 &&
                       WIFEXITED(settlement_->wait_status) &&
                       WEXITSTATUS(settlement_->wait_status) == expected_exit;
    const bool owners_settled =
        settlement_ && settlement_->reaped
            ? settle_after_reap(State::NaturalReapedEvidenceOpen, diagnostic)
            : false;
    if (!exact || !owners_settled) {
        state_ = State::Failed;
        if (diagnostic.phase == FailurePhase::None)
            diagnostic = {FailurePhase::Settlement, nonzero(child_diagnostic.error_number, EPROTO)};
        retain_terminal_failure(diagnostic);
        return false;
    }
    return true;
}

bool PublicRutAttemptLease::settle_killed(int expected_signal,
                                          Clock::time_point deadline,
                                          Diagnostic& diagnostic) {
    diagnostic = {};
    if (state_ != State::ExecObservedLive || expected_signal != SIGKILL)
        return reject(diagnostic, FailurePhase::Argument, EINVAL);
    fixture_worker_protocol::ProcIdentity current;
    pollfd descriptor{child_.observation_pidfd(), POLLIN | POLLERR | POLLHUP, 0};
    int live_result;
    do {
        live_result = poll(&descriptor, 1, 0);
    } while (live_result < 0 && errno == EINTR);
    if (live_result != 0 || descriptor.revents != 0 ||
        !fixture_worker_protocol::read_proc(child_.child_pid(), current) ||
        !fixture_worker_protocol::same_process_identity(observation_.second, current))
        return reject(diagnostic, FailurePhase::Child, ESTALE);

    child::Diagnostic child_diagnostic;
    const bool child_settled = child_.cleanup(deadline, child_diagnostic);
    record_attempt(child_settled, cleanup_->child_attempted, cleanup_->child_settled);
    const bool exact = child_settled && settlement_ && settlement_->terminal &&
                       settlement_->reaped && settlement_->error_number == 0 &&
                       rut::test::is_signaled_wait_status(settlement_->wait_status) &&
                       WTERMSIG(settlement_->wait_status) == expected_signal;
    const bool owners_settled = settlement_ && settlement_->reaped
                                    ? settle_after_reap(State::KilledReapedEvidenceOpen, diagnostic)
                                    : false;
    if (!exact || !owners_settled) {
        state_ = State::Failed;
        if (diagnostic.phase == FailurePhase::None)
            diagnostic = {FailurePhase::Settlement, nonzero(child_diagnostic.error_number, EPROTO)};
        retain_terminal_failure(diagnostic);
        return false;
    }
    return true;
}

bool PublicRutAttemptLease::close_evidence(Diagnostic& diagnostic) {
    diagnostic = {};
    if (state_ != State::NaturalReapedEvidenceOpen && state_ != State::KilledReapedEvidenceOpen)
        return reject(diagnostic, FailurePhase::Argument, EALREADY);
    capture::Diagnostic capture_diagnostic;
    const bool closed = capture_.close(capture_diagnostic);
    record_attempt(closed, cleanup_->capture_close_attempted, cleanup_->capture_closed);
    if (!closed) {
        state_ = State::Failed;
        return reject(diagnostic, FailurePhase::Close, capture_diagnostic.error_number);
    }
    state_ = State::EvidenceClosed;
    return true;
}

bool PublicRutAttemptLease::cleanup_child(Clock::time_point deadline,
                                          child::Diagnostic& diagnostic) {
    // A failure frame is emitted just before _exit. The status pipe can
    // reach EOF before waitpid can reap the child. Preserve its natural exit.
    using CleanupMode = child::PausedChildLease::CleanupMode;
    const bool exec_failed = observation_.outcome == handoff::ExecOutcome::PreExecFailure ||
                             observation_.outcome == handoff::ExecOutcome::ExecFailure;
    if (exec_failed) return child_.cleanup(deadline, diagnostic, CleanupMode::WaitForExit);

    // An unclassified exit can also race with the liveness check. Retry
    // only while the child still owns its resources and has not been signaled.
    while (!child_.cleanup(deadline, diagnostic)) {
        if (!child_.active() || diagnostic.phase != child::FailurePhase::Pidfd ||
            diagnostic.error_number != EIO || !settlement_ || settlement_->terminal ||
            settlement_->reaped || settlement_->sigkill_sent || remaining_ms(deadline) <= 0)
            return false;
        (void)poll(nullptr, 0, 1);
    }
    return true;
}

bool PublicRutAttemptLease::cleanup(Clock::time_point deadline, Diagnostic& diagnostic) {
    diagnostic = {};
    if (!try_add_to(&cleanup_->explicit_cleanup_calls, 1u))
        cleanup_->explicit_cleanup_calls =
            std::numeric_limits<decltype(cleanup_->explicit_cleanup_calls)>::max();
    cleanup_->explicit_cleanup_attempted = true;
    if (cleanup_->explicit_cleanup_complete) {
        diagnostic = cleanup_->explicit_cleanup_diagnostic;
        return cleanup_->explicit_cleanup_reportable_success;
    }

    Diagnostic first_failure;
    if (child_.active()) {
        child::Diagnostic child_diagnostic;
        const bool settled = cleanup_child(deadline, child_diagnostic);
        record_attempt(settled, cleanup_->child_attempted, cleanup_->child_settled);
        if (!settled)
            first_failure = {FailurePhase::Child, nonzero(child_diagnostic.error_number, EIO)};
    }

    // A live or not-provably-reaped child may still use every following
    // owner. Preserve them and allow a later call with the same caller's next
    // deadline to finish the direct-child cleanup.
    const bool safe = !settlement_ || (settlement_->terminal && settlement_->reaped);
    if (!safe) {
        if (first_failure.phase == FailurePhase::None)
            first_failure = {FailurePhase::Child, ECHILD};
        diagnostic = first_failure;
        cleanup_->explicit_cleanup_diagnostic = diagnostic;
        retain_terminal_failure(diagnostic);
        state_ = State::Failed;
        return false;
    }

    if (handoff_.active()) {
        handoff::Diagnostic handoff_diagnostic;
        const bool closed = handoff_.close(handoff_diagnostic);
        record_attempt(closed, cleanup_->handoff_attempted, cleanup_->handoff_closed);
        if (!closed && first_failure.phase == FailurePhase::None)
            first_failure = {FailurePhase::Handoff, nonzero(handoff_diagnostic.error_number, EIO)};
    }
    if (null_input_.value >= 0) {
        const bool closed = null_input_.close_owned();
        const int close_error = errno;
        record_attempt(closed, cleanup_->null_attempted, cleanup_->null_closed);
        if (!closed && first_failure.phase == FailurePhase::None)
            first_failure = {FailurePhase::NullInput, nonzero(close_error, EIO)};
    }
    capture::Diagnostic capture_diagnostic;
    if (capture_.active() && !capture_.settled()) {
        const bool settled = capture_.settle(capture_diagnostic);
        record_attempt(settled, cleanup_->capture_settle_attempted, cleanup_->capture_settled);
        if (!settled && first_failure.phase == FailurePhase::None)
            first_failure = {FailurePhase::Capture, nonzero(capture_diagnostic.error_number, EIO)};
    }
    if (capture_.active()) {
        const bool closed = capture_.close(capture_diagnostic);
        record_attempt(closed, cleanup_->capture_close_attempted, cleanup_->capture_closed);
        if (!closed && first_failure.phase == FailurePhase::None)
            first_failure = {FailurePhase::Close, nonzero(capture_diagnostic.error_number, EIO)};
    }

    cleanup_->explicit_cleanup_complete = true;
    cleanup_->explicit_cleanup_reportable_success = first_failure.phase == FailurePhase::None;
    cleanup_->explicit_cleanup_diagnostic = first_failure;
    diagnostic = first_failure;
    if (cleanup_->explicit_cleanup_reportable_success) {
        state_ = State::EvidenceClosed;
        return true;
    }
    state_ = State::Failed;
    retain_terminal_failure(diagnostic);
    return false;
}

void PublicRutAttemptLease::destructor_cleanup() {
    cleanup_->destructor_attempted = true;
    Diagnostic diagnostic;
    const auto until = Clock::now() + std::chrono::seconds(7);
    if (child_.active()) {
        child::Diagnostic child_diagnostic;
        const bool settled = cleanup_child(until, child_diagnostic);
        record_attempt(settled, cleanup_->child_attempted, cleanup_->child_settled);
        if (!settled)
            diagnostic = {FailurePhase::Child, nonzero(child_diagnostic.error_number, EIO)};
    }
    const bool safe = !settlement_ || (settlement_->terminal && settlement_->reaped);
    if (safe) {
        if (handoff_.active()) {
            handoff::Diagnostic handoff_diagnostic;
            const bool closed = handoff_.close(handoff_diagnostic);
            record_attempt(closed, cleanup_->handoff_attempted, cleanup_->handoff_closed);
            if (!closed && diagnostic.phase == FailurePhase::None)
                diagnostic = {FailurePhase::Handoff, nonzero(handoff_diagnostic.error_number, EIO)};
        }
        if (null_input_.value >= 0) {
            const bool closed = null_input_.close_owned();
            record_attempt(closed, cleanup_->null_attempted, cleanup_->null_closed);
            if (!closed && diagnostic.phase == FailurePhase::None)
                diagnostic = {FailurePhase::NullInput, nonzero(errno, EIO)};
        }
        capture::Diagnostic capture_diagnostic;
        if (capture_.active() && !capture_.settled()) {
            const bool settled = capture_.settle(capture_diagnostic);
            record_attempt(settled, cleanup_->capture_settle_attempted, cleanup_->capture_settled);
            if (!settled && diagnostic.phase == FailurePhase::None)
                diagnostic = {FailurePhase::Capture, nonzero(capture_diagnostic.error_number, EIO)};
        }
        if (capture_.active()) {
            const bool closed = capture_.close(capture_diagnostic);
            record_attempt(closed, cleanup_->capture_close_attempted, cleanup_->capture_closed);
            if (!closed && diagnostic.phase == FailurePhase::None)
                diagnostic = {FailurePhase::Close, nonzero(capture_diagnostic.error_number, EIO)};
        }
    }
    cleanup_->destructor_reportable_success = false;
    retain_terminal_failure(diagnostic);
}

}  // namespace rut::test::fixture_public_rut_session_attempt
