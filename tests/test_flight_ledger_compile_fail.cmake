# Compile-time negative proof for Clang -Wconsumed -Werror=consumed linear
# enforcement on QuiescentProof and FlightLedger.
#
# Required variables passed via -D:
#   CXX_COMPILER  — path to clang++
#   INCLUDE_DIR   — path to repository include/

if(NOT CXX_COMPILER)
    message(FATAL_ERROR "CXX_COMPILER must be provided")
endif()
if(NOT INCLUDE_DIR)
    message(FATAL_ERROR "INCLUDE_DIR must be provided")
endif()
if(NOT SAFECPP_INCLUDE_DIR)
    message(FATAL_ERROR "SAFECPP_INCLUDE_DIR must be provided")
endif()
if(NOT CRYPTO_INCLUDE_DIR)
    message(FATAL_ERROR "CRYPTO_INCLUDE_DIR must be provided")
endif()

set(test_dir "${CMAKE_CURRENT_BINARY_DIR}/flight_ledger_compile_fail_test")
file(REMOVE_RECURSE "${test_dir}")
file(MAKE_DIRECTORY "${test_dir}")
set(src_file "${test_dir}/cases.cc")

file(WRITE "${src_file}" [=[
#include "rut/runtime/flight_ledger.h"
#include "rut/runtime/connection_base.h"
#include "completion_dispatch_fixture.h"

#ifdef __linux__
#include "rut/runtime/io_uring_backend.h"
#ifdef CHECK_BATCH
#include "rut/runtime/iouring_event_loop.h"
template <typename Backend>
concept UnrestrictedWait = requires(Backend& backend, rut::IoEvent* events) {
    backend.wait_owned(events, 1, nullptr, 0, false, 0);
};
static_assert(!UnrestrictedWait<rut::IoUringBackend>);

template <typename Table>
concept MutableSend = requires(Table& t) { t[0].remaining = 0; };
template <typename Table>
concept RawSendSource = requires(Table& t) { t[0].src.data(); };
template <typename Table>
concept RawSendVector = requires(Table& t) { t[0].vector; };
template <typename Table>
concept RawSendTable = requires(Table& t) { t.data(); };
template <typename Table>
concept ReadOnlySend = requires(Table& t, const rut::u8* bytes) {
    t[0].src.matches(bytes);
    t[0].remaining;
    t[0].generation;
} && !MutableSend<Table> && !RawSendSource<Table> && !RawSendVector<Table> && !RawSendTable<Table>;
static_assert(ReadOnlySend<decltype(rut::IoUringBackend::send_state)>);
static_assert(ReadOnlySend<decltype(rut::IoUringBackend::upstream_send_state)>);

template <typename Conn>
concept ReplaceSendPins = requires(Conn& c) { c.slice_sends = {}; };
static_assert(!ReplaceSendPins<rut::Connection>);

template <typename Slot>
concept ExposesStorage = requires(Slot& s) { s.storage; };
template <typename Slot>
concept CanRelease = requires(Slot& s, rut::SlicePool& pool) { s.release(pool); };
template <typename Slot>
concept CanTake = requires(Slot& s) { s.take(); };
template <typename Slot>
concept CanStore = requires(Slot& s, rut::SlicePool& pool, rut::SliceLease& lease) {
    s.store(pool, lease.transfer());
};
template <typename Slot>
concept CanInstall = requires(Slot& s, rut::SliceLease& lease) {
    s.store_into_empty(lease.transfer());
};
template <typename Slot>
concept CanRestore = requires(Slot& s) { s.restore(s); };
template <typename Slot>
concept ReadOnlySlice = requires(const Slot& s) { s.data(); s.capacity(); s.empty(); } &&
    !ExposesStorage<Slot> && !CanRelease<Slot> && !CanTake<Slot> && !CanStore<Slot> &&
    !CanInstall<Slot> && !CanRestore<Slot> && !__is_constructible(Slot, const Slot&) &&
    !__is_assignable(Slot&, Slot) && !__is_assignable(Slot&, rut::SliceSlot) &&
    !__is_convertible(Slot&, rut::SliceSlot&);
static_assert(ReadOnlySlice<decltype(rut::Connection::recv_slice)>);
static_assert(ReadOnlySlice<decltype(rut::Connection::upstream_recv_slice)>);
static_assert(ReadOnlySlice<decltype(rut::Connection::upstream_relay_slice)>);

void independent_batches(rut::IoUringEventLoop& first, rut::IoUringEventLoop& second) {
    rut::IoUringEventLoop::CompletionBatch a(first);
    { rut::IoUringEventLoop::CompletionBatch b(second); }
    { rut::IoUringEventLoop::CompletionBatch next(second); }
    second.shutdown();
    second.backend.shutdown();
}
#if defined(BAD_BATCH_STORAGE)
void bypass_storage_lifetime(rut::IoUringEventLoop& loop) {
    loop.conns[0].slice_sends.upstream = {};
    loop.conns[0].slice_sends.downstream = {};
    loop.backend.send_state.entries.destroy();
    rut::IoUringBackend::SendAccess::clear_send(loop.backend.send_state, 0);
    rut::IoUringBackend::SendAccess::initialize_sends(loop.backend, 0);
    auto slots = loop.init_slot_storage(32);
    loop.destroy_slot_storage();
    auto sends = loop.backend.init_send_state_storage(32);
    loop.backend.destroy_send_state_storage();
    (void)rut::IoUringBackend::SchedulerAccess::has_ordinary_work(
        loop.backend, [](auto, bool) { return false; });
    (void)sizeof(rut::IoUringBackend::SelectedBuffer*);
    (void)loop.backend.drain_for_shutdown();
    (void)&rut::IoUringBackend::release_drained_storage;
    loop.release_deferred_epoch(loop.conns[0]);
    auto indirect = rut::IoUringBackend::StorageAccess::init(loop.backend, 32);
    rut::IoUringBackend::StorageAccess::destroy(loop.backend);
}
#endif
#if defined(BAD_BATCH_DRAIN_DROP) || defined(BAD_BATCH_DRAIN_REPLAY)
namespace rut {
struct IoUringStorageFixture {
    static void misuse(IoUringBackend& backend) {
        IoUringBackend::ShutdownDrain proof(backend);
#ifdef BAD_BATCH_DRAIN_REPLAY
        proof.consume(backend);
        proof.consume(backend);
#endif
    }
};
}
#endif
// Check reader exclusion even for privileged storage calls.
#if defined(BAD_BATCH_LOOP_TEARDOWN) || defined(BAD_BATCH_BACKEND_TEARDOWN)
namespace rut {
struct IoUringStorageFixture {
    static void check_batch(IoUringEventLoop&, const IoEvent&);
};
}
void rut::IoUringStorageFixture::check_batch(IoUringEventLoop& loop, const IoEvent& ev) {
#else
void check_batch(rut::IoUringEventLoop& loop, const rut::IoEvent& ev) {
#endif
    rut::IoUringEventLoop::CompletionBatch batch(loop);
#if defined(BAD_BATCH_LOOP_TEARDOWN)
    auto init = loop.init(0, -1);
    auto slots = loop.init_slot_storage(32);
    loop.destroy_slot_storage();
    loop.shutdown();
    loop.~IoUringEventLoop();
#elif defined(BAD_BATCH_BACKEND_TEARDOWN)
    auto init = loop.backend.init(0, -1);
    auto sends = loop.backend.init_send_state_storage(32);
    loop.backend.destroy_send_state_storage();
    loop.backend.shutdown();
    loop.backend.~IoUringBackend();
#elif defined(BAD_BATCH_OVERLAP)
    rut::IoUringEventLoop::CompletionBatch second(loop);
#elif defined(BAD_BATCH_ACCESS)
    rut::IoUringBackend::BatchAccess forged{loop.backend};
#elif defined(BAD_BATCH_RAW)
    loop.dispatch(ev);
    loop.dispatch_batch(&ev, 1);
#elif defined(BAD_BATCH_COPY)
    auto copy = batch;
#elif defined(BAD_BATCH_EMPTY)
    batch.dispatch();
#else
    (void)batch.wait(false, 0);
#if defined(BAD_BATCH_OVERWRITE)
    (void)batch.wait(false, 0);
#endif
#if !defined(BAD_BATCH_DROP)
    if (loop.backend.failure_code()) {
        batch.discard_failed();
        return;
    }
    batch.dispatch();
#if defined(BAD_BATCH_REPLAY)
    batch.dispatch();
#endif
#endif
#endif
}
#endif
#endif

using namespace rut;

#ifdef __linux__
void record_upstream_pause(IoUringBackend& backend, Connection& conn, bool branch) {
#if defined(BAD_DROP_UPSTREAM_PAUSE)
    (void)backend.submit_upstream_recv_pause(conn);
#else
    auto submission = backend.submit_upstream_recv_pause(conn);
#if !defined(BAD_UNCHECKED_UPSTREAM_PAUSE)
    if (!submission) return;
#endif
#if defined(BAD_LEAK_UPSTREAM_PAUSE_BRANCH)
    if (branch) return;
#endif
    submission.record(conn);
#if defined(BAD_DOUBLE_UPSTREAM_PAUSE)
    submission.record(conn);
#endif
#endif
}

void record_wait(IoUringBackend& backend, Connection& conn, bool branch) {
#if defined(BAD_FORGE_WAIT)
    IoUringBackend::WaitSubmission forged{};
    if (forged) forged.record(conn);
#elif defined(BAD_DROP_WAIT)
    (void)backend.submit_yield_timeout(conn, 10);
#elif defined(BAD_DROP_WAIT_RELAY)
    (void)backend.submit_relay_poll(conn, IoEventType::RelayRead);
#else
    auto submission = backend.submit_yield_timeout(conn, 10);
#if !defined(BAD_UNCHECKED_WAIT)
    if (!submission) return;
#endif
#if defined(BAD_LEAK_WAIT_BRANCH)
    if (branch) return;
#endif
    submission.record(conn);
#if defined(BAD_DOUBLE_WAIT)
    submission.record(conn);
#endif
#endif
}

void record_cancel(IoUringBackend& backend, Connection& conn, bool branch) {
#if defined(BAD_FORGE_CANCEL)
    IoUringBackend::CancelSubmission forged{};
    if (forged) forged.record(conn);
#elif defined(BAD_DROP_CANCEL)
    (void)backend.submit_close_cancels(conn, false);
#elif defined(BAD_DROP_CANCEL_RETIREMENT)
    (void)backend.submit_retirement_cancel(conn, kUpstreamOpConnect);
#elif defined(BAD_DROP_CANCEL_RELAY)
    (void)backend.submit_relay_cancel(conn, IoEventType::RelayRead);
#elif defined(BAD_DROP_UPSTREAM_IO_CONNECT)
    (void)backend.submit_upstream_connect(conn, nullptr, 16);
#else
    auto submission = backend.submit_close_cancels(conn, false);
#if !defined(BAD_UNCHECKED_CANCEL)
    if (!submission) return;
#endif
#if defined(BAD_LEAK_CANCEL_BRANCH)
    if (branch) return;
#endif
    submission.record(conn);
#if defined(BAD_DOUBLE_CANCEL)
    submission.record(conn);
#endif
#endif
}

void record_upstream_io(IoUringBackend& backend, Connection& conn, bool branch) {
#if defined(BAD_FORGE_UPSTREAM_IO)
    IoUringBackend::UpstreamSubmission forged{};
    if (forged) forged.record(conn);
#elif defined(BAD_DROP_UPSTREAM_IO)
    (void)backend.submit_upstream_send(conn, nullptr, 64);
#elif defined(BAD_DROP_UPSTREAM_RECV)
    (void)backend.submit_upstream_recv(conn, IoUringBackend::UpstreamRecvMode::Multishot);
#else
    auto submission = backend.submit_upstream_send(conn, nullptr, 64);
#if !defined(BAD_UNCHECKED_UPSTREAM_IO)
    if (!submission) return;
#endif
#if defined(BAD_LEAK_UPSTREAM_IO_BRANCH)
    if (branch) return;
#endif
    submission.record(conn);
#if defined(BAD_DOUBLE_UPSTREAM_IO)
    submission.record(conn);
#endif
#endif
}

void record_send(IoUringBackend& backend, Connection& conn, bool branch) {
#if defined(BAD_FORGE_SEND)
    IoUringBackend::SendSubmission forged{0};
    if (forged) forged.record(conn);
#elif defined(BAD_DROP_SEND)
    (void)backend.submit_send(conn, nullptr, 64, 1, branch);
#else
    auto submission = backend.submit_send(conn, nullptr, 64, 1, branch);
#if !defined(BAD_UNCHECKED_SEND)
    if (!submission) return;
#endif
#if defined(BAD_LEAK_SEND_BRANCH)
    if (branch) return;
#endif
    submission.record(conn);
#if defined(BAD_DOUBLE_SEND)
    submission.record(conn);
#endif
#endif
}

void record_recv(IoUringBackend& backend, Connection& conn, bool branch) {
#if defined(BAD_FORGE_RECV)
    IoUringBackend::RecvSubmission forged{0};
    if (forged) forged.record(conn);
#elif defined(BAD_DROP_RECV)
    (void)backend.submit_recv(conn, branch, 64);
#else
    auto submission = backend.submit_recv(conn, branch, 64);
#if !defined(BAD_UNCHECKED_RECV)
    if (!submission) return;
#endif
#if defined(BAD_LEAK_RECV_BRANCH)
    if (branch) return;
#endif
    submission.record(conn);
#if defined(BAD_DOUBLE_RECV)
    submission.record(conn);
#endif
#endif
}

void record_pause(IoUringBackend& backend, Connection& conn, bool branch) {
#if defined(BAD_FORGE_PAUSE)
    IoUringBackend::RecvPauseSubmission forged{0};
    if (forged) forged.record(conn);
#elif defined(BAD_DROP_PAUSE)
    (void)backend.submit_recv_pause(conn);
#else
    auto submission = backend.submit_recv_pause(conn);
#if !defined(BAD_UNCHECKED_PAUSE)
    if (!submission) return;
#endif
#if defined(BAD_LEAK_PAUSE_BRANCH)
    if (branch) return;
#endif
    submission.record(conn);
#if defined(BAD_DOUBLE_PAUSE)
    submission.record(conn);
#endif
#endif
}
#endif

using CountedSlot = ConnectionBase;

#if defined(BAD_FORGE_DISPATCH)
void forge(const IoEvent& ev) { CompletionDispatch forged(ev); }
#elif defined(BAD_MISSING_OWNER)
void claim_without_owner(CompletionDispatch& dispatch) { (void)dispatch.claim(); }
#elif defined(BAD_DIRECT_CLAIM)
void claim(CountedSlot& conn, CompletionDispatch& dispatch) {
    (void)FlightLedger::consume_completion(conn, dispatch.claim(conn));
}
#elif defined(BAD_COPY_DISPATCH)
void copy(const CompletionDispatch& dispatch) { auto duplicate = dispatch; }
#endif

void complete(CountedSlot& conn, const IoEvent& ev, bool branch) {
    CompletionDispatchFixture flight(ev);
#if defined(BAD_FORGE_COMPLETION)
    CompletionProof proof{{}};
#elif defined(BAD_MISSING_PROOF)
    (void)FlightLedger::consume_completion(conn);
#elif defined(BAD_DIRECT_SEND_ADVANCE)
    (void)conn.send_flight.advance_target(1);
#elif defined(BAD_DIRECT_RECORD)
    FlightLedger::record_submission(conn);
    (void)conn.connect_flight.record(1, 0);
#elif defined(BAD_DIRECT_CONNECT_RETIRE)
    conn.connect_flight.retire(0);
#elif defined(BAD_DROP_COMPLETION)
    (void)flight.claim(conn);
    return;
#else
    auto proof = flight.claim(conn);
#if defined(BAD_LEAK_COMPLETION_BRANCH)
    if (branch) return;
#endif
    (void)FlightLedger::consume_completion(conn, proof.transfer());
#if defined(BAD_DOUBLE_COMPLETION)
    (void)FlightLedger::consume_completion(conn, proof.transfer());
#endif
#endif
}

namespace rut {
struct FlightLedgerFixture {
    [[nodiscard]] static QuiescentProof prove(const FlightQuiescenceInput& input) {
        return FlightLedger::try_prove_quiescent(0, input);
    }
};
}

#if defined(BAD_RAW_RECLAMATION)
void bypass_ledger(CountedSlot& conn) {
    auto proof = FlightLedger::try_prove_quiescent(0, FlightQuiescenceInput{});
    if (proof) proof.dismiss();
    (void)FlightLedger::consume_owned_op(&conn.pending_ops, &conn.flight_accounting_quarantined);
}
#endif

static i64 sink(RUT_CONSUME_PARAM QuiescentProof&& proof) {
    return proof.consume();
}

void valid_paths(const FlightQuiescenceInput& input, bool branch) {
    QuiescentProof proof = FlightLedgerFixture::prove(input);
    if (!proof) return;
    if (branch) {
        (void)sink(proof.transfer());
    } else {
        proof.dismiss();
    }
}

#if defined(BAD_FORGE_QUIESCENT_PROOF)
void bad_case() {
    QuiescentProof forged{0, true};
    (void)sink(forged.transfer());
}
#elif defined(BAD_LEAK_QUIESCENT_PROOF_BRANCH)
void bad_case(const FlightQuiescenceInput& input, bool branch) {
    QuiescentProof proof = FlightLedgerFixture::prove(input);
    if (!proof) return;
    if (branch) return;
    (void)sink(proof.transfer());
}
#elif defined(BAD_USE_UNCHECKED_QUIESCENT_PROOF)
void bad_case(const FlightQuiescenceInput& input) {
    QuiescentProof proof = FlightLedgerFixture::prove(input);
    (void)sink(proof.transfer());
}
#elif defined(BAD_DOUBLE_CONSUME_QUIESCENT_PROOF)
void bad_case(const FlightQuiescenceInput& input, bool branch) {
    QuiescentProof proof = FlightLedgerFixture::prove(input);
    if (!proof) return;
    if (branch) (void)sink(proof.transfer());
    (void)sink(proof.transfer());
}
#elif defined(BAD_DEFAULT_PROOF_INTO_SINK)
void bad_case() {
    QuiescentProof empty{};
    (void)sink(empty.transfer());
}
#endif
]=])

# Check every raw entry point in a single production-mode compilation.
set(raw_io_members
    add_recv add_recv_once add_recv_upstream add_recv_upstream_once
    add_recv_upstream_direct add_first_response_recv cancel_retiring_upstream
    cancel_retiring_upstream_recv add_send add_send_file add_send_after_direct_write
    add_send_upstream add_connect cancel wait harvest
    ring_fd sq_head sq_tail sq_flags sq_ring_mask sq_array sq_entries sq_ring_entries
    sq_ring_ptr sq_ring_sz sqes_ptr sqes_sz disable_full_sq_flush pending needs_drain
    buf_ring buf_base large_buf_ring large_buf_base return_buffer
    provided_buffer_data provided_buffer_size provided_buffer_id_valid setup_buf_ring setup_extra_buf_ring
    cq_head cq_tail cq_ring_mask cq_entries cq_ring_entries cq_ring_ptr cq_ring_sz publish_cq_head
    get_sqe get_sqe_flushing publish_sqe account_enter_result enter_pending
    probe_nop_inject_result submit_timer_read submit_background_timer_poll)
file(APPEND "${src_file}" "\n#if defined(BAD_RAW_IO)\nvoid raw_io() {\n")
foreach(method IN LISTS raw_io_members)
    file(APPEND "${src_file}" "    (void)&IoUringBackend::${method};\n")
endforeach()
file(APPEND "${src_file}" "}\n#endif\n")

set(common_flags
    -std=c++23
    -fno-exceptions
    -fno-rtti
    -Wconsumed
    -Werror=consumed
    -Werror=thread-safety
    "-I${INCLUDE_DIR}"
    "-I${SAFECPP_INCLUDE_DIR}"
    "-I${CRYPTO_INCLUDE_DIR}"
    "-I${CMAKE_CURRENT_LIST_DIR}"
    -fsyntax-only
    "${src_file}"
)

# Baseline valid paths must compile cleanly.
execute_process(
    COMMAND "${CXX_COMPILER}" ${common_flags} -DCHECK_BATCH
    RESULT_VARIABLE baseline_rc
    OUTPUT_VARIABLE baseline_out
    ERROR_VARIABLE baseline_err
)
if(NOT baseline_rc EQUAL 0)
    message(FATAL_ERROR
        "Valid QuiescentProof baseline failed to compile (rc=${baseline_rc}):\n${baseline_err}")
endif()

set(negative_cases
    BAD_DIRECT_RECORD BAD_MISSING_OWNER BAD_MISSING_PROOF BAD_COPY_DISPATCH BAD_FORGE_DISPATCH BAD_DIRECT_CLAIM
    BAD_DIRECT_CONNECT_RETIRE BAD_DIRECT_SEND_ADVANCE
    BAD_FORGE_COMPLETION BAD_DROP_COMPLETION BAD_LEAK_COMPLETION_BRANCH BAD_DOUBLE_COMPLETION
    BAD_RAW_RECLAMATION BAD_FORGE_QUIESCENT_PROOF
    BAD_LEAK_QUIESCENT_PROOF_BRANCH
    BAD_USE_UNCHECKED_QUIESCENT_PROOF
    BAD_DOUBLE_CONSUME_QUIESCENT_PROOF
    BAD_DEFAULT_PROOF_INTO_SINK
)

if(CMAKE_HOST_SYSTEM_NAME STREQUAL "Linux")
    list(APPEND negative_cases BAD_BATCH_DRAIN_DROP BAD_BATCH_DRAIN_REPLAY
         BAD_BATCH_STORAGE BAD_BATCH_LOOP_TEARDOWN BAD_BATCH_BACKEND_TEARDOWN
         BAD_BATCH_OVERLAP BAD_BATCH_ACCESS
         BAD_BATCH_RAW BAD_BATCH_COPY BAD_BATCH_EMPTY BAD_BATCH_OVERWRITE
         BAD_BATCH_DROP BAD_BATCH_REPLAY BAD_RAW_IO BAD_FORGE_WAIT BAD_DROP_WAIT BAD_UNCHECKED_WAIT
         BAD_LEAK_WAIT_BRANCH BAD_DOUBLE_WAIT BAD_DROP_WAIT_RELAY
         BAD_FORGE_CANCEL BAD_DROP_CANCEL BAD_UNCHECKED_CANCEL
         BAD_LEAK_CANCEL_BRANCH BAD_DOUBLE_CANCEL BAD_DROP_CANCEL_RETIREMENT BAD_DROP_CANCEL_RELAY
         BAD_DROP_UPSTREAM_IO_CONNECT BAD_FORGE_UPSTREAM_IO BAD_DROP_UPSTREAM_IO BAD_DROP_UPSTREAM_RECV
         BAD_UNCHECKED_UPSTREAM_IO BAD_LEAK_UPSTREAM_IO_BRANCH BAD_DOUBLE_UPSTREAM_IO
         BAD_FORGE_SEND BAD_DROP_SEND BAD_UNCHECKED_SEND
         BAD_LEAK_SEND_BRANCH BAD_DOUBLE_SEND BAD_FORGE_RECV BAD_DROP_RECV BAD_UNCHECKED_RECV
         BAD_LEAK_RECV_BRANCH BAD_DOUBLE_RECV BAD_FORGE_PAUSE BAD_DROP_PAUSE BAD_UNCHECKED_PAUSE
         BAD_LEAK_PAUSE_BRANCH BAD_DOUBLE_PAUSE
         BAD_DROP_UPSTREAM_PAUSE BAD_UNCHECKED_UPSTREAM_PAUSE
         BAD_LEAK_UPSTREAM_PAUSE_BRANCH BAD_DOUBLE_UPSTREAM_PAUSE)
endif()

find_program(PYTHON3_BIN NAMES python3)
set(results_dir "${test_dir}/results")
set(used_parallel FALSE)
if(PYTHON3_BIN)
    file(MAKE_DIRECTORY "${results_dir}")
    set(manifest_file "${test_dir}/cases.txt")
    set(manifest_lines "")
    foreach(case_macro IN LISTS negative_cases)
        set(extra_flags "")
        if(case_macro MATCHES "^BAD_BATCH_")
            set(extra_flags "-DCHECK_BATCH")
        elseif(case_macro STREQUAL "BAD_RAW_IO")
            # Require a diagnostic for every member, beyond Clang's default limit.
            set(extra_flags "-ferror-limit=0")
        endif()
        string(APPEND manifest_lines "${case_macro}\t${extra_flags}\n")
    endforeach()
    file(WRITE "${manifest_file}" "${manifest_lines}")
    set(runner_py "${test_dir}/run_cases.py")
    file(WRITE "${runner_py}" [=[
from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import subprocess
import sys

manifest = Path(sys.argv[1])
results_dir = Path(sys.argv[2])
base_cmd = sys.argv[3:]
cases = []
for line in manifest.read_text(encoding='utf-8').splitlines():
    if not line:
        continue
    macro, _, extra = line.partition('\t')
    cases.append((macro, extra.split() if extra else []))

def run_case(item):
    macro, extra = item
    proc = subprocess.run(
        [*base_cmd, *extra, f'-D{macro}'],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
        errors='replace',
    )
    (results_dir / f'{macro}.rc').write_text(str(proc.returncode), encoding='utf-8')
    (results_dir / f'{macro}.err').write_text(proc.stderr, encoding='utf-8')

workers = min(max(1, os.cpu_count() or 1), 4, max(1, len(cases)))
with ThreadPoolExecutor(max_workers=workers) as pool:
    list(pool.map(run_case, cases))
]=])
    execute_process(
        COMMAND "${PYTHON3_BIN}" "${runner_py}" "${manifest_file}" "${results_dir}" "${CXX_COMPILER}" ${common_flags}
        RESULT_VARIABLE batch_rc
        ERROR_VARIABLE batch_err
    )
    if(NOT batch_rc EQUAL 0)
        message(FATAL_ERROR "Parallel flight_ledger compile-fail runner failed (rc=${batch_rc}):\n${batch_err}")
    endif()
    set(used_parallel TRUE)
endif()

foreach(case_macro IN LISTS negative_cases)
    if(used_parallel)
        file(READ "${results_dir}/${case_macro}.rc" case_rc)
        string(STRIP "${case_rc}" case_rc)
        file(READ "${results_dir}/${case_macro}.err" case_err)
    else()
        set(extra_flags)
        if(case_macro MATCHES "^BAD_BATCH_")
            set(extra_flags -DCHECK_BATCH)
        elseif(case_macro STREQUAL "BAD_RAW_IO")
            # Require a diagnostic for every member, beyond Clang's default limit.
            set(extra_flags -ferror-limit=0)
        endif()
        execute_process(
            COMMAND "${CXX_COMPILER}" ${common_flags} ${extra_flags} "-D${case_macro}"
            RESULT_VARIABLE case_rc
            OUTPUT_VARIABLE case_out
            ERROR_VARIABLE case_err
        )
    endif()
    if(case_rc EQUAL 0)
        message(FATAL_ERROR
            "Expected compile failure for ${case_macro}, but compilation succeeded!")
    endif()
    if(case_macro MATCHES "^BAD_BATCH_.*_TEARDOWN$")
        if(case_macro STREQUAL "BAD_BATCH_LOOP_TEARDOWN")
            set(blocked_methods init_slot_storage destroy_slot_storage ~IoUringEventLoop)
        else()
            set(blocked_methods init_send_state_storage destroy_send_state_storage ~IoUringBackend)
        endif()
        foreach(method IN ITEMS init shutdown ${blocked_methods})
            if(NOT case_err MATCHES "cannot call function '${method}' while exclusive owner")
                message(FATAL_ERROR "Missing reader exclusion for ${method}: ${case_err}")
            endif()
        endforeach()
    elseif(case_macro STREQUAL "BAD_BATCH_STORAGE")
        foreach(method IN ITEMS upstream downstream entries clear_send initialize_sends init_slot_storage destroy_slot_storage init_send_state_storage
                                destroy_send_state_storage release_deferred_epoch init destroy
                                drain_for_shutdown release_drained_storage has_ordinary_work SelectedBuffer)
            if(NOT case_err MATCHES "'${method}' is a private member")
                message(FATAL_ERROR "Missing private access error for ${method}: ${case_err}")
            endif()
        endforeach()
    elseif(case_macro STREQUAL "BAD_BATCH_OVERLAP")
        if(NOT case_err MATCHES "already held" OR NOT case_err MATCHES "-Wthread-safety")
            message(FATAL_ERROR "Expected duplicate completion reader diagnostic: ${case_err}")
        endif()
    elseif(case_macro STREQUAL "BAD_BATCH_ACCESS")
        if(NOT case_err MATCHES "private constructor")
            message(FATAL_ERROR "Expected private batch access constructor: ${case_err}")
        endif()
    elseif(case_macro STREQUAL "BAD_BATCH_RAW")
        foreach(method IN ITEMS dispatch dispatch_batch)
            if(NOT case_err MATCHES "'${method}' is a private member")
                message(FATAL_ERROR "Missing private access error for ${method}: ${case_err}")
            endif()
        endforeach()
    elseif(case_macro STREQUAL "BAD_BATCH_COPY")
        if(NOT case_err MATCHES "deleted constructor")
            message(FATAL_ERROR "Expected noncopyable batch: ${case_err}")
        endif()
    elseif(case_macro MATCHES "^BAD_BATCH_")
        if(NOT case_err MATCHES "-Wconsumed")
            message(FATAL_ERROR "Expected a linear batch diagnostic for ${case_macro}: ${case_err}")
        endif()
    elseif(case_macro STREQUAL "BAD_RAW_IO")
        foreach(method IN LISTS raw_io_members)
            if(NOT case_err MATCHES "'${method}' is a private member")
                message(FATAL_ERROR "Missing private access error for ${method}: ${case_err}")
            endif()
        endforeach()
    elseif(case_macro STREQUAL "BAD_RAW_RECLAMATION")
        foreach(method IN ITEMS try_prove_quiescent consume_owned_op)
            if(NOT case_err MATCHES "'${method}' is a private member")
                message(FATAL_ERROR "Missing private access error for ${method}: ${case_err}")
            endif()
        endforeach()
    elseif(case_macro STREQUAL "BAD_FORGE_QUIESCENT_PROOF")
        if(NOT case_err MATCHES "private constructor")
            message(FATAL_ERROR "Expected private proof constructor: ${case_err}")
        endif()
    elseif(case_macro MATCHES "QUIESCENT_PROOF|BAD_DEFAULT_PROOF_INTO_SINK")
        if(NOT case_err MATCHES "-Wconsumed")
            message(FATAL_ERROR "Expected linear proof diagnostic for ${case_macro}: ${case_err}")
        endif()
    elseif(case_macro STREQUAL "BAD_DIRECT_RECORD")
        if(NOT case_err MATCHES "'record_submission' is a private member" OR
           NOT case_err MATCHES "'record' is a private member")
            message(FATAL_ERROR "Expected both private recording diagnostics: ${case_err}")
        endif()
    elseif(case_macro STREQUAL "BAD_MISSING_OWNER")
        if(NOT case_err MATCHES "no matching member function for call to 'claim'")
            message(FATAL_ERROR "Unexpected failure for ${case_macro}: ${case_err}")
        endif()
    elseif(case_macro STREQUAL "BAD_MISSING_PROOF")
        if(NOT case_err MATCHES "no matching function for call to 'consume_completion'")
            message(FATAL_ERROR "Unexpected failure for ${case_macro}: ${case_err}")
        endif()
    elseif(case_macro STREQUAL "BAD_DIRECT_SEND_ADVANCE")
        if(NOT case_err MATCHES "'advance_target' is a private member")
            message(FATAL_ERROR "Unexpected failure for ${case_macro}: ${case_err}")
        endif()
    elseif(case_macro STREQUAL "BAD_DIRECT_CONNECT_RETIRE")
        if(NOT case_err MATCHES "'retire' is a private member")
            message(FATAL_ERROR "Unexpected failure for ${case_macro}: ${case_err}")
        endif()
    elseif(case_macro STREQUAL "BAD_DIRECT_CLAIM")
        if(NOT case_err MATCHES "'claim' is a private member")
            message(FATAL_ERROR "Unexpected failure for ${case_macro}: ${case_err}")
        endif()
    elseif(case_macro STREQUAL "BAD_COPY_DISPATCH")
        if(NOT case_err MATCHES "deleted constructor")
            message(FATAL_ERROR "Unexpected failure for ${case_macro}: ${case_err}")
        endif()
    elseif(case_macro MATCHES "^BAD_FORGE_(DISPATCH|PAUSE|RECV|SEND|UPSTREAM_IO|CANCEL|WAIT|COMPLETION)$")
        if(NOT case_err MATCHES "private constructor")
            message(FATAL_ERROR "Unexpected failure for ${case_macro}: ${case_err}")
        endif()
    elseif(case_macro MATCHES "_(PAUSE|RECV|SEND|UPSTREAM_IO|CANCEL|WAIT|COMPLETION)" AND NOT case_err MATCHES "-Wconsumed")
        message(FATAL_ERROR "Expected a linear ownership diagnostic for ${case_macro}: ${case_err}")
    endif()
endforeach()

file(REMOVE_RECURSE "${test_dir}")
