# Fault shims live in a dylib on macOS so dyld can interpose calls from LLVM.
# Linux keeps the existing directly linked syscall overrides.
set(CHECK_GRPC_COMMAND)
set(CHECK_GRPC_DEPENDS)
if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    set(CHECK_GRPC_COMMAND COMMAND $<TARGET_FILE:test_grpc_proxy>)
    set(CHECK_GRPC_DEPENDS test_grpc_proxy)
endif()

if(APPLE)
    add_library(rut_test_fault SHARED ${PROJECT_SOURCE_DIR}/testing/fault_injection.cc)
else()
    add_library(rut_test_fault OBJECT ${PROJECT_SOURCE_DIR}/testing/fault_injection.cc)
endif()
target_include_directories(rut_test_fault PRIVATE
    ${PROJECT_SOURCE_DIR}/include ${PROJECT_SOURCE_DIR}/testing)

add_executable(test_framework test_framework.cc)
target_include_directories(test_framework PRIVATE
    ${PROJECT_SOURCE_DIR}/include
    ${PROJECT_SOURCE_DIR}/testing
)
add_test(NAME test_framework COMMAND test_framework)
if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    add_executable(test_forked_control_tree test_forked_control_tree.cc)
    target_include_directories(test_forked_control_tree PRIVATE
        ${PROJECT_SOURCE_DIR}/testing)
    add_test(NAME test_forked_control_tree COMMAND test_forked_control_tree)
    set_tests_properties(test_forked_control_tree PROPERTIES
        LABELS "unit" TIMEOUT 30 SKIP_RETURN_CODE 77)
endif()
set_tests_properties(test_framework PROPERTIES WILL_FAIL TRUE)
add_test(NAME test_framework_sharding COMMAND test_framework --sharding-self-test)
set_tests_properties(test_framework_sharding PROPERTIES LABELS "unit" TIMEOUT 30)

add_test(NAME test_rut_openssl_compiler
    COMMAND ${CMAKE_COMMAND} -P ${CMAKE_CURRENT_SOURCE_DIR}/test_rut_openssl_compiler.cmake)
set_tests_properties(test_rut_openssl_compiler PROPERTIES LABELS "unit" TIMEOUT 30)

# Pure #358 Stage 2a1 fixture-worker protocol self-check.  This deliberately
# has no Docker/network label and runs in ordinary CI on an unprivileged host.
add_library(fixture_worker_protocol STATIC fixture_worker_protocol.cc)
target_include_directories(fixture_worker_protocol PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})

add_executable(test_fixture_worker_protocol test_fixture_worker_protocol.cc)
target_link_libraries(test_fixture_worker_protocol PRIVATE fixture_worker_protocol)
add_test(NAME test_fixture_worker_protocol COMMAND test_fixture_worker_protocol)
set_tests_properties(test_fixture_worker_protocol PROPERTIES
    LABELS "unit"
    RUN_SERIAL TRUE
    TIMEOUT 30
)

# Pure bounded IPv4 HTTP exchange/parser self-check. No Docker, nginx, RUT,
# converter, or runtime behavior is involved.
add_executable(test_fixture_bounded_http_exchange
    test_fixture_bounded_http_exchange.cc)
add_library(fixture_bounded_http_exchange STATIC fixture_bounded_http_exchange.cc)
target_compile_definitions(fixture_bounded_http_exchange PRIVATE
    RUT_BOUNDED_HTTP_EXCHANGE_TEST_SEAM)
target_compile_definitions(test_fixture_bounded_http_exchange PRIVATE
    RUT_BOUNDED_HTTP_EXCHANGE_TEST_SEAM)
target_include_directories(fixture_bounded_http_exchange PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR})
target_include_directories(test_fixture_bounded_http_exchange PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(test_fixture_bounded_http_exchange PRIVATE fixture_bounded_http_exchange)
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(test_fixture_bounded_http_exchange PRIVATE -fexceptions)
endif()
add_test(NAME test_fixture_bounded_http_exchange
    COMMAND test_fixture_bounded_http_exchange)
set_tests_properties(test_fixture_bounded_http_exchange PROPERTIES
    LABELS "unit"
    RUN_SERIAL TRUE
    TIMEOUT 30)

# Pure #377 CollisionRelease v2 authenticated codec/state machine. The library
# reuses common worker framing but owns no process, listener or runtime state.
add_library(fixture_collision_release_protocol STATIC
    fixture_collision_release_protocol.cc)
target_include_directories(fixture_collision_release_protocol PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(fixture_collision_release_protocol PUBLIC fixture_worker_protocol)

add_executable(test_fixture_collision_release_protocol
    test_fixture_collision_release_protocol.cc)
target_link_libraries(test_fixture_collision_release_protocol PRIVATE
    fixture_collision_release_protocol)
add_test(NAME test_fixture_collision_release_protocol
    COMMAND test_fixture_collision_release_protocol)
set_tests_properties(test_fixture_collision_release_protocol PROPERTIES
    LABELS "unit"
    RUN_SERIAL TRUE
    TIMEOUT 30)

# Pure #377 type-59 Canonical collision/release scalar evidence codec and
# nine-event receiver.  It reuses only the common v1 frame/token transport;
# no broker, process, socket, or runtime target is linked.
add_library(fixture_collision_release_evidence_protocol STATIC
    fixture_collision_release_evidence_protocol.cc)
target_include_directories(fixture_collision_release_evidence_protocol PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(fixture_collision_release_evidence_protocol PUBLIC
    fixture_worker_protocol)

add_executable(test_fixture_collision_release_evidence_protocol
    test_fixture_collision_release_evidence_protocol.cc)
target_link_libraries(test_fixture_collision_release_evidence_protocol PRIVATE
    fixture_collision_release_evidence_protocol)
add_test(NAME test_fixture_collision_release_evidence_protocol
    COMMAND test_fixture_collision_release_evidence_protocol)
set_tests_properties(test_fixture_collision_release_evidence_protocol PROPERTIES
    LABELS "unit"
    RUN_SERIAL TRUE
    TIMEOUT 30)

# Tests-only authenticated absolute-deadline type-59 evidence transport. It
# returns raw frames to the pure evidence codec and owns no broker, process,
# listener, nginx, converter or runtime behavior.
add_library(fixture_collision_release_evidence_transport STATIC
    fixture_collision_release_evidence_transport.cc)
target_include_directories(fixture_collision_release_evidence_transport PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(fixture_collision_release_evidence_transport PUBLIC
    fixture_collision_release_evidence_protocol)

add_executable(test_fixture_collision_release_evidence_transport
    test_fixture_collision_release_evidence_transport.cc)
target_include_directories(test_fixture_collision_release_evidence_transport PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(test_fixture_collision_release_evidence_transport PRIVATE
    fixture_collision_release_evidence_transport)
add_test(NAME test_fixture_collision_release_evidence_transport
    COMMAND test_fixture_collision_release_evidence_transport)
set_tests_properties(test_fixture_collision_release_evidence_transport PROPERTIES
    LABELS "unit"
    RUN_SERIAL TRUE
    TIMEOUT 30)

# Linux-only, tests-only exact raw TCP reservation custody for #377. This owns
# one bound non-listening socket and performs no broker, runtime or RUT work.
if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    add_library(fixture_exact_tcp_reservation_lease STATIC
        fixture_exact_tcp_reservation_lease.cc)
    target_include_directories(fixture_exact_tcp_reservation_lease PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR})

    add_executable(test_fixture_exact_tcp_reservation_lease
        test_fixture_exact_tcp_reservation_lease.cc)
    target_link_libraries(test_fixture_exact_tcp_reservation_lease PRIVATE
        fixture_exact_tcp_reservation_lease)
    add_test(NAME test_fixture_exact_tcp_reservation_lease
        COMMAND test_fixture_exact_tcp_reservation_lease)
    set_tests_properties(test_fixture_exact_tcp_reservation_lease PROPERTIES
        LABELS "unit"
        RUN_SERIAL TRUE
        SKIP_RETURN_CODE 77
        TIMEOUT 30)
endif()

# Linux custody contracts use renameat2, procfs, pidfds and capability checks.
if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
# Tests-only identity-bound private /tmp directory custody for #377.
add_library(fixture_private_directory_lease STATIC fixture_private_directory_lease.cc)
target_include_directories(fixture_private_directory_lease PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
add_executable(test_fixture_private_directory_lease test_fixture_private_directory_lease.cc)
target_link_libraries(test_fixture_private_directory_lease PRIVATE fixture_private_directory_lease)
add_test(NAME test_fixture_private_directory_lease COMMAND test_fixture_private_directory_lease)
set_tests_properties(test_fixture_private_directory_lease PROPERTIES
    LABELS "unit" RUN_SERIAL TRUE TIMEOUT 30)

add_library(fixture_exact_input_file_lease STATIC fixture_exact_input_file_lease.cc)
target_include_directories(fixture_exact_input_file_lease PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(fixture_exact_input_file_lease PUBLIC fixture_private_directory_lease)
add_executable(test_fixture_exact_input_file_lease test_fixture_exact_input_file_lease.cc)
target_link_libraries(test_fixture_exact_input_file_lease PRIVATE fixture_exact_input_file_lease)
add_test(NAME test_fixture_exact_input_file_lease COMMAND test_fixture_exact_input_file_lease)
set_tests_properties(test_fixture_exact_input_file_lease PROPERTIES LABELS "unit" TIMEOUT 30)

# Pure #377 paused direct-child lease. This owns only a forked readiness/release
# barrier and pidfd authority; source, log, listener and runtime state remain
# in separately reviewed fixtures.
add_library(fixture_wildcard_paused_child_lease STATIC
    fixture_wildcard_paused_child_lease.cc
)

target_link_libraries(fixture_wildcard_paused_child_lease PRIVATE fixture_worker_protocol)
target_include_directories(fixture_wildcard_paused_child_lease PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})

add_executable(test_fixture_wildcard_paused_child_lease
    test_fixture_wildcard_paused_child_lease.cc
)
target_link_libraries(test_fixture_wildcard_paused_child_lease PRIVATE
    fixture_wildcard_paused_child_lease
)
target_include_directories(test_fixture_wildcard_paused_child_lease PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(test_fixture_wildcard_paused_child_lease PRIVATE -fexceptions)
endif()
add_test(NAME test_fixture_wildcard_paused_child_lease
         COMMAND test_fixture_wildcard_paused_child_lease)
set_tests_properties(test_fixture_wildcard_paused_child_lease PROPERTIES
    LABELS "unit"
    RUN_SERIAL TRUE
    TIMEOUT 30
)

# Tests-only fixed privileged identity bundle transport.  This is a pure
# socketpair/SCM_RIGHTS self-check and is not connected to the broker runtime.
add_library(fixture_identity_bundle STATIC fixture_identity_bundle.cc)
target_include_directories(fixture_identity_bundle PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})

add_executable(test_fixture_identity_bundle test_fixture_identity_bundle.cc)
target_link_libraries(test_fixture_identity_bundle PRIVATE fixture_identity_bundle)
add_test(NAME test_fixture_identity_bundle COMMAND test_fixture_identity_bundle)
set_tests_properties(test_fixture_identity_bundle PROPERTIES
    LABELS "unit"
    RUN_SERIAL TRUE
    TIMEOUT 30
)

# Manifest-free bounded ancestry FD transport.  This remains a pure
# socketpair/procfs self-check and is not connected to the privileged broker.
add_library(fixture_ancestry_bundle STATIC fixture_ancestry_bundle.cc)
target_include_directories(fixture_ancestry_bundle PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(fixture_ancestry_bundle PUBLIC fixture_identity_bundle)

add_executable(test_fixture_ancestry_bundle test_fixture_ancestry_bundle.cc)
target_link_libraries(test_fixture_ancestry_bundle PRIVATE fixture_ancestry_bundle)
add_test(NAME test_fixture_ancestry_bundle COMMAND test_fixture_ancestry_bundle)
set_tests_properties(test_fixture_ancestry_bundle PROPERTIES LABELS "unit" RUN_SERIAL TRUE TIMEOUT 30)

# Pure #358 Stage 2a3b sudo/nsenter/launcher causal state model.  This test
# uses synthetic process identities and never invokes sudo or fakes a positive
# privileged semantic run.
add_library(fixture_direct_launch STATIC fixture_direct_launch.cc)
target_include_directories(fixture_direct_launch PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})

add_executable(test_fixture_direct_launch test_fixture_direct_launch.cc)
target_link_libraries(test_fixture_direct_launch PRIVATE fixture_direct_launch)
add_test(NAME test_fixture_direct_launch COMMAND test_fixture_direct_launch)
set_tests_properties(test_fixture_direct_launch PROPERTIES LABELS "unit" TIMEOUT 30)

# Tests-only retained-sudo ancestry collector and exact one-record binder.
add_library(fixture_privileged_ancestry STATIC fixture_privileged_ancestry.cc)
target_include_directories(fixture_privileged_ancestry PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(fixture_privileged_ancestry PUBLIC
    fixture_ancestry_bundle fixture_direct_launch fixture_identity_bundle fixture_worker_protocol)

add_executable(test_fixture_privileged_ancestry test_fixture_privileged_ancestry.cc)
target_link_libraries(test_fixture_privileged_ancestry PRIVATE fixture_privileged_ancestry)
add_test(NAME test_fixture_privileged_ancestry COMMAND test_fixture_privileged_ancestry)
set_tests_properties(test_fixture_privileged_ancestry PROPERTIES LABELS "unit" RUN_SERIAL TRUE TIMEOUT 30)

# Pure #358 listener plan/source/proc-table/collision-log evidence. The library
# is shared with the privileged broker; this focused unit creates no sockets or
# processes.
add_library(fixture_privileged_listener STATIC fixture_privileged_listener.cc)
target_include_directories(fixture_privileged_listener PRIVATE
    ${PROJECT_SOURCE_DIR}/include
    ${CMAKE_CURRENT_SOURCE_DIR}
)

add_executable(test_fixture_privileged_listener test_fixture_privileged_listener.cc)
target_link_libraries(test_fixture_privileged_listener PRIVATE fixture_privileged_listener)
add_test(NAME test_fixture_privileged_listener COMMAND test_fixture_privileged_listener)
set_tests_properties(test_fixture_privileged_listener PROPERTIES LABELS "unit" TIMEOUT 30)

# Pure #377 immutable wildcard-attempt source identity lease. This focused
# self-check uses only private temporary files and starts no process or socket.
add_library(fixture_wildcard_source_lease STATIC fixture_wildcard_source_lease.cc)
target_include_directories(fixture_wildcard_source_lease PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(fixture_wildcard_source_lease PUBLIC fixture_privileged_listener)

add_executable(test_fixture_wildcard_source_lease test_fixture_wildcard_source_lease.cc)
target_link_libraries(test_fixture_wildcard_source_lease PRIVATE fixture_wildcard_source_lease)
add_test(NAME test_fixture_wildcard_source_lease COMMAND test_fixture_wildcard_source_lease)
set_tests_properties(test_fixture_wildcard_source_lease PROPERTIES LABELS "unit" TIMEOUT 30)

if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    add_executable(test_fixture_wildcard_source_reservation_sequence
        test_fixture_wildcard_source_reservation_sequence.cc)
    target_link_libraries(test_fixture_wildcard_source_reservation_sequence PRIVATE
        fixture_wildcard_source_lease
        fixture_exact_tcp_reservation_lease
        fixture_private_directory_lease)
    add_test(NAME test_fixture_wildcard_source_reservation_sequence
        COMMAND test_fixture_wildcard_source_reservation_sequence)
    set_tests_properties(test_fixture_wildcard_source_reservation_sequence PROPERTIES
        LABELS "unit"
        RUN_SERIAL TRUE
        SKIP_RETURN_CODE 77
        TIMEOUT 30)
endif()

# Pure #377 bounded anonymous stdout/stderr capture. This is an unprivileged
# memfd/seals self-check and is not connected to a child, broker or runtime.
add_library(fixture_anonymous_log_capture STATIC fixture_anonymous_log_capture.cc)
target_include_directories(fixture_anonymous_log_capture PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})

add_executable(test_fixture_anonymous_log_capture test_fixture_anonymous_log_capture.cc)
target_link_libraries(test_fixture_anonymous_log_capture PRIVATE fixture_anonymous_log_capture)
add_test(NAME test_fixture_anonymous_log_capture COMMAND test_fixture_anonymous_log_capture)
set_tests_properties(test_fixture_anonymous_log_capture PROPERTIES LABELS "unit" TIMEOUT 30)

# Pure #377 caller-owned executable descriptor/name-binding custody. This
# fixture does not fork, exec, launch a session, open a listener or run RUT.
add_library(fixture_executable_lease STATIC fixture_executable_lease.cc)
target_include_directories(fixture_executable_lease PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})

add_executable(test_fixture_executable_lease test_fixture_executable_lease.cc)
target_link_libraries(test_fixture_executable_lease PRIVATE fixture_executable_lease)
add_test(NAME test_fixture_executable_lease COMMAND test_fixture_executable_lease)
set_tests_properties(test_fixture_executable_lease PROPERTIES
    LABELS "unit"
    RUN_SERIAL TRUE
    TIMEOUT 30)

# Pure #377 executable-OFD child handoff and bounded exec observation.  This
# fixture launches no complete RUT session, listener, broker, or HTTP flow.
add_library(fixture_executable_exec_handoff STATIC
    fixture_executable_exec_handoff.cc)
target_include_directories(fixture_executable_exec_handoff PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(fixture_executable_exec_handoff PUBLIC
    fixture_executable_lease
    fixture_wildcard_paused_child_lease
    fixture_worker_protocol)

add_executable(test_fixture_executable_exec_handoff
    test_fixture_executable_exec_handoff.cc)
target_link_libraries(test_fixture_executable_exec_handoff PRIVATE
    fixture_executable_exec_handoff)
add_test(NAME test_fixture_executable_exec_handoff
    COMMAND test_fixture_executable_exec_handoff)
set_tests_properties(test_fixture_executable_exec_handoff PROPERTIES
    LABELS "unit"
    RUN_SERIAL TRUE
    TIMEOUT 30)

# Reusable tests-only ownership of exactly one public-RUT process attempt. It
# composes lifecycle evidence only; listener/collision/HTTP behavior remains
# outside this fixture.
add_library(fixture_public_rut_session_attempt STATIC
    fixture_public_rut_session_attempt.cc)
target_include_directories(fixture_public_rut_session_attempt PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(fixture_public_rut_session_attempt PUBLIC
    fixture_anonymous_log_capture
    fixture_executable_exec_handoff
    fixture_executable_lease
    fixture_wildcard_paused_child_lease
    fixture_wildcard_source_lease
    fixture_worker_protocol)

add_executable(test_fixture_public_rut_session_attempt
    test_fixture_public_rut_session_attempt.cc)
target_link_libraries(test_fixture_public_rut_session_attempt PRIVATE
    fixture_private_directory_lease
    fixture_public_rut_session_attempt)
add_test(NAME test_fixture_public_rut_session_attempt
    COMMAND test_fixture_public_rut_session_attempt)
set_tests_properties(test_fixture_public_rut_session_attempt PROPERTIES
    LABELS "unit"
    RUN_SERIAL TRUE
    TIMEOUT 30)

# #377 declaration-only paused-child descriptor preparation. This composes the
# independently owned source, capture and child leases only for child dup2/FD
# closure; release remains inert and no runtime/session is launched.
add_executable(test_fixture_wildcard_lease_composition
    test_fixture_wildcard_lease_composition.cc)
target_link_libraries(test_fixture_wildcard_lease_composition PRIVATE
    fixture_anonymous_log_capture
    fixture_wildcard_paused_child_lease
    fixture_wildcard_source_lease
    fixture_worker_protocol)
target_include_directories(test_fixture_wildcard_lease_composition PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR})
add_test(NAME test_fixture_wildcard_lease_composition
    COMMAND test_fixture_wildcard_lease_composition)
set_tests_properties(test_fixture_wildcard_lease_composition PROPERTIES
    LABELS "unit"
    RUN_SERIAL TRUE
    TIMEOUT 30)

if(RUT_ENABLE_JIT)
    # One fresh #377 public-RUT session composing the accepted immutable source,
    # executable, capture, prepared-child and bounded-argv leases. This is a
    # tests-only startup control-plane witness, not a listener/HTTP claim.
    add_executable(test_fixture_wildcard_canonical_session
        test_fixture_wildcard_canonical_session.cc)
    target_link_libraries(test_fixture_wildcard_canonical_session PRIVATE
        fixture_executable_lease
        fixture_private_directory_lease
        fixture_public_rut_session_attempt
        fixture_wildcard_source_lease
        fixture_worker_protocol)
    target_compile_definitions(test_fixture_wildcard_canonical_session PRIVATE
        RUT_SERVER_BINARY="$<TARGET_FILE:rut>")
    add_dependencies(test_fixture_wildcard_canonical_session rut)
    add_test(NAME test_fixture_wildcard_canonical_session
        COMMAND test_fixture_wildcard_canonical_session)
    set_tests_properties(test_fixture_wildcard_canonical_session PROPERTIES
        LABELS "integration;jit;network"
        RUN_SERIAL TRUE
        TIMEOUT 30)

    add_executable(test_fixture_privileged_listener_loader
        test_fixture_privileged_listener_loader.cc)
    target_link_libraries(test_fixture_privileged_listener_loader PRIVATE
        fixture_privileged_listener rut_loader)
    target_include_directories(test_fixture_privileged_listener_loader PRIVATE
        ${LLVM_INCLUDE_DIRS})
    target_compile_definitions(test_fixture_privileged_listener_loader PRIVATE
        ${RUT_LLVM_DEFINITIONS} RUT_ENABLE_JIT=1)
    add_test(NAME test_fixture_privileged_listener_loader
        COMMAND test_fixture_privileged_listener_loader)
    set_tests_properties(test_fixture_privileged_listener_loader PROPERTIES
        LABELS "unit;jit" TIMEOUT 30)
endif()

endif()

add_executable(test_exact_path_view test_exact_path_view.cc)
target_include_directories(test_exact_path_view PRIVATE
    ${PROJECT_SOURCE_DIR}/include
    ${PROJECT_SOURCE_DIR}/testing
)
add_test(NAME test_exact_path_view COMMAND test_exact_path_view)
set_tests_properties(test_exact_path_view PROPERTIES LABELS "unit")

add_executable(test_endpoint_table test_endpoint_table.cc)
target_link_libraries(test_endpoint_table PRIVATE rut_runtime)
target_include_directories(test_endpoint_table PRIVATE
    ${PROJECT_SOURCE_DIR}/include
    ${PROJECT_SOURCE_DIR}/testing
)
add_test(NAME test_endpoint_table COMMAND test_endpoint_table)
set_tests_properties(test_endpoint_table PROPERTIES LABELS "unit" TIMEOUT 30)

add_executable(test_hotload_uds test_hotload_uds.cc)
target_link_libraries(test_hotload_uds PRIVATE rut_runtime Threads::Threads)
target_include_directories(test_hotload_uds PRIVATE
    ${PROJECT_SOURCE_DIR}/include
    ${PROJECT_SOURCE_DIR}/testing
)
add_test(NAME test_hotload_uds COMMAND test_hotload_uds)
set_tests_properties(test_hotload_uds PROPERTIES LABELS "unit" TIMEOUT 30)

add_executable(test_dynamic_endpoint_loop test_dynamic_endpoint_loop.cc)
target_link_libraries(test_dynamic_endpoint_loop PRIVATE rut_runtime Threads::Threads)
target_include_directories(test_dynamic_endpoint_loop PRIVATE
    ${PROJECT_SOURCE_DIR}/include
    ${PROJECT_SOURCE_DIR}/testing
)
add_test(NAME test_dynamic_endpoint_loop COMMAND test_dynamic_endpoint_loop)
set_tests_properties(test_dynamic_endpoint_loop PROPERTIES LABELS "unit" TIMEOUT 30)

add_executable(test_outlier_detection test_outlier_detection.cc)
target_link_libraries(test_outlier_detection PRIVATE rut_runtime)
target_include_directories(test_outlier_detection PRIVATE
    ${PROJECT_SOURCE_DIR}/include
    ${PROJECT_SOURCE_DIR}/testing
)
add_test(NAME test_outlier_detection COMMAND test_outlier_detection)
set_tests_properties(test_outlier_detection PROPERTIES LABELS "unit" TIMEOUT 30)

add_executable(test_trace_context test_trace_context.cc)
target_link_libraries(test_trace_context PRIVATE rut_runtime)
target_include_directories(test_trace_context PRIVATE
    ${PROJECT_SOURCE_DIR}/include
    ${PROJECT_SOURCE_DIR}/testing
)
add_test(NAME test_trace_context COMMAND test_trace_context)
set_tests_properties(test_trace_context PROPERTIES LABELS "unit" TIMEOUT 30)

add_executable(test_otlp_span test_otlp_span.cc)
target_link_libraries(test_otlp_span PRIVATE rut_runtime)
target_include_directories(test_otlp_span PRIVATE
    ${PROJECT_SOURCE_DIR}/include
    ${PROJECT_SOURCE_DIR}/testing
)
add_test(NAME test_otlp_span COMMAND test_otlp_span)
set_tests_properties(test_otlp_span PROPERTIES LABELS "unit" TIMEOUT 30)

add_executable(test_transparent_proxy test_transparent_proxy.cc)
target_link_libraries(test_transparent_proxy PRIVATE rut_runtime)
target_include_directories(test_transparent_proxy PRIVATE
    ${PROJECT_SOURCE_DIR}/include
    ${PROJECT_SOURCE_DIR}/testing
)
add_test(NAME test_transparent_proxy COMMAND test_transparent_proxy)
set_tests_properties(test_transparent_proxy PROPERTIES LABELS "unit" TIMEOUT 30)

add_executable(test_h2_failover test_h2_failover.cc)
target_link_libraries(test_h2_failover PRIVATE rut_runtime)
target_include_directories(test_h2_failover PRIVATE ${PROJECT_SOURCE_DIR}/testing)
target_compile_definitions(test_h2_failover PRIVATE RUT_TESTING=1)
add_test(NAME test_h2_failover COMMAND test_h2_failover)
set_tests_properties(test_h2_failover PROPERTIES LABELS "unit;network;kong-core" TIMEOUT 60)

set(HEALTH_PROBE_CHECK_COMMAND)
set(HEALTH_PROBE_CHECK_DEPENDS)
if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    add_executable(test_health_probes test_health_probes.cc)
    target_link_libraries(test_health_probes PRIVATE rut_runtime)
    target_include_directories(test_health_probes PRIVATE ${PROJECT_SOURCE_DIR}/testing)
    target_compile_definitions(test_health_probes PRIVATE RUT_TESTING=1
        RUT_TLS_FIXTURES="${CMAKE_CURRENT_SOURCE_DIR}/fixtures")
    add_test(NAME test_health_probes COMMAND test_health_probes)
    set_tests_properties(test_health_probes PROPERTIES LABELS "unit;network;kong-core" TIMEOUT 60)
    set(HEALTH_PROBE_CHECK_COMMAND COMMAND $<TARGET_FILE:test_health_probes>)
    set(HEALTH_PROBE_CHECK_DEPENDS test_health_probes)
endif()

add_executable(test_network
    test_network.cc
    test_password_gateway.cc
)
# These tests populate configs from RIR, including the native verifier gate.
target_link_libraries(test_network rut_test_fault rut_runtime rut_verifier)
target_include_directories(test_network PRIVATE
    ${PROJECT_SOURCE_DIR}/include
    ${PROJECT_SOURCE_DIR}/testing
    ${CMAKE_CURRENT_SOURCE_DIR}
)
target_compile_definitions(test_network PRIVATE RUT_TESTING=1)
add_test(NAME test_network COMMAND test_network)
set_tests_properties(test_network PROPERTIES LABELS "unit;network" RUN_SERIAL TRUE)

set(TIMER_MODEL_CHECK_COMMAND ${CMAKE_COMMAND} -E true)
set(TIMER_MODEL_CHECK_DEPENDS)
if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    add_executable(test_timer_model test_timer_model.cc)
    target_compile_definitions(test_timer_model PRIVATE RUT_TEST_URING_DISPATCH=1)
    target_link_libraries(test_timer_model rut_runtime)
    target_include_directories(test_timer_model PRIVATE
        ${PROJECT_SOURCE_DIR}/include ${PROJECT_SOURCE_DIR}/testing)
    add_test(NAME test_timer_model COMMAND test_timer_model)
    set_tests_properties(test_timer_model PROPERTIES LABELS "unit;network;model")
    set(TIMER_MODEL_CHECK_COMMAND $<TARGET_FILE:test_timer_model>)
    set(TIMER_MODEL_CHECK_DEPENDS test_timer_model)
endif()

add_executable(test_wait_scheduler test_wait_scheduler.cc)
target_link_libraries(test_wait_scheduler rut_test_fault rut_runtime)
target_include_directories(test_wait_scheduler PRIVATE
    ${PROJECT_SOURCE_DIR}/include
    ${PROJECT_SOURCE_DIR}/testing
    ${CMAKE_CURRENT_SOURCE_DIR})
target_compile_definitions(test_wait_scheduler PRIVATE RUT_TESTING=1)
add_test(NAME test_wait_scheduler COMMAND test_wait_scheduler)
set_tests_properties(test_wait_scheduler PROPERTIES LABELS "unit;network;model")

add_executable(test_ws_shutdown_deadline test_ws_shutdown_deadline.cc)
target_link_libraries(test_ws_shutdown_deadline rut_test_fault rut_runtime)
target_include_directories(test_ws_shutdown_deadline PRIVATE
    ${PROJECT_SOURCE_DIR}/include
    ${PROJECT_SOURCE_DIR}/testing
    ${CMAKE_CURRENT_SOURCE_DIR}
)
target_compile_definitions(test_ws_shutdown_deadline PRIVATE RUT_TESTING=1)
add_test(NAME test_ws_shutdown_deadline COMMAND test_ws_shutdown_deadline)
set_tests_properties(test_ws_shutdown_deadline PROPERTIES LABELS "unit;network")

if(NOT APPLE)
    add_executable(test_iouring_idle_trim test_iouring_idle_trim.cc)
    target_link_libraries(test_iouring_idle_trim rut_runtime)
    target_include_directories(test_iouring_idle_trim PRIVATE
        ${PROJECT_SOURCE_DIR}/include
        ${PROJECT_SOURCE_DIR}/testing
        ${CMAKE_CURRENT_SOURCE_DIR}
    )
    target_compile_definitions(test_iouring_idle_trim PRIVATE RUT_TESTING=1)
    add_test(NAME test_iouring_idle_trim COMMAND test_iouring_idle_trim)
    set_tests_properties(test_iouring_idle_trim PROPERTIES LABELS "unit;network")

    add_executable(test_splice test_splice.cc)
    target_link_libraries(test_splice rut_runtime)
    target_include_directories(test_splice PRIVATE
        ${PROJECT_SOURCE_DIR}/include
        ${PROJECT_SOURCE_DIR}/testing
        ${CMAKE_CURRENT_SOURCE_DIR}
    )
    target_compile_definitions(test_splice PRIVATE RUT_TESTING=1)
    add_test(NAME test_splice COMMAND test_splice)
    set_tests_properties(test_splice PROPERTIES LABELS "unit;network" TIMEOUT 60)
endif()

add_executable(test_regex_capture test_regex_capture.cc)
target_link_libraries(test_regex_capture rut_regex_capture)
target_include_directories(test_regex_capture PRIVATE ${PROJECT_SOURCE_DIR}/testing)
add_test(NAME test_regex_capture COMMAND test_regex_capture)
set_tests_properties(test_regex_capture PROPERTIES LABELS "unit;routing-capability")

add_executable(test_target_transform test_target_transform.cc)
target_link_libraries(test_target_transform rut_runtime rut_verifier)
target_include_directories(test_target_transform PRIVATE
    ${PROJECT_SOURCE_DIR}/include
    ${PROJECT_SOURCE_DIR}/testing
    ${CMAKE_CURRENT_SOURCE_DIR}
)
add_test(NAME test_target_transform COMMAND test_target_transform)
set_tests_properties(test_target_transform PROPERTIES LABELS "unit")

add_executable(test_redirect_policy test_redirect_policy.cc)
target_link_libraries(test_redirect_policy rut_compiler rut_runtime)
target_include_directories(test_redirect_policy PRIVATE
    ${PROJECT_SOURCE_DIR}/include
    ${PROJECT_SOURCE_DIR}/testing
)
add_test(NAME test_redirect_policy COMMAND test_redirect_policy)
set_tests_properties(test_redirect_policy PROPERTIES LABELS "unit")

find_package(Threads REQUIRED)
target_link_libraries(test_fixture_bounded_http_exchange PRIVATE Threads::Threads)
find_package(Python3 REQUIRED COMPONENTS Interpreter)
set(YIELD_CONTRACT_BUILD_TEST ${Python3_EXECUTABLE}
    ${CMAKE_CURRENT_SOURCE_DIR}/test_yield_contract_build.py ${CMAKE_CXX_COMPILER}
    -isystem "$<TARGET_PROPERTY:crypto,INTERFACE_INCLUDE_DIRECTORIES>")
add_test(NAME test_yield_contract_build COMMAND ${YIELD_CONTRACT_BUILD_TEST})
set_tests_properties(test_yield_contract_build PROPERTIES LABELS "unit;model" TIMEOUT 60)

add_test(NAME test_consumers_cli
    COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_consumers_cli.py
        $<TARGET_FILE:rut-consumers>)
set_tests_properties(test_consumers_cli PROPERTIES LABELS "unit;auth;cli" TIMEOUT 60)
add_custom_target(check_consumers_cli
    COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_consumers_cli.py
        $<TARGET_FILE:rut-consumers>
    DEPENDS rut-consumers VERBATIM)
if(NOT RUT_SANITIZE AND CMAKE_SYSTEM_NAME STREQUAL "Linux")
    add_test(NAME test_consumers_cli_cxx_deps
        COMMAND ${CMAKE_COMMAND} -DREADELF=${CMAKE_READELF} -DRUT_BINARY=$<TARGET_FILE:rut-consumers>
            -P ${CMAKE_CURRENT_SOURCE_DIR}/check_runtime_cxx_deps.cmake)
    set_tests_properties(test_consumers_cli_cxx_deps PROPERTIES LABELS "unit;auth")
    if(RUT_STATIC_RUNTIME)
        add_test(NAME test_consumers_cli_static_deps
            COMMAND ${CMAKE_COMMAND} -DREADELF=${CMAKE_READELF} -DRUT_BINARY=$<TARGET_FILE:rut-consumers>
                -P ${CMAKE_CURRENT_SOURCE_DIR}/check_runtime_static.cmake)
        set_tests_properties(test_consumers_cli_static_deps PROPERTIES LABELS "unit;auth")
    endif()
endif()

add_test(NAME test_password_cli
    COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_password_cli.py
        $<TARGET_FILE:rut-password>)
set_tests_properties(test_password_cli PROPERTIES LABELS "unit;auth;cli" TIMEOUT 90)
add_custom_target(check_password_cli
    COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_password_cli.py
        $<TARGET_FILE:rut-password>
    DEPENDS rut-password VERBATIM)
if(NOT RUT_SANITIZE AND CMAKE_SYSTEM_NAME STREQUAL "Linux")
    add_test(NAME test_password_cli_cxx_deps
        COMMAND ${CMAKE_COMMAND} -DREADELF=${CMAKE_READELF} -DRUT_BINARY=$<TARGET_FILE:rut-password>
            -P ${CMAKE_CURRENT_SOURCE_DIR}/check_runtime_cxx_deps.cmake)
    set_tests_properties(test_password_cli_cxx_deps PROPERTIES LABELS "unit;auth")
    if(RUT_STATIC_RUNTIME)
        add_test(NAME test_password_cli_static_deps
            COMMAND ${CMAKE_COMMAND} -DREADELF=${CMAKE_READELF} -DRUT_BINARY=$<TARGET_FILE:rut-password>
                -P ${CMAKE_CURRENT_SOURCE_DIR}/check_runtime_static.cmake)
        set_tests_properties(test_password_cli_static_deps PROPERTIES LABELS "unit;auth")
    endif()
endif()

add_test(NAME test_proxy_benchmark_tools
         COMMAND ${Python3_EXECUTABLE} -m unittest discover
                 -s ${PROJECT_SOURCE_DIR}/scripts/proxy_benchmark -p "test_*.py")
set_tests_properties(test_proxy_benchmark_tools PROPERTIES LABELS "unit;benchmark" TIMEOUT 120)

if(RUT_BUILD_EBPF_PROBE)
    add_test(NAME test_sockmap_probe
        COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_sockmap_probe.py
            $<TARGET_FILE:bench_sockmap_probe>)
    set_tests_properties(test_sockmap_probe PROPERTIES LABELS "unit;network" TIMEOUT 60)
    add_test(NAME test_ebpf_handoff
        COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_ebpf_handoff.py
            $<TARGET_FILE:bench_ebpf_handoff>)
    set_tests_properties(test_ebpf_handoff PROPERTIES LABELS "unit;network" TIMEOUT 90)
endif()
if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    add_test(NAME test_kernel_relay
        COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_kernel_relay.py
            $<TARGET_FILE:bench_kernel_relay>)
    set_tests_properties(test_kernel_relay PROPERTIES LABELS "unit;network" TIMEOUT 45)
endif()

add_test(NAME test_routing_corpus
         COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_routing_corpus.py)

if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    add_test(NAME test_cross_machine_benchmark
        COMMAND ${Python3_EXECUTABLE} ${PROJECT_SOURCE_DIR}/scripts/cross_machine_benchmark/test_tools.py)
    set_tests_properties(test_cross_machine_benchmark PROPERTIES
        WORKING_DIRECTORY ${PROJECT_SOURCE_DIR}/scripts/cross_machine_benchmark
        LABELS "unit")
endif()
set_tests_properties(test_routing_corpus PROPERTIES LABELS "unit;routing" TIMEOUT 120)

# Verify the server dependency boundary, including transitive capture backends.
if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND NOT RUT_SANITIZE)
    add_test(NAME test_runtime_no_cxx_dependencies
        COMMAND ${CMAKE_COMMAND}
            -DREADELF=${CMAKE_READELF}
            -DNM=${CMAKE_NM}
            -DRUT_BINARY=$<TARGET_FILE:rut>
            -P ${CMAKE_CURRENT_SOURCE_DIR}/check_runtime_cxx_deps.cmake)
    set_tests_properties(test_runtime_no_cxx_dependencies PROPERTIES LABELS "unit;cli")
    if(RUT_STATIC_RUNTIME)
        add_test(NAME test_runtime_no_dynamic_dependencies
            COMMAND ${CMAKE_COMMAND}
                -DREADELF=${CMAKE_READELF}
                -DRUT_BINARY=$<TARGET_FILE:rut>
                -P ${CMAKE_CURRENT_SOURCE_DIR}/check_runtime_static.cmake)
        set_tests_properties(test_runtime_no_dynamic_dependencies PROPERTIES LABELS "unit;cli")
        add_test(NAME test_static_runtime_smoke
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_static_runtime.py
                $<TARGET_FILE:rut> ${CMAKE_CURRENT_SOURCE_DIR}/fixtures/localhost_cert.pem
                ${CMAKE_CURRENT_SOURCE_DIR}/fixtures/localhost_key.pem
                ${PROJECT_SOURCE_DIR}/examples/authentication.rut)
        set_tests_properties(test_static_runtime_smoke PROPERTIES LABELS "integration;cli" TIMEOUT 60)
    endif()
endif()

# /proc-based check that the process ignores SIGPIPE (Linux only).
if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
add_test(
    NAME test_cli_sigpipe
    COMMAND ${Python3_EXECUTABLE}
            ${CMAKE_CURRENT_SOURCE_DIR}/test_cli_sigpipe.py
            $<TARGET_FILE:rut>)
set_tests_properties(test_cli_sigpipe PROPERTIES LABELS "cli" TIMEOUT 30)
endif()

add_test(
    NAME test_cli_upstream_keepalive_timeout
    COMMAND ${Python3_EXECUTABLE}
            ${CMAKE_CURRENT_SOURCE_DIR}/test_cli_upstream_keepalive_timeout.py
            $<TARGET_FILE:rut>)
set_tests_properties(test_cli_upstream_keepalive_timeout PROPERTIES
    LABELS "cli"
    RUN_SERIAL TRUE
    TIMEOUT 45)

add_test(
    NAME test_cli_upstream_keepalive_max_requests
    COMMAND ${Python3_EXECUTABLE}
            ${CMAKE_CURRENT_SOURCE_DIR}/test_cli_upstream_keepalive_max_requests.py
            $<TARGET_FILE:rut>)
set_tests_properties(test_cli_upstream_keepalive_max_requests PROPERTIES
    LABELS "cli" RUN_SERIAL TRUE TIMEOUT 45)

if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND RUT_ENABLE_JIT)
foreach(backend IN ITEMS epoll io_uring)
    add_test(
        NAME test_cli_upstream_keepalive_origin_${backend}
        COMMAND ${Python3_EXECUTABLE}
                ${CMAKE_CURRENT_SOURCE_DIR}/test_cli_upstream_keepalive_origin.py
                $<TARGET_FILE:rut> ${backend})
    set_tests_properties(test_cli_upstream_keepalive_origin_${backend} PROPERTIES
        LABELS "cli" RUN_SERIAL TRUE TIMEOUT 45 SKIP_RETURN_CODE 77)
endforeach()
endif()

# Runtime connection capacity is a Linux backend option; the macOS kqueue
# development backend accepts only the default and rejects other values.
if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
add_test(
    NAME test_cli_connection_capacity
    COMMAND ${Python3_EXECUTABLE}
            ${CMAKE_CURRENT_SOURCE_DIR}/test_cli_connection_capacity.py
            $<TARGET_FILE:rut>)
set_tests_properties(test_cli_connection_capacity PROPERTIES
    LABELS "cli"
    RUN_SERIAL TRUE
    TIMEOUT 45)
endif()

add_test(
    NAME test_cli_upstream_pool_capacity
    COMMAND ${Python3_EXECUTABLE}
            ${CMAKE_CURRENT_SOURCE_DIR}/test_cli_upstream_pool_capacity.py
            $<TARGET_FILE:rut>)
set_tests_properties(test_cli_upstream_pool_capacity PROPERTIES
    LABELS "cli"
    RUN_SERIAL TRUE
    TIMEOUT 45)

# Single-shard exclusive listeners and multi-shard SO_REUSEPORT startup.
if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
add_test(
    NAME test_cli_exclusive_listen
    COMMAND ${Python3_EXECUTABLE}
            ${CMAKE_CURRENT_SOURCE_DIR}/test_cli_exclusive_listen.py
            $<TARGET_FILE:rut>)
set_tests_properties(test_cli_exclusive_listen PROPERTIES
    LABELS "cli;runtime"
    RUN_SERIAL TRUE
    TIMEOUT 45)
endif()

# io_uring ring memory vs RLIMIT_MEMLOCK: the startup diagnostic. Skips (77)
# when the limit cannot take effect (CAP_IPC_LOCK, no io_uring).
if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
add_test(
    NAME test_cli_iouring_memlock
    COMMAND ${Python3_EXECUTABLE}
            ${CMAKE_CURRENT_SOURCE_DIR}/test_cli_iouring_memlock.py
            $<TARGET_FILE:rut>)
set_tests_properties(test_cli_iouring_memlock PROPERTIES
    LABELS "cli"
    RUN_SERIAL TRUE
    SKIP_RETURN_CODE 77
    TIMEOUT 30)

add_executable(test_io_uring_memlock test_io_uring_memlock.cc
    ${PROJECT_SOURCE_DIR}/src/placement_new.cc)
target_include_directories(test_io_uring_memlock PRIVATE
    ${PROJECT_SOURCE_DIR}/include
    ${PROJECT_SOURCE_DIR}/testing
)
add_test(NAME test_io_uring_memlock COMMAND test_io_uring_memlock)
set_tests_properties(test_io_uring_memlock PROPERTIES LABELS "unit")
endif()

set(RUT_TLS_TESTDATA_DIR ${CMAKE_CURRENT_BINARY_DIR}/testdata)
set(RUT_TLS_TEST_CERT ${RUT_TLS_TESTDATA_DIR}/localhost_cert.pem)
set(RUT_TLS_TEST_KEY ${RUT_TLS_TESTDATA_DIR}/localhost_key.pem)

file(MAKE_DIRECTORY ${RUT_TLS_TESTDATA_DIR})
configure_file(
    ${CMAKE_CURRENT_SOURCE_DIR}/fixtures/localhost_cert.pem
    ${RUT_TLS_TEST_CERT}
    COPYONLY
)
configure_file(
    ${CMAKE_CURRENT_SOURCE_DIR}/fixtures/localhost_key.pem
    ${RUT_TLS_TEST_KEY}
    COPYONLY
)

# Distinct certificate identity using the existing localhost test private key.
configure_file(${CMAKE_CURRENT_SOURCE_DIR}/fixtures/mtls_second_cert.pem
    ${RUT_TLS_TESTDATA_DIR}/mtls_second_cert.pem COPYONLY)

add_executable(mtls_crl_fixture mtls_crl_fixture.cc)
target_link_libraries(mtls_crl_fixture rut_runtime)
if(Python3_Interpreter_FOUND)
    add_test(NAME test_mtls_client_crl_context
        COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_mtls_client_crl_context.py
            --helper $<TARGET_FILE:mtls_crl_fixture> --testdata ${RUT_TLS_TESTDATA_DIR})
    set_tests_properties(test_mtls_client_crl_context PROPERTIES LABELS "unit;auth;tls" TIMEOUT 30)
endif()
if(Python3_Interpreter_FOUND AND CMAKE_SYSTEM_NAME STREQUAL "Linux" AND RUT_ENABLE_JIT)
    foreach(crl_backend epoll io_uring)
        add_test(NAME test_mtls_client_crl_${crl_backend}
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_mtls_client_crl.py
                --server $<TARGET_FILE:rut> --helper $<TARGET_FILE:mtls_crl_fixture>
                --source ${PROJECT_SOURCE_DIR}/examples/mtls-consumers-auth.rut
                --testdata ${RUT_TLS_TESTDATA_DIR} --backend ${crl_backend})
        set_tests_properties(test_mtls_client_crl_${crl_backend} PROPERTIES
            LABELS "integration;auth;tls" TIMEOUT 180 SKIP_RETURN_CODE 77)
    endforeach()
endif()

add_executable(tls_identity_fixture tls_identity_fixture.cc)
target_link_libraries(tls_identity_fixture rut_runtime)

add_executable(test_tls_identity_barrier test_tls_identity_barrier.cc)
target_link_libraries(test_tls_identity_barrier PRIVATE rut_runtime)

add_executable(test_sni_cert_table test_sni_cert_table.cc)
target_link_libraries(test_sni_cert_table PRIVATE rut_runtime)
add_test(NAME test_sni_cert_table COMMAND test_sni_cert_table)
set_tests_properties(test_sni_cert_table PROPERTIES LABELS "unit;tls" TIMEOUT 30)
if(Python3_Interpreter_FOUND)
    add_test(NAME test_tls_identity_barrier
        COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_tls_identity_barrier.py
            $<TARGET_FILE:tls_identity_fixture> $<TARGET_FILE:test_tls_identity_barrier>)
    set_tests_properties(test_tls_identity_barrier PROPERTIES LABELS "unit;tls" TIMEOUT 30)
endif()
if(Python3_Interpreter_FOUND AND CMAKE_SYSTEM_NAME STREQUAL "Linux" AND RUT_ENABLE_JIT)
    foreach(identity_backend epoll io_uring)
        add_test(NAME test_tls_identity_file_${identity_backend}
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_tls_identity_file.py
                --server $<TARGET_FILE:rut> --helper $<TARGET_FILE:tls_identity_fixture>
                --backend ${identity_backend})
        set_tests_properties(test_tls_identity_file_${identity_backend} PROPERTIES
            LABELS "integration;tls" TIMEOUT 180 SKIP_RETURN_CODE 77)
    endforeach()
endif()

if(Python3_Interpreter_FOUND AND CMAKE_SYSTEM_NAME STREQUAL "Linux" AND RUT_ENABLE_JIT)
    foreach(identity_backend epoll io_uring)
        add_test(NAME test_tls_identity_reload_${identity_backend}
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_tls_identity_reload.py
                --server $<TARGET_FILE:rut> --helper $<TARGET_FILE:tls_identity_fixture>
                --backend ${identity_backend})
        set_tests_properties(test_tls_identity_reload_${identity_backend} PROPERTIES
            LABELS "integration;tls" TIMEOUT 180 SKIP_RETURN_CODE 77)
    endforeach()
endif()

add_custom_target(test_tls_fixtures DEPENDS ${RUT_TLS_TEST_CERT} ${RUT_TLS_TEST_KEY})
target_compile_definitions(test_network PRIVATE RUT_TESTDATA_DIR="${RUT_TLS_TESTDATA_DIR}")
add_dependencies(test_network test_tls_fixtures)

if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
add_executable(test_integration
    test_integration.cc
    epoll_tls_test_hooks.cc
)
target_link_libraries(test_integration
    rut_runtime
    rut_compiler
    Threads::Threads
    ssl
    crypto
)
target_include_directories(test_integration PRIVATE
    ${PROJECT_SOURCE_DIR}/include
    ${PROJECT_SOURCE_DIR}/src/runtime
    ${PROJECT_SOURCE_DIR}/testing
    ${CMAKE_CURRENT_SOURCE_DIR}
)
target_compile_definitions(test_integration PRIVATE
    RUT_TEST_RAW_URING=1
    RUT_TEST_URING_DISPATCH=1
    RUT_TESTDATA_DIR="${RUT_TLS_TESTDATA_DIR}"
)
if(RUT_ENABLE_JIT)
    target_link_libraries(test_integration rut_jit rut_loader)
    target_compile_definitions(test_integration PRIVATE RUT_ENABLE_JIT_TESTS=1)
else()
    target_compile_definitions(test_integration PRIVATE RUT_ENABLE_JIT_TESTS=0)
endif()
add_dependencies(test_integration test_tls_fixtures)
add_test(
    NAME test_integration.shard_0_of_2
    COMMAND test_integration --shard-index=0 --shard-count=2)
add_test(
    NAME test_integration.shard_1_of_2
    COMMAND test_integration --shard-index=1 --shard-count=2)
set_tests_properties(
    test_integration.shard_0_of_2
    test_integration.shard_1_of_2
    PROPERTIES
        LABELS "integration;network"
        RESOURCE_LOCK rut_integration
        RUN_SERIAL TRUE
        TIMEOUT 300)

endif()

add_executable(test_arena
    test_arena.cc
    ${PROJECT_SOURCE_DIR}/src/placement_new.cc
)
target_link_libraries(test_arena rut_test_fault rut_runtime)
target_include_directories(test_arena PRIVATE
    ${PROJECT_SOURCE_DIR}/include
    ${PROJECT_SOURCE_DIR}/testing
)
add_test(NAME test_arena COMMAND test_arena)
set_tests_properties(test_arena PROPERTIES LABELS "unit")

add_executable(test_linear_lease
    test_linear_lease.cc
    ${PROJECT_SOURCE_DIR}/src/placement_new.cc
)
target_link_libraries(test_linear_lease rut_runtime)
target_include_directories(test_linear_lease PRIVATE
    ${PROJECT_SOURCE_DIR}/include
    ${PROJECT_SOURCE_DIR}/testing
)
add_test(NAME test_linear_lease COMMAND test_linear_lease)
set_tests_properties(test_linear_lease PROPERTIES LABELS "unit")

add_executable(test_pool_handle
    test_pool_handle.cc
    ${PROJECT_SOURCE_DIR}/src/placement_new.cc
)
target_link_libraries(test_pool_handle rut_runtime)
target_include_directories(test_pool_handle PRIVATE
    ${PROJECT_SOURCE_DIR}/include
    ${PROJECT_SOURCE_DIR}/testing
)
add_test(NAME test_pool_handle COMMAND test_pool_handle)
set_tests_properties(test_pool_handle PROPERTIES LABELS "unit")

add_executable(test_flight_ledger
    test_flight_ledger.cc
    ${PROJECT_SOURCE_DIR}/src/placement_new.cc
)
target_compile_definitions(test_flight_ledger PRIVATE RUT_TEST_URING_DISPATCH=1)
target_link_libraries(test_flight_ledger rut_runtime)
target_include_directories(test_flight_ledger PRIVATE
    ${PROJECT_SOURCE_DIR}/include
    ${PROJECT_SOURCE_DIR}/testing
)
add_test(NAME test_flight_ledger COMMAND test_flight_ledger)
set_tests_properties(test_flight_ledger PROPERTIES LABELS "unit")

add_executable(test_buf_span
    test_buf_span.cc
    ${PROJECT_SOURCE_DIR}/src/placement_new.cc
)
target_link_libraries(test_buf_span rut_runtime)
target_include_directories(test_buf_span PRIVATE
    ${PROJECT_SOURCE_DIR}/include
    ${PROJECT_SOURCE_DIR}/testing
)
add_test(NAME test_buf_span COMMAND test_buf_span)
set_tests_properties(test_buf_span PROPERTIES LABELS "unit")

set(BORROW_COMPILE_COMMAND)
if(CMAKE_CXX_COMPILER_ID STREQUAL "Clang" AND CMAKE_CXX_COMPILER_VERSION VERSION_GREATER_EQUAL 22)
    set(borrow_compiler ${CMAKE_CXX_COMPILER} -std=c++23 -nostdinc++ -fno-exceptions -fno-rtti
        -I${PROJECT_SOURCE_DIR}/libs/safecpp/include
        -I${PROJECT_SOURCE_DIR}/include ${RUT_BORROW_FLAGS} -fsyntax-only -Xclang -verify
        ${PROJECT_SOURCE_DIR}/libs/safecpp/clang/fixtures/borrow_cases.cc)
    set(BORROW_COMPILE_COMMAND COMMAND ${borrow_compiler})
    add_test(NAME test_borrow_compile COMMAND ${borrow_compiler})
    set_tests_properties(test_borrow_compile PROPERTIES LABELS "unit" TIMEOUT 30)
endif()

set(LINEAR_LEASE_COMPILE_FAIL_COMMAND)
set(FLIGHT_LEDGER_COMPILE_FAIL_COMMAND)
if(CMAKE_CXX_COMPILER_ID MATCHES "Clang")
    set(LINEAR_LEASE_COMPILE_FAIL_COMMAND
        COMMAND ${CMAKE_COMMAND}
            -DCXX_COMPILER=${CMAKE_CXX_COMPILER}
            -DINCLUDE_DIR=${PROJECT_SOURCE_DIR}/include
            -DSAFECPP_INCLUDE_DIR=${PROJECT_SOURCE_DIR}/libs/safecpp/include
            -DCRYPTO_INCLUDE_DIR=$<TARGET_PROPERTY:crypto,INTERFACE_INCLUDE_DIRECTORIES>
            -P ${CMAKE_CURRENT_SOURCE_DIR}/test_linear_lease_compile_fail.cmake
    )
    add_test(NAME test_linear_lease_compile_fail
        COMMAND ${CMAKE_COMMAND}
            -DCXX_COMPILER=${CMAKE_CXX_COMPILER}
            -DINCLUDE_DIR=${PROJECT_SOURCE_DIR}/include
            -DSAFECPP_INCLUDE_DIR=${PROJECT_SOURCE_DIR}/libs/safecpp/include
            -DCRYPTO_INCLUDE_DIR=$<TARGET_PROPERTY:crypto,INTERFACE_INCLUDE_DIRECTORIES>
            -P ${CMAKE_CURRENT_SOURCE_DIR}/test_linear_lease_compile_fail.cmake)
    set_tests_properties(test_linear_lease_compile_fail PROPERTIES LABELS "unit" TIMEOUT 30)

    set(FLIGHT_LEDGER_COMPILE_FAIL_COMMAND
        COMMAND ${CMAKE_COMMAND}
            -DCXX_COMPILER=${CMAKE_CXX_COMPILER}
            -DINCLUDE_DIR=${PROJECT_SOURCE_DIR}/include
            -DSAFECPP_INCLUDE_DIR=${PROJECT_SOURCE_DIR}/libs/safecpp/include
            -DCRYPTO_INCLUDE_DIR=$<TARGET_PROPERTY:crypto,INTERFACE_INCLUDE_DIRECTORIES>
            -P ${CMAKE_CURRENT_SOURCE_DIR}/test_flight_ledger_compile_fail.cmake
    )
    add_test(NAME test_flight_ledger_compile_fail
        COMMAND ${CMAKE_COMMAND}
            -DCXX_COMPILER=${CMAKE_CXX_COMPILER}
            -DINCLUDE_DIR=${PROJECT_SOURCE_DIR}/include
            -DSAFECPP_INCLUDE_DIR=${PROJECT_SOURCE_DIR}/libs/safecpp/include
            -DCRYPTO_INCLUDE_DIR=$<TARGET_PROPERTY:crypto,INTERFACE_INCLUDE_DIRECTORIES>
            -P ${CMAKE_CURRENT_SOURCE_DIR}/test_flight_ledger_compile_fail.cmake)
    # The compiler runs once per ownership probe. Linux adds io_uring cases.
    set_tests_properties(test_flight_ledger_compile_fail PROPERTIES LABELS "unit" RUN_SERIAL TRUE TIMEOUT 120)

    add_test(NAME test_http_lifecycle_compile_fail
        COMMAND ${CMAKE_COMMAND}
            -DCXX_COMPILER=${CMAKE_CXX_COMPILER}
            -DINCLUDE_DIR=${PROJECT_SOURCE_DIR}/include
            -DSAFECPP_INCLUDE_DIR=${PROJECT_SOURCE_DIR}/libs/safecpp/include
            -DCRYPTO_INCLUDE_DIR=$<TARGET_PROPERTY:crypto,INTERFACE_INCLUDE_DIRECTORIES>
            -P ${CMAKE_CURRENT_SOURCE_DIR}/test_http_lifecycle_compile_fail.cmake)
    set_tests_properties(test_http_lifecycle_compile_fail PROPERTIES LABELS "unit" TIMEOUT 60)

    add_test(NAME test_http_admission_compile_fail
        COMMAND ${CMAKE_COMMAND}
            -DCXX_COMPILER=${CMAKE_CXX_COMPILER}
            -DINCLUDE_DIR=${PROJECT_SOURCE_DIR}/include
            -DSAFECPP_INCLUDE_DIR=${PROJECT_SOURCE_DIR}/libs/safecpp/include
            -DCRYPTO_INCLUDE_DIR=$<TARGET_PROPERTY:crypto,INTERFACE_INCLUDE_DIRECTORIES>
            -P ${CMAKE_CURRENT_SOURCE_DIR}/test_http_admission_compile_fail.cmake)
    set_tests_properties(test_http_admission_compile_fail PROPERTIES LABELS "unit" TIMEOUT 60)

    add_test(NAME test_http_outbound_compile_fail
        COMMAND ${CMAKE_COMMAND}
            -DCXX_COMPILER=${CMAKE_CXX_COMPILER}
            -DINCLUDE_DIR=${PROJECT_SOURCE_DIR}/include
            -DSAFECPP_INCLUDE_DIR=${PROJECT_SOURCE_DIR}/libs/safecpp/include
            -DCRYPTO_INCLUDE_DIR=$<TARGET_PROPERTY:crypto,INTERFACE_INCLUDE_DIRECTORIES>
            -P ${CMAKE_CURRENT_SOURCE_DIR}/test_http_outbound_compile_fail.cmake)
    set_tests_properties(test_http_outbound_compile_fail PROPERTIES LABELS "unit" TIMEOUT 60)

    add_test(NAME test_upstream_reuse_compile_fail
        COMMAND ${CMAKE_COMMAND}
            -DCXX_COMPILER=${CMAKE_CXX_COMPILER}
            -DINCLUDE_DIR=${PROJECT_SOURCE_DIR}/include
            -DSAFECPP_INCLUDE_DIR=${PROJECT_SOURCE_DIR}/libs/safecpp/include
            -DCRYPTO_INCLUDE_DIR=$<TARGET_PROPERTY:crypto,INTERFACE_INCLUDE_DIRECTORIES>
            -P ${CMAKE_CURRENT_SOURCE_DIR}/test_upstream_reuse_compile_fail.cmake)
    set_tests_properties(test_upstream_reuse_compile_fail PROPERTIES LABELS "unit" TIMEOUT 60)
endif()

add_executable(test_keep_alive_permit test_keep_alive_permit.cc ${PROJECT_SOURCE_DIR}/src/placement_new.cc)
target_include_directories(test_keep_alive_permit PRIVATE
    ${PROJECT_SOURCE_DIR}/include
    ${PROJECT_SOURCE_DIR}/libs/safecpp/include
    ${PROJECT_SOURCE_DIR}/testing
)
target_link_libraries(test_keep_alive_permit PRIVATE rut_runtime)
add_test(NAME test_keep_alive_permit COMMAND test_keep_alive_permit)
set_tests_properties(test_keep_alive_permit PROPERTIES LABELS "unit" TIMEOUT 30)

add_executable(test_expected test_expected.cc ${PROJECT_SOURCE_DIR}/src/placement_new.cc)
target_include_directories(test_expected PRIVATE
    ${PROJECT_SOURCE_DIR}/include
    ${PROJECT_SOURCE_DIR}/testing
)
add_test(NAME test_expected COMMAND test_expected)
set_tests_properties(test_expected PROPERTIES LABELS "unit")

add_executable(test_http_parser test_http_parser.cc)
target_link_libraries(test_http_parser rut_runtime)
target_include_directories(test_http_parser PRIVATE
    ${PROJECT_SOURCE_DIR}/include
    ${PROJECT_SOURCE_DIR}/testing
    ${CMAKE_CURRENT_SOURCE_DIR}
)
add_test(NAME test_http_parser COMMAND test_http_parser)
set_tests_properties(test_http_parser PROPERTIES LABELS "unit")

add_executable(test_h1_routing_path test_h1_routing_path.cc)
target_link_libraries(test_h1_routing_path rut_runtime)
target_include_directories(test_h1_routing_path PRIVATE
    ${PROJECT_SOURCE_DIR}/include ${PROJECT_SOURCE_DIR}/testing ${CMAKE_CURRENT_SOURCE_DIR})
add_test(NAME test_h1_routing_path COMMAND test_h1_routing_path)
set_tests_properties(test_h1_routing_path PROPERTIES LABELS "unit;network")

add_executable(test_http2 test_http2.cc)
target_link_libraries(test_http2 rut_runtime)
target_include_directories(test_http2 PRIVATE
    ${PROJECT_SOURCE_DIR}/include
    ${PROJECT_SOURCE_DIR}/testing
    ${CMAKE_CURRENT_SOURCE_DIR}
)
add_test(NAME test_http2 COMMAND test_http2)
set_tests_properties(test_http2 PROPERTIES LABELS "unit")

add_executable(test_hpack test_hpack.cc)
target_link_libraries(test_hpack rut_runtime)
target_include_directories(test_hpack PRIVATE
    ${PROJECT_SOURCE_DIR}/include
    ${PROJECT_SOURCE_DIR}/testing
    ${CMAKE_CURRENT_SOURCE_DIR}
)
add_test(NAME test_hpack COMMAND test_hpack)
set_tests_properties(test_hpack PROPERTIES LABELS "unit")

# Independent gRPC-Web binary unary wire codec.
add_executable(test_grpc_web test_grpc_web.cc)
target_include_directories(test_grpc_web PRIVATE ${PROJECT_SOURCE_DIR}/include ${PROJECT_SOURCE_DIR}/testing)
add_test(NAME test_grpc_web COMMAND test_grpc_web)
set_tests_properties(test_grpc_web PROPERTIES LABELS "unit")

add_executable(test_grpc_json test_grpc_json.cc)
target_include_directories(test_grpc_json PRIVATE ${PROJECT_SOURCE_DIR}/include ${PROJECT_SOURCE_DIR}/testing)
add_test(NAME test_grpc_json COMMAND test_grpc_json)
set_tests_properties(test_grpc_json PROPERTIES LABELS "unit")

# RFC 6455 WebSocket frame codec (src/runtime/ws_frame.cc).
add_executable(test_ws_frame test_ws_frame.cc)
target_link_libraries(test_ws_frame rut_runtime)
target_include_directories(test_ws_frame PRIVATE
    ${PROJECT_SOURCE_DIR}/include
    ${PROJECT_SOURCE_DIR}/testing
    ${CMAKE_CURRENT_SOURCE_DIR}
)
add_test(NAME test_ws_frame COMMAND test_ws_frame)
set_tests_properties(test_ws_frame PROPERTIES LABELS "unit")

# WebSocket terminate-mode inspection engine (src/runtime/ws_terminate.cc).
add_executable(test_ws_terminate test_ws_terminate.cc)
target_link_libraries(test_ws_terminate rut_runtime)
target_include_directories(test_ws_terminate PRIVATE
    ${PROJECT_SOURCE_DIR}/include
    ${PROJECT_SOURCE_DIR}/testing
    ${CMAKE_CURRENT_SOURCE_DIR}
)
add_test(NAME test_ws_terminate COMMAND test_ws_terminate)
set_tests_properties(test_ws_terminate PROPERTIES LABELS "unit")

if(RUT_ENABLE_WEBSOCKET)
    add_executable(test_ws_upgrade_admission test_ws_upgrade_admission.cc)
    target_link_libraries(test_ws_upgrade_admission rut_test_fault rut_runtime)
    target_include_directories(test_ws_upgrade_admission PRIVATE
        ${PROJECT_SOURCE_DIR}/include
        ${PROJECT_SOURCE_DIR}/testing
    )
    add_test(NAME test_ws_upgrade_admission COMMAND test_ws_upgrade_admission)
    set_tests_properties(test_ws_upgrade_admission PROPERTIES LABELS "unit;network")

    if(RUT_ENABLE_JIT AND CMAKE_SYSTEM_NAME STREQUAL "Linux" AND Python3_Interpreter_FOUND)
        add_test(NAME test_ws_upgrade_admission_e2e
            COMMAND ${Python3_EXECUTABLE}
                ${CMAKE_CURRENT_SOURCE_DIR}/test_ws_upgrade_admission_e2e.py
                --server $<TARGET_FILE:rut>
                --compiler $<TARGET_FILE:rut-compile>)
        set_tests_properties(test_ws_upgrade_admission_e2e PROPERTIES
            LABELS "integration;network" RUN_SERIAL TRUE TIMEOUT 600)
    endif()
endif()

# Differential HPACK test against the vendored nghttp2 reference.
add_executable(test_hpack_diff test_hpack_diff.cc)
target_link_libraries(test_hpack_diff rut_runtime nghttp2_ref)
target_include_directories(test_hpack_diff PRIVATE
    ${PROJECT_SOURCE_DIR}/include
    ${PROJECT_SOURCE_DIR}/testing
    ${CMAKE_CURRENT_SOURCE_DIR}
)
add_test(NAME test_hpack_diff COMMAND test_hpack_diff)
set_tests_properties(test_hpack_diff PROPERTIES LABELS "unit")

# Differential HTTP/1.1 request/response/chunked tests against RFC 9112 scalar oracles.
add_executable(test_http_parser_diff test_http_parser_diff.cc)
target_link_libraries(test_http_parser_diff rut_runtime)
target_include_directories(test_http_parser_diff PRIVATE
    ${PROJECT_SOURCE_DIR}/include
    ${PROJECT_SOURCE_DIR}/testing
    ${CMAKE_CURRENT_SOURCE_DIR}
)
add_test(NAME test_http_parser_diff COMMAND test_http_parser_diff)
set_tests_properties(test_http_parser_diff PROPERTIES LABELS "unit")

# Differential HTTP/2 session & RFC 9113 compliance tests against nghttp2_ref.
add_executable(test_http2_diff test_http2_diff.cc)
target_link_libraries(test_http2_diff rut_runtime nghttp2_ref)
target_include_directories(test_http2_diff PRIVATE
    ${PROJECT_SOURCE_DIR}/include
    ${PROJECT_SOURCE_DIR}/testing
    ${CMAKE_CURRENT_SOURCE_DIR}
)
add_test(NAME test_http2_diff COMMAND test_http2_diff)
set_tests_properties(test_http2_diff PROPERTIES LABELS "unit")

# Deterministic regression corpus replay for all 5 parser fuzz harnesses
# (compiles tests/fuzz/*.cc in normal CI without -fsanitize=fuzzer to prevent bit-rot).
foreach(_fuzz_spec IN ITEMS
    "http_request:http_request"
    "http_response:http_response"
    "chunked_parser:chunked"
    "hpack_decode:hpack"
    "http2_conn:http2_conn"
)
    string(REPLACE ":" ";" _fuzz_parts "${_fuzz_spec}")
    list(GET _fuzz_parts 0 _fuzz_name)
    list(GET _fuzz_parts 1 _fuzz_corpus)
    add_executable(test_fuzz_${_fuzz_name}
        ${PROJECT_SOURCE_DIR}/tests/fuzz/fuzz_${_fuzz_name}.cc
        ${PROJECT_SOURCE_DIR}/tests/fuzz/fuzz_standalone_main.cc
    )
    target_link_libraries(test_fuzz_${_fuzz_name} rut_runtime)
    target_include_directories(test_fuzz_${_fuzz_name} PRIVATE ${PROJECT_SOURCE_DIR}/include)
    add_test(NAME test_fuzz_${_fuzz_name}
        COMMAND test_fuzz_${_fuzz_name} ${PROJECT_SOURCE_DIR}/tests/fuzz/corpus/${_fuzz_corpus})
    set_tests_properties(test_fuzz_${_fuzz_name} PROPERTIES LABELS "unit")
endforeach()

add_executable(test_http2_conn test_http2_conn.cc)
target_link_libraries(test_http2_conn rut_runtime)
target_include_directories(test_http2_conn PRIVATE
    ${PROJECT_SOURCE_DIR}/include
    ${PROJECT_SOURCE_DIR}/testing
    ${CMAKE_CURRENT_SOURCE_DIR}
)
add_test(NAME test_http2_conn COMMAND test_http2_conn)
# The wide-header case validates several full passes over a 4 GiB span.
set_tests_properties(test_http2_conn PROPERTIES LABELS "unit" TIMEOUT 480)

add_executable(test_chunked_parser test_chunked_parser.cc)
target_link_libraries(test_chunked_parser rut_runtime)
target_include_directories(test_chunked_parser PRIVATE
    ${PROJECT_SOURCE_DIR}/include
    ${PROJECT_SOURCE_DIR}/testing
    ${CMAKE_CURRENT_SOURCE_DIR}
)
add_test(NAME test_chunked_parser COMMAND test_chunked_parser)
set_tests_properties(test_chunked_parser PROPERTIES LABELS "unit")

add_executable(test_unique_ptr test_unique_ptr.cc ${PROJECT_SOURCE_DIR}/src/placement_new.cc)
target_include_directories(test_unique_ptr PRIVATE
    ${PROJECT_SOURCE_DIR}/include
    ${PROJECT_SOURCE_DIR}/testing
)
add_test(NAME test_unique_ptr COMMAND test_unique_ptr)
set_tests_properties(test_unique_ptr PROPERTIES LABELS "unit")

add_executable(test_buffer test_buffer.cc)
target_include_directories(test_buffer PRIVATE
    ${PROJECT_SOURCE_DIR}/include
    ${PROJECT_SOURCE_DIR}/testing
)
add_test(NAME test_buffer COMMAND test_buffer)
set_tests_properties(test_buffer PROPERTIES LABELS "unit")

add_executable(test_rate_limit test_rate_limit.cc)
target_include_directories(test_rate_limit PRIVATE
    ${PROJECT_SOURCE_DIR}/include
    ${PROJECT_SOURCE_DIR}/testing
)
add_test(NAME test_rate_limit COMMAND test_rate_limit)
set_tests_properties(test_rate_limit PROPERTIES LABELS "unit;runtime")

add_executable(test_cache_table test_cache_table.cc)
target_include_directories(test_cache_table PRIVATE
    ${PROJECT_SOURCE_DIR}/include
    ${PROJECT_SOURCE_DIR}/testing
)
add_test(NAME test_cache_table COMMAND test_cache_table)
set_tests_properties(test_cache_table PROPERTIES LABELS "unit")

add_executable(test_lru_table test_lru_table.cc ${PROJECT_SOURCE_DIR}/src/placement_new.cc)
target_include_directories(test_lru_table PRIVATE
    ${PROJECT_SOURCE_DIR}/include
    ${PROJECT_SOURCE_DIR}/testing
)
add_test(NAME test_lru_table COMMAND test_lru_table)
set_tests_properties(test_lru_table PROPERTIES LABELS "unit")

add_executable(test_hash_table test_hash_table.cc)
target_include_directories(test_hash_table PRIVATE
    ${PROJECT_SOURCE_DIR}/include
    ${PROJECT_SOURCE_DIR}/testing
)
add_test(NAME test_hash_table COMMAND test_hash_table)
set_tests_properties(test_hash_table PROPERTIES LABELS "unit")

add_executable(test_gauge_table test_gauge_table.cc)
target_include_directories(test_gauge_table PRIVATE
    ${PROJECT_SOURCE_DIR}/include
    ${PROJECT_SOURCE_DIR}/testing
)
add_test(NAME test_gauge_table COMMAND test_gauge_table)
set_tests_properties(test_gauge_table PROPERTIES LABELS "unit")

add_executable(test_cidr_set test_cidr_set.cc)
target_include_directories(test_cidr_set PRIVATE
    ${PROJECT_SOURCE_DIR}/include
    ${PROJECT_SOURCE_DIR}/testing
)
add_test(NAME test_cidr_set COMMAND test_cidr_set)
set_tests_properties(test_cidr_set PROPERTIES LABELS "unit")

add_executable(test_remote_jwks_metadata test_remote_jwks_metadata.cc)
target_link_libraries(test_remote_jwks_metadata rut_runtime)
target_include_directories(test_remote_jwks_metadata PRIVATE ${PROJECT_SOURCE_DIR}/testing)
add_test(NAME test_remote_jwks_metadata COMMAND test_remote_jwks_metadata)
set_tests_properties(test_remote_jwks_metadata PROPERTIES LABELS "unit;auth")

add_executable(test_consumer_registry test_consumer_registry.cc)
target_link_libraries(test_consumer_registry rut_runtime)
target_include_directories(test_consumer_registry PRIVATE ${PROJECT_SOURCE_DIR}/testing)
add_test(NAME test_consumer_registry COMMAND test_consumer_registry)
set_tests_properties(test_consumer_registry PROPERTIES LABELS "unit;auth")

add_executable(test_jwt_claims test_jwt_claims.cc)
target_link_libraries(test_jwt_claims rut_runtime)
target_include_directories(test_jwt_claims PRIVATE ${PROJECT_SOURCE_DIR}/testing)
add_test(NAME test_jwt_claims COMMAND test_jwt_claims)
set_tests_properties(test_jwt_claims PROPERTIES LABELS "unit")

add_executable(test_jwt_hs256_issue test_jwt_hs256_issue.cc)
target_link_libraries(test_jwt_hs256_issue rut_runtime)
target_include_directories(test_jwt_hs256_issue PRIVATE ${PROJECT_SOURCE_DIR}/testing)
add_test(NAME test_jwt_hs256_issue COMMAND test_jwt_hs256_issue)
set_tests_properties(test_jwt_hs256_issue PROPERTIES LABELS "unit;auth")

add_executable(test_compiler_node_pool test_compiler_node_pool.cc)
target_link_libraries(test_compiler_node_pool rut_test_fault rut_compiler rut_runtime)
target_include_directories(test_compiler_node_pool PRIVATE ${PROJECT_SOURCE_DIR}/testing)
add_test(NAME test_compiler_node_pool COMMAND test_compiler_node_pool)
set_tests_properties(test_compiler_node_pool PROPERTIES LABELS "unit")

add_executable(test_auth_forwarding test_auth_forwarding.cc)
target_link_libraries(test_auth_forwarding rut_test_fault rut_runtime)
target_include_directories(test_auth_forwarding PRIVATE ${PROJECT_SOURCE_DIR}/testing ${CMAKE_CURRENT_SOURCE_DIR})
target_compile_definitions(test_auth_forwarding PRIVATE RUT_TESTING=1)
add_test(NAME test_auth_forwarding COMMAND test_auth_forwarding)
set_tests_properties(test_auth_forwarding PROPERTIES LABELS "unit;network")

add_executable(test_http_tokens test_http_tokens.cc)
target_link_libraries(test_http_tokens rut_runtime)
target_include_directories(test_http_tokens PRIVATE ${PROJECT_SOURCE_DIR}/testing)
add_test(NAME test_http_tokens COMMAND test_http_tokens)
set_tests_properties(test_http_tokens PROPERTIES LABELS "unit;http")

add_executable(test_http_cache test_http_cache.cc)
target_link_libraries(test_http_cache rut_runtime)
target_include_directories(test_http_cache PRIVATE ${PROJECT_SOURCE_DIR}/testing)
add_test(NAME test_http_cache COMMAND test_http_cache)
set_tests_properties(test_http_cache PROPERTIES LABELS "unit;http-cache")

add_executable(test_rsa_sign_worker test_rsa_sign_worker.cc)
target_link_libraries(test_rsa_sign_worker rut_runtime)
if(NOT RUT_SANITIZE AND CMAKE_CXX_COMPILER_ID MATCHES "Clang")
    target_link_options(test_rsa_sign_worker PRIVATE -nostdlib++)
elseif(NOT RUT_SANITIZE AND CMAKE_CXX_COMPILER_ID STREQUAL "GNU")
    set_target_properties(test_rsa_sign_worker PROPERTIES LINKER_LANGUAGE C)
endif()
target_include_directories(test_rsa_sign_worker PRIVATE ${PROJECT_SOURCE_DIR}/testing)
target_compile_definitions(test_rsa_sign_worker PRIVATE RUT_TESTDATA_DIR="${RUT_TLS_TESTDATA_DIR}")
add_test(NAME test_rsa_sign_worker COMMAND test_rsa_sign_worker)
set_tests_properties(test_rsa_sign_worker PROPERTIES LABELS "unit;auth" TIMEOUT 30)

add_executable(test_hash test_hash.cc)
target_link_libraries(test_hash rut_runtime)
target_include_directories(test_hash PRIVATE ${PROJECT_SOURCE_DIR}/testing)
add_test(NAME test_hash COMMAND test_hash)
set_tests_properties(test_hash PROPERTIES LABELS "unit")

add_executable(test_crypto_c test_crypto_c.c)
target_link_libraries(test_crypto_c rut_crypto)
add_test(NAME test_crypto_c COMMAND test_crypto_c)
set_tests_properties(test_crypto_c PROPERTIES LABELS "unit")

# This target has only C sources and C static dependencies, so CMake links it
# with the C driver. This protects the digest ABI from acquiring a C++ runtime.
add_executable(test_crypto_digest_c test_crypto_digest_c.c)
target_link_libraries(test_crypto_digest_c rut_crypto_digest)
if(RUT_STATIC_RUNTIME)
    target_link_options(test_crypto_digest_c PRIVATE -static)
endif()
add_test(NAME test_crypto_digest_c COMMAND test_crypto_digest_c)
set_tests_properties(test_crypto_digest_c PROPERTIES LABELS "unit")
add_executable(test_crypto_rsa_core_c test_crypto_rsa_core_c.c)
target_include_directories(test_crypto_rsa_core_c PRIVATE ${PROJECT_SOURCE_DIR}/src/runtime)
target_link_libraries(test_crypto_rsa_core_c rut_crypto_rsa_core)
if(RUT_STATIC_RUNTIME)
    target_link_options(test_crypto_rsa_core_c PRIVATE -static)
endif()
add_test(NAME test_crypto_rsa_core_c COMMAND test_crypto_rsa_core_c)
set_tests_properties(test_crypto_rsa_core_c PROPERTIES LABELS "unit")
if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND NOT RUT_SANITIZE)
    add_test(NAME test_crypto_digest_no_cxx_dependencies
        COMMAND ${CMAKE_COMMAND}
            -DREADELF=${CMAKE_READELF}
            -DRUT_BINARY=$<TARGET_FILE:test_crypto_digest_c>
            -P ${CMAKE_CURRENT_SOURCE_DIR}/check_runtime_cxx_deps.cmake)
    set_tests_properties(test_crypto_digest_no_cxx_dependencies PROPERTIES LABELS "unit")
    add_test(NAME test_crypto_rsa_core_no_cxx_dependencies
        COMMAND ${CMAKE_COMMAND}
            -DREADELF=${CMAKE_READELF}
            -DRUT_BINARY=$<TARGET_FILE:test_crypto_rsa_core_c>
            -P ${CMAKE_CURRENT_SOURCE_DIR}/check_runtime_cxx_deps.cmake)
    set_tests_properties(test_crypto_rsa_core_no_cxx_dependencies PROPERTIES LABELS "unit")
    if(RUT_STATIC_RUNTIME)
        add_test(NAME test_crypto_digest_no_dynamic_dependencies
            COMMAND ${CMAKE_COMMAND}
                -DREADELF=${CMAKE_READELF}
                -DRUT_BINARY=$<TARGET_FILE:test_crypto_digest_c>
                -P ${CMAKE_CURRENT_SOURCE_DIR}/check_runtime_static.cmake)
        set_tests_properties(test_crypto_digest_no_dynamic_dependencies PROPERTIES LABELS "unit")
        add_test(NAME test_crypto_rsa_core_no_dynamic_dependencies
            COMMAND ${CMAKE_COMMAND}
                -DREADELF=${CMAKE_READELF}
                -DRUT_BINARY=$<TARGET_FILE:test_crypto_rsa_core_c>
                -P ${CMAKE_CURRENT_SOURCE_DIR}/check_runtime_static.cmake)
        set_tests_properties(test_crypto_rsa_core_no_dynamic_dependencies PROPERTIES LABELS "unit")
    endif()
endif()

add_executable(test_jwt_rs256 test_jwt_rs256.cc)
target_link_libraries(test_jwt_rs256 rut_runtime)
target_include_directories(test_jwt_rs256 PRIVATE ${PROJECT_SOURCE_DIR}/testing)
add_test(NAME test_jwt_rs256 COMMAND test_jwt_rs256)
set_tests_properties(test_jwt_rs256 PROPERTIES LABELS "unit")

add_executable(test_jwt_es256 test_jwt_es256.cc)
target_link_libraries(test_jwt_es256 rut_runtime)
target_include_directories(test_jwt_es256 PRIVATE ${PROJECT_SOURCE_DIR}/testing)
add_test(NAME test_jwt_es256 COMMAND test_jwt_es256)
set_tests_properties(test_jwt_es256 PROPERTIES LABELS "unit;auth")

add_executable(test_es256_access_token_signer es256_access_token_signer.cc)
target_link_libraries(test_es256_access_token_signer rut_runtime)
target_include_directories(test_es256_access_token_signer PRIVATE ${PROJECT_SOURCE_DIR}/testing)

add_executable(test_dns test_dns.cc)
target_link_libraries(test_dns rut_runtime)
target_include_directories(test_dns PRIVATE ${PROJECT_SOURCE_DIR}/testing)
add_test(NAME test_dns COMMAND test_dns)
set_tests_properties(test_dns PROPERTIES LABELS "unit" TIMEOUT 30)

add_executable(test_https_fetch test_https_fetch.cc)
target_link_libraries(test_https_fetch rut_runtime)
target_include_directories(test_https_fetch PRIVATE ${PROJECT_SOURCE_DIR}/testing)
target_compile_definitions(test_https_fetch PRIVATE RUT_TESTDATA_DIR="${RUT_TLS_TESTDATA_DIR}")
add_dependencies(test_https_fetch test_tls_fixtures)
add_test(NAME test_https_fetch COMMAND test_https_fetch)
if(APPLE)
    # This TLS/worker-heavy unit suite runs slower in macOS Debug CI; individual
    # operation deadlines and all test assertions remain unchanged.
    set_tests_properties(test_https_fetch PROPERTIES LABELS "unit" TIMEOUT 60)
else()
    set_tests_properties(test_https_fetch PROPERTIES LABELS "unit" TIMEOUT 30)
endif()
if(RUT_ENABLE_JIT AND CMAKE_SYSTEM_NAME STREQUAL "Linux")
    add_dependencies(test_https_fetch rut)
    foreach(jwks_backend epoll io_uring)
        add_test(NAME test_remote_jwks_${jwks_backend}
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_remote_jwks.py
                --server $<TARGET_FILE:rut> --helper $<TARGET_FILE:test_https_fetch>
                --testdata ${RUT_TLS_TESTDATA_DIR} --backend ${jwks_backend})
        set_tests_properties(test_remote_jwks_${jwks_backend} PROPERTIES
            LABELS "integration;auth" TIMEOUT 90 SKIP_RETURN_CODE 77)
        add_test(NAME test_remote_es256_jwks_${jwks_backend}
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_remote_jwks.py
                --server $<TARGET_FILE:rut> --helper $<TARGET_FILE:test_https_fetch>
                --testdata ${RUT_TLS_TESTDATA_DIR} --backend ${jwks_backend}
                --algorithm ES256)
        set_tests_properties(test_remote_es256_jwks_${jwks_backend} PROPERTIES
            LABELS "integration;auth" TIMEOUT 90 SKIP_RETURN_CODE 77)
        foreach(admission_algorithm RS256 ES256)
            add_test(NAME test_remote_${admission_algorithm}_jwks_admission_${jwks_backend}
                COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_remote_jwks.py
                    --server $<TARGET_FILE:rut> --helper $<TARGET_FILE:test_https_fetch>
                    --testdata ${RUT_TLS_TESTDATA_DIR} --backend ${jwks_backend}
                    --algorithm ${admission_algorithm} --admit-new-kids)
            set_tests_properties(
                test_remote_${admission_algorithm}_jwks_admission_${jwks_backend} PROPERTIES
                LABELS "integration;auth" TIMEOUT 60 SKIP_RETURN_CODE 77)
        endforeach()
        add_test(NAME test_jwks_dns_tcp_${jwks_backend}
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_remote_jwks.py
                --server $<TARGET_FILE:rut> --helper $<TARGET_FILE:test_https_fetch>
                --testdata ${RUT_TLS_TESTDATA_DIR} --backend ${jwks_backend}
                --dns-tcp)
        set_tests_properties(test_jwks_dns_tcp_${jwks_backend} PROPERTIES
            LABELS "integration;auth" TIMEOUT 60 SKIP_RETURN_CODE 77)
        add_test(NAME test_jwks_dns_tls_${jwks_backend}
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_remote_jwks.py
                --server $<TARGET_FILE:rut> --helper $<TARGET_FILE:test_https_fetch>
                --testdata ${RUT_TLS_TESTDATA_DIR} --backend ${jwks_backend}
                --dns-tls)
        set_tests_properties(test_jwks_dns_tls_${jwks_backend} PROPERTIES
            LABELS "integration;auth" TIMEOUT 60 SKIP_RETURN_CODE 77)
        foreach(https_algorithm RS256 ES256)
            add_test(NAME test_jwks_dns_https_${https_algorithm}_${jwks_backend}
                COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_remote_jwks.py
                    --server $<TARGET_FILE:rut> --helper $<TARGET_FILE:test_https_fetch>
                    --testdata ${RUT_TLS_TESTDATA_DIR} --backend ${jwks_backend}
                    --algorithm ${https_algorithm} --dns-https)
            set_tests_properties(test_jwks_dns_https_${https_algorithm}_${jwks_backend} PROPERTIES
                LABELS "integration;auth" TIMEOUT 90 SKIP_RETURN_CODE 77)
        endforeach()
        foreach(discovery_algorithm RS256 ES256)
            add_test(NAME test_jwks_ipv6_${discovery_algorithm}_${jwks_backend}
                COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_remote_jwks.py
                    --server $<TARGET_FILE:rut> --helper $<TARGET_FILE:test_https_fetch>
                    --testdata ${RUT_TLS_TESTDATA_DIR} --backend ${jwks_backend}
                    --algorithm ${discovery_algorithm} --ipv6)
            set_tests_properties(test_jwks_ipv6_${discovery_algorithm}_${jwks_backend} PROPERTIES
                LABELS "integration;auth" SKIP_RETURN_CODE 77 TIMEOUT 45)
            add_test(NAME test_jwks_dual_stack_${discovery_algorithm}_${jwks_backend}
                COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_remote_jwks.py
                    --server $<TARGET_FILE:rut> --helper $<TARGET_FILE:test_https_fetch>
                    --testdata ${RUT_TLS_TESTDATA_DIR} --backend ${jwks_backend}
                    --algorithm ${discovery_algorithm} --dual-stack)
            set_tests_properties(test_jwks_dual_stack_${discovery_algorithm}_${jwks_backend} PROPERTIES
                LABELS "integration;auth" SKIP_RETURN_CODE 77 TIMEOUT 45)
            add_test(NAME test_jwks_require_non_empty_${discovery_algorithm}_${jwks_backend}
                COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_remote_jwks.py
                    --server $<TARGET_FILE:rut> --helper $<TARGET_FILE:test_https_fetch>
                    --testdata ${RUT_TLS_TESTDATA_DIR} --backend ${jwks_backend}
                    --algorithm ${discovery_algorithm} --require-non-empty-keys)
            set_tests_properties(test_jwks_require_non_empty_${discovery_algorithm}_${jwks_backend} PROPERTIES
                LABELS "integration;auth" SKIP_RETURN_CODE 77 TIMEOUT 90)
            add_test(NAME test_jwks_require_non_empty_conditional_${discovery_algorithm}_${jwks_backend}
                COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_remote_jwks.py
                    --server $<TARGET_FILE:rut> --helper $<TARGET_FILE:test_https_fetch>
                    --testdata ${RUT_TLS_TESTDATA_DIR} --backend ${jwks_backend}
                    --algorithm ${discovery_algorithm} --require-non-empty-keys --conditional)
            set_tests_properties(test_jwks_require_non_empty_conditional_${discovery_algorithm}_${jwks_backend} PROPERTIES
                LABELS "integration;auth" SKIP_RETURN_CODE 77 TIMEOUT 90)
            add_test(NAME test_jwks_discovery_cache_${discovery_algorithm}_${jwks_backend}
                COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_remote_jwks.py
                    --server $<TARGET_FILE:rut> --helper $<TARGET_FILE:test_https_fetch>
                    --testdata ${RUT_TLS_TESTDATA_DIR} --backend ${jwks_backend}
                    --algorithm ${discovery_algorithm} --discovery-dns --discovery-cache)
            set_tests_properties(test_jwks_discovery_cache_${discovery_algorithm}_${jwks_backend} PROPERTIES
                LABELS "integration;auth" TIMEOUT 55 SKIP_RETURN_CODE 77)
            add_test(NAME test_jwks_conditional_discovery_${discovery_algorithm}_${jwks_backend}
                COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_remote_jwks.py
                    --server $<TARGET_FILE:rut> --helper $<TARGET_FILE:test_https_fetch>
                    --testdata ${RUT_TLS_TESTDATA_DIR} --backend ${jwks_backend}
                    --algorithm ${discovery_algorithm} --discovery-dns --conditional-discovery)
            set_tests_properties(test_jwks_conditional_discovery_${discovery_algorithm}_${jwks_backend} PROPERTIES
                LABELS "integration;auth" TIMEOUT 75 SKIP_RETURN_CODE 77)
            add_test(NAME test_jwks_stage_timeout_${discovery_algorithm}_${jwks_backend}
                COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_remote_jwks.py
                    --server $<TARGET_FILE:rut> --helper $<TARGET_FILE:test_https_fetch>
                    --testdata ${RUT_TLS_TESTDATA_DIR} --backend ${jwks_backend}
                    --algorithm ${discovery_algorithm} --discovery-dns --stage-timeout)
            set_tests_properties(test_jwks_stage_timeout_${discovery_algorithm}_${jwks_backend} PROPERTIES
                LABELS "integration;auth" TIMEOUT 40 SKIP_RETURN_CODE 77)
            add_test(NAME test_jwks_retry_backoff_${discovery_algorithm}_${jwks_backend}
                COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_remote_jwks.py
                    --server $<TARGET_FILE:rut> --helper $<TARGET_FILE:test_https_fetch>
                    --testdata ${RUT_TLS_TESTDATA_DIR} --backend ${jwks_backend}
                    --algorithm ${discovery_algorithm} --retry-backoff)
            set_tests_properties(test_jwks_retry_backoff_${discovery_algorithm}_${jwks_backend} PROPERTIES
                LABELS "integration;auth" TIMEOUT 60 SKIP_RETURN_CODE 77)
            add_test(NAME test_jwks_retry_after_${discovery_algorithm}_${jwks_backend}
                COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_remote_jwks.py
                    --server $<TARGET_FILE:rut> --helper $<TARGET_FILE:test_https_fetch>
                    --testdata ${RUT_TLS_TESTDATA_DIR} --backend ${jwks_backend}
                    --algorithm ${discovery_algorithm} --retry-after)
            set_tests_properties(test_jwks_retry_after_${discovery_algorithm}_${jwks_backend} PROPERTIES
                LABELS "integration;auth" TIMEOUT 60 SKIP_RETURN_CODE 77)
            add_test(NAME test_jwks_discovery_${discovery_algorithm}_${jwks_backend}
                COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_remote_jwks.py
                    --server $<TARGET_FILE:rut> --helper $<TARGET_FILE:test_https_fetch>
                    --testdata ${RUT_TLS_TESTDATA_DIR} --backend ${jwks_backend}
                    --algorithm ${discovery_algorithm} --discovery-dns)
            set_tests_properties(test_jwks_discovery_${discovery_algorithm}_${jwks_backend} PROPERTIES
                LABELS "integration;auth" TIMEOUT 120 SKIP_RETURN_CODE 77)
            add_test(NAME test_jwks_dns_cache_${discovery_algorithm}_${jwks_backend}
                COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_remote_jwks.py
                    --server $<TARGET_FILE:rut> --helper $<TARGET_FILE:test_https_fetch>
                    --testdata ${RUT_TLS_TESTDATA_DIR} --backend ${jwks_backend}
                    --algorithm ${discovery_algorithm} --discovery-dns --dns-cache)
            set_tests_properties(test_jwks_dns_cache_${discovery_algorithm}_${jwks_backend} PROPERTIES
                LABELS "integration;auth" TIMEOUT 60 SKIP_RETURN_CODE 77)
            add_test(NAME test_jwks_conditional_${discovery_algorithm}_${jwks_backend}
                COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_remote_jwks.py
                    --server $<TARGET_FILE:rut> --helper $<TARGET_FILE:test_https_fetch>
                    --testdata ${RUT_TLS_TESTDATA_DIR} --backend ${jwks_backend}
                    --algorithm ${discovery_algorithm} --discovery-dns --conditional)
            set_tests_properties(test_jwks_conditional_${discovery_algorithm}_${jwks_backend} PROPERTIES
                LABELS "integration;auth" TIMEOUT 180 SKIP_RETURN_CODE 77)
        endforeach()
        foreach(access_algorithm RS256 ES256)
            string(TOLOWER ${access_algorithm} access_algorithm_lower)
            add_test(NAME test_remote_access_${access_algorithm_lower}_${jwks_backend}
                COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_remote_jwks.py
                    --server $<TARGET_FILE:rut> --helper $<TARGET_FILE:test_https_fetch>
                    --testdata ${RUT_TLS_TESTDATA_DIR} --backend ${jwks_backend}
                    --algorithm ${access_algorithm} --discovery-dns --access-profile)
            set_tests_properties(test_remote_access_${access_algorithm_lower}_${jwks_backend} PROPERTIES
                LABELS "integration;auth" TIMEOUT 150 SKIP_RETURN_CODE 77)
        endforeach()
    endforeach()
endif()


add_executable(test_rsa_verify test_rsa_verify.cc)
target_link_libraries(test_rsa_verify rut_runtime)
target_include_directories(test_rsa_verify PRIVATE ${PROJECT_SOURCE_DIR}/testing)
add_test(NAME test_rsa_verify COMMAND test_rsa_verify)
set_tests_properties(test_rsa_verify PROPERTIES LABELS "unit")

add_executable(test_public_key test_public_key.cc)
target_link_libraries(test_public_key rut_runtime)
target_include_directories(test_public_key PRIVATE ${PROJECT_SOURCE_DIR}/testing)
add_test(NAME test_public_key COMMAND test_public_key)
set_tests_properties(test_public_key PROPERTIES LABELS "unit")

add_executable(test_ec_public_key test_ec_public_key.cc)
target_link_libraries(test_ec_public_key rut_crypto)
target_include_directories(test_ec_public_key PRIVATE ${PROJECT_SOURCE_DIR}/testing)
add_test(NAME test_ec_public_key COMMAND test_ec_public_key)
set_tests_properties(test_ec_public_key PROPERTIES LABELS "unit;auth")

add_executable(test_signed_request test_signed_request.cc)
target_link_libraries(test_signed_request rut_runtime)
target_include_directories(test_signed_request PRIVATE ${PROJECT_SOURCE_DIR}/testing)
add_test(NAME test_signed_request COMMAND test_signed_request)
set_tests_properties(test_signed_request PROPERTIES LABELS "unit;auth")

add_executable(test_webhook test_webhook.cc)
target_link_libraries(test_webhook rut_runtime)
target_include_directories(test_webhook PRIVATE ${PROJECT_SOURCE_DIR}/testing)
add_test(NAME test_webhook COMMAND test_webhook)
set_tests_properties(test_webhook PROPERTIES LABELS "unit")

add_executable(test_auth test_auth.cc)
target_link_libraries(test_auth rut_runtime)
target_include_directories(test_auth PRIVATE ${PROJECT_SOURCE_DIR}/testing)
add_test(NAME test_auth COMMAND test_auth)
set_tests_properties(test_auth PROPERTIES LABELS "unit")

add_executable(test_types test_types.cc)
target_include_directories(test_types PRIVATE
    ${PROJECT_SOURCE_DIR}/include
    ${PROJECT_SOURCE_DIR}/testing
)
if(CMAKE_CXX_COMPILER_ID MATCHES "Clang")
    target_compile_options(test_types PRIVATE -fconstexpr-steps=4194304)
endif()
add_test(NAME test_types COMMAND test_types)
set_tests_properties(test_types PROPERTIES LABELS "unit")

add_executable(test_modular_int test_modular_int.cc)
target_include_directories(test_modular_int PRIVATE
    ${PROJECT_SOURCE_DIR}/include
    ${PROJECT_SOURCE_DIR}/testing
)
add_test(NAME test_modular_int COMMAND test_modular_int)
set_tests_properties(test_modular_int PROPERTIES LABELS "unit")

add_executable(test_utf8 test_utf8.cc)
target_include_directories(test_utf8 PRIVATE
    ${PROJECT_SOURCE_DIR}/include
    ${PROJECT_SOURCE_DIR}/testing
)
add_test(NAME test_utf8 COMMAND test_utf8)
set_tests_properties(test_utf8 PROPERTIES LABELS "unit")

add_executable(test_rate_limit_table test_rate_limit_table.cc)
target_include_directories(test_rate_limit_table PRIVATE
    ${PROJECT_SOURCE_DIR}/include
    ${PROJECT_SOURCE_DIR}/testing
)
add_test(NAME test_rate_limit_table COMMAND test_rate_limit_table)
set_tests_properties(test_rate_limit_table PROPERTIES LABELS "unit;runtime")

add_executable(test_route_trie test_route_trie.cc)
target_link_libraries(test_route_trie rut_runtime)
target_include_directories(test_route_trie PRIVATE
    ${PROJECT_SOURCE_DIR}/include
    ${PROJECT_SOURCE_DIR}/testing
)
add_test(NAME test_route_trie COMMAND test_route_trie)
set_tests_properties(test_route_trie PROPERTIES LABELS "unit")

add_executable(test_route_art test_route_art.cc)
target_link_libraries(test_route_art rut_runtime)
target_include_directories(test_route_art PRIVATE
    ${PROJECT_SOURCE_DIR}/include
    ${PROJECT_SOURCE_DIR}/testing
)
add_test(NAME test_route_art COMMAND test_route_art)
set_tests_properties(test_route_art PROPERTIES LABELS "unit")

add_executable(test_route_select test_route_select.cc)
target_link_libraries(test_route_select rut_runtime)
target_include_directories(test_route_select PRIVATE
    ${PROJECT_SOURCE_DIR}/include
    ${PROJECT_SOURCE_DIR}/testing
)
add_test(NAME test_route_select COMMAND test_route_select)
set_tests_properties(test_route_select PROPERTIES LABELS "unit")

add_executable(test_rir test_rir.cc ${PROJECT_SOURCE_DIR}/src/placement_new.cc)
target_link_libraries(test_rir rut_compiler rut_runtime)
target_include_directories(test_rir PRIVATE
    ${PROJECT_SOURCE_DIR}/include
    ${PROJECT_SOURCE_DIR}/testing
)
add_test(NAME test_rir COMMAND test_rir)
set_tests_properties(test_rir PROPERTIES LABELS "unit")

add_executable(test_handler_reference test_handler_reference.cc
    ${PROJECT_SOURCE_DIR}/src/placement_new.cc)
target_link_libraries(test_handler_reference PRIVATE rut_compiler rut_runtime)
target_include_directories(test_handler_reference PRIVATE
    ${PROJECT_SOURCE_DIR}/include ${PROJECT_SOURCE_DIR}/testing)
target_compile_definitions(test_handler_reference PRIVATE RUT_SOURCE_DIR="${PROJECT_SOURCE_DIR}")
add_test(NAME test_handler_reference COMMAND test_handler_reference)
set_tests_properties(test_handler_reference PROPERTIES LABELS "unit;model")

add_test(NAME test_model_crosscheck
    COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_model_crosscheck.py)
set_tests_properties(test_model_crosscheck PROPERTIES LABELS "unit;model")

add_test(NAME test_ci_sharding
    COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_ci_sharding.py)
set_tests_properties(test_ci_sharding PROPERTIES LABELS "unit;ci")
add_test(NAME test_ci_policy
    COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_ci_policy.py)
set_tests_properties(test_ci_policy PROPERTIES LABELS "unit;ci")
add_test(NAME test_ci_arithmetic
    COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_ci_arithmetic.py)
set_tests_properties(test_ci_arithmetic PROPERTIES LABELS "unit;ci")

add_executable(test_concurrency_verifier test_concurrency_verifier.cc
    ${PROJECT_SOURCE_DIR}/src/placement_new.cc)
target_link_libraries(test_concurrency_verifier rut_verifier)
target_include_directories(test_concurrency_verifier PRIVATE
    ${PROJECT_SOURCE_DIR}/include ${PROJECT_SOURCE_DIR}/testing)
add_test(NAME test_concurrency_verifier COMMAND test_concurrency_verifier)
set_tests_properties(test_concurrency_verifier PROPERTIES LABELS "unit")

add_executable(test_ws_extensions test_ws_extensions.cc)
target_link_libraries(test_ws_extensions rut_runtime)
target_include_directories(test_ws_extensions PRIVATE ${PROJECT_SOURCE_DIR}/include ${PROJECT_SOURCE_DIR}/testing)
add_test(NAME test_ws_extensions COMMAND test_ws_extensions)
set_tests_properties(test_ws_extensions PROPERTIES LABELS "unit;network")

add_executable(test_ws_deflate test_ws_deflate.cc ${PROJECT_SOURCE_DIR}/src/placement_new.cc)
target_link_libraries(test_ws_deflate rut_runtime)
target_include_directories(test_ws_deflate PRIVATE ${PROJECT_SOURCE_DIR}/include ${PROJECT_SOURCE_DIR}/testing)
add_test(NAME test_ws_deflate COMMAND test_ws_deflate)
set_tests_properties(test_ws_deflate PROPERTIES LABELS "unit;network")

add_executable(test_http_compress test_http_compress.cc ${PROJECT_SOURCE_DIR}/src/placement_new.cc)
target_link_libraries(test_http_compress rut_compiler rut_runtime rut_ws_zlib rut_brotli_dec_test rut_zstd_dec_test)
target_include_directories(test_http_compress PRIVATE
    ${PROJECT_SOURCE_DIR}/include
    ${PROJECT_SOURCE_DIR}/testing)
add_test(NAME test_http_compress COMMAND test_http_compress)
set_tests_properties(test_http_compress PROPERTIES LABELS "unit;network")

add_executable(test_ws_bulk test_ws_bulk.cc ${PROJECT_SOURCE_DIR}/src/placement_new.cc)
target_link_libraries(test_ws_bulk rut_compiler rut_runtime)
target_include_directories(test_ws_bulk PRIVATE ${PROJECT_SOURCE_DIR}/include ${PROJECT_SOURCE_DIR}/testing)
add_test(NAME test_ws_bulk COMMAND test_ws_bulk)
set_tests_properties(test_ws_bulk PROPERTIES LABELS "unit;compiler;network")

add_executable(test_ws_lifecycle test_ws_lifecycle.cc ${PROJECT_SOURCE_DIR}/src/placement_new.cc)
target_link_libraries(test_ws_lifecycle rut_compiler rut_runtime)
target_include_directories(test_ws_lifecycle PRIVATE ${PROJECT_SOURCE_DIR}/include ${PROJECT_SOURCE_DIR}/testing)
if(RUT_ENABLE_JIT)
    target_link_libraries(test_ws_lifecycle rut_loader)
    target_compile_definitions(test_ws_lifecycle PRIVATE RUT_ENABLE_JIT=1)
else()
    target_compile_definitions(test_ws_lifecycle PRIVATE RUT_ENABLE_JIT=0)
endif()
add_test(NAME test_ws_lifecycle COMMAND test_ws_lifecycle)
set_tests_properties(test_ws_lifecycle PROPERTIES LABELS "unit;compiler;network")

add_executable(test_frontend test_frontend.cc ${PROJECT_SOURCE_DIR}/src/placement_new.cc)
target_link_libraries(test_frontend rut_compiler rut_runtime)
target_include_directories(test_frontend PRIVATE
    ${PROJECT_SOURCE_DIR}/include
    ${PROJECT_SOURCE_DIR}/testing
)
# Frontend shards grow with the language surface; Debug CI runners can take
# substantially longer than local runs. Keep the test-level timeout above the
# workflow's 120s default so the suite is not killed mid-shard.
add_test(NAME test_frontend.shard_0_of_4
    COMMAND test_frontend --shard-index=0 --shard-count=4)
add_test(NAME test_frontend.shard_1_of_4
    COMMAND test_frontend --shard-index=1 --shard-count=4)
add_test(NAME test_frontend.shard_2_of_4
    COMMAND test_frontend --shard-index=2 --shard-count=4)
add_test(NAME test_frontend.shard_3_of_4
    COMMAND test_frontend --shard-index=3 --shard-count=4)
# Debug runners have repeatedly reached 300 s on shard 2 while still
# progressing through cases. Keep the same shard membership and assertions.
set(_RUT_FRONTEND_TEST_TIMEOUT 420)
set_tests_properties(
    test_frontend.shard_0_of_4
    test_frontend.shard_1_of_4
    test_frontend.shard_2_of_4
    test_frontend.shard_3_of_4
    PROPERTIES
        LABELS "unit;compiler"
        RUN_SERIAL TRUE
        TIMEOUT ${_RUT_FRONTEND_TEST_TIMEOUT})
# Debug CI reached case 430 of 453 before this shard's 300-second cutoff.
set_tests_properties(test_frontend.shard_2_of_4 PROPERTIES TIMEOUT 480)

add_executable(test_hir_generated_names_lifetime test_hir_generated_names_lifetime.cc)
target_include_directories(test_hir_generated_names_lifetime PRIVATE
    ${PROJECT_SOURCE_DIR}/include
    ${PROJECT_SOURCE_DIR}/testing
)
add_test(NAME test_hir_generated_names_lifetime COMMAND test_hir_generated_names_lifetime)
set_tests_properties(test_hir_generated_names_lifetime PROPERTIES LABELS "unit;compiler")

add_executable(test_listener test_listener.cc
    ${PROJECT_SOURCE_DIR}/src/runtime/socket.cc
    ${PROJECT_SOURCE_DIR}/src/placement_new.cc)
target_include_directories(test_listener PRIVATE
    ${PROJECT_SOURCE_DIR}/include
    ${PROJECT_SOURCE_DIR}/testing
)
add_test(NAME test_listener COMMAND test_listener)
set_tests_properties(test_listener PROPERTIES LABELS "unit;runtime")

add_executable(test_nginx_parser test_nginx_parser.cc)
target_link_libraries(test_nginx_parser rut_nginx rut_compiler rut_runtime)
target_include_directories(test_nginx_parser PRIVATE
    ${PROJECT_SOURCE_DIR}/include
    ${PROJECT_SOURCE_DIR}/testing
)
add_test(NAME test_nginx_parser COMMAND test_nginx_parser)
set_tests_properties(test_nginx_parser PROPERTIES LABELS "unit;nginx;compiler")

add_executable(test_nginx_convert test_nginx_convert.cc ${PROJECT_SOURCE_DIR}/src/placement_new.cc)
target_link_libraries(test_nginx_convert rut_nginx)
target_include_directories(test_nginx_convert PRIVATE
    ${PROJECT_SOURCE_DIR}/include
    ${PROJECT_SOURCE_DIR}/testing
)
add_dependencies(test_nginx_convert rut-nginx-convert)
add_test(NAME test_nginx_convert COMMAND test_nginx_convert $<TARGET_FILE:rut-nginx-convert>)
set_tests_properties(test_nginx_convert PROPERTIES LABELS "unit;nginx;converter")

add_executable(test_envoy_parser test_envoy_parser.cc ${PROJECT_SOURCE_DIR}/src/placement_new.cc)
target_link_libraries(test_envoy_parser rut_envoy)
target_include_directories(test_envoy_parser PRIVATE
    ${PROJECT_SOURCE_DIR}/include
    ${PROJECT_SOURCE_DIR}/testing
)
add_test(NAME test_envoy_parser COMMAND test_envoy_parser)
set_tests_properties(test_envoy_parser PROPERTIES LABELS "unit;envoy;compiler")

add_executable(test_envoy_convert test_envoy_convert.cc ${PROJECT_SOURCE_DIR}/src/placement_new.cc)
# Codex round-6 review (P1, converter.cc token-budget finding): linked so the
# test can lex a converted program's emitted RUT source with the real
# frontend lexer and assert it fits `LexedTokens::kMaxTokens`
# (include/rut/compiler/lexer.h) -- the same lexer `rut` itself runs before a
# converted program can load. rut_compiler (lexer/parser/analyze/mir_build/
# lower_rir/rir_printer) carries no LLVM/JIT dependency, so this link is
# test-only and does not change rut-envoy-convert's own dependency footprint.
target_link_libraries(test_envoy_convert rut_envoy rut_compiler rut_runtime)
target_include_directories(test_envoy_convert PRIVATE
    ${PROJECT_SOURCE_DIR}/include
    ${PROJECT_SOURCE_DIR}/testing
    ${CMAKE_CURRENT_SOURCE_DIR}
)
add_dependencies(test_envoy_convert rut-envoy-convert)
add_test(NAME test_envoy_convert COMMAND test_envoy_convert $<TARGET_FILE:rut-envoy-convert>)
set_tests_properties(test_envoy_convert PROPERTIES LABELS "unit;envoy;converter")

# Pinned Envoy image + oracle-recording differential scaffold (envoy-pr-plan.md
# PR 2). Self-contained: no dependency on rut_envoy/rut_compiler/rut_runtime,
# so this does not need RUT_ENABLE_JIT, unlike the nginx differential below.
if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    set(_RUT_PINNED_ENVOY_IMAGE_FILE "${CMAKE_CURRENT_SOURCE_DIR}/pinned-envoy-image.txt")
    set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS
        "${_RUT_PINNED_ENVOY_IMAGE_FILE}"
    )
    file(STRINGS "${_RUT_PINNED_ENVOY_IMAGE_FILE}" _RUT_PINNED_ENVOY_IMAGE_LINES
         LIMIT_COUNT 2)
    file(SIZE "${_RUT_PINNED_ENVOY_IMAGE_FILE}" _RUT_PINNED_ENVOY_IMAGE_FILE_SIZE)
    list(LENGTH _RUT_PINNED_ENVOY_IMAGE_LINES _RUT_PINNED_ENVOY_IMAGE_LINE_COUNT)
    if(NOT _RUT_PINNED_ENVOY_IMAGE_LINE_COUNT EQUAL 1 OR
       NOT _RUT_PINNED_ENVOY_IMAGE_FILE_SIZE EQUAL 89)
        message(FATAL_ERROR
            "${_RUT_PINNED_ENVOY_IMAGE_FILE} must contain exactly one newline-terminated image reference"
        )
    endif()
    list(GET _RUT_PINNED_ENVOY_IMAGE_LINES 0 _RUT_PINNED_ENVOY_IMAGE)
    string(LENGTH "${_RUT_PINNED_ENVOY_IMAGE}" _RUT_PINNED_ENVOY_IMAGE_LENGTH)
    if(NOT _RUT_PINNED_ENVOY_IMAGE_LENGTH EQUAL 88 OR
       NOT _RUT_PINNED_ENVOY_IMAGE MATCHES "^envoyproxy/envoy@sha256:[0-9a-f]+$")
        message(FATAL_ERROR
            "${_RUT_PINNED_ENVOY_IMAGE_FILE} must contain envoyproxy/envoy@sha256: followed by exactly 64 lowercase hexadecimal characters"
        )
    endif()

    add_executable(test_envoy_differential test_envoy_differential.cc)
    target_include_directories(test_envoy_differential PRIVATE
        ${PROJECT_SOURCE_DIR}/include
        ${CMAKE_CURRENT_SOURCE_DIR}
    )
    target_link_libraries(test_envoy_differential PRIVATE Threads::Threads)
    target_compile_definitions(test_envoy_differential PRIVATE
        "RUT_PINNED_ENVOY_IMAGE=\"${_RUT_PINNED_ENVOY_IMAGE}\""
    )

    add_test(NAME test_envoy_oracle_milestone_s
             COMMAND test_envoy_differential --oracle-milestone-s
                     ${CMAKE_BINARY_DIR}/envoy_oracle_milestone_s.inc)
    set_tests_properties(test_envoy_oracle_milestone_s PROPERTIES
        LABELS "integration;envoy;docker" RUN_SERIAL TRUE RESOURCE_LOCK envoy-differential
        TIMEOUT 120 SKIP_RETURN_CODE 77)

    # Envoy-vs-generated-RUT pair differential (envoy-pr-plan.md PR 6). Needs
    # the real `rut` binary and `rut-envoy-convert`, so it (and the
    # RUT-vs-oracle pass of --self-test) is gated on RUT_ENABLE_JIT, mirroring
    # how test_nginx_differential's rut-binary tests are gated above.
    if(RUT_ENABLE_JIT)
        add_dependencies(test_envoy_differential rut rut-envoy-convert)

        add_test(NAME test_envoy_differential_selftest
                 COMMAND test_envoy_differential --self-test
                         $<TARGET_FILE:rut> $<TARGET_FILE:rut-envoy-convert>)

        add_test(NAME test_route_boundaries_process
                 COMMAND test_envoy_differential --route-boundaries
                         $<TARGET_FILE:rut> $<TARGET_FILE:rut-envoy-convert>)
        set_tests_properties(test_route_boundaries_process PROPERTIES
            LABELS "integration;envoy" TIMEOUT 90 RUN_SERIAL TRUE RESOURCE_LOCK envoy-differential)
        add_test(NAME test_envoy_pair_route_boundaries
                 COMMAND test_envoy_differential --pair-route-boundaries
                         $<TARGET_FILE:rut> $<TARGET_FILE:rut-envoy-convert>)
        set_tests_properties(test_envoy_pair_route_boundaries PROPERTIES
            LABELS "integration;envoy;docker" TIMEOUT 90 SKIP_RETURN_CODE 77
            RUN_SERIAL TRUE RESOURCE_LOCK envoy-differential)

        add_test(NAME test_envoy_pair_milestone_s
                 COMMAND test_envoy_differential --pair-milestone-s
                         $<TARGET_FILE:rut> $<TARGET_FILE:rut-envoy-convert>
                         ${CMAKE_BINARY_DIR}/envoy_pair_milestone_s.inc)
        set_tests_properties(test_envoy_pair_milestone_s PROPERTIES
            LABELS "integration;envoy;docker" RUN_SERIAL TRUE RESOURCE_LOCK envoy-differential
            TIMEOUT 180 SKIP_RETURN_CODE 77)
    else()
        add_test(NAME test_envoy_differential_selftest COMMAND test_envoy_differential --self-test)
    endif()
    # Sweep-12 review, "Raise the self-test timeout above its loaded-host
    # runtime": measured directly on this host (16 cores) with
    # RUT_ENABLE_JIT on (the longer invocation above, which additionally
    # runs the real-binary port-retry and RUT-vs-oracle passes): ~75-76s
    # unloaded, ~77-81s under 46 CPU-hog processes pinned across all 16
    # cores (oversubscribed 3x). The old 90s limit left only ~10s of margin
    # even unloaded, and the test source itself already notes the
    # no-binary invocation alone approaches 90s on a loaded host
    # (self_test_no_binary_self_test_leaves_no_temp_dirs). 240s keeps a
    # generous multiple of the measured worst case for a slower or more
    # contended CI host, without duplicating/removing any of the slow
    # self-tests themselves.
    set_tests_properties(test_envoy_differential_selftest PROPERTIES
        LABELS "unit;envoy"
        TIMEOUT 240
    )
endif()

# Independent fixtures compare real forwarded traffic with pinned Kong OSS.
# Known divergences are exact expectations, not claims of compatibility.
if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND RUT_ENABLE_JIT)
    foreach(kong_backend epoll io_uring)
        add_test(NAME test_kong_differential_${kong_backend}
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_kong_differential.py
                --server $<TARGET_FILE:rut> --backend ${kong_backend}
                --report ${CMAKE_BINARY_DIR}/kong-differential-${kong_backend}.json)
        set_tests_properties(test_kong_differential_${kong_backend} PROPERTIES
            LABELS "docker;kong;network" TIMEOUT 120 SKIP_RETURN_CODE 77 RUN_SERIAL TRUE)
    endforeach()
endif()

add_executable(test_drain test_drain.cc)
target_link_libraries(test_drain rut_runtime)
target_include_directories(test_drain PRIVATE
    ${PROJECT_SOURCE_DIR}/include
    ${PROJECT_SOURCE_DIR}/testing
    ${CMAKE_CURRENT_SOURCE_DIR}
)
add_test(NAME test_drain COMMAND test_drain)
set_tests_properties(test_drain PROPERTIES LABELS "unit")

add_executable(test_peak_ewma test_peak_ewma.cc)
target_link_libraries(test_peak_ewma rut_runtime)
target_include_directories(test_peak_ewma PRIVATE
    ${PROJECT_SOURCE_DIR}/include
    ${PROJECT_SOURCE_DIR}/testing
    ${CMAKE_CURRENT_SOURCE_DIR}
)
add_test(NAME test_peak_ewma COMMAND test_peak_ewma)
set_tests_properties(test_peak_ewma PROPERTIES LABELS "unit")

add_executable(test_access_log
    test_access_log.cc
)
add_executable(test_access_log_zstd_decompress_helper zstd_decompress_helper.cc)
target_link_libraries(test_access_log_zstd_decompress_helper
    rut_zstd_dec_test
)
target_link_libraries(test_access_log rut_test_fault rut_runtime)
target_compile_definitions(test_access_log PRIVATE
    RUT_TEST_ZSTD_DECOMPRESS_HELPER="$<TARGET_FILE:test_access_log_zstd_decompress_helper>"
)
add_dependencies(test_access_log test_access_log_zstd_decompress_helper)
target_include_directories(test_access_log PRIVATE
    ${PROJECT_SOURCE_DIR}/include
    ${PROJECT_SOURCE_DIR}/testing
    ${CMAKE_CURRENT_SOURCE_DIR}
)
add_test(NAME test_access_log COMMAND test_access_log)
set_tests_properties(test_access_log PROPERTIES LABELS "unit")

if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND RUT_ENABLE_JIT)
    foreach(access_log_backend epoll io_uring)
        add_test(NAME test_access_log_path_only_${access_log_backend}
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_access_log_path_only.py
                --server $<TARGET_FILE:rut> --backend ${access_log_backend}
                --decompress-helper $<TARGET_FILE:test_access_log_zstd_decompress_helper>)
        set_tests_properties(test_access_log_path_only_${access_log_backend} PROPERTIES
            LABELS "integration;auth" TIMEOUT 60 SKIP_RETURN_CODE 77)
    endforeach()
endif()

add_executable(test_access_log_live test_access_log_live.cc)
target_link_libraries(test_access_log_live rut_runtime)
target_include_directories(test_access_log_live PRIVATE
    ${PROJECT_SOURCE_DIR}/include
    ${PROJECT_SOURCE_DIR}/testing
)
add_test(NAME test_access_log_live COMMAND test_access_log_live)
set_tests_properties(test_access_log_live PROPERTIES LABELS "unit;runtime" TIMEOUT 30)

add_executable(test_access_log_live_writer
    test_access_log_live_writer.cc
)
target_link_libraries(test_access_log_live_writer rut_test_fault rut_runtime)
target_include_directories(test_access_log_live_writer PRIVATE
    ${PROJECT_SOURCE_DIR}/include
    ${PROJECT_SOURCE_DIR}/testing
)
add_test(NAME test_access_log_live_writer COMMAND test_access_log_live_writer)
set_tests_properties(test_access_log_live_writer PROPERTIES LABELS "unit;runtime" TIMEOUT 30)

add_executable(test_access_log_live_producer
    test_access_log_live_producer.cc
)
target_link_libraries(test_access_log_live_producer rut_test_fault rut_runtime)
target_include_directories(test_access_log_live_producer PRIVATE
    ${PROJECT_SOURCE_DIR}/include
    ${PROJECT_SOURCE_DIR}/testing
)
add_test(NAME test_access_log_live_producer COMMAND test_access_log_live_producer)
set_tests_properties(test_access_log_live_producer PROPERTIES LABELS "unit;runtime" TIMEOUT 30)

add_executable(test_access_log_startup test_access_log_startup.cc)
target_link_libraries(test_access_log_startup rut_runtime)
target_include_directories(test_access_log_startup PRIVATE
    ${PROJECT_SOURCE_DIR}/include
    ${PROJECT_SOURCE_DIR}/testing
)
target_compile_definitions(test_access_log_startup PRIVATE
    RUT_ACCESS_LOG_STARTUP_PROCESS_TEST=1
    RUT_SERVER_BINARY="$<TARGET_FILE:rut>"
)
add_dependencies(test_access_log_startup rut)
if(RUT_ENABLE_JIT)
    target_compile_definitions(test_access_log_startup PRIVATE
        RUT_ACCESS_LOG_STARTUP_SOURCE_PROCESS_TEST=1
    )
endif()
add_test(NAME test_access_log_startup COMMAND test_access_log_startup)
set_tests_properties(test_access_log_startup PROPERTIES LABELS "unit;runtime" TIMEOUT 30)

add_executable(test_metrics test_metrics.cc)
target_link_libraries(test_metrics rut_runtime)
target_include_directories(test_metrics PRIVATE
    ${PROJECT_SOURCE_DIR}/include
    ${PROJECT_SOURCE_DIR}/testing
    ${CMAKE_CURRENT_SOURCE_DIR}
)
add_test(NAME test_metrics COMMAND test_metrics)
set_tests_properties(test_metrics PROPERTIES LABELS "unit")

add_executable(test_debug test_debug.cc)
target_link_libraries(test_debug rut_runtime)
target_include_directories(test_debug PRIVATE
    ${PROJECT_SOURCE_DIR}/include
    ${PROJECT_SOURCE_DIR}/testing
    ${CMAKE_CURRENT_SOURCE_DIR}
)
add_test(NAME test_debug COMMAND test_debug)
set_tests_properties(test_debug PROPERTIES LABELS "unit")

add_executable(test_fault_injection
    test_fault_injection.cc
)
target_link_libraries(test_fault_injection rut_test_fault rut_runtime)
target_include_directories(test_fault_injection PRIVATE
    ${PROJECT_SOURCE_DIR}/include
    ${PROJECT_SOURCE_DIR}/testing
    ${CMAKE_CURRENT_SOURCE_DIR}
)
add_test(NAME test_fault_injection COMMAND test_fault_injection)
set_tests_properties(test_fault_injection PROPERTIES LABELS "unit")

add_executable(test_shard_control test_shard_control.cc)
target_link_libraries(test_shard_control rut_runtime Threads::Threads)
target_include_directories(test_shard_control PRIVATE
    ${PROJECT_SOURCE_DIR}/include
    ${PROJECT_SOURCE_DIR}/testing
    ${CMAKE_CURRENT_SOURCE_DIR}
)
target_compile_definitions(test_shard_control PRIVATE RUT_TESTDATA_DIR="${RUT_TLS_TESTDATA_DIR}")
add_dependencies(test_shard_control test_tls_fixtures)
add_test(NAME test_shard_control COMMAND test_shard_control)
set_tests_properties(test_shard_control PROPERTIES LABELS "unit")

add_executable(test_hotload_controller test_hotload_controller.cc)
target_link_libraries(test_hotload_controller rut_runtime Threads::Threads)
target_include_directories(test_hotload_controller PRIVATE
    ${PROJECT_SOURCE_DIR}/include
    ${PROJECT_SOURCE_DIR}/testing
    ${CMAKE_CURRENT_SOURCE_DIR}
)
add_test(NAME test_hotload_controller COMMAND test_hotload_controller)
set_tests_properties(test_hotload_controller PROPERTIES LABELS "unit")

add_executable(test_live_dns_dispatch test_live_dns_dispatch.cc)
target_link_libraries(test_live_dns_dispatch rut_runtime Threads::Threads)
target_include_directories(test_live_dns_dispatch PRIVATE
    ${PROJECT_SOURCE_DIR}/include
    ${PROJECT_SOURCE_DIR}/testing
    ${CMAKE_CURRENT_SOURCE_DIR}
)
add_test(NAME test_live_dns_dispatch COMMAND test_live_dns_dispatch)
set_tests_properties(test_live_dns_dispatch PROPERTIES LABELS "unit")

if(RUT_ENABLE_JIT)
    if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    set(_RUT_PINNED_NGINX_IMAGE_FILE "${CMAKE_CURRENT_SOURCE_DIR}/pinned-nginx-image.txt")
    set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS
        "${_RUT_PINNED_NGINX_IMAGE_FILE}"
    )
    file(STRINGS "${_RUT_PINNED_NGINX_IMAGE_FILE}" _RUT_PINNED_NGINX_IMAGE_LINES
         LIMIT_COUNT 2)
    file(SIZE "${_RUT_PINNED_NGINX_IMAGE_FILE}" _RUT_PINNED_NGINX_IMAGE_FILE_SIZE)
    list(LENGTH _RUT_PINNED_NGINX_IMAGE_LINES _RUT_PINNED_NGINX_IMAGE_LINE_COUNT)
    if(NOT _RUT_PINNED_NGINX_IMAGE_LINE_COUNT EQUAL 1 OR
       NOT _RUT_PINNED_NGINX_IMAGE_FILE_SIZE EQUAL 78)
        message(FATAL_ERROR
            "${_RUT_PINNED_NGINX_IMAGE_FILE} must contain exactly one newline-terminated image reference"
        )
    endif()
    list(GET _RUT_PINNED_NGINX_IMAGE_LINES 0 _RUT_PINNED_NGINX_IMAGE)
    string(LENGTH "${_RUT_PINNED_NGINX_IMAGE}" _RUT_PINNED_NGINX_IMAGE_LENGTH)
    if(NOT _RUT_PINNED_NGINX_IMAGE_LENGTH EQUAL 77 OR
       NOT _RUT_PINNED_NGINX_IMAGE MATCHES "^nginx@sha256:[0-9a-f]+$")
        message(FATAL_ERROR
            "${_RUT_PINNED_NGINX_IMAGE_FILE} must contain nginx@sha256: followed by exactly 64 lowercase hexadecimal characters"
        )
    endif()

    add_library(test_nginx_downstream_gate_preload SHARED nginx_downstream_gate_preload.c)
    target_include_directories(test_nginx_downstream_gate_preload PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}
    )
    target_link_libraries(test_nginx_downstream_gate_preload PRIVATE dl)
    if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND
       CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|AMD64)$" AND
       CMAKE_C_COMPILER_ID STREQUAL "GNU")
        include(CheckCCompilerFlag)
        check_c_compiler_flag("-mtls-dialect=gnu" RUT_NGINX_PRELOAD_TLS_GNU_SUPPORTED)
        if(RUT_NGINX_PRELOAD_TLS_GNU_SUPPORTED)
            target_compile_options(test_nginx_downstream_gate_preload PRIVATE
                -mtls-dialect=gnu
            )
        else()
            message(WARNING
                "test_nginx_downstream_gate_preload: compiler does not support -mtls-dialect=gnu; "
                "pinned-container loader compatibility cannot be guaranteed"
            )
        endif()
    endif()

    if(CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|AMD64)$")
        add_library(test_rut_iouring_gate_preload SHARED rut_iouring_gate_preload.c)
        target_include_directories(test_rut_iouring_gate_preload PRIVATE
            ${CMAKE_CURRENT_SOURCE_DIR}
        )
        target_link_libraries(test_rut_iouring_gate_preload PRIVATE Threads::Threads)
    endif()

    add_executable(test_nginx_differential test_nginx_differential.cc
                   ${PROJECT_SOURCE_DIR}/src/placement_new.cc)
    target_link_libraries(test_nginx_differential PRIVATE rut_nginx rut_loader Threads::Threads)
    target_include_directories(test_nginx_differential PRIVATE
        ${PROJECT_SOURCE_DIR}/include
    )
    target_compile_definitions(test_nginx_differential PRIVATE
        "RUT_PINNED_NGINX_IMAGE=\"${_RUT_PINNED_NGINX_IMAGE}\""
    )
    add_dependencies(test_nginx_differential
        rut
        rut-nginx-convert
        test_nginx_downstream_gate_preload
    )
    if(TARGET test_rut_iouring_gate_preload)
        add_dependencies(test_nginx_differential test_rut_iouring_gate_preload)
    endif()
    add_executable(test_ipv4_fixture_topology
        test_ipv4_fixture_topology.cc
        fixture_ipv4_topology.cc
    )
    target_link_libraries(test_ipv4_fixture_topology PRIVATE
        fixture_bounded_http_exchange
        fixture_exact_input_file_lease
        fixture_private_directory_lease
        fixture_privileged_listener
    )
    target_compile_definitions(test_ipv4_fixture_topology PRIVATE
        "RUT_PINNED_NGINX_IMAGE=\"${_RUT_PINNED_NGINX_IMAGE}\""
    )
    add_test(NAME test_ipv4_fixture_topology COMMAND test_ipv4_fixture_topology)
    # The fixture's Docker subprocesses can be much slower under build load.
    # A loaded run reached the final revalidation phase at 217s and timed
    # out at 300s, while an isolated run completed in 115s. Allow headroom
    # for that phase and cleanup, with each subprocess still bounded.
    set_tests_properties(test_ipv4_fixture_topology PROPERTIES
        LABELS "integration;docker;network"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 480
        SKIP_RETURN_CODE 77
    )
    add_executable(test_fixture_privileged_broker
        test_fixture_privileged_broker.cc
        fixture_ipv4_topology.cc
        ${PROJECT_SOURCE_DIR}/src/placement_new.cc
    )
    target_link_libraries(test_fixture_privileged_broker PRIVATE
        rut_nginx
        fixture_bounded_http_exchange
        fixture_ancestry_bundle
        fixture_collision_release_evidence_protocol
        fixture_collision_release_evidence_transport
        fixture_collision_release_protocol
        fixture_direct_launch
        fixture_exact_tcp_reservation_lease
        fixture_exact_input_file_lease
        fixture_executable_exec_handoff
        fixture_executable_lease
        fixture_identity_bundle
        fixture_private_directory_lease
        fixture_privileged_ancestry
        fixture_privileged_listener
        fixture_public_rut_session_attempt
        fixture_worker_protocol
        fixture_wildcard_paused_child_lease
        fixture_wildcard_source_lease
    )
    target_include_directories(test_fixture_privileged_broker PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}
        ${PROJECT_SOURCE_DIR}/include
    )
    target_compile_definitions(test_fixture_privileged_broker PRIVATE
        "RUT_PINNED_NGINX_IMAGE=\"${_RUT_PINNED_NGINX_IMAGE}\""
    )
    add_dependencies(test_fixture_privileged_broker rut)
    add_test(NAME test_fixture_privileged_broker
             COMMAND test_fixture_privileged_broker $<TARGET_FILE:rut>)
    add_test(NAME test_fixture_generated_nginx_differential
             COMMAND test_fixture_privileged_broker
                     $<TARGET_FILE:rut>
                     --generated-nginx-differential)

    add_executable(test_fixture_exact_input_mount_owner
        test_fixture_exact_input_mount_owner.cc
        fixture_ipv4_topology.cc
    )
    target_link_libraries(test_fixture_exact_input_mount_owner PRIVATE
        fixture_bounded_http_exchange
        fixture_exact_input_file_lease
        fixture_private_directory_lease
        fixture_privileged_listener
        Threads::Threads
    )
    target_compile_definitions(test_fixture_exact_input_mount_owner PRIVATE
        "RUT_PINNED_NGINX_IMAGE=\"${_RUT_PINNED_NGINX_IMAGE}\""
    )
    if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
        # This shared tests-only source deliberately accepts throwing callbacks
        # and catches them before they can escape into the fixture controller.
        foreach(_target IN ITEMS
                test_ipv4_fixture_topology
                test_fixture_privileged_broker
                test_fixture_exact_input_mount_owner)
            target_compile_options(${_target} PRIVATE -fexceptions)
        endforeach()
    endif()
    add_test(NAME test_fixture_exact_input_mount_owner
             COMMAND test_fixture_exact_input_mount_owner)
    # The exact-input owner, builder, and rotation matrices each create and
    # settle multiple Docker topologies. A busy host can exceed six minutes
    # even when the individual Docker commands finish within their deadlines.
    set_tests_properties(test_fixture_exact_input_mount_owner PROPERTIES
        LABELS "integration;docker;network"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 900
        SKIP_RETURN_CODE 77
    )
    add_test(NAME test_fixture_exact_input_read_runner
             COMMAND test_fixture_exact_input_mount_owner
                     --exact-input-read-runner-self-check)
    set_tests_properties(test_fixture_exact_input_read_runner PROPERTIES
        LABELS "unit"
        TIMEOUT 30
    )
    set(_RUT_PRIVILEGED_BROKER_TIMEOUT_SECONDS 360)
    set_tests_properties(test_fixture_privileged_broker PROPERTIES
        LABELS "integration;docker;network"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT ${_RUT_PRIVILEGED_BROKER_TIMEOUT_SECONDS}
        SKIP_RETURN_CODE 77
    )
    set_tests_properties(test_fixture_generated_nginx_differential PROPERTIES
        LABELS "integration;docker;network;differential"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT ${_RUT_PRIVILEGED_BROKER_TIMEOUT_SECONDS}
        SKIP_RETURN_CODE 77
    )
    add_test(NAME test_fixture_wildcard_attempt_protocol
             COMMAND test_fixture_privileged_broker
                     --wildcard-attempt-protocol-self-check)
    set_tests_properties(test_fixture_wildcard_attempt_protocol PROPERTIES
        LABELS "unit"
    )
    add_test(NAME test_fixture_canonical_wait_strategy
             COMMAND test_fixture_privileged_broker
                     --canonical-wait-strategy-self-check)
    set_tests_properties(test_fixture_canonical_wait_strategy PROPERTIES
        LABELS "unit"
        TIMEOUT 30
    )
    add_test(NAME test_fixture_canonical_target_cleanup
             COMMAND test_fixture_privileged_broker
                     --canonical-target-cleanup-self-check)
    set_tests_properties(test_fixture_canonical_target_cleanup PROPERTIES
        LABELS "integration;network"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 60
        SKIP_RETURN_CODE 77
    )
    add_test(
        NAME test_nginx_downstream_gate_spike
        COMMAND test_nginx_differential --nginx-gate-spike
                $<TARGET_FILE:test_nginx_downstream_gate_preload>
    )
    set_tests_properties(test_nginx_downstream_gate_spike PROPERTIES
        LABELS "integration;nginx;docker"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 60
        SKIP_RETURN_CODE 77
    )
    add_test(
        NAME test_nginx_downstream_gate_preload_loader_preflight
        COMMAND test_nginx_differential --nginx-preload-loader-preflight
                $<TARGET_FILE:test_nginx_downstream_gate_preload>
    )
    set_tests_properties(test_nginx_downstream_gate_preload_loader_preflight PROPERTIES
        LABELS "integration;nginx;docker;negative"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 60
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_coalesced_ingress_gate
        COMMAND test_nginx_differential --nginx-coalesced-ingress-gate
                $<TARGET_FILE:test_nginx_downstream_gate_preload>
    )
    set_tests_properties(test_nginx_coalesced_ingress_gate PROPERTIES
        LABELS "integration;nginx;docker"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 60
        SKIP_RETURN_CODE 77
    )
    add_test(
        NAME test_nginx_exact_local_return_baseline
        COMMAND test_nginx_differential --exact-local-return-baseline
    )
    set_tests_properties(test_nginx_exact_local_return_baseline PROPERTIES
        LABELS "integration;nginx;docker"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 60
        SKIP_RETURN_CODE 77
    )
    add_test(
        NAME test_nginx_exact_local_return204_oracle
        COMMAND test_nginx_differential --exact-local-return204-oracle
    )
    set_tests_properties(test_nginx_exact_local_return204_oracle PROPERTIES
        LABELS "integration;nginx;docker"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 90
        SKIP_RETURN_CODE 77
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_exact_local_return204_query_oracle
        COMMAND test_nginx_differential --exact-local-return204-query-oracle
    )
    set_tests_properties(test_nginx_exact_local_return204_query_oracle PROPERTIES
        LABELS "integration;nginx;docker"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 90
        SKIP_RETURN_CODE 77
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_root_proxy_trace_oracle
        COMMAND test_nginx_differential --root-proxy-trace-oracle
    )
    set_tests_properties(test_nginx_root_proxy_trace_oracle PROPERTIES
        LABELS "integration;nginx;docker"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 60
        SKIP_RETURN_CODE 77
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_api_proxy_trace_oracle
        COMMAND test_nginx_differential --api-proxy-trace-oracle
    )
    set_tests_properties(test_nginx_api_proxy_trace_oracle PROPERTIES
        LABELS "integration;nginx;docker"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 60
        SKIP_RETURN_CODE 77
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_exact_absolute_redirect_oracle
        COMMAND test_nginx_differential --exact-absolute-redirect-oracle
    )
    set_tests_properties(test_nginx_exact_absolute_redirect_oracle PROPERTIES
        LABELS "integration;nginx;docker"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 60
        SKIP_RETURN_CODE 77
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_exact_absolute_redirect_302_oracle
        COMMAND test_nginx_differential --exact-absolute-redirect-302-oracle
    )
    set_tests_properties(test_nginx_exact_absolute_redirect_302_oracle PROPERTIES
        LABELS "integration;nginx;docker"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 60
        SKIP_RETURN_CODE 77
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_api_non_root_proxy_uri_oracle
        COMMAND test_nginx_differential --api-non-root-proxy-uri-oracle
    )
    set_tests_properties(test_nginx_api_non_root_proxy_uri_oracle PROPERTIES
        LABELS "integration;nginx;docker"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 60
        SKIP_RETURN_CODE 77
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_service_root_proxy_uri_oracle
        COMMAND test_nginx_differential --service-root-proxy-uri-oracle
    )
    set_tests_properties(test_nginx_service_root_proxy_uri_oracle PROPERTIES
        LABELS "integration;nginx;docker"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 60
        SKIP_RETURN_CODE 77
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_issue357_wildcard_service_no_uri_oracle
        COMMAND test_nginx_differential --pinned-nginx-wildcard-service-no-uri-oracle
    )
    set_tests_properties(test_nginx_issue357_wildcard_service_no_uri_oracle PROPERTIES
        LABELS "integration;nginx;docker"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 180
        SKIP_RETURN_CODE 77
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_pinned_static_query_proxy_uri_oracle
        COMMAND test_nginx_differential --pinned-nginx-static-query-proxy-uri-oracle
    )
    set_tests_properties(test_nginx_pinned_static_query_proxy_uri_oracle PROPERTIES
        LABELS "integration;nginx;docker"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 90
        SKIP_RETURN_CODE 77
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_issue341_zero_suffix_static_query_proxy_oracle
        COMMAND test_nginx_differential --pinned-nginx-zero-suffix-static-query-proxy-uri-oracle
    )
    set_tests_properties(test_nginx_issue341_zero_suffix_static_query_proxy_oracle PROPERTIES
        LABELS "integration;nginx;docker"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 90
        SKIP_RETURN_CODE 77
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_issue360_empty_configured_query_oracle
        COMMAND test_nginx_differential --pinned-nginx-empty-query-proxy-uri-oracle
    )
    set_tests_properties(test_nginx_issue360_empty_configured_query_oracle PROPERTIES
        LABELS "integration;nginx;docker"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 120
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_issue372_root_empty_query_proxy_uri_oracle
        COMMAND test_nginx_differential --pinned-nginx-root-empty-query-proxy-uri-oracle
    )
    set_tests_properties(test_nginx_issue372_root_empty_query_proxy_uri_oracle PROPERTIES
        LABELS "integration;nginx;docker"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 120
        SKIP_RETURN_CODE 77
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_issue373_proxy_hide_header_oracle
        COMMAND test_nginx_differential --pinned-nginx-proxy-hide-header-oracle
    )
    set_tests_properties(test_nginx_issue373_proxy_hide_header_oracle PROPERTIES
        LABELS "integration;nginx;docker"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 90
        SKIP_RETURN_CODE 77
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_issue600_proxy_hide_header_name_oracle
        COMMAND test_nginx_differential --pinned-nginx-proxy-hide-header-name-oracle
    )
    set_tests_properties(test_nginx_issue600_proxy_hide_header_name_oracle PROPERTIES
        LABELS "integration;nginx;docker"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 120
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_issue270_custom_hide_timeout_expiry_oracle
        COMMAND test_nginx_differential --pinned-nginx-custom-hide-timeout-probe
    )
    set_tests_properties(test_nginx_issue270_custom_hide_timeout_expiry_oracle PROPERTIES
        LABELS "integration;nginx;docker"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 120
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_issue270_custom_hide_timeout_completion_oracle
        COMMAND test_nginx_differential --pinned-nginx-custom-hide-timeout-completion
    )
    set_tests_properties(test_nginx_issue270_custom_hide_timeout_completion_oracle PROPERTIES
        LABELS "integration;nginx;docker"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 120
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_issue621_custom_hide_timeout_explicit_buffering_oracle
        COMMAND test_nginx_differential --pinned-nginx-custom-hide-timeout-explicit-buffering-oracle
    )
    set_tests_properties(test_nginx_issue621_custom_hide_timeout_explicit_buffering_oracle PROPERTIES
        LABELS "integration;nginx;docker"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 300
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_issue627_custom_hide_timeout_2s_oracle
        COMMAND test_nginx_differential --pinned-nginx-custom-hide-timeout-2s-oracle
    )
    set_tests_properties(test_nginx_issue627_custom_hide_timeout_2s_oracle PROPERTIES
        LABELS "integration;nginx;docker"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 360
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_issue630_bodyless_head_delayed_completion_oracle
        COMMAND test_nginx_differential --pinned-nginx-bodyless-head-delayed-completion-oracle
    )
    set_tests_properties(test_nginx_issue630_bodyless_head_delayed_completion_oracle PROPERTIES
        LABELS "integration;nginx;docker"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 180
        SKIP_RETURN_CODE 77
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_issue630_head_same_file_pair
        COMMAND test_nginx_differential --converter-issue630-head-same-file-pair
                $<TARGET_FILE:rut> $<TARGET_FILE:rut-nginx-convert>
    )
    set_tests_properties(test_nginx_issue630_head_same_file_pair PROPERTIES
        LABELS "integration;nginx;docker"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 360
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_issue270_custom_hide_timeout_cli_differential
        COMMAND test_nginx_differential --converter-custom-hide-timeout-cli-differential
                $<TARGET_FILE:rut> $<TARGET_FILE:rut-nginx-convert>
    )
    set_tests_properties(test_nginx_issue270_custom_hide_timeout_cli_differential PROPERTIES
        LABELS "integration;nginx;docker"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 300
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_issue621_custom_hide_timeout_explicit_buffering_cli_differential
        COMMAND test_nginx_differential
                --converter-custom-hide-timeout-explicit-buffering-cli-differential
                $<TARGET_FILE:rut> $<TARGET_FILE:rut-nginx-convert>
    )
    set_tests_properties(test_nginx_issue621_custom_hide_timeout_explicit_buffering_cli_differential
        PROPERTIES
        LABELS "integration;nginx;docker"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 300
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_issue627_custom_hide_timeout_2s_cli_differential
        COMMAND test_nginx_differential
                --converter-custom-hide-timeout-2s-cli-differential
                $<TARGET_FILE:rut> $<TARGET_FILE:rut-nginx-convert>
    )
    set_tests_properties(test_nginx_issue627_custom_hide_timeout_2s_cli_differential
        PROPERTIES
        LABELS "integration;nginx;docker"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 420
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_issue617_custom_hide_timeout_boundary_cli_differential
        COMMAND test_nginx_differential --converter-custom-hide-timeout-boundary-cli-differential
                $<TARGET_FILE:rut> $<TARGET_FILE:rut-nginx-convert>
    )
    set_tests_properties(test_nginx_issue617_custom_hide_timeout_boundary_cli_differential PROPERTIES
        LABELS "integration;nginx;docker"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 420
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_issue439_pinned_lifecycle_self_check
        COMMAND test_nginx_differential --pinned-nginx-lifecycle-self-check
    )
    set_tests_properties(test_nginx_issue439_pinned_lifecycle_self_check PROPERTIES
        LABELS "nginx"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 30
    )
    add_test(
        NAME test_nginx_zero_response_stall_self_check
        COMMAND test_nginx_differential --zero-response-stall-self-check
    )
    set_tests_properties(test_nginx_zero_response_stall_self_check PROPERTIES
        LABELS "network"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 30
    )
    add_test(
        NAME test_nginx_issue253_gated_fragment_peer_probe_self_check
        COMMAND test_nginx_differential --gated-fragment-peer-probe-self-check
    )
    set_tests_properties(test_nginx_issue253_gated_fragment_peer_probe_self_check PROPERTIES
        LABELS "network"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 30
    )
    add_test(
        NAME test_nginx_issue618_live_access_ledger_observer_self_check
        COMMAND test_nginx_differential --live-access-ledger-observer-self-check
    )
    set_tests_properties(test_nginx_issue618_live_access_ledger_observer_self_check PROPERTIES
        LABELS "nginx"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 30
    )
    add_test(
        NAME test_nginx_issue373_converter_proxy_hide_header_source_self_check
        COMMAND test_nginx_differential --converter-proxy-hide-header-source-self-check
    )
    set_tests_properties(test_nginx_issue373_converter_proxy_hide_header_source_self_check PROPERTIES
        LABELS "nginx"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 30
    )
    add_test(
        NAME test_nginx_child_exit_readiness_diagnostic_self_check
        COMMAND test_nginx_differential --child-exit-readiness-diagnostic-self-check
    )
    set_tests_properties(test_nginx_child_exit_readiness_diagnostic_self_check PROPERTIES
        LABELS "nginx"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 30
    )
    add_test(
        NAME test_nginx_issue551_forked_control_cleanup_self_check
        COMMAND test_nginx_differential --forked-control-cleanup-self-check
    )
    set_tests_properties(test_nginx_issue551_forked_control_cleanup_self_check PROPERTIES
        LABELS "nginx;docker"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        # Above the sum of the self-check's internal bounded waits (initial
        # docker rm, readiness poll, tree reap, inspect probe, final rm).
        TIMEOUT 150
    )
    add_test(
        NAME test_nginx_issue270_converter_explicit_timeout_head_source_self_check
        COMMAND test_nginx_differential --converter-explicit-timeout-head-source-self-check
    )
    set_tests_properties(test_nginx_issue270_converter_explicit_timeout_head_source_self_check PROPERTIES
        LABELS "nginx"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 30
    )
    add_test(
        NAME test_nginx_issue270_converter_explicit_timeout_head_generated_episode
        COMMAND test_nginx_differential --converter-explicit-timeout-head-generated-episode $<TARGET_FILE:rut>
    )
    set_tests_properties(test_nginx_issue270_converter_explicit_timeout_head_generated_episode PROPERTIES
        LABELS "integration;io_uring;network"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 30
    )
    add_test(
        NAME test_nginx_issue268_explicit_timeout_head_phase_differential
        COMMAND test_nginx_differential --explicit-timeout-head-phase-differential $<TARGET_FILE:rut>
    )
    set_tests_properties(test_nginx_issue268_explicit_timeout_head_phase_differential PROPERTIES
        LABELS "integration;io_uring;network;nginx;docker"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 180
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_issue270_keepalive_timeout_head_differential
        COMMAND test_nginx_differential --keepalive-timeout-head-differential $<TARGET_FILE:rut>
    )
    set_tests_properties(test_nginx_issue270_keepalive_timeout_head_differential PROPERTIES
        LABELS "integration;io_uring;network;nginx;docker;differential"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 180
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_issue270_keepalive_timeout_get_initial_deadline_differential
        COMMAND test_nginx_differential --keepalive-timeout-get-initial-deadline-differential $<TARGET_FILE:rut>
    )
    set_tests_properties(test_nginx_issue270_keepalive_timeout_get_initial_deadline_differential PROPERTIES
        LABELS "integration;io_uring;network;nginx;docker;differential"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 180
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_issue270_fixed_upload_head_success_differential
        COMMAND test_nginx_differential --fixed-upload-head-success-differential $<TARGET_FILE:rut>
    )
    set_tests_properties(test_nginx_issue270_fixed_upload_head_success_differential PROPERTIES
        LABELS "integration;io_uring;network;nginx;docker;differential"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 180
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_issue270_fixed_upload_head_zero_response_timeout_differential
        COMMAND test_nginx_differential --fixed-upload-head-zero-response-timeout-differential $<TARGET_FILE:rut>
    )
    set_tests_properties(test_nginx_issue270_fixed_upload_head_zero_response_timeout_differential PROPERTIES
        LABELS "integration;io_uring;network;nginx;docker;differential"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 180
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_issue270_fixed_upload_head_incomplete_progress_timeout_differential
        COMMAND test_nginx_differential --fixed-upload-head-incomplete-progress-timeout-differential $<TARGET_FILE:rut>
    )
    set_tests_properties(test_nginx_issue270_fixed_upload_head_incomplete_progress_timeout_differential PROPERTIES
        LABELS "integration;io_uring;network;nginx;docker;differential"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 180
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_issue270_fixed_upload_head_two_incomplete_header_fragments_timeout_differential
        COMMAND test_nginx_differential --fixed-upload-head-two-incomplete-header-fragments-timeout-differential $<TARGET_FILE:rut>
    )
    set_tests_properties(test_nginx_issue270_fixed_upload_head_two_incomplete_header_fragments_timeout_differential PROPERTIES
        LABELS "integration;io_uring;network;nginx;docker;differential"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 180
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_issue373_converter_proxy_hide_header_generated_side_self_check
        COMMAND test_nginx_differential --converter-proxy-hide-header-generated-side-self-check $<TARGET_FILE:rut>
    )
    set_tests_properties(test_nginx_issue373_converter_proxy_hide_header_generated_side_self_check PROPERTIES
        LABELS "integration;io_uring;network;nginx"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 90
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_issue373_converter_proxy_hide_header_generated_pair_self_check
        COMMAND test_nginx_differential --converter-proxy-hide-header-generated-pair-self-check $<TARGET_FILE:rut>
    )
    set_tests_properties(test_nginx_issue373_converter_proxy_hide_header_generated_pair_self_check PROPERTIES
        LABELS "integration;io_uring;network;nginx"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 120
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_issue373_converter_proxy_hide_header_differential
        COMMAND test_nginx_differential --converter-proxy-hide-header-differential $<TARGET_FILE:rut>
    )
    set_tests_properties(test_nginx_issue373_converter_proxy_hide_header_differential PROPERTIES
        LABELS "integration;nginx;docker;io_uring;network"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 240
        SKIP_RETURN_CODE 77
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_issue271_converter_default_buffering_positive_get_differential
        COMMAND test_nginx_differential
                --converter-default-buffering-positive-get-differential $<TARGET_FILE:rut>
    )
    set_tests_properties(
        test_nginx_issue271_converter_default_buffering_positive_get_differential PROPERTIES
        LABELS "integration;nginx;docker;io_uring;network"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 120
        SKIP_RETURN_CODE 77
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_issue271_converter_default_buffering_incomplete_clean_eof_differential
        COMMAND test_nginx_differential
                --converter-default-buffering-incomplete-clean-eof-differential $<TARGET_FILE:rut>
    )
    set_tests_properties(
        test_nginx_issue271_converter_default_buffering_incomplete_clean_eof_differential PROPERTIES
        LABELS "integration;nginx;docker;io_uring;network;differential"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 180
        SKIP_RETURN_CODE 77
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_issue271_converter_default_buffering_incomplete_body_inactivity_expiry_differential
        COMMAND test_nginx_differential
                --converter-default-buffering-incomplete-body-inactivity-expiry-differential
                $<TARGET_FILE:rut>
    )
    set_tests_properties(
        test_nginx_issue271_converter_default_buffering_incomplete_body_inactivity_expiry_differential
        PROPERTIES
        LABELS "integration;nginx;docker;io_uring;network;differential"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 180
        SKIP_RETURN_CODE 77
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_issue572_converter_explicit_buffering_on_incomplete_body_inactivity_expiry_differential
        COMMAND test_nginx_differential
                --converter-explicit-buffering-on-incomplete-body-inactivity-expiry-differential
                $<TARGET_FILE:rut>
    )
    set_tests_properties(
        test_nginx_issue572_converter_explicit_buffering_on_incomplete_body_inactivity_expiry_differential
        PROPERTIES
        LABELS "integration;nginx;docker;io_uring;network;differential"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 180
        SKIP_RETURN_CODE 77
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_issue271_converter_default_buffering_second_body_progress_refresh_differential
        COMMAND test_nginx_differential
                --converter-default-buffering-second-body-progress-refresh-differential
                $<TARGET_FILE:rut>
    )
    set_tests_properties(
        test_nginx_issue271_converter_default_buffering_second_body_progress_refresh_differential
        PROPERTIES
        LABELS "integration;nginx;docker;io_uring;network;differential"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 180
        SKIP_RETURN_CODE 77
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_issue271_pinned_default_buffering_201_incomplete_body_inactivity_expiry_oracle
        COMMAND test_nginx_differential
                --pinned-nginx-default-buffering-201-incomplete-body-inactivity-expiry-oracle
    )
    set_tests_properties(
        test_nginx_issue271_pinned_default_buffering_201_incomplete_body_inactivity_expiry_oracle
        PROPERTIES
        LABELS "integration;nginx;docker;network;differential"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 120
        SKIP_RETURN_CODE 77
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_issue271_pinned_default_buffering_202_incomplete_body_inactivity_expiry_oracle
        COMMAND test_nginx_differential
                --pinned-nginx-default-buffering-202-incomplete-body-inactivity-expiry-oracle
    )
    set_tests_properties(
        test_nginx_issue271_pinned_default_buffering_202_incomplete_body_inactivity_expiry_oracle
        PROPERTIES
        LABELS "integration;nginx;docker;network;differential"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 120
        SKIP_RETURN_CODE 77
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_issue253_pinned_default_buffering_304_content_length_metadata_oracle
        COMMAND test_nginx_differential
                --pinned-nginx-default-buffering-304-content-length-metadata-oracle
    )
    set_tests_properties(
        test_nginx_issue253_pinned_default_buffering_304_content_length_metadata_oracle
        PROPERTIES
        LABELS "integration;nginx;docker;network;differential"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 120
        SKIP_RETURN_CODE 77
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_issue253_pinned_default_buffering_206_range_completion_oracle
        COMMAND test_nginx_differential
                --pinned-nginx-default-buffering-206-range-completion-oracle
    )
    set_tests_properties(
        test_nginx_issue253_pinned_default_buffering_206_range_completion_oracle
        PROPERTIES
        LABELS "integration;nginx;docker;network;differential"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 120
        SKIP_RETURN_CODE 77
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_issue253_pinned_default_buffering_206_range_delayed_completion_oracle
        COMMAND test_nginx_differential
                --pinned-nginx-default-buffering-206-range-delayed-completion-oracle
    )
    set_tests_properties(
        test_nginx_issue253_pinned_default_buffering_206_range_delayed_completion_oracle
        PROPERTIES
        LABELS "integration;nginx;docker;network;differential"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 120
        SKIP_RETURN_CODE 77
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_issue253_pinned_default_buffering_206_range_three_publication_completion_oracle
        COMMAND test_nginx_differential
                --pinned-nginx-default-buffering-206-range-three-publication-completion-oracle
    )
    set_tests_properties(
        test_nginx_issue253_pinned_default_buffering_206_range_three_publication_completion_oracle
        PROPERTIES
        LABELS "integration;nginx;docker;network;differential"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 120
        SKIP_RETURN_CODE 77
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_issue253_pinned_default_buffering_206_range_incomplete_clean_eof_oracle
        COMMAND test_nginx_differential
                --pinned-nginx-default-buffering-206-range-incomplete-clean-eof-oracle
    )
    set_tests_properties(
        test_nginx_issue253_pinned_default_buffering_206_range_incomplete_clean_eof_oracle
        PROPERTIES
        LABELS "integration;nginx;docker;network;differential"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 120
        SKIP_RETURN_CODE 77
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_issue253_pinned_default_buffering_206_range_incomplete_body_inactivity_expiry_oracle
        COMMAND test_nginx_differential
                --pinned-nginx-default-buffering-206-range-incomplete-body-inactivity-expiry-oracle
    )
    set_tests_properties(
        test_nginx_issue253_pinned_default_buffering_206_range_incomplete_body_inactivity_expiry_oracle
        PROPERTIES
        LABELS "integration;nginx;docker;network;differential"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 120
        SKIP_RETURN_CODE 77
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_issue546_converter_default_buffering_206_range_incomplete_clean_eof_differential
        COMMAND test_nginx_differential
                --converter-default-buffering-206-range-incomplete-clean-eof-differential
                $<TARGET_FILE:rut>
    )
    set_tests_properties(
        test_nginx_issue546_converter_default_buffering_206_range_incomplete_clean_eof_differential
        PROPERTIES
        LABELS "integration;nginx;docker;io_uring;network;differential"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 180
        SKIP_RETURN_CODE 77
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_issue554_converter_default_buffering_206_range_incomplete_body_inactivity_expiry_differential
        COMMAND test_nginx_differential
                --converter-default-buffering-206-range-incomplete-body-inactivity-expiry-differential
                $<TARGET_FILE:rut>
    )
    set_tests_properties(
        test_nginx_issue554_converter_default_buffering_206_range_incomplete_body_inactivity_expiry_differential
        PROPERTIES
        LABELS "integration;nginx;docker;io_uring;network;differential"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 180
        SKIP_RETURN_CODE 77
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_issue529_converter_default_buffering_304_content_length_metadata_differential
        COMMAND test_nginx_differential
                --converter-default-buffering-304-content-length-metadata-differential
                $<TARGET_FILE:rut>
    )
    set_tests_properties(
        test_nginx_issue529_converter_default_buffering_304_content_length_metadata_differential
        PROPERTIES
        LABELS "integration;nginx;docker;io_uring;network;differential"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 180
        SKIP_RETURN_CODE 77
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_issue534_converter_default_buffering_206_range_completion_differential
        COMMAND test_nginx_differential
                --converter-default-buffering-206-range-completion-differential
                $<TARGET_FILE:rut>
    )
    set_tests_properties(
        test_nginx_issue534_converter_default_buffering_206_range_completion_differential
        PROPERTIES
        LABELS "integration;nginx;docker;io_uring;network;differential"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 180
        SKIP_RETURN_CODE 77
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_issue534_converter_default_buffering_206_range_delayed_completion_differential
        COMMAND test_nginx_differential
                --converter-default-buffering-206-range-delayed-completion-differential
                $<TARGET_FILE:rut>
    )
    set_tests_properties(
        test_nginx_issue534_converter_default_buffering_206_range_delayed_completion_differential
        PROPERTIES
        LABELS "integration;nginx;docker;io_uring;network;differential"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 180
        SKIP_RETURN_CODE 77
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_issue253_converter_default_buffering_206_range_three_publication_completion_differential
        COMMAND test_nginx_differential
                --converter-default-buffering-206-range-three-publication-completion-differential
                $<TARGET_FILE:rut>
    )
    set_tests_properties(
        test_nginx_issue253_converter_default_buffering_206_range_three_publication_completion_differential
        PROPERTIES
        LABELS "integration;nginx;docker;io_uring;network;differential"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 180
        SKIP_RETURN_CODE 77
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_issue271_converter_default_buffering_201_incomplete_body_inactivity_expiry_differential
        COMMAND test_nginx_differential
                --converter-default-buffering-201-incomplete-body-inactivity-expiry-differential
                $<TARGET_FILE:rut>
    )
    set_tests_properties(
        test_nginx_issue271_converter_default_buffering_201_incomplete_body_inactivity_expiry_differential
        PROPERTIES
        LABELS "integration;nginx;docker;io_uring;network;differential"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 180
        SKIP_RETURN_CODE 77
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_issue523_converter_default_buffering_202_incomplete_body_inactivity_expiry_differential
        COMMAND test_nginx_differential
                --converter-default-buffering-202-incomplete-body-inactivity-expiry-differential
                $<TARGET_FILE:rut>
    )
    set_tests_properties(
        test_nginx_issue523_converter_default_buffering_202_incomplete_body_inactivity_expiry_differential
        PROPERTIES
        LABELS "integration;nginx;docker;io_uring;network;differential"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 180
        SKIP_RETURN_CODE 77
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_issue271_pinned_default_buffering_third_body_progress_expiry_oracle
        COMMAND test_nginx_differential
                --pinned-nginx-default-buffering-third-body-progress-expiry-oracle
    )
    set_tests_properties(
        test_nginx_issue271_pinned_default_buffering_third_body_progress_expiry_oracle PROPERTIES
        LABELS "integration;nginx;docker;network;differential"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 120
        SKIP_RETURN_CODE 77
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_issue271_pinned_default_buffering_three_publication_completion_oracle
        COMMAND test_nginx_differential
                --pinned-nginx-default-buffering-three-publication-completion-oracle
    )
    set_tests_properties(
        test_nginx_issue271_pinned_default_buffering_three_publication_completion_oracle PROPERTIES
        LABELS "integration;nginx;docker;network;differential"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 120
        SKIP_RETURN_CODE 77
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_issue271_pinned_explicit_buffering_on_baseline_oracle
        COMMAND test_nginx_differential
                --pinned-nginx-explicit-buffering-on-baseline-oracle
    )
    set_tests_properties(
        test_nginx_issue271_pinned_explicit_buffering_on_baseline_oracle PROPERTIES
        LABELS "integration;nginx;docker;network;differential"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 180
        SKIP_RETURN_CODE 77
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_issue638_pinned_explicit_buffering_off_oracle
        COMMAND test_nginx_differential --pinned-nginx-explicit-buffering-off-oracle
    )
    set_tests_properties(
        test_nginx_issue638_pinned_explicit_buffering_off_oracle PROPERTIES
        LABELS "integration;nginx;docker;network;differential"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 120
        SKIP_RETURN_CODE 77
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_issue638_explicit_off_observation_self_check
        COMMAND test_nginx_differential --explicit-off-observation-self-check
    )
    set_tests_properties(
        test_nginx_issue638_explicit_off_observation_self_check PROPERTIES
        LABELS "unit;negative;nginx"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 30
    )
    add_test(
        NAME test_nginx_issue271_converter_default_buffering_third_body_progress_expiry_differential
        COMMAND test_nginx_differential
                --converter-default-buffering-third-body-progress-expiry-differential
                $<TARGET_FILE:rut>
    )
    set_tests_properties(
        test_nginx_issue271_converter_default_buffering_third_body_progress_expiry_differential
        PROPERTIES
        LABELS "integration;nginx;docker;io_uring;network;differential"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 180
        SKIP_RETURN_CODE 77
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_issue271_converter_default_buffering_three_publication_completion_differential
        COMMAND test_nginx_differential
                --converter-default-buffering-three-publication-completion-differential
                $<TARGET_FILE:rut>
    )
    set_tests_properties(
        test_nginx_issue271_converter_default_buffering_three_publication_completion_differential
        PROPERTIES
        LABELS "integration;nginx;docker;io_uring;network;differential"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 180
        SKIP_RETURN_CODE 77
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_issue268_pinned_positive_cl_options_default_buffering_oracle
        COMMAND test_nginx_differential
                --pinned-nginx-positive-cl-options-default-buffering-oracle
    )
    set_tests_properties(
        test_nginx_issue268_pinned_positive_cl_options_default_buffering_oracle PROPERTIES
        LABELS "integration;nginx;docker;network"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 90
        SKIP_RETURN_CODE 77
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_issue268_pinned_positive_cl_head_default_buffering_oracle
        COMMAND test_nginx_differential
                --pinned-nginx-positive-cl-head-default-buffering-oracle
    )
    set_tests_properties(
        test_nginx_issue268_pinned_positive_cl_head_default_buffering_oracle PROPERTIES
        LABELS "integration;nginx;docker;network"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 90
        SKIP_RETURN_CODE 77
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_issue362_request_length_oracle
        COMMAND test_nginx_differential --pinned-nginx-request-length-oracle
    )
    set_tests_properties(test_nginx_issue362_request_length_oracle PROPERTIES
        LABELS "integration;nginx;docker;network"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 90
        SKIP_RETURN_CODE 77
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_issue252_retained_header_whitespace_oracle
        COMMAND test_nginx_differential --pinned-nginx-retained-header-whitespace-oracle
    )
    set_tests_properties(test_nginx_issue252_retained_header_whitespace_oracle PROPERTIES
        LABELS "integration;nginx;docker;network"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 90
        SKIP_RETURN_CODE 77
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_issue591_pinned_access_log_off_default_oracle
        COMMAND test_nginx_differential --pinned-nginx-retained-header-whitespace-off-oracle
    )
    set_tests_properties(test_nginx_issue591_pinned_access_log_off_default_oracle PROPERTIES
        LABELS "integration;nginx;docker;network"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 180
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_issue252_converter_retained_header_whitespace_differential
        COMMAND test_nginx_differential --converter-retained-header-whitespace-differential $<TARGET_FILE:rut>
    )
    set_tests_properties(test_nginx_issue252_converter_retained_header_whitespace_differential PROPERTIES
        LABELS "integration;nginx;docker;io_uring;network"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 120
        SKIP_RETURN_CODE 77
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_issue577_converter_cli_retained_header_whitespace_differential
        COMMAND test_nginx_differential --converter-retained-header-whitespace-differential
                $<TARGET_FILE:rut> $<TARGET_FILE:rut-nginx-convert>
    )
    set_tests_properties(test_nginx_issue577_converter_cli_retained_header_whitespace_differential
        PROPERTIES
        LABELS "integration;nginx;docker;io_uring;network;converter"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 120
        SKIP_RETURN_CODE 77
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_issue583_converter_cli_complete_file_retained_differential
        COMMAND test_nginx_differential --converter-complete-file-retained-differential
                $<TARGET_FILE:rut> $<TARGET_FILE:rut-nginx-convert>
    )
    set_tests_properties(test_nginx_issue583_converter_cli_complete_file_retained_differential
        PROPERTIES
        LABELS "integration;nginx;docker;io_uring;network;converter"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 120
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_issue591_converter_retained_access_log_off_four_phase
        COMMAND test_nginx_differential --converter-retained-access-log-off-four-phase
                $<TARGET_FILE:rut> $<TARGET_FILE:rut-nginx-convert>
    )
    set_tests_properties(test_nginx_issue591_converter_retained_access_log_off_four_phase
        PROPERTIES
        LABELS "integration;nginx;docker;io_uring;network;converter"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 240
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_issue600_converter_proxy_hide_header_name_differential
        COMMAND test_nginx_differential --converter-proxy-hide-header-name-differential
                $<TARGET_FILE:rut> $<TARGET_FILE:rut-nginx-convert>
    )
    set_tests_properties(test_nginx_issue600_converter_proxy_hide_header_name_differential
        PROPERTIES
        LABELS "integration;nginx;docker;io_uring;network;converter"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 240
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_issue600_converter_proxy_hide_header_boundaries
        COMMAND test_nginx_differential --converter-proxy-hide-header-boundaries
                $<TARGET_FILE:rut> $<TARGET_FILE:rut-nginx-convert>
    )
    set_tests_properties(test_nginx_issue600_converter_proxy_hide_header_boundaries
        PROPERTIES
        LABELS "integration;nginx;docker;io_uring;network;converter"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 300
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_issue370_request_length_split_header_oracle
        COMMAND test_nginx_differential --pinned-nginx-request-length-split-header-oracle
    )
    set_tests_properties(test_nginx_issue370_request_length_split_header_oracle PROPERTIES
        LABELS "integration;nginx;docker;network"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 90
        SKIP_RETURN_CODE 77
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_issue371_rut_initial_header_split_public
        COMMAND test_nginx_differential --rut-initial-header-split-public $<TARGET_FILE:rut>
    )
    set_tests_properties(test_nginx_issue371_rut_initial_header_split_public PROPERTIES
        LABELS "integration;network;io_uring"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 60
    )
    add_test(
        NAME test_nginx_issue367_request_length_fixed_body_oracle
        COMMAND test_nginx_differential --pinned-nginx-request-length-fixed-body-oracle
    )
    set_tests_properties(test_nginx_issue367_request_length_fixed_body_oracle PROPERTIES
        LABELS "integration;nginx;docker;network"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 90
        SKIP_RETURN_CODE 77
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_issue369_request_length_split_fixed_body_oracle
        COMMAND test_nginx_differential --pinned-nginx-request-length-split-fixed-body-oracle
    )
    set_tests_properties(test_nginx_issue369_request_length_split_fixed_body_oracle PROPERTIES
        LABELS "integration;nginx;docker;network"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 90
        SKIP_RETURN_CODE 77
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_issue362_converter_request_length_differential
        COMMAND test_nginx_differential --converter-request-length-differential $<TARGET_FILE:rut>
    )
    set_tests_properties(test_nginx_issue362_converter_request_length_differential PROPERTIES
        LABELS "integration;nginx;docker;io_uring;network"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 120
        SKIP_RETURN_CODE 77
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_issue370_converter_request_length_split_header_differential
        COMMAND test_nginx_differential
                --converter-request-length-split-header-differential $<TARGET_FILE:rut>
    )
    set_tests_properties(
        test_nginx_issue370_converter_request_length_split_header_differential PROPERTIES
        LABELS "integration;nginx;docker;io_uring;network"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 120
        SKIP_RETURN_CODE 77
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_issue367_converter_request_length_fixed_body_differential
        COMMAND test_nginx_differential --converter-request-length-fixed-body-differential
                $<TARGET_FILE:rut>
    )
    set_tests_properties(
        test_nginx_issue367_converter_request_length_fixed_body_differential PROPERTIES
        LABELS "integration;nginx;docker;io_uring;network"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 120
        SKIP_RETURN_CODE 77
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_issue369_converter_request_length_split_fixed_body_differential
        COMMAND test_nginx_differential --converter-request-length-split-fixed-body-differential
                $<TARGET_FILE:rut>
    )
    set_tests_properties(
        test_nginx_issue369_converter_request_length_split_fixed_body_differential PROPERTIES
        LABELS "integration;nginx;docker;io_uring;network"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 120
        SKIP_RETURN_CODE 77
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_issue342_wildcard_listen_oracle
        COMMAND test_nginx_differential --pinned-nginx-wildcard-listen-oracle
    )
    set_tests_properties(test_nginx_issue342_wildcard_listen_oracle PROPERTIES
        LABELS "integration;nginx;docker"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 90
        SKIP_RETURN_CODE 77
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_issue343_asterisk_wildcard_listen_oracle
        COMMAND test_nginx_differential --pinned-nginx-asterisk-wildcard-listen-oracle
    )
    set_tests_properties(test_nginx_issue343_asterisk_wildcard_listen_oracle PROPERTIES
        LABELS "integration;nginx;docker"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 90
        SKIP_RETURN_CODE 77
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_issue344_exact_loopback_listen_oracle
        COMMAND test_nginx_differential --pinned-nginx-exact-loopback-listen-oracle
    )
    set_tests_properties(test_nginx_issue344_exact_loopback_listen_oracle PROPERTIES
        LABELS "integration;nginx;docker;network"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 90
        SKIP_RETURN_CODE 77
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_issue348_exact_loopback_return204_oracle
        COMMAND test_nginx_differential --pinned-nginx-exact-loopback-return204-oracle
    )
    set_tests_properties(test_nginx_issue348_exact_loopback_return204_oracle PROPERTIES
        LABELS "integration;nginx;docker;network"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 120
        SKIP_RETURN_CODE 77
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_issue349_exact_loopback_bodyful_return_oracle
        COMMAND test_nginx_differential --pinned-nginx-exact-loopback-bodyful-return-oracle
    )
    set_tests_properties(test_nginx_issue349_exact_loopback_bodyful_return_oracle PROPERTIES
        LABELS "integration;nginx;docker;network"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 120
        SKIP_RETURN_CODE 77
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_issue350_exact_loopback_return302_oracle
        COMMAND test_nginx_differential --pinned-nginx-exact-loopback-return302-oracle
    )
    set_tests_properties(test_nginx_issue350_exact_loopback_return302_oracle PROPERTIES
        LABELS "integration;nginx;docker;network"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 180
        SKIP_RETURN_CODE 77
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_issue351_exact_loopback_return301_oracle
        COMMAND test_nginx_differential --pinned-nginx-exact-loopback-return301-oracle
    )
    set_tests_properties(test_nginx_issue351_exact_loopback_return301_oracle PROPERTIES
        LABELS "integration;nginx;docker;network"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 180
        SKIP_RETURN_CODE 77
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_issue353_exact_loopback_prefix_root_replacement_oracle
        COMMAND test_nginx_differential
                --pinned-nginx-exact-loopback-prefix-root-replacement-oracle
    )
    set_tests_properties(
        test_nginx_issue353_exact_loopback_prefix_root_replacement_oracle PROPERTIES
        LABELS "integration;nginx;docker;network"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 180
        SKIP_RETURN_CODE 77
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_issue354_exact_loopback_api_v1_replacement_oracle
        COMMAND test_nginx_differential
                --pinned-nginx-exact-loopback-api-v1-replacement-oracle
    )
    set_tests_properties(
        test_nginx_issue354_exact_loopback_api_v1_replacement_oracle PROPERTIES
        LABELS "integration;nginx;docker;network"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 180
        SKIP_RETURN_CODE 77
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_issue355_exact_loopback_api_no_uri_oracle
        COMMAND test_nginx_differential
                --pinned-nginx-exact-loopback-api-no-uri-oracle
    )
    set_tests_properties(
        test_nginx_issue355_exact_loopback_api_no_uri_oracle PROPERTIES
        LABELS "integration;nginx;docker;network"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 180
        SKIP_RETURN_CODE 77
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_issue356_exact_loopback_service_no_uri_oracle
        COMMAND test_nginx_differential
                --pinned-nginx-exact-loopback-service-no-uri-oracle
    )
    set_tests_properties(
        test_nginx_issue356_exact_loopback_service_no_uri_oracle PROPERTIES
        LABELS "integration;nginx;docker;network"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 180
        SKIP_RETURN_CODE 77
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_issue342_converter_wildcard_listen_differential
        COMMAND test_nginx_differential --converter-wildcard-listen-differential
                $<TARGET_FILE:rut>
    )
    set_tests_properties(
        test_nginx_issue342_converter_wildcard_listen_differential PROPERTIES
        LABELS "integration;nginx;docker;io_uring;network"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 180
        SKIP_RETURN_CODE 77
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_issue343_converter_asterisk_wildcard_listen_differential
        COMMAND test_nginx_differential --converter-asterisk-wildcard-listen-differential
                $<TARGET_FILE:rut>
    )
    set_tests_properties(
        test_nginx_issue343_converter_asterisk_wildcard_listen_differential PROPERTIES
        LABELS "integration;nginx;docker;io_uring;network"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 180
        SKIP_RETURN_CODE 77
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_issue344_converter_exact_loopback_listen_differential
        COMMAND test_nginx_differential --converter-exact-loopback-listen-differential
                $<TARGET_FILE:rut>
    )
    set_tests_properties(
        test_nginx_issue344_converter_exact_loopback_listen_differential PROPERTIES
        LABELS "integration;nginx;docker;io_uring;network"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 180
        SKIP_RETURN_CODE 77
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_issue348_converter_exact_loopback_return204_differential
        COMMAND test_nginx_differential --converter-exact-loopback-return204-differential
                $<TARGET_FILE:rut>
    )
    set_tests_properties(
        test_nginx_issue348_converter_exact_loopback_return204_differential PROPERTIES
        LABELS "integration;nginx;docker;io_uring;network"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 180
        SKIP_RETURN_CODE 77
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_issue349_converter_exact_loopback_bodyful_return_differential
        COMMAND test_nginx_differential
                --converter-exact-loopback-bodyful-return-differential
                $<TARGET_FILE:rut>
    )
    set_tests_properties(
        test_nginx_issue349_converter_exact_loopback_bodyful_return_differential PROPERTIES
        LABELS "integration;nginx;docker;io_uring;network"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 180
        SKIP_RETURN_CODE 77
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_issue350_converter_exact_loopback_return302_differential
        COMMAND test_nginx_differential
                --converter-exact-loopback-return302-differential
                $<TARGET_FILE:rut>
    )
    set_tests_properties(
        test_nginx_issue350_converter_exact_loopback_return302_differential PROPERTIES
        LABELS "integration;nginx;docker;io_uring;network"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 180
        SKIP_RETURN_CODE 77
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_issue351_converter_exact_loopback_return301_differential
        COMMAND test_nginx_differential
                --converter-exact-loopback-return301-differential
                $<TARGET_FILE:rut>
    )
    set_tests_properties(
        test_nginx_issue351_converter_exact_loopback_return301_differential PROPERTIES
        LABELS "integration;nginx;docker;io_uring;network"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 180
        SKIP_RETURN_CODE 77
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_issue353_converter_exact_loopback_prefix_root_replacement_differential
        COMMAND test_nginx_differential
                --converter-exact-loopback-prefix-root-replacement-differential
                $<TARGET_FILE:rut>
    )
    set_tests_properties(
        test_nginx_issue353_converter_exact_loopback_prefix_root_replacement_differential PROPERTIES
        LABELS "integration;nginx;docker;io_uring;network"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 180
        SKIP_RETURN_CODE 77
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_issue354_converter_exact_loopback_api_v1_replacement_differential
        COMMAND test_nginx_differential
                --converter-exact-loopback-api-v1-replacement-differential
                $<TARGET_FILE:rut>
    )
    set_tests_properties(
        test_nginx_issue354_converter_exact_loopback_api_v1_replacement_differential PROPERTIES
        LABELS "integration;nginx;docker;io_uring;network"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 180
        SKIP_RETURN_CODE 77
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_issue355_converter_exact_loopback_api_no_uri_differential
        COMMAND test_nginx_differential
                --converter-exact-loopback-api-no-uri-differential
                $<TARGET_FILE:rut>
    )
    set_tests_properties(
        test_nginx_issue355_converter_exact_loopback_api_no_uri_differential PROPERTIES
        LABELS "integration;nginx;docker;io_uring;network"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 180
        SKIP_RETURN_CODE 77
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_issue356_converter_exact_loopback_service_no_uri_differential
        COMMAND test_nginx_differential
                --converter-exact-loopback-service-no-uri-differential
                $<TARGET_FILE:rut>
    )
    set_tests_properties(
        test_nginx_issue356_converter_exact_loopback_service_no_uri_differential PROPERTIES
        LABELS "integration;nginx;docker;io_uring;network"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 180
        SKIP_RETURN_CODE 77
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_issue357_converter_wildcard_service_no_uri_differential
        COMMAND test_nginx_differential
                --converter-wildcard-service-no-uri-differential
                $<TARGET_FILE:rut>
    )
    set_tests_properties(
        test_nginx_issue357_converter_wildcard_service_no_uri_differential PROPERTIES
        LABELS "integration;nginx;docker;io_uring;network"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 180
        SKIP_RETURN_CODE 77
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_issue353_converter_exact_loopback_max_proxy_prefix_differential
        COMMAND test_nginx_differential
                --converter-exact-loopback-max-proxy-prefix-differential
                $<TARGET_FILE:rut>
    )
    set_tests_properties(
        test_nginx_issue353_converter_exact_loopback_max_proxy_prefix_differential PROPERTIES
        LABELS "integration;nginx;docker;io_uring;network"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 180
        SKIP_RETURN_CODE 77
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_issue356_converter_exact_loopback_max_no_uri_prefix_differential
        COMMAND test_nginx_differential
                --converter-exact-loopback-max-no-uri-prefix-differential
                $<TARGET_FILE:rut>
    )
    set_tests_properties(
        test_nginx_issue356_converter_exact_loopback_max_no_uri_prefix_differential PROPERTIES
        LABELS "integration;nginx;docker;io_uring;network"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 180
        SKIP_RETURN_CODE 77
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_issue357_converter_wildcard_max_no_uri_prefix_differential
        COMMAND test_nginx_differential
                --converter-wildcard-max-no-uri-prefix-differential
                $<TARGET_FILE:rut>
    )
    set_tests_properties(
        test_nginx_issue357_converter_wildcard_max_no_uri_prefix_differential PROPERTIES
        LABELS "integration;nginx;docker;io_uring;network"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 180
        SKIP_RETURN_CODE 77
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_converter_static_query_proxy_uri_differential
        COMMAND test_nginx_differential --converter-static-query-proxy-uri-differential
                $<TARGET_FILE:rut>
    )
    set_tests_properties(test_nginx_converter_static_query_proxy_uri_differential PROPERTIES
        LABELS "integration;nginx;docker;io_uring;network"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 180
        SKIP_RETURN_CODE 77
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_issue341_converter_zero_suffix_static_query_proxy_uri_differential
        COMMAND test_nginx_differential
                --converter-zero-suffix-static-query-proxy-uri-differential
                $<TARGET_FILE:rut>
    )
    set_tests_properties(
        test_nginx_issue341_converter_zero_suffix_static_query_proxy_uri_differential PROPERTIES
        LABELS "integration;nginx;docker;io_uring;network"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 180
        SKIP_RETURN_CODE 77
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_issue360_converter_empty_query_proxy_uri_differential
        COMMAND test_nginx_differential
                --converter-empty-query-proxy-uri-differential
                $<TARGET_FILE:rut>
    )
    set_tests_properties(
        test_nginx_issue360_converter_empty_query_proxy_uri_differential PROPERTIES
        LABELS "integration;nginx;docker;io_uring;network"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 240
        SKIP_RETURN_CODE 77
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_issue372_converter_root_empty_query_proxy_uri_differential
        COMMAND test_nginx_differential
                --converter-root-empty-query-proxy-uri-differential
                $<TARGET_FILE:rut>
    )
    set_tests_properties(
        test_nginx_issue372_converter_root_empty_query_proxy_uri_differential PROPERTIES
        LABELS "integration;nginx;docker;io_uring;network"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 240
        SKIP_RETURN_CODE 77
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_bounded_exact_local_path_oracle
        COMMAND test_nginx_differential --bounded-exact-local-path-oracle
    )
    set_tests_properties(test_nginx_bounded_exact_local_path_oracle PROPERTIES
        LABELS "integration;nginx;docker"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 60
        SKIP_RETURN_CODE 77
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_bounded_no_content_path_oracle
        COMMAND test_nginx_differential --bounded-no-content-path-oracle
    )
    set_tests_properties(test_nginx_bounded_no_content_path_oracle PROPERTIES
        LABELS "integration;nginx;docker"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 90
        SKIP_RETURN_CODE 77
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_normalized_exact_trailing_slash_oracle
        COMMAND test_nginx_differential --normalized-exact-trailing-slash-oracle
    )
    set_tests_properties(test_nginx_normalized_exact_trailing_slash_oracle PROPERTIES
        LABELS "integration;nginx;docker"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 75
        SKIP_RETURN_CODE 77
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_trailing_slash_no_content_oracle
        COMMAND test_nginx_differential --trailing-slash-no-content-oracle
    )
    set_tests_properties(test_nginx_trailing_slash_no_content_oracle PROPERTIES
        LABELS "integration;nginx;docker"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 90
        SKIP_RETURN_CODE 77
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_max_boundary_no_content_oracle
        COMMAND test_nginx_differential --max-boundary-no-content-oracle
    )
    set_tests_properties(test_nginx_max_boundary_no_content_oracle PROPERTIES
        LABELS "integration;nginx;docker"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 120
        SKIP_RETURN_CODE 77
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_bodyful_normalized_exact_oracle
        COMMAND test_nginx_differential --bodyful-normalized-exact-oracle
    )
    set_tests_properties(test_nginx_bodyful_normalized_exact_oracle PROPERTIES
        LABELS "integration;nginx;docker"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 120
        SKIP_RETURN_CODE 77
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_exact_local_body_space_oracle
        COMMAND test_nginx_differential --exact-local-body-space-oracle
    )
    set_tests_properties(test_nginx_exact_local_body_space_oracle PROPERTIES
        LABELS "integration;nginx;docker"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 75
        SKIP_RETURN_CODE 77
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_exact_local_body_multiple_space_oracle
        COMMAND test_nginx_differential --exact-local-body-multiple-space-oracle
    )
    set_tests_properties(test_nginx_exact_local_body_multiple_space_oracle PROPERTIES
        LABELS "integration;nginx;docker"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 120
        SKIP_RETURN_CODE 77
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_converter_exact_local_body_space_differential
        COMMAND test_nginx_differential --converter-exact-local-body-space-differential
                $<TARGET_FILE:rut>
    )
    set_tests_properties(test_nginx_converter_exact_local_body_space_differential PROPERTIES
        LABELS "integration;nginx;docker"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 120
        SKIP_RETURN_CODE 77
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_converter_exact_local_body_multiple_space_differential
        COMMAND test_nginx_differential
                --converter-exact-local-body-multiple-space-differential
                $<TARGET_FILE:rut>
    )
    set_tests_properties(test_nginx_converter_exact_local_body_multiple_space_differential
        PROPERTIES
        LABELS "integration;nginx;docker"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 180
        SKIP_RETURN_CODE 77
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_converter_exact_local_return204_differential
        COMMAND test_nginx_differential --converter-exact-local-return204-differential
                $<TARGET_FILE:rut>
    )
    set_tests_properties(test_nginx_converter_exact_local_return204_differential PROPERTIES
        LABELS "integration;nginx;docker;network;io_uring"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 150
        SKIP_RETURN_CODE 77
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_converter_exact_local_return204_query_differential
        COMMAND test_nginx_differential --converter-exact-local-return204-query-differential
                $<TARGET_FILE:rut>
    )
    set_tests_properties(test_nginx_converter_exact_local_return204_query_differential PROPERTIES
        LABELS "integration;nginx;docker;network;io_uring"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 150
        SKIP_RETURN_CODE 77
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_converter_bounded_exact_local_path_differential
        COMMAND test_nginx_differential --converter-bounded-exact-local-path-differential
                $<TARGET_FILE:rut>
    )
    set_tests_properties(test_nginx_converter_bounded_exact_local_path_differential PROPERTIES
        LABELS "integration;nginx;docker"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 90
        SKIP_RETURN_CODE 77
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_converter_bounded_no_content_path_differential
        COMMAND test_nginx_differential --converter-bounded-no-content-path-differential
                $<TARGET_FILE:rut>
    )
    set_tests_properties(test_nginx_converter_bounded_no_content_path_differential PROPERTIES
        LABELS "integration;nginx;docker;network;io_uring"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 180
        SKIP_RETURN_CODE 77
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_converter_trailing_slash_no_content_differential
        COMMAND test_nginx_differential --converter-trailing-slash-no-content-differential
                $<TARGET_FILE:rut>
    )
    set_tests_properties(test_nginx_converter_trailing_slash_no_content_differential PROPERTIES
        LABELS "integration;nginx;docker;network;io_uring"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 180
        SKIP_RETURN_CODE 77
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_converter_max_boundary_no_content_differential
        COMMAND test_nginx_differential --converter-max-boundary-no-content-differential
                $<TARGET_FILE:rut>
    )
    set_tests_properties(test_nginx_converter_max_boundary_no_content_differential PROPERTIES
        LABELS "integration;nginx;docker;network;io_uring"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 180
        SKIP_RETURN_CODE 77
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_converter_bodyful_normalized_exact_differential
        COMMAND test_nginx_differential --converter-bodyful-normalized-exact-differential
                $<TARGET_FILE:rut>
    )
    set_tests_properties(test_nginx_converter_bodyful_normalized_exact_differential PROPERTIES
        LABELS "integration;nginx;docker;network;io_uring"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 180
        SKIP_RETURN_CODE 77
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_converter_normalized_exact_trailing_slash_differential
        COMMAND test_nginx_differential
                --converter-normalized-exact-trailing-slash-differential
                $<TARGET_FILE:rut>
    )
    set_tests_properties(test_nginx_converter_normalized_exact_trailing_slash_differential
        PROPERTIES
        LABELS "integration;nginx;docker"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 150
        SKIP_RETURN_CODE 77
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_converter_api_non_root_proxy_uri_differential
        COMMAND test_nginx_differential --converter-api-non-root-proxy-uri-differential
                $<TARGET_FILE:rut>
    )
    set_tests_properties(test_nginx_converter_api_non_root_proxy_uri_differential PROPERTIES
        LABELS "integration;nginx;docker"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 90
        SKIP_RETURN_CODE 77
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_converter_service_root_proxy_uri_differential
        COMMAND test_nginx_differential --converter-service-root-proxy-uri-differential
                $<TARGET_FILE:rut>
    )
    set_tests_properties(test_nginx_converter_service_root_proxy_uri_differential PROPERTIES
        LABELS "integration;nginx;docker"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 90
        SKIP_RETURN_CODE 77
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_converter_max_proxy_prefix_differential
        COMMAND test_nginx_differential --converter-max-proxy-prefix-differential
                $<TARGET_FILE:rut>
    )
    set_tests_properties(test_nginx_converter_max_proxy_prefix_differential PROPERTIES
        LABELS "integration;nginx;docker;io_uring;network"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 120
        SKIP_RETURN_CODE 77
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_converter_max_proxy_replacement_differential
        COMMAND test_nginx_differential --converter-max-proxy-replacement-differential
                $<TARGET_FILE:rut>
    )
    set_tests_properties(test_nginx_converter_max_proxy_replacement_differential PROPERTIES
        LABELS "integration;nginx;docker;io_uring;network"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 120
        SKIP_RETURN_CODE 77
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_converter_exact_absolute_redirect_differential
        COMMAND test_nginx_differential --converter-exact-absolute-redirect-differential
                $<TARGET_FILE:rut>
    )
    set_tests_properties(test_nginx_converter_exact_absolute_redirect_differential PROPERTIES
        LABELS "integration;nginx;docker"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 60
        SKIP_RETURN_CODE 77
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_converter_exact_absolute_redirect_302_differential
        COMMAND test_nginx_differential --converter-exact-absolute-redirect-302-differential
                $<TARGET_FILE:rut>
    )
    set_tests_properties(test_nginx_converter_exact_absolute_redirect_302_differential PROPERTIES
        LABELS "integration;nginx;docker"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 60
        SKIP_RETURN_CODE 77
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_converter_root_proxy_trace_differential
        COMMAND test_nginx_differential --converter-root-proxy-trace-differential
                $<TARGET_FILE:rut>
    )
    set_tests_properties(test_nginx_converter_root_proxy_trace_differential PROPERTIES
        LABELS "integration;nginx;docker"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 60
        SKIP_RETURN_CODE 77
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_converter_api_proxy_trace_differential
        COMMAND test_nginx_differential --converter-api-proxy-trace-differential
                $<TARGET_FILE:rut>
    )
    set_tests_properties(test_nginx_converter_api_proxy_trace_differential PROPERTIES
        LABELS "integration;nginx;docker"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 60
        SKIP_RETURN_CODE 77
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_strict_local_response_differential
        COMMAND test_nginx_differential --strict-local-response-differential
                $<TARGET_FILE:rut>
    )
    set_tests_properties(test_nginx_strict_local_response_differential PROPERTIES
        LABELS "integration;nginx;docker"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 60
        SKIP_RETURN_CODE 77
    )
    add_test(
        NAME test_nginx_converter_exact_local_differential
        COMMAND test_nginx_differential --converter-exact-local-differential
                $<TARGET_FILE:rut>
    )
    set_tests_properties(test_nginx_converter_exact_local_differential PROPERTIES
        LABELS "integration;nginx;docker"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 60
        SKIP_RETURN_CODE 77
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_exact_strict_route_differential
        COMMAND test_nginx_differential --exact-strict-route-differential
                $<TARGET_FILE:rut>
    )
    set_tests_properties(test_nginx_exact_strict_route_differential PROPERTIES
        LABELS "integration;nginx;docker"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 60
        SKIP_RETURN_CODE 77
    )
    add_test(
        NAME test_rut_slash_normalized_exact_production
        COMMAND test_nginx_differential --slash-normalized-exact-rut-production
                $<TARGET_FILE:rut>
    )
    set_tests_properties(test_rut_slash_normalized_exact_production PROPERTIES
        LABELS "integration;network;io_uring"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 60
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_rut_no_content204_production
        COMMAND test_nginx_differential --no-content204-rut-production
                $<TARGET_FILE:rut>
    )
    set_tests_properties(test_rut_no_content204_production PROPERTIES
        LABELS "integration;network;io_uring"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 60
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_rut_issue554_default_buffering_206_range_incomplete_body_inactivity_expiry
        COMMAND test_nginx_differential
                --rut-default-buffering-206-range-incomplete-body-inactivity-expiry
                $<TARGET_FILE:rut>
    )
    set_tests_properties(test_rut_issue554_default_buffering_206_range_incomplete_body_inactivity_expiry PROPERTIES
        LABELS "integration;network;io_uring"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 60
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_rut_issue558_retained_header_public_gate
        COMMAND test_nginx_differential --rut-issue558-retained-header-public-gate
                $<TARGET_FILE:rut>
    )
    set_tests_properties(test_rut_issue558_retained_header_public_gate PROPERTIES
        LABELS "integration;network;io_uring"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 90
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_rut_exact_ipv4_listener_production
        COMMAND test_nginx_differential --rut-exact-ipv4-listener-production
                $<TARGET_FILE:rut>
    )
    set_tests_properties(test_rut_exact_ipv4_listener_production PROPERTIES
        LABELS "integration;network;io_uring"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 60
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_nginx_issue638_explicit_off_cli_differential
        COMMAND test_nginx_differential --converter-explicit-off-cli-differential
                $<TARGET_FILE:rut> $<TARGET_FILE:rut-nginx-convert>
    )
    set_tests_properties(test_nginx_issue638_explicit_off_cli_differential PROPERTIES
        LABELS "integration;nginx;differential;docker;network;io_uring"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 120
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    add_test(
        NAME test_rut_explicit_buffering_off_capability
        COMMAND test_nginx_differential --rut-explicit-buffering-off-capability
                $<TARGET_FILE:rut>
    )
    set_tests_properties(test_rut_explicit_buffering_off_capability PROPERTIES
        LABELS "integration;nginx;network;io_uring"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 120
        ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
    )
    if(TARGET test_rut_iouring_gate_preload)
        add_test(
            NAME test_rut_iouring_gate_spike
            COMMAND test_nginx_differential --rut-iouring-gate-spike
                    $<TARGET_FILE:rut> $<TARGET_FILE:test_rut_iouring_gate_preload>
        )
        set_tests_properties(test_rut_iouring_gate_spike PROPERTIES
            LABELS "integration;nginx"
            RUN_SERIAL TRUE
            RESOURCE_LOCK nginx-differential
            TIMEOUT 30
        )
        add_test(
            NAME test_rut_issue566_id3_successor_public_gate
            COMMAND test_nginx_differential --rut-issue566-id3-successor-public-gate
                    $<TARGET_FILE:rut> $<TARGET_FILE:test_rut_iouring_gate_preload>
        )
        add_test(
            NAME test_rut_issue566_id3_successor_live200_public_gate
            COMMAND test_nginx_differential --rut-issue566-id3-successor-live200-public-gate
                    $<TARGET_FILE:rut> $<TARGET_FILE:test_rut_iouring_gate_preload>
        )
        set_tests_properties(test_rut_issue566_id3_successor_live200_public_gate PROPERTIES
            LABELS "integration;nginx"
            RUN_SERIAL TRUE
            RESOURCE_LOCK nginx-differential
            TIMEOUT 30
        )
        set_tests_properties(test_rut_issue566_id3_successor_public_gate PROPERTIES
            LABELS "integration;nginx"
            RUN_SERIAL TRUE
            RESOURCE_LOCK nginx-differential
            TIMEOUT 30
        )
        add_test(
            NAME test_rut_iouring_gate_identity_negative
            COMMAND test_nginx_differential --rut-iouring-gate-identity-negative
                    $<TARGET_FILE:rut> $<TARGET_FILE:test_rut_iouring_gate_preload>
        )
        set_tests_properties(test_rut_iouring_gate_identity_negative PROPERTIES
            LABELS "integration;nginx;negative"
            RUN_SERIAL TRUE
            RESOURCE_LOCK nginx-differential
            TIMEOUT 30
        )
        add_test(
            NAME test_rut_iouring_gate_ready_mutation_negative
            COMMAND test_nginx_differential --rut-iouring-gate-ready-mutation-negative
                    $<TARGET_FILE:rut> $<TARGET_FILE:test_rut_iouring_gate_preload>
        )
        set_tests_properties(test_rut_iouring_gate_ready_mutation_negative PROPERTIES
            LABELS "integration;nginx;negative"
            RUN_SERIAL TRUE
            RESOURCE_LOCK nginx-differential
            TIMEOUT 30
        )
        add_test(
            NAME test_rut_iouring_gate_owner_death_negative
            COMMAND test_nginx_differential --rut-iouring-gate-owner-death-negative
                    $<TARGET_FILE:rut> $<TARGET_FILE:test_rut_iouring_gate_preload>
        )
        set_tests_properties(test_rut_iouring_gate_owner_death_negative PROPERTIES
            LABELS "integration;nginx;negative"
            RUN_SERIAL TRUE
            RESOURCE_LOCK nginx-differential
            TIMEOUT 30
        )
        add_test(
            NAME test_rut_iouring_gate_recv_owner_diagnostics_self_check
            COMMAND test_nginx_differential --rut-iouring-gate-recv-owner-diagnostics-self-check
        )
        set_tests_properties(test_rut_iouring_gate_recv_owner_diagnostics_self_check PROPERTIES
            LABELS "integration;nginx;negative"
            RUN_SERIAL TRUE
            RESOURCE_LOCK nginx-differential
            TIMEOUT 30
        )
        add_test(
            NAME test_rut_iouring_gate_connect_journal_negative
            COMMAND test_nginx_differential --rut-iouring-gate-connect-journal-negative
                    $<TARGET_FILE:rut> $<TARGET_FILE:test_rut_iouring_gate_preload>
        )
        set_tests_properties(test_rut_iouring_gate_connect_journal_negative PROPERTIES
            LABELS "integration;nginx;negative"
            RUN_SERIAL TRUE
            RESOURCE_LOCK nginx-differential
            TIMEOUT 30
        )
        add_test(
            NAME test_rut_iouring_coalesced_ingress_gate
            COMMAND test_nginx_differential --rut-iouring-coalesced-ingress-gate
                    $<TARGET_FILE:rut> $<TARGET_FILE:test_rut_iouring_gate_preload>
        )
        set_tests_properties(test_rut_iouring_coalesced_ingress_gate PROPERTIES
            LABELS "integration;nginx"
            RUN_SERIAL TRUE
            RESOURCE_LOCK nginx-differential
            TIMEOUT 30
            ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
        )
        add_test(
            NAME test_nginx_converter_coalesced_successor_differential
            COMMAND test_nginx_differential --converter-coalesced-successor-differential
                    $<TARGET_FILE:rut>
                    $<TARGET_FILE:test_nginx_downstream_gate_preload>
                    $<TARGET_FILE:test_rut_iouring_gate_preload>
        )
        set_tests_properties(test_nginx_converter_coalesced_successor_differential PROPERTIES
            LABELS "integration;nginx;docker"
            RUN_SERIAL TRUE
            RESOURCE_LOCK nginx-differential
            TIMEOUT 90
            SKIP_RETURN_CODE 77
            ENVIRONMENT "RUT_NGINX_DIFFERENTIAL_REQUIRED=1"
        )
        add_test(
            NAME test_nginx_late_successor_differential
            COMMAND test_nginx_differential --late-successor-differential
                    $<TARGET_FILE:rut>
                    $<TARGET_FILE:test_nginx_downstream_gate_preload>
                    $<TARGET_FILE:test_rut_iouring_gate_preload>
        )
        set_tests_properties(test_nginx_late_successor_differential PROPERTIES
            LABELS "integration;nginx;docker"
            RUN_SERIAL TRUE
            RESOURCE_LOCK nginx-differential
            TIMEOUT 60
            SKIP_RETURN_CODE 77
        )
    endif()
    if(TARGET test_rut_iouring_gate_preload)
        add_test(
            NAME test_nginx_differential
            COMMAND test_nginx_differential $<TARGET_FILE:rut>
                    $<TARGET_FILE:test_nginx_downstream_gate_preload>
                    $<TARGET_FILE:test_rut_iouring_gate_preload>
        )
    else()
        add_test(
            NAME test_nginx_differential
            COMMAND test_nginx_differential $<TARGET_FILE:rut>
        )
    endif()
    set_tests_properties(test_nginx_differential PROPERTIES
        LABELS "integration;nginx;docker"
        RUN_SERIAL TRUE
        RESOURCE_LOCK nginx-differential
        TIMEOUT 120
        SKIP_RETURN_CODE 77
    )

    add_test(
        NAME test_nginx_docker_info_preflight_self_check
        COMMAND test_nginx_differential --docker-info-preflight-self-check
    )
    set_tests_properties(test_nginx_docker_info_preflight_self_check PROPERTIES
        LABELS "unit"
        RUN_SERIAL TRUE
        TIMEOUT 30
    )

    endif()

    add_executable(test_routing_properties test_routing_properties.cc)
    target_link_libraries(test_routing_properties rut_jit rut_compiler)
    target_include_directories(test_routing_properties PRIVATE ${PROJECT_SOURCE_DIR}/testing)
    add_test(NAME test_routing_properties COMMAND test_routing_properties)
    set_tests_properties(test_routing_properties PROPERTIES LABELS "unit;routing-capability")

    add_executable(test_jit test_jit.cc ${PROJECT_SOURCE_DIR}/src/placement_new.cc)
    target_link_libraries(test_jit rut_jit rut_compiler)
    target_include_directories(test_jit PRIVATE
        ${PROJECT_SOURCE_DIR}/include
        ${PROJECT_SOURCE_DIR}/testing
        ${LLVM_INCLUDE_DIRS}
    )
    target_compile_definitions(test_jit PRIVATE ${RUT_LLVM_DEFINITIONS})
    add_test(NAME test_jit COMMAND test_jit)
    # GCC Debug CI reached the test's timeout after reporting only PASS cases;
    # the expanded JIT suite needs more than the workflow's 120s default.
    # Debug validation compiles several complete session and gateway examples.
    set_tests_properties(test_jit PROPERTIES LABELS "unit;jit" TIMEOUT 480)

    add_executable(test_jwt_group_policies test_jwt_group_policies.cc
        ${PROJECT_SOURCE_DIR}/src/placement_new.cc)
    target_link_libraries(test_jwt_group_policies rut_jit rut_compiler rut_native_loader)
    target_include_directories(test_jwt_group_policies PRIVATE
        ${PROJECT_SOURCE_DIR}/testing ${LLVM_INCLUDE_DIRS})
    target_compile_definitions(test_jwt_group_policies PRIVATE ${RUT_LLVM_DEFINITIONS})
    set_target_properties(test_jwt_group_policies PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${PROJECT_BINARY_DIR}/src" ENABLE_EXPORTS ON)
    if(APPLE)
        target_link_options(test_jwt_group_policies PRIVATE -Wl,-export_dynamic)
    endif()
    add_dependencies(test_jwt_group_policies rut-compile)
    add_test(NAME test_jwt_group_policies COMMAND test_jwt_group_policies)
    set_tests_properties(test_jwt_group_policies PROPERTIES LABELS "unit;jit")

    add_executable(test_native_program test_native_program.cc)
    target_link_libraries(test_native_program rut_native_loader)
    target_include_directories(test_native_program PRIVATE ${PROJECT_SOURCE_DIR}/testing)
    set_target_properties(test_native_program PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${PROJECT_BINARY_DIR}/src" ENABLE_EXPORTS ON)
    if(APPLE)
        target_link_options(test_native_program PRIVATE -Wl,-export_dynamic)
    endif()
    add_dependencies(test_native_program rut-compile)
    add_test(NAME test_ebpf_compiler
        COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_ebpf_compiler.py
            --server $<TARGET_FILE:rut> --enabled $<BOOL:${RUT_ENABLE_EBPF}>)
    set_tests_properties(test_ebpf_compiler PROPERTIES LABELS "unit;jit" TIMEOUT 90)
    add_test(NAME test_native_program COMMAND test_native_program)
    set_tests_properties(test_native_program PROPERTIES LABELS "unit;jit")

    if(Python3_Interpreter_FOUND)
        if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
            foreach(jwt_access_backend epoll io_uring)
                foreach(jwt_access_opt 0 2)
                    add_test(NAME test_jwt_access_profile_${jwt_access_backend}_opt${jwt_access_opt}
                        COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_jwt_access_profile.py
                            --server $<TARGET_FILE:rut>
                            --source ${PROJECT_SOURCE_DIR}/examples/jwt-access-auth.rut
                            --backend ${jwt_access_backend} --opt ${jwt_access_opt}
                            --signer $<TARGET_FILE:test_es256_access_token_signer>)
                    set_tests_properties(test_jwt_access_profile_${jwt_access_backend}_opt${jwt_access_opt} PROPERTIES
                        LABELS "integration;auth" TIMEOUT 300 SKIP_RETURN_CODE 77)
                endforeach()
            endforeach()
            foreach(es256_access_backend epoll io_uring)
                foreach(es256_access_opt 0 2)
                    add_test(NAME test_es256_access_profile_${es256_access_backend}_opt${es256_access_opt}
                        COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_jwt_access_profile.py
                            --server $<TARGET_FILE:rut>
                            --source ${PROJECT_SOURCE_DIR}/examples/jwt-access-es256-auth.rut
                            --backend ${es256_access_backend} --opt ${es256_access_opt}
                            --algorithm es256 --signer $<TARGET_FILE:test_es256_access_token_signer>)
                    set_tests_properties(test_es256_access_profile_${es256_access_backend}_opt${es256_access_opt} PROPERTIES
                        LABELS "integration;auth" TIMEOUT 300 SKIP_RETURN_CODE 77)
                endforeach()
            endforeach()
            foreach(keycloak_backend epoll io_uring)
                foreach(keycloak_opt 0 2)
                    add_test(NAME test_keycloak_roles_${keycloak_backend}_opt${keycloak_opt}
                        COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_keycloak_roles.py
                            --server $<TARGET_FILE:rut>
                            --source ${PROJECT_SOURCE_DIR}/examples/keycloak-role-auth.rut
                            --backend ${keycloak_backend} --opt ${keycloak_opt})
                    set_tests_properties(test_keycloak_roles_${keycloak_backend}_opt${keycloak_opt} PROPERTIES
                        LABELS "integration;auth" TIMEOUT 300 SKIP_RETURN_CODE 77)
                endforeach()
                add_test(NAME test_keycloak_live_${keycloak_backend}
                    COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_keycloak_live.py
                        --server $<TARGET_FILE:rut>
                        --source ${PROJECT_SOURCE_DIR}/examples/keycloak-role-auth.rut
                        --backend ${keycloak_backend})
                set_tests_properties(test_keycloak_live_${keycloak_backend} PROPERTIES
                    LABELS "integration;auth;docker" TIMEOUT 360 SKIP_RETURN_CODE 77 RUN_SERIAL TRUE)
            endforeach()
            foreach(casdoor_backend epoll io_uring)
                foreach(casdoor_opt 0 2)
                    add_test(NAME test_casdoor_access_${casdoor_backend}_opt${casdoor_opt}
                        COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_casdoor_access.py
                            --server $<TARGET_FILE:rut>
                            --source ${PROJECT_SOURCE_DIR}/examples/casdoor-access-auth.rut
                            --backend ${casdoor_backend} --opt ${casdoor_opt})
                    set_tests_properties(test_casdoor_access_${casdoor_backend}_opt${casdoor_opt} PROPERTIES
                        LABELS "integration;auth" TIMEOUT 300 SKIP_RETURN_CODE 77)
                endforeach()
            endforeach()
            foreach(casdoor_live_backend epoll io_uring)
                add_test(NAME test_casdoor_live_${casdoor_live_backend}
                    COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_casdoor_live.py
                        --server $<TARGET_FILE:rut>
                        --source ${PROJECT_SOURCE_DIR}/examples/casdoor-access-auth.rut
                        --fixtures ${CMAKE_CURRENT_SOURCE_DIR}/fixtures
                        --backend ${casdoor_live_backend})
                set_tests_properties(test_casdoor_live_${casdoor_live_backend} PROPERTIES
                    LABELS "integration;auth;docker" TIMEOUT 180 SKIP_RETURN_CODE 77 RUN_SERIAL TRUE)
            endforeach()
            foreach(scope_backend epoll io_uring)
                add_test(NAME test_jwt_assurance_${scope_backend}
                    COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_jwt_assurance.py
                        --server $<TARGET_FILE:rut>
                        --source ${PROJECT_SOURCE_DIR}/examples/jwt-assurance-auth.rut
                        --backend ${scope_backend})
                set_tests_properties(test_jwt_assurance_${scope_backend} PROPERTIES
                    LABELS "integration;auth" TIMEOUT 90 SKIP_RETURN_CODE 77)
                add_test(NAME test_jwt_scope_lists_${scope_backend}
                    COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_jwt_scope_lists.py
                        --server $<TARGET_FILE:rut>
                        --source ${PROJECT_SOURCE_DIR}/examples/jwt-scope-lists-auth.rut
                        --backend ${scope_backend})
                set_tests_properties(test_jwt_scope_lists_${scope_backend} PROPERTIES
                    LABELS "integration;auth" TIMEOUT 120 SKIP_RETURN_CODE 77)
            endforeach()
            foreach(cookie_backend epoll io_uring)
                foreach(cookie_opt 0 2)
                    add_test(NAME test_browser_session_clear_${cookie_backend}_opt${cookie_opt}
                        COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_browser_session_clear.py
                            --server $<TARGET_FILE:rut>
                            --source ${PROJECT_SOURCE_DIR}/examples/browser-session-clear.rut
                            --testdata ${RUT_TLS_TESTDATA_DIR}
                            --backend ${cookie_backend} --opt ${cookie_opt})
                    set_tests_properties(test_browser_session_clear_${cookie_backend}_opt${cookie_opt} PROPERTIES
                        LABELS "integration;auth" TIMEOUT 120 SKIP_RETURN_CODE 77)
                endforeach()
            endforeach()
            foreach(fetch_backend epoll io_uring)
                foreach(fetch_opt 0 2)
                    add_test(NAME test_browser_fetch_metadata_auth_${fetch_backend}_opt${fetch_opt}
                        COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_browser_fetch_metadata_auth.py
                            --server $<TARGET_FILE:rut>
                            --source ${PROJECT_SOURCE_DIR}/examples/browser-fetch-metadata-auth.rut
                            --backend ${fetch_backend} --opt ${fetch_opt})
                    set_tests_properties(test_browser_fetch_metadata_auth_${fetch_backend}_opt${fetch_opt} PROPERTIES
                        LABELS "integration;auth" TIMEOUT 120 SKIP_RETURN_CODE 77)
                endforeach()
            endforeach()
            foreach(method_replay_backend epoll io_uring)
                foreach(method_replay_opt 0 2)
                    add_test(NAME test_signed_method_replay_${method_replay_backend}_opt${method_replay_opt}
                        COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_signed_method_replay.py
                            --server $<TARGET_FILE:rut>
                            --source ${PROJECT_SOURCE_DIR}/examples/signed-method-replay-auth.rut
                            --testdata ${RUT_TLS_TESTDATA_DIR} --backend ${method_replay_backend} --opt ${method_replay_opt})
                    set_tests_properties(test_signed_method_replay_${method_replay_backend}_opt${method_replay_opt} PROPERTIES
                        LABELS "integration;auth" TIMEOUT 120 SKIP_RETURN_CODE 77)
                endforeach()
            endforeach()
            foreach(origin_backend epoll io_uring)
                foreach(origin_opt 0 2)
                    add_test(NAME test_browser_origin_auth_${origin_backend}_opt${origin_opt}
                        COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_browser_origin_auth.py
                            --server $<TARGET_FILE:rut>
                            --source ${PROJECT_SOURCE_DIR}/examples/browser-origin-auth.rut
                            --backend ${origin_backend} --opt ${origin_opt})
                    set_tests_properties(test_browser_origin_auth_${origin_backend}_opt${origin_opt} PROPERTIES
                        LABELS "integration;auth" TIMEOUT 120 SKIP_RETURN_CODE 77)
                endforeach()
            endforeach()
            foreach(header_backend epoll io_uring)
                add_test(NAME test_optional_multi_header_auth_${header_backend}
                    COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_optional_multi_header_auth.py
                        --server $<TARGET_FILE:rut>
                        --source ${PROJECT_SOURCE_DIR}/examples/optional-multi-header-key-auth.rut
                        --backend ${header_backend})
                set_tests_properties(test_optional_multi_header_auth_${header_backend} PROPERTIES
                    LABELS "integration;auth" TIMEOUT 120 SKIP_RETURN_CODE 77)
            endforeach()
            foreach(binding_backend epoll io_uring)
                add_test(NAME test_bound_credentials_${binding_backend}
                    COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_bound_credentials.py
                        --server $<TARGET_FILE:rut>
                        --source ${PROJECT_SOURCE_DIR}/examples/bound-credentials-auth.rut
                        --backend ${binding_backend})
                set_tests_properties(test_bound_credentials_${binding_backend} PROPERTIES
                    LABELS "integration;auth" TIMEOUT 120 SKIP_RETURN_CODE 77)
            endforeach()
            foreach(refresh_backend epoll io_uring)
                add_test(NAME test_refresh_family_wire_${refresh_backend}
                    COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_refresh_family.py
                        --server $<TARGET_FILE:rut> --source ${PROJECT_SOURCE_DIR}/examples/jwt-refresh-family.rut
                        --testdata ${RUT_TLS_TESTDATA_DIR} --backend ${refresh_backend} --tls --wire)
                set_tests_properties(test_refresh_family_wire_${refresh_backend} PROPERTIES
                    LABELS "integration;auth" TIMEOUT 180 SKIP_RETURN_CODE 77)
                add_test(NAME test_refresh_family_${refresh_backend}
                    COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_refresh_family.py
                        --server $<TARGET_FILE:rut>
                        --source ${PROJECT_SOURCE_DIR}/examples/jwt-refresh-family.rut
                        --testdata ${RUT_TLS_TESTDATA_DIR} --backend ${refresh_backend} --tls)
                set_tests_properties(test_refresh_family_${refresh_backend} PROPERTIES
                    LABELS "integration;auth;docker" TIMEOUT 300 SKIP_RETURN_CODE 77 RUN_SERIAL TRUE)
            endforeach()
            foreach(auth_free_backend epoll io_uring)
                add_test(NAME test_auth_replicated_replay_${auth_free_backend}_tls
                    COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_auth_replay.py
                        --server $<TARGET_FILE:rut> --source ${PROJECT_SOURCE_DIR}/examples/webhook-replicated-replay-auth.rut
                        --testdata ${RUT_TLS_TESTDATA_DIR} --backend ${auth_free_backend} --tls --replicated)
                set_tests_properties(test_auth_replicated_replay_${auth_free_backend}_tls PROPERTIES
                    LABELS "integration;auth" TIMEOUT 180 SKIP_RETURN_CODE 77)
                add_test(NAME test_auth_replicated_replay_live_${auth_free_backend}_tls
                    COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_auth_replay_durable.py
                        --server $<TARGET_FILE:rut> --source ${PROJECT_SOURCE_DIR}/examples/webhook-replicated-replay-auth.rut
                        --testdata ${RUT_TLS_TESTDATA_DIR} --backend ${auth_free_backend} --tls --replicated)
                set_tests_properties(test_auth_replicated_replay_live_${auth_free_backend}_tls PROPERTIES
                    LABELS "integration;auth;docker" TIMEOUT 180 SKIP_RETURN_CODE 77 RUN_SERIAL TRUE)
                foreach(replay_signer webhook signed-request)
                    set(replay_test test_${replay_signer}_replicated_rotation_${auth_free_backend})
                    set(replay_flags --server $<TARGET_FILE:rut>
                        --source ${PROJECT_SOURCE_DIR}/examples/${replay_signer}-replicated-rotation-replay-auth.rut
                        --testdata ${RUT_TLS_TESTDATA_DIR} --backend ${auth_free_backend} --tls --replicated)
                    set(replay_wire_flags --rotation)
                    set(replay_live_flags --rotation)
                    if(replay_signer STREQUAL "signed-request")
                        list(APPEND replay_wire_flags --signed)
                        set(replay_live_flags --signed-rotation)
                    endif()
                    add_test(NAME ${replay_test}_wire
                        COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_auth_replay.py
                            ${replay_flags} ${replay_wire_flags})
                    set_tests_properties(${replay_test}_wire PROPERTIES
                        LABELS "integration;auth" TIMEOUT 180 SKIP_RETURN_CODE 77)
                    add_test(NAME ${replay_test}_live
                        COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_auth_replay_durable.py
                            ${replay_flags} ${replay_live_flags})
                    set_tests_properties(${replay_test}_live PROPERTIES
                        LABELS "integration;auth;docker" TIMEOUT 240 SKIP_RETURN_CODE 77 RUN_SERIAL TRUE)
                endforeach()
                foreach(durable_replay_opt 0 2)
                    add_test(NAME test_auth_durable_replay_${auth_free_backend}_opt${durable_replay_opt}
                        COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_auth_replay.py
                            --server $<TARGET_FILE:rut> --source ${PROJECT_SOURCE_DIR}/examples/webhook-durable-replay-auth.rut
                            --testdata ${RUT_TLS_TESTDATA_DIR} --backend ${auth_free_backend}
                            --opt ${durable_replay_opt} --durable)
                    set_tests_properties(test_auth_durable_replay_${auth_free_backend}_opt${durable_replay_opt} PROPERTIES
                        LABELS "integration;auth" TIMEOUT 180 SKIP_RETURN_CODE 77)
                endforeach()
                add_test(NAME test_auth_durable_replay_${auth_free_backend}_tls
                    COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_auth_replay.py
                        --server $<TARGET_FILE:rut> --source ${PROJECT_SOURCE_DIR}/examples/webhook-durable-replay-auth.rut
                        --testdata ${RUT_TLS_TESTDATA_DIR} --backend ${auth_free_backend} --tls --durable)
                set_tests_properties(test_auth_durable_replay_${auth_free_backend}_tls PROPERTIES
                    LABELS "integration;auth" TIMEOUT 180 SKIP_RETURN_CODE 77)
                add_test(NAME test_signed_durable_replay_${auth_free_backend}
                    COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_auth_replay.py
                        --server $<TARGET_FILE:rut> --source ${PROJECT_SOURCE_DIR}/examples/signed-request-durable-replay-auth.rut
                        --testdata ${RUT_TLS_TESTDATA_DIR} --backend ${auth_free_backend} --tls --signed --durable)
                set_tests_properties(test_signed_durable_replay_${auth_free_backend} PROPERTIES
                    LABELS "integration;auth" TIMEOUT 180 SKIP_RETURN_CODE 77)
                add_test(NAME test_auth_durable_rotation_replay_${auth_free_backend}_tls
                    COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_auth_replay_durable.py
                        --server $<TARGET_FILE:rut> --source ${PROJECT_SOURCE_DIR}/examples/webhook-durable-rotation-replay-auth.rut
                        --testdata ${RUT_TLS_TESTDATA_DIR} --backend ${auth_free_backend} --tls --rotation)
                set_tests_properties(test_auth_durable_rotation_replay_${auth_free_backend}_tls PROPERTIES
                    LABELS "integration;auth;docker" TIMEOUT 180 SKIP_RETURN_CODE 77 RUN_SERIAL TRUE)
                add_test(NAME test_signed_durable_rotation_replay_${auth_free_backend}_tls
                    COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_auth_replay_durable.py
                        --server $<TARGET_FILE:rut> --source ${PROJECT_SOURCE_DIR}/examples/signed-request-durable-rotation-replay-auth.rut
                        --testdata ${RUT_TLS_TESTDATA_DIR} --backend ${auth_free_backend} --tls --signed-rotation)
                set_tests_properties(test_signed_durable_rotation_replay_${auth_free_backend}_tls PROPERTIES
                    LABELS "integration;auth;docker" TIMEOUT 180 SKIP_RETURN_CODE 77 RUN_SERIAL TRUE)
                foreach(durable_replay_tls plain tls)
                    set(durable_replay_tls_args)
                    if(durable_replay_tls STREQUAL "tls")
                        set(durable_replay_tls_args --tls)
                    endif()
                    add_test(NAME test_auth_durable_replay_live_${auth_free_backend}_${durable_replay_tls}
                        COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_auth_replay_durable.py
                            --server $<TARGET_FILE:rut> --source ${PROJECT_SOURCE_DIR}/examples/webhook-durable-replay-auth.rut
                            --testdata ${RUT_TLS_TESTDATA_DIR} --backend ${auth_free_backend} ${durable_replay_tls_args})
                    set_tests_properties(test_auth_durable_replay_live_${auth_free_backend}_${durable_replay_tls} PROPERTIES
                        LABELS "integration;auth;docker" TIMEOUT 180 SKIP_RETURN_CODE 77 RUN_SERIAL TRUE)
                endforeach()
                add_test(NAME test_consumer_fields_${auth_free_backend}
                    COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_consumer_fields.py
                        --server $<TARGET_FILE:rut> --source ${PROJECT_SOURCE_DIR}/examples/consumer-fields-auth.rut
                        --testdata ${RUT_TLS_TESTDATA_DIR} --backend ${auth_free_backend})
                set_tests_properties(test_consumer_fields_${auth_free_backend} PROPERTIES
                    LABELS "integration;auth" TIMEOUT 120 SKIP_RETURN_CODE 77)
                add_test(NAME test_consumer_form_forward_${auth_free_backend}
                    COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_consumer_form_forward.py
                        --server $<TARGET_FILE:rut> --source ${PROJECT_SOURCE_DIR}/examples/consumer-form-forward-auth.rut
                        --backend ${auth_free_backend})
                set_tests_properties(test_consumer_form_forward_${auth_free_backend} PROPERTIES
                    LABELS "integration;auth" TIMEOUT 120 SKIP_RETURN_CODE 77)
                foreach(prompt_opt 0 2)
                    add_test(NAME test_prompt_translation_${auth_free_backend}_opt${prompt_opt}
                        COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_prompt_translation.py
                            --server $<TARGET_FILE:rut> --backend ${auth_free_backend} --opt ${prompt_opt})
                    set_tests_properties(test_prompt_translation_${auth_free_backend}_opt${prompt_opt} PROPERTIES
                        LABELS "integration;network;ai" TIMEOUT 120 SKIP_RETURN_CODE 77)
                endforeach()
                foreach(consumer_query_opt 0 2)
                    add_test(NAME test_consumer_query_forward_${auth_free_backend}_O${consumer_query_opt}
                        COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_consumer_query_forward.py
                            --server $<TARGET_FILE:rut> --source ${PROJECT_SOURCE_DIR}/examples/consumer-query-forward-auth.rut
                            --backend ${auth_free_backend} --opt ${consumer_query_opt})
                    set_tests_properties(test_consumer_query_forward_${auth_free_backend}_O${consumer_query_opt} PROPERTIES
                        LABELS "integration;auth" TIMEOUT 90 SKIP_RETURN_CODE 77)
                endforeach()
                add_test(NAME test_optional_consumer_registry_${auth_free_backend}
                    COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_optional_consumer_registry.py
                        --server $<TARGET_FILE:rut> --source ${PROJECT_SOURCE_DIR}/examples/optional-consumer-registry-auth.rut
                        --backend ${auth_free_backend})
                set_tests_properties(test_optional_consumer_registry_${auth_free_backend} PROPERTIES
                    LABELS "integration;auth" TIMEOUT 120 SKIP_RETURN_CODE 77)
                add_test(NAME test_consumer_registry_live_${auth_free_backend}
                    COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_consumer_registry.py
                        --server $<TARGET_FILE:rut> --source ${PROJECT_SOURCE_DIR}/examples/consumer-registry-auth.rut
                        --backend ${auth_free_backend} --live)
                set_tests_properties(test_consumer_registry_live_${auth_free_backend} PROPERTIES
                    LABELS "integration;auth" TIMEOUT 120 SKIP_RETURN_CODE 77)
                add_test(NAME test_consumer_registry_${auth_free_backend}
                    COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_consumer_registry.py
                        --server $<TARGET_FILE:rut> --source ${PROJECT_SOURCE_DIR}/examples/consumer-registry-auth.rut
                        --admin $<TARGET_FILE:rut-consumers> --backend ${auth_free_backend})
                set_tests_properties(test_consumer_registry_${auth_free_backend} PROPERTIES
                    LABELS "integration;auth" TIMEOUT 120 SKIP_RETURN_CODE 77)
                add_test(NAME test_consumer_registry_${auth_free_backend}_O0
                    COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_consumer_registry.py
                        --server $<TARGET_FILE:rut> --source ${PROJECT_SOURCE_DIR}/examples/consumer-registry-auth.rut
                        --admin $<TARGET_FILE:rut-consumers> --backend ${auth_free_backend} --opt 0)
                set_tests_properties(test_consumer_registry_${auth_free_backend}_O0 PROPERTIES
                    LABELS "integration;auth" TIMEOUT 120 SKIP_RETURN_CODE 77)
                add_test(NAME test_consumer_registry_proxy_${auth_free_backend}
                    COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_consumer_registry_proxy.py
                        --server $<TARGET_FILE:rut> --source ${PROJECT_SOURCE_DIR}/examples/consumer-registry-proxy.rut
                        --backend ${auth_free_backend})
                set_tests_properties(test_consumer_registry_proxy_${auth_free_backend} PROPERTIES
                    LABELS "integration;auth" TIMEOUT 120 SKIP_RETURN_CODE 77)
                add_test(NAME test_consumer_rbac_${auth_free_backend}
                    COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_consumer_rbac.py
                        --server $<TARGET_FILE:rut> --source ${PROJECT_SOURCE_DIR}/examples/consumer-rbac-auth.rut
                        --backend ${auth_free_backend})
                set_tests_properties(test_consumer_rbac_${auth_free_backend} PROPERTIES
                    LABELS "integration;auth" TIMEOUT 120 SKIP_RETURN_CODE 77)
                add_test(NAME test_consumer_factor_${auth_free_backend}
                    COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_consumer_factor.py
                        --server $<TARGET_FILE:rut> --source ${PROJECT_SOURCE_DIR}/examples/consumer-factor-auth.rut
                        --backend ${auth_free_backend})
                set_tests_properties(test_consumer_factor_${auth_free_backend} PROPERTIES
                    LABELS "integration;auth" TIMEOUT 120 SKIP_RETURN_CODE 77)
                foreach(tenant_rbac_opt 0 2)
                    add_test(NAME test_consumer_tenant_rbac_${auth_free_backend}_O${tenant_rbac_opt}
                        COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_consumer_tenant_rbac.py
                            --server $<TARGET_FILE:rut> --source ${PROJECT_SOURCE_DIR}/examples/consumer-tenant-rbac-auth.rut
                            --backend ${auth_free_backend} --opt ${tenant_rbac_opt})
                    set_tests_properties(test_consumer_tenant_rbac_${auth_free_backend}_O${tenant_rbac_opt} PROPERTIES
                        LABELS "integration;auth" TIMEOUT 180 SKIP_RETURN_CODE 77)
                endforeach()
                foreach(owner_rbac_opt 0 2)
                    add_test(NAME test_consumer_owner_rbac_${auth_free_backend}_O${owner_rbac_opt}
                        COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_consumer_owner_rbac.py
                            --server $<TARGET_FILE:rut> --source ${PROJECT_SOURCE_DIR}/examples/consumer-owner-rbac-auth.rut
                            --backend ${auth_free_backend} --opt ${owner_rbac_opt})
                    set_tests_properties(test_consumer_owner_rbac_${auth_free_backend}_O${owner_rbac_opt} PROPERTIES
                        LABELS "integration;auth" TIMEOUT 120 SKIP_RETURN_CODE 77)
                endforeach()
                foreach(webhook_rotation_opt 0 2)
                    add_test(NAME test_webhook_rotation_replay_${auth_free_backend}_O${webhook_rotation_opt}
                        COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_webhook_rotation_replay.py
                            --server $<TARGET_FILE:rut> --source ${PROJECT_SOURCE_DIR}/examples/webhook-rotation-replay-auth.rut
                            --testdata ${RUT_TLS_TESTDATA_DIR} --backend ${auth_free_backend} --opt ${webhook_rotation_opt})
                    set_tests_properties(test_webhook_rotation_replay_${auth_free_backend}_O${webhook_rotation_opt} PROPERTIES
                        LABELS "integration;auth" TIMEOUT 120 SKIP_RETURN_CODE 77)
                endforeach()
                add_test(NAME test_signed_replay_${auth_free_backend}
                    COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_auth_replay.py
                        --server $<TARGET_FILE:rut> --source ${PROJECT_SOURCE_DIR}/examples/signed-request-replay-auth.rut
                        --testdata ${RUT_TLS_TESTDATA_DIR} --backend ${auth_free_backend} --tls --signed)
                set_tests_properties(test_signed_replay_${auth_free_backend} PROPERTIES
                    LABELS "integration;auth" TIMEOUT 120 SKIP_RETURN_CODE 77)
                add_test(NAME test_github_webhook_replay_${auth_free_backend}
                    COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_github_webhook_replay.py
                        --server $<TARGET_FILE:rut> --source ${PROJECT_SOURCE_DIR}/examples/github-webhook-replay-auth.rut
                        --backend ${auth_free_backend})
                set_tests_properties(test_github_webhook_replay_${auth_free_backend} PROPERTIES
                    LABELS "integration;auth" TIMEOUT 120 SKIP_RETURN_CODE 77)
                add_test(NAME test_signing_key_registry_${auth_free_backend}
                    COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_signing_key_registry.py
                        --server $<TARGET_FILE:rut> --source ${PROJECT_SOURCE_DIR}/examples/signing-key-registry.rut
                        --backend ${auth_free_backend})
                set_tests_properties(test_signing_key_registry_${auth_free_backend} PROPERTIES
                    LABELS "integration;auth" TIMEOUT 180 SKIP_RETURN_CODE 77)
                foreach(replay_tls plain tls)
                    set(replay_tls_flag)
                    if(replay_tls STREQUAL "tls")
                        set(replay_tls_flag --tls)
                    endif()
                    add_test(NAME test_auth_replay_${auth_free_backend}_${replay_tls}
                        COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_auth_replay.py
                            --server $<TARGET_FILE:rut> --source ${PROJECT_SOURCE_DIR}/examples/webhook-replay-auth.rut
                            --testdata ${RUT_TLS_TESTDATA_DIR} --backend ${auth_free_backend} ${replay_tls_flag})
                    set_tests_properties(test_auth_replay_${auth_free_backend}_${replay_tls} PROPERTIES
                        LABELS "integration;auth" TIMEOUT 120 SKIP_RETURN_CODE 77)
                endforeach()
            endforeach()
            foreach(browser_write_backend epoll io_uring)
                add_test(NAME test_browser_session_write_${browser_write_backend}
                    COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_browser_session_write.py
                        --server $<TARGET_FILE:rut>
                        --source ${PROJECT_SOURCE_DIR}/examples/browser-session-write.rut
                        --testdata ${RUT_TLS_TESTDATA_DIR} --backend ${browser_write_backend})
                set_tests_properties(test_browser_session_write_${browser_write_backend} PROPERTIES
                    LABELS "integration;auth" TIMEOUT 120 SKIP_RETURN_CODE 77)
            endforeach()
            foreach(ldaps_backend epoll io_uring)
                add_test(NAME test_ldaps_login_${ldaps_backend}
                    COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_ldaps_login.py
                        --server $<TARGET_FILE:rut> --source ${PROJECT_SOURCE_DIR}/examples/ldaps-login.rut
                        --testdata ${RUT_TLS_TESTDATA_DIR} --backend ${ldaps_backend})
                set_tests_properties(test_ldaps_login_${ldaps_backend} PROPERTIES
                    LABELS "integration;auth" TIMEOUT 180 SKIP_RETURN_CODE 77)
            endforeach()
            foreach(browser_exchange_backend epoll io_uring)
                add_test(NAME test_oidc_login_${browser_exchange_backend}
                    COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_oidc_login.py
                        --server $<TARGET_FILE:rut> --source ${PROJECT_SOURCE_DIR}/examples/oidc-login.rut
                        --testdata ${RUT_TLS_TESTDATA_DIR} --backend ${browser_exchange_backend})
                set_tests_properties(test_oidc_login_${browser_exchange_backend} PROPERTIES
                    LABELS "integration;auth;docker" TIMEOUT 240 SKIP_RETURN_CODE 77 RUN_SERIAL TRUE)
                add_test(NAME test_browser_session_boundaries_${browser_exchange_backend}
                    COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_browser_session_boundaries.py
                        --server $<TARGET_FILE:rut> --source ${PROJECT_SOURCE_DIR}/examples/browser-session-login.rut
                        --testdata ${RUT_TLS_TESTDATA_DIR} --backend ${browser_exchange_backend})
                set_tests_properties(test_browser_session_boundaries_${browser_exchange_backend} PROPERTIES
                    LABELS "integration;auth" TIMEOUT 180 SKIP_RETURN_CODE 77)
                add_test(NAME test_jwt_rs256_issue_live_${browser_exchange_backend}
                    COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_jwt_rs256_issue_live.py
                        --server $<TARGET_FILE:rut> --testdata ${RUT_TLS_TESTDATA_DIR}
                        --backend ${browser_exchange_backend})
                set_tests_properties(test_jwt_rs256_issue_live_${browser_exchange_backend} PROPERTIES
                    LABELS "integration;auth" TIMEOUT 180 SKIP_RETURN_CODE 77)
                add_test(NAME test_jwt_rs256_issue_live_${browser_exchange_backend}_O0
                    COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_jwt_rs256_issue_live.py
                        --server $<TARGET_FILE:rut> --testdata ${RUT_TLS_TESTDATA_DIR}
                        --backend ${browser_exchange_backend} --opt 0)
                set_tests_properties(test_jwt_rs256_issue_live_${browser_exchange_backend}_O0 PROPERTIES
                    LABELS "integration;auth" TIMEOUT 180 SKIP_RETURN_CODE 77)
                foreach(browser_profile local replicated)
                    set(browser_login_prefix test_browser_login)
                    set(browser_login_flags "")
                    if(browser_profile STREQUAL "replicated")
                        set(browser_login_prefix test_browser_login_replicated)
                        set(browser_login_flags --replicated)
                    endif()
                    set(browser_login_command
                        ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_browser_session_login.py
                        --server $<TARGET_FILE:rut> --source ${PROJECT_SOURCE_DIR}/examples/browser-session-login.rut
                        --testdata ${RUT_TLS_TESTDATA_DIR} --backend ${browser_exchange_backend} ${browser_login_flags})
                    add_test(NAME ${browser_login_prefix}_wire_${browser_exchange_backend}
                        COMMAND ${browser_login_command})
                    set_tests_properties(${browser_login_prefix}_wire_${browser_exchange_backend} PROPERTIES
                        LABELS "integration;auth" TIMEOUT 180 SKIP_RETURN_CODE 77)
                    if(browser_profile STREQUAL "local")
                        add_test(NAME test_browser_login_rotation_${browser_exchange_backend}
                            COMMAND ${browser_login_command} --live --rotation)
                        set_tests_properties(test_browser_login_rotation_${browser_exchange_backend} PROPERTIES
                            LABELS "integration;auth;docker" TIMEOUT 300 SKIP_RETURN_CODE 77 RUN_SERIAL TRUE)
                    endif()
                    add_test(NAME ${browser_login_prefix}_live_${browser_exchange_backend}
                        COMMAND ${browser_login_command} --live)
                    set_tests_properties(${browser_login_prefix}_live_${browser_exchange_backend} PROPERTIES
                        LABELS "integration;auth;docker" TIMEOUT 300 SKIP_RETURN_CODE 77 RUN_SERIAL TRUE)
                endforeach()
                add_test(NAME test_browser_session_exchange_${browser_exchange_backend}
                    COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_browser_session_exchange.py
                        --server $<TARGET_FILE:rut>
                        --source ${PROJECT_SOURCE_DIR}/examples/browser-session-exchange.rut
                        --testdata ${RUT_TLS_TESTDATA_DIR} --backend ${browser_exchange_backend})
                set_tests_properties(test_browser_session_exchange_${browser_exchange_backend} PROPERTIES
                    LABELS "integration;auth" TIMEOUT 120 SKIP_RETURN_CODE 77)
            endforeach()
            foreach(browser_revoke_backend epoll io_uring)
                add_test(NAME test_browser_session_revoke_${browser_revoke_backend}
                    COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_browser_session_revoke.py
                        --server $<TARGET_FILE:rut>
                        --source ${PROJECT_SOURCE_DIR}/examples/browser-session-revoke.rut
                        --testdata ${RUT_TLS_TESTDATA_DIR} --backend ${browser_revoke_backend})
                set_tests_properties(test_browser_session_revoke_${browser_revoke_backend} PROPERTIES
                    LABELS "integration;auth" TIMEOUT 120 SKIP_RETURN_CODE 77)
            endforeach()
            foreach(session_durable_backend epoll io_uring)
                foreach(replicated_opt 0 2)
                    add_test(NAME test_jwt_session_replicated_${session_durable_backend}_wire_tls_opt${replicated_opt}
                        COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_jwt_session_durable.py
                            --server $<TARGET_FILE:rut> --source ${PROJECT_SOURCE_DIR}/examples/jwt-session-replicated.rut
                            --testdata ${RUT_TLS_TESTDATA_DIR} --backend ${session_durable_backend}
                            --tls --replicated --opt ${replicated_opt})
                    set_tests_properties(test_jwt_session_replicated_${session_durable_backend}_wire_tls_opt${replicated_opt}
                        PROPERTIES LABELS "integration;auth" TIMEOUT 180 SKIP_RETURN_CODE 77)
                endforeach()
                add_test(NAME test_jwt_session_replicated_${session_durable_backend}_live_tls
                    COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_jwt_session_durable.py
                        --server $<TARGET_FILE:rut> --source ${PROJECT_SOURCE_DIR}/examples/jwt-session-replicated.rut
                        --testdata ${RUT_TLS_TESTDATA_DIR} --backend ${session_durable_backend} --tls --replicated --live)
                set_tests_properties(test_jwt_session_replicated_${session_durable_backend}_live_tls
                    PROPERTIES LABELS "integration;auth;docker" TIMEOUT 300 SKIP_RETURN_CODE 77 RUN_SERIAL TRUE)
                foreach(session_durable_opt 0 2)
                    add_test(NAME test_jwt_session_durable_${session_durable_backend}_opt${session_durable_opt}
                        COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_jwt_session_durable.py
                            --server $<TARGET_FILE:rut> --source ${PROJECT_SOURCE_DIR}/examples/jwt-session-auth.rut
                            --testdata ${RUT_TLS_TESTDATA_DIR} --backend ${session_durable_backend}
                            --opt ${session_durable_opt})
                    set_tests_properties(test_jwt_session_durable_${session_durable_backend}_opt${session_durable_opt} PROPERTIES
                        LABELS "integration;auth" TIMEOUT 180 SKIP_RETURN_CODE 77)
                endforeach()
                foreach(session_durable_mode wire_tls live_plain live_tls)
                    set(session_durable_flags)
                    if(session_durable_mode MATCHES "tls$")
                        list(APPEND session_durable_flags --tls)
                    endif()
                    if(session_durable_mode MATCHES "^live")
                        list(APPEND session_durable_flags --live)
                    endif()
                    add_test(NAME test_jwt_session_durable_${session_durable_backend}_${session_durable_mode}
                        COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_jwt_session_durable.py
                            --server $<TARGET_FILE:rut> --source ${PROJECT_SOURCE_DIR}/examples/jwt-session-auth.rut
                            --testdata ${RUT_TLS_TESTDATA_DIR} --backend ${session_durable_backend}
                            ${session_durable_flags})
                    set_tests_properties(test_jwt_session_durable_${session_durable_backend}_${session_durable_mode} PROPERTIES
                        LABELS "integration;auth" TIMEOUT 180 SKIP_RETURN_CODE 77)
                    if(session_durable_mode MATCHES "^live")
                        set_tests_properties(test_jwt_session_durable_${session_durable_backend}_${session_durable_mode} PROPERTIES
                            LABELS "integration;auth;docker" RUN_SERIAL TRUE)
                    endif()
                endforeach()
            endforeach()
            foreach(jwt_session_backend epoll io_uring)
                foreach(jwt_session_opt 0 2)
                    add_test(NAME test_jwt_sessions_${jwt_session_backend}_opt${jwt_session_opt}
                        COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_jwt_sessions.py
                            --server $<TARGET_FILE:rut>
                            --source ${PROJECT_SOURCE_DIR}/examples/jwt-session-auth.rut
                            --testdata ${RUT_TLS_TESTDATA_DIR}
                            --backend ${jwt_session_backend} --opt ${jwt_session_opt})
                    # GCC Debug CI completes opt0 in ~174s and hits the old
                    # 180s limit for opt2 and TLS under the same workload.
                    set_tests_properties(test_jwt_sessions_${jwt_session_backend}_opt${jwt_session_opt} PROPERTIES
                        LABELS "integration;auth" TIMEOUT 300 SKIP_RETURN_CODE 77)
                endforeach()
                add_test(NAME test_jwt_sessions_${jwt_session_backend}_tls
                    COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_jwt_sessions.py
                        --server $<TARGET_FILE:rut>
                        --source ${PROJECT_SOURCE_DIR}/examples/jwt-session-auth.rut
                        --testdata ${RUT_TLS_TESTDATA_DIR}
                        --backend ${jwt_session_backend} --opt 2 --tls)
                set_tests_properties(test_jwt_sessions_${jwt_session_backend}_tls PROPERTIES
                    LABELS "integration;auth" TIMEOUT 300 SKIP_RETURN_CODE 77)
            endforeach()
            foreach(password_backend epoll io_uring)
                add_test(NAME test_password_login_${password_backend}
                    COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_password_login.py
                        --server $<TARGET_FILE:rut>
                        --password-tool $<TARGET_FILE:rut-password>
                        --source ${PROJECT_SOURCE_DIR}/examples/password-jwt-login.rut
                        --testdata ${RUT_TLS_TESTDATA_DIR} --backend ${password_backend})
                set_tests_properties(test_password_login_${password_backend} PROPERTIES
                    LABELS "integration;auth" TIMEOUT 90 SKIP_RETURN_CODE 77)
            endforeach()
            foreach(es256_backend epoll io_uring)
                add_test(NAME test_es256_auth_${es256_backend}
                    COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_es256_auth.py
                        --server $<TARGET_FILE:rut>
                        --helper $<TARGET_FILE:test_jwt_es256>
                        --source ${PROJECT_SOURCE_DIR}/examples/jwt-es256-auth.rut
                        --testdata ${RUT_TLS_TESTDATA_DIR} --backend ${es256_backend})
                set_tests_properties(test_es256_auth_${es256_backend} PROPERTIES
                    LABELS "integration;auth" TIMEOUT 60 SKIP_RETURN_CODE 77)
            endforeach()
            foreach(jwt_client_backend epoll io_uring)
                add_test(NAME test_jwt_client_auth_${jwt_client_backend}
                    COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_jwt_client_auth.py
                        --server $<TARGET_FILE:rut>
                        --source ${PROJECT_SOURCE_DIR}/examples/jwt-client-auth.rut
                        --testdata ${RUT_TLS_TESTDATA_DIR} --backend ${jwt_client_backend})
                set_tests_properties(test_jwt_client_auth_${jwt_client_backend} PROPERTIES
                    LABELS "integration;auth" TIMEOUT 60 SKIP_RETURN_CODE 77)
            endforeach()
            foreach(mtls_consumer_backend epoll io_uring)
                add_test(NAME test_cas_validate_${mtls_consumer_backend}
                    COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_cas_validate.py
                        --server $<TARGET_FILE:rut> --source ${PROJECT_SOURCE_DIR}/examples/cas-validate.rut
                        --testdata ${RUT_TLS_TESTDATA_DIR} --backend ${mtls_consumer_backend})
                set_tests_properties(test_cas_validate_${mtls_consumer_backend} PROPERTIES
                    LABELS "integration;auth" TIMEOUT 90 SKIP_RETURN_CODE 77)
                add_test(NAME test_mtls_consumers_${mtls_consumer_backend}
                    COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_mtls_consumers.py
                        --server $<TARGET_FILE:rut>
                        --source ${PROJECT_SOURCE_DIR}/examples/mtls-consumers-auth.rut
                        --registry-source ${PROJECT_SOURCE_DIR}/examples/consumer-mtls-registry-auth.rut
                        --testdata ${RUT_TLS_TESTDATA_DIR} --backend ${mtls_consumer_backend})
                set_tests_properties(test_mtls_consumers_${mtls_consumer_backend} PROPERTIES
                    LABELS "integration;auth" TIMEOUT 60 SKIP_RETURN_CODE 77)
            endforeach()
            foreach(mtls_deny_backend epoll io_uring)
                add_test(NAME test_mtls_deny_${mtls_deny_backend}
                    COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_mtls_deny.py
                        --server $<TARGET_FILE:rut>
                        --source ${PROJECT_SOURCE_DIR}/examples/consumer-mtls-deny-auth.rut
                        --testdata ${RUT_TLS_TESTDATA_DIR} --backend ${mtls_deny_backend})
                set_tests_properties(test_mtls_deny_${mtls_deny_backend} PROPERTIES
                    LABELS "integration;auth" TIMEOUT 60 SKIP_RETURN_CODE 77)
            endforeach()
            foreach(mtls_rotation_backend epoll io_uring)
                add_test(NAME test_mtls_rotation_${mtls_rotation_backend}
                    COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_mtls_rotation.py
                        --server $<TARGET_FILE:rut>
                        --source ${PROJECT_SOURCE_DIR}/examples/mtls-rotating-auth.rut
                        --testdata ${RUT_TLS_TESTDATA_DIR} --backend ${mtls_rotation_backend})
                set_tests_properties(test_mtls_rotation_${mtls_rotation_backend} PROPERTIES
                    LABELS "integration;auth" TIMEOUT 60 SKIP_RETURN_CODE 77)
            endforeach()
        endif()
        add_test(NAME test_native_protocol
            COMMAND ${Python3_EXECUTABLE} ${PROJECT_SOURCE_DIR}/scripts/test_native_protocol.py
                --server $<TARGET_FILE:rut> --compiler $<TARGET_FILE:rut-compile>
                --websocket-enabled $<BOOL:${RUT_ENABLE_WEBSOCKET}>)
        set_tests_properties(test_native_protocol PROPERTIES LABELS "unit;jit" TIMEOUT 30)
    endif()

    # Exercise the same reusable loader library linked by rut and SourceTarget.
    add_executable(test_serve_loader test_serve_loader.cc)
    target_compile_definitions(test_serve_loader PRIVATE RUT_TEST_URING_DISPATCH=1)
    target_link_libraries(test_serve_loader rut_loader rut_nginx)
    target_include_directories(test_serve_loader PRIVATE
        ${PROJECT_SOURCE_DIR}/include
        ${PROJECT_SOURCE_DIR}/testing
        ${LLVM_INCLUDE_DIRS}
    )
    target_compile_definitions(test_serve_loader PRIVATE ${RUT_LLVM_DEFINITIONS} RUT_ENABLE_JIT=1)
    add_test(NAME test_serve_loader COMMAND test_serve_loader)
    set_tests_properties(test_serve_loader PROPERTIES LABELS "unit;jit" TIMEOUT 240)
endif()

add_executable(test_traffic_capture
    test_traffic_capture.cc
)
target_link_libraries(test_traffic_capture rut_test_fault rut_runtime Threads::Threads)
target_include_directories(test_traffic_capture PRIVATE
    ${PROJECT_SOURCE_DIR}/include
    ${PROJECT_SOURCE_DIR}/testing
    ${CMAKE_CURRENT_SOURCE_DIR}
)
add_test(NAME test_traffic_capture COMMAND test_traffic_capture)
set_tests_properties(test_traffic_capture PROPERTIES LABELS "unit")

add_executable(test_traffic_replay
    test_traffic_replay.cc
)
target_link_libraries(test_traffic_replay rut_test_fault rut_runtime rut_harness_core)
target_include_directories(test_traffic_replay PRIVATE
    ${PROJECT_SOURCE_DIR}/include
    ${PROJECT_SOURCE_DIR}/testing
    ${CMAKE_CURRENT_SOURCE_DIR}
)
add_test(NAME test_traffic_replay COMMAND test_traffic_replay)
set_tests_properties(test_traffic_replay PROPERTIES LABELS "unit")

add_executable(test_sim test_sim.cc)
target_link_libraries(test_sim rut_runtime Threads::Threads)
target_include_directories(test_sim PRIVATE
    ${PROJECT_SOURCE_DIR}/include
    ${PROJECT_SOURCE_DIR}/testing
    ${CMAKE_CURRENT_SOURCE_DIR}
)
add_test(NAME test_sim COMMAND test_sim)
set_tests_properties(test_sim PROPERTIES LABELS "integration;sim")

add_executable(test_harness test_harness.cc)
target_link_libraries(test_harness rut_harness_core)
target_include_directories(test_harness PRIVATE
    ${PROJECT_SOURCE_DIR}/include
    ${PROJECT_SOURCE_DIR}/testing
    ${CMAKE_CURRENT_SOURCE_DIR}
)
add_test(NAME test_harness COMMAND test_harness)
set_tests_properties(test_harness PROPERTIES LABELS "unit;harness")

if(RUT_ENABLE_JIT)
    target_link_libraries(test_harness rut_test_fault)
    target_link_libraries(test_harness rut_harness_runtime)
    target_include_directories(test_harness PRIVATE ${LLVM_INCLUDE_DIRS})
    target_compile_definitions(test_harness PRIVATE
        RUT_ENABLE_JIT_TESTS=1
        ${RUT_LLVM_DEFINITIONS}
    )
else()
    target_compile_definitions(test_harness PRIVATE RUT_ENABLE_JIT_TESTS=0)
endif()

if(RUT_ENABLE_JIT)
    add_executable(test_simulate_engine test_simulate_engine.cc)
    add_dependencies(test_simulate_engine rut-simulate)
    target_link_libraries(test_simulate_engine rut_simulate)
    target_include_directories(test_simulate_engine PRIVATE
        ${PROJECT_SOURCE_DIR}/include
        ${PROJECT_SOURCE_DIR}/testing
        ${LLVM_INCLUDE_DIRS}
    )
    target_compile_definitions(test_simulate_engine PRIVATE ${RUT_LLVM_DEFINITIONS})
    target_compile_definitions(test_simulate_engine PRIVATE
        RUT_SIMULATE_BIN_PATH="$<TARGET_FILE:rut-simulate>"
    )
    add_test(NAME test_simulate_engine COMMAND test_simulate_engine)
    set_tests_properties(test_simulate_engine PROPERTIES LABELS "unit;sim;jit")
endif()

if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    add_test(NAME test_timer_model_manifest
        COMMAND ${Python3_EXECUTABLE} ${PROJECT_SOURCE_DIR}/scripts/check_timer_model.py --check-only)
    set_tests_properties(test_timer_model_manifest PROPERTIES LABELS "unit;model")
endif()

add_test(NAME test_upstream_retirement_model_manifest
    COMMAND ${Python3_EXECUTABLE} ${PROJECT_SOURCE_DIR}/scripts/check_upstream_retirement_model.py
            --check-only)
set_tests_properties(test_upstream_retirement_model_manifest PROPERTIES LABELS "unit;model")

add_test(
    NAME test_runtime_state_model
    COMMAND ${Python3_EXECUTABLE} ${PROJECT_SOURCE_DIR}/scripts/check_runtime_state_model.py
)
set_tests_properties(test_runtime_state_model PROPERTIES LABELS "unit;model")
add_test(NAME test_wait_scheduler_manifest
    COMMAND ${Python3_EXECUTABLE} ${PROJECT_SOURCE_DIR}/scripts/check_wait_scheduler_model.py --check-only)
set_tests_properties(test_wait_scheduler_manifest PROPERTIES LABELS "unit;model")


add_executable(test_string_ops test_string_ops.cc)
target_link_libraries(test_string_ops rut_runtime)
target_include_directories(test_string_ops PRIVATE ${PROJECT_SOURCE_DIR}/testing)
add_test(NAME test_string_ops COMMAND test_string_ops)
set_tests_properties(test_string_ops PROPERTIES LABELS "unit")

# Bounded owned string fields share the existing runtime arena.
add_executable(test_string_split test_string_split.cc)
target_link_libraries(test_string_split rut_runtime)
target_include_directories(test_string_split PRIVATE ${PROJECT_SOURCE_DIR}/include ${PROJECT_SOURCE_DIR}/testing)
add_test(NAME test_string_split COMMAND test_string_split)
set_tests_properties(test_string_split PROPERTIES LABELS "unit")

# Strict decimal parser has no LLVM or external-library dependencies.
add_executable(test_parse_integer test_parse_integer.cc ${PROJECT_SOURCE_DIR}/src/placement_new.cc)
target_link_libraries(test_parse_integer PRIVATE rut_integer_parser)
target_include_directories(test_parse_integer PRIVATE ${PROJECT_SOURCE_DIR}/include ${PROJECT_SOURCE_DIR}/testing)
add_test(NAME test_parse_integer COMMAND test_parse_integer)
# Debug builds take longer to scan the integer cases above the 32-bit length limit.
# The wide leading-zero case scans more than 4 GiB in the Debug build.
set_tests_properties(test_parse_integer PROPERTIES LABELS "unit" TIMEOUT 480)

# Strict IPv4 parser; no LLVM dependency.
add_executable(test_parse_ip test_parse_ip.cc)
target_include_directories(test_parse_ip PRIVATE ${PROJECT_SOURCE_DIR}/include ${PROJECT_SOURCE_DIR}/testing)
add_test(NAME test_parse_ip COMMAND test_parse_ip)
set_tests_properties(test_parse_ip PROPERTIES LABELS "unit")

# Portable signed decimal formatter; no LLVM dependency.
add_executable(test_format_integer test_format_integer.cc)
target_include_directories(test_format_integer PRIVATE ${PROJECT_SOURCE_DIR}/include ${PROJECT_SOURCE_DIR}/testing)
add_test(NAME test_format_integer COMMAND test_format_integer)
set_tests_properties(test_format_integer PROPERTIES LABELS "unit")

# Invocation-owned typed collection storage has no LLVM dependency.
add_executable(test_collected_values test_collected_values.cc)
target_link_libraries(test_collected_values rut_runtime)
target_include_directories(test_collected_values PRIVATE ${PROJECT_SOURCE_DIR}/include ${PROJECT_SOURCE_DIR}/testing)
add_test(NAME test_collected_values COMMAND test_collected_values)
set_tests_properties(test_collected_values PROPERTIES LABELS "unit")

# JSON core has no LLVM, TLS, allocation or external-library dependencies.
add_executable(test_json test_json.cc)
target_include_directories(test_json PRIVATE ${PROJECT_SOURCE_DIR}/include ${PROJECT_SOURCE_DIR}/testing)
add_test(NAME test_json COMMAND test_json)
set_tests_properties(test_json PROPERTIES LABELS "unit")
if(RUT_ENABLE_JIT)
    add_executable(test_json_network test_json_network.cc ${PROJECT_SOURCE_DIR}/src/placement_new.cc)
    target_include_directories(test_json_network PRIVATE ${PROJECT_SOURCE_DIR}/include ${PROJECT_SOURCE_DIR}/testing)
    target_link_libraries(test_json_network PRIVATE rut_jit rut_compiler rut_test_fault)
    add_test(NAME test_json_network COMMAND test_json_network)
    set_tests_properties(test_json_network PROPERTIES LABELS "unit" RUN_SERIAL TRUE)
endif()

if(APPLE)
    include(macos.cmake)
elseif(RUT_ENABLE_JIT)
    add_custom_target(check
        COMMAND ${YIELD_CONTRACT_BUILD_TEST}
        COMMAND ${Python3_EXECUTABLE} ${PROJECT_SOURCE_DIR}/scripts/check_runtime_state_model.py
        COMMAND ${Python3_EXECUTABLE} ${PROJECT_SOURCE_DIR}/scripts/check_wait_scheduler_model.py --check-only
        COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_routing_corpus.py
        COMMAND $<TARGET_FILE:test_network>
        ${HEALTH_PROBE_CHECK_COMMAND}
        COMMAND $<TARGET_FILE:test_h2_failover>
        COMMAND $<TARGET_FILE:test_wait_scheduler>
        COMMAND ${TIMER_MODEL_CHECK_COMMAND}
        COMMAND ${Python3_EXECUTABLE} ${PROJECT_SOURCE_DIR}/scripts/check_timer_model.py --check-only
        COMMAND $<TARGET_FILE:test_ws_shutdown_deadline>
        COMMAND $<TARGET_FILE:test_ws_lifecycle>
        COMMAND $<TARGET_FILE:test_ws_bulk>
        COMMAND $<TARGET_FILE:test_ws_deflate>
        COMMAND $<TARGET_FILE:test_ws_extensions>
        COMMAND $<TARGET_FILE:test_integration>
        COMMAND $<TARGET_FILE:test_h1_tls_upstream>
        COMMAND $<TARGET_FILE:test_arena>
        COMMAND $<TARGET_FILE:test_linear_lease>
        COMMAND $<TARGET_FILE:test_pool_handle>
        COMMAND $<TARGET_FILE:test_flight_ledger>
        COMMAND $<TARGET_FILE:test_buf_span>
        ${BORROW_COMPILE_COMMAND}
        ${LINEAR_LEASE_COMPILE_FAIL_COMMAND}
        ${FLIGHT_LEDGER_COMPILE_FAIL_COMMAND}
        COMMAND $<TARGET_FILE:test_expected>
        COMMAND $<TARGET_FILE:test_http_parser>
        COMMAND $<TARGET_FILE:test_http_parser_diff>
        COMMAND $<TARGET_FILE:test_http2>
        COMMAND $<TARGET_FILE:test_hpack>
        COMMAND $<TARGET_FILE:test_hpack_diff>
        COMMAND $<TARGET_FILE:test_http2_diff>
        COMMAND $<TARGET_FILE:test_http2_conn>
        ${CHECK_GRPC_COMMAND}
        COMMAND $<TARGET_FILE:test_grpc_web>
        COMMAND $<TARGET_FILE:test_grpc_json>
        COMMAND $<TARGET_FILE:test_unique_ptr>
        COMMAND $<TARGET_FILE:test_buffer>
        COMMAND $<TARGET_FILE:test_cache_table>
        COMMAND $<TARGET_FILE:test_lru_table>
        COMMAND $<TARGET_FILE:test_hash_table>
        COMMAND $<TARGET_FILE:test_gauge_table>
        COMMAND $<TARGET_FILE:test_cidr_set>
        COMMAND $<TARGET_FILE:test_jwt_claims>
        COMMAND $<TARGET_FILE:test_consumer_registry>
        COMMAND $<TARGET_FILE:test_remote_jwks_metadata>
        COMMAND $<TARGET_FILE:test_jwt_hs256_issue>
        COMMAND $<TARGET_FILE:test_compiler_node_pool>
        COMMAND $<TARGET_FILE:test_auth_forwarding>

        COMMAND $<TARGET_FILE:test_http_tokens>
        COMMAND $<TARGET_FILE:test_http_cache>
        COMMAND $<TARGET_FILE:test_hash>
        COMMAND $<TARGET_FILE:test_crypto_c>
        COMMAND $<TARGET_FILE:test_crypto_digest_c>
        COMMAND $<TARGET_FILE:test_crypto_rsa_core_c>
        COMMAND $<TARGET_FILE:test_dns>
        COMMAND $<TARGET_FILE:test_https_fetch>
        COMMAND $<TARGET_FILE:test_jwt_es256>
        COMMAND $<TARGET_FILE:test_ec_public_key>
        COMMAND $<TARGET_FILE:test_jwt_rs256>
        COMMAND $<TARGET_FILE:test_rsa_verify>
        COMMAND $<TARGET_FILE:test_public_key>
        COMMAND $<TARGET_FILE:test_webhook>
        COMMAND $<TARGET_FILE:test_auth>
        COMMAND $<TARGET_FILE:test_types>
        COMMAND $<TARGET_FILE:test_modular_int>
        COMMAND $<TARGET_FILE:test_utf8>
        COMMAND $<TARGET_FILE:test_rir>
        COMMAND $<TARGET_FILE:test_concurrency_verifier>
        COMMAND $<TARGET_FILE:test_frontend>
        COMMAND $<TARGET_FILE:test_nginx_parser>
        COMMAND $<TARGET_FILE:test_envoy_parser>
        COMMAND $<TARGET_FILE:test_envoy_convert> $<TARGET_FILE:rut-envoy-convert>
        COMMAND $<TARGET_FILE:test_drain>
        COMMAND $<TARGET_FILE:test_peak_ewma>
        COMMAND $<TARGET_FILE:test_access_log>
        COMMAND $<TARGET_FILE:test_metrics>
        COMMAND $<TARGET_FILE:test_debug>
        COMMAND $<TARGET_FILE:test_fault_injection>
        COMMAND $<TARGET_FILE:test_chunked_parser>
        COMMAND $<TARGET_FILE:test_shard_control>
        COMMAND $<TARGET_FILE:test_hotload_controller>
        COMMAND $<TARGET_FILE:test_jit>
        COMMAND $<TARGET_FILE:test_routing_properties>
        COMMAND $<TARGET_FILE:test_jwt_group_policies>
        COMMAND $<TARGET_FILE:test_serve_loader>
        COMMAND $<TARGET_FILE:test_traffic_capture>
        COMMAND $<TARGET_FILE:test_traffic_replay>
        COMMAND $<TARGET_FILE:test_sim>
        COMMAND $<TARGET_FILE:test_simulate_engine>
        COMMAND $<TARGET_FILE:test_harness>
        COMMAND $<TARGET_FILE:test_route_trie>
        COMMAND $<TARGET_FILE:test_route_art>
        COMMAND $<TARGET_FILE:test_route_select>
        COMMAND $<TARGET_FILE:test_target_transform>
        COMMAND $<TARGET_FILE:test_regex_capture>
        COMMAND $<TARGET_FILE:test_redirect_policy>
        COMMAND $<TARGET_FILE:test_iouring_idle_trim>
        COMMAND $<TARGET_FILE:test_splice>
        COMMAND $<TARGET_FILE:test_uuid>
        COMMAND $<TARGET_FILE:test_format_integer>
        COMMAND $<TARGET_FILE:test_string_ops>
        COMMAND $<TARGET_FILE:test_string_split>
        COMMAND $<TARGET_FILE:test_parse_integer>
        COMMAND $<TARGET_FILE:test_collected_values>
        COMMAND $<TARGET_FILE:test_json>
        COMMAND $<TARGET_FILE:test_json_network>
        DEPENDS test_network test_h2_failover ${HEALTH_PROBE_CHECK_DEPENDS} test_wait_scheduler ${TIMER_MODEL_CHECK_DEPENDS} test_ws_shutdown_deadline test_ws_lifecycle test_integration test_h1_tls_upstream test_arena test_linear_lease test_pool_handle test_flight_ledger test_buf_span test_expected test_http_parser test_http_parser_diff test_http2 test_hpack test_hpack_diff test_http2_diff test_http2_conn test_grpc_web test_grpc_json ${CHECK_GRPC_DEPENDS} test_chunked_parser test_unique_ptr test_buffer test_cache_table test_hash_table test_gauge_table test_cidr_set test_jwt_claims test_jwt_hs256_issue test_compiler_node_pool test_auth_forwarding test_http_tokens test_http_cache test_auth test_webhook test_hash test_crypto_c test_crypto_digest_c test_crypto_rsa_core_c test_dns test_https_fetch test_jwt_rs256 test_jwt_es256 test_es256_access_token_signer test_ec_public_key test_rsa_verify test_public_key test_types test_modular_int test_utf8 test_rir test_concurrency_verifier test_frontend test_nginx_parser test_envoy_parser test_envoy_convert test_drain test_peak_ewma test_access_log test_metrics test_debug test_fault_injection test_shard_control test_hotload_controller test_jit test_jwt_group_policies test_serve_loader test_traffic_capture test_traffic_replay test_sim rut-simulate test_simulate_engine test_harness test_route_trie test_route_art test_route_select test_target_transform test_redirect_policy test_iouring_idle_trim test_splice test_string_ops test_string_split test_parse_integer test_format_integer test_collected_values test_json test_json_network test_ws_bulk test_ws_deflate test_ws_extensions test_consumer_registry test_remote_jwks_metadata test_routing_properties test_regex_capture test_lru_table
        COMMENT "Running all tests..."
    )
else()
    set(CHECK_GRPC_COMMAND)
    set(CHECK_GRPC_DEPENDS)
    if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
        set(CHECK_GRPC_COMMAND COMMAND $<TARGET_FILE:test_grpc_proxy>)
        set(CHECK_GRPC_DEPENDS test_grpc_proxy)
    endif()
    add_custom_target(check
        COMMAND ${YIELD_CONTRACT_BUILD_TEST}
        COMMAND ${Python3_EXECUTABLE} ${PROJECT_SOURCE_DIR}/scripts/check_runtime_state_model.py
        COMMAND ${Python3_EXECUTABLE} ${PROJECT_SOURCE_DIR}/scripts/check_wait_scheduler_model.py --check-only
        COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_routing_corpus.py
        COMMAND $<TARGET_FILE:test_network>
        ${HEALTH_PROBE_CHECK_COMMAND}
        COMMAND $<TARGET_FILE:test_h2_failover>
        COMMAND $<TARGET_FILE:test_wait_scheduler>
        COMMAND ${TIMER_MODEL_CHECK_COMMAND}
        COMMAND ${Python3_EXECUTABLE} ${PROJECT_SOURCE_DIR}/scripts/check_timer_model.py --check-only
        COMMAND $<TARGET_FILE:test_ws_shutdown_deadline>
        COMMAND $<TARGET_FILE:test_ws_lifecycle>
        COMMAND $<TARGET_FILE:test_ws_bulk>
        COMMAND $<TARGET_FILE:test_ws_deflate>
        COMMAND $<TARGET_FILE:test_ws_extensions>
        COMMAND $<TARGET_FILE:test_integration>
        COMMAND $<TARGET_FILE:test_h1_tls_upstream>
        COMMAND $<TARGET_FILE:test_arena>
        COMMAND $<TARGET_FILE:test_linear_lease>
        COMMAND $<TARGET_FILE:test_pool_handle>
        COMMAND $<TARGET_FILE:test_flight_ledger>
        COMMAND $<TARGET_FILE:test_buf_span>
        ${BORROW_COMPILE_COMMAND}
        ${LINEAR_LEASE_COMPILE_FAIL_COMMAND}
        ${FLIGHT_LEDGER_COMPILE_FAIL_COMMAND}
        COMMAND $<TARGET_FILE:test_expected>
        COMMAND $<TARGET_FILE:test_http_parser>
        COMMAND $<TARGET_FILE:test_http_parser_diff>
        COMMAND $<TARGET_FILE:test_http2>
        COMMAND $<TARGET_FILE:test_hpack>
        COMMAND $<TARGET_FILE:test_hpack_diff>
        COMMAND $<TARGET_FILE:test_http2_diff>
        COMMAND $<TARGET_FILE:test_http2_conn>
        ${CHECK_GRPC_COMMAND}
        COMMAND $<TARGET_FILE:test_grpc_web>
        COMMAND $<TARGET_FILE:test_grpc_json>
        COMMAND $<TARGET_FILE:test_unique_ptr>
        COMMAND $<TARGET_FILE:test_buffer>
        COMMAND $<TARGET_FILE:test_cache_table>
        COMMAND $<TARGET_FILE:test_lru_table>
        COMMAND $<TARGET_FILE:test_hash_table>
        COMMAND $<TARGET_FILE:test_gauge_table>
        COMMAND $<TARGET_FILE:test_cidr_set>
        COMMAND $<TARGET_FILE:test_jwt_claims>
        COMMAND $<TARGET_FILE:test_consumer_registry>
        COMMAND $<TARGET_FILE:test_remote_jwks_metadata>
        COMMAND $<TARGET_FILE:test_jwt_hs256_issue>
        COMMAND $<TARGET_FILE:test_compiler_node_pool>
        COMMAND $<TARGET_FILE:test_auth_forwarding>

        COMMAND $<TARGET_FILE:test_http_tokens>
        COMMAND $<TARGET_FILE:test_http_cache>
        COMMAND $<TARGET_FILE:test_hash>
        COMMAND $<TARGET_FILE:test_crypto_c>
        COMMAND $<TARGET_FILE:test_crypto_digest_c>
        COMMAND $<TARGET_FILE:test_crypto_rsa_core_c>
        COMMAND $<TARGET_FILE:test_dns>
        COMMAND $<TARGET_FILE:test_https_fetch>
        COMMAND $<TARGET_FILE:test_jwt_es256>
        COMMAND $<TARGET_FILE:test_ec_public_key>
        COMMAND $<TARGET_FILE:test_jwt_rs256>
        COMMAND $<TARGET_FILE:test_rsa_verify>
        COMMAND $<TARGET_FILE:test_public_key>
        COMMAND $<TARGET_FILE:test_webhook>
        COMMAND $<TARGET_FILE:test_auth>
        COMMAND $<TARGET_FILE:test_types>
        COMMAND $<TARGET_FILE:test_modular_int>
        COMMAND $<TARGET_FILE:test_utf8>
        COMMAND $<TARGET_FILE:test_rir>
        COMMAND $<TARGET_FILE:test_concurrency_verifier>
        COMMAND $<TARGET_FILE:test_frontend>
        COMMAND $<TARGET_FILE:test_nginx_parser>
        COMMAND $<TARGET_FILE:test_envoy_parser>
        COMMAND $<TARGET_FILE:test_envoy_convert> $<TARGET_FILE:rut-envoy-convert>
        COMMAND $<TARGET_FILE:test_drain>
        COMMAND $<TARGET_FILE:test_peak_ewma>
        COMMAND $<TARGET_FILE:test_access_log>
        COMMAND $<TARGET_FILE:test_metrics>
        COMMAND $<TARGET_FILE:test_debug>
        COMMAND $<TARGET_FILE:test_fault_injection>
        COMMAND $<TARGET_FILE:test_chunked_parser>
        COMMAND $<TARGET_FILE:test_shard_control>
        COMMAND $<TARGET_FILE:test_hotload_controller>
        COMMAND $<TARGET_FILE:test_traffic_capture>
        COMMAND $<TARGET_FILE:test_traffic_replay>
        COMMAND $<TARGET_FILE:test_sim>
        COMMAND $<TARGET_FILE:test_harness>
        COMMAND $<TARGET_FILE:test_route_trie>
        COMMAND $<TARGET_FILE:test_route_art>
        COMMAND $<TARGET_FILE:test_route_select>
        COMMAND $<TARGET_FILE:test_target_transform>
        COMMAND $<TARGET_FILE:test_regex_capture>
        COMMAND $<TARGET_FILE:test_redirect_policy>
        COMMAND $<TARGET_FILE:test_iouring_idle_trim>
        COMMAND $<TARGET_FILE:test_splice>
        COMMAND $<TARGET_FILE:test_uuid>
        COMMAND $<TARGET_FILE:test_format_integer>
        COMMAND $<TARGET_FILE:test_string_ops>
        COMMAND $<TARGET_FILE:test_string_split>
        COMMAND $<TARGET_FILE:test_parse_integer>
        COMMAND $<TARGET_FILE:test_collected_values>
        COMMAND $<TARGET_FILE:test_json>
        DEPENDS test_network test_h2_failover ${HEALTH_PROBE_CHECK_DEPENDS} test_wait_scheduler ${TIMER_MODEL_CHECK_DEPENDS} test_ws_shutdown_deadline test_ws_lifecycle test_integration test_h1_tls_upstream test_arena test_linear_lease test_pool_handle test_flight_ledger test_buf_span test_expected test_http_parser test_http_parser_diff test_http2 test_hpack test_hpack_diff test_http2_diff test_http2_conn test_grpc_web test_grpc_json ${CHECK_GRPC_DEPENDS} test_chunked_parser test_unique_ptr test_buffer test_cache_table test_hash_table test_jwt_claims test_jwt_hs256_issue test_compiler_node_pool test_auth_forwarding test_http_tokens test_http_cache test_auth test_webhook test_hash test_crypto_c test_crypto_digest_c test_crypto_rsa_core_c test_dns test_https_fetch test_jwt_rs256 test_jwt_es256 test_es256_access_token_signer test_ec_public_key test_rsa_verify test_public_key test_types test_modular_int test_utf8 test_rir test_concurrency_verifier test_frontend test_nginx_parser test_envoy_parser test_envoy_convert test_drain test_peak_ewma test_access_log test_metrics test_debug test_fault_injection test_shard_control test_hotload_controller test_traffic_capture test_traffic_replay test_sim test_harness test_route_trie test_route_art test_route_select test_target_transform test_redirect_policy test_iouring_idle_trim test_splice test_string_ops test_string_split test_parse_integer test_format_integer test_collected_values test_json test_ws_bulk test_ws_deflate test_ws_extensions test_consumer_registry test_remote_jwks_metadata test_regex_capture test_lru_table
        COMMENT "Running non-JIT tests..."
    )
endif()

if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
add_test(NAME test_cli_backend
    COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_cli_backend.py $<TARGET_FILE:rut>)
set_tests_properties(test_cli_backend PROPERTIES LABELS "cli" RUN_SERIAL TRUE TIMEOUT 45)
endif()

if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND RUT_ENABLE_JIT)
    foreach(syslog_backend epoll io_uring)
        add_test(NAME test_cli_access_log_syslog_${syslog_backend}
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_cli_access_log_syslog.py
                $<TARGET_FILE:rut> ${syslog_backend})
        set_tests_properties(test_cli_access_log_syslog_${syslog_backend} PROPERTIES
            LABELS "cli;access-log" TIMEOUT 45 SKIP_RETURN_CODE 77)
    endforeach()
    add_test(NAME test_cli_access_log_host
        COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_cli_access_log_host.py
                $<TARGET_FILE:rut>)
    set_tests_properties(test_cli_access_log_host PROPERTIES
        LABELS "cli;access-log" RUN_SERIAL TRUE TIMEOUT 45)
    add_test(NAME test_workload_handler_epoll
        COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_workload_handler.py
                $<TARGET_FILE:rut> epoll)
    set_tests_properties(test_workload_handler_epoll PROPERTIES
        LABELS "cli;compiler;runtime" RUN_SERIAL TRUE TIMEOUT 45)
    add_test(NAME test_workload_handler_iouring
        COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_workload_handler.py
                $<TARGET_FILE:rut> io_uring)
    set_tests_properties(test_workload_handler_iouring PROPERTIES
        LABELS "cli;compiler;runtime" RUN_SERIAL TRUE TIMEOUT 45)
endif()

# Verify rutlang-ai/simdjson (safecpp fork) allocator hooks, recovery, and zero
# libstdc++ / C++ runtime symbol imports (no stubs).
add_executable(test_simdjson_allocator_probe simdjson/allocator_probe.cc)
target_link_libraries(test_simdjson_allocator_probe PRIVATE rut_simdjson)
target_compile_options(test_simdjson_allocator_probe PRIVATE
    -fno-exceptions -fno-rtti -fno-threadsafe-statics
    -fno-unwind-tables -fno-asynchronous-unwind-tables
    -Wno-switch-enum -Wno-pedantic)
if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND NOT RUT_SANITIZE)
    target_link_options(test_simdjson_allocator_probe PRIVATE -nostdlib++)
endif()
add_test(NAME test_simdjson_allocator_probe COMMAND test_simdjson_allocator_probe)
set_tests_properties(test_simdjson_allocator_probe PROPERTIES LABELS "unit")
if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND NOT RUT_SANITIZE)
    add_test(NAME test_simdjson_no_cxx_dependencies
        COMMAND ${CMAKE_COMMAND}
            -DREADELF=${CMAKE_READELF}
            -DNM=${CMAKE_NM}
            -DRUT_BINARY=$<TARGET_FILE:test_simdjson_allocator_probe>
            -P ${CMAKE_CURRENT_SOURCE_DIR}/check_runtime_cxx_deps.cmake)
    set_tests_properties(test_simdjson_no_cxx_dependencies PROPERTIES LABELS "unit")
endif()

if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    add_executable(test_grpc_proxy test_grpc_proxy.cc)
    target_include_directories(test_grpc_proxy PRIVATE ${PROJECT_SOURCE_DIR}/testing)
    target_link_libraries(test_grpc_proxy rut_runtime nghttp2_ref)
    target_compile_definitions(test_grpc_proxy PRIVATE RUT_GRPC_FIXTURES="${CMAKE_CURRENT_SOURCE_DIR}/fixtures")
    if(RUT_ENABLE_JIT)
        target_link_libraries(test_grpc_proxy rut_loader)
        target_compile_definitions(test_grpc_proxy PRIVATE RUT_GRPC_JIT=1)
    endif()
    add_test(NAME test_grpc_proxy COMMAND test_grpc_proxy)
    # Debug runs exercise multiple TLS and mTLS configurations on both backends.
    set_tests_properties(test_grpc_proxy PROPERTIES LABELS "network" RUN_SERIAL TRUE TIMEOUT 120)

    if(RUT_ENABLE_JIT AND RUT_ENABLE_WEBSOCKET)
        # Exercise the same wire scenarios using source-free native artifacts.
        # This serving harness links the native loader, without the JIT/LLVM.
        add_executable(test_http2_websocket_native test_grpc_proxy.cc)
        target_include_directories(test_http2_websocket_native PRIVATE ${PROJECT_SOURCE_DIR}/testing)
        target_link_libraries(test_http2_websocket_native rut_native_loader nghttp2_ref)
        target_compile_definitions(test_http2_websocket_native PRIVATE
            RUT_GRPC_NATIVE=1 RUT_GRPC_JIT=0
            RUT_GRPC_FIXTURES="${CMAKE_CURRENT_SOURCE_DIR}/fixtures")
        set_target_properties(test_http2_websocket_native PROPERTIES
            RUNTIME_OUTPUT_DIRECTORY "${PROJECT_BINARY_DIR}/src" ENABLE_EXPORTS ON)
        add_dependencies(test_http2_websocket_native rut-compile)
        add_test(NAME test_http2_websocket_native
            COMMAND test_http2_websocket_native --filter=http2_websocket)
        set_tests_properties(test_http2_websocket_native PROPERTIES
            LABELS "network;native" TIMEOUT 60)
    endif()
endif()

# UUID formatting and entropy failure semantics have no LLVM/TLS dependencies.
add_executable(test_uuid test_uuid.cc)
target_include_directories(test_uuid PRIVATE ${PROJECT_SOURCE_DIR}/include ${PROJECT_SOURCE_DIR}/testing)
add_test(NAME test_uuid COMMAND test_uuid)
set_tests_properties(test_uuid PROPERTIES LABELS "unit")
if(TARGET check)
    add_dependencies(check test_uuid)
endif()

if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND RUT_ENABLE_JIT)
    foreach(backend IN ITEMS epoll io_uring)
        add_test(NAME test_cli_timer_${backend}
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_cli_timer.py
                    $<TARGET_FILE:rut> ${backend})
        set_tests_properties(test_cli_timer_${backend} PROPERTIES
            LABELS "cli;compiler;network" TIMEOUT 30 SKIP_RETURN_CODE 77)
        add_test(NAME test_cli_notify_${backend}
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_cli_notify.py
                    $<TARGET_FILE:rut> ${backend})
        set_tests_properties(test_cli_notify_${backend} PROPERTIES
            LABELS "cli;compiler;network" TIMEOUT 30 SKIP_RETURN_CODE 77)
    endforeach()
endif()

if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND RUT_ENABLE_JIT)
    foreach(backend IN ITEMS epoll io_uring)
        add_test(NAME test_cli_http_cache_capacity_${backend}
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_cli_http_cache_capacity.py
                    $<TARGET_FILE:rut> ${backend})
        set_tests_properties(test_cli_http_cache_capacity_${backend} PROPERTIES
            LABELS "cli;http-cache;network" RUN_SERIAL TRUE TIMEOUT 60 SKIP_RETURN_CODE 77)
        add_test(NAME test_cli_http_cache_${backend}
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_cli_http_cache.py
                    $<TARGET_FILE:rut> ${backend})
        set_tests_properties(test_cli_http_cache_${backend} PROPERTIES
            LABELS "cli;http-cache;network" RUN_SERIAL TRUE TIMEOUT 45 SKIP_RETURN_CODE 77)
    endforeach()
endif()

if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND RUT_ENABLE_JIT AND Python3_Interpreter_FOUND)
    foreach(backend IN ITEMS epoll io_uring)
        add_test(NAME test_proxy_poisoning_e2e_${backend}
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_proxy_poisoning_e2e.py
                    $<TARGET_FILE:rut> ${backend})
        set_tests_properties(test_proxy_poisoning_e2e_${backend} PROPERTIES
            LABELS "integration;network" RUN_SERIAL TRUE TIMEOUT 45 SKIP_RETURN_CODE 77)
    endforeach()
endif()

if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND RUT_ENABLE_JIT)
    foreach(backend IN ITEMS epoll io_uring)
        add_test(NAME test_cli_cors_${backend}
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_cli_cors.py
                    $<TARGET_FILE:rut> ${backend})
        set_tests_properties(test_cli_cors_${backend} PROPERTIES
            LABELS "cli;cors;network" RUN_SERIAL TRUE TIMEOUT 120 SKIP_RETURN_CODE 77)
    endforeach()
endif()

if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND RUT_ENABLE_JIT)
    foreach(backend IN ITEMS epoll io_uring)
        add_test(NAME test_cli_cors_h2_timeout_${backend}
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_cli_cors_h2_timeout.py
                    $<TARGET_FILE:rut> ${backend})
        set_tests_properties(test_cli_cors_h2_timeout_${backend} PROPERTIES
            LABELS "cli;cors;network" RUN_SERIAL TRUE TIMEOUT 120 SKIP_RETURN_CODE 77)
        add_test(NAME test_cli_cors_cache_${backend}
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_cli_cors_cache.py
                    $<TARGET_FILE:rut> ${backend})
        set_tests_properties(test_cli_cors_cache_${backend} PROPERTIES
            LABELS "cli;cors;http-cache;network" RUN_SERIAL TRUE TIMEOUT 45 SKIP_RETURN_CODE 77)
    endforeach()
endif()

if(TARGET check)
    add_dependencies(check check_password_cli check_consumers_cli)
endif()

if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    add_executable(test_h1_tls_upstream test_h1_tls_upstream.cc)
    target_include_directories(test_h1_tls_upstream PRIVATE ${PROJECT_SOURCE_DIR}/testing)
    target_link_libraries(test_h1_tls_upstream PRIVATE rut_runtime Threads::Threads)
    target_compile_definitions(test_h1_tls_upstream PRIVATE
        RUT_TLS_FIXTURES="${CMAKE_CURRENT_SOURCE_DIR}/fixtures")
    add_test(NAME test_h1_tls_upstream COMMAND test_h1_tls_upstream)
    set_tests_properties(test_h1_tls_upstream PROPERTIES LABELS "network" TIMEOUT 60)
endif()

if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND RUT_ENABLE_JIT AND Python3_Interpreter_FOUND)
    foreach(backend epoll io_uring)
        add_test(NAME test_oauth_revocation_${backend}
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_oauth_revocation.py
                --server $<TARGET_FILE:rut> --testdata ${RUT_TLS_TESTDATA_DIR} --backend ${backend})
        set_tests_properties(test_oauth_revocation_${backend} PROPERTIES
            LABELS "integration" TIMEOUT 60 SKIP_RETURN_CODE 77)
        add_test(NAME test_upstream_oauth_${backend}
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_upstream_oauth.py
                --server $<TARGET_FILE:rut> --testdata ${RUT_TLS_TESTDATA_DIR} --backend ${backend})
        set_tests_properties(test_upstream_oauth_${backend} PROPERTIES
            LABELS "integration" TIMEOUT 60 SKIP_RETURN_CODE 77)
        add_test(NAME test_oauth_grant_policy_${backend}
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_oauth_grant_policy.py
                --server $<TARGET_FILE:rut> --testdata ${RUT_TLS_TESTDATA_DIR} --backend ${backend})
        set_tests_properties(test_oauth_grant_policy_${backend} PROPERTIES
            LABELS "integration;auth" TIMEOUT 60 SKIP_RETURN_CODE 77)
        add_test(NAME test_oauth_client_basic_${backend}
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_oauth_client_basic.py
                --server $<TARGET_FILE:rut> --testdata ${RUT_TLS_TESTDATA_DIR} --backend ${backend})
        set_tests_properties(test_oauth_client_basic_${backend} PROPERTIES
            LABELS "integration;auth" TIMEOUT 60 SKIP_RETURN_CODE 77)
        add_test(NAME test_oauth_exchange_${backend}
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_oauth_exchange.py
                --server $<TARGET_FILE:rut> --testdata ${RUT_TLS_TESTDATA_DIR} --backend ${backend})
        set_tests_properties(test_oauth_exchange_${backend} PROPERTIES
            LABELS "integration" TIMEOUT 60 SKIP_RETURN_CODE 77)
        add_test(NAME test_net_clients_${backend}
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_net_clients.py
                --server $<TARGET_FILE:rut> --testdata ${RUT_TLS_TESTDATA_DIR} --backend ${backend})
        set_tests_properties(test_net_clients_${backend} PROPERTIES
            LABELS "integration;network" TIMEOUT 90 SKIP_RETURN_CODE 77)
        foreach(dns_opt 0 2)
            add_test(NAME test_net_clients_dns_${backend}_opt${dns_opt}
                COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_net_clients.py
                    --server $<TARGET_FILE:rut> --testdata ${RUT_TLS_TESTDATA_DIR}
                    --backend ${backend} --dns --opt ${dns_opt})
            set_tests_properties(test_net_clients_dns_${backend}_opt${dns_opt} PROPERTIES
                LABELS "integration;network" TIMEOUT 90 SKIP_RETURN_CODE 77)
        endforeach()
        foreach(memcache_opt 0 2)
            add_test(NAME test_memcache_client_${backend}_opt${memcache_opt}
                COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_memcache_client.py
                    --server $<TARGET_FILE:rut> --library ${PROJECT_SOURCE_DIR}/examples/clients
                    --testdata ${RUT_TLS_TESTDATA_DIR} --backend ${backend} --opt ${memcache_opt})
            set_tests_properties(test_memcache_client_${backend}_opt${memcache_opt} PROPERTIES
                LABELS "integration;network" TIMEOUT 300 SKIP_RETURN_CODE 77 RUN_SERIAL TRUE)
        endforeach()
        add_test(NAME test_memcache_client_${backend}_tls
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_memcache_client.py
                --server $<TARGET_FILE:rut> --library ${PROJECT_SOURCE_DIR}/examples/clients
                --testdata ${RUT_TLS_TESTDATA_DIR} --backend ${backend} --opt 2 --tls)
        set_tests_properties(test_memcache_client_${backend}_tls PROPERTIES
            LABELS "integration;network" TIMEOUT 300 SKIP_RETURN_CODE 77 RUN_SERIAL TRUE)
        add_test(NAME test_memcache_client_procfs_race_${backend}
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_memcache_client_procfs_race.py
                --server $<TARGET_FILE:rut> --library ${PROJECT_SOURCE_DIR}/examples/clients
                --backend ${backend})
        set_tests_properties(test_memcache_client_procfs_race_${backend} PROPERTIES
            LABELS "integration;network" TIMEOUT 180 SKIP_RETURN_CODE 77 RUN_SERIAL TRUE)
        foreach(memcache_tls tcp tls)
            set(memcache_tls_args)
            if(memcache_tls STREQUAL "tls")
                list(APPEND memcache_tls_args --tls)
            endif()
            add_test(NAME test_memcache_client_live_${backend}_${memcache_tls}
                COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_memcache_client.py
                    --server $<TARGET_FILE:rut> --library ${PROJECT_SOURCE_DIR}/examples/clients
                    --testdata ${RUT_TLS_TESTDATA_DIR} --backend ${backend} --opt 2
                    --real-memcached ${memcache_tls_args})
            set_tests_properties(test_memcache_client_live_${backend}_${memcache_tls} PROPERTIES
                LABELS "integration;network;docker" TIMEOUT 300 SKIP_RETURN_CODE 77 RUN_SERIAL TRUE)
        endforeach()
        add_test(NAME test_memcache_example_${backend}
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_memcache_client.py
                --server $<TARGET_FILE:rut> --library ${PROJECT_SOURCE_DIR}/examples/clients
                --example ${PROJECT_SOURCE_DIR}/examples/memcache-client.rut
                --testdata ${RUT_TLS_TESTDATA_DIR} --backend ${backend} --opt 2)
        set_tests_properties(test_memcache_example_${backend} PROPERTIES
            LABELS "integration;network" TIMEOUT 300 SKIP_RETURN_CODE 77 RUN_SERIAL TRUE)
        foreach(memcache_advanced_opt 0 2)
            add_test(NAME test_memcache_advanced_${backend}_opt${memcache_advanced_opt}
                COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_memcache_advanced.py
                    --server $<TARGET_FILE:rut> --library ${PROJECT_SOURCE_DIR}/examples/clients
                    --testdata ${RUT_TLS_TESTDATA_DIR} --backend ${backend} --opt ${memcache_advanced_opt})
            set_tests_properties(test_memcache_advanced_${backend}_opt${memcache_advanced_opt} PROPERTIES
                LABELS "integration;network" TIMEOUT 600 SKIP_RETURN_CODE 77 RUN_SERIAL TRUE)
        endforeach()
        add_test(NAME test_memcache_advanced_${backend}_tls
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_memcache_advanced.py
                --server $<TARGET_FILE:rut> --library ${PROJECT_SOURCE_DIR}/examples/clients
                --testdata ${RUT_TLS_TESTDATA_DIR} --backend ${backend} --opt 2 --tls)
        set_tests_properties(test_memcache_advanced_${backend}_tls PROPERTIES
            LABELS "integration;network" TIMEOUT 600 SKIP_RETURN_CODE 77 RUN_SERIAL TRUE)
        foreach(memcache_advanced_transport tcp tls)
            set(memcache_advanced_tls_args)
            if(memcache_advanced_transport STREQUAL "tls")
                list(APPEND memcache_advanced_tls_args --tls)
            endif()
            add_test(NAME test_memcache_advanced_live_${backend}_${memcache_advanced_transport}
                COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_memcache_advanced.py
                    --server $<TARGET_FILE:rut> --library ${PROJECT_SOURCE_DIR}/examples/clients
                    --testdata ${RUT_TLS_TESTDATA_DIR} --backend ${backend} --opt 2
                    --real-memcached ${memcache_advanced_tls_args})
            set_tests_properties(test_memcache_advanced_live_${backend}_${memcache_advanced_transport} PROPERTIES
                LABELS "integration;network;docker" TIMEOUT 600 SKIP_RETURN_CODE 77 RUN_SERIAL TRUE)
        endforeach()
        add_test(NAME test_memcache_cas_example_${backend}
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_memcache_advanced.py
                --server $<TARGET_FILE:rut> --library ${PROJECT_SOURCE_DIR}/examples/clients
                --example ${PROJECT_SOURCE_DIR}/examples/memcache-cas-client.rut
                --testdata ${RUT_TLS_TESTDATA_DIR} --backend ${backend} --opt 2)
        set_tests_properties(test_memcache_cas_example_${backend} PROPERTIES
            LABELS "integration;network" TIMEOUT 300 SKIP_RETURN_CODE 77 RUN_SERIAL TRUE)
        foreach(parse_opt 0 2)
            add_test(NAME test_parse_integers_${backend}_opt${parse_opt}
                COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_parse_integers.py
                    --server $<TARGET_FILE:rut> --backend ${backend} --opt ${parse_opt})
            set_tests_properties(test_parse_integers_${backend}_opt${parse_opt} PROPERTIES
                LABELS "integration;network" TIMEOUT 60 SKIP_RETURN_CODE 77)
        endforeach()
        foreach(session_opt 0 2)
            add_test(NAME test_redis_sessions_${backend}_opt${session_opt}
                COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_redis_sessions.py
                    --server $<TARGET_FILE:rut> --library ${PROJECT_SOURCE_DIR}/examples/clients
                    --example ${PROJECT_SOURCE_DIR}/examples/redis-session-client.rut
                    --testdata ${RUT_TLS_TESTDATA_DIR} --backend ${backend} --opt ${session_opt})
            set_tests_properties(test_redis_sessions_${backend}_opt${session_opt} PROPERTIES
                LABELS "integration;network" TIMEOUT 300 SKIP_RETURN_CODE 77)
        endforeach()
        add_test(NAME test_redis_sessions_${backend}_tls
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_redis_sessions.py
                --server $<TARGET_FILE:rut> --library ${PROJECT_SOURCE_DIR}/examples/clients
                --example ${PROJECT_SOURCE_DIR}/examples/redis-session-client.rut
                --testdata ${RUT_TLS_TESTDATA_DIR} --backend ${backend} --opt 2 --tls)
        set_tests_properties(test_redis_sessions_${backend}_tls PROPERTIES
            LABELS "integration;network" TIMEOUT 300 SKIP_RETURN_CODE 77)
        foreach(pool_opt 0 2)
            add_test(NAME test_net_client_pooling_${backend}_opt${pool_opt}
                COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_net_client_pooling.py
                    --server $<TARGET_FILE:rut> --testdata ${RUT_TLS_TESTDATA_DIR}
                    --backend ${backend} --opt ${pool_opt})
            set_tests_properties(test_net_client_pooling_${backend}_opt${pool_opt} PROPERTIES
                LABELS "integration;network" TIMEOUT 90 SKIP_RETURN_CODE 77)
        endforeach()
        foreach(redis_advanced transactions resp3 pubsub topology)
            set(advanced_timeout 300)
            if(redis_advanced STREQUAL "resp3")
                # Two bounded native compilations, with independent startup
                # deadlines; protocol I/O deadlines remain unchanged.
                set(advanced_timeout 2100)
            endif()
            foreach(advanced_opt 0 2)
                add_test(NAME test_redis_${redis_advanced}_${backend}_opt${advanced_opt}
                    COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_redis_${redis_advanced}.py
                        --server $<TARGET_FILE:rut> --library ${PROJECT_SOURCE_DIR}/examples/clients
                        --testdata ${RUT_TLS_TESTDATA_DIR} --backend ${backend} --opt ${advanced_opt})
                set_tests_properties(test_redis_${redis_advanced}_${backend}_opt${advanced_opt} PROPERTIES
                    LABELS "integration;network" TIMEOUT ${advanced_timeout} SKIP_RETURN_CODE 77 RUN_SERIAL TRUE)
            endforeach()
            add_test(NAME test_redis_${redis_advanced}_${backend}_tls
                COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_redis_${redis_advanced}.py
                    --server $<TARGET_FILE:rut> --library ${PROJECT_SOURCE_DIR}/examples/clients
                    --testdata ${RUT_TLS_TESTDATA_DIR} --backend ${backend} --opt 2 --tls)
            set_tests_properties(test_redis_${redis_advanced}_${backend}_tls PROPERTIES
                LABELS "integration;network" TIMEOUT ${advanced_timeout} SKIP_RETURN_CODE 77 RUN_SERIAL TRUE)
            foreach(advanced_transport tcp tls)
                set(advanced_tls_args)
                if(advanced_transport STREQUAL "tls")
                    list(APPEND advanced_tls_args --tls)
                endif()
                add_test(NAME test_redis_${redis_advanced}_live_${backend}_${advanced_transport}
                    COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_redis_${redis_advanced}.py
                        --server $<TARGET_FILE:rut> --library ${PROJECT_SOURCE_DIR}/examples/clients
                        --testdata ${RUT_TLS_TESTDATA_DIR} --backend ${backend} --opt 2
                        --real-redis ${advanced_tls_args})
                set_tests_properties(test_redis_${redis_advanced}_live_${backend}_${advanced_transport} PROPERTIES
                    LABELS "integration;network;docker" TIMEOUT ${advanced_timeout} SKIP_RETURN_CODE 77 RUN_SERIAL TRUE)
                if(redis_advanced STREQUAL "topology")
                    add_test(NAME test_redis_cluster_live_${backend}_${advanced_transport}
                        COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_redis_topology.py
                            --server $<TARGET_FILE:rut> --library ${PROJECT_SOURCE_DIR}/examples/clients
                            --testdata ${RUT_TLS_TESTDATA_DIR} --backend ${backend} --opt 2
                            --real-cluster ${advanced_tls_args})
                    set_tests_properties(test_redis_cluster_live_${backend}_${advanced_transport} PROPERTIES
                        LABELS "integration;network;docker" TIMEOUT ${advanced_timeout} SKIP_RETURN_CODE 77 RUN_SERIAL TRUE)
                endif()
            endforeach()
        endforeach()
        foreach(scope_opt 0 2)
            add_test(NAME test_normalize_scopes_${backend}_opt${scope_opt}
                COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_normalize_scopes.py
                    --server $<TARGET_FILE:rut> --library ${PROJECT_SOURCE_DIR}/examples/clients
                    --backend ${backend} --opt ${scope_opt})
            set_tests_properties(test_normalize_scopes_${backend}_opt${scope_opt} PROPERTIES
                LABELS "integration;compiler" TIMEOUT 90 SKIP_RETURN_CODE 77 RUN_SERIAL TRUE)
        endforeach()
        foreach(cache_opt 0 2)
            add_test(NAME test_redis_availability_${backend}_opt${cache_opt}
                COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_redis_availability_cache.py
                    --server $<TARGET_FILE:rut> --testdata ${RUT_TLS_TESTDATA_DIR}
                    --backend ${backend} --opt ${cache_opt})
            set_tests_properties(test_redis_availability_${backend}_opt${cache_opt} PROPERTIES
                LABELS "integration;network" TIMEOUT 300 SKIP_RETURN_CODE 77 RUN_SERIAL TRUE)
        endforeach()
        add_test(NAME test_redis_availability_live_${backend}
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_redis_availability_cache.py
                --server $<TARGET_FILE:rut> --testdata ${RUT_TLS_TESTDATA_DIR}
                --backend ${backend} --opt 2 --real-redis)
        set_tests_properties(test_redis_availability_live_${backend} PROPERTIES
            LABELS "integration;network;docker" TIMEOUT 300 SKIP_RETURN_CODE 77 RUN_SERIAL TRUE)
        foreach(command_opt 0 2)
            add_test(NAME test_redis_pipeline_${backend}_opt${command_opt}
                COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_redis_pipeline.py
                    --server $<TARGET_FILE:rut> --library ${PROJECT_SOURCE_DIR}/examples/clients
                    --backend ${backend} --opt ${command_opt})
            set_tests_properties(test_redis_pipeline_${backend}_opt${command_opt} PROPERTIES
                LABELS "integration;network" TIMEOUT 300 SKIP_RETURN_CODE 77 RUN_SERIAL TRUE)
            add_test(NAME test_redis_commands_${backend}_opt${command_opt}
                COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_redis_commands.py
                    --server $<TARGET_FILE:rut> --library ${PROJECT_SOURCE_DIR}/examples/clients
                    --backend ${backend} --opt ${command_opt})
            set_tests_properties(test_redis_commands_${backend}_opt${command_opt} PROPERTIES
                LABELS "integration;network" TIMEOUT 300 SKIP_RETURN_CODE 77 RUN_SERIAL TRUE)
            add_test(NAME test_redis_set_get_${backend}_opt${command_opt}
                COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_redis_set_get.py
                    --server $<TARGET_FILE:rut> --library ${PROJECT_SOURCE_DIR}/examples/clients
                    --backend ${backend} --opt ${command_opt})
            set_tests_properties(test_redis_set_get_${backend}_opt${command_opt} PROPERTIES
                LABELS "integration;network" TIMEOUT 300 SKIP_RETURN_CODE 77 RUN_SERIAL TRUE)
            add_test(NAME test_resp2_commands_${backend}_opt${command_opt}
                COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_resp2_commands.py
                    --server $<TARGET_FILE:rut> --library ${PROJECT_SOURCE_DIR}/examples/clients
                    --example ${PROJECT_SOURCE_DIR}/examples/redis-client.rut
                    --backend ${backend} --opt ${command_opt})
            set_tests_properties(test_resp2_commands_${backend}_opt${command_opt} PROPERTIES
                LABELS "integration;network" TIMEOUT 240 SKIP_RETURN_CODE 77)
        endforeach()
        add_test(NAME test_redis_pipeline_${backend}_tls
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_redis_pipeline.py
                --server $<TARGET_FILE:rut> --library ${PROJECT_SOURCE_DIR}/examples/clients
                --testdata ${RUT_TLS_TESTDATA_DIR} --backend ${backend} --opt 2 --tls)
        set_tests_properties(test_redis_pipeline_${backend}_tls PROPERTIES
            LABELS "integration;network" TIMEOUT 300 SKIP_RETURN_CODE 77 RUN_SERIAL TRUE)
        foreach(pipeline_tls plain tls)
            set(pipeline_tls_args)
            if(pipeline_tls STREQUAL "tls")
                list(APPEND pipeline_tls_args --tls --testdata ${RUT_TLS_TESTDATA_DIR})
            endif()
            add_test(NAME test_redis_pipeline_live_${backend}_${pipeline_tls}
                COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_redis_pipeline.py
                    --server $<TARGET_FILE:rut> --library ${PROJECT_SOURCE_DIR}/examples/clients
                    --backend ${backend} --opt 2 --real-redis ${pipeline_tls_args})
            set_tests_properties(test_redis_pipeline_live_${backend}_${pipeline_tls} PROPERTIES
                LABELS "integration;network;docker" TIMEOUT 300 SKIP_RETURN_CODE 77 RUN_SERIAL TRUE)
        endforeach()
        foreach(usage_opt 0 2)
            add_test(NAME test_usage_metering_${backend}_opt${usage_opt}
                COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_usage_metering.py
                    --server $<TARGET_FILE:rut>
                    --source ${PROJECT_SOURCE_DIR}/examples/usage-metering.rut
                    --fixtures ${CMAKE_CURRENT_SOURCE_DIR}/fixtures
                    --backend ${backend} --opt ${usage_opt})
            set_tests_properties(test_usage_metering_${backend}_opt${usage_opt} PROPERTIES
                LABELS "integration;network;docker;kong-core" TIMEOUT 120 SKIP_RETURN_CODE 77 RUN_SERIAL TRUE)
        endforeach()
        add_test(NAME test_redis_commands_live_${backend}
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_redis_commands.py
                --server $<TARGET_FILE:rut> --library ${PROJECT_SOURCE_DIR}/examples/clients
                --backend ${backend} --opt 2 --real-redis)
        set_tests_properties(test_redis_commands_live_${backend} PROPERTIES
            LABELS "integration;network;docker" TIMEOUT 300 SKIP_RETURN_CODE 77 RUN_SERIAL TRUE)
        add_test(NAME test_redis_commands_${backend}_tls
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_redis_commands.py
                --server $<TARGET_FILE:rut> --library ${PROJECT_SOURCE_DIR}/examples/clients
                --testdata ${RUT_TLS_TESTDATA_DIR} --backend ${backend} --opt 2 --tls)
        set_tests_properties(test_redis_commands_${backend}_tls PROPERTIES
            LABELS "integration;network" TIMEOUT 300 SKIP_RETURN_CODE 77 RUN_SERIAL TRUE)
        add_test(NAME test_redis_set_get_${backend}_tls
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_redis_set_get.py
                --server $<TARGET_FILE:rut> --library ${PROJECT_SOURCE_DIR}/examples/clients
                --testdata ${RUT_TLS_TESTDATA_DIR} --backend ${backend} --opt 2 --tls)
        set_tests_properties(test_redis_set_get_${backend}_tls PROPERTIES
            LABELS "integration;network" TIMEOUT 300 SKIP_RETURN_CODE 77 RUN_SERIAL TRUE)
        foreach(set_get_tls plain tls)
            set(set_get_tls_args)
            if(set_get_tls STREQUAL "tls")
                list(APPEND set_get_tls_args --tls --testdata ${RUT_TLS_TESTDATA_DIR})
            endif()
            add_test(NAME test_redis_set_get_live_${backend}_${set_get_tls}
                COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_redis_set_get.py
                    --server $<TARGET_FILE:rut> --library ${PROJECT_SOURCE_DIR}/examples/clients
                    --backend ${backend} --opt 2 --real-redis ${set_get_tls_args})
            set_tests_properties(test_redis_set_get_live_${backend}_${set_get_tls} PROPERTIES
                LABELS "integration;network;docker" TIMEOUT 300 SKIP_RETURN_CODE 77 RUN_SERIAL TRUE)
        endforeach()
        add_test(NAME test_redis_commands_live_${backend}_tls
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_redis_commands.py
                --server $<TARGET_FILE:rut> --library ${PROJECT_SOURCE_DIR}/examples/clients
                --testdata ${RUT_TLS_TESTDATA_DIR} --backend ${backend} --opt 2 --tls --real-redis)
        set_tests_properties(test_redis_commands_live_${backend}_tls PROPERTIES
            LABELS "integration;network;docker" TIMEOUT 300 SKIP_RETURN_CODE 77 RUN_SERIAL TRUE)
        foreach(graphql_cost_opt 0 2)
            add_test(NAME test_graphql_cost_limit_${backend}_opt${graphql_cost_opt}
                COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_graphql_cost_limit.py
                    --server $<TARGET_FILE:rut> --backend ${backend} --opt ${graphql_cost_opt})
            set_tests_properties(test_graphql_cost_limit_${backend}_opt${graphql_cost_opt} PROPERTIES
                LABELS "integration;network" TIMEOUT 240 SKIP_RETURN_CODE 77)
            if(backend STREQUAL "epoll")
                add_test(NAME test_graphql_cost_limit_real_opt${graphql_cost_opt}
                    COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_graphql_cost_limit.py
                        --server $<TARGET_FILE:rut> --backend epoll --opt ${graphql_cost_opt} --real)
                set_tests_properties(test_graphql_cost_limit_real_opt${graphql_cost_opt} PROPERTIES
                    LABELS "integration;network;docker" TIMEOUT 300 SKIP_RETURN_CODE 77 RUN_SERIAL TRUE)
            endif()
        endforeach()
        foreach(stream_opt 0 2)
            add_test(NAME test_incremental_resp2_${backend}_opt${stream_opt}
                COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_incremental_resp2.py
                    --server $<TARGET_FILE:rut> --library ${PROJECT_SOURCE_DIR}/examples/clients
                    --backend ${backend} --opt ${stream_opt})
            set_tests_properties(test_incremental_resp2_${backend}_opt${stream_opt} PROPERTIES
                LABELS "integration;network" TIMEOUT 240 SKIP_RETURN_CODE 77)
        endforeach()
        foreach(parsing_opt 0 2)
            if(TARGET rut-geoip)
                add_test(NAME test_geoip_${backend}_opt${parsing_opt}
                    COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_geoip.py
                        --server $<TARGET_FILE:rut> --geoip $<TARGET_FILE:rut-geoip>
                        --library ${PROJECT_SOURCE_DIR}/lib/geoip.rut
                        --backend ${backend} --opt ${parsing_opt})
                set_tests_properties(test_geoip_${backend}_opt${parsing_opt} PROPERTIES
                    LABELS "integration;network" TIMEOUT 120 SKIP_RETURN_CODE 77)
            endif()
            add_test(NAME test_ip_parse_${backend}_opt${parsing_opt}
                COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_ip_parse.py
                    --server $<TARGET_FILE:rut> --backend ${backend} --opt ${parsing_opt})
            set_tests_properties(test_ip_parse_${backend}_opt${parsing_opt} PROPERTIES
                LABELS "integration;network" TIMEOUT 120 SKIP_RETURN_CODE 77)
            add_test(NAME test_request_schema_${backend}_opt${parsing_opt}
                COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_request_schema.py
                    --server $<TARGET_FILE:rut> --backend ${backend} --opt ${parsing_opt})
            set_tests_properties(test_request_schema_${backend}_opt${parsing_opt} PROPERTIES
                LABELS "integration;network;kong-core" TIMEOUT 120 SKIP_RETURN_CODE 77)
            add_test(NAME test_string_split_${backend}_opt${parsing_opt}
                COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_string_split.py
                    --server $<TARGET_FILE:rut> --backend ${backend} --opt ${parsing_opt})
            set_tests_properties(test_string_split_${backend}_opt${parsing_opt} PROPERTIES
                LABELS "integration;network" TIMEOUT 120 SKIP_RETURN_CODE 77)
            add_test(NAME test_request_query_all_${backend}_opt${parsing_opt}
                COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_request_query_all.py
                    --server $<TARGET_FILE:rut> --backend ${backend} --opt ${parsing_opt})
            set_tests_properties(test_request_query_all_${backend}_opt${parsing_opt} PROPERTIES
                LABELS "integration;network" TIMEOUT 120 SKIP_RETURN_CODE 77)
            add_test(NAME test_query_edit_${backend}_opt${parsing_opt}
                COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_query_edit.py
                    --server $<TARGET_FILE:rut> --backend ${backend} --opt ${parsing_opt})
            set_tests_properties(test_query_edit_${backend}_opt${parsing_opt} PROPERTIES
                LABELS "integration;network;kong-core" TIMEOUT 120 SKIP_RETURN_CODE 77)
            add_test(NAME test_bounded_parsing_${backend}_opt${parsing_opt}
                COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_bounded_parsing.py
                    --server $<TARGET_FILE:rut> --library ${PROJECT_SOURCE_DIR}/examples/clients/resp2.rut
                    --backend ${backend} --opt ${parsing_opt})
            set_tests_properties(test_bounded_parsing_${backend}_opt${parsing_opt} PROPERTIES
                LABELS "integration;network" TIMEOUT 120 SKIP_RETURN_CODE 77)
        endforeach()
        foreach(binary_opt 0 2)
            add_test(NAME test_string_ops_${backend}_opt${binary_opt}
                COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_string_ops.py
                    --server $<TARGET_FILE:rut> --backend ${backend} --opt ${binary_opt})
            set_tests_properties(test_string_ops_${backend}_opt${binary_opt} PROPERTIES
                LABELS "integration;network" TIMEOUT 120 SKIP_RETURN_CODE 77)
            add_test(NAME test_string_find_${backend}_opt${binary_opt}
                COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_string_find.py
                    --server $<TARGET_FILE:rut> --backend ${backend} --opt ${binary_opt})
            set_tests_properties(test_string_find_${backend}_opt${binary_opt} PROPERTIES
                LABELS "integration;network" TIMEOUT 120 SKIP_RETURN_CODE 77)
            add_test(NAME test_openapi_subset_${backend}_opt${binary_opt}
                COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_openapi_subset.py
                    --server $<TARGET_FILE:rut> --backend ${backend} --opt ${binary_opt})
            set_tests_properties(test_openapi_subset_${backend}_opt${binary_opt} PROPERTIES
                LABELS "integration;network;kong-core" TIMEOUT 180 SKIP_RETURN_CODE 77)
            add_test(NAME test_openapi_response_${backend}_opt${binary_opt}
                COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_openapi_response.py
                    --server $<TARGET_FILE:rut> --testdata ${RUT_TLS_TESTDATA_DIR}
                    --backend ${backend} --opt ${binary_opt})
            set_tests_properties(test_openapi_response_${backend}_opt${binary_opt} PROPERTIES
                LABELS "integration;network;kong-core" TIMEOUT 180 SKIP_RETURN_CODE 77)
            add_test(NAME test_string_slice_${backend}_opt${binary_opt}
                COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_string_slice.py
                    --server $<TARGET_FILE:rut> --backend ${backend} --opt ${binary_opt})
            set_tests_properties(test_string_slice_${backend}_opt${binary_opt} PROPERTIES
                LABELS "integration;network" TIMEOUT 120 SKIP_RETURN_CODE 77)
            add_test(NAME test_bytes_fields_${backend}_opt${binary_opt}
                COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_bytes_fields.py
                    --server $<TARGET_FILE:rut> --backend ${backend} --opt ${binary_opt})
            set_tests_properties(test_bytes_fields_${backend}_opt${binary_opt} PROPERTIES
                LABELS "integration;network" TIMEOUT 60 SKIP_RETURN_CODE 77)
            add_test(NAME test_binary_integers_${backend}_opt${binary_opt}
                COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_binary_integers.py
                    --server $<TARGET_FILE:rut> --backend ${backend} --opt ${binary_opt})
            set_tests_properties(test_binary_integers_${backend}_opt${binary_opt} PROPERTIES
                LABELS "integration;network" TIMEOUT 60 SKIP_RETURN_CODE 77)
        endforeach()
        add_test(NAME test_mtls_jwt_binding_${backend}
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_mtls_jwt_binding.py
                --server $<TARGET_FILE:rut> --testdata ${RUT_TLS_TESTDATA_DIR} --backend ${backend})
        set_tests_properties(test_mtls_jwt_binding_${backend} PROPERTIES
            LABELS "integration;network" TIMEOUT 90 SKIP_RETURN_CODE 77)
        foreach(mtls_access_algorithm rs256 es256)
            foreach(mtls_access_opt 0 2)
                add_test(NAME test_mtls_access_${mtls_access_algorithm}_${backend}_opt${mtls_access_opt}
                    COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_mtls_access_token_binding.py
                        --server $<TARGET_FILE:rut>
                        --source ${PROJECT_SOURCE_DIR}/examples/mtls-access-bound-${mtls_access_algorithm}-auth.rut
                        --testdata ${RUT_TLS_TESTDATA_DIR} --backend ${backend}
                        --opt ${mtls_access_opt} --algorithm ${mtls_access_algorithm}
                        --signer $<TARGET_FILE:test_es256_access_token_signer>)
                set_tests_properties(test_mtls_access_${mtls_access_algorithm}_${backend}_opt${mtls_access_opt}
                    PROPERTIES LABELS "integration;network;auth" TIMEOUT 300 SKIP_RETURN_CODE 77)
            endforeach()
        endforeach()
        add_test(NAME test_mtls_introspection_${backend}
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_mtls_introspection.py
                --server $<TARGET_FILE:rut> --testdata ${RUT_TLS_TESTDATA_DIR} --backend ${backend})
        set_tests_properties(test_mtls_introspection_${backend} PROPERTIES
            LABELS "integration;network" TIMEOUT 90 SKIP_RETURN_CODE 77)
        add_test(NAME test_oauth_introspection_${backend}
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_oauth_introspection.py
                --server $<TARGET_FILE:rut> --testdata ${RUT_TLS_TESTDATA_DIR} --backend ${backend})
        set_tests_properties(test_oauth_introspection_${backend} PROPERTIES
            LABELS "integration" TIMEOUT 60 SKIP_RETURN_CODE 77)
        add_test(NAME test_oauth_introspection_policies_${backend}
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_oauth_introspection.py
                --server $<TARGET_FILE:rut> --testdata ${RUT_TLS_TESTDATA_DIR} --backend ${backend}
                --additional-policies)
        set_tests_properties(test_oauth_introspection_policies_${backend} PROPERTIES
            LABELS "integration" TIMEOUT 60 SKIP_RETURN_CODE 77)
        add_test(NAME test_oauth_introspection_active_restrictions_${backend}
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_oauth_introspection.py
                --server $<TARGET_FILE:rut> --testdata ${RUT_TLS_TESTDATA_DIR} --backend ${backend}
                --active-token-restrictions)
        set_tests_properties(test_oauth_introspection_active_restrictions_${backend} PROPERTIES
            LABELS "integration;auth" TIMEOUT 60 SKIP_RETURN_CODE 77)
        add_test(NAME test_opa_auth_${backend}
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_opa_auth.py
                --server $<TARGET_FILE:rut> --testdata ${RUT_TLS_TESTDATA_DIR} --backend ${backend})
        set_tests_properties(test_opa_auth_${backend} PROPERTIES
            LABELS "integration" TIMEOUT 60 SKIP_RETURN_CODE 77)
        foreach(graphql_cache_opt 0 2)
            add_test(NAME test_graphql_cache_${backend}_O${graphql_cache_opt}
                COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_graphql_cache.py
                    --server $<TARGET_FILE:rut> --testdata ${RUT_TLS_TESTDATA_DIR}
                    --backend ${backend} --opt ${graphql_cache_opt})
            set_tests_properties(test_graphql_cache_${backend}_O${graphql_cache_opt} PROPERTIES
                LABELS "integration;network;docker" TIMEOUT 300 SKIP_RETURN_CODE 77 RUN_SERIAL TRUE)
        endforeach()
        foreach(ai_result_cache_opt 0 2)
            add_test(NAME test_ai_result_cache_${backend}_O${ai_result_cache_opt}
                COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_ai_result_cache.py
                    --server $<TARGET_FILE:rut> --testdata ${RUT_TLS_TESTDATA_DIR}
                    --backend ${backend} --opt ${ai_result_cache_opt})
            set_tests_properties(test_ai_result_cache_${backend}_O${ai_result_cache_opt} PROPERTIES
                LABELS "integration;network;docker" TIMEOUT 300 SKIP_RETURN_CODE 77 RUN_SERIAL TRUE)
        endforeach()
        foreach(ai_semantic_cache_opt 0 2)
            add_test(NAME test_ai_semantic_cache_${backend}_O${ai_semantic_cache_opt}
                COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_ai_semantic_cache.py
                    --server $<TARGET_FILE:rut> --testdata ${RUT_TLS_TESTDATA_DIR}
                    --backend ${backend} --opt ${ai_semantic_cache_opt})
            set_tests_properties(test_ai_semantic_cache_${backend}_O${ai_semantic_cache_opt} PROPERTIES
                LABELS "integration;network" TIMEOUT 300 SKIP_RETURN_CODE 77 RUN_SERIAL TRUE)
        endforeach()
        add_test(NAME test_casbin_auth_${backend}
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_casbin_auth.py
                --server $<TARGET_FILE:rut> --testdata ${RUT_TLS_TESTDATA_DIR} --backend ${backend})
        set_tests_properties(test_casbin_auth_${backend} PROPERTIES
            LABELS "integration;auth" TIMEOUT 90 SKIP_RETURN_CODE 77)
        foreach(ai_proxy_opt 0 2)
            add_test(NAME test_ai_proxy_${backend}_O${ai_proxy_opt}
                COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_ai_proxy.py
                    --server $<TARGET_FILE:rut> --testdata ${RUT_TLS_TESTDATA_DIR}
                    --backend ${backend} --opt ${ai_proxy_opt})
            set_tests_properties(test_ai_proxy_${backend}_O${ai_proxy_opt} PROPERTIES
                LABELS "integration;network" TIMEOUT 120 SKIP_RETURN_CODE 77)
            add_test(NAME test_ai_rewrite_${backend}_O${ai_proxy_opt}
                COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_ai_rewrite.py
                    --server $<TARGET_FILE:rut> --testdata ${RUT_TLS_TESTDATA_DIR}
                    --backend ${backend} --opt ${ai_proxy_opt})
            set_tests_properties(test_ai_rewrite_${backend}_O${ai_proxy_opt} PROPERTIES
                LABELS "integration;network" TIMEOUT 120 SKIP_RETURN_CODE 77)
            add_test(NAME test_ai_response_rewrite_${backend}_O${ai_proxy_opt}
                COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_ai_response_rewrite.py
                    --server $<TARGET_FILE:rut> --testdata ${RUT_TLS_TESTDATA_DIR}
                    --backend ${backend} --opt ${ai_proxy_opt})
            set_tests_properties(test_ai_response_rewrite_${backend}_O${ai_proxy_opt} PROPERTIES
                LABELS "integration;network" TIMEOUT 120 SKIP_RETURN_CODE 77)
            add_test(NAME test_ai_token_quota_${backend}_O${ai_proxy_opt}
                COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_ai_token_quota.py
                    --server $<TARGET_FILE:rut> --testdata ${RUT_TLS_TESTDATA_DIR}
                    --backend ${backend} --opt ${ai_proxy_opt})
            set_tests_properties(test_ai_token_quota_${backend}_O${ai_proxy_opt} PROPERTIES
                LABELS "integration;network;docker" TIMEOUT 300 SKIP_RETURN_CODE 77 RUN_SERIAL TRUE)
        endforeach()
        foreach(subscription_opt 0 2)
            add_test(NAME test_consumer_subscription_${backend}_O${subscription_opt}
                COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_consumer_subscription.py
                    --server $<TARGET_FILE:rut> --testdata ${RUT_TLS_TESTDATA_DIR}
                    --backend ${backend} --opt ${subscription_opt})
            set_tests_properties(test_consumer_subscription_${backend}_O${subscription_opt} PROPERTIES
                LABELS "integration;auth" TIMEOUT 90 SKIP_RETURN_CODE 77)
        endforeach()
        foreach(ai_meter_opt 0 2)
            add_test(NAME test_ai_token_meter_${backend}_O${ai_meter_opt}
                COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_ai_token_meter.py
                    --server $<TARGET_FILE:rut> --testdata ${RUT_TLS_TESTDATA_DIR}
                    --backend ${backend} --opt ${ai_meter_opt})
            set_tests_properties(test_ai_token_meter_${backend}_O${ai_meter_opt} PROPERTIES
                LABELS "integration;network;docker" TIMEOUT 300 SKIP_RETURN_CODE 77 RUN_SERIAL TRUE)
        endforeach()
        foreach(ai_pool_opt 0 2)
            add_test(NAME test_ai_model_pool_${backend}_O${ai_pool_opt}
                COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_ai_model_pool.py
                    --server $<TARGET_FILE:rut> --testdata ${RUT_TLS_TESTDATA_DIR}
                    --backend ${backend} --opt ${ai_pool_opt})
            set_tests_properties(test_ai_model_pool_${backend}_O${ai_pool_opt} PROPERTIES
                LABELS "integration;network" TIMEOUT 120 SKIP_RETURN_CODE 77)
        endforeach()
        foreach(ai_redaction_opt 0 2)
            add_test(NAME test_ai_redaction_${backend}_O${ai_redaction_opt}
                COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_ai_redaction.py
                    --server $<TARGET_FILE:rut> --testdata ${RUT_TLS_TESTDATA_DIR}
                    --backend ${backend} --opt ${ai_redaction_opt})
            set_tests_properties(test_ai_redaction_${backend}_O${ai_redaction_opt} PROPERTIES
                LABELS "integration;network" TIMEOUT 120 SKIP_RETURN_CODE 77)
        endforeach()
        foreach(ai_topic_opt 0 2)
            add_test(NAME test_ai_topic_guard_${backend}_O${ai_topic_opt}
                COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_ai_topic_guard.py
                    --server $<TARGET_FILE:rut> --testdata ${RUT_TLS_TESTDATA_DIR}
                    --backend ${backend} --opt ${ai_topic_opt})
            set_tests_properties(test_ai_topic_guard_${backend}_O${ai_topic_opt} PROPERTIES
                LABELS "integration;network" TIMEOUT 120 SKIP_RETURN_CODE 77)
        endforeach()
        foreach(ai_compression_opt 0 2)
            add_test(NAME test_ai_compression_${backend}_O${ai_compression_opt}
                COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_ai_compression.py
                    --server $<TARGET_FILE:rut> --testdata ${RUT_TLS_TESTDATA_DIR}
                    --backend ${backend} --opt ${ai_compression_opt})
            set_tests_properties(test_ai_compression_${backend}_O${ai_compression_opt} PROPERTIES
                LABELS "integration;network" TIMEOUT 120 SKIP_RETURN_CODE 77)
        endforeach()
        foreach(ai_rag_opt 0 2)
            add_test(NAME test_ai_rag_${backend}_O${ai_rag_opt}
                COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_ai_rag.py
                    --server $<TARGET_FILE:rut> --testdata ${RUT_TLS_TESTDATA_DIR}
                    --backend ${backend} --opt ${ai_rag_opt})
            set_tests_properties(test_ai_rag_${backend}_O${ai_rag_opt} PROPERTIES
                LABELS "integration;network" TIMEOUT 120 SKIP_RETURN_CODE 77)
        endforeach()
        foreach(ai_judge_opt 0 2)
            add_test(NAME test_ai_judge_${backend}_O${ai_judge_opt}
                COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_ai_judge.py
                    --server $<TARGET_FILE:rut> --testdata ${RUT_TLS_TESTDATA_DIR}
                    --backend ${backend} --opt ${ai_judge_opt})
            set_tests_properties(test_ai_judge_${backend}_O${ai_judge_opt} PROPERTIES
                LABELS "integration;network" TIMEOUT 120 SKIP_RETURN_CODE 77)
        endforeach()
        foreach(ai_shield_opt 0 2)
            add_test(NAME test_ai_shield_${backend}_O${ai_shield_opt}
                COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_ai_shield.py
                    --server $<TARGET_FILE:rut> --testdata ${RUT_TLS_TESTDATA_DIR}
                    --backend ${backend} --opt ${ai_shield_opt})
            set_tests_properties(test_ai_shield_${backend}_O${ai_shield_opt} PROPERTIES
                LABELS "integration;network" TIMEOUT 120 SKIP_RETURN_CODE 77)
        endforeach()
        foreach(mcp_product_opt 0 2)
            add_test(NAME test_mcp_product_${backend}_O${mcp_product_opt}
                COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_mcp_product.py
                    --server $<TARGET_FILE:rut> --testdata ${RUT_TLS_TESTDATA_DIR}
                    --backend ${backend} --opt ${mcp_product_opt})
            set_tests_properties(test_mcp_product_${backend}_O${mcp_product_opt} PROPERTIES
                LABELS "integration;network" TIMEOUT 120 SKIP_RETURN_CODE 77)
        endforeach()
        foreach(mcp_aggregate_opt 0 2)
            add_test(NAME test_mcp_aggregate_${backend}_O${mcp_aggregate_opt}
                COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_mcp_aggregate.py
                    --server $<TARGET_FILE:rut> --testdata ${RUT_TLS_TESTDATA_DIR}
                    --backend ${backend} --opt ${mcp_aggregate_opt})
            set_tests_properties(test_mcp_aggregate_${backend}_O${mcp_aggregate_opt} PROPERTIES
                LABELS "integration;network" TIMEOUT 120 SKIP_RETURN_CODE 77)
        endforeach()
        foreach(mcp_protected_opt 0 2)
            add_test(NAME test_mcp_protected_${backend}_O${mcp_protected_opt}
                COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_mcp_protected.py
                    --server $<TARGET_FILE:rut> --testdata ${RUT_TLS_TESTDATA_DIR}
                    --backend ${backend} --opt ${mcp_protected_opt})
            set_tests_properties(test_mcp_protected_${backend}_O${mcp_protected_opt} PROPERTIES
                LABELS "integration;network;auth" TIMEOUT 120 SKIP_RETURN_CODE 77)
        endforeach()
        foreach(a2a_agent_opt 0 2)
            add_test(NAME test_a2a_agent_${backend}_O${a2a_agent_opt}
                COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_a2a_agent.py
                    --server $<TARGET_FILE:rut> --testdata ${RUT_TLS_TESTDATA_DIR}
                    --backend ${backend} --opt ${a2a_agent_opt})
            set_tests_properties(test_a2a_agent_${backend}_O${a2a_agent_opt} PROPERTIES
                LABELS "integration;network;auth" TIMEOUT 120 SKIP_RETURN_CODE 77)
        endforeach()
        foreach(traffic_mirror_opt 0 2)
            add_test(NAME test_traffic_mirror_${backend}_O${traffic_mirror_opt}
                COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_traffic_mirror.py
                    --server $<TARGET_FILE:rut> --testdata ${RUT_TLS_TESTDATA_DIR}
                    --backend ${backend} --opt ${traffic_mirror_opt})
            set_tests_properties(test_traffic_mirror_${backend}_O${traffic_mirror_opt} PROPERTIES
                LABELS "integration;network" TIMEOUT 120 SKIP_RETURN_CODE 77)
        endforeach()
        foreach(zipkin_trace_opt 0 2)
            add_test(NAME test_zipkin_trace_${backend}_O${zipkin_trace_opt}
                COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_zipkin_trace.py
                    --server $<TARGET_FILE:rut> --testdata ${RUT_TLS_TESTDATA_DIR}
                    --backend ${backend} --opt ${zipkin_trace_opt})
            set_tests_properties(test_zipkin_trace_${backend}_O${zipkin_trace_opt} PROPERTIES
                LABELS "integration;network" TIMEOUT 120 SKIP_RETURN_CODE 77)
        endforeach()
        foreach(splunk_audit_opt 0 2)
            add_test(NAME test_splunk_audit_${backend}_O${splunk_audit_opt}
                COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_splunk_audit.py
                    --server $<TARGET_FILE:rut> --testdata ${RUT_TLS_TESTDATA_DIR}
                    --backend ${backend} --opt ${splunk_audit_opt})
            set_tests_properties(test_splunk_audit_${backend}_O${splunk_audit_opt} PROPERTIES
                LABELS "integration;network" TIMEOUT 120 SKIP_RETURN_CODE 77)
        endforeach()
        foreach(kafka_produce_opt 0 2)
            add_test(NAME test_kafka_produce_${backend}_O${kafka_produce_opt}
                COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_kafka_produce.py
                    --server $<TARGET_FILE:rut> --testdata ${RUT_TLS_TESTDATA_DIR}
                    --backend ${backend} --opt ${kafka_produce_opt})
            set_tests_properties(test_kafka_produce_${backend}_O${kafka_produce_opt} PROPERTIES
                LABELS "integration;network" TIMEOUT 120 SKIP_RETURN_CODE 77)
        endforeach()
        foreach(kafka_audit_opt 0 2)
            add_test(NAME test_kafka_audit_${backend}_O${kafka_audit_opt}
                COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_kafka_audit.py
                    --server $<TARGET_FILE:rut> --testdata ${RUT_TLS_TESTDATA_DIR}
                    --backend ${backend} --opt ${kafka_audit_opt})
            set_tests_properties(test_kafka_audit_${backend}_O${kafka_audit_opt} PROPERTIES
                LABELS "integration;network" TIMEOUT 120 SKIP_RETURN_CODE 77)
        endforeach()
        foreach(kafka_poll_opt 0 2)
            add_test(NAME test_kafka_poll_${backend}_O${kafka_poll_opt}
                COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_kafka_poll.py
                    --server $<TARGET_FILE:rut> --testdata ${RUT_TLS_TESTDATA_DIR}
                    --backend ${backend} --opt ${kafka_poll_opt})
            set_tests_properties(test_kafka_poll_${backend}_O${kafka_poll_opt} PROPERTIES
                LABELS "integration;network" TIMEOUT 120 SKIP_RETURN_CODE 77)
        endforeach()
        foreach(solace_publish_opt 0 2)
            add_test(NAME test_solace_publish_${backend}_O${solace_publish_opt}
                COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_solace_publish.py
                    --server $<TARGET_FILE:rut> --testdata ${RUT_TLS_TESTDATA_DIR}
                    --backend ${backend} --opt ${solace_publish_opt})
            set_tests_properties(test_solace_publish_${backend}_O${solace_publish_opt} PROPERTIES
                LABELS "integration;network" TIMEOUT 120 SKIP_RETURN_CODE 77)
        endforeach()
        foreach(cloud_logging_opt 0 2)
            add_test(NAME test_cloud_logging_${backend}_O${cloud_logging_opt}
                COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_cloud_logging.py
                    --server $<TARGET_FILE:rut> --testdata ${RUT_TLS_TESTDATA_DIR}
                    --backend ${backend} --opt ${cloud_logging_opt})
            set_tests_properties(test_cloud_logging_${backend}_O${cloud_logging_opt} PROPERTIES
                LABELS "integration;network" TIMEOUT 120 SKIP_RETURN_CODE 77)
        endforeach()
        foreach(azure_function_opt 0 2)
            add_test(NAME test_azure_function_${backend}_O${azure_function_opt}
                COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_azure_function.py
                    --server $<TARGET_FILE:rut> --testdata ${RUT_TLS_TESTDATA_DIR}
                    --backend ${backend} --opt ${azure_function_opt})
            set_tests_properties(test_azure_function_${backend}_O${azure_function_opt} PROPERTIES
                LABELS "integration;network" TIMEOUT 120 SKIP_RETURN_CODE 77)
        endforeach()
        foreach(openfunction_opt 0 2)
            add_test(NAME test_openfunction_${backend}_O${openfunction_opt}
                COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_openfunction.py
                    --server $<TARGET_FILE:rut> --testdata ${RUT_TLS_TESTDATA_DIR}
                    --backend ${backend} --opt ${openfunction_opt})
            set_tests_properties(test_openfunction_${backend}_O${openfunction_opt} PROPERTIES
                LABELS "integration;network" TIMEOUT 120 SKIP_RETURN_CODE 77)
        endforeach()
        foreach(dynatrace_metrics_opt 0 2)
            add_test(NAME test_dynatrace_metrics_${backend}_O${dynatrace_metrics_opt}
                COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_dynatrace_metrics.py
                    --server $<TARGET_FILE:rut> --testdata ${RUT_TLS_TESTDATA_DIR}
                    --backend ${backend} --opt ${dynatrace_metrics_opt})
            set_tests_properties(test_dynatrace_metrics_${backend}_O${dynatrace_metrics_opt} PROPERTIES
                LABELS "integration;network" TIMEOUT 120 SKIP_RETURN_CODE 77)
        endforeach()
        foreach(consul_discovery_opt 0 2)
            add_test(NAME test_consul_discovery_${backend}_O${consul_discovery_opt}
                COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_consul_discovery.py
                    --server $<TARGET_FILE:rut> --testdata ${RUT_TLS_TESTDATA_DIR}
                    --backend ${backend} --opt ${consul_discovery_opt})
            set_tests_properties(test_consul_discovery_${backend}_O${consul_discovery_opt} PROPERTIES
                LABELS "integration;network" TIMEOUT 120 SKIP_RETURN_CODE 77)
        endforeach()
        foreach(developer_portal_opt 0 2)
            add_test(NAME test_developer_portal_${backend}_O${developer_portal_opt}
                COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_developer_portal.py
                    --server $<TARGET_FILE:rut> --backend ${backend} --opt ${developer_portal_opt})
            set_tests_properties(test_developer_portal_${backend}_O${developer_portal_opt} PROPERTIES
                LABELS "integration" TIMEOUT 120 SKIP_RETURN_CODE 77)
        endforeach()
        add_test(NAME test_wolf_auth_${backend}
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_wolf_auth.py
                --server $<TARGET_FILE:rut> --testdata ${RUT_TLS_TESTDATA_DIR} --backend ${backend})
        set_tests_properties(test_wolf_auth_${backend} PROPERTIES
            LABELS "integration;auth" TIMEOUT 90 SKIP_RETURN_CODE 77)
        foreach(catalog_opt 0 2)
            add_test(NAME test_catalog_adapter_${backend}_opt${catalog_opt}
                COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_catalog_adapter.py
                    --server $<TARGET_FILE:rut> --testdata ${RUT_TLS_TESTDATA_DIR}
                    --backend ${backend} --opt ${catalog_opt})
            set_tests_properties(test_catalog_adapter_${backend}_opt${catalog_opt} PROPERTIES
                LABELS "integration;network;kong-core" TIMEOUT 180 SKIP_RETURN_CODE 77)
        endforeach()
        add_test(NAME test_waf_auth_${backend}
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_waf_auth.py
                --server $<TARGET_FILE:rut> --testdata ${RUT_TLS_TESTDATA_DIR} --backend ${backend})
        set_tests_properties(test_waf_auth_${backend} PROPERTIES
            LABELS "integration;auth;network" TIMEOUT 120 SKIP_RETURN_CODE 77 RUN_SERIAL TRUE)
        add_test(NAME test_kafka_s3_clients_${backend}
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_kafka_s3_clients.py
                --server $<TARGET_FILE:rut> --testdata ${RUT_TLS_TESTDATA_DIR} --backend ${backend})
        set_tests_properties(test_kafka_s3_clients_${backend} PROPERTIES
            LABELS "integration;network" TIMEOUT 60 SKIP_RETURN_CODE 77)
        add_test(NAME test_ratelimit_leaky_${backend}
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_ratelimit_leaky.py
                --server $<TARGET_FILE:rut> --backend ${backend})
        set_tests_properties(test_ratelimit_leaky_${backend} PROPERTIES
            LABELS "integration" TIMEOUT 60)
        add_test(NAME test_http_call_${backend}
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_http_call.py
                --server $<TARGET_FILE:rut> --testdata ${RUT_TLS_TESTDATA_DIR} --backend ${backend})
        set_tests_properties(test_http_call_${backend} PROPERTIES
            LABELS "integration" TIMEOUT 60 SKIP_RETURN_CODE 77)
        foreach(rules_opt 0 2)
            add_test(NAME test_dynamic_request_rules_${backend}_opt${rules_opt}
                COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_dynamic_request_rules.py
                    --server $<TARGET_FILE:rut> --testdata ${RUT_TLS_TESTDATA_DIR}
                    --backend ${backend} --opt ${rules_opt})
            set_tests_properties(test_dynamic_request_rules_${backend}_opt${rules_opt} PROPERTIES
                LABELS "integration;network;kong-core" TIMEOUT 90 SKIP_RETURN_CODE 77)
        endforeach()
        add_test(NAME test_ratelimit_sliding_${backend}
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_ratelimit_sliding.py
                --server $<TARGET_FILE:rut> --backend ${backend})
        set_tests_properties(test_ratelimit_sliding_${backend} PROPERTIES
            LABELS "integration" TIMEOUT 60)
        add_test(NAME test_http_race_${backend}
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_http_race.py
                --server $<TARGET_FILE:rut> --testdata ${RUT_TLS_TESTDATA_DIR} --backend ${backend})
        set_tests_properties(test_http_race_${backend} PROPERTIES
            LABELS "integration" TIMEOUT 60 SKIP_RETURN_CODE 77)
        add_test(NAME test_http_fanout_${backend}
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_http_fanout.py
                --server $<TARGET_FILE:rut> --testdata ${RUT_TLS_TESTDATA_DIR} --backend ${backend})
        set_tests_properties(test_http_fanout_${backend} PROPERTIES
            LABELS "integration" TIMEOUT 60 SKIP_RETURN_CODE 77)
        add_test(NAME test_ratelimit_exact_${backend}
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_ratelimit_exact.py
                --server $<TARGET_FILE:rut> --backend ${backend})
        set_tests_properties(test_ratelimit_exact_${backend} PROPERTIES
            LABELS "integration" TIMEOUT 60)
        add_test(NAME test_forward_auth_${backend}
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_forward_auth.py
                --server $<TARGET_FILE:rut> --testdata ${RUT_TLS_TESTDATA_DIR} --backend ${backend})
        set_tests_properties(test_forward_auth_${backend} PROPERTIES
            LABELS "integration" TIMEOUT 60 SKIP_RETURN_CODE 77)
        add_test(NAME test_ratelimit_consumer_${backend}
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_ratelimit_consumer.py
                --server $<TARGET_FILE:rut> --backend ${backend})
        set_tests_properties(test_ratelimit_consumer_${backend} PROPERTIES
            LABELS "integration;auth" TIMEOUT 60 SKIP_RETURN_CODE 77)
        add_test(NAME test_hash_state_${backend}
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_hash_state.py
                --server $<TARGET_FILE:rut> --backend ${backend})
        set_tests_properties(test_hash_state_${backend} PROPERTIES
            LABELS "integration" TIMEOUT 60 SKIP_RETURN_CODE 77)
        add_test(NAME test_gauge_state_${backend}
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_gauge_state.py
                --server $<TARGET_FILE:rut> --backend ${backend})
        set_tests_properties(test_gauge_state_${backend} PROPERTIES
            LABELS "integration" TIMEOUT 60 SKIP_RETURN_CODE 77)
        add_test(NAME test_set_state_${backend}
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_set_state.py
                --server $<TARGET_FILE:rut> --backend ${backend})
        set_tests_properties(test_set_state_${backend} PROPERTIES
            LABELS "integration" TIMEOUT 60 SKIP_RETURN_CODE 77)
    endforeach()

    foreach(h1_tls_backend epoll io_uring)
        add_test(NAME test_h1_tls_source_${h1_tls_backend}
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_h1_tls_source.py
                --server $<TARGET_FILE:rut> --fixtures ${CMAKE_CURRENT_SOURCE_DIR}/fixtures
                --backend ${h1_tls_backend})
        set_tests_properties(test_h1_tls_source_${h1_tls_backend} PROPERTIES
            LABELS "network;cli" TIMEOUT 60)
    endforeach()
    add_test(NAME test_mtls_access_io_uring_skip
        COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_mtls_access_io_uring_skip.py
            --testdata ${RUT_TLS_TESTDATA_DIR})
    set_tests_properties(test_mtls_access_io_uring_skip PROPERTIES
        LABELS "integration;auth" TIMEOUT 30)
endif()

# Explicit absolute expiry stays within the existing client transport profile.
if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND RUT_ENABLE_JIT AND Python3_Interpreter_FOUND)
    foreach(expiry_protocol redis memcache)
        foreach(expiry_backend epoll io_uring)
            foreach(expiry_opt 0 2)
                add_test(NAME test_client_expiry_${expiry_protocol}_${expiry_backend}_opt${expiry_opt}
                    COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_client_expiry.py
                        --server $<TARGET_FILE:rut> --library ${PROJECT_SOURCE_DIR}/examples/clients
                        --protocol ${expiry_protocol} --backend ${expiry_backend} --opt ${expiry_opt})
                set_tests_properties(test_client_expiry_${expiry_protocol}_${expiry_backend}_opt${expiry_opt}
                    PROPERTIES LABELS "integration;network" TIMEOUT 600 SKIP_RETURN_CODE 77 RUN_SERIAL TRUE)
            endforeach()
            if(expiry_protocol STREQUAL "memcache")
                foreach(expiry_helpers mutations retrievals)
                    add_test(NAME test_client_expiry_memcache_${expiry_backend}_${expiry_helpers}
                        COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_client_expiry.py
                            --server $<TARGET_FILE:rut> --library ${PROJECT_SOURCE_DIR}/examples/clients
                            --protocol memcache --backend ${expiry_backend} --opt 2 --real
                            --helpers ${expiry_helpers})
                    set_tests_properties(test_client_expiry_memcache_${expiry_backend}_${expiry_helpers}
                        PROPERTIES LABELS "integration;network;docker" TIMEOUT 600 SKIP_RETURN_CODE 77 RUN_SERIAL TRUE)
                endforeach()
            endif()
            foreach(expiry_transport plain tls)
                set(expiry_tls_args)
                if(expiry_transport STREQUAL "tls")
                    list(APPEND expiry_tls_args --tls --testdata ${RUT_TLS_TESTDATA_DIR})
                endif()
                add_test(NAME test_client_expiry_${expiry_protocol}_${expiry_backend}_real_${expiry_transport}
                    COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_client_expiry.py
                        --server $<TARGET_FILE:rut> --library ${PROJECT_SOURCE_DIR}/examples/clients
                        --protocol ${expiry_protocol} --backend ${expiry_backend} --opt 2 --real ${expiry_tls_args})
                set_tests_properties(test_client_expiry_${expiry_protocol}_${expiry_backend}_real_${expiry_transport}
                    PROPERTIES LABELS "integration;network;docker" TIMEOUT 600 SKIP_RETURN_CODE 77 RUN_SERIAL TRUE)
            endforeach()
        endforeach()
    endforeach()
endif()

# Bounded connection health and server diagnostics.
if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND RUT_ENABLE_JIT AND Python3_Interpreter_FOUND)
    foreach(info_protocol redis memcache)
        foreach(info_backend epoll io_uring)
            foreach(info_opt 0 2)
                add_test(NAME test_client_info_${info_protocol}_${info_backend}_opt${info_opt}
                    COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_client_info.py
                        --server $<TARGET_FILE:rut> --library ${PROJECT_SOURCE_DIR}/examples/clients
                        --protocol ${info_protocol} --backend ${info_backend} --opt ${info_opt})
                set_tests_properties(test_client_info_${info_protocol}_${info_backend}_opt${info_opt}
                    PROPERTIES LABELS "integration;network" TIMEOUT 600 SKIP_RETURN_CODE 77 RUN_SERIAL TRUE)
            endforeach()
            add_test(NAME test_client_info_${info_protocol}_${info_backend}_tls
                COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_client_info.py
                    --server $<TARGET_FILE:rut> --library ${PROJECT_SOURCE_DIR}/examples/clients
                    --protocol ${info_protocol} --backend ${info_backend} --opt 2 --tls
                    --testdata ${RUT_TLS_TESTDATA_DIR})
            set_tests_properties(test_client_info_${info_protocol}_${info_backend}_tls
                PROPERTIES LABELS "integration;network" TIMEOUT 600 SKIP_RETURN_CODE 77 RUN_SERIAL TRUE)
            foreach(info_transport plain tls)
                set(info_tls_args)
                if(info_transport STREQUAL "tls")
                    list(APPEND info_tls_args --tls --testdata ${RUT_TLS_TESTDATA_DIR})
                endif()
                add_test(NAME test_client_info_${info_protocol}_${info_backend}_real_${info_transport}
                    COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_client_info.py
                        --server $<TARGET_FILE:rut> --library ${PROJECT_SOURCE_DIR}/examples/clients
                        --protocol ${info_protocol} --backend ${info_backend} --opt 2 --real ${info_tls_args})
                set_tests_properties(test_client_info_${info_protocol}_${info_backend}_real_${info_transport}
                    PROPERTIES LABELS "integration;network;docker" TIMEOUT 600 SKIP_RETURN_CODE 77 RUN_SERIAL TRUE)
            endforeach()
        endforeach()
    endforeach()
endif()

# Bounded multi-key cache invalidation.
if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND RUT_ENABLE_JIT AND Python3_Interpreter_FOUND)
    foreach(invalidation_protocol redis memcache)
        foreach(invalidation_backend epoll io_uring)
            foreach(invalidation_opt 0 2)
                add_test(NAME test_client_invalidation_${invalidation_protocol}_${invalidation_backend}_opt${invalidation_opt}
                    COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_client_invalidation.py
                        --server $<TARGET_FILE:rut> --library ${PROJECT_SOURCE_DIR}/examples/clients
                        --protocol ${invalidation_protocol} --backend ${invalidation_backend} --opt ${invalidation_opt})
                set_tests_properties(test_client_invalidation_${invalidation_protocol}_${invalidation_backend}_opt${invalidation_opt}
                    PROPERTIES LABELS "integration;network" TIMEOUT 600 SKIP_RETURN_CODE 77 RUN_SERIAL TRUE)
            endforeach()
            add_test(NAME test_client_invalidation_${invalidation_protocol}_${invalidation_backend}_tls
                COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_client_invalidation.py
                    --server $<TARGET_FILE:rut> --library ${PROJECT_SOURCE_DIR}/examples/clients
                    --protocol ${invalidation_protocol} --backend ${invalidation_backend} --opt 2 --tls
                    --testdata ${RUT_TLS_TESTDATA_DIR})
            set_tests_properties(test_client_invalidation_${invalidation_protocol}_${invalidation_backend}_tls
                PROPERTIES LABELS "integration;network" TIMEOUT 600 SKIP_RETURN_CODE 77 RUN_SERIAL TRUE)
            foreach(invalidation_transport plain tls)
                set(invalidation_tls_args)
                if(invalidation_transport STREQUAL "tls")
                    list(APPEND invalidation_tls_args --tls --testdata ${RUT_TLS_TESTDATA_DIR})
                endif()
                add_test(NAME test_client_invalidation_${invalidation_protocol}_${invalidation_backend}_real_${invalidation_transport}
                    COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_client_invalidation.py
                        --server $<TARGET_FILE:rut> --library ${PROJECT_SOURCE_DIR}/examples/clients
                        --protocol ${invalidation_protocol} --backend ${invalidation_backend} --opt 2 --real ${invalidation_tls_args})
                set_tests_properties(test_client_invalidation_${invalidation_protocol}_${invalidation_backend}_real_${invalidation_transport}
                    PROPERTIES LABELS "integration;network;docker" TIMEOUT 600 SKIP_RETURN_CODE 77 RUN_SERIAL TRUE)
            endforeach()
        endforeach()
    endforeach()
endif()

if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND RUT_ENABLE_JIT AND Python3_Interpreter_FOUND)
    add_test(NAME test_client_invalidation_memcache_composition
        COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_client_invalidation.py
            --server $<TARGET_FILE:rut> --library ${PROJECT_SOURCE_DIR}/examples/clients
            --protocol memcache --backend epoll --opt 0 --compose)
    set_tests_properties(test_client_invalidation_memcache_composition
        PROPERTIES LABELS "integration;network" TIMEOUT 600 SKIP_RETURN_CODE 77 RUN_SERIAL TRUE)
endif()

# Authenticated RESP3 and challenge-gated Memcached text sessions.
if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND RUT_ENABLE_JIT AND Python3_Interpreter_FOUND)
    foreach(auth_protocol redis memcache)
        foreach(auth_backend epoll io_uring)
            foreach(auth_opt 0 2)
                add_test(NAME test_client_auth_${auth_protocol}_${auth_backend}_opt${auth_opt}
                    COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_client_auth.py
                        --server $<TARGET_FILE:rut> --library ${PROJECT_SOURCE_DIR}/examples/clients
                        --protocol ${auth_protocol} --backend ${auth_backend} --opt ${auth_opt})
                set_tests_properties(test_client_auth_${auth_protocol}_${auth_backend}_opt${auth_opt}
                    PROPERTIES LABELS "integration;network" TIMEOUT 600 SKIP_RETURN_CODE 77 RUN_SERIAL TRUE)
            endforeach()
            add_test(NAME test_client_auth_${auth_protocol}_${auth_backend}_tls
                COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_client_auth.py
                    --server $<TARGET_FILE:rut> --library ${PROJECT_SOURCE_DIR}/examples/clients
                    --protocol ${auth_protocol} --backend ${auth_backend} --opt 2 --tls
                    --testdata ${RUT_TLS_TESTDATA_DIR})
            set_tests_properties(test_client_auth_${auth_protocol}_${auth_backend}_tls
                PROPERTIES LABELS "integration;network" TIMEOUT 600 SKIP_RETURN_CODE 77 RUN_SERIAL TRUE)
            foreach(auth_transport plain tls)
                set(auth_tls_args)
                if(auth_transport STREQUAL "tls")
                    list(APPEND auth_tls_args --tls --testdata ${RUT_TLS_TESTDATA_DIR})
                endif()
                add_test(NAME test_client_auth_${auth_protocol}_${auth_backend}_real_${auth_transport}
                    COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_client_auth.py
                        --server $<TARGET_FILE:rut> --library ${PROJECT_SOURCE_DIR}/examples/clients
                        --protocol ${auth_protocol} --backend ${auth_backend} --opt 2 --real ${auth_tls_args})
                set_tests_properties(test_client_auth_${auth_protocol}_${auth_backend}_real_${auth_transport}
                    PROPERTIES LABELS "integration;network;docker" TIMEOUT 600 SKIP_RETURN_CODE 77 RUN_SERIAL TRUE)
            endforeach()
        endforeach()
    endforeach()
    add_test(NAME test_redis_commands_procfs_child_race
        COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_redis_commands_procfs_race.py
            --server $<TARGET_FILE:rut> --library ${PROJECT_SOURCE_DIR}/examples/clients)
    set_tests_properties(test_redis_commands_procfs_child_race PROPERTIES
        LABELS "integration;network" TIMEOUT 180 SKIP_RETURN_CODE 77 RUN_SERIAL TRUE)
endif()

if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND RUT_ENABLE_JIT AND Python3_Interpreter_FOUND)
    foreach(read_control_protocol redis memcache)
        foreach(read_control_backend epoll io_uring)
            foreach(read_control_opt 0 2)
                add_test(NAME test_client_read_control_${read_control_protocol}_${read_control_backend}_opt${read_control_opt}
                    COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_client_read_control.py
                        --server $<TARGET_FILE:rut> --library ${PROJECT_SOURCE_DIR}/examples/clients
                        --protocol ${read_control_protocol} --backend ${read_control_backend} --opt ${read_control_opt})
                set_tests_properties(test_client_read_control_${read_control_protocol}_${read_control_backend}_opt${read_control_opt}
                    PROPERTIES LABELS "integration;network" TIMEOUT 600 SKIP_RETURN_CODE 77 RUN_SERIAL TRUE)
            endforeach()
            add_test(NAME test_client_read_control_${read_control_protocol}_${read_control_backend}_tls
                COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_client_read_control.py
                    --server $<TARGET_FILE:rut> --library ${PROJECT_SOURCE_DIR}/examples/clients
                    --protocol ${read_control_protocol} --backend ${read_control_backend} --opt 2 --tls
                    --testdata ${RUT_TLS_TESTDATA_DIR})
            set_tests_properties(test_client_read_control_${read_control_protocol}_${read_control_backend}_tls
                PROPERTIES LABELS "integration;network" TIMEOUT 600 SKIP_RETURN_CODE 77 RUN_SERIAL TRUE)
            foreach(read_control_transport plain tls)
                set(read_control_tls_args)
                if(read_control_transport STREQUAL "tls")
                    list(APPEND read_control_tls_args --tls --testdata ${RUT_TLS_TESTDATA_DIR})
                endif()
                add_test(NAME test_client_read_control_${read_control_protocol}_${read_control_backend}_real_${read_control_transport}
                    COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_client_read_control.py
                        --server $<TARGET_FILE:rut> --library ${PROJECT_SOURCE_DIR}/examples/clients
                        --protocol ${read_control_protocol} --backend ${read_control_backend} --opt 2 --real ${read_control_tls_args})
                set_tests_properties(test_client_read_control_${read_control_protocol}_${read_control_backend}_real_${read_control_transport}
                    PROPERTIES LABELS "integration;network;docker" TIMEOUT 600 SKIP_RETURN_CODE 77 RUN_SERIAL TRUE)
            endforeach()
        endforeach()
    endforeach()
endif()

if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND RUT_ENABLE_JIT AND Python3_Interpreter_FOUND)
    foreach(conditional_protocol redis memcache)
        foreach(conditional_backend epoll io_uring)
            foreach(conditional_opt 0 2)
                add_test(NAME test_client_conditional_${conditional_protocol}_${conditional_backend}_opt${conditional_opt}
                    COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_client_conditional.py
                        --server $<TARGET_FILE:rut> --library ${PROJECT_SOURCE_DIR}/examples/clients
                        --protocol ${conditional_protocol} --backend ${conditional_backend} --opt ${conditional_opt})
                set_tests_properties(test_client_conditional_${conditional_protocol}_${conditional_backend}_opt${conditional_opt}
                    PROPERTIES LABELS "integration;network" TIMEOUT 600 SKIP_RETURN_CODE 77 RUN_SERIAL TRUE)
            endforeach()
            add_test(NAME test_client_conditional_${conditional_protocol}_${conditional_backend}_tls
                COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_client_conditional.py
                    --server $<TARGET_FILE:rut> --library ${PROJECT_SOURCE_DIR}/examples/clients
                    --protocol ${conditional_protocol} --backend ${conditional_backend} --opt 2 --tls
                    --testdata ${RUT_TLS_TESTDATA_DIR})
            set_tests_properties(test_client_conditional_${conditional_protocol}_${conditional_backend}_tls
                PROPERTIES LABELS "integration;network" TIMEOUT 600 SKIP_RETURN_CODE 77 RUN_SERIAL TRUE)
            foreach(conditional_transport plain tls)
                set(conditional_tls_args)
                if(conditional_transport STREQUAL "tls")
                    list(APPEND conditional_tls_args --tls --testdata ${RUT_TLS_TESTDATA_DIR})
                endif()
                add_test(NAME test_client_conditional_${conditional_protocol}_${conditional_backend}_real_${conditional_transport}
                    COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_client_conditional.py
                        --server $<TARGET_FILE:rut> --library ${PROJECT_SOURCE_DIR}/examples/clients
                        --protocol ${conditional_protocol} --backend ${conditional_backend} --opt 2 --real ${conditional_tls_args})
                set_tests_properties(test_client_conditional_${conditional_protocol}_${conditional_backend}_real_${conditional_transport}
                    PROPERTIES LABELS "integration;network;docker" TIMEOUT 600 SKIP_RETURN_CODE 77 RUN_SERIAL TRUE)
            endforeach()
        endforeach()
    endforeach()
    add_test(NAME test_client_conditional_redis_composition
        COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_client_conditional.py
            --server $<TARGET_FILE:rut> --library ${PROJECT_SOURCE_DIR}/examples/clients
            --protocol redis --backend epoll --opt 0 --compose)
    set_tests_properties(test_client_conditional_redis_composition
        PROPERTIES LABELS "integration;network" TIMEOUT 600 SKIP_RETURN_CODE 77 RUN_SERIAL TRUE)
endif()

if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND RUT_ENABLE_JIT AND Python3_Interpreter_FOUND)
    foreach(cache_reads_protocol redis memcache)
        foreach(cache_reads_backend epoll io_uring)
            foreach(cache_reads_opt 0 2)
                add_test(NAME test_client_cache_reads_${cache_reads_protocol}_${cache_reads_backend}_opt${cache_reads_opt}
                    COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_client_cache_reads.py
                        --server $<TARGET_FILE:rut> --library ${PROJECT_SOURCE_DIR}/examples/clients
                        --protocol ${cache_reads_protocol} --backend ${cache_reads_backend} --opt ${cache_reads_opt})
                set_tests_properties(test_client_cache_reads_${cache_reads_protocol}_${cache_reads_backend}_opt${cache_reads_opt}
                    PROPERTIES LABELS "integration;network" TIMEOUT 600 SKIP_RETURN_CODE 77 RUN_SERIAL TRUE)
            endforeach()
            add_test(NAME test_client_cache_reads_${cache_reads_protocol}_${cache_reads_backend}_tls
                COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_client_cache_reads.py
                    --server $<TARGET_FILE:rut> --library ${PROJECT_SOURCE_DIR}/examples/clients
                    --protocol ${cache_reads_protocol} --backend ${cache_reads_backend} --opt 2 --tls
                    --testdata ${RUT_TLS_TESTDATA_DIR})
            set_tests_properties(test_client_cache_reads_${cache_reads_protocol}_${cache_reads_backend}_tls
                PROPERTIES LABELS "integration;network" TIMEOUT 600 SKIP_RETURN_CODE 77 RUN_SERIAL TRUE)
            foreach(cache_reads_transport plain tls)
                set(cache_reads_tls_args)
                if(cache_reads_transport STREQUAL "tls")
                    list(APPEND cache_reads_tls_args --tls --testdata ${RUT_TLS_TESTDATA_DIR})
                endif()
                add_test(NAME test_client_cache_reads_${cache_reads_protocol}_${cache_reads_backend}_real_${cache_reads_transport}
                    COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_client_cache_reads.py
                        --server $<TARGET_FILE:rut> --library ${PROJECT_SOURCE_DIR}/examples/clients
                        --protocol ${cache_reads_protocol} --backend ${cache_reads_backend} --opt 2 --real ${cache_reads_tls_args})
                set_tests_properties(test_client_cache_reads_${cache_reads_protocol}_${cache_reads_backend}_real_${cache_reads_transport}
                    PROPERTIES LABELS "integration;network;docker" TIMEOUT 600 SKIP_RETURN_CODE 77 RUN_SERIAL TRUE)
            endforeach()
        endforeach()
    endforeach()
endif()

if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND RUT_ENABLE_JIT AND Python3_Interpreter_FOUND)
    foreach(meta_backend epoll io_uring)
        set(meta_command ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_memcache_meta.py
            --server $<TARGET_FILE:rut> --library ${PROJECT_SOURCE_DIR}/examples/clients
            --backend ${meta_backend} --testdata ${RUT_TLS_TESTDATA_DIR})
        foreach(meta_opt 0 2)
            add_test(NAME test_memcache_meta_${meta_backend}_opt${meta_opt}
                COMMAND ${meta_command} --opt ${meta_opt})
            set_tests_properties(test_memcache_meta_${meta_backend}_opt${meta_opt}
                PROPERTIES LABELS "integration;network" TIMEOUT 600 SKIP_RETURN_CODE 77 RUN_SERIAL TRUE)
        endforeach()
        add_test(NAME test_memcache_meta_${meta_backend}_tls
            COMMAND ${meta_command} --opt 2 --tls)
        set_tests_properties(test_memcache_meta_${meta_backend}_tls
            PROPERTIES LABELS "integration;network" TIMEOUT 600 SKIP_RETURN_CODE 77 RUN_SERIAL TRUE)
        foreach(meta_transport plain tls)
            set(meta_tls_args)
            if(meta_transport STREQUAL "tls")
                list(APPEND meta_tls_args --tls)
            endif()
            add_test(NAME test_memcache_meta_${meta_backend}_real_${meta_transport}
                COMMAND ${meta_command} --opt 2 --real ${meta_tls_args})
            set_tests_properties(test_memcache_meta_${meta_backend}_real_${meta_transport}
                PROPERTIES LABELS "integration;network;docker" TIMEOUT 600 SKIP_RETURN_CODE 77 RUN_SERIAL TRUE)
        endforeach()
    endforeach()
endif()

if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND RUT_ENABLE_JIT AND Python3_Interpreter_FOUND)
    foreach(chunked_backend epoll io_uring)
        add_test(NAME test_limited_chunked_requests_${chunked_backend}
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_limited_chunked_requests.py
                    --server $<TARGET_FILE:rut> --backend ${chunked_backend})
        set_tests_properties(test_limited_chunked_requests_${chunked_backend} PROPERTIES
            LABELS "integration;network;kong-core" TIMEOUT 90 SKIP_RETURN_CODE 77)
    endforeach()
endif()

if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND RUT_ENABLE_JIT AND Python3_Interpreter_FOUND)
    foreach(meter_backend epoll io_uring)
        foreach(meter_opt 0 2)
            add_test(NAME test_redis_report_meter_${meter_backend}_opt${meter_opt}
                COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_redis_report_meter.py
                    --server $<TARGET_FILE:rut> --testdata ${RUT_TLS_TESTDATA_DIR}
                    --backend ${meter_backend} --opt ${meter_opt})
            set_tests_properties(test_redis_report_meter_${meter_backend}_opt${meter_opt} PROPERTIES
                LABELS "integration;network" TIMEOUT 300 SKIP_RETURN_CODE 77 RUN_SERIAL TRUE)
            add_test(NAME test_redis_report_meter_live_${meter_backend}_opt${meter_opt}
                COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_redis_report_meter.py
                    --server $<TARGET_FILE:rut> --testdata ${RUT_TLS_TESTDATA_DIR}
                    --backend ${meter_backend} --opt ${meter_opt} --real-redis)
            set_tests_properties(test_redis_report_meter_live_${meter_backend}_opt${meter_opt} PROPERTIES
                LABELS "integration;network;docker" TIMEOUT 300 SKIP_RETURN_CODE 77 RUN_SERIAL TRUE)
        endforeach()
    endforeach()
endif()

# Capability ledger: expected current gaps, with supported controls.
# Passing these tests does not mean Kong routing parity has been achieved.
if(RUT_ENABLE_JIT)
    add_test(NAME test_kong_routing_gap_frontend
        COMMAND test_frontend --filter=kong_routing_gap)
    set_tests_properties(test_kong_routing_gap_frontend PROPERTIES
        LABELS "unit;compiler;kong-gap" TIMEOUT 60)
endif()
add_test(NAME test_kong_routing_gap_network
    COMMAND test_network --filter=kong_routing_gap)
set_tests_properties(test_kong_routing_gap_network PROPERTIES
    LABELS "unit;network;kong-gap" TIMEOUT 60)

if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND RUT_ENABLE_JIT AND Python3_Interpreter_FOUND)
    foreach(method_backend epoll io_uring)
        add_test(NAME test_method_rewrite_${method_backend}
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_method_rewrite.py
                --server $<TARGET_FILE:rut> --backend ${method_backend})
        set_tests_properties(test_method_rewrite_${method_backend} PROPERTIES
            LABELS "integration;compiler;network" TIMEOUT 90 SKIP_RETURN_CODE 77)
    endforeach()
endif()

if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND RUT_ENABLE_JIT AND Python3_Interpreter_FOUND)
    foreach(routing_backend epoll io_uring)
        add_test(NAME test_routing_capabilities_${routing_backend}
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_routing_capabilities.py
                --server $<TARGET_FILE:rut> --backend ${routing_backend})
        set_tests_properties(test_routing_capabilities_${routing_backend} PROPERTIES
            LABELS "integration;compiler;network;routing-capability" TIMEOUT 60 SKIP_RETURN_CODE 77)
    endforeach()
endif()

if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND RUT_ENABLE_JIT AND Python3_Interpreter_FOUND)
    foreach(routing_backend epoll io_uring)
        foreach(routing_profile h2 tls h2_tls)
            set(routing_profile_args)
            if(routing_profile MATCHES "h2")
                list(APPEND routing_profile_args --h2)
            endif()
            if(routing_profile MATCHES "tls")
                list(APPEND routing_profile_args --tls --testdata ${RUT_TLS_TESTDATA_DIR})
            endif()
            add_test(NAME test_routing_capabilities_${routing_backend}_${routing_profile}
                COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_routing_capabilities.py
                    --server $<TARGET_FILE:rut> --backend ${routing_backend} ${routing_profile_args})
            set_tests_properties(test_routing_capabilities_${routing_backend}_${routing_profile} PROPERTIES
                LABELS "integration;compiler;network;routing-capability" TIMEOUT 60 SKIP_RETURN_CODE 77)
        endforeach()
    endforeach()
endif()

if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND RUT_ENABLE_JIT AND Python3_Interpreter_FOUND)
    foreach(weighted_backend epoll io_uring)
        add_test(NAME test_h1_long_route_${weighted_backend}
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_h1_long_route.py
                --server $<TARGET_FILE:rut> --backend ${weighted_backend})
        set_tests_properties(test_h1_long_route_${weighted_backend} PROPERTIES
            LABELS "integration;network;routing" TIMEOUT 90 SKIP_RETURN_CODE 77)
        add_test(NAME test_passive_health_${weighted_backend}
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_passive_health.py
                --server $<TARGET_FILE:rut> --backend ${weighted_backend})
        set_tests_properties(test_passive_health_${weighted_backend} PROPERTIES
            LABELS "integration;network;health;kong-core" TIMEOUT 60 SKIP_RETURN_CODE 77)
        add_test(NAME test_h2_failover_${weighted_backend}
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_h2_failover.py
                --server $<TARGET_FILE:rut> --backend ${weighted_backend})
        set_tests_properties(test_h2_failover_${weighted_backend} PROPERTIES
            LABELS "integration;network;load-balance;kong-core" TIMEOUT 90 SKIP_RETURN_CODE 77)
        add_test(NAME test_consistent_hash_${weighted_backend}
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_consistent_hash.py
                --server $<TARGET_FILE:rut> --backend ${weighted_backend})
        set_tests_properties(test_consistent_hash_${weighted_backend} PROPERTIES
            LABELS "integration;network;load-balance;kong-core" TIMEOUT 60 SKIP_RETURN_CODE 77)
        add_test(NAME test_route_request_body_limit_${weighted_backend}
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_route_request_body_limit.py
                --server $<TARGET_FILE:rut> --backend ${weighted_backend})
        set_tests_properties(test_route_request_body_limit_${weighted_backend} PROPERTIES
            LABELS "integration;network;kong-core" TIMEOUT 60 SKIP_RETURN_CODE 77)
        add_test(NAME test_weighted_upstream_${weighted_backend}
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_weighted_upstream.py
                --server $<TARGET_FILE:rut> --backend ${weighted_backend})
        set_tests_properties(test_weighted_upstream_${weighted_backend} PROPERTIES
            LABELS "integration;network;load-balance;kong-core" TIMEOUT 60 SKIP_RETURN_CODE 77)
    endforeach()
endif()

if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND RUT_ENABLE_JIT AND Python3_Interpreter_FOUND)
    foreach(health_backend epoll io_uring)
        add_test(NAME test_tcp_health_${health_backend}
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_tcp_health.py
                --server $<TARGET_FILE:rut> --backend ${health_backend})
        set_tests_properties(test_tcp_health_${health_backend} PROPERTIES
            LABELS "integration;network;health;kong-core" TIMEOUT 60 SKIP_RETURN_CODE 77)
        add_test(NAME test_https_health_${health_backend}
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_https_health.py
                --server $<TARGET_FILE:rut> --backend ${health_backend})
        set_tests_properties(test_https_health_${health_backend} PROPERTIES
            LABELS "integration;network;health;kong-core" TIMEOUT 60 SKIP_RETURN_CODE 77)
        add_test(NAME test_active_health_${health_backend}
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_active_health.py
                --server $<TARGET_FILE:rut> --backend ${health_backend})
        set_tests_properties(test_active_health_${health_backend} PROPERTIES
            LABELS "integration;network;health;kong-core" TIMEOUT 60 SKIP_RETURN_CODE 77)
    endforeach()
endif()

if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND RUT_ENABLE_JIT AND Python3_Interpreter_FOUND)
    foreach(body_idle_backend epoll io_uring)
        add_test(NAME test_response_body_idle_timeout_${body_idle_backend}
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_response_body_idle_timeout.py
                --server $<TARGET_FILE:rut> --backend ${body_idle_backend})
        set_tests_properties(test_response_body_idle_timeout_${body_idle_backend} PROPERTIES
            LABELS "integration;network;kong-core" TIMEOUT 60 SKIP_RETURN_CODE 77)
    endforeach()

    foreach(write_timeout_backend epoll io_uring)
        add_test(NAME test_upstream_write_timeout_${write_timeout_backend}
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_upstream_write_timeout.py
                --server $<TARGET_FILE:rut> --backend ${write_timeout_backend})
        set_tests_properties(test_upstream_write_timeout_${write_timeout_backend} PROPERTIES
            LABELS "integration;network;kong-core" TIMEOUT 60 SKIP_RETURN_CODE 77)
    endforeach()

    foreach(upstream_dns_backend epoll io_uring)
        add_test(NAME test_upstream_dns_snapshot_${upstream_dns_backend}
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_upstream_dns_snapshot.py
                --server $<TARGET_FILE:rut> --backend ${upstream_dns_backend})
        set_tests_properties(test_upstream_dns_snapshot_${upstream_dns_backend} PROPERTIES
            LABELS "integration;network;kong-core" TIMEOUT 120 SKIP_RETURN_CODE 77)
    endforeach()

    foreach(upstream_dns_backend epoll io_uring)
        add_test(NAME test_upstream_dns_live_${upstream_dns_backend}
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_upstream_dns_live.py
                --server $<TARGET_FILE:rut> --backend ${upstream_dns_backend})
        set_tests_properties(test_upstream_dns_live_${upstream_dns_backend} PROPERTIES
            LABELS "integration;network;kong-core" TIMEOUT 120 SKIP_RETURN_CODE 77)
    endforeach()

    foreach(header_timeout_backend epoll io_uring)
        add_test(NAME test_response_header_timeout_${header_timeout_backend}
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_response_header_timeout.py
                --server $<TARGET_FILE:rut> --backend ${header_timeout_backend}
                --fixtures ${CMAKE_CURRENT_SOURCE_DIR}/fixtures)
        set_tests_properties(test_response_header_timeout_${header_timeout_backend} PROPERTIES
            LABELS "integration;network;timeout" TIMEOUT 60 SKIP_RETURN_CODE 77)
    endforeach()
endif()
if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND RUT_ENABLE_JIT AND Python3_Interpreter_FOUND)
    add_test(NAME test_site_release
        COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_site_release.py
            --server $<TARGET_FILE:rut> --compiler $<TARGET_FILE:rut-compile>
            --config-cli ${PROJECT_SOURCE_DIR}/helpers/config/config.py
            --release-cli ${PROJECT_SOURCE_DIR}/helpers/config/release.py)
    set_tests_properties(test_site_release PROPERTIES
        LABELS "integration;network;kong-core" TIMEOUT 120 RUN_SERIAL TRUE)

    add_test(NAME test_offline_gitops
        COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_gitops.py
            --compiler $<TARGET_FILE:rut-compile>
            --config-cli ${PROJECT_SOURCE_DIR}/helpers/config/config.py
            --gitops-cli ${PROJECT_SOURCE_DIR}/helpers/config/gitops.py)
    set_tests_properties(test_offline_gitops PROPERTIES
        LABELS "integration;kong-core" TIMEOUT 120 RUN_SERIAL TRUE)

    add_test(NAME test_local_workspaces
        COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_workspaces.py
            --server $<TARGET_FILE:rut> --compiler $<TARGET_FILE:rut-compile>
            --config-cli ${PROJECT_SOURCE_DIR}/helpers/config/config.py
            --workspace-cli ${PROJECT_SOURCE_DIR}/helpers/config/workspaces.py)
    set_tests_properties(test_local_workspaces PROPERTIES
        LABELS "integration;network;kong-core" TIMEOUT 120 RUN_SERIAL TRUE)

    add_test(NAME test_config_admin
        COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_config_admin.py
            --compiler $<TARGET_FILE:rut-compile>
            --config-cli ${PROJECT_SOURCE_DIR}/helpers/config/config.py
            --admin-cli ${PROJECT_SOURCE_DIR}/helpers/config/admin.py)
    set_tests_properties(test_config_admin PROPERTIES
        LABELS "integration;kong-core" TIMEOUT 120 RUN_SERIAL TRUE)

    foreach(ingress_backend epoll io_uring)
        add_test(NAME test_ingress_translation_${ingress_backend}
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_ingress_translation.py
                --server $<TARGET_FILE:rut> --cli ${PROJECT_SOURCE_DIR}/helpers/config/ingress.py
                --backend ${ingress_backend})
        set_tests_properties(test_ingress_translation_${ingress_backend} PROPERTIES
            LABELS "integration;network;kong-core" TIMEOUT 120 RUN_SERIAL TRUE)
    endforeach()

    foreach(snapshot_backend epoll io_uring)
        add_test(NAME test_config_snapshots_${snapshot_backend}
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_config_snapshots.py
                --server $<TARGET_FILE:rut> --compiler $<TARGET_FILE:rut-compile>
                --cli ${PROJECT_SOURCE_DIR}/helpers/config/config.py --backend ${snapshot_backend})
        set_tests_properties(test_config_snapshots_${snapshot_backend} PROPERTIES
            LABELS "integration;network;kong-core" TIMEOUT 120 RUN_SERIAL TRUE)
    endforeach()

    foreach(readiness_backend epoll io_uring)
        add_test(NAME test_upstream_initial_readiness_${readiness_backend}
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_upstream_initial_readiness.py
                --server $<TARGET_FILE:rut> --backend ${readiness_backend})
        set_tests_properties(test_upstream_initial_readiness_${readiness_backend} PROPERTIES
            LABELS "integration;network;health" TIMEOUT 60 SKIP_RETURN_CODE 77)
    endforeach()
endif()

if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND RUT_ENABLE_JIT AND Python3_Interpreter_FOUND)
    foreach(quota_backend epoll io_uring)
        foreach(quota_opt 0 2)
            add_test(NAME test_redis_service_quota_${quota_backend}_opt${quota_opt}
                COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_redis_service_quota.py
                    --server $<TARGET_FILE:rut> --backend ${quota_backend} --opt ${quota_opt})
            set_tests_properties(test_redis_service_quota_${quota_backend}_opt${quota_opt} PROPERTIES
                LABELS "integration;network" TIMEOUT 300 SKIP_RETURN_CODE 77 RUN_SERIAL TRUE)
        endforeach()
        add_test(NAME test_redis_service_quota_live_${quota_backend}
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_redis_service_quota.py
                --server $<TARGET_FILE:rut> --backend ${quota_backend} --opt 2 --real-redis)
        set_tests_properties(test_redis_service_quota_live_${quota_backend} PROPERTIES
            LABELS "integration;network;docker" TIMEOUT 300 SKIP_RETURN_CODE 77 RUN_SERIAL TRUE)
    endforeach()
endif()

if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND RUT_ENABLE_JIT AND Python3_Interpreter_FOUND)
    foreach(reuse_backend epoll io_uring)
        add_test(NAME test_h2_proxy_reuse_${reuse_backend}
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_h2_proxy_reuse.py
                --server $<TARGET_FILE:rut> --backend ${reuse_backend})
        set_tests_properties(test_h2_proxy_reuse_${reuse_backend} PROPERTIES
            LABELS "integration;network;http2" TIMEOUT 60 SKIP_RETURN_CODE 77 RUN_SERIAL TRUE)
    endforeach()
endif()

if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND RUT_ENABLE_JIT AND Python3_Interpreter_FOUND)
    foreach(approval_backend epoll io_uring)
        foreach(approval_opt 0 2)
            add_test(NAME test_application_approval_${approval_backend}_opt${approval_opt}
                COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_application_approval.py
                    --server $<TARGET_FILE:rut>
                    --source ${PROJECT_SOURCE_DIR}/examples/application-approval.rut
                    --fixtures ${CMAKE_CURRENT_SOURCE_DIR}/fixtures
                    --backend ${approval_backend} --opt ${approval_opt})
            set_tests_properties(test_application_approval_${approval_backend}_opt${approval_opt} PROPERTIES
                LABELS "integration;network;docker;kong-core" TIMEOUT 120 SKIP_RETURN_CODE 77 RUN_SERIAL TRUE)
        endforeach()
    endforeach()
endif()

if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND RUT_ENABLE_JIT AND Python3_Interpreter_FOUND)
    foreach(alternate_backend epoll io_uring)
        add_test(NAME test_cli_alternate_config_${alternate_backend}
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_cli_alternate_config.py
                --server $<TARGET_FILE:rut> --backend ${alternate_backend})
        set_tests_properties(test_cli_alternate_config_${alternate_backend} PROPERTIES
            LABELS "integration;network;kong-core" TIMEOUT 240 RUN_SERIAL TRUE
            SKIP_RETURN_CODE 77)
    endforeach()
    add_test(NAME test_cli_alternate_config_startup
        COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_cli_alternate_config_startup.py)
    set_tests_properties(test_cli_alternate_config_startup PROPERTIES
        LABELS "integration;network;kong-core" TIMEOUT 10)
endif()

if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND RUT_ENABLE_JIT)
    foreach(backend IN ITEMS epoll io_uring)
        add_test(NAME test_cli_grpc_web_${backend}
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_cli_grpc_web.py
                    $<TARGET_FILE:rut> ${backend})
        set_tests_properties(test_cli_grpc_web_${backend} PROPERTIES
            LABELS "cli;grpc;network" RUN_SERIAL TRUE TIMEOUT 120 SKIP_RETURN_CODE 77)
    endforeach()
endif()

if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    add_executable(test_l4_poll test_l4_poll.cc)
    target_include_directories(test_l4_poll PRIVATE ${PROJECT_SOURCE_DIR}/testing)
    target_link_libraries(test_l4_poll rut_runtime)
    add_test(NAME test_l4_poll COMMAND test_l4_poll)
    set_tests_properties(test_l4_poll PROPERTIES LABELS "unit;network" TIMEOUT 30)
    if(TARGET check)
        add_dependencies(check test_l4_poll)
    endif()
endif()

if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    foreach(backend IN ITEMS epoll io_uring)
        add_test(NAME test_kafka_proxy_${backend}
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_kafka_proxy.py
                    $<TARGET_FILE:rut> ${backend})
        set_tests_properties(test_kafka_proxy_${backend} PROPERTIES
            LABELS "integration;network" TIMEOUT 90 SKIP_RETURN_CODE 77 RUN_SERIAL TRUE)
        add_test(NAME test_kafka_proxy_live_${backend}
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_kafka_proxy.py
                    $<TARGET_FILE:rut> ${backend} --live)
        set_tests_properties(test_kafka_proxy_live_${backend} PROPERTIES
            LABELS "integration;network;docker" TIMEOUT 300 SKIP_RETURN_CODE 77 RUN_SERIAL TRUE)
        add_test(NAME test_cli_tcp_proxy_${backend}
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_cli_tcp_proxy.py
                    $<TARGET_FILE:rut> ${backend})
        set_tests_properties(test_cli_tcp_proxy_${backend} PROPERTIES
            LABELS "cli;network" RUN_SERIAL TRUE TIMEOUT 120 SKIP_RETURN_CODE 77)
    endforeach()
endif()

if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    foreach(backend IN ITEMS epoll io_uring)
        add_test(NAME test_quic_relay_${backend}
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_quic_relay.py
                    $<TARGET_FILE:rut> ${RUT_TLS_TESTDATA_DIR} ${backend})
        set_tests_properties(test_quic_relay_${backend} PROPERTIES
            LABELS "integration;network;docker" RUN_SERIAL TRUE TIMEOUT 120 SKIP_RETURN_CODE 77)
        add_test(NAME test_cli_udp_proxy_${backend}
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_cli_udp_proxy.py
                    $<TARGET_FILE:rut> ${backend})
        set_tests_properties(test_cli_udp_proxy_${backend} PROPERTIES
            LABELS "cli;network" RUN_SERIAL TRUE TIMEOUT 120 SKIP_RETURN_CODE 77)
    endforeach()
endif()

if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    foreach(backend IN ITEMS epoll io_uring)
        add_test(NAME test_cli_mqtt_proxy_${backend}
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_cli_mqtt_proxy.py
                    $<TARGET_FILE:rut> ${backend})
        set_tests_properties(test_cli_mqtt_proxy_${backend} PROPERTIES
            LABELS "cli;network" RUN_SERIAL TRUE TIMEOUT 120 SKIP_RETURN_CODE 77)
    endforeach()
endif()

if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND RUT_ENABLE_JIT)
    foreach(backend IN ITEMS epoll io_uring)
        foreach(opt IN ITEMS 0 2)
            add_test(NAME test_dubbo_echo_${backend}_opt${opt}
                COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_dubbo_echo.py
                    --server $<TARGET_FILE:rut> --source ${PROJECT_SOURCE_DIR}/examples/dubbo-echo.rut
                    --testdata ${RUT_TLS_TESTDATA_DIR} --backend ${backend} --opt ${opt})
            set_tests_properties(test_dubbo_echo_${backend}_opt${opt} PROPERTIES
                LABELS "cli;network" RUN_SERIAL TRUE TIMEOUT 180 SKIP_RETURN_CODE 77)
        endforeach()
    endforeach()
endif()

if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND RUT_ENABLE_JIT)
    foreach(backend IN ITEMS epoll io_uring)
        foreach(opt IN ITEMS 0 2)
            add_test(NAME test_oauth_token_${backend}_opt${opt}
                COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_oauth_token.py
                    --server $<TARGET_FILE:rut> --source ${PROJECT_SOURCE_DIR}/examples/oauth-token.rut
                    --testdata ${RUT_TLS_TESTDATA_DIR} --backend ${backend} --opt ${opt})
            set_tests_properties(test_oauth_token_${backend}_opt${opt} PROPERTIES
                LABELS "cli;auth;network" RUN_SERIAL TRUE TIMEOUT 180 SKIP_RETURN_CODE 77)
        endforeach()
    endforeach()
endif()

if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND RUT_ENABLE_JIT)
    foreach(backend IN ITEMS epoll io_uring)
        foreach(opt IN ITEMS 0 2)
            add_test(NAME test_saml_sp_auth_${backend}_opt${opt}
                COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_saml_sp_auth.py
                    --server $<TARGET_FILE:rut> --source ${PROJECT_SOURCE_DIR}/examples/saml-sp-auth.rut
                    --testdata ${RUT_TLS_TESTDATA_DIR} --backend ${backend} --opt ${opt})
            set_tests_properties(test_saml_sp_auth_${backend}_opt${opt} PROPERTIES
                LABELS "cli;auth;network" RUN_SERIAL TRUE TIMEOUT 180 SKIP_RETURN_CODE 77)
        endforeach()
    endforeach()
endif()

add_executable(test_jwe_dir test_jwe_dir.cc)
target_link_libraries(test_jwe_dir rut_runtime)
if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND NOT RUT_SANITIZE)
    target_compile_definitions(test_jwe_dir PRIVATE RUT_JWE_WRAP_ALLOC=1)
    target_link_options(test_jwe_dir PRIVATE -Wl,--wrap=malloc -Wl,--wrap=calloc -Wl,--wrap=realloc)
endif()
target_include_directories(test_jwe_dir PRIVATE ${PROJECT_SOURCE_DIR}/testing)
add_test(NAME test_jwe_dir COMMAND test_jwe_dir)
set_tests_properties(test_jwe_dir PROPERTIES LABELS "unit")
if(TARGET check)
    add_dependencies(check test_jwe_dir)
endif()

add_executable(test_jwe_binding test_jwe_binding.cc)
target_link_libraries(test_jwe_binding rut_runtime)
target_include_directories(test_jwe_binding PRIVATE ${PROJECT_SOURCE_DIR}/testing)
add_test(NAME test_jwe_binding COMMAND test_jwe_binding)
set_tests_properties(test_jwe_binding PROPERTIES LABELS "unit")
if(TARGET check)
    add_dependencies(check test_jwe_binding)
endif()

if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    add_executable(test_jwe_startup test_jwe_startup.cc)
    target_link_libraries(test_jwe_startup rut_runtime)
    target_include_directories(test_jwe_startup PRIVATE ${PROJECT_SOURCE_DIR}/testing)
    add_test(NAME test_jwe_startup COMMAND test_jwe_startup)
    set_tests_properties(test_jwe_startup PROPERTIES LABELS "unit" TIMEOUT 30)
    if(TARGET check)
        add_dependencies(check test_jwe_startup)
    endif()
endif()

if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND RUT_ENABLE_JIT)
    foreach(backend IN ITEMS epoll io_uring)
        add_test(NAME test_cli_jwe_key_${backend}
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_cli_jwe_key.py
                    $<TARGET_FILE:rut> ${backend})
        set_tests_properties(test_cli_jwe_key_${backend} PROPERTIES
            LABELS "cli;network" TIMEOUT 90 SKIP_RETURN_CODE 77 RUN_SERIAL TRUE)
        add_test(NAME test_cli_jwe_route_${backend}
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_cli_jwe_route.py
                    $<TARGET_FILE:rut> ${backend})
        set_tests_properties(test_cli_jwe_route_${backend} PROPERTIES
            LABELS "cli;network" TIMEOUT 90 SKIP_RETURN_CODE 77 RUN_SERIAL TRUE)
    endforeach()
endif()

if(RUT_ENABLE_JIT)
    add_executable(test_jwe_helper test_jwe_helper.cc ${PROJECT_SOURCE_DIR}/src/placement_new.cc)
    target_include_directories(test_jwe_helper PRIVATE ${PROJECT_SOURCE_DIR}/testing)
    target_link_libraries(test_jwe_helper PRIVATE rut_native_helpers)
    add_test(NAME test_jwe_helper COMMAND test_jwe_helper)
    set_tests_properties(test_jwe_helper PROPERTIES LABELS "unit")
    if(TARGET check)
        add_dependencies(check test_jwe_helper)
    endif()
endif()

if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND RUT_ENABLE_JIT)
    foreach(backend IN ITEMS epoll io_uring)
        add_test(NAME test_mcp_stdio_bridge_${backend}
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_mcp_stdio_bridge.py
                --server $<TARGET_FILE:rut> --backend ${backend})
        set_tests_properties(test_mcp_stdio_bridge_${backend} PROPERTIES
            LABELS "integration;network" RUN_SERIAL TRUE TIMEOUT 120 SKIP_RETURN_CODE 77)
        add_test(NAME test_mcp_stdio_bridge_sdk_${backend}
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_mcp_stdio_bridge.py
                --server $<TARGET_FILE:rut> --backend ${backend} --sdk)
        set_tests_properties(test_mcp_stdio_bridge_sdk_${backend} PROPERTIES
            LABELS "integration;network" RUN_SERIAL TRUE TIMEOUT 120 SKIP_RETURN_CODE 77)
    endforeach()
endif()

if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND RUT_ENABLE_JIT)
    foreach(backend IN ITEMS epoll io_uring)
        add_test(NAME test_cli_grpc_json_${backend}
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_cli_grpc_json.py
                    $<TARGET_FILE:rut> ${backend})
        set_tests_properties(test_cli_grpc_json_${backend} PROPERTIES
            LABELS "cli;grpc;network" RUN_SERIAL TRUE TIMEOUT 120 SKIP_RETURN_CODE 77)
    endforeach()
endif()

if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND RUT_ENABLE_JIT AND Python3_Interpreter_FOUND)
    foreach(backend IN ITEMS epoll io_uring)
        add_test(NAME test_sse_streaming_${backend}
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_sse_streaming.py
                --server $<TARGET_FILE:rut> --backend ${backend})
        set_tests_properties(test_sse_streaming_${backend} PROPERTIES
            LABELS "cli;network" RUN_SERIAL TRUE TIMEOUT 120 SKIP_RETURN_CODE 77)
    endforeach()
endif()

if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND Python3_Interpreter_FOUND)
    foreach(backend IN ITEMS epoll io_uring)
        add_test(NAME test_cli_tls_passthrough_${backend}
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_cli_tls_passthrough.py
                    $<TARGET_FILE:rut> ${backend})
        set_tests_properties(test_cli_tls_passthrough_${backend} PROPERTIES
            LABELS "cli;network" RUN_SERIAL TRUE TIMEOUT 120 SKIP_RETURN_CODE 77)
    endforeach()
endif()

add_executable(test_spiffe test_spiffe.cc)
target_include_directories(test_spiffe PRIVATE ${PROJECT_SOURCE_DIR}/testing)
target_link_libraries(test_spiffe PRIVATE rut_runtime)
add_test(NAME test_spiffe COMMAND test_spiffe)
set_tests_properties(test_spiffe PROPERTIES LABELS "unit;auth;tls" TIMEOUT 30)
if(TARGET check)
    add_dependencies(check test_spiffe)
endif()

if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    add_executable(test_tls_preread test_tls_preread.cc)
    target_include_directories(test_tls_preread PRIVATE ${PROJECT_SOURCE_DIR}/testing)
    target_link_libraries(test_tls_preread PRIVATE rut_runtime)
    add_test(NAME test_tls_preread COMMAND test_tls_preread)
    set_tests_properties(test_tls_preread PROPERTIES LABELS "unit;network" TIMEOUT 30)
    if(TARGET check)
        add_dependencies(check test_tls_preread)
    endif()
    if(Python3_Interpreter_FOUND)
        foreach(backend IN ITEMS epoll io_uring)
            add_test(NAME test_cli_sni_proxy_${backend}
                COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_cli_sni_proxy.py
                        $<TARGET_FILE:rut> ${backend})
            set_tests_properties(test_cli_sni_proxy_${backend} PROPERTIES
                LABELS "cli;network" RUN_SERIAL TRUE TIMEOUT 120 SKIP_RETURN_CODE 77)
        endforeach()
    endif()
endif()

if(Python3_Interpreter_FOUND)
    add_test(NAME test_generate_header_query_routes
        COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_generate_header_query_routes.py)
    set_tests_properties(test_generate_header_query_routes PROPERTIES LABELS "unit")
    if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND RUT_ENABLE_JIT)
        foreach(backend IN ITEMS epoll io_uring)
            add_test(NAME test_cli_header_query_routes_${backend}
                COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_cli_header_query_routes.py
                        $<TARGET_FILE:rut> ${backend})
            set_tests_properties(test_cli_header_query_routes_${backend} PROPERTIES
                LABELS "cli;network" RUN_SERIAL TRUE TIMEOUT 180 SKIP_RETURN_CODE 77)
        endforeach()
    endif()
endif()

if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND RUT_ENABLE_JIT AND Python3_Interpreter_FOUND)
    foreach(backend IN ITEMS epoll io_uring)
        add_test(NAME test_cli_api_version_routes_${backend}
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_cli_api_version_routes.py
                    $<TARGET_FILE:rut> ${backend})
        set_tests_properties(test_cli_api_version_routes_${backend} PROPERTIES
            LABELS "cli;network" RUN_SERIAL TRUE TIMEOUT 180 SKIP_RETURN_CODE 77)
    endforeach()

    find_program(RUT_GO_EXECUTABLE go)
    foreach(kong_backend IN ITEMS epoll io_uring)
        if(RUT_GO_EXECUTABLE)
            add_test(NAME test_kong_converter_e2e_${kong_backend}
                COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_kong_converter_e2e.py
                        --rut $<TARGET_FILE:rut>
                        --go ${RUT_GO_EXECUTABLE}
                        --backends ${kong_backend})
        else()
            add_test(NAME test_kong_converter_e2e_${kong_backend}
                COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_kong_converter_e2e.py
                        --rut $<TARGET_FILE:rut>
                        --backends ${kong_backend})
        endif()
        set_tests_properties(test_kong_converter_e2e_${kong_backend} PROPERTIES
            LABELS "integration;network" RUN_SERIAL TRUE TIMEOUT 120 SKIP_RETURN_CODE 77)
    endforeach()
endif()
