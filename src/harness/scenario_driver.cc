#include "rut/harness/scenario_driver.h"

#include "rut/common/checked_index_range.h"
#include "rut/jit/runtime_helpers.h"
#include "rut/runtime/callbacks_impl.h"
#include "rut/runtime/http_parser.h"
#include "rut/runtime/rate_limit_enforce.h"
#include "rut/runtime/route_canon.h"
#include "rut/runtime/route_method.h"
#include "safecpp/checked_index_range.h"
#include "safecpp/cstring_view.h"
#include <utility>

namespace rut::harness {
namespace {

bool declared(CapabilitySet declared_set, Capability capability) {
    return declared_set.has(capability);
}

bool str_equal(Str lhs, Str rhs) {
    if (lhs.len.value() != rhs.len.value()) return false;
    for (::safecpp::range_int<0> i; i < lhs.len.value(); ++i) {
        if (lhs.ptr[i.index()] != rhs.ptr[i.index()]) return false;
    }
    return true;
}

bool expectation_matches(const ScenarioExpectation& expected, const jit::HandlerResult& terminal) {
    if (!expected.enabled) return true;
    if (terminal.action != expected.action) return false;
    if (terminal.action == jit::HandlerAction::ReturnStatus)
        return terminal.status_code == expected.value;
    if (terminal.action == jit::HandlerAction::Forward)
        return terminal.upstream_id == expected.value;
    return false;
}

u32 request_header_end(const u8* data, u32 len) {
    if (data == nullptr) return 0;
    range_int<4, __int128_t{UINT32_MAX} + 1> total;
    if (!total.try_set(len)) return len;
    const auto last = total - range_constant<4>();
    bool more_bytes = true;
    for (range_int<0, UINT32_MAX - 3> i; more_bytes && i <= last.value();
         more_bytes = i.try_set((i + range_constant<1>()).value())) {
        const auto one = i + range_constant<1>();
        const auto two = i + range_constant<2>();
        const auto three = i + range_constant<3>();
        if (data[i.index()] == '\r' && data[one.index()] == '\n' && data[two.index()] == '\r' &&
            data[three.index()] == '\n') {
            return (i + range_constant<4>()).to<decltype(len)>();
        }
    }
    return len;
}

bool publish_terminal(const HarnessSpec& spec,
                      HarnessResult& result,
                      const jit::HandlerResult& terminal,
                      u64 timestamp_us) {
    const auto sequence = range_int{result.semantic_events};
    if (sequence >= spec.limits.max_semantic_events ||
        !add_harness_count(&result.semantic_events, range_constant<1>())) {
        result.outcome = Outcome::Failed;
        result.has_reached_limit = true;
        result.reached_limit = LimitKind::SemanticEvents;
        copy_harness_detail(result.detail, "semantic-events limit reached");
        return false;
    }

    Observation event{};
    event.kind = terminal.action == jit::HandlerAction::ReturnStatus
                     ? ObservationKind::ResponseProduced
                     : ObservationKind::UpstreamSelected;
    event.phase = Phase::Observe;
    event.sequence = sequence.value();
    event.timestamp_us = timestamp_us;
    event.value0 = terminal.action == jit::HandlerAction::ReturnStatus ? terminal.status_code
                                                                       : terminal.upstream_id;
    if (spec.observations.publish(event)) return true;

    result.outcome = Outcome::Mismatched;
    copy_harness_detail(result.detail, "observation rejected by oracle");
    return false;
}

bool publish_route_selected(const HarnessSpec& spec,
                            HarnessResult& result,
                            u32 route_index,
                            const RouteEntry& route,
                            u64 timestamp_us) {
    const auto sequence = range_int{result.semantic_events};
    if (sequence >= spec.limits.max_semantic_events ||
        !add_harness_count(&result.semantic_events, range_constant<1>())) {
        result.outcome = Outcome::Failed;
        result.has_reached_limit = true;
        result.reached_limit = LimitKind::SemanticEvents;
        copy_harness_detail(result.detail, "semantic-events limit reached");
        return false;
    }

    Observation event{};
    event.kind = ObservationKind::RouteSelected;
    event.phase = Phase::Start;
    event.sequence = sequence.value();
    event.timestamp_us = timestamp_us;
    event.value0 = route_index;
    event.label = {route.path, route.path_len};
    if (spec.observations.publish(event)) return true;

    result.outcome = Outcome::Mismatched;
    result.phase = Phase::Observe;
    copy_harness_detail(result.detail, "observation rejected by oracle");
    return false;
}

bool account_terminal_output(const HarnessSpec& spec,
                             HarnessResult& result,
                             Connection& connection,
                             jit::HandlerResult& terminal) {
    if (terminal.action != jit::HandlerAction::ReturnStatus) return true;

    connection.resp_status = terminal.status_code;
    const RouteConfig* config = connection.request_config.config_ptr();
    const bool has_body = terminal.upstream_id != 0 && config != nullptr &&
                          terminal.upstream_id <= config->response_body_count;
    const bool has_header_set = terminal.next_state != 0 && config != nullptr &&
                                terminal.next_state <= config->response_header_set_count;
    constexpr u32 kMaxHeaders =
        RouteConfig::kMaxHeadersPerSet + Connection::kMaxRespHeaderMutations;
    ResponseHeaderKV headers[kMaxHeaders];
    u32 header_count = 0;
    bool suppress_default_content_type = false;
    if (!collect_effective_response_headers(connection,
                                            config,
                                            terminal.next_state,
                                            headers,
                                            kMaxHeaders,
                                            &header_count,
                                            &suppress_default_content_type)) {
        connection.resp_status = 500;
        format_static_response(connection, 500, false);
    } else if (has_header_set || header_count != 0 || suppress_default_content_type) {
        const char* body_data = nullptr;
        u32 body_len = 0;
        bool fallback_body = false;
        if (has_body) {
            const auto& body =
                config->response_bodies[::rut::one_based_index(terminal.upstream_id)];
            body_data = body.data;
            body_len = body.len;
        } else if (terminal.upstream_id != 0 || !has_header_set) {
            SAFECPP_NUL_TERMINATED const char* const reason = status_reason(terminal.status_code);
            body_data = reason;
            range_int<0> reason_len;
            if (!reason_len.try_set(__builtin_strlen(reason)) || !reason_len.to(&body_len))
                body_len = 0;
            fallback_body = true;
        }
        format_response_with_body_and_headers(connection,
                                              terminal.status_code,
                                              body_data,
                                              body_len,
                                              headers,
                                              header_count,
                                              connection.keep_alive,
                                              fallback_body,
                                              suppress_default_content_type);
    } else if (has_body) {
        const auto& body = config->response_bodies[::rut::one_based_index(terminal.upstream_id)];
        format_response_with_body(
            connection, terminal.status_code, body.data, body.len, connection.keep_alive);
    } else {
        format_static_response(connection, terminal.status_code, connection.keep_alive);
    }

    result.output_bytes = connection.send_buf.len();
    if (connection.resp_status != terminal.status_code)
        terminal = jit::HandlerResult::make_status(connection.resp_status);
    if (result.output_bytes <= spec.limits.max_output_bytes) return true;
    result.outcome = Outcome::Failed;
    result.has_reached_limit = true;
    result.reached_limit = LimitKind::OutputBytes;
    copy_harness_detail(result.detail, "output-bytes limit reached");
    return false;
}

}  // namespace

ScenarioResult drive_scenario(const ScenarioSpec& scenario, const HarnessSpec& harness) {
    ScenarioResult out{};
    out.harness = validate_spec(harness);
    if (out.harness.outcome != Outcome::Passed) return out;
    out.harness.phase = Phase::Prepare;
    out.harness.cleanup = CleanupOutcome::NotRun;

    if (harness.layer != ExecutionLayer::Connection) {
        out.harness.outcome = Outcome::Invalid;
        out.harness.cleanup = CleanupOutcome::Clean;
        copy_harness_detail(out.harness.detail, "typed scenario requires connection layer");
        return out;
    }
    if (!declared(harness.required_capabilities, Capability::SyntheticIo) ||
        !declared(harness.required_capabilities, Capability::VirtualTime)) {
        out.harness.outcome = Outcome::Invalid;
        out.harness.cleanup = CleanupOutcome::Clean;
        copy_harness_detail(out.harness.detail,
                            "scenario must declare synthetic-io and virtual-time");
        return out;
    }
    if (scenario.environment != nullptr && scenario.environment->has_upstream_steps() &&
        !declared(harness.required_capabilities, Capability::ScriptedUpstream)) {
        out.harness.outcome = Outcome::Invalid;
        out.harness.cleanup = CleanupOutcome::Clean;
        copy_harness_detail(out.harness.detail, "scripted upstream capability was not declared");
        return out;
    }
    if (scenario.environment != nullptr && scenario.environment->has_faults() &&
        !declared(harness.required_capabilities, Capability::ScriptedFaults)) {
        out.harness.outcome = Outcome::Invalid;
        out.harness.cleanup = CleanupOutcome::Clean;
        copy_harness_detail(out.harness.detail, "scripted faults capability was not declared");
        return out;
    }
    if (scenario.target == nullptr || !scenario.target->prepared) {
        out.harness.outcome = Outcome::Invalid;
        out.harness.cleanup = CleanupOutcome::Clean;
        copy_harness_detail(out.harness.detail, "scenario source target is not prepared");
        return out;
    }
    if (scenario.state_isolation != StateIsolation::Run && scenario.state == nullptr) {
        out.harness.outcome = Outcome::Invalid;
        out.harness.cleanup = CleanupOutcome::Clean;
        copy_harness_detail(out.harness.detail,
                            "shared state isolation requires an explicit ScenarioState");
        return out;
    }
    if (scenario.shard_id >= kMaxShards) {
        out.harness.outcome = Outcome::Invalid;
        out.harness.cleanup = CleanupOutcome::Clean;
        copy_harness_detail(out.harness.detail, "scenario shard id is out of range");
        return out;
    }
    range_int<1, Connection::kMaxReqPathLen> path_length;
    if (scenario.path.ptr == nullptr || !path_length.try_set(scenario.path.len.value())) {
        out.harness.outcome = Outcome::Invalid;
        out.harness.cleanup = CleanupOutcome::Clean;
        copy_harness_detail(out.harness.detail, "scenario path is invalid or too long");
        return out;
    }
    if (scenario.request_len > harness.limits.max_input_bytes ||
        (scenario.request_len != 0 && scenario.request_data == nullptr)) {
        out.harness.outcome = scenario.request_data == nullptr ? Outcome::Invalid : Outcome::Failed;
        out.harness.cleanup = CleanupOutcome::Clean;
        if (out.harness.outcome == Outcome::Failed) {
            out.harness.has_reached_limit = true;
            out.harness.reached_limit = LimitKind::InputBytes;
        }
        copy_harness_detail(out.harness.detail,
                            out.harness.outcome == Outcome::Failed
                                ? "input-bytes limit reached"
                                : "scenario request data is null");
        return out;
    }
    out.harness.input_bytes = scenario.request_len;
    out.harness.virtual_time_us = scenario.now_us;

    Str routing_path = scenario.path;
    u8 routing_method = scenario.method;
    ParsedRequest parsed_request{};
    u32 parsed_header_end = 0;
    if (scenario.request_len != 0) {
        HttpParser parser{};
        parser.reset();
        parsed_request.reset();
        if (parser.parse(scenario.request_data, scenario.request_len, &parsed_request) !=
            ParseStatus::Complete) {
            out.harness.outcome = Outcome::Invalid;
            out.harness.cleanup = CleanupOutcome::Clean;
            copy_harness_detail(out.harness.detail,
                                "scenario request is not a complete HTTP request");
            return out;
        }
        parsed_header_end = parser.header_end;
        if (parsed_request.method == HttpMethod::Unknown ||
            !str_equal(scenario.path, parsed_request.path) ||
            scenario.method != route_method_key(parsed_request.method)) {
            out.harness.outcome = Outcome::Invalid;
            out.harness.cleanup = CleanupOutcome::Clean;
            copy_harness_detail(out.harness.detail,
                                "scenario routing fields do not match request line");
            return out;
        }
        routing_path = parsed_request.path;
        routing_method = scenario.method;
    }

    ConnectionExecution connection{};
    if (!connection.json_pool_ready) {
        out.harness.outcome = Outcome::Failed;
        out.harness.cleanup = CleanupOutcome::Clean;
        copy_harness_detail(out.harness.detail, "scenario JSON arena pool initialization failed");
        return out;
    }
    connection.reset(scenario.peer_addr, scenario.peer_port, scenario.shard_id);
    checked_index_range<Connection::kMaxReqPathLen - 1> path_slots;
    if (!decltype(path_slots)::try_make(path_length.value(), &path_slots))
        RUT_TRAP("Scenario request path length invariant violated");
    for (const auto slot : path_slots)
        slot.at(connection.connection.req_path) = routing_path.ptr[slot.index()];
    path_length.at(connection.connection.req_path) = '\0';
    connection.connection.req_path_canon =
        canonicalize_request({connection.connection.req_path, path_length.value()});
    range_int<kRouteMethodGet, kRouteMethodTrace + 1> method;
    connection.connection.req_method = method.try_set(routing_method)
                                           ? (method - range_constant<1>()).to<u8>()
                                           : std::to_underlying(LogHttpMethod::Other);
    connection.connection.downstream_req_size = scenario.request_len;
    connection.connection.req_size = scenario.request_len;
    connection.connection.keep_alive = scenario.request_len == 0 || parsed_request.keep_alive;
    connection.connection.request_config.set_borrowed(&scenario.target->program.config);

    connection.connection.capture_routing_host(parsed_request);
    RouteParam route_params[kMaxRouteParams]{};
    u32 route_param_count = 0;
    const RouteEntry* route =
        scenario.target->program.config.match_canonical(connection.connection.req_path_canon,
                                                        routing_method,
                                                        route_params,
                                                        &route_param_count,
                                                        kMaxRouteParams,
                                                        connection.connection.routing_host());
    if (route == nullptr) {
        out.harness.outcome = Outcome::Failed;
        out.harness.cleanup = CleanupOutcome::Clean;
        copy_harness_detail(out.harness.detail, "scenario route did not match");
        connection.destroy();
        return out;
    }
    const i64 route_diff = route - scenario.target->program.config.routes;
    if (!range_int{route_diff}.to(&out.route_index)) {
        out.harness.outcome = Outcome::Failed;
        out.harness.cleanup = CleanupOutcome::Clean;
        copy_harness_detail(out.harness.detail, "scenario route index out of range");
        connection.destroy();
        return out;
    }
    out.route_selected = true;
    if (!publish_route_selected(harness, out.harness, out.route_index, *route, scenario.now_us)) {
        connection.destroy();
        out.harness.cleanup = CleanupOutcome::Clean;
        return out;
    }
    if (route->action == RouteAction::JitHandler && route->needs_req_body) {
        if (parsed_request.chunked) {
            out.harness.outcome = Outcome::Unsupported;
            out.harness.cleanup = CleanupOutcome::Clean;
            copy_harness_detail(out.harness.detail, "chunked JIT request bodies are unsupported");
            connection.destroy();
            return out;
        }
        range_int<0, __int128_t{UINT32_MAX} + 1> available_body;
        if (!available_body.try_set(
                (range_int{scenario.request_len} - range_int{parsed_header_end}).value())) {
            out.harness.outcome = Outcome::Invalid;
            out.harness.cleanup = CleanupOutcome::Clean;
            copy_harness_detail(out.harness.detail, "scenario header exceeds request length");
            connection.destroy();
            return out;
        }
        if (parsed_request.has_content_length && available_body < parsed_request.content_length) {
            out.harness.outcome = Outcome::Stalled;
            out.harness.cleanup = CleanupOutcome::Clean;
            copy_harness_detail(out.harness.detail, "scenario request body is incomplete");
            connection.destroy();
            return out;
        }
    }

    activate_rut_program(scenario.target->program);
    if (!scenario.target->program.config.activate_rs256(scenario.shard_id)) {
        out.harness.outcome = Outcome::Failed;
        out.harness.cleanup = CleanupOutcome::Clean;
        copy_harness_detail(out.harness.detail, "scenario RS256 policy activation failed");
        connection.destroy();
        return out;
    }
    if (!scenario.target->program.config.activate_es256(scenario.shard_id)) {
        out.harness.outcome = Outcome::Failed;
        out.harness.cleanup = CleanupOutcome::Clean;
        copy_harness_detail(out.harness.detail, "scenario ES256 policy activation failed");
        connection.destroy();
        return out;
    }
    ScenarioState local_state{};
    ScenarioState* state = scenario.state != nullptr ? scenario.state : &local_state;
    if (!state->ensure_cache_state()) {
        out.harness.outcome = Outcome::Failed;
        out.harness.cleanup = CleanupOutcome::Clean;
        copy_harness_detail(out.harness.detail, "scenario cache state allocation failed");
        connection.destroy();
        return out;
    }
    if (state->prepare(scenario.state_isolation,
                       scenario.state_group,
                       scenario.target,
                       scenario.target->generation))
        out.harness.state_resets = range_constant<1>().to<decltype(HarnessResult::state_resets)>();
    CacheLocalState* previous_cache_state = rut_helper_cache_select_local_state(state->cache_state);
    const u32 previous_cache_shard = rut_helper_cache_select_local_shard(scenario.shard_id);
    struct CacheStateRestore {
        CacheLocalState* previous_state;
        u32 previous_shard;
        ~CacheStateRestore() {
            [[maybe_unused]] const u32 restored_shard =
                rut_helper_cache_select_local_shard(previous_shard);
            [[maybe_unused]] CacheLocalState* restored_state =
                rut_helper_cache_select_local_state(previous_state);
        }
    } cache_state_restore{previous_cache_state, previous_cache_shard};
    struct StateFinish {
        ScenarioState* state;
        StateIsolation isolation;
        ~StateFinish() { state->finish(isolation); }
    } state_finish{state, scenario.state_isolation};

    bool rate_limited = false;
    if (route->rate_limit.count != 0) {
        RateLimiter* rate_limiter = state->rate_limiter_for_shard(scenario.shard_id);
        if (rate_limiter == nullptr) {
            out.harness.outcome = Outcome::Invalid;
            out.harness.cleanup = CleanupOutcome::Clean;
            copy_harness_detail(out.harness.detail, "scenario shard id is out of range");
            connection.destroy();
            return out;
        }
        RateLimitKeyInput key_input{};
        key_input.peer_addr = scenario.peer_addr;
        key_input.req_buf = reinterpret_cast<const char*>(scenario.request_data);
        key_input.req_header_end = request_header_end(scenario.request_data, scenario.request_len);
        key_input.path = connection.connection.req_path;
        key_input.path_len = routing_path.len.value();
        key_input.path_is_trusted = false;
        key_input.params = route_params;
        key_input.param_count = route_param_count;
        const RateLimitDecision decision =
            rate_limit_decision_with_limiters(*rate_limiter,
                                              &state->global_rate_limiter,
                                              route->rate_limit,
                                              route->rate_limit_ids,
                                              key_input,
                                              scenario.now_us);
        rate_limited = !decision.allowed;
        out.has_retry_after = rate_limited && decision.retry_known;
        if (out.has_retry_after) {
            range_int<0, 2> round_up;
            if (bounded_remainder<1'000'000>(decision.next_wait_us) != 0)
                round_up = range_constant<1>();
            const auto seconds = bounded_quotient<1'000'000>(decision.next_wait_us) + round_up;
            out.retry_after_seconds = seconds.to_u64();
        }
    }

    if (rate_limited) {
        out.terminal = jit::HandlerResult::make_status(429);
        out.has_terminal = true;
        out.harness.outcome = Outcome::Passed;
        out.harness.phase = Phase::Observe;
        out.harness.cleanup = CleanupOutcome::Clean;
    } else if (route->action == RouteAction::Static) {
        out.terminal = jit::HandlerResult::make_status(route->status_code);
        out.has_terminal = true;
        out.harness.outcome = Outcome::Passed;
        out.harness.phase = Phase::Observe;
        out.harness.cleanup = CleanupOutcome::Clean;
    } else if (route->action == RouteAction::Proxy) {
        out.terminal = jit::HandlerResult::make_forward(route->upstream_id);
        out.has_terminal = true;
        out.harness.outcome = Outcome::Passed;
        out.harness.phase = Phase::Observe;
        out.harness.cleanup = CleanupOutcome::Clean;
    } else if (route->fn == nullptr) {
        out.harness.outcome = Outcome::Failed;
        out.harness.cleanup = CleanupOutcome::Clean;
        copy_harness_detail(out.harness.detail, "matched JIT route has no handler");
    } else {
        DeterministicEnvironment empty_environment{};
        DeterministicEnvironment* runtime_environment = &empty_environment;
        if (scenario.environment != nullptr) {
            if (!scenario.environment->prepare_run()) {
                out.harness.outcome = Outcome::Invalid;
                out.harness.cleanup = CleanupOutcome::Clean;
                copy_harness_detail(out.harness.detail, "scripted environment is invalid");
                connection.destroy();
                return out;
            }
            runtime_environment = &scenario.environment->runtime;
        }

        HandlerExecution execution{};
        execution.init(
            route->fn, &connection.connection, scenario.request_data, scenario.request_len);
        execution.frame.context.route_param_count = route_param_count;
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < route_param_count; ++i)
            execution.frame.context.route_params[i.index()] = route_params[i.index()];
        DeterministicHandlerSpec driver{};
        driver.execution = execution;
        driver.environment = runtime_environment;
        driver.initial_semantic_events = out.harness.semantic_events;
        driver.initial_virtual_time_us = scenario.now_us;
        driver.auto_complete_timers = scenario.auto_complete_timers;
        HarnessSpec handler_harness = harness;
        handler_harness.layer = ExecutionLayer::Handler;
        const HandlerExecutionResult driven =
            drive_handler_deterministically(driver, handler_harness);
        const u32 state_resets = out.harness.state_resets;
        out.harness = driven.harness;
        if (!add_harness_count(&out.harness.state_resets, range_int{state_resets})) {
            out.harness.outcome = Outcome::Invalid;
            copy_harness_detail(out.harness.detail, "scenario state-reset count exhausted");
            connection.destroy();
            out.harness.cleanup = CleanupOutcome::Clean;
            return out;
        }
        out.terminal = driven.terminal;
        out.has_terminal = driven.has_terminal;
    }

    if (out.harness.outcome == Outcome::Passed && out.has_terminal)
        account_terminal_output(harness, out.harness, connection.connection, out.terminal);

    if (out.has_terminal && out.harness.outcome == Outcome::Passed)
        publish_terminal(harness, out.harness, out.terminal, out.harness.virtual_time_us);

    if (out.harness.outcome == Outcome::Passed && out.has_terminal &&
        !expectation_matches(scenario.expected, out.terminal)) {
        out.harness.outcome = Outcome::Mismatched;
        out.harness.phase = Phase::Observe;
        copy_harness_detail(out.harness.detail,
                            "scenario terminal result did not match expectation");
    }

    out.connection_invariant_violations = connection.invariant_violations();
    if (out.connection_invariant_violations != 0) {
        out.harness.outcome = Outcome::Failed;
        out.harness.phase = Phase::Quiesce;
        copy_harness_detail(out.harness.detail, "connection cleanup invariant violated");
        Observation event{};
        event.kind = ObservationKind::InvariantViolation;
        event.phase = Phase::Quiesce;
        event.sequence = out.harness.semantic_events;
        event.value0 = out.connection_invariant_violations;
        if (range_int{out.harness.semantic_events} < harness.limits.max_semantic_events &&
            add_harness_count(&out.harness.semantic_events, range_constant<1>())) {
            harness.observations.publish(event);
        }
    }
    connection.destroy();
    out.harness.cleanup = CleanupOutcome::Clean;
    return out;
}

}  // namespace rut::harness
