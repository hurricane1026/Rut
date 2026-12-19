#include "rut/harness/source_target.h"

#include "rut/common/checked_arithmetic.h"
#include "rut/common/modular_int.h"
#include "rut/common/range_int.h"
#include <utility>

#include <sys/stat.h>

namespace rut::harness {
namespace {

bool publish(
    const HarnessSpec& spec, ObservationKind kind, Phase phase, u64 value0 = 0, Str label = {}) {
    Observation event{};
    event.kind = kind;
    event.phase = phase;
    event.value0 = value0;
    event.label = label;
    return spec.observations.publish(event);
}

}  // namespace

HarnessResult SourceTarget::prepare(const SourceTargetSpec& target, const HarnessSpec& harness) {
    destroy();

    HarnessResult result = validate_spec(harness);
    if (result.outcome != Outcome::Passed) return result;
    result.phase = Phase::Prepare;
    result.cleanup = CleanupOutcome::NotRun;

    if (target.path == nullptr || target.path[0] == '\0') {
        result.outcome = Outcome::Invalid;
        result.cleanup = CleanupOutcome::Clean;
        copy_harness_detail(result.detail, "source target path is empty");
        return result;
    }

    struct stat st{};
    if (::stat(target.path, &st) != 0 || st.st_size < 0) {
        result.outcome = Outcome::Failed;
        result.cleanup = CleanupOutcome::Clean;
        copy_harness_detail(result.detail, "source target is unreadable");
        return result;
    }
    if (range_int{st.st_size}.max(range_constant<0>()).to_u64() > harness.limits.max_source_bytes) {
        result.outcome = Outcome::Failed;
        result.cleanup = CleanupOutcome::Clean;
        result.has_reached_limit = true;
        result.reached_limit = LimitKind::SourceBytes;
        copy_harness_detail(result.detail, "source-bytes limit reached");
        publish(harness,
                ObservationKind::LimitReached,
                Phase::Prepare,
                range_int{st.st_size}.max(range_constant<0>()).to_u64(),
                {"source-bytes", 12});
        return result;
    }

    if (!load_rut_program(
            target.path, program, load_error, target.opt, harness.limits.max_source_bytes)) {
        result.outcome = Outcome::Failed;
        if (load_error.source_limit_exceeded) {
            result.has_reached_limit = true;
            result.reached_limit = LimitKind::SourceBytes;
            copy_harness_detail(result.detail, "source-bytes limit reached");
            publish(harness,
                    ObservationKind::LimitReached,
                    Phase::Prepare,
                    harness.limits.max_source_bytes,
                    {"source-bytes", 12});
            program.destroy();
            result.cleanup = CleanupOutcome::Clean;
            return result;
        }
        char detail[LoadError::kMaxDetail + 128]{};
        format_load_error(load_error, detail, sizeof(detail));
        copy_harness_detail(result.detail, detail);
        publish(harness,
                ObservationKind::CompileFailed,
                Phase::Prepare,
                std::to_underlying(load_error.stage));
        program.destroy();
        result.cleanup = CleanupOutcome::Clean;
        return result;
    }

    prepared = true;
    generation = wrap_seq<GenerationSeqTag>(generation).next().raw();
    if (generation == 0) generation = 1;
    result.outcome = Outcome::Passed;
    result.phase = Phase::Start;
    return result;
}

CleanupOutcome SourceTarget::destroy() {
    program.destroy();
    prepared = false;
    load_error = LoadError{};
    return CleanupOutcome::Clean;
}

}  // namespace rut::harness
