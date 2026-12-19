#include "rut/runtime/regex_capture.h"

#include "core/placement_new.h"
#include "rut/common/integer_types.h"
#include "rut/common/range_int.h"
#include "rut/common/types.h"
#include "rut/runtime/arena.h"
#include "rut/runtime/string_ops.h"

#include <re2/re2.h>
#include <sys/mman.h>

namespace rut {
namespace {
// Only this translation unit knows the engine or its C++ types. The engine's
// runtime-free ABI still uses C heap allocation; mmap owns this adapter object.
struct CaptureProgram {
    re2::RE2 regex;
    explicit CaptureProgram(Str pattern) : regex(view(pattern), options()) {}
    [[nodiscard]] static re2::StringView view(Str value) {
        u32 length = 0;
        if (!range_int(value.len.value()).to(&length)) return {};
        return {value.ptr, length};
    }
    static re2::RE2::Options options() {
        re2::RE2::Options result;
        result.set_encoding(re2::RE2::Options::EncodingLatin1);
        result.set_log_errors(false);
        result.set_max_mem(1024LL * 1024);
        return result;
    }
};
}  // namespace

void* capture_regex_compile(Str pattern) {
    if (!pattern.ptr || pattern.len.value() <= 0 || pattern.len.value() > 1024) return nullptr;
    void* region = mmap(nullptr,
                        sizeof(CaptureProgram),
                        PROT_READ | PROT_WRITE,
                        MAP_PRIVATE | MAP_ANONYMOUS,
                        -1,
                        0);
    if (region == MAP_FAILED) return nullptr;
    auto* program = new (region) CaptureProgram(pattern);
    if (!program->regex.ok() || program->regex.NumberOfCapturingGroups() > 8) {
        program->~CaptureProgram();
        munmap(region, sizeof(CaptureProgram));
        return nullptr;
    }
    return program;
}
void capture_regex_destroy(void* raw) {
    if (!raw) return;
    auto* program = static_cast<CaptureProgram*>(raw);
    program->~CaptureProgram();
    munmap(program, sizeof(CaptureProgram));
}
Str capture_regex_pattern(const void* raw) {
    if (!raw) return {};
    const auto& pattern = static_cast<const CaptureProgram*>(raw)->regex.pattern();
    range_int<0, __int128_t{UINT32_MAX} + 1> pattern_size;
    if (!pattern_size.try_set(pattern.size())) return {};
    return {pattern.data(), pattern_size.to<i64>()};
}
u32 capture_regex_group_count(const void* raw) {
    if (!raw) return 0;
    return range_int{reinterpret_cast<const CaptureProgram*>(raw)->regex.NumberOfCapturingGroups()}
        .max(range_constant<0>())
        .to<unsigned>();
}
[[nodiscard]] u8 capture_regex_match(
    void* raw, SliceArena& arena, Str subject, i64 group, Str* output) {
    *output = {};
    u32 subject_len = 0;
    if (!raw || !subject.ptr || !range_int(subject.len.value()).to(&subject_len) ||
        subject_len > 8192 || !arena.backend.pool)
        return 2;
    const auto& regex = static_cast<const CaptureProgram*>(raw)->regex;
    range_int<0, 9> group_index;
    if (!group_index.try_set(group) || group_index > regex.NumberOfCapturingGroups()) return 2;
    re2::StringView captures[9];
    if (!regex.Match(CaptureProgram::view(subject),
                     0,
                     subject_len,
                     re2::RE2::UNANCHORED,
                     captures,
                     (group_index + range_constant<1>()).to<int>()))
        return 0;
    const auto kCapture = captures[group_index.index()];
    if (!kCapture.data()) return 0;
    range_int<0, __int128_t{UINT32_MAX} + 1> capture_size;
    if (!capture_size.try_set(kCapture.size())) return 2;
    *output = {kCapture.data(), capture_size.to<i64>()};
    return 1;
}
u8 capture_regex_replace(void* raw, SliceArena& arena, Str subject, Str replacement, Str* output) {
    *output = {};
    using SubjectSize = range_int<0, __int128_t{kStringInputLimit} + 1>;
    using MatchSlot = range_int<0, 64>;
    using MatchCount = range_int<0, 65>;
    using PlannedSize = range_int<0, 532481>;
    using OutputSize = range_int<0, __int128_t{kStringOutputLimit} + 1>;
    using OutputOffset = range_int<0, __int128_t{kStringOutputLimit} + 1>;
    using AllocationSize = range_int<1, __int128_t{kStringOutputLimit} + 1>;
    SubjectSize subject_len;
    SubjectSize replacement_len;
    if (!raw || !arena.backend.pool || !subject_len.try_set(subject.len.value()) ||
        !replacement_len.try_set(replacement.len.value()) ||
        (subject_len.value() && !subject.ptr) || (replacement_len.value() && !replacement.ptr))
        return 0;
    const auto& regex = static_cast<CaptureProgram*>(raw)->regex;
    const Str text{subject.ptr ? subject.ptr : "", subject_len.value()};
    struct Match {
        SubjectSize start;
        SubjectSize end;
    };
    FixedVec<Match, 64> matches;
    MatchCount count;
    SubjectSize search;
    PlannedSize size;
    if (!size.try_set(subject_len.value())) return 0;
    while (search.value() <= subject_len.value()) {
        re2::StringView found;
        if (!regex.Match(CaptureProgram::view(text),
                         search.to_u64(),
                         subject_len.to_u64(),
                         re2::RE2::UNANCHORED,
                         &found,
                         1))
            break;
        MatchSlot slot;
        if (!slot.try_set(count.value()) || !found.data()) return 0;
        const i64 start_offset = found.data() - text.ptr;
        SubjectSize start;
        if (!start.try_set(start_offset) || start.value() < search.value() ||
            start.value() > subject_len.value())
            return 0;
        const auto available = (subject_len - start).max(range_constant<0>());
        SubjectSize length;
        if (!length.try_set(found.size()) || length.value() > available.value()) return 0;
        const auto end = (start + length).min(subject_len);
        if (!matches.push({start, end})) return 0;
        if (!size.try_set((size - length + replacement_len).value()) ||
            !count.try_set((count + range_constant<1>()).value()))
            return 0;
        if (end.value() == start.value() && end.value() == subject_len.value()) break;
        if (end.value() == start.value()) {
            if (!search.try_set((end + range_constant<1>()).value())) return 0;
        } else if (!search.try_set(end.value())) {
            return 0;
        }
    }

    struct WideCopyPlan {
        SubjectSize source;
        SubjectSize length;
        PlannedSize output;
        PlannedSize replacement_output;
    };
    FixedVec<WideCopyPlan, 64> wide_copies;
    SubjectSize copied;
    PlannedSize written;
    for (const auto& match : matches) {
        if (match.start.value() < copied.value() || match.end.value() < match.start.value())
            return 0;
        const auto prefix = (match.start - copied).max(range_constant<0>());
        SubjectSize prefix_size;
        if (!prefix_size.try_set(prefix.value())) return 0;
        const auto output_offset = written;
        PlannedSize replacement_output;
        if (!replacement_output.try_set((output_offset + prefix_size).value())) return 0;
        const auto next_written = replacement_output + replacement_len;
        if (!written.try_set(next_written.value())) return 0;
        if (!wide_copies.push({copied, prefix_size, output_offset, replacement_output})) return 0;
        copied = match.end;
    }
    if (copied.value() > subject_len.value()) return 0;
    const auto tail = (subject_len - copied).max(range_constant<0>());
    OutputSize final_size;
    if (!final_size.try_set((written + tail).value()) || final_size.value() != size.value())
        return 0;

    AllocationSize allocation_size;
    if (!allocation_size.try_set(final_size.value() ? final_size.value() : 1)) return 0;
    using SubjectSlot = range_int<0, kStringInputLimit>;
    using OutputSlot = range_int<0, kStringOutputLimit>;
    struct CopyPlan {
        SubjectSlot source;
        SubjectSize length;
        OutputSlot output;
        OutputSlot replacement_output;
    };
    FixedVec<CopyPlan, 64> copies;
    OutputOffset written_output;
    for (const auto& wide_copy : wide_copies) {
        OutputOffset output_offset;
        OutputOffset replacement_output;
        if (!output_offset.try_set(wide_copy.output.value()) ||
            !replacement_output.try_set(wide_copy.replacement_output.value()))
            return 0;
        const auto replacement_end = replacement_output + replacement_len;
        if (replacement_end.value() > final_size.value()) return 0;
        CopyPlan copy{};
        copy.length = wide_copy.length;
        if ((copy.length.value() && (!copy.source.try_set(wide_copy.source.value()) ||
                                     !copy.output.try_set(output_offset.value()))) ||
            (replacement_len.value() &&
             !copy.replacement_output.try_set(replacement_output.value())) ||
            !written_output.try_set(replacement_end.value()) || !copies.push(copy))
            return 0;
    }
    const auto tail_end = written_output + tail;
    SubjectSlot tail_source;
    OutputSlot tail_output;
    if (tail_end.value() != final_size.value() ||
        (tail.value() &&
         (!tail_source.try_set(copied.value()) || !tail_output.try_set(written_output.value()))))
        return 0;
    const auto budget_limit = range_constant<kStringArenaBudget>();
    const auto budget_remaining = budget_limit - allocation_size;
    if (arena.space_used() > budget_remaining.to_u64() ||
        (!arena.current && !arena.init(arena.backend.pool)))
        return 0;
    auto* data = reinterpret_cast<char*>(arena.alloc(allocation_size.to_u64()));
    if (!data) return 0;
    for (const auto& copy : copies) {
        if (copy.length.value())
            __builtin_memcpy(
                data + copy.output.index(), text.ptr + copy.source.index(), copy.length.to_u64());
        if (replacement_len.value())
            __builtin_memcpy(
                data + copy.replacement_output.index(), replacement.ptr, replacement_len.to_u64());
    }
    if (tail.value())
        __builtin_memcpy(data + tail_output.index(), text.ptr + tail_source.index(), tail.to_u64());
    *output = {data, final_size.value()};
    return 1;
}
}  // namespace rut
