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
// Only this translation unit knows the engine or its C++ types. The engine's
// runtime-free ABI still uses C heap allocation; mmap owns this adapter object.
struct CaptureRegexProgram {
    re2::RE2 regex;
    explicit CaptureRegexProgram(Str pattern) : regex(view(pattern), options()) {}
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

CaptureRegexOwner capture_regex_compile(Str pattern) {
    if (!pattern.ptr || pattern.len.value() <= 0 || pattern.len.value() > 1024) return {};
    void* region = mmap(nullptr,
                        sizeof(CaptureRegexProgram),
                        PROT_READ | PROT_WRITE,
                        MAP_PRIVATE | MAP_ANONYMOUS,
                        -1,
                        0);
    if (region == MAP_FAILED) return {};
    auto program = CaptureRegexOwner::adopt(new (region) CaptureRegexProgram(pattern));
    if (!program->regex.ok() || program->regex.NumberOfCapturingGroups() > 8) return {};
    return program;
}

void detail::dispose_capture_regex(CaptureRegexProgram* program) noexcept {
    program->~CaptureRegexProgram();
    munmap(program, sizeof(CaptureRegexProgram));
}

bool capture_regex_serialize(const CaptureRegexProgram& program, char** bytes, u64* length) {
    *bytes = nullptr;
    *length = 0;
    const auto& pattern = program.regex.pattern();
    range_int<1, 1025> pattern_len;
    if (!pattern_len.try_set(pattern.size())) return false;
    constexpr auto kPrefix = range_constant<kCaptureRegexMarkerLength>();
    const auto kSize = kPrefix + pattern_len;
    void* region =
        mmap(nullptr, kSize.to_u64(), PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (region == MAP_FAILED) return false;
    auto* data = reinterpret_cast<char*>(region);
    __builtin_memcpy(data, kCaptureRegexMarker, kCaptureRegexMarkerLength);
    __builtin_memcpy(data + kPrefix.index(), pattern.data(), pattern_len.to_u64());
    *bytes = data;
    *length = kSize.to_u64();
    return true;
}

[[nodiscard]] i64 capture_regex_group_count(const CaptureRegexProgram& program) {
    return program.regex.NumberOfCapturingGroups();
}

[[nodiscard]] u8 capture_regex_match(const CaptureRegexProgram& program,
                                     Str subject,
                                     i64 group,
                                     CaptureRegexSpan* output) {
    *output = {};
    u32 subject_len = 0;
    if (!subject.ptr || !range_int(subject.len.value()).to(&subject_len) || subject_len > 8192)
        return 2;
    const auto& regex = program.regex;
    range_int<0, 9> group_index;
    if (!group_index.try_set(group) || group_index > regex.NumberOfCapturingGroups()) return 2;
    re2::StringView captures[9];
    if (!regex.Match(CaptureRegexProgram::view(subject),
                     0,
                     subject_len,
                     re2::RE2::UNANCHORED,
                     captures,
                     (group_index + range_constant<1>()).to<int>()))
        return 0;
    const auto kCapture = captures[group_index.index()];
    if (!kCapture.data()) return 0;
    // RE2 submatches refer to the original input bytes.
    range_int<0, 8193> begin;
    range_int<0, 8193> length;
    if (!begin.try_set(kCapture.data() - subject.ptr) || !length.try_set(kCapture.size()) ||
        begin + length > subject_len)
        return 2;
    *output = {begin, length};
    return 1;
}
[[nodiscard]] u8 capture_regex_replace(const CaptureRegexProgram& program,
                                       SliceArena& arena,
                                       Str subject,
                                       Str replacement,
                                       Str* output) {
    *output = {};
    range_int<0, __int128_t{kStringInputLimit} + 1> subject_len;
    range_int<0, __int128_t{kStringInputLimit} + 1> replacement_len;
    if (!arena.backend.pool || !subject_len.try_set(subject.len.value()) ||
        !replacement_len.try_set(replacement.len.value()) ||
        (subject_len.value() && !subject.ptr) || (replacement_len.value() && !replacement.ptr))
        return 0;
    const auto& regex = program.regex;
    const Str text{subject.ptr ? subject.ptr : "", subject_len.value()};
    struct Match {
        i64 start;
        i64 end;
    };
    Match matches[64]{};
    i64 count = 0;
    range_int<0, __int128_t{kStringInputLimit} + 1> search;
    range_int<0, 1LL << 31> size;
    if (!size.try_set(subject_len.value())) return 0;
    while (search.value() <= subject_len.value()) {
        re2::StringView found;
        if (!regex.Match(CaptureRegexProgram::view(text),
                         search.to_u64(),
                         subject_len.to_u64(),
                         re2::RE2::UNANCHORED,
                         &found,
                         1))
            break;
        if (count == 64 || !found.data()) return 0;
        const i64 start_offset = found.data() - text.ptr;
        if (start_offset < search.value() || start_offset > subject_len.value()) return 0;
        range_int<0, __int128_t{kStringInputLimit} + 1> start;
        if (!start.try_set(start_offset)) return 0;
        const auto available = (subject_len - start).max(range_int<0, 1>{});
        if (found.size() > available.to_u64()) return 0;
        range_int<0, __int128_t{kStringInputLimit} + 1> length;
        if (!length.try_set(found.size())) return 0;
        const auto end = (start + length).min(subject_len);
        matches[count++] = {start.value(), end.value()};
        const auto kNextSize = size + replacement_len - length;
        if (!size.try_set(kNextSize.value())) return 0;
        if (end.value() == start.value()) {
            if (end.value() == subject_len.value()) break;
            if (!search.try_set((end + range_constant<1>()).value())) return 0;
        } else if (!search.try_set(end.value())) {
            return 0;
        }
    }
    const auto kBudget = range_int<kStringArenaBudget, __int128_t{kStringArenaBudget} + 1>{} -
                         size.max(range_int<1, 2>{});
    if (size > kStringOutputLimit || arena.space_used() > kBudget ||
        (!arena.current && !arena.init(arena.backend.pool)))
        return 0;
    const u64 kAllocationSize = size.max(range_int<1, 2>{}).to_u64();
    auto* data = reinterpret_cast<char*>(arena.alloc(kAllocationSize));
    if (!data) return 0;
    i64 copied = 0;
    i64 written = 0;
    for (i64 i = 0; i < count; ++i) {
        const auto match = matches[i];
        const i64 length = match.start - copied;
        if (length) __builtin_memcpy(data + written, text.ptr + copied, length);
        written += length;
        if (replacement_len.value())
            __builtin_memcpy(data + written, replacement.ptr, replacement_len.to_u64());
        written += replacement_len.value();
        copied = match.end;
    }
    range_int<1, __int128_t{kStringInputLimit} + 1> tail_len;
    if (tail_len.try_set(subject_len.value() - copied))
        __builtin_memcpy(data + written, text.ptr + copied, tail_len.to_u64());
    *output = {data, size.to<i64>()};
    return 1;
}
}  // namespace rut
