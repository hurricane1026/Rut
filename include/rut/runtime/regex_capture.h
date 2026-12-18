#pragma once

#include "rut/common/types.h"
#include "rut/common/unique_ptr.h"
#include "rut/runtime/arena.h"

namespace rut {
// Capture regexes are separate from Vectorscan's full-match Boolean databases.
// Their serialized form is the bounded source pattern, recompiled at startup.
// Backend boundary: no engine types escape this header. The runtime-free RE2
// fork still uses C heap allocation independently of the request Arena.
inline constexpr char kCaptureRegexMarker[] = "RUTCAP2:";
inline constexpr u32 kCaptureRegexMarkerLength = 8;
struct CaptureRegexProgram;
namespace detail {
void dispose_capture_regex(CaptureRegexProgram* program) noexcept;
}  // namespace detail
using CaptureRegexOwner = UniquePtr<CaptureRegexProgram, detail::dispose_capture_regex>;

[[nodiscard]] CaptureRegexOwner capture_regex_compile(Str pattern);
[[nodiscard]] bool capture_regex_serialize(const CaptureRegexProgram& program,
                                           char** bytes,
                                           u64* length);
[[nodiscard]] i64 capture_regex_group_count(const CaptureRegexProgram& program);

// Both values are bounded by the subject length.
struct CaptureRegexSpan {
    range_int<0, 8193> begin;
    range_int<0, 8193> length;
};

// 0 = no participating capture, 1 = present (including empty), 2 = resource/error.
[[nodiscard]] u8 capture_regex_match(const CaptureRegexProgram& program,
                                     Str subject,
                                     i64 group,
                                     CaptureRegexSpan* output);
// Literal replacement bytes; at most 64 matches, 8192-byte inputs, 16384-byte output.
// Returns 1 on success, 0 on invalid input/budget/storage exhaustion.
[[nodiscard]] u8 capture_regex_replace(const CaptureRegexProgram& program,
                                       SliceArena& arena,
                                       Str subject,
                                       Str replacement,
                                       Str* output);
}  // namespace rut
