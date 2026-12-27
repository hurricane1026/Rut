#pragma once

// Contracts for safecpp check --checks cfg. No runtime state or instructions.
// Apply SAFECPP_TRACK_INIT to a local byte array. SAFECPP_READS marks a
// borrowed input pointer whose following parameter is the byte count.
#if defined(__clang__) && defined(SAFECPP_ANALYZE_INIT)
#define SAFECPP_TRACK_INIT [[clang::annotate("safecpp.track_init")]]
#define SAFECPP_READS [[clang::annotate("safecpp.reads")]]
// Synchronous output followed by capacity. A nonnegative result is the
// number of bytes written. For a function pointer use the zero-based slot.
#define SAFECPP_WRITES_RETURN [[clang::annotate("safecpp.writes_return")]]
#define SAFECPP_WRITER(slot) [[clang::annotate("safecpp.writer." #slot)]]
// Callback input followed by its initialized byte count.
#define SAFECPP_INITIALIZED [[clang::annotate("safecpp.initialized")]]
// Start a new logical record in the same array. No runtime operation.
namespace safecpp {
namespace detail {
void reset_init(void*);
}  // namespace detail
}  // namespace safecpp
#define SAFECPP_RESET_INIT(array) ::safecpp::detail::reset_init(array)
#else
#define SAFECPP_TRACK_INIT
#define SAFECPP_READS
#define SAFECPP_WRITES_RETURN
#define SAFECPP_WRITER(slot)
#define SAFECPP_INITIALIZED
#define SAFECPP_RESET_INIT(array) ((void)0)
#endif
