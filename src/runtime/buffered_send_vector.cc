#include "rut/runtime/buffered_send_vector.h"

#include "rut/common/range_int.h"
#include "rut/common/types.h"

namespace rut {
namespace {

// The oracle describes the unsent suffix from an absolute byte position. The
// production cursor advances relative to its previous iovec and remaining length.
consteval bool suffix_matches(
    const BufferedSendVector& v, const u8* first, u32 n, const u8* second, u32 m, u32 sent) {
    const i64 total = range_int{n}.template to<i64>() + range_int{m}.template to<i64>();
    if (v.first_source != first || v.first_size != n || v.second_source != second ||
        v.total_size != total)
        return false;
    if (sent < n)
        return v.message.msg_iov == v.parts && v.message.msg_iovlen == 2 &&
               v.parts[0].iov_base == first + range_int{sent}.template to<i64>() &&
               v.parts[0].iov_len ==
                   u64(range_int{n}.template to<i64>() - range_int{sent}.template to<i64>()) &&
               v.parts[1].iov_base == second && v.parts[1].iov_len == m;
    if (sent < total)
        return v.message.msg_iov == v.parts + 1 && v.message.msg_iovlen == 1 &&
               v.parts[1].iov_base == second + (range_int{sent}.template to<i64>() -
                                                range_int{n}.template to<i64>()) &&
               v.parts[1].iov_len == u64(total - range_int{sent}.template to<i64>());
    return v.message.msg_iov == v.parts + 2 && v.message.msg_iovlen == 0;
}

consteval bool vector_cursor_contract() {
    u8 first[4]{};
    u8 second[4]{};
    for (u32 n = 1; n <= sizeof(first); ++n) {
        for (u32 m = 1; m <= sizeof(second); ++m) {
            for (u32 start = 0;
                 start <= range_int{n}.template to<i64>() + range_int{m}.template to<i64>();
                 ++start) {
                for (u32 end = start;
                     end <= range_int{n}.template to<i64>() + range_int{m}.template to<i64>();
                     ++end) {
                    BufferedSendVector v{};
                    if (!v.bind(first, n, second, m)) return false;
                    if (!v.matches(
                            first,
                            u32(range_int{n}.template to<i64>() + range_int{m}.template to<i64>())))
                        return false;
                    if (!v.advance(start)) return false;
                    if (!suffix_matches(v, first, n, second, m, start)) return false;
                    if (!v.advance(u32(range_int{end}.template to<i64>() -
                                       range_int{start}.template to<i64>())))
                        return false;
                    if (!suffix_matches(v, first, n, second, m, end)) return false;
                }
            }
        }
    }
    return true;
}
// advance() derives addresses from the pinned sources. A stale descriptor
// must therefore be rejected before relying on those sources for resubmission.
consteval bool vector_binding_contract() {
    u8 first[2]{};
    u8 second[2]{};
    BufferedSendVector v{};
    if (!v.bind(first, 2, second, 2)) return false;
    v.parts[1].iov_base = first;
    if (v.matches(first, 4)) return false;
    if (!v.bind(first, 2, second, 2)) return false;
    v.parts[0].iov_len = 1;
    v.parts[1].iov_len = 3;
    if (v.matches(first, 4)) return false;
    if (v.bind(nullptr, 2, second, 2)) return false;
    return !v.matches(nullptr, 4) && v.first_source == nullptr && v.total_size == 0;
}

consteval bool vector_overflow_is_reported() {
    u8 first[2]{};
    u8 second[2]{};
    BufferedSendVector v{};
    if (v.bind(first, INT64_MAX, second, 1)) return false;
    if (!v.bind(first, 2, second, 2)) return false;
    v.parts[0].iov_len = 4;
    return !v.advance(1) && v.parts[0].iov_len == 4 && v.parts[0].iov_base == first;
}

static_assert(vector_overflow_is_reported());
static_assert(vector_binding_contract(), "Buffered send spans disagree with pinned sources");
static_assert(vector_cursor_contract(), "Buffered send cursor violates suffix contract");
}  // namespace
}  // namespace rut
