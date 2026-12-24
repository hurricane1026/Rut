#include "rut/runtime/buffered_send_vector.h"

#include "rut/common/checked_index_range.h"
#include "rut/common/range_int.h"
#include "rut/common/types.h"

namespace rut {
namespace {

// The oracle describes the unsent suffix from an absolute byte position. The
// production cursor advances relative to its previous iovec and remaining length.
consteval bool suffix_matches(
    const BufferedSendVector& v, const u8* first, u32 n, const u8* second, u32 m, u32 sent) {
    const auto total = range_int{n} + range_int{m};
    if (v.first_source != first || v.first_size != range_int{n}.value() ||
        v.second_source != second || v.total_size != total.value())
        return false;
    if (sent < n) {
        range_int<0, __int128_t{UINT32_MAX} + 1> remaining;
        if (!remaining.try_set((range_int{n} - range_int{sent}).value())) return false;
        return v.message.msg_iov == v.parts && v.message.msg_iovlen == 2 &&
               v.parts[0].iov_base == first + range_int{sent}.index() &&
               v.parts[0].iov_len == remaining.to_u64() && v.parts[1].iov_base == second &&
               v.parts[1].iov_len == m;
    }
    if (range_int{sent}.value() < total.value()) {
        range_int<0, __int128_t{UINT32_MAX} * 2 + 1> remaining;
        if (!remaining.try_set((total - range_int{sent}).value())) return false;
        return v.message.msg_iov == v.parts + 1 && v.message.msg_iovlen == 1 &&
               v.parts[1].iov_base == second + (range_int{sent} - range_int{n}).value() &&
               v.parts[1].iov_len == remaining.to_u64();
    }
    return v.message.msg_iov == v.parts + 2 && v.message.msg_iovlen == 0;
}

consteval bool vector_cursor_contract() {
    u8 first[4]{};
    u8 second[4]{};
    for (::safecpp::range_int<1, sizeof(first) + 2> n; n <= sizeof(first); ++n) {
        for (::safecpp::range_int<1, sizeof(second) + 2> m; m <= sizeof(second); ++m) {
            constexpr i64 kMaxTotal = 9;
            static_assert(
                kMaxTotal >
                (range_constant<sizeof(first)>() + range_constant<sizeof(second)>()).value());
            range_int<0, kMaxTotal> total;
            if (!total.try_set((n + m).value())) return false;
            const u8 kTotal = total.to<u8>();
            for (::safecpp::range_int<0, kMaxTotal + 1> start; start <= kTotal; ++start) {
                for (auto end = ::rut::checked_loop_start<kMaxTotal + 1>(start.to<unsigned char>());
                     end <= kTotal;
                     ++end) {
                    range_int<0, kMaxTotal> delta;
                    if (!delta.try_set((end - start).value())) return false;
                    BufferedSendVector v{};
                    if (!v.bind(first, n.to<unsigned>(), second, m.to<unsigned>())) return false;
                    if (!v.matches(first, total.to<u8>())) return false;
                    if (!v.advance(start.to<unsigned char>())) return false;
                    if (!suffix_matches(v,
                                        first,
                                        n.to<unsigned>(),
                                        second,
                                        m.to<unsigned>(),
                                        start.to<unsigned char>()))
                        return false;
                    if (!v.advance(delta.to<u8>())) return false;
                    if (!suffix_matches(v,
                                        first,
                                        n.to<unsigned>(),
                                        second,
                                        m.to<unsigned>(),
                                        end.to<unsigned char>()))
                        return false;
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

template <class T>
void expect_bind_signature(bool (T::*)(const u8*, i64, const u8*, i64));
template <class T>
void expect_matches_signature(bool (T::*)(const u8*, i64) const);
template <class T>
void expect_advance_signature(bool (T::*)(i64));
template <class T>
concept WideVectorApi = requires {
    expect_bind_signature<T>(&T::bind);
    expect_matches_signature<T>(&T::matches);
    expect_advance_signature<T>(&T::advance);
};
static_assert(WideVectorApi<BufferedSendVector>, "Buffered send violates wide byte domain");

// Wide metadata is tested without dereferencing or advancing across a fake span.
[[nodiscard]] consteval bool vector_wide_domain_contract() {
    u8 first[2]{};
    u8 second[2]{};
    constexpr auto kWideRange = range_int{UINT32_MAX} + range_int<1, 2>{};
    constexpr i64 kWide = kWideRange.value();
    constexpr u64 kWideUnsigned = kWideRange.to_u64();
    BufferedSendVector v{};
    if (!v.bind(first, kWide, second, 1) || v.first_size != kWide || v.total_size != kWide + 1 ||
        !v.matches(first, kWide + 1))
        return false;
    if (!v.advance(0) || v.first_size != kWide || v.parts[0].iov_len != kWideUnsigned) return false;
    if (!v.bind(first, 1, second, kWide) || v.first_size != 1 || v.total_size != kWide + 1 ||
        v.parts[1].iov_len != kWideUnsigned || !v.matches(first, kWide + 1))
        return false;
    if (!v.bind(first, 2, second, 2)) return false;
    if (v.advance(-1) || v.advance(-INT64_MAX - 1) || v.advance(INT64_MAX)) return false;
    if (v.first_size != 2 || v.total_size != 4 || v.parts[0].iov_base != first ||
        v.parts[0].iov_len != 2 || v.message.msg_iov != v.parts)
        return false;
    v.message.msg_iovlen = 3;
    if (v.advance(0) || v.message.msg_iovlen != 3 || v.parts[0].iov_base != first) return false;
    if (v.bind(first, -1, second, 1) || v.total_size != 0 || v.first_source != nullptr)
        return false;
    if (v.bind(first, -INT64_MAX - 1, second, 1) || v.total_size != 0) return false;
    if (v.bind(first, UINT64_MAX, second, 1) || v.total_size != 0) return false;
    if (v.bind(first, INT64_MAX, second, 1) || v.total_size != 0) return false;
    return true;
}
static_assert(vector_wide_domain_contract(), "Buffered send violates wide byte domain");

static_assert(vector_overflow_is_reported());
static_assert(vector_binding_contract(), "Buffered send spans disagree with pinned sources");
static_assert(vector_cursor_contract(), "Buffered send cursor violates suffix contract");
}  // namespace
}  // namespace rut
