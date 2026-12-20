#pragma once

#include "safecpp/range_int.h"
#include "safecpp/trap.h"

namespace safecpp {

// A checked count together with a safe half-open index iterator. The count
// includes Cap, while an index can address only [0, Cap).
template <i64 Cap>
class checked_index_range {
    static_assert(Cap > 0);

public:
    using count_type = range_int<0, __int128_t{Cap} + 1>;
    using index_type = range_int<0, Cap>;
    using body_type = index_type;

    class sentinel {};

    class iterator {
        index_type index_{};
        count_type end_{};
        bool done_ = true;

        constexpr explicit iterator(count_type end) : end_(end), done_(end.value() == 0) {}
        friend class checked_index_range;

    public:
        constexpr iterator() = default;

        [[nodiscard]] constexpr body_type operator*() const { return index_; }

        constexpr void operator++() {
            if (done_) return;
            const auto next = index_ + range_constant<1>();
            if (next.value() == end_.value()) {
                done_ = true;
                return;
            }
            if (!index_.try_set(next.value()))
                SAFECPP_TRAP("checked index range iterator invariant violated");
        }

        [[nodiscard]] friend constexpr bool operator==(const iterator& iterator, sentinel) {
            return iterator.done_;
        }
        [[nodiscard]] friend constexpr bool operator==(sentinel end, const iterator& iterator) {
            return iterator == end;
        }
    };

private:
    count_type count_{};

public:
    constexpr checked_index_range() = default;

    template <detail::RangeSetSource T>
    [[nodiscard]] static constexpr bool try_make(T raw_count, checked_index_range* output) {
        if (output == nullptr) return false;
        count_type checked;
        if (!checked.try_set(raw_count)) return false;
        checked_index_range candidate;
        candidate.count_ = checked;
        *output = candidate;
        return true;
    }

    template <i64 Count>
        requires(Count >= 0 && Count <= Cap)
    [[nodiscard]] static consteval checked_index_range constant() {
        checked_index_range candidate;
        candidate.count_ = count_type::template constant<Count>();
        return candidate;
    }

    [[nodiscard]] constexpr count_type size() const { return count_; }

    [[nodiscard]] constexpr iterator begin() const { return iterator(count_); }
    [[nodiscard]] constexpr sentinel end() const { return {}; }
};

}  // namespace safecpp
