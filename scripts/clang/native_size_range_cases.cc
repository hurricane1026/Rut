#include "rut/common/types.h"

using namespace rut;

// Keep this test on a target where the aliases have different native types.
static_assert(!__is_same(size_t, u64));
static_assert(!__is_same(long, i64));
static_assert(range_int{long{-7}}.to<i64>() == -7);
static_assert(range_int{long{__LONG_MAX__}}.value() == INT64_MAX);
static_assert(!detail::RangeSource<size_t>);
static_assert(Str{"pepper", sizeof("pepper") - 1}.len == size_t{6});

static_assert([] {
    range_int<0, 8> length;
    if (!length.try_set(size_t{7})) return false;
    return !length.try_set(SIZE_MAX) && length == size_t{7};
}());
