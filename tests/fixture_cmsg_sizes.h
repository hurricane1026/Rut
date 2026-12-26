#pragma once

#include <stddef.h>
#include <sys/socket.h>

namespace rut::test {

// Expand the platform's ancillary-data macros only for constant descriptor counts.
template <size_t... Counts>
struct RightsCmsgTable {
    size_t spaces[sizeof...(Counts)] = {CMSG_SPACE(Counts * sizeof(int))...};
    size_t lengths[sizeof...(Counts)] = {CMSG_LEN(Counts * sizeof(int))...};
};

template <size_t Remaining, size_t... Counts>
struct MakeRightsCmsgTable : MakeRightsCmsgTable<Remaining - 1, Remaining - 1, Counts...> {};

template <size_t... Counts>
struct MakeRightsCmsgTable<0, Counts...> {
    static constexpr RightsCmsgTable<Counts...> value{};
};

template <size_t MaxCount>
struct RightsCmsgSizes {
    static constexpr auto table = MakeRightsCmsgTable<MaxCount + 1>::value;
    static_assert(table.spaces[0] == CMSG_SPACE(0));
    static_assert(table.lengths[0] == CMSG_LEN(0));
    static_assert(table.spaces[MaxCount] == CMSG_SPACE(MaxCount * sizeof(int)));
    static_assert(table.lengths[MaxCount] == CMSG_LEN(MaxCount * sizeof(int)));
};

}  // namespace rut::test
