#pragma once

#include "safecpp/bounded_io.h"
#include <span>

namespace safecpp::detail {

template <typename Byte, size_t Extent>
inline constexpr bool is_io_span<std::span<Byte, Extent>> =
    __is_same(Byte, u8) || __is_same(Byte, const u8);

}  // namespace safecpp::detail
