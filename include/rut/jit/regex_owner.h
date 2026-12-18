#pragma once

#include "rut/common/unique_ptr.h"

namespace rut {
struct RegexHandle;
namespace detail {
void dispose_regex_handle(RegexHandle* handle) noexcept;
}

using RegexOwner = UniquePtr<RegexHandle, detail::dispose_regex_handle>;
}  // namespace rut
