#pragma once

#include "rut/common/checked_arithmetic.h"
#include "rut/common/range_int.h"
#include "safecpp/byte_span.h"

namespace rut {

using ::safecpp::byte_span_offset_within;
using ::safecpp::byte_span_within;
using ::safecpp::ByteSpanSize;
using ::safecpp::nonnegative_interval_has_size;
using ::safecpp::raw_byte_span_address_end;

}  // namespace rut
