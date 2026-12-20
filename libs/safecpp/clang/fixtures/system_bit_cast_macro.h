#pragma once

#pragma clang system_header

#define RUT_SYSTEM_BIT_CAST(value) __builtin_bit_cast(rut::u64, value)
