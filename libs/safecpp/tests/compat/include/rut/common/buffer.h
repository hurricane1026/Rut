#pragma once
#include "rut/common/types.h"
namespace rut {
template <class T> struct BasicBuffer {
    void consume(i64);
    void set_len(i64);
    i64 write_avail() const;
};
using SliceBuffer = BasicBuffer<i64>;
}
