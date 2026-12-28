#pragma once
#include "rut/common/types.h"
namespace rut {
struct Arena { void* alloc(i64); };
using SliceArena = Arena;
}
