#include "rut/common/range_int.h"
#include "rut/common/types.h"

using Bytes = unsigned int;

namespace rut {
// expected-warning@+1 {{strict signed function definition observed}}
void strict_target_extent(Str input, char* output) {
    Bytes count = 0;
    if (!range_int{input.len.value()}.to(&count))
        return;  // expected-warning@-1 {{narrow buffer extent in strict signed function}}
    __builtin_memcpy(output,
                     input.ptr,
                     count);  // expected-warning {{narrow buffer extent in strict signed function}}
}
void other_target_extent(Str input, char* output) {
    Bytes count = 0;
    // expected-warning@+1 {{use i64 or range_int for buffer size and offset arithmetic}}
    if (!range_int{input.len.value()}.to(&count)) return;
    __builtin_memcpy(
        output,
        input.ptr,
        count);  // expected-warning {{use i64 or range_int for buffer size and offset arithmetic}}
}
}  // namespace rut
