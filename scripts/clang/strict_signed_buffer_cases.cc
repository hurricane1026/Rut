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
// expected-warning@+1 {{strict signed function definition observed}}
void strict_redirect_extent(Str input, char* output) {
    auto put = [&](const char* data, Bytes length, Bytes code) {
        if (code != 0) output[0] = 0;
        __builtin_memcpy(
            output,
            data,
            length);  // expected-warning {{narrow buffer extent in strict signed function}}
    };
    Bytes length = 0;
    Bytes code = 0;
    // expected-warning@+1 {{narrow buffer extent in strict signed function}}
    if (!range_int{input.len.value()}.to(&length)) return;
    if (!range_int{input.len.value()}.to(&code)) return;
    put(input.ptr,
        length,  // expected-warning {{narrow buffer extent in strict signed function}}
        code);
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
