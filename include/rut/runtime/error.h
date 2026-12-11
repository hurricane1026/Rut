#pragma once

#include "rut/common/range_int.h"
#include "rut/common/types.h"

#include <errno.h>

namespace rut {

// Runtime error — carries errno + context about where the error occurred.
// Used as the E type in Expected<T, Error> for init/setup functions.
struct Error {
    i32 code;  // errno value (positive, e.g., ENOMEM=12)

    enum class Source : u8 {
        Mmap,        // mmap failed
        Epoll,       // epoll_create/ctl failed
        IoUring,     // io_uring_setup/register failed
        Timerfd,     // timerfd_create/settime failed
        Socket,      // socket/bind/listen failed
        Thread,      // pthread_create failed
        Arena,       // Arena block allocation failed
        SlicePool,   // SlicePool init failed
        SlabPool,    // SlabPool init failed
        RouteTable,  // RouteTable capacity exceeded
        HttpParser,  // HTTP parse error (invalid input)
        Kqueue,      // kqueue/kevent failed
        Pipe,        // worker notification pipe setup failed
    };
    Source source;

    static Error from_errno(Source src) { return {static_cast<i32>(errno), src}; }
    static Error make(i32 code, Source src) { return {code, src}; }

    // Only completion/result ABIs carry negative errno. Keep Error positive.
    [[nodiscard]] static Error from_negative_result(i64 result, Source src) {
        range_int<-__int128_t{INT32_MAX}, 0> negative;
        if (!negative.try_set(result)) return make(EPROTO, src);
        return {(range_constant<0>() - negative).to<decltype(code)>(), src};
    }

    [[nodiscard]] decltype(code) negative_result() const {
        range_int<1, __int128_t{INT32_MAX} + 1> positive;
        if (!positive.try_set(code)) return -EPROTO;
        return (range_constant<0>() - positive).to<decltype(code)>();
    }
};

}  // namespace rut
