#pragma once

#include "rut/common/range_int.h"
#include "rut/common/types.h"

#include <errno.h>

namespace rut {

// Validate the errno constants used by the runtime, including the promoted
// negation type. These assertions emit no runtime checks. Dynamic errno/CQE
// values still require the checked conversion methods below.
#define RUT_ASSERT_ERRNO_CONSTANT(code)                             \
    static_assert((code) > 0 && (code) <= INT32_MAX && -(code) < 0, \
                  #code " must be a positive errno with an exact negative result")

RUT_ASSERT_ERRNO_CONSTANT(EACCES);
RUT_ASSERT_ERRNO_CONSTANT(EADDRINUSE);
RUT_ASSERT_ERRNO_CONSTANT(EAFNOSUPPORT);
RUT_ASSERT_ERRNO_CONSTANT(EAGAIN);
RUT_ASSERT_ERRNO_CONSTANT(EALREADY);
RUT_ASSERT_ERRNO_CONSTANT(EBADF);
RUT_ASSERT_ERRNO_CONSTANT(EBUSY);
RUT_ASSERT_ERRNO_CONSTANT(ECANCELED);
RUT_ASSERT_ERRNO_CONSTANT(ECHILD);
RUT_ASSERT_ERRNO_CONSTANT(ECONNABORTED);
RUT_ASSERT_ERRNO_CONSTANT(ECONNREFUSED);
RUT_ASSERT_ERRNO_CONSTANT(ECONNRESET);
RUT_ASSERT_ERRNO_CONSTANT(EEXIST);
RUT_ASSERT_ERRNO_CONSTANT(EHOSTDOWN);
RUT_ASSERT_ERRNO_CONSTANT(EHOSTUNREACH);
RUT_ASSERT_ERRNO_CONSTANT(EINPROGRESS);
RUT_ASSERT_ERRNO_CONSTANT(EINTR);
RUT_ASSERT_ERRNO_CONSTANT(EINVAL);
RUT_ASSERT_ERRNO_CONSTANT(EIO);
RUT_ASSERT_ERRNO_CONSTANT(EMFILE);
RUT_ASSERT_ERRNO_CONSTANT(ENETDOWN);
RUT_ASSERT_ERRNO_CONSTANT(ENETUNREACH);
RUT_ASSERT_ERRNO_CONSTANT(ENFILE);
RUT_ASSERT_ERRNO_CONSTANT(ENOBUFS);
RUT_ASSERT_ERRNO_CONSTANT(ENOENT);
RUT_ASSERT_ERRNO_CONSTANT(ENOMEM);
#ifdef __linux__
RUT_ASSERT_ERRNO_CONSTANT(ENONET);
#endif
RUT_ASSERT_ERRNO_CONSTANT(ENOPROTOOPT);
RUT_ASSERT_ERRNO_CONSTANT(ENOSPC);
RUT_ASSERT_ERRNO_CONSTANT(ENOSYS);
RUT_ASSERT_ERRNO_CONSTANT(ENOTSOCK);
RUT_ASSERT_ERRNO_CONSTANT(EOPNOTSUPP);
RUT_ASSERT_ERRNO_CONSTANT(EOVERFLOW);
RUT_ASSERT_ERRNO_CONSTANT(EPERM);
RUT_ASSERT_ERRNO_CONSTANT(EPIPE);
RUT_ASSERT_ERRNO_CONSTANT(EPROTO);
RUT_ASSERT_ERRNO_CONSTANT(ERANGE);
RUT_ASSERT_ERRNO_CONSTANT(ESRCH);
RUT_ASSERT_ERRNO_CONSTANT(ESTALE);
RUT_ASSERT_ERRNO_CONSTANT(ETIME);
RUT_ASSERT_ERRNO_CONSTANT(ETIMEDOUT);
RUT_ASSERT_ERRNO_CONSTANT(EWOULDBLOCK);

#undef RUT_ASSERT_ERRNO_CONSTANT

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

    [[nodiscard]] static Error from_errno(Source src) {
        return {range_int{errno}.to<decltype(code)>(), src};
    }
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
