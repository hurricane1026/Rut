#pragma once

#include "rut/common/range_int.h"

#include <errno.h>
#include <pthread.h>
#include <string.h>
#include <syslog.h>
#include <unistd.h>

namespace rut::platform {

[[nodiscard]] inline pthread_mutex_t* stderr_write_mutex() {
    static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    return &mu;
}

struct ScopedStderrLock {
    pthread_mutex_t* mu = nullptr;
    explicit ScopedStderrLock(bool active) : mu(active ? stderr_write_mutex() : nullptr) {
        if (mu) pthread_mutex_lock(mu);
    }
    ~ScopedStderrLock() {
        if (mu) pthread_mutex_unlock(mu);
    }
    ScopedStderrLock(const ScopedStderrLock&) = delete;
    [[nodiscard]] ScopedStderrLock& operator=(const ScopedStderrLock&) = delete;
};

[[nodiscard]] inline bool write_all(int fd, const char* data, size_t remaining) {
    while (remaining != 0) {
        const ssize_t written = ::write(fd, data, remaining);
        if (written > 0) {
            const size_t step = range_int{written}.max(range_constant<0>()).to_u64();
            size_t next = 0;
            if (sub_overflow(remaining, step, &next)) return false;
            data += written;
            remaining = next;
        } else if (written == 0 || errno != EINTR) {
            return false;
        }
    }
    return true;
}

inline void write_diagnostic(const char* text) {
    bool ok = false;
    {
        ScopedStderrLock lock(true);
        ok = write_all(STDERR_FILENO, text, strlen(text));
    }
    if (!ok) ::syslog(LOG_USER | LOG_ERR, "%s", text);
}

}  // namespace rut::platform
