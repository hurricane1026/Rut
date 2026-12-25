#include "rut/runtime/jwe_startup.h"

#include "rut/runtime/crypto_c.h"

#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

namespace rut {
JweStartupKey::~JweStartupKey() {
    clear();
}
void JweStartupKey::clear() {
    rut_crypto_clear_v1(bytes_, sizeof(bytes_));
    configured_ = false;
}
bool JweStartupKey::load(const char* path) {
    clear();
    if (!path) return false;
    const int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) return false;
    struct stat st{};
    bool ok = fstat(fd, &st) == 0 && S_ISREG(st.st_mode) &&
              (st.st_uid == 0 || st.st_uid == geteuid()) && (st.st_mode & 077u) == 0;
    range_int<0, 33> position;
    while (ok && position.value() < 32) {
        const auto left = range_constant<32>() - position;
        const ssize_t n = read(fd, bytes_ + position.index(), left.to_u64());
        if (n < 0 && errno == EINTR) continue;
        range_int<1, 33> got;
        if (n <= 0 || !got.try_set(n) || n > left.value() ||
            !position.try_set((position + got).value())) {
            ok = false;
            break;
        }
    }
    char extra = 0;
    if (ok) {
        ssize_t n;
        do {
            n = read(fd, &extra, 1);
        } while (n < 0 && errno == EINTR);
        ok = n == 0;
    }
    rut_crypto_clear_v1(&extra, sizeof(extra));
    close(fd);
    if (!ok) {
        clear();
        return false;
    }
    configured_ = true;
    return true;
}
JweStartupGate::JweStartupGate(JweStartupKey& key, i64 shard_count) : key_(key) {
    if (!expected_.try_set(shard_count) || shard_count == 0 || !key.configured())
        state_ = State::Abort;
}
JweStartupGate::~JweStartupGate() {
    pthread_cond_destroy(&condition_);
    pthread_mutex_destroy(&mutex_);
}
void JweStartupGate::abort() {
    pthread_mutex_lock(&mutex_);
    if (state_ == State::Pending) state_ = State::Abort;
    pthread_cond_broadcast(&condition_);
    pthread_mutex_unlock(&mutex_);
}
bool JweStartupGate::enter(JweThreadBinding& binding) {
    pthread_mutex_lock(&mutex_);
    if (state_ != State::Pending || ready_.value() >= expected_.value()) {
        pthread_mutex_unlock(&mutex_);
        return false;
    }
    if (!binding.bind({key_.bytes_, sizeof(key_.bytes_)})) {
        state_ = State::Abort;
        pthread_cond_broadcast(&condition_);
        pthread_mutex_unlock(&mutex_);
        return false;
    }
    if (!ready_.try_set((ready_ + range_constant<1>()).value())) {
        state_ = State::Abort;
        pthread_cond_broadcast(&condition_);
        pthread_mutex_unlock(&mutex_);
        return false;
    }
    pthread_cond_broadcast(&condition_);
    while (state_ == State::Pending) pthread_cond_wait(&condition_, &mutex_);
    const bool run = state_ == State::Run;
    pthread_mutex_unlock(&mutex_);
    return run;
}
bool JweStartupGate::running() {
    pthread_mutex_lock(&mutex_);
    const bool result = state_ == State::Run;
    pthread_mutex_unlock(&mutex_);
    return result;
}
bool JweStartupGate::finish() {
    pthread_mutex_lock(&mutex_);
    while (state_ == State::Pending && ready_.value() < expected_.value())
        pthread_cond_wait(&condition_, &mutex_);
    if (state_ == State::Pending) {
        key_.clear();
        state_ = State::Run;
        pthread_cond_broadcast(&condition_);
    }
    const bool ok = state_ == State::Run;
    pthread_mutex_unlock(&mutex_);
    return ok;
}
}  // namespace rut
