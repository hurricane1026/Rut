#include "rut/runtime/rsa_sign_worker.h"

#include "rut/common/checked_arithmetic.h"
#include "rut/common/modular_int.h"
#include "rut/common/range_int.h"
#include "rut/common/trap.h"

#include <errno.h>
#include <fcntl.h>
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

namespace rut {
namespace {
[[nodiscard]] int no_password(char*, int, int, void*) {
    return 0;
}

[[nodiscard]] EVP_PKEY* load_key(const char* path) {
    if (!path || !*path) return nullptr;
    const int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) return nullptr;
    struct stat info{};
    char bytes[16385];
    using FileSize = range_int<1, sizeof(bytes)>;
    using FileCount = range_int<0, sizeof(bytes)>;
    FileSize size;
    FileCount used;
    bool ok = fstat(fd, &info) == 0 && S_ISREG(info.st_mode) && info.st_uid == geteuid() &&
              (info.st_mode & 077u) == 0 && size.try_set(info.st_size);
    while (ok && used < size.value()) {
        const auto remaining = (size - used).max(range_constant<1>());
        const auto count = read(fd, bytes + used.index(), remaining.to_u64());
        if (count < 0 && errno == EINTR) continue;
        FileSize copied;
        if (!copied.try_set(count) || copied > remaining.value() ||
            !used.try_set_at_most(used + copied, size)) {
            ok = false;
            break;
        }
    }
    close(fd);
    EVP_PKEY* key = nullptr;
    if (ok) {
        BIO* input = BIO_new_mem_buf(bytes, size.to<int>());
        if (input) key = PEM_read_bio_PrivateKey(input, nullptr, no_password, nullptr);
        BIO_free(input);
    }
    OPENSSL_cleanse(bytes, sizeof(bytes));
    BIGNUM* exponent = nullptr;
    EVP_PKEY_CTX* check = key ? EVP_PKEY_CTX_new(key, nullptr) : nullptr;
    const bool valid = key && EVP_PKEY_is_a(key, "RSA") && !EVP_PKEY_is_a(key, "RSA-PSS") &&
                       EVP_PKEY_get_bits(key) >= 2048 && EVP_PKEY_get_bits(key) <= 4096 &&
                       EVP_PKEY_get_bn_param(key, OSSL_PKEY_PARAM_RSA_E, &exponent) == 1 &&
                       BN_is_word(exponent, 65537) && check && EVP_PKEY_private_check(check) == 1;
    BN_free(exponent);
    EVP_PKEY_CTX_free(check);
    if (!valid) {
        EVP_PKEY_free(key);
        return nullptr;
    }
    return key;
}

[[nodiscard]] bool sign(EVP_PKEY* key, Str message, u8* output, i64* length) {
    if (!length) return false;
    *length = 0;
    range_int<1, RsaSignWorker::kMaxMessageBytes + 1> message_size;
    if (!message_size.try_set(message.len.value())) return false;
    EVP_MD_CTX* context = EVP_MD_CTX_new();
    EVP_PKEY_CTX* signing = nullptr;
    size_t bytes = RsaSignWorker::kMaxSignatureBytes;
    const bool ok = context &&
                    EVP_DigestSignInit(context, &signing, EVP_sha256(), nullptr, key) == 1 &&
                    EVP_PKEY_CTX_set_rsa_padding(signing, RSA_PKCS1_PADDING) == 1 &&
                    EVP_DigestSignUpdate(context, message.ptr, message_size.to_u64()) == 1 &&
                    EVP_DigestSignFinal(context, output, &bytes) == 1;
    EVP_MD_CTX_free(context);
    ERR_clear_error();
    if (!ok) return false;
    range_int<1, RsaSignWorker::kMaxSignatureBytes + 1> signature_size;
    if (!signature_size.try_set(bytes)) return false;
    *length = signature_size.value();
    return true;
}
}  // namespace

RsaSigningKey::~RsaSigningKey() {
    reset();
}
bool RsaSigningKey::load(const char* path) {
    if (key) return false;
    key = load_key(path);
    return key != nullptr;
}
void RsaSigningKey::reset() {
    EVP_PKEY_free(key);
    key = nullptr;
}

RsaSignWorker::~RsaSignWorker() {
    stop();
}
core::Expected<void, Error> RsaSignWorker::start(const char* path) {
    RsaSigningKey owner;
    if (!owner.load(path)) return core::make_unexpected(Error::make(EINVAL, Error::Source::Thread));
    return start(owner);
}
core::Expected<void, Error> RsaSignWorker::start(const RsaSigningKey& owner) {
    if (started) return core::make_unexpected(Error::make(EALREADY, Error::Source::Thread));
    if (!owner.key || EVP_PKEY_up_ref(owner.key) != 1)
        return core::make_unexpected(Error::make(EINVAL, Error::Source::Thread));
    key = owner.key;
    __atomic_store_n(&stopping, 0u, __ATOMIC_RELEASE);
    const int rc = pthread_create(&thread, nullptr, entry, this);
    if (rc != 0) {
        EVP_PKEY_free(key);
        key = nullptr;
        return core::make_unexpected(Error::make(rc, Error::Source::Thread));
    }
    started = true;
    return {};
}
void RsaSignWorker::wipe(Slot& slot) {
    OPENSSL_cleanse(slot.message, sizeof(slot.message));
    OPENSSL_cleanse(slot.signature, sizeof(slot.signature));
    slot.message_len = slot.signature_len = 0;
}
void RsaSignWorker::stop() {
    if (!started) return;
    __atomic_store_n(&stopping, 1u, __ATOMIC_RELEASE);
    if (const int error = pthread_join(thread, nullptr); error != 0)
        RUT_TRAP("RsaSignWorker::stop: pthread_join failed (error=%d)", error);
    started = false;
    for (auto& slot : slots) {
        wipe(slot);
        __atomic_store_n(&slot.state, Empty, __ATOMIC_RELEASE);
    }
    EVP_PKEY_free(key);
    key = nullptr;
}
RsaSignTask RsaSignWorker::submit(Str message) {
    if (!started || !next_generation || !message.ptr || message.len.value() <= 0 ||
        message.len.value() > kMaxMessageBytes)
        return {};
    range_int<1, kMaxMessageBytes + 1> size;
    if (!size.try_set(message.len.value())) return {};
    for (i64 i = 0; i < kCapacity; ++i) {
        auto& slot = slots[i];
        if (__atomic_load_n(&slot.state, __ATOMIC_ACQUIRE) != Empty) continue;
        __builtin_memcpy(slot.message, message.ptr, size.to_u64());
        slot.message_len = size.value();
        slot.generation = next_generation;
        next_generation = wrap_seq<GenerationSeqTag>(next_generation).next().raw();
        __atomic_store_n(&slot.state, Queued, __ATOMIC_RELEASE);
        return {this, slot.generation, i};
    }
    return {};
}
RsaSignWorker::Slot* RsaSignWorker::lookup(RsaSignTask task) {
    if (!started || task.owner != this || task.slot < 0 || task.slot >= kCapacity ||
        !task.generation)
        return nullptr;
    auto& slot = slots[task.slot];
    return slot.generation == task.generation ? &slot : nullptr;
}
RsaSignStatus RsaSignWorker::poll(RsaSignTask task, u8* output, i64 capacity, i64* output_len) {
    if (!output_len) return RsaSignStatus::Invalid;
    *output_len = 0;
    auto* slot = lookup(task);
    if (!slot || !output || capacity < kMaxSignatureBytes) return RsaSignStatus::Invalid;
    const AtomicState state = __atomic_load_n(&slot->state, __ATOMIC_ACQUIRE);
    if (state == Queued || state == Running) return RsaSignStatus::Pending;
    if (state != Done) return RsaSignStatus::Invalid;
    const i64 length = slot->signature_len;
    range_int<0, kMaxSignatureBytes + 1> size;
    if (!size.try_set(length)) return RsaSignStatus::Invalid;
    if (length) __builtin_memcpy(output, slot->signature, size.to_u64());
    wipe(*slot);
    __atomic_store_n(&slot->state, Empty, __ATOMIC_RELEASE);
    *output_len = length;
    return length ? RsaSignStatus::Signed : RsaSignStatus::Failed;
}
bool RsaSignWorker::cancel(RsaSignTask task) {
    auto* slot = lookup(task);
    if (!slot) return false;
    AtomicState state = __atomic_load_n(&slot->state, __ATOMIC_ACQUIRE);
    for (;;) {
        AtomicState next;
        if (state == Queued)
            next = CancelQueued;
        else if (state == Running)
            next = CancelRunning;
        else if (state == Done) {
            wipe(*slot);
            __atomic_store_n(&slot->state, Empty, __ATOMIC_RELEASE);
            return true;
        } else
            return false;
        if (__atomic_compare_exchange_n(
                &slot->state, &state, next, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
            return true;
    }
}
void* RsaSignWorker::entry(void* self) {
    reinterpret_cast<RsaSignWorker*>(self)->run();
    return nullptr;
}
void RsaSignWorker::run() {
    const timespec idle{0, 1000000};
    while (!__atomic_load_n(&stopping, __ATOMIC_ACQUIRE)) {
        bool worked = false;
        for (auto& slot : slots) {
            if (__atomic_load_n(&stopping, __ATOMIC_ACQUIRE)) break;
            AtomicState state = __atomic_load_n(&slot.state, __ATOMIC_ACQUIRE);
            if (state == CancelQueued) {
                wipe(slot);
                __atomic_store_n(&slot.state, Empty, __ATOMIC_RELEASE);
                worked = true;
                continue;
            }
            state = Queued;
            if (!__atomic_compare_exchange_n(
                    &slot.state, &state, Running, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                continue;
            i64 length = 0;
            const bool signed_ok =
                sign(key, {slot.message, slot.message_len}, slot.signature, &length);
            if (!signed_ok) length = 0;
            OPENSSL_cleanse(slot.message, sizeof(slot.message));
            slot.message_len = 0;
            slot.signature_len = length;
            state = Running;
            if (!__atomic_compare_exchange_n(
                    &slot.state, &state, Done, false, __ATOMIC_RELEASE, __ATOMIC_RELAXED)) {
                wipe(slot);
                __atomic_store_n(&slot.state, Empty, __ATOMIC_RELEASE);
            }
            worked = true;
        }
        if (!worked) nanosleep(&idle, nullptr);
    }
}
}  // namespace rut
