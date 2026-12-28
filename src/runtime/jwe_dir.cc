#include "rut/runtime/jwe_dir.h"

#include "base64url_decode.h"
#include "rut/common/checked_arithmetic.h"

#include <openssl/crypto.h>
#include <openssl/err.h>
#include <string.h>

namespace rut {
namespace {
constexpr i64 kMaxEncoded = 5600;
constexpr char kHeader[] = "eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIn0";
constexpr i64 kHeaderLength = sizeof(kHeader) - 1;

[[nodiscard]] bool overlap(const void* a, i64 alen, const void* b, i64 blen) {
    if (!a || !b || alen == 0 || blen == 0) return false;
    if (alen < 0 || blen < 0) return true;
    const uintptr_t a_start = reinterpret_cast<uintptr_t>(a);
    const uintptr_t b_start = reinterpret_cast<uintptr_t>(b);
    uintptr_t a_size = 0, b_size = 0;
    uintptr_t ae = 0, be = 0;
    if (!range_int{alen}.try_to_unsigned(&a_size) || !range_int{blen}.try_to_unsigned(&b_size) ||
        !try_add_to(&ae, a_start) || !try_add_to(&ae, a_size) || !try_add_to(&be, b_start) ||
        !try_add_to(&be, b_size))
        return true;
    return a_start < be && b_start < ae;
}

template <size_t N>
struct Wipe {
    unsigned char (&bytes)[N];
    ~Wipe() { OPENSSL_cleanse(bytes, N); }
};
}  // namespace

JweDirKey::~JweDirKey() {
    clear();
}
void JweDirKey::clear() {
    EVP_AEAD_CTX_cleanup(&ctx_);
    OPENSSL_cleanse(&ctx_, sizeof(ctx_));
    OPENSSL_cleanse(scratch_, sizeof(scratch_));
    initialized_ = false;
}
bool JweDirKey::init(Str key) {
    if (overlap(key.ptr, key.len.value(), this, sizeof(*this))) return false;
    clear();
    if (!key.ptr || key.len.value() != 32) return false;
    // Allocate and check this thread's library error queue before requests.
    ERR_clear_error();
    ERR_put_error(ERR_LIB_USER, 0, 1, __FILE__, __LINE__);
    const bool queue_ready = ERR_peek_error() != 0;
    ERR_clear_error();
    if (!queue_ready) return false;
    EVP_AEAD_CTX_zero(&ctx_);
    const bool ok =
        EVP_AEAD_CTX_init(
            &ctx_, EVP_aead_aes_256_gcm(), reinterpret_cast<const u8*>(key.ptr), 32, 16, nullptr) ==
        1;
    ERR_clear_error();
    if (!ok) {
        clear();
        return false;
    }
    initialized_ = true;
    return true;
}
bool JweDirKey::open_compact(Str compact, char* output, i64 capacity, i64* length) {
    if (!length) return false;
    // An aliased length cannot safely be zeroed on rejection.
    if (overlap(length, sizeof(*length), this, sizeof(*this)) ||
        overlap(length, sizeof(*length), compact.ptr, compact.len.value()) ||
        (output == reinterpret_cast<char*>(length)) ||
        (capacity > 0 && overlap(length, sizeof(*length), output, capacity)))
        return false;
    *length = 0;
    if (!initialized_ || !compact.ptr || compact.len.value() > kMaxEncoded || capacity < 0 ||
        (capacity && !output) || overlap(output, capacity, this, sizeof(*this)) ||
        overlap(output, capacity, compact.ptr, compact.len.value()) ||
        overlap(compact.ptr, compact.len.value(), this, sizeof(*this)))
        return false;
    Wipe wipe{scratch_};
    i64 plain_len = 0;
    if (!decrypt(compact, &plain_len) || plain_len > capacity) return false;
    size_t checked_plain_len = 0;
    if (!range_int{plain_len}.try_to_unsigned(&checked_plain_len)) return false;
    if (plain_len) memcpy(output, scratch_, checked_plain_len);
    *length = plain_len;
    return true;
}

bool JweDirKey::decrypt(Str compact, i64* length) {
    unsigned char iv[12]{}, tag[16]{};
    Wipe wipe_iv{iv};
    Wipe wipe_tag{tag};
    // The first two separators and fixed-size nonce have known positions.
    constexpr i64 start = kHeaderLength + 2;
    constexpr i64 cipher_start = start + 16 + 1;
    if (compact.len.value() < cipher_start + 1 + 22 ||
        memcmp(compact.ptr, kHeader, kHeaderLength) != 0 || compact.ptr[kHeaderLength] != '.' ||
        compact.ptr[kHeaderLength + 1] != '.' || compact.ptr[start + 16] != '.')
        return false;
    range_int<cipher_start, kMaxEncoded + 1> end;
    if (!end.try_set(cipher_start)) return false;
    while (end.value() < compact.len.value() && compact.ptr[end.index()] != '.') {
        if (!end.try_set((end + range_constant<1>()).value())) return false;
    }
    if (end.value() >= compact.len.value()) return false;
    const auto tag_start = end + range_constant<1>();
    if ((tag_start + range_constant<22>()).value() != compact.len.value()) return false;
    const auto cipher_len = end - range_constant<cipher_start>();
    if (cipher_len.value() > 5462) return false;
    i64 iv_len = 0, tag_len = 0, plain_len = 0;
    if (!base64url_internal::decode(
            {compact.ptr + start, 16}, reinterpret_cast<char*>(iv), sizeof(iv), &iv_len) ||
        iv_len != 12 ||
        !base64url_internal::decode({compact.ptr + tag_start.index(), 22},
                                    reinterpret_cast<char*>(tag),
                                    sizeof(tag),
                                    &tag_len) ||
        tag_len != 16 ||
        !base64url_internal::decode({compact.ptr + cipher_start, cipher_len.value()},
                                    reinterpret_cast<char*>(scratch_),
                                    sizeof(scratch_),
                                    &plain_len))
        return false;
    size_t checked_plain_len = 0;
    if (!range_int{plain_len}.try_to_unsigned(&checked_plain_len)) return false;
    ERR_clear_error();
    const bool ok = EVP_AEAD_CTX_open_gather(&ctx_,
                                             scratch_,
                                             iv,
                                             sizeof(iv),
                                             scratch_,
                                             checked_plain_len,
                                             tag,
                                             sizeof(tag),
                                             reinterpret_cast<const u8*>(compact.ptr),
                                             kHeaderLength) == 1;
    ERR_clear_error();
    if (!ok) return false;
    *length = plain_len;
    return true;
}

bool JweDirKey::open_in_arena(Str compact, SliceArena& arena, Str* result) {
    if (!result || overlap(result, sizeof(*result), this, sizeof(*this)) ||
        overlap(result, sizeof(*result), &arena, sizeof(arena)) ||
        overlap(result, sizeof(*result), compact.ptr, compact.len.value()))
        return false;
    for (auto* block = arena.current; block; block = block->prev)
        if (overlap(result, sizeof(*result), block, block->size.value())) return false;
    *result = {};
    if (!initialized_ || !arena.backend.pool || !compact.ptr || compact.len.value() > kMaxEncoded ||
        overlap(compact.ptr, compact.len.value(), this, sizeof(*this)) ||
        overlap(compact.ptr, compact.len.value(), &arena, sizeof(arena)))
        return false;
    Wipe wipe{scratch_};
    i64 plain_len = 0;
    if (!decrypt(compact, &plain_len)) return false;
    range_int<0, 4097> bytes;
    range_int<0, 262145> used;
    if (!bytes.try_set(plain_len) || !used.try_set(arena.space_used())) return false;
    const auto aligned = align_up<8>(bytes);
    if ((used + aligned).value() > 262144) return false;
    if (!plain_len) {
        *result = {"", 0};
        return true;
    }
    if (!arena.current && !arena.init(arena.backend.pool)) return false;
    void* destination = arena.alloc(bytes);
    if (!destination) return false;
    arena.mark_sensitive();
    memcpy(destination, scratch_, bytes.to_u64());
    *result = {reinterpret_cast<const char*>(destination), bytes.value()};
    return true;
}
}  // namespace rut
