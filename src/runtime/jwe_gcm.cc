#include "rut/runtime/jwe_gcm.h"

#include <openssl/crypto.h>
#include <openssl/evp.h>

namespace rut {
namespace {
struct Scratch {
    unsigned char bytes[JweGcmDecryptor::kMaxCiphertext + 16]{};
    ~Scratch() { OPENSSL_cleanse(bytes, sizeof(bytes)); }
};
}  // namespace

JweGcmDecryptor::~JweGcmDecryptor() {
    reset();
}

void JweGcmDecryptor::reset() {
    if (context_) EVP_CIPHER_CTX_free(context_);
    context_ = nullptr;
    OPENSSL_cleanse(key_, sizeof(key_));
}

bool JweGcmDecryptor::init(Str key) {
    if (context_ || !key.ptr || key.len.value() != 32) return false;
    for (i64 i = 0; i < 32; ++i) key_[i] = static_cast<unsigned char>(key.ptr[i]);
    context_ = EVP_CIPHER_CTX_new();
    unsigned char zero_iv[12]{};
    if (!context_ || EVP_DecryptInit_ex(context_, EVP_aes_256_gcm(), nullptr, key_, zero_iv) != 1) {
        reset();
        return false;
    }
    // Exercise every request-path EVP operation during shard activation. In
    // particular providers can defer setup until the first update/final.
    unsigned char input[1]{};
    unsigned char output[16]{};
    unsigned char tag[16]{};
    int count = 0;
    const bool warmed = EVP_DecryptUpdate(context_, nullptr, &count, input, 1) == 1 &&
                        EVP_DecryptUpdate(context_, output, &count, input, 1) == 1 &&
                        EVP_CIPHER_CTX_ctrl(context_, EVP_CTRL_AEAD_SET_TAG, 16, tag) == 1;
    if (warmed) (void)EVP_DecryptFinal_ex(context_, output + count, &count);
    OPENSSL_cleanse(output, sizeof(output));
    if (!warmed) {
        reset();
        return false;
    }
    return true;
}

bool JweGcmDecryptor::decrypt(
    Str iv, Str aad, Str ciphertext, Str tag, char* output, i64 capacity, i64* length) {
    if (!length) return false;
    *length = 0;
    if (!context_ || !iv.ptr || iv.len.value() != 12 || !tag.ptr || tag.len.value() != 16 ||
        aad.len.value() > kMaxAad || (aad.len.value() && !aad.ptr) ||
        ciphertext.len.value() > kMaxCiphertext || (ciphertext.len.value() && !ciphertext.ptr) ||
        capacity < ciphertext.len.value() || !output)
        return false;
    Scratch scratch;
    int produced = 0;
    int final_bytes = 0;
    // The lengths have been bounded above before conversion to OpenSSL's int ABI.
    const int aad_length = static_cast<int>(aad.len.value());
    const int input_length = static_cast<int>(ciphertext.len.value());
    if (EVP_DecryptInit_ex(
            context_, nullptr, nullptr, key_, reinterpret_cast<const unsigned char*>(iv.ptr)) !=
            1 ||
        EVP_DecryptUpdate(context_,
                          nullptr,
                          &produced,
                          reinterpret_cast<const unsigned char*>(aad.ptr),
                          aad_length) != 1 ||
        EVP_DecryptUpdate(context_,
                          scratch.bytes,
                          &produced,
                          reinterpret_cast<const unsigned char*>(ciphertext.ptr),
                          input_length) != 1 ||
        produced != input_length ||
        EVP_CIPHER_CTX_ctrl(context_, EVP_CTRL_AEAD_SET_TAG, 16, const_cast<char*>(tag.ptr)) != 1 ||
        EVP_DecryptFinal_ex(context_, scratch.bytes + produced, &final_bytes) != 1 ||
        final_bytes != 0)
        return false;
    for (i64 i = 0; i < ciphertext.len.value(); ++i)
        output[i] = static_cast<char>(scratch.bytes[i]);
    *length = ciphertext.len.value();
    return true;
}
}  // namespace rut
