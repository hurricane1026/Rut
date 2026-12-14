#pragma once

#include <openssl/bio.h>
#include <openssl/types.h>

namespace rut {

[[nodiscard]] bool load_client_ocsp(X509_STORE* store, const char* path, X509_STORE* previous);
[[nodiscard]] int verify_client_ocsp(int ok, X509_STORE_CTX* context);

BIO_METHOD* make_tls_engine_bridge_method();

}  // namespace rut
