#include <openssl/evp.h>

EVP_CIPHER *cipher() {
    const char *name = "AES-256-GCM";
    return EVP_CIPHER_fetch(nullptr, name, nullptr);
}
