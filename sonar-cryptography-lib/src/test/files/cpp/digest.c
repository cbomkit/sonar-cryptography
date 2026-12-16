#include <openssl/evp.h>

const EVP_MD *digest(void) {
    return EVP_sha256();
}
