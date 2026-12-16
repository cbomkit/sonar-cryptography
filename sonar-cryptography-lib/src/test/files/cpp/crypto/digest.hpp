#include <openssl/evp.h>

inline const EVP_MD *digest() {
    return EVP_sha384();
}
