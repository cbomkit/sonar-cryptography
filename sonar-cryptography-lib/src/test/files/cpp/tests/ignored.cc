#include <openssl/evp.h>

const EVP_MD *test_digest() {
    return EVP_md5();
}
