#include <openssl/evp.h>

EVP_CIPHER* make_cipher(OSSL_LIB_CTX* lib, const char* alg, const char* props);

EVP_CIPHER* caller(OSSL_LIB_CTX* lib) {
    return make_cipher(lib, "AES-128-SIV", NULL);
}
