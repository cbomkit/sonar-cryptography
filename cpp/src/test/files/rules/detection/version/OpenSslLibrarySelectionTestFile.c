#include <openssl/evp.h>

void one_digest_of_each_release(void) {
    const EVP_MD *sha256 = EVP_sha256();
    const EVP_MD *sha3 = EVP_sha3_256();
    EVP_MD *fetched = EVP_MD_fetch(NULL, "SHA2-256", NULL);
}
