#include <openssl/evp.h>

void one_digest_of_each_release(void) {
    const EVP_MD *sha256 = EVP_sha256();
    const EVP_MD *sha3 = EVP_sha3_256();
    EVP_MD *fetched = EVP_MD_fetch(NULL, "SHA2-256", NULL);
}

void one_cipher_of_each_release(void) {
    const EVP_CIPHER *aes = EVP_aes_256_gcm();
    const EVP_CIPHER *aria = EVP_aria_256_gcm();
    EVP_CIPHER *fetched = EVP_CIPHER_fetch(NULL, "AES-256-GCM", NULL);
}
