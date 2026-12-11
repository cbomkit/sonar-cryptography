#include <openssl/evp.h>

void fixed_key_length(const unsigned char *k, const unsigned char *iv) {
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    EVP_EncryptInit_ex(ctx, EVP_aes_128_cbc(), NULL, NULL, NULL); // Noncompliant {{(BlockCipher) AES-128-CBC}} {{(BlockCipher) AES-128-CBC}}
    EVP_CIPHER_CTX_set_key_length(ctx, 32);
    EVP_EncryptInit_ex(ctx, NULL, NULL, k, iv); // Noncompliant {{(BlockCipher) AES-128-CBC}}
}

void variable_key_length(const unsigned char *k, const unsigned char *iv) {
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    EVP_EncryptInit_ex(ctx, EVP_bf_cbc(), NULL, NULL, NULL); // Noncompliant {{(BlockCipher) Blowfish-128-CBC}} {{(BlockCipher) Blowfish-128-CBC}}
    EVP_CIPHER_CTX_set_key_length(ctx, 32);
    EVP_EncryptInit_ex(ctx, NULL, NULL, k, iv); // Noncompliant {{(BlockCipher) Blowfish-128-CBC}}
}

void variable_key_length_of_cast5(const unsigned char *k, const unsigned char *iv) {
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    EVP_DecryptInit_ex(ctx, EVP_cast5_cbc(), NULL, NULL, NULL); // Noncompliant {{(BlockCipher) CAST5-128-CBC}} {{(BlockCipher) CAST5-128-CBC}}
    EVP_CIPHER_CTX_set_key_length(ctx, 10);
    EVP_DecryptInit_ex(ctx, NULL, NULL, k, iv); // Noncompliant {{(BlockCipher) CAST5-128-CBC}}
}
