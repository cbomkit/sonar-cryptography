#include <openssl/evp.h>

void cipher_stored_and_given_second(EVP_CIPHER_CTX *ctx, unsigned char *key, unsigned char *iv) {
    const EVP_CIPHER *cipher = EVP_aes_256_gcm(); // Noncompliant {{(AuthenticatedEncryption) AES-256-GCM}}
    EVP_EncryptInit_ex(ctx, cipher, NULL, key, iv);
}

void cipher_passed_inline_second(EVP_CIPHER_CTX *ctx, unsigned char *key, unsigned char *iv) {
    EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, key, iv); // Noncompliant {{(AuthenticatedEncryption) AES-256-GCM}}
    if (!EVP_EncryptInit_ex(ctx, (EVP_aes_256_gcm()), NULL, key, iv)) { // Noncompliant {{(AuthenticatedEncryption) AES-256-GCM}}
        return;
    }
}

void cipher_given_first(unsigned char *key, unsigned char *iv) {
    // The rule declares the second argument as the receiver, so the first is not followed.
    const EVP_CIPHER *cipher = EVP_aes_256_gcm(); // Noncompliant {{(AuthenticatedEncryption) AES-256-GCM}}
    EVP_EncryptInit_ex(cipher, NULL, NULL, key, iv);
    EVP_EncryptInit_ex(EVP_aes_256_gcm(), NULL, NULL, key, iv); // Noncompliant {{(AuthenticatedEncryption) AES-256-GCM}}
}

void cipher_given_elsewhere(EVP_CIPHER_CTX *ctx, unsigned char *iv) {
    // Nor is another argument, or a call that is not the whole receiver argument.
    const EVP_CIPHER *cipher = EVP_aes_256_gcm(); // Noncompliant {{(AuthenticatedEncryption) AES-256-GCM}}
    EVP_EncryptInit_ex(ctx, NULL, NULL, cipher, iv);
    EVP_EncryptInit_ex(ctx, NULL, NULL, EVP_aes_256_gcm(), iv); // Noncompliant {{(AuthenticatedEncryption) AES-256-GCM}}
    EVP_EncryptInit_ex(ctx, wrap(EVP_aes_256_gcm()), NULL, NULL, iv); // Noncompliant {{(AuthenticatedEncryption) AES-256-GCM}}
}

void contexts_of_the_same_type(void) {
    // The copy is followed from its source alone, though both arguments are contexts.
    EVP_CIPHER_CTX *in = EVP_CIPHER_CTX_new();
    EVP_CIPHER_CTX *out = EVP_CIPHER_CTX_new();
    EVP_CIPHER_CTX_copy(out, in);
}

void context_on_the_stack_given_last(void) {
    SHA256_CTX c;
    unsigned char md[32];
    SHA256_Init(&c); // Noncompliant {{(MessageDigest) SHA-256}}
    SHA256_Final(md, &c);
}

void context_of_a_parameter_given_last(SHA256_CTX *c, unsigned char *md) {
    SHA256_Init(c); // Noncompliant {{(MessageDigest) SHA-256}}
    SHA256_Final(md, c);
}

void context_given_first(void) {
    SHA256_CTX c;
    unsigned char md[32];
    SHA256_Init(&c); // Noncompliant {{(MessageDigest) SHA-256}}
    SHA256_Final(&c, md);
}
