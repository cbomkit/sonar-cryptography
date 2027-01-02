#include <openssl/evp.h>

void fetch_by_name(void) {
  EVP_CIPHER *c = EVP_CIPHER_fetch( // Noncompliant {{(AuthenticatedEncryption) AES-256-GCM}}
      NULL, "AES-256-GCM", NULL);
}

void fetch_by_alias(void) {
  // OpenSSL registers aliases beside a cipher's name, compared without case.
  EVP_CIPHER *c = EVP_CIPHER_fetch( // Noncompliant {{(BlockCipher) AES-128-CBC}}
      NULL, "aes128", NULL);
  EVP_CIPHER *d = EVP_CIPHER_fetch( // Noncompliant {{(BlockCipher) 3DES-168-CBC}}
      NULL, "DES3", NULL);
}

void fetch_by_local_variable(void) {
  const char *name = "ChaCha20-Poly1305";
  EVP_CIPHER *c = EVP_CIPHER_fetch( // Noncompliant {{(AuthenticatedEncryption) ChaCha20-Poly1305}}
      NULL, name, NULL);
}

void fetch_a_cipher_only_a_provider_implements(void) {
  EVP_CIPHER *c = EVP_CIPHER_fetch( // Noncompliant {{(AuthenticatedEncryption) AES-128-SIV}}
      NULL, "AES-128-SIV", NULL);
}

void fetch_by_unregistered_name(void) {
  // OpenSSL registers AES-128-CFB, not AES-128-CFB128, so EVP_CIPHER_fetch
  // returns NULL.
  EVP_CIPHER *c = EVP_CIPHER_fetch(NULL, "AES-128-CFB128", NULL);
}

void fetch_by_header_macro(void) {
  // Known gap: the macro is defined in a header that the scan does not read.
  EVP_CIPHER *c = EVP_CIPHER_fetch(NULL, OSSL_CIPHER_NAME_AES_256_GCM, NULL);
}

void fetch_by_parameter(const char *name) {
  // Known gap: the values that callers pass are not followed.
  EVP_CIPHER *c = EVP_CIPHER_fetch(NULL, name, NULL);
}

void lookup_by_name(void) {
  const EVP_CIPHER *c =
      EVP_get_cipherbyname( // Noncompliant {{(BlockCipher) 3DES-168-CBC}}
          "DES-EDE3-CBC");
  // 3.x also resolves the aliases the providers register.
  const EVP_CIPHER *d =
      EVP_get_cipherbyname( // Noncompliant {{(BlockCipher) SM4-OFB}}
          "SM4-OFB128");
}

void lookup_a_cipher_only_a_provider_implements(void) {
  // EVP_get_cipherbyname returns NULL for a cipher of a provider that has no
  // built-in cipher.
  const EVP_CIPHER *c = EVP_get_cipherbyname("AES-128-SIV");
  const EVP_CIPHER *d = EVP_get_cipherbyname("SM4-GCM");
}

void calls_that_are_not_the_openssl_functions(struct api *api) {
  // A member function of the same name is not OpenSSL's function.
  EVP_CIPHER *c = api->EVP_CIPHER_fetch(NULL, "AES-256-GCM", NULL);
  // EVP_CIPHER_fetch takes three arguments.
  EVP_CIPHER *d = EVP_CIPHER_fetch(NULL, "AES-256-GCM");
}
