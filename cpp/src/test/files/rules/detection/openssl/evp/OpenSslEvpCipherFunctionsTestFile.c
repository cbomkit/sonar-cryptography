#include <openssl/evp.h>

void cipher_functions_of_1_1_0(void) {
  const EVP_CIPHER *c =
      EVP_aes_128_cbc(); // Noncompliant {{(BlockCipher) AES-128-CBC}}
  const EVP_CIPHER *c =
      EVP_aes_128_cbc_hmac_sha1(); // Noncompliant {{(AuthenticatedEncryption) AES-128-CBC-HMAC-SHA1}}
  const EVP_CIPHER *c =
      EVP_aes_128_cbc_hmac_sha256(); // Noncompliant {{(AuthenticatedEncryption) AES-128-CBC-HMAC-SHA256}}
  const EVP_CIPHER *c =
      EVP_aes_128_ccm(); // Noncompliant {{(AuthenticatedEncryption) AES-128-CCM}}
  const EVP_CIPHER *c =
      EVP_aes_128_cfb1(); // Noncompliant {{(BlockCipher) AES-128-CFB1}}
  const EVP_CIPHER *c =
      EVP_aes_128_cfb128(); // Noncompliant {{(BlockCipher) AES-128-CFB}}
  const EVP_CIPHER *c =
      EVP_aes_128_cfb8(); // Noncompliant {{(BlockCipher) AES-128-CFB8}}
  const EVP_CIPHER *c =
      EVP_aes_128_ctr(); // Noncompliant {{(BlockCipher) AES-128-CTR}}
  const EVP_CIPHER *c =
      EVP_aes_128_ecb(); // Noncompliant {{(BlockCipher) AES-128-ECB}}
  const EVP_CIPHER *c =
      EVP_aes_128_gcm(); // Noncompliant {{(AuthenticatedEncryption) AES-128-GCM}}
  const EVP_CIPHER *c =
      EVP_aes_128_ocb(); // Noncompliant {{(AuthenticatedEncryption) AES-128-OCB}}
  const EVP_CIPHER *c =
      EVP_aes_128_ofb(); // Noncompliant {{(BlockCipher) AES-128-OFB}}
  const EVP_CIPHER *c =
      EVP_aes_128_wrap(); // Noncompliant {{(BlockCipher) AES-128-WRAP}}
  const EVP_CIPHER *c =
      EVP_aes_128_wrap_pad(); // Noncompliant {{(BlockCipher) AES-128-WRAP-PAD}}
  const EVP_CIPHER *c =
      EVP_aes_128_xts(); // Noncompliant {{(BlockCipher) AES-128-XTS}}
  const EVP_CIPHER *c =
      EVP_aes_192_cbc(); // Noncompliant {{(BlockCipher) AES-192-CBC}}
  const EVP_CIPHER *c =
      EVP_aes_192_ccm(); // Noncompliant {{(AuthenticatedEncryption) AES-192-CCM}}
  const EVP_CIPHER *c =
      EVP_aes_192_cfb1(); // Noncompliant {{(BlockCipher) AES-192-CFB1}}
  const EVP_CIPHER *c =
      EVP_aes_192_cfb128(); // Noncompliant {{(BlockCipher) AES-192-CFB}}
  const EVP_CIPHER *c =
      EVP_aes_192_cfb8(); // Noncompliant {{(BlockCipher) AES-192-CFB8}}
  const EVP_CIPHER *c =
      EVP_aes_192_ctr(); // Noncompliant {{(BlockCipher) AES-192-CTR}}
  const EVP_CIPHER *c =
      EVP_aes_192_ecb(); // Noncompliant {{(BlockCipher) AES-192-ECB}}
  const EVP_CIPHER *c =
      EVP_aes_192_gcm(); // Noncompliant {{(AuthenticatedEncryption) AES-192-GCM}}
  const EVP_CIPHER *c =
      EVP_aes_192_ocb(); // Noncompliant {{(AuthenticatedEncryption) AES-192-OCB}}
  const EVP_CIPHER *c =
      EVP_aes_192_ofb(); // Noncompliant {{(BlockCipher) AES-192-OFB}}
  const EVP_CIPHER *c =
      EVP_aes_192_wrap(); // Noncompliant {{(BlockCipher) AES-192-WRAP}}
  const EVP_CIPHER *c =
      EVP_aes_192_wrap_pad(); // Noncompliant {{(BlockCipher) AES-192-WRAP-PAD}}
  const EVP_CIPHER *c =
      EVP_aes_256_cbc(); // Noncompliant {{(BlockCipher) AES-256-CBC}}
  const EVP_CIPHER *c =
      EVP_aes_256_cbc_hmac_sha1(); // Noncompliant {{(AuthenticatedEncryption) AES-256-CBC-HMAC-SHA1}}
  const EVP_CIPHER *c =
      EVP_aes_256_cbc_hmac_sha256(); // Noncompliant {{(AuthenticatedEncryption) AES-256-CBC-HMAC-SHA256}}
  const EVP_CIPHER *c =
      EVP_aes_256_ccm(); // Noncompliant {{(AuthenticatedEncryption) AES-256-CCM}}
  const EVP_CIPHER *c =
      EVP_aes_256_cfb1(); // Noncompliant {{(BlockCipher) AES-256-CFB1}}
  const EVP_CIPHER *c =
      EVP_aes_256_cfb128(); // Noncompliant {{(BlockCipher) AES-256-CFB}}
  const EVP_CIPHER *c =
      EVP_aes_256_cfb8(); // Noncompliant {{(BlockCipher) AES-256-CFB8}}
  const EVP_CIPHER *c =
      EVP_aes_256_ctr(); // Noncompliant {{(BlockCipher) AES-256-CTR}}
  const EVP_CIPHER *c =
      EVP_aes_256_ecb(); // Noncompliant {{(BlockCipher) AES-256-ECB}}
  const EVP_CIPHER *c =
      EVP_aes_256_gcm(); // Noncompliant {{(AuthenticatedEncryption) AES-256-GCM}}
  const EVP_CIPHER *c =
      EVP_aes_256_ocb(); // Noncompliant {{(AuthenticatedEncryption) AES-256-OCB}}
  const EVP_CIPHER *c =
      EVP_aes_256_ofb(); // Noncompliant {{(BlockCipher) AES-256-OFB}}
  const EVP_CIPHER *c =
      EVP_aes_256_wrap(); // Noncompliant {{(BlockCipher) AES-256-WRAP}}
  const EVP_CIPHER *c =
      EVP_aes_256_wrap_pad(); // Noncompliant {{(BlockCipher) AES-256-WRAP-PAD}}
  const EVP_CIPHER *c =
      EVP_aes_256_xts(); // Noncompliant {{(BlockCipher) AES-256-XTS}}
  const EVP_CIPHER *c =
      EVP_bf_cbc(); // Noncompliant {{(BlockCipher) Blowfish-CBC}}
  const EVP_CIPHER *c =
      EVP_bf_cfb64(); // Noncompliant {{(BlockCipher) Blowfish-CFB}}
  const EVP_CIPHER *c =
      EVP_bf_ecb(); // Noncompliant {{(BlockCipher) Blowfish-ECB}}
  const EVP_CIPHER *c =
      EVP_bf_ofb(); // Noncompliant {{(BlockCipher) Blowfish-OFB}}
  const EVP_CIPHER *c =
      EVP_camellia_128_cbc(); // Noncompliant {{(BlockCipher) CAMELLIA-128-CBC}}
  const EVP_CIPHER *c = EVP_camellia_128_cfb1(); // Noncompliant {{(BlockCipher) CAMELLIA-128-CFB1}}
  const EVP_CIPHER *c =
      EVP_camellia_128_cfb128();                 // Noncompliant {{(BlockCipher) CAMELLIA-128-CFB}}
  const EVP_CIPHER *c = EVP_camellia_128_cfb8(); // Noncompliant {{(BlockCipher) CAMELLIA-128-CFB8}}
  const EVP_CIPHER *c =
      EVP_camellia_128_ctr(); // Noncompliant {{(BlockCipher) CAMELLIA-128-CTR}}
  const EVP_CIPHER *c =
      EVP_camellia_128_ecb(); // Noncompliant {{(BlockCipher) CAMELLIA-128-ECB}}
  const EVP_CIPHER *c =
      EVP_camellia_128_ofb(); // Noncompliant {{(BlockCipher) CAMELLIA-128-OFB}}
  const EVP_CIPHER *c =
      EVP_camellia_192_cbc(); // Noncompliant {{(BlockCipher) CAMELLIA-192-CBC}}
  const EVP_CIPHER *c = EVP_camellia_192_cfb1(); // Noncompliant {{(BlockCipher) CAMELLIA-192-CFB1}}
  const EVP_CIPHER *c =
      EVP_camellia_192_cfb128();                 // Noncompliant {{(BlockCipher) CAMELLIA-192-CFB}}
  const EVP_CIPHER *c = EVP_camellia_192_cfb8(); // Noncompliant {{(BlockCipher) CAMELLIA-192-CFB8}}
  const EVP_CIPHER *c =
      EVP_camellia_192_ctr(); // Noncompliant {{(BlockCipher) CAMELLIA-192-CTR}}
  const EVP_CIPHER *c =
      EVP_camellia_192_ecb(); // Noncompliant {{(BlockCipher) CAMELLIA-192-ECB}}
  const EVP_CIPHER *c =
      EVP_camellia_192_ofb(); // Noncompliant {{(BlockCipher) CAMELLIA-192-OFB}}
  const EVP_CIPHER *c =
      EVP_camellia_256_cbc(); // Noncompliant {{(BlockCipher) CAMELLIA-256-CBC}}
  const EVP_CIPHER *c = EVP_camellia_256_cfb1(); // Noncompliant {{(BlockCipher) CAMELLIA-256-CFB1}}
  const EVP_CIPHER *c =
      EVP_camellia_256_cfb128();                 // Noncompliant {{(BlockCipher) CAMELLIA-256-CFB}}
  const EVP_CIPHER *c = EVP_camellia_256_cfb8(); // Noncompliant {{(BlockCipher) CAMELLIA-256-CFB8}}
  const EVP_CIPHER *c =
      EVP_camellia_256_ctr(); // Noncompliant {{(BlockCipher) CAMELLIA-256-CTR}}
  const EVP_CIPHER *c =
      EVP_camellia_256_ecb(); // Noncompliant {{(BlockCipher) CAMELLIA-256-ECB}}
  const EVP_CIPHER *c =
      EVP_camellia_256_ofb(); // Noncompliant {{(BlockCipher) CAMELLIA-256-OFB}}
  const EVP_CIPHER *c =
      EVP_cast5_cbc(); // Noncompliant {{(BlockCipher) CAST5-CBC}}
  const EVP_CIPHER *c =
      EVP_cast5_cfb64(); // Noncompliant {{(BlockCipher) CAST5-CFB}}
  const EVP_CIPHER *c =
      EVP_cast5_ecb(); // Noncompliant {{(BlockCipher) CAST5-ECB}}
  const EVP_CIPHER *c =
      EVP_cast5_ofb(); // Noncompliant {{(BlockCipher) CAST5-OFB}}
  const EVP_CIPHER *c =
      EVP_chacha20(); // Noncompliant {{(StreamCipher) ChaCha20}}
  const EVP_CIPHER *c =
      EVP_chacha20_poly1305(); // Noncompliant {{(AuthenticatedEncryption) ChaCha20-Poly1305}}
  const EVP_CIPHER *c =
      EVP_des_cbc(); // Noncompliant {{(BlockCipher) DES-56-CBC}}
  const EVP_CIPHER *c =
      EVP_des_cfb1(); // Noncompliant {{(BlockCipher) DES-56-CFB1}}
  const EVP_CIPHER *c =
      EVP_des_cfb64(); // Noncompliant {{(BlockCipher) DES-56-CFB}}
  const EVP_CIPHER *c =
      EVP_des_cfb8(); // Noncompliant {{(BlockCipher) DES-56-CFB8}}
  const EVP_CIPHER *c =
      EVP_des_ecb(); // Noncompliant {{(BlockCipher) DES-56-ECB}}
  const EVP_CIPHER *c =
      EVP_des_ede(); // Noncompliant {{(BlockCipher) 3DES-112-ECB}}
  const EVP_CIPHER *c =
      EVP_des_ede3(); // Noncompliant {{(BlockCipher) 3DES-168-ECB}}
  const EVP_CIPHER *c =
      EVP_des_ede3_cbc(); // Noncompliant {{(BlockCipher) 3DES-168-CBC}}
  const EVP_CIPHER *c =
      EVP_des_ede3_cfb1(); // Noncompliant {{(BlockCipher) 3DES-168-CFB1}}
  const EVP_CIPHER *c =
      EVP_des_ede3_cfb64(); // Noncompliant {{(BlockCipher) 3DES-168-CFB}}
  const EVP_CIPHER *c =
      EVP_des_ede3_cfb8(); // Noncompliant {{(BlockCipher) 3DES-168-CFB8}}
  const EVP_CIPHER *c =
      EVP_des_ede3_ecb(); // Noncompliant {{(BlockCipher) 3DES-168-ECB}}
  const EVP_CIPHER *c =
      EVP_des_ede3_ofb(); // Noncompliant {{(BlockCipher) 3DES-168-OFB}}
  const EVP_CIPHER *c =
      EVP_des_ede3_wrap(); // Noncompliant {{(KeyWrap) 3DES-168-WRAP}}
  const EVP_CIPHER *c =
      EVP_des_ede_cbc(); // Noncompliant {{(BlockCipher) 3DES-112-CBC}}
  const EVP_CIPHER *c =
      EVP_des_ede_cfb64(); // Noncompliant {{(BlockCipher) 3DES-112-CFB}}
  const EVP_CIPHER *c =
      EVP_des_ede_ecb(); // Noncompliant {{(BlockCipher) 3DES-112-ECB}}
  const EVP_CIPHER *c =
      EVP_des_ede_ofb(); // Noncompliant {{(BlockCipher) 3DES-112-OFB}}
  const EVP_CIPHER *c =
      EVP_des_ofb(); // Noncompliant {{(BlockCipher) DES-56-OFB}}
  const EVP_CIPHER *c =
      EVP_desx_cbc(); // Noncompliant {{(BlockCipher) DESX-184-CBC}}
  const EVP_CIPHER *c =
      EVP_idea_cbc(); // Noncompliant {{(BlockCipher) IDEA-CBC}}
  const EVP_CIPHER *c =
      EVP_idea_cfb64(); // Noncompliant {{(BlockCipher) IDEA-CFB}}
  const EVP_CIPHER *c =
      EVP_idea_ecb(); // Noncompliant {{(BlockCipher) IDEA-ECB}}
  const EVP_CIPHER *c =
      EVP_idea_ofb(); // Noncompliant {{(BlockCipher) IDEA-OFB}}
  const EVP_CIPHER *c =
      EVP_rc2_40_cbc(); // Noncompliant {{(BlockCipher) RC2-40-CBC}}
  const EVP_CIPHER *c =
      EVP_rc2_64_cbc(); // Noncompliant {{(BlockCipher) RC2-64-CBC}}
  const EVP_CIPHER *c = EVP_rc2_cbc(); // Noncompliant {{(BlockCipher) RC2-CBC}}
  const EVP_CIPHER *c =
      EVP_rc2_cfb64();                 // Noncompliant {{(BlockCipher) RC2-CFB}}
  const EVP_CIPHER *c = EVP_rc2_ecb(); // Noncompliant {{(BlockCipher) RC2-ECB}}
  const EVP_CIPHER *c = EVP_rc2_ofb(); // Noncompliant {{(BlockCipher) RC2-OFB}}
  const EVP_CIPHER *c = EVP_rc4();     // Noncompliant {{(StreamCipher) RC4}}
  const EVP_CIPHER *c = EVP_rc4_40();  // Noncompliant {{(StreamCipher) RC4-40}}
  const EVP_CIPHER *c =
      EVP_rc4_hmac_md5(); // Noncompliant {{(AuthenticatedEncryption) RC4-HMAC-MD5}}
  const EVP_CIPHER *c =
      EVP_rc5_32_12_16_cbc(); // Noncompliant {{(BlockCipher) RC5-CBC}}
  const EVP_CIPHER *c =
      EVP_rc5_32_12_16_cfb64(); // Noncompliant {{(BlockCipher) RC5-CFB}}
  const EVP_CIPHER *c =
      EVP_rc5_32_12_16_ecb(); // Noncompliant {{(BlockCipher) RC5-ECB}}
  const EVP_CIPHER *c =
      EVP_rc5_32_12_16_ofb(); // Noncompliant {{(BlockCipher) RC5-OFB}}
  const EVP_CIPHER *c =
      EVP_seed_cbc(); // Noncompliant {{(BlockCipher) SEED-128-CBC}}
  const EVP_CIPHER *c =
      EVP_seed_cfb128(); // Noncompliant {{(BlockCipher) SEED-128-CFB}}
  const EVP_CIPHER *c =
      EVP_seed_ecb(); // Noncompliant {{(BlockCipher) SEED-128-ECB}}
  const EVP_CIPHER *c =
      EVP_seed_ofb(); // Noncompliant {{(BlockCipher) SEED-128-OFB}}
}

void cipher_functions_of_1_1_1(void) {
  const EVP_CIPHER *c =
      EVP_aria_128_cbc(); // Noncompliant {{(BlockCipher) ARIA-128-CBC}}
  const EVP_CIPHER *c =
      EVP_aria_128_ccm(); // Noncompliant {{(BlockCipher) ARIA-128-CCM}}
  const EVP_CIPHER *c =
      EVP_aria_128_cfb1(); // Noncompliant {{(BlockCipher) ARIA-128-CFB1}}
  const EVP_CIPHER *c =
      EVP_aria_128_cfb128(); // Noncompliant {{(BlockCipher) ARIA-128-CFB}}
  const EVP_CIPHER *c =
      EVP_aria_128_cfb8(); // Noncompliant {{(BlockCipher) ARIA-128-CFB8}}
  const EVP_CIPHER *c =
      EVP_aria_128_ctr(); // Noncompliant {{(BlockCipher) ARIA-128-CTR}}
  const EVP_CIPHER *c =
      EVP_aria_128_ecb(); // Noncompliant {{(BlockCipher) ARIA-128-ECB}}
  const EVP_CIPHER *c =
      EVP_aria_128_gcm(); // Noncompliant {{(BlockCipher) ARIA-128-GCM}}
  const EVP_CIPHER *c =
      EVP_aria_128_ofb(); // Noncompliant {{(BlockCipher) ARIA-128-OFB}}
  const EVP_CIPHER *c =
      EVP_aria_192_cbc(); // Noncompliant {{(BlockCipher) ARIA-192-CBC}}
  const EVP_CIPHER *c =
      EVP_aria_192_ccm(); // Noncompliant {{(BlockCipher) ARIA-192-CCM}}
  const EVP_CIPHER *c =
      EVP_aria_192_cfb1(); // Noncompliant {{(BlockCipher) ARIA-192-CFB1}}
  const EVP_CIPHER *c =
      EVP_aria_192_cfb128(); // Noncompliant {{(BlockCipher) ARIA-192-CFB}}
  const EVP_CIPHER *c =
      EVP_aria_192_cfb8(); // Noncompliant {{(BlockCipher) ARIA-192-CFB8}}
  const EVP_CIPHER *c =
      EVP_aria_192_ctr(); // Noncompliant {{(BlockCipher) ARIA-192-CTR}}
  const EVP_CIPHER *c =
      EVP_aria_192_ecb(); // Noncompliant {{(BlockCipher) ARIA-192-ECB}}
  const EVP_CIPHER *c =
      EVP_aria_192_gcm(); // Noncompliant {{(BlockCipher) ARIA-192-GCM}}
  const EVP_CIPHER *c =
      EVP_aria_192_ofb(); // Noncompliant {{(BlockCipher) ARIA-192-OFB}}
  const EVP_CIPHER *c =
      EVP_aria_256_cbc(); // Noncompliant {{(BlockCipher) ARIA-256-CBC}}
  const EVP_CIPHER *c =
      EVP_aria_256_ccm(); // Noncompliant {{(BlockCipher) ARIA-256-CCM}}
  const EVP_CIPHER *c =
      EVP_aria_256_cfb1(); // Noncompliant {{(BlockCipher) ARIA-256-CFB1}}
  const EVP_CIPHER *c =
      EVP_aria_256_cfb128(); // Noncompliant {{(BlockCipher) ARIA-256-CFB}}
  const EVP_CIPHER *c =
      EVP_aria_256_cfb8(); // Noncompliant {{(BlockCipher) ARIA-256-CFB8}}
  const EVP_CIPHER *c =
      EVP_aria_256_ctr(); // Noncompliant {{(BlockCipher) ARIA-256-CTR}}
  const EVP_CIPHER *c =
      EVP_aria_256_ecb(); // Noncompliant {{(BlockCipher) ARIA-256-ECB}}
  const EVP_CIPHER *c =
      EVP_aria_256_gcm(); // Noncompliant {{(BlockCipher) ARIA-256-GCM}}
  const EVP_CIPHER *c =
      EVP_aria_256_ofb(); // Noncompliant {{(BlockCipher) ARIA-256-OFB}}
  const EVP_CIPHER *c = EVP_sm4_cbc(); // Noncompliant {{(BlockCipher) SM4-CBC}}
  const EVP_CIPHER *c =
      EVP_sm4_cfb128();                // Noncompliant {{(BlockCipher) SM4-CFB}}
  const EVP_CIPHER *c = EVP_sm4_ctr(); // Noncompliant {{(BlockCipher) SM4-CTR}}
  const EVP_CIPHER *c = EVP_sm4_ecb(); // Noncompliant {{(BlockCipher) SM4-ECB}}
  const EVP_CIPHER *c = EVP_sm4_ofb(); // Noncompliant {{(BlockCipher) SM4-OFB}}
}

void cfb_macros_of_evp_h(void) {
  // evp.h names the CFB of the full block with a macro, which the scan sees
  // unexpanded.
  const EVP_CIPHER *c =
      EVP_aes_128_cfb(); // Noncompliant {{(BlockCipher) AES-128-CFB}}
  const EVP_CIPHER *c =
      EVP_aes_192_cfb(); // Noncompliant {{(BlockCipher) AES-192-CFB}}
  const EVP_CIPHER *c =
      EVP_aes_256_cfb(); // Noncompliant {{(BlockCipher) AES-256-CFB}}
  const EVP_CIPHER *c =
      EVP_aria_128_cfb(); // Noncompliant {{(BlockCipher) ARIA-128-CFB}}
  const EVP_CIPHER *c =
      EVP_aria_192_cfb(); // Noncompliant {{(BlockCipher) ARIA-192-CFB}}
  const EVP_CIPHER *c =
      EVP_aria_256_cfb(); // Noncompliant {{(BlockCipher) ARIA-256-CFB}}
  const EVP_CIPHER *c =
      EVP_bf_cfb(); // Noncompliant {{(BlockCipher) Blowfish-CFB}}
  const EVP_CIPHER *c =
      EVP_camellia_128_cfb(); // Noncompliant {{(BlockCipher) CAMELLIA-128-CFB}}
  const EVP_CIPHER *c =
      EVP_camellia_192_cfb(); // Noncompliant {{(BlockCipher) CAMELLIA-192-CFB}}
  const EVP_CIPHER *c =
      EVP_camellia_256_cfb(); // Noncompliant {{(BlockCipher) CAMELLIA-256-CFB}}
  const EVP_CIPHER *c =
      EVP_cast5_cfb(); // Noncompliant {{(BlockCipher) CAST5-CFB}}
  const EVP_CIPHER *c =
      EVP_des_cfb(); // Noncompliant {{(BlockCipher) DES-56-CFB}}
  const EVP_CIPHER *c =
      EVP_des_ede3_cfb(); // Noncompliant {{(BlockCipher) 3DES-168-CFB}}
  const EVP_CIPHER *c =
      EVP_des_ede_cfb(); // Noncompliant {{(BlockCipher) 3DES-112-CFB}}
  const EVP_CIPHER *c =
      EVP_idea_cfb(); // Noncompliant {{(BlockCipher) IDEA-CFB}}
  const EVP_CIPHER *c = EVP_rc2_cfb(); // Noncompliant {{(BlockCipher) RC2-CFB}}
  const EVP_CIPHER *c =
      EVP_rc5_32_12_16_cfb(); // Noncompliant {{(BlockCipher) RC5-CFB}}
  const EVP_CIPHER *c =
      EVP_seed_cfb(); // Noncompliant {{(BlockCipher) SEED-128-CFB}}
  const EVP_CIPHER *c = EVP_sm4_cfb(); // Noncompliant {{(BlockCipher) SM4-CFB}}
}

void cipher_function_as_an_argument(EVP_CIPHER_CTX *ctx,
                                    const unsigned char *key,
                                    const unsigned char *iv) {
  // The cipher is reported where the function names it, not by
  // EVP_EncryptInit_ex.
  EVP_EncryptInit_ex(
      ctx, EVP_aes_256_gcm(), NULL, key, // Noncompliant {{(AuthenticatedEncryption) AES-256-GCM}}
      iv);
}

void calls_that_name_no_cipher_the_mapper_knows(void) {
  // EVP_enc_null encrypts nothing.
  const EVP_CIPHER *none = EVP_enc_null();
}

void calls_that_are_not_the_openssl_functions(struct api *api) {
  // Known gap: EVP_get_cipherbynid is a macro from a header that the scan does
  // not read.
  const EVP_CIPHER *by_nid = EVP_get_cipherbynid(NID_aes_256_gcm);
  // A cipher function takes no argument, so a call with one is another
  // function.
  const EVP_CIPHER *other = EVP_aes_256_gcm(api);
  // A member function of the same name is not OpenSSL's function.
  const EVP_CIPHER *member = api->EVP_aes_256_gcm();
  // A function of a namespace is not OpenSSL's function either.
  const EVP_CIPHER *qualified = wrapper::EVP_aes_256_gcm();
  // OpenSSL has no AES with a 512-bit key.
  const EVP_CIPHER *missing = EVP_aes_512_gcm();
}
