#include <openssl/evp.h>

void derive_key(int key_bytes) {
    unsigned char key[32];
    PKCS5_PBKDF2_HMAC("password", 8, NULL, 0, 1000, EVP_sha256(), key_bytes, key);
}
