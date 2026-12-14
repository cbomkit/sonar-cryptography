#include <openssl/evp.h>

void digests_of_md5(void) {
    const EVP_MD *md5 = EVP_md5(); // Noncompliant {{Do not use MD5 for cryptographic purposes like hashing}}
    EVP_MD *fetched = EVP_MD_fetch(NULL, "MD5", NULL); // Noncompliant {{Do not use MD5 for cryptographic purposes like hashing}}
    const EVP_MD *by_name = EVP_get_digestbyname("md5"); // Noncompliant {{Do not use MD5 for cryptographic purposes like hashing}}
}

void digests_that_are_not_md5(void) {
    const EVP_MD *sha256 = EVP_sha256();
    EVP_MD *fetched = EVP_MD_fetch(NULL, "SHA2-256", NULL);
    // The TLS 1.0 handshake hash has no model, so it is not reported as MD5.
    const EVP_MD *md5_sha1 = EVP_md5_sha1();
    const EVP_MD *md4 = EVP_md4();
}
