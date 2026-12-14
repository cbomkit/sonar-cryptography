#include <openssl/evp.h>

void digest_functions_of_1_1_0(void) {
    const EVP_MD *md2 = EVP_md2(); // Noncompliant {{(MessageDigest) MD2}}
    const EVP_MD *md4 = EVP_md4(); // Noncompliant {{(MessageDigest) MD4}}
    const EVP_MD *md5 = EVP_md5(); // Noncompliant {{(MessageDigest) MD5}}
    const EVP_MD *sha1 = EVP_sha1(); // Noncompliant {{(MessageDigest) SHA-1}}
    const EVP_MD *sha224 = EVP_sha224(); // Noncompliant {{(MessageDigest) SHA-224}}
    const EVP_MD *sha256 = EVP_sha256(); // Noncompliant {{(MessageDigest) SHA-256}}
    const EVP_MD *sha384 = EVP_sha384(); // Noncompliant {{(MessageDigest) SHA-384}}
    const EVP_MD *sha512 = EVP_sha512(); // Noncompliant {{(MessageDigest) SHA-512}}
    const EVP_MD *ripemd = EVP_ripemd160(); // Noncompliant {{(MessageDigest) RIPEMD-160}}
    const EVP_MD *whirlpool = EVP_whirlpool(); // Noncompliant {{(MessageDigest) Whirlpool}}
    const EVP_MD *blake2b = EVP_blake2b512(); // Noncompliant {{(MessageDigest) BLAKE2b-512}}
    const EVP_MD *blake2s = EVP_blake2s256(); // Noncompliant {{(MessageDigest) BLAKE2s-256}}
}

void digest_functions_of_1_1_1(void) {
    const EVP_MD *sha512_224 = EVP_sha512_224(); // Noncompliant {{(MessageDigest) SHA-512/224}}
    const EVP_MD *sha512_256 = EVP_sha512_256(); // Noncompliant {{(MessageDigest) SHA-512/256}}
    const EVP_MD *sha3_224 = EVP_sha3_224(); // Noncompliant {{(MessageDigest) SHA3-224}}
    const EVP_MD *sha3_256 = EVP_sha3_256(); // Noncompliant {{(MessageDigest) SHA3-256}}
    const EVP_MD *sha3_384 = EVP_sha3_384(); // Noncompliant {{(MessageDigest) SHA3-384}}
    const EVP_MD *sha3_512 = EVP_sha3_512(); // Noncompliant {{(MessageDigest) SHA3-512}}
    const EVP_MD *shake128 = EVP_shake128(); // Noncompliant {{(ExtendableOutputFunction) SHAKE128}}
    const EVP_MD *shake256 = EVP_shake256(); // Noncompliant {{(ExtendableOutputFunction) SHAKE256}}
    const EVP_MD *sm3 = EVP_sm3(); // Noncompliant {{(MessageDigest) SM3}}
}

void digest_function_as_an_argument(EVP_MD_CTX *ctx) {
    // The digest is reported where the function names it, not by EVP_DigestInit_ex.
    EVP_DigestInit_ex(ctx, EVP_sha256(), NULL); // Noncompliant {{(MessageDigest) SHA-256}}
}

void lookup_by_name(void) {
    const EVP_MD *md = EVP_get_digestbyname("SHA256"); // Noncompliant {{(MessageDigest) SHA-256}}
    const char *name = "sha3-256";
    const EVP_MD *other = EVP_get_digestbyname(name); // Noncompliant {{(MessageDigest) SHA3-256}}
}

int one_shot_digest(const unsigned char *data, size_t length) {
    unsigned char md[64];
    size_t md_length = sizeof md;
    // Noncompliant@+1 {{(MessageDigest) SHA-384}}
    return EVP_Q_digest(NULL, "SHA2-384", NULL, data, length, md, &md_length);
}

void calls_that_name_no_digest_the_mapper_knows(void) {
    // The mapper has no model for these, and EVP_md_null is no digest.
    const EVP_MD *md5_sha1 = EVP_md5_sha1();
    const EVP_MD *mdc2 = EVP_mdc2();
    const EVP_MD *none = EVP_md_null();
}

void calls_that_are_not_the_openssl_functions(struct api *api) {
    // Known gap: EVP_get_digestbynid is a macro from a header that the scan does not read.
    const EVP_MD *by_nid = EVP_get_digestbynid(NID_sha256);
    // A digest function takes no argument, so a call with one is another function.
    const EVP_MD *other = EVP_sha256(api);
    // A member function of the same name is not OpenSSL's function.
    const EVP_MD *member = api->EVP_sha256();
    // A function of a namespace is not OpenSSL's function either.
    const EVP_MD *qualified = wrapper::EVP_sha256();
    // EVP_Q_digest takes seven arguments.
    EVP_Q_digest(NULL, "SHA2-512", NULL);
}
