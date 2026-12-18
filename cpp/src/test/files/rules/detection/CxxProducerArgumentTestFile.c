#include <openssl/evp.h>

void inline_producer(void) {
    use_digest(EVP_sha256()); // Noncompliant {{SHA2-256}}
    use_digest((EVP_sha384())); // Noncompliant {{SHA2-384}}
    use_digest(((EVP_sha512()))); // Noncompliant {{SHA2-512}}
}

void stored_producer(void) {
    const EVP_MD *md = EVP_sha256();
    use_digest(md); // Noncompliant {{SHA2-256}}
}

void unresolved(const EVP_MD *md) {
    use_digest(md); // Noncompliant {{-}}
    use_digest(NULL); // Noncompliant {{-}}
    use_digest(wrap(EVP_sha256())); // Noncompliant {{-}}
}
