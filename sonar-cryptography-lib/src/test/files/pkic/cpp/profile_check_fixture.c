#include <openssl/evp.h>

void digest(void) {
    EVP_MD *md = EVP_MD_fetch(NULL, "SHA2-256", NULL);
}
