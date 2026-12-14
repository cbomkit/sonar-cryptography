#include <openssl/evp.h>

typedef const char *name_t;

void fetch_by_name(void) {
    EVP_MD *md = EVP_MD_fetch(NULL, "SHA2-256", NULL); // Noncompliant {{(MessageDigest) SHA-256}}
}

void fetch_by_local_variable(void) {
    const char *name = "SHA3-512";
    EVP_MD *md = EVP_MD_fetch(NULL, name, NULL); // Noncompliant {{(MessageDigest) SHA3-512}}
}

void fetch_by_variable_of_an_unknown_type(void) {
    unknown_name_t *name = "SHA2-384";
    EVP_MD *md = EVP_MD_fetch(NULL, name, NULL); // Noncompliant {{(MessageDigest) SHA-384}}
}

void fetch_by_reassigned_variable(int legacy) {
    const char *name = "SHA2-512";
    if (legacy) {
        name = "SHA1";
    }
    // Noncompliant@+1 {{(MessageDigest) SHA-512}} {{(MessageDigest) SHA-1}}
    EVP_MD *md = EVP_MD_fetch(NULL, name, NULL);
}

void fetch_by_unknown_name(void) {
    // A name the mapper does not know is captured, but translates to no asset.
    EVP_MD *md = EVP_MD_fetch(NULL, "NOT-A-DIGEST", NULL);
}

void fetch_by_header_macro(void) {
    // Known gap: the macro is defined in a header that the scan does not read.
    EVP_MD *md = EVP_MD_fetch(NULL, OSSL_DIGEST_NAME_SHA2_256, NULL);
}

void fetch_by_parameter(const char *name) {
    // Known gap: the values that callers pass are not followed.
    EVP_MD *md = EVP_MD_fetch(NULL, name, NULL);
}

void fetch_by_returned_name(void) {
    // Known gap: values returned by functions are not followed.
    const char *name = digest_name();
    EVP_MD *md = EVP_MD_fetch(NULL, name, NULL);
}

void fetch_by_variable_written_through_its_address(void) {
    // A function given the variable's address may change it, so it has no known value.
    const char *name = "MD5";
    select_digest(&name);
    EVP_MD *md = EVP_MD_fetch(NULL, name, NULL);
}

void fetch_by_variable_changed_in_place(void) {
    // A compound assignment or an increment changes the value in a way that is not followed.
    const char *offset = "XSHA256";
    offset += 1;
    EVP_MD *md = EVP_MD_fetch(NULL, offset, NULL);
    const char *next = "XSHA224";
    next++;
    EVP_MD *other = EVP_MD_fetch(NULL, next, NULL);
}

void fetch_by_array_written_by_a_call(void) {
    // A function given the array may write its elements.
    char name[16] = "MD5";
    snprintf(name, sizeof name, "%s", "SHA256");
    EVP_MD *md = EVP_MD_fetch(NULL, name, NULL);
}

void calls_that_are_not_the_openssl_function(struct api *api, struct context *ctx) {
    // A member function of the same name is not OpenSSL's function.
    EVP_MD *md = api->EVP_MD_fetch(NULL, "SHA2-256", NULL);
    // A function of a namespace is not OpenSSL's function either.
    EVP_MD *other = wrapper::EVP_MD_fetch(NULL, "SHA2-256", NULL);
}
