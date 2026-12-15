#include <openssl/evp.h>

void context_stored_in_a_declaration(void) {
    EVP_MD_CTX *ctx = EVP_MD_CTX_new(); // Noncompliant {{(MessageDigest) SHA-256}}
    EVP_DigestInit_ex(ctx, "SHA2-256", NULL);
}

void context_stored_by_an_assignment(void) {
    EVP_MD_CTX *ctx;
    ctx = EVP_MD_CTX_new(); // Noncompliant {{(MessageDigest) SHA-384}}
    EVP_DigestInit_ex((ctx), "SHA2-384", NULL);
}

int context_stored_in_a_condition(void) {
    EVP_MD_CTX *ctx;
    if ((ctx = EVP_MD_CTX_new()) == NULL || !EVP_DigestInit_ex(ctx, "SHA2-224", NULL)) { // Noncompliant {{(MessageDigest) SHA-224}}
        return 0;
    }
    return 1;
}

void contexts_of_their_own(void) {
    EVP_MD_CTX *first = EVP_MD_CTX_new(); // Noncompliant {{(MessageDigest) SHA-256}}
    EVP_MD_CTX *second = EVP_MD_CTX_new(); // Noncompliant {{(MessageDigest) SHA-512}}
    EVP_DigestInit_ex(first, "SHA2-256", NULL);
    EVP_DigestInit_ex(second, "SHA2-512", NULL);
}

int context_passed_inline(EVP_MD_CTX *other) {
    // An unstored context is the handle of the call that it is the first argument of, only.
    EVP_DigestInit_ex(EVP_MD_CTX_new(), "SHA2-256", NULL); // Noncompliant {{(MessageDigest) SHA-256}}
    EVP_DigestInit_ex(other, "SHA2-512", NULL);
    EVP_DigestInit_ex((EVP_MD_CTX_new()), "SHA2-384", NULL); // Noncompliant {{(MessageDigest) SHA-384}}
    int ok = EVP_DigestInit_ex(EVP_MD_CTX_new(), "SHA2-224", NULL); // Noncompliant {{(MessageDigest) SHA-224}}
    if (!EVP_DigestInit_ex(EVP_MD_CTX_new(), "SHA2-512", NULL)) { // Noncompliant {{(MessageDigest) SHA-512}}
        return 0;
    }
    return ok;
}

void context_passed_inline_elsewhere(int a) {
    // An unstored context that is not the whole first argument is not the handle.
    EVP_DigestInit_ex(wrap(EVP_MD_CTX_new()), "SHA2-256", NULL);
    EVP_DigestInit_ex(wrap(NULL, EVP_MD_CTX_new()), "SHA2-256", NULL);
    EVP_DigestInit_ex(NULL, "SHA2-256", EVP_MD_CTX_new());
    EVP_DigestInit_ex(a + EVP_MD_CTX_new(), "SHA2-256", NULL);
    EVP_DigestInit_ex(EVP_MD_CTX_new()[0], "SHA2-256", NULL);
    EVP_DigestInit_ex(EVP_MD_CTX_new()->inner, "SHA2-256", NULL);
}

void context_stored_from_a_part_of_the_result(void) {
    // A field of the result is not the result.
    EVP_MD_CTX *ctx = EVP_MD_CTX_new()->inner;
    EVP_DigestInit_ex(ctx, "SHA2-256", NULL);
}

void context_stored_in_another_variable(void) {
    // Known gap: a copy of the handle, or the handle through a cast, is not followed.
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    EVP_MD_CTX *alias = ctx;
    EVP_DigestInit_ex(alias, "SHA2-256", NULL);
    EVP_DigestInit_ex((EVP_MD_CTX *) ctx, "SHA2-256", NULL);
}

void context_created_again(void) {
    // A variable that holds two contexts is not followed: its calls cannot be told apart.
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    EVP_DigestInit_ex(ctx, "SHA2-256", NULL);
    EVP_MD_CTX_free(ctx);
    ctx = EVP_MD_CTX_new();
    EVP_DigestInit_ex(ctx, "SHA2-512", NULL);
}

void context_cleared_after_use(void) {
    // Setting the variable to NULL stores no other context.
    EVP_MD_CTX *ctx = EVP_MD_CTX_new(); // Noncompliant {{(MessageDigest) SHA-256}}
    EVP_DigestInit_ex(ctx, "SHA2-256", NULL);
    EVP_MD_CTX_free(ctx);
    ctx = NULL;
}

void handle_not_the_first_argument(void) {
    // A handle at another position is not followed.
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    EVP_DigestInit_ex(NULL, "SHA2-256", ctx);
}

void handle_reached_through_a_field(struct holder *holder) {
    // A field of the handle, or the object a handle points to, is not the handle.
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    EVP_DigestInit_ex(ctx->inner, "SHA2-256", NULL);
    EVP_DigestInit_ex(*ctx, "SHA2-256", NULL);
}

void context_on_the_stack(void) {
    SHA256_CTX c;
    SHA256_CTX other;
    SHA256_Init(&c); // Noncompliant {{(MessageDigest) SHA-256}}
    SHA256_Update(&c, "stack", 5);
    SHA256_Update(&(c), "parenthesized", 13);
    SHA256_Update(&other, "other", 5);
    SHA256_Update(&c.inner, "field", 5);
    SHA256_Update(NULL, &c, 4);
}

void context_of_a_parameter(SHA256_CTX *c, SHA256_CTX *d) {
    SHA256_Init(c); // Noncompliant {{(MessageDigest) SHA-256}}
    SHA256_Update(c, "parameter", 9);
    SHA256_Update(d, "other", 5);
    SHA256_Update(&c[1], "element", 7);
}

void context_without_a_variable(void) {
    // A handle that is not a variable has no calls that could be followed.
    SHA256_Init(NULL); // Noncompliant {{(MessageDigest) SHA-256}}
    SHA256_Update(NULL, "null", 4);
    SHA256_Init(make_ctx()); // Noncompliant {{(MessageDigest) SHA-256}}
    SHA256_Update(make_ctx(), "call", 4);
}

int status_stored_or_tested(void) {
    // The status a call returns is not its handle.
    SHA256_CTX c;
    int ok = SHA256_Init(&c); // Noncompliant {{(MessageDigest) SHA-256}}
    if (!SHA256_Update(&c, "tested", 6)) {
        return 0;
    }
    SHA256_Update(ok, "status", 6);
    return ok;
}

void context_initialized_twice(void) {
    // Known gap: the calls on a handle are not ordered, so each initialization has every update.
    SHA256_CTX c;
    SHA256_Init(&c); // Noncompliant {{(MessageDigest) SHA-256}}
    SHA256_Update(&c, "first", 5);
    SHA256_Init(&c); // Noncompliant {{(MessageDigest) SHA-256}}
    SHA256_Update(&c, "second", 6);
}

void context_stored_through_a_cast(void) {
    // Known gap: a result stored through a cast or parentheses is not followed.
    EVP_MD_CTX *ctx = (EVP_MD_CTX *) EVP_MD_CTX_new();
    EVP_DigestInit_ex(ctx, "SHA2-256", NULL);
    EVP_MD_CTX *other = (EVP_MD_CTX_new());
    EVP_DigestInit_ex(other, "SHA2-512", NULL);
}
