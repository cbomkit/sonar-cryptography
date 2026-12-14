using System;

public class OpenSslCipherSelection
{
    public void Configure(IntPtr ctx, IntPtr ssl, string runtimeList)
    {
        Native.SSL_CTX_set_cipher_list(cipher_string: "HIGH,AES128-SHA", ctx: ctx);
        Native.SSL_set_cipher_list(str: "AES128-SHA DES-CBC3-SHA", ssl: ssl);
        Native.SSL_CTX_set_ciphersuites(str: "TLS_AES_128_GCM_SHA256", ctx: ctx);
        Native.SSL_set_ciphersuites(str: "TLS_CHACHA20_POLY1305_SHA256", s: ssl);

        Native.SSL_set_ciphersuites(ssl, runtimeList);
        Native.SSL_CTX_set_ciphersuites(ctx, "DEFAULT@SECLEVEL=2");
        Native.SSL_set_cipher_list(ssl, "SSL_RSA_WITH_NULL_SHA");
        Native.SSL_set_cipher_list(other: "AES128-SHA", ssl: ssl);
    }
}
