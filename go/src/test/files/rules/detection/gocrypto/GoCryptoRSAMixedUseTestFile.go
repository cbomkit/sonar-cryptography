package main

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
)

func signAndDecrypt(digest, ciphertext []byte) {
	key, err := rsa.GenerateKey(rand.Reader, 2048) // Noncompliant {{(PublicKeyEncryption) RSA-2048}}
	if err != nil {
		panic(err)
	}
	_, _ = rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest) // Noncompliant {{(Signature) RSA-PKCS1-1.5}}
	_, _ = rsa.DecryptPKCS1v15(rand.Reader, key, ciphertext)         // Noncompliant {{(PublicKeyEncryption) RSA-2048}}
}
