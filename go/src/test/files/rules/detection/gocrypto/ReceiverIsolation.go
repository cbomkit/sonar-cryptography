package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/rand"
)

func inline(data []byte) {
	priv, _ := ecdh.P256().GenerateKey(rand.Reader) // Noncompliant
	pub, _ := (ecdh.X25519()).NewPublicKey(data)    // Noncompliant
	_ = ecdh.P384()                                 // Noncompliant
	_, _ = priv, pub
}

func assigned(data []byte) {
	first := (ecdh.P256())  // Noncompliant
	second := ecdh.X25519() // Noncompliant
	priv, _ := first.GenerateKey(rand.Reader)
	pub, _ := second.NewPublicKey(data)
	_, _ = priv, pub
}

func reassigned(data []byte) {
	curve := ecdh.P384() // Noncompliant
	curve = ecdh.P521()  // Noncompliant
	_, _ = curve.NewPublicKey(data)
}

func blocks(key, iv []byte) {
	first, _ := aes.NewCipher(key)  // Noncompliant
	second, _ := aes.NewCipher(key) // Noncompliant
	ctr := cipher.NewCTR(second, iv)
	gcm, _ := cipher.NewGCM(first)
	_, _ = ctr, gcm
}

func predeclared() {
	key := make([]byte, 32)
	var block cipher.Block
	var err error
	block, err = aes.NewCipher(key) // Noncompliant {{(AuthenticatedEncryption) AES-256-GCM}}
	_, _ = cipher.NewGCM(block)
	_ = err
}
