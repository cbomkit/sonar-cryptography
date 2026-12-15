package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
)

func aliases(hash []byte) {
	decoy, _ := ecdsa.GenerateKey(elliptic.P521(), rand.Reader) // Noncompliant {{(Signature) ECDSA-secp521r1}}
	var key *ecdsa.PrivateKey
	var err error
	key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader) // Noncompliant {{(Signature) ECDSA-secp256r1}}
	_ = err

	a := key
	if len(hash) == 0 {
		// This a shadows the signing key without changing it.
		a := decoy
		_ = a
	}
	_, _ = ecdsa.SignASN1(rand.Reader, a, hash) // Noncompliant {{(Signature) ECDSA-secp256r1}}
	snapshot := (a)
	a = decoy
	_, _ = ecdsa.SignASN1(rand.Reader, a, hash)        // Noncompliant {{(Signature) ECDSA-secp521r1}}
	_, _ = ecdsa.SignASN1(rand.Reader, snapshot, hash) // Noncompliant {{(Signature) ECDSA-secp256r1}}
}

func rotate(hash []byte) {
	other, curve := elliptic.P521(), elliptic.P256()
	key, _ := ecdsa.GenerateKey(curve, rand.Reader) // Noncompliant {{(Signature) ECDSA-secp256r1}}
	_, _ = ecdsa.SignASN1(rand.Reader, key, hash)   // Noncompliant {{(Signature) ECDSA-secp256r1}}
	key, _ = ecdsa.GenerateKey(other, rand.Reader)  // Noncompliant {{(Signature) ECDSA-secp521r1}}
	_, _ = ecdsa.SignASN1(rand.Reader, key, hash)   // Noncompliant {{(Signature) ECDSA-secp521r1}}
}
