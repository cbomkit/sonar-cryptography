package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
)

func signThroughPointer(hash []byte, rotate bool) {
	key, _ := ecdsa.GenerateKey(elliptic.P521(), rand.Reader) // Noncompliant {{(Signature) ECDSA-secp521r1}}
	p := &key
	snapshot := *p
	alias := p
	key, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader) // Noncompliant {{(Signature) ECDSA-secp256r1}}

	_, _ = ecdsa.SignASN1(rand.Reader, *p, hash)       // Noncompliant {{(Signature) ECDSA-secp256r1}}
	_, _ = ecdsa.SignASN1(rand.Reader, *alias, hash)   // Noncompliant {{(Signature) ECDSA-secp256r1}}
	_, _ = ecdsa.SignASN1(rand.Reader, snapshot, hash) // Noncompliant {{(Signature) ECDSA-secp521r1}}

	if rotate {
		key = snapshot
	}
	_, _ = ecdsa.SignASN1(rand.Reader, *p, hash)
}
