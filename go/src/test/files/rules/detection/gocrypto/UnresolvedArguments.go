package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
)

func conditional(hash []byte, rotate bool) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader) // Noncompliant {{(Signature) ECDSA-secp256r1}}
	if rotate {
		key, _ = ecdsa.GenerateKey(elliptic.P521(), rand.Reader) // Noncompliant {{(Signature) ECDSA-secp521r1}}
	}
	_, _ = ecdsa.SignASN1(rand.Reader, key, hash)
}

func sign(key *ecdsa.PrivateKey, hash []byte) ([]byte, error) {
	decoy, _ := ecdsa.GenerateKey(elliptic.P521(), rand.Reader) // Noncompliant {{(Signature) ECDSA-secp521r1}}
	_ = decoy
	return ecdsa.SignASN1(rand.Reader, key, hash)
}

func fromRange(keys []*ecdsa.PrivateKey, hash []byte) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader) // Noncompliant {{(Signature) ECDSA-secp256r1}}
	for _, key = range keys {
	}
	_, _ = ecdsa.SignASN1(rand.Reader, key, hash)
}

func main() {
	decoy, _ := ecdsa.GenerateKey(elliptic.P521(), rand.Reader) // Noncompliant {{(Signature) ECDSA-secp521r1}}
	_ = decoy
	var hash []byte
	_, _ = ecdsa.SignASN1(rand.Reader, packageKey, hash)
}

// The analyzer knows the type at the call but has no symbol for this later declaration.
var packageKey *ecdsa.PrivateKey

func init() {
	packageKey, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader) // Noncompliant {{(Signature) ECDSA-secp256r1}}
}
