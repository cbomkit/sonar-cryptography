package main

import (
	"crypto/ecdh"
	"crypto/rand"
)

func main() {
	// Get the P256 curve
	curve := ecdh.P256() // Noncompliant {{(KeyAgreement) ECDH-secp256r1}}

	// Generate a key pair
	privateKey, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}

	_ = privateKey
}

func generateWithChainedCurve() {
	privateKey, err := ecdh.P256().GenerateKey(rand.Reader) // Noncompliant {{(KeyAgreement) ECDH-secp256r1}}
	if err != nil {
		panic(err)
	}

	_ = privateKey
}

func assignWithChainedCurve() {
	var privateKey *ecdh.PrivateKey
	var err error

	privateKey, err = ecdh.P256().GenerateKey(rand.Reader) // Noncompliant {{(KeyAgreement) ECDH-secp256r1}}
	if err != nil {
		panic(err)
	}

	_ = privateKey
}
