package main

import (
	"crypto/dsa"
	"crypto/rand"
)

func main() {
	// Generate DSA parameters with L2048N256 size
	params := new(dsa.Parameters)
	err := dsa.GenerateParameters(params, rand.Reader, dsa.L2048N256)
	if err != nil {
		panic(err)
	}

	// Generate a DSA key pair
	privateKey := new(dsa.PrivateKey)
	privateKey.Parameters = *params
	otherParams := new(dsa.Parameters)
	_ = dsa.GenerateParameters(otherParams, rand.Reader, dsa.L1024N160)
	otherKey := new(dsa.PrivateKey)
	otherKey.Parameters = *otherParams
	err = dsa.GenerateKey(privateKey, rand.Reader) // Noncompliant {{(Signature) DSA-2048}}
	if err != nil {
		panic(err)
	}

	// Sign a hash
	hash := []byte("test message hash")
	r, s, err := dsa.Sign(rand.Reader, privateKey, hash) // Noncompliant {{(Signature) DSA-2048}}
	if err != nil {
		panic(err)
	}

	// Verify the signature
	valid := dsa.Verify(&privateKey.PublicKey, hash, r, s) // Noncompliant {{(Signature) DSA-2048}}
	_ = valid
}
