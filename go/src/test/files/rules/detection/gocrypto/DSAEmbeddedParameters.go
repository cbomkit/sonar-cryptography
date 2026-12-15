package main

import (
	"crypto/dsa"
	"crypto/rand"
)

func main() {
	key := new(dsa.PrivateKey)
	other := new(dsa.PrivateKey)
	_ = dsa.GenerateParameters(&key.Parameters, rand.Reader, dsa.L2048N256)
	_ = dsa.GenerateParameters(&other.Parameters, rand.Reader, dsa.L1024N160)
	_ = dsa.GenerateKey(key, rand.Reader) // Noncompliant {{(Signature) DSA-2048}}
}
