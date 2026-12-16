package main

import (
	"crypto/des"
)

func main() {
	key := make([]byte, 8)
	block, err := des.NewCipher(key) // Noncompliant {{(BlockCipher) DES-64}}
	if err != nil {
		panic(err)
	}
	_ = block
}

func tripleDES() {
	key := make([]byte, 24)
	_, _ = des.NewTripleDESCipher(key) // Noncompliant {{(BlockCipher) 3DES-192}}
}
