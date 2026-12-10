package main

import (
	"crypto/sha256"
	"fmt"
)

func main() {
	// Test sha256.New() - SHA-256
	h := sha256.New() // Noncompliant {{(MessageDigest) SHA-256}}
	h.Write([]byte("hello"))
	sum := h.Sum(nil)
	fmt.Printf("%x\n", sum)

	// Test sha256.New224() - SHA-224
	h224 := sha256.New224() // Noncompliant {{(MessageDigest) SHA-224}}
	h224.Write([]byte("hello"))
	sum224 := h224.Sum(nil)
	fmt.Printf("%x\n", sum224)

	// Test sha256.Sum256() - SHA-256
	sum256 := sha256.Sum256([]byte("data")) // Noncompliant {{(MessageDigest) SHA-256}}
	_ = sum256

	// Test sha256.Sum224() - SHA-224
	sum224Direct := sha256.Sum224([]byte("data")) // Noncompliant {{(MessageDigest) SHA-224}}
	_ = sum224Direct
}

func getDigestDirectly(data []byte) [32]byte {
	return sha256.Sum256(data) // Noncompliant {{(MessageDigest) SHA-256}}
}

func getDigests(data []byte) ([32]byte, int, [28]byte) {
	return sha256.Sum256(data), // Noncompliant {{(MessageDigest) SHA-256}}
		len(data),
		sha256.Sum224(data) // Noncompliant {{(MessageDigest) SHA-224}}
}

func getDigestWithNamedResult(data []byte) (digest [32]byte) {
	digest = sha256.Sum256(data) // Noncompliant {{(MessageDigest) SHA-256}}

	if len(data) == 0 {
		return
	}

	return digest
}
