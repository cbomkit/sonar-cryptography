package main

import (
	stdhkdf "crypto/hkdf"
	"crypto/sha256"
	stdsha3 "crypto/sha3"
	"golang.org/x/crypto/hkdf"
	"golang.org/x/crypto/sha3"
)

func main() {
	secret := []byte("secret")
	salt := []byte("salt")

	// standard library, Go 1.24 on
	prk, _ := stdhkdf.Extract(sha256.New, secret, salt)
	key, _ := stdhkdf.Expand(sha256.New, prk, "info", 32)
	std := stdsha3.New256()

	// golang.org/x/crypto
	reader := hkdf.New(sha256.New, secret, salt, []byte("info"))
	x := sha3.New256()

	_, _, _, _ = key, std, reader, x
}
