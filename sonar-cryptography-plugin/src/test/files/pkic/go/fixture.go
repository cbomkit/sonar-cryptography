package fixture

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"crypto/tls"
)

func dial() (*tls.Conn, error) {
	conf := tls.Config{
		MinVersion: tls.VersionTLS13,
	}
	return tls.Dial("tcp", "example.com:443", &conf)
}

func seal(key, nonce, plaintext []byte) []byte {
	block, _ := aes.NewCipher(key)
	aead, _ := cipher.NewGCM(block)
	return aead.Seal(nil, nonce, plaintext, nil)
}

func digest(data []byte) [32]byte {
	return sha256.Sum256(data)
}
