package fixture

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"crypto/tls"
	"net/http"
)

func server() *http.Server {
	return &http.Server{
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13},
	}
}

func seal(key, nonce, plaintext []byte) []byte {
	block, _ := aes.NewCipher(key)
	aead, _ := cipher.NewGCM(block)
	return aead.Seal(nil, nonce, plaintext, nil)
}

func digest(data []byte) [32]byte {
	return sha256.Sum256(data)
}
