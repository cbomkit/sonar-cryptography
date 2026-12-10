package fixture

import "crypto/sha256"

func getDigest() [32]byte {
	digest := sha256.Sum256(source)
	return digest
}
