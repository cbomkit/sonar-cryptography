package fixture

import "crypto/sha256"

func getDigest() [32]byte {
	digest := sha256.Sum256(source)
	return digest
}

func getDigestDirectly() [32]byte {
	return sha256.Sum256(source)
}
