package fixture

import (
	"crypto/sha1"
	"testing"
)

func TestDigest(t *testing.T) {
	_ = sha1.Sum(source)
}
