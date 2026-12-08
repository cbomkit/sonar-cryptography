package main

import (
	keyexchange "crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
)

func curves() {
	_ = keyexchange.P256() // Noncompliant {{Review this use of NIST P-256 for post-quantum migration.}}
	_ = elliptic.P256()    // Noncompliant {{Review this use of NIST P-256 for post-quantum migration.}}
	_ = keyexchange.P384()
	_ = elliptic.P384()
}

func generateAgreementKey() {
	curve := keyexchange.P256() // Noncompliant {{Review this use of NIST P-256 for post-quantum migration.}}
	_, _ = curve.GenerateKey(rand.Reader)
}

func generateWithChainedCurve() {
	_, _ = keyexchange.P256().GenerateKey(rand.Reader) // Noncompliant {{Review this use of NIST P-256 for post-quantum migration.}}
}

func generateSigningKey() {
	_, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader) // Noncompliant {{Review this use of NIST P-256 for post-quantum migration.}}
	P256()
}

func P256() {}
