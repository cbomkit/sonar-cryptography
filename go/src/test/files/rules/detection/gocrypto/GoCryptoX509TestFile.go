package main

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
)

func parseCertificates(der []byte) {
	cert, _ := x509.ParseCertificate(der)
	certs, _ := x509.ParseCertificates(der)
	_, _ = cert, certs
}

func createRSA(template *x509.Certificate) {
	priv, _ := rsa.GenerateKey(rand.Reader, 2048)
	der, _ := x509.CreateCertificate(rand.Reader, template, template, &priv.PublicKey, priv)
	_ = der
}

func createECDSA(template *x509.Certificate) {
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.CreateCertificate(rand.Reader, template, template, &priv.PublicKey, priv)
	_ = der
}

func createEd25519(template *x509.Certificate) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	der, _ := x509.CreateCertificate(rand.Reader, template, template, pub, priv)
	_ = der
}

func createUnknownKey(template *x509.Certificate, pub, priv any) {
	der, _ := x509.CreateCertificate(rand.Reader, template, template, pub, priv)
	_ = der
}

func parseKeys(der []byte) {
	a, _ := x509.ParsePKIXPublicKey(der)     // Noncompliant
	b, _ := x509.ParsePKCS1PublicKey(der)    // Noncompliant
	c, _ := x509.ParsePKCS1PrivateKey(der)   // Noncompliant
	d, _ := x509.ParsePKCS8PrivateKey(der)   // Noncompliant
	e, _ := x509.ParseECPrivateKey(der)      // Noncompliant
	_, _, _, _, _ = a, b, c, d, e
}

func marshalKeys() {
	priv, _ := rsa.GenerateKey(rand.Reader, 4096)
	a, _ := x509.MarshalPKIXPublicKey(&priv.PublicKey) // Noncompliant
	b := x509.MarshalPKCS1PublicKey(&priv.PublicKey)   // Noncompliant
	c := x509.MarshalPKCS1PrivateKey(priv)             // Noncompliant
	d, _ := x509.MarshalPKCS8PrivateKey(priv)          // Noncompliant
	_, _, _, _ = a, b, c, d
}

func marshalEC(priv *ecdsa.PrivateKey) {
	der, _ := x509.MarshalECPrivateKey(priv) // Noncompliant
	_ = der
}

func marshalSeedKey(seed []byte) {
	priv := ed25519.NewKeyFromSeed(seed)
	der, _ := x509.MarshalPKCS8PrivateKey(priv) // Noncompliant
	_ = der
}

func certificateRequest(template *x509.CertificateRequest, priv any) {
	csr, _ := x509.CreateCertificateRequest(rand.Reader, template, priv)
	parsed, _ := x509.ParseCertificateRequest(csr)
	_ = parsed
}
