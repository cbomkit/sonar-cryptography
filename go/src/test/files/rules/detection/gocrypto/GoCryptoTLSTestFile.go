package main

import (
	"crypto/tls"
)

func main() {
	// Dial a TLS connection
	conf := tls.Config{ // Noncompliant {{(TLS) TLSv1.2}}
		MinVersion: tls.VersionTLS12,
		CipherSuites: []uint16{
			tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
		},
	}

	other := tls.Config{MinVersion: tls.VersionTLS13} // Noncompliant {{(TLS) TLSv1.3}}
	_ = other
	conn, err := tls.Dial("tcp", "example.com:443", &conf)
	if err != nil {
		panic(err)
	}
	defer conn.Close()
}

func equivalentConfigs(addr string) {
	literal := &tls.Config{ // Noncompliant {{(TLS) TLSv1.2}}
		MinVersion:   tls.VersionTLS12,
		MaxVersion:   tls.VersionTLS12,
		CipherSuites: []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256},
	}
	tls.Dial("tcp", addr, literal)

	cfg := &tls.Config{} // Noncompliant {{(TLS) TLSv1.2}}
	alias := cfg
	alias.MinVersion = tls.VersionTLS12
	cfg.MaxVersion = tls.VersionTLS12
	cfg.CipherSuites = []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256}
	tls.Dial("tcp", addr, cfg)
}

func standalone() *tls.Config {
	cfg := &tls.Config{MinVersion: tls.VersionTLS10} // Noncompliant {{(TLS) TLSv1.2}}
	alias := cfg
	alias.MinVersion = tls.VersionTLS12
	cfg.MaxVersion = tls.VersionTLS12
	cfg.CipherSuites = []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256}
	return cfg
}
