package tlscoverage

import (
	"crypto/tls"
	"net"
	"net/http"
)

func dial(addr string) {
	conf := tls.Config{MinVersion: tls.VersionTLS12} // Noncompliant {{(TLS) TLSv1.2}}
	tls.Dial("tcp", addr, &conf)
}

func listen() {
	conf := tls.Config{MinVersion: tls.VersionTLS12} // Noncompliant {{(TLS) TLSv1.2}}
	tls.Listen("tcp", ":8443", &conf)
}

func inline(addr string) {
	tls.Dial("tcp", addr, &tls.Config{MinVersion: tls.VersionTLS12}) // Noncompliant {{(TLS) TLSv1.2}}
}

func server() *http.Server {
	return &http.Server{TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13}} // Noncompliant {{(TLS) TLSv1.3}}
}

func client() *http.Client {
	return &http.Client{Transport: &http.Transport{
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS11}, // Noncompliant {{(TLS) TLSv1.1}}
	}}
}

func newConfig() *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS10} // Noncompliant {{(TLS) TLSv1.0}}
}

func configure() *tls.Config {
	conf := &tls.Config{} // Noncompliant {{(TLS) TLSv1.0}}
	conf.MinVersion = tls.VersionTLS10
	return conf
}

func withDialer(addr string) (net.Conn, error) {
	dialer := &tls.Dialer{Config: &tls.Config{MinVersion: tls.VersionTLS12}} // Noncompliant {{(TLS) TLSv1.2}}
	return dialer.Dial("tcp", addr)
}
