package tlscoverage

import (
	secure "crypto/tls"
	"fmt"
	"net"
	"net/http"
)

var transport = &http.Transport{
	TLSClientConfig: &secure.Config{MaxVersion: secure.VersionTLS12}, // Noncompliant {{(TLS) TLSv1.2}}
}

func inlineCalls(conn net.Conn, listener net.Listener, dialer *net.Dialer) {
	secure.DialWithDialer(dialer, "tcp", "example.com:443", &secure.Config{MinVersion: secure.VersionTLS13}) // Noncompliant {{(TLS) TLSv1.3}}
	secure.Listen("tcp", ":8443", &secure.Config{MinVersion: secure.VersionTLS12})                           // Noncompliant {{(TLS) TLSv1.2}}
	secure.NewListener(listener, &secure.Config{MinVersion: secure.VersionTLS11})                            // Noncompliant {{(TLS) TLSv1.1}}
	secure.Server(conn, &secure.Config{MinVersion: secure.VersionTLS10})                                     // Noncompliant {{(TLS) TLSv1.0}}
	secure.Client(conn, &secure.Config{MinVersion: secure.VersionTLS12})                                     // Noncompliant {{(TLS) TLSv1.2}}
}

func repeatedUse(conn net.Conn) {
	conf := &secure.Config{MinVersion: secure.VersionTLS10} // Noncompliant {{(TLS) TLSv1.2}}
	conf.MinVersion = secure.VersionTLS12
	secure.Client(conn, conf)
	conf.ServerName = "example.com"
	secure.Server(conn, conf)
	conf.MinVersion = secure.VersionTLS13
}

func changedSettings(conn net.Conn) {
	conf := &secure.Config{MinVersion: secure.VersionTLS11} // Noncompliant {{(TLS) TLSv1.1}}
	// Noncompliant@-1 {{(TLS) TLSv1.2}}
	secure.Client(conn, conf)
	conf.MinVersion = secure.VersionTLS12
	secure.Client(conn, conf)
}

func usedCopies(conn net.Conn) {
	conf := secure.Config{MinVersion: secure.VersionTLS11} // Noncompliant {{(TLS) TLSv1.1}}
	// Noncompliant@-1 {{(TLS) TLSv1.2}}
	copied := conf
	alias := &conf
	alias.MinVersion = secure.VersionTLS12
	secure.Client(conn, &copied)
	secure.Server(conn, alias)
	secure.Client(conn, &conf)
	conf.MinVersion = secure.VersionTLS13
}

func configuredLater(conn net.Conn) *secure.Config {
	conf := &secure.Config{ServerName: "example.com"} // Noncompliant {{(TLS) TLSv1.3}}
	secure.Client(conn, conf)
	conf.MinVersion = secure.VersionTLS11
	fmt.Println(conf)
	conf.MinVersion = secure.VersionTLS13
	return conf
}

func locals(enabled bool) {
	conf := secure.Config{} // Noncompliant {{(TLS) TLSv1.1}}
	p := &conf
	p.MinVersion = secure.VersionTLS11
	copied := conf
	copied.MinVersion = secure.VersionTLS10
	conf = secure.Config{} // Noncompliant {{(TLS) TLSv1.2}}
	p.MinVersion = secure.VersionTLS12
	if enabled {
		conf := &secure.Config{} // Noncompliant {{(TLS) TLSv1.3}}
		conf.MinVersion = secure.VersionTLS13
	}
}

func unrelated(choose bool) {
	type Config struct{ MinVersion uint16 }
	_ = Config{MinVersion: secure.VersionTLS12}
	_ = secure.Config{}
	_ = &secure.Config{ServerName: "example.com"}
	conf := &secure.Config{MinVersion: secure.VersionTLS10}
	if choose {
		conf.MinVersion = secure.VersionTLS13
	}
}
