package devtls

import (
	"crypto/tls"
	"fmt"
)

// ServerConfig returns the testbed server TLS config: the dev certificate
// from certFile and keyFile, TLS 1.3 with X25519MLKEM768, and any client
// certificate requested but not validated against a CA bundle.
//
// "trust comes from the ledger lookup, not from path validation against a
// bundle"
func ServerConfig(certFile, keyFile string) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("failed to load key pair: %v", err.Error())
	}
	return &tls.Config{
		Certificates:     []tls.Certificate{cert},
		ClientAuth:       tls.RequireAnyClientCert,
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
	}, nil
}
