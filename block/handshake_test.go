package block

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"testing"
	"time"
)

// TestLoopbackMTLSWithAnMLDSA65Head proves that Go's crypto/x509 and
// crypto/tls accept a block as a TLS 1.3 client certificate, before anything
// else depends on it.
//
//	"Every request. A TLS 1.3 mTLS handshake with the head certificate"
//	— AuthChain design v10, Client and certificate chain
//
//	"TLS key exchange | X25519MLKEM768 (hybrid) | FIPS 203"
//	"TLS client authentication | MLDSA65 signature scheme, TLS 1.3 only |
//	FIPS 204, draft-ietf-tls-mldsa"
//	— AuthChain design v10, Algorithms (table rows)
//
// crypto/tls picks the client's handshake signature scheme from its key, and
// an ML-DSA-65 key offers only MLDSA65, so a completed handshake shows that
// scheme was used.
func TestLoopbackMTLSWithAnMLDSA65Head(t *testing.T) {
	g := mustGenesis(t)
	head, _ := mustChildren(t, g)
	serverCert, serverPool := devServerCert(t)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("loopback listen: %v", err)
	}
	defer ln.Close()

	serverConf := &tls.Config{
		Certificates: []tls.Certificate{serverCert},
		// The server asks for a client certificate but does not validate it
		// against a CA bundle:
		//
		//	"That code path is never used: trust comes from the ledger lookup,
		//	not from path validation against a bundle, and the agent library's
		//	documentation will say so."
		//	— AuthChain design v10, SPIFFE conformance › Why the deviation
		ClientAuth:       tls.RequireAnyClientCert,
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
	}
	type result struct {
		state tls.ConnectionState
		err   error
	}
	done := make(chan result, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			done <- result{err: err}
			return
		}
		defer conn.Close()
		tc := tls.Server(conn, serverConf)
		if err := tc.Handshake(); err != nil {
			done <- result{err: err}
			return
		}
		_, err = tc.Write([]byte("ok"))
		done <- result{state: tc.ConnectionState(), err: err}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	dialer := &tls.Dialer{Config: &tls.Config{
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{head.Block.DER()},
			PrivateKey:  head.Key,
		}},
		// TODO(design): THE VERIFIER'S CERTIFICATE SHOULD CHAIN TO A PRIVATE
		// ML-DSA-65 CA WHOSE ROOT IS PINNED IN THE AGENT LIBRARY; THE DESIGN
		// LEAVES ITS TOOLING AND ROTATION OUT OF SCOPE. THE TESTBED PINS A
		// SELF-SIGNED DEV CERTIFICATE.
		RootCAs:          serverPool,
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
	}}
	conn, err := dialer.DialContext(ctx, "tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("client handshake: %v", err)
	}
	defer conn.Close()
	reply, err := io.ReadAll(conn)
	if err != nil || string(reply) != "ok" {
		t.Fatalf("read = %q, %v", reply, err)
	}
	client := conn.(*tls.Conn).ConnectionState()

	srv := <-done
	if srv.err != nil {
		t.Fatalf("server: %v", srv.err)
	}
	for side, st := range map[string]tls.ConnectionState{"client": client, "server": srv.state} {
		if st.Version != tls.VersionTLS13 {
			t.Errorf("%s: version %x, want TLS 1.3", side, st.Version)
		}
		if st.CurveID != tls.X25519MLKEM768 {
			t.Errorf("%s: key exchange %v, want X25519MLKEM768", side, st.CurveID)
		}
	}

	// The server receives exactly the head, and it is still a valid block
	// with valid bindings to its parent when read back from the handshake.
	if len(srv.state.PeerCertificates) != 1 {
		t.Fatalf("server saw %d client certificates, want 1", len(srv.state.PeerCertificates))
	}
	got := srv.state.PeerCertificates[0].Raw
	if !bytes.Equal(got, head.Block.DER()) {
		t.Fatal("server saw a different client certificate")
	}
	seen, err := Parse(got)
	if err != nil {
		t.Fatalf("Parse(peer certificate): %v", err)
	}
	if err := VerifyChild(g.Block, seen); err != nil {
		t.Fatalf("VerifyChild(peer certificate): %v", err)
	}
}

// devServerCert returns a self-signed ML-DSA-65 server certificate for
// 127.0.0.1 and a pool that trusts it.
func devServerCert(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "authchain testbed verifier"},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: cert}, pool
}
