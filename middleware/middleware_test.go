package middleware

import (
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/kubecost/auth-chain/block"
	"github.com/kubecost/auth-chain/internal/devtls"
	"github.com/kubecost/auth-chain/streamauth"
	"github.com/kubecost/auth-chain/streamsig"
)

const (
	devCert = "../testdata/dev-server.crt"
	devKey  = "../testdata/dev-server.key"
)

func tlsServer(t *testing.T, h http.Handler) *httptest.Server {
	t.Helper()
	conf, err := devtls.ServerConfig(devCert, devKey)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(h)
	srv.TLS = conf
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

// agent is a head block with its key and a client that presents it over mTLS
// without signing, so tests control the header themselves.
type agent struct {
	head   block.Minted
	client *http.Client
}

func newAgent(t *testing.T) agent {
	t.Helper()
	id := block.SPIFFEID{TrustDomain: "kubecost.io", Tenant: "acme-7f3a", Agent: "prod-east-01"}
	fp := block.TokenFingerprint([]byte("t"))
	origin, _ := block.Origin{Bootstrap: block.BootstrapToken, TokenFP: fp, IssuedBy: "alex@example.com"}.Encode()
	g, err := block.NewGenesis(block.GenesisParams{ID: id, StreamID: "st_test", Origin: origin})
	if err != nil {
		t.Fatal(err)
	}
	approved, _ := block.Origin{
		Bootstrap: block.BootstrapToken, TokenFP: fp, IssuedBy: "alex@example.com",
		ApprovedBy: "testbed", ApprovedAt: time.Now(),
	}.Encode()
	head, _, err := block.NewChildren(block.ChildParams{Parent: g.Block, ParentKey: g.Key, Origin: approved})
	if err != nil {
		t.Fatal(err)
	}
	rootPEM, err := os.ReadFile(devCert)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(rootPEM) {
		t.Fatal("dev certificate does not parse")
	}
	conf := &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{head.Block.DER()}, PrivateKey: head.Key}},
		RootCAs:      roots,
		MinVersion:   tls.VersionTLS13,
	}
	return agent{head: head, client: &http.Client{Transport: &http.Transport{TLSClientConfig: conf}}}
}

// signed builds a request to url with a Stream-Sig header over the given path.
func (a agent) signed(t *testing.T, url, signedPath, body string) *http.Request {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, url, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	h := sha512.Sum384([]byte(body))
	value, _, _, err := streamsig.Sign(streamsig.Fields{Method: "POST", Path: signedPath, BodyHash: h[:], Host: req.Host}, a.head.Key, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set(streamsig.Header, value)
	return req
}

func newMiddleware(t *testing.T, streamAuthURL string) *Middleware {
	t.Helper()
	m, err := New(Config{StreamAuthURL: streamAuthURL, CertFile: devCert, KeyFile: devKey})
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// TestWrapAllowsASignedRequest needs loopback ports.
func TestWrapAllowsASignedRequest(t *testing.T) {
	sa := tlsServer(t, streamauth.New().Handler())
	m := newMiddleware(t, sa.URL)

	type seen struct {
		id   Identity
		ok   bool
		body string
	}
	got := make(chan seen, 1)
	srv := tlsServer(t, m.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, ok := IdentityFrom(r.Context())
		body, _ := io.ReadAll(r.Body)
		got <- seen{id, ok, string(body)}
		w.WriteHeader(http.StatusNoContent)
	})))

	a := newAgent(t)
	resp, err := a.client.Do(a.signed(t, srv.URL+"/metrics", "/metrics", `{"cpu":0.5}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("status %d", resp.StatusCode)
	}
	s := <-got
	if !s.ok || s.id.Tenant != "acme-7f3a" || s.id.Agent != "prod-east-01" || s.id.Tier != "token" || s.id.Issuer != "alex@example.com" {
		t.Errorf("identity = %+v ok=%v", s.id, s.ok)
	}
	if s.body != `{"cpu":0.5}` {
		t.Errorf("handler saw body %q", s.body)
	}
}

// TestWrapRejects needs loopback ports.
func TestWrapRejects(t *testing.T) {
	sa := tlsServer(t, streamauth.New().Handler())
	m := newMiddleware(t, sa.URL)
	called := false
	srv := tlsServer(t, m.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { called = true })))
	a := newAgent(t)

	// Signed for another path.
	resp, err := a.client.Do(a.signed(t, srv.URL+"/metrics", "/other", "{}"))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("wrong path: status %d, want 401", resp.StatusCode)
	}

	// No client certificate.
	anon := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{
		RootCAs: a.client.Transport.(*http.Transport).TLSClientConfig.RootCAs, MinVersion: tls.VersionTLS13,
	}}}
	resp, err = anon.Post(srv.URL+"/metrics", "application/json", strings.NewReader("{}"))
	if err == nil {
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("no certificate: status %d, want 401", resp.StatusCode)
		}
	}
	// With RequireAnyClientCert the handshake itself may fail instead, which
	// is also a refusal.

	// streamauth down.
	sa.Close()
	resp, err = a.client.Do(a.signed(t, srv.URL+"/metrics", "/metrics", "{}"))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway {
		t.Errorf("streamauth down: status %d, want 502", resp.StatusCode)
	}
	if called {
		t.Error("the handler ran on a refused request")
	}
}
