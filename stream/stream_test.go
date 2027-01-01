package stream

import (
	"bytes"
	"crypto/sha512"
	"crypto/tls"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kubecost/auth-chain/api"
	"github.com/kubecost/auth-chain/block"
	"github.com/kubecost/auth-chain/internal/devtls"
	"github.com/kubecost/auth-chain/streamauth"
	"github.com/kubecost/auth-chain/streamsig"
)

const (
	devCert = "../testdata/dev-server.crt"
	devKey  = "../testdata/dev-server.key"
)

// startStreamAuth runs the testbed streamauth on a loopback port.
func startStreamAuth(t *testing.T) *httptest.Server {
	t.Helper()
	conf, err := devtls.ServerConfig(devCert, devKey)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(streamauth.New().Handler())
	srv.TLS = conf
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

// enrollInto does what cmd/enroll does: genesis against sa, then genesis.crt
// and genesis.key in dir.
func enrollInto(t *testing.T, sa *httptest.Server, dir string) {
	t.Helper()
	pair, err := tls.LoadX509KeyPair(devCert, devKey)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{
		Certificates: []tls.Certificate{pair}, RootCAs: devRootCAs, MinVersion: tls.VersionTLS13,
	}}}
	req, _ := json.Marshal(api.GenesisRequest{
		TrustDomain: "kubecost.io", Tenant: "acme-7f3a", Agent: "prod-east-01",
		Bootstrap: string(block.BootstrapToken), TokenFP: block.TokenFingerprint([]byte("t")), IssuedBy: "alex@example.com",
	})
	resp, err := client.Post(sa.URL+"/genesis", "application/json", bytes.NewReader(req))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var gen api.GenesisResponse
	if err := json.NewDecoder(resp.Body).Decode(&gen); err != nil {
		t.Fatal(err)
	}
	id := block.SPIFFEID{TrustDomain: "kubecost.io", Tenant: "acme-7f3a", Agent: "prod-east-01"}
	g, err := block.NewGenesis(block.GenesisParams{ID: id, StreamID: gen.StreamID, Origin: gen.Origin})
	if err != nil {
		t.Fatal(err)
	}
	if err := writeMinted(filepath.Join(dir, genesisCertFile), filepath.Join(dir, genesisKeyFile), g); err != nil {
		t.Fatal(err)
	}
}

// testHead mints genesis and block #1 and returns a holder set to block #1.
func testHead(t *testing.T) (*holder, *block.Block) {
	t.Helper()
	id := block.SPIFFEID{TrustDomain: "kubecost.io", Tenant: "acme-7f3a", Agent: "prod-east-01"}
	fp := block.TokenFingerprint([]byte("enrollment-token"))
	origin, err := block.Origin{Bootstrap: block.BootstrapToken, TokenFP: fp, IssuedBy: "alex@example.com"}.Encode()
	if err != nil {
		t.Fatal(err)
	}
	g, err := block.NewGenesis(block.GenesisParams{ID: id, StreamID: "st_7Q2k9", Origin: origin})
	if err != nil {
		t.Fatal(err)
	}
	approved, err := block.Origin{
		Bootstrap: block.BootstrapToken, TokenFP: fp, IssuedBy: "alex@example.com",
		ApprovedBy: "hunter@example.com", ApprovedAt: time.Date(2026, 12, 10, 19, 2, 0, 0, time.UTC),
	}.Encode()
	if err != nil {
		t.Fatal(err)
	}
	head, _, err := block.NewChildren(block.ChildParams{Parent: g.Block, ParentKey: g.Key, Origin: approved})
	if err != nil {
		t.Fatal(err)
	}
	h := &holder{}
	h.set(head.Block, head.Key)
	return h, g.Block
}

// captureTransport records the request RoundTrip sends and answers 204.
type captureTransport struct {
	req  *http.Request
	body []byte
}

func (c *captureTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	c.req = req
	var err error
	if c.body, err = io.ReadAll(req.Body); err != nil {
		return nil, err
	}
	return &http.Response{StatusCode: http.StatusNoContent, Body: http.NoBody, Request: req}, nil
}

func TestRoundTripSignsTheRequest(t *testing.T) {
	h, _ := testHead(t)
	head, _ := h.current()
	base := &captureTransport{}
	client := &http.Client{Transport: &signingTransport{head: h, base: base}}

	resp, err := client.Post("https://api.kubecost.io/metrics", "application/json", strings.NewReader(`{"cpu":0.5}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if string(base.body) != `{"cpu":0.5}` {
		t.Errorf("body arrived as %q", base.body)
	}
	bodyHash := sha512.Sum384(base.body)
	value := base.req.Header.Get(streamsig.Header)
	if value == "" {
		t.Fatal("no Stream-Sig header")
	}
	f := streamsig.Fields{Method: base.req.Method, Path: base.req.URL.RequestURI(), BodyHash: bodyHash[:], Host: base.req.Host}
	if err := streamsig.Verify(f, value, head.Cert.PublicKey); err != nil {
		t.Fatalf("Verify: %v", err)
	}

	// No body signs the hash of empty.
	resp, err = client.Get("https://api.kubecost.io/health")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	empty := sha512.Sum384(nil)
	f = streamsig.Fields{Method: "GET", Path: "/health", BodyHash: empty[:], Host: "api.kubecost.io"}
	if err := streamsig.Verify(f, base.req.Header.Get(streamsig.Header), head.Cert.PublicKey); err != nil {
		t.Fatalf("Verify (no body): %v", err)
	}
}

func TestRoundTripDoesNotModifyTheCallerRequest(t *testing.T) {
	h, _ := testHead(t)
	tr := &signingTransport{head: h, base: &captureTransport{}}
	req, err := http.NewRequest(http.MethodPost, "https://api.kubecost.io/metrics", strings.NewReader("x"))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := tr.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if req.Header.Get(streamsig.Header) != "" {
		t.Error("the caller's request gained a Stream-Sig header")
	}
}

// TestHTTPClientHandshake needs a loopback port. "A TLS 1.3 mTLS handshake
// with the head certificate"
func TestHTTPClientHandshake(t *testing.T) {
	h, genesis := testHead(t)
	head, _ := h.current()

	type seen struct {
		state tls.ConnectionState
		value string
		body  []byte
	}
	got := make(chan seen, 1)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		got <- seen{*r.TLS, r.Header.Get(streamsig.Header), body}
		w.WriteHeader(http.StatusNoContent)
	}))
	conf, err := devtls.ServerConfig("../testdata/dev-server.crt", "../testdata/dev-server.key")
	if err != nil {
		t.Fatal(err)
	}
	srv.TLS = conf
	srv.StartTLS()
	defer srv.Close()

	client := &http.Client{Transport: &signingTransport{head: h, base: &http.Transport{TLSClientConfig: h.tlsConfig()}}}
	resp, err := client.Post(srv.URL+"/metrics", "application/json", strings.NewReader(`{"cpu":0.5}`))
	if err != nil {
		t.Fatalf("post: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("status %d", resp.StatusCode)
	}

	s := <-got
	if s.state.Version != tls.VersionTLS13 {
		t.Errorf("version %x, want TLS 1.3", s.state.Version)
	}
	if s.state.CurveID != tls.X25519MLKEM768 {
		t.Errorf("key exchange %v, want X25519MLKEM768", s.state.CurveID)
	}
	if len(s.state.PeerCertificates) != 1 || !bytes.Equal(s.state.PeerCertificates[0].Raw, head.DER()) {
		t.Fatal("server did not see exactly the head certificate")
	}
	seenBlock, err := block.Parse(s.state.PeerCertificates[0].Raw)
	if err != nil {
		t.Fatal(err)
	}
	if err := block.VerifyChild(genesis, seenBlock); err != nil {
		t.Fatalf("VerifyChild: %v", err)
	}
	bodyHash := sha512.Sum384(s.body)
	f := streamsig.Fields{Method: "POST", Path: "/metrics", BodyHash: bodyHash[:], Host: strings.TrimPrefix(srv.URL, "https://")}
	if err := streamsig.Verify(f, s.value, seenBlock.Cert.PublicKey); err != nil {
		t.Fatalf("Verify: %v", err)
	}
}

// TestOpenFirstRun needs a loopback port. "The agent's first act is EXTEND,
// which retires #0 and deletes its key"
func TestOpenFirstRun(t *testing.T) {
	sa := startStreamAuth(t)
	dir := t.TempDir()
	enrollInto(t, sa, dir)

	s, err := Open(Config{Dir: dir, StreamAuthURL: sa.URL})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer s.Close()

	head, key := s.head.current()
	if head == nil || head.Stream.Seq != 1 || head.Stream.Role != block.RoleHead || key == nil {
		t.Fatalf("holder = seq %d role %s", head.Stream.Seq, head.Stream.Role)
	}
	if _, err := os.Stat(filepath.Join(dir, genesisKeyFile)); !os.IsNotExist(err) {
		t.Error("genesis.key still exists")
	}
	if _, err := os.Stat(filepath.Join(dir, genesisCertFile)); err != nil {
		t.Error("genesis.crt was removed")
	}
	info, err := os.Stat(filepath.Join(dir, recoveryKeyFile))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("recovery.key mode = %o, want 0600", info.Mode().Perm())
	}
	recovery, err := readMinted(filepath.Join(dir, recoveryCertFile), filepath.Join(dir, recoveryKeyFile))
	if err != nil {
		t.Fatal(err)
	}
	if err := block.VerifyPair(head, recovery.Block); err != nil {
		t.Fatalf("VerifyPair(head, recovery on disk): %v", err)
	}

	// A post through HTTPClient() presents block #1.
	got := make(chan []byte, 1)
	api := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got <- r.TLS.PeerCertificates[0].Raw
		w.WriteHeader(http.StatusNoContent)
	}))
	conf, _ := devtls.ServerConfig(devCert, devKey)
	api.TLS = conf
	api.StartTLS()
	defer api.Close()
	resp, err := s.HTTPClient().Post(api.URL+"/metrics", "application/json", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if !bytes.Equal(<-got, head.DER()) {
		t.Error("the post did not present block #1")
	}
}

func TestOpenWithoutGenesisKey(t *testing.T) {
	_, err := Open(Config{Dir: t.TempDir(), StreamAuthURL: "https://127.0.0.1:1"})
	if err == nil || !strings.Contains(err.Error(), "ACTIVATE") {
		t.Fatalf("Open = %v, want the ACTIVATE-not-implemented error", err)
	}
}

func TestRoundTripRefusesPlainHTTP(t *testing.T) {
	h, _ := testHead(t)
	client := &http.Client{Transport: &signingTransport{head: h, base: &captureTransport{}}}
	_, err := client.Post("http://api.kubecost.io/metrics", "application/json", strings.NewReader("{}"))
	if err == nil || !strings.Contains(err.Error(), "only https") {
		t.Fatalf("Post over http = %v, want a refusal", err)
	}
}

func TestRoundTripSignsTheQueryAndEscapedPath(t *testing.T) {
	h, _ := testHead(t)
	head, _ := h.current()
	base := &captureTransport{}
	client := &http.Client{Transport: &signingTransport{head: h, base: base}}
	resp, err := client.Get("https://api.kubecost.io/a%2Fb?target=x")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	empty := sha512.Sum384(nil)
	good := streamsig.Fields{Method: "GET", Path: "/a%2Fb?target=x", BodyHash: empty[:], Host: "api.kubecost.io"}
	if err := streamsig.Verify(good, base.req.Header.Get(streamsig.Header), head.Cert.PublicKey); err != nil {
		t.Fatalf("Verify over the full target: %v", err)
	}
	for _, bad := range []string{"/a%2Fb?target=y", "/a/b?target=x", "/a%2Fb"} {
		f := good
		f.Path = bad
		if err := streamsig.Verify(f, base.req.Header.Get(streamsig.Header), head.Cert.PublicKey); err == nil {
			t.Errorf("Verify accepted a different target %q", bad)
		}
	}
}

func TestWritePrivateReplacesALooseKeyFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "recovery.key")
	if err := os.WriteFile(path, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writePrivate(path, []byte("new")); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("mode = %o, want 0600", info.Mode().Perm())
	}
	got, _ := os.ReadFile(path)
	if string(got) != "new" {
		t.Errorf("content = %q", got)
	}
	entries, _ := os.ReadDir(filepath.Dir(path))
	if len(entries) != 1 {
		t.Errorf("temp file left behind: %d entries", len(entries))
	}
}
