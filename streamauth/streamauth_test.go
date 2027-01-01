package streamauth

import (
	"bytes"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/kubecost/auth-chain/api"
	"github.com/kubecost/auth-chain/block"
	"github.com/kubecost/auth-chain/streamsig"
)

var testGenesisRequest = api.GenesisRequest{
	TrustDomain: "kubecost.io",
	Tenant:      "acme-7f3a",
	Agent:       "prod-east-01",
	Bootstrap:   string(block.BootstrapToken),
	TokenFP:     block.TokenFingerprint([]byte("enrollment-token")),
	IssuedBy:    "alex@example.com",
}

// post sends v as JSON to path on s and decodes the reply into out when the
// status is 200.
func post(t *testing.T, s *Server, path string, v any, out any) *httptest.ResponseRecorder {
	t.Helper()
	body, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, path, bytes.NewReader(body)))
	if rec.Code == http.StatusOK && out != nil {
		if err := json.NewDecoder(rec.Body).Decode(out); err != nil {
			t.Fatalf("decode %s reply: %v", path, err)
		}
	}
	return rec
}

func TestGenesisReturnsOriginAndStreamID(t *testing.T) {
	s := New()
	var resp api.GenesisResponse
	if rec := post(t, s, "/genesis", testGenesisRequest, &resp); rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	if !strings.HasPrefix(resp.StreamID, "st_") {
		t.Errorf("stream id = %q", resp.StreamID)
	}

	id := block.SPIFFEID{TrustDomain: "kubecost.io", Tenant: "acme-7f3a", Agent: "prod-east-01"}
	g, err := block.NewGenesis(block.GenesisParams{ID: id, StreamID: resp.StreamID, Origin: resp.Origin})
	if err != nil {
		t.Fatalf("NewGenesis from the reply: %v", err)
	}
	if err := block.VerifyGenesis(g.Block); err != nil {
		t.Fatalf("VerifyGenesis: %v", err)
	}
	o := g.Block.Origin
	if o.Bootstrap != block.BootstrapToken || !bytes.Equal(o.TokenFP, testGenesisRequest.TokenFP) || o.IssuedBy != "alex@example.com" {
		t.Errorf("Origin = %+v", o)
	}
	if o.Approved() {
		t.Error("genesis Origin carries approval fields")
	}
}

func TestGenesisRejectsBadRequests(t *testing.T) {
	s := New()
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/genesis", strings.NewReader("{")))
	if rec.Code != http.StatusBadRequest {
		t.Errorf("malformed body: status %d", rec.Code)
	}

	cases := map[string]func(*api.GenesisRequest){
		"invalid trust domain": func(r *api.GenesisRequest) { r.TrustDomain = "Kubecost.io" },
		"empty issuer":         func(r *api.GenesisRequest) { r.IssuedBy = "" },
		"short token_fp":       func(r *api.GenesisRequest) { r.TokenFP = r.TokenFP[:4] },
	}
	for name, edit := range cases {
		req := testGenesisRequest
		edit(&req)
		if rec := post(t, s, "/genesis", req, nil); rec.Code != http.StatusBadRequest {
			t.Errorf("%s: status %d", name, rec.Code)
		}
	}
}

// TestStatusCompletesTheOrigin
// "Stream status after genesis: `active` on W3ID and on workload identity with
// the queue off; `pending` on the token tier and on workload identity with the
// queue on." After genesis, status is pending with the unapproved Origin; after
// a valid EXTEND it is active with the completed Origin.
func TestStatusCompletesTheOrigin(t *testing.T) {
	s := New()
	e := enroll(t, s)
	streamID := e.genesis.Block.Stream.ID

	var st api.StatusResponse
	if rec := post(t, s, "/status", api.StatusRequest{StreamID: streamID}, &st); rec.Code != http.StatusOK {
		t.Fatalf("status: %d: %s", rec.Code, rec.Body)
	}
	if st.Status != "pending" {
		t.Errorf("status before EXTEND = %q, want pending", st.Status)
	}
	if !bytes.Equal(st.Origin, e.genesis.Block.RawOrigin()) {
		t.Error("status before EXTEND returned other bytes than genesis")
	}

	before := time.Now()
	req := api.ExtendRequest{HeadHash: e.genesis.Block.Hash(), Head: e.head.Block.DER(), Recovery: e.recovery.Block.DER()}
	if rec := postAs(t, s, e.genesis.Block.Cert, req); rec.Code != http.StatusOK {
		t.Fatalf("extend: %d: %s", rec.Code, rec.Body)
	}
	if rec := post(t, s, "/status", api.StatusRequest{StreamID: streamID}, &st); rec.Code != http.StatusOK {
		t.Fatalf("status: %d: %s", rec.Code, rec.Body)
	}
	if st.Status != "active" {
		t.Errorf("status after EXTEND = %q, want active", st.Status)
	}
	o := decodedOrigin(t, e, st.Origin)
	if o.ApprovedBy != "testbed" || o.ApprovedAt.Before(before.Truncate(time.Second)) {
		t.Errorf("approval = %q at %v", o.ApprovedBy, o.ApprovedAt)
	}
	g := e.genesis.Block.Origin
	if o.Bootstrap != g.Bootstrap || !bytes.Equal(o.TokenFP, g.TokenFP) || o.IssuedBy != g.IssuedBy {
		t.Error("approval changed a non-approval Origin field")
	}
}

func TestStatusRejectsUnknownStream(t *testing.T) {
	s := New()
	if rec := post(t, s, "/status", api.StatusRequest{StreamID: "st_nope"}, nil); rec.Code != http.StatusNotFound {
		t.Errorf("status %d, want 404", rec.Code)
	}
}

// enrolled runs genesis against s and mints block #0 and the children #1 and
// #1R with the genesis Origin, as enroll and the client's first run would.
// "On every tier the agent's first act is EXTEND, before approval"
type enrolled struct {
	genesis        block.Minted
	head, recovery block.Minted
}

func enroll(t *testing.T, s *Server) enrolled {
	t.Helper()
	var gen api.GenesisResponse
	if rec := post(t, s, "/genesis", testGenesisRequest, &gen); rec.Code != http.StatusOK {
		t.Fatalf("genesis: %d", rec.Code)
	}
	id := block.SPIFFEID{TrustDomain: "kubecost.io", Tenant: "acme-7f3a", Agent: "prod-east-01"}
	g, err := block.NewGenesis(block.GenesisParams{ID: id, StreamID: gen.StreamID, Origin: gen.Origin})
	if err != nil {
		t.Fatal(err)
	}
	head, recovery, err := block.NewChildren(block.ChildParams{Parent: g.Block, ParentKey: g.Key, Origin: gen.Origin})
	if err != nil {
		t.Fatal(err)
	}
	return enrolled{genesis: g, head: head, recovery: recovery}
}

// decodedOrigin reads Origin bytes streamauth returned the way the client's
// later blocks will carry them: minted into a child of the genesis and parsed.
func decodedOrigin(t *testing.T, e enrolled, raw []byte) block.Origin {
	t.Helper()
	head, _, err := block.NewChildren(block.ChildParams{Parent: e.genesis.Block, ParentKey: e.genesis.Key, Origin: raw})
	if err != nil {
		t.Fatalf("NewChildren with the returned Origin: %v", err)
	}
	return head.Block.Origin
}

// postAs sends an EXTEND with presented as the handshake certificate, as the
// mTLS listener would set it.
func postAs(t *testing.T, s *Server, presented *x509.Certificate, req api.ExtendRequest) *httptest.ResponseRecorder {
	t.Helper()
	body, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodPost, "/extend", bytes.NewReader(body))
	if presented != nil {
		r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{presented}}
	}
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, r)
	return rec
}

// TestExtendAcceptsValidChildren
// Through the enroll helper, runs the whole sequence a real client goes through before its first post:
// 1. POST /genesis to the handler, getting a stream id and the Origin bytes (the approval fields are empty).
// 2. block.NewGenesis with the genesis bytes, standing in for cmd/enroll.
// 3. block.NewChildren with the same genesis bytes, standing in for the client's first run.
// 4. POST /extend, presenting the genesis certificate, with #1 and #1R in the body.
// 5. The ack carries the completed Origin: "the next EXTEND acknowledgement and
// the status call return the completed string."
func TestExtendAcceptsValidChildren(t *testing.T) {
	s := New()
	e := enroll(t, s)
	req := api.ExtendRequest{HeadHash: e.genesis.Block.Hash(), Head: e.head.Block.DER(), Recovery: e.recovery.Block.DER()}
	rec := postAs(t, s, e.genesis.Block.Cert, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	var resp api.ExtendResponse
	if err := json.NewDecoder(rec.Body).Decode(&resp); err != nil {
		t.Fatalf("decode ack: %v", err)
	}
	o := decodedOrigin(t, e, resp.Origin)
	g := e.genesis.Block.Origin
	if o.ApprovedBy != "testbed" || o.Bootstrap != g.Bootstrap || !bytes.Equal(o.TokenFP, g.TokenFP) || o.IssuedBy != g.IssuedBy {
		t.Errorf("ack Origin = %+v, want approved by testbed with the genesis bootstrap, token_fp and issued_by", o)
	}
}

func TestExtendRejectsBadRequests(t *testing.T) {
	s := New()
	e := enroll(t, s)
	other := enroll(t, s)
	good := api.ExtendRequest{HeadHash: e.genesis.Block.Hash(), Head: e.head.Block.DER(), Recovery: e.recovery.Block.DER()}

	if rec := postAs(t, s, nil, good); rec.Code != http.StatusUnauthorized {
		t.Errorf("no client certificate: status %d, want 401", rec.Code)
	}

	cases := map[string]api.ExtendRequest{
		"head hash of another certificate": {HeadHash: e.head.Block.Hash(), Head: good.Head, Recovery: good.Recovery},
		"children of a different genesis":  {HeadHash: good.HeadHash, Head: other.head.Block.DER(), Recovery: other.recovery.Block.DER()},
		"two heads":                        {HeadHash: good.HeadHash, Head: good.Head, Recovery: good.Head},
	}
	for name, req := range cases {
		if rec := postAs(t, s, e.genesis.Block.Cert, req); rec.Code != http.StatusBadRequest {
			t.Errorf("%s: status %d, want 400", name, rec.Code)
		}
	}
}

// signedVerifyRequest signs a POST /metrics with block #1's key and returns
// what the middleware would forward.
func signedVerifyRequest(t *testing.T, e enrolled) api.VerifyRequest {
	t.Helper()
	bodyHash := sha512.Sum384([]byte(`{"cpu":0.5}`))
	f := streamsig.Fields{Method: "POST", Path: "/metrics", BodyHash: bodyHash[:], Host: "api.kubecost.io"}
	value, _, _, err := streamsig.Sign(f, e.head.Key, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return api.VerifyRequest{
		Certificate: e.head.Block.DER(), Header: value,
		Method: f.Method, Path: f.Path, Host: f.Host, BodyHash: f.BodyHash,
	}
}

func TestVerifyAllowsASignedRequest(t *testing.T) {
	s := New()
	e := enroll(t, s)
	var resp api.VerifyResponse
	if rec := post(t, s, "/verify", signedVerifyRequest(t, e), &resp); rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	want := api.VerifyResponse{Outcome: api.OutcomeAllow, Tenant: "acme-7f3a", Agent: "prod-east-01", Tier: "token", Issuer: "alex@example.com"}
	if resp != want {
		t.Fatalf("response = %+v, want %+v", resp, want)
	}
}

func TestVerifyRejects(t *testing.T) {
	s := New()
	e := enroll(t, s)
	good := signedVerifyRequest(t, e)

	changedPath := good
	changedPath.Path = "/other"
	notABlock := good
	notABlock.Certificate = []byte("not a certificate")
	for name, req := range map[string]api.VerifyRequest{"changed path": changedPath, "not a block": notABlock} {
		var resp api.VerifyResponse
		if rec := post(t, s, "/verify", req, &resp); rec.Code != http.StatusOK {
			t.Fatalf("%s: status %d", name, rec.Code)
		}
		if resp.Outcome != api.OutcomeReject || resp.Tenant != "" {
			t.Errorf("%s: response = %+v, want a bare reject", name, resp)
		}
	}

	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/verify", strings.NewReader("{")))
	if rec.Code != http.StatusBadRequest {
		t.Errorf("malformed body: status %d, want 400", rec.Code)
	}
}
