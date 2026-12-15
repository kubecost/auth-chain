package streamauth

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/kubecost/auth-chain/api"
	"github.com/kubecost/auth-chain/block"
	"github.com/kubecost/auth-chain/streamsig"
)

// Server is the testbed streamauth: genesis and status compose Origin and
// approve at once, EXTEND acknowledges after structural checks, verify checks
// the signature. No ledger, no approval queue, no intrusion signals yet.
type Server struct {
	mux *http.ServeMux

	mu      sync.Mutex
	origins map[string]block.Origin // stream id -> the Origin genesis composed
}

func New() *Server {
	s := &Server{mux: http.NewServeMux(), origins: map[string]block.Origin{}}
	s.mux.HandleFunc("POST /genesis", s.handleGenesis)
	s.mux.HandleFunc("POST /status", s.handleStatus)
	s.mux.HandleFunc("POST /extend", s.handleExtend)
	s.mux.HandleFunc("POST /verify", s.handleVerify)
	return s
}

func (s *Server) Handler() http.Handler { return s.mux }

// "streamauth is the only author of Origin." The genesis reply "returns the
// canonical Origin string: complete for W3ID, which is auto-approved; without
// the approval fields on the other tiers."
func (s *Server) handleGenesis(w http.ResponseWriter, r *http.Request) {
	var req api.GenesisRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, fmt.Sprintf("failed to decode request: %v", err.Error()), http.StatusBadRequest)
		return
	}
	id := block.SPIFFEID{TrustDomain: req.TrustDomain, Tenant: req.Tenant, Agent: req.Agent}
	if err := id.Validate(); err != nil {
		http.Error(w, fmt.Sprintf("failed to validate identity: %v", err.Error()), http.StatusBadRequest)
		return
	}
	// TODO(design): H7, ONE LIVE STREAM PER IDENTITY, IS NOT CHECKED UNTIL THE LEDGER EXISTS
	origin := block.Origin{Bootstrap: block.Bootstrap(req.Bootstrap), TokenFP: req.TokenFP, IssuedBy: req.IssuedBy}
	encoded, err := origin.Encode()
	if err != nil {
		http.Error(w, fmt.Sprintf("failed to encode Origin: %v", err.Error()), http.StatusBadRequest)
		return
	}
	streamID, err := newStreamID()
	if err != nil {
		http.Error(w, fmt.Sprintf("failed to generate stream id: %v", err.Error()), http.StatusInternalServerError)
		return
	}
	s.mu.Lock()
	s.origins[streamID] = origin
	s.mu.Unlock()
	writeJSON(w, api.GenesisResponse{StreamID: streamID, Origin: encoded})
}

// TODO(design): THE STREAM ID FORMAT IS UNSPECIFIED; THE DIAGRAMS SHOW "st_7Q2k9"
func newStreamID() (string, error) {
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("failed to read random bytes: %v", err.Error())
	}
	return "st_" + base64.RawURLEncoding.EncodeToString(b), nil
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(v); err != nil {
		http.Error(w, fmt.Sprintf("failed to encode response: %v", err.Error()), http.StatusInternalServerError)
	}
}

// "A status call returns the completed string once the approval queue clears
// the stream."
func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	var req api.StatusRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, fmt.Sprintf("failed to decode request: %v", err.Error()), http.StatusBadRequest)
		return
	}
	s.mu.Lock()
	origin, ok := s.origins[req.StreamID]
	s.mu.Unlock()
	if !ok {
		http.Error(w, "unknown stream", http.StatusNotFound)
		return
	}
	// TODO(design): APPROVAL IS FABRICATED HERE; THE REAL SOURCE IS THE APPROVAL QUEUE
	origin.ApprovedBy = "testbed"
	origin.ApprovedAt = time.Now()
	encoded, err := origin.Encode()
	if err != nil {
		http.Error(w, fmt.Sprintf("failed to encode Origin: %v", err.Error()), http.StatusInternalServerError)
		return
	}
	writeJSON(w, api.StatusResponse{Status: "active", Origin: encoded})
}

// "The parent signs both children and the client sends both in one EXTEND."
// The parent is the certificate the client presented in the mTLS handshake.
func (s *Server) handleExtend(w http.ResponseWriter, r *http.Request) {
	if r.TLS == nil || len(r.TLS.PeerCertificates) != 1 {
		http.Error(w, "exactly one client certificate is required", http.StatusUnauthorized)
		return
	}
	parent, err := block.Parse(r.TLS.PeerCertificates[0].Raw)
	if err != nil {
		http.Error(w, fmt.Sprintf("failed to parse client certificate: %v", err.Error()), http.StatusUnauthorized)
		return
	}
	var req api.ExtendRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, fmt.Sprintf("failed to decode request: %v", err.Error()), http.StatusBadRequest)
		return
	}
	if !bytes.Equal(req.HeadHash, parent.Hash()) {
		http.Error(w, "head hash does not match the presented certificate", http.StatusBadRequest)
		return
	}
	head, err := block.Parse(req.Head)
	if err != nil {
		http.Error(w, fmt.Sprintf("failed to parse head: %v", err.Error()), http.StatusBadRequest)
		return
	}
	recovery, err := block.Parse(req.Recovery)
	if err != nil {
		http.Error(w, fmt.Sprintf("failed to parse recovery: %v", err.Error()), http.StatusBadRequest)
		return
	}
	if err := block.VerifyChild(parent, head); err != nil {
		http.Error(w, fmt.Sprintf("failed to verify head: %v", err.Error()), http.StatusBadRequest)
		return
	}
	if err := block.VerifyChild(parent, recovery); err != nil {
		http.Error(w, fmt.Sprintf("failed to verify recovery: %v", err.Error()), http.StatusBadRequest)
		return
	}
	if err := block.VerifyPair(head, recovery); err != nil {
		http.Error(w, fmt.Sprintf("failed to verify pair: %v", err.Error()), http.StatusBadRequest)
		return
	}
	// TODO(design): THE PROOF IS NOT CHECKED; ITS CONTENTS ARE UNSPECIFIED
	// No ledger yet: the head is not stored, so H1 (fork) and the retry rule are not
	// checked, and the parent is not retired.
	writeJSON(w, api.ExtendResponse{})
}

// "The service hashes the certificate, looks the hash up, gates on stream
// status (`halted` refuses every call, `held` still serves requests, `stale`
// only notifies), verifies the signature, time and nonce, and decides on the
// certificate's state."
//
// The outcome travels in the body; a non-200 status means the call itself
// failed, not that the request was refused.
func (s *Server) handleVerify(w http.ResponseWriter, r *http.Request) {
	var req api.VerifyRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, fmt.Sprintf("failed to decode request: %v", err.Error()), http.StatusBadRequest)
		return
	}
	b, err := block.Parse(req.Certificate)
	if err != nil {
		writeJSON(w, api.VerifyResponse{Outcome: api.OutcomeReject})
		return
	}
	// No ledger yet: the hash lookup, the status gate, the nonce set and the
	// clock window are not checked, so "fork" is never returned.
	f := streamsig.Fields{Method: req.Method, Path: req.Path, BodyHash: req.BodyHash, Host: req.Host}
	if err := streamsig.Verify(f, req.Header, b.Cert.PublicKey); err != nil {
		writeJSON(w, api.VerifyResponse{Outcome: api.OutcomeReject})
		return
	}
	writeJSON(w, api.VerifyResponse{
		Outcome: api.OutcomeAllow,
		Tenant:  b.ID.Tenant,
		Agent:   b.ID.Agent,
		Tier:    string(b.Origin.Bootstrap),
		Issuer:  b.Origin.IssuedBy,
	})
}
