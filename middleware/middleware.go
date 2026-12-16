package middleware

import (
	"bytes"
	"context"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"

	"github.com/kubecost/auth-chain/api"
	"github.com/kubecost/auth-chain/streamsig"
)

const (
	maxBody       = 8 << 20
	verifyTimeout = 5 * time.Second
)

// "Thin middleware in every API that accepts agents: it does the mTLS
// handshake and calls the service. APIs stay stateless and never write to the
// ledger."
type Config struct {
	StreamAuthURL string // TODO(design): HOW AN API FINDS STREAMAUTH IS UNSPECIFIED
	// TODO(design): HOW AN API AUTHENTICATES TO STREAMAUTH IS UNSPECIFIED. THE
	// TESTBED PRESENTS THE DEV SERVER CERTIFICATE AND PINS IT AS THE ROOT.
	CertFile string
	KeyFile  string
}

type Middleware struct {
	cfg    Config
	client *http.Client
}

func New(cfg Config) (*Middleware, error) {
	pair, err := tls.LoadX509KeyPair(cfg.CertFile, cfg.KeyFile)
	if err != nil {
		return nil, fmt.Errorf("failed to load key pair: %v", err.Error())
	}
	rootPEM, err := os.ReadFile(cfg.CertFile)
	if err != nil {
		return nil, fmt.Errorf("failed to read root: %v", err.Error())
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(rootPEM) {
		return nil, fmt.Errorf("failed to parse root certificate")
	}
	return &Middleware{cfg: cfg, client: &http.Client{Timeout: verifyTimeout, Transport: &http.Transport{TLSClientConfig: &tls.Config{
		Certificates:     []tls.Certificate{pair},
		RootCAs:          roots,
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
	}}}}, nil
}

// Wrap verifies each request through streamauth before calling next. "The
// API's middleware takes the certificate from the handshake and the header
// and asks the streamauth service to verify."
func (m *Middleware) Wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// "L4 passthrough in front of every API and in front of streamauth.
		// Cloud load balancers cannot terminate ML-DSA client authentication,
		// so the Go listener terminates TLS itself" (decided 2026-12-15).
		if r.TLS == nil || len(r.TLS.PeerCertificates) != 1 {
			http.Error(w, "client certificate required", http.StatusUnauthorized)
			return
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, maxBody+1))
		if err != nil {
			http.Error(w, fmt.Sprintf("failed to read body: %v", err.Error()), http.StatusBadRequest)
			return
		}
		if len(body) > maxBody {
			http.Error(w, "body too large", http.StatusRequestEntityTooLarge)
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		bodyHash := sha512.Sum384(body)

		resp, err := m.verify(r.Context(), api.VerifyRequest{
			Certificate: r.TLS.PeerCertificates[0].Raw,
			Header:      r.Header.Get(streamsig.Header),
			Method:      r.Method,
			Path:        r.URL.RequestURI(),
			Host:        r.Host,
			BodyHash:    bodyHash[:],
		})
		if err != nil {
			http.Error(w, fmt.Sprintf("failed to verify: %v", err.Error()), http.StatusBadGateway)
			return
		}
		// "Three outcomes. Head allows. ... is a suspected fork: halt and alert.
		// ... is a 401."
		// TODO(design): THE HTTP STATUS FOR A FORK IS UNSPECIFIED; THE TESTBED USES 401
		if resp.Outcome != api.OutcomeAllow {
			http.Error(w, string(resp.Outcome), http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r.WithContext(withIdentity(r.Context(), resp)))
	})
}

func (m *Middleware) verify(ctx context.Context, req api.VerifyRequest) (api.VerifyResponse, error) {
	body, err := json.Marshal(req)
	if err != nil {
		return api.VerifyResponse{}, fmt.Errorf("failed to encode request: %v", err.Error())
	}

	hr, err := http.NewRequestWithContext(ctx, http.MethodPost, m.cfg.StreamAuthURL+"/verify", bytes.NewReader(body))
	if err != nil {
		return api.VerifyResponse{}, fmt.Errorf("failed to build request: %v", err.Error())
	}

	hr.Header.Set("Content-Type", "application/json")

	resp, err := m.client.Do(hr)
	if err != nil {
		return api.VerifyResponse{}, fmt.Errorf("failed to post: %v", err.Error())
	}

	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return api.VerifyResponse{}, fmt.Errorf("streamauth returned %d: %s", resp.StatusCode, bytes.TrimSpace(msg))
	}

	var out api.VerifyResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return api.VerifyResponse{}, fmt.Errorf("failed to decode reply: %v", err.Error())
	}

	return out, nil
}

// "Handlers take the tenant from here and from nowhere else."
type Identity struct {
	Tenant string
	Agent  string
	Tier   string
	Issuer string
}

type identityKey struct{}

func withIdentity(ctx context.Context, resp api.VerifyResponse) context.Context {
	return context.WithValue(ctx, identityKey{}, Identity{resp.Tenant, resp.Agent, resp.Tier, resp.Issuer})
}

// IdentityFrom returns the verified identity, or false if the request did not
// pass through Wrap.
func IdentityFrom(ctx context.Context) (Identity, bool) {
	id, ok := ctx.Value(identityKey{}).(Identity)
	return id, ok
}
