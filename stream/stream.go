package stream

import (
	"bytes"
	"crypto"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/kubecost/auth-chain/api"
	"github.com/kubecost/auth-chain/block"
	"github.com/kubecost/auth-chain/streamsig"
)

// TODO(design): FILE NAMES AND FORMAT OF THE GENESIS HANDOVER ARE A TESTBED
// CHOICE; THE DESIGN SAYS ONLY "HANDS THE BLOCK AND ITS KEY TO THE AGENT ONCE,
// AS INSTALL-TIME CONFIGURATION".
const (
	genesisCertFile  = "genesis.crt"
	genesisKeyFile   = "genesis.key"
	recoveryCertFile = "recovery.crt"
	recoveryKeyFile  = "recovery.key"
)

type Config struct {
	Dir           string // state directory
	StreamAuthURL string // TODO(design): HOW AN AGENT FINDS STREAMAUTH IS UNSPECIFIED
}

type Stream struct {
	cfg        Config
	head       holder
	transport  *http.Transport
	client     *http.Client
	nextOrigin []byte // the Origin bytes from the last EXTEND ack, for the rotation code (milestone 4)
}

// Open loads the stream from cfg.Dir and makes it ready to post. On the first
// run it performs the agent's first EXTEND: "The agent's first act is EXTEND,
// which retires #0 and deletes its key". "Approval never blocks the agent, only
// its requests. On every tier the agent's first act is EXTEND, before approval"
// so #1 and #1R carry the genesis Origin bytes, and "once the approval queue
// clears the stream, the next EXTEND acknowledgement and the status call return
// the completed string. The client copies those bytes into every block it
// mints (decided 2026-12-15)."
func Open(cfg Config) (*Stream, error) {
	s := &Stream{cfg: cfg}
	s.transport = &http.Transport{TLSClientConfig: s.head.tlsConfig()}
	s.client = &http.Client{Transport: &signingTransport{head: &s.head, base: s.transport}}

	keyPath := filepath.Join(cfg.Dir, genesisKeyFile)
	if _, err := os.Stat(keyPath); err != nil {
		if os.IsNotExist(err) {
			// TODO(design): A LATER RUN LOADS THE RECOVERY BLOCK AND ACTIVATES (MILESTONE 5)
			return nil, errors.New("stream: no genesis key; ACTIVATE on the recovery block is not implemented")
		}
		return nil, fmt.Errorf("failed to stat genesis key: %v", err.Error())
	}
	genesis, err := readMinted(filepath.Join(cfg.Dir, genesisCertFile), keyPath)
	if err != nil {
		return nil, fmt.Errorf("failed to read genesis: %v", err.Error())
	}
	if err := block.VerifyGenesis(genesis.Block); err != nil {
		return nil, fmt.Errorf("failed to verify genesis: %v", err.Error())
	}
	s.head.set(genesis.Block, genesis.Key)

	head, recovery, err := block.NewChildren(block.ChildParams{Parent: genesis.Block, ParentKey: genesis.Key, Origin: genesis.Block.RawOrigin()})
	if err != nil {
		return nil, fmt.Errorf("failed to mint children: %v", err.Error())
	}
	// "The client writes the new twin before sending EXTEND"
	if err := writeMinted(filepath.Join(cfg.Dir, recoveryCertFile), filepath.Join(cfg.Dir, recoveryKeyFile), recovery); err != nil {
		return nil, fmt.Errorf("failed to write recovery: %v", err.Error())
	}
	req := api.ExtendRequest{HeadHash: genesis.Block.Hash(), Head: head.Block.DER(), Recovery: recovery.Block.DER()}
	// TODO(design): THE PROOF IS EMPTY; ITS CONTENTS ARE UNSPECIFIED
	var resp api.ExtendResponse
	if err := s.call("/extend", req, &resp); err != nil {
		return nil, fmt.Errorf("failed to call extend: %v", err.Error())
	}
	s.nextOrigin = resp.Origin
	s.setHead(head.Block, head.Key)
	if err := os.Remove(keyPath); err != nil {
		return nil, fmt.Errorf("failed to delete genesis key: %v", err.Error())
	}
	return s, nil
}

// call posts v as JSON to streamauth over mTLS with the current head and
// decodes the reply into out.
func (s *Stream) call(path string, v any, out any) error {
	body, err := json.Marshal(v)
	if err != nil {
		return fmt.Errorf("failed to encode request: %v", err.Error())
	}
	resp, err := s.client.Post(s.cfg.StreamAuthURL+path, "application/json", bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("failed to post: %v", err.Error())
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("streamauth returned %d: %s", resp.StatusCode, bytes.TrimSpace(msg))
	}
	if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
		return fmt.Errorf("failed to decode reply: %v", err.Error())
	}
	return nil
}

func readMinted(certPath, keyPath string) (block.Minted, error) {
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		return block.Minted{}, fmt.Errorf("failed to read certificate: %v", err.Error())
	}
	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		return block.Minted{}, fmt.Errorf("failed to read key: %v", err.Error())
	}
	certDER, _ := pem.Decode(certPEM)
	keyDER, _ := pem.Decode(keyPEM)
	if certDER == nil || keyDER == nil {
		return block.Minted{}, errors.New("not PEM")
	}
	b, err := block.Parse(certDER.Bytes)
	if err != nil {
		return block.Minted{}, fmt.Errorf("failed to parse block: %v", err.Error())
	}
	key, err := x509.ParsePKCS8PrivateKey(keyDER.Bytes)
	if err != nil {
		return block.Minted{}, fmt.Errorf("failed to parse key: %v", err.Error())
	}
	signer, ok := key.(crypto.Signer)
	if !ok {
		return block.Minted{}, errors.New("key is not a signer")
	}
	return block.Minted{Block: b, Key: signer}, nil
}

// "the recovery key at 0600"
func writeMinted(certPath, keyPath string, m block.Minted) error {
	keyDER, err := x509.MarshalPKCS8PrivateKey(m.Key)
	if err != nil {
		return fmt.Errorf("failed to marshal key: %v", err.Error())
	}
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: m.Block.DER()}), 0o644); err != nil {
		return fmt.Errorf("failed to write certificate: %v", err.Error())
	}
	if err := writePrivate(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})); err != nil {
		return fmt.Errorf("failed to write key: %v", err.Error())
	}
	return nil
}

// writePrivate creates the file at 0600 and renames it into place, so an
// existing file's looser mode is never inherited.
func writePrivate(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return fmt.Errorf("failed to create temp file: %v", err.Error())
	}
	tmp := f.Name()
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		os.Remove(tmp)
		return fmt.Errorf("failed to chmod: %v", err.Error())
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		os.Remove(tmp)
		return fmt.Errorf("failed to write: %v", err.Error())
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("failed to close: %v", err.Error())
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("failed to rename: %v", err.Error())
	}
	return nil
}

// HTTPClient returns a client that presents the current head over mTLS and
// signs every request into the Stream-Sig header.
func (s *Stream) HTTPClient() *http.Client {
	return s.client
}

func (s *Stream) Close() error {
	// stop background rotation (later milestone)
	s.transport.CloseIdleConnections()
	return nil
}

// setHead installs a new head and drops pooled connections, which were
// authenticated with the old one.
func (s *Stream) setHead(b *block.Block, key crypto.Signer) {
	s.head.set(b, key)
	s.transport.CloseIdleConnections()
}

// holder is the current head and its key, swapped on rotation.
type holder struct {
	mu    sync.RWMutex
	block *block.Block
	key   crypto.Signer
}

func (h *holder) current() (*block.Block, crypto.Signer) {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.block, h.key
}

func (h *holder) set(b *block.Block, key crypto.Signer) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.block, h.key = b, key
}

// "root pinned in the agent library"
var devRootCAs = func() *x509.CertPool {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(devRootPEM)) {
		panic("stream: devRootPEM does not parse")
	}
	return pool
}()

// tlsConfig presents the current head on each new connection and trusts only
// the pinned root. "A TLS 1.3 mTLS handshake with the head certificate"
func (h *holder) tlsConfig() *tls.Config {
	return &tls.Config{
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			b, key := h.current()
			if b == nil {
				return nil, errors.New("stream: no head certificate yet")
			}
			return &tls.Certificate{Certificate: [][]byte{b.DER()}, PrivateKey: key}, nil
		},
		RootCAs:          devRootCAs,
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
	}
}

// signingTransport signs each request with the current head key before
// handing it to the mTLS transport.
type signingTransport struct {
	head *holder
	base http.RoundTripper
}

// RoundTrip signs the request with the current head key. "a `Stream-Sig`
// header signed with ML-DSA-65 over method, path, body hash, host, time and
// nonce"
func (t *signingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Scheme != "https" {
		if req.Body != nil {
			req.Body.Close()
		}
		return nil, fmt.Errorf("stream: refusing %s request; only https carries the mTLS handshake", req.URL.Scheme)
	}
	var body []byte
	if req.Body != nil && req.Body != http.NoBody {
		var err error
		body, err = io.ReadAll(req.Body)
		req.Body.Close()
		if err != nil {
			return nil, fmt.Errorf("failed to read body: %v", err.Error())
		}
	}
	// The transport must not modify the caller's request.
	req = req.Clone(req.Context())
	req.Body = io.NopCloser(bytes.NewReader(body))
	req.ContentLength = int64(len(body))

	_, key := t.head.current()
	if key == nil {
		return nil, errors.New("stream: no head key yet")
	}
	// Go leaves req.Host empty on a redirected request and sends URL.Host.
	host := req.Host
	if host == "" {
		host = req.URL.Host
	}
	bodyHash := sha512.Sum384(body)
	value, _, _, err := streamsig.Sign(streamsig.Fields{
		Method:   req.Method,
		Path:     req.URL.RequestURI(),
		BodyHash: bodyHash[:],
		Host:     host,
	}, key, time.Now())
	if err != nil {
		return nil, fmt.Errorf("failed to sign request: %v", err.Error())
	}
	req.Header.Set(streamsig.Header, value)
	return t.base.RoundTrip(req)
}
