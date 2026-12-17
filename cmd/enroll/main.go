// enroll stands in for CI/CD or the operator: it writes block #0 and its key.
//
// "Enrollment token. CI/CD or an operator mints #0 and hands the block and
// its key to the agent once, as install-time configuration."
package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"

	"github.com/kubecost/auth-chain/api"
	"github.com/kubecost/auth-chain/block"
)

// TODO(design): FILE NAMES AND FORMAT OF THE GENESIS HANDOVER ARE A TESTBED
// CHOICE. THESE MUST MATCH WHAT stream.Open READS.
const (
	genesisCertFile = "genesis.crt"
	genesisKeyFile  = "genesis.key"
)

func main() {
	dir := flag.String("dir", "", "client state directory to write genesis.crt and genesis.key into")
	trustDomain := flag.String("trust-domain", "kubecost.io", "SPIFFE trust domain")
	tenant := flag.String("tenant", "acme-7f3a", "tenant id")
	agent := flag.String("agent", "prod-east-01", "agent id")
	issuedBy := flag.String("issued-by", "alex@example.com", "Origin issued_by")
	streamAuth := flag.String("streamauth", "https://127.0.0.1:8444", "streamauth base URL")
	cert := flag.String("cert", "testdata/dev-server.crt", "certificate enroll presents to streamauth")
	key := flag.String("key", "testdata/dev-server.key", "its private key")
	flag.Parse()
	if *dir == "" {
		log.Fatal("enroll: -dir is required")
	}
	if err := run(*dir, *trustDomain, *tenant, *agent, *issuedBy, *streamAuth, *cert, *key); err != nil {
		log.Fatalf("enroll: %v", err)
	}
}

func run(dir, trustDomain, tenant, agent, issuedBy, streamAuth, certFile, keyFile string) error {
	id := block.SPIFFEID{TrustDomain: trustDomain, Tenant: tenant, Agent: agent}
	if err := id.Validate(); err != nil {
		return fmt.Errorf("failed to validate identity: %v", err.Error())
	}
	// TODO(design): THE ENROLLMENT TOKEN ITSELF IS A FIXED PLACEHOLDER HERE
	req := api.GenesisRequest{
		TrustDomain: trustDomain, Tenant: tenant, Agent: agent,
		Bootstrap: string(block.BootstrapToken),
		TokenFP:   block.TokenFingerprint([]byte("testbed-enrollment-token")),
		IssuedBy:  issuedBy,
	}
	client, err := streamAuthClient(certFile, keyFile)
	if err != nil {
		return fmt.Errorf("failed to build streamauth client: %v", err.Error())
	}
	var resp api.GenesisResponse
	if err := postJSON(client, streamAuth+"/genesis", req, &resp); err != nil {
		return fmt.Errorf("failed to call genesis: %v", err.Error())
	}
	genesis, err := block.NewGenesis(block.GenesisParams{ID: id, StreamID: resp.StreamID, Origin: resp.Origin})
	if err != nil {
		return fmt.Errorf("failed to mint genesis: %v", err.Error())
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("failed to create dir: %v", err.Error())
	}
	if err := writeGenesis(dir, genesis); err != nil {
		return fmt.Errorf("failed to write genesis: %v", err.Error())
	}
	log.Printf("enroll: stream %s for %s written to %s", resp.StreamID, id, dir)
	return nil
}

func writeGenesis(dir string, g block.Minted) error {
	keyDER, err := x509.MarshalPKCS8PrivateKey(g.Key)
	if err != nil {
		return fmt.Errorf("failed to marshal key: %v", err.Error())
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: g.Block.DER()})
	if err := os.WriteFile(filepath.Join(dir, genesisCertFile), certPEM, 0o644); err != nil {
		return fmt.Errorf("failed to write certificate: %v", err.Error())
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	if err := writePrivate(filepath.Join(dir, genesisKeyFile), keyPEM); err != nil {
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

// TODO(design): HOW AN OPERATOR AUTHENTICATES TO STREAMAUTH IS UNSPECIFIED. THE
// TESTBED PRESENTS THE DEV SERVER CERTIFICATE, WHICH THE LISTENER ACCEPTS
// WITHOUT CHECKING, AND PINS THE SAME CERTIFICATE AS THE ROOT.
func streamAuthClient(certFile, keyFile string) (*http.Client, error) {
	pair, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("failed to load key pair: %v", err.Error())
	}
	rootPEM, err := os.ReadFile(certFile)
	if err != nil {
		return nil, fmt.Errorf("failed to read root: %v", err.Error())
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(rootPEM) {
		return nil, fmt.Errorf("failed to parse root certificate")
	}
	return &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{
		Certificates:     []tls.Certificate{pair},
		RootCAs:          roots,
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
	}}}, nil
}

func postJSON(client *http.Client, url string, v any, out any) error {
	body, err := json.Marshal(v)
	if err != nil {
		return fmt.Errorf("failed to encode request: %v", err.Error())
	}
	resp, err := client.Post(url, "application/json", bytes.NewReader(body))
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
