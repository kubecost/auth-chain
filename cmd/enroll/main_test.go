package main

import (
	"encoding/pem"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/kubecost/auth-chain/block"
	"github.com/kubecost/auth-chain/internal/devtls"
	"github.com/kubecost/auth-chain/streamauth"
)

const (
	devCert = "../../testdata/dev-server.crt"
	devKey  = "../../testdata/dev-server.key"
)

// TestEnrollWritesGenesisFiles needs a loopback port.
func TestEnrollWritesGenesisFiles(t *testing.T) {
	conf, err := devtls.ServerConfig(devCert, devKey)
	if err != nil {
		t.Fatal(err)
	}
	sa := httptest.NewUnstartedServer(streamauth.New().Handler())
	sa.TLS = conf
	sa.StartTLS()
	defer sa.Close()

	dir := filepath.Join(t.TempDir(), "state")
	if err := run(dir, "kubecost.io", "acme-7f3a", "prod-east-01", "alex@example.com", sa.URL, devCert, devKey); err != nil {
		t.Fatalf("run: %v", err)
	}

	info, err := os.Stat(filepath.Join(dir, genesisKeyFile))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("genesis.key mode = %o, want 0600", info.Mode().Perm())
	}
	certPEM, err := os.ReadFile(filepath.Join(dir, genesisCertFile))
	if err != nil {
		t.Fatal(err)
	}
	der, _ := pem.Decode(certPEM)
	if der == nil || der.Type != "CERTIFICATE" {
		t.Fatal("genesis.crt is not a PEM certificate")
	}
	g, err := block.Parse(der.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if err := block.VerifyGenesis(g); err != nil {
		t.Fatalf("VerifyGenesis: %v", err)
	}
	if g.ID.Tenant != "acme-7f3a" || g.ID.Agent != "prod-east-01" || g.Origin.IssuedBy != "alex@example.com" || g.Origin.Approved() {
		t.Errorf("genesis = %+v / %+v", g.ID, g.Origin)
	}
}
