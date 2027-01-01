package devtls

import (
	"crypto/tls"
	"strings"
	"testing"
)

func TestServerConfig(t *testing.T) {
	conf, err := ServerConfig("../../testdata/dev-server.crt", "../../testdata/dev-server.key")
	if err != nil {
		t.Fatal(err)
	}
	if len(conf.Certificates) != 1 {
		t.Errorf("got %d certificates, want 1", len(conf.Certificates))
	}
	if conf.ClientAuth != tls.RequireAnyClientCert {
		t.Errorf("ClientAuth = %v, want RequireAnyClientCert", conf.ClientAuth)
	}
	if conf.MinVersion != tls.VersionTLS13 {
		t.Errorf("MinVersion = %x, want TLS 1.3", conf.MinVersion)
	}
	if len(conf.CurvePreferences) != 1 || conf.CurvePreferences[0] != tls.X25519MLKEM768 {
		t.Errorf("CurvePreferences = %v, want X25519MLKEM768 only", conf.CurvePreferences)
	}

	_, err = ServerConfig("../../testdata/dev-server.crt", "../../testdata/missing.key")
	if err == nil || !strings.HasPrefix(err.Error(), "failed to load key pair") {
		t.Fatalf("missing key: err = %v", err)
	}
}
