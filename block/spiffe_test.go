package block

import (
	"strings"
	"testing"
)

func TestSPIFFEIDValidate(t *testing.T) {
	ok := SPIFFEID{TrustDomain: "kubecost.io", Tenant: "acme-7f3a", Agent: "prod-east-01"}
	if err := ok.Validate(); err != nil {
		t.Fatalf("design example rejected: %v", err)
	}
	if got, want := ok.String(), "spiffe://kubecost.io/acme-7f3a/prod-east-01"; got != want {
		t.Fatalf("String = %q, want %q", got, want)
	}
	bad := []SPIFFEID{
		{TrustDomain: "Kubecost.io", Tenant: "t", Agent: "a"},     // uppercase trust domain
		{TrustDomain: "kubecost.io:443", Tenant: "t", Agent: "a"}, // port
		{TrustDomain: "u@kubecost.io", Tenant: "t", Agent: "a"},   // userinfo
		{TrustDomain: "", Tenant: "t", Agent: "a"},                // empty
		{TrustDomain: strings.Repeat("a", 256), Tenant: "t", Agent: "a"},
		{TrustDomain: "kubecost.io", Tenant: "", Agent: "a"},      // empty segment
		{TrustDomain: "kubecost.io", Tenant: "..", Agent: "a"},    // dot-dot
		{TrustDomain: "kubecost.io", Tenant: "t", Agent: "a/b"},   // extra segment
		{TrustDomain: "kubecost.io", Tenant: "t", Agent: "a%20b"}, // percent-encoding
		{TrustDomain: "kubecost.io", Tenant: "t", Agent: "a?q=1"}, // query
		{TrustDomain: "kubecost.io", Tenant: "t", Agent: strings.Repeat("a", 2048)},
	}
	for _, id := range bad {
		if err := id.Validate(); err == nil {
			t.Errorf("Validate accepted %q", id)
		}
	}
}

func TestParseSPIFFEIDNeedsExactlyTwoSegments(t *testing.T) {
	for _, s := range []string{
		"spiffe://kubecost.io/acme",
		"spiffe://kubecost.io/acme/agent/extra",
		"spiffe://kubecost.io/acme/agent/",
		"https://kubecost.io/acme/agent",
		"spiffe://kubecost.io/acme/agent#frag",
	} {
		if _, err := parseSPIFFEID(s); err == nil {
			t.Errorf("parseSPIFFEID(%q) accepted", s)
		}
	}
	if _, err := parseSPIFFEID("spiffe://kubecost.io/acme-7f3a/prod-east-01"); err != nil {
		t.Fatal(err)
	}
}
