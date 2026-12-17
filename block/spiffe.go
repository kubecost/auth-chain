package block

import (
	"errors"
	"fmt"
	"strings"
)

// "spiffe://<trust-domain>/<tenant-id>/<agent-id>", identical on every block
// of a stream.
type SPIFFEID struct {
	TrustDomain string
	Tenant      string
	Agent       string
}

func (id SPIFFEID) String() string {
	return "spiffe://" + id.TrustDomain + "/" + id.Tenant + "/" + id.Agent
}

// Validate applies the SPIFFE-ID §2 rules from the design's conformance table.
func (id SPIFFEID) Validate() error {
	if id.TrustDomain == "" || len(id.TrustDomain) > 255 {
		return fmt.Errorf("block: trust domain must be 1 to 255 bytes, got %d", len(id.TrustDomain))
	}
	for i := 0; i < len(id.TrustDomain); i++ {
		if !isTrustDomainChar(id.TrustDomain[i]) {
			return fmt.Errorf("block: trust domain %q has a character outside [a-z0-9.-_]", id.TrustDomain)
		}
	}
	for _, seg := range []string{id.Tenant, id.Agent} {
		if seg == "" || seg == "." || seg == ".." {
			return fmt.Errorf("block: path segment %q is empty, \".\" or \"..\"", seg)
		}
		for i := 0; i < len(seg); i++ {
			if !isPathChar(seg[i]) {
				return fmt.Errorf("block: path segment %q has a character outside [a-zA-Z0-9.-_]", seg)
			}
		}
	}
	if len(id.String()) > 2048 {
		return errors.New("block: SPIFFE ID longer than 2048 bytes")
	}
	return nil
}

func parseSPIFFEID(s string) (SPIFFEID, error) {
	rest, ok := strings.CutPrefix(s, "spiffe://")
	if !ok {
		return SPIFFEID{}, fmt.Errorf("block: %q is not a spiffe:// URI", s)
	}
	parts := strings.Split(rest, "/")
	if len(parts) != 3 {
		return SPIFFEID{}, fmt.Errorf("block: %q must be spiffe://<trust-domain>/<tenant-id>/<agent-id>", s)
	}
	id := SPIFFEID{TrustDomain: parts[0], Tenant: parts[1], Agent: parts[2]}
	if err := id.Validate(); err != nil {
		return SPIFFEID{}, fmt.Errorf("failed to validate id: %v", err.Error())
	}
	return id, nil
}

func isTrustDomainChar(c byte) bool {
	return 'a' <= c && c <= 'z' || '0' <= c && c <= '9' || c == '.' || c == '-' || c == '_'
}

func isPathChar(c byte) bool {
	return 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || c == '.' || c == '-' || c == '_'
}
