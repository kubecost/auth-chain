package block

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"slices"
	"strings"
	"testing"
	"time"
)

var (
	testID  = SPIFFEID{TrustDomain: "kubecost.io", Tenant: "acme-7f3a", Agent: "prod-east-01"}
	testNow = time.Date(2026, 12, 14, 18, 0, 0, 0, time.UTC)
)

func testOrigin() Origin {
	return Origin{
		Bootstrap: BootstrapToken,
		TokenFP:   TokenFingerprint([]byte("enrollment-token")),
		IssuedBy:  "alex@example.com",
	}
}

// genesisOrigin and approvedOrigin stand in for the bytes streamauth returns
// from the genesis reply and the status call.
func genesisOrigin(t *testing.T) []byte {
	t.Helper()
	b, err := testOrigin().Encode()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func approvedOrigin(t *testing.T) []byte {
	t.Helper()
	o := testOrigin()
	o.ApprovedBy = "hunter@example.com"
	o.ApprovedAt = time.Date(2026, 12, 10, 19, 2, 0, 0, time.UTC)
	b, err := o.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func mustGenesis(t *testing.T) Minted {
	t.Helper()
	g, err := NewGenesis(GenesisParams{ID: testID, StreamID: "st_7Q2k9", Origin: genesisOrigin(t), Now: testNow})
	if err != nil {
		t.Fatal(err)
	}
	return g
}

// mustChildren copies the parent's Origin forward, or the approved bytes when
// the parent is genesis, as the client does after the status call.
func mustChildren(t *testing.T, parent Minted) (Minted, Minted) {
	t.Helper()
	origin := parent.Block.RawOrigin()
	if parent.Block.IsGenesis() {
		origin = approvedOrigin(t)
	}
	head, recovery, err := NewChildren(ChildParams{Parent: parent.Block, ParentKey: parent.Key, Origin: origin, Now: testNow})
	if err != nil {
		t.Fatal(err)
	}
	return head, recovery
}

// chainSpec returns a mintSpec for a well-formed child of parent, for tests to
// break one field at a time.
func chainSpec(t *testing.T, parent Minted, role Role) mintSpec {
	t.Helper()
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	origin := parent.Block.RawOrigin()
	if parent.Block.IsGenesis() {
		origin = approvedOrigin(t)
	}
	return mintSpec{
		id:        parent.Block.ID,
		stream:    Stream{ID: parent.Block.Stream.ID, Seq: parent.Block.Stream.Seq + 1, Role: role},
		prevHash:  parent.Block.Hash(),
		origin:    origin,
		pub:       key.Public(),
		parent:    parent.Block.Cert,
		signerKey: parent.Key,
		notBefore: testNow,
		validity:  DefaultValidity,
	}
}

func TestGenesisMatchesTheDesign(t *testing.T) {
	g := mustGenesis(t)
	b := g.Block
	if err := VerifyGenesis(b); err != nil {
		t.Fatalf("VerifyGenesis: %v", err)
	}
	if b.Stream != (Stream{ID: "st_7Q2k9", Seq: 0, Role: RoleHead}) {
		t.Errorf("Stream = %+v", b.Stream)
	}
	if b.PrevHash != nil {
		t.Error("genesis has a Previous Block")
	}
	if b.Origin.Approved() {
		t.Error("genesis carries approval fields")
	}
	if b.ID != testID {
		t.Errorf("ID = %v", b.ID)
	}
	if got, want := b.Cert.Subject.String(), "CN=prod-east-01 #0,O=acme-7f3a"; got != want {
		t.Errorf("Subject = %q, want %q", got, want)
	}
	if !bytes.Equal(b.Cert.RawIssuer, b.Cert.RawSubject) {
		t.Error("genesis is not self-issued")
	}
	if !bytes.Equal(b.Cert.AuthorityKeyId, b.Cert.SubjectKeyId) {
		t.Error("genesis AKI is not its own SKI")
	}
	if b.Cert.SignatureAlgorithm != x509.MLDSA65 || b.Cert.PublicKeyAlgorithm != x509.MLDSA {
		t.Errorf("algorithms = %v / %T", b.Cert.SignatureAlgorithm, b.Cert.PublicKey)
	}
	if d := b.Cert.NotAfter.Sub(b.Cert.NotBefore); d != 11*time.Minute {
		t.Errorf("validity = %v, want 11m", d)
	}
	if n := b.Cert.SerialNumber; n.Sign() <= 0 || n.BitLen() > 128 {
		t.Errorf("serial %v is not a positive 128-bit number", n)
	}
}

func TestChildrenOfGenesisCarryApprovalAndBothBindings(t *testing.T) {
	g := mustGenesis(t)
	head, recovery := mustChildren(t, g)

	wantPrev := sha512.Sum384(g.Block.DER())
	for _, c := range []Minted{head, recovery} {
		if err := VerifyChild(g.Block, c.Block); err != nil {
			t.Fatalf("VerifyChild(%s): %v", c.Block.Stream.Role, err)
		}
		if !bytes.Equal(c.Block.PrevHash, wantPrev[:]) {
			t.Errorf("%s Previous Block is not SHA-384 of the genesis DER", c.Block.Stream.Role)
		}
		if c.Block.Origin.ApprovedBy != "hunter@example.com" {
			t.Errorf("%s approved_by = %q", c.Block.Stream.Role, c.Block.Origin.ApprovedBy)
		}
	}
	if err := VerifyPair(head.Block, recovery.Block); err != nil {
		t.Fatalf("VerifyPair: %v", err)
	}
	if got, want := recovery.Block.Cert.Subject.CommonName, "prod-east-01 #1R"; got != want {
		t.Errorf("recovery CN = %q, want %q", got, want)
	}
	if got, want := head.Block.Cert.Subject.CommonName, "prod-east-01 #1"; got != want {
		t.Errorf("head CN = %q, want %q", got, want)
	}
}

func TestOriginIsCopiedForwardByteForByte(t *testing.T) {
	g := mustGenesis(t)
	h1, r1 := mustChildren(t, g)
	for _, b := range []*Block{h1.Block, r1.Block} {
		if !bytes.Equal(b.RawOrigin(), approvedOrigin(t)) {
			t.Errorf("seq 1 %s Origin is not the bytes passed to NewChildren", b.Stream.Role)
		}
	}
	h2, t2 := mustChildren(t, h1)
	h3, _ := mustChildren(t, h2)
	for _, b := range []*Block{h2.Block, t2.Block, h3.Block} {
		if !bytes.Equal(b.RawOrigin(), h1.Block.RawOrigin()) {
			t.Errorf("seq %d %s Origin differs from block #1", b.Stream.Seq, b.Stream.Role)
		}
	}
	if err := VerifyChild(h2.Block, h3.Block); err != nil {
		t.Fatal(err)
	}
	if h3.Block.Stream.Seq != 3 {
		t.Errorf("seq = %d, want 3", h3.Block.Stream.Seq)
	}
}

func TestChildrenOfAnActivatedRecoveryContinueTheStream(t *testing.T) {
	g := mustGenesis(t)
	_, recovery := mustChildren(t, g)
	next, nextRecovery := mustChildren(t, recovery)
	if err := VerifyChild(recovery.Block, next.Block); err != nil {
		t.Fatal(err)
	}
	if err := VerifyPair(next.Block, nextRecovery.Block); err != nil {
		t.Fatal(err)
	}
	if got := next.Block.Cert.Issuer.CommonName; got != "prod-east-01 #1R" {
		t.Errorf("Issuer CN = %q, want the recovery's Subject", got)
	}
}

func TestNewChildrenRequiresOriginBytes(t *testing.T) {
	g := mustGenesis(t)
	if _, _, err := NewChildren(ChildParams{Parent: g.Block, ParentKey: g.Key}); err == nil {
		t.Error("children minted without Origin bytes")
	}
	if _, err := NewGenesis(GenesisParams{ID: testID, StreamID: "st"}); err == nil {
		t.Error("genesis minted without Origin bytes")
	}
}

func TestNewChildrenRejectsTheWrongParentKey(t *testing.T) {
	g := mustGenesis(t)
	other := mustGenesis(t)
	if _, _, err := NewChildren(ChildParams{Parent: g.Block, ParentKey: other.Key, Origin: approvedOrigin(t)}); err == nil {
		t.Fatal("children minted with a key that is not the parent's")
	}
}

func TestVerifyChildRejectsABrokenHashLink(t *testing.T) {
	g := mustGenesis(t)
	s := chainSpec(t, g, RoleHead)
	s.prevHash = bytes.Repeat([]byte{1}, HashSize)
	c, err := mint(s)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyChild(g.Block, c); err == nil || !strings.Contains(err.Error(), "Previous Block") {
		t.Fatalf("VerifyChild = %v, want a Previous Block error", err)
	}
}

func TestVerifyChildRejectsAForgedSignature(t *testing.T) {
	g := mustGenesis(t)
	// An attacker with the same names and the genesis SKI, but its own key:
	// the Issuer, AKI and hash link all match, only the signature is wrong.
	attacker := mustGenesis(t)
	fakeParent := *attacker.Block.Cert
	fakeParent.SubjectKeyId = g.Block.Cert.SubjectKeyId
	s := chainSpec(t, g, RoleHead)
	s.parent = &fakeParent
	s.signerKey = attacker.Key
	c, err := mint(s)
	if err != nil {
		t.Fatal(err)
	}
	err = VerifyChild(g.Block, c)
	if err == nil || !strings.Contains(err.Error(), "signature") {
		t.Fatalf("VerifyChild = %v, want a signature error", err)
	}
}

func TestVerifyChildRejectsATamperedSignature(t *testing.T) {
	g := mustGenesis(t)
	head, _ := mustChildren(t, g)
	der := bytes.Clone(head.Block.DER())
	der[len(der)-1] ^= 0xff
	c, err := Parse(der)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyChild(g.Block, c); err == nil || !strings.Contains(err.Error(), "signature") {
		t.Fatalf("VerifyChild = %v, want a signature error", err)
	}
}

func TestVerifyChildRejectsStreamDiscontinuities(t *testing.T) {
	g := mustGenesis(t)
	h1, _ := mustChildren(t, g)
	cases := map[string]func(*mintSpec){
		"seq gap":         func(s *mintSpec) { s.stream.Seq++ },
		"other stream_id": func(s *mintSpec) { s.stream.ID = "st_other" },
		"other SPIFFE ID": func(s *mintSpec) { s.id.Agent = "prod-west-02" },
		"rewritten Origin": func(s *mintSpec) {
			o := h1.Block.Origin
			o.ApprovedBy = "mallory@example.com"
			s.origin, _ = o.Encode()
		},
	}
	for name, edit := range cases {
		t.Run(name, func(t *testing.T) {
			s := chainSpec(t, h1, RoleHead)
			edit(&s)
			c, err := mint(s)
			if err != nil {
				t.Fatal(err)
			}
			if err := VerifyChild(h1.Block, c); err == nil {
				t.Fatal("VerifyChild accepted it")
			}
		})
	}
}

func TestVerifyChildRejectsOriginChangesAtBlockOne(t *testing.T) {
	g := mustGenesis(t)
	s := chainSpec(t, g, RoleHead)
	o := g.Block.Origin
	o.IssuedBy = "mallory@example.com"
	o.ApprovedBy, o.ApprovedAt = "hunter@example.com", testNow
	s.origin, _ = o.Encode()
	c, err := mint(s)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyChild(g.Block, c); err == nil || !strings.Contains(err.Error(), "Origin") {
		t.Fatalf("VerifyChild = %v, want an Origin error", err)
	}
}

func TestVerifyGenesisRejectsABadSelfSignature(t *testing.T) {
	g := mustGenesis(t)
	der := bytes.Clone(g.Block.DER())
	der[len(der)-1] ^= 0xff
	b, err := Parse(der)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyGenesis(b); err == nil {
		t.Fatal("VerifyGenesis accepted a broken self-signature")
	}
}

func TestVerifyGenesisRejectsNonGenesis(t *testing.T) {
	g := mustGenesis(t)
	h1, _ := mustChildren(t, g)
	if err := VerifyGenesis(h1.Block); err == nil {
		t.Fatal("VerifyGenesis accepted block #1")
	}
}

func TestVerifyPairRejectsMismatchedPairs(t *testing.T) {
	g := mustGenesis(t)
	h1, t1 := mustChildren(t, g)
	h1b, t1b := mustChildren(t, g)
	h2, t2 := mustChildren(t, h1)
	for name, pair := range map[string][2]*Block{
		"two heads":           {h1.Block, h1b.Block},
		"two pairs":           {t1.Block, t1b.Block},
		"different rotations": {h1.Block, t2.Block},
		"swapped roles":       {t1.Block, h1.Block},
		"different seq":       {h2.Block, t1.Block},
	} {
		if err := VerifyPair(pair[0], pair[1]); err == nil {
			t.Errorf("%s: VerifyPair accepted", name)
		}
	}
	// Two independent rotations from one parent are each valid pairs; telling
	// them apart is the ledger's fork check.
	if err := VerifyPair(h1b.Block, t1b.Block); err != nil {
		t.Errorf("second rotation: %v", err)
	}
}

func TestVerifyPairRejectsSharedKeysAndSerials(t *testing.T) {
	g := mustGenesis(t)
	headSpec := chainSpec(t, g, RoleHead)
	head, err := mint(headSpec)
	if err != nil {
		t.Fatal(err)
	}

	sameKey := chainSpec(t, g, RoleRecovery)
	sameKey.pub = headSpec.pub
	recovery, err := mint(sameKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyPair(head, recovery); err == nil || !strings.Contains(err.Error(), "keys") {
		t.Errorf("shared key: VerifyPair = %v, want a key error", err)
	}

	sameSerial := chainSpec(t, g, RoleRecovery)
	sameSerial.tweak = func(c *x509.Certificate) { c.SerialNumber = head.Cert.SerialNumber }
	recovery, err = mint(sameSerial)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyPair(head, recovery); err == nil || !strings.Contains(err.Error(), "serials") {
		t.Errorf("shared serial: VerifyPair = %v, want a serial error", err)
	}
}

func TestParseRejectsAnMLDSA65SignatureOverAnECDSAKey(t *testing.T) {
	g := mustGenesis(t)
	ec, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s := chainSpec(t, g, RoleHead)
	s.pub = ec.Public() // signed by the ML-DSA-65 genesis key, carrying an ECDSA key
	if _, err := mint(s); err == nil || !strings.Contains(err.Error(), "public key") {
		t.Fatalf("mint = %v, want a not ML-DSA-65 error", err)
	}
}

func TestParseRejectsMalformedBlocks(t *testing.T) {
	g := mustGenesis(t)
	unknownCritical := pkix.Extension{Id: asn1.ObjectIdentifier{2, 999, 9}, Critical: true, Value: []byte{0}}
	rawSAN := func(names ...asn1.RawValue) []byte { b, _ := asn1.Marshal(names); return b }
	uri := func(s string) asn1.RawValue {
		return asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 6, Bytes: []byte(s)}
	}
	dirName := asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 4, IsCompound: true, Bytes: func() []byte {
		b, _ := asn1.Marshal(pkix.Name{CommonName: "x"}.ToRDNSequence())
		return b
	}()}
	setSAN := func(v []byte) func(*mintSpec) {
		return func(s *mintSpec) {
			s.tweak = func(c *x509.Certificate) { setExt(c, oidSubjectAltName, func(e *pkix.Extension) { e.Value = v }) }
		}
	}
	tweak := func(f func(*x509.Certificate)) func(*mintSpec) { return func(s *mintSpec) { s.tweak = f } }

	cases := []struct {
		name string
		edit func(*mintSpec)
		want string
	}{
		{"CA false", tweak(func(c *x509.Certificate) { c.IsCA = false }), "Basic Constraints"},
		{"cRLSign set", tweak(func(c *x509.Certificate) { c.KeyUsage |= x509.KeyUsageCRLSign }), "Key Usage"},
		{"no certSign", tweak(func(c *x509.Certificate) { c.KeyUsage = x509.KeyUsageDigitalSignature }), "Key Usage"},
		{"clientAuth only", tweak(func(c *x509.Certificate) { c.ExtKeyUsage = c.ExtKeyUsage[:1] }), "Extended Key Usage"},
		{"extra EKU", tweak(func(c *x509.Certificate) { c.ExtKeyUsage = append(c.ExtKeyUsage, x509.ExtKeyUsageCodeSigning) }), "Extended Key Usage"},
		{"unknown EKU", tweak(func(c *x509.Certificate) { c.UnknownExtKeyUsage = []asn1.ObjectIdentifier{{2, 999, 7}} }), "Extended Key Usage"},
		{"second URI in SAN", setSAN(rawSAN(uri(testID.String()), uri("spiffe://kubecost.io/acme-7f3a/other"))), "exactly one URI"},
		{"directoryName in SAN", setSAN(rawSAN(uri(testID.String()), dirName)), "exactly one URI"},
		{"uppercase scheme", setSAN(rawSAN(uri("SPIFFE://kubecost.io/acme-7f3a/prod-east-01"))), "spiffe://"},
		{"empty fragment", setSAN(rawSAN(uri(testID.String() + "#"))), "path segment"},
		{"invalid trust domain", setSAN(rawSAN(uri("spiffe://Kubecost.io/acme-7f3a/prod-east-01"))), "trust domain"},
		{"non-critical SAN", tweak(func(c *x509.Certificate) {
			setExt(c, oidSubjectAltName, func(e *pkix.Extension) { e.Critical = false })
		}), "must be critical"},
		{"wrong CN", tweak(func(c *x509.Certificate) { c.Subject.CommonName = "prod-east-01 #7" }), "Subject"},
		{"wrong Organization", tweak(func(c *x509.Certificate) { c.Subject.Organization = []string{"other"} }), "Subject"},
		{"Subject attributes swapped", tweak(func(c *x509.Certificate) {
			rdn := c.Subject.ToRDNSequence()
			rdn[0], rdn[1] = rdn[1], rdn[0]
			c.RawSubject, _ = asn1.Marshal(rdn)
		}), "Subject"},
		{"wrong SKI", tweak(func(c *x509.Certificate) { c.SubjectKeyId = bytes.Repeat([]byte{7}, 20) }), "Subject Key Identifier"},
		{"no AKI", func(s *mintSpec) {
			p := *g.Block.Cert
			p.SubjectKeyId = nil
			s.parent = &p
		}, "Authority Key Identifier"},
		{"critical Stream", tweak(func(c *x509.Certificate) { setExt(c, oidStream, func(e *pkix.Extension) { e.Critical = true }) }), "Stream extension"},
		{"no Stream", tweak(func(c *x509.Certificate) { dropExt(c, oidStream) }), "Stream extension"},
		{"critical Origin", tweak(func(c *x509.Certificate) { setExt(c, oidOrigin, func(e *pkix.Extension) { e.Critical = true }) }), "Origin extension"},
		{"no Origin", tweak(func(c *x509.Certificate) { dropExt(c, oidOrigin) }), "Origin extension"},
		{"unknown critical", tweak(func(c *x509.Certificate) { c.ExtraExtensions = append(c.ExtraExtensions, unknownCritical) }), "unknown critical extension"},
		{"no Previous Block", func(s *mintSpec) { s.prevHash = nil }, "Previous Block missing"},
		{"short Previous Block", func(s *mintSpec) { s.prevHash = make([]byte, 32) }, "Previous Block must be critical"},
		{"non-critical Previous Block", tweak(func(c *x509.Certificate) {
			setExt(c, oidPreviousBlock, func(e *pkix.Extension) { e.Critical = false })
		}), "Previous Block must be critical"},
		{"unapproved seq 1", func(s *mintSpec) { s.origin, _ = g.Block.Origin.Encode() }, "approval fields"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := chainSpec(t, g, RoleHead)
			tc.edit(&s)
			_, err := mint(s)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("mint = %v, want an error containing %q", err, tc.want)
			}
		})
	}
}

func setExt(c *x509.Certificate, oid asn1.ObjectIdentifier, f func(*pkix.Extension)) {
	for i := range c.ExtraExtensions {
		if c.ExtraExtensions[i].Id.Equal(oid) {
			f(&c.ExtraExtensions[i])
		}
	}
}

func dropExt(c *x509.Certificate, oid asn1.ObjectIdentifier) {
	c.ExtraExtensions = slices.DeleteFunc(c.ExtraExtensions, func(e pkix.Extension) bool { return e.Id.Equal(oid) })
}

func TestApprovedAtMustBeCanonical(t *testing.T) {
	fp := strings.Repeat("ab", 16)
	for _, at := range []string{"2026-12-10T9:02:00Z", "2026-12-10T19:02:00.123Z"} {
		in := "bootstrap=token;token_fp=" + fp + ";issued_by=a;approved_by=b;approved_at=" + at + ";"
		if _, err := decodeOrigin([]byte(in)); err == nil {
			t.Errorf("approved_at %q accepted", at)
		}
	}
}

func TestVerifyGenesisRejectsIssuerAndAKIMismatches(t *testing.T) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	ski, err := subjectKeyID(key.Public())
	if err != nil {
		t.Fatal(err)
	}
	origin, _ := testOrigin().Encode()
	base := mintSpec{
		id: testID, stream: Stream{ID: "st", Seq: 0, Role: RoleHead}, origin: origin,
		pub: key.Public(), signerKey: key, notBefore: testNow, validity: DefaultValidity,
	}

	otherIssuer := base
	otherIssuer.parent = &x509.Certificate{Subject: pkix.Name{CommonName: "someone else"}, PublicKey: key.Public(), SubjectKeyId: ski}
	b, err := mint(otherIssuer)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyGenesis(b); err == nil || !strings.Contains(err.Error(), "Issuer") {
		t.Errorf("Issuer != Subject: VerifyGenesis = %v", err)
	}

	otherAKI := base
	otherAKI.tweak = func(c *x509.Certificate) { c.AuthorityKeyId = bytes.Repeat([]byte{9}, 20) }
	b, err = mint(otherAKI)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyGenesis(b); err == nil || !strings.Contains(err.Error(), "Authority Key Identifier") {
		t.Errorf("AKI != SKI: VerifyGenesis = %v", err)
	}
}

func TestVerifyChildRejectsIssuerAndAKIMismatchesAlone(t *testing.T) {
	g := mustGenesis(t)

	// Signed by the real parent key, so only the Issuer is wrong.
	renamed := *g.Block.Cert
	renamed.Subject = pkix.Name{Organization: []string{"acme-7f3a"}, CommonName: "prod-east-01 #9"}
	renamed.RawSubject = nil
	s := chainSpec(t, g, RoleHead)
	s.parent = &renamed
	c, err := mint(s)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyChild(g.Block, c); err == nil || !strings.Contains(err.Error(), "Issuer") {
		t.Errorf("Issuer mismatch: VerifyChild = %v", err)
	}

	// Signed by the real parent key, so only the AKI is wrong.
	otherSKI := *g.Block.Cert
	otherSKI.SubjectKeyId = bytes.Repeat([]byte{9}, 20)
	s = chainSpec(t, g, RoleHead)
	s.parent = &otherSKI
	c, err = mint(s)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyChild(g.Block, c); err == nil || !strings.Contains(err.Error(), "Authority Key Identifier") {
		t.Errorf("AKI mismatch: VerifyChild = %v", err)
	}
}

func TestVerifyPairRejectsDifferingSharedFields(t *testing.T) {
	g := mustGenesis(t)
	head, err := mint(chainSpec(t, g, RoleHead))
	if err != nil {
		t.Fatal(err)
	}
	renamed := *g.Block.Cert
	renamed.Subject = pkix.Name{Organization: []string{"acme-7f3a"}, CommonName: "prod-east-01 #9"}
	renamed.RawSubject = nil
	cases := []struct {
		name string
		edit func(*mintSpec)
		want string
	}{
		{"Issuer", func(s *mintSpec) { s.parent = &renamed }, "Issuer"},
		{"Origin", func(s *mintSpec) {
			o := g.Block.Origin
			o.ApprovedBy, o.ApprovedAt = "mallory@example.com", testNow
			s.origin, _ = o.Encode()
		}, "Origin"},
		{"SPIFFE ID", func(s *mintSpec) { s.id.Agent = "prod-west-02" }, "SPIFFE ID"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := chainSpec(t, g, RoleRecovery)
			tc.edit(&s)
			recovery, err := mint(s)
			if err != nil {
				t.Fatal(err)
			}
			if err := VerifyPair(head, recovery); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("VerifyPair = %v, want an error containing %q", err, tc.want)
			}
		})
	}
}

func TestVerifyIgnoresEditedFields(t *testing.T) {
	g := mustGenesis(t)
	h1, _ := mustChildren(t, g)
	other := mustGenesis(t)
	o1, _ := mustChildren(t, other)

	// Editing the decoded fields changes nothing: the DER decides.
	edited := *h1.Block
	edited.Stream.Seq = 99
	edited.PrevHash = nil
	if err := VerifyChild(g.Block, &edited); err != nil {
		t.Errorf("edited fields changed the verdict: %v", err)
	}
	// A Block whose fields claim to be h1 but whose certificate is not.
	swapped := *h1.Block
	swapped.Cert = o1.Block.Cert
	if err := VerifyChild(g.Block, &swapped); err == nil {
		t.Error("VerifyChild trusted fields over the certificate")
	}
}

func TestNilInputsReturnErrors(t *testing.T) {
	g := mustGenesis(t)
	checks := map[string]func() error{
		"VerifyGenesis(nil)":   func() error { return VerifyGenesis(nil) },
		"VerifyGenesis(empty)": func() error { return VerifyGenesis(&Block{}) },
		"VerifyChild(nil, g)":  func() error { return VerifyChild(nil, g.Block) },
		"VerifyChild(g, nil)":  func() error { return VerifyChild(g.Block, nil) },
		"VerifyPair(g, nil)":   func() error { return VerifyPair(g.Block, nil) },
		"NewChildren(empty)": func() error {
			_, _, err := NewChildren(ChildParams{Parent: &Block{}, ParentKey: g.Key, Origin: approvedOrigin(t)})
			return err
		},
	}
	for name, f := range checks {
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("%s panicked: %v", name, r)
				}
			}()
			if err := f(); err == nil {
				t.Errorf("%s returned nil", name)
			}
		}()
	}
}

func TestParseRejectsMalformedGenesis(t *testing.T) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	unapproved, _ := testOrigin().Encode()
	approved := func() []byte {
		o := testOrigin()
		o.ApprovedBy, o.ApprovedAt = "hunter@example.com", testNow
		b, _ := o.Encode()
		return b
	}()
	base := mintSpec{
		id: testID, stream: Stream{ID: "st", Seq: 0, Role: RoleHead}, origin: unapproved,
		pub: key.Public(), signerKey: key, notBefore: testNow, validity: DefaultValidity,
	}
	if _, err := mint(base); err != nil {
		t.Fatalf("baseline genesis rejected: %v", err)
	}
	cases := map[string]func(*mintSpec){
		"Previous Block on seq 0": func(s *mintSpec) { s.prevHash = make([]byte, HashSize) },
		"approved seq 0":          func(s *mintSpec) { s.origin = approved },
		"recovery seq 0":          func(s *mintSpec) { s.stream.Role = RoleRecovery },
	}
	for name, edit := range cases {
		t.Run(name, func(t *testing.T) {
			s := base
			edit(&s)
			if _, err := mint(s); err == nil {
				t.Fatal("Parse accepted it")
			}
		})
	}
}

func TestParseRejectsAnECDSASignatureOverAnMLDSA65Key(t *testing.T) {
	g := mustGenesis(t)
	ec, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	fakeParent := *g.Block.Cert
	fakeParent.PublicKey = ec.Public()
	s := chainSpec(t, g, RoleHead)
	s.parent = &fakeParent
	s.signerKey = ec
	s.tweak = func(c *x509.Certificate) { c.SignatureAlgorithm = x509.ECDSAWithSHA384 }
	if _, err := mint(s); err == nil || !strings.Contains(err.Error(), "signature algorithm") {
		t.Fatalf("mint = %v, want a signature algorithm error", err)
	}
}

func TestParseRejectsNonMLDSA65Certificates(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	origin, _ := testOrigin().Encode()
	san, _ := marshalURISAN(testID.String())
	streamExt, _ := Stream{ID: "st", Seq: 0, Role: RoleHead}.encode()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               subjectName(testID, Stream{Seq: 0, Role: RoleHead}),
		NotBefore:             testNow,
		NotAfter:              testNow.Add(DefaultValidity),
		BasicConstraintsValid: true,
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
		ExtraExtensions: []pkix.Extension{
			{Id: oidSubjectAltName, Critical: true, Value: san},
			{Id: oidStream, Value: streamExt},
			{Id: oidOrigin, Value: origin},
		},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Parse(der); err == nil || !strings.Contains(err.Error(), "not ML-DSA-65") {
		t.Fatalf("Parse = %v, want a not ML-DSA-65 error", err)
	}
}

func marshalTwoURIs() ([]byte, error) {
	return asn1.Marshal([]asn1.RawValue{
		{Class: asn1.ClassContextSpecific, Tag: 6, Bytes: []byte(testID.String())},
		{Class: asn1.ClassContextSpecific, Tag: 6, Bytes: []byte("spiffe://kubecost.io/acme-7f3a/other")},
	})
}
