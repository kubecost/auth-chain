// Package block mints and verifies AuthChain blocks: one X.509 v3 certificate
// each, bound to the parent by the parent's signature and by the Previous
// Block hash. Stream state, time and nonces belong to streamauth.
package block

import (
	"bytes"
	"crypto"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strconv"
	"time"
)

// "Rotation | 9 minutes", "Grace | 2 minutes", "All three are configurable
// per tenant."
const (
	DefaultRotation = 9 * time.Minute
	DefaultGrace    = 2 * time.Minute
	DefaultValidity = DefaultRotation + DefaultGrace

	HashSize = sha512.Size384
)

// Block is a parsed, structurally valid certificate. The fields are a decoded
// copy; the Verify functions re-derive them from Cert.Raw.
type Block struct {
	Cert     *x509.Certificate
	ID       SPIFFEID
	Stream   Stream
	PrevHash []byte // nil on genesis
	Origin   Origin

	rawOrigin []byte
}

type Minted struct {
	Block *Block
	Key   crypto.Signer
}

func (b *Block) Hash() []byte {
	h := sha512.Sum384(b.Cert.Raw)
	return h[:]
}

func (b *Block) DER() []byte { return b.Cert.Raw }

func (b *Block) RawOrigin() []byte { return bytes.Clone(b.rawOrigin) }

func (b *Block) IsGenesis() bool { return b.Stream.Seq == 0 }

func TokenFingerprint(credential []byte) []byte {
	h := sha512.Sum384(credential)
	return bytes.Clone(h[:TokenFingerprintSize])
}

// "streamauth is the only author of Origin. The verifier compares Origin byte
// for byte, so the client never composes it." Origin is the bytes streamauth
// returned, copied into the certificate unchanged.
type GenesisParams struct {
	ID       SPIFFEID
	StreamID string
	Origin   []byte // from the genesis reply
	Now      time.Time
	Validity time.Duration
}

func NewGenesis(p GenesisParams) (Minted, error) {
	if err := p.ID.Validate(); err != nil {
		return Minted{}, fmt.Errorf("failed to validate id: %v", err.Error())
	}
	if len(p.Origin) == 0 {
		return Minted{}, errors.New("block: Origin bytes are required")
	}
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return Minted{}, fmt.Errorf("failed to generate key: %v", err.Error())
	}
	b, err := mint(mintSpec{
		id:        p.ID,
		stream:    Stream{ID: p.StreamID, Seq: 0, Role: RoleHead},
		origin:    p.Origin,
		pub:       key.Public(),
		signerKey: key,
		notBefore: orNow(p.Now),
		validity:  orValidity(p.Validity),
	})
	if err != nil {
		return Minted{}, fmt.Errorf("failed to mint: %v", err.Error())
	}
	return Minted{Block: b, Key: key}, nil
}

type ChildParams struct {
	Parent    *Block
	ParentKey crypto.Signer
	Origin    []byte // from the status reply for block #1, the parent's bytes after
	Now       time.Time
	Validity  time.Duration
}

// NewChildren mints the next head and its recovery block, both signed by the
// parent key. "The parent signs both children and the client sends both in
// one EXTEND."
func NewChildren(p ChildParams) (head, recovery Minted, err error) {
	if p.Parent == nil || p.ParentKey == nil {
		return Minted{}, Minted{}, errors.New("block: parent and parent key are required")
	}
	if len(p.Origin) == 0 {
		return Minted{}, Minted{}, errors.New("block: Origin bytes are required")
	}
	parent, err := reparse(p.Parent)
	if err != nil {
		return Minted{}, Minted{}, fmt.Errorf("failed to reparse parent: %v", err.Error())
	}
	p.Parent = parent
	if !samePublicKey(p.ParentKey.Public(), p.Parent.Cert.PublicKey) {
		return Minted{}, Minted{}, errors.New("block: parent key does not match the parent certificate")
	}
	now := orNow(p.Now)
	validity := orValidity(p.Validity)
	seq := p.Parent.Stream.Seq + 1
	for _, role := range []Role{RoleHead, RoleRecovery} {
		key, err := mldsa.GenerateKey(mldsa.MLDSA65())
		if err != nil {
			return Minted{}, Minted{}, fmt.Errorf("failed to generate key: %v", err.Error())
		}
		b, err := mint(mintSpec{
			id:        p.Parent.ID,
			stream:    Stream{ID: p.Parent.Stream.ID, Seq: seq, Role: role},
			prevHash:  p.Parent.Hash(),
			origin:    p.Origin,
			pub:       key.Public(),
			parent:    p.Parent.Cert,
			signerKey: p.ParentKey,
			notBefore: now,
			validity:  validity,
		})
		if err != nil {
			return Minted{}, Minted{}, fmt.Errorf("failed to mint: %v", err.Error())
		}
		if role == RoleHead {
			head = Minted{Block: b, Key: key}
		} else {
			recovery = Minted{Block: b, Key: key}
		}
	}
	return head, recovery, nil
}

type mintSpec struct {
	id        SPIFFEID
	stream    Stream
	prevHash  []byte // nil for genesis
	origin    []byte
	pub       crypto.PublicKey
	parent    *x509.Certificate // nil for self-signed
	signerKey crypto.Signer
	notBefore time.Time
	validity  time.Duration
	tweak     func(*x509.Certificate) // tests only: edit the template before signing
}

func mint(s mintSpec) (*Block, error) {
	streamExt, err := s.stream.encode()
	if err != nil {
		return nil, fmt.Errorf("failed to encode Stream: %v", err.Error())
	}
	san, err := marshalURISAN(s.id.String())
	if err != nil {
		return nil, fmt.Errorf("failed to marshal SAN: %v", err.Error())
	}
	ski, err := subjectKeyID(s.pub)
	if err != nil {
		return nil, fmt.Errorf("failed to compute subject key id: %v", err.Error())
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, fmt.Errorf("failed to generate serial: %v", err.Error())
	}
	notBefore := s.notBefore.UTC().Truncate(time.Second)

	tmpl := &x509.Certificate{
		SerialNumber:       serial,
		SignatureAlgorithm: x509.MLDSA65,
		Subject:            subjectName(s.id, s.stream),
		NotBefore:          notBefore,
		NotAfter:           notBefore.Add(s.validity),

		BasicConstraintsValid: true,
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
		SubjectKeyId:          ski,

		ExtraExtensions: []pkix.Extension{
			{Id: oidSubjectAltName, Critical: true, Value: san},
			{Id: oidStream, Value: streamExt},
		},
	}
	if s.prevHash != nil {
		tmpl.ExtraExtensions = append(tmpl.ExtraExtensions,
			pkix.Extension{Id: oidPreviousBlock, Critical: true, Value: s.prevHash})
	}
	tmpl.ExtraExtensions = append(tmpl.ExtraExtensions, pkix.Extension{Id: oidOrigin, Value: s.origin})

	parent := s.parent
	if parent == nil {
		parent = tmpl
		tmpl.AuthorityKeyId = ski
	}
	if s.tweak != nil {
		s.tweak(tmpl)
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, s.pub, s.signerKey)
	if err != nil {
		return nil, fmt.Errorf("block: create certificate: %w", err)
	}
	return Parse(der)
}

// "The Subject is O = <tenant id>, CN = <agent id> #<seq>, with an R suffix on the twin; it is for humans and openssl output only, the identity the verifier checks is the SAN."
// Parse checks it anyway, a testbed strictness against our own blocks.
func subjectName(id SPIFFEID, s Stream) pkix.Name {
	cn := id.Agent + " #" + strconv.FormatUint(s.Seq, 10)
	if s.Role == RoleRecovery {
		cn += "R"
	}
	return pkix.Name{Organization: []string{id.Tenant}, CommonName: cn}
}

// "Subject Key Id: SHA-1 of this public key"
func subjectKeyID(pub crypto.PublicKey) ([]byte, error) {
	spki, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal public key: %v", err.Error())
	}
	var info struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}
	if _, err := asn1.Unmarshal(spki, &info); err != nil {
		return nil, fmt.Errorf("failed to unmarshal public key: %v", err.Error())
	}
	h := sha1.Sum(info.PublicKey.Bytes)
	return h[:], nil
}

func randomSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	for {
		n, err := rand.Int(rand.Reader, limit)
		if err != nil {
			return nil, fmt.Errorf("failed to draw serial: %v", err.Error())
		}
		if n.Sign() > 0 {
			return n, nil
		}
	}
}

var oidSubjectAltName = asn1.ObjectIdentifier{2, 5, 29, 17}

// Built by hand: crypto/x509 marks the SAN critical only when the Subject is
// empty, and the design wants "Subject present and SAN critical anyway".
func marshalURISAN(uri string) ([]byte, error) {
	return asn1.Marshal([]asn1.RawValue{{Class: asn1.ClassContextSpecific, Tag: 6, Bytes: []byte(uri)}})
}

func parseURISAN(raw []byte) (SPIFFEID, error) {
	var names []asn1.RawValue
	rest, err := asn1.Unmarshal(raw, &names)
	if err != nil || len(rest) != 0 || len(names) != 1 ||
		names[0].Class != asn1.ClassContextSpecific || names[0].Tag != 6 || names[0].IsCompound {
		return SPIFFEID{}, errors.New("block: Subject Alternative Name must hold exactly one URI and no other names")
	}
	return parseSPIFFEID(string(names[0].Bytes))
}

// Parse checks everything one certificate shows on its own. Time, including
// the validity length, is streamauth's check against the tenant's settings.
func Parse(der []byte) (*Block, error) {
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("block: %w", err)
	}
	if cert.Version != 3 {
		return nil, fmt.Errorf("block: version %d, want 3", cert.Version)
	}
	if pk, ok := cert.PublicKey.(*mldsa.PublicKey); !ok || pk.Parameters() != mldsa.MLDSA65() {
		return nil, fmt.Errorf("block: public key type %T is not ML-DSA-65", cert.PublicKey)
	}
	if cert.SignatureAlgorithm != x509.MLDSA65 {
		return nil, fmt.Errorf("block: signature algorithm %v is not ML-DSA-65", cert.SignatureAlgorithm)
	}

	exts := indexExtensions(cert)
	if !cert.BasicConstraintsValid || !cert.IsCA || !exts.critical(oidBasicConstraints) {
		return nil, errors.New("block: Basic Constraints must be critical CA:TRUE")
	}
	if cert.KeyUsage != x509.KeyUsageDigitalSignature|x509.KeyUsageCertSign || !exts.critical(oidKeyUsage) {
		return nil, errors.New("block: Key Usage must be critical Digital Signature, Certificate Sign")
	}
	eku := slices.Clone(cert.ExtKeyUsage)
	slices.Sort(eku)
	if !slices.Equal(eku, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}) ||
		len(cert.UnknownExtKeyUsage) != 0 {
		return nil, errors.New("block: Extended Key Usage must be exactly clientAuth and serverAuth")
	}

	// Decoded from the raw extension: crypto/x509 drops name types it does not
	// model and normalises the URI it keeps.
	rawSAN, _ := exts.value(oidSubjectAltName)
	if !exts.critical(oidSubjectAltName) {
		return nil, errors.New("block: Subject Alternative Name must be critical")
	}
	id, err := parseURISAN(rawSAN)
	if err != nil {
		return nil, fmt.Errorf("failed to parse SAN: %v", err.Error())
	}

	ski, err := subjectKeyID(cert.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("failed to compute subject key id: %v", err.Error())
	}
	if !bytes.Equal(cert.SubjectKeyId, ski) {
		return nil, errors.New("block: Subject Key Identifier is not SHA-1 of the public key")
	}
	if len(cert.AuthorityKeyId) == 0 {
		return nil, errors.New("block: missing Authority Key Identifier")
	}

	rawStream, ok := exts.value(oidStream)
	if !ok || exts.critical(oidStream) {
		return nil, errors.New("block: want one non-critical Stream extension")
	}
	stream, err := decodeStream(rawStream)
	if err != nil {
		return nil, fmt.Errorf("failed to decode Stream: %v", err.Error())
	}

	// "extension must be absent on seq 0, present on every other block"
	prev, hasPrev := exts.value(oidPreviousBlock)
	switch {
	case stream.Seq == 0 && hasPrev:
		return nil, errors.New("block: Previous Block present on seq 0")
	case stream.Seq > 0 && !hasPrev:
		return nil, errors.New("block: Previous Block missing")
	case hasPrev && (!exts.critical(oidPreviousBlock) || len(prev) != HashSize):
		return nil, fmt.Errorf("block: Previous Block must be critical and %d bytes", HashSize)
	}

	rawOrigin, ok := exts.value(oidOrigin)
	if !ok || exts.critical(oidOrigin) {
		return nil, errors.New("block: want one non-critical Origin extension")
	}
	origin, err := decodeOrigin(rawOrigin)
	if err != nil {
		return nil, fmt.Errorf("failed to decode Origin: %v", err.Error())
	}
	// "The approval fields land on the first block minted after approval", so a
	// block past seq 0 is valid either way; the verifier compares Origin to the
	// stream record (H6).
	if stream.Seq == 0 && origin.Approved() {
		return nil, errors.New("block: approval fields must be empty on seq 0")
	}
	if stream.Seq == 0 && stream.Role != RoleHead {
		return nil, errors.New("block: seq 0 has no recovery block")
	}

	want, err := asn1.Marshal(subjectName(id, stream).ToRDNSequence())
	if err != nil {
		return nil, fmt.Errorf("failed to marshal subject: %v", err.Error())
	}
	if !bytes.Equal(cert.RawSubject, want) {
		return nil, fmt.Errorf("block: Subject %q is not the encoding of the SPIFFE ID and Stream", cert.Subject)
	}

	for _, oid := range cert.UnhandledCriticalExtensions {
		if !oid.Equal(oidPreviousBlock) {
			return nil, fmt.Errorf("block: unknown critical extension %v", oid)
		}
	}

	b := &Block{Cert: cert, ID: id, Stream: stream, Origin: origin, rawOrigin: bytes.Clone(rawOrigin)}
	if hasPrev {
		b.PrevHash = bytes.Clone(prev)
	}
	return b, nil
}

// VerifyGenesis checks block #0 on its own. Whether the stream is new is the
// ledger's question.
func VerifyGenesis(b *Block) error {
	b, err := reparse(b)
	if err != nil {
		return fmt.Errorf("failed to reparse block: %v", err.Error())
	}
	if !b.IsGenesis() {
		return fmt.Errorf("block: seq %d is not genesis", b.Stream.Seq)
	}
	if !bytes.Equal(b.Cert.RawIssuer, b.Cert.RawSubject) {
		return errors.New("block: genesis Issuer must equal Subject")
	}
	if !bytes.Equal(b.Cert.AuthorityKeyId, b.Cert.SubjectKeyId) {
		return errors.New("block: genesis Authority Key Identifier must be its own")
	}
	if err := b.Cert.CheckSignatureFrom(b.Cert); err != nil {
		return fmt.Errorf("block: genesis self-signature: %w", err)
	}
	return nil
}

// VerifyChild checks the two bindings to the parent and that the child
// continues the parent's stream. The parent may be an activated recovery block.
func VerifyChild(parent, child *Block) error {
	parent, err := reparse(parent)
	if err != nil {
		return fmt.Errorf("failed to reparse parent: %v", err.Error())
	}
	if child, err = reparse(child); err != nil {
		return fmt.Errorf("failed to reparse child: %v", err.Error())
	}
	if child.Stream.ID != parent.Stream.ID {
		return fmt.Errorf("block: stream_id %q, parent has %q", child.Stream.ID, parent.Stream.ID)
	}
	if child.Stream.Seq != parent.Stream.Seq+1 {
		return fmt.Errorf("block: seq %d does not follow parent seq %d", child.Stream.Seq, parent.Stream.Seq)
	}
	if child.ID != parent.ID {
		return fmt.Errorf("block: SPIFFE ID %s, parent has %s", child.ID, parent.ID)
	}
	if !bytes.Equal(child.PrevHash, parent.Hash()) {
		return errors.New("block: Previous Block is not the parent's hash")
	}
	if !bytes.Equal(child.Cert.RawIssuer, parent.Cert.RawSubject) {
		return errors.New("block: Issuer is not the parent's Subject")
	}
	if !bytes.Equal(child.Cert.AuthorityKeyId, parent.Cert.SubjectKeyId) {
		return errors.New("block: Authority Key Identifier is not the parent's Subject Key Identifier")
	}
	if err := child.Cert.CheckSignatureFrom(parent.Cert); err != nil {
		return fmt.Errorf("block: parent signature: %w", err)
	}
	// "equals the stream record byte for byte; a changed Origin is rejected"
	if parent.IsGenesis() {
		p, c := parent.Origin, child.Origin
		if p.Bootstrap != c.Bootstrap || !bytes.Equal(p.TokenFP, c.TokenFP) || p.IssuedBy != c.IssuedBy {
			return errors.New("block: Origin changed between genesis and block #1")
		}
	} else if !bytes.Equal(child.rawOrigin, parent.rawOrigin) {
		return errors.New("block: Origin is not copied forward byte for byte")
	}
	return nil
}

// VerifyPair checks no signatures; each must also pass VerifyChild.
func VerifyPair(head, recovery *Block) error {
	head, err := reparse(head)
	if err != nil {
		return fmt.Errorf("failed to reparse head: %v", err.Error())
	}
	if recovery, err = reparse(recovery); err != nil {
		return fmt.Errorf("failed to reparse recovery: %v", err.Error())
	}
	switch {
	case head.Stream.Role != RoleHead || recovery.Stream.Role != RoleRecovery:
		return errors.New("block: want one head and one recovery")
	case head.Stream.ID != recovery.Stream.ID || head.Stream.Seq != recovery.Stream.Seq:
		return errors.New("block: head and recovery must share stream_id and seq")
	case head.ID != recovery.ID:
		return errors.New("block: head and recovery must share the SPIFFE ID")
	case !bytes.Equal(head.PrevHash, recovery.PrevHash):
		return errors.New("block: head and recovery must share the Previous Block")
	case !bytes.Equal(head.Cert.RawIssuer, recovery.Cert.RawIssuer):
		return errors.New("block: head and recovery must share the Issuer")
	case !bytes.Equal(head.rawOrigin, recovery.rawOrigin):
		return errors.New("block: head and recovery must share the Origin")
	case samePublicKey(head.Cert.PublicKey, recovery.Cert.PublicKey):
		return errors.New("block: head and recovery must have different keys")
	case head.Cert.SerialNumber.Cmp(recovery.Cert.SerialNumber) == 0:
		return errors.New("block: head and recovery must have different serials")
	}
	return nil
}

func reparse(b *Block) (*Block, error) {
	if b == nil || b.Cert == nil {
		return nil, errors.New("block: nil block")
	}
	return Parse(b.Cert.Raw)
}

var (
	oidBasicConstraints = asn1.ObjectIdentifier{2, 5, 29, 19}
	oidKeyUsage         = asn1.ObjectIdentifier{2, 5, 29, 15}
)

type extIndex map[string]pkix.Extension

func indexExtensions(cert *x509.Certificate) extIndex {
	idx := extIndex{}
	for _, e := range cert.Extensions {
		idx[e.Id.String()] = e
	}
	return idx
}

func (x extIndex) value(oid asn1.ObjectIdentifier) ([]byte, bool) {
	e, ok := x[oid.String()]
	return e.Value, ok
}

func (x extIndex) critical(oid asn1.ObjectIdentifier) bool {
	return x[oid.String()].Critical
}

func samePublicKey(a, b crypto.PublicKey) bool {
	ak, ok := a.(interface{ Equal(crypto.PublicKey) bool })
	return ok && ak.Equal(b)
}

func orNow(t time.Time) time.Time {
	if t.IsZero() {
		return time.Now()
	}
	return t
}

func orValidity(d time.Duration) time.Duration {
	if d <= 0 {
		return DefaultValidity
	}
	return d
}
