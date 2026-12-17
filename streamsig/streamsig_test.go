package streamsig

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/base64"
	"strings"
	"testing"
	"time"
)

var testFields = Fields{
	Method:   "POST",
	Path:     "/metrics",
	BodyHash: bytes.Repeat([]byte{0xab}, 48),
	Host:     "api.kubecost.io",
}

var testNow = time.Date(2026, 12, 14, 18, 0, 0, 0, time.UTC)

func mustKey(t *testing.T) *mldsa.PrivateKey {
	t.Helper()
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func mustSign(t *testing.T, key *mldsa.PrivateKey) string {
	t.Helper()
	value, _, _, err := Sign(testFields, key, testNow)
	if err != nil {
		t.Fatal(err)
	}
	return value
}

func TestSignedBytesLayout(t *testing.T) {
	f := Fields{
		Method:   "POST",
		Path:     "/metrics",
		BodyHash: bytes.Repeat([]byte{0xab}, 48),
		Host:     "api.kubecost.io",
	}
	at := time.Date(2026, 12, 14, 18, 0, 0, 0, time.UTC)
	nonce := bytes.Repeat([]byte{0x01}, 16)

	want := "POST\n/metrics\n" + strings.Repeat("ab", 48) + "\napi.kubecost.io\n2026-12-14T18:00:00Z\n" + strings.Repeat("01", 16) + "\n"
	if got := string(signedBytes(f, at, nonce)); got != want {
		t.Fatalf("signedBytes =\n%q\nwant\n%q", got, want)
	}

	base := signedBytes(f, at, nonce)
	edits := map[string]func() []byte{
		"method":    func() []byte { g := f; g.Method = "GET"; return signedBytes(g, at, nonce) },
		"path":      func() []byte { g := f; g.Path = "/other"; return signedBytes(g, at, nonce) },
		"body hash": func() []byte { g := f; g.BodyHash = bytes.Repeat([]byte{0xac}, 48); return signedBytes(g, at, nonce) },
		"host":      func() []byte { g := f; g.Host = "evil.example"; return signedBytes(g, at, nonce) },
		"time":      func() []byte { return signedBytes(f, at.Add(time.Second), nonce) },
		"nonce":     func() []byte { return signedBytes(f, at, bytes.Repeat([]byte{0x02}, 16)) },
	}
	for name, edit := range edits {
		if bytes.Equal(edit(), base) {
			t.Errorf("changing the %s did not change the signed bytes", name)
		}
	}
}

func TestSignThenVerify(t *testing.T) {
	key := mustKey(t)
	value, at, nonce, err := Sign(testFields, key, testNow.Add(500*time.Millisecond))
	if err != nil {
		t.Fatal(err)
	}
	if !at.Equal(testNow) {
		t.Errorf("signed time = %v, want truncated to %v", at, testNow)
	}
	if len(nonce) != nonceSize {
		t.Errorf("nonce is %d bytes, want %d", len(nonce), nonceSize)
	}
	if !strings.HasPrefix(value, "t=2026-12-14T18:00:00Z,n=") {
		t.Errorf("value = %q", value)
	}
	if err := Verify(testFields, value, key.Public()); err != nil {
		t.Fatalf("Verify: %v", err)
	}
}

func TestVerifyRejectsTamperedFields(t *testing.T) {
	key := mustKey(t)
	value := mustSign(t, key)
	edits := map[string]func(*Fields){
		"method":    func(f *Fields) { f.Method = "GET" },
		"path":      func(f *Fields) { f.Path = "/other" },
		"body hash": func(f *Fields) { f.BodyHash = bytes.Repeat([]byte{0xac}, 48) },
		"host":      func(f *Fields) { f.Host = "evil.example" },
	}
	for name, edit := range edits {
		f := testFields
		edit(&f)
		if err := Verify(f, value, key.Public()); err == nil {
			t.Errorf("Verify accepted a changed %s", name)
		}
	}
}

func TestVerifyRejectsMalformedHeader(t *testing.T) {
	key := mustKey(t)
	value := mustSign(t, key)
	parts := strings.Split(value, ",")
	tPart, nPart, sPart := parts[0], parts[1], parts[2]
	enc := base64.StdEncoding

	other := mustKey(t)
	fromOtherKey := mustSign(t, other)

	cases := map[string]string{
		"empty":                "",
		"missing signature":    tPart + "," + nPart,
		"repeated time":        tPart + "," + tPart + "," + nPart + "," + sPart,
		"unknown part":         value + ",x=1",
		"time without seconds": "t=2026-12-14T18:00Z," + nPart + "," + sPart,
		"short nonce":          tPart + ",n=" + enc.EncodeToString(make([]byte, 8)) + "," + sPart,
		"signature not base64": tPart + "," + nPart + ",s=!!!",
		"short signature":      tPart + "," + nPart + ",s=" + enc.EncodeToString(make([]byte, 100)),
		"other key":            fromOtherKey,
	}
	for name, v := range cases {
		if err := Verify(testFields, v, key.Public()); err == nil {
			t.Errorf("Verify accepted %s", name)
		}
	}
}

func TestSignUsesAFreshNonce(t *testing.T) {
	key := mustKey(t)
	v1, _, n1, err := Sign(testFields, key, testNow)
	if err != nil {
		t.Fatal(err)
	}
	v2, _, n2, err := Sign(testFields, key, testNow)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(n1, n2) {
		t.Error("two signatures share a nonce")
	}
	if v1 == v2 {
		t.Error("two signatures share a header value")
	}
}

func TestVerifyRejectsNonMLDSAKey(t *testing.T) {
	key := mustKey(t)
	value := mustSign(t, key)
	ec, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(testFields, value, ec.Public()); err == nil || !strings.Contains(err.Error(), "ML-DSA-65") {
		t.Fatalf("Verify = %v, want a key type error", err)
	}
}
