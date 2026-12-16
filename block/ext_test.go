package block

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

func TestStreamEncodingIsFixedOrderKeyValueList(t *testing.T) {
	s := Stream{ID: "st_7Q2k9", Seq: 1042, Role: RoleHead}
	got, err := s.encode()
	if err != nil {
		t.Fatal(err)
	}
	if want := "stream_id=st_7Q2k9;seq=1042;role=head;"; string(got) != want {
		t.Fatalf("encode = %q, want %q", got, want)
	}
	back, err := decodeStream(got)
	if err != nil {
		t.Fatal(err)
	}
	if back != s {
		t.Fatalf("round trip = %+v, want %+v", back, s)
	}
}

func TestOriginEncodingRoundTripsByteForByte(t *testing.T) {
	o := Origin{
		Bootstrap:  BootstrapToken,
		TokenFP:    bytes.Repeat([]byte{0xab}, TokenFingerprintSize),
		IssuedBy:   "alex@example.com",
		ApprovedBy: "a;b=c%d e",
		ApprovedAt: time.Date(2026, 12, 10, 19, 2, 0, 0, time.UTC),
	}
	enc, err := o.Encode()
	if err != nil {
		t.Fatal(err)
	}
	want := "bootstrap=token;token_fp=" + strings.Repeat("ab", 16) +
		";issued_by=alex@example.com;approved_by=a%3Bb%3Dc%25d e;approved_at=2026-12-10T19:02:00Z;"
	if string(enc) != want {
		t.Fatalf("encode = %q\nwant     %q", enc, want)
	}
	back, err := decodeOrigin(enc)
	if err != nil {
		t.Fatal(err)
	}
	again, err := back.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(again, enc) {
		t.Fatalf("decode then encode changed the bytes:\n%q\n%q", again, enc)
	}
}

func TestOriginAllowsEmptyApprovalOnlyAsAPair(t *testing.T) {
	base := Origin{Bootstrap: BootstrapToken, TokenFP: make([]byte, TokenFingerprintSize), IssuedBy: "alex@example.com"}
	enc, err := base.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(string(enc), "approved_by=;approved_at=;") {
		t.Fatalf("unapproved encoding = %q", enc)
	}
	half := base
	half.ApprovedBy = "hunter@example.com"
	if _, err := half.Encode(); err == nil {
		t.Fatal("approved_by without approved_at was accepted")
	}
}

func TestDecodeListRejectsNonCanonicalInput(t *testing.T) {
	for _, in := range []string{
		"seq=1;stream_id=st;role=head;",         // wrong order
		"stream_id=st;seq=1;role=head",          // missing final ';'
		"stream_id=st;seq=1;role=head;extra=1;", // extra key
		"stream_id=s%74;seq=1;role=head;",       // escaped a printable character
		"stream_id=st;seq=01;role=head;",        // leading zero
		"stream_id=st;seq=1;role=boss;",         // unknown role
		"stream_id=;seq=1;role=head;",           // empty id
		"stream_id=st;seq=1;role=head%;",        // truncated escape
		"stream_id=st; seq=1;role=head;",        // stray space
	} {
		if _, err := decodeStream([]byte(in)); err == nil {
			t.Errorf("decodeStream(%q) accepted non-canonical input", in)
		}
	}
}

func TestDecodeOriginRejectsBadFields(t *testing.T) {
	fp := strings.Repeat("ab", 16)
	for _, in := range []string{
		"bootstrap=token;token_fp=" + strings.ToUpper(fp) + ";issued_by=a;approved_by=;approved_at=;",
		"bootstrap=token;token_fp=abab;issued_by=a;approved_by=;approved_at=;",
		"bootstrap=token;token_fp=" + fp + ";issued_by=a;approved_by=b;approved_at=;",
		"bootstrap=token;token_fp=" + fp + ";issued_by=a;approved_by=b;approved_at=2026-12-10T19:02Z;",
		"bootstrap=;token_fp=" + fp + ";issued_by=a;approved_by=;approved_at=;",
	} {
		if _, err := decodeOrigin([]byte(in)); err == nil {
			t.Errorf("decodeOrigin(%q) accepted bad input", in)
		}
	}
}
