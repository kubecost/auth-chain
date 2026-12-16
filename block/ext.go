package block

import (
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// "The three AuthChain extensions live under an interim arc, `2.25.482060519`,
// a random 31-bit component under the 2.25 root." The permanent home is a
// sub-arc under IBM's private enterprise number 1.3.6.1.4.1.2 (open question).
var (
	oidArc           = asn1.ObjectIdentifier{2, 25, 482060519}
	oidStream        = append(append(asn1.ObjectIdentifier{}, oidArc...), 1)
	oidPreviousBlock = append(append(asn1.ObjectIdentifier{}, oidArc...), 2)
	oidOrigin        = append(append(asn1.ObjectIdentifier{}, oidArc...), 3)
)

// "Stream and Origin are UTF-8 `key=value;` lists in a fixed key order with no
// whitespace; inside a value only `=`, `;`, `%` and bytes outside printable
// ASCII are percent-encoded, so emails and timestamps read literally in
// openssl output and the lists compare byte for byte. `approved_at` is RFC
// 3339 UTC with seconds." (design, 2026-12-15)
// TODO(design): THE TOKEN_FP ENCODING (LOWERCASE HEX HERE) IS NOT STATED.

type Role string

const (
	RoleHead     Role = "head"
	RoleRecovery Role = "recovery"
)

type Stream struct {
	ID   string
	Seq  uint64
	Role Role
}

var streamKeys = []string{"stream_id", "seq", "role"}

func (s Stream) encode() ([]byte, error) {
	if s.ID == "" {
		return nil, errors.New("block: empty stream_id")
	}
	if s.Role != RoleHead && s.Role != RoleRecovery {
		return nil, fmt.Errorf("block: unknown role %q", s.Role)
	}
	return encodeList(streamKeys, []string{s.ID, strconv.FormatUint(s.Seq, 10), string(s.Role)}), nil
}

func decodeStream(b []byte) (Stream, error) {
	v, err := decodeList(b, streamKeys)
	if err != nil {
		return Stream{}, fmt.Errorf("block: Stream extension: %w", err)
	}
	seq, err := strconv.ParseUint(v[1], 10, 64)
	if err != nil || strconv.FormatUint(seq, 10) != v[1] {
		return Stream{}, fmt.Errorf("block: Stream extension: bad seq %q", v[1])
	}
	s := Stream{ID: v[0], Seq: seq, Role: Role(v[2])}
	if s.ID == "" {
		return Stream{}, errors.New("block: Stream extension: empty stream_id")
	}
	if s.Role != RoleHead && s.Role != RoleRecovery {
		return Stream{}, fmt.Errorf("block: Stream extension: unknown role %q", s.Role)
	}
	return s, nil
}

type Bootstrap string

const (
	// TODO(design): ONLY THE ENROLLMENT-TOKEN VALUE APPEARS IN THE DIAGRAMS
	// ("bootstrap = token"). THE W3ID AND WORKLOAD IDENTITY VALUES ARE UNNAMED.
	BootstrapToken Bootstrap = "token"
	// "The token fingerprint, the first sixteen bytes of SHA-384 of the credential"
	TokenFingerprintSize = 16
	// "`approved_at` is RFC 3339 UTC with seconds."
	approvedAtLayout = "2006-01-02T15:04:05Z"
)

type Origin struct {
	Bootstrap  Bootstrap
	TokenFP    []byte
	IssuedBy   string
	ApprovedBy string
	ApprovedAt time.Time
}

func (o Origin) Approved() bool { return o.ApprovedBy != "" && !o.ApprovedAt.IsZero() }

var originKeys = []string{"bootstrap", "token_fp", "issued_by", "approved_by", "approved_at"}

// Encode is streamauth's: it is the only author of Origin.
func (o Origin) Encode() ([]byte, error) {
	if o.Bootstrap == "" {
		return nil, errors.New("block: empty bootstrap")
	}
	if len(o.TokenFP) != TokenFingerprintSize {
		return nil, fmt.Errorf("block: token_fp is %d bytes, want %d", len(o.TokenFP), TokenFingerprintSize)
	}
	if o.IssuedBy == "" {
		return nil, errors.New("block: empty issued_by")
	}
	if (o.ApprovedBy == "") != o.ApprovedAt.IsZero() {
		return nil, errors.New("block: approved_by and approved_at must both be set or both be empty")
	}
	at := ""
	if !o.ApprovedAt.IsZero() {
		at = o.ApprovedAt.UTC().Format(approvedAtLayout)
	}
	return encodeList(originKeys, []string{
		string(o.Bootstrap), hex.EncodeToString(o.TokenFP), o.IssuedBy, o.ApprovedBy, at,
	}), nil
}

func decodeOrigin(b []byte) (Origin, error) {
	v, err := decodeList(b, originKeys)
	if err != nil {
		return Origin{}, fmt.Errorf("block: Origin extension: %w", err)
	}
	fp, err := hex.DecodeString(v[1])
	if err != nil || len(fp) != TokenFingerprintSize || hex.EncodeToString(fp) != v[1] {
		return Origin{}, fmt.Errorf("block: Origin extension: bad token_fp %q", v[1])
	}
	o := Origin{Bootstrap: Bootstrap(v[0]), TokenFP: fp, IssuedBy: v[2], ApprovedBy: v[3]}
	if v[4] != "" {
		o.ApprovedAt, err = time.Parse(approvedAtLayout, v[4])
		if err != nil || o.ApprovedAt.Format(approvedAtLayout) != v[4] {
			return Origin{}, fmt.Errorf("block: Origin extension: bad approved_at %q", v[4])
		}
	}
	if o.Bootstrap == "" || o.IssuedBy == "" {
		return Origin{}, errors.New("block: Origin extension: empty bootstrap or issued_by")
	}
	if (o.ApprovedBy == "") != o.ApprovedAt.IsZero() {
		return Origin{}, errors.New("block: Origin extension: approved_by and approved_at must both be set or both be empty")
	}
	return o, nil
}

func encodeList(keys, values []string) []byte {
	var sb strings.Builder
	for i, k := range keys {
		sb.WriteString(k)
		sb.WriteByte('=')
		sb.WriteString(percentEncode(values[i]))
		sb.WriteByte(';')
	}
	return []byte(sb.String())
}

// decodeList requires exactly keys, in order, canonically encoded, so that
// decode then encode returns the input byte for byte.
func decodeList(b []byte, keys []string) ([]string, error) {
	s := string(b)
	values := make([]string, len(keys))
	for i, k := range keys {
		prefix := k + "="
		if !strings.HasPrefix(s, prefix) {
			return nil, fmt.Errorf("want key %q at position %d", k, i)
		}
		s = s[len(prefix):]
		end := strings.IndexByte(s, ';')
		if end < 0 {
			return nil, fmt.Errorf("value of %q is not terminated by ';'", k)
		}
		raw := s[:end]
		v, err := percentDecode(raw)
		if err != nil || percentEncode(v) != raw {
			return nil, fmt.Errorf("value of %q is not canonically percent-encoded", k)
		}
		values[i] = v
		s = s[end+1:]
	}
	if s != "" {
		return nil, fmt.Errorf("trailing data %q", s)
	}
	return values, nil
}

func percentEncode(s string) string {
	var sb strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !mustEncode(c) {
			sb.WriteByte(c)
			continue
		}
		fmt.Fprintf(&sb, "%%%02X", c)
	}
	return sb.String()
}

func percentDecode(s string) (string, error) {
	var sb strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c != '%' {
			sb.WriteByte(c)
			continue
		}
		if i+2 >= len(s) {
			return "", errors.New("truncated percent escape")
		}
		v, err := strconv.ParseUint(s[i+1:i+3], 16, 8)
		if err != nil {
			return "", fmt.Errorf("failed to parse percent escape: %v", err.Error())
		}
		sb.WriteByte(byte(v))
		i += 2
	}
	return sb.String(), nil
}

// mustEncode is the design's set: `=`, `;`, `%` and anything outside
// printable ASCII (0x20 to 0x7E).
func mustEncode(c byte) bool {
	return c == '=' || c == ';' || c == '%' || c < 0x20 || c > 0x7e
}
