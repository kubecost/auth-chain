package streamsig

import (
	"bytes"
	"crypto"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	Header     = "Stream-Sig"
	timeLayout = "2006-01-02T15:04:05Z"
	nonceSize  = 16
)

type Fields struct {
	Method string
	// Path is the request target as sent, URL.RequestURI(): escaped path plus
	// query. TODO(design): THE DESIGN SAYS "path"; WHETHER THAT INCLUDES THE
	// QUERY AND KEEPS ESCAPES IS NOT STATED. THE TESTBED SIGNS THE FULL TARGET.
	Path     string
	BodyHash []byte // SHA-384 of the body
	Host     string
	// Time and nonce travel in the header value, so they are not fields here.
}

// Sign returns the header value for one request, plus the time and nonce it
// signed so callers can log or test them.
//
// TODO(design): THE DESIGN NAMES THE SIX SIGNED ITEMS ONLY. TESTBED CHOICES: ONE
// ITEM PER LINE IN THAT ORDER, HEX FOR HASH AND NONCE, RFC 3339 UTC SECONDS, A
// 16-BYTE NONCE, HEADER `t=<time>,n=<nonce>,s=<signature>` WITH BASE64 NONCE
// AND SIGNATURE.
func Sign(f Fields, key crypto.Signer, now time.Time) (value string, t time.Time, nonce []byte, err error) {
	t = now.UTC().Truncate(time.Second)
	nonce = make([]byte, nonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return "", time.Time{}, nil, fmt.Errorf("failed to read random nonce: %v", err.Error())
	}
	sig, err := key.Sign(rand.Reader, signedBytes(f, t, nonce), crypto.Hash(0))
	if err != nil {
		return "", time.Time{}, nil, fmt.Errorf("failed to sign: %v", err.Error())
	}
	enc := base64.StdEncoding
	value = "t=" + t.Format(timeLayout) + ",n=" + enc.EncodeToString(nonce) + ",s=" + enc.EncodeToString(sig)
	return value, t, nonce, nil
}

// Verify checks the header value against the request fields and the head's
// public key. Clock skew and nonce replay are streamauth's checks.
func Verify(f Fields, value string, pub crypto.PublicKey) error {
	pk, ok := pub.(*mldsa.PublicKey)
	if !ok || pk.Parameters() != mldsa.MLDSA65() {
		return errors.New("streamsig: public key is not ML-DSA-65")
	}
	t, nonce, sig, err := parseValue(value)
	if err != nil {
		return fmt.Errorf("failed to parse header value: %v", err.Error())
	}
	if err := mldsa.Verify(pk, signedBytes(f, t, nonce), sig, nil); err != nil {
		return fmt.Errorf("failed to verify signature: %v", err.Error())
	}
	return nil
}

// parseValue reads `t=<time>,n=<nonce>,s=<signature>` and rejects anything
// else: missing or repeated parts, a time not in timeLayout, a nonce of the
// wrong size, or a signature of the wrong size.
func parseValue(value string) (t time.Time, nonce, sig []byte, err error) {
	var tStr, nStr, sStr string
	seen := map[string]bool{}
	for _, part := range strings.Split(value, ",") {
		k, v, ok := strings.Cut(part, "=")
		if !ok || seen[k] {
			return time.Time{}, nil, nil, fmt.Errorf("bad part %q", part)
		}
		seen[k] = true
		switch k {
		case "t":
			tStr = v
		case "n":
			nStr = v
		case "s":
			sStr = v
		default:
			return time.Time{}, nil, nil, fmt.Errorf("unknown part %q", k)
		}
	}
	if !seen["t"] || !seen["n"] || !seen["s"] {
		return time.Time{}, nil, nil, errors.New("missing t, n or s")
	}
	t, err = time.Parse(timeLayout, tStr)
	if err != nil || t.Format(timeLayout) != tStr {
		return time.Time{}, nil, nil, fmt.Errorf("bad time %q", tStr)
	}
	enc := base64.StdEncoding
	if nonce, err = enc.DecodeString(nStr); err != nil || len(nonce) != nonceSize {
		return time.Time{}, nil, nil, fmt.Errorf("bad nonce %q", nStr)
	}
	if sig, err = enc.DecodeString(sStr); err != nil || len(sig) != mldsa.MLDSA65SignatureSize {
		return time.Time{}, nil, nil, errors.New("bad signature")
	}
	return t, nonce, sig, nil
}

// signedBytes is the one definition of what gets signed: "method, path, body
// hash, host, time and nonce", one per line in that order. HTTP forbids
// newlines in the method, path and host, so no escaping is needed.
func signedBytes(f Fields, t time.Time, nonce []byte) []byte {
	var b bytes.Buffer
	for _, s := range []string{
		f.Method,
		f.Path,
		hex.EncodeToString(f.BodyHash),
		f.Host,
		t.UTC().Format(timeLayout),
		hex.EncodeToString(nonce),
	} {
		b.WriteString(s)
		b.WriteByte('\n')
	}
	return b.Bytes()
}
