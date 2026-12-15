package api

// "Both go to the streamauth service in one EXTEND call with the head hash and
// a proof signed by the head key."
type ExtendRequest struct {
	HeadHash []byte // SHA-384 of the current head certificate
	Head     []byte // next head, DER
	Recovery []byte // recovery block, DER
	Proof    []byte // TODO(design): CONTENTS UNSPECIFIED
}

// An acknowledgement. Origin comes from the genesis and status replies, never
// from EXTEND (decided 2026-12-15).
type ExtendResponse struct{}
