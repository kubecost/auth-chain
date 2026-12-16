package api

// "Both go to the streamauth service in one EXTEND call with the head hash and
// a proof signed by the head key."
type ExtendRequest struct {
	HeadHash []byte // SHA-384 of the current head certificate
	Head     []byte // next head, DER
	Recovery []byte // recovery block, DER
	Proof    []byte // TODO(design): CONTENTS UNSPECIFIED
}

// "once the approval queue clears the stream, the next EXTEND acknowledgement
// and the status call return the completed string. The client copies those
// bytes into every block it mints (decided 2026-12-15)."
type ExtendResponse struct {
	Origin []byte // the exact bytes the next blocks carry; without the approval fields while pending
}
