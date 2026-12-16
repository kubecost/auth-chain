package api

// "A genesis for a `(tenant, agent)` that already has a live stream is hard
// signal H7: the genesis is refused and the live stream is halted at once."
type GenesisRequest struct {
	TrustDomain string
	Tenant      string
	Agent       string
	Bootstrap   string // "token" on the enrollment-token tier
	TokenFP     []byte // SHA-384 prefix of the enrollment token
	IssuedBy    string
}

// "The genesis reply returns the canonical Origin string: complete for W3ID,
// which is auto-approved; without the approval fields on the other tiers."
type GenesisResponse struct {
	StreamID string
	Origin   []byte // the exact bytes block #0 carries
}

// "A status call returns the completed string once the approval queue clears
// the stream."
type StatusRequest struct {
	StreamID string
}

type StatusResponse struct {
	Status string // TODO(design): STATUS VALUES ARE active, held, halted, stale, pending; THE WIRE FORM IS UNSPECIFIED
	Origin []byte // the exact bytes the next blocks carry; without the approval fields while pending
}
