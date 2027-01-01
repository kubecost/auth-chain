package api

// "The API's middleware takes the certificate from the handshake and the header
// and asks the streamauth service to verify."
type VerifyRequest struct {
	Certificate []byte // client certificate from the mTLS handshake, DER
	Header      string // Stream-Sig value
	Method      string
	Path        string
	Host        string
	BodyHash    []byte // SHA-384 of the body
}

// "Three outcomes. Head allows. Retired or void is a suspected fork: halt and
// alert. A pending twin outside ACTIVATE, or anything unknown, is a 401."
type Outcome string

const (
	OutcomeAllow  Outcome = "allow"
	OutcomeFork   Outcome = "fork"
	OutcomeReject Outcome = "reject"
)

// "What the API gets back. The stream's tenant, agent, tier and issuer for its
// request context."
type VerifyResponse struct {
	Outcome Outcome
	Tenant  string
	Agent   string
	Tier    string // TODO(design): TIER VALUES ARE UNNAMED
	Issuer  string
}
