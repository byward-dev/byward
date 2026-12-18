package token

import "slices"

// Purpose names what a key ring seals: a Box's kind of content, or one of the Sealer's token types.
// Each ring key derives one key per purpose (derive), so the set is closed: a misspelt purpose would
// seal with a key of its own, and every artifact of that kind would stop opening. A Box also binds
// its purpose as associated data; the Sealer binds its Type, which maps to its purpose (Type.purpose).
type Purpose string

// The sealing purposes. The first eight are Boxes; the last two are the Sealer's token types.
const (
	PurposeLogin       Purpose = "login"        // the broker's sign-in in progress (ADR-0007 §3)
	PurposeIdPTokens   Purpose = "idp-tokens"   // the IdP tokens kept in the store (ADR-0006 §1)
	PurposeConsent     Purpose = "consent"      // a consent answer
	PurposeConsentHint Purpose = "consent-hint" // the remembered-consent hint cookie
	PurposeMCPSession  Purpose = "mcp-session"  // the MCP session ID
	// PurposeGatewaySession seals a gateway resource's legacy client session state (ADR-0036 §10), a
	// kind of its own: a direct resource's session ID never opens as one, nor the reverse.
	PurposeGatewaySession Purpose = "gateway-session"
	// PurposeRequestState seals the requestState of a gateway call parked on a legacy upstream's
	// elicitation (ADR-0036 §3, design D): the caller, the tool, the round and the park it resumes.
	PurposeRequestState Purpose = "request-state"
	// PurposeRelay seals what the store relay carries between replicas for a parked call (ADR-0036
	// §3, design D): the client's answer to the replica holding the call, and its outcome back. A
	// kind of its own: a requestState never opens as a relay row, nor the reverse.
	PurposeRelay       Purpose = "gateway-relay"
	PurposeAccessToken Purpose = "access-token" // the Sealer's Access tokens
	PurposeCode        Purpose = "code"         // the Sealer's authorization Codes
)

// purposes are every sealing purpose: a ring key derives a key for each at load.
var purposes = append(slices.Clone(boxPurposes), PurposeAccessToken, PurposeCode)

// boxPurposes are the purposes a Box may seal for. The Sealer's two are not among them, so a Box
// never shares a purpose, nor a key, with the proxy's tokens.
var boxPurposes = []Purpose{PurposeLogin, PurposeIdPTokens, PurposeConsent, PurposeConsentHint, PurposeMCPSession, PurposeGatewaySession, PurposeRequestState, PurposeRelay}

func isBoxPurpose(p Purpose) bool { return slices.Contains(boxPurposes, p) }
