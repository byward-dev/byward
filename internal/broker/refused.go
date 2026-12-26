package broker

import (
	"errors"
	"net/http"

	"github.com/byward-dev/byward/internal/audit"
	"github.com/byward-dev/byward/internal/registration"
)

// authorization_refused reasons (#812): why /authorize refused a request or /consent an answer, by
// their own checks. A refused request that is redirected to the client has the OAuth error code it
// was sent as its reason, but for pkce, which is its invalid_request split out.
const (
	refusedUnknownClient   = "unknown_client"   // no such client, or not one this proxy accepts
	refusedClientDenied    = "client_denied"    // a CIMD client ID on the operator's denylist
	refusedMetadataRefused = "metadata_refused" // a CIMD client whose metadata document is refused
	refusedRedirectURI     = "redirect_uri"     // a redirect URI the client may not use
	refusedPKCE            = "pkce"             // no S256 code challenge, or a malformed one
	refusedOrigin          = "origin"           // a consent answer not from the consent page (CSRF check)
	refusedInvalidRequest  = "invalid_request"  // a request or answer that cannot be used as sent
	refusedExpired         = "expired"          // a consent page answered after its flow expired
	refusedInvalidFlow     = "invalid_flow"     // a consent answer whose sealed flow does not open
	refusedBinding         = "binding"          // a consent answer from another browser than the page's
	refusedAnswered        = "answered"         // a consent page answered again, differently
	refusedTooSoon         = "too_soon"         // Allow within ConsentDelay: the page is shown again
	refusedUnconfirmed     = "unconfirmed"      // Allow without the confirmation box ticked: the page is shown again
)

// refuseAuthorization records an authorization_refused event: limited per source, since its sender is
// not signed in (ADR-0021 §5). e holds the reason and what is known of the client; never a code,
// state, PKCE value or token.
func (b *Broker) refuseAuthorization(r *http.Request, e audit.Event) {
	e.Name, e.Outcome = audit.AuthorizationRefused, audit.Failure
	b.cfg.Audit.RecordUnauthenticated(r, e)
}

// clientRefusal is the authorization_refused event for a client lookup that failed with err, which
// wraps registration.ErrUnknownClient. The client ID is in it only when it is not request text: a
// CIMD client ID that is a valid one, for refused metadata (as clientLookupFailed names it). A denied
// client is named by the operator's denylist entry instead, which matches the ID up to spelling.
// Its classes are those refusalReason (token.go) ends a grant for: keep both in step.
func clientRefusal(clientID string, err error) audit.Event {
	e := audit.Event{Reason: refusedUnknownClient}
	var denied *registration.ClientDeniedError
	switch {
	case errors.As(err, &denied):
		e.Reason, e.DenylistEntry = refusedClientDenied, denied.Entry
	case errors.Is(err, registration.ErrMetadataRefused):
		e.Reason = refusedMetadataRefused
		if registration.IsCIMDURL(clientID) && registration.ValidateCIMDURL(clientID) == nil {
			e.ClientID = clientID
		}
	}
	return e
}
