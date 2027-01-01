package entra

import (
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/byward-dev/byward/internal/idp"
)

// Codes whose class ADR-0012 §6 fixes.
var (
	signInAgainCodes   = map[int]bool{700082: true, 70043: true, 50076: true, 65001: true}
	invalidClientCodes = map[int]bool{7000222: true, 7000215: true, 700016: true, 5002723: true, 700027: true}
)

type page struct{ user, operator string }

// pages are the friendly error pages of ADR-0012 §7; error_description is never shown raw.
var pages = map[int]page{
	50020: {"Your account is not from the organisation this service belongs to.",
		"AADSTS50020: the user's home tenant is not allowed; check the tenant setting or invite the user as a guest."},
	50105: {"You have not been given access to this service. Ask its administrator to assign you.",
		"AADSTS50105: assignment is required on the enterprise application; assign the user or a group."},
	65001: {"This service has not been approved in your organisation yet. Ask its administrator.",
		"AADSTS65001: consent missing; grant admin consent for the app's API permissions."},
	50011: {"The service is misconfigured. Tell its administrator.",
		"AADSTS50011: the redirect URI is not registered; add https://<proxy>/callback/entra to the app registration (Web platform)."},
	53003: {"Your organisation's access policy blocked this sign-in.",
		"AADSTS53003: blocked by Conditional Access; check the sign-in log for the policy."},
	700016: {"The service is misconfigured. Tell its administrator.",
		"AADSTS700016: the client ID is not registered in this tenant; check the client ID and tenant."},
	7000222: {"The service is temporarily unavailable. Tell its administrator.",
		"AADSTS7000222: the client secret has expired; create a new one (or switch to a certificate)."},
	90072: {"Your account cannot sign in to this organisation. Ask its administrator to invite you.",
		"AADSTS90072: the external account does not exist in this tenant; invite it as a guest."},
}

var aadstsPrefix = regexp.MustCompile(`^AADSTS(\d+):`)

// codeOf takes the first error_codes entry, or the AADSTS prefix of error_description.
func codeOf(codes []int, description string) int {
	if len(codes) > 0 {
		return codes[0]
	}
	if m := aadstsPrefix.FindStringSubmatch(description); m != nil {
		if n, err := strconv.Atoi(m[1]); err == nil {
			return n
		}
	}
	return 0
}

// frontChannelIDs reads the trace and correlation IDs from an error_description Entra sent through
// the browser, where they have no field of their own: its "Trace ID: " and "Correlation ID: " lines.
// Only a value that is a GUID is kept, since the query can be forged, and nothing else of the
// description is read, since it may name the user (ADR-0021 §7, #1021).
func frontChannelIDs(description string) (trace, corr string) {
	for line := range strings.Lines(description) {
		line = strings.TrimSpace(line)
		if v, ok := strings.CutPrefix(line, "Trace ID: "); ok && idp.IsGUID(v) {
			trace = v
		}
		if v, ok := strings.CutPrefix(line, "Correlation ID: "); ok && idp.IsGUID(v) {
			corr = v
		}
	}
	return trace, corr
}

// browserHints are the codes whose operator hint callbackError keeps: those Microsoft documents as coming to
// the app through the browser. 50105 does, for prompt=none
// (https://learn.microsoft.com/en-us/entra/identity-platform/reference-breaking-changes, October 2021). For
// the other pages' codes no document says so (looked up 2027-01-01), and advice to replace a secret, say, on
// a forger's word does harm.
var browserHints = map[int]bool{50105: true}

// callbackError is the failure a callback query names. The query is the browser's and anyone can forge it,
// so the error is unconfirmed (#1311) and never alerts the operator (#204); a rejected credential shows at the
// token endpoint. Only a code with a page stays its Code, which the audit stream names; any other, which could
// be any number, goes to the log alone, of 7 digits at most, as Entra's longest has.
func callbackError(cb idp.CallbackResult) *idp.Error {
	trace, corr := frontChannelIDs(cb.ErrorDescription)
	e := newError(0, cb.Error, cb.ErrorDescription, nil, trace, corr)
	e.Alert, e.Unconfirmed = "", true
	if _, known := pages[e.Code]; !known && e.Code != 0 {
		e.Err = errors.New("entra: a code that byward doesn't know")
		if e.Code <= 9999999 {
			e.Err = fmt.Errorf("entra: code %d, which byward doesn't know", e.Code)
		}
		e.Code = 0
	}
	if !browserHints[e.Code] {
		e.OperatorHint = ""
	}
	return e
}

// classify maps an Entra error to the broker's action (ADR-0012 §6).
func classify(status int, oauth string, code int) (idp.Class, idp.Alert) {
	switch {
	case invalidClientCodes[code] || oauth == "invalid_client":
		return idp.Unavailable, idp.AlertCredentialRejected
	case signInAgainCodes[code]:
		return idp.SignInAgain, ""
	case oauth == "unauthorized_client": // the app may not use the grant (RFC 6749 §5.2), as in the OIDC adapter
		return idp.GenericClass(status, oauth), idp.AlertCredentialRejected
	}
	return idp.GenericClass(status, oauth), ""
}

// newError is Entra's failure. trace and corr are kept only as GUIDs, which Entra's are: they are logged,
// and any other text is the answer's own (invariant 2, #1304).
func newError(status int, oauth, description string, codes []int, trace, corr string) *idp.Error {
	if !idp.IsGUID(trace) {
		trace = ""
	}
	if !idp.IsGUID(corr) {
		corr = ""
	}
	code := codeOf(codes, description)
	class, alert := classify(status, oauth, code)
	e := &idp.Error{Class: class, OAuth: oauth, Code: code, Status: status, TraceID: trace, CorrelationID: corr,
		Alert: alert, Description: description, UserMessage: "Sign-in failed. Try again, or tell the service's administrator."}
	if pg, ok := pages[code]; ok {
		e.UserMessage, e.OperatorHint = pg.user, pg.operator
	}
	return e
}
