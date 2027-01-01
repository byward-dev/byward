package idp

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
)

// Class says what the broker should do about an IdP error (ADR-0011 §1).
type Class int

// Error classes.
const (
	// Fatal: the request cannot succeed (bad configuration, protocol violation).
	Fatal Class = iota
	// SignInAgain: the user must log in again (expired or revoked grant, consent, MFA).
	SignInAgain
	// Unavailable: try later. Includes invalid_client on sign-in and refresh, so a broken credential
	// never signs everyone out; a downstream-token exchange answers it Fatal (#755).
	Unavailable
)

func (c Class) String() string {
	switch c {
	case SignInAgain:
		return "sign_in_again"
	case Unavailable:
		return "unavailable"
	}
	return "fatal"
}

// ErrCredential marks a ClientAuth failure: the credential could not be made, such as from an
// unreadable or empty client assertion file, so the request never left the proxy.
var ErrCredential = errors.New("idp: the client credential could not be made")

// Error is an IdP failure. The IdP's error_description may carry user identifiers, so neither
// Error() nor LogAttrs includes it, and no log line or page shows it (ADR-0021 §7).
type Error struct {
	Class Class
	// OAuth is the RFC 6749 error value, if the IdP sent one, as it sent it: a log or a page shows ShownOAuth.
	OAuth string
	// Code is the IdP's own error code (Entra AADSTS number), 0 if none.
	Code int
	// Status is the HTTP status of the token response, 0 for callback errors.
	Status        int
	TraceID       string
	CorrelationID string
	// Alert, when set, asks for an operator alert: the error will not go away without the
	// operator (#204). It names why, as a bounded metric label. It comes only from the IdP's back
	// channel or the proxy's own credential, never from a callback query.
	Alert Alert
	// Unconfirmed marks an error that came in a callback query: the browser brought it and can forge it,
	// so the IdP may never have said it (#1311).
	Unconfirmed bool
	// UserMessage is safe to show on an error page and may be empty (the caller supplies a
	// default); OperatorHint names the fix.
	UserMessage  string
	OperatorHint string
	// Description is the IdP's error_description. Nothing logs or shows it (ADR-0021 §7); it is
	// kept so tests can assert that.
	Description string
	Err         error
}

func (e *Error) Error() string {
	var b strings.Builder
	fmt.Fprintf(&b, "idp: %s", e.Class)
	if e.Unconfirmed {
		b.WriteString(" unconfirmed")
	}
	if e.OAuth != "" {
		fmt.Fprintf(&b, " error=%s", e.ShownOAuth())
	}
	if e.Code != 0 {
		fmt.Fprintf(&b, " code=%d", e.Code)
	}
	if e.Status != 0 {
		fmt.Fprintf(&b, " status=%d", e.Status)
	}
	if e.TraceID != "" {
		fmt.Fprintf(&b, " trace_id=%s", e.TraceID)
	}
	if e.CorrelationID != "" {
		fmt.Fprintf(&b, " correlation_id=%s", e.CorrelationID)
	}
	if e.Err != nil {
		fmt.Fprintf(&b, ": %v", e.Err)
	}
	return b.String()
}

func (e *Error) Unwrap() error { return e.Err }

// IsOAuthCode reports whether s has the form of every registered OAuth error code: lower-case letters
// and _, 1 to 64 of them. It is narrower than RFC 6749 §4.1.2.1, which allows most printable ASCII and any
// length, so that no free text of a sender's (spaces, digits, capitals, punctuation) reaches a log
// or a page.
func IsOAuthCode(s string) bool {
	return s != "" && len(s) <= 64 && strings.Trim(s, "abcdefghijklmnopqrstuvwxyz_") == ""
}

// ShownOAuth is e.OAuth as a log, doctor or a hint may show it: as it is when it IsOAuthCode, else a
// fixed text, since the IdP gets byward's credential and could answer with it (invariant 2, #1304).
func (e *Error) ShownOAuth() string {
	if e.OAuth != "" && !IsOAuthCode(e.OAuth) {
		return "(not shown: no OAuth error code)"
	}
	return e.OAuth
}

// Alert is why an IdP error needs the operator; "" means it does not. The values are metric labels
// (byward_idp_alerts_total{reason}), so the set stays small.
type Alert string

// Alert reasons.
const (
	// AlertCredentialUnusable: the proxy could not even make its client credential (a broken
	// certificate or key, an unreadable federated token file); nothing was sent.
	AlertCredentialUnusable Alert = "credential_unusable" //nolint:gosec // G101: a metric label, not a credential
	// AlertCredentialRejected: the IdP refused the proxy's credential or client ID (invalid_client,
	// an expired secret, an unregistered app, Auth0's access_denied 401).
	AlertCredentialRejected Alert = "credential_rejected" //nolint:gosec // G101: a metric label, not a credential
	// AlertProtocol: the IdP answered in a way the protocol does not allow (a success without
	// tokens).
	AlertProtocol Alert = "protocol"
)

// Alerts is every alert reason, for metrics that export each at 0 from the start.
var Alerts = []Alert{AlertCredentialUnusable, AlertCredentialRejected, AlertProtocol}

// Hint is the operator's fix for the alert reason, for when the IdP's error names none; never empty
// for a reason.
func (a Alert) Hint() string {
	switch a {
	case AlertCredentialRejected:
		return "the IdP refused the proxy's client credential or client ID: check the client ID, and that the secret or certificate is current and registered on the app"
	case AlertCredentialUnusable:
		return "the proxy could not build its client credential: check that the certificate, key or federated token file is readable and valid"
	case AlertProtocol:
		return "the IdP answered against the protocol: check the IdP's endpoints and status"
	case "":
		return ""
	}
	return "the IdP refused the proxy: check the proxy's IdP settings and the IdP's status"
}

// checkFirst is what an operator does before acting on an unconfirmed error.
const checkFirst = "not confirmed by the IdP: the browser brought this error and can forge it. First find the sign-in in the IdP's own log and check that it failed with this error"

// Fix is the operator's fix for e: the IdP's own hint, else its alert's default; "" for neither. An
// Unconfirmed error's begins with checkFirst, and is only that when it has no hint. Every part is
// byward's own fixed text, never the IdP's or the browser's.
func (e *Error) Fix() string {
	if e.Unconfirmed {
		if e.OperatorHint == "" {
			return checkFirst
		}
		return checkFirst + ". If it did: " + e.OperatorHint
	}
	if e.OperatorHint != "" {
		return e.OperatorHint
	}
	return e.Alert.Hint()
}

// LogAttrs are the IdP's own identifiers of e for an operator's log line (ADR-0021 §7): its error
// code (idp_error_code), trace_id and correlation_id, each only when the IdP sent it, after
// unconfirmed=true when they came through the browser. The error_description is never among them.
func (e *Error) LogAttrs() []any {
	var attrs []any
	if e.Unconfirmed {
		attrs = append(attrs, "unconfirmed", true)
	}
	if e.Code != 0 {
		attrs = append(attrs, "idp_error_code", e.Code)
	}
	if e.TraceID != "" {
		attrs = append(attrs, "trace_id", e.TraceID)
	}
	if e.CorrelationID != "" {
		attrs = append(attrs, "correlation_id", e.CorrelationID)
	}
	return attrs
}

// ReportAlert reports err when it asks for an IdP alert (#204): count is told the operation and the
// alert's reason (the alert metric), and log gets the line operators alert on, naming the IdP, the
// operation, the alert and its fix (docs/reference/observability.md). Any other err is neither
// counted nor logged.
func ReportAlert(ctx context.Context, log *slog.Logger, idpName, operation string, err error, count func(operation, reason string)) {
	var e *Error
	if !errors.As(err, &e) || e.Alert == "" {
		return
	}
	count(operation, string(e.Alert))
	log.ErrorContext(ctx, "IdP alert: the operator must act", "idp", idpName, "operation", operation, "alert", string(e.Alert), "reason", e.Fix())
}

// ClassOf returns the class of err, Fatal if err is not an *Error.
func ClassOf(err error) Class {
	var e *Error
	if errors.As(err, &e) {
		return e.Class
	}
	return Fatal
}

// GenericClass classes an RFC 6749 token error from any IdP.
func GenericClass(status int, oauth string) Class {
	switch {
	case status >= 500 || status == 429 || oauth == "temporarily_unavailable" || oauth == "server_error":
		return Unavailable
	case oauth == "invalid_client":
		return Unavailable
	case oauth == "invalid_grant" || oauth == "interaction_required" || oauth == "login_required" || oauth == "consent_required":
		// Re-authentication can fix these.
		return SignInAgain
	}
	return Fatal
}

// TokenCheckError wraps a failure to verify an IdP-signed JWT. It is Unavailable when the IdP's
// keys could not be fetched (try later), and Fatal for anything else. Of those, hint, the operator's
// fix for a misconfiguration, goes with bad signatures and claims, but not with an unknown key, which
// says nothing about the token.
func TokenCheckError(err error, hint string) *Error {
	if errors.Is(err, ErrKeysUnavailable) {
		return &Error{Class: Unavailable, Err: err}
	}
	if errors.Is(err, ErrUnknownKey) {
		hint = ""
	}
	return &Error{Class: Fatal, OperatorHint: hint, Err: err}
}

// UncheckedTokens is what Refresher.Refresh returns with err, its failure to verify a token the IdP
// just returned with refreshToken: the refresh token alone when the check may pass later, because the
// key was not to be had for now, and nothing when the token itself is wrong.
func UncheckedTokens(err error, refreshToken string) Tokens {
	if errors.Is(err, ErrKeysUnavailable) || errors.Is(err, ErrUnknownKey) {
		return Tokens{RefreshToken: refreshToken}
	}
	return Tokens{}
}
