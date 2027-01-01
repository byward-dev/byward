package registration

import (
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"slices"
	"strings"

	"github.com/byward-dev/byward/internal/host"
	"github.com/byward-dev/byward/internal/logging"
)

// Redirect URI limits per registration (ADR-0009 §7).
const (
	MaxRedirectURIs   = 10
	MaxRedirectURILen = 512
)

// Redirect rejection reasons: a RedirectError's Reason, which picks its message.
const (
	ReasonNotRegistered = "not_registered"
	ReasonMalformed     = "malformed"
	ReasonScheme        = "scheme"
	ReasonFragment      = "fragment"
	ReasonUserinfo      = "userinfo"
	ReasonWildcard      = "wildcard"
	ReasonTooLong       = "too_long"
	ReasonDenied        = "denied" // the operator's denylist names a host the app returns to (ADR-0008 §9)
	ReasonHost          = "host"   // the host breaks the URL settings' host rule (ADR-0032 §3, #707)
	ReasonPort          = "port"   // the port is not 1 to 65535 as a URL writes it (#707)
)

// RedirectError explains a rejected redirect URI ("registered X, sent Y"). Error() quotes each URI
// whole; Text shows it as the caller says, for the error page; logText and LogValue show it as logs
// may, since logs must never record a query (ADR-0009 §8).
type RedirectError struct {
	Reason     string
	Registered []string
	Sent       string
}

func (e *RedirectError) Error() string { return e.Text(func(u string) string { return u }) }

// logText is Error() with every URI as logs may show it, for an error that is logged.
func (e *RedirectError) logText() string { return e.Text(logging.URL) }

// LogValue is the guard for a RedirectError logged as it is: slog shows logText, not Error(), so
// each URI shows only its scheme, host and path. A wrapped error is not guarded: flatten it through
// logText first, as cimd.go does.
func (e *RedirectError) LogValue() slog.Value { return slog.StringValue(e.logText()) }

// Text is the explanation with each URI as show shows it. When the sent URI then looks like a registered
// one, it says that they differ in what is not shown, unless neither is shown at all (logging.InvalidURL).
func (e *RedirectError) Text(show func(string) string) string {
	if e.Reason == ReasonNotRegistered {
		registered := make([]string, len(e.Registered))
		for i, u := range e.Registered {
			registered[i] = show(u)
		}
		sent, differ := show(e.Sent), ""
		if sent != logging.InvalidURL && slices.Contains(registered, sent) {
			differ = "; they differ in a part not shown here, such as the query"
		}
		return fmt.Sprintf("redirect URI not registered: registered %s, sent %s%s", strings.Join(registered, ", "), sent, differ)
	}
	return fmt.Sprintf("redirect URI %s rejected: %s", show(e.Sent), reasonText[e.Reason])
}

var reasonText = map[string]string{
	ReasonMalformed: "not an absolute URI",
	ReasonScheme:    "must be https, or http on a loopback host (127.0.0.1, [::1], localhost)",
	ReasonFragment:  "must not contain a fragment",
	ReasonUserinfo:  "must not contain user information",
	ReasonWildcard:  "must not contain wildcards",
	ReasonTooLong:   fmt.Sprintf("longer than %d characters", MaxRedirectURILen),
	ReasonDenied:    "the app returns to a host on the operator's denylist",
	ReasonHost:      "its host must hold only ASCII letters, digits, - . and _ (an internationalized name in its xn-- form), and no IPv6 zone",
	ReasonPort:      "its port must be a number from 1 to 65535 without a sign or leading zero",
}

// RedirectKey is a redirect URI as a remembered consent compares it (ADR-0010 §3): exact, except
// that an http loopback URI drops its port, which ADR-0009 §2 lets vary (Claude Code picks a new one
// every run).
func RedirectKey(uri string) string {
	u, err := url.Parse(uri)
	if err != nil || u.Scheme != "http" || !loopbackHosts[u.Hostname()] || u.Port() == "" {
		return uri
	}
	host := u.Hostname()
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	u.Host = host
	return u.String()
}

// loopbackHosts are the hosts on which http and any port are allowed (ADR-0009 §2).
var loopbackHosts = map[string]bool{"127.0.0.1": true, "::1": true, "localhost": true}

// ValidateRedirect checks one redirect URI against ADR-0009 §1-3 and §7, and its host and port against
// the URL settings' host rule (ADR-0032 §3, #707).
func ValidateRedirect(raw string) error {
	_, err := parseRedirect(raw)
	return err
}

func parseRedirect(raw string) (*url.URL, error) {
	reject := func(reason string) (*url.URL, error) { return nil, &RedirectError{Reason: reason, Sent: raw} }
	if len(raw) > MaxRedirectURILen {
		return reject(ReasonTooLong)
	}
	if strings.Contains(raw, "#") {
		return reject(ReasonFragment)
	}
	if strings.Contains(raw, "*") {
		return reject(ReasonWildcard)
	}
	if strings.ContainsFunc(raw, func(r rune) bool { return r <= ' ' || r == 0x7f }) {
		return reject(ReasonMalformed)
	}
	u, err := url.Parse(raw)
	if err != nil || u.Opaque != "" || u.Hostname() == "" || !u.IsAbs() { // Hostname: https://:443/cb has a port, no host (#625)
		return reject(ReasonMalformed)
	}
	if u.User != nil {
		return reject(ReasonUserinfo)
	}
	// The scheme must be written in lower case: matching is exact, and url.Parse would otherwise
	// fold "HTTP" into "http".
	if !strings.HasPrefix(raw, u.Scheme+"://") {
		return reject(ReasonScheme)
	}
	switch u.Scheme {
	case "https":
	case "http":
		if !loopbackHosts[u.Hostname()] {
			return reject(ReasonScheme)
		}
	default:
		return reject(ReasonScheme)
	}
	// The URL settings' host rule, as BYWARD_UPSTREAM_URL takes it (#707): host.URLReason whole, then
	// the host name's characters. The loopback set above is unchanged (ADR-0032 §5), its ports now 1 to
	// 65535 too; an empty label or an edge hyphen is the host lists' own rule (#630), not this one.
	switch _, reason := host.URLReason(raw); reason {
	case "":
	case host.PortReason:
		return reject(ReasonPort)
	case host.URLZoneReason:
		return reject(ReasonHost)
	default: // white space, a control or invisible character anywhere in the URI, or a host url.Parse took
		return reject(ReasonMalformed)
	}
	if host.NameCharReason(u.Hostname()) != "" {
		return reject(ReasonHost)
	}
	return u, nil
}

// ValidateRedirects checks a registration's redirect URIs: 1 to MaxRedirectURIs entries, each valid
// and unique (ADR-0009 §1-3, §7).
func ValidateRedirects(uris []string) error {
	if len(uris) == 0 || len(uris) > MaxRedirectURIs {
		return fmt.Errorf("redirect_uris: between 1 and %d required", MaxRedirectURIs)
	}
	for i, u := range uris {
		if err := ValidateRedirect(u); err != nil {
			return fmt.Errorf("redirect_uris[%d]: %w", i, err)
		}
		if slices.Contains(uris[:i], u) {
			return fmt.Errorf("redirect_uris[%d]: duplicate", i)
		}
	}
	return nil
}

// afterAuthority is the raw path and query of an absolute URI, exactly as written, so differently
// escaped paths never compare equal.
func afterAuthority(raw string) string {
	rest := raw[strings.Index(raw, "://")+3:]
	if i := strings.IndexAny(rest, "/?"); i >= 0 {
		return rest[i:]
	}
	return ""
}

// MatchRedirect applies ADR-0009 to a redirect URI sent at /authorize or /token: HTTPS must equal
// a registered URI exactly; a loopback URI matches a registered one with the same scheme, host
// literal, path and query, on any port.
func MatchRedirect(registered []string, sent string) error {
	u, err := parseRedirect(sent)
	if err != nil {
		var re *RedirectError
		if errors.As(err, &re) {
			re.Registered = registered
		}
		return err
	}
	for _, r := range registered {
		if r == sent {
			return nil
		}
		if u.Scheme != "http" {
			continue
		}
		ru, err := parseRedirect(r)
		if err != nil || ru.Scheme != "http" {
			continue
		}
		if ru.Hostname() == u.Hostname() && afterAuthority(r) == afterAuthority(sent) {
			return nil
		}
	}
	return &RedirectError{Reason: ReasonNotRegistered, Registered: registered, Sent: sent}
}
