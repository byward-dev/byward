package registration

import (
	"fmt"
	"net/url"
	"strings"

	"github.com/byward-dev/byward/internal/host"
	"github.com/byward-dev/byward/internal/logging"
)

// CIMD limits (ADR-0008 §4; draft-ietf-oauth-client-id-metadata-document-03 §10.11).
const (
	MaxCIMDURLLen   = 512
	MaxCIMDDocBytes = 5 << 10
)

// cimdURLError explains why a client ID is not an acceptable Client ID Metadata Document URL.
type cimdURLError struct{ Reason string }

func (e *cimdURLError) Error() string { return "client ID metadata document URL: " + e.Reason }

// IsCIMDURL reports whether id looks like a CIMD client ID (an https URL), valid or not, so the
// registry chain knows which registry owns it.
func IsCIMDURL(id string) bool { return strings.HasPrefix(id, "https://") }

// ValidateCIMDURL applies draft -03 §3 to a client ID, compared as written (no normalisation):
// https, a host, a path other than "/", no userinfo, dot segments, query or fragment. Stricter than
// the draft: a query is refused (its SHOULD NOT), the URL is printable ASCII (clients send IDNs in
// their xn-- form), and so is its host once url.Parse decodes it, as a redirect URI's host is (#707):
// a percent-encoded Unicode host is refused, since the trust checks would decide on one host and the
// fetcher's IDNA dial another (#1172). The host is not only dots, and only port 443 is fetched (the
// SSRF guard).
func ValidateCIMDURL(id string) error {
	reject := func(r string) error { return &cimdURLError{Reason: r} }
	switch {
	case len(id) > MaxCIMDURLLen:
		return reject(fmt.Sprintf("longer than %d characters", MaxCIMDURLLen))
	case !IsCIMDURL(id):
		return reject("must start with https://")
	case strings.ContainsFunc(id, func(r rune) bool { return r <= ' ' || r >= 0x7f }):
		return reject("must be printable ASCII")
	case strings.Contains(id, "#"):
		return reject("must not have a fragment")
	case strings.Contains(id, "?"):
		return reject("must not have a query")
	}
	u, err := url.Parse(id)
	if err != nil || u.Host == "" || u.Opaque != "" {
		return reject("not an absolute URL")
	}
	if u.Hostname() == "" { // https://:443/x: url.Parse puts the port in u.Host (#625)
		return reject("must have a host before its port")
	}
	if strings.Trim(u.Hostname(), ".") == "" { // https://./x: no name once cimdHost folds the dot
		return reject("must have a host name")
	}
	if r := host.NameCharReason(u.Hostname()); r != "" { // https://g%C4%B0thub.com/x: İ lowers to i, IDNA dials xn--github-qyd.com
		return reject("its host " + r)
	}
	if u.User != nil {
		return reject("must not contain user information")
	}
	if p := u.Port(); p != "" && p != "443" {
		return reject("only port 443 is fetched")
	}
	path := u.EscapedPath()
	if path == "" || path == "/" {
		return reject("must have a path other than /")
	}
	for _, seg := range strings.Split(path, "/") {
		if s, err := url.PathUnescape(seg); err != nil || s == "." || s == ".." {
			return reject("must not contain . or .. path segments")
		}
	}
	return nil
}

// cimdHost is the host of a valid CIMD URL as the operator's host lists name it, for trust decisions
// and display: in lower case, without one trailing dot (ADR-0032 A2), since claude.ai. is the host
// claude.ai is. ValidateCIMDURL keeps only ASCII hosts, so lowering them is the fold the fetcher's
// dial makes too: a Unicode host never reaches it, since strings.ToLower folds some letters onto ASCII
// (İ to i, the Kelvin sign to k) where the transport's IDNA maps them to another host (#1172).
func cimdHost(id string) string {
	u, _ := url.Parse(id)
	return strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
}

// parseCIMD validates a document fetched from id (draft -03 §4-6, ADR-0008 §2, ADR-0009): the
// shared metadata rules, with every redirect URI required to pass and client_id equal to the URL,
// keeping the jwt-bearer grant when listed (ADR-0034 §4). The error is for operator logs; the client only ever sees invalid_client.
func parseCIMD(id string, body []byte) (*clientMetadata, error) {
	d, err := decodeMetadata(body)
	if err != nil {
		return nil, err
	}
	if d.ClientID != id {
		return nil, fmt.Errorf("client_id %s does not match the document URL", logging.URL(d.ClientID))
	}
	m, _, err := validateMetadata(d, allRedirects, withJWTBearer)
	return m, forLog(err, d.RedirectURIs)
}
