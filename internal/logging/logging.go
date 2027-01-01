// Package logging builds the proxy's slog logger: an allowlist of attribute keys, redaction of
// bearer-shaped values, UTC timestamps, a request ID per request (ADR-0021), and in JSON lines
// every non-printable rune escaped (#690). It also holds how logs and error messages may show what
// can carry a secret: URL (and MarkedURL for a URL setting) for a URL, Hidden for an operator's
// value, NotShown for a refused value, by its length only, and FileError for a file's error, never
// its path; and the catalogue of secret kinds a value that is not a secret must never show
// (ShownSecretKind, ShownListSecretKind). And it observes each request for the request line, the request metric and the server
// span: the status it sent and, for a response cut off after its headers, why (Observe, CutOff).
// Failing tells a background loop which of its repeated failures to log.
package logging

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"log/slog"
	"net/http"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Redacted replaces a value that must never be logged.
const redacted = "[REDACTED]"

// identifiers are the keys whose redacted value keeps a fingerprint (redactedAs): who acted, which an
// operator must be able to match across records, whatever its shape (#1307).
var identifiers = map[string]bool{"client_id": true, "user_key": true}

// redactedAs is what a log shows for value, hidden under key: redacted, and for an identifier the first 8
// hex digits of its SHA-256 as well. They tell two identifiers apart and let an operator who knows one
// find its records. 32 bits of a hash don't give a token back; they could confirm a guess at a short
// password, which neither key is meant to hold.
func redactedAs(key, value string) string {
	if !identifiers[key] {
		return redacted
	}
	sum := sha256.Sum256([]byte(value))
	return redacted + " sha256:" + hex.EncodeToString(sum[:4])
}

// panicked replaces the text of an error or Stringer whose method panicked (#239), unless the
// value is a nil pointer, which is <nil> as fmt prints it.
const panicked = "!PANIC"

// allowed lists every attribute key the proxy may log. Anything else is dropped, so a new field
// has to be added here on purpose (invariant: never log tokens, secrets, codes or verifiers).
var allowed = map[string]bool{
	slog.TimeKey: true, slog.LevelKey: true, slog.MessageKey: true,
	requestIDKey: true, "method": true, "path": true, "status": true, "duration_ms": true,
	"mcp_method": true, "remote_ip": true, "host": true, "origin": true, "reason": true,
	// The operator's client denylist entry that refused a client (authorization_refused): an https
	// CIMD URL as configured, never request data.
	"denylist_entry": true,
	// Why a response was cut off after its headers: one of the CutOff causes.
	"error_type": true,
	// On-Behalf-Of (ADR-0017 §5): where an administrator grants consent; no secret in it.
	"admin_consent_url": true,
	"error":             true, "listen": true, "version": true, "relaxation": true,
	"setting": true, "value": true, "source": true, "panic": true, "epoch": true,
	// The name of an environment variable a secret was read from (ADR-0036 §2), never its value.
	"variable": true,
	// The client sources at startup: the static client count and whether CIMD and DCR are on.
	"static_clients": true, "cimd": true, "dcr": true,
	// stdio upstream processes (ADR-0003 §5, ADR-0021 §6): stderr lines are upstream-controlled text
	// and still pass the bearer-shaped redaction.
	"upstream": true, "process": true, "user_key": true, "line": true, "truncated": true,
	"suppressed": true, "exit_code": true, "signal": true, "open_streams": true,
	// How many descendants that left their process group the stop killed (#1183): a count.
	"descendants": true,
	// The token socket's refusals (ADR-0017): the process ID of a peer that is not the upstream's.
	"peer_process": true,
	// Audit stream (ADR-0021 §3; docs/reference/observability.md). Grant and key IDs are internal
	// identifiers, never credentials.
	"log.type": true, "schema_version": true, "event": true, "outcome": true, "client_id": true,
	"client_trust": true, "grant_id": true, "key_id": true, "idp": true,
	// Where a token_issued record's grant came from when not a sign-in: id-jag, a fixed word (ADR-0034 §6).
	"grant_origin": true,
	// The aud form of an accepted client assertion (#1061): issuer, token_endpoint or
	// issuer_and_token_endpoint, never the assertion or its aud.
	"client_assertion_aud": true,
	// An MCP request Guard admitted (mcp_request_handled, #773): who sent it, the Mcp-Name header
	// decoded (client-supplied text, so redacted and escaped as every value is), and the identity
	// assertion's jti, an identifier, never the assertion. In a gateway resource, mcp_tool is the
	// tool's name without its upstream's prefix (ADR-0036 §15), client-supplied text as mcp_name is;
	// mcp_prompt a prompt's, and mcp_resource a resource's URI, shown as mcp_name shows one.
	"principal_type": true, "mcp_name": true, "mcp_tool": true, "mcp_prompt": true, "mcp_resource": true, "assertion_id": true,
	// The tool permission that decided a gateway call (ADR-0036 §24): an upstream's name, a kind and
	// a rule's index, all from the resources file, or the fixed word denied; never request data.
	"permission_rule": true,
	// IdP errors (ADR-0021 §7): the IdP's error code and its own trace and correlation IDs.
	"idp_error_code": true, "trace_id": true, "correlation_id": true,
	// The IdP error came through the browser, which can forge it (#1311): only ever true.
	"unconfirmed": true,
	// IdP alerts (#204): the IdP call and the bounded reason it needs the operator.
	"operation": true, "alert": true,
	// Token issue (broker, at the code exchange and at refresh): how long the IdP access token has
	// left and the margin byward keeps, both durations; and how many groups the identity asserted,
	// a count, never the group IDs.
	"idp_token_expires_in": true, "margin": true, "groups": true,
	// The public listener's TLS (#183): whether it is on, and the subject and end of a newly served
	// certificate; never the files' paths (security invariant 2) or contents.
	"tls": true, "subject": true, "not_after": true,
	// The protected resource's name from the resources file (ADR-0035 §3), on a downstream token's
	// refusal: [a-z0-9-], configured, never request data.
	"resource": true,
}

// New returns a logger writing JSON (or text) to w. A line logged with a request's context (the
// *Context methods) carries its request ID, so callers never add it themselves. A logger with a
// group (WithGroup) logs nothing in it, the ID included: the allow-list drops grouped attributes.
func New(w io.Writer, format string) *slog.Logger {
	opts := &slog.HandlerOptions{ReplaceAttr: replace}
	if format == "text" {
		return slog.New(requestIDHandler{Handler: slog.NewTextHandler(textEscaper{w}, opts)})
	}
	return slog.New(requestIDHandler{Handler: slog.NewJSONHandler(jsonEscaper{w}, opts)})
}

// requestIDHandler adds the request ID of the record's context (WithRequestID) to every line,
// unless the line already has one, from the record or from the logger's own attributes (With).
type requestIDHandler struct {
	slog.Handler
	hasOwnID bool // the logger's attributes (With) name a request_id
}

func (h requestIDHandler) Handle(ctx context.Context, r slog.Record) error {
	if id := RequestID(ctx); id != "" && !h.hasOwnID && !hasRequestID(r) {
		r = r.Clone()
		r.AddAttrs(slog.String(requestIDKey, id))
	}
	return h.Handler.Handle(ctx, r)
}

func (h requestIDHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	hasOwnID := h.hasOwnID || slices.ContainsFunc(attrs, func(a slog.Attr) bool { return a.Key == requestIDKey })
	return requestIDHandler{h.Handler.WithAttrs(attrs), hasOwnID}
}

func (h requestIDHandler) WithGroup(name string) slog.Handler {
	return requestIDHandler{h.Handler.WithGroup(name), h.hasOwnID}
}

func hasRequestID(r slog.Record) bool {
	found := false
	r.Attrs(func(a slog.Attr) bool {
		found = a.Key == requestIDKey
		return !found
	})
	return found
}

func replace(groups []string, a slog.Attr) slog.Attr {
	if len(groups) > 0 || !allowed[a.Key] {
		return slog.Attr{}
	}
	if a.Key == slog.TimeKey {
		return slog.Time(slog.TimeKey, a.Value.Time().UTC())
	}
	switch a.Value.Kind() {
	case slog.KindString:
		if HiddenAs(a.Key, a.Value.String()) {
			return slog.String(a.Key, redactedAs(a.Key, a.Value.String()))
		}
	case slog.KindAny, slog.KindLogValuer:
		// Structured values (header maps, requests) could carry credentials: only errors and
		// stringers pass, and only after the same check.
		var s string
		switch v := a.Value.Resolve().Any().(type) {
		case error:
			s = describe(v, v.Error)
		case interface{ String() string }:
			s = describe(v, v.String)
		default:
			return slog.Attr{}
		}
		if HiddenAs(a.Key, s) {
			s = redactedAs(a.Key, s)
		}
		return slog.String(a.Key, s)
	}
	return a
}

// describe returns text() and never panics, as slog promises for its own values (#239): one bad
// attribute must not take the line, the request or a background goroutine down with it. Like fmt
// and slog, a typed-nil pointer whose method panics (a value receiver called through nil) is
// <nil>. Any other panic is a bug, logged as panicked, without the panic's text: that text could
// hold a credential the redaction check cannot recognise.
func describe(v any, text func() string) (s string) {
	defer func() {
		if r := recover(); r != nil {
			if rv := reflect.ValueOf(v); rv.Kind() == reflect.Pointer && rv.IsNil() {
				s = "<nil>"
			} else {
				s = panicked
			}
		}
	}()
	return text()
}

// jwtShape is a compact JWS or JWE anywhere in a string. Its header or JWS payload is base64url
// JSON, so it starts with eyJ ({"); the header may not, when its JSON starts with a space. The
// segment after eyJ ends in a dot, or at the end of a string cut short (stderr lines are, at
// MaxStderrLine). A random base64url identifier has no dots, so it never matches, however often it
// happens to contain eyJ.
var jwtShape = regexp.MustCompile(jwtHeader + "|" + jwtPayload)

// jwtHeader and jwtPayload are jwtShape's two alternatives: a segment starting eyJ that ends in a
// dot, and a dot before a segment starting eyJ.
const (
	jwtHeader  = `eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*(?:\.|$)`
	jwtPayload = `[A-Za-z0-9_-]\.eyJ[A-Za-z0-9_-]*(?:\.|$)`
)

// jwtWord is jwtHeader starting a word, so a host such as heyJude.example is no JWT; the redactor
// keeps jwtShape, which also hides an eyJ inside a word (heyJoe.Smith.Jr@…). A JWS whose header
// does not start eyJ is still found: its payload starts eyJ after a dot, and ends in one.
var jwtWord = regexp.MustCompile(`(?:^|[^A-Za-z0-9])` + jwtHeader)

// authScheme is an HTTP Bearer or Basic credential: the scheme, in any case, then whitespace and
// the credential. The scheme must not follow _, so an auth method name such as client_secret_basic
// is not one (#242); anything else before it still counts, so a header dumped with escapes
// ("\nBearer ...") or %20 is caught. Prose such as "use basic auth" matches too: that over-redaction
// is accepted, because a length floor would let a short credential such as Basic YTpi through.
var authScheme = regexp.MustCompile(`(?i)(?:^|[^_])(?:bearer|basic)\s+\S`)

// LooksSecret reports whether s holds something shaped like a credential: a compact JWS or JWE, an
// HTTP Bearer or Basic credential, or any kind the catalogue refuses (ShownSecretKind: a vendor
// token, a connection string with a password), so what config would refuse is hidden in a log line
// too (#657). Logs redact such a value, and revoke-user prints such a user key only by its length
// (#594). It decides how a value is shown, never whether it is accepted: it over-matches by design
// (names such as "Ann Basic Lee", or eyJohn.Smith), so widening it hides more, but refuses nothing.
func LooksSecret(s string) bool {
	if len(s) > lookedAtMax || len(s) > MaxReread && rereads(s) {
		return true // redacted unread
	}
	return authScheme.MatchString(s) || jwtShape.MatchString(s) || catalogueRefuses(s)
}

// The most a value a client or an upstream chooses is read of, by its attribute key (#1306): the
// access log reads a request's path and methods before any authentication or rate limit, so what one
// request costs must be small whatever it holds. Each is far above what a real value needs: the
// longest method byward sends has 40 characters, and a host name at most 253.
const (
	maxMethod = 128
	maxHost   = 512
	maxPath   = 1 << 10
	maxName   = 2 << 10
	// maxParts is how many commas such a value may hold: each entry is read again on its own.
	maxParts = 64
)

// readAtMost is each such key's limit. Every other key has LooksSecret's own: a stderr line or an
// upstream's error may be long, and an operator needs it.
var readAtMost = map[string]int{
	"method": maxMethod, "mcp_method": maxMethod, "host": maxHost, "origin": maxHost, "path": maxPath,
	"mcp_name": maxName, "mcp_tool": maxName, "mcp_prompt": maxName, "mcp_resource": maxName,
}

// HiddenAs reports whether value is redacted when it is logged under key: when it looks like a
// secret (LooksSecret), or, unread, when it is over key's limit (readAtMost). The limit is on the
// value as it would be shown: one that is not printable is read quoted too, up to four times longer.
func HiddenAs(key, value string) bool {
	if most, ok := readAtMost[key]; ok && (len(value) > most || strings.Count(value, ",") > maxParts || len(AsGiven(value)) > most) {
		return true
	}
	return LooksSecret(value)
}

// MaxReread is the longest string LooksSecret reads more than once: one config would show quoted, or
// with a %, \ or , that the catalogue reads again decoded or as a list's entries (rereads). Each
// reading is another pass of the catalogue, so a longer such string is redacted unread, which only
// ever hides more (#657, #828). A key in readAtMost has a lower limit. It is at least a
// stdio upstream's MaxStderrLine, so no stderr line is redacted unread for its length
// (TestNoStderrLineIsRedactedUnreadForItsLength).
const MaxReread = 8 << 10

// rereads reports whether catalogueRefuses reads s more than once.
func rereads(s string) bool { return strings.ContainsAny(s, "%\\,") || AsGiven(s) != s }

// lookedAtMax is the longest string LooksSecret reads; a longer one is redacted unread, which only
// ever hides more (#657); one it would read more than once is read up to MaxReread. Config's
// refusal reads every value whole: only the redact grade is capped.
const lookedAtMax = 16 << 10

// catalogueRefuses reports whether config would refuse s in a setting that is not secret, however
// that setting shows it: as given or quoted when it is not printable (AsGiven), each whole and as a
// list's entries, where a password a comma split is found (ShownListSecretKind). A reading equal to
// one already read is skipped, as most are: logs read every string attribute this way, a request's
// path among them.
func catalogueRefuses(s string) bool {
	readings := []string{s}
	if quoted := AsGiven(s); quoted != s {
		readings = append(readings, quoted)
	}
	for _, r := range readings {
		if ShownSecretKind(r) != "" {
			return true
		}
		// A URL list shows each entry trimmed (config's splitList).
		if entries := strings.Split(r, ","); (len(entries) > 1 || strings.TrimSpace(r) != r) && ShownListSecretKind(trimmed(entries)) != "" {
			return true
		}
	}
	return false
}

// trimmed is entries, each with its surrounding white space removed.
func trimmed(entries []string) []string {
	out := make([]string, len(entries))
	for i, e := range entries {
		out[i] = strings.TrimSpace(e)
	}
	return out
}

// HoldsJWT reports whether s holds a compact JWS or JWE: a segment starting eyJ at the start of a
// word, then a dot (jwtWord). It is the narrower JWT shape that a value may be refused by:
// LooksSecret's Bearer and Basic rule matches everyday wording ("Basic tier"), and jwtShape an eyJ
// inside a word (heyJude.example). Prose still matches it where a word starts eyJ and a dot follows:
// eyJohn.Smith, ann.eyJones.x.
func HoldsJWT(s string) bool { return jwtWord.MatchString(s) }

type ctxKey struct{}

// requestIDKey is the attribute that names a line's request ID.
const requestIDKey = "request_id"

// RequestID returns the request ID stored in ctx, or "".
func RequestID(ctx context.Context) string {
	id, _ := ctx.Value(ctxKey{}).(string)
	return id
}

// WithRequestID stores id in ctx as the request's ID. Middleware sets it for every request; a test
// sets it to drive code that reads it.
func WithRequestID(ctx context.Context, id string) context.Context {
	return context.WithValue(ctx, ctxKey{}, id)
}

type resourceKey struct{}

// WithResource stores the name of the protected resource a request is for (ADR-0035 §11): the
// server stores it first, so audit, metrics and the error log can read it. The flat settings'
// resource is unnamed, "".
func WithResource(ctx context.Context, name string) context.Context {
	return context.WithValue(ctx, resourceKey{}, name)
}

// Resource returns the name WithResource stored in ctx; "" when none was, or for the unnamed
// resource.
func Resource(ctx context.Context) string {
	name, _ := ctx.Value(resourceKey{}).(string)
	return name
}

// newRequestID returns a random (version 4) UUID. Entra takes it as `client-request-id` only in
// GUID form and returns it as `correlation_id`, so one ID matches across both logs (ADR-0021 §2).
func newRequestID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	h := hex.EncodeToString(b)
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}

// Middleware gives each request an ID and logs one line per request, a response cut off after its
// headers included, with its error_type (Observe). The query string is never logged; neither are
// headers, except the `Mcp-Method` value.
func Middleware(log *slog.Logger, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		id := newRequestID()
		r = r.WithContext(WithRequestID(r.Context(), id))
		// Echoed so users and operators can quote it; inbound IDs are not trusted (no trusted proxies yet).
		w.Header().Set("X-Request-Id", id)
		Observe(w, r, next, func(status int, cut CutOff) {
			// The ID is set here, not left to New's handler, so the request line has it whatever
			// logger it is given.
			attrs := []any{requestIDKey, id, "method", r.Method, "path", r.URL.Path, "status", status,
				"duration_ms", time.Since(start).Milliseconds(), "remote_ip", RemoteIP(r)}
			if m := r.Header.Get("Mcp-Method"); m != "" {
				attrs = append(attrs, "mcp_method", m)
			}
			if cut != "" {
				attrs = append(attrs, "error_type", string(cut))
			}
			log.InfoContext(r.Context(), "request", attrs...)
		})
	})
}

// statusRecorder records the final status a handler writes (200 if it writes none). The request
// log, metrics and server spans all read the status through it, by Observe.
type statusRecorder struct {
	http.ResponseWriter
	status      int
	wroteHeader bool
}

// newStatusRecorder wraps w.
func newStatusRecorder(w http.ResponseWriter) *statusRecorder {
	return &statusRecorder{ResponseWriter: w, status: http.StatusOK}
}

// Status is the final status written so far.
func (s *statusRecorder) Status() int { return s.status }

// WriteHeader records code. 1xx informational responses (other than 101) precede the final status.
func (s *statusRecorder) WriteHeader(code int) {
	if !s.wroteHeader && (code < 100 || code > 199 || code == http.StatusSwitchingProtocols) {
		s.status, s.wroteHeader = code, true
	}
	s.ResponseWriter.WriteHeader(code)
}

func (s *statusRecorder) Write(b []byte) (int, error) {
	s.wroteHeader = true
	return s.ResponseWriter.Write(b)
}

// Unwrap lets http.ResponseController reach the underlying writer: flush, deadlines, and the relay's
// full duplex, without which a stream the upstream starts before the request body ends is held back
// or cut (#527).
func (s *statusRecorder) Unwrap() http.ResponseWriter { return s.ResponseWriter }
