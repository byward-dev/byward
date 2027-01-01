// Package audit writes the audit stream (ADR-0021 §3): one JSON record per security event, marked
// `log.type=audit` with a `schema_version`, through the proxy's redacting logger. Event names and
// fields are public interface (ADR-0023); docs/reference/observability.md maps them to OCSF.
package audit

import (
	"cmp"
	"context"
	"log/slog"
	"net/http"
	"net/url"
	"time"

	"github.com/byward-dev/byward/internal/logging"
	"github.com/byward-dev/byward/internal/mcpheader"
	"github.com/byward-dev/byward/internal/ratelimit"
)

// SchemaVersion is bumped on any incompatible change to an event's fields.
const SchemaVersion = 1

// Event names. Add new ones here, to the golden file and to the docs; never rename one.
const (
	Login               = "login"                 // sign-in through the IdP finished (success) or failed
	AccessDenied        = "access_denied"         // the access gate refused a signed-in user, at sign-in or refresh (ADR-0015)
	TokenIssued         = "token_issued"          // /token issued an access token
	TokenRejected       = "token_rejected"        // /token or /revoke refused a request
	AccessTokenRejected = "access_token_rejected" // an MCP request carried an invalid or expired token
	GrantRevoked        = "grant_revoked"         // a grant was revoked (code or refresh-token reuse, misuse, the client, or the IdP)
	ClientRegistered    = "client_registered"     // a client was registered: static at startup, or dcr (refusals too)
	ClientEvicted       = "client_evicted"        // a registration never used was deleted at the cap to make room for a new one (ADR-0008 §3)
	KeyLoaded           = "key_loaded"            // a sealing key was loaded at startup
	HostRejected        = "host_rejected"         // a request named a Host outside the allowlist
	OriginRejected      = "origin_rejected"       // a request sent an Origin outside the allowlist
	ConsentShown        = "consent_shown"         // the consent page was shown (ADR-0010 §12)
	ConsentGranted      = "consent_granted"       // the user allowed the client on the consent page
	ConsentDenied       = "consent_denied"        // the user denied the client on the consent page
	ConsentRemembered   = "consent_remembered"    // a remembered consent was used, or failed its check after the IdP sign-in (ADR-0010 §3, §12)
	ConsentSilent       = "consent_silent"        // a prompt=none request could not finish without the user; the reason is the error sent (OIDC Core §3.1.2.6)
	// AuthorizationRefused: /authorize refused a request, or /consent an answer, by its own checks
	// (#812); the reason is the class, never request data.
	AuthorizationRefused = "authorization_refused"
	RateLimited          = "rate_limited"        // an OAuth endpoint refused a request over its per-address budget
	StoreRestored        = "store_restored"      // startup found the store restored from an older copy; a new epoch began (ADR-0007 §9)
	RateLimitDegraded    = "rate_limit_degraded" // the per-address budgets the replicas share were slow or down; each replica's own budget applied (#902), at most once a minute
	SessionRejected      = "session_rejected"    // a signed-in user presented an MCP session ID not bound to them (invariant 13)
	ProcessEvicted       = "process_evicted"     // an idle stdio upstream process, or one held only by quiet streams, was stopped to make room under a process cap (ADR-0003 §5)
	AppTokenAccepted     = "app_token_accepted"  // an app-only caller's token was first used at the MCP endpoint (ADR-0022 §7)
	AppTokenRejected     = "app_token_rejected"  // an MCP request carried an app-only token that was invalid, expired, delegated, revoked or denied by the gate, or could not be checked (keys unavailable, deny list stale)
	// DownstreamTokenRefused: Entra refused an On-Behalf-Of exchange for a signed-in user's request
	// (ADR-0017 §5); the reason is consent_required, interaction_required, unavailable or failed.
	DownstreamTokenRefused = "downstream_token_refused"
	// MCPRequestHandled: the proxy answered an MCP request Guard admitted, whatever the answer: who
	// sent it, the method and name its headers claim, never its body (ADR-0021 §3, amended
	// 2026-12-04, #773). BYWARD_AUDIT_MCP_METHODS chooses the methods recorded.
	MCPRequestHandled = "mcp_request_handled"
	// UpstreamOmitted: a gateway resource left an upstream out of a caller's list (ADR-0036 §5); the
	// reason is the class (timeout, unavailable, error, invalid, over_bound, busy), never the upstream's text.
	UpstreamOmitted = "upstream_omitted"
	// UpstreamRequestRefused: a gateway resource refused a request a 2025-11-25 upstream sent during a
	// call, or on a session's GET stream (ADR-0036 §3 as amended), or a result of its that asks for
	// input (#1389); the reason is not_declared (an elicitation the session's capabilities do not
	// cover, or an ask in a result, with no mcp_method), park_cap (an elicitation past its caller's
	// cap of parked calls), no_call (an elicitation on the GET stream, tied to no call), ambiguous (a key
	// byward decides on given twice, or in another case) or unsupported (sampling, roots or another
	// method), and mcp_method the spec's method, if it is one; none for ambiguous.
	UpstreamRequestRefused = "upstream_request_refused"
	// ToolHidden: a gateway resource hides an upstream's tool, whose prefixed name breaks the spec's
	// tool name rule (ADR-0036 §6); once per upstream and tool on each replica. PromptHidden is the
	// same for a prompt, and ResourceHidden for a resource whose own URI is not an absolute URI.
	ToolHidden     = "tool_hidden"
	PromptHidden   = "prompt_hidden"
	ResourceHidden = "resource_hidden"
	// ToolNameLong: a gateway resource lists an upstream's tool whose prefixed name is longer than a
	// tool group's name may be, 64 characters, which some clients refuse (ADR-0036 §23 as amended);
	// the tool stays listed. Once per upstream and tool on each replica, only for a tool some caller
	// may see.
	ToolNameLong = "tool_name_long"
)

// Outcomes.
const (
	Success = "success"
	Failure = "failure"
)

// Event is one audit record. Only the fields that apply are set; none may hold a credential.
type Event struct {
	Name     string
	Outcome  string
	Reason   string // a fixed, human-readable reason; never request data
	ClientID string // the MCP client's ID
	// ClientTrust is the client's trust level (ADR-0008 §8): verified, domain or not-verified.
	ClientTrust string
	UserKey     string // the IdP user key (`tid:oid` for Entra)
	GrantID     string
	// GrantOrigin is where a token_issued record's grant came from when not a sign-in: id-jag
	// (ADR-0034 §6).
	GrantOrigin string
	// ClientAssertionAud is the aud form of the client assertion a token_issued record's client
	// authenticated with (registration.AudForm, #1061): issuer, token_endpoint or
	// issuer_and_token_endpoint; "" for any other client authentication.
	ClientAssertionAud string
	KeyID              string
	IdP                string // the IdP adapter name, e.g. "entra"
	// Unconfirmed: the IdP error the record names came through the browser, which can forge it (#1311).
	Unconfirmed bool
	Host        string
	Origin      string
	// DenylistEntry is the operator's BYWARD_CLIENT_DENYLIST entry that refused a client, as the
	// operator wrote it: the denylist matches a client ID up to spelling, so the ID sent is not it.
	DenylistEntry string
	Epoch         int64 // the store epoch (store_restored); 0 means not set
	// OpenStreams is how many open streams a process_evicted stop ended; 0 means none.
	OpenStreams int
	// PrincipalType is user, or client for an app-only caller (ADR-0022 §5).
	PrincipalType string
	// Resource is the protected resource's name (ADR-0035 §9), for an event recorded without a
	// request that carries it (logging.WithResource): a stdio process's ask on its token socket, or its
	// eviction. A
	// request's own resource is read from its context; "" for the flat settings' unnamed resource.
	Resource string
	// MCP request (mcp_request_handled): the method and the name or URI, from the body at a gateway resource
	// and a direct stdio upstream, else from the Mcp-Method and Mcp-Name headers, as MCPName shows them; the jti
	// of the identity assertion sent with it, the status sent, how long it took in milliseconds,
	// and why a response was cut off after its headers (logging.CutOff).
	MCPMethod, MCPName, AssertionID string
	// In a gateway resource (ADR-0036 §15): the upstream's configured name, the one a request's body
	// names (on process_evicted, the evicted process's), and MCPTool, the tool's name without its
	// upstream's prefix, read from the request's body; MCPPrompt the same for a prompt, and
	// MCPResource the resource's URI without the prefix, as MCPName shows a URI.
	Upstream, MCPTool, MCPPrompt, MCPResource string
	// PermissionRule is the tool permission that decided a gateway call (ADR-0036 §24 point 6): the
	// rule that allowed it, as <upstream>.<kind>[<i>], or denied; "" when its upstream has none.
	PermissionRule string
	Status         int
	DurationMS     int64
	ErrorType      string
}

// Observer is told about every event, including suppressed ones (metrics count them all).
type Observer func(name, outcome string)

// Log emits audit events. A nil *Log discards them, so packages can be used without one.
type Log struct {
	log     *slog.Logger
	limiter *logging.Limiter
	observe Observer
}

// Unauthenticated event limits (RecordUnauthenticated).
const (
	unauthBurst   = 10 // per minute for each source, event and outcome
	unauthWindow  = time.Minute
	unauthSources = 10000 // the most (source, event, outcome) keys tracked at once
)

// New returns an audit log writing through log; observe may be nil.
func New(log *slog.Logger, observe Observer, now func() time.Time) *Log {
	return &Log{log: log, observe: observe, limiter: logging.NewLimiter(unauthBurst, unauthWindow, unauthSources, now)}
}

// Record writes e for request r, with its request ID and source address. r is nil for events
// with no request (startup).
func (l *Log) Record(r *http.Request, e Event) {
	if l == nil {
		return
	}
	if r == nil {
		l.write(context.Background(), e, "", 0)
		return
	}
	l.write(r.Context(), e, logging.RemoteIP(r), 0)
}

// RecordUnauthenticated writes e for a request whose sender is not authenticated, limited per
// source, event and outcome, so frequent events (page views, registrations) never crowd out rarer
// ones (decisions, refusals) while the key table has room; when records were dropped the next one
// with the same key carries `suppressed=N` (ADR-0021 §5); after the table was full, the overflow
// entry's next record, or the next new key's first, carries what it held (logging.NewLimiter, #904). A source is the sender's address as
// ratelimit.Key groups it (an IPv6 sender's /64), so senders sharing a /64 share one budget; each
// record still carries the sender's own address.
func (l *Log) RecordUnauthenticated(r *http.Request, e Event) {
	if l == nil {
		return
	}
	ip := logging.RemoteIP(r)
	ok, suppressed := l.limiter.Allow(ratelimit.Key(ip) + "\x00" + e.Name + "\x00" + e.Outcome)
	if !ok {
		if l.observe != nil {
			l.observe(e.Name, e.Outcome)
		}
		return
	}
	l.write(r.Context(), e, ip, suppressed)
}

func (l *Log) write(ctx context.Context, e Event, ip string, suppressed int) {
	if l.observe != nil {
		l.observe(e.Name, e.Outcome)
	}
	attrs := []slog.Attr{slog.String("log.type", "audit"), slog.Int("schema_version", SchemaVersion),
		slog.String("event", e.Name), slog.String("outcome", e.Outcome)}
	for _, f := range []struct{ k, v string }{{"resource", cmp.Or(e.Resource, logging.Resource(ctx))}, {"reason", e.Reason}, {"client_id", e.ClientID}, {"client_trust", e.ClientTrust}, {"client_assertion_aud", e.ClientAssertionAud}, {"user_key", e.UserKey},
		{"grant_id", e.GrantID}, {"grant_origin", e.GrantOrigin}, {"key_id", e.KeyID}, {"idp", e.IdP}, {"host", e.Host}, {"origin", e.Origin}, {"denylist_entry", e.DenylistEntry}, {"principal_type", e.PrincipalType},
		{"mcp_method", e.MCPMethod}, {"mcp_name", e.MCPName}, {"upstream", e.Upstream}, {"mcp_tool", e.MCPTool}, {"mcp_prompt", e.MCPPrompt}, {"mcp_resource", e.MCPResource}, {"permission_rule", e.PermissionRule}, {"assertion_id", e.AssertionID}, {"error_type", e.ErrorType}, {"remote_ip", ip}} {
		if f.v != "" {
			attrs = append(attrs, slog.String(f.k, f.v))
		}
	}
	if e.Unconfirmed {
		attrs = append(attrs, slog.Bool("unconfirmed", true))
	}
	if e.Epoch > 0 {
		attrs = append(attrs, slog.Int64("epoch", e.Epoch))
	}
	if e.OpenStreams > 0 {
		attrs = append(attrs, slog.Int("open_streams", e.OpenStreams))
	}
	if e.Status > 0 {
		attrs = append(attrs, slog.Int("status", e.Status), slog.Int64("duration_ms", e.DurationMS))
	}
	if suppressed > 0 {
		attrs = append(attrs, slog.Int("suppressed", suppressed))
	}
	level := slog.LevelInfo
	if e.Outcome == Failure {
		level = slog.LevelWarn
	}
	l.log.LogAttrs(ctx, level, "audit "+e.Name, attrs...)
}

// SentOrigin is a request's Origin header as the audit stream shows it (origin_rejected,
// authorization_refused): the value as sent, "multiple" when the header came more than once, and ""
// when there is none. The logger redacts a secret-shaped value and escapes what is not printable.
func SentOrigin(r *http.Request) string {
	switch vals := r.Header.Values("Origin"); len(vals) {
	case 0:
		return ""
	case 1:
		return vals[0]
	default:
		return "multiple"
	}
}

// MCPName is an MCP request's Mcp-Name header as the audit stream shows it, for method, its
// Mcp-Method: decoded from the Base64 sentinel form (mcpheader.Decode). For tools/call and
// prompts/get it is the tool's or prompt's name; for resources/read the resource's URI as a log
// shows a URL (logging.URL: no user information, query, fragment or path parameters). It is "" for
// any other method, for a value that does not decode, and for a URI logging.URL will not show. The
// logger redacts a secret-shaped name and escapes what is not printable. The methods are those whose
// Mcp-Name mirrors the body (mcpheader.MirroredName).
func MCPName(method, header string) string {
	name, err := mcpheader.Decode(header)
	if err != nil {
		return ""
	}
	return ShownMCPName(method, name)
}

// ShownMCPName is name, the name or URI of an MCP request of method, as the audit stream shows it:
// MCPName's rules, for a name read from the body (a gateway resource's, ADR-0036 §15, or a direct stdio
// upstream's).
func ShownMCPName(method, name string) string {
	switch field, _ := mcpheader.MirroredName(method); field {
	case "name":
		return name
	case "uri":
		shown := logging.URL(name)
		if shown == logging.InvalidURL {
			return ""
		}
		// The shown path is percent-escaped, which can hide a secret's shape from the logger (a
		// Bearer credential's space as %20), so it is judged decoded, as the request line's path is:
		// a secret-shaped one, or one over the logger's limits, is returned decoded, for the logger to redact whole.
		if decoded, err := url.PathUnescape(shown); err == nil && logging.HiddenAs("mcp_name", decoded) {
			return decoded
		}
		return shown
	}
	return ""
}
