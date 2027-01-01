package server

import (
	"context"
	"crypto/rand"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/byward-dev/byward/internal/audit"
	"github.com/byward-dev/byward/internal/config"
	"github.com/byward-dev/byward/internal/gateway"
	"github.com/byward-dev/byward/internal/logging"
	"github.com/byward-dev/byward/internal/metrics"
	"github.com/byward-dev/byward/internal/permission"
	"github.com/byward-dev/byward/internal/resource"
	"github.com/byward-dev/byward/internal/shutdown"
	"github.com/byward-dev/byward/internal/store"
	"github.com/byward-dev/byward/internal/token"
)

// A gateway resource's bounds (ADR-0036 §5, #917 G7). Lists have their own short timeout, apart
// from a call's, which is the relay's; a list is kept a minute to resolve calls (§20).
const (
	gatewayListTimeout  = 10 * time.Second
	gatewayListCacheFor = time.Minute
	gatewayMaxListBytes = 4 << 20
	gatewayMaxListItems = 1000
	gatewayMaxCallBytes = 16 << 20
)

// noAuthSessionLifetime bounds a gateway resource's 2025-11-25 session without authentication, which
// has no refresh-token-lifetime to take it from. Its key is the process's own (noAuthSeals), so a
// restart ends every session sooner anyway.
const noAuthSessionLifetime = 24 * time.Hour

// gatewaySeals are what a gateway resource seals: its 2025-11-25 client sessions (ADR-0036 §10) and
// its parked calls' requestState (§3 as amended), each with a purpose of its own.
type gatewaySeals struct {
	sessions gateway.Sessions
	parks    gateway.Parks
	relay    store.Relay // carries parked calls' answers between replicas; nil on one replica
}

// noAuthSeals seals gateway resources' 2025-11-25 sessions and parked calls without authentication,
// which has no key directory: with a key ring made at start (token.NewEphemeralKeyRing), so the
// session state is still sealed (ADR-0036 §17, P5-6), but opens on this replica only, and not after a
// restart, where the client gets 404 and initializes again (a parked call ends with its process
// anyway). Its parked calls have no store relay: a requestState opens on its own replica only.
func noAuthSeals(o Observability) (gatewaySeals, error) {
	ring, err := token.NewEphemeralKeyRing()
	if err != nil {
		return gatewaySeals{}, err
	}
	box, err := token.NewBox(ring, token.PurposeGatewaySession, nil)
	if err != nil {
		return gatewaySeals{}, err
	}
	state, err := token.NewBox(ring, token.PurposeRequestState, nil)
	if err != nil {
		return gatewaySeals{}, err
	}
	return gatewaySeals{sessions: gateway.Sessions{Box: box, Lifetime: noAuthSessionLifetime, Rejected: sessionRejected(o.Audit)},
		parks: gateway.Parks{Box: state, PerCaller: MaxParkedPerCaller}}, nil // as wire.go's unit, without a relay
}

// sessionRejected audits a session ID refused, a gateway resource's or a direct one's (invariant 13):
// the client sees 404 only.
func sessionRejected(a *audit.Log) func(*http.Request, string) {
	return func(r *http.Request, reason string) {
		id, _ := resource.IdentityFrom(r.Context())
		a.Record(r, audit.Event{Name: audit.SessionRejected, Outcome: audit.Failure, Reason: reason, UserKey: id.Subject})
	}
}

// gatewayHandler is gateway resource r's handler over handlers, its upstreams' in r.Gateway's order,
// each behind its own admission (ADR-0036 §15 as amended): it audits and counts each upstream left
// out of a list, warns of, audits and keeps for doctor (o.Hidden) each hidden tool, prompt and
// resource, marks for doctor (o.Unserved) the allowed names each answered list holds, and gives the request's audit record what the gateway read from the body and where it sent the request. Its background
// retries of left-out upstreams end with ctx, the server's lifetime, or once revoked says their
// caller was revoked (nil without authentication), and never write a request's audit record
// (retryContext). seals seals its 2025-11-25 clients' sessions and its parked calls.
func gatewayHandler(ctx context.Context, r *config.Resource, handlers []http.Handler, revoked func(resource.Identity) bool, seals gatewaySeals, changes listChanges, log *slog.Logger, o Observability) *gateway.Gateway {
	ups := make([]gateway.Upstream, len(handlers))
	for j, h := range handlers { // r.Gateway's order
		u := &r.Gateway[j]
		ups[j] = gateway.Upstream{Name: u.Name, URL: urlOf(u), SignInTokens: u.DownstreamTokens(), Handler: admit(MaxInFlight, MaxStreams, o.Metrics, metrics.Upstream{Resource: r.Name, Name: u.Name}, h)}
	}
	return gateway.New(gateway.Config{Upstreams: ups, Resource: r.Name, Sessions: seals.sessions, Parks: seals.parks, ListTimeout: gatewayListTimeout, CacheFor: gatewayListCacheFor,
		MaxListBytes: gatewayMaxListBytes, MaxListItems: gatewayMaxListItems, MaxCallBytes: gatewayMaxCallBytes, Log: log,
		Lifetime: ctx, Detach: retryContext, Revoked: revoked, Changes: changes.hub, Events: changes.events, Replica: changes.replica, Relay: seals.relay,
		Omitted: func(req *http.Request, k *gateway.Kind, upstream, reason string) {
			o.Audit.Record(req, audit.Event{Name: audit.UpstreamOmitted, Outcome: audit.Failure, Reason: reason, Resource: r.Name, Upstream: upstream, MCPMethod: k.List()})
			o.Metrics.UpstreamOmitted(metrics.Upstream{Resource: r.Name, Name: upstream}, reason)
		},
		Contended: func(upstream string) { o.Metrics.ListenerContended(metrics.Upstream{Resource: r.Name, Name: upstream}) },
		AskRefused: func(req *http.Request, upstream, method, reason string) {
			id, _ := resource.IdentityFrom(req.Context())
			from := req
			if gateway.Own(req.Context()) { // heard on a session's GET stream: no client request, so no remote_ip of one (#1089)
				from = nil
			}
			o.Audit.Record(from, audit.Event{Name: audit.UpstreamRequestRefused, Outcome: audit.Failure, Reason: reason, UserKey: id.Subject, Resource: r.Name, Upstream: upstream, MCPMethod: method})
			o.Metrics.UpstreamRequestRefused(metrics.Upstream{Resource: r.Name, Name: upstream}, reason)
		},
		Hidden: func(k *gateway.Kind, upstream, name string) {
			e := audit.Event{Outcome: audit.Success, Resource: r.Name, Upstream: upstream}
			why, field, shown := whyHidden(k.Noun), "", shownName(k.Noun, name)
			switch k {
			case gateway.Tools:
				e.Name, e.MCPTool, field = audit.ToolHidden, shown, "mcp_tool"
			case gateway.Prompts:
				e.Name, e.MCPPrompt, field = audit.PromptHidden, shown, "mcp_prompt"
			case gateway.Resources:
				e.Name, e.MCPResource, field = audit.ResourceHidden, shown, "mcp_resource"
			}
			log.Warn("a "+k.Noun+" is hidden: "+why, "resource", r.Name, "upstream", upstream, field, shown)
			o.Audit.Record(nil, e)
			o.Hidden.add(hiddenName{Kind: k.Noun, Resource: r.Name, Upstream: upstream, Name: shown})
		},
		Listed: func(k *gateway.Kind, upstream string, names []string) { o.Unserved.listed(r.Name, k, upstream, names) },
		Read: func(req *http.Request, method, name string) {
			withHandled(req.Context(), func(h *handled) { h.read, h.method, h.name = true, method, name })
		},
		Routed: func(req *http.Request, k *gateway.Kind, upstream, name, rule string) { // after any fan-out to refresh the lists: the call's own jti is next
			withHandled(req.Context(), func(h *handled) {
				h.kind, h.upstream, h.routed, h.rule, h.jti, h.fanOut = k, upstream, name, rule, "", false
			})
		},
		Permit:  permit(r.Permissions),
		Serves:  servesApps(r),
		Reaches: reaches(r.Permissions),
		AddOns:  addOns(r.AddOns),
		LongName: func(upstream, tool string) {
			shown := shownTool(tool)
			log.Warn("a tool's prefixed name is over 64 characters, which some clients refuse; it stays listed", "resource", r.Name, "upstream", upstream, "mcp_tool", shown)
			o.Audit.Record(nil, audit.Event{Name: audit.ToolNameLong, Outcome: audit.Success, Resource: r.Name, Upstream: upstream, MCPTool: shown})
		},
		Refused: func(req *http.Request, k *gateway.Kind, upstream, name string) {
			withHandled(req.Context(), func(h *handled) {
				h.kind, h.upstream, h.routed, h.rule, h.refused = k, upstream, name, permission.Denied, true
			})
		},
		StateRefused: func(req *http.Request, k *gateway.Kind, reason string) {
			withHandled(req.Context(), func(h *handled) { h.stateRefused(k, reason) })
		},
		Failed: func(req *http.Request, k *gateway.Kind, reason string) {
			if !shutdown.Ended(req.Context()) { // its client went away, or the proxy stopped: no failure, as auditRequests has it
				withHandled(req.Context(), func(h *handled) { h.kind, h.failed = k, reason })
			}
		},
		Unknown: func(req *http.Request, k *gateway.Kind) {
			withHandled(req.Context(), func(h *handled) { h.kind, h.unknown = k, true })
		},
		FannedOut: func(req *http.Request) { withHandled(req.Context(), func(h *handled) { h.fanOut = true }) },
	})
}

// listChanges is what this replica's gateway resources share for list changes (ADR-0036 §10): one
// hub for their streams, the store's events to the other replicas (nil without authentication: one
// replica), and this replica's ID on them, random per process.
type listChanges struct {
	hub     *gateway.Hub
	events  store.Events
	replica string
}

// gatewayEventsEvery is how often a replica reads the list changes of the others: "every few seconds"
// (ADR-0036 §10).
const gatewayEventsEvery = 2 * time.Second

// replicaID is a random ID for this process among the replicas.
func replicaID() string { return rand.Text() }

// whyHidden says why a gateway resource hides a tool, prompt or resource, by its noun, in the log and
// in doctor's report (ADR-0036 §6).
func whyHidden(noun string) string {
	if noun == gateway.Resources.Noun {
		return "its URI is not an absolute URI"
	}
	return "its prefixed name is not a valid " + noun + " name (over 128 characters, or outside A-Z a-z 0-9 _ . -)"
}

// urlOf is u's URL, which binds the sessions a 2025-11-25 client's session seals for it (invariant
// 21); "" for a stdio upstream.
func urlOf(u *config.Upstream) string {
	if u.URL == nil {
		return ""
	}
	return u.URL.String()
}

// gatewayKinds are the gateway's kinds, each with the name its permission rules give it: permit
// decides by them, allowedNamesOf tracks them, and doctor prints a name only of one of them.
var gatewayKinds = []struct {
	k  *gateway.Kind
	pk permission.Kind
}{{gateway.Tools, permission.Tools}, {gateway.Prompts, permission.Prompts}, {gateway.Resources, permission.Resources}}

// isGatewayKind reports whether noun is one of gatewayKinds'.
func isGatewayKind(noun string) bool {
	for _, gk := range gatewayKinds {
		if gk.k.Noun == noun {
			return true
		}
	}
	return false
}

// shownName is name, of the kind noun names, as the log shows it: a resource's URI by shownURI,
// anything else by shownTool.
func shownName(noun, name string) string {
	if noun == gateway.Resources.Noun {
		return shownURI(name)
	}
	return shownTool(name)
}

// permit is the gateway's tool-permission check over rules (ADR-0036 §4, §11): the caller is the
// identity the request's proxy token carries, decided anew on every request; nil when no upstream has
// a rule.
func permit(rules *permission.Rules) func(*http.Request, *gateway.Kind, string, string) (string, bool) {
	if rules.Empty() {
		return nil
	}
	kinds := map[*gateway.Kind]permission.Kind{}
	for _, gk := range gatewayKinds {
		kinds[gk.k] = gk.pk
	}
	return func(req *http.Request, k *gateway.Kind, upstream, name string) (string, bool) {
		pk, ok := kinds[k]
		if !ok { // a kind with no rule list: never fail open (§4)
			return permission.Denied, false
		}
		id, have := resource.IdentityFrom(req.Context())
		return rules.Decide(id, have, upstream, pk, name)
	}
}

// servesApps is resource r's gateway's Serves: nil when no upstream of r needs On-Behalf-Of; else an
// app-only caller is never served by one that does (ADR-0036 §7): it has no user to act for, so
// such an upstream is left out of its lists and calls, and no downstream token is asked for it
// (invariant 22).
func servesApps(r *config.Resource) func(*http.Request, string) bool {
	obo := r.UsersOnly()
	if len(obo) == 0 {
		return nil
	}
	return func(req *http.Request, upstream string) bool {
		id, _ := resource.IdentityFrom(req.Context())
		return id.PrincipalType != resource.PrincipalClient || !slices.Contains(obo, upstream)
	}
}

// reaches is the gateway's Reaches over rules: nil when no upstream has a rule, so every upstream is
// named in the resource's instructions.
func reaches(rules *permission.Rules) func(*http.Request, string) bool {
	if rules.Empty() {
		return nil
	}
	return func(req *http.Request, upstream string) bool {
		id, have := resource.IdentityFrom(req.Context())
		return rules.Reaches(id, have, upstream)
	}
}

// addOns are the gateway's add-ons named in a resource's merged-addons, in order.
func addOns(names []string) []gateway.AddOn {
	var out []gateway.AddOn
	for _, n := range names {
		if n == config.AddOnGroups { // the one add-on config accepts
			out = append(out, gateway.Groups{})
		}
	}
	return out
}

// retryContext is ctx, a request's, for a gateway's background retry made after it: without the
// request's audit record, which an identity assertion minted for the retry would otherwise mark with
// its jti, maybe while the request's own call is still under way.
func retryContext(ctx context.Context) context.Context {
	return context.WithValue(ctx, handledKey{}, nil)
}

// maxShownTool bounds a hidden tool's name in the log and the audit: the upstream chose it, and the
// list bound alone lets it run to megabytes.
const maxShownTool = 256

// shownTool is tool, cut to at most maxShownTool bytes at a character's start, so the cut name is
// still valid UTF-8.
func shownTool(tool string) string {
	if len(tool) <= maxShownTool {
		return tool
	}
	end := maxShownTool
	for end > 0 && !utf8.RuneStart(tool[end]) {
		end--
	}
	return tool[:end]
}

// shownURI is a hidden resource's URI as the log and the audit show it. It is not an absolute
// URI, so not as audit.ShownMCPName shows one: it is cut before any query, fragment or path
// parameters, which can hold a credential, then as shownTool cuts it. One with an @ anywhere is not
// shown at all: an unparsed URI's user information cannot be told from its path or query, and a
// password may hold any of the characters a cut would stop at.
func shownURI(uri string) string {
	if strings.Contains(uri, "@") {
		return logging.Hidden
	}
	if i := strings.IndexAny(uri, "?#;"); i >= 0 {
		uri = uri[:i]
	}
	return shownTool(uri)
}

// gatewayWarnings warn of each gateway resource with more than config.WarnGatewayUpstreams upstreams:
// every list fans out to all of them, and waits for the slowest (ADR-0036 §5), and a 2025-11-25
// client's session ID holds a session with each 2025-11-25 upstream, which nears the 8 KB header
// budget of the proxies in front of byward (§10, §17's P5-4). An upstream's era is known only once
// it is probed, so every upstream counts. They also warn of each caller set no tool permission
// names (§4).
func gatewayWarnings(cfg *config.Config) []Warning {
	var w []Warning
	for i := range cfg.Resources {
		r := &cfg.Resources[i]
		if n := len(r.Gateway); n > config.WarnGatewayUpstreams {
			w = append(w, Warning{Message: fmt.Sprintf("gateway resource %s has %d upstreams: every tools list asks all of them and waits for the slowest, "+
				"and a 2025-11-25 client's session ID, which holds its session with each 2025-11-25 upstream, may pass the 8 KB header limit of a proxy in front of byward", r.Name, n),
				Setting: cfg.Values.NameAsGiven("resources-file") + ": resource " + r.Name + ": upstreams",
				Fix:     fmt.Sprintf("keep a gateway resource to %d upstreams or fewer; split the rest into another resource", config.WarnGatewayUpstreams)})
		}
	}
	for _, name := range cfg.UnusedCallerSets() { // ADR-0036 §4: a warning, not a refusal
		w = append(w, Warning{Message: "caller set " + name + " is named by no tool permission and no gate-app-callers, so it changes nothing",
			Setting: cfg.Values.NameAsGiven("resources-file") + ": callers: " + name,
			Fix:     "name it in an upstream's tools, prompts or resources rule, or a set of app-only callers in a gateway resource's gate-app-callers; or remove it"})
	}
	return w
}
