package server

import (
	"context"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/byward-dev/byward/internal/audit"
	"github.com/byward-dev/byward/internal/config"
	"github.com/byward-dev/byward/internal/gateway"
	"github.com/byward-dev/byward/internal/logging"
	"github.com/byward-dev/byward/internal/resource"
	"github.com/byward-dev/byward/internal/shutdown"
	"github.com/byward-dev/byward/internal/upstream/answer"
)

// handled is what the layers after auditRequests learn of a request, for its mcp_request_handled
// record: the jti of the identity assertion withAssertion minted, empty when none was (a stdio
// upstream, or no authentication); in a gateway resource (ADR-0036 §15) and at a direct stdio upstream
// the method and name the body gives; and in a gateway resource the upstream a call was routed to and
// the tool's or prompt's own name or the resource's own URI there, whether the name was unknown, and
// whether the request fanned out to every upstream, which mints one assertion per upstream and so records
// none. Its lock lets the goroutines serving one request record theirs (#907 G4); of several jtis
// the last one recorded is kept. byBody: the record's method and name are the body's alone (auditRequests).
type handled struct {
	mu                                  sync.Mutex
	jti, method, name, upstream, routed string
	kind                                *gateway.Kind
	byBody, unknown, fanOut             bool
	// rule is the tool permission that allowed the call, or permission.Denied for one refused, which
	// refused marks (ADR-0036 §15: audited as refused).
	rule    string
	refused bool
	// stateReason is why a call's requestState of byward's resumed nothing (a gateway.State* reason),
	// which the record gives as request_state_<stateReason> (#1184); empty for any other request.
	stateReason string
	// failed is why byward answered the request in its upstream's place (an answer.Failed* reason,
	// #1261), or, in a gateway resource, answered a call that its upstream is unavailable (a
	// gateway.Failed* reason, #1252); empty for any other request.
	failed string
}

type handledKey struct{}

// withHandled runs set on the request's handled, when auditRequests gave it one.
func withHandled(ctx context.Context, set func(*handled)) {
	if h, ok := ctx.Value(handledKey{}).(*handled); ok {
		h.mu.Lock()
		set(h)
		h.mu.Unlock()
	}
}

// recordMinted stores jti in the request's handled record.
func recordMinted(ctx context.Context, jti string) {
	withHandled(ctx, func(h *handled) { h.jti = jti })
}

// recordRead stores in r's handled record the method and the name or URI its body gives.
func recordRead(r *http.Request, method, name string) {
	withHandled(r.Context(), func(h *handled) { h.method, h.name = method, name })
}

// stateRefused marks h's request as a call of kind k whose requestState of byward's resumed nothing,
// for reason: it reached no upstream, so the routing a relayed answer recorded before the replica
// holding its call refused it is dropped (#1184).
func (h *handled) stateRefused(k *gateway.Kind, reason string) {
	h.kind, h.upstream, h.routed, h.rule, h.stateReason = k, "", "", "", reason
}

// answered records reason, why byward answered the request in its upstream's place, if it did. A
// gateway resource's requests to its upstreams never give one here (gateway.subContext): the gateway
// says which failure is the call's own (gateway.Config.Failed), which none here replaces.
func (h *handled) answered(reason string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if reason != "" {
		h.failed = reason
	}
}

// fill sets e's fields from what was learnt of the request.
func (h *handled) fill(e *audit.Event) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.byBody { // none for a body no one read: a header never stands in for it (#1307)
		e.MCPMethod, e.MCPName = h.method, audit.ShownMCPName(h.method, h.name)
	}
	e.Upstream = h.upstream
	switch h.kind {
	case gateway.Tools:
		e.MCPTool = h.routed
	case gateway.Prompts:
		e.MCPPrompt = h.routed
	case gateway.Resources:
		e.MCPResource = audit.ShownMCPName(h.method, h.routed)
	}
	if !h.fanOut {
		e.AssertionID = h.jti
	}
	e.PermissionRule = h.rule
	switch {
	case h.stateReason != "":
		e.Outcome, e.Reason = audit.Failure, "request_state_"+h.stateReason
	case h.refused:
		e.Outcome, e.Reason = audit.Failure, "refused_"+h.kind.Noun
	case h.unknown:
		e.Outcome, e.Reason = audit.Failure, "unknown_"+h.kind.Noun
	case h.failed != "":
		e.Outcome, e.Reason = audit.Failure, h.failed
	}
}

// auditedMethods is which MCP requests cfg's BYWARD_AUDIT_MCP_METHODS records, by the method their
// record gives (auditRequests), or nil when it records none. With all, a request without one (a GET
// stream, a body byward refused unread, or a legacy client's to a direct HTTP upstream) is recorded too;
// with a list, it is not.
func auditedMethods(cfg *config.Config) func(method string) bool {
	switch {
	case cfg.AuditAllMCPMethods:
		return func(string) bool { return true }
	case len(cfg.AuditMCPMethods) > 0:
		return func(m string) bool { return slices.Contains(cfg.AuditMCPMethods, m) }
	}
	return nil
}

// auditRequests records mcp_request_handled for each request it serves whose method audited
// takes, once next has answered it: who sent it (the identity Guard attached; none without
// authentication), what its headers claim it asks (Mcp-Method, and Mcp-Name as audit.MCPName shows
// it), the assertion's jti, the status sent and how long it took. It reads no body (ADR-0021 §1). With
// byBody, at a gateway resource or a direct stdio upstream, which read the body anyway, what it asks is
// what they told the record (recordRead), and nothing for a request refused before that, or a GET: a
// client can't plant a record by its headers (#1307).
// A response cut off after its headers is recorded with its status and why (error_type), as the
// request line is. The outcome is a failure for a status of 400 or more, and for a request byward
// answered in its failed upstream's place, whatever the status, with why (answer.WatchFailure); but
// not for a request ended by the proxy's shutdown or by its client going away. idp is the IdP's name.
// A nil audited records nothing.
func auditRequests(rec *audit.Log, idp string, audited func(method string) bool, byBody bool, next http.Handler) http.Handler {
	if audited == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		method := r.Header.Get("Mcp-Method")
		start := time.Now()
		facts := &handled{byBody: byBody}
		ctx, failure := answer.WatchFailure(context.WithValue(r.Context(), handledKey{}, facts))
		r = r.WithContext(ctx)
		logging.Observe(w, r, next, func(status int, cut logging.CutOff) {
			e := audit.Event{Name: audit.MCPRequestHandled, Outcome: audit.Success, MCPMethod: method,
				MCPName: audit.MCPName(method, r.Header.Get("Mcp-Name")), Status: status,
				DurationMS: time.Since(start).Milliseconds(), ErrorType: string(cut)}
			if !shutdown.Ended(r.Context()) { // its 503 or 499 is no failure
				if status >= http.StatusBadRequest {
					e.Outcome = audit.Failure
				}
				facts.answered(failure())
			}
			facts.fill(&e)
			if !audited(e.MCPMethod) { // only now: the body's method, with byBody
				return
			}
			if id, ok := resource.IdentityFrom(r.Context()); ok {
				e.UserKey, e.ClientID, e.PrincipalType, e.GrantID, e.IdP = id.Subject, id.ClientID, id.PrincipalType, id.GrantID, idp
			}
			rec.Record(r, e)
		})
	})
}
