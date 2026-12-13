package server

import (
	"context"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/byward-dev/byward/internal/audit"
	"github.com/byward-dev/byward/internal/config"
	"github.com/byward-dev/byward/internal/logging"
	"github.com/byward-dev/byward/internal/resource"
	"github.com/byward-dev/byward/internal/shutdown"
)

// mintedAssertion holds the jti of the identity assertion withAssertion minted for a request, for
// the request's mcp_request_handled record; empty when none was (a stdio upstream, or no
// authentication). Its lock lets several goroutines serving one request record theirs (#907 G4);
// the last one recorded is kept. Gateway mode will leave it out of a fan-out's record, which mints
// one per upstream (ADR-0036 §15).
type mintedAssertion struct {
	mu  sync.Mutex
	jti string
}

// get is the jti recorded last, or "" when none was.
func (m *mintedAssertion) get() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.jti
}

type mintedAssertionKey struct{}

// recordMinted stores jti in the request's mintedAssertion, when auditRequests gave it one.
func recordMinted(ctx context.Context, jti string) {
	if m, ok := ctx.Value(mintedAssertionKey{}).(*mintedAssertion); ok {
		m.mu.Lock()
		m.jti = jti
		m.mu.Unlock()
	}
}

// auditedMethods is which MCP requests cfg's BYWARD_AUDIT_MCP_METHODS records, by their Mcp-Method
// header, or nil when it records none. With all, a request without the header (a legacy client's,
// a GET stream) is recorded too; with a list, it is not.
func auditedMethods(cfg *config.Config) func(method string) bool {
	switch {
	case cfg.AuditAllMCPMethods:
		return func(string) bool { return true }
	case len(cfg.AuditMCPMethods) > 0:
		return func(m string) bool { return slices.Contains(cfg.AuditMCPMethods, m) }
	}
	return nil
}

// auditRequests records mcp_request_handled for each request it serves whose Mcp-Method audited
// takes, once next has answered it: who sent it (the identity Guard attached; none without
// authentication), what its headers claim it asks (Mcp-Method, and Mcp-Name as audit.MCPName shows
// it), the assertion's jti, the status sent and how long it took. It reads no body (ADR-0021 §1).
// A response cut off after its headers is recorded with its status and why (error_type), as the
// request line is. The outcome is a failure for a status of 400 or more, but for a request ended by
// the proxy's shutdown or by its client going away. idp is the IdP's name. A nil audited records nothing.
func auditRequests(rec *audit.Log, idp string, audited func(method string) bool, next http.Handler) http.Handler {
	if audited == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		method := r.Header.Get("Mcp-Method")
		if !audited(method) {
			next.ServeHTTP(w, r)
			return
		}
		start := time.Now()
		minted := &mintedAssertion{}
		r = r.WithContext(context.WithValue(r.Context(), mintedAssertionKey{}, minted))
		logging.Observe(w, r, next, func(status int, cut logging.CutOff) {
			e := audit.Event{Name: audit.MCPRequestHandled, Outcome: audit.Success, MCPMethod: method,
				MCPName: audit.MCPName(method, r.Header.Get("Mcp-Name")), AssertionID: minted.get(), Status: status,
				DurationMS: time.Since(start).Milliseconds(), ErrorType: string(cut)}
			if status >= http.StatusBadRequest && !shutdown.Ended(r.Context()) { // its 503 or 499 is no failure
				e.Outcome = audit.Failure
			}
			if id, ok := resource.IdentityFrom(r.Context()); ok {
				e.UserKey, e.ClientID, e.PrincipalType, e.GrantID, e.IdP = id.Subject, id.ClientID, id.PrincipalType, id.GrantID, idp
			}
			rec.Record(r, e)
		})
	})
}
