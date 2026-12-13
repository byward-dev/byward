package server

import (
	"context"
	"log/slog"
	"net/http"

	"github.com/byward-dev/byward/internal/assertion"
	"github.com/byward-dev/byward/internal/config"
	"github.com/byward-dev/byward/internal/gate"
	"github.com/byward-dev/byward/internal/gateway"
	"github.com/byward-dev/byward/internal/upstream/stdio"
)

// buildGateway builds a gateway resource's handler (ADR-0036 §1): each upstream's own adapter, as a
// direct resource's, with its own minter and On-Behalf-Of from subs, and its own in-flight cap
// (§15, #917 G5), and the resource's box and relay from u (nil without authentication). It returns
// the stdio upstreams' lifecycles and the gateway's own. SPIKE (#907).
func buildGateway(cfg *config.Config, r *config.Resource, u *unit, pool *stdio.Pool, log *slog.Logger, o Observability) (http.Handler, []*upstream, error) {
	var subs []*unit
	var gc gateway.Config
	if u != nil {
		subs, gc.Box, gc.Relay = u.gateway, u.gatewayBox, u.gatewayRelay
	}
	var gups []gateway.Upstream
	perms := map[string]*gate.Permissions{}
	var ups []*upstream
	for i := range r.Gateway {
		sub := &r.Gateway[i]
		var minter *assertion.Minter
		var down *downstreamTokens
		if i < len(subs) {
			minter, down = subs[i].minter, subs[i].downstream
			perms[sub.Name] = subs[i].permissions
		}
		up, err := newUpstream(cfg, sub, pool, log, o, minter, down)
		if err != nil {
			return nil, nil, err
		}
		if up.shutdown != nil {
			ups = append(ups, up)
		}
		h := admit(MaxInFlight, MaxStreams, o.Metrics, fanOutUnaudited(up.handler))
		gups = append(gups, gateway.Upstream{Name: sub.Name, Handler: h})
	}
	glog := log.With("resource", r.Name)
	gc.Upstreams, gc.Log = gups, glog
	gc.Visible = func(req *http.Request, upstream, tool string) bool {
		return perms[upstream].Allows(gate.Tools, callerOf(req), tool)
	}
	gc.Routed = func(req *http.Request, upstream, tool string) { recordRouted(req.Context(), upstream, tool) }
	gc.Omitted = func(req *http.Request, upstream, reason string) {
		glog.WarnContext(req.Context(), "gateway upstream left out of a list", "upstream", upstream, "reason", reason)
	}
	gc.LongName = func(req *http.Request, upstream, tool string) {
		glog.WarnContext(req.Context(), "gateway tool name longer than a tool group's 64 characters (ADR-0036 §23)", "upstream", upstream, "mcp_tool", tool)
	}
	gc.Hidden = func(req *http.Request, upstream, tool, reason string) {
		glog.WarnContext(req.Context(), "gateway tool hidden", "upstream", upstream, "reason", reason)
	}
	g := gateway.New(gc)
	ups = append(ups, &upstream{drain: func() {}, kill: g.Close, shutdown: func(context.Context) error { g.Close(); return nil }})
	return g, ups, nil
}

// fanOutUnaudited gives a fan-out's sub-requests no audit holder: one client request has one
// assertion_id at most, and its sub-requests run at once (ADR-0036 §15, #917 G4).
func fanOutUnaudited(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if gateway.FanOut(r.Context()) {
			r = r.WithContext(context.WithValue(r.Context(), mintedAssertionKey{}, (*mintedAssertion)(nil)))
		}
		next.ServeHTTP(w, r)
	})
}
