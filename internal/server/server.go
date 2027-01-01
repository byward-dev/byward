// Package server wires the proxy together: the only place that knows concrete adapters
// (AGENTS.md layout rule 3). It builds the routes and the hardened `http.Server` (ADR-0018).
package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/byward-dev/byward/internal/audit"
	"github.com/byward-dev/byward/internal/broker"
	"github.com/byward-dev/byward/internal/config"
	"github.com/byward-dev/byward/internal/gateway"
	"github.com/byward-dev/byward/internal/health"
	"github.com/byward-dev/byward/internal/logging"
	"github.com/byward-dev/byward/internal/mcpmessage"
	"github.com/byward-dev/byward/internal/mcpstream"
	"github.com/byward-dev/byward/internal/metrics"
	"github.com/byward-dev/byward/internal/origin"
	"github.com/byward-dev/byward/internal/resource"
	"github.com/byward-dev/byward/internal/store"
	"github.com/byward-dev/byward/internal/tracing"
	upstreamanswer "github.com/byward-dev/byward/internal/upstream/answer" // the package server tests name a helper answer
	"github.com/byward-dev/byward/internal/upstream/stdio"
)

// Observability is what the routes report to: the audit stream and metrics (ADR-0021). The zero
// value records nothing.
type Observability struct {
	Audit   *audit.Log
	Metrics *metrics.Metrics
	// Hidden keeps the names the gateway resources hid, for doctor (#1004); nil keeps none.
	Hidden *hiddenNames
	// Unserved keeps which exactly allowed names no list has held yet, for doctor (#1042); nil keeps
	// none.
	Unserved *unservedNames
}

// routeOf names a request for metrics and spans by the mux pattern it matches, so the mux stays the
// only route table; the values are the registered patterns (bounded, never the raw path), and
// requests matching none are "other".
func routeOf(mux *http.ServeMux) func(*http.Request) string {
	return func(r *http.Request) string {
		if _, p := mux.Handler(r); p != "" {
			return p
		}
		return "other"
	}
}

// Limits from ADR-0018 §4–5 and §9.
const (
	ReadHeaderTimeout = 10 * time.Second
	ReadTimeout       = 30 * time.Second
	IdleTimeout       = 120 * time.Second
	MaxHeaderBytes    = 64 << 10
	MaxMCPBody        = 8 << 20
	// ShutdownTimeout bounds the whole exit, from the stop signal to the process's exit: Run's
	// shutdown, then FlushReserve for what main does after it (#710).
	ShutdownTimeout = 25 * time.Second
	FlushReserve    = 2 * time.Second
	// MaxInFlight and MaxStreams cap concurrent requests to the upstream (ADR-0018 §7). Long-lived
	// GET streams have their own cap so idle legacy-era streams can never use up tool-call slots.
	MaxInFlight = 64
	MaxStreams  = 256
	// MaxParkedPerCaller caps one caller's calls parked on one gateway upstream (ADR-0036 §3 as
	// amended, #976): a parked call holds its in-flight slot, so one caller who never answers holds a
	// quarter of them at most, and the other callers keep the rest.
	MaxParkedPerCaller = max(1, MaxInFlight/4)
)

// mount is one protected resource's MCP endpoint, as Handler serves it: the resource, its upstream
// adapter, the validator of its tokens and its MCP session binder (nil without authentication).
type mount struct {
	resource  *config.Resource
	up        http.Handler
	validator resource.Validator
	sessions  func(http.Handler) http.Handler
}

// Handler builds every route behind the Host check, request logging, metrics, the server span and
// panic recovery: each mount's MCP endpoint at its path, matched exactly, with its own metadata,
// challenge and admission (ADR-0035 §5, §11). Each MCP request authentication admitted is audited
// once it ends (auditRequests). register, when not nil, adds the broker's routes (authenticated
// mode). A middleware that wraps the http.ResponseWriter must give it an Unwrap: flushing a stream
// and the relay's full duplex (#527) reach the server's writer through it.
func Handler(cfg *config.Config, log *slog.Logger, mounts []mount, register func(*http.ServeMux), o Observability) http.Handler {
	mux := http.NewServeMux()
	if register != nil {
		register(mux)
	}
	// The proxy's own origin is same-origin and cannot be forged by another site (a DNS-rebinding
	// page sends its own origin), so it is always allowed; the MCP conformance rebinding scenario
	// expects it to be accepted.
	origins := append([]string{cfg.Origin()}, cfg.AllowedOrigins...)
	for _, m := range mounts {
		if !cfg.NoAuth { // without authentication there is no metadata: clients that find it start an OAuth flow that cannot succeed (ADR-0027)
			meta := metadataOf(cfg, m.resource)
			md := resource.MetadataHandler(meta)
			for _, p := range meta.Paths() {
				// The root metadata belongs to the default resource alone: with a resources file
				// it answers 404, so no client discovers the wrong resource (ADR-0035 §5).
				if p != resource.WellKnownPath || m.resource == cfg.DefaultResource {
					mux.Handle(p, md)
				}
			}
		}
		// A gateway resource lifts the write deadline itself, where it relays to an upstream or
		// holds a session's GET stream open (the gateway's clientWriter.unbounded): its own answers stay bounded.
		h := m.up
		if !m.resource.IsGateway() {
			h = unbounded(h)
		}
		s := steps(cfg, m, origins, o)
		for i := len(s) - 1; i >= 0; i-- {
			h = s[i](h)
		}
		mux.Handle(m.resource.Path, h)
	}

	hosts := append([]string{cfg.PublicURL.Host}, cfg.AllowedHosts...)
	rt := routeOf(mux)
	names := map[string]string{} // each mount's route pattern, its path, to its resource's name
	for _, m := range mounts {
		names[m.resource.Path] = m.resource.Name
	}
	resourceOf := func(r *http.Request) string { return names[rt(r)] }
	// recoverer is innermost so a panic still gets its request log line, its 5xx metric and an error
	// span: the wrappers above see the 500 it writes. An http.ErrAbortHandler is re-panicked to abort
	// the response, as ReverseProxy does when a stream is cut off after its headers. Each wrapper
	// above records it before passing the panic on (logging.Observe), so it gets its request line, its
	// metric and its span, with the status it sent and why it was cut off as error_type (#533); the
	// server then tears the connection down. The relay also logs an upstream body that breaks off
	// mid-copy as an upstream error, with the request's ID (#387).
	// ClientAddress is outermost but for HSTS, the write deadline and the warning about a forwarder that
	// is not trusted: every layer below logs and limits by the same resolved address, and every answer,
	// a refusal or a panic's 500 included, carries HSTS and is bounded by the write deadline until a
	// direct resource's mount, or a gateway where it relays to an upstream or holds a session's GET
	// stream open, lifts it.
	h := logging.ClientAddress(cfg.TrustedProxies, logging.Middleware(log, tracing.Middleware(rt,
		o.Metrics.Middleware(rt, resourceOf, recoverer(log, origin.Hosts(o.Audit, hosts, mux))))))
	return boundsWrites(strictTransport(cfg.PublicURL, logging.WarnOfUntrustedForwarder(log, cfg.Values.NameAsGiven("trusted-proxies"), cfg.TrustedProxies, h)))
}

// metadataOf is r's protected resource metadata (RFC 9728), which its challenge names.
func metadataOf(cfg *config.Config, r *config.Resource) resource.Metadata {
	return resource.Metadata{Resource: cfg.URL(r), Issuer: cfg.Issuer(), Scope: r.Scope, Name: r.ResourceName, Documentation: r.ResourceDocumentation}
}

// steps are m's request pipeline, in order: each wraps everything after it, and m's upstream comes
// last (ADR-0035 §11). Without authentication the guard lets every request through and there is
// no session binder.
func steps(cfg *config.Config, m mount, origins []string, o Observability) []func(http.Handler) http.Handler {
	meta := metadataOf(cfg, m.resource)
	guard := func(next http.Handler) http.Handler { return resource.Guard(meta, m.validator, o.Audit, next) }
	if cfg.NoAuth {
		guard = func(next http.Handler) http.Handler { return next }
	}
	s := []func(http.Handler) http.Handler{
		func(next http.Handler) http.Handler { return named(m.resource.Name, next) },
		noStore,
		func(next http.Handler) http.Handler { return origin.Origins(o.Audit, origins, next) },
		mcpMethods,
		guard,
		func(next http.Handler) http.Handler {
			return auditRequests(o.Audit, cfg.IdP, auditedMethods(cfg), m.resource.IsGateway() || m.resource.Upstream.Command != nil, next)
		},
		func(next http.Handler) http.Handler { return limitBody(MaxMCPBody, next) },
	}
	requests := MaxInFlight
	if m.resource.IsGateway() { // a gateway resource admits its requests per upstream (gatewayHandler), its clients' streams here (ADR-0036 §10)
		requests = 0
	}
	s = append(s, func(next http.Handler) http.Handler {
		return admit(requests, MaxStreams, o.Metrics, metrics.Upstream{Resource: m.resource.Name}, next)
	})
	if m.sessions != nil {
		s = append(s, m.sessions)
	}
	return s
}

// metricUpstreams are the upstreams when their resources are named (a resources file), for the
// metrics' resource and upstream labels; none for the flat settings' unnamed resource (ADR-0035 §11).
func metricUpstreams(cfg *config.Config) []metrics.Upstream {
	var us []metrics.Upstream
	for _, u := range cfg.Upstreams() {
		if u.Resource != "" {
			us = append(us, metrics.Upstream{Resource: u.Resource, Name: u.Name})
		}
	}
	return us
}

// named attaches the resource's name to the request context, first, for every layer after it
// (ADR-0035 §11).
func named(name string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(w, r.WithContext(logging.WithResource(r.Context(), name)))
	})
}

// streamTokenCheck is how often a quiet stream of a direct resource has its token checked, as a
// gateway's has at each keep-alive; tests shorten it.
var streamTokenCheck = mcpstream.KeepAliveInterval

// directStreamEnd is when a direct resource's streams end: once revoked says so, and one that starts with
// byward's event ID (mcpstream.Primable) at its token's expiry too.
func directStreamEnd(revoked func(resource.Identity) bool) *resource.TokenEnd {
	return &resource.TokenEnd{Revoked: revoked, Now: time.Now, Every: streamTokenCheck, OutlivesExpiry: true}
}

// startupResolveTimeout bounds the lookup of the upstream's host for the plain-http warning, so a
// slow resolver delays the start this long at most.
const startupResolveTimeout = 2 * time.Second

// New wires the proxy and returns the hardened servers. WriteTimeout stays 0 so streams can run;
// every answer but the upstream's has a write deadline instead (boundsWrites). Errors are
// configuration problems (a key directory, a clients file, IdP settings).
func New(ctx context.Context, cfg *config.Config, log *slog.Logger) (*Servers, error) {
	m := metrics.New(metricUpstreams(cfg)...)
	o := Observability{Audit: audit.New(log, m.AuditEvent, time.Now), Metrics: m, Hidden: &hiddenNames{}, Unserved: newUnservedNames(cfg)}
	var checks []health.Check
	var background func(context.Context)
	var closeStore func() error
	var lastRevocations func(context.Context)
	var a *auth
	if !cfg.NoAuth {
		var err error
		if a, err = buildAuth(ctx, cfg, log, o); err != nil {
			return nil, err
		}
	} else if err := errors.Join(looseSecretFiles(cfg)...); err != nil {
		// buildAuth checks every secret file; without authentication this is the check: the stdio
		// upstream's env file, the HTTP upstream's credential, the TLS key.
		return nil, err
	}
	fail := func(err error) (*Servers, error) {
		if a != nil {
			_ = a.closeStore()
		}
		return nil, err
	}
	units := make([]*unit, len(cfg.Resources)) // each nil without authentication
	for i := range cfg.Resources {
		if a == nil {
			break
		}
		var err error
		if units[i], err = buildResource(&cfg.Resources[i], a); err != nil {
			return fail(err)
		}
	}
	tlsConfig, err := servingTLS(cfg, log, time.Now)
	if err != nil {
		return fail(err)
	}
	var events store.Events
	if a != nil {
		events = a.events
	}
	mounts, lifecycle, follow, err := buildMounts(ctx, cfg, units, events, log, o)
	if err != nil {
		return fail(err)
	}
	var register func(*http.ServeMux)
	if a == nil {
		warnings, _ := configWarnings(cfg, nil) // with authentication, buildAuth logs them
		for _, w := range warnings {
			w.log(log)
		}
	} else {
		register = a.register
		if a.jwks != nil { // on both listeners: some upstreams reach only the internal one
			register = func(mux *http.ServeMux) {
				a.register(mux)
				mountJWKS(mux, a.jwks)
			}
		}
		checks = a.checks
		background = func(ctx context.Context) { a.background(ctx, follow) } // follow is nil without a gateway resource
		closeStore, lastRevocations = a.closeStore, a.lastRevocations
	}
	h := Handler(cfg, log, mounts, register, o)
	s := &Servers{Public: hardened(cfg.Listen, h, log), Health: health.New(log, checks...), background: background,
		lastRevocations: lastRevocations, closeStore: closeStore, drainUpstream: lifecycle.drain, closeUpstream: lifecycle.shutdown, killUpstream: lifecycle.kill}
	s.Public.TLSConfig = tlsConfig
	if cfg.InternalListen != "" {
		mux := http.NewServeMux()
		mux.Handle("GET /metrics", m.Handler())
		mux.Handle("GET /doctor/hidden-names", o.Hidden)
		mux.Handle("GET /doctor/unserved-names", o.Unserved)
		if a != nil {
			mountJWKS(mux, a.jwks)
		}
		s.Health.Register(mux)
		s.Internal = hardened(cfg.InternalListen, boundsWrites(origin.InternalHosts(o.Audit, cfg.AllowedHosts, mux)), log)
	}
	return s, nil
}

// newPool is the process pool every stdio upstream of cfg shares, with the proxy's caps and each
// resource's own (ADR-0035 §7, ADR-0036 §14).
func newPool(cfg *config.Config) *stdio.Pool {
	pool := stdio.NewPool(cfg.StdioMaxProcesses, cfg.StdioMaxPerUser)
	for _, r := range cfg.Resources {
		pool.CapResource(r.Name, r.StdioMaxProcessesPerResource)
	}
	return pool
}

// buildMounts builds each resource's upstream, with what its unit (units[i], nil without
// authentication) gives it, and logs the plain-http upstream warning for each. Every stdio upstream
// shares one process pool, whose caps count them all (ADR-0035 §7); lifecycle is theirs and each
// gateway resource's (its legacy upstream sessions, ADR-0036 §3), as one, and empty without either.
// The gateway resources share one hub of list changes, which events, the store's (nil without
// authentication), carries to the other replicas; follow applies theirs here, and is nil without a
// gateway resource or events (ADR-0036 §10).
func buildMounts(ctx context.Context, cfg *config.Config, units []*unit, events store.Events, log *slog.Logger, o Observability) (mounts []mount, lifecycle upstream, follow func(context.Context), err error) {
	pool := newPool(cfg)
	changes := listChanges{hub: gateway.NewHub(), events: events, replica: replicaID()}
	byName := map[string]*gateway.Gateway{}
	var ups, gateways []*upstream // gateways end their legacy upstream sessions at shutdown (ADR-0036 §3)
	var noAuth *gatewaySeals      // made at the first gateway resource without authentication, shared by all
	for i, u := range units {     // one per resource
		r := &cfg.Resources[i]
		m := mount{resource: r, validator: resource.NoTokens{}}
		rus := r.Upstreams()
		presents := make([]upstreamUnit, len(rus))
		var revoked func(resource.Identity) bool
		if u != nil {
			m.validator, m.sessions, presents, revoked = u.validator, u.sessions, u.upstreams, u.revoked
		}
		var ends *resource.TokenEnd // nil for a gateway, which ends its clients' streams itself, at expiry too
		if u != nil && !r.IsGateway() {
			ends = directStreamEnd(revoked)
		}
		handlers := make([]http.Handler, len(rus))
		for j, ru := range rus {
			up, err := newUpstream(cfg, ru, pool, log, o, presents[j].minter, presents[j].downstream, ends)
			if err != nil {
				return nil, upstream{}, nil, err
			}
			handlers[j] = up.handler
			if up.shutdown != nil {
				ups = append(ups, up)
			}
		}
		m.up = handlers[0]
		if r.IsGateway() {
			var seals gatewaySeals
			switch {
			case u != nil:
				seals = u.gateway
			case noAuth != nil:
				seals = *noAuth
			default:
				s, err := noAuthSeals(o)
				if err != nil {
					return nil, upstream{}, nil, err
				}
				noAuth, seals = &s, s
			}
			g := gatewayHandler(ctx, r, handlers, revoked, seals, changes, log, o)
			byName[r.Name] = g
			m.up = g
			gateways = append(gateways, &upstream{drain: func() {}, shutdown: g.Close, kill: func() {}})
		}
		mounts = append(mounts, m)
	}
	for _, u := range cfg.Upstreams() {
		resolveCtx, cancel := context.WithTimeout(ctx, startupResolveTimeout)
		if w, ok := plainHTTPUpstream(resolveCtx, cfg, u, lookupNetIP); ok {
			w.log(log)
		}
		cancel()
	}
	if len(ups) > 0 {
		o.Metrics.StdioProcesses(pool.Len)
	}
	if len(byName) > 0 && events != nil {
		follow = func(ctx context.Context) {
			gateway.Follow(ctx, events, changes.replica, byName, gatewayEventsEvery, broker.StoreCallTimeout, func(err error) {
				log.Warn("reading the gateway list changes of the other replicas failed", "error", err)
			})
		}
	}
	return mounts, allUpstreams(append(ups, gateways...)), follow, nil
}

// allUpstreams is the lifecycle of every stdio upstream and gateway of ups as one: each drained, each stopped at
// once within the same ctx, so one's grace periods do not delay another's stop, and each killed.
// Empty for none.
func allUpstreams(ups []*upstream) upstream {
	if len(ups) == 0 {
		return upstream{}
	}
	return upstream{
		drain: func() {
			for _, u := range ups {
				u.drain()
			}
		},
		shutdown: func(ctx context.Context) error {
			errs := make([]error, len(ups))
			var wg sync.WaitGroup
			for i, u := range ups {
				wg.Go(func() { errs[i] = u.shutdown(ctx) })
			}
			wg.Wait()
			return errors.Join(errs...)
		},
		kill: func() {
			var wg sync.WaitGroup // each waits for a start under way, up to its spawn timeout
			for _, u := range ups {
				wg.Go(u.kill)
			}
			wg.Wait()
		},
	}
}

// limitBody bounds an MCP request body to n bytes. Unlike http.MaxBytesHandler it answers 413 at
// once when Content-Length already says the body is larger, so such a request never takes an
// admission slot or reaches the upstream. The broker uses http.MaxBytesHandler, so an oversized
// body there still gets the broker's own error response (OAuth JSON, or the consent error page),
// not a plain-text 413.
func limitBody(n int64, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ContentLength > n {
			http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, n)
		next.ServeHTTP(w, r)
	})
}

// mcpMethods admits the methods Streamable HTTP uses; anything else (TRACE, PUT, PATCH, a
// non-preflight OPTIONS) gets 405 before authentication and never reaches the upstream.
func mcpMethods(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet, http.MethodPost, http.MethodDelete:
			next.ServeHTTP(w, r)
		default:
			w.Header().Set("Allow", "GET, POST, DELETE")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	})
}

// admit caps concurrent requests to upstream u: GET streams and subscriptions/listen against
// maxStreams, everything else against maxRequests, which 0 leaves uncapped; over a cap the answer is
// 503 with Retry-After.
func admit(maxRequests, maxStreams int, m *metrics.Metrics, u metrics.Upstream, next http.Handler) http.Handler {
	var requests chan struct{} // nil: uncapped
	if maxRequests > 0 {
		requests = make(chan struct{}, maxRequests)
	}
	streams := make(chan struct{}, maxStreams)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sem, kind := requests, "request"
		// A legacy GET stream and a modern subscriptions/listen are both long-lived: neither may use
		// up tool-call slots. A mislabelled request only moves itself to the stream cap.
		if r.Method == http.MethodGet || r.Header.Get("Mcp-Method") == mcpmessage.MethodListen {
			sem, kind = streams, "stream"
		}
		if sem == nil || gateway.WithinCall(r.Context()) { // uncapped, or on the slot of the call or GET it answers within, which holds it
			next.ServeHTTP(w, r)
			return
		}
		select {
		case sem <- struct{}{}:
			m.InFlight(u, kind, 1)
			defer func() { <-sem; m.InFlight(u, kind, -1) }()
		default:
			m.Busy(u, kind)
			upstreamanswer.Busy(w, r, "1")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// recoverer turns a panic into a 500 and logs only the panic value, never the request.
func recoverer(log *slog.Logger, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if p := recover(); p != nil {
				if p == http.ErrAbortHandler { //nolint:errorlint // sentinel compared as net/http does
					panic(p)
				}
				log.ErrorContext(r.Context(), "panic", "panic", fmt.Sprint(p))
				http.Error(w, "internal error", http.StatusInternalServerError)
			}
		}()
		next.ServeHTTP(w, r)
	})
}
