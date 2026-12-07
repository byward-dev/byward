// Package server wires the proxy together: the only place that knows concrete adapters
// (AGENTS.md layout rule 3). It builds the routes and the hardened `http.Server` (ADR-0018).
package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/byward-dev/byward/internal/assertion"
	"github.com/byward-dev/byward/internal/audit"
	"github.com/byward-dev/byward/internal/config"
	"github.com/byward-dev/byward/internal/health"
	"github.com/byward-dev/byward/internal/logging"
	"github.com/byward-dev/byward/internal/metrics"
	"github.com/byward-dev/byward/internal/origin"
	"github.com/byward-dev/byward/internal/resource"
	"github.com/byward-dev/byward/internal/tracing"
)

// Observability is what the routes report to: the audit stream and metrics (ADR-0021). The zero
// value records nothing.
type Observability struct {
	Audit   *audit.Log
	Metrics *metrics.Metrics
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
)

// Handler builds every route behind the Host check, request logging, metrics, the server span and
// panic recovery; up is the upstream adapter. Each MCP request authentication admitted is audited
// once it ends (auditRequests). register, when not nil, adds the broker's routes, and
// sessions binds MCP sessions to the user (authenticated mode; both nil without authentication).
// A middleware that wraps the http.ResponseWriter must give it an Unwrap: flushing a stream and the
// relay's full duplex (#527) reach the server's writer through it.
func Handler(cfg *config.Config, log *slog.Logger, up http.Handler, v resource.Validator, register func(*http.ServeMux), sessions func(http.Handler) http.Handler, o Observability) http.Handler {
	meta := resource.Metadata{Resource: cfg.PublicURL, Issuer: cfg.Issuer(), Scope: cfg.Scope,
		Name: cfg.ResourceName, Documentation: cfg.ResourceDocumentation}
	mux := http.NewServeMux()
	// Without authentication there is no protected-resource metadata and no challenge: clients
	// that find either start an OAuth flow that cannot succeed (ADR-0027).
	guard := func(next http.Handler) http.Handler { return resource.Guard(meta, v, o.Audit, next) }
	if cfg.NoAuth {
		guard = func(next http.Handler) http.Handler { return next }
	} else {
		md := resource.MetadataHandler(meta)
		for _, p := range meta.Paths() {
			mux.Handle(p, md)
		}
	}
	if register != nil {
		register(mux)
	}
	if sessions != nil {
		up = sessions(up)
	}
	// The proxy's own origin is same-origin and cannot be forged by another site (a DNS-rebinding
	// page sends its own origin), so it is always allowed; the MCP conformance rebinding scenario
	// expects it to be accepted.
	origins := append([]string{cfg.Origin()}, cfg.AllowedOrigins...)
	mux.Handle(cfg.PublicURL.Path, noStore(origin.Origins(o.Audit, origins,
		mcpMethods(guard(auditRequests(o.Audit, cfg.IdP, auditedMethods(cfg),
			limitBody(MaxMCPBody, admit(MaxInFlight, MaxStreams, o.Metrics, up))))))))

	hosts := append([]string{cfg.PublicURL.Host}, cfg.AllowedHosts...)
	rt := routeOf(mux)
	// recoverer is innermost so a panic still gets its request log line, its 5xx metric and an error
	// span: the wrappers above see the 500 it writes. An http.ErrAbortHandler is re-panicked to abort
	// the response, as ReverseProxy does when a stream is cut off after its headers. Each wrapper
	// above records it before passing the panic on (logging.Observe), so it gets its request line, its
	// metric and its span, with the status it sent and why it was cut off as error_type (#533); the
	// server then tears the connection down. The relay also logs an upstream body that breaks off
	// mid-copy as an upstream error, with the request's ID (#387).
	// ClientAddress is outermost but for HSTS: every layer below logs and limits by the same
	// resolved address, and every answer, a refusal or a panic's 500 included, carries HSTS.
	return strictTransport(cfg.PublicURL, logging.ClientAddress(cfg.TrustedProxies, logging.Middleware(log, tracing.Middleware(rt,
		o.Metrics.Middleware(rt, recoverer(log, origin.Hosts(o.Audit, hosts, mux)))))))
}

// startupResolveTimeout bounds the lookup of the upstream's host for the plain-http warning, so a
// slow resolver delays the start this long at most.
const startupResolveTimeout = 2 * time.Second

// notServedYet refuses resources the server cannot serve yet: any but the flat settings' one
// (ADR-0035 slice 1; #860 serves them). check --offline and --print-config read them. A Config built
// by hand has no Resources and is served from its own fields, until #860 moves them into a Resource.
func notServedYet(cfg *config.Config) error {
	if cfg.DefaultResource != nil || len(cfg.Resources) == 0 {
		return nil
	}
	return ConfigError{fmt.Errorf("%s: several resources are not served yet; check --offline and --print-config read the file (ADR-0035)", cfg.Values.NameAsGiven("resources-file"))}
}

// New wires the proxy and returns the hardened servers. WriteTimeout stays 0 so streams can run;
// per-request deadlines are set where needed through http.ResponseController. Errors are
// configuration problems (a key directory, a clients file, IdP settings).
func New(ctx context.Context, cfg *config.Config, log *slog.Logger) (*Servers, error) {
	if err := notServedYet(cfg); err != nil {
		return nil, err
	}
	m := metrics.New()
	o := Observability{Audit: audit.New(log, m.AuditEvent, time.Now), Metrics: m}
	var h http.Handler
	var checks []health.Check
	var background func(context.Context)
	var closeStore func() error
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
	tlsConfig, err := servingTLS(cfg, log, time.Now)
	if err != nil {
		if a != nil {
			_ = a.closeStore()
		}
		return nil, err
	}
	var minter *assertion.Minter
	var down *downstreamTokens
	if a != nil {
		minter, down = a.minter, a.downstream
	}
	up, err := newUpstream(cfg, log, o, minter, down)
	if err != nil {
		if a != nil {
			_ = a.closeStore()
		}
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, startupResolveTimeout)
	if w, ok := plainHTTPUpstream(ctx, cfg, lookupNetIP); ok {
		w.log(log)
	}
	cancel()
	if a == nil {
		warnings, _ := configWarnings(cfg, nil) // with authentication, buildAuth logs them
		for _, w := range warnings {
			w.log(log)
		}
		h = Handler(cfg, log, up.handler, resource.NoTokens{}, nil, nil, o)
	} else {
		register := a.register
		if a.jwks != nil { // on both listeners: some upstreams reach only the internal one
			register = func(mux *http.ServeMux) {
				a.register(mux)
				mux.Handle("GET "+jwksPath, a.jwks)
			}
		}
		h = Handler(cfg, log, up.handler, a.validator, register, a.sessions, o)
		checks = a.checks
		background, closeStore = a.background, a.closeStore
	}
	s := &Servers{Public: hardened(cfg.Listen, h, log), Health: health.New(log, checks...), background: background,
		closeStore: closeStore, drainUpstream: up.drain, closeUpstream: up.shutdown, killUpstream: up.kill}
	s.Public.TLSConfig = tlsConfig
	if cfg.InternalListen != "" {
		mux := http.NewServeMux()
		mux.Handle("GET /metrics", m.Handler())
		if a != nil && a.jwks != nil {
			mux.Handle("GET "+jwksPath, a.jwks)
		}
		s.Health.Register(mux)
		s.Internal = hardened(cfg.InternalListen, origin.InternalHosts(o.Audit, cfg.AllowedHosts, mux), log)
	}
	return s, nil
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

// admit caps concurrent requests: GET streams against maxStreams, everything else against
// maxRequests; over a cap the answer is 503 with Retry-After.
func admit(maxRequests, maxStreams int, m *metrics.Metrics, next http.Handler) http.Handler {
	requests, streams := make(chan struct{}, maxRequests), make(chan struct{}, maxStreams)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sem, kind := requests, "request"
		// A legacy GET stream and a modern subscriptions/listen are both long-lived: neither may use
		// up tool-call slots. A mislabelled request only moves itself to the stream cap.
		if r.Method == http.MethodGet || r.Header.Get("Mcp-Method") == "subscriptions/listen" {
			sem, kind = streams, "stream"
		}
		select {
		case sem <- struct{}{}:
			m.InFlight(kind, 1)
			defer func() { <-sem; m.InFlight(kind, -1) }()
		default:
			m.Busy(kind)
			w.Header().Set("Retry-After", "1")
			http.Error(w, "upstream busy", http.StatusServiceUnavailable)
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
