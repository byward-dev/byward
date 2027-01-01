// Package metrics exposes the proxy's Prometheus metrics on the internal listener (ADR-0021 §8,
// ADR-0018 §10). Labels take only fixed values: never a user, client, tool or raw path, so the
// series count stays bounded whatever callers send. Metric names are public interface (ADR-0023).
package metrics

import (
	"github.com/byward-dev/byward/internal/logging"

	"net/http"
	"runtime/debug"
	"slices"
	"strconv"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// Buckets are fixed (seconds), from 50 ms to 10 s (ADR-0021 §8).
var Buckets = []float64{0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10}

// Metrics holds the proxy's collectors in its own registry. A nil *Metrics records nothing.
type Metrics struct {
	reg         *prometheus.Registry
	requests    *prometheus.HistogramVec
	idp         *prometheus.HistogramVec
	inFlight    *prometheus.GaugeVec
	busy        *prometheus.CounterVec
	auditEvents *prometheus.CounterVec
	rateLimited *prometheus.CounterVec
	degraded    *prometheus.CounterVec
	cimdFetches *prometheus.CounterVec
	dcr         *prometheus.CounterVec
	dcrEvicted  prometheus.Counter
	evicted     prometheus.Counter
	consent     *prometheus.CounterVec
	assertAud   *prometheus.CounterVec
	appTokens   *prometheus.CounterVec
	downstream  *prometheus.CounterVec
	idpAlerts   *prometheus.CounterVec
	refusals    *prometheus.CounterVec
	omitted     *prometheus.CounterVec
	contended   *prometheus.CounterVec
	askRefused  *prometheus.CounterVec
	// named is set when the protected resources have names (a resources file, ADR-0035 §9): then
	// the request, admission, upstream refusal and downstream token metrics carry a resource label.
	// gateway is set when an upstream has a name of its own (a gateway resource, ADR-0036 §15): then
	// the admission, upstream refusal and downstream token metrics carry an upstream label too.
	// Label names are fixed when a metric is defined, so without names the metrics are as before.
	named, gateway bool
}

// Upstream names one upstream in the metrics' labels: the name of the resource it serves and its own
// name, as config.Upstream has them. Name is "" for a resource's one upstream, and Resource for the
// flat settings' resource.
type Upstream struct{ Resource, Name string }

// New registers every metric; the build-info gauge is labelled from the binary's build info.
// upstreams are the configured upstreams, given only when their resources are named (a resources
// file): then the per-resource metrics carry a resource label, the per-upstream ones an upstream label
// as well when any upstream has a name, and each upstream's refusal series is exported from the start.
// The label values are bounded by the configuration (ADR-0035 §9, ADR-0036 §15).
func New(upstreams ...Upstream) *Metrics {
	named := len(upstreams) > 0
	gateway := slices.ContainsFunc(upstreams, func(u Upstream) bool { return u.Name != "" })
	labels := func(names ...string) []string {
		if named {
			return append(names, "resource")
		}
		return names
	}
	upstreamLabels := func(names ...string) []string {
		if gateway {
			return append(labels(names...), "upstream")
		}
		return labels(names...)
	}
	version, goVersion := "unknown", "unknown"
	if bi, ok := debug.ReadBuildInfo(); ok {
		version, goVersion = bi.Main.Version, bi.GoVersion
	}
	m := &Metrics{
		reg: prometheus.NewRegistry(),
		requests: prometheus.NewHistogramVec(prometheus.HistogramOpts{Name: "byward_http_request_duration_seconds",
			Help: "HTTP request duration by route, status class and, for a response cut off after its headers, its cause.", Buckets: Buckets},
			labels("route", "status_class", "error_type")),
		idp: prometheus.NewHistogramVec(prometheus.HistogramOpts{Name: "byward_idp_request_duration_seconds",
			Help: "IdP call duration by IdP, operation and outcome (success, rejected, unavailable, unconfirmed).", Buckets: Buckets},
			[]string{"idp", "operation", "outcome"}),
		inFlight: prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "byward_upstream_in_flight",
			Help: "Requests to the upstream in flight, by kind (request or stream)."}, upstreamLabels("kind")),
		busy: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "byward_upstream_busy_total",
			Help: "Requests refused with 503 because an upstream admission cap was full, by kind."}, upstreamLabels("kind")),
		refusals: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "byward_upstream_refusals_total",
			Help: "Upstream refusals: requests the HTTP upstream answered with 401 or 403 (ADR-0025), by status."}, upstreamLabels("status")),
		omitted: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "byward_gateway_upstream_omitted_total",
			Help: "Upstreams a gateway resource left out of a caller's tools, prompts or resources list (ADR-0036 §5), by reason (timeout, unavailable, error, invalid, over_bound, busy)."}, upstreamLabels("reason")),
		contended: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "byward_gateway_listener_contended_total",
			Help: "GETs a gateway resource's 2025-11-25 upstream refused with 409 because another replica holds the session's GET stream (ADR-0036 §3)."}, upstreamLabels()),
		askRefused: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "byward_gateway_upstream_request_refused_total",
			Help: "Requests a 2025-11-25 upstream sent during a call or on a session's GET stream that a gateway resource refused, and its results that ask for input (ADR-0036 §3), by reason (not_declared, park_cap, no_call, ambiguous, unsupported)."}, upstreamLabels("reason")),
		auditEvents: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "byward_audit_events_total",
			Help: "Audit events by event name and outcome, including rate-limited ones that were not logged."},
			[]string{"event", "outcome"}),
		rateLimited: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "byward_rate_limited_total",
			Help: "OAuth endpoint requests refused with 429 because the client address was over its budget, by endpoint."},
			[]string{"endpoint"}),
		degraded: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "byward_rate_limit_degraded_total",
			Help: "OAuth endpoint requests decided by this replica's own budget because the budget the replicas share in the PostgreSQL store was slow or down, by endpoint."},
			[]string{"endpoint"}),
		cimdFetches: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "byward_cimd_fetches_total",
			Help: "Client ID Metadata Document fetches by outcome (ok, invalid, refused, unavailable, rate_limited, busy)."},
			[]string{"outcome"}),
		evicted: prometheus.NewCounter(prometheus.CounterOpts{Name: "byward_grants_evicted_total",
			Help: "Sign-in grants ended by a cap on a user's live grants: a redemption past 100 redeemed, or a sign-in past 20 never redeemed (ADR-0006, amendments 2026-12-18 and 2026-12-27); each is a grant_revoked event with reason grant_cap."}),
		dcr: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "byward_dcr_registrations_total",
			Help: "Dynamic client registrations at /register by outcome (registered, invalid_redirect_uri, invalid_client_metadata, full, unavailable, rate_limited)."},
			[]string{"outcome"}),
		dcrEvicted: prometheus.NewCounter(prometheus.CounterOpts{Name: "byward_dcr_registrations_evicted_total",
			Help: "Client registrations never used that were deleted at the cap of 10,000 to make room for a new one (ADR-0008 §3); each is a client_evicted event."}),
		consent: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "byward_consent_total",
			Help: "Consent decisions by client trust level (verified, domain, not-verified; empty for a prompt=none refusal after the IdP) and outcome (shown, granted, denied, remembered, silent_refused)."},
			[]string{"trust", "outcome"}),
		assertAud: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "byward_client_assertion_aud_total",
			Help: "Accepted private_key_jwt client assertions at /token and /revoke by the form of their aud (issuer; token_endpoint and issuer_and_token_endpoint, accepted until RFC 10070 is enforced)."},
			[]string{"form"}),
		appTokens: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "byward_app_tokens_total",
			Help: "App-only tokens at the MCP endpoint by outcome (accepted, expired, invalid, delegated, keys_unavailable, too_old, too_long, revoked, deny_list_stale, denied_role, denied_client, denied_tenant)."},
			[]string{"outcome"}),
		downstream: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "byward_downstream_tokens_total",
			Help: "On-Behalf-Of downstream tokens for upstream requests and stdio processes' asks by outcome (cached, issued, consent_required, interaction_required, unavailable, failed; for a stdio process also no_user, sign_in_expired)."},
			upstreamLabels("outcome")),
		idpAlerts: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "byward_idp_alerts_total",
			Help: "IdP errors that need the operator, by IdP, operation (authorize, callback, refresh, on_behalf_of) and reason (credential_unusable, credential_rejected, protocol)."},
			[]string{"idp", "operation", "reason"}),
	}
	build := prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "byward_build_info",
		Help: "Always 1; labelled with the proxy and Go versions."}, []string{"version", "go_version"})
	build.WithLabelValues(version, goVersion).Set(1)
	// Both statuses are exported at 0 from the start, so an alert rule on increase() sees the first
	// refusal (a series that appears at 1 has no earlier sample to increase from).
	m.named, m.gateway = named, gateway
	if !named {
		upstreams = []Upstream{{}}
	}
	for _, u := range upstreams {
		m.refusals.WithLabelValues(m.of(u, "401")...)
		m.refusals.WithLabelValues(m.of(u, "403")...)
	}
	m.reg.MustRegister(m.requests, m.idp, m.inFlight, m.busy, m.refusals, m.omitted, m.contended, m.askRefused, m.auditEvents, m.rateLimited, m.degraded, m.cimdFetches, m.dcr, m.dcrEvicted, m.evicted, m.consent, m.assertAud, m.appTokens, m.downstream, m.idpAlerts, build,
		collectors.NewGoCollector(), collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))
	return m
}

// Handler serves the Prometheus text format.
func (m *Metrics) Handler() http.Handler {
	return promhttp.HandlerFor(m.reg, promhttp.HandlerOpts{})
}

// with is values, and resource after them when the metrics carry the resource label.
func (m *Metrics) with(resource string, values ...string) []string {
	if m.named {
		return append(values, resource)
	}
	return values
}

// of is values, and u's resource and name after them as the metrics carry those labels.
func (m *Metrics) of(u Upstream, values ...string) []string {
	values = m.with(u.Resource, values...)
	if m.gateway {
		return append(values, u.Name)
	}
	return values
}

// Middleware times each request under route(r), which must return one of a fixed set of names, and
// resource(r), the name of the protected resource whose endpoint route is ("" for any other).
func (m *Metrics) Middleware(route, resource func(*http.Request) string, next http.Handler) http.Handler {
	if m == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		logging.Observe(w, r, next, func(status int, cut logging.CutOff) {
			m.requests.WithLabelValues(m.with(resource(r), route(r), strconv.Itoa(status/100)+"xx", string(cut))...).Observe(time.Since(start).Seconds())
		})
	})
}

// IdP records one IdP call.
func (m *Metrics) IdP(idp, operation, outcome string, d time.Duration) {
	if m == nil {
		return
	}
	m.idp.WithLabelValues(idp, operation, outcome).Observe(d.Seconds())
}

// SeedIdPAlerts exports the IdP alert series of idp for each operation and reason at 0, so an alert
// rule on increase() sees the first alert after a start (a series that appears at 1 has no earlier
// sample to increase from).
func (m *Metrics) SeedIdPAlerts(idp string, operations, reasons []string) {
	if m == nil {
		return
	}
	for _, op := range operations {
		for _, reason := range reasons {
			m.idpAlerts.WithLabelValues(idp, op, reason)
		}
	}
}

// IdPAlert counts one IdP error that needs the operator (#204).
func (m *Metrics) IdPAlert(idp, operation, reason string) {
	if m == nil {
		return
	}
	m.idpAlerts.WithLabelValues(idp, operation, reason).Inc()
}

// InFlight adjusts u's in-flight gauge for kind ("request" or "stream") by delta.
func (m *Metrics) InFlight(u Upstream, kind string, delta float64) {
	if m == nil {
		return
	}
	m.inFlight.WithLabelValues(m.of(u, kind)...).Add(delta)
}

// StdioProcesses exports n, the number of live stdio upstream processes, as a gauge read at scrape
// time. Call it once, when a stdio upstream is configured.
func (m *Metrics) StdioProcesses(n func() int) {
	if m == nil {
		return
	}
	m.reg.MustRegister(prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: "byward_stdio_processes",
		Help: "Live stdio upstream processes, including starting and stopping ones."}, func() float64 { return float64(n()) }))
}

// Busy counts a 503 from u's admission cap of kind.
func (m *Metrics) Busy(u Upstream, kind string) {
	if m == nil {
		return
	}
	m.busy.WithLabelValues(m.of(u, kind)...).Inc()
}

// UpstreamRefused counts one refusal by the HTTP upstream u with status (401 or 403).
func (m *Metrics) UpstreamRefused(u Upstream, status int) {
	if m == nil {
		return
	}
	m.refusals.WithLabelValues(m.of(u, strconv.Itoa(status))...).Inc()
}

// UpstreamOmitted counts the gateway upstream u left out of a caller's list, for reason.
func (m *Metrics) UpstreamOmitted(u Upstream, reason string) {
	if m == nil {
		return
	}
	m.omitted.WithLabelValues(m.of(u, reason)...).Inc()
}

// ListenerContended counts a GET the gateway upstream u refused because another replica holds the
// session's GET stream.
func (m *Metrics) ListenerContended(u Upstream) {
	if m == nil {
		return
	}
	m.contended.WithLabelValues(m.of(u)...).Inc()
}

// UpstreamRequestRefused counts a request gateway upstream u sent during a call that was refused, for
// reason.
func (m *Metrics) UpstreamRequestRefused(u Upstream, reason string) {
	if m == nil {
		return
	}
	m.askRefused.WithLabelValues(m.of(u, reason)...).Inc()
}

// RateLimited counts a request an OAuth endpoint refused over its budget.
func (m *Metrics) RateLimited(endpoint string) {
	if m == nil {
		return
	}
	m.rateLimited.WithLabelValues(endpoint).Inc()
}

// RateLimitDegraded counts a request an OAuth endpoint decided by this replica's own budget alone,
// because the shared one did not answer in time (#902).
func (m *Metrics) RateLimitDegraded(endpoint string) {
	if m == nil {
		return
	}
	m.degraded.WithLabelValues(endpoint).Inc()
}

// AuditEvent counts an audit event; it has audit.Observer's signature.
func (m *Metrics) AuditEvent(event, outcome string) {
	if m == nil {
		return
	}
	m.auditEvents.WithLabelValues(event, outcome).Inc()
}

// CIMDFetch counts a Client ID Metadata Document fetch by outcome; it has the signature of
// registration.CIMDConfig.Observe.
func (m *Metrics) CIMDFetch(outcome string) {
	if m == nil {
		return
	}
	m.cimdFetches.WithLabelValues(outcome).Inc()
}

// Downstream counts a downstream token for u by outcome (ADR-0017).
func (m *Metrics) Downstream(u Upstream, outcome string) {
	if m == nil {
		return
	}
	m.downstream.WithLabelValues(m.of(u, outcome)...).Inc()
}

// Consent counts a consent decision for a client of a trust level (ADR-0010 §12); it has the
// signature of broker.Config.ObserveConsent.
func (m *Metrics) Consent(trust, outcome string) {
	if m == nil {
		return
	}
	m.consent.WithLabelValues(trust, outcome).Inc()
}

// SeedDCRRegistrations exports each outcome of /register at 0, so an alert rule on increase() sees the
// first one after a start, as SeedIdPAlerts does.
func (m *Metrics) SeedDCRRegistrations(outcomes []string) {
	if m == nil {
		return
	}
	for _, o := range outcomes {
		m.dcr.WithLabelValues(o)
	}
}

// DCRRegistration counts a /register outcome; it has the signature of broker.Config.ObserveRegistration.
func (m *Metrics) DCRRegistration(outcome string) {
	if m == nil {
		return
	}
	m.dcr.WithLabelValues(outcome).Inc()
}

// ClientEvicted counts an unused registration deleted at the cap to make room for a new one; it has the
// signature of broker.Config.ObserveClientEviction.
func (m *Metrics) ClientEvicted() {
	if m == nil {
		return
	}
	m.dcrEvicted.Inc()
}

// ClientAssertionAud counts an accepted client assertion by the form of its aud (#1061); it has the
// signature of broker.Config.ObserveAssertionAud.
func (m *Metrics) ClientAssertionAud(form string) {
	if m == nil {
		return
	}
	m.assertAud.WithLabelValues(form).Inc()
}

// GrantEvicted counts a grant ended by the cap of live sign-in grants per user; it has the signature of
// broker.Config.ObserveEviction.
func (m *Metrics) GrantEvicted() {
	if m == nil {
		return
	}
	m.evicted.Inc()
}

// AppToken counts an app-only token's outcome at the MCP endpoint (ADR-0022 §7), every request.
func (m *Metrics) AppToken(outcome string) {
	if m == nil {
		return
	}
	m.appTokens.WithLabelValues(outcome).Inc()
}
