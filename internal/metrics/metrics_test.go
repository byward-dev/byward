package metrics

import (
	"net/http"
	"net/http/httptest"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/testutil/golden"
)

// Set BYWARD_UPDATE_GOLDEN=1 to rewrite testdata/names.golden after an intended change.
const namesGolden = "testdata/names.golden"

func scrape(t *testing.T, m *Metrics) string {
	t.Helper()
	w := httptest.NewRecorder()
	m.Handler().ServeHTTP(w, httptest.NewRequest("GET", "/metrics", nil))
	if w.Code != 200 {
		t.Fatalf("scrape status %d", w.Code)
	}
	return w.Body.String()
}

// exercise touches every labelled metric so it appears in a scrape.
func exercise(m *Metrics) {
	h := m.Middleware(func(*http.Request) string { return "mcp" }, func(*http.Request) string { return "" }, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(401) }))
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("POST", "/mcp?user=alice", nil))
	m.IdP("entra", "callback", "success", 120*time.Millisecond)
	m.IdPAlert("entra", "callback", "credential_rejected")
	m.InFlight(Upstream{}, "request", 1)
	m.Busy(Upstream{}, "stream")
	m.AuditEvent("login", "success")
	m.RateLimited("authorize")
	m.RateLimitDegraded("token")
	m.StdioProcesses(func() int { return 2 })
	m.CIMDFetch("ok")
	m.DCRRegistration("registered")
	m.ClientEvicted()
	m.GrantEvicted()
	m.Consent("verified", "remembered")
	m.ClientAssertionAud("token_endpoint")
	m.Downstream(Upstream{}, "issued")
	m.AppToken("accepted")
	m.UpstreamRefused(Upstream{}, 403)
	m.UpstreamOmitted(Upstream{}, "timeout")
	m.ListenerContended(Upstream{})
	m.UpstreamRequestRefused(Upstream{}, "park_cap")
}

// Every family except the Go runtime's own collectors: a metric with the wrong prefix must reach the
// golden file, not be filtered out by the prefix it should carry.
var proxyMetric = regexp.MustCompile(`(?m)^# TYPE (\S+) (\S+)$`)

func isRuntimeMetric(name string) bool {
	return strings.HasPrefix(name, "go_") || strings.HasPrefix(name, "process_") || strings.HasPrefix(name, "promhttp_")
}

func TestMetricNamesMatchTheGoldenFile(t *testing.T) {
	m := New()
	exercise(m)
	var lines []string
	for _, g := range proxyMetric.FindAllStringSubmatch(scrape(t, m), -1) {
		if isRuntimeMetric(g[1]) {
			continue
		}
		if !strings.HasPrefix(g[1], "byward_") {
			t.Errorf("metric %s lacks the byward_ prefix (ADR-0028)", g[1])
		}
		lines = append(lines, g[1]+" "+g[2])
	}
	sort.Strings(lines)
	got := strings.Join(lines, "\n") + "\n"
	golden.Check(t, namesGolden, got, "the metric names are a public interface (ADR-0023); an intended change also updates docs/reference/observability.md")
}

func TestLabelsCarryOnlyFixedValuesAndBucketsAreFixed(t *testing.T) {
	m := New()
	exercise(m)
	out := scrape(t, m)
	for _, leak := range []string{"alice", "/mcp", "user="} {
		if strings.Contains(out, leak) {
			t.Fatalf("a request detail %q reached a label: %s", leak, out)
		}
	}
	for _, le := range []string{`le="0.05"`, `le="0.1"`, `le="0.25"`, `le="0.5"`, `le="1"`, `le="2.5"`, `le="5"`, `le="10"`, `le="+Inf"`} {
		if !strings.Contains(out, `byward_http_request_duration_seconds_bucket{error_type="",route="mcp",status_class="4xx",`+le+`}`) {
			t.Fatalf("bucket %s missing: %s", le, out)
		}
	}
}

func TestNilMetricsIsSafeToCall(t *testing.T) {
	var m *Metrics
	next := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
	if h := m.Middleware(nil, nil, next); h == nil {
		t.Fatal("nil Metrics.Middleware must return the next handler, got nil")
	}
	m.IdP("entra", "callback", "success", time.Second)
	m.IdPAlert("entra", "callback", "credential_rejected")
	m.SeedIdPAlerts("entra", []string{"callback"}, []string{"protocol"})
	m.InFlight(Upstream{}, "request", 1)
	m.Busy(Upstream{}, "request")
	m.AuditEvent("login", "success")
	m.RateLimited("authorize")
	m.RateLimitDegraded("token")
	m.CIMDFetch("ok")
	m.SeedDCRRegistrations([]string{"full"})
	m.DCRRegistration("registered")
	m.ClientEvicted()
	m.GrantEvicted()
	m.Consent("verified", "remembered")
	m.ClientAssertionAud("token_endpoint")
	m.Downstream(Upstream{}, "issued")
	m.AppToken("accepted")
	m.UpstreamRefused(Upstream{}, 401)
}

// #204: seeding exports each given operation and reason of the IdP at 0, and nothing else, so an
// increase() rule sees the first alert after a start.
func TestAnIdPsAlertSeriesAreExportedAtZeroBeforeAnyAlert(t *testing.T) {
	m := New()
	m.SeedIdPAlerts("entra", []string{"callback", "refresh"}, []string{"credential_rejected", "protocol"})
	body := scrape(t, m)
	for _, op := range []string{"callback", "refresh"} {
		for _, reason := range []string{"credential_rejected", "protocol"} {
			if s := `byward_idp_alerts_total{idp="entra",operation="` + op + `",reason="` + reason + `"} 0`; !strings.Contains(body, s) {
				t.Errorf("%s is not exported:\n%s", s, body)
			}
		}
	}
	if n := strings.Count(body, "byward_idp_alerts_total{"); n != 4 {
		t.Errorf("%d alert series exported, want the 4 seeded:\n%s", n, body)
	}
}

// Upstream refusals are counted by status, and both statuses are exported at 0 before the first,
// so an increase() alert sees it.
func TestUpstreamRefusalsAreCountedByStatusFromZero(t *testing.T) {
	m := New()
	before := scrape(t, m)
	for _, want := range []string{`byward_upstream_refusals_total{status="401"} 0`, `byward_upstream_refusals_total{status="403"} 0`} {
		if !strings.Contains(before, want) {
			t.Fatalf("before any refusal, want %s in\n%s", want, before)
		}
	}
	m.UpstreamRefused(Upstream{}, 403)
	m.UpstreamOmitted(Upstream{}, "timeout")
	m.UpstreamRefused(Upstream{}, 403)
	m.UpstreamOmitted(Upstream{}, "timeout")
	after := scrape(t, m)
	for _, want := range []string{`byward_upstream_refusals_total{status="401"} 0`, `byward_upstream_refusals_total{status="403"} 2`} {
		if !strings.Contains(after, want) {
			t.Fatalf("after two 403s, want %s in\n%s", want, after)
		}
	}
}

// A response cut off after its headers is observed once, with the status class it sent and why, and
// the abort goes on to the server (#533). Every other request has an empty error_type.
func TestARequestCutOffAfterItsHeadersIsObservedWithWhy(t *testing.T) {
	m := New()
	h := m.Middleware(func(*http.Request) string { return "mcp" }, func(*http.Request) string { return "" }, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("data: one\n\n"))
		panic(http.ErrAbortHandler)
	}))
	func() {
		defer func() {
			if p := recover(); p != http.ErrAbortHandler { //nolint:errorlint // sentinel compared as net/http does
				t.Errorf("panic %v; want http.ErrAbortHandler to go on to the server", p)
			}
		}()
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/mcp", nil))
	}()
	const want = `byward_http_request_duration_seconds_count{error_type="upstream_aborted",route="mcp",status_class="2xx"} 1` + "\n"
	if out := scrape(t, m); !strings.Contains(out, want) {
		t.Fatalf("metrics lack %s:\n%s", want, out)
	}
}

// The resource label is defined only when the resources are named (a resources file, ADR-0035 §9):
// then the request, admission, refusal and downstream token series carry it, and each resource's
// refusal series start at 0; without names every series is as before.
func TestTheResourceAndUpstreamLabelsAreDefinedOnlyWhenTheConfigurationNamesThem(t *testing.T) {
	a, w := Upstream{Resource: "a"}, Upstream{Resource: "g", Name: "w"}
	for _, c := range []struct {
		name      string
		upstreams []Upstream
		at        Upstream // the upstream the test's requests reach
		want      []string
	}{
		{"flat settings", nil, Upstream{}, []string{
			`byward_http_request_duration_seconds_count{error_type="",route="mcp",status_class="4xx"} 1`,
			`byward_upstream_in_flight{kind="request"} 1`,
			`byward_upstream_busy_total{kind="stream"} 1`,
			`byward_upstream_refusals_total{status="403"} 1`,
			`byward_downstream_tokens_total{outcome="issued"} 1`,
		}},
		{"a resources file", []Upstream{a, {Resource: "b"}}, a, []string{
			`byward_http_request_duration_seconds_count{error_type="",resource="a",route="mcp",status_class="4xx"} 1`,
			`byward_upstream_in_flight{kind="request",resource="a"} 1`,
			`byward_upstream_busy_total{kind="stream",resource="a"} 1`,
			`byward_upstream_refusals_total{resource="a",status="403"} 1`,
			`byward_upstream_refusals_total{resource="b",status="401"} 0`,
			`byward_downstream_tokens_total{outcome="issued",resource="a"} 1`,
		}},
		{"a gateway resource", []Upstream{a, w, {Resource: "g", Name: "v"}}, w, []string{
			`byward_http_request_duration_seconds_count{error_type="",resource="a",route="mcp",status_class="4xx"} 1`,
			`byward_upstream_in_flight{kind="request",resource="g",upstream="w"} 1`,
			`byward_upstream_busy_total{kind="stream",resource="g",upstream="w"} 1`,
			`byward_upstream_refusals_total{resource="g",status="403",upstream="w"} 1`,
			`byward_upstream_refusals_total{resource="g",status="401",upstream="v"} 0`,
			`byward_upstream_refusals_total{resource="a",status="401",upstream=""} 0`,
			`byward_downstream_tokens_total{outcome="issued",resource="g",upstream="w"} 1`,
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			m := New(c.upstreams...)
			h := m.Middleware(func(*http.Request) string { return "mcp" }, func(*http.Request) string { return "a" }, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(401) }))
			h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("POST", "/mcp", nil))
			m.InFlight(c.at, "request", 1)
			m.Busy(c.at, "stream")
			m.UpstreamRefused(c.at, 403)
			m.Downstream(c.at, "issued")
			out := scrape(t, m)
			for _, want := range c.want {
				if !strings.Contains(out, want) {
					t.Errorf("no %s in\n%s", want, out)
				}
			}
			if named := strings.Contains(out, `resource="`); named != (c.upstreams != nil) {
				t.Errorf("a resource label: %v, want %v", named, c.upstreams != nil)
			}
			if gateway := strings.Contains(out, `upstream="`); gateway != (c.at.Name != "") {
				t.Errorf("an upstream label: %v, want %v", gateway, c.at.Name != "")
			}
		})
	}
}
