package server

import (
	"slices"
	"strings"
	"testing"

	"github.com/byward-dev/byward/internal/audit"
)

// With a resources file every audit record about one resource names it, from the sign-in's grant
// events to the MCP request, and the request metrics carry a resource label (ADR-0035 §9).
func TestARequestAndItsGrantAreAuditedAndCountedForTheirResource(t *testing.T) {
	e := severalServerWith(t, severalOptions{internal: true})
	access, _ := e.tokenFor(resourceA)
	if w := e.call(resourceA, access); w.Code != 200 {
		t.Fatalf("a's token at a: %d", w.Code)
	}
	if w := e.call(resourceB, access); w.Code != 401 {
		t.Fatalf("a's token at b: %d, want 401", w.Code)
	}
	log := e.logs.String()
	for _, c := range []struct{ event, resource string }{
		{audit.ConsentShown, "a"}, {audit.ConsentGranted, "a"}, {audit.Login, "a"}, {audit.TokenIssued, "a"}, {audit.MCPRequestHandled, "a"}, {audit.AccessTokenRejected, "b"},
	} {
		records := auditRecords(t, log, c.event)
		if len(records) == 0 {
			t.Errorf("no %s record:\n%s", c.event, log)
		}
		for _, r := range records {
			if r["resource"] != c.resource {
				t.Errorf("%s: resource %v, want %q; record %v", c.event, r["resource"], c.resource, r)
			}
		}
	}
	scraped := internalMetrics(t, e.internal)
	for _, want := range []string{
		`byward_http_request_duration_seconds_count{error_type="",resource="a",route="/a",status_class="2xx"} 1`,
		`byward_http_request_duration_seconds_count{error_type="",resource="b",route="/b/mcp",status_class="4xx"} 1`,
		`byward_upstream_in_flight{kind="request",resource="a"} 0`,
		`byward_upstream_refusals_total{resource="b",status="403"} 0`, // seeded for every resource
	} {
		if !strings.Contains(scraped, want) {
			t.Errorf("/metrics has no %s:\n%s", want, grepLines(scraped, "resource="))
		}
	}
}

// grepLines are text's lines that contain sub.
func grepLines(text, sub string) string {
	return strings.Join(slices.DeleteFunc(strings.Split(text, "\n"), func(l string) bool { return !strings.Contains(l, sub) }), "\n")
}
