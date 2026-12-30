package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/byward-dev/byward/internal/logging"
	"github.com/byward-dev/byward/internal/testutil/logsink"
)

// Behind a reverse proxy that BYWARD_TRUSTED_PROXIES does not list, all users share one rate limit, and
// byward says so itself (#1303): one warning for the life of the server, whoever sends the header and
// however often, naming the setting and the TCP peer and never what the header says.
func TestAForwardingHeaderFromAnUntrustedAddressIsWarnedOfOnce(t *testing.T) {
	const value = "for=198.51.100.77"
	for name, tc := range map[string]struct {
		trusted string // BYWARD_TRUSTED_PROXIES; "" leaves it unset
		header  string // the forwarding header; "" sends none
		warned  bool
	}{
		"X-Forwarded-For, nothing trusted":        {"", "X-Forwarded-For", true},
		"Forwarded, nothing trusted":              {"", "Forwarded", true},
		"X-Real-IP, nothing trusted":              {"", "X-Real-IP", true},
		"another proxy is trusted":                {"192.0.2.0/24", "X-Forwarded-For", true},
		"the proxy is trusted":                    {"10.0.0.0/8", "X-Forwarded-For", false},
		"no forwarding header, nothing trusted":   {"", "", false},
		"another X-Forwarded- header, no address": {"", "X-Forwarded-Proto", false},
	} {
		t.Run(name, func(t *testing.T) {
			var settings []string
			if tc.trusted != "" {
				settings = append(settings, "BYWARD_TRUSTED_PROXIES="+tc.trusted)
			}
			var logs logsink.Buffer
			s := started(t, loadConfig(t, "https://mcp.example.com/mcp", settings...), logging.New(&logs, "json"))
			for _, peer := range []string{"10.0.0.1:4000", "10.0.0.1:4001", "10.0.0.2:4000"} {
				r := httptest.NewRequest(http.MethodGet, "https://mcp.example.com/authorize?client_id=nobody", nil)
				r.RemoteAddr = peer
				if tc.header != "" {
					r.Header.Set(tc.header, value)
				}
				s.Public.Handler.ServeHTTP(httptest.NewRecorder(), r)
			}
			var warnings []map[string]any
			for _, r := range logsink.Records[map[string]any](t, logs.String()) {
				if r["setting"] == "BYWARD_TRUSTED_PROXIES" {
					warnings = append(warnings, r)
				}
			}
			if !tc.warned {
				if len(warnings) != 0 {
					t.Fatalf("warnings %v, want none", warnings)
				}
				return
			}
			if len(warnings) != 1 {
				t.Fatalf("%d warnings for 3 requests, want 1: %v", len(warnings), warnings)
			}
			w := warnings[0]
			if msg, _ := w["msg"].(string); w["level"] != "WARN" || w["remote_ip"] != "10.0.0.1" ||
				!strings.Contains(msg, "all users share its address") || !strings.Contains(msg, "append the client's address to X-Forwarded-For or, if it is the only proxy, replace that header, and then list the proxy") || !strings.Contains(msg, "a client that connects directly can cause this warning too") {
				t.Errorf("warning %v, want a WARN with the peer 10.0.0.1, what it means, what to do and that a direct client can cause it", w)
			}
			if strings.Contains(logs.String(), "198.51.100.77") {
				t.Errorf("the log holds the header's value:\n%s", logs.String())
			}
		})
	}
}

// doctor cannot see the headers a reverse proxy adds, so it goes by the settings: an https public URL
// that byward serves no TLS for has a proxy in front, and without a trusted one that is a warning. In
// any other deployment the passing line says when to set it.
func TestTheRateLimitsLineSpeaksOfTrustedProxies(t *testing.T) {
	for name, tc := range map[string]struct {
		public   string
		settings []string
		status   string
		says     bool // names BYWARD_TRUSTED_PROXIES
	}{
		"https, TLS ends in front":          {"https://mcp.example.com/mcp", nil, "warn", true},
		"https, TLS ends in front, trusted": {"https://mcp.example.com/mcp", []string{"BYWARD_TRUSTED_PROXIES=10.0.0.0/8"}, "pass", false},
		"https, TLS at byward":              {"https://mcp.example.com/mcp", []string{"BYWARD_TLS_CERT_FILE=/tls/tls.crt", "BYWARD_TLS_KEY_FILE=/tls/tls.key"}, "pass", true},
		"http on loopback":                  {"http://127.0.0.1:8080/mcp", []string{"BYWARD_DEV=true"}, "pass", true},
	} {
		t.Run(name, func(t *testing.T) {
			r := rateLimitsResult(loadConfig(t, tc.public, tc.settings...))
			if string(r.Status) != tc.status || strings.Contains(r.Message+r.Fix, "BYWARD_TRUSTED_PROXIES") != tc.says {
				t.Errorf("%s: %q (fix %q); want %s, naming the setting: %v", r.Status, r.Message, r.Fix, tc.status, tc.says)
			}
			if tc.status == "warn" && !strings.Contains(r.Fix, "append the client's address to X-Forwarded-For or, if it is the only proxy, replace that header, then set") {
				t.Errorf("fix %q does not say what the proxy must send first", r.Fix)
			}
			if tc.says && !strings.Contains(r.Message+r.Fix, "docs/how-to/deploy.md, section 5") {
				t.Errorf("%q (fix %q) does not name the guide that says what the proxy must send first", r.Message, r.Fix)
			}
			if !strings.Contains(r.Message, "counted in this proxy's memory") {
				t.Errorf("%q does not say where the budgets are counted", r.Message)
			}
		})
	}
}
