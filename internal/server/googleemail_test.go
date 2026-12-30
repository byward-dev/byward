package server

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/byward-dev/byward/internal/config"
	"github.com/byward-dev/byward/internal/doctor"
	"github.com/byward-dev/byward/internal/testutil/logsink"
)

const googleEmailWarning = "an email domain does not limit Google sign-in to a company's Workspace accounts: a personal Google Account can have a verified address there"

// With Google, a list of email domains that is not limited by hosted domains is warned of once, by the
// setting or the resource's key at fault, unless it holds only gmail.com (#1297).
func TestGoogleEmailDomainsAloneAreWarnedOf(t *testing.T) {
	const (
		flat     = "BYWARD_GATE_EMAIL_DOMAINS"
		email    = "BYWARD_GATE_EMAIL_DOMAINS=corp.example"
		hosted   = "BYWARD_GATE_HOSTED_DOMAINS=corp.example"
		resource = "BYWARD_RESOURCES_FILE: resource a: gate-email-domains"
	)
	for name, tc := range map[string]struct {
		idp       string
		env       []string
		resources []string // each resource's gate keys, a, b, …; nil for the flat settings
		want      []string // the settings warned of
	}{
		"a company domain":                                   {"google", []string{email}, nil, []string{flat}},
		"a company domain beside gmail.com":                  {"google", []string{"BYWARD_GATE_EMAIL_DOMAINS=gmail.com,corp.example"}, nil, []string{flat}},
		"gmail.com, in any case":                             {"google", []string{"BYWARD_GATE_EMAIL_DOMAINS=GMail.com"}, nil, nil},
		"hosted domains beside it":                           {"google", []string{email, hosted}, nil, nil},
		"hosted domains alone":                               {"google", []string{hosted}, nil, nil},
		"no gate list":                                       {"google", nil, nil, nil},
		"another IdP":                                        {"oidc", []string{email}, nil, nil},
		"one resource's list":                                {"google", nil, []string{`"gate-email-domains":["corp.example"]`, `"gate-email-domains":["gmail.com"]`}, []string{resource}},
		"a resource's list beside its hosted domains":        {"google", nil, []string{`"gate-email-domains":["corp.example"],"gate-hosted-domains":["corp.example"]`}, nil},
		"a resource's list under the proxy's hosted domains": {"google", []string{hosted}, []string{`"gate-email-domains":["corp.example"]`}, nil},
		"the proxy's list and a resource's":                  {"google", []string{email}, []string{`"gate-email-domains":["corp.example"]`}, []string{flat}},
		"the proxy's list, one resource with hosted domains": {"google", []string{email}, []string{`"gate-hosted-domains":["corp.example"]`, `"scope":"b"`}, []string{flat}},
		"the proxy's list, each with hosted domains":         {"google", []string{email}, []string{`"gate-hosted-domains":["corp.example"]`}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			var cfg *config.Config
			if tc.resources == nil {
				cfg = loadOIDC(t, tc.idp, "https://idp.example.com", "byward", tc.env...)
			} else {
				var rs []string
				for i, keys := range tc.resources {
					n := string(rune('a' + i))
					rs = append(rs, `{"name":"`+n+`","path":"/`+n+`","upstream-url":"http://127.0.0.1:1/`+n+`",`+keys+`}`)
				}
				cfg = loadResourcesFile(t, oidcEnv(t, tc.idp, "https://idp.example.com", "byward", "s3cret", tc.env...), fileAt(t, filepath.Join(t.TempDir(), "resources.json"), `{"resources":[`+strings.Join(rs, ",")+`]}`, 0o600))
			}
			warnings, err := checkOffline(cfg)
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, w := range warnings {
				if w.Message == googleEmailWarning {
					got = append(got, w.Setting)
				}
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("warned of %q, want %q", got, tc.want)
			}
		})
	}
}

// Startup logs the warning and goes on, and doctor reports it as a warning, both naming the fix (#1297).
func TestStartupAndDoctorWarnOfGoogleEmailDomains(t *testing.T) {
	const fix = "set BYWARD_GATE_HOSTED_DOMAINS to the company's Google Workspace domain (docs/how-to/google.md)"
	load := func() *config.Config {
		return loadOIDC(t, "google", "https://idp.example.com", "byward", "BYWARD_GATE_ALLOW_EMPTY=false", "BYWARD_GATE_EMAIL_DOMAINS=corp.example")
	}
	var logs logsink.Buffer
	srv, err := New(context.Background(), load(), slog.New(slog.NewJSONHandler(&logs, nil)))
	if err != nil {
		t.Fatalf("startup: %v, want only a warning", err)
	}
	t.Cleanup(func() { _ = srv.closeStore() })
	logged := 0
	for _, l := range strings.Split(strings.TrimSpace(logs.String()), "\n") {
		var rec struct{ Level, Msg, Setting, Reason string }
		if err := json.Unmarshal([]byte(l), &rec); err != nil {
			t.Fatal(err)
		}
		if rec.Msg == googleEmailWarning && rec.Level == "WARN" && rec.Setting == "BYWARD_GATE_EMAIL_DOMAINS" && rec.Reason == fix {
			logged++
		}
	}
	if logged != 1 {
		t.Errorf("startup logged the warning %d times, want once:\n%s", logged, logs.String())
	}

	nowhere := &http.Client{Transport: refuse{}}
	rep, err := Doctor(context.Background(), load(), DoctorOptions{IdP: nowhere, Proxy: nowhere, Internal: nowhere})
	if err != nil {
		t.Fatal(err)
	}
	reported := 0
	for _, r := range rep.Checks {
		if r.Message == googleEmailWarning && r.Status == doctor.Warn && r.Fix == "BYWARD_GATE_EMAIL_DOMAINS: "+fix {
			reported++
		}
	}
	if reported != 1 {
		t.Errorf("doctor reported the warning %d times, want once: %+v", reported, rep.Checks)
	}
}
