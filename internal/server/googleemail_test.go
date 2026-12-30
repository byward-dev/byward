package server

import (
	"context"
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
// setting or the resource's key at fault, unless it holds only gmail.com (#1297). Plain oidc with
// Google's issuer cannot set hosted domains, so its fix is the google preset.
func TestGoogleEmailDomainsAloneAreWarnedOf(t *testing.T) {
	const (
		google    = "https://accounts.google.com"
		email     = "BYWARD_GATE_EMAIL_DOMAINS=corp.example"
		hosted    = "BYWARD_GATE_HOSTED_DOMAINS=corp.example"
		emailKey  = `"gate-email-domains":["corp.example"]`
		hostedKey = `"gate-hosted-domains":["corp.example"]`
		to        = " to the company's Google Workspace domain (docs/how-to/google.md)"
		preset    = "register the redirect URI https://mcp.example.com/callback/google at Google, then switch to BYWARD_IDP=google and "
	)
	flat := Warning{googleEmailWarning, "BYWARD_GATE_EMAIL_DOMAINS", "set BYWARD_GATE_HOSTED_DOMAINS" + to}
	const mixedFix = "give the company and the Gmail users a resource or a byward each, and set only the company's hosted domains, to its Google Workspace domain: they would refuse every Gmail user (docs/how-to/google.md)"
	mixed := Warning{googleEmailWarning, flat.Setting, mixedFix}
	flatPlain := Warning{googleEmailWarning, flat.Setting, preset + flat.Fix}
	resource := func(name, before string) Warning {
		return Warning{googleEmailWarning, "BYWARD_RESOURCES_FILE: resource " + name + ": gate-email-domains",
			before + "set BYWARD_RESOURCES_FILE: resource " + name + ": gate-hosted-domains" + to}
	}
	for name, tc := range map[string]struct {
		idp, issuer string
		env         []string
		resources   []string // each resource's gate keys, a, b, …; nil for the flat settings
		want        []Warning
	}{
		"a company domain":                                   {"google", google, []string{email}, nil, []Warning{flat}},
		"a company domain beside gmail.com":                  {"google", google, []string{"BYWARD_GATE_EMAIL_DOMAINS=corp.example,GMail.com"}, nil, []Warning{mixed}},
		"a resource's company domain beside gmail.com":       {"google", google, nil, []string{`"gate-email-domains":["gmail.com","corp.example"]`}, []Warning{{googleEmailWarning, resource("a", "").Setting, mixedFix}}},
		"a company domain beside gmail.com, plain oidc":      {"oidc", google, []string{"BYWARD_GATE_EMAIL_DOMAINS=gmail.com,corp.example"}, nil, []Warning{{googleEmailWarning, flat.Setting, preset + mixedFix}}},
		"both, a resource for each audience":                 {"google", google, []string{"BYWARD_GATE_EMAIL_DOMAINS=gmail.com,corp.example"}, []string{hostedKey, `"gate-email-domains":["gmail.com"]`}, nil},
		"both, one resource open to both audiences":          {"google", google, []string{"BYWARD_GATE_EMAIL_DOMAINS=gmail.com,corp.example"}, []string{`"gate-email-domains":["gmail.com"]`, `"scope":"b"`}, []Warning{mixed}},
		"gmail.com, in any case":                             {"google", google, []string{"BYWARD_GATE_EMAIL_DOMAINS=GMail.com"}, nil, nil},
		"hosted domains beside it":                           {"google", google, []string{email, hosted}, nil, nil},
		"hosted domains alone":                               {"google", google, []string{hosted}, nil, nil},
		"no gate list":                                       {"google", google, nil, nil, nil},
		"one resource's list":                                {"google", google, nil, []string{emailKey, `"gate-email-domains":["gmail.com"]`}, []Warning{resource("a", "")}},
		"two resources' lists":                               {"google", google, nil, []string{emailKey, emailKey}, []Warning{resource("a", ""), resource("b", "")}},
		"a resource's list beside its hosted domains":        {"google", google, nil, []string{emailKey + "," + hostedKey}, nil},
		"a resource's list under the proxy's hosted domains": {"google", google, []string{hosted}, []string{emailKey}, nil},
		"the proxy's list and a resource's":                  {"google", google, []string{email}, []string{emailKey}, []Warning{flat}},
		"the proxy's list, two resources without a rule":     {"google", google, []string{email}, []string{`"scope":"a"`, `"scope":"b"`}, []Warning{flat}},
		"the proxy's list, one resource with hosted domains": {"google", google, []string{email}, []string{hostedKey, `"scope":"b"`}, []Warning{flat}},
		"the proxy's list, each with hosted domains":         {"google", google, []string{email}, []string{hostedKey}, nil},
		"plain oidc at Google":                               {"oidc", google, []string{email}, nil, []Warning{flatPlain}},
		"plain oidc at Google, gmail.com":                    {"oidc", google, []string{"BYWARD_GATE_EMAIL_DOMAINS=gmail.com"}, nil, nil},
		"plain oidc at Google, a resource's list":            {"oidc", google, nil, []string{emailKey}, []Warning{resource("a", preset)}},
		"plain oidc at another IdP":                          {"oidc", "https://idp.example.com", []string{email}, nil, nil},
		"another preset":                                     {"keycloak", "https://idp.example.com/realms/r", []string{email}, nil, nil},
	} {
		t.Run(name, func(t *testing.T) {
			var cfg *config.Config
			if tc.resources == nil {
				cfg = loadOIDC(t, tc.idp, tc.issuer, "byward", tc.env...)
			} else {
				var rs []string
				for i, keys := range tc.resources {
					n := string(rune('a' + i))
					rs = append(rs, `{"name":"`+n+`","path":"/`+n+`","upstream-url":"http://127.0.0.1:1/`+n+`",`+keys+`}`)
				}
				cfg = loadResourcesFile(t, oidcEnv(t, tc.idp, tc.issuer, "byward", "s3cret", tc.env...), fileAt(t, filepath.Join(t.TempDir(), "resources.json"), `{"resources":[`+strings.Join(rs, ",")+`]}`, 0o600))
			}
			got, err := checkOffline(cfg)
			if err != nil {
				t.Fatal(err)
			}
			got = slices.DeleteFunc(got, func(w Warning) bool { return w.Message != googleEmailWarning })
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
	for _, rec := range logsink.Records[struct{ Level, Msg, Setting, Reason string }](t, logs.String()) {
		if rec.Msg == googleEmailWarning && rec.Level == "WARN" && rec.Setting == "BYWARD_GATE_EMAIL_DOMAINS" && rec.Reason == fix {
			logged++
		}
	}
	if logged != 1 {
		t.Errorf("startup logged the warning %d times, want once:\n%s", logged, logs.String())
	}

	nowhere := &http.Client{Transport: refuse{}}
	rep, err := Doctor(context.Background(), load(), DoctorOptions{IdP: &http.Client{Transport: notFound{}}, Proxy: nowhere, Internal: nowhere})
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
