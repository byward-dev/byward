package server

import (
	"context"
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/byward-dev/byward/internal/doctor"
)

// viaHandler is a transport that serves each request with h in process, as a TLS connection from
// a remote client would reach it.
type viaHandler struct{ h http.Handler }

func (v viaHandler) RoundTrip(r *http.Request) (*http.Response, error) {
	in := r.Clone(r.Context())
	in.RemoteAddr, in.RequestURI, in.Host = "192.0.2.1:41000", r.URL.RequestURI(), r.URL.Host
	if r.URL.Scheme == "https" {
		in.TLS = &tls.ConnectionState{HandshakeComplete: true}
	}
	if in.Body == nil {
		in.Body = http.NoBody
	}
	w := httptest.NewRecorder()
	v.h.ServeHTTP(w, in)
	return w.Result(), nil
}

// doctor runs doctor against e's proxy and its fake IdP.
func (e *severalEnv) doctor(t *testing.T) doctor.Report {
	t.Helper()
	rep, err := Doctor(context.Background(), e.cfg, DoctorOptions{IdP: e.fake.HTTPClient(), Proxy: &http.Client{Transport: viaHandler{e.public}}})
	if err != nil {
		t.Fatal(err)
	}
	return rep
}

// doctor of a resources file checks each resource at its own URL: its path-inserted metadata names
// it and its challenge points there, and the root metadata answers 404, as no one resource owns it
// (ADR-0035 §5, §9). Each result says which resource it is about, for HTTP and stdio resources alike,
// whose isolation is checked for each.
func TestDoctorOfAResourcesFileChecksEachResourceAndTheRootAnswers404(t *testing.T) {
	off := map[string]map[string]any{"a": {"stdio-isolation": "off"}, "b": {"stdio-isolation": "off"}}
	for _, tc := range []struct {
		name   string
		o      severalOptions
		checks []string // each resource's checks besides the metadata and the challenge
	}{
		{"http", severalOptions{}, []string{"upstream"}},
		{"stdio", severalOptions{stdio: true, keys: off}, []string{"upstream", "stdio isolation"}},
	} {
		t.Run(tc.name, func(t *testing.T) { doctorChecksEachResource(t, severalServerWith(t, tc.o), tc.checks) })
	}
}

// doctorChecksEachResource is TestDoctorOfAResourcesFileChecksEachResourceAndTheRootAnswers404 for
// e, where each resource also has the checks named; stdio isolation is off, a warning.
func doctorChecksEachResource(t *testing.T, e *severalEnv, checks []string) {
	t.Helper()
	rep := e.doctor(t)
	var text strings.Builder
	rep.WriteText(&text)
	if code := rep.ExitCode(); code != 0 {
		t.Fatalf("exit code %d:\n%s", code, text.String())
	}
	type key struct{ name, resource string }
	got := map[key]doctor.Result{}
	for _, c := range rep.Checks {
		got[key{c.Name, c.Resource}] = c
	}
	for _, res := range []struct{ name, url string }{{"a", resourceA}, {"b", resourceB}} {
		for _, check := range append([]string{"protected resource metadata (path-inserted)", "unauthenticated MCP request"}, checks...) {
			want := doctor.Pass
			if check == "stdio isolation" {
				want = doctor.Warn
			}
			if r, ok := got[key{check, res.name}]; !ok || r.Status != want {
				t.Errorf("%s of resource %s: %+v (found %v), want %s", check, res.name, r, ok, want)
			}
		}
		if r := got[key{"protected resource metadata (path-inserted)", res.name}]; !strings.Contains(r.Message, res.url) {
			t.Errorf("resource %s's metadata check: %q, want it to name %s", res.name, r.Message, res.url)
		}
		if !strings.Contains(text.String(), "(resource "+res.name+")") {
			t.Errorf("the report names no result of resource %s:\n%s", res.name, text.String())
		}
	}
	if r := got[key{"protected resource metadata (root)", ""}]; r.Status != doctor.Pass || !strings.Contains(r.Message, "404") {
		t.Errorf("root metadata: %+v, want a pass on 404", r)
	}
	if r := got[key{"Host header", ""}]; r.Status != doctor.Pass {
		t.Errorf("Host header: %+v", r)
	}
	for _, name := range []string{"trust store", "TLS key exchange", "FIPS 140-3 mode"} { // the process's, so once and untagged
		if r := checkNamed(t, rep, name); r.Resource != "" {
			t.Errorf("%s: tagged resource %q, want the process's one untagged result", name, r.Resource)
		}
	}
}

// doctor's hand check of the Entra app roles names every role a gate needs, the proxy's and each
// resource's own, once each: the app registration must define them all (ADR-0035 §6).
func TestDoctorNamesEveryGatesAppRoles(t *testing.T) {
	e := severalServerWith(t, severalOptions{env: []string{"BYWARD_GATE_ROLES=MCP.User"}, keys: map[string]map[string]any{
		"a": {"gate-roles": []string{"MCP.User"}}, "b": {"gate-roles": []string{"MCP.Admin"}}}})
	if fix := checkNamed(t, e.doctor(t), "entra app roles").Fix; !strings.Contains(fix, "must include MCP.User, MCP.Admin") {
		t.Errorf("entra app roles: %q, want the proxy's role and b's, each once", fix)
	}
}
