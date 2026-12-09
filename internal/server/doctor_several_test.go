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
// (ADR-0035 §5, §9). Each result says which resource it is about.
func TestDoctorOfAResourcesFileChecksEachResourceAndTheRootAnswers404(t *testing.T) {
	e := severalServer(t)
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
		for _, check := range []string{"upstream", "protected resource metadata (path-inserted)", "unauthenticated MCP request"} {
			if r, ok := got[key{check, res.name}]; !ok || r.Status != doctor.Pass {
				t.Errorf("%s of resource %s: %+v (found %v), want a pass", check, res.name, r, ok)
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
}
