package server

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/config"
	"github.com/byward-dev/byward/internal/doctor"
	"github.com/byward-dev/byward/internal/testutil/fakeidp"
	"github.com/byward-dev/byward/internal/testutil/fakeupstream"
	"github.com/byward-dev/byward/internal/testutil/testcert"
)

// mtlsUpstream is an https upstream that requires a client certificate issued under one of
// clientRoots, and the CA bundle it is trusted through, written to a file.
type mtlsUpstream struct {
	up     *fakeupstream.Server
	caFile string
}

func startMTLSUpstream(t *testing.T, clientRoots *x509.CertPool) mtlsUpstream {
	t.Helper()
	serving := testcert.Issue(t, testcert.Options{Hosts: []string{"127.0.0.1"}, Leaf: testcert.Valid(time.Now(), 30)})
	up := fakeupstream.NewTLS(&tls.Config{Certificates: []tls.Certificate{serving.Pair(t)}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: clientRoots})
	t.Cleanup(up.Close)
	return mtlsUpstream{up: up, caFile: pemFile(t, serving.RootPEM, 0o644)}
}

// pemFile writes content into a new file named *.pem with mode, so a test can tell that an error
// never names it.
func pemFile(t *testing.T, content []byte, mode os.FileMode) string {
	t.Helper()
	return fileAt(t, filepath.Join(t.TempDir(), "x.pem"), string(content), mode)
}

// throughProxy sends one MCP request through the proxy's public listener and returns the status.
func throughProxy(t *testing.T, s *Servers) int {
	t.Helper()
	rec := httptest.NewRecorder()
	s.Public.Handler.ServeHTTP(rec, walkRequest("http://127.0.0.1:8080/mcp", nil))
	return rec.Code
}

// #189, ADR-0036: doctor's TLS rows of a gateway resource name their upstream (#1006): an expired
// certificate on one and a sound one on the other are told apart.
func TestDoctorNamesTheGatewayUpstreamOfEachTLSRow(t *testing.T) {
	now := time.Now()
	expired := testcert.Issue(t, testcert.Options{Client: true, Leaf: testcert.Validity{NotBefore: now.Add(-48 * time.Hour), NotAfter: now.Add(-time.Hour)}})
	later := testcert.Issue(t, testcert.Options{Client: true, Leaf: testcert.Valid(now, 90)})
	ups := []map[string]any{
		{"name": "a", "upstream-url": "https://127.0.0.1:1/mcp", "upstream-tls-client-cert-file": expired.WriteOne(t, t.TempDir())},
		{"name": "b", "upstream-url": "https://127.0.0.1:2/mcp", "upstream-tls-client-cert-file": later.WriteOne(t, t.TempDir()), "upstream-tls-ca-file": pemFile(t, later.RootPEM, 0o644)},
	}
	raw, _ := json.Marshal(map[string]any{"resources": []any{map[string]any{"name": "g", "path": "/g", "scope": "tools", "upstreams": ups}}})
	cfg := loadResourcesFile(t, authEnv(t), fileAt(t, filepath.Join(t.TempDir(), "resources.json"), string(raw), 0o600))
	rep, err := Doctor(context.Background(), cfg, DoctorOptions{Now: func() time.Time { return now }, IdP: fakeEntra(t), Proxy: &http.Client{Transport: refuse{}}})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, c := range rep.Checks {
		if strings.HasPrefix(c.Name, "upstream TLS ") {
			got = append(got, fmt.Sprintf("%s %s %s %s: %.14s", c.Resource, c.Upstream, c.Status, c.Name, c.Message))
		}
	}
	want := []string{
		"g a fail upstream TLS client certificate: the upstream's",
		"g b pass upstream TLS client certificate: the upstream's",
		"g b pass upstream TLS CA bundle: the upstream i",
	}
	if !slices.Equal(got, want) {
		t.Errorf("doctor's TLS rows:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// #1006: every per-upstream check of a gateway resource names its upstream, in JSON and in text, and
// a direct resource's names none. It walks the report rather than a list of checks: in a gateway
// whose two upstreams are set up alike, a check that reports per upstream has one row for each, so
// any new per-upstream row is held to the rule without a test of its own. Two IdPs, since Entra
// issues no ID-JAGs and the ID-JAG warning is per upstream too.
func TestEachPerUpstreamDoctorRowOfAGatewayNamesItsUpstream(t *testing.T) {
	now := time.Now()
	cert := testcert.Issue(t, testcert.Options{Client: true, Leaf: testcert.Valid(now, 90)})
	tlsUpstream := func(name string) map[string]any {
		return map[string]any{"name": name, "upstream-url": "https://127.0.0.1:1/mcp", "identity-headers": true,
			"upstream-tls-client-cert-file": cert.WriteOne(t, t.TempDir()), "upstream-tls-ca-file": pemFile(t, cert.RootPEM, 0o644)}
	}
	plainUpstream := func(name string) map[string]any { // plain HTTP, for the upstream hop row
		return map[string]any{"name": name, "upstream-url": "http://mcp.internal:8080/mcp", "identity-headers": true}
	}
	exchangeUpstream := func(name string) map[string]any { // the user's IdP token, which refuses ID-JAGs
		return map[string]any{"name": name, "upstream-url": "http://mcp.internal:8080/mcp", "obo-audience": "api-a", "obo-scopes": []string{"api-a"}}
	}
	direct := map[string]any{"name": "d", "path": "/d", "scope": "tools", "upstream-url": "http://mcp.internal:8080/mcp", "identity-headers": true}
	keycloak := func(t *testing.T) ([]string, *http.Client) {
		app := fakeidp.Client{ID: "byward", Secrets: []string{"s3cret"}, TokenExchange: true, ExchangeScopes: exchangeAudiences}
		fake := fakeidp.New(t, fakeidp.Generic, fakeidp.WithClient(app))
		fake.Set(fakeidp.WithIssuer(fake.URL() + "/realms/byward"))
		return oidcEnv(t, "keycloak", fake.Issuer(), app.ID, app.Secrets[0], "BYWARD_DEV=true", "BYWARD_ID_JAG=true"), fake.HTTPClient()
	}
	for name, tc := range map[string]struct {
		idp       func(*testing.T) ([]string, *http.Client)
		resources []any
		reached   []string // every per-upstream check a gateway has today, with this IdP
	}{
		"entra": {
			idp: func(t *testing.T) ([]string, *http.Client) { return authEnv(t), fakeEntra(t) },
			resources: []any{
				map[string]any{"name": "g", "path": "/g", "scope": "tools", "upstreams": []any{tlsUpstream("a"), tlsUpstream("b")}},
				map[string]any{"name": "h", "path": "/h", "scope": "tools", "upstreams": []any{plainUpstream("a"), plainUpstream("b")}},
				direct,
			},
			// stdio isolation is not one yet: a stdio upstream in a gateway resource is not built
			// (config/gateway.go; ADR-0036 §14 plans it).
			reached: []string{"upstream", "upstream TLS client certificate", "upstream TLS CA bundle", "upstream hop", "identity headers"},
		},
		"keycloak, ID-JAG on": {
			idp: keycloak,
			resources: []any{
				map[string]any{"name": "x", "path": "/x", "scope": "tools", "upstreams": []any{exchangeUpstream("a"), exchangeUpstream("b")}},
				direct,
			},
			reached: []string{"upstream", doctor.CheckIDJAGIssuer.Name()},
		},
	} {
		t.Run(name, func(t *testing.T) {
			env, idp := tc.idp(t)
			raw, _ := json.Marshal(map[string]any{"resources": tc.resources})
			cfg := loadResourcesFile(t, env, fileAt(t, filepath.Join(t.TempDir(), "resources.json"), string(raw), 0o600))
			// A public address, so the plain HTTP upstreams' hop row reports (upstreamHopResult).
			rep, err := Doctor(context.Background(), cfg, DoctorOptions{Now: func() time.Time { return now }, IdP: idp, Proxy: &http.Client{Transport: refuse{}}, Resolve: resolvesTo("mcp.internal", "1.1.1.1")})
			if err != nil {
				t.Fatal(err)
			}
			var text, js strings.Builder
			rep.WriteText(&text)
			if err := rep.WriteJSON(&js); err != nil {
				t.Fatal(err)
			}
			var decoded struct {
				Checks []struct{ Name, Resource, Upstream string } `json:"checks"`
			}
			if err := json.Unmarshal([]byte(js.String()), &decoded); err != nil {
				t.Fatal(err)
			}
			type key struct{ resource, name string }
			upstreams := map[key][]string{}
			for _, c := range decoded.Checks {
				k := key{c.Resource, c.Name}
				upstreams[k] = append(upstreams[k], c.Upstream)
			}
			perUpstream := map[string]bool{}
			for k, ups := range upstreams {
				switch {
				case k.resource == "d" || k.resource == "":
					if slices.ContainsFunc(ups, func(u string) bool { return u != "" }) {
						t.Errorf("%s of resource %q names an upstream: %q", k.name, k.resource, ups)
					}
				case len(ups) > 1:
					perUpstream[k.name] = true
					if slices.Sort(ups); !slices.Equal(ups, []string{"a", "b"}) {
						t.Errorf("%s of resource %s: rows name upstreams %q, want a and b", k.name, k.resource, ups)
					}
					for _, u := range ups {
						if line := k.name + " (resource " + k.resource + ", upstream " + u + "): "; !strings.Contains(text.String(), line) {
							t.Errorf("no text line %q", line)
						}
					}
				case ups[0] != "":
					t.Errorf("%s of resource %s: one row, naming upstream %q", k.name, k.resource, ups[0])
				}
			}
			for _, name := range tc.reached {
				if !perUpstream[name] {
					t.Errorf("the walk never reached %q per upstream:\n%s", name, text.String())
				}
			}
		})
	}
}

// #189, ADR-0036: a gateway resource's upstream takes the TLS keys as its own, and only its relay
// presents the certificate: upstream a, which requires one, gets it; upstream b, which only asks for
// one and is trusted through its own CA file, gets none.
func TestEachGatewayUpstreamPresentsOnlyItsOwnClientCertificate(t *testing.T) {
	client := testcert.Issue(t, testcert.Options{Client: true, Leaf: testcert.Valid(time.Now(), 30)})
	a := startMTLSUpstream(t, client.Roots)
	servingB := testcert.Issue(t, testcert.Options{Hosts: []string{"127.0.0.1"}, Leaf: testcert.Valid(time.Now(), 30)})
	b := fakeupstream.NewTLS(&tls.Config{Certificates: []tls.Certificate{servingB.Pair(t)}, ClientAuth: tls.RequestClientCert})
	t.Cleanup(b.Close)
	ups := []map[string]any{
		{"name": "a", "upstream-url": a.up.URL + "/mcp", "upstream-tls-client-cert-file": client.WriteOne(t, t.TempDir()), "upstream-tls-ca-file": a.caFile},
		{"name": "b", "upstream-url": b.URL + "/mcp", "upstream-tls-ca-file": pemFile(t, servingB.RootPEM, 0o644)},
	}
	raw, _ := json.Marshal(map[string]any{"resources": []any{map[string]any{"name": "g", "path": "/g", "scope": "tools", "upstreams": ups}}})
	cfg := loadResourcesFile(t, authEnv(t), fileAt(t, filepath.Join(t.TempDir(), "resources.json"), string(raw), 0o600))
	for _, u := range cfg.Resources[0].Upstreams() { // as New builds a gateway resource's relays
		up, err := newUpstream(cfg, u, nil, slog.New(slog.DiscardHandler), Observability{}, nil, nil)
		if err != nil {
			t.Fatalf("upstream %s: %v", u.Name, err)
		}
		w := httptest.NewRecorder()
		up.handler.ServeHTTP(w, walkRequest("/g", nil))
		if w.Code != http.StatusOK {
			t.Fatalf("upstream %s: status %d, want 200", u.Name, w.Code)
		}
	}
	if got, ok := a.up.Last(); !ok || got.ClientCert != "CN=Test Leaf" {
		t.Errorf("upstream a saw client certificate %q, want CN=Test Leaf", got.ClientCert)
	}
	if got, ok := b.Last(); !ok || got.ClientCert != "" {
		t.Errorf("upstream b saw client certificate %q, want none: a's is not b's", got.ClientCert)
	}
}

// #189: the proxy presents the client certificate to an upstream that requires one, trusting the
// upstream through its CA file. The relay's own tests pin the refusals (no certificate, another CA).
func TestTheProxyPresentsItsClientCertificateToTheUpstream(t *testing.T) {
	client := testcert.Issue(t, testcert.Options{Client: true, Leaf: testcert.Valid(time.Now(), 30)})
	m := startMTLSUpstream(t, client.Roots)
	cfg := loadNoAuthConfig(t, m.up.URL+"/mcp", "BYWARD_UPSTREAM_TLS_CLIENT_CERT_FILE="+client.WriteOne(t, t.TempDir()), "BYWARD_UPSTREAM_TLS_CA_FILE="+m.caFile)
	if got := throughProxy(t, started(t, cfg, slog.New(slog.DiscardHandler))); got != http.StatusOK {
		t.Fatalf("status %d, want 200", got)
	}
	if got, ok := m.up.Last(); !ok || got.ClientCert != "CN=Test Leaf" {
		t.Fatalf("the upstream saw client certificate %q, want CN=Test Leaf", got.ClientCert)
	}
}

// #189: a renewed client certificate file is presented from the next connection on, without a
// restart. The upstream trusts only the renewed certificate's CA, so the first request, with the
// old certificate, never reaches it.
func TestARenewedUpstreamClientCertificateIsPresentedWithoutARestart(t *testing.T) {
	now := time.Now()
	old := testcert.Issue(t, testcert.Options{Client: true, Leaf: testcert.Valid(now, 30)})
	renewed := testcert.Issue(t, testcert.Options{Client: true, Leaf: testcert.Valid(now, 30)})
	m := startMTLSUpstream(t, renewed.Roots)
	certFile := old.WriteOne(t, t.TempDir())
	s := started(t, loadNoAuthConfig(t, m.up.URL+"/mcp", "BYWARD_UPSTREAM_TLS_CLIENT_CERT_FILE="+certFile, "BYWARD_UPSTREAM_TLS_CA_FILE="+m.caFile),
		slog.New(slog.DiscardHandler))
	if got := throughProxy(t, s); got != http.StatusBadGateway {
		t.Fatalf("with the old certificate: status %d, want 502", got)
	}
	if got, ok := m.up.Last(); ok {
		t.Fatalf("the upstream got a request with the old certificate: %+v", got)
	}
	fileAt(t, certFile, string(append(slices.Clone(renewed.Cert), renewed.Key...)), 0o600)
	if err := os.Chtimes(certFile, time.Time{}, now.Add(time.Hour)); err != nil { // a changed file whatever the clock's resolution
		t.Fatal(err)
	}
	if got := throughProxy(t, s); got != http.StatusOK {
		t.Fatalf("with the renewed certificate: status %d, want 200", got)
	}
	if got, ok := m.up.Last(); !ok || got.ClientCert != "CN=Test Leaf" {
		t.Fatalf("the upstream saw client certificate %q, want CN=Test Leaf", got.ClientCert)
	}
}

// #189: a renewed client certificate file other users can read is never presented: the proxy keeps
// presenting the previous one (security invariant 24's secret-file check, which at a reload is the
// reloader's own). The upstream trusts only the previous certificate's CA, so presenting the loose
// one would fail the request.
func TestALooseRenewedUpstreamClientCertificateIsNeverPresented(t *testing.T) {
	now := time.Now()
	previous := testcert.Issue(t, testcert.Options{Client: true, Leaf: testcert.Valid(now, 30)})
	loose := testcert.Issue(t, testcert.Options{Client: true, Leaf: testcert.Valid(now, 30)})
	m := startMTLSUpstream(t, previous.Roots)
	certFile := previous.WriteOne(t, t.TempDir())
	s := started(t, loadNoAuthConfig(t, m.up.URL+"/mcp", "BYWARD_UPSTREAM_TLS_CLIENT_CERT_FILE="+certFile, "BYWARD_UPSTREAM_TLS_CA_FILE="+m.caFile),
		slog.New(slog.DiscardHandler))
	fileAt(t, certFile, string(append(slices.Clone(loose.Cert), loose.Key...)), 0o644) // after the start, before any connection
	if err := os.Chtimes(certFile, time.Time{}, now.Add(time.Hour)); err != nil {      // a changed file whatever the clock's resolution
		t.Fatal(err)
	}
	if got := throughProxy(t, s); got != http.StatusOK {
		t.Fatalf("after a loose renewal: status %d, want 200 with the previous certificate", got)
	}
}

// #189: the proxy does not start with a client certificate it could not present, or a CA file with no
// certificate, nor does check --offline pass it; doctor refuses what no time would fix, as startup
// does, and reports the rest as a check (TestDoctorReportsTheUpstreamsClientCertificateAndCABundle).
// Each says why by the setting, never by the path.
func TestAnUpstreamTLSFileTheProxyCannotUseStopsItsStart(t *testing.T) {
	now := time.Now()
	good := testcert.Issue(t, testcert.Options{Client: true, Leaf: testcert.Valid(now, 30)})
	other := testcert.Issue(t, testcert.Options{Client: true, Leaf: testcert.Valid(now, 30)})
	expired := testcert.Issue(t, testcert.Options{Client: true, Leaf: testcert.Validity{NotBefore: now.Add(-48 * time.Hour), NotAfter: now.Add(-time.Hour)}})
	// Within the serving certificate's leeway, which a presented one does not get (Options.Client).
	soon := testcert.Issue(t, testcert.Options{Client: true, Leaf: testcert.Validity{NotBefore: now.Add(3 * time.Minute), NotAfter: now.Add(90 * 24 * time.Hour)}})
	certEnv := func(content []byte, mode os.FileMode) []string {
		return []string{"BYWARD_UPSTREAM_TLS_CLIENT_CERT_FILE=" + pemFile(t, content, mode)}
	}
	start := func(cfg *config.Config) error {
		s, err := New(context.Background(), cfg, slog.New(slog.DiscardHandler))
		if err == nil && s.closeStore != nil {
			_ = s.closeStore()
		}
		return err
	}
	checkOffline := func(cfg *config.Config) error { _, err := CheckOfflineReport(cfg); return err }
	runDoctor := func(cfg *config.Config) error {
		_, err := Doctor(context.Background(), cfg, DoctorOptions{Proxy: &http.Client{Transport: refuse{}}})
		return err
	}
	for _, tc := range []struct {
		name     string
		settings []string
		doctor   bool // doctor refuses it too, as no time would fix it
		want     string
	}{
		{"a key that does not match the certificate", certEnv(append(slices.Clone(good.Cert), other.Key...), 0o600), true,
			"BYWARD_UPSTREAM_TLS_CLIENT_CERT_FILE: the certificate and key files: tls: private key does not match public key"},
		{"an expired certificate", certEnv(append(slices.Clone(expired.Cert), expired.Key...), 0o600), false,
			"BYWARD_UPSTREAM_TLS_CLIENT_CERT_FILE: the certificate (CN=Test Leaf) expired on"},
		{"a certificate valid in 3 minutes", certEnv(append(slices.Clone(soon.Cert), soon.Key...), 0o600), false,
			"BYWARD_UPSTREAM_TLS_CLIENT_CERT_FILE: the certificate (CN=Test Leaf) is not valid until"},
		{"a key other users can read", certEnv(append(slices.Clone(good.Cert), good.Key...), 0o644), true,
			"BYWARD_UPSTREAM_TLS_CLIENT_CERT_FILE: secret file has mode 0644, so other users can access it"},
		{"a CA file with no certificate", []string{"BYWARD_UPSTREAM_TLS_CA_FILE=" + pemFile(t, good.Key, 0o644)}, true,
			"BYWARD_UPSTREAM_TLS_CA_FILE: the file holds no PEM certificate"},
	} {
		commands := map[string]func(*config.Config) error{"startup": start, "check --offline": checkOffline}
		if tc.doctor {
			commands["doctor"] = runDoctor
		}
		for name, command := range commands {
			t.Run(tc.name+"/"+name, func(t *testing.T) {
				err := command(loadNoAuthConfig(t, "https://127.0.0.1:1/mcp", tc.settings...))
				if err == nil || !strings.Contains(err.Error(), tc.want) {
					t.Fatalf("err = %v\nwant one containing %q", err, tc.want)
				}
				if strings.Contains(err.Error(), os.TempDir()) || strings.Contains(err.Error(), ".pem") {
					t.Errorf("the error shows a path: %v", err)
				}
			})
		}
	}
}

// #189: doctor reports, per upstream, the client certificate's expiry and the CA bundle's subjects,
// fails a certificate the proxy could not present now, and says when one not valid yet will be.
func TestDoctorReportsTheUpstreamsClientCertificateAndCABundle(t *testing.T) {
	now := time.Now()
	soon := testcert.Issue(t, testcert.Options{Client: true, Leaf: testcert.Valid(now, 10)})
	later := testcert.Issue(t, testcert.Options{Client: true, Leaf: testcert.Valid(now, 90)})
	expired := testcert.Issue(t, testcert.Options{Client: true, Leaf: testcert.Validity{NotBefore: now.Add(-48 * time.Hour), NotAfter: now.Add(-time.Hour)}})
	// Within the serving certificate's leeway, which a presented one does not get.
	notYet := testcert.Issue(t, testcert.Options{Client: true, Leaf: testcert.Validity{NotBefore: now.Add(3 * time.Minute), NotAfter: now.Add(90 * 24 * time.Hour)}})
	ca := pemFile(t, append(slices.Clone(soon.RootPEM), later.RootPEM...), 0o644)
	for _, tc := range []struct {
		name   string
		cert   []byte
		status doctor.Status
		want   string
	}{
		{"valid for long", append(slices.Clone(later.Cert), later.Key...), doctor.Pass, "the upstream's TLS client certificate is valid until " + now.Add(90*24*time.Hour).UTC().Format(time.DateOnly)},
		{"expiring soon", append(slices.Clone(soon.Cert), soon.Key...), doctor.Warn, "the certificate (CN=Test Leaf) expires on " + now.Add(10*24*time.Hour).UTC().Format(time.DateOnly)},
		{"expired", append(slices.Clone(expired.Cert), expired.Key...), doctor.Fail, "cannot be presented: the certificate (CN=Test Leaf) expired on"},
		{"not valid yet", append(slices.Clone(notYet.Cert), notYet.Key...), doctor.Fail, "is not valid yet: the certificate (CN=Test Leaf) is not valid until"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := loadNoAuthConfig(t, "https://127.0.0.1:1/mcp", "BYWARD_UPSTREAM_TLS_CLIENT_CERT_FILE="+pemFile(t, tc.cert, 0o600),
				"BYWARD_UPSTREAM_TLS_CA_FILE="+ca)
			rep, err := Doctor(context.Background(), cfg, DoctorOptions{Now: func() time.Time { return now }, Proxy: &http.Client{Transport: refuse{}}})
			if err != nil {
				t.Fatal(err)
			}
			if c := checkNamed(t, rep, "upstream TLS client certificate"); c.Status != tc.status || !strings.Contains(c.Message, tc.want) {
				t.Errorf("client certificate: %s %q, want %s containing %q", c.Status, c.Message, tc.status, tc.want)
			}
			if c := checkNamed(t, rep, "upstream TLS CA bundle"); c.Status != doctor.Pass || c.Message != "the upstream is trusted only through: CN=Test Root; CN=Test Root" {
				t.Errorf("CA bundle: %s %q", c.Status, c.Message)
			}
		})
	}
}

// #189: the upstream client certificate's check, at a fixed time, says what to do in each case: when
// a certificate not valid yet will be presented (its NotBefore, with no leeway), and to replace a
// file the proxy cannot present. The second copy of TestTheTLSExpiryCheckWarnsFrom30DaysAndFailsAPairItCannotServe.
func TestTheUpstreamClientCertificateCheckSaysWhenAndWhatToDo(t *testing.T) {
	now := time.Date(2026, 11, 13, 12, 0, 0, 0, time.UTC)
	day := 24 * time.Hour
	good := testcert.Issue(t, testcert.Options{Client: true, Leaf: testcert.Validity{NotBefore: now.Add(-day), NotAfter: now.Add(90 * day)}})
	other := testcert.Issue(t, testcert.Options{Client: true, Leaf: testcert.Validity{NotBefore: now.Add(-day), NotAfter: now.Add(90 * day)}})
	issued := func(v testcert.Validity) []byte {
		b := testcert.Issue(t, testcert.Options{Client: true, Leaf: v})
		return append(slices.Clone(b.Cert), b.Key...)
	}
	for _, tc := range []struct {
		name   string
		file   []byte
		status doctor.Status
		says   string
	}{
		{"valid", append(slices.Clone(good.Cert), good.Key...), doctor.Pass, "valid until 2027-02-11"},
		{"expiring", issued(testcert.Validity{NotBefore: now.Add(-day), NotAfter: now.Add(10 * day)}), doctor.Warn,
			"expires on 2026-11-23, in 10 days renew it before then; the proxy presents the renewed file from the next connection on"},
		{"not valid yet", issued(testcert.Validity{NotBefore: now.Add(time.Hour), NotAfter: now.Add(90 * day)}), doctor.Fail,
			"a running proxy presents it from 2026-11-13T13:00:00Z on, and a restart before then fails"},
		{"expired", issued(testcert.Validity{NotBefore: now.Add(-2 * day), NotAfter: now.Add(-time.Hour)}), doctor.Fail,
			"cannot be presented: the certificate (CN=Test Leaf) expired on 2026-11-13T11:00:00Z replace the file with a valid certificate, its chain and its key"},
		{"a key that does not match", append(slices.Clone(good.Cert), other.Key...), doctor.Fail,
			"cannot be presented: the certificate and key files: tls: private key does not match public key replace the file with a valid certificate, its chain and its key"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := upstreamClientCertExpiry(pemFile(t, tc.file, 0o600), now)
			if r.Status != tc.status || !strings.Contains(r.Message+" "+r.Fix, tc.says) {
				t.Fatalf("%s %q %q, want %s with %q", r.Status, r.Message, r.Fix, tc.status, tc.says)
			}
		})
	}
}

// #189: Go speaks TLS to an https proxy with the upstream's own TLS settings, so doctor warns that the
// proxy must chain to the upstream's CA bundle and is offered its client certificate. An http proxy,
// or none, takes neither.
func TestDoctorWarnsThatAnHTTPSProxyGetsTheUpstreamsTLSSettings(t *testing.T) {
	client := testcert.Issue(t, testcert.Options{Client: true, Leaf: testcert.Valid(time.Now(), 30)})
	certSetting := "BYWARD_UPSTREAM_TLS_CLIENT_CERT_FILE=" + client.WriteOne(t, t.TempDir())
	caSetting := "BYWARD_UPSTREAM_TLS_CA_FILE=" + pemFile(t, client.RootPEM, 0o644)
	for _, tc := range []struct {
		name     string
		proxy    string
		settings []string
		status   doctor.Status
		want     string
		fix      string
	}{
		{"an https proxy and a CA bundle", "https://egress.example:3128", []string{caSetting}, doctor.Warn,
			"that proxy is reached over https and verified only through BYWARD_UPSTREAM_TLS_CA_FILE, as the upstream is",
			"add the proxy's CA certificate to that bundle, give the proxy an http:// URL, or list the upstream's host in NO_PROXY"},
		{"an https proxy, a CA bundle and a certificate", "https://egress.example:3128", []string{caSetting, certSetting}, doctor.Warn,
			"verified only through BYWARD_UPSTREAM_TLS_CA_FILE, as the upstream is, and is offered the certificate in BYWARD_UPSTREAM_TLS_CLIENT_CERT_FILE",
			"add the proxy's CA certificate to that bundle"},
		{"an https proxy and a certificate", "https://egress.example:3128", []string{certSetting}, doctor.Warn,
			"that proxy is reached over https and is offered the certificate in BYWARD_UPSTREAM_TLS_CLIENT_CERT_FILE if it asks for one",
			"give the proxy an http:// URL, or list the upstream's host in NO_PROXY, if the proxy should not see that certificate"},
		{"an http proxy", "http://egress.example:3128", []string{caSetting, certSetting}, doctor.Pass, "go through the HTTP proxy http://egress.example:3128 ", ""},
		{"an https proxy and no TLS settings", "https://egress.example:3128", nil, doctor.Pass, "go through the HTTP proxy https://egress.example:3128 ", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			via, err := url.Parse(tc.proxy)
			if err != nil {
				t.Fatal(err)
			}
			rep, err := Doctor(context.Background(), loadNoAuthConfig(t, "https://127.0.0.1:1/mcp", tc.settings...),
				DoctorOptions{Proxy: &http.Client{Transport: refuse{}}, UpstreamProxy: func(*http.Request) (*url.URL, error) { return via, nil }})
			if err != nil {
				t.Fatal(err)
			}
			if up := checkNamed(t, rep, "upstream"); up.Status != tc.status || !strings.Contains(up.Message, tc.want) || !strings.HasPrefix(up.Fix, tc.fix) || tc.fix == "" && up.Fix != "" {
				t.Fatalf("upstream %s %q %q, want %s containing %q, fix %q", up.Status, up.Message, up.Fix, tc.status, tc.want, tc.fix)
			}
		})
	}
}
