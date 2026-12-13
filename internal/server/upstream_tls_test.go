package server

import (
	"context"
	"crypto/tls"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/config"
	"github.com/byward-dev/byward/internal/doctor"
	"github.com/byward-dev/byward/internal/testutil/fakeupstream"
	"github.com/byward-dev/byward/internal/testutil/testcert"
)

// mtlsUpstream is an https upstream that requires a client certificate issued under client's root,
// and the CA bundle it is trusted through, written to a file.
type mtlsUpstream struct {
	up     *fakeupstream.Server
	caFile string
}

func startMTLSUpstream(t *testing.T, client testcert.Bundle) mtlsUpstream {
	t.Helper()
	serving := testcert.Issue(t, testcert.Options{Hosts: []string{"127.0.0.1"}, Leaf: testcert.Valid(time.Now(), 30)})
	pair, err := tls.X509KeyPair(serving.Cert, serving.Key)
	if err != nil {
		t.Fatal(err)
	}
	up := fakeupstream.NewTLS(&tls.Config{Certificates: []tls.Certificate{pair}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: client.Roots})
	t.Cleanup(up.Close)
	return mtlsUpstream{up: up, caFile: writeFile(t, "ca.pem", serving.RootPEM, 0o644)}
}

// writeFile writes content to name in a new directory and returns its path.
func writeFile(t *testing.T, name string, content []byte, mode os.FileMode) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, content, mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil { // past the umask
		t.Fatal(err)
	}
	return p
}

// #189: the proxy presents the client certificate to an upstream that requires one, and trusts that
// upstream only through its CA file: without the certificate, or trusting another CA, the request
// never reaches the upstream.
func TestTheProxyPresentsItsClientCertificateAndTrustsOnlyItsCAFile(t *testing.T) {
	client := testcert.Issue(t, testcert.Options{Client: true, Leaf: testcert.Valid(time.Now(), 30)})
	certFile := client.WriteOne(t, t.TempDir())
	otherCA := writeFile(t, "other-ca.pem", testcert.Root(t), 0o644)
	for _, tc := range []struct {
		name     string
		settings func(m mtlsUpstream) []string
		status   int
	}{
		{"the certificate and the upstream's CA", func(m mtlsUpstream) []string {
			return []string{"BYWARD_UPSTREAM_TLS_CLIENT_CERT_FILE=" + certFile, "BYWARD_UPSTREAM_TLS_CA_FILE=" + m.caFile}
		}, http.StatusOK},
		{"no certificate", func(m mtlsUpstream) []string { return []string{"BYWARD_UPSTREAM_TLS_CA_FILE=" + m.caFile} }, http.StatusBadGateway},
		{"another CA, so the upstream signed by its own is refused", func(mtlsUpstream) []string {
			return []string{"BYWARD_UPSTREAM_TLS_CLIENT_CERT_FILE=" + certFile, "BYWARD_UPSTREAM_TLS_CA_FILE=" + otherCA}
		}, http.StatusBadGateway},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := startMTLSUpstream(t, client)
			s := started(t, loadNoAuthConfig(t, m.up.URL+"/mcp", tc.settings(m)...), slog.New(slog.DiscardHandler))
			srv := httptest.NewServer(s.Public.Handler)
			t.Cleanup(srv.Close)
			req, err := http.NewRequest("POST", srv.URL+"/mcp", strings.NewReader(`{"jsonrpc":"2.0"}`))
			if err != nil {
				t.Fatal(err)
			}
			req.Host = "127.0.0.1:8080"
			req.Header.Set("Content-Type", "application/json")
			res, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			_ = res.Body.Close()
			if res.StatusCode != tc.status {
				t.Fatalf("status %d, want %d", res.StatusCode, tc.status)
			}
			got, ok := m.up.Last()
			switch {
			case tc.status != http.StatusOK && ok:
				t.Fatalf("the upstream got a request: %+v", got)
			case tc.status == http.StatusOK && (!ok || got.ClientCert != "CN=Test Leaf"):
				t.Fatalf("the upstream saw client certificate %q, want CN=Test Leaf", got.ClientCert)
			}
		})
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
	certEnv := func(content []byte, mode os.FileMode) []string {
		return []string{"BYWARD_UPSTREAM_TLS_CLIENT_CERT_FILE=" + writeFile(t, "client.pem", content, mode)}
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
		{"a key other users can read", certEnv(append(slices.Clone(good.Cert), good.Key...), 0o644), true,
			"BYWARD_UPSTREAM_TLS_CLIENT_CERT_FILE: secret file has mode 0644, so other users can access it"},
		{"a CA file with no certificate", []string{"BYWARD_UPSTREAM_TLS_CA_FILE=" + writeFile(t, "ca.pem", good.Key, 0o644)}, true,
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
// and fails a certificate the proxy could not present now.
func TestDoctorReportsTheUpstreamsClientCertificateAndCABundle(t *testing.T) {
	now := time.Now()
	soon := testcert.Issue(t, testcert.Options{Client: true, Leaf: testcert.Valid(now, 10)})
	later := testcert.Issue(t, testcert.Options{Client: true, Leaf: testcert.Valid(now, 90)})
	expired := testcert.Issue(t, testcert.Options{Client: true, Leaf: testcert.Validity{NotBefore: now.Add(-48 * time.Hour), NotAfter: now.Add(-time.Hour)}})
	ca := writeFile(t, "ca.pem", append(slices.Clone(soon.RootPEM), later.RootPEM...), 0o644)
	for _, tc := range []struct {
		name   string
		cert   []byte
		status doctor.Status
		want   string
	}{
		{"valid for long", append(slices.Clone(later.Cert), later.Key...), doctor.Pass, "the upstream's TLS client certificate is valid until " + now.Add(90*24*time.Hour).UTC().Format(time.DateOnly)},
		{"expiring soon", append(slices.Clone(soon.Cert), soon.Key...), doctor.Warn, "the certificate (CN=Test Leaf) expires on " + now.Add(10*24*time.Hour).UTC().Format(time.DateOnly)},
		{"expired", append(slices.Clone(expired.Cert), expired.Key...), doctor.Fail, "cannot be presented: the certificate (CN=Test Leaf) expired on"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := loadNoAuthConfig(t, "https://127.0.0.1:1/mcp", "BYWARD_UPSTREAM_TLS_CLIENT_CERT_FILE="+writeFile(t, "client.pem", tc.cert, 0o600),
				"BYWARD_UPSTREAM_TLS_CA_FILE="+ca)
			rep, err := Doctor(context.Background(), cfg, DoctorOptions{Proxy: &http.Client{Transport: refuse{}}})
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
