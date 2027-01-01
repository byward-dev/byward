package server

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"code.dny.dev/ssrf"

	"github.com/byward-dev/byward/internal/broker"
	"github.com/byward-dev/byward/internal/logging"
	"github.com/byward-dev/byward/internal/registration"
	"github.com/byward-dev/byward/internal/ssrfguard"
)

// With CIMD on, document URLs reach the CIMD registry through the SSRF guard: a loopback URL is
// refused at dial, with no request leaving the process. With it off they are simply unknown.
func TestCIMDClientsAreResolvedThroughTheGuardOnlyWhenOn(t *testing.T) {
	const loopbackDoc = "https://127.0.0.1/client.json"
	for name, tc := range map[string]struct {
		env    []string
		on     bool
		reason string // in the lookup error; "" means the plain unknown-client error
	}{
		"on by default": {on: true, reason: "resolves to a non-public address"},
		"off":           {env: []string{"BYWARD_CIMD=false"}},
	} {
		t.Run(name, func(t *testing.T) {
			got := captureBroker(t, nil)
			cfg := loadConfig(t, "https://m.example/mcp", tc.env...)
			srv, err := New(context.Background(), cfg, logging.New(io.Discard, "json"))
			if err != nil {
				t.Fatal(err)
			}
			_, err = got.Clients.Client(context.Background(), loopbackDoc)
			wantErr := registration.ErrUnknownClient.Error()
			if tc.reason != "" {
				wantErr = tc.reason
			}
			if got.CIMD != tc.on || !errors.Is(err, registration.ErrUnknownClient) || !strings.Contains(err.Error(), wantErr) || (tc.reason == "" && err != registration.ErrUnknownClient) {
				t.Fatalf("CIMD %v (want %v), lookup error %v", got.CIMD, tc.on, err)
			}
			metrics := internalMetrics(t, srv.Internal.Handler)
			if counted := strings.Contains(metrics, `byward_cimd_fetches_total{outcome="refused"} 1`); counted != tc.on {
				t.Fatalf("refused fetch counted: %v, want %v", counted, tc.on)
			}
			if c, err := got.Clients.Client(context.Background(), "test-app"); err != nil || c.ID() != "test-app" {
				t.Fatalf("static client: %v, %v", c, err)
			}
		})
	}
}

// The operator's host lists reach the registry: a host off the allowlist is refused before any
// fetch (no guard reason, nothing counted), a trusted host is still allowed as far as the fetch, and
// each list lands in its own field; jwks_uri keys go through the guard.
func TestTheCIMDHostListsReachTheRegistry(t *testing.T) {
	got := captureBroker(t, nil)
	var wired registration.CIMDConfig
	origReg := newCIMDRegistry
	newCIMDRegistry = func(c registration.CIMDConfig) *registration.CIMDRegistry {
		wired = c
		c.Fetch = refusingFetch{} // a document fetch reaches nothing, not even a lookup of its host (#585)
		return origReg(c)
	}
	var guard *ssrfguard.Fetcher
	origSources := clientSources
	clientSources = []func(*wiring) (registration.Registry, broker.Registrar, error){
		func(w *wiring) (registration.Registry, broker.Registrar, error) { guard = w.guard; return wireCIMD(w) }}
	t.Cleanup(func() { newCIMDRegistry, clientSources = origReg, origSources })
	cfg := loadConfig(t, "https://m.example/mcp", "BYWARD_CIMD_ALLOWED_HOSTS=apps.example.com", "BYWARD_CIMD_TRUSTED_HOSTS=trusted.example")
	srv, err := New(context.Background(), cfg, logging.New(io.Discard, "json"))
	if err != nil {
		t.Fatal(err)
	}
	// Trust labels need a fetched document, so the lists are checked where they are wired.
	if !slices.Equal(wired.TrustedHosts, []string{"trusted.example"}) || !slices.Equal(wired.AllowedHosts, []string{"apps.example.com"}) {
		t.Fatalf("trusted %v, allowed %v", wired.TrustedHosts, wired.AllowedHosts)
	}
	// jwks_uri keys are fetched with the guard's client: a loopback address is refused at dial.
	if res, err := wired.KeysClient.Get("https://127.0.0.1/jwks"); err == nil {
		_ = res.Body.Close()
		t.Fatal("the jwks_uri client reached a loopback address")
	} else if !errors.Is(err, ssrf.ErrProhibitedIP) {
		t.Fatalf("jwks_uri client: %v, want the guard's refusal", err)
	}
	// The wired guard has the timeouts and the TLS floor docs/reference/outbound-connections.md gives
	// (#1253); which waits they end is ssrfguard's TestEachStepOfAFetchEndsAfterFiveSeconds.
	tr := guard.HTTPClient().Transport.(*http.Transport)
	if tr.TLSHandshakeTimeout != 5*time.Second || tr.ResponseHeaderTimeout != 5*time.Second {
		t.Fatalf("the wired guard waits %v for the TLS handshake and %v for the headers, want 5s each", tr.TLSHandshakeTimeout, tr.ResponseHeaderTimeout)
	}
	if got := tr.TLSClientConfig.MinVersion; got != tls.VersionTLS12 {
		t.Fatalf("the wired guard's lowest TLS version is %s, want TLS 1.2", tls.VersionName(got))
	}
	_, err = got.Clients.Client(context.Background(), "https://other.example/client.json")
	if !errors.Is(err, registration.ErrUnknownClient) || !strings.Contains(err.Error(), "not allowed") {
		t.Fatalf("host off the allowlist: %v", err)
	}
	metrics := internalMetrics(t, srv.Internal.Handler)
	if strings.Contains(metrics, "byward_cimd_fetches_total{") {
		t.Fatalf("a host off the allowlist was fetched:\n%s", metrics)
	}
	// Trusted hosts count as allowed: this one gets as far as the fetch.
	if _, err := got.Clients.Client(context.Background(), "https://trusted.example/client.json"); err == nil || !strings.Contains(err.Error(), "the tests fetch no client documents") {
		t.Fatalf("trusted host: %v", err)
	}
}

// refusingFetch is a CIMD document fetcher that reaches nothing.
type refusingFetch struct{}

func (refusingFetch) Get(context.Context, string, int64) (*ssrfguard.Response, error) {
	return nil, errors.New("the tests fetch no client documents")
}
