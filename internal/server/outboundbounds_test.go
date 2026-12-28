package server

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/byward-dev/byward/internal/config"
	"github.com/byward-dev/byward/internal/store/postgres"
	"github.com/byward-dev/byward/internal/testutil/memstore"
)

// Each wait at startup, in doctor and in an operator command on something that never answers ends at
// the bound docs/reference/outbound-connections.md gives (#1241). The bounds are literals, so moving
// one in the code fails here. Fake time in the bubble.
func TestEachOutboundWaitEndsAtItsDocumentedBound(t *testing.T) {
	const publicURL = "https://mcp.example.com/mcp"
	pgConfig := func(t *testing.T) *config.Config {
		cfg := loadConfig(t, publicURL)
		cfg.StorePostgresDSN = "host=db sslmode=verify-full"
		return cfg
	}
	for _, tc := range []struct {
		name string
		run  func(t *testing.T, h *hang)
		want []time.Duration // each wait, in order
	}{
		{"opening the store at startup", func(t *testing.T, h *hang) {
			hangPostgres(t, h)
			_, err := openStore(context.Background(), pgConfig(t), discard, nil)
			wantTimedOut(t, err)
		}, []time.Duration{30 * time.Second}},
		{"opening the store for an operator command", func(t *testing.T, h *hang) {
			hangPostgres(t, h)
			_, err := openExistingStore(context.Background(), pgConfig(t), discard, nil)
			wantTimedOut(t, err)
		}, []time.Duration{30 * time.Second}},
		{"opening the store for a new epoch", func(t *testing.T, h *hang) {
			hangPostgres(t, h)
			_, _, err := NewEpoch(context.Background(), pgConfig(t), discard)
			wantTimedOut(t, err)
		}, []time.Duration{30 * time.Second}},
		{"the first revocation sync", func(t *testing.T, h *hang) {
			ms := memstore.New()
			ms.Hang("Revocations")
			withWiredStore(t, plainStore{ms})
			cfg := loadConfig(t, publicURL)
			start := time.Now()
			_, err := buildAuth(context.Background(), cfg, discard, Observability{})
			wantTimedOut(t, err)
			h.waits = append(h.waits, time.Since(start))
		}, []time.Duration{10 * time.Second}},
		{"the lookup of the upstream's host at startup", func(t *testing.T, h *hang) {
			withResolver(t, h.resolve)
			if _, err := New(context.Background(), noAuthHopConfig(t, "http://mcp.example.com:9/mcp"), discard); err != nil {
				t.Error(err)
			}
		}, []time.Duration{2 * time.Second}},
		// The upstream hop check's lookup, then the identity headers check's.
		{"doctor's lookups of the upstream's host", func(t *testing.T, h *hang) {
			cfg := loadConfig(t, publicURL, "BYWARD_IDENTITY_HEADERS=true", "BYWARD_UPSTREAM_URL=http://mcp.example.com:9/mcp")
			refused := &http.Client{Transport: refuse{}}
			if _, err := Doctor(context.Background(), cfg, DoctorOptions{IdP: refused, Proxy: refused, Internal: refused, Resolve: h.resolve, UpstreamProxy: noProxy}); err != nil {
				t.Error(err)
			}
		}, []time.Duration{10 * time.Second, 10 * time.Second}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				h := &hang{}
				tc.run(t, h)
				if !slices.Equal(h.waits, tc.want) {
					t.Fatalf("waited %v, want %v", h.waits, tc.want)
				}
			})
		})
	}
}

// wantTimedOut fails the test unless err says the wait's own bound ended it.
func wantTimedOut(t *testing.T, err error) {
	t.Helper()
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("err = %v, want context.DeadlineExceeded", err)
	}
}

// hang never answers: each call waits until its context ends, and how long that took is recorded. It is
// hungStore's hang (background_bound_test.go) for what is not a store call.
type hang struct{ waits []time.Duration }

func (h *hang) wait(ctx context.Context) error {
	start := time.Now()
	<-ctx.Done()
	h.waits = append(h.waits, time.Since(start))
	return ctx.Err()
}

func (h *hang) resolve(ctx context.Context, _ string) ([]netip.Addr, error) { return nil, h.wait(ctx) }

// hangPostgres makes opening the PostgreSQL store hang for the test.
func hangPostgres(t *testing.T, h *hang) {
	orig := postgresOpen
	t.Cleanup(func() { postgresOpen = orig })
	postgresOpen = func(ctx context.Context, _ postgres.Options) (*postgres.Store, error) { return nil, h.wait(ctx) }
}

// doctor's default clients give up on each request after 10 s
// (docs/reference/outbound-connections.md; #1241): on dials that never answer, doctor takes 10 s for
// each and nothing else takes time: the IdP answers 404, which is not retried. Fake time in the bubble.
func TestEachRequestOfDoctorsDefaultClientsEndsAfterTenSeconds(t *testing.T) {
	for _, tc := range []struct {
		name string
		dial *func(context.Context, string, string) (net.Conn, error)
		cfg  func(*testing.T) *config.Config
	}{
		{"the self-probe", &dialSelfProbe, func(t *testing.T) *config.Config { return loadConfig(t, "https://mcp.example.com/mcp") }},
		{"the internal listener", &dialInternal, func(t *testing.T) *config.Config {
			return loadNoAuthResources(t, gatewayFile(t, map[string]any{"name": "a", "upstream-url": "http://127.0.0.1:1/mcp"}))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var dials atomic.Int32 // the transport dials on its own goroutine
				release := make(chan struct{})
				orig := *tc.dial
				t.Cleanup(func() { *tc.dial = orig })
				*tc.dial = func(context.Context, string, string) (net.Conn, error) {
					dials.Add(1)
					<-release // whatever the dial's own context does
					return nil, net.ErrClosed
				}
				cfg := tc.cfg(t)
				start := time.Now()
				_, err := Doctor(context.Background(), cfg, DoctorOptions{IdP: &http.Client{Transport: notFound{}}})
				close(release)
				if err != nil {
					t.Fatal(err)
				}
				if took := time.Since(start); dials.Load() == 0 || took != time.Duration(dials.Load())*10*time.Second {
					t.Fatalf("%d requests took %v, want 10s each", dials.Load(), took)
				}
			})
		})
	}
}
