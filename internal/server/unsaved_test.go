package server

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/byward-dev/byward/internal/audit"
	"github.com/byward-dev/byward/internal/config"
	"github.com/byward-dev/byward/internal/store"
	"github.com/byward-dev/byward/internal/testutil/logsink"
	"github.com/byward-dev/byward/internal/token"
)

// unwritable is a store that cannot revoke a grant while down.
type unwritable struct {
	openedStore
	down *atomic.Bool
}

func (s unwritable) RevokeGrant(ctx context.Context, id string, at time.Time) error {
	if s.down.Load() {
		return errors.New("the store is down")
	}
	return s.openedStore.RevokeGrant(ctx, id, at)
}

// The wired server saves a revocation the store failed (#1319): its background work retries it while it
// runs, and the last try before the store closes saves one a request left after the background work
// ended, as at a shutdown. Fake time in the bubble.
func TestTheServerSavesARevocationTheStoreFailed(t *testing.T) {
	for _, tc := range []struct {
		name string
		save func(a *auth, stopBackground func())
	}{
		{"while it runs", func(*auth, func()) { time.Sleep(6 * time.Second) }}, // one retry, every 5 s
		{"at its last try", func(a *auth, stopBackground func()) { stopBackground(); a.lastRevocations(context.Background()) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				st := unwritable{down: &atomic.Bool{}}
				orig := wireStore
				defer func() { wireStore = orig }()
				wireStore = func(ctx context.Context, cfg *config.Config, log *slog.Logger, rec *audit.Log) (openedStore, error) {
					var err error
					st.openedStore, err = orig(ctx, cfg, log, rec)
					return st, err
				}
				cfg := loadConfig(t, "https://mcp.example.com/mcp")
				records := &logsink.Buffer{}
				a, err := buildAuth(t.Context(), cfg, discard, Observability{Audit: audit.New(slog.New(slog.NewJSONHandler(records, nil)), nil, time.Now)})
				if err != nil {
					t.Fatal(err)
				}
				ctx, stop := context.WithCancel(t.Context())
				done := make(chan struct{})
				go func() { defer close(done); a.background(ctx) }()
				stopBackground := func() { stop(); <-done }
				defer func() {
					stopBackground()
					if err := a.closeStore(); err != nil {
						t.Error(err)
					}
				}()

				now := time.Now()
				g := grantFor("g", now)
				if _, _, err := st.CreateGrant(ctx, g, 0); err != nil {
					t.Fatal(err)
				}
				rt, hash := token.NewRefreshToken()
				_, next := token.NewRefreshToken()
				first := store.RefreshToken{Hash: hash, GrantID: g.ID, ClientID: g.ClientID, CreatedAt: now, IdleExpiresAt: now.Add(time.Hour)}
				second := first
				second.Hash = next
				if err := errors.Join(st.PutRefreshToken(ctx, first), st.RotateRefreshToken(ctx, store.RotateRequest{Old: hash, Next: second, Now: now})); err != nil {
					t.Fatal(err)
				}
				time.Sleep(2 * time.Minute) // past the grace: presenting the first again is a reuse

				st.down.Store(true)
				mux := http.NewServeMux()
				a.register(mux)
				form := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt}, "client_id": {g.ClientID}}
				r := httptest.NewRequest(http.MethodPost, "https://mcp.example.com/token", strings.NewReader(form.Encode()))
				r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				w := httptest.NewRecorder()
				mux.ServeHTTP(w, r)
				if w.Code != http.StatusBadRequest {
					t.Fatalf("the reuse: %d %s, want 400", w.Code, w.Body)
				}
				if _, err := st.Grant(t.Context(), g.ID); err != nil {
					t.Fatalf("the grant while the store is down: %v, want it kept", err)
				}
				st.down.Store(false)
				tc.save(a, stopBackground)
				synctest.Wait()
				if _, err := st.Grant(t.Context(), g.ID); !errors.Is(err, store.ErrNotFound) {
					t.Fatalf("the grant after the store is back: %v, want ErrNotFound", err)
				}
				var outcomes []any
				for _, rec := range grantRevokedRecords(t, records.String()) {
					outcomes = append(outcomes, rec["outcome"])
				}
				if !slices.Equal(outcomes, []any{"failure", "success"}) {
					t.Fatalf("grant_revoked outcomes %v, want failure, then success", outcomes)
				}
			})
		})
	}
}
