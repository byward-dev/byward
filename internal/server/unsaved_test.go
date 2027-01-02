package server

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/byward-dev/byward/internal/audit"
	"github.com/byward-dev/byward/internal/broker"
	"github.com/byward-dev/byward/internal/store"
	"github.com/byward-dev/byward/internal/testutil/logsink"
	"github.com/byward-dev/byward/internal/testutil/memstore"
	"github.com/byward-dev/byward/internal/token"
)

// The wired server saves a revocation the store failed (#1319): its background work retries it while it
// runs, every 5 s, and the last try before the store closes saves one a request left after the background work
// ended, as at a shutdown. Fake time in the bubble.
func TestTheServerSavesARevocationTheStoreFailed(t *testing.T) {
	if broker.RetryRevocationsEvery != 5*time.Second { // documented (observability.md)
		t.Fatalf("broker.RetryRevocationsEvery = %v, want 5s", broker.RetryRevocationsEvery)
	}
	if s := started(t, loadConfig(t, "https://mcp.example.com/mcp"), discard); s.lastRevocations == nil {
		t.Fatal("New gives Run no last try")
	}
	for _, tc := range []struct {
		name     string
		stopping bool // the background work has ended before the request
		save     func(*auth)
		logs     int // the retries' failures in the log
	}{
		{"while it runs", false, func(*auth) { time.Sleep(5 * time.Second) }, 1}, // two retries failed, the third saves it
		{"at its last try", true, func(a *auth) { a.lastRevocations(context.Background()) }, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				st := memstore.New()
				withWiredStore(t, plainStore{st})
				cfg := loadConfig(t, "https://mcp.example.com/mcp")
				records, logs := &logsink.Buffer{}, &logsink.Buffer{}
				a, err := buildAuth(t.Context(), cfg, slog.New(slog.NewJSONHandler(logs, nil)), Observability{Audit: audit.New(slog.New(slog.NewJSONHandler(records, nil)), nil, time.Now)})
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
				time.Sleep(2*time.Minute + time.Second) // past the grace: presenting the first again is a reuse; and between two retries, every 5 s
				if tc.stopping {
					stopBackground()
				}

				st.Fail(errors.New("the store is down"), "RevokeGrant")
				mux := http.NewServeMux()
				a.register(mux)
				form := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt}, "client_id": {g.ClientID}}
				if status, body := postForm(mux, "https://mcp.example.com/token", form); status != http.StatusBadRequest {
					t.Fatalf("the reuse: %d %v, want 400", status, body)
				}
				if _, err := st.Grant(t.Context(), g.ID); err != nil {
					t.Fatalf("the grant while the store is down: %v, want it kept", err)
				}
				time.Sleep(10 * time.Second) // two retries' time
				st.Fail(nil, "RevokeGrant")
				tc.save(a)
				synctest.Wait()
				if _, err := st.Grant(t.Context(), g.ID); !errors.Is(err, store.ErrNotFound) {
					t.Fatalf("the grant after the store is back: %v, want ErrNotFound", err)
				}
				if n := strings.Count(logs.String(), "retrying the revocations that failed before failed"); n != tc.logs {
					t.Errorf("the retries' failures were logged %d times, want %d", n, tc.logs)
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
