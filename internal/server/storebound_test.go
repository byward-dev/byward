package server

import (
	"context"
	"errors"
	"log/slog"
	"testing"
	"testing/synctest"
	"time"

	"github.com/byward-dev/byward/internal/audit"
	"github.com/byward-dev/byward/internal/broker"
	"github.com/byward-dev/byward/internal/config"
	"github.com/byward-dev/byward/internal/registration"
	"github.com/byward-dev/byward/internal/testutil/memstore"
)

// A store that stops answering without closing its connections (a hung PostgreSQL server) fails each
// store call an OAuth request makes after broker.StoreCallTimeout, so the request is answered as on a
// store failure instead of waiting until its client gives up (#1109): the broker's own calls, a DCR
// client's lookup and registration, and a client assertion's replay check, which the broker reaches
// through the registries the server wires. Fake time in the bubble.
func TestTheWiredOAuthStoreCallsEndAtTheBound(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		st := hungStore{memstore.New()}
		origStore, origBroker := wireStore, newBroker
		t.Cleanup(func() { wireStore, newBroker = origStore, origBroker })
		wireStore = func(context.Context, *config.Config, *slog.Logger, *audit.Log) (openedStore, error) { return st, nil }
		var got broker.Config
		newBroker = func(c broker.Config) (*broker.Broker, error) { got = c; return origBroker(c) }
		a, err := buildAuth(context.Background(), loadConfig(t, "https://mcp.example.com/mcp"), discard, Observability{})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { stop(t, a) })
		if got.Registrar == nil {
			t.Fatal("DCR is not wired")
		}
		st.Hang("Grant", "Client", "CreateClient", "SpendAssertion") // after startup, which the store answered

		now := time.Now()
		for _, c := range []struct {
			name string
			call func(context.Context) error
		}{
			{"the broker's own call", func(ctx context.Context) error { _, err := got.Store.Grant(ctx, "g1"); return err }},
			{"a DCR client's lookup", func(ctx context.Context) error {
				_, err := got.Clients.Client(ctx, registration.DCRIDPrefix+"c1")
				return err
			}},
			{"a DCR registration", func(ctx context.Context) error {
				_, err := got.Registrar.Register(ctx, []byte(`{"client_name":"App","redirect_uris":["https://app.example/cb"]}`))
				return err
			}},
			{"a client assertion's replay check", func(ctx context.Context) error {
				_, err := a.w.parts.jti.Seen(ctx, "jti-1", now, now.Add(time.Minute))
				return err
			}},
		} {
			start := time.Now()
			if err := c.call(context.Background()); !errors.Is(err, context.DeadlineExceeded) || time.Since(start) != broker.StoreCallTimeout {
				t.Errorf("%s: %v after %v, want context.DeadlineExceeded after %v", c.name, err, time.Since(start), broker.StoreCallTimeout)
			}
		}
	})
}

// hungStore is an opened memstore, whose methods a test makes hang (memstore.Hang).
type hungStore struct{ *memstore.Store }

func (hungStore) Ping(context.Context) error { return nil }
func (hungStore) Close() error               { return nil }
