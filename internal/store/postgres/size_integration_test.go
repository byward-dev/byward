//go:build integration

package postgres

import (
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/store"
)

// sizeRows is how many rows sizeOfEachRow writes to each table it measures.
const sizeRows = 2000

// The PostgreSQL size section's figures, measured: each fill's want is the bytes per row
// docs/how-to/size-replicas.md ("PostgreSQL size") gives, table and indexes together, and the test
// fails when a measurement strays more than a quarter from it, so the figures stay measured, not
// estimated; a change to the schema or the values the proxy stores that moves one updates the doc
// and its want together. It writes sizeRows rows of the values the proxy writes
// (an Entra user key, issuer and CIMD client ID, a sealed IdP token set of 4 KiB of random bytes,
// as ciphertext does not compress), each table's pg_total_relation_size (heap, TOAST and indexes)
// before and after, divided by the rows.
func sizeOfEachRow(t *testing.T, srv *server) {
	const (
		tenant  = "00000000-0000-4000-8000-0000000000a1"
		issuer  = "https://login.microsoftonline.com/" + tenant + "/v2.0"
		client  = "https://app.example.com/oauth/client-metadata.json"
		mcp     = "https://mcp.example.com/mcp"
		replica = "byward-7d9f8c6b5-x2x4z"
	)
	user := func(i int) string { return fmt.Sprintf("%s:%08x-1111-4111-8111-111111111111", tenant, i) }
	sealed := make([]byte, 4096)
	_, _ = rand.Read(sealed)
	g := func(i int, tokens []byte) store.Grant {
		return store.Grant{ID: fmt.Sprintf("%032x", i), ClientID: client, Subject: user(i), Issuer: issuer, Resource: mcp,
			Scopes: []string{"mcp", "offline_access"}, IdPTokens: tokens, CreatedAt: t0, ExpiresAt: t0.Add(30 * 24 * time.Hour)}
	}
	fills := []struct {
		name, table string
		want        int64 // the doc's figure
		fill        func(*Store, int) error
	}{
		{"grants of ID-JAG exchanges, no IdP tokens", "grants", 614, func(s *Store, i int) error { _, _, err := s.CreateGrant(ctx, g(i, nil), 0); return err }},
		{"grants of sign-ins, with 4 KiB of IdP tokens", "grants", 6164, func(s *Store, i int) error { _, _, err := s.CreateGrant(ctx, g(i, sealed), 0); return err }},
		{"refresh_tokens", "refresh_tokens", 286, func(s *Store, i int) error {
			if i == 0 {
				if _, _, err := s.CreateGrant(ctx, g(0, nil), 0); err != nil {
					return err
				}
			}
			return s.PutRefreshToken(ctx, store.RefreshToken{Hash: sha256.Sum256(fmt.Append(nil, i)), GrantID: g(0, nil).ID, ClientID: client,
				CreatedAt: t0, IdleExpiresAt: t0.Add(14 * 24 * time.Hour)})
		}},
		{"consents", "consents", 876, func(s *Store, i int) error {
			return s.RememberConsent(ctx, store.Consent{Key: store.ConsentKey{Issuer: issuer, Subject: user(i), ClientID: client,
				Redirect: "http://127.0.0.1:33418/callback", Resource: mcp}, Scopes: []string{"mcp", "offline_access"},
				ApprovedAt: t0, ExpiresAt: t0.Add(30 * 24 * time.Hour), RecordsLifetime: true, Lifetime: 30 * 24 * time.Hour})
		}},
		{"revocations", "revocations", 176, func(s *Store, i int) error {
			if _, _, err := s.CreateGrant(ctx, g(i, nil), 0); err != nil {
				return err
			}
			return s.RevokeGrant(ctx, g(i, nil).ID, t0.Add(time.Minute))
		}},
		{"clients", "clients", 434, func(s *Store, i int) error {
			meta := fmt.Sprintf(`{"client_name":"Example MCP client","redirect_uris":["http://127.0.0.1/callback","http://localhost/callback"],`+
				`"grant_types":["authorization_code","refresh_token"],"response_types":["code"],"token_endpoint_auth_method":"none","software_id":"%d"}`, i)
			_, err := s.CreateClient(ctx, store.Client{ID: fmt.Sprintf("dcr-%032x", i), Metadata: []byte(meta), CreatedAt: t0, ExpiresAt: t0.Add(90 * 24 * time.Hour)}, 0)
			return err
		}},
		{"clients, each the largest registration", "clients", 30597, func(s *Store, i int) error {
			meta := make([]byte, 28<<10) // registration.MaxRegistrationLen; random, so it does not compress
			_, _ = rand.Read(meta)
			_, err := s.CreateClient(ctx, store.Client{ID: fmt.Sprintf("dcr-%032x", i), Metadata: meta, CreatedAt: t0, ExpiresAt: t0.Add(90 * 24 * time.Hour)}, 0)
			return err
		}},
		{"gateway_events", "gateway_events", 221, func(s *Store, i int) error {
			_, err := s.PublishEvent(ctx, store.Event{Resource: "g", Caller: "user\x00" + user(i), Upstream: "u", Kind: "tools", Replica: replica, At: t0})
			return err
		}},
	}
	for _, f := range fills {
		t.Run(f.name, func(t *testing.T) {
			s, db := srv.open(t)
			conn := srv.conn(t, db)
			size := func() int64 {
				var n int64
				must(t, conn.QueryRow(ctx, "SELECT pg_total_relation_size($1)", f.table).Scan(&n))
				return n
			}
			before := size()
			for i := range sizeRows {
				if err := f.fill(s, i); err != nil {
					t.Fatalf("row %d: %v", i, err)
				}
			}
			per := (size() - before) / sizeRows
			t.Logf("%s: %d bytes per row", f.name, per)
			if want := f.want; per < want*3/4 || per > want*5/4 {
				t.Errorf("%s: %d bytes per row, the doc says %d: measure again and update both", f.name, per, want)
			}
		})
	}
}
