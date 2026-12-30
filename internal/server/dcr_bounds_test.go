package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/logging"
	"github.com/byward-dev/byward/internal/registration"
	"github.com/byward-dev/byward/internal/testutil/logsink"
)

// A full table of registrations nobody has used does not keep a new client out: through the wired
// server, on its SQLite store and at its default cap, the oldest unused one makes room, and one in use
// stays though it is older. The metric, exported at 0 before, and an audit record say which one went
// (#1343). Once every one is in use, /register answers 503 (#1302).
func TestUnusedRegistrationsNeverKeepANewClientOut(t *testing.T) {
	cfg := loadConfig(t, "https://m.example/mcp")
	logs := &logsink.Buffer{}
	srv, err := New(context.Background(), cfg, logging.New(logs, "json"))
	if err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", filepath.Join(cfg.StoreDir, "byward.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = db.Close(), srv.closeStore() })
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(context.Background(), query, args...); err != nil {
			t.Fatal(err)
		}
	}
	// In one statement: through the store, each row is a transaction of its own. dcr-1 is the oldest.
	registered := time.Now().Add(-time.Hour)
	exec(`WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < ?)
		INSERT INTO clients (id, metadata, created_at, expires_at) SELECT 'dcr-' || i, x'7b7d', ? + i, ? + i FROM n`,
		registration.MaxDCRClients, registered.UnixMicro(), registered.Add(registration.DCRLifetime).UnixMicro())
	exec("UPDATE clients SET used_at = created_at WHERE id = 'dcr-1'")

	evictions := func(want int) {
		t.Helper()
		line := fmt.Sprintf("\nbyward_dcr_registrations_evicted_total %d\n", want)
		if m := internalMetrics(t, srv.Internal.Handler); !strings.Contains(m, line) {
			t.Errorf("the metrics endpoint has no line %q", line)
		}
		var ids []any
		for _, rec := range logsink.Records[map[string]any](t, logs.String()) {
			if rec["event"] == "client_evicted" {
				ids = append(ids, rec["client_id"])
			}
		}
		if len(ids) != want || (want == 1 && ids[0] != "dcr-2") {
			t.Errorf("client_evicted records for %v, want %d, for dcr-2", ids, want)
		}
	}
	evictions(0)

	const body = `{"client_name":"App","redirect_uris":["https://app.example/cb"]}`
	if rec := registerAt(srv, body); rec.Code != http.StatusCreated {
		t.Fatalf("a new client while unused registrations fill the table: %d %s, want 201", rec.Code, rec.Body)
	}
	for id, want := range map[string]int{"dcr-1": 1, "dcr-2": 0, "dcr-3": 1} {
		var n int
		if err := db.QueryRowContext(context.Background(), "SELECT count(*) FROM clients WHERE id = ?", id).Scan(&n); err != nil || n != want {
			t.Errorf("%s: %d rows (%v), want %d", id, n, err, want)
		}
	}
	evictions(1)
	exec("UPDATE clients SET used_at = created_at")
	if rec := registerAt(srv, body); rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Retry-After") == "" {
		t.Fatalf("a new client while registrations in use fill the table: %d %s, want 503 with Retry-After", rec.Code, rec.Body)
	}
	evictions(1)
}

// A registration's keys are bounded through the wired server: an oversized jwks_uri or jwks is
// refused by name, and a URL within its limit is stored as it was sent, not escaped to six times its size (#1302).
func TestAnOversizedRegistrationIsRefused(t *testing.T) {
	const head = `{"client_name":"App","redirect_uris":["https://app.example/cb"],"token_endpoint_auth_method":"private_key_jwt",`
	uri := func(n int) string {
		const at = "https://a.example/?"
		return head + `"jwks_uri":"` + at + strings.Repeat("&", n-len(at)) + `"}`
	}
	srv, _ := newWired(t)
	for name, tc := range map[string]struct{ body, want string }{
		"a jwks_uri": {uri(60 << 10), "jwks_uri: longer than 512 characters"},
		"a jwks":     {head + `"jwks":{"keys":[],"pad":"` + strings.Repeat("a", 60<<10) + `"}}`, "jwks: larger than 16384 bytes"},
	} {
		t.Run(name, func(t *testing.T) {
			rec := registerAt(srv, tc.body)
			var answer map[string]string
			_ = json.Unmarshal(rec.Body.Bytes(), &answer)
			if rec.Code != http.StatusBadRequest || answer["error"] != "invalid_client_metadata" || !strings.HasPrefix(answer["error_description"], tc.want) {
				t.Fatalf("%d %.300s, want 400 invalid_client_metadata: %s", rec.Code, rec.Body, tc.want)
			}
		})
	}
	if rec := registerAt(srv, uri(512)); rec.Code != http.StatusCreated || rec.Body.Len() > 1<<10 {
		t.Fatalf("a jwks_uri at the limit: %d, %d bytes stored; want 201 and at most 1 KiB", rec.Code, rec.Body.Len())
	}
}
