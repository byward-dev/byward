//go:build integration

package server

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/byward-dev/byward/internal/config"
	"github.com/byward-dev/byward/internal/testutil/pgtest"
)

// A client ID holding bytes PostgreSQL refuses is an unknown client at /token, /revoke and /authorize, as any other
// ID byward never issued: never a store failure (#1321).
func TestIntegrationAClientIDPostgreSQLRefusesIsAnUnknownClient(t *testing.T) {
	pgtest.Require(t)
	srv := pgtest.Start(t, pgtest.Images[len(pgtest.Images)-1].Image)
	cfg, _, err := config.Load(nil, append(postgresEnv(t, srv.DSN(srv.NewDatabase(t)), "http://127.0.0.1:1/mcp"), "BYWARD_DCR=true"), os.ReadFile)
	if err != nil {
		t.Fatal(err)
	}
	r := startReplica(t, cfg)
	for _, id := range []string{"dcr-unknown", "dcr-\x00", "dcr-\xff"} {
		for _, tc := range []struct {
			method, path string
			form         url.Values
			want         int
		}{
			{http.MethodPost, "/token", url.Values{"grant_type": {"authorization_code"}, "code": {"x"}, "client_id": {id}}, http.StatusUnauthorized},
			{http.MethodPost, "/revoke", url.Values{"token": {"x"}, "client_id": {id}}, http.StatusUnauthorized},
			{http.MethodGet, "/authorize", url.Values{"client_id": {id}, "redirect_uri": {"http://127.0.0.1/cb"}, "response_type": {"code"}}, http.StatusBadRequest},
		} {
			target, body := tc.path, tc.form.Encode()
			if tc.method == http.MethodGet {
				target, body = target+"?"+body, ""
			}
			req := httptest.NewRequest(tc.method, target, strings.NewReader(body))
			req.Host = "mcp.example.com"
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			rec := httptest.NewRecorder()
			r.s.Public.Handler.ServeHTTP(rec, req)
			if rec.Code != tc.want {
				t.Errorf("%s %s with %q: %d %s, want %d", tc.method, tc.path, id, rec.Code, rec.Body, tc.want)
			}
		}
	}
	if logs := r.logs.String(); strings.Contains(logs, `"level":"ERROR"`) {
		t.Errorf("an unknown client was logged as a failure:\n%s", logs)
	}
}
