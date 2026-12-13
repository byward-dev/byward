package server

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/mcpsession"
	"github.com/byward-dev/byward/internal/testutil/fakeupstream"
	"github.com/byward-dev/byward/internal/token"
)

// The access-token lifetime setting reaches the broker: a sign-in's token lasts it (#722).
func TestTheAccessTokenLifetimeSettingReachesTheBroker(t *testing.T) {
	e := newOBOEnvWith(t, "", []string{"BYWARD_ACCESS_TOKEN_LIFETIME=5m"})
	if got := e.signIn(t)["expires_in"]; got != float64(300) {
		t.Fatalf("expires_in %v, want 300", got)
	}
}

// An MCP session's binding lasts as long as a grant: the configured refresh-token lifetime, as
// TestALegacySessionIsBoundToTheUserWhoStartedIt checks for the default (#722).
func TestASessionBindingLastsTheConfiguredGrantLifetime(t *testing.T) {
	up := fakeupstream.New()
	up.Handler = func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set(mcpsession.Header, "upstream-session-1")
		w.WriteHeader(http.StatusOK)
	}
	t.Cleanup(up.Close)
	cfg, srv := bindingProxy(t, up.URL, twoUsers{"tok-alice": "tid:alice"}, "BYWARD_REFRESH_TOKEN_LIFETIME=168h", "BYWARD_REFRESH_TOKEN_IDLE_LIFETIME=168h")
	res, err := http.DefaultClient.Do(mcpRequest(context.Background(), srv, "tok-alice", `{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	id := strings.TrimPrefix(res.Header.Get(mcpsession.Header), mcpsession.Prefix)
	ring := keyRing(t, cfg)
	opensAt := func(at time.Time) error {
		b, _ := token.NewBox(ring, token.PurposeMCPSession, func() time.Time { return at })
		_, err := b.Open(id)
		return err
	}
	if err := opensAt(time.Now().Add(167 * time.Hour)); err != nil {
		t.Fatalf("the session ID does not open within 7 days: %v", err)
	}
	if opensAt(time.Now().Add(169*time.Hour)) == nil {
		t.Fatal("the session ID outlives the configured 7-day grant lifetime")
	}
}
