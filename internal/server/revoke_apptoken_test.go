package server

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"testing/synctest"
	"time"

	"github.com/byward-dev/byward/internal/apptoken"
	"github.com/byward-dev/byward/internal/resource"
	"github.com/byward-dev/byward/internal/store"
	"github.com/byward-dev/byward/internal/testutil/fakeidp"
)

// oneShot closes each connection after its answer, so no connection's goroutine keeps a synctest
// bubble's clock from advancing.
type oneShot struct{ next http.RoundTripper }

func (o oneShot) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Close = true
	return o.next.RoundTrip(r)
}

// #1295: Entra sets an app-only token's lifetime, so one can outlive byward's own access tokens by far.
// An operator revocation refuses it for as long as byward would accept it, on the running proxy, with its
// collection and deny-list sync going, and on a replica started later. The token expires after byward's
// age bound, so the bound is what ends it, never the end of the revocation. A token the revocation does
// not cover passes meanwhile, so the refusal is the revocation's.
func TestAnOperatorRevocationOutlivesTheAppTokensItCutOff(t *testing.T) {
	app := fakeidp.NewGUID()
	fake := fakeidp.New(t, fakeidp.Entra, fakeidp.WithTenantID(fixtureTenant), fakeidp.WithClient(fakeidp.Client{ID: fixtureClientID}))
	orig := idpHTTPClient
	idpHTTPClient = &http.Client{Transport: oneShot{fake.Transport()}}
	t.Cleanup(func() { idpHTTPClient = orig })
	for name, revoke := range operatorRevocations(fixtureTenant + ":" + app) {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				cfg := loadConfig(t, "https://mcp.example.com/mcp", "BYWARD_APP_TOKENS=entra", "BYWARD_APP_ROLES=MCP.Invoke")
				running := freshReplica(t, cfg)
				// workUntil runs the proxy's background work for the minute before at: a collection, then
				// a sync every 5 s. A day of those syncs would take the test 15 s.
				workUntil := func(at time.Time) {
					time.Sleep(time.Until(at.Add(-time.Minute)))
					ctx, end := context.WithDeadline(context.Background(), at)
					defer end()
					running.background(ctx) // returns at the deadline
				}
				// The delegated token in TestAUsersEntraTokenIsRefusedAtTheMCPEndpoint is minted the same way.
				issue := func() string {
					now := time.Now()
					return fake.Mint(map[string]any{"iss": "https://login.microsoftonline.com/" + fixtureTenant + "/v2.0", "aud": fixtureClientID, "tid": fixtureTenant,
						"oid": app, "sub": app, "azp": app, "ver": "2.0", "idtyp": "app", "roles": []string{"MCP.Invoke"},
						"iat": now.Unix(), "nbf": now.Unix(), "exp": now.Add(2 * store.CutOffRetention).Unix()})
				}
				// reason is why a refuses tok, "" when it accepts it.
				reason := func(a *auth, tok string) string {
					t.Helper()
					_, err := a.app.Validate(context.Background(), tok)
					if err == nil {
						return ""
					}
					rej := (*resource.Rejection)(nil)
					if !errors.As(err, &rej) {
						t.Fatalf("validate: %v", err)
					}
					return rej.Event.Reason
				}

				covered, issued := issue(), time.Now()
				if r := reason(running, covered); r != "" {
					t.Fatalf("the token is refused before the revocation: %s", r)
				}
				revoke(t, cfg, discard)
				time.Sleep(time.Second)
				later := issue() // not covered
				for _, tc := range []struct {
					age   time.Duration
					want  string // of the covered token; "" is accepted
					later string // of the token issued after the revocation
				}{
					{time.Minute, apptoken.Revoked, ""},
					{store.GrantRevocationRetention + 2*time.Minute, apptoken.Revoked, ""},    // a grant's revocation is gone
					{store.AppTokenMaxAge - 10*time.Second, apptoken.Revoked, ""},             // near its last instant, with room for a retried JWKS fetch
					{store.CutOffRetention + 2*time.Minute, apptoken.TooOld, apptoken.TooOld}, // Collect has dropped the cut-off
				} {
					workUntil(issued.Add(tc.age))
					for who, a := range map[string]*auth{"the running proxy": running, "a replica started now": freshReplica(t, cfg)} {
						if r := reason(a, covered); r != tc.want {
							t.Fatalf("%s, %v after the token's issue: refusal %q, want %q (empty: accepted)", who, tc.age, r, tc.want)
						}
						if r := reason(a, later); r != tc.later {
							t.Fatalf("%s, %v after the token's issue: refusal %q of a token issued after the revocation, want %q (empty: accepted)", who, tc.age, r, tc.later)
						}
					}
				}
			})
		})
	}
}
