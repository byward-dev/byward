package server

import (
	"context"
	"errors"
	"net/http"
	"os"
	"testing"
	"testing/synctest"
	"time"

	"github.com/byward-dev/byward/internal/apptoken"
	"github.com/byward-dev/byward/internal/config"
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
	const app = "33333333-3333-4333-8333-333333333333"
	fake := fakeidp.New(t, fakeidp.Entra, fakeidp.WithTenantID(fixtureTenant), fakeidp.WithClient(fakeidp.Client{ID: fixtureClientID}))
	orig := idpHTTPClient
	idpHTTPClient = &http.Client{Transport: oneShot{fake.Transport()}}
	t.Cleanup(func() { idpHTTPClient = orig })
	for name, revoke := range map[string]func(cfg *config.Config) error{
		"revoke-user": func(cfg *config.Config) error {
			_, _, err := RevokeUser(context.Background(), cfg, discard, fixtureTenant+":"+app)
			return err
		},
		"revoke-all": func(cfg *config.Config) error {
			_, err := RevokeAll(context.Background(), cfg, discard)
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				cfg, _, err := config.Load(nil, append(authEnv(t), "BYWARD_PUBLIC_URL=https://mcp.example.com/mcp", "BYWARD_UPSTREAM_URL=http://u/mcp",
					"BYWARD_APP_TOKENS=entra", "BYWARD_APP_ROLES=MCP.Invoke"), os.ReadFile)
				if err != nil {
					t.Fatal(err)
				}
				running, err := buildAuth(context.Background(), cfg, discard, Observability{})
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() {
					if err := running.closeStore(); err != nil {
						t.Error(err)
					}
				})
				// workUntil runs the proxy's background work for the minute before at: a collection, then
				// a sync every 5 s. A day of those syncs would take the test 15 s.
				workUntil := func(at time.Time) {
					time.Sleep(time.Until(at.Add(-time.Minute)))
					ctx, end := context.WithCancel(context.Background())
					done := make(chan struct{})
					go func() { defer close(done); running.background(ctx) }()
					time.Sleep(time.Until(at))
					end()
					<-done
				}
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
				if err := revoke(cfg); err != nil {
					t.Fatal(err)
				}
				time.Sleep(time.Second)
				later := issue() // not covered
				for _, tc := range []struct {
					age  time.Duration
					want string
				}{
					{time.Minute, apptoken.Revoked},
					{store.GrantRevocationRetention + 2*time.Minute, apptoken.Revoked}, // a grant's revocation is gone
					{store.AppTokenMaxAge - time.Second, apptoken.Revoked},             // the last second byward would accept it
					{store.CutOffRetention + 2*time.Minute, apptoken.TooOld},           // the cut-off is gone
				} {
					workUntil(issued.Add(tc.age))
					for who, a := range map[string]*auth{"the running proxy": running, "a replica started now": freshReplica(t, cfg)} {
						if r := reason(a, covered); r != tc.want {
							t.Fatalf("%s, %v after the token's issue: refused as %q, want %q", who, tc.age, r, tc.want)
						}
						if r := reason(a, later); tc.want == apptoken.Revoked && r != "" {
							t.Fatalf("%s, %v after the token's issue: a token issued after the revocation is refused as %s", who, tc.age, r)
						}
					}
				}
			})
		})
	}
}
