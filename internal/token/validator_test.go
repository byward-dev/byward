package token

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"testing/synctest"
	"time"

	"github.com/byward-dev/byward/internal/resource"
)

type denyFunc func(grantID, subject string, issuedAt time.Time) (bool, error)

func (f denyFunc) Denied(g, s string, iat time.Time) (bool, error) { return f(g, s, iat) }

var allowAll = denyFunc(func(string, string, time.Time) (bool, error) { return false, nil })

func newValidator(t *testing.T, s *Sealer, deny DenyList) *Validator {
	t.Helper()
	v, err := NewValidator(s, deny, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// Inside a synctest bubble time.Now starts at 2000-01-01 00:00:00 UTC and time.Sleep moves it
// instantly, so the edges below are exact.
func TestExpiryAndIssuedAtHonourTheLeeway(t *testing.T) {
	const leeway = 30 * time.Second // fixed by ADR-0014; not derived from the constant under test
	cases := []struct {
		name string
		iat  time.Duration // relative to now at seal time
		wait time.Duration // sleep before validating
		want error
	}{
		{"fresh", 0, 0, nil},
		{"at exp", 0, time.Hour, nil},
		{"at the end of the leeway", 0, time.Hour + leeway, nil},
		{"one second past the leeway", 0, time.Hour + leeway + time.Second, resource.ErrExpired},
		{"iat in the future within the leeway", leeway, 0, nil},
		{"iat in the future beyond the leeway", leeway + time.Second, 0, resource.ErrInvalid},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s := newSealer(t)
				iat := time.Now().Add(tc.iat)
				tok := mustSeal(t, s, Access, Claims{GrantID: "g", Subject: "u", IssuedAt: iat, ExpiresAt: time.Now().Add(time.Hour), ClientID: "c"})
				time.Sleep(tc.wait)
				id, err := newValidator(t, s, allowAll).Validate(context.Background(), tok)
				if !errors.Is(err, tc.want) {
					t.Fatalf("Validate = %v, want %v", err, tc.want)
				}
				if err == nil && (id.Subject != "u" || id.GrantID != "g") {
					t.Fatalf("subject %q, grant %q: want the token's (the grant leads On-Behalf-Of to the stored IdP tokens)", id.Subject, id.GrantID)
				}
			})
		})
	}
}

func TestEveryOtherFailureIsInvalid(t *testing.T) {
	s := newSealer(t)
	other := sealerFor(t, mustRing(t, keyDir(t, map[string]string{"k1": randomKey(t)})), resourceA)
	now := t0.Add(time.Minute)
	v, err := NewValidator(s, allowAll, nil, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]string{
		"garbage":              "nope",
		"code, not access":     mustSeal(t, s, Code, claims()),
		"refresh token":        func() string { tok, _ := NewRefreshToken(); return tok }(),
		"another key, same ID": mustSeal(t, other, Access, claims()),
	}
	for name, tok := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := v.Validate(context.Background(), tok); !errors.Is(err, resource.ErrInvalid) {
				t.Fatalf("Validate = %v, want resource.ErrInvalid", err)
			}
		})
	}
}

func TestDenyListIsConsultedAndFailsClosed(t *testing.T) {
	s := newSealer(t)
	tok := mustSeal(t, s, Access, claims())
	now := func() time.Time { return t0.Add(time.Minute) }
	cases := map[string]struct {
		deny DenyList
		want error
	}{
		"not denied": {allowAll, nil},
		"revoked":    {denyFunc(func(string, string, time.Time) (bool, error) { return true, nil }), resource.ErrInvalid},
		"stale list": {denyFunc(func(string, string, time.Time) (bool, error) { return false, errors.New("stale") }), resource.ErrInvalid},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			var gotGrant, gotSubject string
			var gotIAT time.Time
			spy := denyFunc(func(g, sub string, iat time.Time) (bool, error) {
				gotGrant, gotSubject, gotIAT = g, sub, iat
				return tc.deny.Denied(g, sub, iat)
			})
			v, err := NewValidator(s, spy, nil, now)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := v.Validate(context.Background(), tok); !errors.Is(err, tc.want) {
				t.Fatalf("Validate = %v, want %v", err, tc.want)
			}
			if c := claims(); gotGrant != c.GrantID || gotSubject != c.Subject || !gotIAT.Equal(c.IssuedAt) {
				t.Fatalf("deny list asked about (%q, %q, %v)", gotGrant, gotSubject, gotIAT)
			}
		})
	}
}

func TestNewValidatorNeedsASealerAndADenyList(t *testing.T) {
	if _, err := NewValidator(nil, allowAll, nil, nil); err == nil {
		t.Error("nil sealer accepted")
	}
	if _, err := NewValidator(newSealer(t), nil, nil, nil); err == nil {
		t.Error("nil deny list accepted")
	}
}

type clientDenyFunc func(id string) bool

func (f clientDenyFunc) DeniesClient(id string) bool { return f(id) }

// A token whose client ID the operator denied is refused at once, whatever its grant (#338); other
// clients' tokens, and every token when no client denylist is given, still pass.
func TestATokenOfADeniedClientIsInvalid(t *testing.T) {
	denyApp := clientDenyFunc(func(id string) bool { return id == "https://app.example/client.json" })
	for name, tc := range map[string]struct {
		clients  ClientDenylist
		clientID string
		want     error
	}{
		"denied client":      {clients: denyApp, clientID: "https://app.example/client.json", want: resource.ErrInvalid},
		"another client":     {clients: denyApp, clientID: "https://other.example/client.json"},
		"no client denylist": {clientID: "https://app.example/client.json"},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s := newSealer(t)
				tok := mustSeal(t, s, Access, Claims{GrantID: "g", Subject: "u", IssuedAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour), ClientID: tc.clientID})
				v, err := NewValidator(s, allowAll, tc.clients, nil)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := v.Validate(context.Background(), tok); !errors.Is(err, tc.want) {
					t.Fatalf("Validate = %v, want %v", err, tc.want)
				}
			})
		})
	}
}

// The identity's RefusedFrom is the moment Validate itself starts to refuse the token: a stream ended
// earlier would be opened again with the same token, and ended again.
func TestAnAccessTokenIsRefusedFromTheMomentItsIdentityNames(t *testing.T) {
	s := newSealer(t)
	tok := mustSeal(t, s, Access, claims())
	now := claims().IssuedAt
	v, err := NewValidator(s, allowAll, nil, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	id, err := v.Validate(context.Background(), tok)
	if err != nil {
		t.Fatal(err)
	}
	now = id.RefusedFrom.Add(-time.Nanosecond)
	if _, err := v.Validate(context.Background(), tok); err != nil {
		t.Errorf("just before RefusedFrom: %v, want it accepted", err)
	}
	now = id.RefusedFrom
	if _, err := v.Validate(context.Background(), tok); !errors.Is(err, resource.ErrExpired) {
		t.Errorf("at RefusedFrom: %v, want %v", err, resource.ErrExpired)
	}
}

// A valid access token's identity carries the user and every claim sealed in it, for the assertion
// and the identity headers.
func TestAValidAccessTokenGivesTheUserAndTheSealedClaims(t *testing.T) {
	s := newSealer(t)
	c := goldenClaims()
	v, err := NewValidator(s, allowAll, nil, func() time.Time { return c.IssuedAt })
	if err != nil {
		t.Fatal(err)
	}
	got, err := v.Validate(context.Background(), mustSeal(t, s, Access, c))
	if err != nil {
		t.Fatal(err)
	}
	if !got.ExpiresAt.Equal(c.ExpiresAt) { // the opened time is in the local zone, so not DeepEqual
		t.Errorf("ExpiresAt %v; want the token's expiry %v", got.ExpiresAt.UTC(), c.ExpiresAt.UTC())
	}
	if !got.IssuedAt.Equal(c.IssuedAt) { // what the deny list judges it by, again for a gateway's retry
		t.Errorf("IssuedAt %v; want the token's issue %v", got.IssuedAt.UTC(), c.IssuedAt.UTC())
	}
	if want := c.ExpiresAt.Add(Leeway + time.Nanosecond); !got.RefusedFrom.Equal(want) {
		t.Errorf("RefusedFrom %v; want %v, the first moment Validate refuses it", got.RefusedFrom.UTC(), want.UTC())
	}
	got.ExpiresAt, got.RefusedFrom, got.IssuedAt = time.Time{}, time.Time{}, time.Time{}
	want := resource.Identity{Subject: c.Subject, ClientID: c.ClientID, PrincipalType: resource.PrincipalUser, GrantID: c.GrantID, Claims: c.Claims}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Validate: %+v; want %+v", got, want)
	}
}
