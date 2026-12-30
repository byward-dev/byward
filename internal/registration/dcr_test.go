package registration

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/byward-dev/byward/internal/store"
	"github.com/byward-dev/byward/internal/store/memory"
	"github.com/byward-dev/byward/internal/testutil/clientdocs"
	"github.com/byward-dev/byward/internal/testutil/memstore"
)

func newDCR(st store.Clients, now func() time.Time, max int) *DCRRegistry {
	return NewDCRRegistry(DCRConfig{Store: st, JTI: NewStoreJTICache(memory.New()), Now: now, Scopes: []string{"mcp", "offline_access"}, Max: max})
}

func response(t *testing.T, r *Registered) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(r.Response, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

// The registrations real clients send are accepted, echo every registered field (the TypeScript SDK
// rejects a response without redirect_uris) and resolve to an unverified client that may refresh.
// Cursor's cursor:// callback fails the redirect policy and is dropped (ADR-0009, amended).
func TestRealClientRegistrationsAreAccepted(t *testing.T) {
	for _, name := range clientdocs.Registrations {
		t.Run(name, func(t *testing.T) {
			fx := clientdocs.LoadRegistration(t, name)
			c := newClock()
			r := newDCR(memory.New(), c.Now, 0)
			reg, err := r.Register(context.Background(), fx.Body)
			if err != nil {
				t.Fatal(err)
			}
			resp := response(t, reg)
			var sent struct {
				RedirectURIs []string `json:"redirect_uris"`
			}
			_ = json.Unmarshal(fx.Body, &sent)
			kept := slices.DeleteFunc(slices.Clone(sent.RedirectURIs), func(u string) bool { return slices.Contains(fx.Dropped, u) })
			if !strings.HasPrefix(reg.ClientID, DCRIDPrefix) || resp["client_id"] != reg.ClientID || resp["client_secret"] != nil ||
				resp["client_id_issued_at"] != float64(c.Now().Unix()) || resp["token_endpoint_auth_method"] != "none" ||
				!slices.Equal(stringsOf(resp["redirect_uris"]), kept) || !slices.Equal(reg.Dropped, fx.Dropped) {
				t.Fatalf("response %v, dropped %v", resp, reg.Dropped)
			}
			cl, err := r.Client(context.Background(), reg.ClientID)
			if err != nil {
				t.Fatal(err)
			}
			if cl.Trust() != NotVerified || !cl.AllowsGrantType("refresh_token") || cl.RedirectAllowed(fx.Redirect) != nil {
				t.Fatalf("trust %v, refresh %v, redirect %v", cl.Trust(), cl.AllowsGrantType("refresh_token"), cl.RedirectAllowed(fx.Redirect))
			}
		})
	}
}

func stringsOf(v any) []string {
	var out []string
	for _, s := range v.([]any) {
		out = append(out, s.(string))
	}
	return out
}

func TestRegistrationsThatBreakTheRulesAreRefused(t *testing.T) {
	ok := `"client_name":"App","redirect_uris":["https://app.example/cb"]`
	for name, tc := range map[string]struct {
		body string
		want error
		text string
	}{
		"no redirect passes":        {`{"client_name":"App","redirect_uris":["myapp://cb","http://evil.example/cb"]}`, ErrInvalidRedirectURI, "no redirect URI passes"},
		"no redirects":              {`{"client_name":"App"}`, ErrInvalidRedirectURI, "between 1 and"},
		"too many redirects":        {tooManyRedirects(), ErrInvalidRedirectURI, "between 1 and 10"},
		"no name":                   {`{"redirect_uris":["https://app.example/cb"]}`, ErrInvalidClientMetadata, "client_name"},
		"a shared secret method":    {`{` + ok + `,"token_endpoint_auth_method":"client_secret_basic"}`, ErrInvalidClientMetadata, "shared secret"},
		"a client secret":           {`{` + ok + `,"client_secret":"s"}`, ErrInvalidClientMetadata, "client_secret"},
		"no code grant":             {`{` + ok + `,"grant_types":["client_credentials"]}`, ErrInvalidClientMetadata, "authorization_code"},
		"not JSON":                  {`client_name=App`, ErrInvalidClientMetadata, "not a JSON object"},
		"a JSON array":              {`[]`, ErrInvalidClientMetadata, "not a JSON object (array)"},
		"a field of the wrong type": {`{"client_name":"App","redirect_uris":"https://app.example/cb"}`, ErrInvalidClientMetadata, "redirect_uris: wrong JSON type (string)"},
		"private_key_jwt no keys":   {`{` + ok + `,"token_endpoint_auth_method":"private_key_jwt"}`, ErrInvalidClientMetadata, "jwks: required"},
		// The SSRF guard fetches only an https URL with a host, on port 443, so such a client could never
		// authenticate.
		"a jwks_uri with a port and no host": {`{` + ok + `,"token_endpoint_auth_method":"private_key_jwt","jwks_uri":"https://:443/jwks"}`, ErrInvalidClientMetadata, "jwks_uri: must be an https URL with a host, on port 443, without user information or a fragment"}, // #625
		"a jwks that is not an object":       {`{` + ok + `,"token_endpoint_auth_method":"private_key_jwt","jwks":[]}`, ErrInvalidClientMetadata, "jwks: idp: JWKS"},
		"a jwks_uri on another port":         {`{` + ok + `,"token_endpoint_auth_method":"private_key_jwt","jwks_uri":"https://app.example:8443/jwks"}`, ErrInvalidClientMetadata, "jwks_uri: must be an https URL with a host, on port 443, without user information or a fragment"},
	} {
		t.Run(name, func(t *testing.T) {
			st := memory.New()
			_, err := newDCR(st, newClock().Now, 0).Register(context.Background(), []byte(tc.body))
			if !errors.Is(err, tc.want) || !strings.Contains(err.Error(), tc.text) {
				t.Fatalf("err = %v, want %v containing %q", err, tc.want, tc.text)
			}
		})
	}
}

// The response says what was registered: an omitted method becomes none (no secret is ever
// issued), unknown scopes are dropped, and a method list (an OIDC field) is ignored.
func TestARegisteredClientIsPublicWithOnlySupportedScopesAndGrants(t *testing.T) {
	reg, err := newDCR(memory.New(), newClock().Now, 0).Register(context.Background(),
		[]byte(`{"client_name":"App","redirect_uris":["https://app.example/cb"],"scope":"mcp admin offline_access mcp","token_endpoint_auth_methods_supported":["private_key_jwt"]}`))
	if err != nil {
		t.Fatal(err)
	}
	resp := response(t, reg)
	if resp["token_endpoint_auth_method"] != "none" || resp["scope"] != "mcp offline_access" || !slices.Equal(stringsOf(resp["grant_types"]), []string{"authorization_code"}) ||
		!slices.Equal(stringsOf(resp["response_types"]), []string{"code"}) {
		t.Fatalf("response %v", resp)
	}
}

// A DCR client never gets the jwt-bearer grant, even when it asks: its random client ID cannot be
// named in an ID-JAG in advance (ADR-0034 §4). The response leaves the grant out, the client
// registered cannot redeem one, and neither can a stored registration that lists it.
func TestARegisteredClientNeverGetsTheJWTBearerGrant(t *testing.T) {
	clock := newClock()
	st := memory.New()
	r := newDCR(st, clock.Now, 0)
	reg, err := r.Register(context.Background(),
		[]byte(`{"client_name":"App","redirect_uris":["https://app.example/cb"],"grant_types":["authorization_code","`+GrantJWTBearer+`"]}`))
	if err != nil {
		t.Fatal(err)
	}
	resp := response(t, reg)
	if !slices.Equal(stringsOf(resp["grant_types"]), []string{"authorization_code"}) {
		t.Fatalf("grant_types %v, want [authorization_code]", resp["grant_types"])
	}
	c, err := r.Client(context.Background(), resp["client_id"].(string))
	if err != nil {
		t.Fatal(err)
	}
	if c.AllowsGrantType(GrantJWTBearer) {
		t.Fatal("a DCR client may use the jwt-bearer grant")
	}

	stored := store.Client{ID: storedID, CreatedAt: clock.Now().Add(-time.Hour), ExpiresAt: clock.Now().Add(time.Hour),
		Metadata: []byte(`{"client_name":"App","redirect_uris":["https://app.example/cb"],"grant_types":["authorization_code","` + GrantJWTBearer + `"]}`)}
	if _, err := st.CreateClient(context.Background(), stored, 10); err != nil {
		t.Fatal(err)
	}
	c, err = r.Client(context.Background(), stored.ID)
	if err != nil {
		t.Fatal(err)
	}
	if c.AllowsGrantType(GrantJWTBearer) {
		t.Fatal("a stored DCR registration listing the jwt-bearer grant may use it")
	}
}

// At the cap, a registration never used makes room for a new one; once every one is in use, a new one
// is refused as full (#1302).
func TestRegistrationsAreCapped(t *testing.T) {
	c := newClock()
	st := memory.New()
	r := newDCR(st, c.Now, 1)
	body := []byte(`{"client_name":"App","redirect_uris":["https://app.example/cb"]}`)
	unused, err := r.Register(context.Background(), body)
	if err != nil {
		t.Fatal(err)
	}
	used, err := r.Register(context.Background(), body)
	if err != nil {
		t.Fatalf("a registration while an unused one holds the last place: %v", err)
	}
	if _, err := r.Client(context.Background(), unused.ClientID); !errors.Is(err, ErrUnknownClient) {
		t.Fatalf("the unused registration: err = %v, want ErrUnknownClient", err)
	}
	if err := st.UseClient(context.Background(), used.ClientID, c.Now(), c.Now(), 0); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Register(context.Background(), body); !errors.Is(err, ErrRegistrationsFull) {
		t.Fatalf("a registration while one in use holds the last place: err = %v, want ErrRegistrationsFull", err)
	}
	if _, err := r.Client(context.Background(), used.ClientID); err != nil {
		t.Fatalf("the registration in use: %v", err)
	}
}

// keyedRegistration is a private_key_jwt registration with the given member for its keys.
func keyedRegistration(keys string) []byte {
	return []byte(`{"client_name":"App","redirect_uris":["https://app.example/cb"],"token_endpoint_auth_method":"private_key_jwt",` + keys + `}`)
}

// jwksOf is a jwks member of n copies of a public key, padded to size bytes when that is not 0.
func jwksOf(t *testing.T, n, size int) string {
	t.Helper()
	one := publicJWKS(t, newAuthEnv(t).cert)
	key := strings.TrimSuffix(strings.TrimPrefix(one, `{"keys":[`), `]}`)
	set := `{"keys":[` + strings.TrimSuffix(strings.Repeat(key+",", n), ",") + `]`
	if size > 0 {
		set += `,"pad":"` + strings.Repeat("x", size-len(set)-len(`,"pad":""}`)) + `"`
	}
	return `"jwks":` + set + "}"
}

// A new registration's keys are bounded, as its other fields are (#1302): at the limit it is stored,
// one past it is refused with the field and the limit.
func TestARegistrationsKeysAreBounded(t *testing.T) {
	uri := func(n int) string {
		const head = "https://app.example/"
		return `"jwks_uri":"` + head + strings.Repeat("k", n-len(head)) + `"`
	}
	unread := `"jwks":{"keys":[` + strings.Repeat(`{"kty":"new"},`, MaxJWKSKeys) + strings.TrimPrefix(jwksOf(t, 1, 0), `"jwks":{"keys":[`)
	for name, tc := range map[string]struct {
		keys string
		want string // the refusal; empty when accepted
	}{
		"a jwks_uri at the limit":              {keys: uri(512)},
		"a jwks_uri over it":                   {keys: uri(513), want: "jwks_uri: longer than 512 characters"},
		"a jwks at the limit":                  {keys: jwksOf(t, 1, 16<<10)},
		"a jwks over it":                       {keys: jwksOf(t, 1, 16<<10+1), want: "jwks: larger than 16384 bytes"},
		"as many keys as allowed":              {keys: jwksOf(t, 10, 0)},
		"one key more":                         {keys: jwksOf(t, 11, 0), want: "jwks: more than 10 keys"},
		"one key more, ten of an unknown type": {keys: unread, want: "jwks: more than 10 keys"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := newDCR(memory.New(), newClock().Now, 0).Register(context.Background(), keyedRegistration(tc.keys))
			if tc.want == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if !errors.Is(err, ErrInvalidClientMetadata) || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want ErrInvalidClientMetadata with %q", err, tc.want)
			}
		})
	}
}

// The limits hold for new registrations only: one stored before them still resolves.
func TestAStoredRegistrationOverTheKeyLimitsStillResolves(t *testing.T) {
	for name, keys := range map[string]string{
		"a jwks":     jwksOf(t, MaxJWKSKeys+1, MaxRegistrationLen+1),
		"a jwks_uri": `"jwks_uri":"https://app.example/` + strings.Repeat("k", MaxJWKSURILen) + `"`,
	} {
		t.Run(name, func(t *testing.T) {
			c, st := newClock(), memory.New()
			rec := store.Client{ID: storedID, Metadata: keyedRegistration(keys), CreatedAt: c.Now().Add(-time.Hour), ExpiresAt: c.Now().Add(time.Hour)}
			if _, err := st.CreateClient(context.Background(), rec, 10); err != nil {
				t.Fatal(err)
			}
			if _, err := newDCR(st, c.Now, 0).Client(context.Background(), rec.ID); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// Every field at its limit, filled with characters that take more bytes in JSON, stores at most
// MaxRegistrationLen, the maximum the docs state. A jwks that would take it past that is refused.
func TestTheLargestRegistrationIsWithinItsStatedSize(t *testing.T) {
	for name, fill := range map[string]struct {
		text, inJWKS string // inJWKS as the jwks sent has it, in a JSON string
		refused      bool
	}{
		"&":                        {text: "&", inJWKS: "&"},
		"quotes":                   {text: `"`, inJWKS: `\"`},
		"line separators":          {text: "&", inJWKS: "\u2028", refused: true}, // each takes twice its bytes
		"bytes that are not UTF-8": {text: "\ufffd", inJWKS: "\xff"},             // text of such bytes is decoded to U+FFFD before its length counts
	} {
		t.Run(name, func(t *testing.T) {
			full := func(head string, n int) string {
				return head + strings.Repeat(fill.text, (n-len(head)-1)/len(fill.text)) + "z"
			}
			quote := func(v any) string {
				b, err := json.Marshal(v)
				if err != nil {
					t.Fatal(err)
				}
				return string(b)
			}
			var uris []string
			for i := range MaxRedirectURIs {
				uris = append(uris, full(fmt.Sprintf("https://app.example/?%d", i), MaxRedirectURILen))
			}
			jwks := jwksOf(t, 1, 0)
			jwks = jwks[:len(jwks)-1] + `,"pad":"`
			jwks += strings.Repeat(fill.inJWKS, (MaxJWKSLen+len(`"jwks":`)-len(jwks)-len(`"}`))/len(fill.inJWKS)) + `"}`
			body := `{"client_name":` + quote(full("A", MaxClientNameLen)) + `,"redirect_uris":` + quote(uris) +
				`,"grant_types":["authorization_code","refresh_token"],"scope":"mcp offline_access","token_endpoint_auth_method":"private_key_jwt",` + jwks + `}`
			reg, err := newDCR(memory.New(), newClock().Now, 0).Register(context.Background(), []byte(body))
			if fill.refused {
				if !errors.Is(err, ErrInvalidClientMetadata) || !strings.Contains(err.Error(), "jwks: the registration takes more than 28672 bytes") {
					t.Fatalf("err = %v, want the registration refused for its size", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			t.Logf("%d bytes stored", len(reg.Response))
			if len(reg.Dropped) > 0 || len(reg.Response) < 20000 || len(reg.Response) > MaxRegistrationLen {
				t.Fatalf("a registration stores %d bytes, %d redirect URIs dropped; want at least 20000, at most MaxRegistrationLen (%d), and none", len(reg.Response), len(reg.Dropped), MaxRegistrationLen)
			}
		})
	}
}

// A store that fails: registrations and lookups are temporarily unavailable, never refused.
func brokenClients() *memstore.Store {
	s := memstore.New()
	s.Fail(errors.New("disk I/O error"), "CreateClient", "Client")
	return s
}

// storedID is a client ID of the form the registry issues.
const storedID = DCRIDPrefix + "c3RvcmVkLWNsaWVudC0wMQ"

// An ID the registry can't have issued is an unknown client, with nothing asked of the store: PostgreSQL refuses a
// NUL or a byte that is not UTF-8, which would read as a store outage (#1321). A static or CIMD client's ID is one.
func TestAnIDTheRegistryNeverIssuedIsUnknownWithoutAStoreRead(t *testing.T) {
	r := newDCR(brokenClients(), newClock().Now, 0)
	for _, id := range []string{"static-app", cimdID, "", DCRIDPrefix, DCRIDPrefix + "\x00", DCRIDPrefix + "\xff", DCRIDPrefix + "unknown", storedID[1:], storedID + "A",
		storedID[:len(storedID)-1], storedID[:len(storedID)-1] + "R", storedID + "==", storedID + "\n", "x" + storedID} {
		if _, err := r.Client(context.Background(), id); err != ErrUnknownClient {
			t.Errorf("%q: %v, want the plain ErrUnknownClient without a store call", id, err)
		}
	}
}

// A client registered with any release still resolves after an upgrade: v0.1.0 to v0.9.1 all issued dcr- and 22
// characters of unpadded base64url, as here, whose alphabet has - and _.
func TestAClientIDOfAnEarlierReleaseStillResolves(t *testing.T) {
	c, st := newClock(), memory.New()
	rec := store.Client{ID: "dcr--_0aZ9bY8cX7dW6eV5fU4g", Metadata: []byte(`{"client_name":"App","redirect_uris":["https://app.example/cb"]}`), CreatedAt: c.Now().Add(-time.Hour), ExpiresAt: c.Now().Add(time.Hour)}
	if err := st.CreateClient(context.Background(), rec, 10); err != nil {
		t.Fatal(err)
	}
	if _, err := newDCR(st, c.Now, 0).Client(context.Background(), rec.ID); err != nil {
		t.Fatal(err)
	}
}

// A store failure is a store outage (ErrStoreUnavailable): never a refusal of the client, and never
// the CIMD "metadata could not be fetched" (ErrUnavailable), which the broker answers differently.
func TestAStoreFailureIsAStoreOutageNotARefusal(t *testing.T) {
	r := newDCR(brokenClients(), newClock().Now, 0)
	_, regErr := r.Register(context.Background(), []byte(`{"client_name":"App","redirect_uris":["https://app.example/cb"]}`))
	_, lookupErr := r.Client(context.Background(), storedID)
	for name, err := range map[string]error{"register": regErr, "lookup": lookupErr} {
		if !errors.Is(err, ErrStoreUnavailable) || errors.Is(err, ErrUnavailable) || errors.Is(err, ErrUnknownClient) {
			t.Errorf("%s: %v, want ErrStoreUnavailable only", name, err)
		}
	}
}

// With the synctest clock: a registration expires DCRLifetime after its last use, renews when used
// (about once a day, not on every use), and an expired one is unknown, not refused; one never used
// is collected after a day.
func TestRegistrationsSlideAndExpire(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		st := memory.New()
		r := newDCR(st, time.Now, 0)
		ctx := context.Background()
		body := []byte(`{"client_name":"App","redirect_uris":["https://app.example/cb"]}`)
		used, err := r.Register(ctx, body)
		if err != nil {
			t.Fatal(err)
		}
		unused, _ := r.Register(ctx, body)
		use := func() {
			t.Helper()
			cl, err := r.Client(ctx, used.ClientID)
			if err != nil {
				t.Fatalf("registration in use: %v", err)
			}
			u, ok := cl.(interface {
				RecordUse(context.Context, time.Time) error
			})
			if !ok {
				t.Fatal("a DCR client does not record its use")
			}
			if err := u.RecordUse(ctx, time.Now()); err != nil {
				t.Fatal(err)
			}
		}
		expires := func() time.Time {
			t.Helper()
			c, err := st.Client(ctx, used.ClientID)
			if err != nil {
				t.Fatal(err)
			}
			return c.ExpiresAt
		}
		use()
		// Used again within DCRRenewal: no store write, the expiry stays.
		first := expires()
		time.Sleep(DCRRenewal - time.Second)
		use()
		if got := expires(); !got.Equal(first) {
			t.Fatalf("expiry moved from %v to %v on a use within DCRRenewal", first, got)
		}

		time.Sleep(store.UnusedClientLifetime)
		if err := st.Collect(ctx, time.Now()); err != nil {
			t.Fatal(err)
		}
		if _, err := r.Client(ctx, unused.ClientID); !errors.Is(err, ErrUnknownClient) {
			t.Fatalf("never-used registration after a day: %v", err)
		}
		if _, err := r.Client(ctx, used.ClientID); err != nil {
			t.Fatalf("used registration after a day: %v", err)
		}

		// Use it every 60 days: it never expires, and each use renews it.
		for range 3 {
			time.Sleep(60 * 24 * time.Hour)
			use()
			if got, want := expires(), time.Now().Add(DCRLifetime); !got.Equal(want) {
				t.Fatalf("expiry after a use = %v, want %v", got, want)
			}
		}
		// Left alone for DCRLifetime, it expires: unknown, never a refused document.
		time.Sleep(DCRLifetime)
		_, err = r.Client(ctx, used.ClientID)
		if !errors.Is(err, ErrUnknownClient) || errors.Is(err, ErrMetadataRefused) {
			t.Fatalf("expired registration: %v", err)
		}
	})
}

// One redirect URI returning to a denied host refuses the whole registration: unlike a URI that
// fails the policy, it is not dropped. The reason names the URI without its query.
func TestADeniedRedirectHostRefusesTheWholeRegistration(t *testing.T) {
	deny, _ := NewDenylist([]string{"app.example"})
	c := newClock()
	r := NewDCRRegistry(DCRConfig{Store: memory.New(), JTI: NewStoreJTICache(memory.New()), Now: c.Now, Deny: deny})
	_, err := r.Register(context.Background(), []byte(`{"client_name":"App","redirect_uris":["https://ok.example/cb","https://app.example/cb?code=leak"]}`))
	if !errors.Is(err, ErrInvalidRedirectURI) || !strings.Contains(err.Error(), "https://app.example/cb returns to a host on the operator's denylist") || strings.Contains(err.Error(), "leak") {
		t.Fatalf("err = %v", err)
	}
}

// A stored registration that no longer reads or no longer passes the rules, or that expires right
// now, is unknown: the client registers again. It is never ErrMetadataRefused, which would revoke.
func TestAStoredRegistrationThatCannotBeUsedIsUnknown(t *testing.T) {
	c := newClock()
	for name, rec := range map[string]store.Client{
		"unreadable":       {Metadata: []byte("{"), ExpiresAt: c.Now().Add(time.Hour)},
		"no longer valid":  {Metadata: []byte(`{"client_name":"App","redirect_uris":["myapp://cb"]}`), ExpiresAt: c.Now().Add(time.Hour)},
		"expiring exactly": {Metadata: []byte(`{"client_name":"App","redirect_uris":["https://app.example/cb"]}`), ExpiresAt: c.Now()},
	} {
		t.Run(name, func(t *testing.T) {
			st := memory.New()
			rec.ID, rec.CreatedAt = storedID, c.Now().Add(-time.Hour)
			if _, err := st.CreateClient(context.Background(), rec, 10); err != nil {
				t.Fatal(err)
			}
			_, err := newDCR(st, c.Now, 0).Client(context.Background(), rec.ID)
			if !errors.Is(err, ErrUnknownClient) || errors.Is(err, ErrMetadataRefused) {
				t.Fatalf("err = %v, want unknown and never refused", err)
			}
		})
	}
}

// A stored registration whose redirect URI today's rules refuse is unknown, and the error, which the
// broker logs (grantScopes), shows that URI as logs may: scheme, host and path, never its user
// information or query (security invariant 2, #462). Before, the refused URI was quoted whole.
func TestAStoredRegistrationsLookupErrorShowsItsRefusedRedirectURIWithoutItsUserInformationOrQuery(t *testing.T) {
	c := newClock()
	const refused = "alice:pa55word@" // user information, which today's rules refuse
	for _, tc := range []struct {
		name string
		uris []string
		want string // the error's text for the refused URI
	}{
		{"https", []string{"https://" + refused + "app.example/cb?code=s3cret"}, "redirect_uris[0]: redirect URI https://app.example/cb rejected"},
		{"a custom scheme", []string{"myapp://" + refused + "cb/done?code=s3cret"}, "redirect_uris[0]: redirect URI myapp://cb/done rejected"},
		{"the second of two", []string{"https://app.example/ok", "https://" + refused + "app.example/cb?code=s3cret"}, "redirect_uris[1]: redirect URI https://app.example/cb rejected"},
		{"the first of two", []string{"https://" + refused + "app.example/cb?code=s3cret", "https://app.example/ok"}, "redirect_uris[0]: redirect URI https://app.example/cb rejected"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			meta, err := json.Marshal(map[string]any{"client_name": "App", "redirect_uris": tc.uris})
			if err != nil {
				t.Fatal(err)
			}
			st := memory.New()
			rec := store.Client{ID: storedID, Metadata: meta, CreatedAt: c.Now().Add(-time.Hour), ExpiresAt: c.Now().Add(time.Hour)}
			if _, err := st.CreateClient(context.Background(), rec, 10); err != nil {
				t.Fatal(err)
			}
			_, err = newDCR(st, c.Now, 0).Client(context.Background(), rec.ID)
			if !errors.Is(err, ErrUnknownClient) || !strings.Contains(err.Error(), "stored registration: "+tc.want) {
				t.Fatalf("err = %v; want unknown, with %q", err, tc.want)
			}
			for _, secret := range []string{"alice", "pa55word", "s3cret", "code="} {
				if strings.Contains(err.Error(), secret) {
					t.Fatalf("err = %v; it quotes %q", err, secret)
				}
			}
		})
	}
}

// A client registering inline keys gets them back in the response, and after a lookup its
// assertions signed with the matching key authenticate it.
func TestAClientWithInlineKeysAuthenticatesWithThem(t *testing.T) {
	e := newAuthEnv(t)
	r := newDCR(memory.New(), func() time.Time { return now }, 0)
	reg, err := r.Register(context.Background(), []byte(`{"client_name":"App","redirect_uris":["https://app.example/cb"],"token_endpoint_auth_method":"private_key_jwt","jwks":`+
		publicJWKS(t, e.cert)+`}`))
	if err != nil {
		t.Fatal(err)
	}
	if resp := response(t, reg); resp["jwks"] == nil || resp["token_endpoint_auth_method"] != "private_key_jwt" {
		t.Fatalf("response %v, want the registered keys and method", resp)
	}
	if err := e.authAs(t, r, reg.ClientID, e.cert, now); err != nil {
		t.Fatalf("assertion signed with the registered key: %v", err)
	}
}

// tooManyRedirects is a registration with one redirect URI more than the limit.
func tooManyRedirects() string {
	uris := make([]string, MaxRedirectURIs+1)
	for i := range uris {
		uris[i] = fmt.Sprintf("%q", fmt.Sprintf("https://a.example/%d", i))
	}
	return `{"client_name":"App","redirect_uris":[` + strings.Join(uris, ",") + `]}`
}

// A client_id in the request never becomes the client's ID: the broker issues one, so nobody can
// register under a static, CIMD or chosen dcr- ID.
func TestARequestedClientIDIsIgnored(t *testing.T) {
	r := newDCR(memory.New(), newClock().Now, 0)
	for _, asked := range []string{"https://evil.example/client.json", "static-app", DCRIDPrefix + "mine"} {
		reg, err := r.Register(context.Background(), []byte(`{"client_id":"`+asked+`","client_name":"App","redirect_uris":["https://app.example/cb"]}`))
		if err != nil {
			t.Fatal(err)
		}
		if reg.ClientID == asked || !strings.HasPrefix(reg.ClientID, DCRIDPrefix) || response(t, reg)["client_id"] != reg.ClientID {
			t.Fatalf("asked for %q, got %q (response %v)", asked, reg.ClientID, response(t, reg))
		}
	}
}

// capSpy records the cap the registry passes to the store.
type capSpy struct {
	store.Clients
	max int
}

func (c *capSpy) CreateClient(ctx context.Context, cl store.Client, max int) ([]string, error) {
	c.max = max
	return c.Clients.CreateClient(ctx, cl, max)
}

// Without a configured cap, registrations are capped at MaxDCRClients, never unlimited.
func TestTheDefaultCapIsMaxDCRClients(t *testing.T) {
	spy := &capSpy{Clients: memory.New()}
	if _, err := newDCR(spy, newClock().Now, 0).Register(context.Background(), []byte(`{"client_name":"App","redirect_uris":["https://app.example/cb"]}`)); err != nil {
		t.Fatal(err)
	}
	if spy.max != 10000 { // the cap the docs state
		t.Fatalf("cap passed to the store = %d, want 10000", spy.max)
	}
}

// Redirect URIs that pass are registered once each; the others, and repeats, are reported as dropped
// without their query, fragment or user information, so the broker can log them.
func TestRedirectsAreKeptOrReportedAsDropped(t *testing.T) {
	for name, tc := range map[string]struct {
		uris                string
		registered, dropped []string
	}{
		"query, fragment and userinfo stripped": {`"myapp://cb?secret=s3cr3t#f","com.example.app:/cb?x=1","http://u:s3cr3t@evil.example/cb","https://app.example/cb"`,
			[]string{"https://app.example/cb"}, []string{"myapp://cb", "com.example.app:/cb", "http://evil.example/cb"}},
		"a repeat registered once": {`"https://app.example/cb","https://app.example/cb"`, []string{"https://app.example/cb"}, []string{"https://app.example/cb"}},
	} {
		t.Run(name, func(t *testing.T) {
			reg, err := newDCR(memory.New(), newClock().Now, 0).Register(context.Background(), []byte(`{"client_name":"App","redirect_uris":[`+tc.uris+`]}`))
			if err != nil {
				t.Fatal(err)
			}
			if got := stringsOf(response(t, reg)["redirect_uris"]); !slices.Equal(got, tc.registered) || !slices.Equal(reg.Dropped, tc.dropped) {
				t.Fatalf("registered %q, dropped %q; want %q, %q", got, reg.Dropped, tc.registered, tc.dropped)
			}
		})
	}
}
