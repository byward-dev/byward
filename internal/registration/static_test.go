package registration

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"unicode"

	"github.com/go-jose/go-jose/v4"

	"github.com/byward-dev/byward/internal/store/memory"
	"github.com/byward-dev/byward/internal/testutil/fakeidp"
)

const goodSecret = "0123456789abcdef0123456789abcdef+%/:secret"

// files is a readFile over an in-memory map.
type files map[string]string

func (f files) read(p string) ([]byte, error) {
	s, ok := f[p]
	if !ok {
		return nil, &fs.PathError{Op: "open", Path: p, Err: fs.ErrNotExist} // as os.ReadFile, whose path LoadStatic removes
	}
	return []byte(s), nil
}

func publicJWKS(t testing.TB, keys ...*fakeidp.Certificate) string {
	t.Helper()
	var set jose.JSONWebKeySet
	for i, c := range keys {
		set.Keys = append(set.Keys, jose.JSONWebKey{Key: &c.Key.PublicKey, KeyID: fmt.Sprintf("k%d", i), Use: "sig", Algorithm: "PS256"})
	}
	b, err := json.Marshal(set)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func load(t *testing.T, fs files) (Registry, error) {
	t.Helper()
	return LoadStatic("/etc/mcp/clients.json", fs.read, NewStoreJTICache(memory.New()))
}

func TestLoadStaticAllMethods(t *testing.T) {
	cert := fakeidp.NewCertificate(t)
	fs := files{
		"/etc/mcp/clients.json": `{"clients":[
			{"client_id":"cli","client_name":"CLI","token_endpoint_auth_method":"none","redirect_uris":["http://127.0.0.1/callback"]},
			{"client_id":"basic","token_endpoint_auth_method":"client_secret_basic","redirect_uris":["https://app.example/cb"],"client_secret_file":"secrets/basic"},
			{"client_id":"post","token_endpoint_auth_method":"client_secret_post","redirect_uris":["https://app.example/cb"],"client_secret_file":"/run/secrets/post"},
			{"client_id":"jwt","token_endpoint_auth_method":"private_key_jwt","redirect_uris":["https://app.example/cb"],"jwks":` + publicJWKS(t, cert) + `},
			{"client_id":"jwtfile","token_endpoint_auth_method":"private_key_jwt","redirect_uris":["https://app.example/cb"],"jwks_file":"jwks.json"}
		]}`,
		"/etc/mcp/secrets/basic": goodSecret + "\n",
		"/run/secrets/post":      goodSecret,
		"/etc/mcp/jwks.json":     publicJWKS(t, cert),
	}
	reg, err := load(t, fs)
	if err != nil {
		t.Fatal(err)
	}
	secret := []AuthMethod{ClientSecretBasic, ClientSecretPost} // either way of sending it (RFC 6749 §2.3.1)
	for id, methods := range map[string][]AuthMethod{"cli": {None}, "basic": secret, "post": secret, "jwt": {PrivateKeyJWT}, "jwtfile": {PrivateKeyJWT}} {
		c, err := reg.Client(context.Background(), id)
		if err != nil {
			t.Fatalf("%s: %v", id, err)
		}
		if m := c.AuthMethods(); !slices.Equal(m, methods) || c.Trust() != Verified || c.ID() != id {
			t.Errorf("%s: method %s trust %s", id, c.AuthMethods(), c.Trust())
		}
	}
	if c, _ := reg.Client(context.Background(), "cli"); c.Name() != "CLI" {
		t.Errorf("name = %q", c.Name())
	}
	if c, _ := reg.Client(context.Background(), "post"); c.Name() != "post" {
		t.Errorf("default name = %q", c.Name())
	}
	if _, err := reg.Client(context.Background(), "nope"); !errors.Is(err, ErrUnknownClient) {
		t.Errorf("unknown client: %v", err)
	}
	if c, _ := reg.Client(context.Background(), "basic"); strings.Contains(fmt.Sprintf("%v %+v %#v %s %d %x %q", c, c, c, c, c, c, c), goodSecret) {
		t.Error("client formats its secret")
	}
}

// The static clients file takes comments and trailing commas (ADR-0036 §9), and a client's fields
// are read as they would be without them.
func TestAStaticClientsFileTakesCommentsAndTrailingCommas(t *testing.T) {
	reg, err := load(t, files{"/etc/mcp/clients.json": `{
		// the CLI, from the operator's laptop
		"clients": [
			{"client_id": "cli", /* shown on consent */ "client_name": "CLI", "token_endpoint_auth_method": "none",
			 "redirect_uris": ["http://127.0.0.1/callback",],},
		],
	}`})
	if err != nil {
		t.Fatal(err)
	}
	c, err := reg.Client(context.Background(), "cli")
	if err != nil {
		t.Fatal(err)
	}
	if c.Name() != "CLI" || !slices.Equal(c.AuthMethods(), []AuthMethod{None}) {
		t.Errorf("name %q methods %v", c.Name(), c.AuthMethods())
	}
}

// The broker advertises the secret methods only when a static client authenticates with a secret
// (ADR-0008 §1, amended for #804): a client with none or private_key_jwt, or no file, adds nothing.
func TestOnlyAStaticClientWithASecretCountsAsASecretClient(t *testing.T) {
	cert := fakeidp.NewCertificate(t)
	entry := map[string]string{
		"none":      `{"client_id":"cli","token_endpoint_auth_method":"none","redirect_uris":["http://127.0.0.1/callback"]}`,
		"jwt":       `{"client_id":"jwt","token_endpoint_auth_method":"private_key_jwt","redirect_uris":["https://app.example/cb"],"jwks":` + publicJWKS(t, cert) + `}`,
		"basic":     `{"client_id":"basic","token_endpoint_auth_method":"client_secret_basic","redirect_uris":["https://app.example/cb"],"client_secret_file":"secret"}`,
		"post":      `{"client_id":"post","token_endpoint_auth_method":"client_secret_post","redirect_uris":["https://app.example/cb"],"client_secret_file":"secret"}`,
		"jwtbearer": `{"client_id":"jag","token_endpoint_auth_method":"client_secret_basic","grant_types":["urn:ietf:params:oauth:grant-type:jwt-bearer"],"client_secret_file":"secret"}`,
	}
	for name, c := range map[string]struct {
		entries []string
		want    bool
	}{
		"no file":                          {nil, false},
		"a public client":                  {[]string{"none"}, false},
		"a private_key_jwt client":         {[]string{"jwt"}, false},
		"public and private_key_jwt":       {[]string{"none", "jwt"}, false},
		"a client_secret_basic client":     {[]string{"basic"}, true},
		"a client_secret_post client":      {[]string{"post"}, true},
		"a secret client among others":     {[]string{"none", "jwt", "post"}, true},
		"a secret client for ID-JAGs only": {[]string{"jwtbearer"}, true},
	} {
		t.Run(name, func(t *testing.T) {
			fs := files{"/etc/mcp/secret": goodSecret}
			if c.entries != nil {
				var es []string
				for _, e := range c.entries {
					es = append(es, entry[e])
				}
				fs["/etc/mcp/clients.json"] = `{"clients":[` + strings.Join(es, ",") + `]}`
			}
			reg, err := LoadStatic("/etc/mcp/clients.json", fs.read, NewStoreJTICache(memory.New()), AllowMissingFile())
			if err != nil {
				t.Fatal(err)
			}
			if got := reg.HasSecretClient(); got != c.want {
				t.Errorf("HasSecretClient = %v, want %v", got, c.want)
			}
		})
	}
}

func TestLoadStaticRejects(t *testing.T) {
	cert := fakeidp.NewCertificate(t)
	private, _ := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: cert.Key, KeyID: "k", Use: "sig"}}})
	entry := func(fields string) string { return `{"clients":[{` + fields + `}]}` }
	ok := `"client_id":"c","token_endpoint_auth_method":"none","redirect_uris":["https://a.example/cb"]`
	for name, tc := range map[string]struct {
		file    string
		extra   files
		wantErr string
	}{
		"not JSON":             {file: `{`, wantErr: "static clients: the file does not parse at line 1, column 2"},
		"wrong type":           {file: `{"clients":[{"client_id":7}]}`, wantErr: "wrong JSON type at byte"},
		"trailing data":        {file: entry(ok) + `{}`, wantErr: "static clients: the file does not parse at line 1, column "},
		"unknown field":        {file: entry(ok + `,"scope":"x"`), wantErr: "unknown field"},
		"unknown top field":    {file: `{"clients":[{` + ok + `}],"extra":1}`, wantErr: "unknown field"},
		"a misspelt field":     {file: entry(ok + `,"redirect_uri":["https://a.example/cb"]`), wantErr: "static clients: unknown field (did you mean redirect_uris?) (field names must match the documented format)"},
		"a misspelt top field": {file: `{"client":[{` + ok + `}]}`, wantErr: "static clients: unknown field (did you mean clients?) (field names"},
		"no clients":           {file: `{"clients":[]}`, wantErr: "no clients"},
		"missing client_id":    {file: entry(`"token_endpoint_auth_method":"none","redirect_uris":["https://a.example/cb"]`), wantErr: "clients[0]: client_id"},
		"client_id with space": {file: entry(`"client_id":"a b","token_endpoint_auth_method":"none","redirect_uris":["https://a.example/cb"]`), wantErr: "clients[0]: client_id"},
		"duplicate client":     {file: `{"clients":[{` + ok + `},{` + ok + `}]}`, wantErr: "c: client_id: duplicate"},
		"inline secret": {file: entry(`"client_id":"c","token_endpoint_auth_method":"client_secret_post","redirect_uris":["https://a.example/cb"],"client_secret":"` + goodSecret + `"`),
			wantErr: "c: client_secret: inline secrets are not allowed"},
		"unknown method":      {file: entry(`"client_id":"c","token_endpoint_auth_method":"tls_client_auth","redirect_uris":["https://a.example/cb"]`), wantErr: "c: token_endpoint_auth_method"},
		"missing method":      {file: entry(`"client_id":"c","redirect_uris":["https://a.example/cb"]`), wantErr: "c: token_endpoint_auth_method"},
		"no redirect":         {file: entry(`"client_id":"c","token_endpoint_auth_method":"none","redirect_uris":[]`), wantErr: "c: redirect_uris: between 1 and"},
		"bad redirect":        {file: entry(`"client_id":"c","token_endpoint_auth_method":"none","redirect_uris":["http://a.example/cb"]`), wantErr: "c: redirect_uris[0]"},
		"duplicate redirect":  {file: entry(`"client_id":"c","token_endpoint_auth_method":"none","redirect_uris":["https://a.example/cb","https://a.example/cb"]`), wantErr: "c: redirect_uris[1]: duplicate"},
		"too many redirects":  {file: entry(`"client_id":"c","token_endpoint_auth_method":"none","redirect_uris":[` + manyRedirects(MaxRedirectURIs+1) + `]`), wantErr: "c: redirect_uris: between 1 and"},
		"secret file missing": {file: entry(`"client_id":"c","token_endpoint_auth_method":"client_secret_post","redirect_uris":["https://a.example/cb"]`), wantErr: "c: client_secret_file: required"},
		"secret file absent":  {file: entry(`"client_id":"c","token_endpoint_auth_method":"client_secret_post","redirect_uris":["https://a.example/cb"],"client_secret_file":"nope"`), wantErr: "c: client_secret_file: file does not exist"},
		"short secret": {file: entry(`"client_id":"c","token_endpoint_auth_method":"client_secret_post","redirect_uris":["https://a.example/cb"],"client_secret_file":"s"`),
			extra: files{"/etc/mcp/s": "short"}, wantErr: "at least 32 bytes"},
		"secret for none": {file: entry(ok + `,"client_secret_file":"s"`), extra: files{"/etc/mcp/s": goodSecret}, wantErr: "c: client_secret_file: only with"},
		"jwks for secret": {file: entry(`"client_id":"c","token_endpoint_auth_method":"client_secret_post","redirect_uris":["https://a.example/cb"],"client_secret_file":"s","jwks":{"keys":[]}`),
			extra: files{"/etc/mcp/s": goodSecret}, wantErr: "c: jwks: only with private_key_jwt"},
		"jwt without jwks":  {file: entry(`"client_id":"c","token_endpoint_auth_method":"private_key_jwt","redirect_uris":["https://a.example/cb"]`), wantErr: "c: jwks: required"},
		"jwt both jwks":     {file: entry(`"client_id":"c","token_endpoint_auth_method":"private_key_jwt","redirect_uris":["https://a.example/cb"],"jwks":{"keys":[]},"jwks_file":"j"`), wantErr: "give one"},
		"jwt empty jwks":    {file: entry(`"client_id":"c","token_endpoint_auth_method":"private_key_jwt","redirect_uris":["https://a.example/cb"],"jwks":{"keys":[]}`), wantErr: "no usable public signing key"},
		"jwt private key":   {file: entry(`"client_id":"c","token_endpoint_auth_method":"private_key_jwt","redirect_uris":["https://a.example/cb"],"jwks":` + string(private)), wantErr: "contains a private key"},
		"jwt enc key only":  {file: entry(`"client_id":"c","token_endpoint_auth_method":"private_key_jwt","redirect_uris":["https://a.example/cb"],"jwks":` + strings.Replace(publicJWKS(t, cert), `"sig"`, `"enc"`, 1)), wantErr: "no usable public signing key"},
		"weak RSA key":      {file: entry(`"client_id":"c","token_endpoint_auth_method":"private_key_jwt","redirect_uris":["https://a.example/cb"],"jwks":` + weakJWKS(t)), wantErr: "at least 2048 bits"},
		"control char name": {file: entry(ok + `,"client_name":"a\u0007b"`), wantErr: "c: client_name"},
		"empty grant_types": {file: entry(ok + `,"grant_types":[]`), wantErr: "c: grant_types: list at least one grant, or leave the field out"},
		"unknown grant":     {file: entry(ok + `,"grant_types":["authorization_code","implicit"]`), wantErr: "c: grant_types[1]: one of authorization_code, refresh_token, " + GrantJWTBearer},
		"grant twice":       {file: entry(ok + `,"grant_types":["authorization_code","authorization_code"]`), wantErr: "c: grant_types[1]: duplicate"},
		"refresh without the code grant": {file: entry(`"client_id":"c","token_endpoint_auth_method":"none","grant_types":["` + GrantJWTBearer + `","refresh_token"]`),
			wantErr: "c: grant_types[1]: refresh_token only with authorization_code"},
		"code grant, no redirect": {file: entry(`"client_id":"c","token_endpoint_auth_method":"none","grant_types":["authorization_code"]`),
			wantErr: "c: redirect_uris: between 1 and"},
		"redirect without the code grant": {file: entry(ok + `,"grant_types":["` + GrantJWTBearer + `"]`),
			wantErr: "c: redirect_uris: only with the authorization_code grant"},
		"an empty redirect list without the code grant": {file: entry(`"client_id":"c","token_endpoint_auth_method":"none","redirect_uris":[],"grant_types":["` + GrantJWTBearer + `"]`),
			wantErr: "c: redirect_uris: only with the authorization_code grant"},
		"too big": {file: strings.Repeat(" ", MaxStaticFileBytes+1), wantErr: "larger than"},
	} {
		t.Run(name, func(t *testing.T) {
			fs := files{"/etc/mcp/clients.json": tc.file}
			for k, v := range tc.extra {
				fs[k] = v
			}
			_, err := load(t, fs)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err = %v, want %q", err, tc.wantErr)
			}
			if strings.Contains(err.Error(), goodSecret) {
				t.Fatal("error contains the secret")
			}
		})
	}
}

// The ID of a static client with a secret may not hold +, % or :: some clients send HTTP Basic
// unencoded, and byward form-decodes it and Basic ends the user ID at the first :, so such an ID
// would read as another (#1005). Every other printable ASCII punctuation character loads, and a
// client without a secret, which never sends HTTP Basic, may hold all three: a URL pinning a CIMD
// client, say.
func TestAStaticClientWithASecretHasNoIDCharacterUnencodedBasicChanges(t *testing.T) {
	var punct strings.Builder
	for c := byte('!'); c <= '~'; c++ {
		if !strings.ContainsRune("+%:", rune(c)) && !unicode.IsLetter(rune(c)) && !unicode.IsDigit(rune(c)) {
			punct.WriteByte(c)
		}
	}
	cert := fakeidp.NewCertificate(t)
	const url = "https://app.example/a%20b/client.json?v=1+2"
	for name, tc := range map[string]struct{ id, method, char string }{
		"basic, a +":                          {id: "svc+a", method: "client_secret_basic", char: `"+"`},
		"basic, a %":                          {id: "a%zz", method: "client_secret_basic", char: `"%"`},
		"basic, a valid escape":               {id: "%41x", method: "client_secret_basic", char: `"%"`},
		"basic, a % at the end":               {id: "a%", method: "client_secret_basic", char: `"%"`},
		"basic, a :":                          {id: "svc:a", method: "client_secret_basic", char: `":"`},
		"post, a URN":                         {id: "urn:svc", method: "client_secret_post", char: `":"`},
		"post, a +":                           {id: "svc+a", method: "client_secret_post", char: `"+"`},
		"basic, every other punctuation":      {id: "a" + punct.String(), method: "client_secret_basic"},
		"private_key_jwt, a URL with : and %": {id: url, method: "private_key_jwt"},
		"none, a URL with : and %":            {id: url, method: "none"},
	} {
		t.Run(name, func(t *testing.T) {
			id, err := json.Marshal(tc.id)
			if err != nil {
				t.Fatal(err)
			}
			auth := `,"client_secret_file":"s"`
			switch tc.method {
			case "none":
				auth = ""
			case "private_key_jwt":
				auth = `,"jwks":` + publicJWKS(t, cert)
			}
			reg, err := load(t, files{"/etc/mcp/clients.json": `{"clients":[{"client_id":` + string(id) + `,"token_endpoint_auth_method":"` + tc.method + `","redirect_uris":["https://a.example/cb"]` + auth + `}]}`,
				"/etc/mcp/s": goodSecret})
			if tc.char == "" {
				if err != nil {
					t.Fatal(err)
				}
				if _, err := reg.Client(context.Background(), tc.id); err != nil {
					t.Fatalf("client %q: %v", tc.id, err)
				}
				return
			}
			want := "static clients: " + tc.id + ": client_id: holds " + tc.char + ", and a static client with a secret may not"
			if err == nil || !strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), "send HTTP Basic without the form-encoding") {
				t.Fatalf("err = %v, want %q and why", err, want)
			}
			if strings.Contains(err.Error(), goodSecret) {
				t.Fatal("error contains the secret")
			}
		})
	}
}

// A static client's grant_types decide its grants (ADR-0034 §4): absent, the authorization code and
// refresh grants as before; listed, exactly those listed. A client without the authorization_code
// grant registers no redirect URI, so /authorize refuses it.
func TestAStaticClientUsesTheGrantsItLists(t *testing.T) {
	secret := `"token_endpoint_auth_method":"client_secret_basic","client_secret_file":"s"`
	redirect := `,"redirect_uris":["https://a.example/cb"]`
	for name, tc := range map[string]struct {
		fields              string
		refresh, jwtBearer  bool
		redirectsToCallback bool
	}{
		"no grant_types":          {fields: redirect, refresh: true, redirectsToCallback: true},
		"the code grant only":     {fields: redirect + `,"grant_types":["authorization_code"]`, redirectsToCallback: true},
		"code and refresh":        {fields: redirect + `,"grant_types":["authorization_code","refresh_token"]`, refresh: true, redirectsToCallback: true},
		"code and jwt-bearer":     {fields: redirect + `,"grant_types":["authorization_code","` + GrantJWTBearer + `"]`, jwtBearer: true, redirectsToCallback: true},
		"jwt-bearer, no redirect": {fields: `,"grant_types":["` + GrantJWTBearer + `"]`, jwtBearer: true},
	} {
		t.Run(name, func(t *testing.T) {
			reg, err := load(t, files{"/etc/mcp/clients.json": `{"clients":[{"client_id":"c",` + secret + tc.fields + `}]}`, "/etc/mcp/s": goodSecret})
			if err != nil {
				t.Fatal(err)
			}
			c, err := reg.Client(context.Background(), "c")
			if err != nil {
				t.Fatal(err)
			}
			code, refresh, jwtBearer := c.AllowsGrantType("authorization_code"), c.AllowsGrantType("refresh_token"), c.AllowsGrantType(GrantJWTBearer)
			if code != tc.redirectsToCallback || refresh != tc.refresh || jwtBearer != tc.jwtBearer {
				t.Errorf("code %t, refresh %t, jwt-bearer %t; want %t, %t, %t", code, refresh, jwtBearer, tc.redirectsToCallback, tc.refresh, tc.jwtBearer)
			}
			if got := c.RedirectAllowed("https://a.example/cb") == nil; got != tc.redirectsToCallback {
				t.Errorf("redirect allowed %t, want %t", got, tc.redirectsToCallback)
			}
		})
	}
}

// A key given twice in any object of the file is refused, at any depth, by both readers of the file
// (startup and check through LoadStatic, the isolation plan through StaticSecretFiles): encoding/json
// would keep its last value in silence (#882). Where encoding/json matches field names regardless of
// case, keys that fold alike are one key; of several, the one in the shallowest object is named. The refusal names the entry and the field, never a key inside a field's value, nor any
// value. The same key in two objects is no duplicate, and nor are a JWK's members in two cases.
func TestAKeyGivenTwiceInAnyObjectOfTheFileIsRefused(t *testing.T) {
	const secretish = "dGhpcy1pcy1hLXNlY3JldC12YWx1ZQ"
	c := `"client_id":"c","token_endpoint_auth_method":"none","redirect_uris":["https://a.example/cb"]`
	d := `"client_id":"d","token_endpoint_auth_method":"none","redirect_uris":["https://b.example/cb"]`
	jwt := `"client_id":"c","token_endpoint_auth_method":"private_key_jwt","redirect_uris":["https://a.example/cb"],"jwks":`
	for _, tc := range []struct{ name, file, want string }{
		{"at the top level", `{"clients":[{` + c + `}],"clients":[{` + d + `}]}`,
			"static clients: clients: given twice; give each key once"},
		{"at the top level, before one inside the first copy", `{"clients":[{` + c + `,"client_name":"x","client_name":"y"}],"clients":[{` + d + `}]}`,
			"static clients: clients: given twice; give each key once"},
		{"at the top level, before one in an entry only the first copy has", `{"clients":[{` + c + `},{` + d + `,"client_name":"x","client_name":"y"}],"clients":[{` + c + `}]}`,
			"static clients: clients: given twice; give each key once"},
		{"in an entry", `{"clients":[{` + c + `,"redirect_uris":["https://evil.example/cb"]}]}`,
			"static clients: c: redirect_uris: given twice; give each key once"},
		{"in an entry, with the same value", `{"clients":[{` + c + `,"token_endpoint_auth_method":"none"}]}`,
			"static clients: c: token_endpoint_auth_method: given twice; give each key once"},
		{"in the second entry", `{"clients":[{` + c + `},{` + d + `,"client_name":"x","client_name":"y"}]}`,
			"static clients: d: client_name: given twice; give each key once"},
		{"client_id itself, named by the entry's index", `{"clients":[{` + c + `},{` + d + `,"client_id":"e"}]}`,
			"static clients: clients[1]: client_id: given twice; give each key once"},
		{"in two entries, the first named", `{"clients":[{` + c + `,"client_name":"x","client_name":"y"},{` + d + `,"client_name":"x","client_name":"y"}]}`,
			"static clients: c: client_name: given twice; give each key once"},
		{"in an entry, before one in its jwks", `{"clients":[{` + jwt + `{"keys":[],"keys":[]},"client_id":"e"}]}`,
			"static clients: clients[0]: client_id: given twice; give each key once"},
		{"jwks itself, before one inside the first copy", `{"clients":[{` + jwt + `{"keys":[],"keys":[]},"jwks":{"keys":[]}}]}`,
			"static clients: c: jwks: given twice; give each key once"},
		{"in a nested object", `{"clients":[{` + jwt + `{"keys":[],"keys":[]}}]}`,
			"static clients: c: jwks: holds a key given twice; give each key once"},
		{"in an object in a nested array", `{"clients":[{` + jwt + `{"keys":[{"kty":"RSA"},{"kty":"RSA","kty":"EC"}]}}]}`,
			"static clients: c: jwks: holds a key given twice; give each key once"},
		{"a secret-like key in a nested object, not shown", `{"clients":[{` + jwt + `{"keys":[{"` + secretish + `":1,"` + secretish + `":2}]}}]}`,
			"static clients: c: jwks: holds a key given twice; give each key once"},
		{"an entry whose client_id is not a valid one, by its index", `{"clients":[{"client_id":"a b","token_endpoint_auth_method":"none","redirect_uris":["https://a.example/cb"],"client_name":"x","client_name":"y"}]}`,
			"static clients: clients[0]: client_name: given twice; give each key once"},
		// encoding/json matches field names regardless of case, Unicode simple folds included.
		{"at the top level, in another case", `{"clients":[{` + c + `}],"Clients":[{` + d + `}]}`,
			"static clients: clients: given twice; give each key once"},
		{"in an entry, in another case", `{"clients":[{` + c + `,"Redirect_URIs":["https://evil.example/cb"]}]}`,
			"static clients: c: redirect_uris: given twice; give each key once"},
		{"in an entry, in another case from its first letter", `{"clients":[{` + c + `,"Token_Endpoint_Auth_Method":"client_secret_post"}]}`,
			"static clients: c: token_endpoint_auth_method: given twice; give each key once"},
		{"in an entry, by a Unicode case fold", `{"clients":[{` + c + `,"redirect_uriſ":["https://evil.example/cb"]}]}`,
			"static clients: c: redirect_uris: given twice; give each key once"},
		{"client_id in another case, named by the entry's index", `{"clients":[{` + c + `,"CLIENT_ID":"e"}]}`,
			"static clients: clients[0]: client_id: given twice; give each key once"},
		{"client_id in another case, written first", `{"clients":[{"CLIENT_ID":"c","token_endpoint_auth_method":"none","redirect_uris":["https://a.example/cb"],"client_id":"e"}]}`,
			"static clients: clients[0]: CLIENT_ID: given twice; give each key once"},
		{"in an entry, under clients in another case", `{"Clients":[{` + c + `,"Redirect_URIs":["https://evil.example/cb"]}]}`,
			"static clients: c: redirect_uris: given twice; give each key once"},
		{"in jwks in another case, in another case", `{"clients":[{"client_id":"c","token_endpoint_auth_method":"private_key_jwt","redirect_uris":["https://a.example/cb"],"JWKS":{"keys":[],"Keys":[]}}]}`,
			"static clients: c: JWKS: holds a key given twice; give each key once"},
		{"in jwks, in another case", `{"clients":[{` + jwt + `{"keys":[],"Keys":[]}}]}`,
			"static clients: c: jwks: holds a key given twice; give each key once"},
		{"the same keys in two entries and two JWKs: no duplicate", `{"clients":[{` + c + `},{` + d + `,"jwks":{"keys":[{"kty":"RSA"},{"kty":"EC"}]}}]}`, ""},
		// go-jose reads a JWK's members by their exact names, so case variants there are two members.
		{"a JWK's members in two cases: no duplicate", `{"clients":[{` + c + `},{` + d + `,"jwks":{"keys":[{"kty":"RSA","KTY":"EC"}]}}]}`, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fs := files{"/etc/mcp/clients.json": tc.file}
			_, err := StaticSecretFiles("/etc/mcp/clients.json", fs.read)
			if tc.want == "" {
				if err != nil {
					t.Fatalf("StaticSecretFiles: %v, want no error", err)
				}
				return
			}
			_, loadErr := load(t, fs)
			for _, e := range []error{err, loadErr} {
				if e == nil || e.Error() != tc.want {
					t.Fatalf("err = %v, want %q", e, tc.want)
				}
				if strings.Contains(e.Error(), secretish) || strings.Contains(e.Error(), "evil") {
					t.Fatalf("error %q shows the input", e)
				}
			}
		})
	}
}

func manyRedirects(n int) string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf(`"https://a.example/cb%d"`, i)
	}
	return strings.Join(out, ",")
}

func TestLoadStaticNeedsJTICacheAndReadableFile(t *testing.T) {
	if _, err := LoadStatic("/x", files{"/x": `{"clients":[{"client_id":"c","token_endpoint_auth_method":"none","redirect_uris":["https://a.example/cb"]}]}`}.read, nil); err == nil {
		t.Error("nil jti cache accepted")
	}
	// The file by the caller's name for it, never its path (security invariant 2, #575).
	if _, err := LoadStatic("/missing", files{}.read, NewStoreJTICache(memory.New())); !errors.Is(err, fs.ErrNotExist) || err.Error() != "static clients: file does not exist" {
		t.Errorf("missing file: err = %v, want the cause without the path", err)
	}
	if _, err := LoadStatic("/missing", files{}.read, nil, AllowMissingFile()); err == nil {
		t.Error("nil jti cache accepted when the file may be missing")
	}
}

// When apps can register themselves (CIMD or DCR), the server lets the operator have no static
// clients: AllowNoClients accepts an empty list, AllowMissingFile an absent file (and so an empty
// list too). Only absence of the clients file itself is tolerated: a file that cannot be read, or a
// secret file it names that is absent, still fails.
func TestStaticClientsMayBeNoneWhenTheServerAllowsIt(t *testing.T) {
	const path = "/etc/mcp/clients.json"
	empty := files{path: `{"clients":[]}`}
	missingSecret := files{path: `{"clients":[{"client_id":"c","token_endpoint_auth_method":"client_secret_post","redirect_uris":["https://a.example/cb"],"client_secret_file":"nope"}]}`}
	denied := func(p string) ([]byte, error) { return nil, &fs.PathError{Op: "open", Path: p, Err: fs.ErrPermission} }
	for _, tc := range []struct {
		name  string
		read  func(string) ([]byte, error)
		opts  []LoadOption
		wants string // "" loads with no clients
	}{
		{"an empty list loads when no clients are allowed", empty.read, []LoadOption{AllowNoClients()}, ""},
		{"an empty list is refused by default", empty.read, nil, "no clients"},
		{"an empty list loads when the file may be missing", empty.read, []LoadOption{AllowMissingFile()}, ""},
		{"an absent file loads when it may be missing", files{}.read, []LoadOption{AllowMissingFile()}, ""},
		{"an absent file is refused when only an empty list is allowed", files{}.read, []LoadOption{AllowNoClients()}, "does not exist"},
		{"an unreadable file is refused even when it may be missing", denied, []LoadOption{AllowMissingFile()}, "permission denied"},
		{"an absent secret file is refused even when the clients file may be missing", missingSecret.read, []LoadOption{AllowMissingFile()}, "c: client_secret_file: file does not exist"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, err := LoadStatic(path, tc.read, NewStoreJTICache(memory.New()), tc.opts...)
			switch {
			case tc.wants == "" && (err != nil || len(r.IDs()) != 0):
				t.Fatalf("got %v, %v; want no static clients", r, err)
			case tc.wants != "" && (err == nil || !strings.Contains(err.Error(), tc.wants)):
				t.Fatalf("err = %v, want %q", err, tc.wants)
			}
		})
	}
}

func weakJWKS(t *testing.T) string {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 1024) //nolint:gosec // deliberately weak for the test
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &k.PublicKey, KeyID: "w", Use: "sig"}}})
	return string(b)
}

// A secret-looking file in any JSON setting must never be echoed into the error (invariant 2).
func TestJSONErrorsNeverQuoteTheInput(t *testing.T) {
	const secretish = "dGhpcy1pcy1hLXNlY3JldC12YWx1ZQ"
	jwtClient := func(field string) string {
		return `{"clients":[{"client_id":"c","token_endpoint_auth_method":"private_key_jwt","redirect_uris":["https://a.example/cb"],` + field + `}]}`
	}
	for name, fs := range map[string]files{
		"static file is a secret":  {"/etc/mcp/clients.json": secretish + "\n"},
		"static file starts JSON":  {"/etc/mcp/clients.json": `{"clients":[` + secretish},
		"unknown field from input": {"/etc/mcp/clients.json": `{"` + secretish + `":1}`},
		"near a field from input":  {"/etc/mcp/clients.json": `{"` + secretish[:6] + `":1}`},
		"jwks_file is a secret":    {"/etc/mcp/clients.json": jwtClient(`"jwks_file":"j"`), "/etc/mcp/j": secretish},
		"jwks_file half JSON":      {"/etc/mcp/clients.json": jwtClient(`"jwks_file":"j"`), "/etc/mcp/j": `{"keys":` + secretish},
		"inline jwks wrong type":   {"/etc/mcp/clients.json": jwtClient(`"jwks":{"keys":"` + secretish + `"}`)},
		"secret file is JSON-ish":  {"/etc/mcp/clients.json": `{"clients":[{"client_id":"c","token_endpoint_auth_method":"client_secret_post","redirect_uris":["https://a.example/cb"],"client_secret_file":"s"}]}`, "/etc/mcp/s": "{" + secretish[:8]},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := load(t, fs)
			if err == nil {
				t.Fatal("accepted")
			}
			for _, leak := range []string{secretish[:4], "'d'", "invalid character"} {
				if strings.Contains(err.Error(), leak) {
					t.Fatalf("error %q leaks %q", err, leak)
				}
			}
		})
	}
}

// #461: a static client's secret or key file that cannot be read is named by its field and the
// cause, never by its path, which holds the secret itself when one was pasted where the file's name
// belongs (security invariant 2). The files are read from the disk, as the proxy reads them.
func TestAStaticClientsUnreadableFileIsNamedWithoutItsPath(t *testing.T) {
	const pasted = "Xq9-S3CRETPW~value"
	for _, tc := range []struct{ name, client, want string }{
		{"client_secret_file", `{"client_id":"app","redirect_uris":["https://app.example/cb"],"token_endpoint_auth_method":"client_secret_basic","client_secret_file":"` + pasted + `"}`,
			"static clients: app: client_secret_file: no such file or directory"},
		{"jwks_file", `{"client_id":"app","redirect_uris":["https://app.example/cb"],"token_endpoint_auth_method":"private_key_jwt","jwks_file":"` + pasted + `"}`,
			"static clients: app: jwks_file: no such file or directory"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "clients.json")
			if err := os.WriteFile(path, []byte(`{"clients":[`+tc.client+`]}`), 0o600); err != nil {
				t.Fatal(err)
			}
			_, err := LoadStatic(path, os.ReadFile, NewStoreJTICache(memory.New()))
			if err == nil || err.Error() != tc.want {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
		})
	}
}

// StaticSecretFiles lists every client_secret_file the clients file names, resolved against its
// directory, without reading one, and fails as LoadStatic does on a clients file it cannot use (#846).
func TestStaticSecretFilesListsEachClientsSecretFileWithoutReadingIt(t *testing.T) {
	const path = "/etc/mcp/clients.json"
	entry := func(id, method, secret string) string {
		return `{"client_id":"` + id + `","token_endpoint_auth_method":"` + method + `","redirect_uris":["https://a.example/cb"],"client_secret_file":"` + secret + `"}`
	}
	for _, tc := range []struct {
		name    string
		file    string // "" for no clients file
		opts    []LoadOption
		want    []StaticSecretFile
		wantErr string
	}{
		{"an absolute and a relative secret file", `{"clients":[` + entry("a", "client_secret_basic", "/run/secrets/a") + `,` + entry("b", "client_secret_post", "secrets/b") + `]}`, nil,
			[]StaticSecretFile{{"a", "/run/secrets/a"}, {"b", "/etc/mcp/secrets/b"}}, ""},
		{"a client without a secret file", `{"clients":[{"client_id":"c","token_endpoint_auth_method":"none","redirect_uris":["https://a.example/cb"]}]}`, nil, nil, ""},
		{"an entry LoadStatic refuses still lists its file", `{"clients":[` + entry("c", "none", "/run/secrets/c") + `]}`, nil, []StaticSecretFile{{"c", "/run/secrets/c"}}, ""},
		{"a client ID that is not valid is named by its index", `{"clients":[` + entry("a", "client_secret_basic", "/s/a") + `,` + entry("has space", "client_secret_basic", "/s/b") + `]}`, nil,
			[]StaticSecretFile{{"a", "/s/a"}, {"clients[1]", "/s/b"}}, ""},
		{"an absent file, allowed to be missing", "", []LoadOption{AllowMissingFile()}, nil, ""},
		{"an absent file", "", nil, nil, "static clients: file does not exist"},
		{"a file that is not JSON", "x", nil, nil, "static clients: the file does not parse at line 1, column 1"},
		{"an unknown field", `{"clients":[],"extra":1}`, nil, nil, "static clients: unknown field (field names must match the documented format)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var read []string
			fs := files{}
			if tc.file != "" {
				fs[path] = tc.file
			}
			got, err := StaticSecretFiles(path, func(p string) ([]byte, error) { read = append(read, p); return fs.read(p) }, tc.opts...)
			if tc.wantErr != "" {
				if err == nil || err.Error() != tc.wantErr {
					t.Fatalf("err = %v, want %q", err, tc.wantErr)
				}
				return
			}
			if err != nil || fmt.Sprint(got) != fmt.Sprint(tc.want) {
				t.Fatalf("StaticSecretFiles = %v, %v, want %v", got, err, tc.want)
			}
			if fmt.Sprint(read) != fmt.Sprint([]string{path}) {
				t.Errorf("read %v, want only the clients file", read)
			}
		})
	}
}

// Every file a static client entry names is listed by StaticSecretFiles, which stdio isolation keeps
// from upstream processes, or is exempt with its reason: a new *_file field fails here until decided
// (#846).
func TestEveryFileAStaticClientNamesIsListedUnlessExempt(t *testing.T) {
	exempt := map[string]string{"jwks_file": "the client's public keys"}
	walked := map[string]bool{}
	ty := reflect.TypeFor[staticEntry]()
	for i := range ty.NumField() {
		tag, _, _ := strings.Cut(ty.Field(i).Tag.Get("json"), ",")
		if !strings.HasSuffix(tag, "_file") {
			continue
		}
		walked[tag] = true
		if _, ok := exempt[tag]; ok {
			continue
		}
		t.Run(tag, func(t *testing.T) {
			const path = "/etc/mcp/clients.json"
			got, err := StaticSecretFiles(path, files{path: `{"clients":[{"client_id":"app","` + tag + `":"/run/secrets/f"}]}`}.read)
			if err != nil || fmt.Sprint(got) != fmt.Sprint([]StaticSecretFile{{"app", "/run/secrets/f"}}) {
				t.Fatalf("a client's %s gives %v, %v: list it in StaticSecretFiles, or exempt it here with the reason", tag, got, err)
			}
		})
	}
	for tag := range exempt {
		if !walked[tag] {
			t.Errorf("the exemption for %s names no file field", tag)
		}
	}
}
