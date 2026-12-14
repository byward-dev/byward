package registration

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/byward-dev/byward/internal/idp"
	"github.com/byward-dev/byward/internal/logging"
)

// Static-client file limits.
const (
	MaxStaticFileBytes = 1 << 20
	MaxStaticClients   = 1000
	MaxClientIDLen     = 255
	MaxClientNameLen   = 100
	// MinSecretBytes is the shortest accepted client secret.
	MinSecretBytes = 32
	// MinRSABits is the smallest accepted RSA client key.
	MinRSABits = 2048
)

// staticFile is the --static-clients-file format (ADR-0020 §3). Field names follow RFC 7591.
type staticFile struct {
	Clients []staticEntry `json:"clients"`
}

// staticEntry is one client of staticFile. A new field holding an object decoded by encoding/json
// needs its case in duplicateKey's decodedByEncodingJSON, or keys there that differ only in case
// would pass as two.
type staticEntry struct {
	ClientID     string     `json:"client_id"`
	ClientName   string     `json:"client_name"`
	AuthMethod   AuthMethod `json:"token_endpoint_auth_method"`
	RedirectURIs []string   `json:"redirect_uris"`
	// GrantTypes, when given, are the grants the client may use: authorization_code,
	// refresh_token and GrantJWTBearer (ADR-0034 §4). Absent means authorization_code and refresh_token.
	GrantTypes []string        `json:"grant_types"`
	SecretFile string          `json:"client_secret_file"`
	JWKS       json.RawMessage `json:"jwks"`
	JWKSFile   string          `json:"jwks_file"`
	// Present only to give inline secrets a clear error (ADR-0008 Consequences).
	ClientSecret *string `json:"client_secret"`
}

// staticFields are the field names of the static clients file, at either level.
func staticFields() []string {
	var names []string
	for _, t := range []reflect.Type{reflect.TypeFor[staticFile](), reflect.TypeFor[staticEntry]()} {
		for f := range t.Fields() {
			names = append(names, strings.Split(f.Tag.Get("json"), ",")[0])
		}
	}
	return names
}

// didYouMean is " (did you mean <field>?)" for the documented field closest to name, an unknown
// field of the file, or "" when none is close; name itself is never shown, as it could be a secret
// pasted in the wrong place. It is a copy of config's suggest rule (registry.go), which this
// package cannot import.
func didYouMean(name string) string {
	best, bestD := "", len(name)/3+1
	for _, f := range staticFields() {
		if d := distance(name, f); d < bestD && d < 4 {
			best, bestD = f, d
		}
	}
	if best == "" {
		return ""
	}
	return " (did you mean " + best + "?)"
}

// distance is the Levenshtein edit distance; the second copy of config's (internal/config/registry.go
// distance), which this package cannot import.
func distance(a, b string) int {
	prev := make([]int, len(b)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(a); i++ {
		cur := make([]int, len(b)+1)
		cur[0] = i
		for j := 1; j <= len(b); j++ {
			cost := 1
			if a[i-1] == b[j-1] {
				cost = 0
			}
			cur[j] = min(prev[j]+1, cur[j-1]+1, prev[j-1]+cost)
		}
		prev = cur
	}
	return prev[len(b)]
}

// StaticRegistry holds the operator's static clients.
type StaticRegistry struct {
	clients map[string]*staticClient
}

// Client returns the static client with id, or ErrUnknownClient.
func (r *StaticRegistry) Client(_ context.Context, id string) (Client, error) {
	c, ok := r.clients[id]
	if !ok {
		return nil, ErrUnknownClient
	}
	return c, nil
}

// HasSecretClient is true when a static client authenticates with a secret, so the broker's
// metadata advertises the secret methods too (ADR-0008 §1, amended for #804).
func (r *StaticRegistry) HasSecretClient() bool {
	for _, c := range r.clients {
		if c.secret != "" {
			return true
		}
	}
	return false
}

// IDs lists the static clients' IDs, sorted (for the client_registered audit events at startup).
func (r *StaticRegistry) IDs() []string {
	ids := make([]string, 0, len(r.clients))
	for id := range r.clients {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

// LoadOption configures LoadStatic.
type LoadOption func(*loadOptions)

type loadOptions struct {
	checkSecret            func(path string) error
	allowNone, allowNoFile bool
}

// AllowNoClients accepts a file that lists no clients; the server passes it when CIMD or DCR lets
// apps register themselves, so the operator need not pre-register any.
func AllowNoClients() LoadOption { return func(o *loadOptions) { o.allowNone = true } }

// AllowMissingFile treats an absent clients file as one with no clients, and so implies
// AllowNoClients; the server passes it only for the default path. A secret or JWKS file the
// clients file names must still exist.
func AllowMissingFile() LoadOption {
	return func(o *loadOptions) { o.allowNoFile, o.allowNone = true, true }
}

// WithSecretCheck runs check on each client_secret_file before it is read; the server passes the
// permission check for secret files (ADR-0018 §11). JWKS files hold public keys and are not checked.
// Like readFile's, check's error must be a *fs.PathError or name no path (#461, #575);
// secretfile.Check's names none.
func WithSecretCheck(check func(path string) error) LoadOption {
	return func(o *loadOptions) { o.checkSecret = check }
}

// LoadStatic reads the static clients file at path. Secret and JWKS file paths inside it are
// relative to its directory. readFile is the only file access (tests pass a map); for an absent
// file it must return an error wrapping fs.ErrNotExist, as os.ReadFile does, which AllowMissingFile
// relies on, and an error that names a path must be a *fs.PathError, whose path logging.FileError
// removes for the secret and JWKS files (#461). jti is the replay cache for private_key_jwt. Errors
// name the client and field and never contain secrets.
func LoadStatic(path string, readFile func(string) ([]byte, error), jti JTICache, opts ...LoadOption) (*StaticRegistry, error) {
	o := loadOptions{checkSecret: func(string) error { return nil }}
	for _, f := range opts {
		f(&o)
	}
	if jti == nil {
		return nil, errors.New("static clients: a jti cache is required")
	}
	f, ok, err := readStatic(path, readFile, o)
	switch {
	case err != nil:
		return nil, err
	case !ok:
		return &StaticRegistry{}, nil
	}
	readSecret := func(p string) ([]byte, error) {
		if err := o.checkSecret(p); err != nil {
			return nil, err
		}
		return readFile(p)
	}
	return parseStatic(f, filepath.Dir(path), readFile, readSecret, jti, o.allowNone)
}

// StaticSecretFile is a client_secret_file the static clients file names, resolved against its
// directory, and the client that names it.
type StaticSecretFile struct{ Client, Path string }

// StaticSecretFiles lists each client_secret_file the static clients file at path names, in file
// order, without reading it: stdio isolation keeps them from upstream processes (ADR-0003 decision 5).
// It fails as LoadStatic does on a file it cannot read or decode, and lists the secret file of an
// entry LoadStatic would refuse too, so a refused entry hides none. A client is named by its ID, or by
// its index when the ID is not a valid one.
func StaticSecretFiles(path string, readFile func(string) ([]byte, error), opts ...LoadOption) ([]StaticSecretFile, error) {
	var o loadOptions
	for _, f := range opts {
		f(&o)
	}
	f, ok, err := readStatic(path, readFile, o)
	if !ok {
		return nil, err
	}
	var out []StaticSecretFile
	for i, e := range f.Clients {
		if e.SecretFile != "" {
			out = append(out, StaticSecretFile{Client: entryName(e, i), Path: resolve(filepath.Dir(path), e.SecretFile)})
		}
	}
	return out, nil
}

// readStatic reads and decodes the static clients file at path. ok is false with no error for a
// missing file that o allows, and false with the error for one that cannot be read or decoded or
// that gives a key twice in one object.
func readStatic(path string, readFile func(string) ([]byte, error), o loadOptions) (f staticFile, ok bool, err error) {
	data, err := readFile(path)
	switch {
	case o.allowNoFile && errors.Is(err, fs.ErrNotExist):
		return f, false, nil
	case err != nil:
		return f, false, fmt.Errorf("static clients: %w", logging.FileError(err))
	}
	if len(data) > MaxStaticFileBytes {
		return f, false, fmt.Errorf("static clients: file larger than %d bytes", MaxStaticFileBytes)
	}
	if data, err = StandardizeJSON(data); err != nil { // comments and trailing commas (ADR-0036 §9)
		return f, false, fmt.Errorf("static clients: the file %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		// encoding/json's unknown-field error is untyped and quotes the name from the input; its
		// offset is the end of the object, so neither is reported.
		if name, ok := strings.CutPrefix(err.Error(), "json: unknown field "); ok {
			return f, false, errors.New("static clients: unknown field" + didYouMean(strings.Trim(name, `"`)) + " (field names must match the documented format)")
		}
		return f, false, fmt.Errorf("static clients: %w", idp.JSONError(err))
	}
	if at, key, found := duplicateKey(data); found {
		return f, false, duplicateKeyError(f, at, key)
	}
	return f, true, nil
}

// duplicateKey finds a key given twice in one object of the JSON document data, at any depth, which a
// JSON reader reads as its last value, in silence. In the objects encoding/json decodes (the top
// level, an entry, and an entry's jwks, whose keys idp.ParseJWKS reads), it matches field names
// regardless of case, so keys there count as the same when they fold alike; inside a JWK, go-jose's
// own reader matches exactly. Of several, it reports the first in the shallowest object, so every
// key on the path to it is given once and the path leads into values the decoder kept. at is that
// path: its keys, and array indexes in decimal; key is the first spelling. data must be valid JSON.
// It is the static clients file's copy of the rule config's jsonObject (resources.go) applies to the
// resources file's objects; config imports this package, so the two cannot share it. Its frame walk
// follows mcpmessage.Locate's, which checks only the objects on the way to its targeted paths,
// where this one checks every object.
func duplicateKey(data []byte) (at []string, key string, found bool) {
	type frame struct {
		object, expectKey, fold bool
		seen                    map[string]string // by the key as compared, its first spelling
		key                     string            // in an object, the key whose value is being read
		next, index             int               // in an array, the index of the next value and of this one
	}
	var stack []*frame
	valueDone := func() {
		if len(stack) > 0 && stack[len(stack)-1].object {
			stack[len(stack)-1].expectKey = true
		}
	}
	// decodedByEncodingJSON reports whether an object opened at the current depth is one of the
	// file's struct-decoded objects; the decoder has already refused any other shape on that path.
	decodedByEncodingJSON := func() bool {
		switch len(stack) {
		case 0:
			return true
		case 2:
			return stack[0].fold && strings.EqualFold(stack[0].key, "clients")
		case 3:
			return stack[2].fold && strings.EqualFold(stack[2].key, "jwks")
		}
		return false
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	for {
		tok, err := dec.Token()
		if err != nil {
			return at, key, found // the end, or JSON the decoder has already refused
		}
		if len(stack) > 0 {
			top := stack[len(stack)-1]
			if top.object && top.expectKey {
				if tok == json.Delim('}') {
					stack = stack[:len(stack)-1]
					valueDone()
					continue
				}
				k, _ := tok.(string)
				cmp := k
				if top.fold {
					cmp = foldName(k)
				}
				if first, dup := top.seen[cmp]; dup {
					if len(stack) == 1 {
						return nil, first, true
					}
					if !found || len(stack)-1 < len(at) {
						at = at[:0]
						for _, f := range stack[:len(stack)-1] {
							if f.object {
								at = append(at, f.key)
							} else {
								at = append(at, strconv.Itoa(f.index))
							}
						}
						key, found = first, true
					}
				}
				top.seen[cmp], top.key, top.expectKey = k, k, false
				continue
			}
			if !top.object {
				if tok == json.Delim(']') {
					stack = stack[:len(stack)-1]
					valueDone()
					continue
				}
				top.index, top.next = top.next, top.next+1
			}
		}
		switch tok {
		case json.Delim('{'):
			stack = append(stack, &frame{object: true, expectKey: true, fold: decodedByEncodingJSON(), seen: map[string]string{}})
		case json.Delim('['):
			stack = append(stack, &frame{})
		default:
			valueDone()
		}
	}
}

// foldName is encoding/json's (fold.go): ASCII letters to upper case, and every other rune to the
// least rune of its simple case-folding orbit, so two names fold alike exactly when encoding/json
// would match them to one field.
func foldName(name string) string {
	var b strings.Builder
	for _, r := range name {
		switch {
		case 'a' <= r && r <= 'z':
			r -= 'a' - 'A'
		case r >= utf8.RuneSelf:
			for {
				r2 := unicode.SimpleFold(r)
				if r2 <= r {
					r = r2
					break
				}
				r = r2
			}
		}
		b.WriteRune(r)
	}
	return b.String()
}

// duplicateKeyError names where duplicateKey found key: the entry, by entryName (by its index when the
// key is client_id, whose value is then in doubt), and the key when it is a field of the file. A key
// inside a field's value, such as a JWK's in jwks, is not shown: it could be a secret pasted in the
// wrong place. Every field is a documented one here, since the decoder refuses unknown fields first.
func duplicateKeyError(f staticFile, at []string, key string) error {
	const fix = "; give each key once"
	if len(at) == 0 {
		return errors.New("static clients: " + key + ": given twice" + fix)
	}
	i := -1
	if len(at) >= 2 && strings.EqualFold(at[0], "clients") {
		if n, err := strconv.Atoi(at[1]); err == nil {
			i = n
		}
	}
	if i < 0 || i >= len(f.Clients) { // not inside an entry: the decoder refuses any other shape
		return errors.New("static clients: a key given twice" + fix)
	}
	name := entryName(f.Clients[i], i)
	if len(at) == 2 && strings.EqualFold(key, "client_id") {
		name = fmt.Sprintf("clients[%d]", i)
	}
	if len(at) == 2 {
		return fmt.Errorf("static clients: %s: %s: given twice%s", name, key, fix)
	}
	return fmt.Errorf("static clients: %s: %s: holds a key given twice%s", name, at[2], fix)
}

// entryName names the i-th entry in errors and labels: its client ID, or clients[i] when that is not
// a valid one.
func entryName(e staticEntry, i int) string {
	if !validClientID(e.ClientID) {
		return fmt.Sprintf("clients[%d]", i)
	}
	return e.ClientID
}

func parseStatic(f staticFile, dir string, readFile, readSecret func(string) ([]byte, error), jti JTICache, allowNone bool) (*StaticRegistry, error) {
	if len(f.Clients) == 0 && !allowNone {
		return nil, errors.New("static clients: no clients")
	}
	if len(f.Clients) > MaxStaticClients {
		return nil, fmt.Errorf("static clients: more than %d clients", MaxStaticClients)
	}
	reg := &StaticRegistry{clients: map[string]*staticClient{}}
	for i, e := range f.Clients {
		c, err := buildClient(e, dir, readFile, readSecret, jti)
		if err != nil {
			return nil, fmt.Errorf("static clients: %s: %w", entryName(e, i), err)
		}
		if _, dup := reg.clients[c.id]; dup {
			return nil, fmt.Errorf("static clients: %s: client_id: duplicate", c.id)
		}
		reg.clients[c.id] = c
	}
	return reg, nil
}

// basicUnsafeIDChars are the characters the ID of a static client with a secret may not hold, because
// an ID sent in HTTP Basic unencoded would read as another, or fail to decode (#1005): form-decoding
// turns "+" into a space and "%" into an escape, and Basic ends the user ID at the first ":" (RFC 7617
// §2).
// Form-decoding changes no other printable ASCII character. A client without a secret never sends
// HTTP Basic, so its ID may hold them: a URL, say, pinning a CIMD client.
const basicUnsafeIDChars = "+%:"

func validClientID(id string) bool {
	if id == "" || len(id) > MaxClientIDLen {
		return false
	}
	for _, r := range id {
		if r > unicode.MaxASCII || !unicode.IsPrint(r) || unicode.IsSpace(r) {
			return false
		}
	}
	return true
}

func buildClient(e staticEntry, dir string, readFile, readSecret func(string) ([]byte, error), jti JTICache) (*staticClient, error) {
	if !validClientID(e.ClientID) {
		return nil, fmt.Errorf("client_id: required, printable ASCII without spaces, at most %d characters", MaxClientIDLen)
	}
	if e.ClientSecret != nil {
		return nil, errors.New("client_secret: inline secrets are not allowed; use client_secret_file")
	}
	name := e.ClientName
	if name == "" {
		name = e.ClientID
	}
	if len(name) > MaxClientNameLen || strings.ContainsFunc(name, unicode.IsControl) {
		return nil, fmt.Errorf("client_name: at most %d characters, no control characters", MaxClientNameLen)
	}
	grants, err := staticGrants(e.GrantTypes)
	if err != nil {
		return nil, err
	}
	switch {
	case slices.Contains(grants, "authorization_code"):
		if err := ValidateRedirects(e.RedirectURIs); err != nil {
			// The operator's stderr at startup and check: the URI as logs may show it (forLog).
			return nil, forLog(err, e.RedirectURIs)
		}
	case e.RedirectURIs != nil:
		// A client without the authorization_code grant never redirects, and with no redirect URI
		// /authorize refuses it.
		return nil, errors.New("redirect_uris: only with the authorization_code grant")
	}
	secretMethod := e.AuthMethod == ClientSecretBasic || e.AuthMethod == ClientSecretPost
	methods := []AuthMethod{e.AuthMethod}
	if secretMethod {
		// Either way of sending the secret, one per request: the server "MUST support the HTTP Basic
		// authentication scheme for authenticating clients that were issued a client password" (RFC
		// 6749 §2.3.1), and the metadata lists both (ADR-0008 §1 and §5, amended for #804).
		methods = []AuthMethod{ClientSecretBasic, ClientSecretPost}
	}
	c := &staticClient{name: name, redirects: e.RedirectURIs, grants: grants,
		clientAuth: clientAuth{id: e.ClientID, methods: methods, jti: jti}}
	switch {
	case e.AuthMethod != None && e.AuthMethod != PrivateKeyJWT && !secretMethod:
		return nil, errors.New("token_endpoint_auth_method: one of none, client_secret_basic, client_secret_post, private_key_jwt")
	case e.SecretFile != "" && !secretMethod:
		return nil, errors.New("client_secret_file: only with client_secret_basic or client_secret_post")
	case (len(e.JWKS) > 0 || e.JWKSFile != "") && e.AuthMethod != PrivateKeyJWT:
		return nil, errors.New("jwks: only with private_key_jwt")
	}
	if secretMethod {
		if i := strings.IndexAny(e.ClientID, basicUnsafeIDChars); i >= 0 {
			return nil, fmt.Errorf("client_id: holds %q, and a static client with a secret may not: some clients, the MCP TypeScript SDK among them, send HTTP Basic without the form-encoding RFC 6749 §2.3.1 asks for, and byward would read another client ID, or none; leave +, %% and : out of it", e.ClientID[i:i+1])
		}
		if e.SecretFile == "" {
			return nil, errors.New("client_secret_file: required for " + string(e.AuthMethod))
		}
		b, err := readSecret(resolve(dir, e.SecretFile))
		if err != nil {
			// The path is not shown: a secret pasted where its file's path belongs would be (#461).
			return nil, fmt.Errorf("client_secret_file: %w", logging.FileError(err))
		}
		secret := strings.TrimRight(string(b), "\r\n")
		if len(secret) < MinSecretBytes {
			return nil, fmt.Errorf("client_secret_file: the secret must be at least %d bytes", MinSecretBytes)
		}
		c.secret = secret
	}
	if e.AuthMethod == PrivateKeyJWT {
		raw := []byte(e.JWKS)
		switch {
		case len(e.JWKS) > 0 && e.JWKSFile != "":
			return nil, errors.New("jwks, jwks_file: give one, not both")
		case e.JWKSFile != "":
			b, err := readFile(resolve(dir, e.JWKSFile))
			if err != nil {
				return nil, fmt.Errorf("jwks_file: %w", logging.FileError(err))
			}
			raw = b
		case len(e.JWKS) == 0:
			return nil, errors.New("jwks: required for private_key_jwt (or jwks_file)")
		}
		keys, err := parseClientJWKS(raw)
		if err != nil {
			return nil, err
		}
		c.keys = keys
	}
	return c, nil
}

// staticGrants are a static entry's grant_types (ADR-0034 §4): absent, the grants every client may
// register (grantTypes: authorization_code and refresh_token), as before the field existed; given, a non-empty list of the grants a static client
// may register, each once, with refresh_token only beside authorization_code (only a code grant
// gives a refresh token).
func staticGrants(listed []string) ([]string, error) {
	if listed == nil {
		return slices.Clone(grantTypes), nil
	}
	if len(listed) == 0 {
		return nil, errors.New("grant_types: list at least one grant, or leave the field out")
	}
	for i, g := range listed {
		switch {
		case !slices.Contains(withJWTBearer, g):
			// Named by index, never quoted, as the file's other refusals are (didYouMean).
			return nil, fmt.Errorf("grant_types[%d]: one of %s", i, strings.Join(withJWTBearer, ", "))
		case slices.Contains(listed[:i], g):
			return nil, fmt.Errorf("grant_types[%d]: duplicate", i)
		case g == "refresh_token" && !slices.Contains(listed, "authorization_code"):
			return nil, fmt.Errorf("grant_types[%d]: refresh_token only with authorization_code", i)
		}
	}
	return slices.Clone(listed), nil
}

func resolve(dir, p string) string {
	if filepath.IsAbs(p) {
		return p
	}
	return filepath.Join(dir, p)
}

// staticClient is a client from the operator's file; its trust level is Verified (ADR-0008 §8).
type staticClient struct {
	clientAuth
	name      string
	redirects []string
	grants    []string // staticGrants
}

func (c *staticClient) Name() string      { return c.name }
func (c *staticClient) Trust() TrustLevel { return Verified }

// AllowsGrantType is true for the grants grant_types lists. Without grant_types a static client counts
// as having registered the refresh_token grant, so it gets refresh tokens with or without
// offline_access (ADR-0006, amendment 2026-11-14).
func (c *staticClient) AllowsGrantType(grant string) bool { return slices.Contains(c.grants, grant) }

// RedirectAllowed applies ADR-0009 against the registered redirect URIs.
func (c *staticClient) RedirectAllowed(redirectURI string) error {
	return MatchRedirect(c.redirects, redirectURI)
}
