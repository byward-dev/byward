package gateway

import (
	"bytes"
	"encoding/json"
	"go/ast"
	"go/parser"
	gotoken "go/token"
	"io"
	"mime"
	"net/http"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/http/httpguts"

	"github.com/byward-dev/byward/internal/mcpheader"
	"github.com/byward-dev/byward/internal/mcpmessage"
	"github.com/byward-dev/byward/internal/mcpsession"
	"github.com/byward-dev/byward/internal/resource"
	"github.com/byward-dev/byward/internal/token"
)

// fuzzNow is the fuzz target's clock: every session it seals and opens is sealed at this time.
var fuzzNow = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

// sessionMark in a fuzzed Mcp-Session-Id stands for a session this gateway sealed, so the fuzzer
// reaches the legacy client adapter past its session check, and mutates around a real ID too.
const sessionMark = "{sid}"

// fuzzUpstreams are the fake upstreams' items: both have a tool, prompt and resource of one name, so a
// prefix decides which upstream a call reaches, and a's tool "bad name" is hidden for its name (§6).
var fuzzUpstreams = []*fakeUpstream{
	{name: "a", tools: []string{"x", "y", "bad name"}, prompts: []string{"p"}, uris: []string{"file:///r"}},
	{name: "b", tools: []string{"x"}, prompts: []string{"p"}, uris: []string{"file:///r"}},
}

// #1017: whatever a client sends in its body, its mirrored headers, its protocol version and a
// 2025-11-25 session ID, the gateway does not panic; it answers with a JSON-RPC answer, or refuses with
// 400 (the JSON-RPC codes Parse, the version check and the header check give, ADR-0036 §4), 404 for a
// session, 405 or 406, never a 500; and an upstream gets only a list, an era probe, or the call the
// gateway routed by an exact lookup of the client's prefixed name in that upstream's own items.
func FuzzGatewayRequest(f *testing.F) {
	ring := legacyRing(f)
	now := func() time.Time { return fuzzNow }
	sealer, _ := legacyGateway(f, ring, now)
	sid := initialized(f, sealer, "tid:oid")
	for _, body := range fuzzSeeds(f) {
		method, name := mirrored(body)
		f.Add([]byte(body), method, name, Version, "")
		f.Add([]byte(body), "", "", LegacyVersion, sessionMark)
	}
	f.Add([]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":20260728}}}`), "tools/list", "", "20260728", "")
	// Mirrored headers that disagree with the body (§4): another upstream's name, another method.
	f.Add([]byte(requestBody(meta, "tools/call", `"name":"a_x","arguments":{}`)), "tools/call", "b_x", Version, "")
	f.Add([]byte(requestBody(meta, "ping", "")), "tools/list", "", Version, "")
	// A session this gateway did not seal, and one whose protocol version header is not its own.
	list := []byte(`{"jsonrpc":"2.0","id":9,"method":"tools/list"}`)
	f.Add(list, "", "", LegacyVersion, sessionMark+"x")
	f.Add(list, "", "", Version, sessionMark)
	f.Fuzz(func(t *testing.T, body []byte, method, name, version, session string) {
		session = strings.ReplaceAll(session, sessionMark, sid)
		headers := [][2]string{{"Mcp-Method", method}, {"Mcp-Name", name}, {mcpheader.ProtocolVersion, version}, {mcpsession.Header, session}}
		for _, h := range headers {
			if !httpguts.ValidHeaderFieldValue(h[1]) { // net/http refuses such a request before any handler
				return
			}
		}
		g, ups, sent := fuzzGateway(t, ring, now)
		id := resource.Identity{Subject: "tid:oid", PrincipalType: resource.PrincipalUser, ExpiresAt: fuzzNow.Add(time.Hour)}
		w := legacyPostID(g, id, "", string(body), func(r *http.Request) {
			for _, h := range headers {
				if h[1] != "" {
					r.Header.Set(h[0], h[1])
				}
			}
		})
		if msg := answerFault(w.Code, w.Header().Get("Content-Type"), w.Body.Bytes(), session != ""); msg != "" {
			t.Fatalf("%s: %d %q", msg, w.Code, w.Body)
		}
		for _, u := range ups {
			for _, b := range u.got() {
				if msg := sent.check(u.name, b); msg != "" {
					t.Fatalf("upstream %s got %q: %s", u.name, b, msg)
				}
			}
		}
	})
}

// fuzzGateway is a gateway over fuzzUpstreams, each recorded, serving 2025-11-25 sessions sealed
// with ring, and what its client's request named and what it routed.
func fuzzGateway(t *testing.T, ring *token.KeyRing, now func() time.Time) (*Gateway, []*recorder, *sentTo) {
	g, _ := legacyGateway(t, ring, now)
	sent := &sentTo{}
	c := g.c
	c.Read = func(_ *http.Request, method, name string) { sent.method, sent.name = method, name }
	c.Routed = func(_ *http.Request, k *Kind, u, name, _ string) {
		sent.routed = append(sent.routed, k.call+" "+u+" "+name)
	}
	c.Upstreams = nil
	var ups []*recorder
	for _, f := range fuzzUpstreams {
		fake := &fakeUpstream{name: f.name, tools: f.tools, prompts: f.prompts, uris: f.uris} // its own record of requests
		rec := &recorder{name: f.name, h: fake}
		ups = append(ups, rec)
		c.Upstreams = append(c.Upstreams, Upstream{Name: f.name, Handler: rec})
	}
	return New(c), ups, sent
}

// recorder records every body its upstream gets, era probes included, which fakeUpstream's own record
// tells apart by a substring any body can hold. It calls the fake, not an http.Handler: gosec's call
// graph resolves such a call to the gateway's ServeHTTP too, the request then a taint source (G704).
type recorder struct {
	name   string
	h      *fakeUpstream
	mu     sync.Mutex
	bodies [][]byte
}

func (r *recorder) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	b, _ := io.ReadAll(req.Body)
	r.mu.Lock()
	r.bodies = append(r.bodies, b)
	r.mu.Unlock()
	req.Body = io.NopCloser(bytes.NewReader(b))
	r.h.ServeHTTP(w, req)
}

func (r *recorder) got() [][]byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.bodies)
}

// sentTo is what the client's request named, as the gateway read it (Config.Read), and each call the
// gateway routed (Config.Routed): "<method> <upstream> <name>".
type sentTo struct {
	method, name string
	routed       []string
}

// check is why body, sent to upstream, is a request the gateway did not route by an exact lookup, or
// "": an era probe, a list, or the one call the client's prefixed name resolves to among upstream's
// own items of its kind.
func (s *sentTo) check(upstream string, body []byte) string {
	var m struct {
		Method string                     `json:"method"`
		Params map[string]json.RawMessage `json:"params"`
	}
	if err := json.Unmarshal(body, &m); err != nil {
		return "not a JSON-RPC request: " + err.Error()
	}
	if m.Method == "server/discover" {
		return ""
	}
	for _, k := range kinds {
		if m.Method == k.list {
			return ""
		}
		if m.Method != k.call {
			continue
		}
		var name string
		_ = json.Unmarshal(m.Params[k.key()], &name)
		own := fuzzItems(upstream, k)
		switch {
		case !slices.Contains(own, name) || !k.shown(name, upstream+k.sep+name):
			return "a call of a name not among its own listed items " + strconv.Quote(strings.Join(own, ","))
		case s.method != k.call || s.name != upstream+k.sep+name:
			return "the client asked for " + s.method + " " + strconv.Quote(s.name)
		case !slices.Equal(s.routed, []string{k.call + " " + upstream + " " + name}):
			return "the gateway routed " + strconv.Quote(strings.Join(s.routed, "; "))
		}
		return ""
	}
	return "a method the gateway never sends an upstream"
}

// fuzzItems are upstream's own items of k in fuzzUpstreams.
func fuzzItems(upstream string, k *Kind) []string {
	for _, f := range fuzzUpstreams {
		if f.name == upstream {
			return map[*Kind][]string{Tools: f.tools, Prompts: f.prompts, Resources: f.uris}[k]
		}
	}
	return nil
}

// badRequestCodes are the JSON-RPC codes of a 400: Parse's (a batch, a body that is no message, an
// ambiguous one), an ambiguous or unsupported protocol version, and mirrored headers that do not
// match the body (ADR-0036 §4). A gateway also passes on some errors of an upstream's with 400 or 404 (errorStatus), which
// fuzzUpstreams never send.
var badRequestCodes = []int{mcpmessage.CodeParseError, mcpmessage.CodeInvalidRequest, mcpmessage.CodeUnsupportedVersion, mcpmessage.CodeHeaderMismatch}

// answerFault is why an answer of status, content type ctype and body breaks the gateway's contract,
// or "". session is whether the request carried an Mcp-Session-Id.
func answerFault(status int, ctype string, body []byte, session bool) string {
	mt, _, _ := mime.ParseMediaType(ctype)
	switch status {
	case http.StatusOK:
		if mt != "application/json" {
			return "a 200 that is not JSON"
		}
		_, msg := rpcAnswer(body)
		return msg
	case http.StatusAccepted:
		if len(body) > 0 {
			return "a 202 with a body"
		}
		return ""
	case http.StatusBadRequest:
		if mt != "application/json" {
			return "" // the legacy adapter's refusals of its session headers, as text (legacy.go)
		}
		code, msg := rpcAnswer(body)
		if msg == "" && !slices.Contains(badRequestCodes, code) {
			return "a 400 with code " + strconv.Itoa(code)
		}
		return msg
	case http.StatusNotFound:
		if !session {
			return "a 404 without a session"
		}
		return ""
	case http.StatusMethodNotAllowed, http.StatusNotAcceptable:
		return ""
	}
	return "an undocumented status"
}

// rpcAnswer is the error code of the JSON-RPC answer b (0 for a result), and why b is not one, or "".
func rpcAnswer(b []byte) (int, string) {
	var m map[string]json.RawMessage
	if json.Unmarshal(b, &m) != nil {
		return 0, "not a JSON object"
	}
	if string(m["jsonrpc"]) != `"2.0"` {
		return 0, "no jsonrpc 2.0"
	}
	if _, ok := m["id"]; !ok {
		return 0, "no id"
	}
	result, hasResult := m["result"]
	raw, hasError := m["error"]
	switch {
	case hasResult == hasError:
		return 0, "not one of a result and an error"
	case hasResult:
		if !strings.HasPrefix(string(result), "{") {
			return 0, "a result that is not an object"
		}
		return 0, ""
	}
	var e struct {
		Code    *int    `json:"code"`
		Message *string `json:"message"`
	}
	if json.Unmarshal(raw, &e) != nil || e.Code == nil || e.Message == nil {
		return 0, "an error without an integer code and a message"
	}
	return *e.Code, ""
}

// mirrored is the Mcp-Method and Mcp-Name a client sends with body, "" when it has none.
func mirrored(body string) (method, name string) {
	var m struct {
		Method string                     `json:"method"`
		Params map[string]json.RawMessage `json:"params"`
	}
	if json.Unmarshal([]byte(body), &m) != nil {
		return "", ""
	}
	if n := mcpheader.BodyName(m.Method, m.Params); n != "" {
		name = mcpheader.HeaderValue(n)
	}
	return m.Method, name
}

// fuzzSeeds are the request bodies of this package's tests: each string literal that is a JSON-RPC
// message, and each body the post helpers build from literal arguments (requestBody); then the shapes
// that broke or nearly broke the gateway: _meta of null (#1008), params as an array, and a batch;
// and a case and a suffix variant of a prefixed name, which an exact lookup does not resolve (§6).
func fuzzSeeds(f *testing.F) []string {
	files, err := filepath.Glob("*_test.go")
	if err != nil {
		f.Fatal(err)
	}
	// The post helpers' literal arguments, by helper: _meta's index (-1: the meta constant), the
	// method's, and the params'. postMeta is left out: its callers pass a computed _meta.
	helpers := map[string][3]int{"post": {-1, 1, 2}, "postAs": {-1, 3, 4}, "postID": {-1, 2, 3}}
	seen := map[string]bool{}
	var seeds []string
	built := map[string]int{} // bodies each post helper builds, so a renamed helper fails the scan
	add := func(s string) {
		if !seen[s] {
			seen[s] = true
			seeds = append(seeds, s)
		}
	}
	fset := gotoken.NewFileSet()
	for _, file := range files {
		af, err := parser.ParseFile(fset, file, nil, parser.SkipObjectResolution)
		if err != nil {
			f.Fatal(err)
		}
		ast.Inspect(af, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.BasicLit:
				if s, ok := literal(n); ok && json.Valid([]byte(s)) && strings.Contains(s, `"jsonrpc"`) {
					add(s)
				}
			case *ast.CallExpr:
				fn, ok := n.Fun.(*ast.Ident)
				if !ok {
					return true
				}
				at, helper := helpers[fn.Name]
				if !helper || len(n.Args) <= at[2] {
					return true
				}
				m, mOK := meta, true
				if at[0] >= 0 {
					m, mOK = literal(n.Args[at[0]])
				}
				method, methodOK := literal(n.Args[at[1]])
				params, paramsOK := literal(n.Args[at[2]])
				if mOK && methodOK && paramsOK {
					built[fn.Name]++
					add(requestBody(m, method, params))
				}
			}
			return true
		})
	}
	if len(seeds) < 50 {
		f.Fatalf("found %d request bodies in the tests: is the scan broken?", len(seeds))
	}
	for h := range helpers {
		if built[h] == 0 {
			f.Fatalf("found no body %s builds: is the scan broken?", h)
		}
	}
	for _, s := range []string{
		`{"jsonrpc":"2.0","id":1,"method":"ping","params":{"_meta":null}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"a_x","arguments":{},"_meta":null}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/list","params":[]}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":[]}`,
		`[{"jsonrpc":"2.0","id":5,"method":"ping"},{"jsonrpc":"2.0","id":6,"method":"tools/list"}]`,
		requestBody(meta, "tools/call", `"name":"A_x","arguments":{}`),
		requestBody(meta, "tools/call", `"name":"zza_x","arguments":{}`),
	} {
		add(s)
	}
	return seeds
}

// literal is the value of e when it is a string literal.
func literal(e ast.Expr) (string, bool) {
	lit, ok := e.(*ast.BasicLit)
	if !ok || lit.Kind != gotoken.STRING {
		return "", false
	}
	s, err := strconv.Unquote(lit.Value)
	return s, err == nil
}
