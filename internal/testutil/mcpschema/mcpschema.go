// Package mcpschema checks in tests a message byward writes itself against MCP's own JSON schema of
// the revision its reader speaks (testdata/README.md), and finds the code that writes one.
package mcpschema

import (
	"cmp"
	"embed"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/google/jsonschema-go/jsonschema"

	"github.com/byward-dev/byward/internal/testutil/gosource"
	"github.com/byward-dev/byward/internal/testutil/ssedata"
)

// The revisions with a schema here.
const (
	V20251125 = "2025-11-25"
	V20260728 = "2026-07-28"
)

// revisionsHere are all of them.
var revisionsHere = []string{V20251125, V20260728}

//go:embed testdata/*.json
var files embed.FS

// results are the definitions of the result that answers a request, by its method: MCP's schema names
// no such pair in a form a program can read in both revisions.
var results = map[string]string{
	"initialize":               "InitializeResult",
	"server/discover":          "DiscoverResult",
	"ping":                     "EmptyResult",
	"tools/list":               "ListToolsResult",
	"tools/call":               "CallToolResult",
	"prompts/list":             "ListPromptsResult",
	"prompts/get":              "GetPromptResult",
	"resources/list":           "ListResourcesResult",
	"resources/templates/list": "ListResourceTemplatesResult",
	"resources/read":           "ReadResourceResult",
	"subscriptions/listen":     "SubscriptionsListenResult",
	"completion/complete":      "CompleteResult",
	"elicitation/create":       "ElicitResult",
}

// asksForInput are the requests an InputRequiredResult may answer, in a revision that has one.
var asksForInput = []string{"tools/call", "prompts/get", "resources/read"}

// Check is why msg breaks revision's schema, nil when it does not. msg answers a request with method,
// or is a request or notification of its own, whose method tells its definition. A result of a request
// the revision does not define, and a request or notification it does not define, are errors too.
func Check(revision, method string, msg []byte) error {
	var m struct {
		Method string          `json:"method"`
		Result json.RawMessage `json:"result"`
		Error  *struct {
			Code float64 `json:"code"`
		} `json:"error"`
	}
	if err := json.Unmarshal(msg, &m); err != nil {
		return err
	}
	defs, err := definitions(revision)
	if err != nil {
		return err
	}
	switch {
	case m.Method != "":
		return validate(revision, withMethod(defs, m.Method), m.Method, msg)
	case m.Error != nil:
		return validate(revision, cmp.Or(withCode(defs, m.Error.Code), "JSONRPCErrorResponse"), method, msg)
	}
	// First, so that a result MCP has no definition of is still held to what every result needs.
	if err := validate(revision, "JSONRPCResultResponse", method, msg); err != nil {
		return err
	}
	if withMethod(defs, method) == "" {
		return fmt.Errorf("MCP %s defines no %s", revision, method)
	}
	def := results[method]
	if def == "" {
		return fmt.Errorf("results in mcpschema.go lacks the result of %s: add it", method)
	}
	var kind struct {
		ResultType string `json:"resultType"`
	}
	if _ = json.Unmarshal(m.Result, &kind); kind.ResultType == "input_required" && slices.Contains(asksForInput, method) && defs["InputRequiredResult"] != nil {
		def = "InputRequiredResult"
	}
	return validate(revision, def, method, m.Result)
}

// withMethod is the name of the request or notification with method in defs, "" when none has it.
func withMethod(defs map[string]*jsonschema.Schema, method string) string {
	return named(defs, func(d *jsonschema.Schema) bool { return isConst(d.Properties["method"], method) })
}

// withCode is the name of the error response in defs that has code for its own, "" when none has.
func withCode(defs map[string]*jsonschema.Schema, code float64) string {
	return named(defs, func(d *jsonschema.Schema) bool {
		e := d.Properties["error"]
		return e != nil && slices.ContainsFunc(e.AllOf, func(s *jsonschema.Schema) bool { return isConst(s.Properties["code"], code) })
	})
}

// named is the first name in defs, in order, whose definition is has.
func named(defs map[string]*jsonschema.Schema, is func(*jsonschema.Schema) bool) string {
	for _, name := range slices.Sorted(maps.Keys(defs)) {
		if is(defs[name]) {
			return name
		}
	}
	return ""
}

func isConst(s *jsonschema.Schema, v any) bool { return s != nil && s.Const != nil && *s.Const == v }

// validate is why raw breaks revision's definition def, of a message about method.
func validate(revision, def, method string, raw json.RawMessage) error {
	s, err := definition(revision, def)
	if err != nil {
		return fmt.Errorf("%s: %w", method, err)
	}
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return err
	}
	return s.Validate(v)
}

var (
	mu       sync.Mutex
	parsed   = map[string]map[string]*jsonschema.Schema{}
	resolved = map[[2]string]*jsonschema.Resolved{}
)

// load reads revision's schema.
func load(revision string) (*jsonschema.Schema, error) {
	b, err := files.ReadFile("testdata/" + revision + ".json")
	if err != nil {
		return nil, err
	}
	s := &jsonschema.Schema{}
	return s, json.Unmarshal(b, s)
}

// definitions are revision's definitions, to look one up in.
func definitions(revision string) (map[string]*jsonschema.Schema, error) {
	mu.Lock()
	defer mu.Unlock()
	if defs := parsed[revision]; defs != nil {
		return defs, nil
	}
	s, err := load(revision)
	if err != nil {
		return nil, err
	}
	parsed[revision] = s.Defs
	return s.Defs, nil
}

// definition is revision's definition def, ready to validate with.
func definition(revision, def string) (*jsonschema.Resolved, error) {
	mu.Lock()
	defer mu.Unlock()
	key := [2]string{revision, def}
	if r := resolved[key]; r != nil {
		return r, nil
	}
	s, err := load(revision)
	if err != nil {
		return nil, err
	}
	if s.Defs[def] == nil {
		return nil, fmt.Errorf("MCP %s defines no such message %s", revision, def)
	}
	s.Ref = "#/$defs/" + def
	r, err := s.Resolve(nil)
	if err != nil {
		return nil, err
	}
	resolved[key] = r
	return r, nil
}

// builders are the functions of internal/upstream/answer that write a whole message.
var builders = []string{"Error", "ErrorWithData", "JSONRPC", "Timeout", "Pong", "ListenComplete"}

// Row is one message byward writes a client or an upstream itself, with the code that builds it.
type Row struct {
	Site     string                    // as Sites names it
	Revision string                    // its reader's; "" when the same bytes go to a client of every revision
	Method   string                    // of the request it answers; of no use for a request or a notification
	Want     string                    // in the message: it tells it from any other
	Breaks   string                    // in why it breaks the schema, for one known to; the test fails once it no longer does
	Send     func(t *testing.T) string // has byward write it: a JSON body, or an event stream's text
}

// Table checks each of rows against MCP's schema, and that rows name every site of the package in dir
// (Sites, with writers) but those in uncovered, by site, with why no row can hold it.
func Table(t *testing.T, dir string, writers []string, uncovered map[string]string, rows []Row) {
	t.Helper()
	sites := Sites(t, dir, writers...)
	for _, s := range sites {
		if uncovered[s] == "" && !slices.ContainsFunc(rows, func(r Row) bool { return r.Site == s }) {
			t.Errorf("%s: %q writes a message no row checks against MCP's schema: add one, or say in uncovered why none can", dir, s)
		}
	}
	for s := range uncovered {
		if !slices.Contains(sites, s) {
			t.Errorf("uncovered names %q, which writes no message", s)
		}
		if slices.ContainsFunc(rows, func(r Row) bool { return r.Site == s }) {
			t.Errorf("uncovered names %q, which a row checks", s)
		}
	}
	for _, r := range rows {
		revisions := []string{r.Revision}
		if r.Revision == "" {
			revisions = revisionsHere
		}
		t.Run(r.Site+"/"+r.Revision+" "+r.Method, func(t *testing.T) {
			if !slices.Contains(sites, r.Site) {
				t.Errorf("no code in %s is the site %q", dir, r.Site)
			}
			msg := message(t, r.Send(t), r.Want)
			for _, v := range revisions {
				err := Check(v, r.Method, msg)
				switch {
				case r.Breaks == "" && err != nil:
					t.Errorf("%s breaks MCP %s: %v", msg, v, err)
				case r.Breaks != "" && err == nil:
					t.Errorf("%s keeps to MCP %s now: clear the row's Breaks", msg, v)
				case r.Breaks != "" && !strings.Contains(err.Error(), r.Breaks):
					t.Errorf("%s breaks MCP %s another way than known (%s): %v", msg, v, r.Breaks, err)
				}
			}
		})
	}
}

// message is the one message in sent that holds want.
func message(t *testing.T, sent, want string) []byte {
	t.Helper()
	msgs := []string{sent}
	if !strings.HasPrefix(sent, "{") { // an event stream
		msgs = nil
		for d := range ssedata.Read(strings.NewReader(sent)) {
			msgs = append(msgs, d)
		}
	}
	msgs = slices.DeleteFunc(msgs, func(m string) bool { return !strings.Contains(m, want) })
	if want == "" || len(msgs) != 1 {
		t.Fatalf("%d messages hold %q, want one: %s", len(msgs), want, sent)
	}
	return []byte(msgs[0])
}

// Sites are the places in the package in dir that write a message byward builds itself: each outermost
// call of one of writers or of an answer builder, and outside those each map literal with a "jsonrpc"
// or "resultType" key and each string literal that begins a message. A bare writer of bytes built
// elsewhere is none, and one of writers has none in its own body: it writes what its callers give it.
//
// A site is named "<function>: <what>": what is the first string literal among a call's arguments,
// those inside a composite literal aside, or the function it calls when there is none; a map is "map"
// and a string "literal". One with a name already taken gets " #2" and so on. A package with no site
// fails t: the scan no longer sees what it is for.
func Sites(t testing.TB, dir string, writers ...string) []string {
	t.Helper()
	var out []string
	for _, path := range gosource.Package(t, dir) {
		f, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		pkg := gosource.ImportName(f, "github.com/byward-dev/byward/internal/upstream/answer")
		gosource.EachDecl(f, func(owner string, n ast.Node) {
			if slices.Contains(writers, owner) {
				return // it writes what its callers give it
			}
			ast.Inspect(n, func(n ast.Node) bool {
				what, ok := site(n, pkg, writers)
				if !ok {
					return true
				}
				out = append(out, unique(out, owner+": "+what))
				return false
			})
		})
	}
	if len(out) == 0 {
		t.Fatalf("no code in %s writes a message of byward's own: the scan finds nothing to check", dir)
	}
	return out
}

func unique(taken []string, name string) string {
	for i, n := 2, name; ; i++ {
		if !slices.Contains(taken, n) {
			return n
		}
		n = name + " #" + strconv.Itoa(i)
	}
}

// site is what n writes, when n is a site (Sites).
func site(n ast.Node, answerPkg string, writers []string) (string, bool) {
	var called string
	switch n := n.(type) {
	case *ast.BasicLit:
		if v, err := strconv.Unquote(n.Value); n.Kind == token.STRING && err == nil && strings.HasPrefix(v, `{"jsonrpc"`) {
			return "literal", true
		}
		return "", false
	case *ast.CompositeLit:
		if !hasKey(n, "jsonrpc") && !hasKey(n, "resultType") {
			return "", false
		}
		called = "map"
	case *ast.CallExpr:
		switch fun := n.Fun.(type) {
		case *ast.Ident:
			if !slices.Contains(writers, fun.Name) {
				return "", false
			}
			called = fun.Name
		case *ast.SelectorExpr:
			x, ok := fun.X.(*ast.Ident)
			if !ok || answerPkg == "" || x.Name != answerPkg || !slices.Contains(builders, fun.Sel.Name) {
				return "", false
			}
			called = fun.Sel.Name
		default:
			return "", false
		}
	default:
		return "", false
	}
	text := ""
	ast.Inspect(n, func(n ast.Node) bool {
		if _, ok := n.(*ast.CompositeLit); ok {
			return false
		}
		if b, ok := n.(*ast.BasicLit); ok && b.Kind == token.STRING && text == "" {
			text, _ = strconv.Unquote(b.Value)
		}
		return true
	})
	if text == "" {
		return called, true
	}
	return strings.TrimSpace(text), true
}

func hasKey(c *ast.CompositeLit, key string) bool {
	return slices.ContainsFunc(c.Elts, func(e ast.Expr) bool {
		kv, ok := e.(*ast.KeyValueExpr)
		if !ok {
			return false
		}
		b, ok := kv.Key.(*ast.BasicLit)
		return ok && b.Value == strconv.Quote(key)
	})
}
