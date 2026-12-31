package mcpschema

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/byward-dev/byward/internal/testutil/gosource"
	"github.com/byward-dev/byward/internal/testutil/recordtb"
)

func TestCheckHoldsAMessageToItsRevisionsSchema(t *testing.T) {
	const tool = `{"jsonrpc":"2.0","id":1,"result":{"content":[],"isError":true}}`
	for _, c := range []struct{ name, revision, method, msg, want string }{
		{"2025-11-25 needs no resultType", V20251125, "tools/call", tool, ""},
		{"2026-07-28 does", V20260728, "tools/call", tool, "resultType"},
		{"a result of its method's own shape", V20260728, "tools/list", `{"jsonrpc":"2.0","id":1,"result":{"resultType":"complete","ttlMs":0,"cacheScope":"private","tools":[]}}`, ""},
		{"a result lacking a member of its method's", V20260728, "tools/list", `{"jsonrpc":"2.0","id":1,"result":{"resultType":"complete","tools":[]}}`, "ttlMs"},
		{"a call that asks for input", V20260728, "tools/call", `{"jsonrpc":"2.0","id":1,"result":{"resultType":"input_required","requestState":"s"}}`, ""},
		{"a call that asks for input, not one of those that may", V20260728, "tools/list", `{"jsonrpc":"2.0","id":1,"result":{"resultType":"input_required","requestState":"s"}}`, "tools"},
		{"an error with a shape of its own", V20260728, "tools/list", `{"jsonrpc":"2.0","id":1,"error":{"code":-32022,"message":"no","data":{"requested":"x"}}}`, "supported"},
		{"the same code before it had one", V20251125, "tools/list", `{"jsonrpc":"2.0","id":1,"error":{"code":-32022,"message":"no"}}`, ""},
		{"a result of a request the revision has not", V20260728, "ping", `{"jsonrpc":"2.0","id":1,"result":{"resultType":"complete"}}`, "defines no"},
		{"an error", V20251125, "ping", `{"jsonrpc":"2.0","id":"a","error":{"code":-32601,"message":"no"}}`, ""},
		{"an error whose id is null", V20251125, "ping", `{"jsonrpc":"2.0","id":null,"error":{"code":-32601,"message":"no"}}`, "RequestId"},
		{"a notification", V20260728, "subscriptions/listen", `{"jsonrpc":"2.0","method":"notifications/tools/list_changed"}`, ""},
		{"a notification the schema has not", V20251125, "ping", `{"jsonrpc":"2.0","method":"notifications/subscriptions/acknowledged"}`, "defines no"},
		{"a request, by its method", V20251125, "", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"x"}}`, ""},
		{"a request lacking what its revision needs", V20260728, "", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"x"}}`, "_meta"},
		{"a method the schema has not", V20260728, "groups/list", `{"jsonrpc":"2.0","id":1,"result":{"resultType":"complete"}}`, "defines no"},
		{"the same, lacking what every result needs", V20260728, "groups/list", `{"jsonrpc":"2.0","id":1,"result":{}}`, "resultType"},
		{"not JSON", V20260728, "ping", `x`, "invalid character"},
	} {
		t.Run(c.name, func(t *testing.T) {
			err := Check(c.revision, c.method, []byte(c.msg))
			if (err == nil) != (c.want == "") || err != nil && !strings.Contains(err.Error(), c.want) {
				t.Errorf("%v, want %q in it (none when empty)", err, c.want)
			}
		})
	}
}

// Sites names each way a message is built, and only those.
func TestSitesFindsEachPlaceThatBuildsAMessage(t *testing.T) {
	dir := t.TempDir()
	write := func(src string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, "a.go"), []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(`package a

import reply "github.com/byward-dev/byward/internal/upstream/answer"

func a() { put(1, reply.Error(nil, 1, "first")); reply.Error(nil, 1, "first"); reply.Pong(nil) }
func b() { reply.MarkProxyAnswer(nil, ""); reply.Encode(map[string]any{"jsonrpc": "2.0", "id": 1}); _ = map[string]any{"id": 1} }
func c() { put(1, []byte("mine")); other("x") }
func d() { _ = []byte("{\"jsonrpc\":\"2.0\"}"); _ = "{\"id\":1}" }
func put() { reply.Error(nil, 1, "its callers'") }
`)
	want := []string{"a: first", "a: first #2", "a: Pong", "b: map", "c: mine", "d: literal"}
	if got := Sites(t, dir, "put"); !slices.Equal(got, want) {
		t.Errorf("found %q, want %q", got, want)
	}
	write("package a\n\nfunc a() {}\n")
	if rec := recordtb.Run(t, func(tb testing.TB) { Sites(tb, dir) }); !rec.Failed() {
		t.Error("a package that writes no message passes: a scan that finds nothing must fail")
	}
}

// builders are every function of internal/upstream/answer that returns a message, so the scan misses none; Encode
// writes what its caller builds, a map the scan finds itself.
func TestBuildersAreEveryFunctionThatReturnsAMessage(t *testing.T) {
	var got []string
	for _, path := range gosource.Package(t, "../../upstream/answer") {
		f, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range f.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok || fn.Type.Results == nil || len(fn.Type.Results.List) != 1 || fn.Name.Name == "Encode" {
				continue
			}
			if a, ok := fn.Type.Results.List[0].Type.(*ast.ArrayType); ok && a.Len == nil {
				got = append(got, fn.Name.Name)
			}
		}
	}
	if want := slices.Sorted(slices.Values(builders)); !slices.Equal(slices.Sorted(slices.Values(got)), want) {
		t.Errorf("answer's functions that return a message are %q, builders %q", got, want)
	}
}

// Only these packages build a message with internal/upstream/answer, so only these need a table.
func TestEveryPackageThatBuildsAnAnswerHasATable(t *testing.T) {
	const root = "../../.."
	want := []string{"internal/gateway", "internal/upstream/relay", "internal/upstream/stdio"}
	var got []string
	for _, f := range gosource.Read(t, root) {
		dir := filepath.ToSlash(filepath.Dir(f.Rel))
		if dir == "internal/upstream/answer" || strings.HasPrefix(dir, "internal/testutil/") || slices.Contains(got, dir) {
			continue
		}
		if slices.ContainsFunc(builders, func(b string) bool { return strings.Contains(string(f.Src), "answer."+b+"(") }) {
			got = append(got, dir)
		}
	}
	if slices.Sort(got); !slices.Equal(got, want) {
		t.Errorf("packages %q build answers, want %q: give a new one a table (Table)", got, want)
	}
	for _, dir := range want {
		src, err := os.ReadFile(filepath.Join(root, dir, "schema_test.go")) //nolint:gosec // G304: a file of this repository
		if err != nil || !strings.Contains(string(src), "mcpschema.Table(") {
			t.Errorf("%s has no table: %v", dir, err)
		}
	}
}

// Every schema file is one Table checks a message of every revision against.
func TestEverySchemaHereIsARevisionTheTablesCheck(t *testing.T) {
	entries, err := files.ReadDir("testdata")
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range entries {
		got = append(got, strings.TrimSuffix(e.Name(), ".json"))
	}
	if !slices.Equal(got, revisionsHere) {
		t.Errorf("schemas of %q, revisionsHere %q", got, revisionsHere)
	}
}
