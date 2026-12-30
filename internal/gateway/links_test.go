package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/testutil/fakeclock"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// linking is upstream a, listing tool x, prompt p and the resource file:///x, whose call of each
// answers with result, as the call names it; b lists file:///y.
func linking(results map[string]string) (a, b *fakeUpstream) {
	a = &fakeUpstream{name: "a", tools: []string{"x"}, prompts: []string{"p"}, uris: []string{"file:///x"}, results: results}
	b = &fakeUpstream{name: "b", tools: []string{"y"}, uris: []string{"file:///y"}}
	return a, b
}

// uris are the URIs at each path of a result, in order: a path is a list of keys and array indexes.
func uris(t *testing.T, out map[string]any, paths ...[]any) []string {
	t.Helper()
	var got []string
	for _, p := range paths {
		v := out["result"]
		for _, step := range p {
			switch s := step.(type) {
			case string:
				m, _ := v.(map[string]any)
				v = m[s]
			case int:
				a, _ := v.([]any)
				if s >= len(a) {
					t.Fatalf("no item %d at %v in %v", s, p, out)
				}
				v = a[s]
			}
		}
		u, _ := v.(string)
		got = append(got, u)
	}
	return got
}

// ADR-0036 §6 as amended (#1011): a resource URI in a result's typed fields comes back as the
// caller's resources list names it, <upstream>+<uri>, and reads back through the gateway; a URI the
// caller's list does not hold for that upstream (an unlisted resource, or another upstream's) is left
// as the upstream gave it, as is every other field.
func TestAResourceURIInAResultComesBackPrefixedAndReadsBack(t *testing.T) {
	link := func(uri string) string { return `{"type":"resource_link","uri":"` + uri + `","name":"n"}` }
	embedded := func(uri string) string {
		return `{"type":"resource","resource":{"uri":"` + uri + `","text":"t"}}`
	}
	for _, c := range []struct {
		name, method, params, result string
		paths                        [][]any
		want                         []string
	}{
		{"a tool's links and embedded resources", "tools/call", `"name":"a_x"`,
			`{"resultType":"complete","content":[{"type":"text","text":"file:///x"},` + link("file:///x") + "," + embedded("file:///x") + "," +
				link("file:///unlisted") + "," + link("file:///y") + `],"structuredContent":{"uri":"file:///x"}}`,
			[][]any{{"content", 0, "text"}, {"content", 1, "uri"}, {"content", 2, "resource", "uri"}, {"content", 3, "uri"}, {"content", 4, "uri"}, {"structuredContent", "uri"}},
			[]string{"file:///x", "a+file:///x", "a+file:///x", "file:///unlisted", "file:///y", "file:///x"}},
		{"a prompt's messages", "prompts/get", `"name":"a_p"`,
			`{"resultType":"complete","messages":[{"role":"user","content":` + link("file:///x") + `},{"role":"user","content":` + embedded("file:///x") +
				`},{"role":"user","content":` + link("file:///unlisted") + `}]}`,
			[][]any{{"messages", 0, "content", "uri"}, {"messages", 1, "content", "resource", "uri"}, {"messages", 2, "content", "uri"}},
			[]string{"a+file:///x", "a+file:///x", "file:///unlisted"}},
		{"a read's contents", "resources/read", `"uri":"a+file:///x"`,
			`{"resultType":"complete","contents":[{"uri":"file:///x","text":"t"},{"uri":"file:///x/part","text":"u"}]}`,
			[][]any{{"contents", 0, "uri"}, {"contents", 1, "uri"}},
			[]string{"a+file:///x", "file:///x/part"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			a, b := linking(map[string]string{"x": c.result, "p": c.result, "file:///x": c.result})
			g, _ := newGateway(t, time.Now, a, b)
			_, out := postAs(g, "user", "alice", c.method, c.params, time.Time{})
			if got := uris(t, out, c.paths...); !slices.Equal(got, c.want) {
				t.Errorf("URIs %q, want %q", got, c.want)
			}
		})
	}
	t.Run("read back", func(t *testing.T) {
		a, b := linking(map[string]string{"x": `{"resultType":"complete","content":[` + link("file:///x") + `]}`})
		g, _ := newGateway(t, time.Now, a, b)
		_, out := postAs(g, "user", "alice", "tools/call", `"name":"a_x"`, time.Time{})
		uri := uris(t, out, []any{"content", 0, "uri"})[0]
		_, read := postAs(g, "user", "alice", "resources/read", `"uri":"`+uri+`"`, time.Time{})
		if got := uris(t, read, []any{"contents", 0, "uri"}, []any{"contents", 0, "text"}); !slices.Equal(got, []string{"a+file:///x", "a:file:///x"}) {
			t.Errorf("reading the link %s: %v, want a's file:///x", uri, read)
		}
	})
}

// A result whose typed URI fields name nothing a client could read back, or that has none, is
// answered byte for byte as the upstream gave it (#1011): a URI that is not a string, null or empty,
// a block of no or another type, a result that is not an object, and an error.
func TestAResultWithNoURIToPrefixIsAnsweredAsTheUpstreamGaveIt(t *testing.T) {
	for name, result := range map[string]string{
		"a number":           `{"resultType":"complete","content":[{"type":"resource_link","uri":7,"name":"n"}]}`,
		"null":               `{"resultType":"complete","content":[{"type":"resource_link","uri":null,"name":"n"}]}`,
		"empty":              `{"resultType":"complete","content":[{"type":"resource_link","uri":"","name":"n"}]}`,
		"no type":            `{"resultType":"complete","content":[{"uri":"file:///x"}]}`,
		"another type":       `{"resultType":"complete","content":[{"type":"image","uri":"file:///x","data":"","mimeType":"image/png"}]}`,
		"a resource of null": `{"resultType":"complete","content":[{"type":"resource","resource":null}]}`,
		"content not a list": `{"resultType":"complete","content":{"type":"resource_link","uri":"file:///x"}}`,
		"not an object":      `["file:///x"]`,
		"text only":          `{"resultType":"complete","content":[{"type":"text","text":"file:///x"}]}`,
	} {
		t.Run(name, func(t *testing.T) {
			a, b := linking(map[string]string{"x": result})
			g, _ := newGateway(t, time.Now, a, b)
			w := postID(g, caller("alice"), "tools/call", `"name":"a_x"`)
			var got struct{ Result json.RawMessage }
			_ = json.Unmarshal(w.Body.Bytes(), &got)
			var want bytes.Buffer
			_ = json.Compact(&want, []byte(result))
			if !bytes.Equal(got.Result, want.Bytes()) {
				t.Errorf("result %s, want %s", got.Result, want.Bytes())
			}
			if n := countCalls(a, "resources/list") + countCalls(b, "resources/list"); n != 0 {
				t.Errorf("%d resources/list requests, want none: the result holds no URI to prefix", n)
			}
		})
	}
	t.Run("an error", func(t *testing.T) {
		a, b := linking(nil)
		g, _ := newGateway(t, time.Now, a, b)
		g.c.Upstreams[0].Handler = modern(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !strings.Contains(r.Header.Get("Mcp-Method"), "tools/call") {
				a.ServeHTTP(w, r)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"error":{"code":-32602,"message":"no","data":{"uri":"file:///x"}}}`))
		}))
		w := postID(g, caller("alice"), "tools/call", `"name":"a_x"`)
		if !strings.Contains(w.Body.String(), `"data":{"uri":"file:///x"}`) || countCalls(a, "resources/list") != 0 {
			t.Errorf("error answer %s, want the upstream's data unchanged and no resources/list", w.Body)
		}
	})
}

// A tools/call whose result holds no resource URI asks no upstream for its resources list; one that
// does reads the caller's resources list as a resources/read would, fetched once and then cached
// (#1011, the four conditions: lazily, the same catalogue and freshness).
func TestOnlyAResultWithAResourceURIReadsTheCallersResourcesList(t *testing.T) {
	a, b := linking(map[string]string{"x": `{"resultType":"complete","content":[{"type":"resource_link","uri":"file:///x","name":"n"}]}`})
	a.tools = []string{"x", "plain"}
	g, _ := newGateway(t, time.Now, a, b)
	postAs(g, "user", "alice", "tools/call", `"name":"a_plain"`, time.Time{})
	if n := countCalls(a, "resources/list") + countCalls(b, "resources/list"); n != 0 {
		t.Fatalf("a call with no link: %d resources/list requests, want none", n)
	}
	for range 2 {
		postAs(g, "user", "alice", "tools/call", `"name":"a_x"`, time.Time{})
	}
	if na, nb := countCalls(a, "resources/list"), countCalls(b, "resources/list"); na != 1 || nb != 1 {
		t.Errorf("two calls with a link: resources/list %d to a and %d to b, want 1 each, then the cached list", na, nb)
	}
}

// A URI the caller's tool permissions do not let it read is not in its resources list, so a result's
// link to it is left as the upstream gave it: the prefixed form is shown only for what the caller
// may read (#1011, §4).
func TestALinkToAResourceTheCallerMayNotReadIsLeftUnprefixed(t *testing.T) {
	a, b := linking(map[string]string{"x": `{"resultType":"complete","content":[{"type":"resource_link","uri":"file:///x","name":"n"},{"type":"resource_link","uri":"file:///z","name":"n"}]}`})
	a.uris = []string{"file:///x", "file:///z"}
	g, _ := newGateway(t, time.Now, a, b)
	g.c.Permit = (&permits{allowed: map[string][]string{"alice": {"tool x", "resource file:///x"}}}).permit
	_, out := postAs(g, "user", "alice", "tools/call", `"name":"a_x"`, time.Time{})
	if got := uris(t, out, []any{"content", 0, "uri"}, []any{"content", 1, "uri"}); !slices.Equal(got, []string{"a+file:///x", "file:///z"}) {
		t.Errorf("URIs %q, want a+file:///x and file:///z as the upstream gave it", got)
	}
}

// An upstream left out of the caller's resources list still has its last good list there (§5), so a
// link to one of its resources keeps the prefixed form; reading it answers that the upstream is
// unavailable instead of a name the client could never follow (#1011).
func TestALinkToALeftOutUpstreamsResourceKeepsItsPrefix(t *testing.T) {
	clock := fakeclock.New(time.Now())
	a, b := linking(map[string]string{"x": `{"resultType":"complete","content":[{"type":"resource_link","uri":"file:///x","name":"n"}]}`})
	g, _ := newGateway(t, clock.Now, a, b)
	postAs(g, "user", "alice", "resources/list", "", time.Time{})
	a.mu.Lock()
	a.listError = map[string]int{"resources/list": -32603}
	a.mu.Unlock()
	clock.Advance(2 * g.c.CacheFor)
	_, out := postAs(g, "user", "alice", "tools/call", `"name":"a_x"`, time.Time{})
	if got := uris(t, out, []any{"content", 0, "uri"}); !slices.Equal(got, []string{"a+file:///x"}) {
		t.Errorf("link %q, want a+file:///x from a's last good list", got)
	}
	if _, read := postAs(g, "user", "alice", "resources/read", `"uri":"a+file:///x"`, time.Time{}); !strings.Contains(fmt.Sprint(read["error"]), "temporarily unavailable") {
		t.Errorf("reading the link answered %v, want that a is temporarily unavailable", read)
	}
}

// A link that is already another upstream's resource as the caller's list names it gets the answering upstream's
// name too, in each typed field, so reading it back asks no other upstream (#1321). One that only looks like it, of a
// resource no list holds, is left as it is: it reads back as not found.
func TestALinkNamingAnotherUpstreamsResourceReadsNothingThere(t *testing.T) {
	const theirs, unlisted = "b+file:///y", "b+file:///unlisted"
	a, b := linking(map[string]string{
		"x": `{"resultType":"complete","content":[{"type":"resource_link","uri":"` + theirs + `","name":"n"},{"type":"resource","resource":{"uri":"` + theirs + `","text":"t"}},{"type":"resource_link","uri":"` + unlisted + `","name":"n"}]}`,
	})
	g, _ := newGateway(t, time.Now, a, b)
	_, out := postAs(g, "user", "alice", "tools/call", `"name":"a_x"`, time.Time{})
	got := uris(t, out, []any{"content", 0, "uri"}, []any{"content", 1, "resource", "uri"}, []any{"content", 2, "uri"})
	if !slices.Equal(got, []string{"a+" + theirs, "a+" + theirs, unlisted}) {
		t.Fatalf("URIs %q, want b's resource under a's name twice, and the unlisted one as it was", got)
	}
	for _, uri := range got {
		if _, read := postAs(g, "user", "alice", "resources/read", `"uri":"`+uri+`"`, time.Time{}); !strings.Contains(fmt.Sprint(read["error"]), "not found") {
			t.Errorf("reading %s answered %v, want not found", uri, read)
		}
	}
}

// A real 2026-07-28 client, go-sdk's, follows a resource_link a tool returned, and reads an
// embedded resource's URI back, through the gateway (#1011).
func TestTheGoSDKClientFollowsAToolsResourceLinkThroughTheGateway(t *testing.T) {
	// one upstream: this is a real client SDK following a link; which upstream's URI is prefixed is
	// pinned with two upstreams by the tests above.
	s := mcp.NewServer(&mcp.Implementation{Name: "a", Version: "1"}, nil)
	mcp.AddTool(s, &mcp.Tool{Name: "x"}, func(context.Context, *mcp.CallToolRequest, struct{}) (*mcp.CallToolResult, any, error) {
		return &mcp.CallToolResult{Content: []mcp.Content{
			&mcp.ResourceLink{URI: "file:///x", Name: "x"},
			&mcp.EmbeddedResource{Resource: &mcp.ResourceContents{URI: "file:///x", Text: "inline"}},
		}}, nil, nil
	})
	s.AddResource(&mcp.Resource{URI: "file:///x", Name: "x"}, func(_ context.Context, req *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
		return &mcp.ReadResourceResult{Contents: []*mcp.ResourceContents{{URI: req.Params.URI, Text: "a:" + req.Params.URI}}}, nil
	})
	up := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return s }, &mcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true})
	g := New(Config{Upstreams: []Upstream{{Name: "a", Handler: up}},
		ListTimeout: 5 * time.Second, CacheFor: time.Minute, MaxListBytes: 1 << 20, MaxCallBytes: 1 << 20, MaxListItems: 100})
	srv := sdkServer(t, g)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "c", Version: "1"}, nil).Connect(ctx, &mcp.StreamableClientTransport{Endpoint: srv.URL}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cs.Close() }()
	res, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: "a_x"})
	if err != nil || len(res.Content) != 2 {
		t.Fatalf("calling a_x: %v %+v", err, res)
	}
	link, _ := res.Content[0].(*mcp.ResourceLink)
	emb, _ := res.Content[1].(*mcp.EmbeddedResource)
	if link == nil || emb == nil || link.URI != "a+file:///x" || emb.Resource.URI != "a+file:///x" {
		t.Fatalf("content %+v, want a link and an embedded resource at a+file:///x", res.Content)
	}
	read, err := cs.ReadResource(ctx, &mcp.ReadResourceParams{URI: link.URI})
	if err != nil || len(read.Contents) != 1 || read.Contents[0].URI != "a+file:///x" || read.Contents[0].Text != "a:file:///x" {
		t.Errorf("following the link: %v %+v, want a's file:///x at a+file:///x", err, read)
	}
}
