package server

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/audit"
	"github.com/byward-dev/byward/internal/mcpsession"
	"github.com/byward-dev/byward/internal/token"
)

// The MCP elicitation examples of the 2025-11-25 specification (client/elicitation), whose params
// the 2026-07-28 input requests carry too.
const (
	formParams = `{"mode":"form","message":"Please provide your GitHub username","requestedSchema":{"type":"object","properties":{"name":{"type":"string"}},"required":["name"]}}`
	urlParams  = `{"mode":"url","elicitationId":"550e8400-e29b-41d4-a716-446655440000","url":"https://mcp.example.com/ui/set_api_key","message":"Please provide your API key to continue."}`
	elicitForm = `{"jsonrpc":"2.0","id":"elicit-1","method":"elicitation/create","params":` + formParams + `}`
	elicitURL  = `{"jsonrpc":"2.0","id":"elicit-1","method":"elicitation/create","params":` + urlParams + `}`
	// elicitingInitialize declares both modes, as a client must before a server sends either.
	elicitingInitialize = `{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{"elicitation":{"form":{},"url":{}}},"clientInfo":{"name":"t","version":"0"}}}`
)

// A legacy-era server-to-client request through the whole wired proxy (New), with real proxy
// tokens: the upstream sends elicitation/create in the middle of a tools/call's event stream, the
// user's client POSTs its answer, a body that is only a JSON-RPC response, under its sealed
// Mcp-Session-Id, and the upstream gets exactly that body under its own session ID, then finishes
// the call on the stream still open. The answer takes a second request slot beside the call's, so
// it passes admit with two; it is audited with no method and its 202. The same answer under another
// user's token is refused, and never reaches the upstream.
func TestAnElicitationMidToolCallReachesTheUserAndTheirAnswerReachesTheUpstream(t *testing.T) {
	const upstreamSession = "upstream-session-1"
	for _, tc := range []struct {
		name, request, answer string
		otherUserFirst        bool // another user POSTs the answer under this session first
	}{
		{name: "form mode accepted", request: elicitForm, answer: `{"action":"accept","content":{"name":"octocat"}}`},
		{name: "URL mode accepted", request: elicitURL, answer: `{"action":"accept"}`},
		{name: "declined", request: elicitForm, answer: `{"action":"decline"}`},
		{name: "answered under another user's token", request: elicitForm, answer: `{"action":"accept","content":{"name":"octocat"}}`, otherUserFirst: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := newAssertingLogged(t, "json")
			answerBody := `{"jsonrpc":"2.0","id":"elicit-1","result":` + tc.answer + `}`
			answered := make(chan json.RawMessage, 1)
			metricsAtAnswer := make(chan string, 1)
			a.up.Handler = func(w http.ResponseWriter, r *http.Request) {
				var m struct {
					Method string
					Result json.RawMessage
				}
				b, _ := io.ReadAll(r.Body)
				_ = json.Unmarshal(b, &m)
				switch m.Method {
				case "initialize":
					w.Header().Set(mcpsession.Header, upstreamSession)
					w.Header().Set("Content-Type", "application/json")
					_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":0,"result":{"protocolVersion":"2025-11-25","capabilities":{},"serverInfo":{"name":"up","version":"0"}}}`)
				case "tools/call":
					w.Header().Set("Content-Type", "text/event-stream")
					_, _ = fmt.Fprintf(w, "data: %s\n\n", tc.request)
					w.(http.Flusher).Flush()
					select {
					case res := <-answered:
						_, _ = fmt.Fprintf(w, `data: {"jsonrpc":"2.0","id":7,"result":{"content":[],"structuredContent":%s}}`+"\n\n", res)
					case <-r.Context().Done():
					case <-time.After(10 * time.Second):
					}
				case "": // the client's answer
					_, body := getBody(t, a.internal, "127.0.0.1:9090", "/metrics") // not internalMetrics: no t.Fatal off the test goroutine
					metricsAtAnswer <- body
					answered <- m.Result
					w.WriteHeader(http.StatusAccepted)
				}
			}
			srv := httptest.NewServer(a.public)
			t.Cleanup(srv.Close)
			now := time.Now()
			seal := func(subject string) string {
				tok, err := a.sealer.Seal(token.Access, token.Claims{GrantID: "g-" + subject, Subject: subject, ClientID: "claude-code", IssuedAt: now, ExpiresAt: now.Add(time.Hour)})
				if err != nil {
					t.Fatal(err)
				}
				return tok
			}
			alice, bob := seal("tid:alice"), seal("tid:bob")
			post := func(ctx context.Context, tok, session, body string) *http.Response {
				t.Helper()
				r := mcpRequest(ctx, srv, tok, body)
				if session != "" {
					r.Header.Set(mcpsession.Header, session)
				}
				res, err := http.DefaultClient.Do(r)
				if err != nil {
					t.Fatal(err)
				}
				return res
			}

			initialized := post(context.Background(), alice, "", elicitingInitialize)
			_ = initialized.Body.Close()
			session := initialized.Header.Get(mcpsession.Header)
			if initialized.StatusCode != http.StatusOK || !strings.HasPrefix(session, mcpsession.Prefix) {
				t.Fatalf("initialize: %d, session %q; want a sealed ID", initialized.StatusCode, session)
			}
			// initialize's slot is given back once its handler returns, which may be after its
			// client read the answer: wait for it, so the count below is the call's and the answer's.
			for deadline := time.Now().Add(5 * time.Second); !strings.Contains(internalMetrics(t, a.internal), `byward_upstream_in_flight{kind="request"} 0`); {
				if time.Now().After(deadline) {
					t.Fatal("initialize never gave its request slot back")
				}
				time.Sleep(10 * time.Millisecond)
			}

			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			call := post(ctx, alice, session, `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"elicit","arguments":{}}}`)
			defer func() { _ = call.Body.Close() }()
			next := eventsOf(t, call.Body)
			if call.StatusCode != http.StatusOK || call.Header.Get("Content-Type") != "text/event-stream" {
				t.Fatalf("tools/call: %d %q; want an event stream", call.StatusCode, call.Header.Get("Content-Type"))
			}
			if got := next(); got != tc.request {
				t.Fatalf("first event %s; want the upstream's elicitation/create as sent", got)
			}

			if tc.otherUserFirst {
				before := len(a.up.Requests())
				res := post(context.Background(), bob, session, answerBody)
				_ = res.Body.Close()
				if res.StatusCode != http.StatusNotFound || len(a.up.Requests()) != before {
					t.Fatalf("another user's answer under this session: %d, upstream requests +%d; want 404 and none", res.StatusCode, len(a.up.Requests())-before)
				}
			}

			res := post(context.Background(), alice, session, answerBody)
			_ = res.Body.Close()
			if res.StatusCode != http.StatusAccepted {
				t.Fatalf("the answer: %d, want the upstream's 202", res.StatusCode)
			}
			if got := next(); got != `{"jsonrpc":"2.0","id":7,"result":{"content":[],"structuredContent":`+tc.answer+`}}` {
				t.Fatalf("then %s; want the call's result carrying the answer", got)
			}

			var got []string
			for _, r := range a.up.Requests() {
				if !strings.Contains(string(r.Body), `"method"`) {
					got = append(got, string(r.Body))
					if r.Header.Get(mcpsession.Header) != upstreamSession {
						t.Errorf("the answer reached the upstream under session %q, want its own %q", r.Header.Get(mcpsession.Header), upstreamSession)
					}
					if strings.Contains(r.Header.Get("Authorization"), alice) {
						t.Error("the user's proxy token reached the upstream with the answer")
					}
				}
			}
			if len(got) != 1 || got[0] != answerBody {
				t.Fatalf("the upstream got answers %q; want exactly %s once", got, answerBody)
			}
			if m := <-metricsAtAnswer; !strings.Contains(m, `byward_upstream_in_flight{kind="request"} 2`) {
				t.Fatalf("while the upstream held the answer, in flight:\n%s\nwant two requests: the call and its answer", m)
			}

			srv.Close() // every handler has returned, so every record is written
			var answers []map[string]any
			for _, e := range auditRecords(t, a.logs.String(), audit.MCPRequestHandled) {
				if e["status"] == float64(http.StatusAccepted) {
					answers = append(answers, e)
				}
			}
			if len(answers) != 1 {
				t.Fatalf("records of the answer %v; want one", answers)
			}
			if _, ok := answers[0]["mcp_method"]; ok || answers[0]["outcome"] != audit.Success || answers[0]["user_key"] != "tid:alice" {
				t.Fatalf("the answer's record %v; want no method, a success, by alice", answers[0])
			}
		})
	}
}

// eventsOf reads an event stream as it arrives: each call returns the data of its next event,
// failing the test when the stream ends first.
func eventsOf(t *testing.T, body io.Reader) func() string {
	stream := bufio.NewReader(body)
	return func() string {
		t.Helper()
		for {
			line, err := stream.ReadString('\n')
			if err != nil {
				t.Fatalf("the stream ended before its next event: %v", err)
			}
			if d, ok := strings.CutPrefix(line, "data: "); ok {
				return strings.TrimSuffix(d, "\n")
			}
		}
	}
}

// The same round trip with a stdio upstream, through Handler and the wired session binding: the
// process sends elicitation/create in the middle of a tools/call, the user's client answers under
// its session, and the process gets that answer, which it returns as the call's result.
func TestAnElicitationMidToolCallReachesTheUserAndTheirAnswerReachesTheStdioUpstream(t *testing.T) {
	const params = formParams
	for _, tc := range []struct{ name, answer string }{
		{"accepted", `{"action":"accept","content":{"name":"octocat"}}`},
		{"declined", `{"action":"decline"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, _, _ := stdioProxy(t)
			res, _ := mcpPost(t, srv, "tok-alice", "", elicitingInitialize)
			session := res.Header.Get(mcpsession.Header)
			if res.StatusCode != http.StatusOK || session == "" {
				t.Fatalf("initialize: %d, session %q", res.StatusCode, session)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			r := mcpRequest(ctx, srv, "tok-alice", `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"elicit","arguments":`+params+`}}`)
			r.Header.Set(mcpsession.Header, session)
			call, err := http.DefaultClient.Do(r)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = call.Body.Close() }()
			next := eventsOf(t, call.Body)
			if got := next(); got != `{"jsonrpc":"2.0","id":"srv-1","method":"elicitation/create","params":`+params+`}` {
				t.Fatalf("first event %s; want the process's elicitation/create", got)
			}
			if res, _ := mcpPost(t, srv, "tok-alice", session, `{"jsonrpc":"2.0","id":"srv-1","result":`+tc.answer+`}`); res.StatusCode != http.StatusAccepted {
				t.Fatalf("the answer: %d, want 202", res.StatusCode)
			}
			if got := next(); got != `{"jsonrpc":"2.0","id":7,"result":`+tc.answer+`}` {
				t.Fatalf("then %s; want the call's result carrying the answer the process got", got)
			}
		})
	}
}

// modernCall is a 2026-07-28 tools/call of the tool "elicit" with id and args as its arguments, and
// retry ("" on the first call) after them: the requestState and inputResponses of a retry. The
// client declares both elicitation modes.
func modernCall(id, args, retry string) string {
	return `{"jsonrpc":"2.0","id":` + id + `,"method":"tools/call","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28",` +
		`"io.modelcontextprotocol/clientCapabilities":{"elicitation":{"form":{},"url":{}}}},"name":"elicit","arguments":` + args + retry + `}}`
}

// The 2026-07-28 shape (basic/patterns/mrtr) through the whole wired proxy (New), with a real proxy
// token: the HTTP upstream answers tools/call with an input_required result asking for an
// elicitation; the client retries the call with its inputResponses and the requestState echoed, and
// the upstream gets that retry byte for byte, then returns the final result.
func TestAnInputRequiredToolCallIsRetriedThroughTheProxyAsTheClientSentIt(t *testing.T) {
	for _, tc := range []struct{ name, request, response string }{
		{"form mode accepted", formParams, `{"action":"accept","content":{"name":"octocat"}}`},
		{"URL mode declined", urlParams, `{"action":"decline"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := newAssertingLogged(t, "json")
			inputRequired := `{"jsonrpc":"2.0","id":1,"result":{"resultType":"input_required","inputRequests":{"who":{"method":"elicitation/create","params":` +
				tc.request + `}},"requestState":"AEAD-protected blob"}}`
			final := `{"jsonrpc":"2.0","id":2,"result":{"resultType":"complete","content":[{"type":"text","text":"done"}]}}`
			a.up.Handler = func(w http.ResponseWriter, r *http.Request) {
				b, _ := io.ReadAll(r.Body)
				w.Header().Set("Content-Type", "application/json")
				if strings.Contains(string(b), `"requestState"`) {
					_, _ = io.WriteString(w, final)
					return
				}
				_, _ = io.WriteString(w, inputRequired)
			}
			header := http.Header{"Mcp-Protocol-Version": {"2026-07-28"}, "Mcp-Method": {"tools/call"}, "Mcp-Name": {"elicit"}}
			alice := token.Claims{GrantID: "g1", Subject: "tid:alice", ClientID: "claude-code"}

			first := a.send(t, context.Background(), alice, modernCall(`1`, `{}`, ""), header)
			if first.Code != http.StatusOK || first.Body.String() != inputRequired {
				t.Fatalf("the first call: %d %s; want the upstream's input_required result as sent", first.Code, first.Body)
			}
			retry := modernCall(`2`, `{}`, `,"requestState":"AEAD-protected blob","inputResponses":{"who":`+tc.response+`}`)
			second := a.send(t, context.Background(), alice, retry, header)
			if second.Code != http.StatusOK || second.Body.String() != final {
				t.Fatalf("the retry: %d %s; want the upstream's final result", second.Code, second.Body)
			}
			if reqs := a.up.Requests(); len(reqs) != 2 || string(reqs[1].Body) != retry {
				t.Fatalf("the upstream got %d requests; want the retry as the client sent it:\n%s", len(reqs), retry)
			}
		})
	}
}

// The same with a stdio upstream on the modern bridge, through Handler: the process asks for input,
// the client retries, and the process gets the retry's requestState and inputResponses unchanged,
// which it returns in its final result.
func TestAnInputRequiredToolCallIsRetriedToTheStdioUpstreamAsTheClientSentIt(t *testing.T) {
	for _, tc := range []struct{ name, request, response string }{
		{"form mode accepted", formParams, `{"action":"accept","content":{"name":"octocat"}}`},
		{"URL mode declined", urlParams, `{"action":"decline"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, _, _ := stdioProxyRunning(t, []string{"-modern"})
			header := []string{"MCP-Protocol-Version", "2026-07-28", "Mcp-Method", "tools/call", "Mcp-Name", "elicit"}
			res, events := mcpPost(t, srv, "tok-alice", "", modernCall(`1`, tc.request, ""), header...)
			want := `{"jsonrpc":"2.0","id":1,"result":{"resultType":"input_required","inputRequests":{"who":{"method":"elicitation/create","params":` +
				tc.request + `}},"requestState":"step=1"}}`
			if res.StatusCode != http.StatusOK || len(events) != 1 || events[0] != want {
				t.Fatalf("the first call: %d %q; want the process's input_required result", res.StatusCode, events)
			}
			retry := `"requestState":"step=1","inputResponses":{"who":` + tc.response + `}`
			res, events = mcpPost(t, srv, "tok-alice", "", modernCall(`2`, tc.request, ","+retry), header...)
			want = `{"jsonrpc":"2.0","id":2,"result":{"resultType":"complete","content":[],"structuredContent":{` + retry + `}}}`
			if res.StatusCode != http.StatusOK || len(events) != 1 || events[0] != want {
				t.Fatalf("the retry: %d %q; want the final result carrying what the process got", res.StatusCode, events)
			}
		})
	}
}
