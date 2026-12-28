package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/audit"
	"github.com/byward-dev/byward/internal/config"
	"github.com/byward-dev/byward/internal/logging"
	"github.com/byward-dev/byward/internal/store"
	"github.com/byward-dev/byward/internal/store/memory"
	"github.com/byward-dev/byward/internal/testutil/fakelegacy"
	"github.com/byward-dev/byward/internal/testutil/lifecycle"
	"github.com/byward-dev/byward/internal/token"
)

// A gateway call byward answers in its upstream's place, over HTTP 200, is audited as a failure with
// why (#1261), and keeps where it was routed: the upstream refused it, did not answer in time, or its
// stdio process exited. So is one whose body is over the relay's 64 KiB copy, whose client is told
// the upstream is unavailable instead. The next call, which its upstream answers, is a success.
func TestAGatewayCallBywardAnswersForItsUpstreamIsAuditedAsAFailureWithWhy(t *testing.T) {
	status := func(code int) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(code) }
	}
	silent := func(_ http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(10 * time.Second):
		}
	}
	large := map[string]any{"pad": strings.Repeat("x", 64<<10)}
	for _, tc := range []struct {
		name     string
		upstream http.HandlerFunc // nil: a stdio upstream
		args     map[string]any
		reason   string
		told     string // in the client's answer
	}{
		{"401", status(http.StatusUnauthorized), nil, "upstream_refused", "rejected the proxy's credentials"},
		{"403", status(http.StatusForbidden), nil, "upstream_refused", "denied this request"},
		{"403 to a large call", status(http.StatusForbidden), large, "upstream_refused", "The upstream b is temporarily unavailable"},
		{"a timeout", silent, nil, "upstream_timeout", "did not answer in time"},
		{"a timeout of a large call", silent, large, "upstream_timeout", "The upstream b is temporarily unavailable"},
		{"a stdio process that exits", nil, map[string]any{"crash": true}, "upstream_exited", "upstream process exited"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o := severalOptions{gateway: true, stdio: tc.upstream == nil}
			tool := "env"
			if !o.stdio {
				tool, o.keys = "y", map[string]map[string]any{"b": {"upstream-header-timeout": "1s"}}
			}
			e := severalServerWith(t, o)
			access, _ := e.tokenFor(gatewayResource)
			readAnswer(t, e.modern(access, "tools/list", ""))
			var serving http.HandlerFunc
			if !o.stdio {
				serving, e.ups[resourceB].Handler = e.ups[resourceB].Handler, tc.upstream
			}
			call := func(args map[string]any) (body string, rec map[string]any) {
				w := e.modern(access, "tools/call", "b_"+tool, func(p map[string]any) {
					if args != nil {
						p["arguments"] = args
					}
				})
				recs := auditRecords(t, e.logs.String(), audit.MCPRequestHandled)
				return w.Body.String(), recs[len(recs)-1]
			}
			body, r := call(tc.args)
			if !strings.Contains(body, tc.told) {
				t.Errorf("the client got %s, want %q in it", body, tc.told)
			}
			if r["outcome"] != audit.Failure || r["reason"] != tc.reason || r["status"] != float64(http.StatusOK) || r["upstream"] != "b" || r["mcp_tool"] != tool {
				t.Errorf("record %v; want a failure, %s, status 200, upstream b, mcp_tool %s", r, tc.reason, tool)
			}
			if !o.stdio {
				e.ups[resourceB].Handler = serving
			}
			if body, r := call(nil); r["outcome"] != audit.Success || r["reason"] != nil {
				t.Errorf("the next call got %s, record %v; want a success with no reason", body, r)
			}
		})
	}
}

// A list one upstream refuses is answered with the other's items, so it is a success with no reason,
// though byward answered that upstream's part itself: the omission has its own event (#1261).
func TestAGatewayListOneUpstreamRefusesIsNoFailure(t *testing.T) {
	e := severalServerWith(t, severalOptions{gateway: true})
	access, _ := e.tokenFor(gatewayResource)
	e.ups[resourceB].Handler = func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusForbidden) }
	readAnswer(t, e.modern(access, "tools/list", ""))
	recs, omitted := auditRecords(t, e.logs.String(), audit.MCPRequestHandled), auditRecords(t, e.logs.String(), audit.UpstreamOmitted)
	if len(omitted) != 1 || omitted[0]["upstream"] != "b" {
		t.Fatalf("upstream_omitted records %v, want one, of b", omitted)
	}
	if len(recs) != 1 || recs[0]["outcome"] != audit.Success || recs[0]["reason"] != nil {
		t.Errorf("records %v, want one success with no reason", recs)
	}
}

// failingSpend is a store relay that fails to spend a round, once it has run before.
type failingSpend struct {
	store.Relay
	before func()
}

func (f failingSpend) SpendRound(context.Context, store.RelayRound, time.Time, time.Time) error {
	f.before()
	return errors.New("the store is down")
}

// A resume whose round the store fails to spend is a failure, but not once its client went away or
// byward is shutting down: no one is told the upstream is unavailable, and nothing failed (#1261).
func TestAResumeEndedAsTheStoreFailsIsNoFailure(t *testing.T) {
	type ending struct {
		name            string
		start           func(context.Context) (context.Context, func())
		outcome, reason any
	}
	cases := []ending{{"still waiting", func(ctx context.Context) (context.Context, func()) { return ctx, func() {} }, audit.Failure, "upstream_unavailable"}}
	for _, e := range lifecycle.ContextEndings {
		cases = append(cases, ending{e.Ending.String(), e.Start, audit.Success, nil})
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var logs bytes.Buffer
			o := Observability{Audit: audit.New(logging.New(&logs, "json"), nil, time.Now)}
			seals, err := noAuthSeals(o)
			if err != nil {
				t.Fatal(err)
			}
			ring, err := token.NewEphemeralKeyRing()
			if err != nil {
				t.Fatal(err)
			}
			if seals.parks.Relay, err = token.NewBox(ring, token.PurposeRelay, nil); err != nil {
				t.Fatal(err)
			}
			ctx, end := tc.start(t.Context())
			defer end()
			seals.relay = failingSpend{memory.New(), end}
			r := &config.Resource{Name: "g", Gateway: []config.Upstream{{Name: "b"}}}
			g := gatewayHandler(t.Context(), r, []http.Handler{&fakelegacy.Upstream{Tool: "y", Ask: "elicitation/create"}}, nil, seals, listChanges{}, logging.New(&logs, "json"), o)
			t.Cleanup(func() { _ = g.Close(context.Background()) })
			h := auditRequests(o.Audit, "", func(string) bool { return true }, g)
			call := func(ctx context.Context, more string) string {
				req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"b_y","arguments":{},`+more+
					`"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientInfo":{"name":"t","version":"0"},"io.modelcontextprotocol/clientCapabilities":{"elicitation":{}}}}}`))
				req.Header = http.Header{"Content-Type": {"application/json"}, "Accept": {"application/json, text/event-stream"}, "Mcp-Protocol-Version": {"2026-07-28"}, "Mcp-Method": {"tools/call"}, "Mcp-Name": {"b_y"}}
				w := httptest.NewRecorder()
				h.ServeHTTP(w, req)
				return w.Body.String()
			}
			parked := call(t.Context(), "")
			var asked struct {
				Result struct {
					RequestState string `json:"requestState"`
				} `json:"result"`
			}
			if _ = json.Unmarshal([]byte(parked), &asked); asked.Result.RequestState == "" {
				t.Fatalf("the call got %s, want a requestState", parked)
			}
			call(ctx, `"requestState":"`+asked.Result.RequestState+`","inputResponses":{"elicitation":{"action":"accept","content":{}}},`)
			recs := auditRecords(t, logs.String(), audit.MCPRequestHandled)
			if last := recs[len(recs)-1]; len(recs) != 2 || last["outcome"] != tc.outcome || last["reason"] != tc.reason || last["upstream"] != "b" {
				t.Errorf("records %v; want the resume's second, outcome %v, reason %v, upstream b", recs, tc.outcome, tc.reason)
			}
		})
	}
}
